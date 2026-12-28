use axum::{
    Extension, Form, Json,
    extract::{FromRequest, Query, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::{error, info, warn};

use super::service::{SamlService, SamlVerificationBusy};
use super::user_provisioning::{
    AmbiguousAttribute, RoleRefused, UserNotApproved, UsernameTaken, fetch_avatar, provision_user_from_saml,
};
use crate::auth::session::SessionManager;
use crate::auth::session_finalizer::{AuthenticatedPrincipal, SessionFinalizationError, SessionManagerFinalizer};
use crate::auth::sign_in_pages::{
    is_allowed_return_target, not_navigation, sign_in_error_page, sign_in_success_response, throttled_sign_in_page,
};
use crate::auth::storage::PasskeyStorage;
use crate::observability::loggable;
use crate::source_auth::client_ip::ClientIp;
use crate::sts::throttle::TokenEndpointThrottle;

use crate::metrics::MetricsStore;

/// SAML state for authentication
#[derive(Clone)]
pub struct SamlState {
    /// SAML service instance
    pub saml_service: Arc<SamlService>,

    /// Storage for user data
    pub storage: Arc<PasskeyStorage>,

    /// Session manager
    pub session_manager: Arc<SessionManager>,

    /// Path to avatars storage
    pub avatars_storage_path: String,

    /// Terms enforcement for human authentication.
    pub terms_manager: Arc<crate::terms::TermsManager>,

    /// Per-client-IP limit on starting a sign-in, built from `saml.json` `login_throttle`.
    pub login_throttle: Arc<TokenEndpointThrottle>,

    /// Per-client-IP limit on posting a response to the ACS: the `login_throttle` settings, with
    /// a budget of its own.
    pub acs_throttle: Arc<TokenEndpointThrottle>,
}

/// SAML login request (POST form from Azure AD)
#[derive(Debug, Deserialize)]
pub struct SamlLoginForm {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,

    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

/// Response for successful SAML login
#[derive(Serialize)]
#[allow(dead_code)]
pub struct SamlLoginResponse {
    pub session_token: String,
    pub user: SamlUserInfo,
}

impl std::fmt::Debug for SamlLoginResponse {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("SamlLoginResponse")
            .field("session_token", &loggable::secret(&self.session_token))
            .field("user", &self.user)
            .finish()
    }
}

/// User information from SAML
#[derive(Debug, Serialize)]
#[allow(dead_code)]
pub struct SamlUserInfo {
    pub user_id: String,
    pub username: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct SamlLoginQuery {
    pub next: Option<String>,
}

/// Initiate SAML login (SP-initiated flow)
/// GET /saml/login
///
/// A request that is not a page the browser opens is refused ([`not_navigation`]) before it
/// counts against the login limit. A client IP over its login limit gets 429 before any
/// AuthnRequest is recorded. The IP is resolved from the connection by
/// [`crate::source_auth::client_ip`], which trusts forwarded headers only from
/// `client_auth.trusted_proxies`. When too many sign-ins are outstanding the oldest is dropped to
/// record this one. Every answer is a readable page.
pub async fn saml_login(
    State(saml_state): State<Arc<SamlState>>,
    client_ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    Query(query): Query<SamlLoginQuery>,
) -> Response {
    if let Some(refusal) = not_navigation(&headers, "SAML") {
        return refusal;
    }
    info!("Initiating SAML login");

    if let Some(retry_after) = saml_state
        .login_throttle
        .record_client_attempt(client_ip.map(|Extension(ClientIp(ip))| ip))
    {
        warn!("Throttling SAML login from a source over its limit");
        return throttled_sign_in_page(retry_after);
    }

    let return_target = query
        .next
        .as_deref()
        .filter(|next| is_allowed_return_target(next));

    match saml_state
        .saml_service
        .create_authn_request(return_target)
    {
        Ok(authn_request) => Redirect::to(&authn_request).into_response(),
        Err(e) => {
            error!("Failed to create SAML authn request: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Where the ACS sends the signed-in browser: the target stored for the `RelayState` key, used
/// once and checked against the return-target allowlist again, or the dashboard root.
fn acs_return_target(
    saml_service: &SamlService,
    relay_state: Option<&str>,
) -> String {
    relay_state
        .and_then(|key| saml_service.take_return_target(key))
        .filter(|target| is_allowed_return_target(target))
        .unwrap_or_else(|| "/".to_string())
}

/// Assertion Consumer Service - receives SAML response from Azure AD
/// POST /saml/acs
///
/// The identity provider sends the browser here with a form the page opens, so a post that is
/// not a page the browser opens, such as another site's hidden frame or background request, is
/// refused ([`not_navigation`]) before it counts against the ACS limit. A client IP over its ACS
/// limit gets 429. Both answers are given before any of the request body is read. The form is
/// read after them, within the body limit of the SAML routes, so a post that is not a readable
/// form counts against the ACS limit too: a form over the body limit gets a 413 page, any other
/// unreadable post a 400 page.
/// While every signature verification slot stays taken the answer is a 503 page, which is not
/// counted as a failed sign-in.
pub async fn saml_acs(
    Extension(metric_store): Extension<Option<Arc<MetricsStore>>>,
    State(saml_state): State<Arc<SamlState>>,
    client_ip: Option<Extension<ClientIp>>,
    request: Request,
) -> Result<Response, SessionFinalizationError> {
    if let Some(refusal) = not_navigation(request.headers(), "SAML") {
        return Ok(refusal);
    }
    info!("Processing SAML response at ACS endpoint");

    if let Some(retry_after) = saml_state
        .acs_throttle
        .record_client_attempt(client_ip.map(|Extension(ClientIp(ip))| ip))
    {
        warn!("Throttling SAML responses from a source over its limit");
        return Ok(throttled_sign_in_page(retry_after));
    }

    let form = match Form::<SamlLoginForm>::from_request(request, &()).await {
        Ok(Form(form)) => form,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            warn!("Refusing a SAML response post larger than the gateway reads");
            return Ok(sign_in_error_page(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Sign-in failed",
                "The identity provider's answer is too large to read. Please contact your administrator.",
            ));
        }
        Err(_) => {
            warn!("Refusing a SAML response post that is not a readable form");
            return Ok(sign_in_error_page(
                StatusCode::BAD_REQUEST,
                "Sign-in failed",
                "The identity provider's answer could not be read. Please sign in again.",
            ));
        }
    };

    // Validate SAML response and extract assertion
    let assertion = match saml_state
        .saml_service
        .validate_response(&form.saml_response)
        .await
    {
        Ok(assertion) => assertion,
        Err(e) if e.is::<SamlVerificationBusy>() => {
            warn!("Refusing SAML response: {}", e);
            return Ok(sign_in_error_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in busy",
                "Too many sign-ins are being checked. Please try again in a moment.",
            ));
        }
        Err(e) => {
            error!("SAML response validation failed: {}", e);
            crate::integrations::trigger_user_login_failed(
                crate::integrations::LoginMethod::Saml,
                crate::integrations::LoginFailure::SamlRejected,
            );
            return Err(StatusCode::UNAUTHORIZED.into());
        }
    };

    // Extract user attributes
    let attributes = saml_state
        .saml_service
        .extract_attributes(&assertion)
        .map_err(|e| {
            error!("Failed to extract SAML attributes: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Provision or update user
    let config = saml_state
        .saml_service
        .config();
    let provisioned = match provision_user_from_saml(&saml_state.storage, &attributes, config).await {
        Ok(provisioned) => provisioned,
        Err(e) => return Ok(provisioning_refusal(&e)),
    };
    let user = &provisioned.user;
    let finalizer = SessionManagerFinalizer::new(
        saml_state
            .session_manager
            .clone(),
        saml_state
            .terms_manager
            .clone(),
    );
    let finalized_session = crate::auth::sign_in_events::finish_sign_in(
        &provisioned,
        AuthenticatedPrincipal::new(user.username.clone(), user.user_id.clone()),
        &finalizer,
        crate::integrations::LoginMethod::Saml,
        metric_store,
    )
    .await?;

    info!(user_id = %user.user_id, role = %user.role, "SAML login successful");
    fetch_avatar(&saml_state.storage, config, user, &saml_state.avatars_storage_path).await;

    tracing::info!("Setting SAML session cookie");

    let redirect_target = acs_return_target(&saml_state.saml_service, form.relay_state.as_deref());

    Ok(sign_in_success_response(finalized_session.headers, &redirect_target, &finalized_session.session_token)?)
}

/// The readable page that answers a sign-in refused while provisioning, since the browser lands
/// on the ACS straight from the identity provider. A refusal opens no session.
fn provisioning_refusal(e: &anyhow::Error) -> Response {
    const UNAVAILABLE: &str = "Sign-in unavailable";
    if let Some(limit) = e.downcast_ref::<crate::config::LimitExceeded>() {
        error!("SAML sign-in blocked by appliance limit: {}", limit.message());
        return sign_in_error_page(StatusCode::FORBIDDEN, UNAVAILABLE, &limit.message());
    }
    if let Some(refused) = e.downcast_ref::<RoleRefused>() {
        warn!(saml_subject = ?refused.subject, idp_role = ?refused.idp_role, "SAML sign-in refused: {}", e);
        crate::integrations::trigger_user_login_failed(
            crate::integrations::LoginMethod::Saml,
            crate::integrations::LoginFailure::RoleNotMapped,
        );
        return sign_in_error_page(
            StatusCode::FORBIDDEN,
            UNAVAILABLE,
            "Your account has no role in this application. Please contact your administrator.",
        );
    }
    if let Some(ambiguous) = e.downcast_ref::<AmbiguousAttribute>() {
        warn!(attribute = ambiguous.attribute, "SAML sign-in refused: {}", e);
        crate::integrations::trigger_user_login_failed(
            crate::integrations::LoginMethod::Saml,
            crate::integrations::LoginFailure::AmbiguousAttribute,
        );
        return sign_in_error_page(
            StatusCode::FORBIDDEN,
            UNAVAILABLE,
            "Your identity provider sent conflicting account details. Please contact your administrator.",
        );
    }
    if let Some(UserNotApproved(user)) = e.downcast_ref::<UserNotApproved>() {
        warn!(user_id = %user.user_id, "SAML sign-in refused: {}", e);
        crate::integrations::trigger_user_login_failed(
            crate::integrations::LoginMethod::Saml,
            crate::integrations::LoginFailure::NotApproved(user),
        );
        return sign_in_error_page(StatusCode::FORBIDDEN, UNAVAILABLE, "This account is not allowed to sign in.");
    }
    if e.downcast_ref::<UsernameTaken>()
        .is_some()
    {
        warn!("SAML sign-in refused: the asserted username and the SAML user ID are both held by other users");
        return sign_in_error_page(StatusCode::FORBIDDEN, UNAVAILABLE, "This account is not allowed to sign in.");
    }
    error!("Failed to provision user from SAML: {}", e);
    sign_in_error_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Sign-in failed",
        "We couldn't complete your sign-in. Please contact your administrator.",
    )
}

/// Serve SAML metadata
/// GET /saml/metadata
pub async fn saml_metadata(State(saml_state): State<Arc<SamlState>>) -> Result<Response, StatusCode> {
    info!("Serving SAML metadata");

    let metadata = saml_state
        .saml_service
        .generate_metadata()
        .map_err(|e| {
            error!("Failed to generate SAML metadata: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(([(axum::http::header::CONTENT_TYPE, "application/xml")], metadata).into_response())
}

/// SAML logout endpoint
/// POST /saml/logout
pub async fn saml_logout(
    State(saml_state): State<Arc<SamlState>>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    info!("Processing SAML logout");

    if let Some(token) = crate::auth_manager::middleware::extract_session_token_from_headers(&headers) {
        saml_state
            .session_manager
            .remove_session(&token)
            .await;
        info!("Session deleted");
    }

    let session_cookie =
        match axum::http::header::HeaderValue::from_str(&crate::auth::session_cookie::clear_session_cookie()) {
            Ok(value) => value,
            Err(err) => {
                error!("Failed to serialize session cookie header: {}", err);
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };

    let mut response_headers = axum::http::header::HeaderMap::new();
    response_headers.insert(axum::http::header::SET_COOKIE, session_cookie);

    (response_headers, StatusCode::OK).into_response()
}

/// Check SAML authentication status
/// GET /auth/check
#[allow(clippy::result_large_err)] // FIXME: Response is not an error
pub async fn saml_check_auth(
    headers: axum::http::HeaderMap,
    axum::Extension(session_manager): axum::Extension<Arc<SessionManager>>,
    axum::Extension(terms_manager): axum::Extension<Arc<crate::terms::TermsManager>>,
) -> Result<Json<serde_json::Value>, Response> {
    let session_token =
        crate::auth_manager::middleware::extract_session_token_from_headers(&headers).ok_or_else(|| {
            tracing::debug!("Auth check: No session token found in Authorization header or cookie");
            StatusCode::UNAUTHORIZED.into_response()
        })?;

    tracing::debug!("Auth check: Validating session token {}", loggable::secret(&session_token));

    // Validate session
    match session_manager
        .validate_session_record(&session_token)
        .await
    {
        Some(session) => {
            let consent_required = if session.terms_gate == crate::auth::session::TermsSessionGate::ConsentPending {
                terms_manager
                    .status(&session.user_id, crate::terms::AcceptanceContext::Login)
                    .await
                    .map_err(IntoResponse::into_response)?
                    .consent_required
            } else {
                false
            };
            tracing::info!("Auth check: Session valid for user_id {}", session.user_id);
            Ok(Json(serde_json::json!({
                "authenticated": true,
                "username": session.username,
                "user_id": session.user_id,
                "consent_required": consent_required
            })))
        }
        None => {
            tracing::warn!("Auth check: Session validation failed for token {}", loggable::secret(&session_token));
            Err(StatusCode::UNAUTHORIZED.into_response())
        }
    }
}

/// Generic logout endpoint for SAML (compatible with frontend)
/// POST /auth/logout
pub async fn saml_logout_generic(
    headers: axum::http::HeaderMap,
    axum::Extension(session_manager): axum::Extension<Arc<SessionManager>>,
) -> impl IntoResponse {
    info!("Processing generic SAML logout");

    if let Some(token) = crate::auth_manager::middleware::extract_session_token_from_headers(&headers) {
        session_manager
            .remove_session(&token)
            .await;
        info!("Session removed");
    }

    let session_cookie =
        match axum::http::header::HeaderValue::from_str(&crate::auth::session_cookie::clear_session_cookie()) {
            Ok(value) => value,
            Err(err) => {
                error!("Failed to serialize session cookie header: {}", err);
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };

    let mut response_headers = axum::http::header::HeaderMap::new();
    response_headers.insert(axum::http::header::SET_COOKIE, session_cookie);

    (response_headers, StatusCode::OK).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::auth_config::{SamlAttributeMapping, SamlConfig};
    use crate::config::types::LoginThrottleConfig;
    use axum::http::HeaderValue;
    use axum::http::header;
    use axum::http::header::LOCATION;
    use std::collections::HashMap;

    const CLI_TARGET: &str = "/api/auth/cli/authorize?port=52111&state=st&challenge=ch";

    async fn saml_state(dir: &std::path::Path) -> Arc<SamlState> {
        saml_state_with_throttle(dir, LoginThrottleConfig::default()).await
    }

    async fn saml_state_with_throttle(
        dir: &std::path::Path,
        login_throttle: LoginThrottleConfig,
    ) -> Arc<SamlState> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let cert_path = dir.join("idp.crt");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        let config = SamlConfig {
            idp_entity_id: "test-idp".to_string(),
            idp_sso_url: "https://idp.example.test/sso".to_string(),
            idp_slo_url: None,
            sp_entity_id: "test-sp".to_string(),
            sp_acs_url: "https://sp.example.test/saml/acs".to_string(),
            idp_cert_path: cert_path
                .to_string_lossy()
                .to_string(),
            attribute_mapping: SamlAttributeMapping::default(),
            role_mapping: HashMap::new(),
            default_role: None,
            require_encrypted_assertions: false,
            sign_requests: false,
            sp_key_path: None,
            sp_cert_path: None,
            graph_api: None,
            login_throttle: Default::default(),
        };
        let avatars = dir
            .join("avatars")
            .to_string_lossy()
            .to_string();
        Arc::new(SamlState {
            saml_service: Arc::new(SamlService::new(config).unwrap()),
            storage: Arc::new(
                PasskeyStorage::new(
                    dir.join("passkeys")
                        .to_string_lossy()
                        .to_string(),
                    avatars.clone(),
                )
                .await
                .unwrap(),
            ),
            session_manager: Arc::new(SessionManager::new()),
            avatars_storage_path: avatars,
            terms_manager: Arc::new(crate::terms::TermsManager::disabled()),
            login_throttle: Arc::new(TokenEndpointThrottle::per_client_ip(&login_throttle)),
            acs_throttle: Arc::new(TokenEndpointThrottle::per_client_ip(&login_throttle)),
        })
    }

    const TRUSTED_PROXY_CIDR: &str = "10.0.0.0/8";

    /// Sends a login through the client IP layer, from a TCP connection at `peer` when given.
    async fn login_request(
        state: &Arc<SamlState>,
        peer: Option<&str>,
        forwarded_for: Option<&str>,
    ) -> Response {
        let forwarded = forwarded_for.map(|value| ("x-forwarded-for", value));
        login_with_headers(state, peer, forwarded.as_slice()).await
    }

    /// Sends a login with `headers` through the client IP layer, from a TCP connection at `peer`
    /// when given.
    async fn login_with_headers(
        state: &Arc<SamlState>,
        peer: Option<&str>,
        headers: &[(&str, &str)],
    ) -> Response {
        use tower::ServiceExt;

        let router = axum::Router::new()
            .route("/saml/login", axum::routing::get(saml_login))
            .with_state(state.clone())
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(crate::config::types::ClientIpConfig {
                    trusted_proxies: vec![
                        TRUSTED_PROXY_CIDR
                            .parse()
                            .unwrap(),
                    ],
                }),
                crate::source_auth::client_ip::resolve_client_ip_layer,
            ));
        let mut request = axum::http::Request::builder().uri("/saml/login");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request
            .body(axum::body::Body::empty())
            .unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                    format!("{peer}:40000")
                        .parse()
                        .unwrap(),
                ));
        }
        router
            .oneshot(request)
            .await
            .unwrap()
    }

    async fn login_from(
        state: &Arc<SamlState>,
        peer: Option<&str>,
    ) -> Response {
        login_request(state, peer, None).await
    }

    async fn login_location(
        state: Arc<SamlState>,
        next: Option<&str>,
    ) -> String {
        saml_login(
            State(state),
            None,
            axum::http::HeaderMap::new(),
            Query(SamlLoginQuery { next: next.map(str::to_string) }),
        )
        .await
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
    }

    fn relay_state_key(location: &str) -> &str {
        location
            .split_once("&RelayState=")
            .map(|(_, key)| key)
            .unwrap()
    }

    #[tokio::test]
    async fn saml_login_sends_a_short_relay_state_key_that_returns_the_target_once() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;

        let location = login_location(state.clone(), Some(CLI_TARGET)).await;

        assert!(location.starts_with("https://idp.example.test/sso?SAMLRequest="));
        let key = relay_state_key(&location);
        assert!(key.len() <= super::super::relay_state::MAX_RELAY_STATE_BYTES, "{key}");
        assert!(!location.contains(&*urlencoding::encode(CLI_TARGET)));
        let service = &state.saml_service;
        assert_eq!(
            service
                .take_return_target(key)
                .as_deref(),
            Some(CLI_TARGET)
        );
        assert!(
            service
                .take_return_target(key)
                .is_none()
        );
    }

    #[tokio::test]
    async fn saml_login_keeps_a_cli_target_whose_state_has_an_encoded_slash() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;
        let target = "/api/auth/cli/authorize?port=52111&state=a%2Fb%5Cc&challenge=ch";

        let location = login_location(state.clone(), Some(target)).await;

        assert_eq!(
            state
                .saml_service
                .take_return_target(relay_state_key(&location))
                .as_deref(),
            Some(target)
        );
    }

    #[tokio::test]
    async fn an_unknown_relay_state_returns_no_target() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;

        for relay_state in ["0123456789abcdef0123456789abcdef", CLI_TARGET, ""] {
            assert!(
                state
                    .saml_service
                    .take_return_target(relay_state)
                    .is_none(),
                "{relay_state}"
            );
        }
    }

    #[tokio::test]
    async fn saml_login_starts_a_sign_in_while_the_store_of_outstanding_ones_is_full() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;
        let pending = state
            .saml_service
            .pending_requests();
        let now = chrono::Utc::now();
        for index in 0..super::super::pending_requests::MAX_PENDING_AUTHN_REQUESTS {
            pending.register(format!("req-{index}"), now);
        }

        let response = login_from(&state, None).await;

        assert!(
            response
                .headers()
                .get(LOCATION)
                .is_some(),
            "{}",
            response.status()
        );
        assert_eq!(pending.len(), super::super::pending_requests::MAX_PENDING_AUTHN_REQUESTS);
        assert!(!pending.is_outstanding("req-0", now));
    }

    /// Posts `saml_response` to the ACS from a TCP connection at `peer`, through the client IP
    /// layer.
    async fn acs_post(
        state: &Arc<SamlState>,
        peer: &str,
        saml_response: &str,
    ) -> Response {
        let form = format!("SAMLResponse={}", urlencoding::encode(saml_response));
        acs_post_with(state, peer, &[(header::CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded")], form).await
    }

    /// Posts `body` with `headers` to the ACS from a TCP connection at `peer`, through the client
    /// IP layer and the body limit of the SAML routes.
    async fn acs_post_with(
        state: &Arc<SamlState>,
        peer: &str,
        headers: &[(&str, &str)],
        body: impl Into<axum::body::Body>,
    ) -> Response {
        use tower::ServiceExt;

        let router = axum::Router::new()
            .route("/saml/acs", axum::routing::post(saml_acs))
            .with_state(state.clone())
            .layer(axum::extract::DefaultBodyLimit::max(crate::auth::saml::MAX_SAML_BODY_BYTES))
            .layer(Extension(None::<Arc<MetricsStore>>))
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(crate::config::types::ClientIpConfig {
                    trusted_proxies: vec![
                        TRUSTED_PROXY_CIDR
                            .parse()
                            .unwrap(),
                    ],
                }),
                crate::source_auth::client_ip::resolve_client_ip_layer,
            ));
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri("/saml/acs");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request
            .body(body.into())
            .unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                format!("{peer}:40000")
                    .parse()
                    .unwrap(),
            ));
        router
            .oneshot(request)
            .await
            .unwrap()
    }

    const FORM_CONTENT_TYPE: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

    /// A form of `bytes` bytes in all, holding one `SAMLResponse`.
    fn form_of(bytes: usize) -> String {
        const FIELD: &str = "SAMLResponse=";
        format!("{FIELD}{}", "A".repeat(bytes - FIELD.len()))
    }

    /// A form body that sets `read` once the gateway asks for any of it.
    fn form_that_records_a_read(read: &Arc<std::sync::atomic::AtomicBool>) -> axum::body::Body {
        let read = read.clone();
        axum::body::Body::from_stream(futures::stream::once(async move {
            read.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, std::io::Error>("SAMLResponse=not-a-saml-response")
        }))
    }

    #[tokio::test]
    async fn the_acs_answers_429_with_retry_after_for_a_source_over_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;

        let first = acs_post(&state, "198.51.100.7", "not-a-saml-response").await;
        let second = acs_post(&state, "198.51.100.7", "not-a-saml-response").await;

        assert_eq!(first.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            second
                .headers()
                .contains_key(header::RETRY_AFTER)
        );
    }

    #[tokio::test]
    async fn the_acs_limit_is_counted_apart_from_the_login_limit() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;

        let login = login_from(&state, Some("198.51.100.7")).await;
        let acs = acs_post(&state, "198.51.100.7", "not-a-saml-response").await;

        assert_ne!(login.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(acs.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_acs_post_from_another_sites_frame_or_script_is_refused_and_spends_no_budget() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;
        let form = format!("SAMLResponse={}", urlencoding::encode("not-a-saml-response"));

        for destination in ["iframe", "empty", "image"] {
            let refused = acs_post_with(
                &state,
                "198.51.100.7",
                &[
                    (header::CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
                    ("sec-fetch-dest", destination),
                    ("sec-fetch-site", "cross-site"),
                ],
                form.clone(),
            )
            .await;

            assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{destination}");
            assert!(
                page_text(refused)
                    .await
                    .contains("Open the sign-in page to sign in.")
            );
        }

        let page = acs_post_with(
            &state,
            "198.51.100.7",
            &[(header::CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"), ("sec-fetch-dest", "document")],
            form,
        )
        .await;
        let over = acs_post(&state, "198.51.100.7", "not-a-saml-response").await;

        assert_eq!(page.status(), StatusCode::UNAUTHORIZED, "the client's one response in the window is still unspent");
        assert_eq!(over.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn an_acs_post_from_another_sites_frame_is_refused_before_its_body_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;
        let read = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let refused = acs_post_with(
            &state,
            "198.51.100.7",
            &[FORM_CONTENT_TYPE, ("sec-fetch-dest", "iframe"), ("sec-fetch-site", "cross-site")],
            form_that_records_a_read(&read),
        )
        .await;

        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(!read.load(std::sync::atomic::Ordering::SeqCst), "the body of a refused post is not read");
    }

    #[tokio::test]
    async fn the_acs_answers_429_to_a_source_over_its_limit_whatever_its_body_and_before_reading_it() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;
        let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let within = acs_post(&state, "198.51.100.7", "not-a-saml-response").await;

        let oversized = acs_post_with(
            &state,
            "198.51.100.7",
            &[FORM_CONTENT_TYPE],
            form_of(crate::auth::saml::MAX_SAML_BODY_BYTES + 1),
        )
        .await;
        let not_a_form = acs_post_with(&state, "198.51.100.7", &[("content-type", "text/plain")], "junk").await;
        let unread = acs_post_with(&state, "198.51.100.7", &[FORM_CONTENT_TYPE], form_that_records_a_read(&read)).await;

        assert_eq!(within.status(), StatusCode::UNAUTHORIZED);
        for over in [oversized, not_a_form, unread] {
            assert_eq!(over.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(
                over.headers()
                    .contains_key(header::RETRY_AFTER)
            );
        }
        assert!(!read.load(std::sync::atomic::Ordering::SeqCst), "the body of a post over the limit is not read");
    }

    #[tokio::test]
    async fn an_acs_form_over_the_body_limit_gets_a_413_page_and_counts_against_the_acs_limit() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 2)).await;
        let limit = crate::auth::saml::MAX_SAML_BODY_BYTES;

        let at_the_limit = acs_post_with(&state, "198.51.100.7", &[FORM_CONTENT_TYPE], form_of(limit)).await;
        let over_the_limit = acs_post_with(&state, "198.51.100.7", &[FORM_CONTENT_TYPE], form_of(limit + 1)).await;
        let next = acs_post(&state, "198.51.100.7", "not-a-saml-response").await;

        assert_eq!(
            at_the_limit.status(),
            StatusCode::UNAUTHORIZED,
            "a form at the limit is read and its response refused"
        );
        assert_eq!(over_the_limit.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            page_text(over_the_limit)
                .await
                .contains("The identity provider's answer is too large to read.")
        );
        assert_eq!(next.status(), StatusCode::TOO_MANY_REQUESTS, "the oversized form spent the second of two posts");
    }

    #[tokio::test]
    async fn an_acs_post_that_is_not_a_readable_form_counts_against_the_acs_limit() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;

        for (peer, content_type, body) in [
            ("198.51.100.7", ("content-type", "text/plain"), "junk"),
            ("198.51.100.8", FORM_CONTENT_TYPE, "RelayState=a-form-without-a-response"),
        ] {
            let unreadable = acs_post_with(&state, peer, &[content_type], body).await;
            let next = acs_post(&state, peer, "not-a-saml-response").await;

            assert_eq!(unreadable.status(), StatusCode::BAD_REQUEST, "{body}");
            assert!(
                page_text(unreadable)
                    .await
                    .contains("The identity provider's answer could not be read.")
            );
            assert_eq!(next.status(), StatusCode::TOO_MANY_REQUESTS, "{body}");
        }
    }

    #[tokio::test]
    async fn the_acs_is_not_limited_while_the_throttle_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(false, 1)).await;

        for _ in 0..3 {
            let response = acs_post(&state, "198.51.100.7", "not-a-saml-response").await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn saml_login_drops_a_target_outside_the_allow_list() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;

        for next in ["//evil.example", "/settings", "https://evil.example"] {
            let location = login_location(state.clone(), Some(next)).await;
            assert!(!location.contains("RelayState"), "{next}");
        }
        let location = login_location(state, None).await;
        assert!(!location.contains("RelayState"));
    }
    fn throttle_of(
        enabled: bool,
        requests: u32,
    ) -> LoginThrottleConfig {
        LoginThrottleConfig {
            enabled,
            per_ip: crate::config::types::RateLimitConfig {
                requests,
                window_secs: 60,
                burst: None,
            },
        }
    }

    #[tokio::test]
    async fn saml_login_lets_a_source_under_its_limit_through() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 2)).await;

        for _ in 0..2 {
            assert!(
                login_from(&state, Some("203.0.113.7"))
                    .await
                    .status()
                    .is_redirection()
            );
        }
    }

    #[tokio::test]
    async fn saml_login_answers_429_with_retry_after_for_a_source_over_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;
        login_from(&state, Some("203.0.113.7")).await;

        let response = login_from(&state, Some("203.0.113.7")).await;

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = response
            .headers()
            .get(header::RETRY_AFTER)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&retry_after), "{retry_after}");
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .unwrap(),
            "no-store"
        );
        assert!(
            response
                .headers()
                .get(LOCATION)
                .is_none()
        );
    }

    #[tokio::test]
    async fn saml_login_counts_each_source_separately() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;
        login_from(&state, Some("203.0.113.7")).await;
        login_from(&state, Some("203.0.113.7")).await;

        let response = login_from(&state, Some("198.51.100.4")).await;

        assert!(
            response
                .status()
                .is_redirection()
        );
    }

    #[tokio::test]
    async fn a_throttled_saml_login_records_no_authn_request() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;
        login_from(&state, Some("203.0.113.7")).await;
        for _ in 0..5 {
            assert_eq!(
                login_from(&state, Some("203.0.113.7"))
                    .await
                    .status(),
                StatusCode::TOO_MANY_REQUESTS
            );
        }

        assert_eq!(
            state
                .saml_service
                .pending_requests()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn a_saml_login_loaded_as_an_image_is_refused_and_spends_no_budget() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;

        for destination in ["image", "iframe", "empty"] {
            let refused = login_with_headers(&state, Some("203.0.113.7"), &[("sec-fetch-dest", destination)]).await;

            assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{destination}");
            assert!(
                refused
                    .headers()
                    .get(LOCATION)
                    .is_none()
            );
            assert_eq!(
                refused
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .unwrap(),
                "no-store"
            );
            assert!(
                page_text(refused)
                    .await
                    .contains("Open the sign-in page to sign in.")
            );
        }
        assert_eq!(
            state
                .saml_service
                .pending_requests()
                .len(),
            0,
            "a refused load records no AuthnRequest"
        );

        let page = login_with_headers(&state, Some("203.0.113.7"), &[("sec-fetch-dest", "document")]).await;
        let over = login_from(&state, Some("203.0.113.7")).await;

        assert!(page.status().is_redirection(), "the client's one request in the window is still unspent");
        assert_eq!(over.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn saml_login_skips_the_source_limit_when_the_throttle_is_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(false, 1)).await;

        for _ in 0..5 {
            assert!(
                login_from(&state, Some("203.0.113.7"))
                    .await
                    .status()
                    .is_redirection()
            );
        }
    }
    #[tokio::test]
    async fn a_spoofed_x_forwarded_for_cannot_lock_a_victim_out_of_saml_login() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;
        login_request(&state, Some("203.0.113.7"), Some("192.0.2.10")).await;

        let attacker = login_request(&state, Some("203.0.113.7"), Some("192.0.2.10")).await;
        let victim = login_from(&state, Some("192.0.2.10")).await;

        assert_eq!(attacker.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            victim
                .status()
                .is_redirection()
        );
    }

    #[tokio::test]
    async fn rotating_fake_x_forwarded_for_values_cannot_fill_the_saml_sign_in_cap() {
        let dir = tempfile::tempdir().unwrap();
        let enabled = LoginThrottleConfig {
            enabled: true,
            ..LoginThrottleConfig::default()
        };
        let limit = enabled.per_ip.requests;
        let state = saml_state_with_throttle(dir.path(), enabled).await;
        for index in 0..limit {
            login_request(&state, Some("203.0.113.7"), Some(&format!("192.0.2.{index}"))).await;
        }

        let response = login_request(&state, Some("203.0.113.7"), Some("192.0.2.250")).await;

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn saml_login_limits_the_client_behind_a_trusted_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state_with_throttle(dir.path(), throttle_of(true, 1)).await;
        login_request(&state, Some("10.0.0.5"), Some("203.0.113.7")).await;

        let same_client = login_request(&state, Some("10.0.0.5"), Some("192.0.2.10, 203.0.113.7")).await;
        let other_client = login_request(&state, Some("10.0.0.5"), Some("198.51.100.4")).await;

        assert_eq!(same_client.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            other_client
                .status()
                .is_redirection()
        );
    }
    #[tokio::test]
    async fn the_acs_returns_to_the_target_stored_for_a_known_key_once() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;
        let location = login_location(state.clone(), Some(CLI_TARGET)).await;
        let key = relay_state_key(&location);

        assert_eq!(acs_return_target(&state.saml_service, Some(key)), CLI_TARGET);
        assert_eq!(acs_return_target(&state.saml_service, Some(key)), "/");
    }

    #[tokio::test]
    async fn the_acs_returns_to_the_root_for_an_unknown_or_missing_key() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;

        assert_eq!(acs_return_target(&state.saml_service, Some("0123456789abcdef0123456789abcdef")), "/");
        assert_eq!(acs_return_target(&state.saml_service, Some(CLI_TARGET)), "/");
        assert_eq!(acs_return_target(&state.saml_service, None), "/");
    }

    #[tokio::test]
    async fn the_acs_rechecks_a_stored_target_against_the_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;
        let key = state
            .saml_service
            .return_targets()
            .insert("//evil.example/steal", chrono::Utc::now())
            .unwrap();

        assert_eq!(acs_return_target(&state.saml_service, Some(&key)), "/");
    }

    #[tokio::test]
    async fn a_rejected_saml_response_raises_login_failed_naming_no_user() {
        use base64::Engine;
        let dir = tempfile::tempdir().unwrap();
        let state = saml_state(dir.path()).await;
        let unsigned = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Assertion><saml:Subject><saml:NameID>mallory@example.test</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"#;

        let response =
            acs_post(&state, "198.51.100.7", &base64::engine::general_purpose::STANDARD.encode(unsigned)).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let raised = crate::integrations::delivery::dispatch::dispatched::values_of(
            "user.login_failed",
            "FAILURE_REASON",
            "saml_rejected",
        );
        assert!(!raised.is_empty());
        for values in raised {
            assert_eq!(values["LOGIN_METHOD"], "saml");
            assert!(!values.contains_key("USER_ID"), "{values:?}");
            assert!(
                !values
                    .values()
                    .any(|value| value.contains("mallory")),
                "{values:?}"
            );
        }
    }

    fn bearer_headers(token: &str) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}")).unwrap());
        headers
    }

    #[tokio::test]
    async fn auth_check_logs_the_user_id_and_a_token_prefix_only() {
        let sessions = Arc::new(SessionManager::new());
        let terms = Arc::new(crate::terms::TermsManager::disabled());
        let token = sessions
            .create_session("alice@example.com".into(), "user-1".into())
            .await;
        let unknown_token = "0f2c9d7e-1b3a-4c5d-8e9f-a0b1c2d3e4f5";
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let valid =
            saml_check_auth(bearer_headers(&token), Extension(sessions.clone()), Extension(terms.clone())).await;
        let invalid = saml_check_auth(bearer_headers(unknown_token), Extension(sessions), Extension(terms)).await;

        assert_eq!(valid.unwrap().0["user_id"], "user-1");
        assert_eq!(invalid.unwrap_err().status(), StatusCode::UNAUTHORIZED);
        let text = logs.text();
        assert!(text.contains("Auth check: Session valid for user_id user-1"), "{text}");
        assert!(text.contains(&format!("Auth check: Validating session token {}", loggable::secret(&token))), "{text}");
        assert!(text.contains("Auth check: Session validation failed for token 0f2c9d7e..."), "{text}");
        assert!(!text.contains("alice@example.com"), "{text}");
        assert!(!text.contains(&token), "{text}");
        assert!(!text.contains(unknown_token), "{text}");
    }

    fn stored_user() -> crate::auth::storage::UserData {
        let now = chrono::Utc::now();
        crate::auth::storage::UserData {
            user_id: "kept-1".to_string(),
            username: "kept-1".to_string(),
            passkeys: Vec::new(),
            role: crate::auth::UserRole::User,
            status: crate::auth::UserStatus::Disabled,
            is_primary: false,
            first_name: None,
            last_name: None,
            email: None,
            department: None,
            job_title: None,
            avatar_path: None,
            created_at: now,
            updated_at: now,
            last_logged_in: None,
            saml_id: Some("saml-1".to_string()),
            oidc: None,
            deleted_at: Some(now),
        }
    }

    async fn page_text(response: Response) -> String {
        String::from_utf8(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_user_who_is_not_approved_or_whose_usernames_are_taken_gets_a_403_page_and_no_session() {
        for refusal in [anyhow::Error::new(UserNotApproved(Box::new(stored_user()))), anyhow::Error::new(UsernameTaken)]
        {
            let response = provisioning_refusal(&refusal);

            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{refusal}");
            assert!(
                response
                    .headers()
                    .get(header::SET_COOKIE)
                    .is_none(),
                "{refusal}"
            );
            let page = page_text(response).await;
            assert!(page.contains("This account is not allowed to sign in."), "{page}");
            assert!(!page.contains("kept-1"), "the page does not name the account: {page}");
        }
    }

    #[tokio::test]
    async fn an_unexpected_provisioning_failure_is_a_server_error_page() {
        let response = provisioning_refusal(&anyhow::anyhow!("disk full"));

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            !page_text(response)
                .await
                .contains("disk full")
        );
    }
}
