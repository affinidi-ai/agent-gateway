use crate::auth::session::{SessionManager, TermsSessionGate};
use crate::auth::session_cookie;
use crate::auth::storage::PasskeyStorage;
use crate::auth::types::UserStatus;
use crate::observability::loggable;
use axum::{
    Extension, Json,
    extract::{Request, State},
    http::{Method, StatusCode, header::SET_COOKIE},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use tracing::{debug, info, warn};

/// Paths that are exempt from session authentication.
/// These include auth flows, health checks, protocol endpoints, and public resources.
const PUBLIC_EXACT_PATHS: &[&str] = &[
    "/v1/terms/applicable",
    "/api/v1/terms/applicable",
    "/v1/terms/provider-health",
    "/api/v1/terms/provider-health",
    "/v1/csp-reports",
    "/api/v1/csp-reports",
];
const CONSENT_PENDING_PATHS: &[&str] = &[
    "/v1/terms/applicable",
    "/api/v1/terms/applicable",
    "/v1/terms/status",
    "/api/v1/terms/status",
    "/v1/terms/acceptances",
    "/api/v1/terms/acceptances",
    "/auth/check",
    "/api/auth/check",
    "/auth/logout",
    "/api/auth/logout",
    "/saml/logout",
    "/api/saml/logout",
    "/oidc/logout",
    "/api/oidc/logout",
];

/// Paths where a personal access token only inspects itself, so its resource-scope
/// headers are not evaluated. Token authentication and revocation still apply.
const TOKEN_SELF_INSPECTION_PATHS: &[&str] = &["/v1/token-info", "/api/v1/token-info"];

const PUBLIC_PATH_PREFIXES: &[&str] = &[
    "/auth/",                    // Passkey auth flows
    "/saml/",                    // SAML auth flows
    "/oidc/",                    // OpenID Connect sign-in flows
    "/internal/test-support/",   // Internal UI-test auth bootstrap
    "/v1/auth/",                 // Auth mode endpoint
    "/v1/alive",                 // Liveness check
    "/v1/health",                // Readiness check
    "/v1/version",               // Version check
    "/v1/permissions/public",    // Public permissions for registration
    "/v1/metrics/prometheus",    // Prometheus scraping
    "/didcomm",                  // DIDComm protocol endpoints
    "/onboard/",                 // Agent onboarding (external access)
    "/agents-api/v1/verify-jwt", // JWT verification is read-only and safe to expose
    "/.well-known/",             // DID resolution / well-known
    "/connection-points/",       // DID web resolution for connection points
    "/dids/",                    // DID:webvh log serving
    "/ws",                       // WebSocket (has its own auth handling)
    "/api/ws",                   // WebSocket when nested under /api prefix
    "/avatars/",                 // Static avatar files
    "/surface/",                 // DID web resolution for channels (did.json)
    "/v1/identity/resolve-did",  // DID document resolution (public, like /.well-known/)
    "/v1/resolve",               // DID:webvh resolution (public — no auth required for DID lookup)
    "/api/v1/resolve",           // Same, when identity API is nested under /api prefix
    "/oauth2/",                  // STS token exchange + JWKS (client-authenticated, not session)
    "/api/oauth2/",              // Same, when identity API is nested under /api prefix
];

/// Returns true if the given path is considered public and should bypass session auth.
fn is_public_path(path: &str) -> bool {
    PUBLIC_EXACT_PATHS.contains(&path)
        || PUBLIC_PATH_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

/// Extract session token from the request's Authorization header or cookies.
/// Priority: Authorization Bearer header > `__Host-session_token` cookie.
fn extract_session_token(request: &Request) -> Option<String> {
    extract_session_token_from_headers(request.headers())
}

/// Public helper: extract session token from request headers only.
/// Priority: Authorization Bearer header > `__Host-session_token` cookie.
///
/// Tokens are deliberately never read from the URL query string: a token in the
/// URL leaks into access logs, `Referer` headers, browser history, and proxy
/// caches. Callers must supply the token via the `Authorization` header or the
/// HttpOnly `__Host-session_token` cookie.
pub fn extract_session_token_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    // 1. Try Authorization header first (preferred — avoids token leaking into logs/URLs)
    if let Some(auth_header) = headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(auth_str) = auth_header.to_str()
        && let Some(token) = auth_str.strip_prefix("Bearer ")
    {
        let token = token.trim();
        if !token.is_empty() {
            return Some(token.to_string());
        }
    }

    // 2. Fall back to cookie (SAML mode sets HttpOnly __Host-session_token cookie)
    session_cookie::session_cookie_value(headers).map(str::to_string)
}

/// Combined state required by the global session-auth middleware.
///
/// Holds the session manager (for token validation) and, when available,
/// the passkey/user storage so the middleware can additionally reject
/// requests whose underlying user account has been disabled or removed.
/// The storage is optional to keep test wiring and minimal deployments
/// simple — when `None`, the status check is skipped.
#[derive(Clone)]
pub struct AuthGuardState {
    pub session_manager: Arc<SessionManager>,
    pub user_storage: Option<Arc<PasskeyStorage>>,
    pub pat_authenticator: Option<Arc<dyn crate::auth_manager::pat::PatAuthenticator>>,
    pub terms_manager: Arc<crate::terms::TermsManager>,
    /// Trusted-edge tenant-header assertion. `None` (default) means a broad
    /// PAT tenant selector fails closed at auth time.
    pub trusted_tenant_header: Option<Arc<crate::tenancy::TrustedTenantHeader>>,
}

/// Marker inserted by `require_session_auth` after a successful validation
/// so downstream middlewares (`extract_user_id`) can short-circuit and avoid
/// re-running `validate_session` (which also writes to disk) plus the user
/// status lookup on every authenticated request. The wrapped id is the
/// authenticated user id, readable by handlers for attribution.
#[derive(Clone)]
pub struct AuthGuardOk(pub String);

impl AuthGuardState {
    pub fn new(
        session_manager: Arc<SessionManager>,
        user_storage: Option<Arc<PasskeyStorage>>,
        terms_manager: Arc<crate::terms::TermsManager>,
    ) -> Self {
        Self {
            session_manager,
            user_storage,
            pat_authenticator: None,
            terms_manager,
            trusted_tenant_header: None,
        }
    }

    pub fn with_pat_authenticator(
        mut self,
        authenticator: Option<Arc<dyn crate::auth_manager::pat::PatAuthenticator>>,
    ) -> Self {
        self.pat_authenticator = authenticator;
        self
    }

    /// Configure the trusted-edge tenant-header assertion. When set, a broad
    /// PAT tenant selector for that header is honored; otherwise it fails
    /// closed at auth time.
    pub fn with_trusted_tenant_header(
        mut self,
        trusted_tenant_header: Option<Arc<crate::tenancy::TrustedTenantHeader>>,
    ) -> Self {
        self.trusted_tenant_header = trusted_tenant_header;
        self
    }
}

fn terms_required_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(crate::terms::TermsErrorBody {
            code: "TERMS_ACCEPTANCE_REQUIRED".to_string(),
            required_terms: None,
        }),
    )
        .into_response()
}

/// Global middleware that requires a valid session for all non-public API routes.
/// Public paths (auth flows, health, DIDComm, onboarding, etc.) are exempt.
/// Must be applied via `axum::middleware::from_fn_with_state(AuthGuardState, require_session_auth)`.
/// A refusal is a response like any other, so it is returned, not raised.
pub async fn require_session_auth(
    State(state): State<AuthGuardState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request
        .uri()
        .path()
        .to_string();

    let supplied_session_token = extract_session_token(&request);

    if is_public_path(&path) {
        debug!("require_session_auth: public path {}, skipping auth", path);
        return next.run(request).await;
    }

    let session_token = match supplied_session_token {
        Some(token) => token,
        None => {
            warn!("require_session_auth: no session_token for protected path {}", path);
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    if let Some(session) = state
        .session_manager
        .validate_session_record(&session_token)
        .await
    {
        let user_id = session.user_id.clone();
        if let Some(storage) = state.user_storage.as_ref()
            && !user_is_approved(storage, &user_id).await
        {
            warn!("require_session_auth: session valid but user_id={} is not Approved — rejecting {}", user_id, path);
            return StatusCode::UNAUTHORIZED.into_response();
        }

        // Everything from here runs as the user, with a request id of its
        // own, so a refusal below is recorded with the id its route's
        // refusals carry.
        let actor = crate::audit::events::Actor::user(user_id.clone());
        return crate::audit::context::in_management_request(actor.clone(), async move {
            if session.terms_gate == TermsSessionGate::ConsentPending && !CONSENT_PENDING_PATHS.contains(&path.as_str())
            {
                let status = match state
                    .terms_manager
                    .status(&user_id, crate::terms::AcceptanceContext::Login)
                    .await
                {
                    Ok(status) => status,
                    Err(error) => return error.into_response(),
                };
                if status.consent_required {
                    return record_refusal(&request, &actor, terms_required_response());
                }
            }

            let mut request = request;
            request
                .extensions_mut()
                .insert(AuthGuardOk(user_id));
            if let Some(storage) = state.user_storage.clone() {
                request
                    .extensions_mut()
                    .insert(storage);
            }
            let mut response = next.run(request).await;
            let max_age = state
                .session_manager
                .cookie_max_age_seconds(&session, chrono::Utc::now());
            if let Ok(value) = session_cookie::build_session_cookie(&session_token, max_age).parse() {
                response
                    .headers_mut()
                    .append(SET_COOKIE, value);
            }
            response
        })
        .await;
    }

    if let Some(authenticator) = state
        .pat_authenticator
        .as_ref()
        && let Some(principal) = authenticator
            .authenticate(&session_token)
            .await
    {
        if let Some(storage) = state.user_storage.as_ref()
            && !user_is_approved(storage, &principal.user_id).await
        {
            warn!(
                "require_session_auth: access token valid but bound user_id={} is not Approved — rejecting {}",
                principal.user_id, path
            );
            return StatusCode::UNAUTHORIZED.into_response();
        }

        let actor = crate::audit::events::Actor::pat(principal.token_id.clone(), principal.user_id.clone());
        return crate::audit::context::in_management_request(
            actor.clone(),
            access_token_request(&state, principal, actor, request, path, next),
        )
        .await;
    }

    warn!("require_session_auth: invalid/expired session for {}", path);
    StatusCode::UNAUTHORIZED.into_response()
}

/// The route `request` matched, by its path as registered (such as
/// `/v1/surfaces/{surface_id}`), and what an access token with explicit `scopes`
/// gets there, or `None` when the request matched no route.
fn scoped_route_access(
    request: &Request,
    scopes: &[String],
) -> Option<(String, crate::auth_manager::route_scopes::ScopedAccess)> {
    let matched = request
        .extensions()
        .get::<axum::extract::MatchedPath>()?;
    let original_path = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| request.uri().path(), |uri| uri.path());
    let route =
        crate::auth_manager::route_scopes::registered_route(matched.as_str(), original_path, request.uri().path());
    let access = crate::auth_manager::route_scopes::scoped_access(scopes, request.method(), route);
    Some((route.to_string(), access))
}

/// The rest of [`require_session_auth`] for a request authenticated by an
/// access token, run as `actor` with a request id of its own. A write this
/// token may not make is refused here, before any route layer runs, so a
/// refused policy change is recorded here too, with the request id its
/// route's refusals carry.
async fn access_token_request(
    state: &AuthGuardState,
    principal: crate::auth_manager::pat::PatPrincipal,
    actor: crate::audit::events::Actor,
    request: Request,
    path: String,
    next: Next,
) -> Response {
    let status = match state
        .terms_manager
        .status(&principal.user_id, crate::terms::AcceptanceContext::Login)
        .await
    {
        Ok(status) => status,
        Err(error) => return error.into_response(),
    };
    if status.consent_required {
        let response = (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "TERMS_ACCEPTANCE_REQUIRED",
                "message": "Sign in to Agent Gateway as this access token's owner, accept the required Terms and Conditions, then retry."
            })),
        )
            .into_response();
        return record_refusal(&request, &actor, response);
    }

    let refused = |status: StatusCode| record_refusal(&request, &actor, status.into_response());
    if let Some(scopes) = principal.scopes.as_deref() {
        use crate::auth_manager::route_scopes::ScopedAccess;
        match scoped_route_access(&request, scopes) {
            Some((_, ScopedAccess::Allowed)) => {}
            Some((route, ScopedAccess::MethodNotAllowed)) => {
                let allow = crate::auth_manager::route_scopes::allowed_methods(&route);
                return (StatusCode::METHOD_NOT_ALLOWED, [(axum::http::header::ALLOW, allow)]).into_response();
            }
            Some((route, ScopedAccess::Refused)) => {
                warn!(
                    token_id = %principal.token_id,
                    method = %request.method(),
                    route = %route,
                    "Access token scopes do not cover the route"
                );
                return refused(StatusCode::FORBIDDEN);
            }
            None => return StatusCode::NOT_FOUND.into_response(),
        }
    }
    let resource_scoped = principal
        .resource_scope
        .is_some();
    let scope_evaluation = match principal
        .resource_scope
        .as_ref()
    {
        Some(scope) if !TOKEN_SELF_INSPECTION_PATHS.contains(&path.as_str()) => match scope.evaluate(request.headers())
        {
            Ok(scope) => scope,
            Err(rejection) => {
                warn!(
                    token_id = %principal.token_id,
                    path = %path,
                    reason = %rejection.message(),
                    "Access-token resource scope rejected request"
                );
                return refused(StatusCode::FORBIDDEN);
            }
        },
        _ => crate::auth_manager::resource_scope::ScopeEvaluation { pattern: None, tenant_id: None },
    };

    // Fail closed for an already-issued broad (multi-valued) tenant selector
    // unless a trusted, edge-authenticated proxy owns the header. A broad
    // selector lets the bearer pick the tenant per request; header presence
    // alone is not trust. An exact selector is always permitted — its
    // anchored regex admits only one value.
    if let Some(selector) = principal
        .resource_scope
        .as_ref()
        .and_then(|scope| scope.tenant_selector())
        && !crate::tenancy::header_derived_tenant_permitted(
            selector,
            state
                .trusted_tenant_header
                .as_deref(),
        )
    {
        warn!(
            token_id = %principal.token_id,
            path = %path,
            header = %selector.header_name,
            "PAT tenant selector is broad and no trusted edge is configured — failing closed"
        );
        return refused(StatusCode::FORBIDDEN);
    }

    if let Some(tenant_id) = scope_evaluation
        .tenant_id
        .as_deref()
        && crate::tenancy::validate_tenant_id(tenant_id).is_err()
    {
        return refused(StatusCode::FORBIDDEN);
    }

    let tenant_context = scope_evaluation
        .tenant_id
        .as_ref()
        .map(|tenant_id| crate::tenancy::PatTenantContext {
            token_id: principal.token_id.clone(),
            tenant_id: tenant_id.clone(),
        });

    if let Some(regex) = scope_evaluation
        .pattern
        .as_ref()
    {
        use crate::auth_manager::pat::{PathScope, classify_resource_path};

        let is_read = matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS);
        match classify_resource_path(&path) {
            PathScope::EnforceId { kind, id }
                if !crate::tenancy::scope_allows_resource(
                    Some(&crate::auth_manager::pat::PatResourceScope(regex.clone())),
                    tenant_context.as_ref(),
                    kind,
                    &id,
                ) =>
            {
                return if is_read {
                    StatusCode::NOT_FOUND.into_response()
                } else {
                    refused(StatusCode::FORBIDDEN)
                };
            }
            PathScope::Unscoped if !is_read => return refused(StatusCode::FORBIDDEN),
            PathScope::HandlerEnforcedForTenants if !is_read && tenant_context.is_none() => {
                return refused(StatusCode::FORBIDDEN);
            }
            PathScope::DenyScoped => {
                return if is_read {
                    StatusCode::NOT_FOUND.into_response()
                } else {
                    refused(StatusCode::FORBIDDEN)
                };
            }
            _ => {}
        }
    }

    let mut request = request;
    request
        .extensions_mut()
        .insert(AuthGuardOk(principal.user_id));
    request
        .extensions_mut()
        .insert(crate::auth_manager::pat::PatContext(principal.scopes));
    request
        .extensions_mut()
        .insert(crate::auth_manager::pat::PatDelegationContext {
            token_id: principal.token_id,
            delegation_depth: principal.delegation_depth,
            resource_scoped,
        });
    if let Some(tenant_context) = tenant_context {
        request
            .extensions_mut()
            .insert(tenant_context);
    }
    if let Some(regex) = scope_evaluation.pattern {
        request
            .extensions_mut()
            .insert(crate::auth_manager::pat::PatResourceScope(regex));
    }
    if let Some(storage) = state.user_storage.clone() {
        request
            .extensions_mut()
            .insert(storage);
    }
    next.run(request).await
}

/// Records `response` as the refusal of `request` when it refuses a policy
/// change or a trust agent change, and returns it unchanged.
fn record_refusal(
    request: &Request,
    actor: &crate::audit::events::Actor,
    response: Response,
) -> Response {
    crate::audit::policy_refusals::record_refused(request, response.status(), actor.clone());
    crate::audit::trust_agent_changes::record_refused(request, response.status(), actor.clone());
    response
}

/// Middleware that extracts user_id from session token and adds it as an Extension.
///
/// Fast path: if `require_session_auth` has already validated the request and
/// stored an `AuthGuardOk` marker in the extensions, reuse that user_id and skip
/// the (otherwise duplicated) session_manager + user_storage round-trip.
pub async fn extract_user_id(
    Extension(session_manager): Extension<Arc<SessionManager>>,
    Extension(user_storage): Extension<Arc<PasskeyStorage>>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let user_id = if let Some(AuthGuardOk(id)) = request
        .extensions()
        .get::<AuthGuardOk>()
    {
        id.clone()
    } else {
        // Extract session token using the shared helper (header > query param > cookie)
        let session_token = extract_session_token(&request).ok_or(StatusCode::UNAUTHORIZED)?;

        debug!("extract_user_id Validating session token: {}", loggable::secret(&session_token));
        let (_username, user_id) = session_manager
            .validate_session(&session_token)
            .await
            .ok_or(StatusCode::UNAUTHORIZED)?;

        // Defense-in-depth: reject if user is no longer Approved.
        if !user_is_approved(&user_storage, &user_id).await {
            warn!("extract_user_id: session valid but user_id={} is not Approved", user_id);
            return Err(StatusCode::UNAUTHORIZED);
        }
        user_id
    };

    info!("extract_user_id OK");
    request
        .extensions_mut()
        .insert(user_id);

    Ok(next.run(request).await)
}

/// Returns true when the user record exists and has `UserStatus::Approved`.
/// Any other state (New, Disabled, missing, or storage error) is treated
/// as not approved — the safer choice for an auth gate.
pub(crate) async fn user_is_approved(
    storage: &PasskeyStorage,
    user_id: &str,
) -> bool {
    match storage
        .load_user_by_id(user_id)
        .await
    {
        Ok(Some(u)) => u.status == UserStatus::Approved,
        Ok(None) => {
            warn!("user_is_approved: user_id={} not found in storage", user_id);
            false
        }
        Err(e) => {
            warn!("user_is_approved: failed to load user_id={}: {}", user_id, e);
            false
        }
    }
}

/// Build a route-level layer that enforces RBAC against a specific `Feature`.
///
/// Designed to be applied via `.route_layer(require_feature(...))` so a single
/// route can be gated without changing the handler signature. The layer reads
/// the `AuthGuardOk` marker set by the global `require_session_auth`, loads
/// the user's role from `PasskeyStorage`, and consults `RbacConfig`.
///
/// Fail-closed contract:
///   - missing `AuthGuardOk` (e.g. global session guard not applied)  → 401
///   - storage load error                                              → 500
///   - user not found / role not permitted                             → 403
///
/// This is the bulk-gating tool for the HIGH-severity mutating endpoints
/// (findings H1–H18 except H17).
/// Shared state captured by `require_feature` so it can be threaded through
/// `from_fn_with_state` (which requires `Clone + Send + Sync + 'static`).
#[derive(Clone)]
pub struct FeatureGuard {
    pub storage: Arc<PasskeyStorage>,
    pub rbac_config: Arc<crate::rbac::RbacConfig>,
    pub feature: crate::rbac::Feature,
}

/// Route-level RBAC middleware that enforces `Feature` permission before the
/// handler runs.
///
/// Mount-time: pass into `MethodRouter::layer(...)`. Returns 401 when the
/// request lacks the `AuthGuardOk` marker (global session guard not applied),
/// 403 when the caller lacks the feature, 500 on storage error.
///
/// This is the bulk-gating tool for the HIGH-severity mutating endpoints
/// (findings H1–H18 except H17).
pub fn require_feature(
    storage: Arc<PasskeyStorage>,
    rbac_config: Arc<crate::rbac::RbacConfig>,
    feature: crate::rbac::Feature,
) -> FeatureGuardLayer {
    axum::middleware::from_fn_with_state(FeatureGuard { storage, rbac_config, feature }, feature_guard_middleware)
}

/// Concrete return type of `require_feature`. Aliased to silence
/// `clippy::type_complexity` and to give callers a stable name.
pub type FeatureGuardLayer = axum::middleware::FromFnLayer<
    fn(
        State<FeatureGuard>,
        Request,
        Next,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response, StatusCode>> + Send>>,
    FeatureGuard,
    (State<FeatureGuard>, Request),
>;

fn feature_guard_middleware(
    State(guard): State<FeatureGuard>,
    request: Request,
    next: Next,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response, StatusCode>> + Send>> {
    Box::pin(async move {
        let user_id = match request
            .extensions()
            .get::<AuthGuardOk>()
        {
            Some(AuthGuardOk(id)) => id.clone(),
            None => {
                warn!(feature = ?guard.feature, "require_feature: no AuthGuardOk on request — global session guard not applied");
                return Err(StatusCode::UNAUTHORIZED);
            }
        };
        match guard
            .storage
            .load_user_by_id(&user_id)
            .await
        {
            Ok(Some(user)) => {
                if !guard
                    .rbac_config
                    .has_permission(&user.role, &guard.feature)
                {
                    warn!(
                        user_id = %user_id,
                        role = ?user.role,
                        feature = ?guard.feature,
                        "require_feature: RBAC rejected — insufficient permissions"
                    );
                    return Err(StatusCode::FORBIDDEN);
                }
            }
            Ok(None) => {
                warn!(user_id = %user_id, feature = ?guard.feature, "require_feature: user not found");
                return Err(StatusCode::FORBIDDEN);
            }
            Err(e) => {
                warn!(user_id = %user_id, feature = ?guard.feature, error = %e, "require_feature: failed to load user");
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }

        if !pat_scope_allows(
            request
                .extensions()
                .get::<crate::auth_manager::pat::PatContext>(),
            &guard.feature,
        ) {
            warn!(feature = ?guard.feature, "require_feature: access-token scope excludes permission");
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(next.run(request).await)
    })
}

/// An access token restricted to explicit scopes allows only those scopes;
/// a session or an unrestricted token defers to the caller's role.
pub(crate) fn pat_scope_allows(
    pat: Option<&crate::auth_manager::pat::PatContext>,
    feature: &crate::rbac::Feature,
) -> bool {
    match pat {
        Some(crate::auth_manager::pat::PatContext(Some(scopes))) => {
            crate::auth_manager::pat::scope_grants(scopes, feature)
        }
        _ => true,
    }
}

/// Packaged storage + RBAC config so router factories can accept a single
/// `Option<RbacGuard>` and conditionally gate mutating routes. Built once
/// at orchestrator wiring time, cloned per route via `.gate(...)`.
#[derive(Clone)]
pub struct RbacGuard {
    pub storage: Arc<PasskeyStorage>,
    pub rbac_config: Arc<crate::rbac::RbacConfig>,
}

impl RbacGuard {
    pub fn new(
        storage: Arc<PasskeyStorage>,
        rbac_config: Arc<crate::rbac::RbacConfig>,
    ) -> Self {
        Self { storage, rbac_config }
    }

    /// Wrap a `MethodRouter` with a `require_feature` layer. The handler
    /// signature is unchanged; per-route gating keeps reads ungated.
    pub fn gate<S>(
        &self,
        mr: axum::routing::MethodRouter<S>,
        feature: crate::rbac::Feature,
    ) -> axum::routing::MethodRouter<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        mr.layer(require_feature(self.storage.clone(), self.rbac_config.clone(), feature))
    }

    /// Whether `user_id` holds `feature` under its role and, for a request
    /// made with an access token, under the token's scopes. An unknown user,
    /// a user who is not Approved, or a failed lookup counts as no.
    pub async fn allows(
        &self,
        user_id: &str,
        pat: Option<&crate::auth_manager::pat::PatContext>,
        feature: &crate::rbac::Feature,
    ) -> bool {
        match self
            .storage
            .load_user_by_id(user_id)
            .await
        {
            Ok(Some(user)) => {
                user.status == UserStatus::Approved
                    && self
                        .rbac_config
                        .has_permission(&user.role, feature)
                    && pat_scope_allows(pat, feature)
            }
            Ok(None) => false,
            Err(e) => {
                warn!(user_id = %user_id, feature = ?feature, error = %e, "RbacGuard::allows: failed to load user");
                false
            }
        }
    }
}

/// Whether the caller holds `feature`. A missing guard or caller counts as no.
pub(crate) async fn caller_allows(
    guard: Option<&RbacGuard>,
    user_id: Option<&str>,
    pat: Option<&crate::auth_manager::pat::PatContext>,
    feature: &crate::rbac::Feature,
) -> bool {
    let (Some(guard), Some(user_id)) = (guard, user_id) else {
        return false;
    };
    guard
        .allows(user_id, pat, feature)
        .await
}

/// Refuses every request to a protected route that was mounted without an RBAC
/// guard. Without a guard there is no principal to authorise, so serving the
/// route would be an unauthenticated grant.
pub(crate) async fn deny_unguarded_request(
    request: Request,
    _next: Next,
) -> Response {
    warn!(
        path = %request.uri().path(),
        "Denying request to a protected route that was mounted without an RBAC guard"
    );
    (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response()
}

/// Refuses a request from an access token scoped to a tenant, a resource pattern or required
/// headers. For routes that act on records of every tenant, which such a token does not own.
pub(crate) async fn require_appliance_wide(
    request: Request,
    next: Next,
) -> Response {
    if crate::delegation_vault::read_scope::VaultReader::from_extensions(request.extensions()).is_appliance_wide() {
        next.run(request).await
    } else {
        (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response()
    }
}

/// Gates a `MethodRouter` on `feature` when an `RbacGuard` is supplied, and
/// denies every request when it is `None`.
pub fn maybe_gate<S>(
    guard: Option<&RbacGuard>,
    mr: axum::routing::MethodRouter<S>,
    feature: crate::rbac::Feature,
) -> axum::routing::MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    match guard {
        Some(g) => g.gate(mr, feature),
        None => {
            // No guard means no way to authorise, so the protected route must not serve.
            mr.layer(axum::middleware::from_fn(deny_unguarded_request))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, routing::get};
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tower::ServiceExt;

    async fn status_through_appliance_wide_gate(extension: impl FnOnce(&mut axum::http::Extensions)) -> StatusCode {
        let app = Router::new()
            .route("/v1/identities", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(require_appliance_wide));
        let mut request = axum::http::Request::builder()
            .uri("/v1/identities")
            .body(Body::empty())
            .unwrap();
        extension(request.extensions_mut());
        app.oneshot(request)
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn the_appliance_wide_gate_admits_a_session_or_an_unscoped_token() {
        assert_eq!(status_through_appliance_wide_gate(|_| {}).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_appliance_wide_gate_refuses_a_tenant_token() {
        let status = status_through_appliance_wide_gate(|extensions| {
            extensions.insert(crate::tenancy::PatTenantContext {
                token_id: "token".to_string(),
                tenant_id: "tenant-a".to_string(),
            });
        })
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_appliance_wide_gate_refuses_a_token_scoped_by_a_resource_pattern_or_required_headers() {
        let by_pattern = status_through_appliance_wide_gate(|extensions| {
            extensions.insert(crate::auth_manager::pat::PatResourceScope(Arc::new(regex::Regex::new("^a$").unwrap())));
        })
        .await;
        assert_eq!(by_pattern, StatusCode::FORBIDDEN);
        let by_headers = status_through_appliance_wide_gate(|extensions| {
            extensions.insert(crate::auth_manager::pat::PatDelegationContext {
                token_id: "token".to_string(),
                delegation_depth: 0,
                resource_scoped: true,
            });
        })
        .await;
        assert_eq!(by_headers, StatusCode::FORBIDDEN);
    }

    /// Dummy handler that returns 200 OK — used to verify middleware behaviour.
    async fn ok_handler() -> &'static str {
        "ok"
    }

    /// Build a minimal router with `require_session_auth` applied globally.
    fn test_app(session_manager: Arc<crate::auth::session::SessionManager>) -> Router {
        Router::new()
            // Protected routes (representative sample)
            .route("/v1/settings", get(ok_handler))
            .route("/v1/surfaces", get(ok_handler))
            .route("/v1/config/reload", get(ok_handler))
            .route("/v1/config/surface-routing", get(ok_handler))
            .route("/v1/config/x402", get(ok_handler))
            .route("/v1/dashboard/stats", get(ok_handler))
            .route("/v1/dashboard/delta", get(ok_handler))
            .route("/v1/dashboard/surface/ch1/ucp-operations", get(ok_handler))
            .route("/v1/dashboard/surface/ch1/metrics", get(ok_handler))
            .route("/v1/gateways", get(ok_handler))
            .route("/v1/gateways/123", get(ok_handler))
            .route("/v1/gateways/refresh-surfaces", get(ok_handler))
            .route("/v1/mcp-proxies", get(ok_handler))
            .route("/v1/mcp-proxies/123", get(ok_handler))
            .route("/v1/integrations", get(ok_handler))
            .route("/v1/integrations/config", get(ok_handler))
            .route("/v1/connection-points/123/messages", get(ok_handler))
            .route("/v1/mediators", get(ok_handler))
            .route("/v1/departments", get(ok_handler))
            .route("/v1/issuers", get(ok_handler))
            .route("/v1/trust-registries", get(ok_handler))
            .route("/v1/notifications", get(ok_handler))
            .route("/v1/users", get(ok_handler))
            .route("/v1/users/u1", get(ok_handler))
            .route("/v1/profile", get(ok_handler))
            .route("/v1/permissions", get(ok_handler))
            .route("/v1/token-info", get(ok_handler))
            .route("/v1/identities", get(ok_handler))
            .route("/v1/identities/id1/policy", get(ok_handler))
            .route("/v1/secrets", get(ok_handler))
            .route("/v1/apikeys", get(ok_handler))
            .route("/v1/certificates", get(ok_handler))
            .route("/v1/identity/resolve-did", get(ok_handler))
            .route("/v1/metrics/config", get(ok_handler))
            .route("/v1/agents", get(ok_handler))
            .route("/v1/agents/a1", get(ok_handler))
            .route("/v1/agents/a1/agent-card", get(ok_handler))
            .route("/v1/onboard/create-temp-surface", get(ok_handler))
            .route("/v1/gateway/config", get(ok_handler))
            .route("/agents-api/v1/sign-jwt", get(ok_handler))
            .route("/agents-api/v1/onboard", get(ok_handler))
            // Public routes
            .route("/auth/register/start", get(ok_handler))
            .route("/auth/login/start", get(ok_handler))
            .route("/auth/check", get(ok_handler))
            .route("/auth/logout", get(ok_handler))
            .route("/auth/cli/authorize", get(ok_handler))
            .route("/auth/cli/consent", get(ok_handler))
            .route("/auth/cli/exchange", get(ok_handler))
            .route("/saml/login", get(ok_handler))
            .route("/saml/acs", get(ok_handler))
            .route("/saml/metadata", get(ok_handler))
            .route("/oidc/login", get(ok_handler))
            .route("/oidc/callback", get(ok_handler))
            .route("/oidc/initiate", get(ok_handler))
            .route("/oidc/backchannel-logout", get(ok_handler))
            .route("/oidc/logout", get(ok_handler))
            .route("/v1/auth/mode", get(ok_handler))
            .route("/v1/terms/provider-health", get(ok_handler))
            .route("/v1/health", get(ok_handler))
            .route("/v1/version", get(ok_handler))
            .route("/v1/permissions/public", get(ok_handler))
            .route("/v1/metrics/prometheus", get(ok_handler))
            .route("/didcomm", get(ok_handler))
            .route("/didcomm/ws", get(ok_handler))
            .route("/internal/test-support/auth/login", get(ok_handler))
            .route("/onboard/uuid1/rpc", get(ok_handler))
            .route("/agents-api/v1/verify-jwt", get(ok_handler))
            .route("/.well-known/did.json", get(ok_handler))
            .route("/connection-points/cp1/did.json", get(ok_handler))
            .route("/dids/something", get(ok_handler))
            .route("/avatars/user.png", get(ok_handler))
            .route("/surface/ch1/did.json", get(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(session_manager, None, std::sync::Arc::new(crate::terms::TermsManager::disabled())),
                require_session_auth,
            ))
    }

    /// Helper: send a GET request to the given path (no session token).
    async fn get_status(
        app: &Router,
        path: &str,
    ) -> u16 {
        let req = axum::http::Request::builder()
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req)
            .await
            .unwrap();
        resp.status().as_u16()
    }

    /// Helper: send a GET request with a session_token query parameter.
    async fn get_status_with_token(
        app: &Router,
        path: &str,
        token: &str,
    ) -> u16 {
        let sep = if path.contains('?') {
            "&"
        } else {
            "?"
        };
        let uri = format!("{}{sep}session_token={token}", path);
        let req = axum::http::Request::builder()
            .uri(&uri)
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req)
            .await
            .unwrap();
        resp.status().as_u16()
    }

    /// Helper: send a GET request with an Authorization Bearer header.
    async fn get_status_with_bearer(
        app: &Router,
        path: &str,
        token: &str,
    ) -> u16 {
        let req = axum::http::Request::builder()
            .uri(path)
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req)
            .await
            .unwrap();
        resp.status().as_u16()
    }

    async fn feature_guard_app(scopes: Vec<String>) -> Router {
        let temp = tempdir().unwrap();
        let storage = Arc::new(
            crate::auth::storage::PasskeyStorage::new(
                temp.path()
                    .join("users")
                    .to_string_lossy()
                    .into_owned(),
                temp.path()
                    .join("avatars")
                    .to_string_lossy()
                    .into_owned(),
            )
            .await
            .unwrap(),
        );
        let now = chrono::Utc::now();
        storage
            .save_user(&crate::auth::storage::UserData {
                user_id: "admin".into(),
                username: "admin".into(),
                passkeys: Vec::new(),
                role: crate::auth::types::UserRole::Administrator,
                status: crate::auth::types::UserStatus::Approved,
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
                saml_id: None,
                oidc: None,
                deleted_at: None,
            })
            .await
            .unwrap();

        Router::new()
            .route(
                "/v1/mediators",
                get(ok_handler).layer(require_feature(
                    storage,
                    Arc::new(crate::rbac::RbacConfig::default()),
                    crate::rbac::Feature::MediatorsView,
                )),
            )
            .layer(Extension(crate::auth_manager::pat::PatContext(Some(scopes))))
            .layer(Extension(AuthGuardOk("admin".into())))
    }

    #[tokio::test]
    async fn a_management_route_without_an_rbac_guard_refuses_every_request() {
        let app = Router::new()
            .route("/v1/mediators", maybe_gate(None, get(ok_handler), crate::rbac::Feature::MediatorsView));

        assert_eq!(get_status(&app, "/v1/mediators").await, StatusCode::FORBIDDEN.as_u16());
    }

    #[tokio::test]
    async fn management_route_guard_intersects_pat_scope_with_user_role() {
        let denied = feature_guard_app(vec!["surfaces.view".into()]).await;
        let allowed = feature_guard_app(vec!["mediators.view".into()]).await;

        assert_eq!(get_status(&denied, "/v1/mediators").await, StatusCode::FORBIDDEN.as_u16());
        assert_eq!(get_status(&allowed, "/v1/mediators").await, StatusCode::OK.as_u16());
    }

    // ── Protected endpoints must return 401 without a session token ──

    #[tokio::test]
    async fn protected_endpoints_return_401_without_token() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let app = test_app(sess_mgr);

        let protected_paths = [
            "/v1/settings",
            "/v1/surfaces",
            "/v1/config/reload",
            "/v1/config/surface-routing",
            "/v1/config/x402",
            "/v1/dashboard/stats",
            "/v1/dashboard/delta",
            "/v1/dashboard/surface/ch1/ucp-operations",
            "/v1/dashboard/surface/ch1/metrics",
            "/v1/gateways",
            "/v1/gateways/123",
            "/v1/gateways/refresh-surfaces",
            "/v1/mcp-proxies",
            "/v1/mcp-proxies/123",
            "/v1/integrations",
            "/v1/integrations/config",
            "/v1/connection-points/123/messages",
            "/v1/mediators",
            "/v1/departments",
            "/v1/issuers",
            "/v1/trust-registries",
            "/v1/notifications",
            "/v1/users",
            "/v1/users/u1",
            "/v1/profile",
            "/v1/permissions",
            "/v1/token-info",
            "/v1/identities",
            "/v1/identities/id1/policy",
            "/v1/secrets",
            "/v1/apikeys",
            "/v1/certificates",
            "/v1/metrics/config",
            "/v1/agents",
            "/v1/agents/a1",
            "/v1/agents/a1/agent-card",
            "/v1/onboard/create-temp-surface",
            "/v1/gateway/config",
            "/agents-api/v1/sign-jwt",
            "/agents-api/v1/onboard",
        ];

        for path in &protected_paths {
            let status = get_status(&app, path).await;
            assert_eq!(status, 401, "Expected 401 for protected path {path} without token, got {status}");
        }
    }

    // ── Protected endpoints must return 401 with an invalid token ──

    #[tokio::test]
    async fn protected_endpoints_return_401_with_invalid_token() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let app = test_app(sess_mgr);

        let sample_paths = [
            "/v1/settings",
            "/v1/dashboard/delta",
            "/v1/dashboard/surface/ch1/ucp-operations",
            "/v1/integrations/config",
            "/v1/secrets",
        ];

        for path in &sample_paths {
            let status = get_status_with_token(&app, path, "bogus-token-xyz").await;
            assert_eq!(status, 401, "Expected 401 for {path} with invalid token, got {status}");
        }
    }

    // ── A token supplied only via the URL query string must be rejected ──
    // Tokens in the URL leak into access logs, Referer headers, browser
    // history, and proxy caches, so the query-string path is not honoured even
    // when the token is otherwise valid. Tokens must arrive via the
    // Authorization header or the HttpOnly __Host-session_token cookie.

    #[tokio::test]
    async fn protected_endpoints_reject_valid_token_in_query_param() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("test-user".into(), "user-001".into())
            .await;
        let app = test_app(sess_mgr);

        let sample_paths = [
            "/v1/settings",
            "/v1/dashboard/delta",
            "/v1/dashboard/surface/ch1/ucp-operations",
            "/v1/integrations/config",
            "/v1/secrets",
            "/v1/gateways",
            "/v1/surfaces",
        ];

        for path in &sample_paths {
            let status = get_status_with_token(&app, path, &token).await;
            assert_eq!(
                status, 401,
                "Expected 401 for {path} with valid token supplied only via query param, got {status}"
            );
        }
    }

    // ── Public endpoints must return 200 without any token ──

    #[tokio::test]
    async fn public_endpoints_return_200_without_token() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let app = test_app(sess_mgr);

        let public_paths = [
            "/auth/register/start",
            "/auth/login/start",
            "/auth/check",
            "/auth/logout",
            "/auth/cli/authorize",
            "/auth/cli/consent",
            "/auth/cli/exchange",
            "/saml/login",
            "/saml/acs",
            "/saml/metadata",
            "/oidc/login",
            "/oidc/callback",
            "/oidc/initiate",
            "/oidc/backchannel-logout",
            "/oidc/logout",
            "/v1/auth/mode",
            "/v1/terms/provider-health",
            "/v1/health",
            "/v1/version",
            "/v1/permissions/public",
            "/v1/metrics/prometheus",
            "/didcomm",
            "/didcomm/ws",
            "/internal/test-support/auth/login",
            "/onboard/uuid1/rpc",
            "/agents-api/v1/verify-jwt",
            "/.well-known/did.json",
            "/connection-points/cp1/did.json",
            "/dids/something",
            "/avatars/user.png",
            "/surface/ch1/did.json",
        ];

        for path in &public_paths {
            let status = get_status(&app, path).await;
            assert_eq!(status, 200, "Expected 200 for public path {path} without token, got {status}");
        }
    }

    // ── Session token via cookie should also work ──

    #[tokio::test]
    async fn protected_endpoint_accepts_session_cookie() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("test-user".into(), "user-001".into())
            .await;
        let app = test_app(sess_mgr);

        let req = axum::http::Request::builder()
            .uri("/v1/settings")
            .header(axum::http::header::COOKIE, format!("lb=sticky; __Host-session_token={token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "Cookie-based session should be accepted");
    }

    #[tokio::test]
    async fn protected_endpoint_refuses_the_unprefixed_session_cookie() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("test-user".into(), "user-001".into())
            .await;
        let app = test_app(sess_mgr);

        let req = axum::http::Request::builder()
            .uri("/v1/settings")
            .header(axum::http::header::COOKIE, format!("session_token={token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401, "a cookie without the __Host- prefix is not a session");
    }

    /// The `Max-Age` of the session cookie the gate sends back on a request carrying `token`.
    async fn refreshed_cookie_max_age(
        app: &Router,
        token: &str,
    ) -> i64 {
        let req = axum::http::Request::builder()
            .uri("/v1/settings")
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.headers()
            .get(SET_COOKIE)
            .expect("the gate re-sends the session cookie")
            .to_str()
            .unwrap()
            .split(';')
            .find_map(|attribute| {
                attribute
                    .trim()
                    .strip_prefix("Max-Age=")
            })
            .expect("the session cookie carries a Max-Age")
            .parse()
            .unwrap()
    }

    #[tokio::test]
    async fn refreshed_session_cookie_never_outlives_the_session_lifetime() {
        let dir = tempdir().unwrap();
        let sessions = Arc::new(
            SessionManager::with_storage(20, 60, dir.path().to_path_buf())
                .await
                .unwrap(),
        );
        let now = chrono::Utc::now();
        sessions
            .store_for_test(&crate::auth::session::Session {
                token_hash: crate::storage::filesystem::token_storage_id("near-the-end"),
                username: "alice".to_string(),
                user_id: "user-1".to_string(),
                created_at: now - chrono::Duration::minutes(50),
                expires_at: now + chrono::Duration::minutes(5),
                terms_gate: TermsSessionGate::AllowedAtLogin,
                oidc: None,
            })
            .await;

        let max_age = refreshed_cookie_max_age(&test_app(sessions), "near-the-end").await;

        assert!((1..=600).contains(&max_age), "Max-Age {max_age} must end by the lifetime end");
    }

    #[tokio::test]
    async fn refreshed_session_cookie_lasts_the_timeout_inside_the_lifetime() {
        let sessions = Arc::new(SessionManager::new());
        let token = sessions
            .create_session("alice".into(), "user-1".into())
            .await;

        let max_age = refreshed_cookie_max_age(&test_app(sessions), &token).await;

        assert!((1190..=1200).contains(&max_age), "Max-Age {max_age} must be the 20-minute timeout");
    }

    // ── Session token via Authorization Bearer header should work ──

    #[tokio::test]
    async fn protected_endpoint_accepts_authorization_bearer() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("test-user".into(), "user-001".into())
            .await;
        let app = test_app(sess_mgr);

        let sample_paths = ["/v1/settings", "/v1/dashboard/delta", "/v1/gateways", "/v1/surfaces"];

        for path in &sample_paths {
            let status = get_status_with_bearer(&app, path, &token).await;
            assert_eq!(status, 200, "Expected 200 for {path} with Bearer token, got {status}");
        }
    }

    #[tokio::test]
    async fn protected_endpoint_rejects_invalid_bearer_token() {
        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let app = test_app(sess_mgr);

        let status = get_status_with_bearer(&app, "/v1/settings", "bogus-token").await;
        assert_eq!(status, 401, "Expected 401 for invalid Bearer token");
    }

    // ── status-aware session validation (defense in depth) ──
    // The middleware must reject a request whose session is technically
    // valid but whose underlying user account is no longer Approved
    // (disabled, deleted, or pending re-approval).

    use crate::auth::storage::{PasskeyStorage, UserData};
    use crate::auth::types::{UserRole, UserStatus};

    async fn make_storage_with_user(user: UserData) -> (Arc<PasskeyStorage>, tempfile::TempDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage_path = tmp
            .path()
            .join("passkeys")
            .to_string_lossy()
            .to_string();
        let avatars_path = tmp
            .path()
            .join("avatars")
            .to_string_lossy()
            .to_string();
        let storage = PasskeyStorage::new(storage_path, avatars_path)
            .await
            .expect("storage init");
        storage
            .save_user(&user)
            .await
            .expect("save user");
        (Arc::new(storage), tmp)
    }

    fn mk_user_data(
        user_id: &str,
        username: &str,
        status: UserStatus,
    ) -> UserData {
        let now = chrono::Utc::now();
        UserData {
            user_id: user_id.to_string(),
            username: username.to_string(),
            passkeys: Vec::new(),
            role: UserRole::User,
            status,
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
            saml_id: None,
            oidc: None,
            deleted_at: None,
        }
    }

    /// Build a router whose `require_session_auth` is wired with both a
    /// session manager and a user storage (the production configuration).
    fn test_app_with_storage(
        session_manager: Arc<crate::auth::session::SessionManager>,
        user_storage: Arc<PasskeyStorage>,
    ) -> Router {
        Router::new()
            .route("/v1/settings", get(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(
                    session_manager,
                    Some(user_storage),
                    std::sync::Arc::new(crate::terms::TermsManager::disabled()),
                ),
                require_session_auth,
            ))
    }

    #[tokio::test]
    async fn require_session_auth_rejects_disabled_user() {
        let user = mk_user_data("user-disabled-1", "alice", UserStatus::Disabled);
        let (storage, _tmp) = make_storage_with_user(user).await;

        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("alice".into(), "user-disabled-1".into())
            .await;

        let app = test_app_with_storage(sess_mgr, storage);
        let status = get_status_with_bearer(&app, "/v1/settings", &token).await;
        assert_eq!(status, 401, "Disabled user must be rejected even with valid session token");
    }

    #[tokio::test]
    async fn require_session_auth_rejects_new_user() {
        let user = mk_user_data("user-new-1", "bob", UserStatus::New);
        let (storage, _tmp) = make_storage_with_user(user).await;

        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("bob".into(), "user-new-1".into())
            .await;

        let app = test_app_with_storage(sess_mgr, storage);
        let status = get_status_with_bearer(&app, "/v1/settings", &token).await;
        assert_eq!(status, 401, "New (pending) user must be rejected");
    }

    #[tokio::test]
    async fn require_session_auth_rejects_missing_user() {
        // Token exists but no UserData was saved — covers the
        // "user deleted while session still cached" race.
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(
            PasskeyStorage::new(
                tmp.path()
                    .join("passkeys")
                    .to_string_lossy()
                    .to_string(),
                tmp.path()
                    .join("avatars")
                    .to_string_lossy()
                    .to_string(),
            )
            .await
            .expect("storage init"),
        );

        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("ghost".into(), "user-missing-1".into())
            .await;

        let app = test_app_with_storage(sess_mgr, storage);
        let status = get_status_with_bearer(&app, "/v1/settings", &token).await;
        assert_eq!(status, 401, "Session for non-existent user must be rejected");
    }

    #[tokio::test]
    async fn require_session_auth_accepts_approved_user() {
        let user = mk_user_data("user-ok-1", "carol", UserStatus::Approved);
        let (storage, _tmp) = make_storage_with_user(user).await;

        let sess_mgr = Arc::new(crate::auth::session::SessionManager::new());
        let token = sess_mgr
            .create_session("carol".into(), "user-ok-1".into())
            .await;

        let app = test_app_with_storage(sess_mgr, storage);
        let status = get_status_with_bearer(&app, "/v1/settings", &token).await;
        assert_eq!(status, 200, "Approved user with valid session must pass");
    }

    #[tokio::test]
    async fn rbac_guard_allows_only_an_approved_user() {
        for (status, expected) in
            [(UserStatus::Approved, true), (UserStatus::New, false), (UserStatus::Disabled, false)]
        {
            let (storage, _tmp) = make_storage_with_user(mk_user_data("user-1", "alice", status)).await;
            let guard = RbacGuard::new(storage, Arc::new(crate::rbac::RbacConfig::default()));

            assert_eq!(
                guard
                    .allows("user-1", None, &crate::rbac::Feature::LogsView)
                    .await,
                expected
            );
        }
    }

    async fn audit_context_handler() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({
            "actor": crate::audit::context::current_actor(),
            "request_id": crate::observability::policy_audit::current_request_id(),
        }))
    }

    async fn audit_context_of(
        app: &Router,
        bearer: &str,
    ) -> serde_json::Value {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/policy-definitions")
                    .header(axum::http::header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn an_authenticated_request_runs_as_its_actor_with_a_request_id_of_its_own() {
        let sessions = Arc::new(SessionManager::new());
        let app = Router::new()
            .route("/v1/policy-definitions", get(audit_context_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(sessions.clone(), None, Arc::new(crate::terms::TermsManager::disabled()))
                    .with_pat_authenticator(Some(Arc::new(TermsTestPat))),
                require_session_auth,
            ));
        let token = sessions
            .create_session("alice".into(), "user-1".into())
            .await;

        let first = audit_context_of(&app, &token).await;
        let second = audit_context_of(&app, &token).await;
        let by_pat = audit_context_of(&app, "terms-test-pat").await;

        assert_eq!(first["actor"], serde_json::json!({"kind": "user", "id": "user-1"}));
        assert_eq!(by_pat["actor"], serde_json::json!({"kind": "pat", "id": "test-token", "user_id": "user-1"}));
        let request_id = first["request_id"]
            .as_str()
            .expect("a request id");
        assert_eq!(request_id.len(), 16);
        assert!(
            request_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_ne!(first["request_id"], second["request_id"]);
        assert_ne!(first["request_id"], by_pat["request_id"]);
    }

    struct ScopedPat;

    #[async_trait::async_trait]
    impl crate::auth_manager::pat::PatAuthenticator for ScopedPat {
        async fn revoke_for_user(
            &self,
            _user_id: &str,
        ) -> std::io::Result<usize> {
            Ok(0)
        }

        async fn authenticate(
            &self,
            token: &str,
        ) -> Option<crate::auth_manager::pat::PatPrincipal> {
            (token == "scoped-pat").then(|| crate::auth_manager::pat::PatPrincipal {
                user_id: "user-1".to_string(),
                scopes: None,
                token_id: "scoped-token".to_string(),
                delegation_depth: 0,
                resource_scope: Some(Arc::new(
                    crate::auth_manager::resource_scope::compile(
                        Some("TENANT:${x-tenant}:policy-definitions:allowed"),
                        &[crate::auth_manager::resource_scope::RequiredHeader {
                            name: "x-tenant".to_string(),
                            pattern: "tenant-a".to_string(),
                        }],
                    )
                    .unwrap(),
                )),
            })
        }
    }

    #[tokio::test]
    async fn a_policy_change_outside_an_access_tokens_scope_is_refused_and_recorded() {
        let app = Router::new()
            .route("/v1/policy-definitions/{policy_id}", axum::routing::put(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(
                    Arc::new(SessionManager::new()),
                    None,
                    Arc::new(crate::terms::TermsManager::disabled()),
                )
                .with_pat_authenticator(Some(Arc::new(ScopedPat))),
                require_session_auth,
            ));

        let (response, records) = crate::audit::producer::capture(
            app.oneshot(
                axum::http::Request::builder()
                    .method(Method::PUT)
                    .uri("/v1/policy-definitions/deny-pii")
                    .header(axum::http::header::AUTHORIZATION, "Bearer scoped-pat")
                    .header("x-tenant", "tenant-a")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await;

        assert_eq!(response.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(records.len(), 1);
        assert!(
            records[0]
                .request_id
                .is_some(),
            "joinable with the route layer's refusals"
        );
        let refused = &serde_json::to_value(&records[0].event).unwrap()["policy_change_refused"];
        assert_eq!(refused["action"], "policy_updated");
        assert_eq!(refused["policy_definition_id"], "deny-pii");
        assert_eq!(refused["actor"], serde_json::json!({"kind": "pat", "id": "scoped-token", "user_id": "user-1"}));
        assert_eq!(refused["reason"], "forbidden");
    }

    /// An access token whose scope names `pattern`, for `tenant` when one is
    /// given (`x-tenant` must then name it).
    struct PatternPat {
        pattern: &'static str,
        tenant: bool,
    }

    #[async_trait::async_trait]
    impl crate::auth_manager::pat::PatAuthenticator for PatternPat {
        async fn revoke_for_user(
            &self,
            _user_id: &str,
        ) -> std::io::Result<usize> {
            Ok(0)
        }

        async fn authenticate(
            &self,
            token: &str,
        ) -> Option<crate::auth_manager::pat::PatPrincipal> {
            let headers = if self.tenant {
                vec![crate::auth_manager::resource_scope::RequiredHeader {
                    name: "x-tenant".to_string(),
                    pattern: "tenant-a".to_string(),
                }]
            } else {
                Vec::new()
            };
            let scope = if self.tenant {
                crate::auth_manager::resource_scope::compile(Some(self.pattern), &headers).unwrap()
            } else {
                crate::auth_manager::resource_scope::CompiledResourceScope::untenanted_for_tests(self.pattern)
            };
            (token == "pattern-pat").then(|| crate::auth_manager::pat::PatPrincipal {
                user_id: "user-1".to_string(),
                scopes: None,
                token_id: "pattern-token".to_string(),
                delegation_depth: 0,
                resource_scope: Some(Arc::new(scope)),
            })
        }
    }

    /// A resource-scoped token without a tenant is no operator: it removes no
    /// grant by binding, by id or by binding, as before the connect API, and
    /// may still read. A tenant's token reaches the handler, which enforces
    /// its tenant and pattern.
    #[tokio::test]
    async fn only_a_tenants_scoped_token_reaches_the_removal_of_grants_by_binding() {
        let app = |pat: PatternPat| {
            Router::new()
                .route("/api/v1/delegation-vault/grants", axum::routing::get(ok_handler).delete(ok_handler))
                .route("/api/v1/delegation-vault/grants/{grant_id}", axum::routing::delete(ok_handler))
                .layer(axum::middleware::from_fn_with_state(
                    AuthGuardState::new(
                        Arc::new(SessionManager::new()),
                        None,
                        Arc::new(crate::terms::TermsManager::disabled()),
                    )
                    .with_pat_authenticator(Some(Arc::new(pat))),
                    require_session_auth,
                ))
        };
        let send = |app: Router, method: Method, uri: &'static str| async move {
            app.oneshot(
                axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(axum::http::header::AUTHORIZATION, "Bearer pattern-pat")
                    .header("x-tenant", "tenant-a")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        };
        let untenanted = || PatternPat {
            pattern: "^surface-a$",
            tenant: false,
        };
        let tenanted = || PatternPat {
            pattern: "TENANT:${x-tenant}:delegation-vault:surface-a",
            tenant: true,
        };
        for uri in ["/api/v1/delegation-vault/grants/grant-1", "/api/v1/delegation-vault/grants?surface_id=surface-a"] {
            assert_eq!(send(app(untenanted()), Method::DELETE, uri).await, StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(send(app(tenanted()), Method::DELETE, uri).await, StatusCode::OK, "{uri}");
        }
        assert_eq!(
            send(app(untenanted()), Method::GET, "/api/v1/delegation-vault/grants?surface_id=surface-a").await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_policy_change_refused_until_the_terms_are_accepted_is_recorded() {
        use crate::terms::*;
        let temp = tempfile::tempdir().unwrap();
        let manager = Arc::new(
            TermsManager::open(
                true,
                "appliance".into(),
                temp.path().into(),
                Some(TermsVersion {
                    terms_type: TermsType::Affinidi,
                    document_id: AFFINIDI_TERMS_DOCUMENT_ID.into(),
                    version_id: "1".into(),
                    version: "1".into(),
                    title: "Terms".into(),
                    url: "https://example.com/terms".into(),
                    requires_reconsent: true,
                    published_at: chrono::Utc::now(),
                    published_by: None,
                }),
            )
            .await
            .unwrap(),
        );
        let sessions = Arc::new(SessionManager::new());
        let app = Router::new()
            .route("/v1/policy-definitions/{policy_id}", axum::routing::put(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(sessions.clone(), None, manager)
                    .with_pat_authenticator(Some(Arc::new(TermsTestPat))),
                require_session_auth,
            ));
        let session = sessions
            .create_session_with_terms_gate("alice".into(), "user-1".into(), TermsSessionGate::ConsentPending, None)
            .await;

        for (bearer, actor) in [
            (session.as_str(), serde_json::json!({"kind": "user", "id": "user-1"})),
            ("terms-test-pat", serde_json::json!({"kind": "pat", "id": "test-token", "user_id": "user-1"})),
        ] {
            let (response, records) = crate::audit::producer::capture(
                app.clone().oneshot(
                    axum::http::Request::builder()
                        .method(Method::PUT)
                        .uri("/v1/policy-definitions/deny-pii")
                        .header(axum::http::header::AUTHORIZATION, format!("Bearer {bearer}"))
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .await;

            assert_eq!(response.unwrap().status(), StatusCode::FORBIDDEN);
            assert_eq!(records.len(), 1, "{actor}");
            assert!(
                records[0]
                    .request_id
                    .is_some()
            );
            let refused = &serde_json::to_value(&records[0].event).unwrap()["policy_change_refused"];
            assert_eq!(refused["status"], 403);
            assert_eq!(refused["actor"], actor);
        }
    }

    struct TermsTestPat;

    #[async_trait::async_trait]
    impl crate::auth_manager::pat::PatAuthenticator for TermsTestPat {
        async fn revoke_for_user(
            &self,
            _user_id: &str,
        ) -> std::io::Result<usize> {
            Ok(0)
        }

        async fn authenticate(
            &self,
            token: &str,
        ) -> Option<crate::auth_manager::pat::PatPrincipal> {
            (token == "terms-test-pat").then(|| crate::auth_manager::pat::PatPrincipal {
                user_id: "user-1".to_string(),
                scopes: None,
                token_id: "test-token".to_string(),
                delegation_depth: 0,
                resource_scope: None,
            })
        }
    }

    fn terms_test_app(
        sessions: Arc<SessionManager>,
        manager: Arc<crate::terms::TermsManager>,
    ) -> Router {
        Router::new()
            .route("/v1/settings", get(ok_handler))
            .route("/auth/login/start", get(ok_handler))
            .route("/saml/acs", get(ok_handler))
            .route("/v1/terms/status", get(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(sessions, None, manager).with_pat_authenticator(Some(Arc::new(TermsTestPat))),
                require_session_auth,
            ))
    }

    const ACCESS_TOKEN: &str = "agpat_K7xQ2mZp9vR4tY8wB3nL6cF1hJ5dS0gA2eU7iO4kM9q";

    struct AccessTokenTestPat;

    #[async_trait::async_trait]
    impl crate::auth_manager::pat::PatAuthenticator for AccessTokenTestPat {
        async fn revoke_for_user(
            &self,
            _user_id: &str,
        ) -> std::io::Result<usize> {
            Ok(0)
        }

        async fn authenticate(
            &self,
            token: &str,
        ) -> Option<crate::auth_manager::pat::PatPrincipal> {
            (token == ACCESS_TOKEN).then(|| crate::auth_manager::pat::PatPrincipal {
                user_id: "user-1".to_string(),
                scopes: None,
                token_id: "agat_test".to_string(),
                delegation_depth: 0,
                resource_scope: None,
            })
        }
    }

    const SETTINGS_VIEW_TOKEN: &str = "agpat_S3ttingsView9vR4tY8wB3nL6cF1hJ5dS0gA2eU7iO4";

    struct SettingsViewPat;

    #[async_trait::async_trait]
    impl crate::auth_manager::pat::PatAuthenticator for SettingsViewPat {
        async fn revoke_for_user(
            &self,
            _user_id: &str,
        ) -> std::io::Result<usize> {
            Ok(0)
        }

        async fn authenticate(
            &self,
            token: &str,
        ) -> Option<crate::auth_manager::pat::PatPrincipal> {
            let scopes = match token {
                SETTINGS_VIEW_TOKEN => Some(vec!["settings.view".to_string()]),
                ACCESS_TOKEN => None,
                _ => return None,
            };
            Some(crate::auth_manager::pat::PatPrincipal {
                user_id: "user-1".to_string(),
                scopes,
                token_id: "agat_scoped".to_string(),
                delegation_depth: 0,
                resource_scope: None,
            })
        }
    }

    fn scoped_token_app(sessions: Arc<SessionManager>) -> Router {
        let routes = Router::new()
            .route("/v1/settings", get(ok_handler))
            .route("/v1/config/networking", get(ok_handler))
            .route("/v1/surfaces", get(ok_handler))
            .route("/v1/surfaces/validate-policy", axum::routing::post(ok_handler))
            .route("/v1/profile", get(ok_handler))
            .route("/v1/token-info", get(ok_handler))
            .route("/v1/permissions", get(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(sessions, None, Arc::new(crate::terms::TermsManager::disabled()))
                    .with_pat_authenticator(Some(Arc::new(SettingsViewPat))),
                require_session_auth,
            ));
        Router::new().nest("/api", routes)
    }

    async fn response_with_bearer(
        app: &Router,
        method: Method,
        path: &str,
        token: &str,
    ) -> Response {
        app.clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method)
                    .uri(path)
                    .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn status_with_bearer(
        app: &Router,
        method: Method,
        path: &str,
        token: &str,
    ) -> u16 {
        response_with_bearer(app, method, path, token)
            .await
            .status()
            .as_u16()
    }

    #[tokio::test]
    async fn a_scoped_access_token_reaches_the_routes_its_scopes_cover() {
        let app = scoped_token_app(Arc::new(SessionManager::new()));

        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/settings", SETTINGS_VIEW_TOKEN).await, 200);
        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/config/networking", SETTINGS_VIEW_TOKEN).await, 200);
    }

    #[tokio::test]
    async fn a_scoped_access_token_is_refused_on_routes_its_scopes_do_not_cover() {
        let app = scoped_token_app(Arc::new(SessionManager::new()));

        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/surfaces", SETTINGS_VIEW_TOKEN).await, 403);
        assert_eq!(
            status_with_bearer(&app, Method::POST, "/api/v1/surfaces/validate-policy", SETTINGS_VIEW_TOKEN).await,
            403
        );
        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/profile", SETTINGS_VIEW_TOKEN).await, 403);
    }

    #[tokio::test]
    async fn a_scoped_access_token_always_reaches_the_routes_that_describe_it() {
        let app = scoped_token_app(Arc::new(SessionManager::new()));

        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/token-info", SETTINGS_VIEW_TOKEN).await, 200);
        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/permissions", SETTINGS_VIEW_TOKEN).await, 200);
    }

    #[tokio::test]
    async fn a_scoped_access_token_on_an_unknown_path_is_not_found() {
        let app = scoped_token_app(Arc::new(SessionManager::new()));

        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/no-such-route", SETTINGS_VIEW_TOKEN).await, 404);
    }

    #[tokio::test]
    async fn a_scoped_access_token_is_answered_on_head_as_on_get() {
        let app = scoped_token_app(Arc::new(SessionManager::new()));

        assert_eq!(status_with_bearer(&app, Method::HEAD, "/api/v1/settings", SETTINGS_VIEW_TOKEN).await, 200);
        assert_eq!(status_with_bearer(&app, Method::HEAD, "/api/v1/surfaces", SETTINGS_VIEW_TOKEN).await, 403);
    }

    #[tokio::test]
    async fn a_scoped_access_token_using_a_method_the_route_does_not_serve_is_not_allowed() {
        let app = scoped_token_app(Arc::new(SessionManager::new()));

        for (method, path, allow) in [
            (Method::PATCH, "/api/v1/settings", "GET,HEAD,POST,DELETE"),
            (Method::POST, "/api/v1/profile", "GET,HEAD,PUT"),
        ] {
            let response = response_with_bearer(&app, method, path, SETTINGS_VIEW_TOKEN).await;
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::ALLOW)
                    .unwrap(),
                allow,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn a_scoped_access_token_does_not_reach_a_fallback_behind_the_guard() {
        let sessions = Arc::new(SessionManager::new());
        let session_token = sessions
            .create_session("alice".into(), "user-1".into())
            .await;
        let app = Router::new()
            .route("/v1/settings", get(ok_handler))
            .fallback(ok_handler)
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(sessions, None, Arc::new(crate::terms::TermsManager::disabled()))
                    .with_pat_authenticator(Some(Arc::new(SettingsViewPat))),
                require_session_auth,
            ));

        assert_eq!(status_with_bearer(&app, Method::GET, "/v1/anything", SETTINGS_VIEW_TOKEN).await, 404);
        assert_eq!(status_with_bearer(&app, Method::GET, "/v1/anything", &session_token).await, 200);
    }

    #[tokio::test]
    async fn a_token_without_explicit_scopes_and_a_session_reach_every_route_as_before() {
        let sessions = Arc::new(SessionManager::new());
        let session_token = sessions
            .create_session("alice".into(), "user-1".into())
            .await;
        let app = scoped_token_app(sessions);

        for credential in [ACCESS_TOKEN, session_token.as_str()] {
            assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/surfaces", credential).await, 200);
            assert_eq!(
                status_with_bearer(&app, Method::POST, "/api/v1/surfaces/validate-policy", credential).await,
                200
            );
            assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/profile", credential).await, 200);
        }
    }

    #[tokio::test]
    async fn a_refused_scoped_access_token_is_logged_by_route_without_the_token() {
        let app = scoped_token_app(Arc::new(SessionManager::new()));
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        assert_eq!(status_with_bearer(&app, Method::GET, "/api/v1/surfaces", SETTINGS_VIEW_TOKEN).await, 403);

        let text = logs.text();
        assert!(text.contains("Access token scopes do not cover the route"), "{text}");
        assert!(text.contains("agat_scoped"), "{text}");
        assert!(text.contains("/v1/surfaces"), "{text}");
        assert!(!text.contains(SETTINGS_VIEW_TOKEN), "{text}");
        assert!(!text.contains("agpat_"), "{text}");
    }

    /// The data plane's listeners: none of their routes is behind the guard.
    const ROUTE_FILES_OUTSIDE_THE_GUARD: &[&str] = &["src/proxy/server.rs"];

    /// Public DID documents registered next to guarded routes but served from the server root.
    const ROUTES_OUTSIDE_THE_GUARD: &[&str] = &[
        "/.well-known/did.json",
        "/.well-known/did/did.jsonl",
        "/.well-known/did.jsonl",
        "/.well-known/did-witness.json",
        "/surface/{surface_id}/did.json",
        "/surface/{surface_id}/did.jsonl",
        "/surface/{surface_id}/did-witness.json",
        "/issuers/{id}/did.json",
        "/issuers/{id}/did.jsonl",
        "/departments/{id}/did.json",
        "/departments/{id}/did.jsonl",
        "/vta-auth/did.jsonl",
        "/vta-auth/{connection_id}/did.jsonl",
        "/vta-issuer/{token}/did.jsonl",
    ];

    fn route_file_prefix(file: &str) -> &'static str {
        match file {
            "src/x402/admin_api.rs" | "src/mpp/admin_api.rs" | "src/payments_ledger/admin_api.rs" => "/admin",
            _ => "",
        }
    }

    /// Registrations whose path the scan cannot read, by file and path argument: each is
    /// public or mounted outside the guard.
    const UNREADABLE_ROUTES_OUTSIDE_THE_GUARD: &[(&str, &str)] = &[
        // Public `/auth/` path.
        ("src/auth/cli_login.rs", "AUTHORIZE_ROUTE"),
        // Registers each `policy_write` route, which the scan reads from its callers.
        ("src/audit/policy_refusals.rs", "write.path()"),
        // OAuth consent redirects, mounted outside the guard.
        ("src/delegation_vault/modern_consent.rs", "&format!(\"{CONNECT_PATH}/{{provider_id}}\")"),
        ("src/delegation_vault/modern_consent.rs", "&format!(\"{CALLBACK_PATH}/{{provider_id}}\")"),
        ("src/delegation_vault/router.rs", "&callback_route"),
        ("src/delegation_vault/router.rs", "&format!(\"{callback_route}/start\")"),
        (
            "src/delegation_vault/router.rs",
            "&format!(\"{callback_route}{}\", crate::credential_providers::CONSENT_CONFIRMATION_PATH)",
        ),
        // Public `/.well-known/` authorization server metadata.
        ("src/sts/mcp_profile.rs", "&self.metadata_path()?"),
    ];

    /// The text from `start` up to the `close` that balances an `open` just before it,
    /// skipping strings, character literals and line comments.
    fn enclosed(
        source: &str,
        start: usize,
        open: u8,
        close: u8,
    ) -> &str {
        let bytes = source.as_bytes();
        let (mut depth, mut index, mut in_string) = (1usize, start, false);
        while index < bytes.len() && depth > 0 {
            match bytes[index] {
                b'\\' if in_string => index += 1,
                b'"' => in_string = !in_string,
                b'/' if !in_string && bytes.get(index + 1) == Some(&b'/') => {
                    while index < bytes.len() && bytes[index] != b'\n' {
                        index += 1;
                    }
                }
                b'\'' if !in_string && bytes.get(index + 2) == Some(&b'\'') => index += 2,
                b'\'' if !in_string && bytes.get(index + 1) == Some(&b'\\') && bytes.get(index + 3) == Some(&b'\'') => {
                    index += 3
                }
                byte if !in_string && byte == open => depth += 1,
                byte if !in_string && byte == close => depth -= 1,
                _ => {}
            }
            index += 1;
        }
        &source[start
            ..index
                .min(bytes.len())
                .saturating_sub(1)
                .max(start)]
    }

    fn call_arguments(
        source: &str,
        start: usize,
    ) -> &str {
        enclosed(source, start, b'(', b')')
    }

    /// The first argument of a call, with its whitespace collapsed.
    fn first_argument(arguments: &str) -> String {
        let bytes = arguments.as_bytes();
        let (mut depth, mut index, mut in_string) = (0usize, 0, false);
        while index < bytes.len() {
            match bytes[index] {
                b'\\' if in_string => index += 1,
                b'"' => in_string = !in_string,
                b'(' | b'[' | b'{' if !in_string => depth += 1,
                b')' | b']' | b'}' if !in_string => depth = depth.saturating_sub(1),
                b',' if !in_string && depth == 0 => break,
                _ => {}
            }
            index += 1;
        }
        arguments[..index.min(arguments.len())]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// `source` with each inline `#[cfg(test)] mod … { … }` blanked, keeping its lines.
    fn without_test_modules(source: &str) -> String {
        static INLINE_TEST_MODULE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"#\[cfg\(test\)\]\s*(pub(\([^)]*\))?\s+)?mod\s+\w+\s*\{").unwrap()
        });
        let mut kept = String::with_capacity(source.len());
        let mut rest = source;
        while let Some(module) = INLINE_TEST_MODULE.find(rest) {
            let end = (module.end() + enclosed(rest, module.end(), b'{', b'}').len() + 1).min(rest.len());
            kept.push_str(&rest[..module.start()]);
            kept.extend(
                rest[module.start()..end]
                    .chars()
                    .filter(|c| *c == '\n'),
            );
            rest = &rest[end..];
        }
        kept.push_str(rest);
        kept
    }

    struct RegisteredRoute {
        location: String,
        /// Empty when the method router is built in another statement.
        methods: Vec<String>,
        path: String,
        /// The `Feature` variants named where the route is registered.
        permissions: Vec<String>,
    }

    /// Every `.rs` file under `src/`, by its path from the crate root, with its text.
    fn source_files() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut pending = vec![root.join("src")];
        let mut files = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension() == Some(std::ffi::OsStr::new("rs")) {
                    let file = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    files.push((file, std::fs::read_to_string(&path).unwrap()));
                }
            }
        }
        files
    }

    /// The modules, as paths from the crate root without `.rs`, that their parent
    /// declares with `#[cfg(test)] mod name;`: their files and submodules are test code.
    fn test_only_modules(sources: &[(String, String)]) -> Vec<String> {
        let declaration = regex::Regex::new(r"#\[cfg\(test\)\]\s*(pub(\([^)]*\))?\s+)?mod\s+(\w+)\s*;").unwrap();
        sources
            .iter()
            .flat_map(|(file, source)| {
                let (directory, name) = file.rsplit_once('/').unwrap();
                let parent = match name {
                    "mod.rs" | "main.rs" | "lib.rs" => directory.to_string(),
                    _ => file
                        .trim_end_matches(".rs")
                        .to_string(),
                };
                declaration
                    .captures_iter(source)
                    .map(move |captures| format!("{parent}/{}", &captures[3]))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// A route registration whose path is not a string literal.
    #[derive(Debug, PartialEq)]
    struct UnreadableRoute {
        location: String,
        file: String,
        path_argument: String,
    }

    /// The routes `file` registers outside its test modules, and the registrations
    /// whose path cannot be read from the source. A service mounted with
    /// `nest_service` is registered for every path under its prefix.
    fn routes_in(
        file: &str,
        source: &str,
    ) -> (Vec<RegisteredRoute>, Vec<UnreadableRoute>) {
        static METHOD: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"\b(get|post|put|patch|delete|head|any)\s*\(").unwrap());
        static FEATURE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"Feature::(\w+)").unwrap());
        static POLICY_WRITE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"^\s*PolicyWrite::(\w+)").unwrap());
        let source = without_test_modules(source);
        let (mut routes, mut unreadable) = (Vec::new(), Vec::new());
        for call in [".route(", ".route_service(", ".nest_service(", ".policy_write("] {
            for (at, _) in source.match_indices(call) {
                let arguments = call_arguments(&source, at + call.len());
                let location = format!("{file}:{}", source[..at].lines().count());
                let (methods, route_path) = if call == ".policy_write(" {
                    let name = &POLICY_WRITE
                        .captures(arguments)
                        .unwrap()[1];
                    let write = crate::audit::policy_refusals::PolicyWrite::ALL
                        .into_iter()
                        .find(|write| format!("{write:?}") == name)
                        .unwrap();
                    (vec![write.method().to_string()], write.path().to_string())
                } else {
                    let path_argument = first_argument(arguments);
                    if path_argument.is_empty() {
                        continue;
                    }
                    let Some(path) = path_argument
                        .strip_prefix('"')
                        .and_then(|path| path.strip_suffix('"'))
                    else {
                        unreadable.push(UnreadableRoute {
                            location,
                            file: file.to_string(),
                            path_argument,
                        });
                        continue;
                    };
                    match call {
                        ".route(" => (
                            METHOD
                                .captures_iter(arguments)
                                .map(|captures| captures[1].to_uppercase())
                                .collect(),
                            path.to_string(),
                        ),
                        ".nest_service(" => (Vec::new(), format!("{}/{{*rest}}", path.trim_end_matches('/'))),
                        _ => (Vec::new(), path.to_string()),
                    }
                };
                let full = format!("{}{route_path}", route_file_prefix(file));
                routes.push(RegisteredRoute {
                    location,
                    methods,
                    path: crate::auth_manager::route_scopes::registered_route(&full, &full, &full).to_string(),
                    permissions: FEATURE
                        .captures_iter(arguments)
                        .map(|captures| captures[1].to_string())
                        .collect(),
                });
            }
        }
        (routes, unreadable)
    }

    /// Every route registration in the crate's source outside test code and the data
    /// plane, split as [`routes_in`] does.
    fn scanned_routes() -> (Vec<RegisteredRoute>, Vec<UnreadableRoute>) {
        let sources = source_files();
        let test_only = test_only_modules(&sources);
        let (mut routes, mut unreadable) = (Vec::new(), Vec::new());
        for (file, source) in &sources {
            let module = file.trim_end_matches(".rs");
            if ROUTE_FILES_OUTSIDE_THE_GUARD.contains(&file.as_str())
                || test_only
                    .iter()
                    .any(|test| module == test || module.starts_with(&format!("{test}/")))
            {
                continue;
            }
            let (file_routes, file_unreadable) = routes_in(file, source);
            routes.extend(file_routes);
            unreadable.extend(file_unreadable);
        }
        (routes, unreadable)
    }

    fn registered_routes() -> Vec<RegisteredRoute> {
        scanned_routes().0
    }

    fn declared_routes() -> Vec<(&'static str, &'static str)> {
        use crate::auth_manager::route_scopes::{CLOSED_TO_SCOPED_TOKENS, ROUTE_SCOPES};
        ROUTE_SCOPES
            .iter()
            .map(|(method, path, _)| (*method, *path))
            .chain(
                CLOSED_TO_SCOPED_TOKENS
                    .iter()
                    .copied(),
            )
            .collect()
    }

    /// Reads route paths from the source; a path it cannot read fails
    /// `every_route_registration_has_a_readable_path` instead. A route whose methods
    /// cannot be read there must be declared for every method.
    #[test]
    fn every_guarded_route_declares_what_covers_it_for_a_scoped_token() {
        let declared = declared_routes();
        let undeclared: Vec<String> = registered_routes()
            .into_iter()
            .filter(|route| {
                !is_public_path(&route.path)
                    && !is_public_path(&format!("/api{}", route.path))
                    && !crate::auth_manager::route_scopes::SCOPED_TOKEN_ALLOWED_ROUTES.contains(&route.path.as_str())
                    && !ROUTES_OUTSIDE_THE_GUARD.contains(&route.path.as_str())
            })
            .flat_map(|route| {
                let methods = if route.methods.is_empty() {
                    vec![crate::auth_manager::route_scopes::ANY.to_string()]
                } else {
                    route.methods
                };
                methods
                    .into_iter()
                    .filter(|method| {
                        !declared
                            .iter()
                            .any(|(declared_method, path)| *path == route.path && declared_method == method)
                    })
                    .map(|method| format!("{method} {} ({})", route.path, route.location))
                    .collect::<Vec<_>>()
            })
            .collect();

        assert!(
            undeclared.is_empty(),
            "add these routes to route_scopes::ROUTE_SCOPES with the permission that covers them, \
             to route_scopes::CLOSED_TO_SCOPED_TOKENS, or to route_scopes::SCOPED_TOKEN_ALLOWED_ROUTES:\n{}",
            undeclared.join("\n")
        );
    }

    #[test]
    fn every_route_registration_has_a_readable_path() {
        let unlisted: Vec<String> = scanned_routes()
            .1
            .into_iter()
            .filter(|route| {
                !UNREADABLE_ROUTES_OUTSIDE_THE_GUARD.contains(&(route.file.as_str(), route.path_argument.as_str()))
            })
            .map(|route| format!("{} ({})", route.path_argument, route.location))
            .collect();

        assert!(
            unlisted.is_empty(),
            "register these routes with a string literal path, or add them to \
             UNREADABLE_ROUTES_OUTSIDE_THE_GUARD if they are public or mounted outside the guard:\n{}",
            unlisted.join("\n")
        );
    }

    #[test]
    fn every_unreadable_route_listed_is_still_registered() {
        let unreadable = scanned_routes().1;
        let stale: Vec<String> = UNREADABLE_ROUTES_OUTSIDE_THE_GUARD
            .iter()
            .filter(|(file, path_argument)| {
                !unreadable
                    .iter()
                    .any(|route| route.file == *file && route.path_argument == *path_argument)
            })
            .map(|(file, path_argument)| format!("{file}: {path_argument}"))
            .collect();

        assert!(
            stale.is_empty(),
            "UNREADABLE_ROUTES_OUTSIDE_THE_GUARD lists registrations that are gone:\n{}",
            stale.join("\n")
        );
    }

    #[test]
    fn the_route_scan_reports_a_path_it_cannot_read() {
        let (routes, unreadable) = routes_in(
            "src/example.rs",
            "Router::new()\n    .route(SETTINGS, get(read))\n    .route(&format!(\"{BASE}/{{id}}\"), post(write));\n",
        );

        assert!(routes.is_empty());
        assert_eq!(
            unreadable,
            [
                UnreadableRoute {
                    location: "src/example.rs:2".into(),
                    file: "src/example.rs".into(),
                    path_argument: "SETTINGS".into(),
                },
                UnreadableRoute {
                    location: "src/example.rs:3".into(),
                    file: "src/example.rs".into(),
                    path_argument: "&format!(\"{BASE}/{{id}}\")".into(),
                },
            ]
        );
    }

    #[test]
    fn the_route_scan_reads_literal_routes_and_services() {
        let (routes, unreadable) = routes_in(
            "src/example.rs",
            "let route = surface.route();\nRouter::new()\n    .route(\"/v1/things\", get(list).post(create))\n    \
             .route_service(\"/v1/file\", service)\n    .nest_service(\"/files/\", files);\n",
        );

        assert!(unreadable.is_empty());
        let found: Vec<(String, Vec<String>)> = routes
            .into_iter()
            .map(|route| (route.path, route.methods))
            .collect();
        assert_eq!(
            found,
            [
                ("/v1/things".to_string(), vec!["GET".to_string(), "POST".to_string()]),
                ("/v1/file".to_string(), vec![]),
                ("/files/{*rest}".to_string(), vec![]),
            ]
        );
    }

    #[test]
    fn the_route_scan_skips_test_modules_but_not_the_code_after_them() {
        let (routes, _) = routes_in(
            "src/example.rs",
            "#[cfg(test)]\nmod tests {\n    fn app() { Router::new().route(\"/test-only\", get(ok)); }\n    \
             const QUOTE: char = '\"';\n}\n\nfn router() -> Router { Router::new().route(\"/v1/after\", get(ok)) }\n",
        );

        let found: Vec<(String, String)> = routes
            .into_iter()
            .map(|route| (route.path, route.location))
            .collect();
        assert_eq!(found, [("/v1/after".to_string(), "src/example.rs:7".to_string())]);
    }

    #[test]
    fn every_declared_route_is_a_registered_route() {
        let routes = registered_routes();
        let stale: Vec<String> = declared_routes()
            .into_iter()
            .filter(|(method, path)| {
                !routes.iter().any(|route| {
                    route.path == *path
                        && (route.methods.is_empty()
                            || route
                                .methods
                                .iter()
                                .any(|registered| registered == method))
                })
            })
            .map(|(method, path)| format!("{method} {path}"))
            .collect();

        assert!(stale.is_empty(), "route_scopes declares routes no router registers:\n{}", stale.join("\n"));
    }

    /// A permission check applied to a whole router, or made in the handler, is not
    /// named where the route is registered, so those routes are not compared.
    #[test]
    fn every_route_scope_names_a_permission_its_route_checks() {
        let mismatched: Vec<String> = registered_routes()
            .into_iter()
            .filter(|route| !route.permissions.is_empty())
            .flat_map(|route| {
                route
                    .methods
                    .iter()
                    .filter_map(|method| {
                        let listed = crate::auth_manager::route_scopes::route_permissions(
                            &Method::from_bytes(method.as_bytes()).unwrap(),
                            &route.path,
                        )?;
                        let unchecked: Vec<String> = listed
                            .iter()
                            .map(|permission| format!("{permission:?}"))
                            .filter(|permission| {
                                !route
                                    .permissions
                                    .contains(permission)
                            })
                            .collect();
                        (!unchecked.is_empty()).then(|| {
                            format!(
                                "{method} {}: route_scopes lists {unchecked:?}, the route checks {:?} ({})",
                                route.path, route.permissions, route.location
                            )
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        assert!(mismatched.is_empty(), "route_scopes and the routes disagree:\n{}", mismatched.join("\n"));
    }

    #[tokio::test]
    async fn an_access_token_is_not_looked_up_as_a_session() {
        let sessions = Arc::new(SessionManager::new());
        let session_token = sessions
            .create_session("alice".into(), "user-1".into())
            .await;
        let app = Router::new()
            .route("/v1/settings", get(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(sessions, None, Arc::new(crate::terms::TermsManager::disabled()))
                    .with_pat_authenticator(Some(Arc::new(AccessTokenTestPat))),
                require_session_auth,
            ));
        let unknown_access_token = "agpat_Unknown9vR4tY8wB3nL6cF1hJ5dS0gA2eU7iO4kM9q";
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        assert_eq!(get_status_with_bearer(&app, "/v1/settings", ACCESS_TOKEN).await, 200);
        assert_eq!(get_status_with_bearer(&app, "/v1/settings", unknown_access_token).await, 401);
        assert_eq!(get_status_with_bearer(&app, "/v1/settings", &session_token).await, 200);
        assert_eq!(get_status_with_bearer(&app, "/v1/settings", "0f2c9d7e-unknown-session-token").await, 401);

        let text = logs.text();
        assert!(text.contains("Session token 0f2c9d7e... not found"), "{text}");
        assert_eq!(
            text.matches("not found")
                .count(),
            1,
            "{text}"
        );
        assert!(text.contains("require_session_auth: invalid/expired session for /v1/settings"), "{text}");
        assert!(!text.contains("agpat_"), "{text}");
    }

    #[tokio::test]
    async fn terms_outage_preserves_allowed_sessions_and_public_routes() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path()
                .join("acceptances"),
            b"not a directory",
        )
        .unwrap();
        let manager = Arc::new(
            crate::terms::TermsManager::open(true, "appliance".into(), temp.path().into(), None)
                .await
                .unwrap(),
        );
        let sessions = Arc::new(SessionManager::new());
        let app = terms_test_app(sessions.clone(), manager);
        for (gate, expected) in [
            (TermsSessionGate::AllowedAtLogin, 200),
            (TermsSessionGate::LegacyAllowed, 200),
            (TermsSessionGate::ConsentPending, 503),
        ] {
            let token = sessions
                .create_session_with_terms_gate("alice".into(), "user-1".into(), gate, None)
                .await;
            assert_eq!(get_status_with_bearer(&app, "/v1/settings", &token).await, expected);
            for path in ["/auth/login/start", "/saml/acs", "/v1/terms/status"] {
                assert_eq!(get_status_with_bearer(&app, path, &token).await, 200);
            }
        }
        assert_eq!(get_status_with_bearer(&app, "/v1/settings", "terms-test-pat").await, 503);
        assert_eq!(get_status_with_bearer(&app, "/v1/settings", "invalid").await, 401);
    }

    #[tokio::test]
    async fn human_pat_requires_acceptance_and_reconsent_but_disabled_terms_do_not() {
        use crate::terms::*;
        let temp = tempfile::tempdir().unwrap();
        for (enabled, version, expected) in [(false, "1", 200), (true, "1", 403), (true, "2", 403)] {
            let manager = Arc::new(
                TermsManager::open(
                    enabled,
                    "appliance".into(),
                    temp.path().into(),
                    Some(TermsVersion {
                        terms_type: TermsType::Affinidi,
                        document_id: AFFINIDI_TERMS_DOCUMENT_ID.into(),
                        version_id: version.into(),
                        version: version.into(),
                        title: "Terms".into(),
                        url: "https://example.com/terms".into(),
                        requires_reconsent: true,
                        published_at: chrono::Utc::now(),
                        published_by: None,
                    }),
                )
                .await
                .unwrap(),
            );
            let app = terms_test_app(Arc::new(SessionManager::new()), manager.clone());
            assert_eq!(get_status_with_bearer(&app, "/v1/settings", "terms-test-pat").await, expected);
            if enabled {
                let response = app
                    .clone()
                    .oneshot(
                        axum::http::Request::builder()
                            .uri("/v1/settings")
                            .header(axum::http::header::AUTHORIZATION, "Bearer terms-test-pat")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                let body = response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                    serde_json::json!({
                        "code": "TERMS_ACCEPTANCE_REQUIRED",
                        "message": "Sign in to Agent Gateway as this access token's owner, accept the required Terms and Conditions, then retry."
                    })
                );
                manager
                    .accept(
                        "user-1",
                        AcceptanceContext::Login,
                        AcceptTermsRequest {
                            accepted_terms: vec![AcceptedTermsVersion {
                                terms_type: TermsType::Affinidi,
                                version_id: version.into(),
                                accepted: true,
                            }],
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(get_status_with_bearer(&app, "/v1/settings", "terms-test-pat").await, 200);
            }
        }
    }

    #[tokio::test]
    async fn consent_pending_session_is_limited_to_terms_routes() {
        let temp = tempfile::tempdir().unwrap();
        let manager = Arc::new(
            crate::terms::TermsManager::open(
                true,
                "did:web:gateway.example".to_string(),
                temp.path().join("terms"),
                Some(crate::terms::TermsVersion {
                    terms_type: crate::terms::TermsType::Affinidi,
                    document_id: crate::terms::AFFINIDI_TERMS_DOCUMENT_ID.to_string(),
                    version_id: "terms-v1".to_string(),
                    version: "1".to_string(),
                    title: "Terms".to_string(),
                    url: "https://example.com/terms".to_string(),
                    requires_reconsent: true,
                    published_at: chrono::Utc::now(),
                    published_by: None,
                }),
            )
            .await
            .unwrap(),
        );
        let sessions = Arc::new(crate::auth::session::SessionManager::new());
        let token = sessions
            .create_session_with_terms_gate(
                "alice".to_string(),
                "user-1".to_string(),
                TermsSessionGate::ConsentPending,
                None,
            )
            .await;
        let app = Router::new()
            .route("/v1/settings", get(ok_handler))
            .route("/v1/terms/status", get(ok_handler))
            .route("/auth/login/start", get(ok_handler))
            .route("/auth/check", get(ok_handler))
            .route("/auth/logout", get(ok_handler))
            .route("/oidc/logout", get(ok_handler))
            .layer(axum::middleware::from_fn_with_state(
                AuthGuardState::new(sessions, None, manager),
                require_session_auth,
            ));

        let blocked = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/settings")
                    .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
        let body = blocked
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["code"], "TERMS_ACCEPTANCE_REQUIRED");
        assert_eq!(get_status_with_bearer(&app, "/v1/terms/status", &token).await, 200);
        assert_eq!(get_status_with_bearer(&app, "/auth/check", &token).await, 200);
        assert_eq!(get_status_with_bearer(&app, "/auth/logout", &token).await, 200);
        assert_eq!(get_status_with_bearer(&app, "/oidc/logout", &token).await, 200);
        assert_eq!(get_status_with_bearer(&app, "/auth/login/start", &token).await, 200);
    }

    /// A browser sends a Content-Security-Policy report without a session, so its path is public,
    /// and nothing below it.
    #[test]
    fn the_csp_report_path_needs_no_session() {
        for path in ["/v1/csp-reports", "/api/v1/csp-reports"] {
            assert!(is_public_path(path), "{path}");
        }
        assert!(!is_public_path("/v1/csp-reports/x"));
    }
}
