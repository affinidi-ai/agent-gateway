//! HTTP handlers for DID Authentication endpoints
//!
//! Provides `/authenticate/challenge` and `/authenticate` endpoints for channels.
//! The `/authenticate` handler cryptographically verifies the compact JWS the
//! caller presents (see [`super::verify`]).

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::{debug, info, warn};

use super::challenge::{self, ChallengeRefusal};
use super::sessions::DidAuthSessionStore;
use super::verify::{DidAuthVerifyError, ResolutionAdmission, SlotOwner, claimed_challenge, did_allowed};
use crate::observability::loggable;
use crate::source_auth::models::DidAuthAuthConfig;

/// State passed to the DID Auth HTTP handlers. Bundles the shared session
/// store with the surface's active `DidAuthAuthConfig` so TTLs, audience, and
/// allow-lists are honoured on both endpoints.
#[derive(Clone)]
pub struct DidAuthHandlerState {
    pub session_store: Arc<DidAuthSessionStore>,
    pub config: Arc<DidAuthAuthConfig>,
    pub surface_id: String,
    /// The variant serving the request, `None` for the base surface: a
    /// session minted here authenticates only at this view.
    pub variant_id: Option<String>,
    /// The surface's tenant, `None` for a surface without one. The answers of a tenant's
    /// surfaces share one quota of resolution slots ([`SlotOwner`]).
    pub tenant_id: Option<String>,
}

/// Request body for challenge endpoint
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct ChallengeRequest {
    /// The DID requesting authentication
    pub did: String,

    /// The channel name (optional, can be derived from route)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

/// Response from challenge endpoint
#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    /// The challenge string to sign
    pub challenge: String,

    /// How long the challenge is valid for (seconds)
    pub expires_in: u64,
}

/// Request body for authenticate endpoint
#[derive(Debug, Deserialize)]
pub struct AuthenticateRequest {
    /// The DID being authenticated
    pub did: String,

    /// The signed challenge — a compact JWS whose `kid` identifies a
    /// verification method on the caller's DID Document. Payload must carry
    /// `{ challenge, iat, exp?, aud? }`.
    pub challenge_response: String,

    /// Legacy display-only field kept for backward compatibility with
    /// clients that still send it. **Ignored server-side** — the session
    /// is always bound to the surface currently being authenticated
    /// against (`state.surface_id`), never to a client-supplied value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    pub channel: Option<String>,
}

/// Response from authenticate endpoint
#[derive(Serialize)]
pub struct AuthenticateResponse {
    /// The session token to use in subsequent requests
    pub session_id: String,

    /// When the session expires (ISO 8601 datetime)
    pub expires_at: String,

    /// How long the session is valid for (seconds)
    pub expires_in: u64,
}

impl std::fmt::Debug for AuthenticateResponse {
    fn fmt(
        &self,
        formatter: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticateResponse")
            .field("session_id", &loggable::secret(&self.session_id))
            .field("expires_at", &self.expires_at)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Error response body
#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Stable machine-readable code (e.g. `bad_signature`, `did_not_allowed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

fn challenge_mismatch() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            error: "No pending challenge for this DID".to_string(),
            details: Some("Call POST /authenticate/challenge first".to_string()),
            code: Some("challenge_mismatch".to_string()),
        }),
    )
        .into_response()
}

/// Longest DID the challenge and authenticate endpoints accept.
const MAX_DID_BYTES: usize = 2048;

/// Handler for `/authenticate/challenge` endpoint.
///
/// Returns a challenge that the client must sign with the private key that
/// controls the DID.
pub async fn challenge_handler(
    State(state): State<DidAuthHandlerState>,
    Json(req): Json<ChallengeRequest>,
) -> Response {
    if !req.did.starts_with("did:") || req.did.len() > MAX_DID_BYTES {
        warn!(did_len = req.did.len(), "Invalid DID format");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid DID format".to_string(),
                details: Some(format!("DID must start with 'did:' and be at most {MAX_DID_BYTES} bytes")),
                code: Some("invalid_did".to_string()),
            }),
        )
            .into_response();
    }

    if !did_allowed(&state.config, &req.did) {
        warn!(did = %req.did, "DID not in allow-list");
        crate::metrics::backends::prometheus::track_didauth_authenticate(&state.surface_id, "did_not_allowed", None);
        return (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "DID not authorised on this surface".to_string(),
                details: None,
                code: Some("did_not_allowed".to_string()),
            }),
        )
            .into_response();
    }

    info!(surface = %state.surface_id, did = %req.did, "DID Auth challenge requested");

    let ttl = state
        .config
        .effective_challenge_ttl_seconds();
    let view = crate::didauth::sessions::SessionView {
        surface_id: &state.surface_id,
        variant_id: state.variant_id.as_deref(),
        tenant_id: None,
    };
    let challenge = challenge::issue(&req.did, &view, ttl, chrono::Utc::now());

    debug!(did = %req.did, challenge = %challenge, ttl_seconds = ttl, "Created challenge");
    crate::metrics::backends::prometheus::track_didauth_challenge_issued(&state.surface_id);

    (StatusCode::OK, Json(ChallengeResponse { challenge, expires_in: ttl })).into_response()
}

/// Handler for `/authenticate` endpoint.
///
/// Verifies the signed challenge (compact JWS) against the DID Document
/// resolved via the shared DID resolver and returns a session token on
/// success.
pub async fn authenticate_handler(
    State(state): State<DidAuthHandlerState>,
    Json(req): Json<AuthenticateRequest>,
) -> Response {
    if req.did.len() > MAX_DID_BYTES {
        warn!(did_len = req.did.len(), "Invalid DID format");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid DID format".to_string(),
                details: Some(format!("DID must be at most {MAX_DID_BYTES} bytes")),
                code: Some("invalid_did".to_string()),
            }),
        )
            .into_response();
    }
    info!(surface = %state.surface_id, did = %req.did, "DID Auth authentication requested");
    let start = std::time::Instant::now();

    if !did_allowed(&state.config, &req.did) {
        let err = DidAuthVerifyError::DidNotAllowed { did: req.did.clone() };
        return verification_refused(&state, &req.did, &err, None);
    }

    let view = crate::didauth::sessions::SessionView {
        surface_id: &state.surface_id,
        variant_id: state.variant_id.as_deref(),
        tenant_id: None,
    };
    let Some(claimed) = claimed_challenge(&req.challenge_response) else {
        warn!(did = %req.did, "DID Auth answer names no challenge");
        crate::metrics::backends::prometheus::track_didauth_authenticate(
            &state.surface_id,
            "challenge_mismatch",
            Some(start.elapsed().as_secs_f64()),
        );
        return challenge_mismatch();
    };
    let opened = match challenge::open(&claimed, &req.did, &view, chrono::Utc::now()) {
        Ok(opened) => opened,
        Err(ChallengeRefusal::Expired) => {
            crate::metrics::backends::prometheus::track_didauth_authenticate(
                &state.surface_id,
                "expired",
                Some(start.elapsed().as_secs_f64()),
            );
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Challenge expired".to_string(),
                    details: None,
                    code: Some("expired".to_string()),
                }),
            )
                .into_response();
        }
        Err(ChallengeRefusal::Unknown) => {
            warn!(did = %req.did, "DID Auth answer names no challenge issued for this DID here");
            crate::metrics::backends::prometheus::track_didauth_authenticate(
                &state.surface_id,
                "challenge_mismatch",
                Some(start.elapsed().as_secs_f64()),
            );
            return challenge_mismatch();
        }
    };

    let owner = SlotOwner::of(&state.surface_id, state.tenant_id.as_deref());
    let admission = match ResolutionAdmission::admit(&req.did, &state.config, &owner).await {
        Ok(admission) => admission,
        Err(err) => return verification_refused(&state, &req.did, &err, None),
    };
    let resolver = crate::gateways::did_cache::shared_resolver();
    let verify_result = admission
        .verify_challenge_response(&req.did, &req.challenge_response, &claimed, &state.config, resolver)
        .await;

    let duration = start.elapsed().as_secs_f64();

    match verify_result {
        Ok(verified) => {
            if !state
                .session_store
                .answer_challenge(&opened.nonce, opened.expires_at)
            {
                warn!(did = %req.did, "DID Auth challenge already used");
                crate::metrics::backends::prometheus::track_didauth_authenticate(
                    &state.surface_id,
                    "challenge_mismatch",
                    Some(duration),
                );
                return challenge_mismatch();
            }
            let session_ttl = state
                .config
                .effective_session_ttl_seconds();
            // The `channel` field on the request body is intentionally
            // ignored - the session is bound to `state.surface_id` and the
            // variant serving the request so it cannot be replayed against
            // another surface or another view of this one. `channel_name`
            // remains a display-only field for logging + audit; the
            // authoritative surface identifier is stored on the session
            // record and rechecked on every subsequent lookup.
            let channel_name = state.surface_id.clone();
            let (session_id, session) = state
                .session_store
                .create_session(verified.did.clone(), channel_name, view, session_ttl)
                .await;
            info!(
                surface = %state.surface_id,
                did = %verified.did,
                session_id = %loggable::secret(&session_id),
                expires_at = %session.expires_at,
                "Minted DID Auth session"
            );
            crate::metrics::backends::prometheus::track_didauth_authenticate(&state.surface_id, "ok", Some(duration));
            (
                StatusCode::OK,
                Json(AuthenticateResponse {
                    session_id,
                    expires_at: session
                        .expires_at
                        .to_rfc3339(),
                    expires_in: session_ttl,
                }),
            )
                .into_response()
        }
        Err(err) => verification_refused(&state, &req.did, &err, Some(duration)),
    }
}

/// The answer to a DID Auth answer refused with `err`: logged with the full error, counted under
/// [`DidAuthVerifyError::metric_label`], and told to the caller with
/// [`DidAuthVerifyError::caller_detail`]. `duration` is `None` for a refusal before any
/// verification work, which the duration histogram does not record.
fn verification_refused(
    state: &DidAuthHandlerState,
    did: &str,
    err: &DidAuthVerifyError,
    duration: Option<f64>,
) -> Response {
    if matches!(err, DidAuthVerifyError::ResolverBusy) {
        // The busy refusal exists for floods, so it is not logged at WARN once per request.
        debug!(surface = %state.surface_id, code = %err.code(), "DID Auth answer refused: resolver busy");
    } else {
        warn!(
            surface = %state.surface_id,
            did = %did,
            code = %err.code(),
            error = %err,
            "DID Auth verification failed"
        );
    }
    crate::metrics::backends::prometheus::track_didauth_authenticate(&state.surface_id, err.metric_label(), duration);
    (
        verify_status(err),
        Json(ErrorResponse {
            error: "DID Auth verification failed".to_string(),
            details: Some(err.caller_detail()),
            code: Some(err.code().to_string()),
        }),
    )
        .into_response()
}

fn verify_status(err: &DidAuthVerifyError) -> StatusCode {
    match err {
        DidAuthVerifyError::MalformedJws { .. }
        | DidAuthVerifyError::KidMismatch { .. }
        | DidAuthVerifyError::MalformedPayload => StatusCode::BAD_REQUEST,
        DidAuthVerifyError::AlgorithmRejected { .. }
        | DidAuthVerifyError::DidNotAllowed { .. }
        | DidAuthVerifyError::AudienceMismatch
        | DidAuthVerifyError::ChallengeMismatch
        | DidAuthVerifyError::Expired
        | DidAuthVerifyError::IatOutOfRange
        | DidAuthVerifyError::BadSignature => StatusCode::UNAUTHORIZED,
        DidAuthVerifyError::ResolverBusy => StatusCode::SERVICE_UNAVAILABLE,
        DidAuthVerifyError::ResolverError { .. }
        | DidAuthVerifyError::ResolverRecentlyFailed { .. }
        | DidAuthVerifyError::VerificationMethodNotFound { .. }
        | DidAuthVerifyError::UnsupportedVerificationMethod { .. } => StatusCode::BAD_GATEWAY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::component_tests::helpers::formatted_logs::FormattedLogs;
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn base64url(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn did_key(signing_key: &SigningKey) -> String {
        let mut multicodec_key = vec![0xed, 0x01];
        multicodec_key.extend_from_slice(
            &signing_key
                .verifying_key()
                .to_bytes(),
        );
        format!("did:key:z{}", bs58::encode(multicodec_key).into_string())
    }

    fn signed_challenge(
        signing_key: &SigningKey,
        did: &str,
        challenge: &str,
    ) -> String {
        let key_fragment = did
            .strip_prefix("did:key:")
            .unwrap();
        let header = serde_json::json!({ "alg": "EdDSA", "kid": format!("{did}#{key_fragment}") });
        let now = chrono::Utc::now().timestamp();
        let payload = serde_json::json!({ "challenge": challenge, "iat": now, "exp": now + 300 });
        let signing_input = format!(
            "{}.{}",
            base64url(&serde_json::to_vec(&header).unwrap()),
            base64url(&serde_json::to_vec(&payload).unwrap())
        );
        let signature = signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", base64url(&signature.to_bytes()))
    }

    #[test]
    fn authenticate_response_debug_shows_only_a_session_id_prefix() {
        let session_id = "7c1e5a90-2d4b-4f6e-9a8c-b1d2e3f4a5b6";
        let response = AuthenticateResponse {
            session_id: session_id.to_string(),
            expires_at: "2026-01-01T00:00:00Z".to_string(),
            expires_in: 86400,
        };

        let rendered = format!("{response:?}");

        assert!(rendered.contains(r#"session_id: "7c1e5a90...""#), "{rendered}");
        assert!(rendered.contains("expires_in: 86400"), "{rendered}");
        assert!(!rendered.contains(session_id), "{rendered}");
    }

    #[tokio::test]
    async fn minting_a_session_logs_only_a_session_id_prefix() {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        let signing_key = SigningKey::from_bytes(&[23u8; 32]);
        let did = did_key(&signing_key);
        let state = DidAuthHandlerState {
            session_store: Arc::new(DidAuthSessionStore::new()),
            config: Arc::new(DidAuthAuthConfig {
                extraction: crate::source_auth::models::CredentialExtraction::HttpHeader {
                    field: "X-DID-Auth-Session".to_string(),
                },
                allowed_dids: vec![],
                challenge_ttl_seconds: None,
                session_ttl_seconds: None,
                audience: None,
                allowed_algorithms: vec![],
            }),
            surface_id: "surface-1".to_string(),
            variant_id: None,
            tenant_id: None,
        };
        let challenge = challenge::issue(
            &did,
            &crate::didauth::sessions::SessionView {
                surface_id: "surface-1",
                variant_id: None,
                tenant_id: None,
            },
            60,
            chrono::Utc::now(),
        );
        let request = AuthenticateRequest {
            challenge_response: signed_challenge(&signing_key, &did, &challenge),
            did,
            channel: None,
        };
        let logs = FormattedLogs::capture();

        let response = authenticate_handler(State(state), Json(request)).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let session_id = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let text = logs.text();
        assert!(text.contains("Minted DID Auth session"), "{text}");
        assert!(text.contains(&format!("session_id={}", loggable::secret(&session_id))), "{text}");
        assert!(!text.contains(&session_id), "{text}");
    }
    fn handler_state(surface: &str) -> DidAuthHandlerState {
        DidAuthHandlerState {
            session_store: Arc::new(DidAuthSessionStore::new()),
            config: Arc::new(DidAuthAuthConfig {
                extraction: crate::source_auth::models::CredentialExtraction::HttpHeader {
                    field: "X-DID-Auth-Session".to_string(),
                },
                allowed_dids: vec![],
                challenge_ttl_seconds: None,
                session_ttl_seconds: None,
                audience: None,
                allowed_algorithms: vec![],
            }),
            surface_id: surface.to_string(),
            variant_id: None,
            tenant_id: None,
        }
    }

    async fn challenge_for(
        state: &DidAuthHandlerState,
        did: &str,
    ) -> String {
        let response = challenge_handler(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                channel: None,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn authenticate_status(
        state: &DidAuthHandlerState,
        did: &str,
        challenge_response: String,
    ) -> StatusCode {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        authenticate_handler(
            State(state.clone()),
            Json(AuthenticateRequest {
                did: did.to_string(),
                challenge_response,
                channel: None,
            }),
        )
        .await
        .status()
    }

    #[tokio::test]
    async fn a_forged_answer_does_not_use_up_the_owners_challenge() {
        let key = SigningKey::from_bytes(&[41u8; 32]);
        let did = did_key(&key);
        let state = handler_state("surface-1");
        let challenge = challenge_for(&state, &did).await;

        let attacker = SigningKey::from_bytes(&[42u8; 32]);
        let forged = signed_challenge(&attacker, &did, &challenge);
        assert_eq!(authenticate_status(&state, &did, forged).await, StatusCode::UNAUTHORIZED);
        assert_eq!(authenticate_status(&state, &did, "garbage".to_string()).await, StatusCode::UNAUTHORIZED);

        let genuine = signed_challenge(&key, &did, &challenge);
        assert_eq!(authenticate_status(&state, &did, genuine).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_answered_challenge_cannot_be_answered_again() {
        let key = SigningKey::from_bytes(&[43u8; 32]);
        let did = did_key(&key);
        let state = handler_state("surface-1");
        let challenge = challenge_for(&state, &did).await;
        let answer = signed_challenge(&key, &did, &challenge);

        assert_eq!(authenticate_status(&state, &did, answer.clone()).await, StatusCode::OK);
        assert_eq!(authenticate_status(&state, &did, answer).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_challenge_issued_on_one_surface_is_not_answerable_on_another() {
        let key = SigningKey::from_bytes(&[44u8; 32]);
        let did = did_key(&key);
        let issuing = handler_state("surface-1");
        let challenge = challenge_for(&issuing, &did).await;
        let other = DidAuthHandlerState {
            surface_id: "surface-2".to_string(),
            ..issuing.clone()
        };

        let answer = signed_challenge(&key, &did, &challenge);
        assert_eq!(authenticate_status(&other, &did, answer.clone()).await, StatusCode::UNAUTHORIZED);
        assert_eq!(authenticate_status(&issuing, &did, answer).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_oversize_did_is_refused_a_challenge() {
        let state = handler_state("surface-1");
        let did = format!("did:example:{}", "a".repeat(MAX_DID_BYTES));
        let response = challenge_handler(State(state.clone()), Json(ChallengeRequest { did, channel: None })).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_second_challenge_for_the_same_did_does_not_spoil_the_first() {
        let key = SigningKey::from_bytes(&[45u8; 32]);
        let did = did_key(&key);
        let state = handler_state("surface-1");
        let first = challenge_for(&state, &did).await;
        for _ in 0..20 {
            challenge_for(&state, &did).await;
        }
        let answer = signed_challenge(&key, &did, &first);
        assert_eq!(authenticate_status(&state, &did, answer).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_answer_that_names_no_challenge_is_refused_before_the_did_is_looked_at() {
        let state = handler_state("surface-1");
        let did = "did:web:never-resolved.invalid";
        for answer in ["a.eyJ9.c", "a.e30.c", "garbage"] {
            assert_eq!(claimed_challenge(answer), None, "{answer} names a challenge");
            assert_eq!(authenticate_status(&state, did, answer.to_string()).await, StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn an_answer_to_a_challenge_the_gateway_never_issued_is_refused() {
        let key = SigningKey::from_bytes(&[46u8; 32]);
        let did = did_key(&key);
        let state = handler_state("surface-1");
        let made_up = signed_challenge(&key, &did, "an-invented-challenge");
        assert_eq!(authenticate_status(&state, &did, made_up).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_challenge_for_one_did_is_refused_when_answered_for_another() {
        let owner = SigningKey::from_bytes(&[47u8; 32]);
        let other = SigningKey::from_bytes(&[48u8; 32]);
        let state = handler_state("surface-1");
        let challenge = challenge_for(&state, &did_key(&owner)).await;
        let answer = signed_challenge(&other, &did_key(&other), &challenge);
        assert_eq!(authenticate_status(&state, &did_key(&other), answer).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_oversize_did_is_refused_an_authentication() {
        let state = handler_state("surface-1");
        let did = format!("did:example:{}", "a".repeat(MAX_DID_BYTES));
        assert_eq!(authenticate_status(&state, &did, "a.b.c".to_string()).await, StatusCode::BAD_REQUEST);
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn an_answer_refused_before_its_did_is_resolved_keeps_its_challenge() {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        let key = SigningKey::from_bytes(&[71u8; 32]);
        let did = did_key(&key);
        let state = handler_state("surface-1");
        let challenge = challenge_for(&state, &did).await;
        crate::didauth::verify::remember_failed_resolution(&did, &state.config);
        let request = AuthenticateRequest {
            challenge_response: signed_challenge(&key, &did, &challenge),
            did: did.clone(),
            channel: None,
        };

        let response = authenticate_handler(State(state.clone()), Json(request)).await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = response_json(response).await;
        assert_eq!(body["code"], "resolver_error");
        assert_eq!(body["details"], format!("DID Document resolution failed for {did}"));
        assert_eq!(
            state
                .session_store
                .answered_challenge_count(),
            0,
            "a refused answer used its challenge up"
        );
    }

    #[tokio::test]
    async fn a_listed_surface_refuses_an_unlisted_did_before_resolving_it() {
        let did = "did:web:unlisted.invalid".to_string();
        let mut state = handler_state("listed-surface");
        state.config = Arc::new(DidAuthAuthConfig {
            allowed_dids: vec!["did:example:listed".to_string()],
            ..(*state.config).clone()
        });
        let request = AuthenticateRequest {
            challenge_response: "a.b.c".to_string(),
            did,
            channel: None,
        };

        let response = authenticate_handler(State(state), Json(request)).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response_json(response).await["code"], "did_not_allowed");
    }

    #[tokio::test(start_paused = true)]
    async fn a_busy_resolver_refuses_an_answer_and_leaves_its_challenge_for_the_same_answer() {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        let key = SigningKey::from_bytes(&[83u8; 32]);
        let did = did_key(&key);
        let state = handler_state("surface-with-every-slot-held");
        let held =
            crate::didauth::verify::hold_every_slot_of_share(&SlotOwner::of(&state.surface_id, None), &state.config)
                .await;
        let challenge = challenge_for(&state, &did).await;
        let answer = || AuthenticateRequest {
            challenge_response: signed_challenge(&key, &did, &challenge),
            did: did.clone(),
            channel: None,
        };

        let busy = authenticate_handler(State(state.clone()), Json(answer())).await;

        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response_json(busy).await["code"], "resolver_busy");
        drop(held);
        let retried = authenticate_handler(State(state.clone()), Json(answer())).await;
        assert_eq!(retried.status(), StatusCode::OK);
        let replayed = authenticate_handler(State(state), Json(answer())).await;
        assert_eq!(replayed.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response_json(replayed).await["code"], "challenge_mismatch");
    }

    #[test]
    fn a_busy_resolver_is_503_and_a_remembered_failure_502() {
        assert_eq!(verify_status(&DidAuthVerifyError::ResolverBusy), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            verify_status(&DidAuthVerifyError::ResolverRecentlyFailed {
                did: "did:web:gone.example".to_string()
            }),
            StatusCode::BAD_GATEWAY
        );
    }
}
