//! STS HTTP surface: the RFC 8693 / RFC 7523 token endpoint, RFC 8414 discovery,
//! and the JWKS endpoint — plus the ports the endpoint depends on.
//!
//! The endpoint depends on three ports so the whole flow is unit-testable with
//! mocks (no live crypto or key material):
//! - [`StsSigner`] — issue (`iss`) and sign JWTs; production impl [`VcIssuerSigner`].
//! - [`StsSubjectVerifier`] — verify a JWT-shaped assertion; production impl
//!   [`JwtBearerSubjectVerifier`] (reuses `src/jwt_bearer`).
//! - [`StsClientRegistry`] — authenticate a client and load its managed
//!   connection; [`InMemoryStsClientRegistry`] for now (a persistent store lands
//!   with the dashboard in a later phase).

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form};
use base64::Engine as _;
use serde_json::{Value, json};

use crate::identity::VCIssuer;
use crate::source_auth::client_ip::{ClientIp, FromTrustedProxy};
use crate::sts::errors::StsError;
use crate::sts::id_jag::{IdJagParams, build_id_jag_claims, validate_id_jag};
use crate::sts::policy::{AllowAllPolicyEvaluator, GatewayPolicyEvaluator, StsPolicyEvaluator, build_policy_input};
use crate::sts::token_exchange::{
    AccessTokenParams, build_access_token_claims, ceiling_scopes, compose_delegation_chain, effective_ttl,
    extract_subject_and_act, parse_scope, resolve_scopes, validate_token_exchange,
};
use crate::sts::trust_check::{DisabledTrustChecker, ListenerTrustChecker, StsTrustChecker};
use crate::sts::types::{
    BEARER, GRANT_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE, ID_JAG_JWT_TYP, TOKEN_TYPE_ACCESS_TOKEN,
    TOKEN_TYPE_ID_JAG, TOKEN_TYPE_ID_TOKEN, TOKEN_TYPE_JWT, TOKEN_TYPE_N_A, TOKEN_TYPE_VP, TokenEndpointForm,
    TokenExchangeResponse, TokenType,
};

// ── Configuration ─────────────────────────────────────────────────────────────

/// The longest lifetime of an access token the STS issues.
pub const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 900;

/// `Retry-After` of a key set that cannot be read: how long a trust agent
/// client's circuit breaker stays open.
const JWKS_RETRY_AFTER_SECS: u64 = crate::vta::resilience::COOLDOWN.as_secs();

/// Runtime tuning for the STS.
#[derive(Debug, Clone)]
pub struct StsConfig {
    /// Default access-token TTL when the request does not constrain it.
    pub default_ttl_secs: u64,
    /// Hard cap on any issued access-token TTL.
    pub max_ttl_secs: u64,
    /// TTL for an issued ID-JAG (kept short — it is a single-use grant).
    pub id_jag_ttl_secs: u64,
    /// The gateway's configured public base URL (from the inbound listener
    /// `external_urls`). When set, RFC 8414 discovery advertises absolute
    /// endpoints under this origin — the only reliable source behind a
    /// terminating HTTP proxy/tunnel that rewrites `Host` to `127.0.0.1` and
    /// drops forwarding headers. `None` ⇒ derive from the request.
    pub public_base_url: Option<String>,
    /// The longest remaining lifetime an ID-JAG presented for redemption may
    /// have, in seconds.
    pub id_jag_max_lifetime_secs: u64,
    /// Token-endpoint throttle configuration.
    pub throttle: crate::config::types::TokenEndpointThrottleConfig,
    pub mcp_issuer: Option<crate::sts::mcp_profile::McpIssuerProfile>,
    pub mcp_replay: Option<Arc<crate::sts::replay::McpReplay>>,
}

impl Default for StsConfig {
    fn default() -> Self {
        Self {
            default_ttl_secs: 300,
            max_ttl_secs: MAX_ACCESS_TOKEN_TTL_SECS,
            id_jag_ttl_secs: 120,
            public_base_url: None,
            id_jag_max_lifetime_secs: 900,
            throttle: crate::config::types::TokenEndpointThrottleConfig::default(),
            mcp_issuer: None,
            mcp_replay: None,
        }
    }
}

/// A managed connection: what an authenticated client is permitted to request.
#[derive(Debug, Clone, Default)]
pub struct StsClientRecord {
    /// The connection's record id, which never changes: minted into every
    /// token as `connection_id`, so a renamed or reused `client_id` cannot
    /// carry a token to another connection.
    pub id: String,
    #[allow(dead_code)]
    pub client_id: String,
    /// The owning tenant; `None` for an appliance-global client.
    pub tenant_id: Option<String>,
    /// Allowed `audience`/`resource` targets. Empty ⇒ unrestricted.
    pub allowed_audiences: Vec<String>,
    /// Allowed scopes. Empty ⇒ unrestricted.
    pub allowed_scopes: Vec<String>,
    /// When true, an exchange without an `actor_token` mints an impersonation
    /// token (no `act`). When false (default), the authenticated client becomes
    /// the implicit actor — delegation by default.
    pub allow_impersonation: bool,
    /// Per-connection TTL cap (further capped by [`StsConfig::max_ttl_secs`]).
    pub max_ttl_secs: Option<u64>,
    /// Whether this client may obtain an ID-JAG (`requested_token_type=id-jag`).
    pub issue_id_jag: bool,
    /// Allowed subject-token type URNs. Empty ⇒ any supported subject type.
    pub allowed_subject_token_types: Vec<String>,
    /// Optional allowlist of accepted subject-token audiences (opt-in). Empty ⇒
    /// no `aud` check; when set, a JWT-shaped subject token's `aud` must match.
    pub allowed_subject_audiences: Vec<String>,
    /// Caller-leg Trust Check list evaluated on issuance (results surface to the
    /// gateway policy at `input.trust_check_results.caller[]`).
    pub trust_check_list: Vec<crate::trust_registry_verification::TrustCheckElement>,
}

// ── Ports ─────────────────────────────────────────────────────────────────────

/// Signs issued tokens and reports the issuer identifier.
#[async_trait::async_trait]
pub trait StsSigner: Send + Sync {
    /// The issuer (`iss`) identifier for minted tokens (the gateway DID).
    async fn issuer(&self) -> Result<String, StsError>;
    /// Sign a claim set into a compact JWS.
    async fn sign(
        &self,
        claims: &Value,
    ) -> Result<String, StsError>;

    async fn sign_mcp_access_token(
        &self,
        claims: &Value,
    ) -> Result<String, StsError> {
        self.sign(claims).await
    }
    /// Sign an ID-JAG claim set under the explicit `oauth-id-jag+jwt` JOSE `typ`
    /// header so a redeemer can reject a non-ID-JAG token (token confusion).
    async fn sign_id_jag(
        &self,
        claims: &Value,
    ) -> Result<String, StsError>;
    /// Public JWKS for external verification.
    async fn public_jwks(&self) -> Result<Value, StsError>;
}

/// A verified assertion's claims and the claim that names its subject: the
/// `principal_claim` of the JWT verification strategy that accepted it, or
/// `sub` for the gateway's own tokens and a verified presentation.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedAssertion {
    pub claims: Value,
    pub principal_claim: String,
    /// Verified against a key this gateway signs with or publishes, retired
    /// keys included. The one answer to "did this gateway issue it", shared by
    /// verification and by the exchange's refusal of self-issued tokens.
    pub issued_here: bool,
    /// The proofs of a verified presentation, claimed once before a token is
    /// minted; empty for a JWT.
    pub presented: crate::identity::ssi::vp_replay::Presented,
}

impl VerifiedAssertion {
    pub fn named_by_sub(claims: Value) -> Self {
        Self {
            claims,
            principal_claim: crate::jwt_bearer::models::DEFAULT_PRINCIPAL_CLAIM.to_string(),
            issued_here: false,
            presented: Default::default(),
        }
    }

    /// A token verified against this gateway's own keys.
    pub fn issued_by_this_gateway(claims: Value) -> Self {
        Self {
            issued_here: true,
            ..Self::named_by_sub(claims)
        }
    }
}

/// Verifies a JWT-shaped assertion for a client of `tenant_id` (`None` for an
/// appliance-global client) and returns its verified claims.
#[async_trait::async_trait]
pub trait StsSubjectVerifier: Send + Sync {
    async fn verify_jwt(
        &self,
        token: &str,
        tenant_id: Option<&str>,
    ) -> Result<VerifiedAssertion, StsError>;

    async fn verify_mcp_jwt(
        &self,
        token: &str,
        _profile: &crate::sts::mcp_profile::McpIssuerProfile,
        tenant_id: Option<&str>,
    ) -> Result<VerifiedAssertion, StsError> {
        self.verify_jwt(token, tenant_id)
            .await
    }
}

/// Verifies a Verifiable Presentation subject token and returns claims whose
/// `sub` is the cryptographically-proven subject DID, with the presentation's
/// proofs. The presentation must name this gateway's DID, or another DID of
/// the gateway, as its receiver.
#[async_trait::async_trait]
pub trait StsVpVerifier: Send + Sync {
    async fn verify_vp(
        &self,
        vp: &str,
    ) -> Result<VerifiedAssertion, StsError>;
}

/// The `error_description` of a VP `subject_token` that does not name this
/// gateway as its receiver.
const VP_RECEIVER_REFUSED: &str = "VP subject_token does not name this gateway as its receiver";

/// The `error_description` of a VP `subject_token` already used at this
/// gateway.
const VP_REPLAY_REFUSED: &str = "VP subject_token was already used";
const VP_PROOF_UNSUPPORTED: &str = "VP subject_token proof format is not supported";

/// The `error_description` of a VP `subject_token` that fails verification for
/// any reason other than its receiver; the reason is logged, not sent.
const VP_NOT_VERIFIED: &str = "VP subject_token could not be verified";

/// How many characters of a VP verification error the token exchange logs.
const VP_ERROR_LOG_MAX_CHARS: usize = 256;

/// The `error_description` of an ID-JAG already redeemed at this gateway.
const ID_JAG_ALREADY_REDEEMED: &str = "ID-JAG has already been redeemed";

/// Authenticates a client and loads its managed connection.
#[async_trait::async_trait]
pub trait StsClientRegistry: Send + Sync {
    async fn authenticate(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
    ) -> Result<StsClientRecord, StsError>;
}

// ── Production adapters ───────────────────────────────────────────────────────

/// [`StsSigner`] backed by the gateway [`CredentialAuthority`] port (EdDSA /
/// gateway key today; a VTA-backed authority later). Routing through the port
/// rather than `VCIssuer` directly is what lets the signing move to a VTA
/// without touching this call site.
pub struct VcIssuerSigner {
    pub authority: Arc<dyn crate::identity::authority::CredentialAuthority>,
}

#[async_trait::async_trait]
impl StsSigner for VcIssuerSigner {
    async fn issuer(&self) -> Result<String, StsError> {
        self.authority
            .issuer_did()
            .await
            .map_err(|e| StsError::ServerError(format!("issuer lookup failed: {e}")))
    }

    async fn sign(
        &self,
        claims: &Value,
    ) -> Result<String, StsError> {
        self.authority
            .sign_token(claims)
            .await
            .map_err(|e| StsError::ServerError(format!("token signing failed: {e}")))
    }

    async fn sign_id_jag(
        &self,
        claims: &Value,
    ) -> Result<String, StsError> {
        self.authority
            .sign_token_typ(claims, ID_JAG_JWT_TYP)
            .await
            .map_err(|e| StsError::ServerError(format!("token signing failed: {e}")))
    }

    async fn sign_mcp_access_token(
        &self,
        claims: &Value,
    ) -> Result<String, StsError> {
        self.authority
            .sign_token_typ(claims, "at+jwt")
            .await
            .map_err(|error| StsError::ServerError(format!("token signing failed: {error}")))
    }

    /// A key set that cannot be read is answered `503` with `Retry-After`,
    /// never an empty set: the signer is usually a trust agent that cannot be
    /// reached, and its client's circuit breaker opens for that long.
    async fn public_jwks(&self) -> Result<Value, StsError> {
        self.authority
            .issuer_jwks()
            .await
            .map_err(|e| {
                tracing::warn!(target: "sts_audit", error = %e, "the published token keys could not be read");
                StsError::TemporarilyUnavailable(
                    "the token signing keys cannot be read right now".to_string(),
                    Some(JWKS_RETRY_AFTER_SECS),
                )
            })
    }
}

/// [`StsSubjectVerifier`] backed by `src/jwt_bearer`. Resolves the verification
/// strategies the client may use for the token's (unverified) `iss` (see
/// [`strategies_for_client`]), then verifies the signature and standard claims.
pub struct JwtBearerSubjectVerifier {
    verifier: Arc<crate::jwt_bearer::JwtBearerVerifier>,
    strategies: Arc<dyn crate::jwt_bearer::JwtVerificationStrategyStorage>,
    /// Source of this gateway's own issuer DID + JWKS. A JWT whose `iss` is this
    /// gateway was signed with the gateway key, so it is verified against our own
    /// published JWKS — a gateway-issued ID-JAG can be redeemed on the loopback
    /// (issuer == resource AS) without an operator-configured self-trust strategy.
    ///
    /// This is the **same `CredentialAuthority` that mints tokens**, not
    /// the local issuer. The two must agree: minting takes `iss` from
    /// `authority.issuer_did()`, so resolving self-trust from anywhere else would
    /// make the gateway fail to recognise its own tokens the moment signing moved
    /// to a VTA — loopback ID-JAG redemption would break with "no verification
    /// strategy for issuer …".
    self_authority: Arc<dyn crate::identity::authority::CredentialAuthority>,
}

impl JwtBearerSubjectVerifier {
    pub fn new(
        verifier: Arc<crate::jwt_bearer::JwtBearerVerifier>,
        strategies: Arc<dyn crate::jwt_bearer::JwtVerificationStrategyStorage>,
        self_authority: Arc<dyn crate::identity::authority::CredentialAuthority>,
    ) -> Self {
        Self {
            verifier,
            strategies,
            self_authority,
        }
    }

    async fn verify_local_jwt(
        &self,
        token: &str,
        issuer: &str,
        jwks: &Value,
    ) -> Result<Value, StsError> {
        let strategy = gateway_self_trust_strategy(issuer, jwks)?;
        self.verifier
            .validate(token, &strategy, &[], crate::jwt_bearer::models::AudienceClaim::Aud)
            .await
            .map_err(|error| StsError::InvalidGrant(format!("assertion verification failed: {error}")))
    }
}

/// As `public_jwks` answers: keys that cannot be read
/// right now are a `503` with `Retry-After`.
fn jwks_unreadable(error: anyhow::Error) -> StsError {
    tracing::warn!(target: "sts_audit", error = %error, "the gateway's own token keys could not be read");
    StsError::TemporarilyUnavailable(
        "the token signing keys cannot be read right now".to_string(),
        Some(JWKS_RETRY_AFTER_SECS),
    )
}

fn has_keys(jwks: &Value) -> bool {
    jwks.get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| !keys.is_empty())
}

#[async_trait::async_trait]
impl StsSubjectVerifier for JwtBearerSubjectVerifier {
    async fn verify_jwt(
        &self,
        token: &str,
        tenant_id: Option<&str>,
    ) -> Result<VerifiedAssertion, StsError> {
        let iss = decode_unverified_issuer(token)
            .ok_or_else(|| StsError::InvalidGrant("assertion missing a readable iss claim".to_string()))?;

        // A JWT whose issuer is this gateway, or an issuer it signed as under an
        // earlier gateway-wide default, was signed with one of the gateway's own
        // keys. Verify it against our own published keys so a gateway-issued
        // ID-JAG can be redeemed on the loopback (issuer == resource AS) without
        // an operator-configured verification strategy for our own DID.
        //
        // A VTA-signed token claims the `did:key` of the key that signed it, or
        // for an ML-DSA-87 key the `did:webvh` the key is a method of, so a
        // surface mapped to its own key, or a key retired by a rotation, claims
        // a different issuer than the appliance's current one. It is still ours
        // when this gateway publishes a key of that DID.
        //
        // Either way only the keys of `iss` verify it, so no other published
        // key can sign as `iss`. Genuinely external issuers continue through
        // the strategy store below.
        //
        // NOTE: `enforce_self_issued_subject_claims` is deliberately *not*
        // applied here. It demands `aud == self_did`, which holds for a
        // loopback ID-JAG redemption but not for the legacy exchange of a
        // gateway-issued access token, whose audience is the resource —
        // see `sts_token_exchange.feature`, "An agent exchanges a token the
        // gateway issued without outliving the identity assertion". The
        // role-confusion case that rule targets is already refused by
        // `reject_self_issued` on the exchange path, which knows the role
        // the token is being presented in; this verifier does not.
        let ours = self
            .self_authority
            .issuer_did()
            .await
            .is_ok_and(|self_did| self_did == iss)
            || self
                .self_authority
                .earlier_issuer_dids()
                .await
                .contains(&iss);
        let keys = if ours {
            Some(
                self.self_authority
                    .issuer_jwks_of(&iss)
                    .await
                    .map_err(jwks_unreadable)?,
            )
        } else if iss.starts_with("did:key:") || iss.starts_with("did:webvh:") {
            self.self_authority
                .issuer_jwks_of(&iss)
                .await
                .ok()
                .filter(has_keys)
        } else {
            None
        };
        if let Some(jwks) = keys {
            return self
                .verify_local_jwt(token, &iss, &jwks)
                .await
                .map(VerifiedAssertion::issued_by_this_gateway);
        }

        let strategies = self
            .strategies
            .list()
            .await
            .map_err(|e| StsError::ServerError(format!("strategy store error: {e}")))?;
        verify_with_client_strategies(&self.verifier, strategies, token, &iss, tenant_id).await
    }

    async fn verify_mcp_jwt(
        &self,
        token: &str,
        profile: &crate::sts::mcp_profile::McpIssuerProfile,
        tenant_id: Option<&str>,
    ) -> Result<VerifiedAssertion, StsError> {
        profile.validate()?;
        if decode_unverified_issuer(token).as_deref() == Some(profile.issuer.as_str()) {
            let jwks = self
                .self_authority
                .issuer_jwks()
                .await
                .map_err(jwks_unreadable)?;
            return self
                .verify_local_jwt(token, &profile.issuer, &jwks)
                .await
                .map(VerifiedAssertion::named_by_sub);
        }
        self.verify_jwt(token, tenant_id)
            .await
    }
}

/// The strategies a client of `tenant_id` may verify an `issuer`'s tokens with: its
/// tenant's own strategies for that issuer or, when the tenant has none, the
/// appliance-global ones. An appliance-global client uses only appliance-global
/// strategies, so no tenant can shadow another tenant's issuer, or the appliance's.
fn strategies_for_client(
    strategies: Vec<crate::jwt_bearer::models::JwtVerificationStrategy>,
    issuer: &str,
    tenant_id: Option<&str>,
) -> Vec<crate::jwt_bearer::models::JwtVerificationStrategy> {
    let (own, global): (Vec<_>, Vec<_>) = strategies
        .into_iter()
        .filter(|strategy| strategy.expected_issuer == issuer)
        .filter(|strategy| crate::tenancy::can_reference(tenant_id, strategy.tenant_id.as_deref()))
        .partition(|strategy| strategy.tenant_id.is_some());
    if own.is_empty() {
        global
    } else {
        own
    }
}

/// Verifies `token` with the strategies from [`strategies_for_client`] and
/// returns the claims of the first that accepts it, named by that strategy's
/// principal claim. An issuer names callers by one claim in a tenant scope, so
/// when the candidate strategies are configured with different claims, as
/// while a surface moves to a new strategy before the old one is deleted, the
/// token is refused before any is tried: the subject never depends on which
/// strategy is tried first or whose keys could be fetched. A strategy whose
/// stored claim names no caller accepts nothing.
async fn verify_with_client_strategies(
    verifier: &crate::jwt_bearer::JwtBearerVerifier,
    strategies: Vec<crate::jwt_bearer::models::JwtVerificationStrategy>,
    token: &str,
    issuer: &str,
    tenant_id: Option<&str>,
) -> Result<VerifiedAssertion, StsError> {
    let mut failure = None;
    let mut candidates = Vec::new();
    for strategy in strategies_for_client(strategies, issuer, tenant_id) {
        match strategy.principal_claim_name() {
            Ok(claim) => {
                let claim = claim.to_string();
                candidates.push((strategy, claim));
            }
            Err(error) => failure = Some(error),
        }
    }
    if candidates
        .iter()
        .any(|(_, claim)| *claim != candidates[0].1)
    {
        let named: Vec<(&str, &str)> = candidates
            .iter()
            .map(|(strategy, claim)| (strategy.id.as_str(), claim.as_str()))
            .collect();
        tracing::warn!(
            issuer = %issuer,
            strategies = ?named,
            "JWT verification strategies for one issuer name callers by different claims; refusing the assertion"
        );
        return Err(StsError::InvalidGrant(
            "the verification strategies for this issuer name callers by different claims; an issuer names \
             callers by one claim in a tenant"
                .to_string(),
        ));
    }
    for (strategy, principal_claim) in candidates {
        match verifier
            .validate(token, &strategy, &[], crate::jwt_bearer::models::AudienceClaim::Aud)
            .await
        {
            Ok(claims) => {
                return Ok(VerifiedAssertion {
                    claims,
                    principal_claim,
                    issued_here: false,
                    presented: Default::default(),
                });
            }
            Err(error) => failure = Some(error),
        }
    }
    Err(match failure {
        Some(error) => StsError::InvalidGrant(format!("assertion verification failed: {error}")),
        None => StsError::InvalidGrant(format!("no verification strategy for issuer {issuer}")),
    })
}

/// A [`StsSubjectVerifier`] that always fails closed. Used when no JWT
/// verification strategy backend is available so the endpoints still mount and
/// respond safely (subject verification returns `invalid_grant`).
pub struct DisabledSubjectVerifier;
#[async_trait::async_trait]
impl StsSubjectVerifier for DisabledSubjectVerifier {
    async fn verify_jwt(
        &self,
        _token: &str,
        _tenant_id: Option<&str>,
    ) -> Result<VerifiedAssertion, StsError> {
        Err(StsError::InvalidGrant("subject token verification is not configured on this gateway".to_string()))
    }
}

/// [`StsVpVerifier`] backed by the gateway [`VCIssuer`]. Cryptographically
/// verifies the presentation and returns a claims object whose `sub` is the
/// proven `credentialSubject.id` (falling back to the holder DID), plus the
/// verified issuer DID as `identity_issuer_did`.
pub struct VcIssuerVpVerifier {
    pub vc_issuer: Arc<VCIssuer>,
}

#[async_trait::async_trait]
impl StsVpVerifier for VcIssuerVpVerifier {
    async fn verify_vp(
        &self,
        vp: &str,
    ) -> Result<VerifiedAssertion, StsError> {
        let receivers = crate::identity::ExpectedReceivers::named(
            self.vc_issuer
                .gateway_dids()
                .await,
        );
        let verified = self
            .vc_issuer
            .verify_agent_presentation_for_receivers(vp, &receivers)
            .await
            .map_err(|e| {
                crate::identity::ssi::vp_replay::track_verify_refusal(crate::identity::ssi::vp_replay::FLOW_STS, &e);
                if e.is::<crate::identity::VpDomainRefusal>() {
                    tracing::warn!(error = %e, "STS: VP subject_token refused");
                    StsError::InvalidGrant(VP_RECEIVER_REFUSED.to_string())
                } else {
                    let error: String = format!("{e:#}")
                        .chars()
                        .take(VP_ERROR_LOG_MAX_CHARS)
                        .collect();
                    tracing::warn!(error = %error, "STS: VP subject_token could not be verified");
                    StsError::InvalidGrant(VP_NOT_VERIFIED.to_string())
                }
            })?;
        let sub = verified
            .subject_id
            .clone()
            .unwrap_or_else(|| verified.holder_did.clone());
        let mut claims = serde_json::Map::new();
        claims.insert("sub".to_string(), Value::String(sub));
        if let Some(issuer) = verified.issuer_did {
            claims.insert("identity_issuer_did".to_string(), Value::String(issuer));
        }
        Ok(VerifiedAssertion {
            presented: verified.presented,
            ..VerifiedAssertion::named_by_sub(Value::Object(claims))
        })
    }
}

/// A [`StsVpVerifier`] that fails closed when VP verification is unavailable.
#[allow(dead_code)]
pub struct DisabledVpVerifier;

#[async_trait::async_trait]
impl StsVpVerifier for DisabledVpVerifier {
    async fn verify_vp(
        &self,
        _vp: &str,
    ) -> Result<VerifiedAssertion, StsError> {
        Err(StsError::UnsupportedTokenType(
            "Verifiable Presentation subject tokens are not configured on this gateway".to_string(),
        ))
    }
}

/// A simple in-memory client registry. Managed connections are supplied at
/// construction; a persistent, dashboard-managed store lands in a later phase.
#[derive(Default)]
pub struct InMemoryStsClientRegistry {
    clients: HashMap<String, (Option<String>, StsClientRecord)>,
}

impl InMemoryStsClientRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a client. `secret = None` marks a public client (no secret check).
    #[allow(dead_code)]
    pub fn with_client(
        mut self,
        secret: Option<String>,
        record: StsClientRecord,
    ) -> Self {
        self.clients
            .insert(record.client_id.clone(), (secret, record));
        self
    }
}

#[async_trait::async_trait]
impl StsClientRegistry for InMemoryStsClientRegistry {
    async fn authenticate(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
    ) -> Result<StsClientRecord, StsError> {
        let (expected_secret, record) = self
            .clients
            .get(client_id)
            .ok_or_else(|| StsError::InvalidClient("unknown client".to_string()))?;
        match expected_secret {
            Some(expected) => {
                let ok = client_secret
                    .map(|s| constant_time_eq(s, expected))
                    .unwrap_or(false);
                if ok {
                    Ok(record.clone())
                } else {
                    Err(StsError::InvalidClient("invalid client credentials".to_string()))
                }
            }
            None => Ok(record.clone()),
        }
    }
}

// ── State ─────────────────────────────────────────────────────────────────────

/// Axum state for the STS routes.
#[derive(Clone)]
pub struct StsState {
    pub signer: Arc<dyn StsSigner>,
    pub verifier: Arc<dyn StsSubjectVerifier>,
    pub vp_verifier: Arc<dyn StsVpVerifier>,
    pub clients: Arc<dyn StsClientRegistry>,
    /// Policy gate: authorizes each issuance against gateway OPA before minting.
    pub policy: Arc<dyn StsPolicyEvaluator>,
    /// Trust Check: runs a client's `trust_check_list` and merges the verdict
    /// into the OPA input at `input.trust_check_results.caller[]` before the gate.
    pub trust_checker: Arc<dyn StsTrustChecker>,
    /// Single-use store: rejects a replayed ID-JAG within its validity window.
    /// Without one, no ID-JAG is redeemed.
    pub replay: Option<Arc<crate::storage::single_use::SingleUseStore>>,
    /// Throttle: bounds repeated attempts per client id per source, and per source.
    pub throttle: Arc<crate::sts::throttle::TokenEndpointThrottle>,
    /// Which tenants declare an MCP resource, checked before minting for it.
    pub resource_owners: Arc<dyn crate::sts::resource_owners::StsResourceOwners>,
    pub config: StsConfig,
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────

/// `POST /oauth2/token` — RFC 8693 token exchange and RFC 7523 ID-JAG redemption.
pub async fn token_endpoint(
    State(state): State<StsState>,
    client_ip: Option<Extension<ClientIp>>,
    trusted_proxy: Option<Extension<FromTrustedProxy>>,
    headers: HeaderMap,
    Form(form): Form<TokenEndpointForm>,
) -> Response {
    serve_token_endpoint(&state, Caller::from_extensions(client_ip, trusted_proxy), &headers, form, None).await
}

pub async fn mcp_token_endpoint(
    State(state): State<StsState>,
    client_ip: Option<Extension<ClientIp>>,
    trusted_proxy: Option<Extension<FromTrustedProxy>>,
    headers: HeaderMap,
    crate::sts::mcp_profile::McpTokenForm(form): crate::sts::mcp_profile::McpTokenForm,
) -> Response {
    let Some(profile) = state
        .config
        .mcp_issuer
        .as_ref()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_token_endpoint(&state, Caller::from_extensions(client_ip, trusted_proxy), &headers, form, Some(profile)).await
}

/// The caller as [`crate::source_auth::client_ip`] resolved it: forwarded headers count only
/// from `client_ip.trusted_proxies`.
#[derive(Debug, Clone, Copy)]
struct Caller {
    ip: Option<std::net::IpAddr>,
    from_trusted_proxy: bool,
}

impl Caller {
    fn from_extensions(
        client_ip: Option<Extension<ClientIp>>,
        trusted_proxy: Option<Extension<FromTrustedProxy>>,
    ) -> Self {
        Self {
            ip: client_ip.map(|Extension(ClientIp(ip))| ip),
            from_trusted_proxy: trusted_proxy.is_some(),
        }
    }

    /// Whether this caller's lockout should name `client_ip.trusted_proxies`: behind a load
    /// balancer that is not listed there, every caller shares the balancer's address and so its
    /// limits.
    fn lockout_needs_proxy_hint(
        self,
        locked_out: bool,
    ) -> bool {
        locked_out && self.ip.is_some() && !self.from_trusted_proxy
    }
}

const LOCKOUT_PROXY_HINT: &str = "STS token endpoint locked out a caller after repeated attempts; if a load \
                                  balancer or proxy forwards callers to the gateway, list it in \
                                  client_ip.trusted_proxies, or every caller it forwards shares this limit";

/// Counts one token-endpoint attempt, and logs [`LOCKOUT_PROXY_HINT`] when it locks out a
/// caller that did not come through a trusted proxy.
fn record_attempt(
    state: &StsState,
    client_id: Option<&str>,
    caller: Caller,
    now: u64,
) {
    state
        .throttle
        .record(client_id, caller.ip, now);
    let locked_out = state
        .throttle
        .retry_after(client_id, caller.ip, now)
        .is_some();
    if caller.lockout_needs_proxy_hint(locked_out) {
        tracing::warn!("{LOCKOUT_PROXY_HINT}");
    }
}

async fn serve_token_endpoint(
    state: &StsState,
    caller: Caller,
    headers: &HeaderMap,
    form: TokenEndpointForm,
    profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>,
) -> Response {
    let grant = grant_label(form.grant_type.as_deref());
    let started = std::time::Instant::now();

    // Throttle: reject a client / source that is over its configured limit.
    let throttle_client = resolve_client_credentials(headers, &form).0;
    let throttle_now = now_secs();
    if let Some(retry_after) = state
        .throttle
        .retry_after(throttle_client.as_deref(), caller.ip, throttle_now)
    {
        crate::metrics::backends::prometheus::track_sts_token_exchange(
            grant,
            "denied",
            started
                .elapsed()
                .as_secs_f64(),
        );
        return throttled_response(retry_after);
    }

    match dispatch_with_profile(state, headers, form, profile).await {
        Ok(resp) => {
            if !state
                .throttle
                .failed_attempts_only()
            {
                record_attempt(state, throttle_client.as_deref(), caller, throttle_now);
            }
            crate::metrics::backends::prometheus::track_sts_token_exchange(
                grant,
                "ok",
                started
                    .elapsed()
                    .as_secs_f64(),
            );
            let mut response = (StatusCode::OK, axum::Json(resp)).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
            response
        }
        Err(e) => {
            if !state
                .throttle
                .failed_attempts_only()
                || matches!(e, StsError::InvalidClient(_))
            {
                record_attempt(state, throttle_client.as_deref(), caller, throttle_now);
            }
            // A server fault or a store that cannot record (`503`) is `error`;
            // every client-side rejection (bad client, policy/target/scope/grant
            // denial, a client over its limit, malformed request) is `denied`.
            let result = if matches!(e, StsError::ServerError(_) | StsError::TemporarilyUnavailable(..)) {
                "error"
            } else {
                "denied"
            };
            crate::metrics::backends::prometheus::track_sts_token_exchange(
                grant,
                result,
                started
                    .elapsed()
                    .as_secs_f64(),
            );
            e.into_response()
        }
    }
}

/// `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata.
pub async fn authorization_server_metadata(
    State(state): State<StsState>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    trusted_proxy: Option<Extension<FromTrustedProxy>>,
    headers: HeaderMap,
) -> Response {
    let issuer = state
        .signer
        .issuer()
        .await
        .unwrap_or_default();
    // RFC 8414 requires absolute URLs. Prefer the operator-configured public
    // base (scheme + authority from the inbound `external_urls`): behind a
    // terminating HTTP proxy/tunnel the request carries neither the public host
    // (`Host` is the internal `127.0.0.1`) nor the public scheme, and forwarding
    // headers may be absent. Fall back to request-derived host/scheme, then to
    // relative paths.
    let base = compose_configured_base(
        state
            .config
            .public_base_url
            .as_deref(),
        uri.path(),
    )
    .or_else(|| metadata_base_url(&headers, uri.path(), trusted_proxy.is_some()));
    let token_endpoint = match &base {
        Some(base) => format!("{base}/oauth2/token"),
        None => "/oauth2/token".to_string(),
    };
    let jwks_uri = match &base {
        Some(base) => format!("{base}/oauth2/jwks.json"),
        None => "/oauth2/jwks.json".to_string(),
    };
    axum::Json(json!({
        "issuer": issuer,
        "token_endpoint": token_endpoint,
        "jwks_uri": jwks_uri,
        "grant_types_supported": [GRANT_TYPE_TOKEN_EXCHANGE, GRANT_TYPE_JWT_BEARER],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "subject_token_types_supported": [TOKEN_TYPE_JWT, TOKEN_TYPE_ID_TOKEN, TOKEN_TYPE_ID_JAG, TOKEN_TYPE_VP],
        "requested_token_types_supported": [TOKEN_TYPE_ACCESS_TOKEN, TOKEN_TYPE_JWT, TOKEN_TYPE_ID_JAG],
    }))
    .into_response()
}

/// Derive the absolute base URL for the RFC 8414 metadata endpoints from the
/// request, so `token_endpoint` / `jwks_uri` are absolute and reflect the actual
/// mount prefix (e.g. `/api`).
///
/// From a trusted proxy (`from_trusted_proxy`), the public host is resolved from
/// the forwarded value first — `X-Forwarded-Host`, then the RFC 7239
/// `Forwarded host=` directive — and only falls back to the request `Host` when
/// neither is present, since behind a terminating proxy or tunnel the direct
/// `Host` is the gateway's *internal* address (e.g. `127.0.0.1:8080`). The scheme
/// comes from `X-Forwarded-Proto`, then `Forwarded proto=`, else defaults to
/// `https`. Any other caller's forwarded headers are ignored: its `Host` and
/// `https` are used. Returns `None` when no host can be resolved, in which case
/// the caller falls back to relative paths.
fn metadata_base_url(
    headers: &HeaderMap,
    request_path: &str,
    from_trusted_proxy: bool,
) -> Option<String> {
    let prefix = metadata_mount_prefix(request_path)?;
    let forwarded = |header_name: &str, directive: &str| {
        from_trusted_proxy
            .then(|| first_forwarded_token(headers, header_name).or_else(|| forwarded_directive(headers, directive)))
            .flatten()
    };
    let host = forwarded("x-forwarded-host", "host")
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())?;
    let scheme = forwarded("x-forwarded-proto", "proto").unwrap_or_else(|| "https".to_string());
    Some(format!("{scheme}://{host}{prefix}"))
}

/// The first comma-separated, trimmed token of a header (e.g. the client-most
/// entry of `X-Forwarded-Host: public.example, inner.internal`). `None` when the
/// header is absent, non-ASCII, or empty.
fn first_forwarded_token(
    headers: &HeaderMap,
    name: &str,
) -> Option<String> {
    let raw = headers
        .get(name)?
        .to_str()
        .ok()?;
    let token = raw.split(',').next()?.trim();
    (!token.is_empty()).then(|| token.to_string())
}

/// Extract a directive (`host` / `proto`) from the first element of an RFC 7239
/// `Forwarded` header, stripping optional quoting. `None` when absent or empty.
fn forwarded_directive(
    headers: &HeaderMap,
    directive: &str,
) -> Option<String> {
    let raw = headers
        .get("forwarded")?
        .to_str()
        .ok()?;
    for pair in raw
        .split(',')
        .next()?
        .split(';')
    {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next()?.trim();
        if key.eq_ignore_ascii_case(directive) {
            let val = kv
                .next()?
                .trim()
                .trim_matches('"')
                .trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// The mount prefix of a discovery request — the path with the well-known suffix
/// stripped (e.g. `/api` for `/api/.well-known/oauth-authorization-server`, or
/// `""` for a root mount). `None` when the path is not the discovery route.
fn metadata_mount_prefix(request_path: &str) -> Option<&str> {
    request_path.strip_suffix("/.well-known/oauth-authorization-server")
}

/// Compose the absolute metadata base from the operator-configured public base
/// URL and the request mount prefix, e.g. `https://gw.example` + `/api` ⇒
/// `https://gw.example/api`. Only the base's origin (scheme + authority) is
/// used, so a stray path in `external_urls` never leaks into the endpoints.
/// `None` when no base is configured or it cannot be parsed.
fn compose_configured_base(
    public_base: Option<&str>,
    request_path: &str,
) -> Option<String> {
    let prefix = metadata_mount_prefix(request_path)?;
    let origin = configured_origin(public_base?)?;
    Some(format!("{origin}{prefix}"))
}

/// Extract the origin (`scheme://authority`) from a configured public base URL,
/// discarding any path/query so it composes cleanly with the mount prefix.
fn configured_origin(base: &str) -> Option<String> {
    let url = url::Url::parse(base.trim()).ok()?;
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
        None => format!("{}://{}", url.scheme(), host),
    })
}

/// `GET /oauth2/jwks.json` — public keys for verifying issued tokens.
pub async fn jwks_endpoint(State(state): State<StsState>) -> Response {
    match state
        .signer
        .public_jwks()
        .await
    {
        Ok(jwks) => axum::Json(jwks).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Build the STS sub-router with its own state: `POST /oauth2/token`,
/// `GET /oauth2/jwks.json`, and `GET /.well-known/oauth-authorization-server`.
///
/// When a JWKS client and strategy store are both available the subject-token
/// verifier is wired to `src/jwt_bearer`; otherwise a fail-closed verifier is
/// used so the endpoints still mount and respond safely. The client registry is
/// injected so a persistent, dashboard-managed store can replace the in-memory
/// one without touching this wiring. When a gateway policy manager is provided,
/// every issuance is authorized against the gateway OPA policy before minting;
/// otherwise issuance proceeds under the static managed-connection allowlists.
pub fn build_sts_router(
    vc_issuer: Arc<VCIssuer>,
    signing_authority: Arc<dyn crate::identity::authority::CredentialAuthority>,
    jwks_client: Option<Arc<crate::jwt_bearer::JwksClient>>,
    strategy_store: Option<Arc<dyn crate::jwt_bearer::JwtVerificationStrategyStorage>>,
    client_store: Option<Arc<dyn crate::sts::store::StsClientStorage>>,
    secrets_store: Option<Arc<dyn crate::secrets::SecretsStore>>,
    gateway_policy_manager: Option<Arc<crate::policies::GatewayPolicyManager>>,
    trust_registry_listener_manager: Option<Arc<crate::trust_registries::TrustRegistryListenerManager>>,
    resource_owners: Arc<dyn crate::sts::resource_owners::StsResourceOwners>,
    config: StsConfig,
) -> axum::Router {
    let verifier: Arc<dyn StsSubjectVerifier> = match (jwks_client, strategy_store) {
        (Some(jwks), Some(store)) => {
            let jwt_verifier = Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(jwks));
            // Self-trust resolves from the **signing** authority, so the gateway
            // recognises its own tokens whichever backend minted them.
            Arc::new(JwtBearerSubjectVerifier::new(jwt_verifier, store, Arc::clone(&signing_authority)))
        }
        _ => Arc::new(DisabledSubjectVerifier),
    };
    // VP verification stays on the local issuer by design: it is a public-key
    // operation with no secret, so it needs no VTA hop.
    let vp_verifier: Arc<dyn StsVpVerifier> = Arc::new(VcIssuerVpVerifier { vc_issuer: vc_issuer.clone() });
    let clients: Arc<dyn StsClientRegistry> = match (client_store, secrets_store) {
        (Some(store), Some(secrets)) => Arc::new(crate::sts::store::StoreBackedClientRegistry::new(store, secrets)),
        _ => Arc::new(InMemoryStsClientRegistry::new()),
    };
    let policy: Arc<dyn StsPolicyEvaluator> = match gateway_policy_manager {
        Some(manager) => Arc::new(GatewayPolicyEvaluator::new(manager)),
        None => Arc::new(AllowAllPolicyEvaluator),
    };
    let trust_checker: Arc<dyn StsTrustChecker> = match trust_registry_listener_manager {
        Some(manager) => Arc::new(ListenerTrustChecker::new(manager)),
        None => Arc::new(DisabledTrustChecker),
    };
    let replay = crate::storage::single_use::global().ok();
    let throttle = Arc::new(crate::sts::throttle::TokenEndpointThrottle::from_config(&config.throttle));
    let state = StsState {
        signer: Arc::new(VcIssuerSigner { authority: signing_authority }),
        verifier,
        vp_verifier,
        clients,
        policy,
        trust_checker,
        replay,
        throttle,
        resource_owners,
        config,
    };
    let mut router = axum::Router::new()
        .route("/oauth2/token", axum::routing::post(token_endpoint))
        .route("/oauth2/jwks.json", axum::routing::get(jwks_endpoint))
        .route("/.well-known/oauth-authorization-server", axum::routing::get(authorization_server_metadata));
    if state
        .config
        .mcp_issuer
        .is_some()
    {
        router = router
            .route("/oauth2/mcp/token", axum::routing::post(mcp_token_endpoint))
            .route("/oauth2/mcp/jwks.json", axum::routing::get(jwks_endpoint));
    }
    router.with_state(state)
}

// ── Core flow (testable, returns a typed result) ──────────────────────────────

#[cfg(test)]
async fn dispatch(
    state: &StsState,
    headers: &HeaderMap,
    form: TokenEndpointForm,
) -> Result<TokenExchangeResponse, StsError> {
    dispatch_with_profile(state, headers, form, None).await
}

async fn dispatch_with_profile(
    state: &StsState,
    headers: &HeaderMap,
    form: TokenEndpointForm,
    profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>,
) -> Result<TokenExchangeResponse, StsError> {
    match form.grant_type.as_deref() {
        Some(GRANT_TYPE_TOKEN_EXCHANGE) => handle_token_exchange(state, headers, form, profile).await,
        Some(GRANT_TYPE_JWT_BEARER) => handle_jwt_bearer(state, headers, form, profile).await,
        Some(other) => Err(StsError::UnsupportedGrantType(other.to_string())),
        None => Err(StsError::InvalidRequest("grant_type is required".to_string())),
    }
}

async fn handle_token_exchange(
    state: &StsState,
    headers: &HeaderMap,
    form: TokenEndpointForm,
    profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>,
) -> Result<TokenExchangeResponse, StsError> {
    let req = validate_token_exchange(&form)?;

    let (client_id, client_secret) = resolve_client_credentials(headers, &form);
    let client_id = client_id.ok_or_else(|| StsError::InvalidClient("client authentication required".to_string()))?;
    let record = state
        .clients
        .authenticate(&client_id, client_secret.as_deref())
        .await?;

    let presented_type = if declares_id_jag_typ(&req.subject_token) {
        TokenType::IdJag
    } else {
        req.subject_token_type
    };
    if !record
        .allowed_subject_token_types
        .is_empty()
        && !record
            .allowed_subject_token_types
            .iter()
            .any(|t| t == presented_type.as_urn())
    {
        return Err(StsError::UnauthorizedClient(format!(
            "client may not present subject_token_type {}",
            presented_type.as_urn()
        )));
    }

    // The client declares `subject_token_type`, so an ID-JAG sent as `jwt` or
    // `id_token` is recognised by its JOSE `typ`: exchanging it here would mint
    // tokens without consuming the single-use grant on the jwt-bearer path.
    if profile.is_some()
        && (!matches!(req.subject_token_type, TokenType::Jwt | TokenType::IdToken)
            || declares_id_jag_typ(&req.subject_token))
    {
        return Err(StsError::UnsupportedTokenType(
            "MCP exchange accepts JWT or ID-token subjects; redeem ID-JAG through jwt-bearer".into(),
        ));
    }
    let gateway_did = state.signer.issuer().await?;
    let VerifiedAssertion {
        claims: subject_claims,
        principal_claim: subject_claim,
        issued_here: subject_issued_here,
        mut presented,
    } = verify_assertion(state, req.subject_token_type, &req.subject_token, profile, record.tenant_id.as_deref())
        .await?;
    let mut assertion_expiry = None;
    if req
        .subject_token_type
        .is_jwt_shaped()
    {
        reject_self_issued(
            state,
            &gateway_did,
            profile,
            "subject",
            &req.subject_token,
            &subject_claims,
            subject_issued_here,
        )?;
        if let Some(profile) = profile {
            if record
                .allowed_subject_audiences
                .is_empty()
            {
                return Err(StsError::UnauthorizedClient(
                    "MCP exchange requires explicit subject-token audiences".into(),
                ));
            }
            assertion_expiry = Some(profile.validate_subject(&subject_claims, &subject_claim, now_secs())?);
        } else {
            assertion_expiry = claimed_expiry(&subject_claims);
        }
        enforce_subject_audience(&record, &subject_claims)?;
    }
    let (subject_sub, subject_act) = extract_subject_and_act(&subject_claims, &subject_claim);
    let subject_sub =
        subject_sub.ok_or_else(|| StsError::InvalidGrant("subject_token names no subject".to_string()))?;
    let subject_sub = match profile {
        Some(profile) => profile.bound_subject(&subject_claims, &subject_claim)?,
        None => subject_sub,
    };

    let actor_sub: Option<String> = match (&req.actor_token, req.actor_token_type) {
        (Some(actor_token), Some(actor_type)) => {
            if profile.is_some()
                && (!matches!(actor_type, TokenType::Jwt | TokenType::IdToken) || declares_id_jag_typ(actor_token))
            {
                return Err(StsError::UnsupportedTokenType(
                    "MCP exchange accepts JWT or ID-token actors; redeem ID-JAG through jwt-bearer".into(),
                ));
            }
            let VerifiedAssertion {
                claims: actor_claims,
                principal_claim: actor_claim,
                issued_here: actor_issued_here,
                presented: actor_presented,
            } = verify_assertion(state, actor_type, actor_token, profile, record.tenant_id.as_deref()).await?;
            presented.add(&actor_presented);
            if actor_type.is_jwt_shaped() {
                reject_self_issued(
                    state,
                    &gateway_did,
                    profile,
                    "actor",
                    actor_token,
                    &actor_claims,
                    actor_issued_here,
                )?;
                let actor_expiry = match profile {
                    Some(profile) => {
                        let expiry = profile.validate_subject(&actor_claims, &actor_claim, now_secs())?;
                        enforce_subject_audience(&record, &actor_claims)?;
                        Some(expiry)
                    }
                    None => claimed_expiry(&actor_claims),
                };
                if let Some(actor_expiry) = actor_expiry {
                    assertion_expiry = Some(assertion_expiry.map_or(actor_expiry, |expiry| expiry.min(actor_expiry)));
                }
            }
            let (asub, _) = extract_subject_and_act(&actor_claims, &actor_claim);
            Some(asub.ok_or_else(|| StsError::InvalidGrant("actor_token names no subject".to_string()))?)
        }
        _ if !record.allow_impersonation => Some(client_id.clone()),
        _ => None,
    };

    let issuer = match profile {
        Some(profile) => profile.issuer.clone(),
        None => gateway_did,
    };
    let mcp_resource = profile
        .map(|profile| {
            profile.requested_resource(
                req.resource.as_deref(),
                req.audience.as_deref(),
                req.requested_token_type == TokenType::IdJag,
            )
        })
        .transpose()?;
    let audience = if let (Some(profile), Some(resource)) = (profile, &mcp_resource) {
        profile.authorize_resource(&record, resource, &req.scopes)?;
        crate::sts::resource_owners::ensure_client_may_target(
            state.resource_owners.as_ref(),
            record.tenant_id.as_deref(),
            resource,
        )
        .await?;
        Some(if req.requested_token_type == TokenType::IdJag {
            issuer.clone()
        } else {
            resource.clone()
        })
    } else {
        let audience = req
            .audience
            .clone()
            .or_else(|| req.resource.clone());
        enforce_audience_and_ownership(state, &record, audience.as_deref(), &issuer).await?;
        audience
    };

    let scopes = resolve_scopes(&req.scopes, &record.allowed_scopes)?;

    // Gate issuance on gateway OPA policy — the same engine that gates proxy
    // traffic — before any token is minted. A configured Trust Check list is
    // evaluated first and its verdict merged into `input.trust_check_results`
    // so the policy can allow/deny on a recognition/authorization result.
    let mut policy_input = build_policy_input(
        "token_exchange",
        &client_id,
        &subject_sub,
        actor_sub.as_deref(),
        audience.as_deref(),
        &scopes,
        req.requested_token_type
            .as_urn(),
    );
    if let Some(resource) = &mcp_resource {
        policy_input["sts"]["resource"] = json!(resource);
        policy_input["sts"]["issuer"] = json!(issuer);
    }
    if let Some(results) = state
        .trust_checker
        .evaluate(&client_id, record.tenant_id.as_deref(), &policy_input, &record.trust_check_list)
        .await
    {
        policy_input["trust_check_results"] = results;
    }
    state
        .policy
        .authorize(&policy_input)?;

    let max_ttl = record
        .max_ttl_secs
        .map(|m| m.min(state.config.max_ttl_secs))
        .unwrap_or(state.config.max_ttl_secs);
    let now = now_secs();
    let max_ttl = match assertion_expiry {
        Some(expiry) => max_ttl.min(
            expiry
                .checked_sub(now)
                .filter(|ttl| *ttl > 0)
                .ok_or_else(|| StsError::InvalidGrant("assertion expired before issuance".into()))?,
        ),
        None => max_ttl,
    };
    let ttl = effective_ttl(None, state.config.default_ttl_secs, max_ttl);
    let jti = uuid::Uuid::new_v4().to_string();

    if req.requested_token_type == TokenType::IdJag {
        if !record.issue_id_jag {
            return Err(StsError::UnauthorizedClient("client is not permitted to obtain an ID-JAG".to_string()));
        }
        let aud = audience
            .ok_or_else(|| StsError::InvalidTarget("audience or resource is required for an ID-JAG".to_string()))?;
        let admitted = admit_presentations(&presented, &client_id).await?;
        let id_jag_ttl = state
            .config
            .id_jag_ttl_secs
            .min(max_ttl);
        // Embed the RFC 8693 delegation actor so the agent DID (or the implicit
        // client actor) survives into the ID-JAG and, on redemption, into the
        // issued resource token.
        let grant_act = compose_delegation_chain(subject_act.clone(), actor_sub.as_deref());
        let mut claims = build_id_jag_claims(IdJagParams {
            issuer: &issuer,
            subject: &subject_sub,
            audience: &aud,
            client_id: &client_id,
            scopes: &scopes,
            issued_at: now,
            ttl_secs: id_jag_ttl,
            jti: &jti,
            act: grant_act,
        });
        if let Some(resource) = &mcp_resource {
            claims["resource"] = json!(resource);
        }
        claims[crate::sts::token_origin::CONNECTION_ID_CLAIM] = json!(record.id);
        let token = state
            .signer
            .sign_id_jag(&claims)
            .await
            .inspect_err(|_| admitted.release())?;
        emit_issuance_audit(
            "token_exchange",
            &client_id,
            &subject_sub,
            Some(&aud),
            TOKEN_TYPE_ID_JAG,
            &scopes,
            None,
            &jti,
        );
        return Ok(TokenExchangeResponse {
            access_token: token,
            issued_token_type: TOKEN_TYPE_ID_JAG.to_string(),
            token_type: TOKEN_TYPE_N_A.to_string(),
            expires_in: Some(id_jag_ttl),
            scope: scope_string(&scopes),
        });
    }

    let mut claims = build_access_token_claims(AccessTokenParams {
        issuer: &issuer,
        subject: &subject_sub,
        subject_act,
        actor_sub: actor_sub.as_deref(),
        client_id: Some(&client_id),
        audience: audience.as_deref(),
        scopes: &scopes,
        issued_at: now,
        ttl_secs: ttl,
        jti: &jti,
    });
    claims[crate::sts::token_origin::CONNECTION_ID_CLAIM] = json!(record.id);
    let admitted = admit_presentations(&presented, &client_id).await?;
    let token = if profile.is_some() {
        state
            .signer
            .sign_mcp_access_token(&claims)
            .await
            .inspect_err(|_| admitted.release())?
    } else {
        state
            .signer
            .sign(&claims)
            .await
            .inspect_err(|_| admitted.release())?
    };
    emit_issuance_audit(
        "token_exchange",
        &client_id,
        &subject_sub,
        audience.as_deref(),
        req.requested_token_type
            .as_urn(),
        &scopes,
        actor_sub.as_deref(),
        &jti,
    );
    Ok(TokenExchangeResponse {
        access_token: token,
        issued_token_type: req
            .requested_token_type
            .as_urn()
            .to_string(),
        token_type: BEARER.to_string(),
        expires_in: Some(ttl),
        scope: scope_string(&scopes),
    })
}

async fn handle_jwt_bearer(
    state: &StsState,
    headers: &HeaderMap,
    form: TokenEndpointForm,
    profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>,
) -> Result<TokenExchangeResponse, StsError> {
    let assertion = form
        .assertion
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StsError::InvalidRequest("assertion is required".to_string()))?;

    let (client_id, client_secret) = resolve_client_credentials(headers, &form);
    let client_id = client_id.ok_or_else(|| StsError::InvalidClient("client authentication required".to_string()))?;
    let record = state
        .clients
        .authenticate(&client_id, client_secret.as_deref())
        .await?;

    let tenant_id = record.tenant_id.as_deref();
    let VerifiedAssertion { claims, principal_claim, .. } = match profile {
        Some(profile) => {
            state
                .verifier
                .verify_mcp_jwt(assertion, profile, tenant_id)
                .await?
        }
        None => {
            state
                .verifier
                .verify_jwt(assertion, tenant_id)
                .await?
        }
    };
    // Explicit typing (RFC 8725): the verified assertion must be an ID-JAG, so a
    // plain access/ID token from the same issuer cannot be substituted for one.
    if parse_jose_typ(assertion).as_deref() != Some(ID_JAG_JWT_TYP) {
        return Err(StsError::InvalidGrant("presented assertion is not an ID-JAG".to_string()));
    }
    let issuer = match profile {
        Some(profile) => profile.issuer.clone(),
        None => state.signer.issuer().await?,
    };
    let now = now_secs();
    // The presented assertion must be an ID-JAG addressed to this gateway.
    let id_jag = validate_id_jag(
        &claims,
        &principal_claim,
        &issuer,
        now,
        state
            .config
            .id_jag_max_lifetime_secs,
    )?;
    let subject = match profile {
        Some(profile) => profile.bound_subject(&claims, &principal_claim)?,
        None => id_jag.subject.clone(),
    };

    if id_jag.client_id != client_id {
        return Err(StsError::InvalidGrant("ID-JAG was not issued to this client".to_string()));
    }

    let legacy_audience = form
        .audience
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            form.resource
                .clone()
                .filter(|s| !s.is_empty())
        });
    let audience = if let Some(profile) = profile {
        profile.validate_subject(&claims, &principal_claim, now)?;
        let resource = profile.requested_resource(form.resource.as_deref(), form.audience.as_deref(), false)?;
        if claims
            .get("resource")
            .and_then(Value::as_str)
            != Some(resource.as_str())
        {
            return Err(StsError::InvalidTarget("MCP resource does not match the ID-JAG grant".into()));
        }
        Some(resource)
    } else {
        enforce_audience_and_ownership(state, &record, legacy_audience.as_deref(), &issuer).await?;
        legacy_audience
    };

    // Requested scope defaults to the grant's scope and can never exceed it; the
    // client allowlist narrows further.
    let requested = form
        .scope
        .as_deref()
        .map(parse_scope)
        .unwrap_or_else(|| id_jag.scopes.clone());
    if let Some(profile) = profile {
        if requested
            .iter()
            .any(|scope| !id_jag.scopes.contains(scope))
        {
            return Err(StsError::InvalidScope("MCP scopes cannot exceed the ID-JAG grant".into()));
        }
        profile.authorize_resource(
            &record,
            audience
                .as_deref()
                .unwrap_or_default(),
            &requested,
        )?;
        crate::sts::resource_owners::ensure_client_may_target(
            state.resource_owners.as_ref(),
            record.tenant_id.as_deref(),
            audience
                .as_deref()
                .unwrap_or_default(),
        )
        .await?;
    }
    let ceilinged = ceiling_scopes(&requested, &id_jag.scopes);
    let scopes = resolve_scopes(&ceilinged, &record.allowed_scopes)?;

    // Gate redemption on gateway OPA policy — the same engine that gates proxy
    // traffic — before any token is minted. A configured Trust Check list is
    // evaluated first and its verdict merged into `input.trust_check_results`.
    let mut policy_input = build_policy_input(
        "jwt_bearer",
        &client_id,
        &subject,
        Some(&client_id),
        audience.as_deref(),
        &scopes,
        TOKEN_TYPE_ACCESS_TOKEN,
    );
    if profile.is_some() {
        policy_input["sts"]["resource"] = json!(audience);
        policy_input["sts"]["issuer"] = json!(issuer);
    }
    if let Some(results) = state
        .trust_checker
        .evaluate(&client_id, record.tenant_id.as_deref(), &policy_input, &record.trust_check_list)
        .await
    {
        policy_input["trust_check_results"] = results;
    }
    state
        .policy
        .authorize(&policy_input)?;

    let max_ttl = record
        .max_ttl_secs
        .map(|m| m.min(state.config.max_ttl_secs))
        .unwrap_or(state.config.max_ttl_secs);
    let now = now_secs();
    let ttl = effective_ttl(None, state.config.default_ttl_secs, max_ttl).min(
        id_jag
            .expires_at
            .checked_sub(now)
            .filter(|ttl| *ttl > 0)
            .ok_or_else(|| StsError::InvalidGrant("ID-JAG expired before issuance".into()))?,
    );
    let jti = uuid::Uuid::new_v4().to_string();

    // A replay is refused before a token is signed, and the grant is recorded
    // only once its token is, after every other check: one refused above or
    // whose token could not be signed stays redeemable. The record is atomic
    // per grant, so of two redemptions at once only one returns its token.
    let replay = match profile {
        Some(profile) => IdJagReplay::Mcp(
            state
                .config
                .mcp_replay
                .as_deref()
                .ok_or_else(|| StsError::ServerError("MCP replay storage is not configured".into()))?,
            profile,
        ),
        None => IdJagReplay::Gateway(
            state
                .replay
                .as_deref()
                .ok_or_else(|| StsError::ServerError("ID-JAG replay storage is not configured".into()))?,
        ),
    };
    if replay
        .redeemed(&id_jag.issuer, &id_jag.jti, now)
        .await?
    {
        return Err(StsError::InvalidGrant(ID_JAG_ALREADY_REDEEMED.to_string()));
    }

    // Preserve the grant's delegation actor (RFC 8693 §4.1): a modern ID-JAG
    // carries `act` (the agent DID bound at issuance), which passes through
    // unchanged; a legacy ID-JAG without `act` falls back to the redeeming
    // client as the implicit actor.
    let (grant_act, redeem_actor): (Option<Value>, Option<&str>) = match &id_jag.act {
        Some(act) => (Some(act.clone()), None),
        None => (None, Some(client_id.as_str())),
    };
    let mut token_claims = build_access_token_claims(AccessTokenParams {
        issuer: &issuer,
        subject: &subject,
        subject_act: grant_act,
        actor_sub: redeem_actor,
        client_id: Some(&client_id),
        audience: audience.as_deref(),
        scopes: &scopes,
        issued_at: now,
        ttl_secs: ttl,
        jti: &jti,
    });
    token_claims[crate::sts::token_origin::CONNECTION_ID_CLAIM] = json!(record.id);
    let token = if profile.is_some() {
        state
            .signer
            .sign_mcp_access_token(&token_claims)
            .await?
    } else {
        state
            .signer
            .sign(&token_claims)
            .await?
    };
    if !replay
        .record(
            &id_jag.issuer,
            &id_jag.jti,
            id_jag.expires_at,
            now,
            state
                .config
                .id_jag_max_lifetime_secs,
        )
        .await?
    {
        return Err(StsError::InvalidGrant(ID_JAG_ALREADY_REDEEMED.to_string()));
    }
    emit_issuance_audit(
        "jwt_bearer",
        &client_id,
        &subject,
        audience.as_deref(),
        TOKEN_TYPE_ACCESS_TOKEN,
        &scopes,
        Some(&client_id),
        &jti,
    );
    Ok(TokenExchangeResponse {
        access_token: token,
        issued_token_type: TOKEN_TYPE_ACCESS_TOKEN.to_string(),
        token_type: BEARER.to_string(),
        expires_in: Some(ttl),
        scope: scope_string(&scopes),
    })
}

/// Where a redeemed ID-JAG is recorded: the MCP issuer's replay store, keyed
/// by that issuer too, or the gateway's single-use store.
enum IdJagReplay<'a> {
    Mcp(&'a crate::sts::replay::McpReplay, &'a crate::sts::mcp_profile::McpIssuerProfile),
    Gateway(&'a crate::storage::single_use::SingleUseStore),
}

impl IdJagReplay<'_> {
    async fn redeemed(
        &self,
        issuer: &str,
        jti: &str,
        now: u64,
    ) -> Result<bool, StsError> {
        match self {
            Self::Mcp(replay, profile) => {
                replay
                    .id_jag_redeemed(&profile.issuer, issuer, jti, now)
                    .await
            }
            Self::Gateway(store) => crate::sts::replay::id_jag_redeemed(store, issuer, jti, now).await,
        }
    }

    async fn record(
        &self,
        issuer: &str,
        jti: &str,
        expires_at: u64,
        now: u64,
        max_lifetime_secs: u64,
    ) -> Result<bool, StsError> {
        match self {
            Self::Mcp(replay, profile) => {
                replay
                    .record_unique(&profile.issuer, issuer, jti, expires_at, now, max_lifetime_secs)
                    .await
            }
            Self::Gateway(store) => crate::sts::replay::record_id_jag(store, issuer, jti, expires_at, now).await,
        }
    }
}

/// Claims the proofs of the presentations an exchange was verified from, once,
/// counted against the authenticated `client_id`, before a token is minted.
async fn admit_presentations(
    presented: &crate::identity::ssi::vp_replay::Presented,
    client_id: &str,
) -> Result<crate::identity::ssi::vp_replay::Admitted, StsError> {
    crate::identity::ssi::vp_replay::admit(
        crate::identity::ssi::vp_replay::FLOW_STS,
        presented,
        &crate::identity::ssi::vp_replay::ClaimBucket::Client(client_id.to_string()),
    )
    .await
    .map_err(|refusal| {
        tracing::warn!(?refusal, "STS: VP subject_token not admitted");
        presentation_not_admitted(refusal)
    })
}

/// The token-endpoint error for a VP subject_token the replay record did not
/// admit.
fn presentation_not_admitted(refusal: crate::identity::ssi::vp_replay::VpRefusal) -> StsError {
    use crate::identity::ssi::vp_replay::VpRefusal;
    match refusal {
        VpRefusal::Duplicate => StsError::InvalidGrant(VP_REPLAY_REFUSED.to_string()),
        VpRefusal::Unsupported => StsError::InvalidGrant(VP_PROOF_UNSUPPORTED.to_string()),
        VpRefusal::CallerLimit => {
            StsError::TooManyRequests("too many VP subject tokens".to_string(), refusal.retry_after())
        }
        VpRefusal::Unavailable | VpRefusal::TotalLimit => {
            StsError::TemporarilyUnavailable("VP subject tokens cannot be recorded".to_string(), refusal.retry_after())
        }
    }
}

async fn verify_assertion(
    state: &StsState,
    token_type: TokenType,
    token: &str,
    profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>,
    tenant_id: Option<&str>,
) -> Result<VerifiedAssertion, StsError> {
    if token_type.is_jwt_shaped() {
        match profile {
            Some(profile) => {
                state
                    .verifier
                    .verify_mcp_jwt(token, profile, tenant_id)
                    .await
            }
            None => {
                state
                    .verifier
                    .verify_jwt(token, tenant_id)
                    .await
            }
        }
    } else if token_type == TokenType::Vp {
        state
            .vp_verifier
            .verify_vp(token)
            .await
    } else {
        Err(StsError::UnsupportedTokenType(format!("cannot verify token of type {}", token_type.as_urn())))
    }
}

/// Enforce the managed connection's audience allowlist. An empty allowlist is
/// unrestricted; a non-empty allowlist requires a matching `audience`/`resource`.
///
/// The gateway's own issuer identifier (`self_issuer`) is **always** accepted: a
/// loopback ID-JAG is by definition audienced to this gateway as the resource
/// authorization server, so requiring an operator to allow-list the gateway's own
/// identity would be redundant ceremony. Audiences for any *other* authorization
/// server still require an explicit allowlist entry.
fn enforce_audience(
    record: &StsClientRecord,
    audience: Option<&str>,
    self_issuer: Option<&str>,
) -> Result<(), StsError> {
    if let (Some(a), Some(iss)) = (audience, self_issuer)
        && a == iss
    {
        return Ok(());
    }
    if record
        .allowed_audiences
        .is_empty()
    {
        return Ok(());
    }
    match audience {
        Some(a)
            if record
                .allowed_audiences
                .iter()
                .any(|x| x == a) =>
        {
            Ok(())
        }
        Some(a) => Err(StsError::InvalidTarget(format!("audience not allowed: {a}"))),
        None => Err(StsError::InvalidTarget("audience or resource is required".to_string())),
    }
}

/// [`enforce_audience`], then
/// [`crate::sts::resource_owners::ensure_client_may_target`] for any audience
/// but the gateway's own issuer, whatever the allowlist holds.
async fn enforce_audience_and_ownership(
    state: &StsState,
    record: &StsClientRecord,
    audience: Option<&str>,
    self_issuer: &str,
) -> Result<(), StsError> {
    enforce_audience(record, audience, Some(self_issuer))?;
    let Some(audience) = audience.filter(|audience| *audience != self_issuer) else {
        return Ok(());
    };
    crate::sts::resource_owners::ensure_client_may_target(
        state.resource_owners.as_ref(),
        record.tenant_id.as_deref(),
        audience,
    )
    .await
}

/// Enforce a managed connection's optional subject-audience allowlist against a
/// verified JWT subject token. An empty allowlist is unrestricted; otherwise the
/// token's `aud` (string or array) must include one of the allowed values. This
/// is opt-in — RFC 8693 subject tokens are often minted for a different audience.
fn enforce_subject_audience(
    record: &StsClientRecord,
    subject_claims: &Value,
) -> Result<(), StsError> {
    if record
        .allowed_subject_audiences
        .is_empty()
    {
        return Ok(());
    }
    let allowed = |aud: &str| {
        record
            .allowed_subject_audiences
            .iter()
            .any(|a| a == aud)
    };
    let matches = match subject_claims.get("aud") {
        Some(Value::String(aud)) => allowed(aud),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .any(allowed),
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(StsError::InvalidGrant("subject_token audience is not accepted by this connection".to_string()))
    }
}

fn resolve_client_credentials(
    headers: &HeaderMap,
    form: &TokenEndpointForm,
) -> (Option<String>, Option<String>) {
    if let Some((id, secret)) = parse_basic_auth(headers) {
        return (Some(id), Some(secret));
    }
    (form.client_id.clone(), form.client_secret.clone())
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

/// Build an in-memory `Static` verification strategy from the gateway's own
/// published JWKS, so a JWT this gateway issued (matched by `iss`) is verified
/// against our own key without needing a persisted verification-strategy record.
pub(crate) fn gateway_self_trust_strategy(
    issuer: &str,
    jwks: &Value,
) -> Result<crate::jwt_bearer::models::JwtVerificationStrategy, StsError> {
    let keys = jwks
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or_else(|| StsError::ServerError("gateway jwks has no keys array".to_string()))?;
    let parsed = keys
        .iter()
        .map(|k| serde_json::from_value(k.clone()))
        .collect::<Result<Vec<crate::jwt_bearer::jwks::Jwk>, _>>()
        .map_err(|e| StsError::ServerError(format!("gateway jwk parse failed: {e}")))?;
    let now = chrono::Utc::now();
    Ok(crate::jwt_bearer::models::JwtVerificationStrategy {
        id: "sts-gateway-self-trust".to_string(),
        tenant_id: None,
        name: "gateway self-trust (auto)".to_string(),
        expected_issuer: issuer.to_string(),
        jwks_source: crate::jwt_bearer::models::JwksSource::Static { jwks: parsed },
        principal_claim: None,
        created_at: now,
        updated_at: now,
    })
}

/// Read the (unverified) `iss` from a JWT for strategy selection. The signature
/// is verified afterwards against the resolved strategy — this only routes.
fn decode_unverified_issuer(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _signature = parts.next()?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value: Value = serde_json::from_slice(&decoded).ok()?;
    value
        .get("iss")?
        .as_str()
        .map(|s| s.to_string())
}

/// Read the JOSE `typ` header from a compact JWS. Only meaningful after the
/// signature has verified — the header is part of the signed input, so a
/// verified token's `typ` is authentic and cannot be forged in transit.
fn parse_jose_typ(token: &str) -> Option<String> {
    jose_header_string(token, "typ")
}

/// Read a string member of a compact JWS's JOSE header, unverified.
fn jose_header_string(
    token: &str,
    member: &str,
) -> Option<String> {
    let mut parts = token.split('.');
    let header = parts.next()?;
    let _payload = parts.next()?;
    let _signature = parts.next()?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .ok()?;
    let value: Value = serde_json::from_slice(&decoded).ok()?;
    value
        .get(member)?
        .as_str()
        .map(|s| s.to_string())
}

/// Whether a compact JWS declares the ID-JAG JOSE `typ`, compared as an RFC 7515
/// §4.1.9 media type: case-insensitive, with an optional `application/` prefix
/// and ignoring parameters, so it is deliberately broader than the exact `typ`
/// jwt-bearer redemption accepts. It may read the header before verification:
/// signature verification follows, so a re-spelled header can neither avoid a
/// rejection nor gain admission.
fn declares_id_jag_typ(token: &str) -> bool {
    parse_jose_typ(token).is_some_and(|typ| {
        let typ = typ.to_ascii_lowercase();
        let media_type = typ
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        media_type
            .strip_prefix("application/")
            .unwrap_or(media_type)
            == ID_JAG_JWT_TYP
    })
}

/// A verified token's `exp` in whole seconds. The JWT verifier also accepts a
/// fractional NumericDate, so one is rounded down rather than ignored.
fn claimed_expiry(claims: &Value) -> Option<u64> {
    let exp = claims.get("exp")?;
    exp.as_u64().or_else(|| {
        exp.as_f64()
            .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
            .map(|seconds| seconds as u64)
    })
}

/// Refuse a verified exchange subject or actor that this gateway signed, under
/// its DID, any key it publishes (`issued_here`, decided by the verifier) or its
/// MCP issuer, unless the legacy endpoint receives one of its own access tokens
/// (`typ: JWT`). Its ID-JAGs are consumed only through single-use jwt-bearer
/// redemption, its peer issuer attestations never become subjects, and the MCP
/// profile exchanges only external assertions.
fn reject_self_issued(
    state: &StsState,
    gateway_did: &str,
    profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>,
    role: &str,
    token: &str,
    claims: &Value,
    issued_here: bool,
) -> Result<(), StsError> {
    let Some(issuer) = claims
        .get("iss")
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    let is_mcp_issuer = |profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>| {
        profile.is_some_and(|profile| profile.issuer == issuer)
    };
    let gateway_signed = issued_here || issuer == gateway_did;
    let self_issued = gateway_signed
        || is_mcp_issuer(profile)
        || is_mcp_issuer(
            state
                .config
                .mcp_issuer
                .as_ref(),
        );
    let legacy_access_token =
        profile.is_none() && gateway_signed && parse_jose_typ(token).is_some_and(|typ| typ.eq_ignore_ascii_case("JWT"));
    if !self_issued || legacy_access_token {
        return Ok(());
    }
    Err(StsError::UnsupportedTokenType(match profile {
        Some(_) => format!("MCP exchange does not accept a {role} token issued by this gateway"),
        None => format!(
            "a {role} token issued by this gateway must be one of its access tokens; redeem an ID-JAG through jwt-bearer"
        ),
    }))
}

fn scope_string(scopes: &[String]) -> Option<String> {
    if scopes.is_empty() {
        None
    } else {
        Some(scopes.join(" "))
    }
}

fn grant_label(grant_type: Option<&str>) -> &'static str {
    match grant_type {
        Some(GRANT_TYPE_TOKEN_EXCHANGE) => "token_exchange",
        Some(GRANT_TYPE_JWT_BEARER) => "jwt_bearer",
        _ => "other",
    }
}

/// A `429 Too Many Requests` response carrying `Retry-After` for a throttled caller.
fn throttled_response(retry_after: u64) -> Response {
    let body = json!({
        "error": "temporarily_unavailable",
        "error_description": "too many token requests; retry later",
    });
    let mut response = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
    let out = response.headers_mut();
    if let Ok(v) = header::HeaderValue::from_str(&retry_after.to_string()) {
        out.insert(header::RETRY_AFTER, v);
    }
    out.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    response
}

/// Emit one structured audit event per successful issuance under the
/// `sts_audit` target: the agent (client), the subject on whose behalf, the
/// audience, the issued token type, granted scope, the acting party, and `jti`.
#[allow(clippy::too_many_arguments)]
fn emit_issuance_audit(
    grant: &str,
    client_id: &str,
    subject: &str,
    audience: Option<&str>,
    issued_token_type: &str,
    scopes: &[String],
    actor: Option<&str>,
    jti: &str,
) {
    tracing::info!(
        target: "sts_audit",
        grant = grant,
        client_id = client_id,
        subject = subject,
        audience = audience.unwrap_or_default(),
        issued_token_type = issued_token_type,
        scope = scopes.join(" "),
        actor = actor.unwrap_or_default(),
        jti = jti,
        "sts issuance"
    );
}

pub(super) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Length-checked, byte-wise constant-time string comparison for secrets.
pub(crate) fn constant_time_eq(
    a: &str,
    b: &str,
) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sts::types::{TOKEN_TYPE_ID_JAG, TOKEN_TYPE_JWT};

    /// A signer whose keys cannot be read, as one whose trust agent is down.
    struct UnreadableKeys;

    #[async_trait::async_trait]
    impl crate::identity::authority::CredentialAuthority for UnreadableKeys {
        async fn issuer_did(&self) -> anyhow::Result<String> {
            anyhow::bail!("unreachable")
        }
        async fn issuer_jwks(&self) -> anyhow::Result<Value> {
            anyhow::bail!("unreachable")
        }
        async fn sign_token(
            &self,
            _claims: &Value,
        ) -> anyhow::Result<String> {
            anyhow::bail!("unreachable")
        }
        async fn sign_token_typ(
            &self,
            _claims: &Value,
            _typ: &str,
        ) -> anyhow::Result<String> {
            anyhow::bail!("unreachable")
        }
    }

    /// A key set that cannot be read is a `503` with `Retry-After`, never an
    /// empty set.
    #[tokio::test]
    async fn test_unreadable_signing_keys_answer_503_with_retry_after() {
        let signer = VcIssuerSigner {
            authority: Arc::new(UnreadableKeys),
        };
        let error = signer
            .public_jwks()
            .await
            .expect_err("no key set");
        assert_eq!(error.http_status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let response = error.into_response();
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some(
                JWKS_RETRY_AFTER_SECS
                    .to_string()
                    .as_str()
            )
        );
    }

    /// Signer mock: `sign` returns the claim set serialized as JSON so a test can
    /// inspect exactly what would have been signed.
    struct MockSigner {
        issuer: String,
    }

    #[async_trait::async_trait]
    impl StsSigner for MockSigner {
        async fn issuer(&self) -> Result<String, StsError> {
            Ok(self.issuer.clone())
        }
        async fn sign(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            Ok(serde_json::to_string(claims).unwrap())
        }
        async fn sign_id_jag(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            Ok(serde_json::to_string(claims).unwrap())
        }
        async fn public_jwks(&self) -> Result<Value, StsError> {
            Ok(json!({ "keys": [] }))
        }
    }

    /// Verifier mock: maps a raw token string to a preset claim set.
    struct MockVerifier {
        claims: HashMap<String, Value>,
    }

    #[async_trait::async_trait]
    impl StsSubjectVerifier for MockVerifier {
        async fn verify_jwt(
            &self,
            token: &str,
            _tenant_id: Option<&str>,
        ) -> Result<VerifiedAssertion, StsError> {
            self.claims
                .get(token)
                .cloned()
                .map(VerifiedAssertion::named_by_sub)
                .ok_or_else(|| StsError::InvalidGrant("unknown test token".to_string()))
        }
    }

    /// VP verifier mock: maps a raw VP string to a preset claim set.
    struct MockVpVerifier {
        vps: HashMap<String, Value>,
    }

    #[async_trait::async_trait]
    impl StsVpVerifier for MockVpVerifier {
        async fn verify_vp(
            &self,
            vp: &str,
        ) -> Result<VerifiedAssertion, StsError> {
            self.vps
                .get(vp)
                .cloned()
                .map(VerifiedAssertion::named_by_sub)
                .ok_or_else(|| StsError::InvalidGrant("unknown test vp".to_string()))
        }
    }

    /// What the gateway's VP verifier answers a subject token for `domain`
    /// (unbound when `None`). `alias` is added to the `alsoKnownAs` of the
    /// stored DID document first.
    async fn vp_subject_token_for(
        domain: Option<&str>,
        alias: &str,
    ) -> Result<Value, StsError> {
        let signed = match domain {
            Some(domain) => crate::identity::test_helpers::signed_agent_presentation_bound_to(domain).await,
            None => crate::identity::test_helpers::signed_agent_presentation().await,
        };
        signed_subject_token_with_alias(&signed, alias).await
    }

    /// What the gateway's VP verifier answers `signed` as a subject token, once
    /// `alias` is added to the `alsoKnownAs` of `signed.issuer`'s DID document.
    async fn signed_subject_token_with_alias(
        signed: &crate::identity::test_helpers::SignedAgentPresentation,
        alias: &str,
    ) -> Result<Value, StsError> {
        let storage = signed
            .issuer
            .get_storage_path()
            .await;
        let mut document: Value = serde_json::from_str(
            &crate::storage::did_artifacts::read_did_document(&storage)
                .await
                .unwrap()
                .expect("the gateway stores its DID document"),
        )
        .unwrap();
        document["alsoKnownAs"] = json!([alias]);
        crate::storage::did_artifacts::write_did_document(&storage, &document.to_string())
            .await
            .unwrap();
        VcIssuerVpVerifier {
            vc_issuer: signed.issuer.clone(),
        }
        .verify_vp(
            &signed
                .presentation
                .to_string(),
        )
        .await
        .map(|verified| verified.claims)
    }

    #[tokio::test]
    async fn a_vp_subject_token_is_accepted_for_the_gateway_did_or_an_alias() {
        let own_did = crate::identity::test_helpers::signed_agent_presentation_bound_to_its_gateway().await;
        let claims = signed_subject_token_with_alias(&own_did, "did:web:alias.example")
            .await
            .unwrap_or_else(|e| panic!("the gateway DID: {e:?}"));
        assert!(claims["sub"].is_string(), "the gateway DID: {claims}");

        let claims = vp_subject_token_for(Some("did:web:alias.example"), "did:web:alias.example")
            .await
            .unwrap_or_else(|e| panic!("an alias: {e:?}"));
        assert!(claims["sub"].is_string(), "an alias: {claims}");

        let claims = vp_subject_token_for(Some("https://alias.example"), "https://alias.example")
            .await
            .unwrap_or_else(|e| panic!("an http alias: {e:?}"));
        assert!(claims["sub"].is_string(), "an http alias: {claims}");
    }

    #[tokio::test]
    async fn a_vp_subject_token_naming_no_receiver_of_this_gateway_is_refused_with_fixed_text() {
        for domain in [
            Some("did:web:another-gateway.example"),
            None,
            Some("urn:agent-gateway:label:answer"),
            Some(crate::identity::vc_issuer::AUDIT_ONLY_VP_DOMAIN),
            Some("https://sts.example"),
        ] {
            match vp_subject_token_for(domain, "did:web:alias.example").await {
                Err(StsError::InvalidGrant(description)) => {
                    assert_eq!(description, VP_RECEIVER_REFUSED, "{domain:?}")
                }
                other => panic!("{domain:?}: expected invalid_grant, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_vp_subject_token_that_fails_verification_is_refused_with_fixed_text() {
        let mut tampered = crate::identity::test_helpers::signed_agent_presentation_bound_to_its_gateway().await;
        tampered.presentation["id"] = json!("urn:uuid:00000000-0000-4000-8000-000000000000");

        match signed_subject_token_with_alias(&tampered, "did:web:alias.example").await {
            Err(StsError::InvalidGrant(description)) => assert_eq!(description, VP_NOT_VERIFIED),
            other => panic!("expected invalid_grant, got {other:?}"),
        }
    }

    fn state_with(
        claims: HashMap<String, Value>,
        registry: InMemoryStsClientRegistry,
    ) -> StsState {
        StsState {
            signer: Arc::new(MockSigner {
                issuer: "did:webvh:example:gw".to_string(),
            }),
            verifier: Arc::new(MockVerifier { claims }),
            vp_verifier: Arc::new(DisabledVpVerifier),
            clients: Arc::new(registry),
            policy: Arc::new(AllowAllPolicyEvaluator),
            trust_checker: Arc::new(DisabledTrustChecker),
            replay: Some(Arc::new(crate::storage::single_use::SingleUseStore::in_memory())),
            throttle: Arc::new(crate::sts::throttle::TokenEndpointThrottle::from_config(
                &crate::config::types::TokenEndpointThrottleConfig::default(),
            )),
            resource_owners: Arc::new(crate::sts::resource_owners::NoResourceOwners),
            config: StsConfig {
                mcp_replay: Some(Arc::new(crate::sts::replay::McpReplay::Embedded(Arc::new(
                    crate::storage::single_use::SingleUseStore::in_memory(),
                )))),
                ..StsConfig::default()
            },
        }
    }

    /// Build a compact JWS-shaped ID-JAG assertion carrying the explicit
    /// `oauth-id-jag+jwt` `typ` header and `claims` as the payload. The mock
    /// verifier maps this exact string back to `claims`; the handler reads the
    /// authentic `typ` from the header segment.
    fn id_jag_assertion(claims: &Value) -> String {
        typed_assertion(ID_JAG_JWT_TYP, claims)
    }

    /// Like [`id_jag_assertion`] but with a plain `typ: JWT` header, for an
    /// assertion that is not an ID-JAG.
    fn plain_jwt_assertion(claims: &Value) -> String {
        typed_assertion("JWT", claims)
    }

    /// A compact JWS-shaped assertion with the given JOSE `typ` header.
    fn typed_assertion(
        typ: &str,
        claims: &Value,
    ) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(json!({ "alg": "EdDSA", "typ": typ, "kid": "key-1" }).to_string());
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        format!("{header}.{payload}.sig")
    }

    fn client(
        record: StsClientRecord,
        secret: Option<&str>,
    ) -> InMemoryStsClientRegistry {
        InMemoryStsClientRegistry::new().with_client(secret.map(|s| s.to_string()), record)
    }

    fn base_record() -> StsClientRecord {
        StsClientRecord {
            id: "agent-connection".to_string(),
            client_id: "agent-client".to_string(),
            ..Default::default()
        }
    }

    fn exchange_form() -> TokenEndpointForm {
        TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_TOKEN_EXCHANGE.to_string()),
            subject_token: Some("subject-tok".to_string()),
            subject_token_type: Some(TOKEN_TYPE_JWT.to_string()),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn mcp_profile_issuance_preserves_legacy_tokens_and_binds_the_resource() {
        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/alpha";
        let mut record = base_record();
        record.issue_id_jag = true;
        record.allowed_audiences = vec![resource.into()];
        record.allowed_scopes = vec!["read".into()];
        record.allowed_subject_audiences = vec!["identity-client".into()];
        let expiry = now_secs() + 90;
        let claims = HashMap::from([(
            "subject-tok".into(),
            json!({
                "iss": "https://idp.example/", "sub": "user-123", "aud": "identity-client", "exp": expiry
            }),
        )]);
        let state = state_with(claims, client(record, Some("s3cret")));
        let mut form = exchange_form();
        form.resource = Some(resource.into());
        form.scope = Some("read".into());
        let response = dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile))
            .await
            .unwrap();
        let token: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(token["iss"], profile.issuer);
        assert_eq!(token["aud"], resource);
        assert_eq!(token["act"]["sub"], "agent-client");
        assert_eq!(token["scope"], "read");
        assert!(token["exp"].as_u64().unwrap() <= expiry);

        let legacy = dispatch(&state, &HeaderMap::new(), form.clone())
            .await
            .unwrap();
        let token: Value = serde_json::from_str(&legacy.access_token).unwrap();
        assert_eq!(token["iss"], "did:webvh:example:gw");
        assert_eq!(token["aud"], resource);

        form.requested_token_type = Some(TOKEN_TYPE_ID_JAG.into());
        form.audience = Some(profile.issuer.clone());
        let response = dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile))
            .await
            .unwrap();
        let grant: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(grant["iss"], profile.issuer);
        assert_eq!(grant["aud"], profile.issuer);
        assert_eq!(grant["resource"], resource);
        assert_eq!(response.issued_token_type, TOKEN_TYPE_ID_JAG);
        for (resource_value, scope, audience) in [
            (None, "read", Some(profile.issuer.clone())),
            (Some("https://gateway.example/surfaces/other".into()), "read", Some(profile.issuer.clone())),
            (Some(resource.into()), "admin", Some(profile.issuer.clone())),
            (Some(resource.into()), "read", Some(resource.into())),
        ] {
            form.resource = resource_value;
            form.scope = Some(scope.into());
            form.audience = audience;
            assert!(
                dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile))
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn mcp_profile_http_endpoint_is_opt_in_and_uses_shared_issuance() {
        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/alpha";
        let mut record = base_record();
        record.allowed_audiences = vec![resource.into()];
        record.allowed_subject_audiences = vec!["identity-client".into()];
        let claims = HashMap::from([(
            "subject-tok".into(),
            json!({
                "iss": "https://idp.example/", "sub": "user-123", "aud": "identity-client", "exp": now_secs() + 90
            }),
        )]);
        let mut state = state_with(claims, client(record, Some("s3cret")));
        let mut form = exchange_form();
        form.resource = Some(resource.into());
        let response = mcp_token_endpoint(
            State(state.clone()),
            None,
            None,
            HeaderMap::new(),
            crate::sts::mcp_profile::McpTokenForm(form.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        state.config.mcp_issuer = Some(profile.clone());
        let response = mcp_token_endpoint(
            State(state.clone()),
            None,
            None,
            HeaderMap::new(),
            crate::sts::mcp_profile::McpTokenForm(form.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        let response: TokenExchangeResponse = serde_json::from_slice(&body).unwrap();
        let claims: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(claims["iss"], profile.issuer);
        assert_eq!(claims["aud"], resource);
        let response = token_endpoint(State(state.clone()), None, None, HeaderMap::new(), Form(form.clone())).await;
        let body = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        let response: TokenExchangeResponse = serde_json::from_slice(&body).unwrap();
        let claims: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(claims["iss"], "did:webvh:example:gw");
        form.grant_type = Some("authorization_code".into());
        let response =
            mcp_token_endpoint(State(state), None, None, HeaderMap::new(), crate::sts::mcp_profile::McpTokenForm(form))
                .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["error"], "unsupported_grant_type");
    }

    #[tokio::test]
    async fn mcp_profile_redemption_rejects_resource_scope_changes_and_replay() {
        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/alpha";
        let expiry = now_secs() + 90;
        let grant = json!({
            "iss": "https://idp.example/", "sub": "user-123", "aud": profile.issuer,
            "resource": resource, "exp": expiry, "jti": "profile-grant", "scope": "read",
            "client_id": "agent-client", "act": {"sub": "verified-agent"}
        });
        let assertion = id_jag_assertion(&grant);
        let mut record = base_record();
        record.allowed_audiences = vec![resource.into(), "https://gateway.example/surfaces/other".into()];
        record.allowed_scopes = vec!["read".into(), "write".into()];
        let state = state_with(HashMap::from([(assertion.clone(), grant)]), client(record, Some("s3cret")));
        let mut form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.into()),
            assertion: Some(assertion),
            client_id: Some("agent-client".into()),
            client_secret: Some("s3cret".into()),
            resource: Some("https://gateway.example/surfaces/other".into()),
            scope: Some("read".into()),
            ..Default::default()
        };
        assert!(matches!(
            dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile)).await,
            Err(StsError::InvalidTarget(_))
        ));
        form.resource = Some(resource.into());
        form.scope = Some("write".into());
        assert!(matches!(
            dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile)).await,
            Err(StsError::InvalidScope(_))
        ));
        form.scope = Some("read".into());
        let response = dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile))
            .await
            .unwrap();
        let token: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(token["iss"], profile.issuer);
        assert_eq!(token["aud"], resource);
        assert_eq!(token["act"]["sub"], "verified-agent");
        assert!(token["exp"].as_u64().unwrap() <= expiry);
        assert!(matches!(
            dispatch_with_profile(&state, &HeaderMap::new(), form, Some(&profile)).await,
            Err(StsError::InvalidGrant(_))
        ));
    }

    /// Minting checks resource ownership again, so a tenant client created
    /// before another tenant's surface declared its audience cannot mint for it.
    #[tokio::test]
    async fn mcp_profile_refuses_a_resource_another_tenant_serves_at_mint_time() {
        struct Declared(Vec<Option<String>>);

        #[async_trait::async_trait]
        impl crate::sts::resource_owners::StsResourceOwners for Declared {
            async fn declaring_tenants(
                &self,
                _resource: &str,
            ) -> anyhow::Result<Vec<Option<String>>> {
                Ok(self.0.clone())
            }
        }

        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/b";
        let mut record = base_record();
        record.tenant_id = Some("tenant-a".into());
        record.allowed_audiences = vec![resource.into()];
        record.allowed_scopes = vec!["read".into()];
        record.allowed_subject_audiences = vec!["identity-client".into()];
        let grant = json!({
            "iss": "https://idp.example/", "sub": "user-123", "aud": profile.issuer,
            "resource": resource, "exp": now_secs() + 90, "jti": "tenant-grant", "scope": "read",
            "client_id": "agent-client", "act": {"sub": "verified-agent"}
        });
        let assertion = id_jag_assertion(&grant);
        let claims = HashMap::from([
            (
                "subject-tok".to_string(),
                json!({"iss": "https://idp.example/", "sub": "user-123", "aud": "identity-client", "exp": now_secs() + 90}),
            ),
            (assertion.clone(), grant),
        ]);
        let mut exchange = exchange_form();
        exchange.resource = Some(resource.into());
        exchange.scope = Some("read".into());
        let redemption = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.into()),
            assertion: Some(assertion),
            client_id: Some("agent-client".into()),
            client_secret: Some("s3cret".into()),
            resource: Some(resource.into()),
            scope: Some("read".into()),
            ..Default::default()
        };

        let mut state = state_with(claims, client(record, Some("s3cret")));
        state.resource_owners = Arc::new(Declared(vec![Some("tenant-b".into())]));
        for form in [exchange.clone(), redemption] {
            assert!(matches!(
                dispatch_with_profile(&state, &HeaderMap::new(), form, Some(&profile)).await,
                Err(StsError::InvalidTarget(_))
            ));
        }
        state.resource_owners = Arc::new(Declared(vec![Some("tenant-a".into())]));
        assert!(
            dispatch_with_profile(&state, &HeaderMap::new(), exchange, Some(&profile))
                .await
                .is_ok()
        );
    }

    /// Without the MCP profile, token exchange, ID-JAG issuance and jwt-bearer
    /// redemption refuse a tenant connection an audience another tenant's
    /// endpoint serves, whether its allowlist is empty or was saved before that
    /// endpoint declared it. Its own tenant's resource, a third-party audience
    /// and the gateway's own issuer still pass, as does every audience for an
    /// appliance-global connection.
    #[tokio::test]
    async fn non_mcp_grants_refuse_an_audience_another_tenant_serves() {
        struct Declared;

        #[async_trait::async_trait]
        impl crate::sts::resource_owners::StsResourceOwners for Declared {
            async fn declaring_tenants(
                &self,
                resource: &str,
            ) -> anyhow::Result<Vec<Option<String>>> {
                Ok(match resource {
                    "https://gateway.example/surfaces/a" => vec![Some("tenant-a".into())],
                    "https://gateway.example/surfaces/b" => vec![Some("tenant-b".into())],
                    _ => Vec::new(),
                })
            }
        }

        let gateway = "did:webvh:example:gw";
        let theirs = "https://gateway.example/surfaces/b";
        let ours = "https://gateway.example/surfaces/a";
        let third_party = "https://api.example.com";
        let exp = now_secs() + 90;
        let grant = |jti: &str| json!({"iss": gateway, "sub": "user-123", "aud": gateway, "client_id": "agent-client", "jti": jti, "exp": exp});

        for (tenant_id, allowed_audiences) in [
            (Some("tenant-a"), Vec::new()),
            (Some("tenant-a"), vec![theirs.to_string(), ours.to_string(), third_party.to_string()]),
            (None, Vec::new()),
        ] {
            let mut record = base_record();
            record.tenant_id = tenant_id.map(Into::into);
            record.allowed_audiences = allowed_audiences.clone();
            record.issue_id_jag = true;
            let claims = [theirs, ours, third_party]
                .map(|audience| (id_jag_assertion(&grant(audience)), grant(audience)))
                .into_iter()
                .chain([(
                    "subject-tok".to_string(),
                    json!({"iss": "https://idp.example/", "sub": "user-123", "exp": exp}),
                )])
                .collect();
            let state = StsState {
                resource_owners: Arc::new(Declared),
                ..state_with(claims, client(record, Some("s3cret")))
            };

            for (audience, requested) in [
                (theirs, TOKEN_TYPE_ACCESS_TOKEN),
                (theirs, TOKEN_TYPE_ID_JAG),
                (ours, TOKEN_TYPE_ACCESS_TOKEN),
                (third_party, TOKEN_TYPE_ACCESS_TOKEN),
                (gateway, TOKEN_TYPE_ID_JAG),
            ] {
                let refused = audience == theirs && tenant_id.is_some();
                let case = format!("{tenant_id:?} {allowed_audiences:?} {audience} {requested}");
                let mut exchange = exchange_form();
                exchange.audience = Some(audience.into());
                exchange.requested_token_type = Some(requested.into());
                let mut forms = vec![exchange];
                if requested == TOKEN_TYPE_ACCESS_TOKEN {
                    forms.push(TokenEndpointForm {
                        grant_type: Some(GRANT_TYPE_JWT_BEARER.into()),
                        assertion: Some(id_jag_assertion(&grant(audience))),
                        client_id: Some("agent-client".into()),
                        client_secret: Some("s3cret".into()),
                        audience: Some(audience.into()),
                        ..Default::default()
                    });
                }
                for form in forms {
                    let grant = form.grant_type.clone();
                    match dispatch(&state, &HeaderMap::new(), form).await {
                        Err(StsError::InvalidTarget(_)) if refused => {}
                        Ok(response) if !refused => {
                            let token: Value = serde_json::from_str(&response.access_token).unwrap();
                            assert_eq!(token["aud"], audience, "{case} {grant:?}");
                        }
                        other => panic!("{case} {grant:?}: {other:?}"),
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn mcp_profile_exchange_rejects_id_jag_subject_and_actor_tokens() {
        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/alpha";
        let expiry = now_secs() + 90;
        // The client allows the grant's audience as a subject audience, so only
        // the JOSE `typ` distinguishes the grant from an identity assertion.
        let grant = json!({
            "iss": "https://idp.example/", "sub": "user-123", "aud": profile.issuer, "resource": resource,
            "exp": expiry, "jti": "exchanged-grant", "scope": "read", "client_id": "agent-client"
        });
        let identity =
            json!({ "iss": "https://idp.example/", "sub": "user-123", "aud": profile.issuer, "exp": expiry });
        let assertion = plain_jwt_assertion(&identity);
        let grants =
            [ID_JAG_JWT_TYP, "application/oauth-id-jag+jwt", "OAuth-ID-JAG+JWT", "oauth-id-jag+jwt; charset=utf-8"]
                .map(|typ| typed_assertion(typ, &grant));
        let mut claims = HashMap::from([(assertion.clone(), identity)]);
        claims.extend(
            grants
                .iter()
                .map(|token| (token.clone(), grant.clone())),
        );
        let mut record = base_record();
        record.allowed_audiences = vec![resource.into()];
        record.allowed_scopes = vec!["read".into()];
        record.allowed_subject_audiences = vec![profile.issuer.clone()];
        let state = state_with(claims, client(record, Some("s3cret")));
        let mut form = exchange_form();
        form.subject_token = Some(assertion.clone());
        form.resource = Some(resource.into());
        form.scope = Some("read".into());
        dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile))
            .await
            .expect("a plain JWT subject is exchanged");
        let mut with_actor = form.clone();
        with_actor.actor_token = Some(assertion.clone());
        with_actor.actor_token_type = Some(TOKEN_TYPE_JWT.into());
        dispatch_with_profile(&state, &HeaderMap::new(), with_actor.clone(), Some(&profile))
            .await
            .expect("a plain JWT actor is exchanged");

        // An ID-JAG is refused whatever type the client declares, and a declared
        // id-jag is refused even when the token is a plain JWT.
        let refused = grants
            .iter()
            .flat_map(|token| [(token, TOKEN_TYPE_JWT), (token, TOKEN_TYPE_ID_TOKEN)])
            .chain([(&assertion, TOKEN_TYPE_ID_JAG)]);
        for (token, declared) in refused {
            let mut as_subject = form.clone();
            as_subject.subject_token = Some(token.clone());
            as_subject.subject_token_type = Some(declared.into());
            let mut as_actor = with_actor.clone();
            as_actor.actor_token = Some(token.clone());
            as_actor.actor_token_type = Some(declared.into());
            for (role, request) in [("subject", as_subject), ("actor", as_actor)] {
                let error = dispatch_with_profile(&state, &HeaderMap::new(), request, Some(&profile))
                    .await
                    .expect_err("an ID-JAG must be redeemed through jwt-bearer");
                assert!(matches!(error, StsError::UnsupportedTokenType(_)), "{role} declared as {declared}: {error:?}");
            }
        }
    }

    #[test]
    fn id_jag_typ_is_matched_as_a_media_type() {
        let claims = json!({ "sub": "user-123" });
        for typ in [
            ID_JAG_JWT_TYP,
            "application/oauth-id-jag+jwt",
            "Application/OAUTH-ID-JAG+JWT",
            " oauth-id-jag+jwt ; charset=utf-8",
        ] {
            assert!(declares_id_jag_typ(&typed_assertion(typ, &claims)), "{typ}");
        }
        for typ in ["JWT", "at+jwt", "oauth-id-jag+jwt-extra", "x-oauth-id-jag+jwt", "text/oauth-id-jag+jwt", ""] {
            assert!(!declares_id_jag_typ(&typed_assertion(typ, &claims)), "{typ}");
        }
        assert!(!declares_id_jag_typ("subject-tok"));
        assert!(!declares_id_jag_typ(&format!(
            "{}.e30.sig",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA"}"#)
        )));
    }

    #[tokio::test]
    async fn mcp_profile_exchange_rejects_gateway_issued_subjects_and_actors() {
        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/alpha";
        let exp = now_secs() + 90;
        let identity_claims = json!({ "iss": "https://idp.example/", "sub": "user-123", "aud": resource, "exp": exp });
        let identity = plain_jwt_assertion(&identity_claims);
        let gateway_tokens = [
            ("JWT", json!({ "iss": "did:webvh:example:gw", "sub": "user-123", "aud": resource, "exp": exp })),
            ("at+jwt", json!({ "iss": profile.issuer, "sub": "user-123", "aud": resource, "exp": exp })),
        ]
        .map(|(typ, claims)| (typed_assertion(typ, &claims), claims));
        let mut claims = HashMap::from([(identity.clone(), identity_claims)]);
        claims.extend(gateway_tokens.iter().cloned());
        let mut record = base_record();
        record.allowed_audiences = vec![resource.into()];
        record.allowed_subject_audiences = vec![resource.into()];
        let state = state_with(claims, client(record, Some("s3cret")));
        let mut form = exchange_form();
        form.subject_token = Some(identity.clone());
        form.resource = Some(resource.into());
        dispatch_with_profile(&state, &HeaderMap::new(), form.clone(), Some(&profile))
            .await
            .expect("an external identity assertion is exchanged");

        for (token, _) in &gateway_tokens {
            let mut as_subject = form.clone();
            as_subject.subject_token = Some(token.clone());
            let mut as_actor = form.clone();
            as_actor.actor_token = Some(token.clone());
            as_actor.actor_token_type = Some(TOKEN_TYPE_JWT.into());
            for (role, request) in [("subject", as_subject), ("actor", as_actor)] {
                let error = dispatch_with_profile(&state, &HeaderMap::new(), request, Some(&profile))
                    .await
                    .expect_err("a gateway-issued token is not an identity assertion");
                assert!(matches!(error, StsError::UnsupportedTokenType(_)), "{role}: {error:?}");
            }
        }
    }

    #[tokio::test]
    async fn token_exchange_accepts_only_access_tokens_among_gateway_issued_tokens() {
        let gateway = "did:webvh:example:gw";
        let profile_issuer = "https://gateway.example/api/oauth2/mcp";
        let exp = now_secs() + 300;
        let issued_by = |iss: &str| json!({ "iss": iss, "sub": "did:example:user", "exp": exp });
        let access_token = typed_assertion("JWT", &issued_by(gateway));
        let external_grant = typed_assertion(ID_JAG_JWT_TYP, &issued_by("https://idp.example/"));
        let refused = [
            (ID_JAG_JWT_TYP, gateway),
            (crate::gateways::issuer_attestation::ISSUER_ATTESTATION_TYP, gateway),
            ("at+jwt", profile_issuer),
            ("JWT", profile_issuer),
        ]
        .map(|(typ, iss)| (typed_assertion(typ, &issued_by(iss)), issued_by(iss)));
        let mut claims = HashMap::from([
            ("subject-tok".to_string(), json!({ "sub": "did:example:user" })),
            (access_token.clone(), issued_by(gateway)),
            (external_grant.clone(), issued_by("https://idp.example/")),
        ]);
        claims.extend(refused.iter().cloned());
        let mut state = state_with(claims, client(base_record(), Some("s3cret")));
        state.config.mcp_issuer = Some(crate::sts::mcp_profile::McpIssuerProfile { issuer: profile_issuer.into() });

        for accepted in [&access_token, &external_grant] {
            let mut as_subject = exchange_form();
            as_subject.subject_token = Some(accepted.clone());
            let mut as_actor = exchange_form();
            as_actor.actor_token = Some(accepted.clone());
            as_actor.actor_token_type = Some(TOKEN_TYPE_JWT.into());
            for (role, request) in [("subject", as_subject), ("actor", as_actor)] {
                dispatch(&state, &HeaderMap::new(), request)
                    .await
                    .unwrap_or_else(|error| panic!("{role} must be accepted: {error:?}"));
            }
        }
        for (token, _) in &refused {
            for declared in [TOKEN_TYPE_JWT, TOKEN_TYPE_ID_JAG] {
                let mut as_subject = exchange_form();
                as_subject.subject_token = Some(token.clone());
                as_subject.subject_token_type = Some(declared.into());
                let mut as_actor = exchange_form();
                as_actor.actor_token = Some(token.clone());
                as_actor.actor_token_type = Some(declared.into());
                for (role, request) in [("subject", as_subject), ("actor", as_actor)] {
                    let error = dispatch(&state, &HeaderMap::new(), request)
                        .await
                        .expect_err("only the gateway's own access tokens are exchanged");
                    assert!(
                        matches!(error, StsError::UnsupportedTokenType(_)),
                        "{role} declared as {declared}: {error:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn token_exchange_never_outlives_its_subject_or_actor() {
        let now = now_secs();
        let claims = HashMap::from([
            ("subject-tok".to_string(), json!({ "sub": "did:example:user", "exp": now + 30 })),
            ("long-subject".to_string(), json!({ "sub": "did:example:user", "exp": now + 3600 })),
            ("actor-tok".to_string(), json!({ "sub": "did:example:agent", "exp": now + 20 })),
            ("expired".to_string(), json!({ "sub": "did:example:user", "exp": now - 1 })),
            ("no-exp".to_string(), json!({ "sub": "did:example:user" })),
            ("fractional".to_string(), json!({ "sub": "did:example:user", "exp": now as f64 + 30.5 })),
        ]);
        let mut record = base_record();
        record.issue_id_jag = true;
        let state = state_with(claims, client(record, Some("s3cret")));
        let headers = HeaderMap::new();
        let issue = |subject: &str, actor: Option<&str>, requested: Option<&str>| {
            let mut form = exchange_form();
            form.subject_token = Some(subject.into());
            form.actor_token = actor.map(Into::into);
            form.actor_token_type = actor.map(|_| TOKEN_TYPE_JWT.into());
            form.requested_token_type = requested.map(Into::into);
            form.audience = requested.map(|_| "did:webvh:example:gw".into());
            dispatch(&state, &headers, form)
        };

        let response = issue("subject-tok", None, None)
            .await
            .unwrap();
        let token: Value = serde_json::from_str(&response.access_token).unwrap();
        assert!(response.expires_in.unwrap() <= 30);
        assert!(token["exp"].as_u64().unwrap() <= now + 30);
        let grant = issue("subject-tok", None, Some(TOKEN_TYPE_ID_JAG))
            .await
            .unwrap();
        assert!(grant.expires_in.unwrap() <= 30, "an ID-JAG is capped as well");
        let response = issue("long-subject", Some("actor-tok"), None)
            .await
            .unwrap();
        assert!(response.expires_in.unwrap() <= 20, "the actor's expiry caps the token");
        assert!(matches!(issue("expired", None, None).await, Err(StsError::InvalidGrant(_))));
        let response = issue("fractional", None, None)
            .await
            .unwrap();
        assert!(response.expires_in.unwrap() <= 30, "a fractional exp caps the token as well");
        let response = issue("no-exp", Some("actor-tok"), None)
            .await
            .unwrap();
        assert!(response.expires_in.unwrap() <= 20, "the actor's expiry caps a subject without exp");
        let response = issue("no-exp", None, None)
            .await
            .unwrap();
        assert_eq!(response.expires_in, Some(300), "a subject without exp keeps the default lifetime");
    }

    #[tokio::test]
    async fn subject_token_type_allowlist_counts_id_jag_typed_tokens_as_id_jag() {
        let grant_claims = json!({ "iss": "https://idp.example/", "sub": "did:example:user", "exp": now_secs() + 300 });
        let grant = id_jag_assertion(&grant_claims);
        let identity = plain_jwt_assertion(&grant_claims);
        let claims = HashMap::from([(grant.clone(), grant_claims.clone()), (identity.clone(), grant_claims)]);
        for (allowed, token, accepted) in
            [(TOKEN_TYPE_JWT, &identity, true), (TOKEN_TYPE_JWT, &grant, false), (TOKEN_TYPE_ID_JAG, &grant, true)]
        {
            let mut record = base_record();
            record.allowed_subject_token_types = vec![allowed.into()];
            let state = state_with(claims.clone(), client(record, Some("s3cret")));
            let mut form = exchange_form();
            form.subject_token = Some(token.clone());
            let result = dispatch(&state, &HeaderMap::new(), form).await;
            if accepted {
                assert!(result.is_ok(), "allowlist [{allowed}]: {result:?}");
            } else {
                assert!(matches!(result, Err(StsError::UnauthorizedClient(_))), "allowlist [{allowed}]: {result:?}");
            }
        }
    }

    #[tokio::test]
    async fn token_exchange_mints_access_token_with_implicit_actor() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let state = state_with(claims, client(base_record(), Some("s3cret")));

        let resp = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .expect("exchange succeeds");

        assert_eq!(resp.issued_token_type, TOKEN_TYPE_ACCESS_TOKEN);
        assert_eq!(resp.token_type, "Bearer");
        // MockSigner echoes the claim set as JSON.
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["iss"], "did:webvh:example:gw");
        assert_eq!(minted["sub"], "did:example:user");
        // Delegation by default: the calling client is the implicit actor.
        assert_eq!(minted["act"], json!({ "sub": "agent-client" }));
        assert_eq!(minted["client_id"], "agent-client");
        assert_eq!(minted["connection_id"], "agent-connection");
    }

    #[tokio::test]
    async fn token_exchange_impersonation_omits_act() {
        let mut record = base_record();
        record.allow_impersonation = true;
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let state = state_with(claims, client(record, Some("s3cret")));

        let resp = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .expect("exchange succeeds");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert!(minted.get("act").is_none(), "impersonation mode omits act");
    }

    #[tokio::test]
    async fn token_exchange_nests_actor_over_subject_chain() {
        let mut record = base_record();
        record.allow_impersonation = true; // isolate explicit-actor behaviour
        let mut claims = HashMap::new();
        claims.insert(
            "subject-tok".to_string(),
            json!({ "sub": "did:example:user", "act": { "sub": "did:example:assistant" } }),
        );
        claims.insert("actor-tok".to_string(), json!({ "sub": "did:example:analyst" }));
        let state = state_with(claims, client(record, Some("s3cret")));

        let mut form = exchange_form();
        form.actor_token = Some("actor-tok".to_string());
        form.actor_token_type = Some(TOKEN_TYPE_JWT.to_string());

        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("exchange succeeds");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["act"], json!({ "sub": "did:example:analyst", "act": { "sub": "did:example:assistant" } }));
    }

    #[tokio::test]
    async fn token_exchange_rejects_bad_client_secret() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "u" }));
        let state = state_with(claims, client(base_record(), Some("right")));

        let mut form = exchange_form();
        form.client_secret = Some("wrong".to_string());
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_client");
    }

    #[tokio::test]
    async fn token_exchange_rejects_disallowed_audience() {
        let mut record = base_record();
        record.allowed_audiences = vec!["https://allowed.example".to_string()];
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "u" }));
        let state = state_with(claims, client(record, Some("s3cret")));

        let mut form = exchange_form();
        form.audience = Some("https://evil.example".to_string());
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_target");
    }

    #[test]
    fn enforce_audience_always_accepts_gateway_self_issuer() {
        let mut record = base_record();
        record.allowed_audiences = vec!["https://api.example.com".to_string()];
        let gw = "did:webvh:example:gw";

        // The gateway's own issuer is accepted even though it is absent from the
        // (non-empty) allowlist — a loopback ID-JAG is always audienced here.
        enforce_audience(&record, Some(gw), Some(gw)).expect("self issuer is always an allowed audience");
        // An allow-listed resource audience is still accepted.
        enforce_audience(&record, Some("https://api.example.com"), Some(gw)).expect("listed audience allowed");
        // Any other audience still requires an explicit allowlist entry.
        assert_eq!(
            enforce_audience(&record, Some("https://evil.example"), Some(gw))
                .unwrap_err()
                .error_code(),
            "invalid_target"
        );
    }

    #[tokio::test]
    async fn id_jag_issuance_accepts_gateway_self_audience_without_listing_it() {
        let mut record = base_record();
        record.issue_id_jag = true;
        // The client restricts audiences to a downstream API and does NOT list
        // the gateway's own DID; an ID-JAG audienced to the gateway (the resource
        // AS) must still issue.
        record.allowed_audiences = vec!["https://api.example.com".to_string()];
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let state = state_with(claims, client(record, Some("s3cret")));

        let mut form = exchange_form();
        form.requested_token_type = Some(TOKEN_TYPE_ID_JAG.to_string());
        form.audience = Some("did:webvh:example:gw".to_string()); // == the MockSigner issuer

        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("ID-JAG issuance with the gateway's own audience succeeds");
        assert_eq!(resp.issued_token_type, TOKEN_TYPE_ID_JAG);
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["aud"], "did:webvh:example:gw");
    }

    #[tokio::test]
    async fn id_jag_issuance_requires_permission_and_audience() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));

        // Not permitted → unauthorized_client.
        let state = state_with(claims.clone(), client(base_record(), Some("s3cret")));
        let mut form = exchange_form();
        form.requested_token_type = Some(TOKEN_TYPE_ID_JAG.to_string());
        form.audience = Some("https://resource.example".to_string());
        let err = dispatch(&state, &HeaderMap::new(), form.clone())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "unauthorized_client");

        // Permitted → issues an ID-JAG.
        let mut record = base_record();
        record.issue_id_jag = true;
        let state = state_with(claims, client(record, Some("s3cret")));
        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("id-jag issued");
        assert_eq!(resp.issued_token_type, TOKEN_TYPE_ID_JAG);
        assert_eq!(resp.token_type, "N_A");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["aud"], "https://resource.example");
        assert_eq!(minted["client_id"], "agent-client");
        assert_eq!(minted["connection_id"], "agent-connection");
    }

    #[tokio::test]
    async fn id_jag_issuance_embeds_delegation_actor() {
        // Binding an actor_token (the agent) embeds it as the ID-JAG's `act` so
        // the delegation survives into the grant and, later, the redeemed token.
        let mut record = base_record();
        record.issue_id_jag = true;
        record.allow_impersonation = true; // isolate the explicit actor_token
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        claims.insert("actor-tok".to_string(), json!({ "sub": "did:example:agent" }));
        let state = state_with(claims, client(record, Some("s3cret")));

        let mut form = exchange_form();
        form.requested_token_type = Some(TOKEN_TYPE_ID_JAG.to_string());
        form.audience = Some("did:webvh:example:gw".to_string());
        form.actor_token = Some("actor-tok".to_string());
        form.actor_token_type = Some(TOKEN_TYPE_JWT.to_string());

        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("id-jag issued");
        assert_eq!(resp.issued_token_type, TOKEN_TYPE_ID_JAG);
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["act"], json!({ "sub": "did:example:agent" }));
    }

    #[tokio::test]
    async fn jwt_bearer_redeems_id_jag_for_access_token() {
        // A prior-issued ID-JAG addressed to this gateway.
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "agent-client",
            "scope": "reports.read",
            "jti": "grant-redeem",
            "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), id_jag);
        let state = state_with(claims, client(base_record(), Some("s3cret")));

        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("redeem succeeds");
        assert_eq!(resp.issued_token_type, TOKEN_TYPE_ACCESS_TOKEN);
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["sub"], "did:example:user");
        assert_eq!(minted["aud"], "https://target.example");
        assert_eq!(minted["act"], json!({ "sub": "agent-client" }));
        assert_eq!(minted["scope"], "reports.read");
    }

    #[tokio::test]
    async fn jwt_bearer_never_outlives_the_id_jag() {
        let expiry = now_secs() + 45;
        let id_jag = json!({
            "iss": "did:webvh:example:gw", "sub": "did:example:user", "aud": "did:webvh:example:gw",
            "client_id": "agent-client", "jti": "grant-short", "exp": expiry
        });
        let assertion = id_jag_assertion(&id_jag);
        let state = state_with(HashMap::from([(assertion.clone(), id_jag)]), client(base_record(), Some("s3cret")));
        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            ..Default::default()
        };
        let response = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("redeem succeeds");
        let minted: Value = serde_json::from_str(&response.access_token).unwrap();
        assert!(response.expires_in.unwrap() <= 45);
        assert!(
            minted["exp"]
                .as_u64()
                .unwrap()
                <= expiry
        );
    }

    #[tokio::test]
    async fn jwt_bearer_preserves_id_jag_delegation_actor() {
        // An ID-JAG that carries a delegation actor (the agent DID) must be
        // redeemed into a token that preserves it as `act` — not overwrite it
        // with the redeeming client id. The client id stays in `client_id`.
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "agent-client",
            "scope": "reports.read",
            "jti": "grant-redeem-act",
            "exp": now_secs() + 120,
            "act": { "sub": "did:example:agent" }
        });
        let assertion = id_jag_assertion(&id_jag);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), id_jag);
        let state = state_with(claims, client(base_record(), Some("s3cret")));

        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("redeem succeeds");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["sub"], "did:example:user");
        assert_eq!(minted["act"], json!({ "sub": "did:example:agent" }));
        assert_eq!(minted["client_id"], "agent-client");
        assert_eq!(minted["connection_id"], "agent-connection");
    }

    #[tokio::test]
    async fn jwt_bearer_rejects_id_jag_for_wrong_audience() {
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "u",
            "aud": "did:webvh:someone-else",
            "jti": "grant-wrong-aud",
            "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), id_jag);
        let state = state_with(claims, client(base_record(), Some("s3cret")));

        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            ..Default::default()
        };
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant");
    }

    #[tokio::test]
    async fn jwt_bearer_rejects_replayed_id_jag() {
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "agent-client",
            "jti": "grant-once",
            "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), id_jag);
        let state = state_with(claims, client(base_record(), Some("s3cret")));

        let make_form = || TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion.clone()),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        // First redemption succeeds; the single-use grant is now consumed.
        dispatch(&state, &HeaderMap::new(), make_form())
            .await
            .expect("first redeem succeeds");
        let err = dispatch(&state, &HeaderMap::new(), make_form())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "a replayed ID-JAG must be rejected");
    }

    #[tokio::test]
    async fn jwt_bearer_refuses_an_id_jag_replayed_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let open = || async {
            Some(Arc::new(
                crate::storage::single_use::SingleUseStore::open(
                    &crate::storage::single_use::SingleUseStoreConfig::Disk {},
                    dir.path(),
                    None,
                    now_secs(),
                )
                .await
                .unwrap(),
            ))
        };
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "agent-client",
            "jti": "grant-across-restart",
            "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion.clone()),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        let state = |replay| StsState {
            replay,
            ..state_with(HashMap::from([(assertion.clone(), id_jag.clone())]), client(base_record(), Some("s3cret")))
        };

        dispatch(&state(open().await), &HeaderMap::new(), form.clone())
            .await
            .expect("first redeem succeeds");
        let err = dispatch(&state(open().await), &HeaderMap::new(), form.clone())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "a restart must not make the grant redeemable again");

        let err = dispatch(&state(None), &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "server_error", "no replay storage means no redemption");
    }

    #[tokio::test]
    async fn jwt_bearer_refuses_an_id_jag_living_longer_than_the_cap() {
        let form = |assertion: &str| TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion.to_string()),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        let grant = |jti: &str, lifetime: u64| {
            json!({
                "iss": "did:webvh:example:gw",
                "sub": "did:example:user",
                "aud": "did:webvh:example:gw",
                "client_id": "agent-client",
                "jti": jti,
                "exp": now_secs() + lifetime
            })
        };
        let too_long = grant("grant-too-long", 1_000);
        let within = grant("grant-within-cap", 800);
        let state = state_with(
            HashMap::from([
                (id_jag_assertion(&too_long), too_long.clone()),
                (id_jag_assertion(&within), within.clone()),
            ]),
            client(base_record(), Some("s3cret")),
        );

        let err = dispatch(&state, &HeaderMap::new(), form(&id_jag_assertion(&too_long)))
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant");
        dispatch(&state, &HeaderMap::new(), form(&id_jag_assertion(&within)))
            .await
            .expect("a grant within the cap is redeemed");
    }

    #[tokio::test]
    async fn jwt_bearer_rejects_id_jag_issued_to_another_client() {
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "different-agent",
            "jti": "grant-other",
            "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), id_jag);
        let state = state_with(claims, client(base_record(), Some("s3cret")));

        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "a client may not redeem another client's ID-JAG");
    }

    #[tokio::test]
    async fn jwt_bearer_rejects_non_id_jag_assertion() {
        // A plain-typed JWT with otherwise-valid ID-JAG claims must not redeem.
        let claims_json = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "agent-client",
            "jti": "grant-plain",
            "exp": now_secs() + 120
        });
        let assertion = plain_jwt_assertion(&claims_json);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), claims_json);
        let state = state_with(claims, client(base_record(), Some("s3cret")));

        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "a non-ID-JAG typ must be rejected");
    }

    #[tokio::test]
    async fn jwt_bearer_ceilings_scope_to_the_grant() {
        // The ID-JAG grants only reports.read; the client requests read + write.
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "agent-client",
            "scope": "reports.read",
            "jti": "grant-scope",
            "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), id_jag);
        let mut record = base_record();
        record.allowed_scopes = vec!["reports.read".to_string(), "reports.write".to_string()];
        let state = state_with(claims, client(record, Some("s3cret")));

        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            scope: Some("reports.read reports.write".to_string()),
            ..Default::default()
        };
        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("redeem succeeds");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        // Even though the client is allowed reports.write, the grant ceilings it out.
        assert_eq!(minted["scope"], "reports.read");
    }

    /// Policy mock that denies every issuance.
    struct DenyPolicy;

    impl crate::sts::policy::StsPolicyEvaluator for DenyPolicy {
        fn authorize(
            &self,
            _input: &Value,
        ) -> Result<(), StsError> {
            Err(StsError::UnauthorizedClient("denied by policy in test".to_string()))
        }
    }

    /// Policy mock that captures the input it was asked to authorize.
    #[derive(Default)]
    struct CapturePolicy {
        seen: std::sync::Mutex<Option<Value>>,
    }

    impl crate::sts::policy::StsPolicyEvaluator for CapturePolicy {
        fn authorize(
            &self,
            input: &Value,
        ) -> Result<(), StsError> {
            *self.seen.lock().unwrap() = Some(input.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn token_exchange_denied_by_policy() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let mut state = state_with(claims, client(base_record(), Some("s3cret")));
        state.policy = Arc::new(DenyPolicy);

        let err = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "unauthorized_client", "a policy deny must block issuance");
    }

    #[tokio::test]
    async fn policy_input_carries_issuance_context() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let mut state = state_with(claims, client(base_record(), Some("s3cret")));
        let capture = Arc::new(CapturePolicy::default());
        state.policy = capture.clone();

        dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .expect("exchange succeeds");
        let seen = capture
            .seen
            .lock()
            .unwrap()
            .clone()
            .expect("policy saw an input");
        assert_eq!(seen["sts"]["grant"], "token_exchange");
        assert_eq!(seen["sts"]["client_id"], "agent-client");
        assert_eq!(seen["sts"]["subject"], "did:example:user");
    }

    #[tokio::test]
    async fn jwt_bearer_denied_by_policy() {
        let id_jag = json!({
            "iss": "did:webvh:example:gw",
            "sub": "did:example:user",
            "aud": "did:webvh:example:gw",
            "client_id": "agent-client",
            "jti": "grant-policy",
            "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let mut claims = HashMap::new();
        claims.insert(assertion.clone(), id_jag);
        let mut state = state_with(claims, client(base_record(), Some("s3cret")));
        state.policy = Arc::new(DenyPolicy);

        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "unauthorized_client", "a policy deny must block redemption");
    }

    /// Trust-check mock that injects a fixed results block when the list is set.
    struct MockTrustChecker {
        results: Value,
    }

    #[async_trait::async_trait]
    impl crate::sts::trust_check::StsTrustChecker for MockTrustChecker {
        async fn evaluate(
            &self,
            _subject_id: &str,
            _tenant_id: Option<&str>,
            _input: &Value,
            list: &[crate::trust_registry_verification::TrustCheckElement],
        ) -> Option<Value> {
            if list.is_empty() {
                None
            } else {
                Some(self.results.clone())
            }
        }
    }

    /// Policy mock that denies unless every caller-leg trust check result is `ok`.
    struct TrustAwarePolicy;

    impl crate::sts::policy::StsPolicyEvaluator for TrustAwarePolicy {
        fn authorize(
            &self,
            input: &Value,
        ) -> Result<(), StsError> {
            let all_ok = input
                .get("trust_check_results")
                .and_then(|r| r.get("caller"))
                .and_then(|c| c.as_array())
                .map(|arr| {
                    arr.iter().all(|r| {
                        r.get("ok")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(true);
            if all_ok {
                Ok(())
            } else {
                Err(StsError::UnauthorizedClient("trust check failed".to_string()))
            }
        }
    }

    fn trust_check_element() -> crate::trust_registry_verification::TrustCheckElement {
        crate::trust_registry_verification::TrustCheckElement {
            id: "e1".to_string(),
            trust_registry_id: "reg".to_string(),
            authority_source: None,
            authority_sources: Default::default(),
            query_type: crate::trust_registry_verification::trust_check_element::TrqpQueryType::Recognition,
            query: crate::trust_registry_verification::trust_check_element::TrqpQueryParams::default(),
            timeout_secs: None,
            name: None,
            subject: Default::default(),
        }
    }

    #[tokio::test]
    async fn trust_check_failure_denies_when_policy_checks_it() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let mut record = base_record();
        record.trust_check_list = vec![trust_check_element()];
        let mut state = state_with(claims, client(record, Some("s3cret")));
        state.trust_checker = Arc::new(MockTrustChecker {
            results: json!({ "caller": [{ "id": "e1", "ok": false, "error": { "code": "NOT_RECOGNIZED" } }], "target": [] }),
        });
        state.policy = Arc::new(TrustAwarePolicy);

        let err = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "unauthorized_client", "a failed trust check must block issuance");
    }

    #[tokio::test]
    async fn trust_check_pass_allows_issuance() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let mut record = base_record();
        record.trust_check_list = vec![trust_check_element()];
        let mut state = state_with(claims, client(record, Some("s3cret")));
        state.trust_checker = Arc::new(MockTrustChecker {
            results: json!({ "caller": [{ "id": "e1", "ok": true }], "target": [] }),
        });
        state.policy = Arc::new(TrustAwarePolicy);

        let resp = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .expect("a passing trust check allows issuance");
        assert_eq!(resp.issued_token_type, TOKEN_TYPE_ACCESS_TOKEN);
    }

    #[test]
    fn metadata_base_url_builds_absolute_from_request() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            "gw.example:8443"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            metadata_base_url(&headers, "/api/.well-known/oauth-authorization-server", false).as_deref(),
            Some("https://gw.example:8443/api")
        );
    }

    #[test]
    fn metadata_base_url_honors_forwarded_proto_and_root_mount() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "gw.example".parse().unwrap());
        headers.insert("x-forwarded-proto", "http".parse().unwrap());
        assert_eq!(
            metadata_base_url(&headers, "/.well-known/oauth-authorization-server", true).as_deref(),
            Some("http://gw.example")
        );
    }

    #[test]
    fn metadata_base_url_none_without_host() {
        assert!(
            metadata_base_url(&HeaderMap::new(), "/.well-known/oauth-authorization-server", true).is_none(),
            "no Host ⇒ fall back to relative paths"
        );
    }

    #[test]
    fn metadata_base_url_prefers_forwarded_host_over_internal_host() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            "127.0.0.1:8080"
                .parse()
                .unwrap(),
        );
        headers.insert(
            "x-forwarded-host",
            "gw.public.example"
                .parse()
                .unwrap(),
        );
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        assert_eq!(
            metadata_base_url(&headers, "/api/.well-known/oauth-authorization-server", true).as_deref(),
            Some("https://gw.public.example/api"),
            "X-Forwarded-Host from a trusted proxy must win over the tunnel's internal Host",
        );
    }

    #[test]
    fn metadata_base_url_takes_first_forwarded_host_entry() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            "127.0.0.1:8080"
                .parse()
                .unwrap(),
        );
        headers.insert(
            "x-forwarded-host",
            "gw.public.example, inner.internal"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            metadata_base_url(&headers, "/.well-known/oauth-authorization-server", true).as_deref(),
            Some("https://gw.public.example"),
        );
    }

    #[test]
    fn metadata_base_url_parses_rfc7239_forwarded() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            "127.0.0.1:8080"
                .parse()
                .unwrap(),
        );
        headers.insert(
            "forwarded",
            "for=192.0.2.60;proto=https;host=gw.public.example"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            metadata_base_url(&headers, "/api/.well-known/oauth-authorization-server", true).as_deref(),
            Some("https://gw.public.example/api"),
        );
    }

    #[tokio::test]
    async fn failed_client_logins_lock_out_only_their_own_source_whatever_x_forwarded_for_says() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "user-1" }));
        let state = state_with(claims, client(base_record(), Some("s3cret")));
        let attacker = "203.0.113.9".parse().unwrap();
        let legitimate = "198.51.100.7"
            .parse()
            .unwrap();
        let mut wrong_secret = exchange_form();
        wrong_secret.client_secret = Some("guess".to_string());
        let mut spoofed = HeaderMap::new();
        spoofed.insert(
            "x-forwarded-for",
            "198.51.100.7"
                .parse()
                .unwrap(),
        );

        for _ in 0..11 {
            token_endpoint(
                State(state.clone()),
                Some(Extension(ClientIp(attacker))),
                None,
                spoofed.clone(),
                Form(wrong_secret.clone()),
            )
            .await;
        }
        let attacker_retry = token_endpoint(
            State(state.clone()),
            Some(Extension(ClientIp(attacker))),
            None,
            spoofed.clone(),
            Form(exchange_form()),
        )
        .await;
        assert_eq!(attacker_retry.status(), StatusCode::TOO_MANY_REQUESTS);

        let legitimate_call = token_endpoint(
            State(state.clone()),
            Some(Extension(ClientIp(legitimate))),
            None,
            HeaderMap::new(),
            Form(exchange_form()),
        )
        .await;
        assert_eq!(legitimate_call.status(), StatusCode::OK);
    }

    #[test]
    fn metadata_base_url_ignores_forwarded_headers_from_an_untrusted_peer() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "gw.example".parse().unwrap());
        headers.insert(
            "x-forwarded-host",
            "attacker.example"
                .parse()
                .unwrap(),
        );
        headers.insert("x-forwarded-proto", "http".parse().unwrap());
        headers.insert(
            "forwarded",
            "proto=http;host=other.attacker.example"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            metadata_base_url(&headers, "/api/.well-known/oauth-authorization-server", false).as_deref(),
            Some("https://gw.example/api"),
        );
    }

    /// Sends `request` from `peer` to the STS token and discovery routes behind the real client
    /// IP layer, trusting `trusted_proxies`.
    async fn through_client_ip_layer(
        state: StsState,
        trusted_proxies: &[&str],
        peer: &str,
        mut request: axum::http::Request<axum::body::Body>,
    ) -> Response {
        use tower::ServiceExt;
        let config = crate::config::types::ClientIpConfig {
            trusted_proxies: trusted_proxies
                .iter()
                .map(|cidr| cidr.parse().unwrap())
                .collect(),
        };
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(peer.parse().unwrap()));
        axum::Router::new()
            .route("/oauth2/token", axum::routing::post(token_endpoint))
            .route("/api/.well-known/oauth-authorization-server", axum::routing::get(authorization_server_metadata))
            .with_state(state)
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(config),
                crate::source_auth::client_ip::resolve_client_ip_layer,
            ))
            .oneshot(request)
            .await
            .unwrap()
    }

    fn token_request(
        secret: &str,
        forwarded_for: &str,
    ) -> axum::http::Request<axum::body::Body> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", GRANT_TYPE_TOKEN_EXCHANGE)
            .append_pair("subject_token", "subject-tok")
            .append_pair("subject_token_type", TOKEN_TYPE_JWT)
            .append_pair("client_id", "agent-client")
            .append_pair("client_secret", secret)
            .finish();
        axum::http::Request::post("/oauth2/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-forwarded-for", forwarded_for)
            .body(axum::body::Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn callers_behind_a_trusted_proxy_are_throttled_by_their_own_address() {
        let claims = HashMap::from([("subject-tok".to_string(), json!({ "sub": "user-1" }))]);
        let state = state_with(claims, client(base_record(), Some("s3cret")));
        let proxy = "10.0.0.5:40000";
        for _ in 0..11 {
            through_client_ip_layer(state.clone(), &["10.0.0.0/8"], proxy, token_request("guess", "203.0.113.9")).await;
        }

        let attacker =
            through_client_ip_layer(state.clone(), &["10.0.0.0/8"], proxy, token_request("s3cret", "203.0.113.9"))
                .await;
        assert_eq!(attacker.status(), StatusCode::TOO_MANY_REQUESTS);
        let other_caller =
            through_client_ip_layer(state.clone(), &["10.0.0.0/8"], proxy, token_request("s3cret", "198.51.100.7"))
                .await;
        assert_eq!(other_caller.status(), StatusCode::OK);

        let untrusted_peer_claiming_the_other_caller = through_client_ip_layer(
            state,
            &["10.0.0.0/8"],
            "203.0.113.9:40000",
            token_request("s3cret", "198.51.100.7"),
        )
        .await;
        assert_eq!(untrusted_peer_claiming_the_other_caller.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    async fn advertised_token_endpoint(
        trusted_proxies: &[&str],
        peer: &str,
    ) -> String {
        let state = state_with(HashMap::new(), InMemoryStsClientRegistry::new());
        let request = axum::http::Request::get("/api/.well-known/oauth-authorization-server")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-forwarded-host", "gw.public.example")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = through_client_ip_layer(state, trusted_proxies, peer, request).await;
        let body = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()["token_endpoint"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn discovery_uses_x_forwarded_host_only_from_a_trusted_proxy() {
        assert_eq!(
            advertised_token_endpoint(&["10.0.0.0/8"], "10.1.2.3:40000").await,
            "https://gw.public.example/api/oauth2/token"
        );
        assert_eq!(
            advertised_token_endpoint(&["10.0.0.0/8"], "203.0.113.9:40000").await,
            "https://127.0.0.1:8080/api/oauth2/token"
        );
        assert_eq!(advertised_token_endpoint(&[], "10.1.2.3:40000").await, "https://127.0.0.1:8080/api/oauth2/token");
    }

    #[test]
    fn a_lockout_names_client_ip_trusted_proxies_only_for_a_caller_no_trusted_proxy_forwarded() {
        let direct = Caller {
            ip: Some("10.0.0.5".parse().unwrap()),
            from_trusted_proxy: false,
        };
        let forwarded = Caller {
            from_trusted_proxy: true,
            ..direct
        };
        let unknown = Caller {
            ip: None,
            from_trusted_proxy: false,
        };

        assert!(direct.lockout_needs_proxy_hint(true));
        assert!(!direct.lockout_needs_proxy_hint(false));
        assert!(!forwarded.lockout_needs_proxy_hint(true));
        assert!(!unknown.lockout_needs_proxy_hint(true));
        assert!(LOCKOUT_PROXY_HINT.contains("client_ip.trusted_proxies"));
        assert!(!LOCKOUT_PROXY_HINT.contains("  "), "the continued lines join with single spaces");
    }

    #[test]
    fn configured_base_composes_origin_with_mount_prefix() {
        assert_eq!(
            compose_configured_base(
                Some("https://agent-gateway-1.example.com"),
                "/api/.well-known/oauth-authorization-server",
            )
            .as_deref(),
            Some("https://agent-gateway-1.example.com/api"),
        );
    }

    #[test]
    fn configured_base_uses_origin_only_and_supports_root_mount() {
        // A stray path in external_urls contributes only its origin, and a root
        // mount yields the bare origin.
        assert_eq!(
            compose_configured_base(
                Some("https://gw.public.example/ignored/path"),
                "/.well-known/oauth-authorization-server",
            )
            .as_deref(),
            Some("https://gw.public.example"),
        );
    }

    #[test]
    fn configured_base_none_when_unset_or_unparseable() {
        assert!(
            compose_configured_base(None, "/api/.well-known/oauth-authorization-server").is_none(),
            "unset ⇒ fall back to request-derived",
        );
        assert!(
            compose_configured_base(Some("not a url"), "/api/.well-known/oauth-authorization-server").is_none(),
            "unparseable base ⇒ fall back to request-derived",
        );
    }

    #[test]
    fn configured_origin_preserves_non_default_port() {
        assert_eq!(
            configured_origin("https://gw.public.example:8443/whatever").as_deref(),
            Some("https://gw.public.example:8443"),
        );
    }

    #[tokio::test]
    async fn subject_audience_allowlist_rejects_mismatch() {
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user", "aud": "https://other.example" }));
        let mut record = base_record();
        record.allowed_subject_audiences = vec!["https://sts.example".to_string()];
        let state = state_with(claims, client(record, Some("s3cret")));

        let err = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "a subject token for a disallowed audience must be rejected");
    }

    #[tokio::test]
    async fn subject_audience_allowlist_accepts_match() {
        let mut claims = HashMap::new();
        claims.insert(
            "subject-tok".to_string(),
            json!({ "sub": "did:example:user", "aud": ["https://sts.example", "https://other.example"] }),
        );
        let mut record = base_record();
        record.allowed_subject_audiences = vec!["https://sts.example".to_string()];
        let state = state_with(claims, client(record, Some("s3cret")));

        let resp = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .expect("a subject token whose aud is allowed is accepted");
        assert_eq!(resp.issued_token_type, TOKEN_TYPE_ACCESS_TOKEN);
    }

    #[tokio::test]
    async fn unsupported_grant_type_is_rejected() {
        let state = state_with(HashMap::new(), client(base_record(), Some("s3cret")));
        let form = TokenEndpointForm {
            grant_type: Some("authorization_code".to_string()),
            ..Default::default()
        };
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "unsupported_grant_type");
    }

    #[tokio::test]
    async fn missing_grant_type_is_invalid_request() {
        let state = state_with(HashMap::new(), client(base_record(), Some("s3cret")));
        let err = dispatch(&state, &HeaderMap::new(), TokenEndpointForm::default())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_request");
    }

    #[tokio::test]
    async fn vp_subject_token_unsupported_when_verifier_disabled() {
        let state = state_with(HashMap::new(), client(base_record(), Some("s3cret")));
        let mut form = exchange_form();
        form.subject_token_type = Some(TOKEN_TYPE_VP.to_string());
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        // Disabled VP verifier → unsupported token type (invalid_request family).
        assert_eq!(err.error_code(), "invalid_request");
    }

    #[tokio::test]
    async fn vp_subject_token_mints_access_token_with_proven_did() {
        let mut vps = HashMap::new();
        vps.insert("vp-token".to_string(), json!({ "sub": "did:webvh:proven-agent" }));
        let state = StsState {
            signer: Arc::new(MockSigner {
                issuer: "did:webvh:example:gw".to_string(),
            }),
            verifier: Arc::new(MockVerifier { claims: HashMap::new() }),
            vp_verifier: Arc::new(MockVpVerifier { vps }),
            clients: Arc::new(client(base_record(), Some("s3cret"))),
            policy: Arc::new(AllowAllPolicyEvaluator),
            trust_checker: Arc::new(DisabledTrustChecker),
            replay: Some(Arc::new(crate::storage::single_use::SingleUseStore::in_memory())),
            throttle: Arc::new(crate::sts::throttle::TokenEndpointThrottle::from_config(
                &crate::config::types::TokenEndpointThrottleConfig::default(),
            )),
            resource_owners: Arc::new(crate::sts::resource_owners::NoResourceOwners),
            config: StsConfig::default(),
        };
        let mut form = exchange_form();
        form.subject_token = Some("vp-token".to_string());
        form.subject_token_type = Some(TOKEN_TYPE_VP.to_string());
        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("vp exchange succeeds");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["sub"], "did:webvh:proven-agent");
        // Delegation-by-default still applies: the client is the actor.
        assert_eq!(minted["act"], json!({ "sub": "agent-client" }));
    }

    #[tokio::test]
    async fn subject_token_type_restriction_is_enforced() {
        let mut record = base_record();
        record.allowed_subject_token_types = vec![TOKEN_TYPE_ID_TOKEN.to_string()];
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "u" }));
        let state = state_with(claims, client(record, Some("s3cret")));
        // exchange_form presents a `jwt` subject, which is not in the allowlist.
        let err = dispatch(&state, &HeaderMap::new(), exchange_form())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "unauthorized_client");
    }

    /// Verifier mock that records the tenant each verification was asked for.
    struct TenantRecordingVerifier {
        claims: HashMap<String, Value>,
        tenants: std::sync::Mutex<Vec<Option<String>>>,
    }

    #[async_trait::async_trait]
    impl StsSubjectVerifier for TenantRecordingVerifier {
        async fn verify_jwt(
            &self,
            token: &str,
            tenant_id: Option<&str>,
        ) -> Result<VerifiedAssertion, StsError> {
            self.tenants
                .lock()
                .unwrap()
                .push(tenant_id.map(str::to_string));
            self.claims
                .get(token)
                .cloned()
                .map(VerifiedAssertion::named_by_sub)
                .ok_or_else(|| StsError::InvalidGrant("unknown test token".to_string()))
        }
    }

    fn tenant_recording_state(
        claims: HashMap<String, Value>,
        tenant_id: &str,
    ) -> (StsState, Arc<TenantRecordingVerifier>) {
        let verifier = Arc::new(TenantRecordingVerifier {
            claims,
            tenants: std::sync::Mutex::new(Vec::new()),
        });
        let mut record = base_record();
        record.tenant_id = Some(tenant_id.to_string());
        let mut state = state_with(HashMap::new(), client(record, Some("s3cret")));
        state.verifier = verifier.clone();
        (state, verifier)
    }

    #[tokio::test]
    async fn token_exchange_verifies_subject_and_actor_for_the_client_tenant() {
        let claims = HashMap::from([
            ("subject-tok".to_string(), json!({ "sub": "did:example:user" })),
            ("actor-tok".to_string(), json!({ "sub": "did:example:agent" })),
        ]);
        let (state, verifier) = tenant_recording_state(claims, "tenant-a");
        let mut form = exchange_form();
        form.actor_token = Some("actor-tok".to_string());
        form.actor_token_type = Some(TOKEN_TYPE_JWT.to_string());

        dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("exchange succeeds");

        assert_eq!(
            *verifier
                .tenants
                .lock()
                .unwrap(),
            vec![Some("tenant-a".to_string()), Some("tenant-a".to_string())]
        );
    }

    #[tokio::test]
    async fn jwt_bearer_authenticates_the_client_before_verifying_for_its_tenant() {
        let id_jag = json!({
            "iss": "did:webvh:example:gw", "sub": "did:example:user", "aud": "did:webvh:example:gw",
            "client_id": "agent-client", "jti": "grant-tenant", "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let (state, verifier) = tenant_recording_state(HashMap::from([(assertion.clone(), id_jag)]), "tenant-a");
        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("wrong".to_string()),
            ..Default::default()
        };

        let err = dispatch(&state, &HeaderMap::new(), form.clone())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_client");
        assert!(
            verifier
                .tenants
                .lock()
                .unwrap()
                .is_empty(),
            "an unauthenticated client's assertion is never verified"
        );

        let form = TokenEndpointForm {
            client_secret: Some("s3cret".to_string()),
            ..form
        };
        dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("redeem succeeds");
        assert_eq!(
            *verifier
                .tenants
                .lock()
                .unwrap(),
            vec![Some("tenant-a".to_string())]
        );
    }

    #[test]
    fn strategies_for_client_never_offers_another_tenants_strategy() {
        use crate::jwt_bearer::test_utils::static_okp_strategy;
        let issuer = "https://idp.example";
        let strategies = || {
            vec![
                static_okp_strategy("a", Some("tenant-a"), issuer, "k", "x"),
                static_okp_strategy("b", Some("tenant-b"), issuer, "k", "x"),
                static_okp_strategy("global", None, issuer, "k", "x"),
                static_okp_strategy("other-issuer", Some("tenant-a"), "https://other.example", "k", "x"),
            ]
        };
        let ids = |tenant: Option<&str>| {
            strategies_for_client(strategies(), issuer, tenant)
                .into_iter()
                .map(|strategy| strategy.id)
                .collect::<Vec<_>>()
        };

        assert_eq!(ids(Some("tenant-a")), vec!["a"]);
        assert_eq!(ids(Some("tenant-b")), vec!["b"]);
        assert_eq!(ids(Some("tenant-c")), vec!["global"]);
        assert_eq!(ids(None), vec!["global"]);
    }

    async fn verify_signed_token_for(
        strategies: Vec<crate::jwt_bearer::models::JwtVerificationStrategy>,
        issuer: &str,
        tenant_id: Option<&str>,
    ) -> Result<VerifiedAssertion, StsError> {
        let token = crate::jwt_bearer::test_utils::sign_ed25519_jwt(
            &json!({ "iss": issuer, "sub": "alice", "exp": now_secs() + 300 }),
            "k",
        );
        let verifier = crate::jwt_bearer::JwtBearerVerifier::new(Arc::new(crate::jwt_bearer::JwksClient::new()));
        verify_with_client_strategies(&verifier, strategies, &token, issuer, tenant_id).await
    }

    /// The strategy that accepts a subject token names its subject: its
    /// principal claim comes back with the claims, and a strategy stored with
    /// a claim the API refuses accepts nothing.
    #[tokio::test]
    async fn a_verified_assertion_is_named_by_the_accepting_strategys_claim() {
        use crate::jwt_bearer::test_utils::{ED25519_JWK_X, static_okp_strategy};
        let issuer = "https://idp.example";
        let named = |claim: Option<&str>| {
            let mut strategy = static_okp_strategy("idp", None, issuer, "k", ED25519_JWK_X);
            strategy.principal_claim = claim.map(str::to_string);
            vec![strategy]
        };

        let default = verify_signed_token_for(named(None), issuer, None)
            .await
            .unwrap();
        assert_eq!(default.principal_claim, "sub");
        let by_oid = verify_signed_token_for(named(Some("oid")), issuer, None)
            .await
            .unwrap();
        assert_eq!(by_oid.principal_claim, "oid");
        assert_eq!(by_oid.claims["sub"], "alice");

        let err = verify_signed_token_for(named(Some("iss")), issuer, None)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "{err}");
    }

    /// An issuer names callers by one claim in a tenant scope: strategies for
    /// it configured with different claims refuse the assertion before any is
    /// tried, even when only one of them holds the signing key, so the subject
    /// never depends on which strategy verifies or whose keys can be fetched.
    /// Two that name the same claim are one answer, and a tenant's own
    /// strategies are a scope apart from the appliance-global ones.
    #[tokio::test]
    async fn strategies_for_one_issuer_that_name_different_claims_refuse_the_assertion() {
        use crate::jwt_bearer::test_utils::{ED25519_JWK_X, static_okp_strategy};
        const OTHER_KEY: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        let issuer = "https://idp.example";
        let named = |id: &str, tenant: Option<&str>, key: &str, claim: Option<&str>| {
            let mut strategy = static_okp_strategy(id, tenant, issuer, "k", key);
            strategy.principal_claim = claim.map(str::to_string);
            strategy
        };

        for old_key in [ED25519_JWK_X, OTHER_KEY] {
            let err = verify_signed_token_for(
                vec![named("old", None, old_key, None), named("new", None, ED25519_JWK_X, Some("oid"))],
                issuer,
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(err.error_code(), "invalid_grant");
            assert!(
                err.to_string()
                    .contains("different claims"),
                "{err}"
            );
            assert!(
                !err.to_string()
                    .contains("old"),
                "strategy ids stay in the server log: {err}"
            );
        }

        let agreed = verify_signed_token_for(
            vec![named("one", None, OTHER_KEY, Some("oid")), named("two", None, ED25519_JWK_X, Some("oid"))],
            issuer,
            None,
        )
        .await
        .unwrap();
        assert_eq!(agreed.principal_claim, "oid");

        let scoped = || {
            vec![named("global", None, ED25519_JWK_X, None), named("own", Some("tenant-a"), ED25519_JWK_X, Some("oid"))]
        };
        assert_eq!(
            verify_signed_token_for(scoped(), issuer, Some("tenant-a"))
                .await
                .unwrap()
                .principal_claim,
            "oid"
        );
        assert_eq!(
            verify_signed_token_for(scoped(), issuer, None)
                .await
                .unwrap()
                .principal_claim,
            "sub"
        );
    }

    /// A verifier whose strategies all name callers by `oid`.
    struct OidNamingVerifier {
        claims: HashMap<String, Value>,
    }

    #[async_trait::async_trait]
    impl StsSubjectVerifier for OidNamingVerifier {
        async fn verify_jwt(
            &self,
            token: &str,
            _tenant_id: Option<&str>,
        ) -> Result<VerifiedAssertion, StsError> {
            self.claims
                .get(token)
                .cloned()
                .map(|claims| VerifiedAssertion {
                    claims,
                    principal_claim: "oid".to_string(),
                    issued_here: false,
                    presented: Default::default(),
                })
                .ok_or_else(|| StsError::InvalidGrant("unknown test token".to_string()))
        }
    }

    /// On the MCP issuer, an exchanged subject token and a redeemed ID-JAG from
    /// another issuer are bound to the issuer, the strategy's claim value and
    /// the claim's name: `[iss, oid, "oid"]`, not the token's `sub`.
    #[tokio::test]
    async fn mcp_profile_binds_exchange_and_redemption_subjects_by_the_strategys_claim() {
        use sha2::{Digest, Sha256};
        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/alpha";
        let expected = format!(
            "urn:affinidi:mcp:subject:{}",
            hex::encode(Sha256::digest(br#"["https://idp.example/","person-1","oid"]"#))
        );
        let expiry = now_secs() + 90;
        let grant = json!({
            "iss": "https://idp.example/", "sub": "pairwise", "oid": "person-1", "aud": profile.issuer,
            "resource": resource, "exp": expiry, "jti": "oid-grant", "scope": "read", "client_id": "agent-client"
        });
        let assertion = id_jag_assertion(&grant);
        let claims = HashMap::from([
            (
                "subject-tok".to_string(),
                json!({ "iss": "https://idp.example/", "sub": "pairwise", "oid": "person-1",
                    "aud": "identity-client", "exp": expiry }),
            ),
            (assertion.clone(), grant),
        ]);
        let mut record = base_record();
        record.allowed_audiences = vec![resource.into()];
        record.allowed_scopes = vec!["read".into()];
        record.allowed_subject_audiences = vec!["identity-client".into()];
        let mut state = state_with(HashMap::new(), client(record, Some("s3cret")));
        state.verifier = Arc::new(OidNamingVerifier { claims });

        let mut exchange = exchange_form();
        exchange.resource = Some(resource.into());
        exchange.scope = Some("read".into());
        let response = dispatch_with_profile(&state, &HeaderMap::new(), exchange, Some(&profile))
            .await
            .expect("exchange succeeds");
        let token: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(token["sub"], expected);

        let redemption = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.into()),
            assertion: Some(assertion),
            client_id: Some("agent-client".into()),
            client_secret: Some("s3cret".into()),
            resource: Some(resource.into()),
            scope: Some("read".into()),
            ..Default::default()
        };
        let response = dispatch_with_profile(&state, &HeaderMap::new(), redemption, Some(&profile))
            .await
            .expect("redemption succeeds");
        let token: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(token["sub"], expected);
    }

    #[tokio::test]
    async fn token_exchange_names_the_subject_and_actor_by_the_strategys_claim() {
        let claims = HashMap::from([
            ("subject-tok".to_string(), json!({ "sub": "pairwise-user", "oid": "person-1" })),
            ("actor-tok".to_string(), json!({ "sub": "pairwise-agent", "oid": "agent-1" })),
            ("no-oid-tok".to_string(), json!({ "sub": "pairwise-user" })),
        ]);
        let mut state = state_with(HashMap::new(), client(base_record(), Some("s3cret")));
        state.verifier = Arc::new(OidNamingVerifier { claims });
        let mut form = exchange_form();
        form.actor_token = Some("actor-tok".to_string());
        form.actor_token_type = Some(TOKEN_TYPE_JWT.to_string());

        let resp = dispatch(&state, &HeaderMap::new(), form)
            .await
            .expect("exchange succeeds");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["sub"], "person-1");
        assert_eq!(minted["act"]["sub"], "agent-1");

        let mut form = exchange_form();
        form.subject_token = Some("no-oid-tok".to_string());
        let err = dispatch(&state, &HeaderMap::new(), form)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "a subject token without the claim names no subject");
    }

    #[tokio::test]
    async fn a_tenant_cannot_shadow_another_tenants_issuer() {
        use crate::jwt_bearer::test_utils::{ED25519_JWK_X, static_okp_strategy};
        const VICTIM_IDP_KEY: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        let issuer = "https://idp.tenant-b.example";
        let strategies = || {
            vec![
                static_okp_strategy("attacker", Some("tenant-a"), issuer, "k", ED25519_JWK_X),
                static_okp_strategy("victim", Some("tenant-b"), issuer, "k", VICTIM_IDP_KEY),
            ]
        };

        let err = verify_signed_token_for(strategies(), issuer, Some("tenant-b"))
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant");
        assert!(
            err.to_string()
                .contains("assertion verification failed"),
            "{err}"
        );
        for tenant in [None, Some("tenant-c")] {
            let err = verify_signed_token_for(strategies(), issuer, tenant)
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_grant");
            assert!(
                err.to_string()
                    .contains("no verification strategy"),
                "client of {tenant:?}: {err}"
            );
        }

        let claims = verify_signed_token_for(strategies(), issuer, Some("tenant-a"))
            .await
            .expect("a tenant's own strategy still verifies for its own clients");
        assert_eq!(claims.claims["sub"], "alice");
    }

    #[tokio::test]
    async fn a_tenant_falls_back_to_global_strategies_only_without_its_own() {
        use crate::jwt_bearer::test_utils::{ED25519_JWK_X, static_okp_strategy};
        let issuer = "https://idp.example";
        let global = static_okp_strategy("global", None, issuer, "k", ED25519_JWK_X);

        let claims = verify_signed_token_for(vec![global.clone()], issuer, Some("tenant-a"))
            .await
            .expect("a tenant without its own strategy uses the global one");
        assert_eq!(claims.claims["sub"], "alice");

        let own =
            static_okp_strategy("own", Some("tenant-a"), issuer, "k", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        let err = verify_signed_token_for(vec![own, global], issuer, Some("tenant-a"))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("assertion verification failed"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn any_of_a_tenants_strategies_for_one_issuer_can_verify() {
        use crate::jwt_bearer::test_utils::{ED25519_JWK_X, static_okp_strategy};
        let issuer = "https://idp.example";
        let strategies = vec![
            static_okp_strategy("old", Some("tenant-a"), issuer, "k", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"),
            static_okp_strategy("new", Some("tenant-a"), issuer, "k", ED25519_JWK_X),
        ];
        let claims = verify_signed_token_for(strategies, issuer, Some("tenant-a"))
            .await
            .expect("the second strategy holds the signing key");
        assert_eq!(claims.claims["sub"], "alice");
    }

    #[test]
    fn gateway_self_trust_strategy_projects_okp_jwks() {
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                "use": "sig",
                "alg": "EdDSA",
                "kid": "key-1"
            }]
        });
        let strategy = gateway_self_trust_strategy("did:webvh:example:gw", &jwks)
            .expect("valid gateway jwks must project to a strategy");
        assert_eq!(strategy.expected_issuer, "did:webvh:example:gw");
        match strategy.jwks_source {
            crate::jwt_bearer::models::JwksSource::Static { jwks } => {
                assert_eq!(jwks.len(), 1);
                assert_eq!(jwks[0].kty, "OKP");
                assert_eq!(jwks[0].kid.as_deref(), Some("key-1"));
            }
            other => panic!("expected a Static jwks source, got {other:?}"),
        }
    }

    #[test]
    fn gateway_self_trust_strategy_rejects_jwks_without_keys() {
        let err = gateway_self_trust_strategy("did:webvh:example:gw", &json!({}))
            .expect_err("jwks without a keys array must error");
        assert!(matches!(err, StsError::ServerError(_)));
    }

    /// Self-trust has to survive a rotation. The published JWKS
    /// carries the active key **and** any retiring/carried-over keys, so a
    /// token minted just before a rotation must still be recognisable on the
    /// loopback afterwards — which means every key has to reach the strategy.
    #[test]
    fn gateway_self_trust_strategy_carries_every_published_key() {
        let jwks = json!({
            "keys": [
                { "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                  "use": "sig", "alg": "EdDSA", "kid": "vta-active" },
                { "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                  "use": "sig", "alg": "EdDSA", "kid": "vta-retiring" },
                { "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                  "use": "sig", "alg": "EdDSA", "kid": "key-1" }
            ]
        });
        let strategy = gateway_self_trust_strategy("did:webvh:example:gw", &jwks).expect("a multi-key jwks projects");
        match strategy.jwks_source {
            crate::jwt_bearer::models::JwksSource::Static { jwks } => {
                let kids: Vec<&str> = jwks
                    .iter()
                    .filter_map(|k| k.kid.as_deref())
                    .collect();
                assert_eq!(kids, vec!["vta-active", "vta-retiring", "key-1"], "every key is carried: {kids:?}");
            }
            other => panic!("expected a Static jwks source, got {other:?}"),
        }
    }

    #[test]
    fn basic_auth_parsing() {
        let mut headers = HeaderMap::new();
        let creds = base64::engine::general_purpose::STANDARD.encode("agent:secret");
        headers.insert(
            header::AUTHORIZATION,
            format!("Basic {creds}")
                .parse()
                .unwrap(),
        );
        assert_eq!(parse_basic_auth(&headers), Some(("agent".to_string(), "secret".to_string())));
    }

    #[test]
    fn basic_auth_absent_is_none() {
        assert_eq!(parse_basic_auth(&HeaderMap::new()), None);
    }

    #[test]
    fn header_basic_auth_takes_precedence_over_form() {
        let mut headers = HeaderMap::new();
        let creds = base64::engine::general_purpose::STANDARD.encode("hdr:hsec");
        headers.insert(
            header::AUTHORIZATION,
            format!("Basic {creds}")
                .parse()
                .unwrap(),
        );
        let form = TokenEndpointForm {
            client_id: Some("formid".to_string()),
            client_secret: Some("formsec".to_string()),
            ..Default::default()
        };
        assert_eq!(resolve_client_credentials(&headers, &form), (Some("hdr".to_string()), Some("hsec".to_string())));
    }

    #[test]
    fn constant_time_eq_behaviour() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    #[test]
    fn decode_unverified_issuer_reads_iss() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"iss":"did:example:x","sub":"u"}"#);
        let token = format!("h.{payload}.sig");
        assert_eq!(decode_unverified_issuer(&token), Some("did:example:x".to_string()));
    }

    #[test]
    fn decode_unverified_issuer_rejects_non_jwt() {
        assert_eq!(decode_unverified_issuer("not-a-jwt"), None);
    }

    // ── subject-path hardening ───────────────────────────────────────────────

    /// The DID `state_with` reports as this gateway's issuer.
    const GATEWAY_DID: &str = "did:webvh:example:gw";

    /// A state with no client and no verifier claims: `reject_self_issued`
    /// reads only `config.mcp_issuer`, so nothing else has to be stood up.
    fn self_issued_state() -> StsState {
        state_with(HashMap::new(), client(base_record(), Some("s3cret")))
    }

    fn jwt_with(
        header: &str,
        payload: &str,
    ) -> String {
        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!("{}.{}.sig", b64(header), b64(payload))
    }

    #[test]
    fn an_id_jag_cannot_be_presented_as_a_subject_token() {
        // An ID-JAG has its own redemption grant (`jwt-bearer`). Accepting one
        // as a subject assertion would let a caller exchange it for a token
        // with a different audience.
        let claims = json!({ "iss": GATEWAY_DID });
        let token = typed_assertion(ID_JAG_JWT_TYP, &claims);
        let state = self_issued_state();
        let err = reject_self_issued(&state, GATEWAY_DID, None, "subject", &token, &claims, false)
            .expect_err("an ID-JAG must be refused");
        assert!(matches!(err, StsError::UnsupportedTokenType(_)), "got {err:?}");
    }

    #[test]
    fn an_access_token_cannot_be_presented_as_a_subject_token() {
        // `at+jwt` is a resource credential, not a statement about who someone
        // is, so the legacy `typ: JWT` exemption must not extend to it.
        let claims = json!({ "iss": GATEWAY_DID });
        let token = typed_assertion("at+jwt", &claims);
        let state = self_issued_state();
        assert!(
            reject_self_issued(&state, GATEWAY_DID, None, "subject", &token, &claims, false).is_err(),
            "an access token is a resource credential, not an identity assertion"
        );
    }

    #[test]
    fn an_ordinary_assertion_is_accepted_as_a_subject_token() {
        // A third-party assertion must keep working whatever `typ` it carries —
        // the refusal is scoped to what *this gateway* issued, so an external
        // IdP's ID-JAG is none of its business.
        let claims = json!({ "iss": "https://idp.example" });
        let state = self_issued_state();
        for typ in ["JWT", ID_JAG_JWT_TYP, "at+jwt"] {
            let token = typed_assertion(typ, &claims);
            reject_self_issued(&state, GATEWAY_DID, None, "subject", &token, &claims, false)
                .unwrap_or_else(|e| panic!("an external {typ} should pass: {e:?}"));
        }
    }

    /// The one gateway-issued artifact the legacy endpoint still accepts.
    #[test]
    fn the_legacy_endpoint_still_accepts_its_own_access_token() {
        let claims = json!({ "iss": GATEWAY_DID });
        let token = typed_assertion("JWT", &claims);
        let state = self_issued_state();
        reject_self_issued(&state, GATEWAY_DID, None, "subject", &token, &claims, false)
            .expect("the legacy exchange accepts one of its own `typ: JWT` access tokens");
    }

    // ── self-trust follows the signing authority ─────────────────────────────

    /// A `CredentialAuthority` standing in for a VTA-backed signer: its issuer
    /// DID is **not** the local gateway's.
    struct BackendAuthority {
        issuer_did: String,
        earlier: Vec<String>,
    }

    #[async_trait::async_trait]
    impl crate::identity::authority::CredentialAuthority for BackendAuthority {
        async fn issuer_did(&self) -> anyhow::Result<String> {
            Ok(self.issuer_did.clone())
        }

        async fn earlier_issuer_dids(&self) -> Vec<String> {
            self.earlier.clone()
        }

        async fn issuer_jwks(&self) -> anyhow::Result<Value> {
            Ok(json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": "vta-key"
                }]
            }))
        }

        async fn sign_token(
            &self,
            _claims: &Value,
        ) -> anyhow::Result<String> {
            unimplemented!("not exercised by this test")
        }

        async fn sign_token_typ(
            &self,
            _claims: &Value,
            _typ: &str,
        ) -> anyhow::Result<String> {
            unimplemented!("not exercised by this test")
        }
    }

    /// A strategy store that knows about nobody, so the only way a token can be
    /// recognised is via the self-trust path.
    struct EmptyStrategies;

    #[async_trait::async_trait]
    impl crate::jwt_bearer::JwtVerificationStrategyStorage for EmptyStrategies {
        async fn create(
            &self,
            strategy: crate::jwt_bearer::models::JwtVerificationStrategy,
        ) -> anyhow::Result<crate::jwt_bearer::models::JwtVerificationStrategy> {
            Ok(strategy)
        }

        async fn get(
            &self,
            _id: &str,
        ) -> anyhow::Result<Option<crate::jwt_bearer::models::JwtVerificationStrategy>> {
            Ok(None)
        }

        async fn list(&self) -> anyhow::Result<Vec<crate::jwt_bearer::models::JwtVerificationStrategy>> {
            Ok(Vec::new())
        }

        async fn update(
            &self,
            strategy: crate::jwt_bearer::models::JwtVerificationStrategy,
        ) -> anyhow::Result<crate::jwt_bearer::models::JwtVerificationStrategy> {
            Ok(strategy)
        }

        async fn delete(
            &self,
            _id: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn subject_verifier_for(issuer_did: &str) -> JwtBearerSubjectVerifier {
        subject_verifier_with_earlier(issuer_did, &[])
    }

    fn subject_verifier_with_earlier(
        issuer_did: &str,
        earlier: &[&str],
    ) -> JwtBearerSubjectVerifier {
        let jwks_client = Arc::new(crate::jwt_bearer::JwksClient::new());
        let jwt_verifier = Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(jwks_client));
        JwtBearerSubjectVerifier::new(
            jwt_verifier,
            Arc::new(EmptyStrategies),
            Arc::new(BackendAuthority {
                issuer_did: issuer_did.to_string(),
                earlier: earlier
                    .iter()
                    .map(|did| did.to_string())
                    .collect(),
            }),
        )
    }

    /// A token the gateway signed as its own did:web before the gateway-wide
    /// default moved to a trust agent is still recognised as the gateway's own.
    #[tokio::test]
    async fn self_trust_recognises_an_earlier_issuer_of_this_gateway() {
        let earlier = "did:web:gateway.example";
        let verifier = subject_verifier_with_earlier("did:key:z6MkVta", &[earlier]);
        let token = jwt_with(r#"{"alg":"EdDSA","typ":"JWT"}"#, &format!(r#"{{"iss":"{earlier}","sub":"u"}}"#));

        let err = verifier
            .verify_jwt(&token, None)
            .await
            .expect_err("an unsigned token never verifies");
        let text = err.to_string();
        assert!(!text.contains("no verification strategy"), "it takes the self-trust path: {text}");
        assert!(text.contains("verification failed"), "it fails at signature verification: {text}");
    }

    /// When signing moves to a
    /// VTA, minted tokens carry the **VTA's** issuer DID. If self-trust were
    /// still resolved from the local issuer, the gateway would stop recognising
    /// its own tokens and loopback ID-JAG redemption would fail with "no
    /// verification strategy for issuer …".
    ///
    /// The token here is unsigned, so verification must still fail — but it has
    /// to fail *having taken the self-trust path*, which the error distinguishes.
    #[tokio::test]
    async fn self_trust_recognises_the_signing_authoritys_issuer() {
        let vta_did = "did:webvh:vta.example:gateway";
        let verifier = subject_verifier_for(vta_did);
        let token = jwt_with(r#"{"alg":"EdDSA","typ":"JWT"}"#, &format!(r#"{{"iss":"{vta_did}","sub":"u"}}"#));

        let err = verifier
            .verify_jwt(&token, None)
            .await
            .expect_err("an unsigned token never verifies");
        let text = err.to_string();
        assert!(
            !text.contains("no verification strategy"),
            "the token must be recognised as self-issued, not fall through to the strategy store: {text}"
        );
        assert!(text.contains("verification failed"), "it fails at signature verification: {text}");
    }

    /// A genuinely foreign issuer still falls through to the strategy store.
    #[tokio::test]
    async fn an_unknown_issuer_still_falls_through_to_the_strategy_store() {
        let verifier = subject_verifier_for("did:webvh:vta.example:gateway");
        let token = jwt_with(r#"{"alg":"RS256","typ":"JWT"}"#, r#"{"iss":"https://idp.example","sub":"u"}"#);

        let err = verifier
            .verify_jwt(&token, None)
            .await
            .expect_err("no strategy is registered");
        assert!(
            err.to_string()
                .contains("no verification strategy"),
            "an unknown issuer is not self-trusted: {err}"
        );
    }

    /// The active signing authority after a rotation: it signs as a VTA DID and
    /// still publishes the key the rotation retired.
    struct RotatedAuthority {
        retired_x: String,
    }

    #[async_trait::async_trait]
    impl crate::identity::authority::CredentialAuthority for RotatedAuthority {
        async fn issuer_did(&self) -> anyhow::Result<String> {
            Ok(ROTATED_ISSUER.to_string())
        }

        async fn issuer_jwks(&self) -> anyhow::Result<Value> {
            Ok(json!({ "keys": [
                { "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "active" },
                { "kty": "OKP", "crv": "Ed25519", "x": self.retired_x, "kid": "retired" },
            ]}))
        }

        async fn sign_token(
            &self,
            _claims: &Value,
        ) -> anyhow::Result<String> {
            unimplemented!("not exercised by this test")
        }

        async fn sign_token_typ(
            &self,
            _claims: &Value,
            _typ: &str,
        ) -> anyhow::Result<String> {
            unimplemented!("not exercised by this test")
        }
    }

    const ROTATED_ISSUER: &str = "did:webvh:vta.example:gateway";

    /// An ID-JAG signed by a key the gateway retired is still one the gateway
    /// issued: the verifier accepts it as the gateway's own, so the exchange
    /// must refuse it as a subject token exactly as it refuses one signed by the
    /// active key, rather than letting it skip single-use jwt-bearer redemption.
    #[tokio::test]
    async fn an_id_jag_signed_by_a_retired_key_cannot_be_exchanged() {
        let retired = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
        let public = retired.verifying_key();
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(public.as_bytes());
        let retired_did = format!("did:key:{}", multibase::encode(multibase::Base::Base58Btc, &multicodec));
        let now = now_secs();
        let claims = json!({
            "iss": retired_did, "sub": "user-1", "aud": ROTATED_ISSUER,
            "iat": now, "exp": now + 300, "jti": "retired-id-jag",
        });
        let signing_input = format!(
            "{}.{}",
            b64(json!({ "alg": "EdDSA", "typ": ID_JAG_JWT_TYP, "kid": "retired" })
                .to_string()
                .as_bytes()),
            b64(claims.to_string().as_bytes()),
        );
        let signature = ed25519_dalek::Signer::sign(&retired, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

        let jwt_verifier =
            Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(Arc::new(crate::jwt_bearer::JwksClient::new())));
        let mut state = self_issued_state();
        state.signer = Arc::new(MockSigner {
            issuer: ROTATED_ISSUER.to_string(),
        });
        state.verifier = Arc::new(JwtBearerSubjectVerifier::new(
            jwt_verifier,
            Arc::new(EmptyStrategies),
            Arc::new(RotatedAuthority {
                retired_x: b64(public.as_bytes()),
            }),
        ));
        let verified = state
            .verifier
            .verify_jwt(&token, None)
            .await
            .expect("a token signed by a published retired key verifies as the gateway's own");
        assert!(verified.issued_here);

        let mut form = exchange_form();
        form.subject_token = Some(token);
        let err = dispatch_with_profile(&state, &HeaderMap::new(), form, None)
            .await
            .expect_err("a gateway-issued ID-JAG is redeemed through jwt-bearer, never exchanged");
        assert!(matches!(err, StsError::UnsupportedTokenType(_)), "got {err:?}");
    }

    /// A gateway publishing the keys of two surfaces, each a method of the surface's own `did:webvh`.
    struct SurfaceKeysAuthority {
        jwks: Value,
    }

    #[async_trait::async_trait]
    impl crate::identity::authority::CredentialAuthority for SurfaceKeysAuthority {
        async fn issuer_did(&self) -> anyhow::Result<String> {
            Ok(GATEWAY_DID.to_string())
        }

        async fn issuer_jwks(&self) -> anyhow::Result<Value> {
            Ok(self.jwks.clone())
        }

        async fn sign_token(
            &self,
            _claims: &Value,
        ) -> anyhow::Result<String> {
            unimplemented!("not exercised by this test")
        }

        async fn sign_token_typ(
            &self,
            _claims: &Value,
            _typ: &str,
        ) -> anyhow::Result<String> {
            unimplemented!("not exercised by this test")
        }
    }

    /// A `did:webvh` token is the gateway's own only under a key of the DID it claims: one
    /// signed by surface B's published key but claiming surface A's DID is refused.
    #[tokio::test]
    async fn a_did_webvh_token_verifies_only_under_a_key_of_its_own_iss() {
        const SURFACE_A: &str = "did:webvh:QmScid:gateway.example.com:a";
        const SURFACE_B: &str = "did:webvh:QmScid:gateway.example.com:b";
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let key_a = ed25519_dalek::SigningKey::from_bytes(&[0xa1; 32]);
        let key_b = ed25519_dalek::SigningKey::from_bytes(&[0xb2; 32]);
        let jwk = |key: &ed25519_dalek::SigningKey, kid: String| json!({ "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": b64(key.verifying_key().as_bytes()), "kid": kid });
        let verifier = JwtBearerSubjectVerifier::new(
            Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(Arc::new(crate::jwt_bearer::JwksClient::new()))),
            Arc::new(EmptyStrategies),
            Arc::new(SurfaceKeysAuthority {
                jwks: json!({ "keys": [
                    jwk(&key_a, format!("{SURFACE_A}#key-0")),
                    jwk(&key_b, format!("{SURFACE_B}#key-0")),
                ]}),
            }),
        );
        let now = now_secs();
        let sign = |key: &ed25519_dalek::SigningKey, kid: String| {
            let claims = json!({ "iss": SURFACE_A, "sub": "user-1", "iat": now, "exp": now + 300 });
            let signing_input = format!(
                "{}.{}",
                b64(json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid })
                    .to_string()
                    .as_bytes()),
                b64(claims.to_string().as_bytes()),
            );
            let signature = ed25519_dalek::Signer::sign(key, signing_input.as_bytes());
            format!("{signing_input}.{}", b64(&signature.to_bytes()))
        };

        let own = verifier
            .verify_jwt(&sign(&key_a, format!("{SURFACE_A}#key-0")), None)
            .await
            .expect("a token signed by a key of its own iss verifies");
        assert!(own.issued_here);

        let err = verifier
            .verify_jwt(&sign(&key_b, format!("{SURFACE_B}#key-0")), None)
            .await
            .expect_err("surface B's key cannot sign as surface A");
        assert!(matches!(&err, StsError::InvalidGrant(reason) if reason.contains("Key not found")), "got {err:?}");
    }

    /// The gateway's own key beside a trust agent's Ed25519 key, published together as the
    /// appliance publishes them: one of the two signs now, the other signed earlier.
    struct TwoSignerAuthority {
        local: crate::identity::authority::LocalCredentialAuthority,
        agent_did: String,
        agent_jwk: Value,
        local_signs: bool,
    }

    #[async_trait::async_trait]
    impl crate::identity::authority::CredentialAuthority for TwoSignerAuthority {
        async fn issuer_did(&self) -> anyhow::Result<String> {
            match self.local_signs {
                true => self.local.issuer_did().await,
                false => Ok(self.agent_did.clone()),
            }
        }

        async fn issuer_jwks(&self) -> anyhow::Result<Value> {
            let mut jwks = self
                .local
                .issuer_jwks()
                .await?;
            jwks["keys"]
                .as_array_mut()
                .expect("keys")
                .push(self.agent_jwk.clone());
            Ok(jwks)
        }

        async fn earlier_issuer_dids(&self) -> Vec<String> {
            match self.local_signs {
                true => vec![self.agent_did.clone()],
                false => vec![
                    self.local
                        .issuer_did()
                        .await
                        .expect("gateway did"),
                ],
            }
        }

        async fn issuer_jwks_of(
            &self,
            did: &str,
        ) -> anyhow::Result<Value> {
            let mut jwks = self
                .local
                .issuer_jwks_of(did)
                .await?;
            let agent = crate::identity::authority::keys_of(&json!({ "keys": [self.agent_jwk] }), did);
            jwks["keys"]
                .as_array_mut()
                .expect("keys")
                .extend(
                    agent["keys"]
                        .as_array()
                        .expect("keys")
                        .iter()
                        .cloned(),
                );
            Ok(jwks)
        }

        async fn sign_token(
            &self,
            claims: &Value,
        ) -> anyhow::Result<String> {
            self.local
                .sign_token(claims)
                .await
        }

        async fn sign_token_typ(
            &self,
            _claims: &Value,
            _typ: &str,
        ) -> anyhow::Result<String> {
            unimplemented!("not exercised by this test")
        }
    }

    struct TwoSigners {
        verifier: JwtBearerSubjectVerifier,
        authority: Arc<TwoSignerAuthority>,
        gateway_did: String,
        agent_did: String,
        agent_key: ed25519_dalek::SigningKey,
        _storage: tempfile::TempDir,
    }

    /// A trust agent key published under the bare `kid` `gateway-jwt`, as a trust agent's
    /// Ed25519 key is, beside the gateway's own key under its bare `key-1`.
    async fn two_signers(local_signs: bool) -> TwoSigners {
        use crate::identity::authority::CredentialAuthority as _;
        let (issuer, storage) = crate::identity::test_helpers::test_vc_issuer().await;
        let local = crate::identity::authority::LocalCredentialAuthority::new(Arc::new(issuer));
        let gateway_did = local
            .issuer_did()
            .await
            .expect("gateway did");
        let agent_key = ed25519_dalek::SigningKey::from_bytes(&[0xa7; 32]);
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(
            agent_key
                .verifying_key()
                .as_bytes(),
        );
        let agent_did = format!("did:key:{}", multibase::encode(multibase::Base::Base58Btc, &multicodec));
        let agent_jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "gateway-jwt",
            "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(agent_key.verifying_key().as_bytes()),
        });
        let authority = Arc::new(TwoSignerAuthority {
            local,
            agent_did: agent_did.clone(),
            agent_jwk,
            local_signs,
        });
        TwoSigners {
            verifier: JwtBearerSubjectVerifier::new(
                Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(Arc::new(crate::jwt_bearer::JwksClient::new()))),
                Arc::new(EmptyStrategies),
                Arc::clone(&authority) as Arc<dyn crate::identity::authority::CredentialAuthority>,
            ),
            authority,
            gateway_did,
            agent_did,
            agent_key,
            _storage: storage,
        }
    }

    fn claims_of(iss: &str) -> Value {
        let now = now_secs();
        json!({ "iss": iss, "sub": "user-1", "iat": now, "exp": now + 300 })
    }

    fn signed_by(
        key: &ed25519_dalek::SigningKey,
        kid: &str,
        claims: &Value,
    ) -> String {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let signing_input = format!(
            "{}.{}",
            b64(json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid })
                .to_string()
                .as_bytes()),
            b64(claims.to_string().as_bytes()),
        );
        let signature = ed25519_dalek::Signer::sign(key, signing_input.as_bytes());
        format!("{signing_input}.{}", b64(&signature.to_bytes()))
    }

    fn assert_key_not_found(err: &StsError) {
        assert!(matches!(err, StsError::InvalidGrant(reason) if reason.contains("Key not found")), "got {err:?}");
    }

    /// A token the gateway's own key signed, under its bare `key-1`, verifies as the gateway's,
    /// whether the gateway DID is the current issuer or an earlier one.
    #[tokio::test]
    async fn a_token_the_gateway_key_signed_under_its_bare_kid_still_verifies() {
        use crate::identity::authority::CredentialAuthority as _;
        for local_signs in [true, false] {
            let signers = two_signers(local_signs).await;
            let token = signers
                .authority
                .sign_token(&claims_of(&signers.gateway_did))
                .await
                .expect("the gateway key signs");
            assert_eq!(
                jose_header_string(&token, "kid").as_deref(),
                Some("key-1"),
                "the gateway key's tokens carry its bare kid"
            );
            let verified = signers
                .verifier
                .verify_jwt(&token, None)
                .await
                .expect("the gateway key signs as the gateway DID");
            assert!(verified.issued_here);
        }
    }

    /// Another signer's key cannot sign as the gateway DID, whether that DID is the current
    /// issuer or an earlier one: a trust agent key under its bare kid is not the gateway's key.
    #[tokio::test]
    async fn a_trust_agent_key_cannot_sign_as_the_gateway_did() {
        for local_signs in [true, false] {
            let signers = two_signers(local_signs).await;
            let err = signers
                .verifier
                .verify_jwt(&signed_by(&signers.agent_key, "gateway-jwt", &claims_of(&signers.gateway_did)), None)
                .await
                .expect_err("the trust agent key is not a key of the gateway DID");
            assert_key_not_found(&err);
        }
    }

    /// A trust agent's token claims its key's own `did:key`, whether that key signs now or
    /// signed earlier, and no other published key signs as that `did:key`.
    #[tokio::test]
    async fn a_did_key_token_verifies_only_under_the_key_it_names() {
        use crate::identity::authority::CredentialAuthority as _;
        for local_signs in [false, true] {
            let signers = two_signers(local_signs).await;
            let verified = signers
                .verifier
                .verify_jwt(&signed_by(&signers.agent_key, "gateway-jwt", &claims_of(&signers.agent_did)), None)
                .await
                .expect("the trust agent key signs as its own did:key");
            assert!(verified.issued_here);

            let token = signers
                .authority
                .sign_token(&claims_of(&signers.agent_did))
                .await
                .expect("the gateway key signs");
            let err = signers
                .verifier
                .verify_jwt(&token, None)
                .await
                .expect_err("the gateway key is not the did:key's key");
            assert_key_not_found(&err);
        }
    }

    /// A `did:key` this gateway neither signs as nor signed as, such as a retired key's, is the
    /// gateway's when it publishes that key, and then only that key verifies it.
    #[tokio::test]
    async fn a_did_key_of_a_published_key_verifies_only_under_that_key() {
        let signers = two_signers(true).await;
        let mut retired = signers
            .authority
            .agent_jwk
            .clone();
        retired["kid"] = json!("retired");
        let other = ed25519_dalek::SigningKey::from_bytes(&[0x0c; 32]);
        let other_jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "key-1",
            "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(other.verifying_key().as_bytes()),
        });
        let verifier = JwtBearerSubjectVerifier::new(
            Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(Arc::new(crate::jwt_bearer::JwksClient::new()))),
            Arc::new(EmptyStrategies),
            Arc::new(SurfaceKeysAuthority {
                jwks: json!({ "keys": [retired, other_jwk] }),
            }),
        );
        let verified = verifier
            .verify_jwt(&signed_by(&signers.agent_key, "retired", &claims_of(&signers.agent_did)), None)
            .await
            .expect("a published key signs as its own did:key");
        assert!(verified.issued_here);

        let err = verifier
            .verify_jwt(&signed_by(&other, "key-1", &claims_of(&signers.agent_did)), None)
            .await
            .expect_err("only the key the did:key names verifies it");
        assert_key_not_found(&err);
    }

    /// An issuer that is this gateway's but has no published key is refused, never sent on to
    /// the strategy store.
    #[tokio::test]
    async fn the_gateways_own_issuer_without_a_key_is_refused() {
        let verifier = JwtBearerSubjectVerifier::new(
            Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(Arc::new(crate::jwt_bearer::JwksClient::new()))),
            Arc::new(EmptyStrategies),
            Arc::new(SurfaceKeysAuthority { jwks: json!({ "keys": [] }) }),
        );
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x0d; 32]);
        let err = verifier
            .verify_jwt(&signed_by(&key, "key-1", &claims_of(GATEWAY_DID)), None)
            .await
            .expect_err("no key of the gateway DID");
        assert_key_not_found(&err);
    }

    #[test]
    fn a_vp_subject_token_not_admitted_maps_to_its_token_endpoint_error() {
        use crate::identity::ssi::vp_replay::VpRefusal;

        let replayed = presentation_not_admitted(VpRefusal::Duplicate);
        assert_eq!(replayed.error_code(), "invalid_grant");
        assert_eq!(replayed.description(), VP_REPLAY_REFUSED);
        assert_eq!(replayed.http_status(), axum::http::StatusCode::BAD_REQUEST);

        let unsupported = presentation_not_admitted(VpRefusal::Unsupported);
        assert_eq!(unsupported.error_code(), "invalid_grant");
        assert_eq!(unsupported.description(), VP_PROOF_UNSUPPORTED);
        assert_eq!(unsupported.http_status(), axum::http::StatusCode::BAD_REQUEST);

        let retry_after = |error: StsError| {
            error
                .into_response()
                .headers()
                .get(header::RETRY_AFTER)
                .map(|value| {
                    value
                        .to_str()
                        .unwrap()
                        .to_string()
                })
        };
        assert_eq!(retry_after(replayed), None);
        assert_eq!(retry_after(unsupported), None);

        let over_limit = presentation_not_admitted(VpRefusal::CallerLimit);
        assert_eq!(over_limit.error_code(), "temporarily_unavailable");
        assert_eq!(over_limit.http_status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(retry_after(over_limit).as_deref(), Some("420"));

        for (refusal, seconds) in [
            (VpRefusal::TotalLimit, crate::identity::ssi::vp_replay::RECORD_SECS),
            (VpRefusal::Unavailable, crate::identity::ssi::vp_replay::UNAVAILABLE_RETRY_SECS),
        ] {
            let unrecorded = presentation_not_admitted(refusal);
            assert_eq!(unrecorded.error_code(), "temporarily_unavailable", "{refusal:?}");
            assert_eq!(unrecorded.http_status(), axum::http::StatusCode::SERVICE_UNAVAILABLE, "{refusal:?}");
            assert_eq!(retry_after(unrecorded), Some(seconds.to_string()), "{refusal:?}");
        }
    }

    #[tokio::test]
    async fn a_vp_subject_token_with_a_proof_that_is_not_keyable_is_refused_as_invalid_grant() {
        use crate::identity::ssi::vp_replay::Presented;
        let presented = Presented::new("did:example:holder", vec![None]);

        assert_eq!(
            admit_presentations(&presented, "client")
                .await
                .err(),
            Some(StsError::InvalidGrant(VP_PROOF_UNSUPPORTED.to_string()))
        );
    }

    #[tokio::test]
    async fn a_vp_subject_token_presented_a_second_time_is_refused_as_already_used() {
        use crate::identity::ssi::vp_replay::{Presented, replay_key};
        let _store = crate::storage::single_use::use_on_this_thread(Some(
            crate::storage::single_use::SingleUseStore::in_memory(),
        ));
        let signature = uuid::Uuid::new_v4();
        let key = replay_key(&serde_json::json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-rdfc-2022",
            "proofValue": multibase::encode(multibase::Base::Base58Btc, signature.as_bytes()),
        }))
        .expect("keyed");
        let presented = Presented::new("did:example:holder", vec![key]);

        assert!(
            admit_presentations(&presented, "client")
                .await
                .is_ok(),
            "the first use is admitted"
        );
        assert_eq!(
            admit_presentations(&presented, "client")
                .await
                .err(),
            Some(StsError::InvalidGrant(VP_REPLAY_REFUSED.to_string()))
        );
    }

    /// VP verifier mock that answers one presentation with `presented`.
    struct PresentingVpVerifier {
        vp: &'static str,
        sub: &'static str,
        presented: crate::identity::ssi::vp_replay::Presented,
    }

    #[async_trait::async_trait]
    impl StsVpVerifier for PresentingVpVerifier {
        async fn verify_vp(
            &self,
            vp: &str,
        ) -> Result<VerifiedAssertion, StsError> {
            if vp != self.vp {
                return Err(StsError::InvalidGrant("unknown test vp".to_string()));
            }
            Ok(VerifiedAssertion {
                presented: self.presented.clone(),
                ..VerifiedAssertion::named_by_sub(json!({ "sub": self.sub }))
            })
        }
    }

    /// Signer that fails its first signature and signs every later one,
    /// counting every attempt.
    #[derive(Default)]
    struct FailsOnceSigner {
        failed: std::sync::atomic::AtomicBool,
        attempts: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl StsSigner for FailsOnceSigner {
        async fn issuer(&self) -> Result<String, StsError> {
            Ok("did:webvh:example:gw".to_string())
        }
        async fn sign(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if !self
                .failed
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(StsError::ServerError("signing failed".to_string()));
            }
            Ok(serde_json::to_string(claims).unwrap())
        }
        async fn sign_id_jag(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            self.sign(claims).await
        }
        async fn public_jwks(&self) -> Result<Value, StsError> {
            Ok(json!({ "keys": [] }))
        }
    }

    #[tokio::test]
    async fn a_vp_actor_token_is_claimed_and_refused_when_presented_again() {
        let _store = crate::storage::single_use::use_on_this_thread(Some(
            crate::storage::single_use::SingleUseStore::in_memory(),
        ));
        let mut record = base_record();
        record.allow_impersonation = true;
        let mut claims = HashMap::new();
        claims.insert("subject-tok".to_string(), json!({ "sub": "did:example:user" }));
        let state = StsState {
            vp_verifier: Arc::new(PresentingVpVerifier {
                vp: "actor-vp",
                sub: "did:example:actor-agent",
                presented: crate::identity::ssi::vp_replay::fresh_presented("did:example:actor-agent"),
            }),
            ..state_with(claims, client(record, Some("s3cret")))
        };
        let exchange_with_actor_vp = || {
            let mut form = exchange_form();
            form.actor_token = Some("actor-vp".to_string());
            form.actor_token_type = Some(TOKEN_TYPE_VP.to_string());
            form
        };

        let first = dispatch(&state, &HeaderMap::new(), exchange_with_actor_vp())
            .await
            .expect("the first exchange with the actor presentation succeeds");
        let minted: Value = serde_json::from_str(&first.access_token).unwrap();
        assert_eq!(minted["act"]["sub"], "did:example:actor-agent");

        let again = dispatch(&state, &HeaderMap::new(), exchange_with_actor_vp())
            .await
            .unwrap_err();
        assert_eq!(again, StsError::InvalidGrant(VP_REPLAY_REFUSED.to_string()));
    }

    #[tokio::test]
    async fn a_vp_subject_token_whose_exchange_failed_at_signing_can_be_presented_again() {
        let _store = crate::storage::single_use::use_on_this_thread(Some(
            crate::storage::single_use::SingleUseStore::in_memory(),
        ));
        let state = StsState {
            signer: Arc::new(FailsOnceSigner::default()),
            vp_verifier: Arc::new(PresentingVpVerifier {
                vp: "subject-vp",
                sub: "did:example:agent",
                presented: crate::identity::ssi::vp_replay::fresh_presented("did:example:agent"),
            }),
            ..state_with(HashMap::new(), client(base_record(), Some("s3cret")))
        };
        let exchange_with_vp = || {
            let mut form = exchange_form();
            form.subject_token = Some("subject-vp".to_string());
            form.subject_token_type = Some(TOKEN_TYPE_VP.to_string());
            form
        };

        let failed = dispatch(&state, &HeaderMap::new(), exchange_with_vp())
            .await
            .unwrap_err();
        assert_eq!(failed, StsError::ServerError("signing failed".to_string()));

        let resp = dispatch(&state, &HeaderMap::new(), exchange_with_vp())
            .await
            .expect("the presentation was given back when signing failed, so it is accepted again");
        let minted: Value = serde_json::from_str(&resp.access_token).unwrap();
        assert_eq!(minted["sub"], "did:example:agent");
    }

    /// Redeems `form` three times against a signer whose first signature
    /// fails: the grant stays redeemable after that failure, is redeemed by
    /// the next attempt, and its replay is refused without another signature.
    async fn assert_redeemable_after_a_failed_signature(
        claims: HashMap<String, Value>,
        record: StsClientRecord,
        form: TokenEndpointForm,
        profile: Option<&crate::sts::mcp_profile::McpIssuerProfile>,
    ) {
        let signer = Arc::new(FailsOnceSigner::default());
        let state = StsState {
            signer: signer.clone(),
            ..state_with(claims, client(record, Some("s3cret")))
        };
        let headers = HeaderMap::new();
        let redeem = || dispatch_with_profile(&state, &headers, form.clone(), profile);

        assert_eq!(redeem().await.unwrap_err(), StsError::ServerError("signing failed".to_string()));
        let minted: Value = serde_json::from_str(
            &redeem()
                .await
                .expect("a grant whose token could not be signed is redeemed by the next attempt")
                .access_token,
        )
        .unwrap();
        assert_eq!(minted["client_id"], "agent-client");
        assert_eq!(redeem().await.unwrap_err(), StsError::InvalidGrant(ID_JAG_ALREADY_REDEEMED.to_string()));
        assert_eq!(
            signer
                .attempts
                .load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the replay is refused before anything is signed"
        );
    }

    #[tokio::test]
    async fn an_id_jag_whose_token_could_not_be_signed_stays_redeemable() {
        let id_jag = json!({
            "iss": "did:webvh:example:gw", "sub": "user-123", "aud": "did:webvh:example:gw",
            "client_id": "agent-client", "jti": "grant-signing-failed", "exp": now_secs() + 120
        });
        let assertion = id_jag_assertion(&id_jag);
        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.to_string()),
            assertion: Some(assertion.clone()),
            client_id: Some("agent-client".to_string()),
            client_secret: Some("s3cret".to_string()),
            audience: Some("https://target.example".to_string()),
            ..Default::default()
        };
        assert_redeemable_after_a_failed_signature(HashMap::from([(assertion, id_jag)]), base_record(), form, None)
            .await;
    }

    #[tokio::test]
    async fn an_mcp_id_jag_whose_token_could_not_be_signed_stays_redeemable() {
        let profile = crate::sts::mcp_profile::McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let resource = "https://gateway.example/surfaces/alpha";
        let grant = json!({
            "iss": "https://idp.example/", "sub": "user-123", "aud": profile.issuer,
            "resource": resource, "exp": now_secs() + 90, "jti": "mcp-grant-signing-failed", "scope": "read",
            "client_id": "agent-client", "act": {"sub": "verified-agent"}
        });
        let assertion = id_jag_assertion(&grant);
        let mut record = base_record();
        record.allowed_audiences = vec![resource.into()];
        record.allowed_scopes = vec!["read".into()];
        let form = TokenEndpointForm {
            grant_type: Some(GRANT_TYPE_JWT_BEARER.into()),
            assertion: Some(assertion.clone()),
            client_id: Some("agent-client".into()),
            client_secret: Some("s3cret".into()),
            resource: Some(resource.into()),
            scope: Some("read".into()),
            ..Default::default()
        };
        assert_redeemable_after_a_failed_signature(HashMap::from([(assertion, grant)]), record, form, Some(&profile))
            .await;
    }
}
