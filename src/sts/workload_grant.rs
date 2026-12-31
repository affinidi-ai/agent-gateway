//! Workload Authorization Grants (`draft-carleton-workload-authz-grant-02`).
//!
//! An agent platform, the workload issuer, signs a short-lived JWT
//! typed `oauth-wag+jwt` that names one of its agents. The agent presents it at
//! the MCP issuer's token endpoint with the `jwt-bearer` grant and no client
//! authentication, and gets an access token for one MCP resource. A grant is
//! accepted only from a registered [`WorkloadIssuer`], verified only with that
//! issuer's keys, and redeemed once.

use std::sync::Arc;

use axum::http::{HeaderMap, header};
use base64::Engine as _;
use serde_json::{Value, json};

use crate::sts::errors::StsError;
use crate::sts::handlers::StsState;
use crate::sts::mcp_profile::McpIssuerProfile;
use crate::sts::types::{TokenEndpointForm, TokenExchangeResponse};
use crate::sts::workload_issuers::{WorkloadIssuer, WorkloadIssuerStorage};

/// The system feature flag that turns Workload Authorization Grants on; off
/// unless the system settings set it.
pub const FLAG_WORKLOAD_AUTHORIZATION_GRANTS: &str = "workload_authorization_grants";

/// Whether the system settings turn Workload Authorization Grants on.
pub fn grants_enabled() -> bool {
    crate::storage::settings_store::system_flag_enabled(FLAG_WORKLOAD_AUTHORIZATION_GRANTS)
}

/// The JOSE `typ` of a Workload Authorization Grant.
pub const WORKLOAD_GRANT_JWT_TYP: &str = "oauth-wag+jwt";

/// The grant profile the MCP issuer's metadata lists in
/// `authorization_grant_profiles_supported`.
pub const WORKLOAD_GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";

/// The claim of an issued token naming the workload issuer whose grant it was
/// issued for. Like `connection_id`, it decides which surfaces may accept it.
pub const WORKLOAD_ISSUER_ID_CLAIM: &str = "workload_issuer_id";

/// The claim of an issued token holding its grant's own `iss` and `sub`.
pub const WORKLOAD_CLAIM: &str = "workload";

/// The `sts.grant` policies see for a workload authorization grant.
pub const WORKLOAD_GRANT_POLICY_LABEL: &str = "workload_authorization_grant";

/// The clock leeway the JWT verifier gives `exp` and `nbf`.
const CLOCK_LEEWAY_SECS: u64 = 60;
const MAX_SUBJECT_LEN: usize = 1024;
const MAX_JTI_LEN: usize = 1024;
/// How much of each unverified claim a refusal logs.
const MAX_LOGGED_CLAIM_LEN: usize = 256;

/// The one refusal for a grant whose signature has not been verified, so it
/// does not tell a caller which platforms are registered here. The log says why.
fn not_accepted() -> StsError {
    StsError::InvalidGrant(
        "the grant was not accepted; an administrator of this authorization server must check that its issuer is \
         registered for this resource, and the platform that signed it must sign it with a key registered here"
            .into(),
    )
}

/// Verifies a grant's signature, `iss`, `exp`, `nbf` and `aud` with a workload
/// issuer's own keys and returns its claims.
#[async_trait::async_trait]
pub trait WorkloadGrantVerifier: Send + Sync {
    async fn verify(
        &self,
        grant: &str,
        issuer: &WorkloadIssuer,
        audience: &str,
    ) -> Result<Value, StsError>;
}

/// [`WorkloadGrantVerifier`] over the JWT verifier caller authentication uses,
/// with the workload issuer's keys standing in for a verification strategy.
pub struct JwksWorkloadGrantVerifier {
    verifier: crate::jwt_bearer::JwtBearerVerifier,
}

impl JwksWorkloadGrantVerifier {
    pub fn new(jwks: Arc<crate::jwt_bearer::JwksClient>) -> Self {
        Self {
            verifier: crate::jwt_bearer::JwtBearerVerifier::new(jwks),
        }
    }
}

#[async_trait::async_trait]
impl WorkloadGrantVerifier for JwksWorkloadGrantVerifier {
    async fn verify(
        &self,
        grant: &str,
        issuer: &WorkloadIssuer,
        audience: &str,
    ) -> Result<Value, StsError> {
        let strategy = crate::jwt_bearer::models::JwtVerificationStrategy {
            // The fetched keys are cached by this id, so naming the issuer's last
            // update keeps keys fetched before an update from verifying after it.
            id: format!(
                "workload-issuer:{}:{}",
                issuer.id,
                issuer
                    .updated_at
                    .timestamp_micros()
            ),
            tenant_id: issuer.tenant_id.clone(),
            name: issuer.name.clone(),
            expected_issuer: issuer.issuer.clone(),
            jwks_source: issuer.jwks_source.clone(),
            principal_claim: None,
            created_at: issuer.created_at,
            updated_at: issuer.updated_at,
        };
        self.verifier
            .validate(
                grant,
                &strategy,
                &[audience.to_string()],
                crate::jwt_bearer::models::AudienceClaim::Aud,
            )
            .await
            .map_err(|error| {
                tracing::info!(workload_issuer = %issuer.id, %error, "Refused a workload authorization grant that did not verify");
                not_accepted()
            })
    }
}

/// Used when no JWKS client is available: no grant can be verified.
pub struct DisabledWorkloadGrantVerifier;

#[async_trait::async_trait]
impl WorkloadGrantVerifier for DisabledWorkloadGrantVerifier {
    async fn verify(
        &self,
        _grant: &str,
        _issuer: &WorkloadIssuer,
        _audience: &str,
    ) -> Result<Value, StsError> {
        Err(StsError::ServerError("workload authorization grants cannot be verified".into()))
    }
}

/// What the token endpoint needs to accept workload authorization grants.
#[derive(Clone)]
pub struct WorkloadGrants {
    pub issuers: Option<Arc<dyn WorkloadIssuerStorage>>,
    pub verifier: Arc<dyn WorkloadGrantVerifier>,
    /// Whether grants are turned on, read on every request: [`grants_enabled`].
    pub enabled: fn() -> bool,
}

impl Default for WorkloadGrants {
    fn default() -> Self {
        Self {
            issuers: None,
            verifier: Arc::new(DisabledWorkloadGrantVerifier),
            enabled: grants_enabled,
        }
    }
}

/// How a grant's JOSE header types it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantTyping {
    /// `oauth-wag+jwt`.
    Typed,
    /// No `typ`, or `JWT`, which names no kind of token.
    Untyped,
    /// Typed as another kind of token.
    Other,
}

fn grant_typing(token: &str) -> GrantTyping {
    if declares_workload_grant_typ(token) {
        GrantTyping::Typed
    } else if !crate::sts::handlers::has_jose_typ(token) || crate::sts::handlers::declares_jose_typ(token, "jwt") {
        GrantTyping::Untyped
    } else {
        GrantTyping::Other
    }
}

/// Whether the MCP issuer checks a `jwt-bearer` assertion as a workload
/// authorization grant: one typed as a grant, and any other that comes with
/// no client authentication and is not typed as an ID-JAG, since redeeming an
/// ID-JAG always authenticates a client.
pub(crate) fn routes_as_workload_grant(
    assertion: &str,
    client_authenticated: bool,
) -> bool {
    match grant_typing(assertion) {
        GrantTyping::Typed => true,
        _ if client_authenticated => false,
        _ => !crate::sts::handlers::declares_jose_typ(assertion, crate::sts::types::ID_JAG_JWT_TYP),
    }
}

/// Whether a compact JWS declares the workload authorization grant `typ`,
/// compared as an RFC 7515 §4.1.9 media type. It is read before the signature
/// is verified, to choose how the grant is checked; verification follows, so a
/// re-spelled header gains nothing.
pub fn declares_workload_grant_typ(token: &str) -> bool {
    crate::sts::handlers::declares_jose_typ(token, WORKLOAD_GRANT_JWT_TYP)
}

/// The claims of a compact JWS, read without verifying it.
fn unverified_claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (Some(_), Some(payload), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice(&bytes)
        .ok()
        .filter(Value::is_object)
}

/// The registration a token request belongs to: the one whose issuer and
/// required claim the grant carries and which lists the resource asked for.
/// Read before the grant's signature is verified, with that registration's keys.
pub fn matching_issuer<'a>(
    issuers: &'a [WorkloadIssuer],
    claims: &Value,
    resource: &str,
) -> Result<&'a WorkloadIssuer, StsError> {
    let mut serving = issuers
        .iter()
        .filter(|issuer| issuer.serves(claims, resource));
    match (serving.next(), serving.next()) {
        (Some(issuer), None) => Ok(issuer),
        (None, _) => {
            tracing::info!("Refused a workload authorization grant that no workload issuer accepts for the resource");
            Err(not_accepted())
        }
        (Some(first), Some(second)) => {
            tracing::error!(
                first = %first.id,
                second = %second.id,
                "Refused a workload authorization grant that more than one workload issuer accepts"
            );
            Err(not_accepted())
        }
    }
}

/// The registrations that serve this grant and can still reach `resource`. One
/// whose resource another tenant has come to serve is left out, so it does not
/// stand in the owner's way.
async fn reaching_issuers(
    issuers: Vec<WorkloadIssuer>,
    owners: &dyn crate::sts::resource_owners::StsResourceOwners,
    claims: &Value,
    resource: &str,
) -> Result<Vec<WorkloadIssuer>, StsError> {
    let mut reaching = Vec::new();
    for issuer in issuers
        .into_iter()
        .filter(|issuer| issuer.serves(claims, resource))
    {
        if issuer
            .reaches(owners, resource)
            .await?
        {
            reaching.push(issuer);
        }
    }
    Ok(reaching)
}

/// The agent a verified grant names, with the claims the token endpoint uses.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantedAgent {
    pub issuer: String,
    pub subject: String,
    pub jti: String,
    pub expires_at: u64,
    /// The grant's `scope`, when it has one.
    pub scopes: Option<Vec<String>>,
}

/// Checks the claims of a grant the verifier accepted against what the draft
/// and the workload issuer require: still the issuer's, for this authorization
/// server alone, naming an agent, unique, already issued, and short-lived.
pub fn check_grant_claims(
    claims: &Value,
    registration: &WorkloadIssuer,
    audience: &str,
    now: u64,
    max_lifetime_secs: u64,
    untyped: bool,
) -> Result<GrantedAgent, StsError> {
    let refuse = |reason: &str| {
        Err(StsError::InvalidGrant(format!("the grant {reason}; the platform that signed it must correct it")))
    };
    if !registration.matches(claims) {
        return refuse("is not its issuer's");
    }
    let text = |name: &str, max: usize| {
        claims
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= max)
            .map(str::to_string)
    };
    let for_this_server = match claims.get("aud") {
        Some(Value::String(single)) => single == audience,
        Some(Value::Array(items)) => matches!(items.as_slice(), [Value::String(only)] if only == audience),
        _ => false,
    };
    if !for_this_server {
        return refuse("is not for this authorization server alone");
    }
    let Some(subject) = text("sub", MAX_SUBJECT_LEN) else {
        return refuse("names no agent");
    };
    let Some(jti) = text("jti", MAX_JTI_LEN) else {
        return refuse("has no jti");
    };
    // A NumericDate may carry a fraction; each is rounded against the grant.
    let date = |name: &str, round: fn(f64) -> f64| {
        claims
            .get(name)
            .and_then(Value::as_f64)
            .filter(|seconds| *seconds >= 0.0)
            .map(|seconds| round(seconds) as u64)
    };
    let Some(issued_at) = date("iat", f64::ceil) else {
        return refuse("has no iat");
    };
    if issued_at > now.saturating_add(CLOCK_LEEWAY_SECS) {
        return refuse("is issued in the future");
    }
    let Some(expires_at) = date("exp", f64::floor) else {
        return refuse("has no exp");
    };
    if expires_at.saturating_add(CLOCK_LEEWAY_SECS) <= now {
        return refuse("has expired");
    }
    if expires_at.saturating_sub(now) > max_lifetime_secs {
        return refuse("lives longer than this authorization server accepts");
    }
    // Without a type to tell it from the platform's other tokens, a long-lived one
    // must not become a grant once it nears its expiry.
    if untyped && expires_at.saturating_sub(issued_at) > max_lifetime_secs {
        return refuse("is untyped and lives longer than this authorization server accepts");
    }
    let scopes = match claims.get("scope") {
        None => None,
        Some(Value::String(scope)) => Some(crate::sts::token_exchange::parse_scope(scope)),
        Some(_) => return refuse("has a scope that is not a string"),
    };
    Ok(GrantedAgent {
        issuer: registration.issuer.clone(),
        subject,
        jti,
        expires_at,
        scopes,
    })
}

/// The subject of the tokens issued for an agent. Its prefix is one no user
/// subject has, so whoever registers a workload issuer cannot sign its way to a
/// user's consents and delegated credentials. The hash covers the registration's
/// tenant, the grant's issuer and subject, and the required claim of an issuer
/// others share, so no two tenants or platforms share an agent.
pub fn bound_subject(
    registration: &WorkloadIssuer,
    agent: &GrantedAgent,
) -> Result<String, StsError> {
    use sha2::{Digest, Sha256};

    let required = registration
        .required_claim
        .as_ref()
        .map(|required| (&required.name, &required.value));
    let identity =
        serde_json_canonicalizer::to_vec(&(&registration.tenant_id, &agent.issuer, &agent.subject, required))
            .map_err(|_| StsError::ServerError("Subject binding failed".into()))?;
    Ok(format!("urn:affinidi:mcp:workload:{}", hex::encode(Sha256::digest(identity))))
}

/// The `jti` a redemption is recorded under, beside the grant's `iss`. It is
/// built from the grant alone, so a grant is spent whichever registration
/// matched it, and agents sharing an issuer don't share `jti` values. It is
/// hashed because the replay store caps the length of a recorded `jti`.
fn redemption_id(agent: &GrantedAgent) -> String {
    use sha2::{Digest, Sha256};

    hex::encode(Sha256::digest(json!([agent.subject, agent.jti]).to_string()))
}

/// The scopes an issued token carries: those requested, which must all be in
/// the grant's `scope` when it has one and in the issuer's allowed scopes;
/// without a request, the grant's scopes the issuer allows, or without a
/// grant scope, every scope the issuer allows.
pub fn granted_scopes(
    requested: Option<&str>,
    grant: Option<&[String]>,
    allowed: &[String],
) -> Result<Vec<String>, StsError> {
    let Some(requested) = requested.map(crate::sts::token_exchange::parse_scope) else {
        return Ok(match grant {
            Some(grant) => grant
                .iter()
                .filter(|scope| allowed.contains(scope))
                .cloned()
                .collect(),
            None => allowed.to_vec(),
        });
    };
    if grant.is_some_and(|grant| {
        requested
            .iter()
            .any(|scope| !grant.contains(scope))
    }) {
        return Err(StsError::InvalidScope(
            "a requested scope is not in the grant; the agent must request only the scopes its grant names".into(),
        ));
    }
    if requested
        .iter()
        .any(|scope| !allowed.contains(scope))
    {
        return Err(StsError::InvalidScope(
            "a requested scope is not allowed for this issuer's agents; an administrator of this authorization server \
             decides which are"
                .into(),
        ));
    }
    Ok(requested)
}

/// A verified grant's claims as policy sees them: without `nickname`, which
/// never decides access.
pub fn policy_claims(claims: &Value) -> Value {
    let mut claims = claims.clone();
    if let Some(object) = claims.as_object_mut() {
        object.remove("nickname");
    }
    claims
}

/// Logs a refused grant by what it claims, never the grant itself. The claims
/// are unverified, so they are bounded and written escaped.
fn log_refusal(
    grant: &str,
    error: &StsError,
) {
    let claims = unverified_claims(grant);
    let claim = |name: &str| {
        claims
            .as_ref()
            .and_then(|claims| claims.get(name))
            .and_then(Value::as_str)
            .map(|value| {
                value
                    .chars()
                    .take(MAX_LOGGED_CLAIM_LEN)
                    .collect::<String>()
            })
    };
    tracing::info!(
        target: "sts_audit",
        grant_issuer = ?claim("iss"),
        subject = ?claim("sub"),
        jti = ?claim("jti"),
        %error,
        "Refused a workload authorization grant"
    );
}

/// Exchanges a workload authorization grant for an access token to one MCP
/// resource. Every check runs before the grant is recorded as redeemed, so a
/// refused grant can be presented again.
pub(crate) async fn handle_workload_grant(
    state: &StsState,
    headers: &HeaderMap,
    form: &TokenEndpointForm,
    grant: &str,
    profile: &McpIssuerProfile,
) -> Result<TokenExchangeResponse, StsError> {
    redeem(state, headers, form, grant, profile)
        .await
        .inspect_err(|error| log_refusal(grant, error))
}

async fn redeem(
    state: &StsState,
    headers: &HeaderMap,
    form: &TokenEndpointForm,
    grant: &str,
    profile: &McpIssuerProfile,
) -> Result<TokenExchangeResponse, StsError> {
    use crate::sts::types::{BEARER, TOKEN_TYPE_ACCESS_TOKEN};

    if form.client_secret.is_some() || headers.contains_key(header::AUTHORIZATION) {
        return Err(StsError::InvalidRequest(
            "a workload authorization grant is presented without client authentication".into(),
        ));
    }
    let unavailable = || StsError::ServerError("workload issuers are unavailable".into());
    let issuers = state
        .workload
        .issuers
        .as_ref()
        .ok_or_else(unavailable)?
        .list()
        .await
        .map_err(|error| {
            tracing::error!(%error, "Failed to read the workload issuers");
            unavailable()
        })?;
    let unverified = unverified_claims(grant).ok_or_else(|| {
        StsError::InvalidGrant("the grant is not a compact JWT; the agent must present the grant as signed".into())
    })?;
    let resource = profile.requested_resource(form.resource.as_deref(), form.audience.as_deref(), false)?;
    let issuers = reaching_issuers(issuers, state.resource_owners.as_ref(), &unverified, &resource).await?;
    let registration = matching_issuer(&issuers, &unverified, &resource)?;
    let claims = state
        .workload
        .verifier
        .verify(grant, registration, &profile.issuer)
        .await?;
    let typing = grant_typing(grant);
    match typing {
        GrantTyping::Typed => {}
        GrantTyping::Untyped if registration.accept_untyped_grants => {}
        GrantTyping::Untyped => {
            return Err(StsError::InvalidGrant(
                "the grant is not typed oauth-wag+jwt; an administrator of this authorization server decides whether \
                 this issuer's untyped grants are accepted"
                    .into(),
            ));
        }
        GrantTyping::Other => {
            return Err(StsError::InvalidGrant(
                "the grant is typed as another kind of token; the platform that signed it must type it oauth-wag+jwt"
                    .into(),
            ));
        }
    }
    let now = crate::sts::handlers::now_secs();
    let max_lifetime_secs = state
        .config
        .id_jag_max_lifetime_secs;
    let untyped = typing == GrantTyping::Untyped;
    let agent = check_grant_claims(&claims, registration, &profile.issuer, now, max_lifetime_secs, untyped)?;

    let scopes = granted_scopes(form.scope.as_deref(), agent.scopes.as_deref(), &registration.allowed_scopes)?;
    let subject = bound_subject(registration, &agent)?;

    let mut policy_input = crate::sts::policy::build_policy_input(
        WORKLOAD_GRANT_POLICY_LABEL,
        "",
        &subject,
        None,
        Some(&resource),
        &scopes,
        TOKEN_TYPE_ACCESS_TOKEN,
    );
    policy_input["sts"]["client_id"] = Value::Null;
    policy_input["sts"]["resource"] = json!(resource);
    policy_input["sts"]["issuer"] = json!(profile.issuer);
    policy_input["sts"]["workload"] = json!({
        "issuer_id": registration.id,
        "iss": agent.issuer,
        "sub": agent.subject,
        "claims": policy_claims(&claims),
    });
    state
        .policy
        .authorize(&policy_input)
        .map_err(|refusal| match refusal {
            StsError::UnauthorizedClient(reason) => StsError::InvalidGrant(reason),
            other => other,
        })?;

    let max_ttl = registration
        .max_ttl_secs
        .map_or(state.config.max_ttl_secs, |cap| cap.min(state.config.max_ttl_secs));
    let ttl = crate::sts::token_exchange::effective_ttl(None, state.config.default_ttl_secs, max_ttl);
    let replay = state
        .config
        .mcp_replay
        .as_ref()
        .ok_or_else(|| StsError::ServerError("MCP replay storage is not configured".into()))?;
    // A replay is refused before a token is signed, and the grant is recorded
    // only once its token is: one whose token could not be signed is still
    // redeemable. The record stays the authoritative check, so of two
    // redemptions at once only one returns its token.
    let redemption = redemption_id(&agent);
    if replay
        .workload_grant_redeemed(&profile.issuer, &agent.issuer, &redemption, now)
        .await?
    {
        return Err(StsError::InvalidGrant(
            "the grant has already been redeemed; the agent must present a new one".into(),
        ));
    }

    let jti = uuid::Uuid::new_v4().to_string();
    let mut token_claims =
        crate::sts::token_exchange::build_access_token_claims(crate::sts::token_exchange::AccessTokenParams {
            issuer: &profile.issuer,
            subject: &subject,
            subject_act: None,
            actor_sub: None,
            client_id: None,
            audience: Some(&resource),
            scopes: &scopes,
            issued_at: now,
            ttl_secs: ttl,
            jti: &jti,
        });
    token_claims[WORKLOAD_ISSUER_ID_CLAIM] = json!(registration.id);
    token_claims[WORKLOAD_CLAIM] = json!({ "iss": agent.issuer, "sub": agent.subject });
    let token = state
        .signer
        .sign_mcp_access_token(&token_claims)
        .await?;
    let unique = replay
        .record_workload_grant(
            &profile.issuer,
            &agent.issuer,
            &redemption,
            agent
                .expires_at
                .saturating_add(CLOCK_LEEWAY_SECS),
            now,
            max_lifetime_secs.saturating_add(CLOCK_LEEWAY_SECS),
        )
        .await?;
    if !unique {
        return Err(StsError::InvalidGrant(
            "the grant has already been redeemed; the agent must present a new one".into(),
        ));
    }
    tracing::info!(
        target: "sts_audit",
        grant = WORKLOAD_GRANT_POLICY_LABEL,
        workload_issuer = %registration.id,
        subject = %subject,
        audience = %resource,
        issued_token_type = TOKEN_TYPE_ACCESS_TOKEN,
        scope = %scopes.join(" "),
        jti = %jti,
        "sts issuance"
    );
    Ok(TokenExchangeResponse {
        access_token: token,
        issued_token_type: TOKEN_TYPE_ACCESS_TOKEN.to_string(),
        token_type: BEARER.to_string(),
        expires_in: Some(ttl),
        scope: (!scopes.is_empty()).then(|| scopes.join(" ")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sts::handlers::{StsConfig, StsSigner};
    use crate::sts::workload_issuers::tests::workload_issuer;
    use crate::sts::workload_issuers::{FileSystemWorkloadIssuerStore, RequiredClaim};

    const PROFILE_ISSUER: &str = "https://gateway.example/oauth2/mcp";
    const RESOURCE: &str = "https://gateway.example/mcp/alpha";
    const GRANT_ISSUER: &str = "https://identity.anthropic.com/issuers/iss_abc";
    const NOW: u64 = 1_800_000_000;

    fn grant_claims() -> Value {
        json!({
            "iss": GRANT_ISSUER,
            "sub": "wimse://identity.anthropic.com/issuers/iss_abc/agent/agent_1",
            "aud": [PROFILE_ISSUER],
            "iat": NOW,
            "nbf": NOW - 15,
            "exp": NOW + 45,
            "jti": "K7QZ3M2XVBN4WJ5RT6YHCD2PLE",
            "tenant": "iss_abc",
            "nickname": "Ticket triage",
            "scope": "tools:read",
        })
    }

    fn compact(
        typ: Option<&str>,
        claims: &Value,
    ) -> String {
        let encode = |value: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
        let header = match typ {
            Some(typ) => json!({ "alg": "ES256", "typ": typ, "kid": "key-1" }),
            None => json!({ "alg": "ES256", "kid": "key-1" }),
        };
        format!("{}.{}.c2lnbmF0dXJl", encode(&header), encode(claims))
    }

    fn requiring(value: &str) -> WorkloadIssuer {
        WorkloadIssuer {
            id: format!("wi-{value}"),
            issuer: "https://identity.anthropic.com/agents".into(),
            required_claim: Some(RequiredClaim {
                name: "tenant".into(),
                value: value.into(),
            }),
            ..workload_issuer()
        }
    }

    fn checked(claims: &Value) -> Result<GrantedAgent, StsError> {
        check_grant_claims(claims, &workload_issuer(), PROFILE_ISSUER, NOW, 900, false)
    }

    fn with(
        field: &str,
        value: Value,
    ) -> Value {
        let mut claims = grant_claims();
        claims[field] = value;
        claims
    }

    fn without(field: &str) -> Value {
        let mut claims = grant_claims();
        claims
            .as_object_mut()
            .unwrap()
            .remove(field);
        claims
    }

    fn is_invalid_grant(result: Result<GrantedAgent, StsError>) -> bool {
        matches!(result, Err(StsError::InvalidGrant(_)))
    }

    #[test]
    fn a_grant_is_recognised_by_its_media_type() {
        assert!(declares_workload_grant_typ(&compact(Some("oauth-wag+jwt"), &grant_claims())));
        assert!(declares_workload_grant_typ(&compact(Some("application/oauth-wag+jwt"), &grant_claims())));
        assert!(declares_workload_grant_typ(&compact(Some("OAuth-WAG+JWT"), &grant_claims())));
        assert!(!declares_workload_grant_typ(&compact(Some("oauth-id-jag+jwt"), &grant_claims())));
        assert!(!declares_workload_grant_typ(&compact(Some("JWT"), &grant_claims())));
        assert!(!declares_workload_grant_typ(&compact(None, &grant_claims())));
        assert!(!declares_workload_grant_typ("not-a-jwt"));
    }

    #[test]
    fn a_grant_matches_exactly_one_registered_issuer() {
        let issuers = vec![workload_issuer(), requiring("org_1"), requiring("org_2")];
        assert_eq!(
            matching_issuer(&issuers, &grant_claims(), "https://gateway.example/mcp/alpha")
                .unwrap()
                .id,
            "wi-1"
        );
        let shared = json!({ "iss": "https://identity.anthropic.com/agents", "tenant": "org_2" });
        assert_eq!(
            matching_issuer(&issuers, &shared, "https://gateway.example/mcp/alpha")
                .unwrap()
                .id,
            "wi-org_2"
        );

        let unknown = json!({ "iss": "https://identity.anthropic.com/agents", "tenant": "org_3" });
        assert!(matches!(
            matching_issuer(&issuers, &unknown, "https://gateway.example/mcp/alpha"),
            Err(StsError::InvalidGrant(_))
        ));
        assert!(matches!(
            matching_issuer(&[], &grant_claims(), "https://gateway.example/mcp/alpha"),
            Err(StsError::InvalidGrant(_))
        ));

        let ambiguous = vec![
            workload_issuer(),
            WorkloadIssuer {
                id: "wi-2".into(),
                ..workload_issuer()
            },
        ];
        assert!(matches!(
            matching_issuer(&ambiguous, &grant_claims(), "https://gateway.example/mcp/alpha"),
            Err(StsError::InvalidGrant(_))
        ));
    }

    #[test]
    fn a_verified_grant_names_its_agent() {
        assert_eq!(
            checked(&grant_claims()),
            Ok(GrantedAgent {
                issuer: GRANT_ISSUER.into(),
                subject: "wimse://identity.anthropic.com/issuers/iss_abc/agent/agent_1".into(),
                jti: "K7QZ3M2XVBN4WJ5RT6YHCD2PLE".into(),
                expires_at: NOW + 45,
                scopes: Some(vec!["tools:read".into()]),
            })
        );
        assert_eq!(
            checked(&without("scope"))
                .unwrap()
                .scopes,
            None
        );
        assert!(checked(&with("aud", json!(PROFILE_ISSUER))).is_ok());
    }

    #[test]
    fn a_grant_is_for_this_authorization_server_alone() {
        assert!(is_invalid_grant(checked(&with("aud", json!([PROFILE_ISSUER, "https://other.example"])))));
        assert!(is_invalid_grant(checked(&with("aud", json!("https://other.example")))));
        assert!(is_invalid_grant(checked(&with("aud", json!(format!("{PROFILE_ISSUER}/token"))))));
        assert!(is_invalid_grant(checked(&without("aud"))));
    }

    #[test]
    fn a_grant_carries_its_required_claims() {
        for field in ["sub", "jti", "iat", "exp"] {
            assert!(is_invalid_grant(checked(&without(field))), "{field}");
        }
        assert!(is_invalid_grant(checked(&with("sub", json!("")))));
        assert!(is_invalid_grant(checked(&with("sub", json!("s".repeat(1025))))));
        assert!(is_invalid_grant(checked(&with("jti", json!("")))));
        assert!(is_invalid_grant(checked(&with("jti", json!(7)))));
        assert!(is_invalid_grant(checked(&with("scope", json!(["tools:read"])))));
    }

    #[test]
    fn a_grant_is_short_lived_and_already_issued() {
        assert!(is_invalid_grant(checked(&with("exp", json!(NOW + 901)))));
        assert!(checked(&with("exp", json!(NOW + 900))).is_ok());
        assert!(is_invalid_grant(checked(&with("iat", json!(NOW + 61)))));
        assert!(checked(&with("iat", json!(NOW + 60))).is_ok());
        assert!(is_invalid_grant(checked(&with("exp", json!(NOW - 61)))));
    }

    #[test]
    fn a_verified_grant_still_carries_the_required_claim() {
        let registration = requiring("org_1");
        let mut claims = with("iss", json!("https://identity.anthropic.com/agents"));
        claims["tenant"] = json!("org_1");
        assert!(check_grant_claims(&claims, &registration, PROFILE_ISSUER, NOW, 900, false).is_ok());
        claims["tenant"] = json!("org_2");
        assert!(matches!(
            check_grant_claims(&claims, &registration, PROFILE_ISSUER, NOW, 900, false),
            Err(StsError::InvalidGrant(_))
        ));
    }

    #[test]
    fn an_agent_is_never_named_as_a_user_of_the_same_issuer_and_subject() {
        let agent = checked(&grant_claims()).unwrap();
        let profile = McpIssuerProfile { issuer: PROFILE_ISSUER.into() };
        let open = bound_subject(&workload_issuer(), &agent).unwrap();
        assert!(open.starts_with("urn:affinidi:mcp:workload:"), "{open}");
        let user = profile
            .bound_subject(&grant_claims(), "sub")
            .unwrap();
        assert_ne!(open.rsplit(':').next(), user.rsplit(':').next());
    }

    #[test]
    fn an_agent_is_named_by_its_tenant_issuer_subject_and_required_claim() {
        let agent = checked(&grant_claims()).unwrap();
        let open = bound_subject(&workload_issuer(), &agent).unwrap();
        let recreated = WorkloadIssuer {
            id: "wi-recreated".into(),
            ..workload_issuer()
        };
        assert_eq!(bound_subject(&recreated, &agent).unwrap(), open);
        let other_tenant = WorkloadIssuer {
            tenant_id: Some("tenant-b".into()),
            ..workload_issuer()
        };
        assert_ne!(bound_subject(&other_tenant, &agent).unwrap(), open);
        let org_1 = bound_subject(&requiring("org_1"), &agent).unwrap();
        let org_2 = bound_subject(&requiring("org_2"), &agent).unwrap();
        assert_ne!(org_1, org_2);
        assert_ne!(org_1, open);
    }

    #[test]
    fn a_grant_date_may_carry_a_fraction() {
        let now = NOW as f64;
        assert_eq!(
            checked(&with("exp", json!(now + 45.7)))
                .unwrap()
                .expires_at,
            NOW + 45
        );
        assert!(checked(&with("iat", json!(now - 0.5))).is_ok());
        assert!(is_invalid_grant(checked(&with("iat", json!(now + 60.5)))));
        assert!(is_invalid_grant(checked(&with("exp", json!(now + 901.5)))));
        assert!(is_invalid_grant(checked(&with("exp", json!(1e300)))));
        assert!(is_invalid_grant(checked(&with("exp", json!(-1.0)))));
        assert!(is_invalid_grant(checked(&with("iat", json!("1800000000")))));
    }

    #[tokio::test]
    async fn two_platforms_of_one_issuer_may_use_the_same_jti() {
        let policy = Arc::new(Recording(std::sync::Mutex::new(None)));
        let (state, _dir) = state_with(vec![requiring("org_1"), requiring("org_2")], policy).await;
        for org in ["org_1", "org_2"] {
            let mut grant = live_grant();
            grant["iss"] = json!("https://identity.anthropic.com/agents");
            grant["tenant"] = json!(org);
            grant["sub"] = json!(format!("{org}/agent_1"));
            grant["jti"] = json!("same-jti");
            let form = form(&signed(&grant), Some(RESOURCE), None);
            exchange(&state, &HeaderMap::new(), &form)
                .await
                .unwrap_or_else(|error| panic!("{org}: {error}"));
            assert!(
                exchange(&state, &HeaderMap::new(), &form)
                    .await
                    .is_err(),
                "{org} replay"
            );
        }
    }

    #[test]
    fn scopes_default_to_the_grant_and_never_exceed_it_or_the_issuer() {
        let allowed = vec!["tools:read".to_string(), "tools:write".to_string()];
        let grant = vec!["tools:read".to_string()];
        assert_eq!(granted_scopes(None, Some(&grant), &allowed), Ok(grant.clone()));
        assert_eq!(granted_scopes(None, None, &allowed), Ok(allowed.clone()));
        assert_eq!(granted_scopes(Some("tools:read"), Some(&grant), &allowed), Ok(grant.clone()));
        assert_eq!(granted_scopes(Some("tools:write"), None, &allowed), Ok(vec!["tools:write".to_string()]));
        assert!(matches!(granted_scopes(Some("tools:write"), Some(&grant), &allowed), Err(StsError::InvalidScope(_))));
        assert!(matches!(granted_scopes(Some("admin"), None, &allowed), Err(StsError::InvalidScope(_))));
        let wide_grant = vec!["tools:read".to_string(), "admin".to_string()];
        assert_eq!(granted_scopes(None, Some(&wide_grant), &allowed), Ok(grant));
    }

    #[test]
    fn policy_never_sees_the_nickname() {
        let claims = policy_claims(&grant_claims());
        assert!(
            claims
                .get("nickname")
                .is_none()
        );
        assert_eq!(claims["tenant"], "iss_abc");
    }

    // ── Token endpoint ────────────────────────────────────────────────────────

    struct Signer;

    #[async_trait::async_trait]
    impl StsSigner for Signer {
        async fn issuer(&self) -> Result<String, StsError> {
            Ok("did:web:gateway.example".into())
        }
        async fn sign(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            Ok(claims.to_string())
        }
        async fn sign_id_jag(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            Ok(claims.to_string())
        }
        async fn public_jwks(&self) -> Result<Value, StsError> {
            Ok(json!({ "keys": [] }))
        }
    }

    /// Accepts a grant whose last segment is `valid` and returns its payload.
    struct Verifier;

    #[async_trait::async_trait]
    impl WorkloadGrantVerifier for Verifier {
        async fn verify(
            &self,
            grant: &str,
            issuer: &WorkloadIssuer,
            audience: &str,
        ) -> Result<Value, StsError> {
            assert_eq!(audience, PROFILE_ISSUER, "a grant is verified for this authorization server");
            let mut parts = grant.split('.');
            let (_, Some(payload), Some("dmFsaWQ")) = (parts.next(), parts.next(), parts.next()) else {
                return Err(not_accepted());
            };
            let claims: Value = serde_json::from_slice(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(claims["iss"], issuer.issuer.as_str(), "verified with the matched issuer's keys");
            Ok(claims)
        }
    }

    struct DenyAll;

    impl crate::sts::policy::StsPolicyEvaluator for DenyAll {
        fn authorize(
            &self,
            input: &Value,
        ) -> Result<(), StsError> {
            assert_eq!(input["sts"]["grant"], WORKLOAD_GRANT_POLICY_LABEL);
            Err(StsError::UnauthorizedClient("denied by policy".into()))
        }
    }

    struct Recording(std::sync::Mutex<Option<Value>>);

    impl crate::sts::policy::StsPolicyEvaluator for Recording {
        fn authorize(
            &self,
            input: &Value,
        ) -> Result<(), StsError> {
            *self.0.lock().unwrap() = Some(input.clone());
            Ok(())
        }
    }

    fn signed(claims: &Value) -> String {
        signed_as(Some(WORKLOAD_GRANT_JWT_TYP), claims)
    }

    /// A grant the test verifier accepts, its header typed `typ`.
    fn signed_as(
        typ: Option<&str>,
        claims: &Value,
    ) -> String {
        let unsigned = compact(typ, claims);
        let (rest, _) = unsigned
            .rsplit_once('.')
            .unwrap();
        format!("{rest}.dmFsaWQ")
    }

    fn live_grant() -> Value {
        let now = crate::sts::handlers::now_secs();
        let mut claims = grant_claims();
        claims["iat"] = json!(now);
        claims["nbf"] = json!(now - 15);
        claims["exp"] = json!(now + 45);
        claims["jti"] = json!(uuid::Uuid::new_v4().to_string());
        claims
    }

    async fn state_with(
        issuers: Vec<WorkloadIssuer>,
        policy: Arc<dyn crate::sts::policy::StsPolicyEvaluator>,
    ) -> (StsState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSystemWorkloadIssuerStore::new(dir.path().join("wi"))
            .await
            .unwrap();
        for issuer in issuers {
            store
                .create(issuer)
                .await
                .unwrap();
        }
        let state = StsState {
            signer: Arc::new(Signer),
            verifier: Arc::new(crate::sts::handlers::DisabledSubjectVerifier),
            vp_verifier: Arc::new(crate::sts::handlers::DisabledVpVerifier),
            clients: Arc::new(crate::sts::handlers::InMemoryStsClientRegistry::new()),
            policy,
            trust_checker: Arc::new(crate::sts::trust_check::DisabledTrustChecker),
            replay: None,
            throttle: Arc::new(crate::sts::throttle::TokenEndpointThrottle::from_config(
                &crate::config::types::TokenEndpointThrottleConfig::default(),
            )),
            resource_owners: Arc::new(crate::sts::resource_owners::NoResourceOwners),
            workload: WorkloadGrants {
                issuers: Some(Arc::new(store)),
                verifier: Arc::new(Verifier),
                enabled: || true,
            },
            config: StsConfig {
                mcp_issuer: Some(McpIssuerProfile { issuer: PROFILE_ISSUER.into() }),
                mcp_replay: Some(Arc::new(crate::sts::replay::McpReplay::Embedded(Arc::new(
                    crate::storage::single_use::SingleUseStore::in_memory(),
                )))),
                ..StsConfig::default()
            },
        };
        (state, dir)
    }

    fn form(
        grant: &str,
        resource: Option<&str>,
        scope: Option<&str>,
    ) -> TokenEndpointForm {
        TokenEndpointForm {
            grant_type: Some(crate::sts::types::GRANT_TYPE_JWT_BEARER.into()),
            assertion: Some(grant.into()),
            resource: resource.map(str::to_string),
            scope: scope.map(str::to_string),
            ..Default::default()
        }
    }

    async fn exchange(
        state: &StsState,
        headers: &HeaderMap,
        form: &TokenEndpointForm,
    ) -> Result<TokenExchangeResponse, StsError> {
        let profile = state
            .config
            .mcp_issuer
            .clone()
            .unwrap();
        handle_workload_grant(
            state,
            headers,
            form,
            form.assertion
                .as_deref()
                .unwrap(),
            &profile,
        )
        .await
    }

    #[tokio::test]
    async fn a_registered_issuers_grant_gets_a_token_for_the_resource() {
        let policy = Arc::new(Recording(std::sync::Mutex::new(None)));
        let (state, _dir) = state_with(vec![workload_issuer()], policy.clone()).await;
        let grant = live_grant();

        let response = exchange(&state, &HeaderMap::new(), &form(&signed(&grant), Some(RESOURCE), None))
            .await
            .expect("the grant is exchanged");

        assert_eq!(response.token_type, "Bearer");
        assert_eq!(response.issued_token_type, crate::sts::types::TOKEN_TYPE_ACCESS_TOKEN);
        assert_eq!(response.expires_in, Some(300), "not capped at the grant's 45 seconds");
        assert_eq!(response.scope.as_deref(), Some("tools:read"));
        let token: Value = serde_json::from_str(&response.access_token).unwrap();
        assert_eq!(token["iss"], PROFILE_ISSUER);
        assert_eq!(token["aud"], RESOURCE);
        assert_eq!(token["scope"], "tools:read");
        assert_eq!(token[WORKLOAD_ISSUER_ID_CLAIM], "wi-1");
        assert_eq!(token[WORKLOAD_CLAIM], json!({ "iss": GRANT_ISSUER, "sub": grant["sub"] }));
        assert!(
            token["sub"]
                .as_str()
                .unwrap()
                .starts_with("urn:affinidi:mcp:workload:")
        );
        assert!(
            token
                .get("client_id")
                .is_none()
        );
        assert!(token.get("act").is_none());
        assert!(
            token
                .get(crate::sts::token_origin::CONNECTION_ID_CLAIM)
                .is_none()
        );

        let input = policy
            .0
            .lock()
            .unwrap()
            .clone()
            .expect("policy was asked");
        assert_eq!(input["sts"]["grant"], WORKLOAD_GRANT_POLICY_LABEL);
        assert_eq!(input["sts"]["client_id"], Value::Null);
        assert_eq!(input["sts"]["subject"], token["sub"]);
        assert_eq!(input["sts"]["resource"], RESOURCE);
        assert_eq!(input["sts"]["issuer"], PROFILE_ISSUER);
        assert_eq!(input["sts"]["workload"]["issuer_id"], "wi-1");
        assert_eq!(input["sts"]["workload"]["iss"], GRANT_ISSUER);
        assert_eq!(input["sts"]["workload"]["sub"], grant["sub"]);
        assert_eq!(input["sts"]["workload"]["claims"]["tenant"], "iss_abc");
        assert!(
            input["sts"]["workload"]["claims"]
                .get("nickname")
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_grant_is_redeemed_once() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        let request = form(&signed(&live_grant()), Some(RESOURCE), None);
        exchange(&state, &HeaderMap::new(), &request)
            .await
            .expect("first redemption");
        assert!(matches!(exchange(&state, &HeaderMap::new(), &request).await, Err(StsError::InvalidGrant(_))));
    }

    #[tokio::test]
    async fn a_grant_is_redeemed_once_whichever_registration_matches_it() {
        const OTHER: &str = "https://gateway.example/other";
        let open = workload_issuer();
        let claimed = WorkloadIssuer {
            id: "wi-2".into(),
            allowed_resources: vec![OTHER.into()],
            required_claim: Some(RequiredClaim {
                name: "tenant".into(),
                value: "iss_abc".into(),
            }),
            ..workload_issuer()
        };
        let (state, _dir) = state_with(vec![open, claimed], Arc::new(Recording(Default::default()))).await;

        for (first, second) in [(RESOURCE, OTHER), (OTHER, RESOURCE)] {
            let grant = signed(&live_grant());
            exchange(&state, &HeaderMap::new(), &form(&grant, Some(first), None))
                .await
                .unwrap_or_else(|e| panic!("{first}: {e:?}"));
            let replayed = exchange(&state, &HeaderMap::new(), &form(&grant, Some(second), None)).await;
            assert!(matches!(replayed, Err(StsError::InvalidGrant(_))), "{second}: {replayed:?}");
        }
    }

    #[tokio::test]
    async fn two_agents_of_one_platform_may_use_the_same_jti() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        let mut grant = live_grant();
        for agent in ["agent_1", "agent_2"] {
            grant["sub"] = json!(agent);
            exchange(&state, &HeaderMap::new(), &form(&signed(&grant), Some(RESOURCE), None))
                .await
                .unwrap_or_else(|e| panic!("{agent}: {e:?}"));
        }
    }

    #[tokio::test]
    async fn a_grant_with_the_longest_sub_and_jti_is_redeemed_once() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        let mut grant = live_grant();
        grant["sub"] = json!("s".repeat(MAX_SUBJECT_LEN));
        grant["jti"] = json!("\"".repeat(MAX_JTI_LEN));
        let request = form(&signed(&grant), Some(RESOURCE), None);
        exchange(&state, &HeaderMap::new(), &request)
            .await
            .expect("first redemption");
        assert!(matches!(exchange(&state, &HeaderMap::new(), &request).await, Err(StsError::InvalidGrant(_))));
    }

    /// Counts its signatures, and fails the first while `fails_first` is set.
    struct CountingSigner {
        signatures: std::sync::atomic::AtomicUsize,
        fails_first: bool,
    }

    #[async_trait::async_trait]
    impl StsSigner for CountingSigner {
        async fn issuer(&self) -> Result<String, StsError> {
            Ok("did:web:gateway.example".into())
        }
        async fn sign(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            let attempt = self
                .signatures
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fails_first && attempt == 0 {
                return Err(StsError::ServerError("the signer is unavailable".into()));
            }
            Ok(claims.to_string())
        }
        async fn sign_id_jag(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            Ok(claims.to_string())
        }
        async fn public_jwks(&self) -> Result<Value, StsError> {
            Ok(json!({ "keys": [] }))
        }
    }

    async fn state_with_signer(fails_first: bool) -> (StsState, Arc<CountingSigner>, tempfile::TempDir) {
        let (mut state, dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        let signer = Arc::new(CountingSigner {
            signatures: Default::default(),
            fails_first,
        });
        state.signer = signer.clone();
        (state, signer, dir)
    }

    #[tokio::test]
    async fn a_grant_whose_token_could_not_be_signed_stays_redeemable() {
        let (state, _signer, _dir) = state_with_signer(true).await;
        let request = form(&signed(&live_grant()), Some(RESOURCE), None);
        assert!(matches!(exchange(&state, &HeaderMap::new(), &request).await, Err(StsError::ServerError(_))));
        exchange(&state, &HeaderMap::new(), &request)
            .await
            .expect("the grant is redeemed once the signer recovers");
    }

    #[tokio::test]
    async fn a_replayed_grant_is_refused_without_signing_another_token() {
        let (state, signer, _dir) = state_with_signer(false).await;
        let request = form(&signed(&live_grant()), Some(RESOURCE), None);
        exchange(&state, &HeaderMap::new(), &request)
            .await
            .expect("first redemption");
        assert!(matches!(exchange(&state, &HeaderMap::new(), &request).await, Err(StsError::InvalidGrant(_))));
        assert_eq!(
            signer
                .signatures
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a replay costs no signature"
        );
    }

    #[tokio::test]
    async fn a_refused_grant_is_not_spent() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        let grant = signed(&live_grant());
        assert!(matches!(
            exchange(&state, &HeaderMap::new(), &form(&grant, Some("https://gateway.example/mcp/beta"), None)).await,
            Err(StsError::InvalidGrant(_))
        ));
        exchange(&state, &HeaderMap::new(), &form(&grant, Some(RESOURCE), None))
            .await
            .expect("a grant refused for its resource is still redeemable");
    }

    #[tokio::test]
    async fn an_unregistered_or_unverified_grant_is_refused() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        let mut stranger = live_grant();
        stranger["iss"] = json!("https://identity.example/other");
        assert!(matches!(
            exchange(&state, &HeaderMap::new(), &form(&signed(&stranger), Some(RESOURCE), None)).await,
            Err(StsError::InvalidGrant(_))
        ));
        let forged = compact(Some(WORKLOAD_GRANT_JWT_TYP), &live_grant());
        assert!(matches!(
            exchange(&state, &HeaderMap::new(), &form(&forged, Some(RESOURCE), None)).await,
            Err(StsError::InvalidGrant(_))
        ));
    }

    #[tokio::test]
    async fn a_grant_is_presented_without_client_authentication() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        let grant = signed(&live_grant());
        let mut with_secret = form(&grant, Some(RESOURCE), None);
        with_secret.client_id = Some("client".into());
        with_secret.client_secret = Some("secret".into());
        assert!(matches!(exchange(&state, &HeaderMap::new(), &with_secret).await, Err(StsError::InvalidRequest(_))));
        let mut basic = HeaderMap::new();
        basic.insert(
            header::AUTHORIZATION,
            "Basic Y2xpZW50OnNlY3JldA=="
                .parse()
                .unwrap(),
        );
        assert!(matches!(
            exchange(&state, &basic, &form(&grant, Some(RESOURCE), None)).await,
            Err(StsError::InvalidRequest(_))
        ));
        let mut named = form(&grant, Some(RESOURCE), None);
        named.client_id = Some("ignored".into());
        exchange(&state, &HeaderMap::new(), &named)
            .await
            .expect("a client_id alone means nothing and is ignored");
    }

    #[tokio::test]
    async fn the_resource_is_required_and_must_be_the_issuers() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        for resource in [None, Some("http://gateway.example/mcp/alpha")] {
            assert!(
                matches!(
                    exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), resource, None)).await,
                    Err(StsError::InvalidTarget(_))
                ),
                "{resource:?}"
            );
        }
        let unlisted = form(&signed(&live_grant()), Some("https://gateway.example/mcp/beta"), None);
        assert!(matches!(exchange(&state, &HeaderMap::new(), &unlisted).await, Err(StsError::InvalidGrant(_))));
    }

    #[tokio::test]
    async fn a_scope_beyond_the_grant_is_refused() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        assert!(matches!(
            exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(RESOURCE), Some("tools:write")))
                .await,
            Err(StsError::InvalidScope(_))
        ));
    }

    #[tokio::test]
    async fn policy_can_refuse_a_grant() {
        let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(DenyAll)).await;
        let request = form(&signed(&live_grant()), Some(RESOURCE), None);
        match exchange(&state, &HeaderMap::new(), &request).await {
            Err(StsError::InvalidGrant(reason)) => assert_eq!(reason, "denied by policy", "a grant names no client"),
            other => panic!("expected invalid_grant, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_issuers_token_lifetime_cap_applies() {
        let capped = WorkloadIssuer {
            max_ttl_secs: Some(120),
            ..workload_issuer()
        };
        let (state, _dir) = state_with(vec![capped], Arc::new(Recording(Default::default()))).await;
        let response = exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(RESOURCE), None))
            .await
            .unwrap();
        assert_eq!(response.expires_in, Some(120));
    }

    #[tokio::test]
    async fn a_tenant_issuer_cannot_get_a_token_for_another_tenants_resource() {
        struct OtherTenant;
        #[async_trait::async_trait]
        impl crate::sts::resource_owners::StsResourceOwners for OtherTenant {
            async fn declaring_tenants(
                &self,
                _resource: &str,
            ) -> anyhow::Result<Vec<Option<String>>> {
                Ok(vec![Some("tenant-b".into())])
            }
        }
        let tenant_issuer = WorkloadIssuer {
            tenant_id: Some("tenant-a".into()),
            ..workload_issuer()
        };
        let (mut state, _dir) = state_with(vec![tenant_issuer], Arc::new(Recording(Default::default()))).await;
        state.resource_owners = Arc::new(OtherTenant);
        assert!(matches!(
            exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(RESOURCE), None)).await,
            Err(StsError::InvalidGrant(_))
        ));
    }

    /// Declares every resource for `tenant-b`.
    struct OwnedByTenantB;

    #[async_trait::async_trait]
    impl crate::sts::resource_owners::StsResourceOwners for OwnedByTenantB {
        async fn declaring_tenants(
            &self,
            _resource: &str,
        ) -> anyhow::Result<Vec<Option<String>>> {
            Ok(vec![Some("tenant-b".into())])
        }
    }

    #[tokio::test]
    async fn a_registration_that_cannot_reach_the_resource_does_not_stand_in_its_owners_way() {
        let of = |id: &str, tenant: &str| WorkloadIssuer {
            id: id.into(),
            tenant_id: Some(tenant.into()),
            ..workload_issuer()
        };
        let policy = Arc::new(Recording(Default::default()));
        let (mut state, _dir) = state_with(vec![of("wi-a", "tenant-a"), of("wi-b", "tenant-b")], policy.clone()).await;
        state.resource_owners = Arc::new(OwnedByTenantB);
        exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(RESOURCE), None))
            .await
            .expect("the owner's registration takes the grant");
        let input = policy
            .0
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(input["sts"]["workload"]["issuer_id"], "wi-b");
    }

    #[tokio::test]
    async fn a_caller_without_a_verified_grant_cannot_tell_what_is_registered() {
        let (state, _dir) = state_with(vec![requiring("org_1")], Arc::new(Recording(Default::default()))).await;
        let mut grant = live_grant();
        grant["iss"] = json!("https://identity.anthropic.com/agents");
        grant["tenant"] = json!("org_1");
        let mut unknown = grant.clone();
        unknown["iss"] = json!("https://identity.example/other");
        let mut wrong_claim = grant.clone();
        wrong_claim["tenant"] = json!("org_2");
        let unsigned = |typ, claims: &Value| compact(typ, claims);

        let mut refusals = Vec::new();
        for (presented, resource) in [
            (unsigned(Some(WORKLOAD_GRANT_JWT_TYP), &unknown), RESOURCE),
            (unsigned(Some(WORKLOAD_GRANT_JWT_TYP), &wrong_claim), RESOURCE),
            (unsigned(Some(WORKLOAD_GRANT_JWT_TYP), &grant), "https://gateway.example/mcp/beta"),
            (unsigned(Some(WORKLOAD_GRANT_JWT_TYP), &grant), RESOURCE),
            (unsigned(None, &grant), RESOURCE),
            (unsigned(Some("oauth-id-jag+jwt"), &grant), RESOURCE),
        ] {
            let refused = exchange(&state, &HeaderMap::new(), &form(&presented, Some(resource), None)).await;
            refusals.push(format!("{:?}", refused.expect_err("the grant is refused")));
        }
        assert!(
            refusals
                .iter()
                .all(|refusal| *refusal == refusals[0]),
            "{refusals:#?}"
        );
    }

    #[tokio::test]
    async fn an_untyped_grant_is_accepted_only_from_an_issuer_that_accepts_untyped_grants() {
        for typ in [None, Some("JWT")] {
            let (state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
            let refused =
                exchange(&state, &HeaderMap::new(), &form(&signed_as(typ, &live_grant()), Some(RESOURCE), None)).await;
            assert!(matches!(refused, Err(StsError::InvalidGrant(_))), "{typ:?}: {refused:?}");

            let accepting = WorkloadIssuer {
                accept_untyped_grants: true,
                ..workload_issuer()
            };
            let (state, _dir) = state_with(vec![accepting], Arc::new(Recording(Default::default()))).await;
            exchange(&state, &HeaderMap::new(), &form(&signed_as(typ, &live_grant()), Some(RESOURCE), None))
                .await
                .unwrap_or_else(|e| panic!("{typ:?}: an untyped grant from an accepting issuer: {e:?}"));
        }
    }

    #[tokio::test]
    async fn a_grant_typed_as_another_kind_of_token_is_refused_even_from_an_issuer_that_accepts_untyped_grants() {
        let accepting = WorkloadIssuer {
            accept_untyped_grants: true,
            ..workload_issuer()
        };
        let (state, _dir) = state_with(vec![accepting], Arc::new(Recording(Default::default()))).await;
        for typ in ["at+jwt", "oauth-id-jag+jwt", "application/id_token+jwt"] {
            let refused =
                exchange(&state, &HeaderMap::new(), &form(&signed_as(Some(typ), &live_grant()), Some(RESOURCE), None))
                    .await;
            assert!(matches!(refused, Err(StsError::InvalidGrant(_))), "{typ}: {refused:?}");
        }
    }

    #[tokio::test]
    async fn an_untyped_grant_that_outlives_the_limit_from_its_issue_is_refused() {
        let accepting = WorkloadIssuer {
            accept_untyped_grants: true,
            ..workload_issuer()
        };
        let (state, _dir) = state_with(vec![accepting], Arc::new(Recording(Default::default()))).await;
        let old = || {
            let mut claims = live_grant();
            claims["iat"] = json!(crate::sts::handlers::now_secs() - 3600);
            claims
        };

        let refused = exchange(&state, &HeaderMap::new(), &form(&signed_as(None, &old()), Some(RESOURCE), None)).await;
        assert!(matches!(refused, Err(StsError::InvalidGrant(_))), "{refused:?}");

        exchange(&state, &HeaderMap::new(), &form(&signed(&old()), Some(RESOURCE), None))
            .await
            .expect("a typed grant is bounded by its remaining lifetime only");
    }

    #[tokio::test]
    async fn a_grant_whose_typ_is_not_a_string_is_refused() {
        let accepting = WorkloadIssuer {
            accept_untyped_grants: true,
            ..workload_issuer()
        };
        let (state, _dir) = state_with(vec![accepting], Arc::new(Recording(Default::default()))).await;
        let encode = |value: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
        for typ in [json!(1), json!({}), json!(null), json!(["oauth-wag+jwt"])] {
            let grant = format!(
                "{}.{}.dmFsaWQ",
                encode(&json!({ "alg": "ES256", "typ": typ, "kid": "key-1" })),
                encode(&live_grant())
            );
            let refused = exchange(&state, &HeaderMap::new(), &form(&grant, Some(RESOURCE), None)).await;
            assert!(matches!(refused, Err(StsError::InvalidGrant(_))), "{typ}: {refused:?}");
        }
    }

    #[tokio::test]
    async fn registrations_of_one_platform_are_told_apart_by_the_resource_asked_for() {
        const OTHER: &str = "https://gateway.example/other";
        let registration = |id: &str, tenant: &str, resource: &str| WorkloadIssuer {
            id: id.into(),
            tenant_id: Some(tenant.into()),
            allowed_resources: vec![resource.into()],
            ..workload_issuer()
        };
        let (state, _dir) = state_with(
            vec![registration("wi-a", "tenant-a", RESOURCE), registration("wi-b", "tenant-b", OTHER)],
            Arc::new(Recording(Default::default())),
        )
        .await;

        for (resource, id) in [(RESOURCE, "wi-a"), (OTHER, "wi-b")] {
            let response = exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(resource), None))
                .await
                .unwrap_or_else(|e| panic!("{resource}: {e:?}"));
            let token: Value = serde_json::from_str(&response.access_token).unwrap();
            assert_eq!(token[WORKLOAD_ISSUER_ID_CLAIM], id);
        }

        let neither = "https://gateway.example/third";
        let refused = exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(neither), None)).await;
        assert!(matches!(refused, Err(StsError::InvalidGrant(_))), "{refused:?}");
    }

    #[test]
    fn an_assertion_without_client_authentication_is_a_grant_unless_typed_as_an_id_jag() {
        let grant = |typ: Option<&str>| compact(typ, &grant_claims());
        assert!(routes_as_workload_grant(&grant(Some(WORKLOAD_GRANT_JWT_TYP)), true));
        assert!(routes_as_workload_grant(&grant(Some(WORKLOAD_GRANT_JWT_TYP)), false));
        assert!(routes_as_workload_grant(&grant(None), false));
        assert!(routes_as_workload_grant(&grant(Some("JWT")), false));
        assert!(routes_as_workload_grant(&grant(Some("at+jwt")), false));
        assert!(!routes_as_workload_grant(&grant(Some("oauth-id-jag+jwt")), false));
        assert!(!routes_as_workload_grant(&grant(None), true));
        assert!(!routes_as_workload_grant(&grant(Some("JWT")), true));
    }

    #[tokio::test]
    async fn the_mcp_issuer_reads_an_unauthenticated_untyped_assertion_as_a_grant() {
        let accepting = WorkloadIssuer {
            accept_untyped_grants: true,
            ..workload_issuer()
        };
        let (state, _dir) = state_with(vec![accepting], Arc::new(Recording(Default::default()))).await;
        let response = crate::sts::handlers::mcp_token_endpoint(
            axum::extract::State(state),
            None,
            None,
            HeaderMap::new(),
            crate::sts::mcp_profile::McpTokenForm(form(&signed_as(None, &live_grant()), Some(RESOURCE), None)),
        )
        .await;
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn with_the_feature_flag_off_the_mcp_issuer_reads_a_grant_as_it_did_before_grants_existed() {
        let (mut state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        state.workload.enabled = || false;
        let response = crate::sts::handlers::mcp_token_endpoint(
            axum::extract::State(state),
            None,
            None,
            HeaderMap::new(),
            crate::sts::mcp_profile::McpTokenForm(form(&signed(&live_grant()), Some(RESOURCE), None)),
        )
        .await;
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["error"], "invalid_client", "a jwt-bearer request with no client, as before");
    }

    #[test]
    fn grants_are_off_unless_the_system_flag_turns_them_on() {
        assert!(!grants_enabled(), "no settings store in a unit test, so the flag reads off");
        assert!(crate::storage::settings_store::SYSTEM_ONLY_FLAGS.contains(&FLAG_WORKLOAD_AUTHORIZATION_GRANTS));
    }

    #[tokio::test]
    async fn without_its_stores_no_grant_is_accepted() {
        let (mut state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        state.workload.issuers = None;
        assert!(matches!(
            exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(RESOURCE), None)).await,
            Err(StsError::ServerError(_))
        ));
        let (mut state, _dir) = state_with(vec![workload_issuer()], Arc::new(Recording(Default::default()))).await;
        state.config.mcp_replay = None;
        assert!(matches!(
            exchange(&state, &HeaderMap::new(), &form(&signed(&live_grant()), Some(RESOURCE), None)).await,
            Err(StsError::ServerError(_))
        ));
    }
}
