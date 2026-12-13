//! Caller-context capture for Transit Point Workload Binding.
//!
//! GW1 sources caller context for the signed workload-binding VP from exactly
//! one place per Transit Point (see [`CallerContextSource`]):
//!
//! - **Transit token** — allowlisted caller-context fields captured on the
//!   Access Point path and carried forward in `X-Transit-Token`.
//! - **Bearer JWT** — claims lifted from the `Authorization: Bearer <jwt>`
//!   header presented on the Transit Point call itself.
//!
//! In both cases the operator-configured `caller_context_fields` allowlist is
//! the disclosure boundary: only the configured claims, named by top-level
//! name or dot path, are copied, each under the entry as written, and their
//! values are copied verbatim (any JSON value). A configured claim
//! that is missing from the source is simply omitted — never emitted as a null
//! or empty placeholder. GW2 policy decides whether a route strictly requires a
//! particular field.
//!
//! Signature verification of a bearer JWT is the source-auth layer's job; this
//! module operates on the token that layer has already accepted and only lifts
//! claims. It fails closed when the token is not a well-formed JWT.

use base64::Engine as _;
use serde_json::{Map, Value};

use crate::config::types::{
    CallerContextSource, ProvenanceDisclosure, WORKLOAD_GRANT_PROVENANCE_FIELD, WorkloadBindingConfig,
};
use crate::proxy::transit_token::TransitTokenClaims;

/// Caller context captured for a single Transit Point call, ready to feed the
/// workload-binding builder.
#[derive(Debug, Clone, PartialEq)]
pub struct CapturedCallerContext {
    /// Allowlisted caller-context fields, copied verbatim from the source.
    pub fields: Map<String, Value>,
    /// Stable correlation hash for the caller identity, when the source can
    /// supply one (the transit token carries `user_identity_hash`).
    pub user_hash: Option<String>,
    /// Where the caller context was sourced from.
    pub source: CallerContextSource,
}

/// Failure capturing caller context.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallerContextCaptureError {
    /// The `Authorization` header was not a usable `Bearer <jwt>` value.
    #[error("bearer JWT is malformed: {reason}")]
    MalformedBearerJwt { reason: String },
    /// `caller_source: did` was configured but the current request's
    /// authenticated identity is not [`AuthenticatedIdentity::DidAuth`]
    /// (either the request is anonymous or the surface uses a different
    /// source-auth method).
    #[error("caller_source=did requires a DID-authenticated caller; got {actual}")]
    NotDidAuthenticated { actual: &'static str },
}

/// The value an allowlist entry names in `claims`: the top-level claim whose
/// name is the whole entry, or else the value at the entry's dot path through
/// nested objects. Arrays are not indexed, so a path stops at one.
pub(crate) fn claim_at_path<'a>(
    claims: &'a Map<String, Value>,
    entry: &str,
) -> Option<&'a Value> {
    if let Some(value) = claims.get(entry) {
        return Some(value);
    }
    let mut segments = entry.split('.');
    let mut current = claims.get(segments.next()?)?;
    for segment in segments {
        current = current
            .as_object()?
            .get(segment)?;
    }
    Some(current)
}

/// Copy the allowlisted entries out of a source claim object, each under the
/// entry as written. Missing entries are omitted; values are copied as-is.
fn select_allowlisted(
    source: &Map<String, Value>,
    allowlist: &[String],
) -> Map<String, Value> {
    allowlist
        .iter()
        .filter_map(|entry| claim_at_path(source, entry).map(|value| (entry.clone(), value.clone())))
        .collect()
}

/// Capture caller context from an already-validated transit token. The token
/// holds each value under the entry as written, so entries are read by exact
/// key, as Transit Point policy input reads them.
pub fn capture_from_transit_token(
    claims: &TransitTokenClaims,
    allowlist: &[String],
) -> Result<CapturedCallerContext, CallerContextCaptureError> {
    let fields = allowlist
        .iter()
        .filter_map(|entry| {
            claims
                .caller_context_fields
                .get(entry)
                .map(|value| (entry.clone(), value.clone()))
        })
        .collect();
    Ok(CapturedCallerContext {
        fields,
        user_hash: claims
            .user_identity_hash
            .clone(),
        source: CallerContextSource::TransitToken,
    })
}

/// Capture caller context from a Transit Point call's `Authorization` header.
///
/// `authorization` is the raw header value (e.g. `"Bearer eyJ..."`). The JWT's
/// claims are lifted without re-verifying its signature — verification is the
/// source-auth layer's responsibility. Fails closed when the value is not a
/// well-formed `Bearer <jwt>`.
pub fn capture_from_bearer_jwt(
    authorization: &str,
    allowlist: &[String],
) -> Result<CapturedCallerContext, CallerContextCaptureError> {
    let claims = decode_bearer_jwt_claims(authorization)?;
    let fields = select_allowlisted(&claims, allowlist);
    Ok(CapturedCallerContext {
        fields,
        user_hash: None,
        source: CallerContextSource::AuthorizationBearerJwt,
    })
}

/// Capture caller context from the claims of a JWT the Transit Point's own
/// authentication already verified (its `source_auth` or resource token).
/// Reads the verified claims and never the request's `Authorization` header,
/// so a token the caller sent that nothing verified cannot supply fields.
pub fn capture_from_verified_claims(
    claims: &Value,
    allowlist: &[String],
) -> Result<CapturedCallerContext, CallerContextCaptureError> {
    let empty = Map::new();
    let fields = select_allowlisted(
        claims
            .as_object()
            .unwrap_or(&empty),
        allowlist,
    );
    Ok(CapturedCallerContext {
        fields,
        user_hash: None,
        source: CallerContextSource::AuthorizationBearerJwt,
    })
}

/// Capture caller context from the current request's DID-authenticated
/// identity.
///
/// The caller identity is the DID resolved by
/// [`SourceAuthConfig::DidAuth`](crate::source_auth::models::SourceAuthConfig::DidAuth);
/// the emitted `user_hash` is the caller's identity hash on a surface of
/// `tenant_id`
/// ([`AuthenticatedIdentity::principal_hash`](crate::source_auth::AuthenticatedIdentity::principal_hash)),
/// so it lines up with the delegation-vault key. When `"did"` appears on the
/// operator-configured allowlist the DID is copied into `fields.did`; every
/// other allowlist entry is silently dropped (DID Auth carries no additional
/// claims). Fails closed when the request is not DID-authenticated.
pub fn capture_from_did(
    identity: &crate::source_auth::AuthenticatedIdentity,
    allowlist: &[String],
    tenant_id: Option<&str>,
) -> Result<CapturedCallerContext, CallerContextCaptureError> {
    use crate::source_auth::AuthenticatedIdentity as I;
    let did = match identity {
        I::DidAuth { did } => did,
        I::JwtBearer { .. } => return Err(CallerContextCaptureError::NotDidAuthenticated { actual: "jwt_bearer" }),
        I::ApiKey { .. } => return Err(CallerContextCaptureError::NotDidAuthenticated { actual: "api_key" }),
        I::Mtls { .. } => return Err(CallerContextCaptureError::NotDidAuthenticated { actual: "mtls" }),
    };
    let mut source_claims = Map::new();
    source_claims.insert("did".to_string(), Value::String(did.clone()));
    let fields = select_allowlisted(&source_claims, allowlist);
    let user_hash = identity.principal_hash(tenant_id);
    Ok(CapturedCallerContext {
        fields,
        user_hash,
        source: CallerContextSource::Did,
    })
}

/// Decode the (unverified) claim set from an `Authorization: Bearer <jwt>`
/// header value. Fails closed on anything that is not a three-segment JWT whose
/// payload segment is base64url-encoded JSON object.
fn decode_bearer_jwt_claims(authorization: &str) -> Result<Map<String, Value>, CallerContextCaptureError> {
    let malformed = |reason: &str| CallerContextCaptureError::MalformedBearerJwt { reason: reason.to_string() };

    let token = authorization
        .strip_prefix("Bearer ")
        .or_else(|| authorization.strip_prefix("bearer "))
        .unwrap_or(authorization)
        .trim();
    if token.is_empty() {
        return Err(malformed("empty token"));
    }

    let mut segments = token.split('.');
    let (_header, payload, signature) = match (segments.next(), segments.next(), segments.next()) {
        (Some(h), Some(p), Some(s)) => (h, p, s),
        _ => return Err(malformed("expected three dot-separated segments")),
    };
    if segments.next().is_some() || _header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(malformed("expected exactly three non-empty segments"));
    }

    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| malformed("payload is not valid base64url"))?;
    let value: Value = serde_json::from_slice(&decoded).map_err(|_| malformed("payload is not valid JSON"))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(malformed("payload is not a JSON object")),
    }
}

// ── Workload-binding credential-subject builder ───────────────────────────────

/// Caller-context assurance level carried in `credentialSubject.workloadBinding.caller`.
pub const ASSURANCE_GATEWAY_ATTESTED: &str = "gateway_attested";
/// Assurance level when a caller-supplied credential is chained into the VP.
pub const ASSURANCE_CALLER_CREDENTIAL_CHAINED: &str = "caller_credential_chained";

/// What a Workload Binding discloses about the Workload Authorization Grant that identified its
/// caller, and, for a commitment, the opening that stays in this gateway's audit log.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkloadGrantProvenance {
    /// Carried under [`WORKLOAD_GRANT_PROVENANCE_FIELD`] in `caller.fields`.
    pub disclosed: Value,
    /// The salt and the values a `commitment` commits to.
    pub opening: Option<Value>,
}

/// The `method` a disclosed provenance names.
pub const WORKLOAD_GRANT_METHOD: &str = "workload_authorization_grant";

/// The grant behind a caller that holds the MCP issuer's token for a Workload Authorization
/// Grant: what a provenance discloses from. A Transit Point receives it in the transit token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WorkloadGrantFacts {
    pub issuer: String,
    pub subject: String,
    pub jti: String,
    /// When the gateway redeemed the grant: the token's `iat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<u64>,
}

/// The grant behind `caller`, when it holds a token the gateway's MCP issuer issued for a
/// Workload Authorization Grant: verified by this gateway's own resource server (no JWT
/// verification strategy), naming its workload issuer and the grant's `iss`, `sub` and `jti`.
/// `None` for any other caller, so a token another issuer signed can never pass for one.
pub fn workload_grant_facts(caller: Option<&crate::source_auth::AuthenticatedIdentity>) -> Option<WorkloadGrantFacts> {
    let Some(crate::source_auth::AuthenticatedIdentity::JwtBearer { claims, strategy_id: None, .. }) = caller else {
        return None;
    };
    claims
        .get(crate::sts::workload_grant::WORKLOAD_ISSUER_ID_CLAIM)
        .and_then(Value::as_str)?;
    let workload = claims.get(crate::sts::workload_grant::WORKLOAD_CLAIM)?;
    let text = |key: &str| {
        workload
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    Some(WorkloadGrantFacts {
        issuer: text("iss")?,
        subject: text("sub")?,
        jti: text("jti")?,
        verified_at: claims
            .get("iat")
            .and_then(Value::as_u64),
    })
}

/// The grant a transit token carries for a Transit Point, under
/// [`WORKLOAD_GRANT_PROVENANCE_FIELD`] in its caller context: put there by this gateway's Access
/// Point, never on a token issued for a peer gateway's request.
pub fn transit_token_workload_grant(claims: &TransitTokenClaims) -> Option<WorkloadGrantFacts> {
    if claims.fabric.is_some() {
        return None;
    }
    serde_json::from_value(
        claims
            .caller_context_fields
            .get(WORKLOAD_GRANT_PROVENANCE_FIELD)?
            .clone(),
    )
    .ok()
}

/// What `level` discloses about the grant `facts` describe. A commitment gets a fresh salt.
pub fn disclose(
    level: ProvenanceDisclosure,
    facts: &WorkloadGrantFacts,
) -> WorkloadGrantProvenance {
    let mut disclosed = Map::new();
    disclosed.insert("method".into(), Value::from(WORKLOAD_GRANT_METHOD));
    if let Some(verified_at) = facts.verified_at {
        disclosed.insert("verified_at".into(), Value::from(verified_at));
    }
    if level != ProvenanceDisclosure::Method {
        disclosed.insert("platform".into(), Value::from(facts.issuer.as_str()));
    }
    let mut opening = None;
    match level {
        ProvenanceDisclosure::Method | ProvenanceDisclosure::Platform => {}
        ProvenanceDisclosure::Commitment => {
            let salt = hex::encode(rand::random::<[u8; 32]>());
            disclosed.insert(
                "commitment".into(),
                Value::from(workload_grant_commitment(&salt, &facts.issuer, &facts.subject, &facts.jti)),
            );
            opening = Some(serde_json::json!({
                "salt": salt, "issuer": facts.issuer, "subject": facts.subject, "jti": facts.jti
            }));
        }
        ProvenanceDisclosure::Full => {
            disclosed.insert("subject".into(), Value::from(facts.subject.as_str()));
            disclosed.insert("jti".into(), Value::from(facts.jti.as_str()));
        }
    }
    WorkloadGrantProvenance {
        disclosed: Value::Object(disclosed),
        opening,
    }
}

/// What `level` discloses about `caller`'s grant; see [`workload_grant_facts`].
pub fn workload_grant_provenance(
    level: ProvenanceDisclosure,
    caller: Option<&crate::source_auth::AuthenticatedIdentity>,
) -> Option<WorkloadGrantProvenance> {
    workload_grant_facts(caller).map(|facts| disclose(level, &facts))
}

/// The commitment to a grant: `sha256:` and the hex SHA-256 of the JCS array
/// `[salt, issuer, subject, jti]`.
pub fn workload_grant_commitment(
    salt: &str,
    issuer: &str,
    subject: &str,
    jti: &str,
) -> String {
    use sha2::Digest as _;
    let canonical = serde_json_canonicalizer::to_vec(&[salt, issuer, subject, jti]).unwrap_or_default();
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(canonical)))
}

/// `captured` with any value under [`WORKLOAD_GRANT_PROVENANCE_FIELD`] removed and, when there
/// is one, `provenance` disclosed there in its place, capturing a context from `source` for it
/// when none was.
pub fn with_provenance(
    captured: Option<CapturedCallerContext>,
    provenance: Option<&WorkloadGrantProvenance>,
    source: CallerContextSource,
) -> Option<CapturedCallerContext> {
    let mut captured = match (captured, provenance) {
        (Some(captured), _) => captured,
        (None, Some(_)) => CapturedCallerContext {
            fields: Map::new(),
            user_hash: None,
            source,
        },
        (None, None) => return None,
    };
    captured
        .fields
        .remove(WORKLOAD_GRANT_PROVENANCE_FIELD);
    if let Some(provenance) = provenance {
        captured
            .fields
            .insert(WORKLOAD_GRANT_PROVENANCE_FIELD.to_string(), provenance.disclosed.clone());
    }
    Some(captured)
}

/// Optional inputs for [`build_workload_binding_subject`]. Everything is
/// optional so the builder can run on both the inbound response-injection path
/// and the outbound Transit Point path with whatever context is available.
#[derive(Debug, Default)]
pub struct WorkloadBindingInputs<'a> {
    /// Resolved managed agent identity fields (dot-notation keys). Filtered by
    /// `config.agent_fields` when that allowlist is non-empty.
    pub agent_identity_fields: Option<&'a std::collections::HashMap<String, Value>>,
    /// Captured caller context (from transit token or bearer JWT).
    pub caller: Option<&'a CapturedCallerContext>,
    /// A caller-supplied VC/VP to chain, embedded only when
    /// `config.chain_caller_credentials` is set.
    pub chained_caller_credential: Option<Value>,
    /// Gateway trace identifier.
    pub trace_id: Option<&'a str>,
    /// Structured intent object.
    pub intent: Option<Value>,
    /// Delegation-action object.
    pub delegation_actions: Option<Value>,
    /// Proxied target endpoint, embedded as `target` for provenance.
    pub target: Option<&'a str>,
}

/// Build the `credentialSubject.workloadBinding` object for a configured
/// Transit Point. Emits the nested caller-context vocabulary
/// (`agentIdentity`, `caller.{fields,user_hash,assurance,credential}`,
/// `traceId`, `intent`, `delegationAction`, `target`, `delegated`), every term of
/// which the workload attestation context defines. Policy decisions are
/// audited, never embedded: what the VP carries does not depend on audit
/// configuration.
pub fn build_workload_binding_subject(
    config: &WorkloadBindingConfig,
    inputs: WorkloadBindingInputs<'_>,
) -> Value {
    let mut binding = Map::new();

    if let Some(fields) = inputs.agent_identity_fields {
        let expanded = if config.agent_fields.is_empty() {
            crate::config::expand_dot_notation(fields)
        } else {
            let filtered: std::collections::HashMap<String, Value> = fields
                .iter()
                .filter(|(k, _)| {
                    config
                        .agent_fields
                        .iter()
                        .any(|af| af.as_str() == k.as_str())
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            crate::config::expand_dot_notation(&filtered)
        };
        let agent_identity = expanded
            .get("agentIdentity")
            .cloned()
            .unwrap_or(expanded);
        binding.insert("agentIdentity".to_string(), agent_identity);
    }

    if let Some(caller) = inputs.caller {
        let mut caller_obj = Map::new();
        if !caller.fields.is_empty() {
            caller_obj.insert("fields".to_string(), Value::Object(caller.fields.clone()));
        }
        if let Some(hash) = &caller.user_hash {
            caller_obj.insert("user_hash".to_string(), Value::String(hash.clone()));
        }
        let source_tag = match caller.source {
            CallerContextSource::TransitToken => "transit_token",
            CallerContextSource::AuthorizationBearerJwt => "jwt_bearer",
            CallerContextSource::Did => "did_auth",
        };
        caller_obj.insert("identity_source".to_string(), Value::String(source_tag.to_string()));
        let chained = config.chain_caller_credentials
            && inputs
                .chained_caller_credential
                .is_some();
        caller_obj.insert(
            "assurance".to_string(),
            Value::String(
                if chained {
                    ASSURANCE_CALLER_CREDENTIAL_CHAINED
                } else {
                    ASSURANCE_GATEWAY_ATTESTED
                }
                .to_string(),
            ),
        );
        if chained {
            caller_obj.insert(
                "credential".to_string(),
                inputs
                    .chained_caller_credential
                    .clone()
                    .unwrap_or(Value::Null),
            );
        }
        binding.insert("caller".to_string(), Value::Object(caller_obj));
        binding.insert("delegated".to_string(), Value::Bool(true));
    }

    if let Some(tid) = inputs.trace_id {
        binding.insert("traceId".to_string(), Value::String(tid.to_string()));
    }
    if let Some(intent) = inputs.intent {
        binding.insert("intent".to_string(), intent);
    }
    if let Some(actions) = inputs.delegation_actions {
        binding.insert("delegationAction".to_string(), actions);
    }
    if let Some(target) = inputs.target
        && !target.is_empty()
    {
        binding.insert("target".to_string(), Value::String(target.to_string()));
    }

    Value::Object(binding)
}

/// Build a workload-binding object only when Workload Binding is configured and
/// enabled for the Transit Point. Returns `None` otherwise, so the caller issues
/// flat `identityFields` instead of a Workload Binding.
pub fn maybe_build_workload_binding_subject(
    config: Option<&WorkloadBindingConfig>,
    inputs: WorkloadBindingInputs<'_>,
) -> Option<Value> {
    let config = config?;
    if !config.enabled {
        return None;
    }
    Some(build_workload_binding_subject(config, inputs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(claims: Value) -> String {
        let b64 = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        let header = b64(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = b64(&serde_json::to_vec(&claims).unwrap());
        let signature = b64(b"signature");
        format!("{header}.{payload}.{signature}")
    }

    fn token_with_context(
        fields: Map<String, Value>,
        user_hash: Option<&str>,
    ) -> TransitTokenClaims {
        TransitTokenClaims {
            iss: "gw".to_string(),
            sub: None,
            surface_id: "surf-001".to_string(),
            iat: 0,
            exp: u64::MAX,
            jti: "jti".to_string(),
            identity_source: None,
            caller_dna_uai: None,
            user_identity_hash: user_hash.map(|s| s.to_string()),
            caller_context_fields: fields,
            allowed_transit_points: vec![],
            trace_id: None,
            fabric: None,
        }
    }

    // ── Transit token source ─────────────────────────────────────────────────

    #[test]
    fn transit_token_extracts_only_allowlisted_fields_with_user_hash() {
        let mut src = Map::new();
        src.insert("sub".to_string(), serde_json::json!("alice"));
        src.insert("email".to_string(), serde_json::json!("alice@example.test"));
        src.insert("secret".to_string(), serde_json::json!("should-not-leak"));
        let claims = token_with_context(src, Some("hash-1"));

        let captured = capture_from_transit_token(&claims, &["sub".to_string(), "email".to_string()]).unwrap();

        assert_eq!(captured.source, CallerContextSource::TransitToken);
        assert_eq!(captured.user_hash, Some("hash-1".to_string()));
        assert_eq!(captured.fields.len(), 2);
        assert_eq!(captured.fields["sub"], serde_json::json!("alice"));
        assert_eq!(captured.fields["email"], serde_json::json!("alice@example.test"));
        assert!(
            !captured
                .fields
                .contains_key("secret"),
            "unconfigured claims must not leak"
        );
    }

    #[test]
    fn transit_token_omits_missing_optional_claims() {
        let mut src = Map::new();
        src.insert("sub".to_string(), serde_json::json!("alice"));
        let claims = token_with_context(src, None);

        let captured = capture_from_transit_token(&claims, &["sub".to_string(), "email".to_string()]).unwrap();

        assert!(
            captured
                .fields
                .contains_key("sub")
        );
        assert!(
            !captured
                .fields
                .contains_key("email"),
            "a missing optional claim is absent, not a null/empty placeholder"
        );
    }

    #[test]
    fn transit_token_preserves_object_and_array_values_as_is() {
        let mut src = Map::new();
        src.insert("roles".to_string(), serde_json::json!(["admin", "ops"]));
        src.insert("org".to_string(), serde_json::json!({ "id": "acme", "tier": 3 }));
        let claims = token_with_context(src, None);

        let captured = capture_from_transit_token(&claims, &["roles".to_string(), "org".to_string()]).unwrap();

        assert_eq!(captured.fields["roles"], serde_json::json!(["admin", "ops"]));
        assert_eq!(captured.fields["org"], serde_json::json!({ "id": "acme", "tier": 3 }));
    }

    fn verified_claims_fields(
        claims: Value,
        allowlist: &[&str],
    ) -> Map<String, Value> {
        let allowlist: Vec<String> = allowlist
            .iter()
            .map(|s| s.to_string())
            .collect();
        capture_from_verified_claims(&claims, &allowlist)
            .unwrap()
            .fields
    }

    #[test]
    fn a_claim_path_selects_only_the_nested_value_under_the_path_as_written() {
        let fields = verified_claims_fields(
            serde_json::json!({ "realm_access": { "roles": ["editor"], "internal": 1 } }),
            &["realm_access.roles"],
        );

        assert_eq!(Value::Object(fields), serde_json::json!({ "realm_access.roles": ["editor"] }));
    }

    #[test]
    fn a_top_level_claim_named_by_the_whole_entry_is_taken_before_the_path() {
        let fields = verified_claims_fields(
            serde_json::json!({
                "https://example.com/roles": ["admin"],
                "a.b": "literal",
                "a": { "b": "nested" }
            }),
            &["https://example.com/roles", "a.b"],
        );

        assert_eq!(fields["https://example.com/roles"], serde_json::json!(["admin"]));
        assert_eq!(fields["a.b"], serde_json::json!("literal"));
    }

    #[test]
    fn a_claim_path_that_finds_nothing_is_left_out() {
        let fields = verified_claims_fields(
            serde_json::json!({
                "realm_access": { "roles": ["editor"] },
                "groups": [{ "name": "eng" }],
                "plain": "text"
            }),
            &["realm_access.missing", "nope.a", "groups.0.name", "plain.x", "realm_access.roles.x"],
        );

        assert!(fields.is_empty(), "nothing found means nothing sent, got: {fields:?}");
    }

    #[test]
    fn a_claim_path_ending_at_an_array_or_object_copies_it_whole() {
        let fields = verified_claims_fields(
            serde_json::json!({ "org": { "groups": [{ "name": "eng" }], "meta": { "tier": 3 } } }),
            &["org.groups", "org.meta"],
        );

        assert_eq!(fields["org.groups"], serde_json::json!([{ "name": "eng" }]));
        assert_eq!(fields["org.meta"], serde_json::json!({ "tier": 3 }));
    }

    #[test]
    fn overlapping_claim_entries_are_each_carried() {
        let fields = verified_claims_fields(
            serde_json::json!({ "realm_access": { "roles": ["editor"] } }),
            &["realm_access", "realm_access.roles"],
        );

        assert_eq!(fields["realm_access"], serde_json::json!({ "roles": ["editor"] }));
        assert_eq!(fields["realm_access.roles"], serde_json::json!(["editor"]));
    }

    #[test]
    fn transit_token_carries_a_claim_path_value() {
        let mut src = Map::new();
        src.insert("realm_access.roles".to_string(), serde_json::json!(["editor"]));
        src.insert("email".to_string(), serde_json::json!("alice@example.test"));
        let claims = token_with_context(src, Some("hash-1"));

        let captured = capture_from_transit_token(&claims, &["realm_access.roles".to_string()]).unwrap();

        assert_eq!(captured.fields.len(), 1);
        assert_eq!(captured.fields["realm_access.roles"], serde_json::json!(["editor"]));
    }

    #[test]
    fn transit_token_binds_only_the_entries_it_carries_as_written() {
        let mut src = Map::new();
        src.insert("realm_access".to_string(), serde_json::json!({ "roles": ["editor"] }));
        let claims = token_with_context(src, Some("hash-1"));

        let captured = capture_from_transit_token(&claims, &["realm_access.roles".to_string()]).unwrap();

        assert!(captured.fields.is_empty(), "got {:?}", captured.fields);
    }

    // ── Bearer JWT source ────────────────────────────────────────────────────

    #[test]
    fn bearer_jwt_extracts_selected_claims_and_ignores_the_rest() {
        let jwt = make_jwt(serde_json::json!({
            "sub": "alice-subject",
            "iss": "https://idp.example.test",
            "email": "alice@example.test",
            "unrelated": "ignored"
        }));
        let auth = format!("Bearer {jwt}");

        let captured = capture_from_bearer_jwt(&auth, &["sub".to_string(), "iss".to_string()]).unwrap();

        assert_eq!(captured.source, CallerContextSource::AuthorizationBearerJwt);
        assert_eq!(captured.fields.len(), 2);
        assert_eq!(captured.fields["sub"], serde_json::json!("alice-subject"));
        assert_eq!(captured.fields["iss"], serde_json::json!("https://idp.example.test"));
        assert!(
            !captured
                .fields
                .contains_key("email")
        );
        assert!(
            !captured
                .fields
                .contains_key("unrelated")
        );
    }

    #[test]
    fn bearer_jwt_preserves_any_json_value() {
        let jwt = make_jwt(serde_json::json!({
            "roles": ["a", "b"],
            "meta": { "n": 1 },
            "count": 7
        }));
        let auth = format!("Bearer {jwt}");

        let captured =
            capture_from_bearer_jwt(&auth, &["roles".to_string(), "meta".to_string(), "count".to_string()]).unwrap();

        assert_eq!(captured.fields["roles"], serde_json::json!(["a", "b"]));
        assert_eq!(captured.fields["meta"], serde_json::json!({ "n": 1 }));
        assert_eq!(captured.fields["count"], serde_json::json!(7));
    }

    #[test]
    fn bearer_jwt_reads_a_claim_path() {
        let jwt = make_jwt(serde_json::json!({ "profile": { "email": "alice@example.test" } }));
        let auth = format!("Bearer {jwt}");
        let captured = capture_from_bearer_jwt(&auth, &["profile.email".to_string()]).unwrap();
        assert_eq!(captured.fields["profile.email"], serde_json::json!("alice@example.test"));
    }

    #[test]
    fn bearer_jwt_fails_closed_on_malformed_token() {
        // Not three segments.
        assert!(matches!(
            capture_from_bearer_jwt("Bearer not-a-jwt", &["sub".to_string()]),
            Err(CallerContextCaptureError::MalformedBearerJwt { .. })
        ));
        // Payload is not base64url JSON.
        assert!(matches!(
            capture_from_bearer_jwt("Bearer aaa.!!!.ccc", &["sub".to_string()]),
            Err(CallerContextCaptureError::MalformedBearerJwt { .. })
        ));
        // Empty token.
        assert!(matches!(
            capture_from_bearer_jwt("Bearer ", &["sub".to_string()]),
            Err(CallerContextCaptureError::MalformedBearerJwt { .. })
        ));
    }

    #[test]
    fn bearer_jwt_payload_must_be_a_json_object() {
        let b64 = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        let jwt = format!("{}.{}.{}", b64(b"{}"), b64(b"[1,2,3]"), b64(b"sig"));
        let auth = format!("Bearer {jwt}");
        assert!(matches!(
            capture_from_bearer_jwt(&auth, &["sub".to_string()]),
            Err(CallerContextCaptureError::MalformedBearerJwt { .. })
        ));
    }

    // ── DID source ───────────────────────────────────────────────────────────

    #[test]
    fn did_source_populates_the_callers_identity_hash() {
        let identity = crate::source_auth::AuthenticatedIdentity::DidAuth {
            did: "did:example:alice".to_string(),
        };
        let captured = capture_from_did(&identity, &[], Some("tenant-a")).unwrap();
        assert_eq!(captured.source, CallerContextSource::Did);
        assert!(captured.fields.is_empty());
        use sha2::{Digest as _, Sha256};
        let expected_hash = hex::encode(Sha256::digest(br#"["did_auth","","tenant-a","did:example:alice"]"#));
        assert_eq!(captured.user_hash, Some(expected_hash));
        assert_eq!(captured.user_hash, identity.principal_hash(Some("tenant-a")), "the delegation-vault key");
    }

    #[test]
    fn did_source_emits_did_field_when_allowlisted() {
        let identity = crate::source_auth::AuthenticatedIdentity::DidAuth {
            did: "did:example:bob".to_string(),
        };
        let captured = capture_from_did(&identity, &["did".to_string(), "sub".to_string()], None).unwrap();
        assert_eq!(captured.fields.len(), 1);
        assert_eq!(captured.fields["did"], serde_json::json!("did:example:bob"));
    }

    #[test]
    fn did_source_finds_nothing_under_a_claim_path() {
        let identity = crate::source_auth::AuthenticatedIdentity::DidAuth {
            did: "did:example:carol".to_string(),
        };
        let captured = capture_from_did(&identity, &["did.x".to_string()], None).unwrap();
        assert!(captured.fields.is_empty());
    }

    #[test]
    fn did_source_fails_closed_on_non_did_identity() {
        let jwt = crate::source_auth::AuthenticatedIdentity::JwtBearer {
            strategy_id: None,
            principal_claim: "sub".to_string(),
            subject: "alice".to_string(),
            claims: serde_json::json!({}),
            verification: Default::default(),
        };
        let err = capture_from_did(&jwt, &[], None).unwrap_err();
        assert_eq!(err, CallerContextCaptureError::NotDidAuthenticated { actual: "jwt_bearer" });

        let api = crate::source_auth::AuthenticatedIdentity::ApiKey {
            key_name: "k".into(),
            provider_agent_id: None,
        };
        assert_eq!(
            capture_from_did(&api, &[], None).unwrap_err(),
            CallerContextCaptureError::NotDidAuthenticated { actual: "api_key" }
        );
    }

    // ── Provenance ───────────────────────────────────────────────────────────

    fn wag_caller(strategy_id: Option<&str>) -> crate::source_auth::AuthenticatedIdentity {
        crate::source_auth::AuthenticatedIdentity::JwtBearer {
            subject: "urn:affinidi:mcp:subject:ab".into(),
            principal_claim: "sub".into(),
            claims: serde_json::json!({
                "sub": "urn:affinidi:mcp:subject:ab", "iat": 1_800_000_000u64,
                "workload_issuer_id": "wi-1",
                "workload": {"iss": "https://identity.platform.example/agents", "sub": "agent-7", "jti": "grant-1"}
            }),
            verification: crate::source_auth::JwtVerification::default(),
            strategy_id: strategy_id.map(String::from),
        }
    }

    #[test]
    fn each_provenance_level_discloses_more_and_only_a_commitment_has_an_opening() {
        let caller = wag_caller(None);
        let method = workload_grant_provenance(ProvenanceDisclosure::Method, Some(&caller)).unwrap();
        assert_eq!(
            method.disclosed,
            serde_json::json!({"method": WORKLOAD_GRANT_METHOD, "verified_at": 1_800_000_000u64})
        );
        assert!(method.opening.is_none());

        let platform = workload_grant_provenance(ProvenanceDisclosure::Platform, Some(&caller)).unwrap();
        assert_eq!(platform.disclosed["platform"], "https://identity.platform.example/agents");
        assert!(
            platform
                .disclosed
                .get("subject")
                .is_none()
        );

        let committed = workload_grant_provenance(ProvenanceDisclosure::Commitment, Some(&caller)).unwrap();
        let opening = committed
            .opening
            .clone()
            .expect("a commitment keeps its opening");
        assert_eq!(opening["issuer"], "https://identity.platform.example/agents");
        assert_eq!(opening["subject"], "agent-7");
        assert_eq!(opening["jti"], "grant-1");
        let salt = opening["salt"]
            .as_str()
            .unwrap();
        assert_eq!(salt.len(), 64, "32 random bytes, hex");
        assert_eq!(
            committed.disclosed["commitment"],
            workload_grant_commitment(salt, "https://identity.platform.example/agents", "agent-7", "grant-1")
        );
        assert!(
            committed
                .disclosed
                .get("subject")
                .is_none(),
            "a commitment discloses no subject"
        );
        let again = workload_grant_provenance(ProvenanceDisclosure::Commitment, Some(&caller)).unwrap();
        assert_ne!(again.disclosed["commitment"], committed.disclosed["commitment"], "a fresh salt per call");

        let full = workload_grant_provenance(ProvenanceDisclosure::Full, Some(&caller)).unwrap();
        assert_eq!(full.disclosed["subject"], "agent-7");
        assert_eq!(full.disclosed["jti"], "grant-1");
        assert!(full.opening.is_none());
    }

    #[test]
    fn only_the_mcp_issuers_token_for_a_grant_has_provenance() {
        assert!(
            workload_grant_provenance(ProvenanceDisclosure::Full, Some(&wag_caller(Some("idp")))).is_none(),
            "a token an external issuer signed, whatever claims it carries"
        );
        let mut sts = wag_caller(None);
        if let crate::source_auth::AuthenticatedIdentity::JwtBearer { claims, .. } = &mut sts {
            claims
                .as_object_mut()
                .unwrap()
                .remove("workload_issuer_id");
        }
        assert!(workload_grant_provenance(ProvenanceDisclosure::Full, Some(&sts)).is_none(), "an STS client's token");
        assert!(workload_grant_provenance(ProvenanceDisclosure::Full, None).is_none());
    }

    #[test]
    fn a_transit_token_gives_the_grant_its_access_point_put_there_but_never_a_peers() {
        let facts = WorkloadGrantFacts {
            issuer: "https://identity.platform.example/agents".into(),
            subject: "agent-7".into(),
            jti: "grant-1".into(),
            verified_at: Some(1_800_000_000),
        };
        let mut fields = Map::new();
        fields.insert(WORKLOAD_GRANT_PROVENANCE_FIELD.into(), serde_json::to_value(&facts).unwrap());
        let mut claims = token_with_context(fields, None);
        assert_eq!(transit_token_workload_grant(&claims), Some(facts.clone()));
        assert_eq!(
            disclose(ProvenanceDisclosure::Platform, &facts).disclosed["platform"],
            "https://identity.platform.example/agents"
        );

        claims.fabric = Some(
            serde_json::from_value(serde_json::json!({
                "peer_gateway_id": "peer", "hops": 1
            }))
            .unwrap(),
        );
        assert_eq!(transit_token_workload_grant(&claims), None, "a peer gateway's request");
        assert_eq!(transit_token_workload_grant(&token_with_context(Map::new(), None)), None);
    }

    #[test]
    fn the_commitment_is_the_sha256_of_the_jcs_array() {
        use sha2::Digest as _;
        let expected = format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(br#"["s","https://p.example","agent-7","grant-1"]"#))
        );
        assert_eq!(workload_grant_commitment("s", "https://p.example", "agent-7", "grant-1"), expected);
    }

    #[test]
    fn provenance_replaces_anything_under_its_key_and_is_carried_without_other_fields() {
        let disclosed = WorkloadGrantProvenance {
            disclosed: serde_json::json!({"method": WORKLOAD_GRANT_METHOD}),
            opening: None,
        };
        let mut fields = Map::new();
        fields.insert(WORKLOAD_GRANT_PROVENANCE_FIELD.into(), serde_json::json!("forged"));
        fields.insert("team".into(), serde_json::json!("ops"));
        let captured = CapturedCallerContext {
            fields,
            user_hash: None,
            source: CallerContextSource::AuthorizationBearerJwt,
        };

        let kept =
            with_provenance(Some(captured.clone()), Some(&disclosed), CallerContextSource::AuthorizationBearerJwt)
                .unwrap();
        assert_eq!(kept.fields[WORKLOAD_GRANT_PROVENANCE_FIELD], disclosed.disclosed);
        assert_eq!(kept.fields["team"], "ops");

        let dropped = with_provenance(Some(captured), None, CallerContextSource::AuthorizationBearerJwt).unwrap();
        assert!(
            dropped
                .fields
                .get(WORKLOAD_GRANT_PROVENANCE_FIELD)
                .is_none(),
            "never a caller's own value"
        );

        let alone = with_provenance(None, Some(&disclosed), CallerContextSource::TransitToken).unwrap();
        assert_eq!(alone.fields.len(), 1);
        assert_eq!(alone.source, CallerContextSource::TransitToken, "the source it was asked for");
        assert!(with_provenance(None, None, CallerContextSource::TransitToken).is_none());
    }

    // ── Builder ──────────────────────────────────────────────────────────────

    fn enabled_config() -> WorkloadBindingConfig {
        WorkloadBindingConfig {
            enabled: true,
            caller_source: CallerContextSource::TransitToken,
            caller_context_fields: vec!["sub".to_string()],
            ..Default::default()
        }
    }

    fn caller(
        fields: Map<String, Value>,
        user_hash: Option<&str>,
    ) -> CapturedCallerContext {
        CapturedCallerContext {
            fields,
            user_hash: user_hash.map(|s| s.to_string()),
            source: CallerContextSource::TransitToken,
        }
    }

    #[test]
    fn builder_builds_agent_identity_from_fields() {
        let mut agent = std::collections::HashMap::new();
        agent.insert("agentIdentity.model".to_string(), serde_json::json!("gpt-4"));
        let config = enabled_config();
        let out = build_workload_binding_subject(
            &config,
            WorkloadBindingInputs {
                agent_identity_fields: Some(&agent),
                ..Default::default()
            },
        );
        assert_eq!(out["agentIdentity"]["model"], serde_json::json!("gpt-4"));
    }

    #[test]
    fn builder_builds_caller_fields_user_hash_and_assurance() {
        let mut fields = Map::new();
        fields.insert("sub".to_string(), serde_json::json!("alice"));
        let config = enabled_config();
        let out = build_workload_binding_subject(
            &config,
            WorkloadBindingInputs {
                caller: Some(&caller(fields, Some("hash-1"))),
                ..Default::default()
            },
        );
        assert_eq!(out["caller"]["fields"]["sub"], serde_json::json!("alice"));
        assert_eq!(out["caller"]["user_hash"], serde_json::json!("hash-1"));
        assert_eq!(out["caller"]["identity_source"], serde_json::json!("transit_token"));
        assert_eq!(out["caller"]["assurance"], serde_json::json!("gateway_attested"));
        assert_eq!(out["delegated"], serde_json::json!(true));
    }

    #[test]
    fn builder_preserves_object_and_array_caller_values() {
        let mut fields = Map::new();
        fields.insert("roles".to_string(), serde_json::json!(["admin", "ops"]));
        fields.insert("org".to_string(), serde_json::json!({ "id": "acme" }));
        let config = enabled_config();
        let out = build_workload_binding_subject(
            &config,
            WorkloadBindingInputs {
                caller: Some(&caller(fields, None)),
                ..Default::default()
            },
        );
        assert_eq!(out["caller"]["fields"]["roles"], serde_json::json!(["admin", "ops"]));
        assert_eq!(out["caller"]["fields"]["org"], serde_json::json!({ "id": "acme" }));
    }

    #[test]
    fn builder_adds_optional_binding_fields_when_available() {
        let config = enabled_config();
        let out = build_workload_binding_subject(
            &config,
            WorkloadBindingInputs {
                caller: Some(&caller(Map::new(), None)),
                trace_id: Some("trace-123"),
                intent: Some(serde_json::json!({ "action": "schedule" })),
                delegation_actions: Some(serde_json::json!(["read"])),
                target: Some("fabric://gw2/alpha"),
                ..Default::default()
            },
        );
        assert_eq!(out["traceId"], serde_json::json!("trace-123"));
        assert_eq!(out["intent"], serde_json::json!({ "action": "schedule" }));
        assert_eq!(out["delegationAction"], serde_json::json!(["read"]));
        assert_eq!(out["target"], serde_json::json!("fabric://gw2/alpha"));
        assert!(
            out.get("policyDecisions")
                .is_none(),
            "policy decisions are audited, never embedded in the binding"
        );
    }

    #[test]
    fn builder_omits_delegated_when_no_caller() {
        let config = enabled_config();
        let out = build_workload_binding_subject(&config, WorkloadBindingInputs::default());
        assert!(out.get("caller").is_none());
        assert!(out.get("delegated").is_none(), "delegated must be absent without caller context");
    }

    #[test]
    fn builder_includes_chained_credential_only_when_configured() {
        let mut fields = Map::new();
        fields.insert("sub".to_string(), serde_json::json!("alice"));
        let cred = serde_json::json!({ "type": "VerifiablePresentation" });

        // Not configured to chain: assurance stays gateway_attested, no credential.
        let config = enabled_config();
        let out = build_workload_binding_subject(
            &config,
            WorkloadBindingInputs {
                caller: Some(&caller(fields.clone(), None)),
                chained_caller_credential: Some(cred.clone()),
                ..Default::default()
            },
        );
        assert_eq!(out["caller"]["assurance"], serde_json::json!("gateway_attested"));
        assert!(
            out["caller"]
                .get("credential")
                .is_none()
        );

        // Configured to chain and a credential provided: assurance upgrades.
        let chaining_config = WorkloadBindingConfig {
            chain_caller_credentials: true,
            ..enabled_config()
        };
        let out2 = build_workload_binding_subject(
            &chaining_config,
            WorkloadBindingInputs {
                caller: Some(&caller(fields, None)),
                chained_caller_credential: Some(cred.clone()),
                ..Default::default()
            },
        );
        assert_eq!(out2["caller"]["assurance"], serde_json::json!("caller_credential_chained"));
        assert_eq!(out2["caller"]["credential"], cred);
    }

    #[test]
    fn maybe_build_returns_none_when_not_configured_or_disabled() {
        // Not configured at all.
        assert!(maybe_build_workload_binding_subject(None, WorkloadBindingInputs::default()).is_none());
        // Configured but disabled.
        let disabled = WorkloadBindingConfig::default();
        assert!(maybe_build_workload_binding_subject(Some(&disabled), WorkloadBindingInputs::default()).is_none());
        // Enabled → Some.
        let config = enabled_config();
        assert!(maybe_build_workload_binding_subject(Some(&config), WorkloadBindingInputs::default()).is_some());
    }
}
