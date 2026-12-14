//! Source authentication data models
//!
//! Defines the unified authentication configuration that replaces the old
//! `source_authentication_strategy` and `identity_config` fields on channels.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jwt_bearer::models::JwtBearerAuthConfig;

// ── Source authentication configuration ──────────────────────────────────────

/// Unified source authentication configuration attached to a channel.
///
/// Replaces the old `AuthenticationStrategy` enum (JWT-only) and the
/// `IdentityConfig` struct (apikey / didauth / mtls modes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SourceAuthConfig {
    /// Validate inbound bearer tokens against a JWT verification strategy.
    JwtBearer(JwtBearerAuthConfig),

    /// Validate an API key extracted from the request against a secret in the secrets store.
    ApiKey(ApiKeyAuthConfig),

    /// Validate an API key extracted from the request against the API Key Provider.
    ApiKeyProvider(ApiKeyProviderAuthConfig),

    /// Validate a DID Auth session token extracted from the request.
    DidAuth(DidAuthAuthConfig),

    /// Validate via mutual TLS client certificate. Supports both directly
    /// terminated TLS handshakes and forwarded peer certs (XFCC). See
    /// [`MtlsAuthConfig`].
    Mtls(MtlsAuthConfig),
}

impl SourceAuthConfig {
    /// Snake_case identifier for the configured authentication method, matching
    /// the serde `type` discriminant. Used to label a failed source-auth
    /// attempt when handing the outcome to the policy layer.
    pub fn method_tag(&self) -> &'static str {
        match self {
            SourceAuthConfig::JwtBearer(_) => "jwt_bearer",
            SourceAuthConfig::ApiKey(_) => "api_key",
            SourceAuthConfig::ApiKeyProvider(_) => "api_key_provider",
            SourceAuthConfig::DidAuth(_) => "did_auth",
            SourceAuthConfig::Mtls(_) => "mtls",
        }
    }
}

/// API Key authentication configuration (backed by SecretsStore).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiKeyAuthConfig {
    /// Where to extract the API key credential from the inbound request.
    pub extraction: CredentialExtraction,
    /// Secret ID in the secrets store containing valid API keys (comma-separated).
    pub secret_id: String,
}

/// API Key Provider authentication configuration (backed by ApiKeyValidator).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiKeyProviderAuthConfig {
    /// Where to extract the API key credential from the inbound request.
    pub extraction: CredentialExtraction,
    /// Agent ID to validate keys against in the API Key Provider.
    pub agent_id: String,
}

/// DID Auth authentication configuration.
///
/// The caller proves control of a DID by signing a challenge issued by the
/// gateway. The signed challenge is presented as a compact JWS whose `kid`
/// resolves to a verification method in the DID Document. On success the
/// gateway mints an opaque session token that the caller presents in the
/// configured `extraction` slot on subsequent requests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DidAuthAuthConfig {
    /// Where to extract the DID Auth session token from the inbound request.
    pub extraction: CredentialExtraction,

    /// Optional allow-list of DIDs authorised to authenticate through this
    /// surface. Empty (default) means any DID that passes signature
    /// verification is accepted. Non-empty entries must start with `did:`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_dids: Vec<String>,

    /// Challenge lifetime in seconds. `None` (default) uses 300s. Rejected at
    /// validation time when `Some(0)` or greater than 3600.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_ttl_seconds: Option<u64>,

    /// Session lifetime in seconds. `None` (default) uses 86400s (24h), also
    /// the longest. Rejected at validation time when `Some(0)` or greater
    /// than 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ttl_seconds: Option<u64>,

    /// Required JWS `aud` claim value. When set, the challenge-response JWS
    /// must carry a matching `aud` claim. When `None` the audience check is
    /// skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,

    /// JWS `alg` allow-list. Empty (default) uses
    /// `["EdDSA"]` — the algorithm every `did:key` / `did:web` /
    /// `did:webvh` / `did:peer` verification method supported by the
    /// gateway can produce. Additional entries must be one of the
    /// supported algorithms; unknown entries are rejected at validation
    /// time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_algorithms: Vec<String>,
}

impl DidAuthAuthConfig {
    /// Default challenge TTL applied when `challenge_ttl_seconds` is unset.
    pub const DEFAULT_CHALLENGE_TTL_SECONDS: u64 = 300;

    /// Default session TTL applied when `session_ttl_seconds` is unset.
    pub const DEFAULT_SESSION_TTL_SECONDS: u64 = 86_400;

    /// Upper bound for `challenge_ttl_seconds`. Longer challenges expand the
    /// replay window without a real use-case.
    pub const MAX_CHALLENGE_TTL_SECONDS: u64 = 3_600;

    /// Upper bound for `session_ttl_seconds`, 24 hours, the default: a
    /// session is a bearer token, and no session authenticates longer than
    /// this after it was minted.
    pub const MAX_SESSION_TTL_SECONDS: u64 = 86_400;

    /// Every `alg` value the JWS verifier recognises. Config values outside
    /// this set are rejected at validation time.
    pub const SUPPORTED_ALGORITHMS: &'static [&'static str] = &["EdDSA", "ES256", crate::jwt_bearer::ml_dsa::ALG];

    /// Effective challenge TTL, applying the default when unset.
    pub fn effective_challenge_ttl_seconds(&self) -> u64 {
        self.challenge_ttl_seconds
            .unwrap_or(Self::DEFAULT_CHALLENGE_TTL_SECONDS)
    }

    /// Effective session TTL, applying the default when unset, and never
    /// longer than [`Self::MAX_SESSION_TTL_SECONDS`].
    pub fn effective_session_ttl_seconds(&self) -> u64 {
        self.session_ttl_seconds
            .unwrap_or(Self::DEFAULT_SESSION_TTL_SECONDS)
            .min(Self::MAX_SESSION_TTL_SECONDS)
    }

    /// Effective algorithm allow-list, applying the `["EdDSA"]` default when
    /// unset.
    pub fn effective_allowed_algorithms(&self) -> Vec<String> {
        if self
            .allowed_algorithms
            .is_empty()
        {
            vec!["EdDSA".to_string()]
        } else {
            self.allowed_algorithms
                .clone()
        }
    }
}

/// mTLS authentication configuration.
///
/// Two-dimensional model:
/// - `trust` — how the presented client certificate is trusted (pinned to
///   exact certs, or chain-validated against one or more CAs).
/// - `identity_binding` — how the verified certificate is converted into a
///   stable principal string for downstream OPA / audit / metrics use.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MtlsAuthConfig {
    /// How to establish trust in the presented client certificate.
    pub trust: MtlsTrust,

    /// How to derive the caller's principal from the verified cert.
    pub identity_binding: MtlsIdentityBinding,

    /// Optional principal allow-list (post-binding, supports `*` glob).
    /// Empty list = allow any principal that passes the trust check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_subjects: Vec<String>,

    /// Whether this channel accepts certificates that came in via a
    /// forwarded-client-cert header (XFCC or similar). Defaults to `true`.
    /// Set to `false` to require that this channel only honour
    /// directly-terminated TLS client certs even on a listener that allows
    /// XFCC.
    #[serde(default = "default_true")]
    pub allow_forwarded: bool,
}

fn default_true() -> bool {
    true
}

/// How to verify trust in an inbound client certificate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MtlsTrust {
    /// Accept only these exact certificates, matched by SHA-256
    /// fingerprint of the stored leaf DER. No chain verification.
    /// `certificate_ids` references entries in the certificates store
    /// whose `kind == ClientLeaf`.
    Pinned { certificate_ids: Vec<String> },

    /// Verify the presented leaf chains to one of the configured CAs.
    /// `ca_certificate_ids` references entries in the certificates store
    /// whose `kind == Ca`.
    Ca {
        ca_certificate_ids: Vec<String>,
        /// Require the leaf certificate to carry the TLS Client
        /// Authentication EKU (1.3.6.1.5.5.7.3.2). Defaults `true`.
        #[serde(default = "default_true")]
        require_client_auth_eku: bool,
        /// CRL checking (not yet implemented — `true` is rejected at
        /// authentication time with a clear error).
        #[serde(default)]
        check_crl: bool,
        /// OCSP stapling (not yet implemented — `true` is rejected at
        /// authentication time with a clear error).
        #[serde(default)]
        require_ocsp: bool,
    },
}

/// How to derive a principal string from a verified client certificate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MtlsIdentityBinding {
    /// Lowercase hex SHA-256 fingerprint of the leaf DER. Always available.
    Fingerprint,
    /// Subject Common Name (CN). Errors at runtime if the cert has no CN.
    SubjectCn,
    /// First DNS SubjectAltName. Errors if absent.
    DnsSan,
    /// First URI SubjectAltName. Errors if absent. (SPIFFE IDs flow
    /// through this binding mode.)
    UriSan,
    /// First IP SubjectAltName, rendered canonically (`1.2.3.4` or `::1`).
    /// Errors if absent.
    IpSan,
    /// Take an arbitrary RDN by OID from the Subject DN (e.g. UID =
    /// `0.9.2342.19200300.100.1.1`). Errors if the RDN is not present.
    SubjectRdn { oid: String },
}

impl SourceAuthConfig {
    /// Returns the HTTP header name that this source auth extracts credentials
    /// from, if any. Used to strip the header before forwarding upstream — the
    /// source credential is consumed by the gateway and must not leak.
    pub fn credential_header_name(&self) -> Option<&str> {
        match self.credential_source() {
            CredentialSource::Header(name) => Some(name),
            CredentialSource::McpMeta | CredentialSource::A2aExtension | CredentialSource::ClientCertificate => None,
        }
    }

    /// Where this method reads the caller's credential.
    pub fn credential_source(&self) -> CredentialSource<'_> {
        match self {
            SourceAuthConfig::JwtBearer(c) => CredentialSource::Header(c.token_header.as_str()),
            SourceAuthConfig::ApiKey(c) => CredentialSource::from_extraction(&c.extraction),
            SourceAuthConfig::ApiKeyProvider(c) => CredentialSource::from_extraction(&c.extraction),
            SourceAuthConfig::DidAuth(c) => CredentialSource::from_extraction(&c.extraction),
            SourceAuthConfig::Mtls(_) => CredentialSource::ClientCertificate,
        }
    }

    /// Whether the request carries this method's credential: a non-empty
    /// header, or a client certificate. A JWT bearer header counts only when it
    /// holds a token in the method's scheme, as its verifier reads it, so
    /// another scheme on the same header, such as an MPP `Authorization:
    /// Payment` credential, is not taken for the JWT.
    pub(crate) fn is_presented(
        &self,
        headers: &axum::http::HeaderMap,
        has_client_certificate: bool,
    ) -> bool {
        if let SourceAuthConfig::JwtBearer(config) = self {
            let header_value = headers
                .get(config.token_header.as_str())
                .and_then(|value| value.to_str().ok());
            return crate::jwt_bearer::validator::extract_bearer_with_scheme(header_value, &config.token_scheme)
                .is_ok();
        }
        match self.credential_source() {
            CredentialSource::Header(name) => headers
                .get(name)
                .is_some_and(|value| {
                    !value
                        .as_bytes()
                        .trim_ascii()
                        .is_empty()
                }),
            CredentialSource::ClientCertificate => has_client_certificate,
            CredentialSource::McpMeta | CredentialSource::A2aExtension => false,
        }
    }
}

/// Where a caller authentication method reads the caller's credential.
#[derive(Debug, Clone, Copy)]
pub enum CredentialSource<'a> {
    Header(&'a str),
    McpMeta,
    A2aExtension,
    ClientCertificate,
}

impl CredentialSource<'_> {
    fn from_extraction(extraction: &CredentialExtraction) -> CredentialSource<'_> {
        match extraction {
            CredentialExtraction::HttpHeader { field } => CredentialSource::Header(field.as_str()),
            CredentialExtraction::McpMeta => CredentialSource::McpMeta,
            CredentialExtraction::A2aExtension => CredentialSource::A2aExtension,
        }
    }

    /// Header names compare case-insensitively, as HTTP does.
    pub fn same_as(
        &self,
        other: &CredentialSource<'_>,
    ) -> bool {
        match (self, other) {
            (CredentialSource::Header(a), CredentialSource::Header(b)) => a.eq_ignore_ascii_case(b),
            (CredentialSource::McpMeta, CredentialSource::McpMeta)
            | (CredentialSource::A2aExtension, CredentialSource::A2aExtension)
            | (CredentialSource::ClientCertificate, CredentialSource::ClientCertificate) => true,
            _ => false,
        }
    }
}

/// The caller authentication method chosen for one request.
#[derive(Debug, Clone, Copy)]
pub struct SourceAuthSelection<'a> {
    /// The method whose credential the request carries, or the primary
    /// (first) method when the request carries none or several.
    pub method: &'a SourceAuthConfig,
    /// The request carries credentials for more than one method. It then
    /// fails without any method being verified.
    pub ambiguous: bool,
}

/// Chooses the caller authentication method that verifies a request: the
/// method whose credential the request carries, or the primary (first) method
/// when it carries none. A request carrying credentials for several methods is
/// ambiguous, so the caller can't pick the identity the gateway asserts. Only
/// the chosen method is verified; a failure never falls through to another.
pub fn select_source_auth_method<'a>(
    methods: &'a [SourceAuthConfig],
    headers: &axum::http::HeaderMap,
    has_client_certificate: bool,
) -> Option<SourceAuthSelection<'a>> {
    let mut presented = methods
        .iter()
        .filter(|method| method.is_presented(headers, has_client_certificate));
    match (presented.next(), presented.next()) {
        (Some(method), None) => Some(SourceAuthSelection { method, ambiguous: false }),
        (Some(_), Some(_)) => methods
            .first()
            .map(|method| SourceAuthSelection { method, ambiguous: true }),
        (None, _) => methods
            .first()
            .map(|method| SourceAuthSelection { method, ambiguous: false }),
    }
}

// ── Credential extraction ────────────────────────────────────────────────────

/// Describes where to extract a credential from the inbound request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum CredentialExtraction {
    /// Extract from an HTTP header.
    HttpHeader {
        /// Header field name (e.g. `X-API-Key`, `Authorization`).
        field: String,
    },

    /// Extract from MCP `_meta` object. Requires request body parsing.
    McpMeta,

    /// Extract from A2A message extension. Requires request body parsing.
    A2aExtension,
}

// ── Authenticated identity (result of authentication) ────────────────────────

/// The identity extracted after successful source authentication.
#[derive(Debug, Clone, PartialEq)]
pub enum AuthenticatedIdentity {
    /// JWT Bearer authentication succeeded.
    JwtBearer {
        /// The value of the principal claim in the token.
        subject: String,
        /// The claim `subject` was read from: the strategy's principal claim.
        principal_claim: String,
        /// All decoded claims.
        claims: Value,
        /// Where the keys that verified the token come from, and the audiences it was
        /// accepted against.
        verification: JwtVerification,
        /// The Caller Context JWT verification strategy that verified the
        /// token; `None` when no strategy did, such as for a token of this
        /// gateway's own Resource Server.
        strategy_id: Option<String>,
    },

    /// API Key authentication succeeded.
    ApiKey {
        /// The human-readable name of the validated key: the `secret_id` for
        /// `api_key`, the key's id for `api_key_provider`.
        key_name: String,
        /// The API Key Provider agent that issued the key; `None` for a key
        /// held in a secret (`api_key`).
        provider_agent_id: Option<String>,
    },

    /// DID Auth session authentication succeeded.
    DidAuth {
        /// The authenticated DID.
        did: String,
    },

    /// mTLS authentication succeeded. Populated by [`MtlsAuthConfig`]
    /// after the presented client certificate has been verified against
    /// the configured trust policy and the identity binding has been
    /// applied.
    Mtls {
        /// Principal derived per [`MtlsIdentityBinding`].
        principal: String,
        /// Lowercase hex SHA-256 of the leaf DER. Always populated.
        fingerprint: String,
        /// Subject DN as an RFC 4514 string.
        subject_dn: String,
        /// Issuer DN. Empty for [`MtlsTrust::Pinned`] (no chain verified).
        /// For display and audit only: it is a name the certificate states.
        issuer_dn: String,
        /// Lowercase hex SHA-256 of the subject and public key of the CA its
        /// verified chain ends at, so renewing a CA with the same subject and
        /// key keeps it; for [`MtlsTrust::Pinned`] the pinned certificate's SHA-256.
        trust_anchor_fingerprint: String,
        /// SANs captured from the leaf, for audit / OPA visibility even
        /// when they are not used as the principal.
        sans: MtlsSans,
        /// Where the certificate was captured from (direct TLS handshake
        /// vs forwarded-client-cert header).
        source: PeerCertSource,
    },
}

/// How a JWT was verified: where the keys that verified it come from and the audiences it was
/// accepted against. Its issuer claim is only what the token says; this is what the gateway
/// trusted, so binding to it keeps a token verified under another key set, or accepted for an
/// added audience, from standing for a caller the real issuer names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JwtVerification {
    /// `jwks_uri:` and the strategy's JWKS URI as configured, so the issuer's own key rotation
    /// keeps it; or `inline_jwks:sha256:` and the lowercase hex SHA-256 of the RFC 8785
    /// canonical JSON of the key set configured inline. Empty when it is not known.
    pub key_source: String,
    /// The claim the audiences are matched against: `aud`, `azp` or `client_id`.
    pub audience_claim: String,
    /// The audiences the token was accepted against, sorted and without duplicates.
    pub audiences: Vec<String>,
}

impl JwtVerification {
    /// The verification of a token checked against `strategy`'s keys for `audiences` in
    /// `audience_claim`. A key set that cannot be put in canonical form leaves the key source
    /// empty.
    pub fn of(
        strategy: &crate::jwt_bearer::models::JwtVerificationStrategy,
        audiences: &[String],
        audience_claim: crate::jwt_bearer::models::AudienceClaim,
    ) -> Self {
        use sha2::{Digest, Sha256};
        let key_source = match &strategy.jwks_source {
            crate::jwt_bearer::models::JwksSource::Remote { jwks_uri } => format!("jwks_uri:{jwks_uri}"),
            crate::jwt_bearer::models::JwksSource::Static { jwks } => serde_json_canonicalizer::to_vec(jwks)
                .map(|canonical| format!("inline_jwks:sha256:{}", hex::encode(Sha256::digest(canonical))))
                .unwrap_or_default(),
        };
        let mut audiences = audiences.to_vec();
        audiences.sort();
        audiences.dedup();
        Self {
            key_source,
            audience_claim: audience_claim
                .as_str()
                .to_string(),
            audiences,
        }
    }
}

impl AuthenticatedIdentity {
    /// How a JWT caller's token was verified; `None` for any other mode.
    pub fn jwt_verification(&self) -> Option<&JwtVerification> {
        match self {
            AuthenticatedIdentity::JwtBearer { verification, .. } => Some(verification),
            _ => None,
        }
    }

    /// The decoded JWT claim set, when this identity was produced by JWT
    /// Bearer source authentication. Returns `None` for every other auth
    /// mode. Used by `ManagedIdentityConfig::FromJwtClaim` to derive the
    /// agent DID from a validated token claim (e.g. an Entra Agent ID `oid`).
    pub fn jwt_claims(&self) -> Option<&Value> {
        match self {
            AuthenticatedIdentity::JwtBearer { claims, .. } => Some(claims),
            _ => None,
        }
    }

    /// The claim a JWT caller's verification strategy names it by; `None` for
    /// any other mode.
    pub fn jwt_principal_claim(&self) -> Option<&str> {
        match self {
            AuthenticatedIdentity::JwtBearer { principal_claim, .. } => Some(principal_claim),
            _ => None,
        }
    }

    /// The caller's name as the credential states it: the value of the JWT
    /// strategy's principal claim (`sub` by default), the API key name, the
    /// DID, or the mTLS principal.
    pub fn principal(&self) -> &str {
        match self {
            AuthenticatedIdentity::JwtBearer { subject, .. } => subject,
            AuthenticatedIdentity::ApiKey { key_name, .. } => key_name,
            AuthenticatedIdentity::DidAuth { did } => did,
            AuthenticatedIdentity::Mtls { principal, .. } => principal,
        }
    }

    /// This caller's `user_identity_hash` on a surface of `tenant_id`: the
    /// [`caller_identity_hash`] of the method, the issuer (the JWT `iss`, the
    /// API Key Provider agent, a hash of the subject and key of the CA an mTLS
    /// client certificate was verified against) and the principal, with a JWT
    /// strategy's principal claim when it is not `sub`
    /// ([`jwt_caller_identity_hash`]). The transit token, policy input and
    /// delegated credentials key callers by it. `None` when the credential names
    /// no subject, such as a JWT without a string in its principal claim: such a
    /// caller has no delegated credentials.
    pub fn principal_hash(
        &self,
        tenant_id: Option<&str>,
    ) -> Option<String> {
        let (method, issuer, subject) = match self {
            AuthenticatedIdentity::JwtBearer {
                subject,
                principal_claim,
                claims,
                ..
            } => {
                let issuer = claims
                    .get("iss")
                    .and_then(Value::as_str)
                    .filter(|issuer| !issuer.is_empty())?;
                let named = claims
                    .get(principal_claim.as_str())
                    .and_then(Value::as_str)?;
                if named != subject || subject.is_empty() {
                    return None;
                }
                return jwt_caller_identity_hash(issuer, tenant_id, subject, principal_claim);
            }
            AuthenticatedIdentity::ApiKey {
                key_name,
                provider_agent_id: None,
            } => ("api_key", "", key_name.as_str()),
            AuthenticatedIdentity::ApiKey {
                key_name,
                provider_agent_id: Some(agent_id),
            } => ("api_key_provider", agent_id.as_str(), key_name.as_str()),
            AuthenticatedIdentity::DidAuth { did } => ("did_auth", "", did.as_str()),
            AuthenticatedIdentity::Mtls {
                principal,
                trust_anchor_fingerprint,
                ..
            } => ("mtls", trust_anchor_fingerprint.as_str(), principal.as_str()),
        };
        if subject.is_empty() {
            return None;
        }
        caller_identity_hash(method, issuer, tenant_id, subject)
    }

    /// The source-auth method that produced this identity, as policy input
    /// names it (`input.source_auth.method`).
    pub fn method(&self) -> &'static str {
        match self {
            AuthenticatedIdentity::JwtBearer { .. } => "jwt_bearer",
            AuthenticatedIdentity::ApiKey { .. } => "api_key",
            AuthenticatedIdentity::DidAuth { .. } => "did_auth",
            AuthenticatedIdentity::Mtls { .. } => "mtls",
        }
    }

    /// A stable key for the authenticated caller, distinct across auth modes,
    /// for per-caller limits. A JWT caller is keyed by its identity hash, so its
    /// issuer and principal claim tell it apart as they do for its grants; one
    /// that names no caller is `jwt:<none>`.
    pub fn principal_key(&self) -> String {
        match self {
            AuthenticatedIdentity::JwtBearer { .. } => self
                .principal_hash(None)
                .map_or_else(|| "jwt:<none>".to_string(), |hash| format!("jwt:{hash}")),
            AuthenticatedIdentity::ApiKey { key_name, .. } => format!("api-key:{key_name}"),
            AuthenticatedIdentity::DidAuth { did } => format!("did-auth:{did}"),
            AuthenticatedIdentity::Mtls { principal, .. } => format!("mtls:{principal}"),
        }
    }
}

/// The identity hash of a caller: lowercase hex SHA-256 of the canonical JSON
/// array `[method, issuer, tenant, subject]` (RFC 8785; a surface with no tenant
/// gives `null`). The same subject named by another method, issuer, key
/// provider or tenant is another caller.
pub fn caller_identity_hash(
    method: &str,
    issuer: &str,
    tenant_id: Option<&str>,
    subject: &str,
) -> Option<String> {
    use sha2::{Digest, Sha256};
    let encoded = serde_json_canonicalizer::to_vec(&(method, issuer, tenant_id, subject)).ok()?;
    Some(hex::encode(Sha256::digest(encoded)))
}

/// The identity hash of a JWT caller whose verification strategy names it by
/// `principal_claim`: the [`caller_identity_hash`] for `sub`, and for any other
/// claim the same array with the claim's name appended,
/// `[method, issuer, tenant, subject, claim]`. So one value in two claims, such
/// as a `sub` and another person's `preferred_username`, is two callers.
pub fn jwt_caller_identity_hash(
    issuer: &str,
    tenant_id: Option<&str>,
    subject: &str,
    principal_claim: &str,
) -> Option<String> {
    use sha2::{Digest, Sha256};
    if principal_claim == crate::jwt_bearer::models::DEFAULT_PRINCIPAL_CLAIM {
        return caller_identity_hash("jwt_bearer", issuer, tenant_id, subject);
    }
    let encoded =
        serde_json_canonicalizer::to_vec(&("jwt_bearer", issuer, tenant_id, subject, principal_claim)).ok()?;
    Some(hex::encode(Sha256::digest(encoded)))
}

/// SubjectAltName values lifted off a verified leaf certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtlsSans {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
}

/// Where the inbound client certificate was captured from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerCertSource {
    /// Captured from the rustls TLS handshake on this gateway.
    DirectTls,
    /// Parsed out of a trusted forwarded-client-cert header (XFCC etc.).
    Forwarded,
}

impl PeerCertSource {
    /// Stable low-cardinality string used in metrics labels, structured
    /// logs and the audit record. Kept in sync with the serde rename.
    pub fn as_str(self) -> &'static str {
        match self {
            PeerCertSource::DirectTls => "direct_tls",
            PeerCertSource::Forwarded => "forwarded",
        }
    }
}

impl std::fmt::Display for PeerCertSource {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A raw inbound client certificate captured by the listener layer and
/// stashed into request extensions for the source-auth middleware to
/// consume. This type intentionally carries only the wire bytes — all
/// parsing, trust checks, and identity binding happen in
/// [`crate::source_auth::mtls`].
#[derive(Debug, Clone)]
pub struct PeerCertInfo {
    /// Leaf certificate DER bytes.
    pub leaf_der: Vec<u8>,
    /// Intermediate certificates the peer offered, in chain order (closest
    /// to the leaf first, root last). Excludes the leaf — it lives in
    /// `leaf_der`. May be empty if the peer sent only the leaf or if the
    /// capture path (e.g. XFCC) does not carry intermediates.
    pub chain_der: Vec<Vec<u8>>,
    /// Where this certificate came from.
    pub source: PeerCertSource,
}

// ── Managed identity configuration ──────────────────────────────────────────

/// Configuration for deriving the *upstream* agent identity that a Surface
/// represents. This is logically distinct from `SourceAuthConfig` (which
/// authenticates the inbound caller); it tells the runtime where to find
/// the identity of the agent on the other side of the Target.
///
/// Today the proxy pipeline acts on `PayloadExtraction` only — the other
/// variants are persisted faithfully so the dashboard and the
/// `AgentSurface ↔ ChannelMapping` round-trip do not silently drop user
/// configuration. Runtime support for the remaining variants is added
/// incrementally; the tag string matches the surface's
/// `IdentityInjectionConfig.identity_type` discriminator
/// (`from_payload` / `from_api_key` / `from_mtls` / `static`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ManagedIdentityConfig {
    /// Extract identity from a field in the request payload metadata.
    /// Serialized tag is `payload_extraction` for backward compatibility
    /// with channel JSON written by older builds; `from_payload` is
    /// accepted on the wire to match the dashboard's
    /// `IdentityInjectionConfig.identity_type` discriminator.
    #[serde(alias = "from_payload")]
    PayloadExtraction(PayloadExtractionConfig),

    /// Derive the agent identity from a stored API key, or, on the inbound slot
    /// and on a Transit Point without `api_key_id`, from the key the caller presented.
    FromApiKey {
        /// Stored key identifier: a secret id or an `atgk_` provider key id.
        /// The stored-credential resolver refuses `FromApiKey` without one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_key_id: Option<String>,
    },

    /// Derive the agent identity from a stored client certificate, or, on a
    /// Transit Point without `certificate_id`, from the client certificate its
    /// caller presented.
    FromMtls {
        /// Stored certificate identifier. The stored-credential resolver
        /// refuses `FromMtls` without one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_id: Option<String>,
    },

    /// Always present a fixed DID as the upstream agent identity (test
    /// fixtures, stub agents).
    Static {
        /// The DID to present as the upstream agent.
        did: String,
    },

    /// Present a fixed identity, configured on a Transit Point, to every
    /// caller that holds the Transit Point's transit token. The gateway mints
    /// the managed agent's DID from these fields, so the same fields always
    /// give the same DID, and the request payload is never read.
    FromTransitToken {
        /// The identity fields the managed agent presents. Never empty.
        fields: std::collections::BTreeMap<String, String>,
    },

    /// Derive the agent identity from a validated inbound JWT claim — e.g. a
    /// Microsoft Entra Agent ID `oid`. **Request-bound**: unlike `FromMtls` /
    /// `FromApiKey` (which read a stored credential and are independent of
    /// source auth), this mode consumes the claim set produced by
    /// `SourceAuthConfig::JwtBearer` on the same surface, so the token is
    /// cryptographically verified before the DID is derived. One stable
    /// `did:webvh` is minted per distinct claim value (namespaced by
    /// `namespace_claims`), so token rotation keeps the DID stable while a
    /// shared identity-hash pepper keeps it identical across every gateway in
    /// the fabric.
    FromJwtClaim {
        /// Claim whose value identifies the agent. Defaults to `oid` (the
        /// stable, immutable Entra Agent ID object identifier).
        #[serde(default = "default_jwt_identity_claim")]
        claim: String,

        /// Additional claims folded into the identity hash to namespace the
        /// agent across tenants / issuers (e.g. `["iss", "tid"]`). All listed
        /// claims must be present on the token or resolution fails.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        namespace_claims: Vec<String>,
    },
}

impl ManagedIdentityConfig {
    /// The mode name `FromTransitToken` carries in logs, metrics and the
    /// compatibility view.
    pub const FROM_TRANSIT_TOKEN_MODE: &'static str = "from_transit_token";

    /// Whether `fields` can name a transit token identity: at least one field,
    /// each name non-empty and free of surrounding whitespace, and none
    /// shadowing `credential_type`, which the gateway sets itself. No name or
    /// value may hold a NUL, the separator of the identity hash, so two
    /// different field sets never hash alike.
    pub fn transit_token_fields_are_valid(fields: &std::collections::BTreeMap<String, String>) -> bool {
        !fields.is_empty()
            && fields
                .iter()
                .all(|(name, value)| {
                    !name.is_empty()
                        && name.trim() == name
                        && name != "credential_type"
                        && !name.contains('\0')
                        && !value.contains('\0')
                })
    }

    /// How a caller DID derived through this mode counts in policy input.
    /// Only `FromJwtClaim` binds the DID to the credential authenticated on
    /// the request; every other mode reads stored configuration or the
    /// payload, which nothing about the request proves.
    pub fn caller_verification(&self) -> crate::surface_context::IdentityVerification {
        match self {
            Self::FromJwtClaim { .. } => crate::surface_context::IdentityVerification::SourceAuth,
            Self::PayloadExtraction(_)
            | Self::FromApiKey { .. }
            | Self::FromMtls { .. }
            | Self::Static { .. }
            | Self::FromTransitToken { .. } => crate::surface_context::IdentityVerification::Unverified,
        }
    }

    /// The caller credential a Transit Point with this identity of its own
    /// takes the DID from: the API key of a `from_api_key` that names no stored
    /// key, the JWT of `from_jwt_claim`, and the client certificate of a
    /// `from_mtls` that names no stored certificate. `None` for a mode that
    /// reads the payload, a stored credential or a static DID.
    pub fn caller_credential(&self) -> Option<CallerCredential> {
        let unnamed = |id: &Option<String>| {
            id.as_deref()
                .is_none_or(|id| id.trim().is_empty())
        };
        match self {
            Self::FromApiKey { api_key_id } if unnamed(api_key_id) => Some(CallerCredential::ApiKey),
            Self::FromJwtClaim { .. } => Some(CallerCredential::JwtBearer),
            Self::FromMtls { certificate_id } if unnamed(certificate_id) => Some(CallerCredential::Mtls),
            _ => None,
        }
    }
}

/// The credential a caller presented that a request-bound identity takes its
/// DID from. See [`ManagedIdentityConfig::caller_credential`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerCredential {
    /// An API key, verified by `api_key` or `api_key_provider`.
    ApiKey,
    /// A JWT, verified by `jwt_bearer`.
    JwtBearer,
    /// A client certificate, verified by `mtls`.
    Mtls,
}

impl CallerCredential {
    /// Whether `source_auth` verifies this credential.
    pub fn verified_by(
        self,
        source_auth: Option<&SourceAuthConfig>,
    ) -> bool {
        matches!(
            (self, source_auth),
            (Self::ApiKey, Some(SourceAuthConfig::ApiKey(_) | SourceAuthConfig::ApiKeyProvider(_)))
                | (Self::JwtBearer, Some(SourceAuthConfig::JwtBearer(_)))
                | (Self::Mtls, Some(SourceAuthConfig::Mtls(_)))
        )
    }

    /// The `managed_identity` mode that takes this credential.
    pub fn identity_mode(self) -> &'static str {
        match self {
            Self::ApiKey => "from_api_key",
            Self::JwtBearer => "from_jwt_claim",
            Self::Mtls => "from_mtls",
        }
    }
}

/// Default identity claim for [`ManagedIdentityConfig::FromJwtClaim`].
///
/// `oid` is the Microsoft Entra object identifier — stable and immutable per
/// agent identity, which is exactly what a durable DID must key off.
pub fn default_jwt_identity_claim() -> String {
    "oid".to_string()
}

/// Configuration for payload-based identity extraction.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PayloadExtractionConfig {
    /// The A2A metadata extension URI that carries this slot's identity payload.
    /// Defaults to Affinidi's existing agent-identity extension for backward compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_uri: Option<String>,

    /// The field name in the payload metadata to extract identity from.
    pub meta_field: String,

    /// Dot-notation paths inside the extracted identity object that are
    /// concatenated and hashed to derive the agent DID. Mirrors the
    /// dashboard's `IdentityInjectionConfig.fields` — persisted here so
    /// the wire format is the source of truth instead of relying on the
    /// opaque per-surface canvas blob.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,

    /// JSON Schema describing the expected identity object on the wire.
    /// Generated by the dashboard's identity onboarding flow and used
    /// (by extension validation) to reject malformed identity payloads
    /// before extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_schema: Option<serde_json::Value>,

    /// Validation rules for the `agent-identity/v1` extension payload.
    /// When present, the identity extension is validated against these rules
    /// before extraction, flattening, hashing, and DID issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_rules: Option<crate::config::ExtensionRules>,

    /// When `true`, the raw `_meta[meta_field]` entry is removed from the
    /// forwarded message after the gateway has extracted the identity and
    /// injected the signed credential extension. Defaults to `false` so
    /// existing surfaces retain their current behaviour (raw field passes
    /// through alongside the credential). Set to `true` to ensure the MCP
    /// server or upstream only ever sees the signed VP, not the raw identity
    /// block.
    ///
    /// Applies to both the inbound slot (raw `agentIdentity` in the
    /// forwarded request) and the protected slot (raw `serverIdentity` in
    /// the response returned to the caller).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_raw_meta: bool,
}

impl PayloadExtractionConfig {
    pub fn identity_extension_uri(&self) -> &str {
        self.extension_uri
            .as_deref()
            .unwrap_or(crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION)
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_request_bound_managed_identity_counts_as_verified() {
        use crate::surface_context::IdentityVerification;

        let jwt = ManagedIdentityConfig::FromJwtClaim {
            claim: "oid".to_string(),
            namespace_claims: vec!["iss".to_string()],
        };
        assert_eq!(jwt.caller_verification(), IdentityVerification::SourceAuth);
        assert!(
            jwt.caller_verification()
                .is_verified()
        );

        for configured in [
            ManagedIdentityConfig::Static {
                did: "did:web:agent.example".to_string(),
            },
            ManagedIdentityConfig::FromMtls {
                certificate_id: Some("cert-1".to_string()),
            },
            ManagedIdentityConfig::FromApiKey {
                api_key_id: Some("key-1".to_string()),
            },
        ] {
            assert_eq!(configured.caller_verification(), IdentityVerification::Unverified, "{configured:?}");
            assert!(
                !configured
                    .caller_verification()
                    .is_verified()
            );
        }
    }

    #[test]
    fn source_auth_config_jwt_bearer_roundtrip() {
        let config = SourceAuthConfig::JwtBearer(JwtBearerAuthConfig {
            jwt_verification_strategy_id: "strat-1".to_string(),
            audiences: vec!["aud1".to_string()],
            ..Default::default()
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: SourceAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.credential_header_name(), Some("Authorization"));
        assert_eq!(back, config);
    }

    #[test]
    fn jwt_bearer_legacy_json_defaults_to_authorization_bearer() {
        // Stored surfaces created before token_header/token_scheme existed must
        // still deserialise and behave like the canonical Authorization: Bearer.
        let legacy = r#"{
            "type": "jwt_bearer",
            "jwt_verification_strategy_id": "strat-1",
            "audiences": []
        }"#;
        let cfg: SourceAuthConfig = serde_json::from_str(legacy).unwrap();
        match cfg {
            SourceAuthConfig::JwtBearer(c) => {
                assert_eq!(c.token_header, "Authorization");
                assert_eq!(c.token_scheme, "Bearer");
                assert!(!c.forward_header);
            }
            _ => panic!("expected JwtBearer"),
        }
    }

    #[test]
    fn jwt_bearer_custom_header_and_scheme_roundtrip() {
        let config = SourceAuthConfig::JwtBearer(JwtBearerAuthConfig {
            jwt_verification_strategy_id: "strat-1".to_string(),
            audiences: vec![],
            token_header: "X-Auth-Token".to_string(),
            token_scheme: String::new(),
            forward_header: false,
            ..Default::default()
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: SourceAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn source_auth_config_apikey_roundtrip() {
        let config = SourceAuthConfig::ApiKey(ApiKeyAuthConfig {
            extraction: CredentialExtraction::HttpHeader { field: "X-API-Key".to_string() },
            secret_id: "my-secret".to_string(),
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: SourceAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn managed_identity_from_jwt_claim_roundtrip() {
        let config = ManagedIdentityConfig::FromJwtClaim {
            claim: "oid".to_string(),
            namespace_claims: vec!["iss".to_string(), "tid".to_string()],
        };
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains("\"type\":\"from_jwt_claim\""));
        assert!(json.contains("\"claim\":\"oid\""));
        let back: ManagedIdentityConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn managed_identity_from_jwt_claim_defaults_claim_to_oid() {
        // The dashboard may omit `claim` to accept the Entra default. Verify
        // the serde default fills it in and `namespace_claims` defaults empty.
        let json = r#"{"type":"from_jwt_claim"}"#;
        let back: ManagedIdentityConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            back,
            ManagedIdentityConfig::FromJwtClaim {
                claim: "oid".to_string(),
                namespace_claims: Vec::new(),
            }
        );
    }

    #[test]
    fn authenticated_identity_jwt_claims_accessor() {
        let id = AuthenticatedIdentity::JwtBearer {
            strategy_id: None,
            principal_claim: "sub".to_string(),
            subject: "agent-1".to_string(),
            claims: serde_json::json!({"oid": "abc", "tid": "tenant-1"}),
            verification: Default::default(),
        };
        let claims = id
            .jwt_claims()
            .expect("JwtBearer exposes claims");
        assert_eq!(
            claims
                .get("oid")
                .and_then(|v| v.as_str()),
            Some("abc")
        );

        let other = AuthenticatedIdentity::ApiKey {
            key_name: "k".to_string(),
            provider_agent_id: None,
        };
        assert!(other.jwt_claims().is_none());
    }

    fn jwt_named_by(
        principal_claim: &str,
        claims: serde_json::Value,
    ) -> AuthenticatedIdentity {
        AuthenticatedIdentity::JwtBearer {
            subject: claims[principal_claim]
                .as_str()
                .unwrap_or("<none>")
                .to_string(),
            principal_claim: principal_claim.to_string(),
            claims,
            verification: Default::default(),
            strategy_id: None,
        }
    }

    #[test]
    fn the_identity_hash_follows_the_principal_claim() {
        let claims = || {
            serde_json::json!({
                "iss": "https://login.example.com",
                "sub": "pairwise-sub",
                "oid": "00000000-0000-0000-0000-0000000000aa",
                "email": "alice@example.com",
                "tid": 7
            })
        };
        let by_oid = jwt_named_by("oid", claims());
        assert_eq!(
            by_oid
                .principal_hash(Some("tenant-1"))
                .as_deref(),
            jwt_caller_identity_hash(
                "https://login.example.com",
                Some("tenant-1"),
                "00000000-0000-0000-0000-0000000000aa",
                "oid"
            )
            .as_deref()
        );
        let oid_hash = by_oid
            .principal_hash(None)
            .unwrap();
        assert_eq!(oid_hash, "37a52b25adcb2d469f5c33df9a69cb443149cac11316ac04b38e88fdf7cbe36f");
        assert_eq!(crate::delegation_vault::release::connect_hint(&oid_hash), "bjXra_R6O-9aJ7DUY5xpnA");
        assert_ne!(
            by_oid.principal_hash(None),
            jwt_named_by("sub", claims()).principal_hash(None),
            "the claim chosen decides the caller"
        );
        assert_ne!(by_oid.principal_hash(None), jwt_named_by("email", claims()).principal_hash(None));
        let other_app = serde_json::json!({
            "iss": "https://login.example.com",
            "sub": "another-pairwise-sub",
            "oid": "00000000-0000-0000-0000-0000000000aa"
        });
        assert_eq!(
            by_oid.principal_hash(None),
            jwt_named_by("oid", other_app).principal_hash(None),
            "the same oid from another application is the same caller"
        );
    }

    /// Two strategies for one issuer that name different claims can see one
    /// value in both: one person's `sub` and another's `preferred_username`.
    /// The claim's name keeps them two callers.
    #[test]
    fn one_value_in_two_claims_is_two_callers() {
        let alice = jwt_named_by("sub", serde_json::json!({ "iss": "https://login.example.com", "sub": "alice" }));
        let mallory = jwt_named_by(
            "preferred_username",
            serde_json::json!({ "iss": "https://login.example.com", "sub": "m-1", "preferred_username": "alice" }),
        );
        assert_ne!(alice.principal_hash(Some("tenant-1")), mallory.principal_hash(Some("tenant-1")));
        assert_eq!(
            alice
                .principal_hash(None)
                .as_deref(),
            Some("42628a381c35947c51d560b24315c5590c6f3c217701fcabd95f9fd9697bcd3f"),
            "sub keeps the hash it always had"
        );
    }

    /// Per-caller limits key a JWT caller as its grants do: one value in two
    /// claims, or from two issuers, is two callers.
    #[test]
    fn a_jwt_callers_limit_key_follows_its_issuer_and_principal_claim() {
        let alice = jwt_named_by("sub", serde_json::json!({ "iss": "https://login.example.com", "sub": "alice" }));
        let by_username = jwt_named_by(
            "preferred_username",
            serde_json::json!({ "iss": "https://login.example.com", "sub": "m-1", "preferred_username": "alice" }),
        );
        let other_issuer =
            jwt_named_by("sub", serde_json::json!({ "iss": "https://other.example.com", "sub": "alice" }));
        assert_ne!(alice.principal_key(), by_username.principal_key());
        assert_ne!(alice.principal_key(), other_issuer.principal_key());
        assert_eq!(
            alice.principal_key(),
            format!(
                "jwt:{}",
                alice
                    .principal_hash(None)
                    .unwrap()
            )
        );
        let nobody = jwt_named_by("oid", serde_json::json!({ "iss": "https://login.example.com", "sub": "alice" }));
        assert_eq!(nobody.principal_key(), "jwt:<none>");
    }

    #[test]
    fn a_token_without_a_usable_principal_claim_names_no_caller() {
        for claims in [
            serde_json::json!({ "iss": "https://login.example.com", "sub": "alice" }),
            serde_json::json!({ "iss": "https://login.example.com", "sub": "alice", "oid": "" }),
            serde_json::json!({ "iss": "https://login.example.com", "sub": "alice", "oid": 42 }),
            serde_json::json!({ "iss": "https://login.example.com", "sub": "alice", "oid": ["a"] }),
            serde_json::json!({ "iss": "https://login.example.com", "sub": "alice", "oid": null }),
        ] {
            assert_eq!(jwt_named_by("oid", claims).principal_hash(None), None);
        }
    }

    #[test]
    fn an_identity_whose_subject_is_not_its_principal_claims_value_has_no_hash() {
        let claims = serde_json::json!({ "iss": "https://login.example.com", "sub": "alice", "oid": "o-1" });
        let forged = AuthenticatedIdentity::JwtBearer {
            strategy_id: None,
            subject: "alice".to_string(),
            principal_claim: "oid".to_string(),
            claims,
            verification: Default::default(),
        };
        assert_eq!(forged.principal_hash(None), None);
    }

    #[test]
    fn the_default_principal_claim_keeps_the_hashes_it_always_had() {
        let identity = jwt_named_by("sub", serde_json::json!({ "iss": "https://login.example.com", "sub": "alice" }));
        assert_eq!(
            identity
                .principal_hash(None)
                .as_deref(),
            Some("42628a381c35947c51d560b24315c5590c6f3c217701fcabd95f9fd9697bcd3f")
        );
    }

    #[test]
    fn the_identity_hash_has_fixed_values_for_known_callers() {
        let jwt_subject = |subject: &str| AuthenticatedIdentity::JwtBearer {
            strategy_id: None,
            subject: subject.to_string(),
            principal_claim: "sub".to_string(),
            claims: serde_json::json!({"iss": "https://login.example.com", "sub": subject}),
            verification: Default::default(),
        };
        assert_eq!(
            jwt_subject("alice")
                .principal_hash(None)
                .as_deref(),
            Some("42628a381c35947c51d560b24315c5590c6f3c217701fcabd95f9fd9697bcd3f")
        );
        assert_eq!(
            jwt_subject("alice")
                .principal_hash(Some("tenant-1"))
                .as_deref(),
            Some("88710eb7ec7b0a9bd06ab2201d049690db79712dec6f0a41cd26deb1cd003738")
        );
        assert_eq!(
            jwt_subject("a\"b\\c\u{e9}\n")
                .principal_hash(Some("tenant-1"))
                .as_deref(),
            Some("37dd94b7e0f0a61a89b39d4d2794129d7d0111b709fe0de494786c6c1af5a353")
        );
        let api_key = AuthenticatedIdentity::ApiKey {
            key_name: "partner-key".to_string(),
            provider_agent_id: None,
        };
        assert_eq!(
            api_key
                .principal_hash(None)
                .as_deref(),
            Some("67275e0a53fe45efca324e6d40d55cb40f103b0d2774429c61f32a80f773b2db")
        );
    }

    #[test]
    fn the_identity_hash_of_a_jwt_is_the_function_of_its_issuer_tenant_and_subject_alone() {
        assert_eq!(
            caller_identity_hash("jwt_bearer", "https://login.example.com", None, "alice"),
            Some("42628a381c35947c51d560b24315c5590c6f3c217701fcabd95f9fd9697bcd3f".to_string())
        );
        assert_eq!(
            caller_identity_hash("jwt_bearer", "https://login.example.com", Some("tenant-1"), "alice"),
            Some("88710eb7ec7b0a9bd06ab2201d049690db79712dec6f0a41cd26deb1cd003738".to_string())
        );
    }

    /// The identity hash is the SHA-256 of `[method, issuer, tenant, subject]`,
    /// so a caller is told apart by each, and a JWT that names no subject has no
    /// hash at all.
    #[test]
    fn the_identity_hash_tells_callers_apart_by_method_issuer_and_tenant() {
        use sha2::{Digest, Sha256};
        let jwt = |claims: serde_json::Value| AuthenticatedIdentity::JwtBearer {
            strategy_id: None,
            principal_claim: "sub".to_string(),
            subject: claims["sub"]
                .as_str()
                .unwrap_or("<none>")
                .to_string(),
            claims,
            verification: Default::default(),
        };
        let api_key = |name: &str, provider: Option<&str>| AuthenticatedIdentity::ApiKey {
            key_name: name.to_string(),
            provider_agent_id: provider.map(str::to_string),
        };
        let alice = jwt(serde_json::json!({"iss": "https://idp.example", "sub": "alice"}));

        assert_eq!(
            alice.principal_hash(Some("tenant-a")),
            Some(hex::encode(Sha256::digest(br#"["jwt_bearer","https://idp.example","tenant-a","alice"]"#)))
        );
        assert_eq!(
            alice.principal_hash(None),
            Some(hex::encode(Sha256::digest(br#"["jwt_bearer","https://idp.example",null,"alice"]"#)))
        );
        let hashes = [
            alice.principal_hash(None),
            alice.principal_hash(Some("tenant-a")),
            jwt(serde_json::json!({"iss": "https://partner.example", "sub": "alice"})).principal_hash(None),
            api_key("alice", None).principal_hash(None),
            api_key("alice", Some("agent-1")).principal_hash(None),
            api_key("alice", Some("agent-2")).principal_hash(None),
            AuthenticatedIdentity::DidAuth { did: "alice".into() }.principal_hash(None),
        ];
        let distinct: std::collections::HashSet<_> = hashes
            .iter()
            .map(|hash| {
                hash.clone()
                    .expect("each names a subject")
            })
            .collect();
        assert_eq!(distinct.len(), hashes.len(), "{hashes:?}");
        assert_ne!(
            alice.principal_hash(None),
            Some(hex::encode(Sha256::digest(b"alice"))),
            "the subject alone is no longer the hash"
        );

        for (case, identity) in [
            ("no sub", jwt(serde_json::json!({"iss": "https://idp.example"}))),
            ("empty sub", jwt(serde_json::json!({"iss": "https://idp.example", "sub": ""}))),
            ("no iss", jwt(serde_json::json!({"sub": "alice"}))),
            (
                "a subject the claims do not carry",
                AuthenticatedIdentity::JwtBearer {
                    principal_claim: "sub".to_string(),
                    subject: "alice".into(),
                    claims: serde_json::json!({"iss": "https://idp.example", "sub": "bob"}),
                    verification: Default::default(),
                    strategy_id: None,
                },
            ),
            ("an empty key name", api_key("", None)),
        ] {
            assert_eq!(identity.principal_hash(None), None, "{case}");
        }
    }

    #[test]
    fn source_auth_config_apikey_provider_roundtrip() {
        let config = SourceAuthConfig::ApiKeyProvider(ApiKeyProviderAuthConfig {
            extraction: CredentialExtraction::HttpHeader { field: "X-API-Key".to_string() },
            agent_id: "agent-1".to_string(),
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: SourceAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn source_auth_config_didauth_roundtrip() {
        let config = SourceAuthConfig::DidAuth(DidAuthAuthConfig {
            extraction: CredentialExtraction::HttpHeader {
                field: "Authorization".to_string(),
            },
            allowed_dids: vec![],
            challenge_ttl_seconds: None,
            session_ttl_seconds: None,
            audience: None,
            allowed_algorithms: vec![],
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: SourceAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn source_auth_config_didauth_optional_fields_round_trip() {
        let config = SourceAuthConfig::DidAuth(DidAuthAuthConfig {
            extraction: CredentialExtraction::HttpHeader { field: "X-Session".to_string() },
            allowed_dids: vec!["did:example:alice".to_string()],
            challenge_ttl_seconds: Some(600),
            session_ttl_seconds: Some(3600),
            audience: Some("https://gw.example.com/agent".to_string()),
            allowed_algorithms: vec!["EdDSA".to_string(), "ES256".to_string()],
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: SourceAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn didauth_default_ttl_and_alg_helpers() {
        let cfg = DidAuthAuthConfig {
            extraction: CredentialExtraction::HttpHeader { field: "X-Session".to_string() },
            allowed_dids: vec![],
            challenge_ttl_seconds: None,
            session_ttl_seconds: None,
            audience: None,
            allowed_algorithms: vec![],
        };
        assert_eq!(cfg.effective_challenge_ttl_seconds(), 300);
        assert_eq!(cfg.effective_session_ttl_seconds(), 86_400);
        assert_eq!(cfg.effective_allowed_algorithms(), vec!["EdDSA".to_string()]);

        let custom = DidAuthAuthConfig {
            extraction: CredentialExtraction::HttpHeader { field: "X-Session".to_string() },
            allowed_dids: vec![],
            challenge_ttl_seconds: Some(60),
            session_ttl_seconds: Some(120),
            audience: None,
            allowed_algorithms: vec!["ES256".to_string()],
        };
        assert_eq!(custom.effective_challenge_ttl_seconds(), 60);
        assert_eq!(custom.effective_session_ttl_seconds(), 120);
        assert_eq!(custom.effective_allowed_algorithms(), vec!["ES256".to_string()]);

        let unchecked = DidAuthAuthConfig {
            session_ttl_seconds: Some(30 * 86_400),
            ..custom
        };
        assert_eq!(
            unchecked.effective_session_ttl_seconds(),
            DidAuthAuthConfig::MAX_SESSION_TTL_SECONDS,
            "a lifetime over the longest, from a configuration never validated, is cut to the longest"
        );
    }

    #[test]
    fn source_auth_config_mtls_roundtrip() {
        let config = SourceAuthConfig::Mtls(MtlsAuthConfig {
            trust: crate::source_auth::models::MtlsTrust::Pinned {
                certificate_ids: vec!["cert-1".to_string()],
            },
            identity_binding: crate::source_auth::models::MtlsIdentityBinding::Fingerprint,
            allowed_subjects: Vec::new(),
            allow_forwarded: true,
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: SourceAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn payload_extraction_defaults_to_agent_identity_extension_uri() {
        let cfg = PayloadExtractionConfig {
            meta_field: "agentIdentity".to_string(),
            ..Default::default()
        };
        assert_eq!(cfg.identity_extension_uri(), crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION);

        let json = serde_json::json!({
            "meta_field": "agentIdentity"
        });
        let cfg: PayloadExtractionConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.identity_extension_uri(), crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION);
    }

    #[test]
    fn payload_extraction_custom_extension_uri_roundtrips() {
        let cfg = PayloadExtractionConfig {
            extension_uri: Some(
                crate::config::header_metadata_mapping::DEFAULT_HEADER_METADATA_EXTENSION_URI.to_string(),
            ),
            meta_field: "agentIdentity".to_string(),
            ..Default::default()
        };
        let json = serde_json::to_value(&cfg).unwrap();
        assert_eq!(
            json["extension_uri"].as_str(),
            Some(crate::config::header_metadata_mapping::DEFAULT_HEADER_METADATA_EXTENSION_URI)
        );
        let back: PayloadExtractionConfig = serde_json::from_value(json).unwrap();
        assert_eq!(
            back.identity_extension_uri(),
            crate::config::header_metadata_mapping::DEFAULT_HEADER_METADATA_EXTENSION_URI
        );
    }

    #[test]
    fn managed_identity_payload_extraction_roundtrip() {
        let config = ManagedIdentityConfig::PayloadExtraction(PayloadExtractionConfig {
            extension_uri: None,
            meta_field: "agentIdentity".to_string(),
            fields: Vec::new(),
            json_schema: None,
            extension_rules: None,
            strip_raw_meta: false,
        });
        let json = serde_json::to_string(&config).unwrap();
        let back: ManagedIdentityConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn payload_extraction_strip_raw_meta_roundtrip() {
        // strip_raw_meta=true must be persisted and round-trip correctly.
        let config = ManagedIdentityConfig::PayloadExtraction(PayloadExtractionConfig {
            extension_uri: None,
            meta_field: "agentIdentity".to_string(),
            fields: Vec::new(),
            json_schema: None,
            extension_rules: None,
            strip_raw_meta: true,
        });
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains("strip_raw_meta"), "strip_raw_meta=true must appear in serialized JSON");
        let back: ManagedIdentityConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn payload_extraction_strip_raw_meta_defaults_false() {
        // Existing stored surfaces without strip_raw_meta must default to false.
        let json = r#"{"type":"payload_extraction","meta_field":"agentIdentity"}"#;
        let back: ManagedIdentityConfig = serde_json::from_str(json).unwrap();
        match back {
            ManagedIdentityConfig::PayloadExtraction(cfg) => {
                assert!(!cfg.strip_raw_meta, "strip_raw_meta must default to false");
            }
            _ => panic!("expected PayloadExtraction"),
        }
    }

    #[test]
    fn managed_identity_payload_extraction_legacy_tag() {
        // Channel JSON written by previous builds uses `payload_extraction`
        // as the discriminator. Verify the tag stays stable so disk state
        // continues to deserialize after the enum was extended.
        let json = r#"{"type":"payload_extraction","meta_field":"agentIdentity"}"#;
        let back: ManagedIdentityConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            back,
            ManagedIdentityConfig::PayloadExtraction(PayloadExtractionConfig {
                extension_uri: None,
                meta_field: "agentIdentity".to_string(),
                fields: Vec::new(),
                json_schema: None,
                extension_rules: None,
                strip_raw_meta: false,
            })
        );
    }

    #[test]
    fn managed_identity_payload_extraction_from_payload_alias() {
        // Dashboard sends the `IdentityInjectionConfig.identity_type` tag
        // (`from_payload`) for identity slots; accept it as an alias.
        let json = r#"{"type":"from_payload","meta_field":"agentIdentity"}"#;
        let back: ManagedIdentityConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            back,
            ManagedIdentityConfig::PayloadExtraction(PayloadExtractionConfig {
                extension_uri: None,
                meta_field: "agentIdentity".to_string(),
                fields: Vec::new(),
                json_schema: None,
                extension_rules: None,
                strip_raw_meta: false,
            })
        );
    }

    #[test]
    fn managed_identity_from_api_key_roundtrip() {
        let config = ManagedIdentityConfig::FromApiKey {
            api_key_id: Some("key-1".to_string()),
        };
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains("\"type\":\"from_api_key\""));
        let back: ManagedIdentityConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn managed_identity_from_api_key_with_id_keeps_id_on_the_wire() {
        let wire = serde_json::json!({ "type": "from_api_key", "api_key_id": "x" });
        let config: ManagedIdentityConfig = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            config,
            ManagedIdentityConfig::FromApiKey {
                api_key_id: Some("x".to_string())
            }
        );
        assert_eq!(serde_json::to_value(&config).unwrap(), wire);
    }

    #[test]
    fn managed_identity_from_api_key_without_id_omits_it_on_the_wire() {
        let wire = serde_json::json!({ "type": "from_api_key" });
        let config: ManagedIdentityConfig = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(config, ManagedIdentityConfig::FromApiKey { api_key_id: None });
        assert_eq!(serde_json::to_value(&config).unwrap(), wire);
    }

    #[test]
    fn managed_identity_from_mtls_roundtrip() {
        let wire = serde_json::json!({ "type": "from_mtls", "certificate_id": "cert-1" });
        let config: ManagedIdentityConfig = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            config,
            ManagedIdentityConfig::FromMtls {
                certificate_id: Some("cert-1".to_string()),
            }
        );
        assert_eq!(config.caller_credential(), None);
        assert_eq!(serde_json::to_value(&config).unwrap(), wire);
    }

    #[test]
    fn managed_identity_from_mtls_without_certificate_id_omits_it_on_the_wire() {
        let wire = serde_json::json!({ "type": "from_mtls" });
        let config: ManagedIdentityConfig = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(config, ManagedIdentityConfig::FromMtls { certificate_id: None });
        assert_eq!(config.caller_credential(), Some(CallerCredential::Mtls));
        assert_eq!(serde_json::to_value(&config).unwrap(), wire);
    }

    #[test]
    fn caller_credential_names_the_credential_a_request_bound_identity_reads() {
        let identity = |wire: serde_json::Value| serde_json::from_value::<ManagedIdentityConfig>(wire).unwrap();
        for (wire, expected) in [
            (serde_json::json!({ "type": "from_api_key" }), Some(CallerCredential::ApiKey)),
            (serde_json::json!({ "type": "from_api_key", "api_key_id": " " }), Some(CallerCredential::ApiKey)),
            (serde_json::json!({ "type": "from_api_key", "api_key_id": "key-1" }), None),
            (serde_json::json!({ "type": "from_jwt_claim" }), Some(CallerCredential::JwtBearer)),
            (serde_json::json!({ "type": "from_mtls" }), Some(CallerCredential::Mtls)),
            (serde_json::json!({ "type": "from_mtls", "certificate_id": "" }), Some(CallerCredential::Mtls)),
            (serde_json::json!({ "type": "from_mtls", "certificate_id": "cert-1" }), None),
            (serde_json::json!({ "type": "static", "did": "did:example:42" }), None),
        ] {
            assert_eq!(identity(wire.clone()).caller_credential(), expected, "{wire}");
        }
    }

    #[test]
    fn caller_credential_is_verified_only_by_its_own_method() {
        let source_auth = |wire: serde_json::Value| serde_json::from_value::<SourceAuthConfig>(wire).unwrap();
        let api_key = source_auth(serde_json::json!({
            "type": "api_key", "secret_id": "keys",
            "extraction": { "source": "http_header", "field": "X-API-Key" }
        }));
        let mtls = source_auth(serde_json::json!({
            "type": "mtls",
            "trust": { "type": "ca", "ca_certificate_ids": ["agents-ca"] },
            "identity_binding": { "type": "subject_cn" }
        }));

        assert!(CallerCredential::ApiKey.verified_by(Some(&api_key)));
        assert!(!CallerCredential::ApiKey.verified_by(Some(&mtls)));
        assert!(CallerCredential::Mtls.verified_by(Some(&mtls)));
        assert!(!CallerCredential::Mtls.verified_by(Some(&api_key)));
        assert!(!CallerCredential::JwtBearer.verified_by(Some(&api_key)));
        for credential in [CallerCredential::ApiKey, CallerCredential::JwtBearer, CallerCredential::Mtls] {
            assert!(!credential.verified_by(None), "{credential:?}");
        }
        assert_eq!(CallerCredential::ApiKey.identity_mode(), "from_api_key");
        assert_eq!(CallerCredential::JwtBearer.identity_mode(), "from_jwt_claim");
        assert_eq!(CallerCredential::Mtls.identity_mode(), "from_mtls");
    }

    #[test]
    fn managed_identity_static_roundtrip() {
        let config = ManagedIdentityConfig::Static {
            did: "did:example:42".to_string(),
        };
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains("\"type\":\"static\""));
        let back: ManagedIdentityConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn credential_extraction_http_header_roundtrip() {
        let extraction = CredentialExtraction::HttpHeader {
            field: "X-Custom-Header".to_string(),
        };
        let json = serde_json::to_string(&extraction).unwrap();
        let back: CredentialExtraction = serde_json::from_str(&json).unwrap();
        assert_eq!(back, extraction);
    }

    #[test]
    fn payload_extraction_config_persists_fields_and_json_schema() {
        let cfg = PayloadExtractionConfig {
            extension_uri: None,
            meta_field: "agentIdentity".to_string(),
            fields: vec!["a.b".to_string(), "a.c".to_string()],
            json_schema: Some(serde_json::json!({"type": "object"})),
            extension_rules: None,
            strip_raw_meta: false,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"fields\":[\"a.b\",\"a.c\"]"));
        assert!(json.contains("\"json_schema\":{"));
        let back: PayloadExtractionConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn payload_extraction_config_omits_empty_fields_and_schema() {
        let cfg = PayloadExtractionConfig {
            extension_uri: None,
            meta_field: "agentIdentity".to_string(),
            fields: Vec::new(),
            json_schema: None,
            extension_rules: None,
            strip_raw_meta: false,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("\"fields\""));
        assert!(!json.contains("\"json_schema\""));
        let back: PayloadExtractionConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }

    fn method(value: serde_json::Value) -> SourceAuthConfig {
        serde_json::from_value(value).unwrap()
    }

    fn jwt_and_api_key() -> Vec<SourceAuthConfig> {
        vec![
            method(
                serde_json::json!({"type": "jwt_bearer", "jwt_verification_strategy_id": "strat-1", "audiences": []}),
            ),
            method(serde_json::json!({
                "type": "api_key",
                "extraction": {"source": "http_header", "field": "X-API-Key"},
                "secret_id": "keys"
            })),
        ]
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> axum::http::HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (axum::http::HeaderName::from_static(name), axum::http::HeaderValue::from_static(value))
            })
            .collect()
    }

    fn selected_tag(
        methods: &[SourceAuthConfig],
        headers: &axum::http::HeaderMap,
        has_client_certificate: bool,
    ) -> (&'static str, bool) {
        let selection = select_source_auth_method(methods, headers, has_client_certificate).unwrap();
        (selection.method.method_tag(), selection.ambiguous)
    }

    #[test]
    fn selection_picks_the_method_whose_credential_the_request_carries() {
        let methods = jwt_and_api_key();

        assert_eq!(selected_tag(&methods, &headers(&[("x-api-key", "k")]), false), ("api_key", false));
        assert_eq!(selected_tag(&methods, &headers(&[("authorization", "Bearer t")]), false), ("jwt_bearer", false));
    }

    #[test]
    fn selection_is_ambiguous_on_the_primary_method_when_several_credentials_are_present() {
        let methods = jwt_and_api_key();
        let both = headers(&[("x-api-key", "k"), ("authorization", "Bearer t")]);

        assert_eq!(selected_tag(&methods, &both, false), ("jwt_bearer", true));

        let reversed: Vec<_> = methods
            .into_iter()
            .rev()
            .collect();
        assert_eq!(selected_tag(&reversed, &both, false), ("api_key", true));
    }

    #[test]
    fn selection_counts_a_jwt_header_only_in_the_methods_scheme() {
        let methods: Vec<_> = jwt_and_api_key()
            .into_iter()
            .rev()
            .collect();
        for other_scheme in ["Payment cred", "bearer t", "Bearer "] {
            let request = headers(&[("x-api-key", "k"), ("authorization", other_scheme)]);
            assert_eq!(selected_tag(&methods, &request, false), ("api_key", false), "{other_scheme}");
        }
        let request = headers(&[("x-api-key", "k"), ("authorization", "Bearer t")]);
        assert_eq!(selected_tag(&methods, &request, false), ("api_key", true));

        let empty_key = headers(&[("x-api-key", " "), ("authorization", "Bearer t")]);
        assert_eq!(
            selected_tag(&methods, &empty_key, false),
            ("jwt_bearer", false),
            "an empty header is no credential"
        );

        let any_scheme = method(serde_json::json!({
            "type": "jwt_bearer", "jwt_verification_strategy_id": "strat-1", "audiences": [], "token_scheme": ""
        }));
        assert!(
            any_scheme.is_presented(&headers(&[("authorization", "Payment cred")]), false),
            "a method without a scheme reads any value"
        );
    }

    #[test]
    fn selection_falls_back_to_the_primary_method_when_no_credential_is_present() {
        let methods = jwt_and_api_key();
        assert_eq!(selected_tag(&methods, &headers(&[("x-other", "v")]), false), ("jwt_bearer", false));
    }

    #[test]
    fn selection_counts_a_client_certificate_as_the_mtls_credential() {
        let methods = vec![
            jwt_and_api_key().remove(1),
            method(serde_json::json!({
                "type": "mtls",
                "trust": {"type": "pinned", "certificate_ids": ["c1"]},
                "identity_binding": {"type": "fingerprint"}
            })),
        ];
        assert_eq!(selected_tag(&methods, &headers(&[]), true), ("mtls", false));
        assert_eq!(selected_tag(&methods, &headers(&[]), false), ("api_key", false));
        assert_eq!(selected_tag(&methods, &headers(&[("x-api-key", "k")]), true), ("api_key", true));
    }

    #[test]
    fn selection_is_none_without_methods() {
        assert!(select_source_auth_method(&[], &headers(&[("authorization", "Bearer t")]), true).is_none());
    }

    #[test]
    fn credential_sources_compare_header_names_case_insensitively() {
        assert!(CredentialSource::Header("X-API-Key").same_as(&CredentialSource::Header("x-api-key")));
        assert!(!CredentialSource::Header("X-API-Key").same_as(&CredentialSource::Header("Authorization")));
        assert!(CredentialSource::McpMeta.same_as(&CredentialSource::McpMeta));
        assert!(!CredentialSource::McpMeta.same_as(&CredentialSource::A2aExtension));
        assert!(!CredentialSource::ClientCertificate.same_as(&CredentialSource::Header("Authorization")));
    }
}
