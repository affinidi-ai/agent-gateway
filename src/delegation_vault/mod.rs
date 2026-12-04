//! Delegation Vault module for secure token storage and OAuth flow management
//!
//! Stores OAuth tokens keyed by (agent_did, user_identity_hash, provider_id).
//! Tokens are encrypted at rest using the gateway's AES-256-GCM encryption.
//!
//! Also handles:
//! - OAuth authorization URL generation
//! - OAuth callback processing (code → token exchange)
//! - Token refresh flow
//! - AgentDelegationCredential VC issuance

pub mod audit;
pub mod connect_api;
pub mod connects;
pub mod consent_age;
pub(crate) mod consent_confirmation;
pub mod consent_cookie;
pub(crate) mod consent_id_token;
pub mod grants;
pub mod handlers;
pub mod jwt_assertion;
pub mod modern_consent;
pub mod notifier;
pub mod oauth;
pub mod read_scope;
pub mod release;
pub mod revocation;
pub mod router;
pub mod service_token;
pub mod storage;
pub mod sweep;
#[cfg(test)]
pub(crate) mod test_support;
pub mod token_endpoint;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::observability::loggable;
use crate::storage::filesystem::StorableEntity;

/// A delegation token stored in the vault — represents a user's consent
/// for an agent to access a specific resource provider on their behalf.
#[derive(Clone, Serialize, Deserialize)]
pub struct DelegationToken {
    /// Unique identifier (UUID)
    pub id: String,

    /// The agent DID that this delegation is for (e.g. "did:web:gw.example.com:agent:42")
    pub agent_did: String,

    /// SHA256 hash of the user's identity claims (from source_auth JWT)
    pub user_identity_hash: String,

    /// FK to the credential provider that issued the tokens
    pub credential_provider_id: String,

    /// The provider_id (machine-readable) for quick lookups
    pub provider_id: String,

    /// OAuth access token (encrypted at rest)
    // Filesystem is currently the only storage backend and encrypts the whole file at rest.
    // Per-field encryption may be enabled when another storage backend is added.
    pub access_token: String,

    /// OAuth refresh token (encrypted at rest, optional)
    // Filesystem is currently the only storage backend and encrypts the whole file at rest.
    // Per-field encryption may be enabled when another storage backend is added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,

    /// Token type (typically "Bearer")
    #[serde(default = "default_token_type")]
    pub token_type: String,

    /// Granted OAuth scopes
    #[serde(default)]
    pub scopes: Vec<String>,

    /// When the access token expires (None = no expiry info from provider)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,

    /// JSON-serialized AgentDelegationCredential VC proving the delegation chain
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_vc: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_identity: Option<modern_consent::identity::VerifiedConsentIdentity>,

    /// When the user granted consent; for a service token, when the provider issued it. A
    /// renewal keeps the row's `created_at`, so this, not `created_at`, dates a service token.
    pub consent_granted_at: DateTime<Utc>,

    /// When the consent ends, as the person was told when giving it: the
    /// consent time plus the time limit then in force. `None` for a consent
    /// given under no limit, and for a service token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_expires_at: Option<DateTime<Utc>>,

    /// When the token was last used to make an outbound request
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,

    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for DelegationToken {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("DelegationToken")
            .field("id", &self.id)
            .field("agent_did", &self.agent_did)
            .field("user_identity_hash", &self.user_identity_hash)
            .field("credential_provider_id", &self.credential_provider_id)
            .field("provider_id", &self.provider_id)
            .field("access_token", &loggable::REDACTED)
            .field(
                "refresh_token",
                &self
                    .refresh_token
                    .as_ref()
                    .map(|_| loggable::REDACTED),
            )
            .field("token_type", &self.token_type)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("delegation_vc", &self.delegation_vc)
            .field("consent_identity", &self.consent_identity)
            .field("consent_granted_at", &self.consent_granted_at)
            .field("consent_expires_at", &self.consent_expires_at)
            .field("last_used_at", &self.last_used_at)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

impl StorableEntity for DelegationToken {
    fn id(&self) -> &str {
        &self.id
    }
}

impl DelegationToken {
    /// Check if the access token has expired
    pub fn is_expired(&self) -> bool {
        match self.expires_at {
            Some(exp) => Utc::now() >= exp,
            None => false, // No expiry info — assume valid
        }
    }

    /// Check if a refresh is possible
    pub fn can_refresh(&self) -> bool {
        self.refresh_token.is_some()
    }

    /// Composite lookup key for vault queries
    #[allow(dead_code)]
    pub fn lookup_key(&self) -> String {
        format!("{}:{}:{}", self.agent_did, self.user_identity_hash, self.provider_id)
    }
}

/// OAuth state parameter — encrypted and passed through the OAuth flow
/// to bind the callback to the original request context.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq))]
pub struct OAuthState {
    /// Agent DID that needs the delegation
    pub agent_did: String,
    /// User identity hash (from source_auth)
    pub user_identity_hash: String,
    /// Channel config ID where the request originated
    pub surface_id: String,
    /// Credential provider ID
    pub credential_provider_id: String,
    /// Provider ID (machine-readable)
    pub provider_id: String,
    /// Seconds the consent may be used once given, as the start page says;
    /// `None` under no time limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_consent_age_secs: Option<u64>,
    /// Random nonce for CSRF prevention
    pub nonce: String,
    /// When this state expires
    pub expires_at: DateTime<Utc>,
    /// PKCE code_verifier — stored in encrypted state, sent during token exchange
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_verifier: Option<String>,
    /// The scopes the consent start page shows and asks the vendor for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Base64url SHA-256 of the browser binding cookie set by the consent
    /// start POST. A start state has none; a callback state must have one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_binding: Option<String>,
    /// The consent stage, sealed only on a state that confirms the caller at
    /// their identity provider. A state without one is a legacy start or
    /// vendor callback state, told apart by its fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<ConsentStage>,
}

/// The step of a consent flow a sealed [`OAuthState`] is good for. Every
/// stage carries the binding the caller is confirmed against, so a state can
/// carry one only under the confirm seal; a start state that confirms no
/// caller has no stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentStage {
    /// The consent start page and its POST, for a caller confirmed at their
    /// identity provider before the vendor.
    ConfirmStart(ConsentConfirmBinding),
    /// The identity provider's redirect back to the gateway.
    Confirmation(ConfirmationSignIn),
    /// The vendor's redirect back to the gateway, for a confirmed caller.
    Vendor(ConsentConfirmBinding),
}

/// What a caller is confirmed against at their identity provider: the
/// `consent_confirmation` strategy, the
/// [`verification_digest`](crate::jwt_bearer::models::JwtVerificationStrategy::verification_digest)
/// it had at mint, and the surface tenant the caller's `user_identity_hash`
/// was computed under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentConfirmBinding {
    pub strategy_id: String,
    pub strategy_digest: String,
    pub tenant_id: Option<String>,
}

/// The sign-in at the caller's identity provider a
/// [`ConsentStage::Confirmation`] state answers: the binding it confirms
/// against, the `nonce` the ID token must carry and when the sign-in began,
/// the lower bound of the ID token's `iat`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmationSignIn {
    pub binding: ConsentConfirmBinding,
    pub nonce: String,
    pub issued_at: DateTime<Utc>,
}

impl std::fmt::Debug for ConfirmationSignIn {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("ConfirmationSignIn")
            .field("binding", &self.binding)
            .field("nonce", &loggable::REDACTED)
            .field("issued_at", &self.issued_at)
            .finish()
    }
}

impl std::fmt::Debug for OAuthState {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("OAuthState")
            .field("agent_did", &self.agent_did)
            .field("user_identity_hash", &self.user_identity_hash)
            .field("surface_id", &self.surface_id)
            .field("credential_provider_id", &self.credential_provider_id)
            .field("provider_id", &self.provider_id)
            .field("max_consent_age_secs", &self.max_consent_age_secs)
            .field("nonce", &loggable::REDACTED)
            .field("expires_at", &self.expires_at)
            .field(
                "code_verifier",
                &self
                    .code_verifier
                    .as_ref()
                    .map(|_| loggable::REDACTED),
            )
            .field("scopes", &self.scopes)
            .field(
                "browser_binding",
                &self
                    .browser_binding
                    .as_ref()
                    .map(|_| loggable::REDACTED),
            )
            .field("stage", &self.stage)
            .finish()
    }
}

/// Token response from OAuth provider
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default)]
    pub expires_in: Option<i64>,
    #[serde(default)]
    pub scope: Option<String>,
}

impl std::fmt::Debug for OAuthTokenResponse {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("OAuthTokenResponse")
            .field("access_token", &loggable::REDACTED)
            .field(
                "refresh_token",
                &self
                    .refresh_token
                    .as_ref()
                    .map(|_| loggable::REDACTED),
            )
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Consent-required response payload
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct ConsentRequired {
    pub provider_id: String,
    pub provider_name: String,
    pub authorization_url: String,
    pub scopes: Vec<String>,
    pub message: String,
}

/// Delegation vault lookup result
#[derive(Clone)]
pub enum VaultLookupResult {
    /// Token found and valid
    Found(DelegationToken),
    /// Token found but expired, refresh token available
    ExpiredRefreshable(DelegationToken),
    /// Token found but expired, no refresh token
    ExpiredNoRefresh(DelegationToken),
    /// No token for this combination
    NotFound,
}

impl VaultLookupResult {
    /// The token found, valid or expired; `None` when there is none.
    pub fn token(&self) -> Option<&DelegationToken> {
        match self {
            Self::Found(token) | Self::ExpiredRefreshable(token) | Self::ExpiredNoRefresh(token) => Some(token),
            Self::NotFound => None,
        }
    }
}

/// Metadata-only view for API listing (no tokens)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationTokenListItem {
    pub id: String,
    pub agent_did: String,
    pub user_identity_hash: String,
    pub credential_provider_id: String,
    pub provider_id: String,
    pub token_type: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub consent_granted_at: DateTime<Utc>,
    /// When the consent ends; absent for a consent given under no time limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub is_expired: bool,
    pub can_refresh: bool,
}

impl From<&DelegationToken> for DelegationTokenListItem {
    fn from(t: &DelegationToken) -> Self {
        Self {
            id: t.id.clone(),
            agent_did: t.agent_did.clone(),
            user_identity_hash: t.user_identity_hash.clone(),
            credential_provider_id: t
                .credential_provider_id
                .clone(),
            provider_id: t.provider_id.clone(),
            token_type: t.token_type.clone(),
            scopes: t.scopes.clone(),
            expires_at: t.expires_at,
            consent_granted_at: t.consent_granted_at,
            consent_expires_at: t.consent_expires_at,
            last_used_at: t.last_used_at,
            created_at: t.created_at,
            updated_at: t.updated_at,
            is_expired: t.is_expired(),
            can_refresh: t.can_refresh(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    pub(super) fn make_token(
        expires_in_secs: Option<i64>,
        has_refresh: bool,
    ) -> DelegationToken {
        let now = Utc::now();
        DelegationToken {
            consent_expires_at: None,
            id: "test-token-1".to_string(),
            agent_did: "did:web:agent.example.com".to_string(),
            user_identity_hash: "sha256:abc123".to_string(),
            credential_provider_id: "cp-1".to_string(),
            provider_id: "github".to_string(),
            access_token: "gho_test_access_token".to_string(),
            refresh_token: if has_refresh {
                Some("gho_test_refresh_token".to_string())
            } else {
                None
            },
            token_type: "bearer".to_string(),
            scopes: vec!["repo".to_string(), "read:user".to_string()],
            expires_at: expires_in_secs.map(|s| now + Duration::seconds(s)),
            delegation_vc: None,
            consent_identity: None,
            consent_granted_at: now,
            last_used_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn debug_output_hides_oauth_tokens_and_verifiers() {
        let rendered = format!("{:?}", make_token(Some(3600), true));
        assert!(rendered.contains(r#"provider_id: "github""#), "{rendered}");
        assert!(rendered.contains(r#"refresh_token: Some("<redacted>")"#), "{rendered}");
        assert!(!rendered.contains("gho_test_access_token"), "{rendered}");
        assert!(!rendered.contains("gho_test_refresh_token"), "{rendered}");

        let response = format!(
            "{:?}",
            OAuthTokenResponse {
                access_token: "provider-access-token".to_string(),
                refresh_token: Some("provider-refresh-token".to_string()),
                token_type: "Bearer".to_string(),
                expires_in: Some(3600),
                scope: Some("repo".to_string()),
            }
        );
        assert!(response.contains(r#"scope: Some("repo")"#), "{response}");
        assert!(!response.contains("provider-access-token"), "{response}");
        assert!(!response.contains("provider-refresh-token"), "{response}");

        let state = format!(
            "{:?}",
            OAuthState {
                max_consent_age_secs: None,
                agent_did: "did:web:agent.example.com".to_string(),
                user_identity_hash: "sha256:abc123".to_string(),
                surface_id: "surface-1".to_string(),
                credential_provider_id: "cp-1".to_string(),
                provider_id: "github".to_string(),
                nonce: "csrf-nonce-value".to_string(),
                expires_at: Utc::now(),
                code_verifier: Some("pkce-code-verifier".to_string()),
                scopes: vec!["repo".to_string()],
                browser_binding: Some("browser-binding-hash".to_string()),
                stage: None,
            }
        );
        assert!(state.contains(r#"surface_id: "surface-1""#), "{state}");
        assert!(state.contains(r#"scopes: ["repo"]"#), "{state}");
        assert!(!state.contains("csrf-nonce-value"), "{state}");
        assert!(!state.contains("pkce-code-verifier"), "{state}");
        assert!(!state.contains("browser-binding-hash"), "{state}");

        let sign_in = format!(
            "{:?}",
            ConsentStage::Confirmation(ConfirmationSignIn {
                binding: ConsentConfirmBinding {
                    strategy_id: "strategy-1".to_string(),
                    strategy_digest: "ab".repeat(32),
                    tenant_id: None,
                },
                nonce: "id-token-nonce-value".to_string(),
                issued_at: Utc::now(),
            })
        );
        assert!(sign_in.contains(r#"strategy_id: "strategy-1""#), "{sign_in}");
        assert!(sign_in.contains(r#"nonce: "<redacted>""#), "{sign_in}");
        assert!(!sign_in.contains("id-token-nonce-value"), "{sign_in}");
    }

    #[test]
    fn legacy_vault_records_do_not_establish_verified_consent_identity() {
        let token = make_token(Some(3600), true);
        let value = serde_json::to_value(&token).unwrap();
        assert!(
            value
                .get("consent_identity")
                .is_none()
        );
        let decoded: DelegationToken = serde_json::from_value(value).unwrap();
        assert!(
            decoded
                .consent_identity
                .is_none()
        );
    }

    #[test]
    fn test_token_not_expired_no_expiry() {
        let token = make_token(None, false);
        assert!(!token.is_expired(), "Token with no expiry should not be expired");
    }

    #[test]
    fn test_token_not_expired_future() {
        let token = make_token(Some(3600), false);
        assert!(!token.is_expired(), "Token expiring in 1h should not be expired");
    }

    #[test]
    fn test_token_expired_past() {
        let token = make_token(Some(-60), false);
        assert!(token.is_expired(), "Token that expired 60s ago should be expired");
    }

    #[test]
    fn test_can_refresh_with_refresh_token() {
        let token = make_token(Some(-60), true);
        assert!(token.can_refresh(), "Expired token with refresh_token should be refreshable");
    }

    #[test]
    fn test_cannot_refresh_without_refresh_token() {
        let token = make_token(Some(-60), false);
        assert!(!token.can_refresh(), "Expired token without refresh_token should not be refreshable");
    }

    #[test]
    fn test_can_refresh_valid_token_with_refresh_token() {
        let token = make_token(Some(3600), true);
        assert!(token.can_refresh(), "Token with refresh_token should report can_refresh regardless of expiry");
    }

    #[test]
    fn test_lookup_key() {
        let token = make_token(Some(3600), false);
        let key = token.lookup_key();
        assert_eq!(key, "did:web:agent.example.com:sha256:abc123:github");
    }

    #[test]
    fn test_storable_entity_id() {
        let token = make_token(None, false);
        assert_eq!(token.id(), "test-token-1");
    }

    #[test]
    fn test_list_item_from_token_does_not_contain_secrets() {
        let token = make_token(Some(3600), true);
        let item = DelegationTokenListItem::from(&token);
        let json = serde_json::to_string(&item).unwrap();
        assert!(!json.contains("access_token"), "List item must not contain access_token");
        assert!(!json.contains("refresh_token"), "List item must not contain refresh_token");
        assert!(!item.is_expired);
        assert!(item.can_refresh); // has refresh_token
    }

    #[test]
    fn a_list_item_shows_the_end_of_a_consent_only_when_it_has_one() {
        let mut token = make_token(Some(3600), true);
        let unlimited = serde_json::to_value(DelegationTokenListItem::from(&token)).unwrap();
        assert!(
            unlimited
                .get("consent_expires_at")
                .is_none(),
            "{unlimited}"
        );

        let end = token.consent_granted_at + Duration::hours(6);
        token.consent_expires_at = Some(end);
        let limited = serde_json::to_value(DelegationTokenListItem::from(&token)).unwrap();
        assert_eq!(limited["consent_expires_at"], serde_json::json!(end), "{limited}");
    }

    #[test]
    fn test_list_item_expired_refreshable() {
        let token = make_token(Some(-60), true);
        let item = DelegationTokenListItem::from(&token);
        assert!(item.is_expired);
        assert!(item.can_refresh);
    }

    #[test]
    fn test_oauth_state_serialization() {
        let state = OAuthState {
            max_consent_age_secs: None,
            agent_did: "did:web:agent.example.com".to_string(),
            user_identity_hash: "sha256:abc123".to_string(),
            surface_id: "ch-1".to_string(),
            credential_provider_id: "cp-1".to_string(),
            provider_id: "github".to_string(),
            nonce: "nonce-123".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            code_verifier: None,
            scopes: Vec::new(),
            browser_binding: None,
            stage: None,
        };
        let json = serde_json::to_string(&state).unwrap();
        assert!(!json.contains("stage"), "a legacy state serializes as before: {json}");
        let deserialized: OAuthState = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.agent_did, "did:web:agent.example.com");
        assert_eq!(deserialized.nonce, "nonce-123");
        assert_eq!(deserialized.stage, None);

        let binding = ConsentConfirmBinding {
            strategy_id: "strategy-1".to_string(),
            strategy_digest: "ab".repeat(32),
            tenant_id: Some("tenant-a".to_string()),
        };
        let staged = OAuthState {
            stage: Some(ConsentStage::ConfirmStart(binding.clone())),
            ..state
        };
        let json = serde_json::to_value(&staged).unwrap();
        assert_eq!(
            json["stage"],
            serde_json::json!({"confirm_start": {
                "strategy_id": "strategy-1", "strategy_digest": "ab".repeat(32), "tenant_id": "tenant-a"
            }})
        );
        assert_eq!(serde_json::from_value::<OAuthState>(json.clone()).unwrap(), staged);

        let mut extra = json;
        extra["stage"]["confirm_start"]["confirmed"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<OAuthState>(extra).is_err(),
            "a confirm binding with a field it does not have is refused"
        );
        assert!(
            serde_json::from_value::<ConsentStage>(serde_json::json!("start")).is_err(),
            "a start state that confirms no caller has no stage"
        );

        let issued_at = Utc::now();
        let confirmation = serde_json::to_value(ConsentStage::Confirmation(ConfirmationSignIn {
            binding: binding.clone(),
            nonce: "n".to_string(),
            issued_at,
        }))
        .unwrap();
        assert_eq!(
            confirmation,
            serde_json::json!({"confirmation": {
                "binding": serde_json::to_value(&binding).unwrap(), "nonce": "n", "issued_at": issued_at
            }})
        );
        let mut extra = confirmation;
        extra["confirmation"]["confirmed"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<ConsentStage>(extra).is_err(),
            "a sign-in with a field it does not have is refused"
        );
    }

    #[test]
    fn test_consent_required_serialization() {
        let consent = ConsentRequired {
            provider_id: "github".to_string(),
            provider_name: "GitHub".to_string(),
            authorization_url: "https://github.com/login/oauth/authorize?client_id=test".to_string(),
            scopes: vec!["repo".to_string()],
            message: "Please authorize".to_string(),
        };
        let json = serde_json::to_string(&consent).unwrap();
        assert!(json.contains("authorization_url"));
        assert!(json.contains("github.com"));
    }

    #[test]
    fn test_outbound_credential_binding_types() {
        use crate::config::types::{
            ConsentMode, CredentialInjection, CredentialRequirement, OutboundCredentialBinding,
        };

        let binding = OutboundCredentialBinding {
            max_consent_age_secs: None,
            credential_provider_id: "cp-1".to_string(),
            scopes: vec!["repo".to_string()],
            required_for: CredentialRequirement::All,
            consent_mode: ConsentMode::OnDemand,
            inject_as: CredentialInjection::BearerHeader,
            elicit_timeout_secs: 300,
            elicit_fallback: crate::config::types::ElicitFallback::OnDemand,
            subject: None,
        };
        let json = serde_json::to_string(&binding).unwrap();
        let deserialized: OutboundCredentialBinding = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.credential_provider_id, "cp-1");
        assert_eq!(deserialized.scopes, vec!["repo"]);
    }

    #[test]
    fn test_credential_injection_custom_header() {
        use crate::config::types::CredentialInjection;

        let inject = CredentialInjection::CustomHeader {
            name: "X-GitHub-Token".to_string(),
            format: "token {value}".to_string(),
        };
        let json = serde_json::to_string(&inject).unwrap();
        assert!(json.contains("custom_header"));
        assert!(json.contains("X-GitHub-Token"));
    }

    #[test]
    fn test_credential_requirement_tools_filter() {
        use crate::config::types::CredentialRequirement;

        let req = CredentialRequirement::Tools(vec!["list_repos".to_string(), "create_issue".to_string()]);
        let json = serde_json::to_string(&req).unwrap();
        let deserialized: CredentialRequirement = serde_json::from_str(&json).unwrap();
        match deserialized {
            CredentialRequirement::Tools(tools) => {
                assert_eq!(tools.len(), 2);
                assert_eq!(tools[0], "list_repos");
            }
            _ => panic!("Expected Tools variant"),
        }
    }
}
