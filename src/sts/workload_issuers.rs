//! Workload issuers: the agent platforms whose Workload Authorization Grants the
//! MCP issuer accepts ([`crate::sts::workload_grant`]).
//!
//! A workload issuer registers one agent platform: the issuer URL
//! its grants name, the keys that sign them and, for an issuer several
//! platforms or customers share, the claim and value that pick this one out.
//! It also bounds what its agents may get: the MCP resources, the scopes and
//! how long a token lasts. Nothing authenticates as it, so it is not a client.

use std::path::PathBuf;

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sts::errors::StsError;
use tracing::info;
use uuid::Uuid;

use crate::jwt_bearer::models::JwksSource;
use crate::storage::filesystem::{StorableEntity, StorageBackend, cached_storage};
use crate::sts::handlers::MAX_ACCESS_TOKEN_TTL_SECS;
use crate::sts::mcp_profile::{canonical_https_url, is_scope_token};

/// Claims a workload issuer cannot require: the grant's registered claims, and
/// `nickname`, which never decides access.
const UNREQUIRABLE_CLAIMS: [&str; 9] = ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "nickname"];

const MAX_NAME_LEN: usize = 200;
const MAX_CLAIM_NAME_LEN: usize = 128;
const MAX_CLAIM_VALUE_LEN: usize = 256;
const MAX_RESOURCES: usize = 64;
const MAX_SCOPES: usize = 128;

/// A claim every grant of a shared issuer must carry with this value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredClaim {
    pub name: String,
    pub value: String,
}

/// A registered agent platform.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadIssuer {
    /// Internal UUID (storage key / filename), minted into every token issued
    /// for one of its grants.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub name: String,
    /// The `iss` of its grants, compared exactly.
    pub issuer: String,
    /// The keys its grants are signed with. A grant is verified only against
    /// these, never against a key or key location the grant names.
    pub jwks_source: JwksSource,
    /// For an issuer others share: the claim that picks out this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_claim: Option<RequiredClaim>,
    /// Accept a grant whose JOSE header has no `typ`, or `typ: JWT`, from this
    /// issuer, for a platform that does not type its grants.
    #[serde(default)]
    pub accept_untyped_grants: bool,
    /// The MCP resources its agents may get a token for.
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    /// The scopes its agents may get.
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    /// Caps an issued token's lifetime, further capped by the STS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl WorkloadIssuer {
    /// Why this workload issuer cannot be saved, if it cannot.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.len() > MAX_NAME_LEN {
            return Err(format!("name is required and at most {MAX_NAME_LEN} characters"));
        }
        canonical_https_url(&self.issuer)
            .map_err(|_| "issuer must be a canonical https URL without credentials, query or fragment".to_string())?;
        match &self.jwks_source {
            JwksSource::Remote { jwks_uri } => {
                let uri = url::Url::parse(jwks_uri).map_err(|_| "jwks_uri must be an https URL".to_string())?;
                if uri.scheme() != "https"
                    || uri.host().is_none()
                    || !uri.username().is_empty()
                    || uri.password().is_some()
                {
                    return Err("jwks_uri must be an https URL without a user name or password".into());
                }
            }
            JwksSource::Static { jwks } if jwks.is_empty() => {
                return Err("jwks must hold at least one key".into());
            }
            JwksSource::Static { .. } => {}
        }
        if let Some(required) = &self.required_claim {
            if required.name.is_empty()
                || required.name.len() > MAX_CLAIM_NAME_LEN
                || UNREQUIRABLE_CLAIMS.contains(&required.name.as_str())
            {
                return Err(format!(
                    "required_claim.name must be a claim of at most {MAX_CLAIM_NAME_LEN} characters other than {}",
                    UNREQUIRABLE_CLAIMS.join(", ")
                ));
            }
            if required.value.is_empty() || required.value.len() > MAX_CLAIM_VALUE_LEN {
                return Err(format!("required_claim.value is required and at most {MAX_CLAIM_VALUE_LEN} characters"));
            }
        }
        if self
            .allowed_resources
            .is_empty()
            || self.allowed_resources.len() > MAX_RESOURCES
        {
            return Err(format!("allowed_resources must list 1 to {MAX_RESOURCES} MCP resources"));
        }
        for (i, resource) in self
            .allowed_resources
            .iter()
            .enumerate()
        {
            if canonical_https_url(resource).is_err() {
                return Err(format!("allowed_resources[{i}] must be a canonical https URL"));
            }
            if self.allowed_resources[..i].contains(resource) {
                return Err(format!("allowed_resources[{i}] is listed twice"));
            }
        }
        if self.allowed_scopes.len() > MAX_SCOPES {
            return Err(format!("allowed_scopes lists at most {MAX_SCOPES} scopes"));
        }
        for (i, scope) in self
            .allowed_scopes
            .iter()
            .enumerate()
        {
            if !is_scope_token(scope) {
                return Err(format!("allowed_scopes[{i}] is not a scope"));
            }
            if self.allowed_scopes[..i].contains(scope) {
                return Err(format!("allowed_scopes[{i}] is listed twice"));
            }
        }
        if self
            .max_ttl_secs
            .is_some_and(|ttl| ttl == 0 || ttl > MAX_ACCESS_TOKEN_TTL_SECS)
        {
            return Err(format!("max_ttl_secs must be between 1 and {MAX_ACCESS_TOKEN_TTL_SECS}"));
        }
        Ok(())
    }

    /// Whether one token request could belong to both this issuer and `other`:
    /// they name the same issuer, list a resource in common, and no claim tells
    /// their grants apart, which only one claim of the same name with different
    /// values does.
    pub fn overlaps(
        &self,
        other: &Self,
    ) -> bool {
        self.issuer == other.issuer
            && self
                .allowed_resources
                .iter()
                .any(|resource| {
                    other
                        .allowed_resources
                        .contains(resource)
                })
            && !matches!(
                (&self.required_claim, &other.required_claim),
                (Some(mine), Some(theirs)) if mine.name == theirs.name && mine.value != theirs.value
            )
    }

    /// Whether a grant with these claims, asking for `resource`, belongs to this
    /// issuer.
    pub fn serves(
        &self,
        claims: &Value,
        resource: &str,
    ) -> bool {
        self.matches(claims)
            && self
                .allowed_resources
                .iter()
                .any(|allowed| allowed == resource)
    }

    /// Whether this issuer may still get tokens for `resource`: a tenant's
    /// cannot once another tenant serves it.
    pub async fn reaches(
        &self,
        owners: &dyn crate::sts::resource_owners::StsResourceOwners,
        resource: &str,
    ) -> Result<bool, StsError> {
        match crate::sts::resource_owners::ensure_client_may_target(owners, self.tenant_id.as_deref(), resource).await {
            Ok(()) => Ok(true),
            Err(StsError::InvalidTarget(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Whether a grant with these claims belongs to this issuer: its `iss` is
    /// this issuer's, compared exactly, and it carries the required claim as a
    /// string equal to the required value.
    pub fn matches(
        &self,
        claims: &Value,
    ) -> bool {
        claims
            .get("iss")
            .and_then(Value::as_str)
            == Some(self.issuer.as_str())
            && self
                .required_claim
                .as_ref()
                .is_none_or(|required| {
                    claims
                        .get(&required.name)
                        .and_then(Value::as_str)
                        == Some(required.value.as_str())
                })
    }
}

impl StorableEntity for WorkloadIssuer {
    fn id(&self) -> &str {
        &self.id
    }
}

/// Storage backend for workload issuers.
#[async_trait]
pub trait WorkloadIssuerStorage: Send + Sync {
    async fn create(
        &self,
        issuer: WorkloadIssuer,
    ) -> Result<WorkloadIssuer>;
    async fn get(
        &self,
        id: &str,
    ) -> Result<Option<WorkloadIssuer>>;
    async fn list(&self) -> Result<Vec<WorkloadIssuer>>;
    async fn update(
        &self,
        issuer: WorkloadIssuer,
    ) -> Result<WorkloadIssuer>;
    async fn delete(
        &self,
        id: &str,
    ) -> Result<()>;
}

/// Filesystem-backed workload issuer store (`{storage_dir}/{id}.json`), with the
/// generic storage backend's encryption at rest and atomic writes.
pub struct FileSystemWorkloadIssuerStore {
    storage: Box<dyn StorageBackend<WorkloadIssuer>>,
}

impl FileSystemWorkloadIssuerStore {
    pub async fn new(storage_dir: PathBuf) -> Result<Self> {
        let storage = cached_storage(storage_dir, "sts_workload_issuer")
            .await
            .context("Failed to open workload issuer storage")?;
        Ok(Self { storage })
    }
}

#[async_trait]
impl WorkloadIssuerStorage for FileSystemWorkloadIssuerStore {
    async fn create(
        &self,
        mut issuer: WorkloadIssuer,
    ) -> Result<WorkloadIssuer> {
        if issuer.id.is_empty() {
            issuer.id = Uuid::new_v4().to_string();
        } else if self
            .storage
            .get(&issuer.id)
            .await?
            .is_some()
        {
            anyhow::bail!("workload issuer {} already exists", issuer.id);
        }
        let now = Utc::now();
        issuer.created_at = now;
        issuer.updated_at = now;
        self.storage
            .save(&issuer)
            .await?;
        info!("Created workload issuer {} ({})", issuer.name, issuer.id);
        Ok(issuer)
    }

    async fn get(
        &self,
        id: &str,
    ) -> Result<Option<WorkloadIssuer>> {
        self.storage.get(id).await
    }

    async fn list(&self) -> Result<Vec<WorkloadIssuer>> {
        self.storage.list_all().await
    }

    async fn update(
        &self,
        mut issuer: WorkloadIssuer,
    ) -> Result<WorkloadIssuer> {
        let existing = self
            .storage
            .get(&issuer.id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("workload issuer {} not found", issuer.id))?;
        issuer.created_at = existing.created_at;
        issuer.updated_at = Utc::now();
        self.storage
            .save(&issuer)
            .await?;
        info!("Updated workload issuer {} ({})", issuer.name, issuer.id);
        Ok(issuer)
    }

    async fn delete(
        &self,
        id: &str,
    ) -> Result<()> {
        self.storage.delete(id).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn workload_issuer() -> WorkloadIssuer {
        WorkloadIssuer {
            id: "wi-1".into(),
            tenant_id: None,
            name: "Claude Managed Agents".into(),
            issuer: "https://identity.anthropic.com/issuers/iss_abc".into(),
            jwks_source: JwksSource::Remote {
                jwks_uri: "https://identity.anthropic.com/issuers/iss_abc/jwks.json".into(),
            },
            required_claim: None,
            accept_untyped_grants: false,
            allowed_resources: vec!["https://gateway.example/mcp/alpha".into()],
            allowed_scopes: vec!["tools:read".into()],
            max_ttl_secs: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn requiring(
        name: &str,
        value: &str,
    ) -> WorkloadIssuer {
        WorkloadIssuer {
            required_claim: Some(RequiredClaim {
                name: name.into(),
                value: value.into(),
            }),
            ..workload_issuer()
        }
    }

    fn refusal(issuer: WorkloadIssuer) -> String {
        issuer
            .validate()
            .expect_err("the workload issuer must be refused")
    }

    #[test]
    fn a_complete_workload_issuer_is_valid() {
        assert_eq!(workload_issuer().validate(), Ok(()));
        assert_eq!(requiring("tenant", "org_1").validate(), Ok(()));
        let with_static_keys = WorkloadIssuer {
            jwks_source: JwksSource::Static {
                jwks: vec![serde_json::from_value(json!({"kty": "EC", "crv": "P-256", "x": "x", "y": "y"})).unwrap()],
            },
            max_ttl_secs: Some(300),
            ..workload_issuer()
        };
        assert_eq!(with_static_keys.validate(), Ok(()));
    }

    #[test]
    fn the_issuer_must_be_a_canonical_https_url() {
        for issuer in [
            "http://identity.anthropic.com/issuers/iss_abc",
            "https://identity.anthropic.com/issuers/iss_abc?x=1",
            "https://identity.anthropic.com/issuers/iss_abc#frag",
            "identity.anthropic.com",
            "",
        ] {
            let message = refusal(WorkloadIssuer {
                issuer: issuer.into(),
                ..workload_issuer()
            });
            assert!(message.contains("issuer"), "{issuer}: {message}");
        }
    }

    #[test]
    fn the_keys_must_be_fetched_over_https_or_given() {
        let remote = |uri: &str| WorkloadIssuer {
            jwks_source: JwksSource::Remote { jwks_uri: uri.into() },
            ..workload_issuer()
        };
        assert!(refusal(remote("http://identity.anthropic.com/jwks.json")).contains("jwks_uri"));
        assert!(refusal(remote("https://user:pw@identity.anthropic.com/jwks.json")).contains("jwks_uri"));
        assert!(
            refusal(WorkloadIssuer {
                jwks_source: JwksSource::Static { jwks: vec![] },
                ..workload_issuer()
            })
            .contains("jwks")
        );
    }

    #[test]
    fn a_required_claim_names_a_claim_that_can_pick_out_an_issuer() {
        for name in ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "nickname", ""] {
            assert!(refusal(requiring(name, "org_1")).contains("required_claim"), "{name}");
        }
        assert!(refusal(requiring(&"c".repeat(129), "org_1")).contains("required_claim"));
        assert!(refusal(requiring("tenant", "")).contains("required_claim"));
        assert!(refusal(requiring("tenant", &"v".repeat(257))).contains("required_claim"));
    }

    #[test]
    fn it_must_name_the_resources_its_agents_may_reach() {
        let with = |resources: &[&str]| WorkloadIssuer {
            allowed_resources: resources
                .iter()
                .map(|r| r.to_string())
                .collect(),
            ..workload_issuer()
        };
        assert!(refusal(with(&[])).contains("allowed_resources"));
        assert!(refusal(with(&["http://gateway.example/mcp/alpha"])).contains("allowed_resources"));
        assert!(
            refusal(with(&["https://gateway.example/mcp/alpha", "https://gateway.example/mcp/alpha"]))
                .contains("allowed_resources")
        );
        assert_eq!(with(&["https://gateway.example/mcp/alpha", "https://gateway.example"]).validate(), Ok(()));
    }

    #[test]
    fn scopes_are_scope_tokens_listed_once() {
        let with = |scopes: &[&str]| WorkloadIssuer {
            allowed_scopes: scopes
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ..workload_issuer()
        };
        assert_eq!(with(&[]).validate(), Ok(()));
        assert!(refusal(with(&["two words"])).contains("allowed_scopes"));
        assert!(refusal(with(&["read", "read"])).contains("allowed_scopes"));
        assert!(refusal(with(&["quote\""])).contains("allowed_scopes"));
    }

    #[test]
    fn a_token_lifetime_cap_is_within_the_sts_cap() {
        for ttl in [0, MAX_ACCESS_TOKEN_TTL_SECS + 1] {
            assert!(
                refusal(WorkloadIssuer {
                    max_ttl_secs: Some(ttl),
                    ..workload_issuer()
                })
                .contains("max_ttl_secs")
            );
        }
    }

    #[test]
    fn a_name_is_required() {
        assert!(
            refusal(WorkloadIssuer {
                name: " ".into(),
                ..workload_issuer()
            })
            .contains("name")
        );
    }

    #[test]
    fn a_grant_belongs_to_the_issuer_it_names_and_its_required_claim() {
        let grant = |iss: &str, tenant: Value| json!({ "iss": iss, "sub": "agent", "tenant": tenant });
        let open = workload_issuer();
        assert!(open.matches(&grant("https://identity.anthropic.com/issuers/iss_abc", json!(null))));
        assert!(!open.matches(&grant("https://identity.anthropic.com/issuers/iss_ab", json!(null))));
        assert!(!open.matches(&grant("https://IDENTITY.anthropic.com/issuers/iss_abc", json!(null))));
        assert!(!open.matches(&json!({ "sub": "agent" })));

        let shared = WorkloadIssuer {
            issuer: "https://identity.anthropic.com/agents".into(),
            ..requiring("tenant", "org_1")
        };
        assert!(shared.matches(&grant("https://identity.anthropic.com/agents", json!("org_1"))));
        assert!(!shared.matches(&grant("https://identity.anthropic.com/agents", json!("org_2"))));
        assert!(!shared.matches(&grant("https://identity.anthropic.com/agents", json!(null))));
        assert!(!shared.matches(&grant("https://identity.anthropic.com/agents", json!(["org_1"]))));
    }

    #[test]
    fn two_issuers_overlap_unless_one_claim_tells_their_grants_apart() {
        let open = workload_issuer();
        assert!(open.overlaps(&workload_issuer()));
        assert!(open.overlaps(&requiring("tenant", "org_1")));
        assert!(requiring("tenant", "org_1").overlaps(&requiring("tenant", "org_1")));
        assert!(requiring("tenant", "org_1").overlaps(&requiring("workspace", "w_1")));
        assert!(!requiring("tenant", "org_1").overlaps(&requiring("tenant", "org_2")));
        let elsewhere = WorkloadIssuer {
            issuer: "https://identity.anthropic.com/issuers/iss_other".into(),
            ..workload_issuer()
        };
        assert!(!open.overlaps(&elsewhere));
    }

    #[test]
    fn issuers_with_no_resource_in_common_do_not_overlap() {
        let elsewhere = WorkloadIssuer {
            allowed_resources: vec!["https://elsewhere.example/mcp".into()],
            ..workload_issuer()
        };
        assert!(!workload_issuer().overlaps(&elsewhere));
    }

    #[tokio::test]
    async fn the_store_keeps_its_issuers() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSystemWorkloadIssuerStore::new(dir.path().join("wi"))
            .await
            .unwrap();
        let created = store
            .create(WorkloadIssuer {
                id: String::new(),
                ..workload_issuer()
            })
            .await
            .unwrap();
        assert!(!created.id.is_empty());
        let mut changed = created.clone();
        changed.name = "Renamed".into();
        let updated = store
            .update(changed)
            .await
            .unwrap();
        assert_eq!(updated.created_at, created.created_at);
        assert_eq!(
            store
                .get(&created.id)
                .await
                .unwrap()
                .map(|i| i.name),
            Some("Renamed".to_string())
        );
        assert_eq!(
            store
                .list()
                .await
                .unwrap()
                .len(),
            1
        );
        store
            .delete(&created.id)
            .await
            .unwrap();
        assert!(
            store
                .get(&created.id)
                .await
                .unwrap()
                .is_none()
        );
    }
}
