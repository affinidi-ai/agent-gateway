#![cfg(test)]

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::RwLock;

use super::filesystem::{AgentIdentityRecord, IdentityOrigin, ManagedIdentitySource};
use super::store::IdentityStore;
use super::vc_issuer::VCIssuer;

pub fn test_signing_key() -> ssi::jwk::JWK {
    ssi::jwk::JWK::generate_ed25519().expect("generate Ed25519 test key")
}

/// A verifier for a site that must refuse a presentation before verifying it: it panics if asked
/// to verify one.
pub struct NeverVerifies;

#[async_trait::async_trait]
impl crate::identity::ssi::verifier::Verifier for NeverVerifies {
    async fn verify_vp(
        &self,
        _presentation: &serde_json::Value,
    ) -> anyhow::Result<crate::identity::ssi::verifier::VpVerificationResult> {
        panic!("the presentation was verified before its receiver was checked")
    }
}

/// Creates a ready-to-use `VCIssuer` backed by in-memory mock stores.
///
/// Handles `init_shared_resolver()` automatically (idempotent).
/// Uses a `tempfile::tempdir()` for filesystem state — caller must hold
/// the returned `TempDir` to keep the directory alive.
pub async fn test_vc_issuer() -> (VCIssuer, tempfile::TempDir) {
    test_vc_issuer_with(Arc::new(MockIdentityStore::new())).await
}

/// A `VCIssuer` for a gateway whose DID document lists only `#key-1` under `assertionMethod`,
/// as gateways wrote it before the signing Multikey was listed. The issuer files are written
/// for a `did:web` gateway, so `VCIssuer::new` publishes the `did:webvh` log from that document
/// the way an upgraded gateway does.
#[cfg(feature = "didwebvh")]
pub async fn test_vc_issuer_without_assertion_multikey() -> (VCIssuer, tempfile::TempDir) {
    crate::gateways::did_cache::init_shared_resolver()
        .await
        .expect("init_shared_resolver failed");
    let temp_dir = tempfile::tempdir().unwrap();
    let dir = temp_dir.path();
    seed_did_web_gateway_without_assertion_multikey(dir).await;

    let issuer = VCIssuer::new(dir, "example.com", Arc::new(MockIdentityStore::new()), None, None)
        .await
        .expect("VCIssuer::new failed");
    (issuer, temp_dir)
}

/// Writes into `dir` the issuer files of a `did:web` gateway for `example.com` whose DID
/// document lists only `#key-1` under `assertionMethod` and `authentication`, and returns its
/// signing key.
#[cfg(feature = "didwebvh")]
pub async fn seed_did_web_gateway_without_assertion_multikey(dir: &std::path::Path) -> ssi::jwk::JWK {
    seed_did_web_gateway(dir, |document, did| {
        document["assertionMethod"] = serde_json::json!([format!("{did}#key-1")]);
        document["authentication"] = serde_json::json!([format!("{did}#key-1")]);
    })
    .await
}

/// Writes into `dir` the issuer files of a `did:web` gateway for `example.com`, its DID
/// document as `edit` leaves it, and returns its signing key.
#[cfg(feature = "didwebvh")]
pub async fn seed_did_web_gateway(
    dir: &std::path::Path,
    edit: impl FnOnce(&mut serde_json::Value, &str),
) -> ssi::jwk::JWK {
    use crate::encryption::secret_file::write_secret_file;
    use crate::identity::vc_issuer::{gateway_did_document, public_key_agreement_jwk};
    use affinidi_tdk_common::secrets_resolver::secrets::Secret;

    let did = "did:web:example.com";
    let signing_key = test_signing_key();
    let x25519 = Secret::generate_x25519(Some(&format!("{did}#key-x25519-1")), None).unwrap();
    let p256 = Secret::generate_p256(Some(&format!("{did}#key-p256-1")), None).unwrap();

    let config = serde_json::json!({"proxy_did": did, "signing_key": signing_key});
    write_secret_file(&dir.join("issuer_config.json"), &config.to_string())
        .await
        .unwrap();
    write_secret_file(&dir.join("x25519_key.json"), &serde_json::to_string(&x25519).unwrap())
        .await
        .unwrap();
    write_secret_file(&dir.join("p256_key.json"), &serde_json::to_string(&p256).unwrap())
        .await
        .unwrap();
    let mut document = gateway_did_document(
        did,
        &signing_key,
        &x25519.id,
        public_key_agreement_jwk(&x25519, "X25519").unwrap(),
        &p256.id,
        public_key_agreement_jwk(&p256, "P-256").unwrap(),
    )
    .unwrap();
    edit(&mut document, did);
    crate::storage::did_artifacts::write_did_document(dir, &document.to_string())
        .await
        .unwrap();
    signing_key
}

/// [`test_vc_issuer`] over `identity_store`.
pub async fn test_vc_issuer_with(identity_store: Arc<dyn IdentityStore>) -> (VCIssuer, tempfile::TempDir) {
    crate::gateways::did_cache::init_shared_resolver()
        .await
        .expect("init_shared_resolver failed");
    let temp_dir = tempfile::tempdir().unwrap();
    let issuer = VCIssuer::new(temp_dir.path(), "example.com", identity_store, None, None)
        .await
        .expect("VCIssuer::new failed");
    (issuer, temp_dir)
}

/// Compares `actual` with a backend response fixture in `www/default/src/__fixtures__/backend/`,
/// which the dashboard's tests render, so the two sides cannot drift apart silently. With
/// `UPDATE_WEB_FIXTURES=1` set, rewrites the fixture instead.
pub fn assert_web_fixture(
    name: &str,
    actual: &serde_json::Value,
) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("www/default/src/__fixtures__/backend")
        .join(name);
    if std::env::var_os("UPDATE_WEB_FIXTURES").is_some() {
        std::fs::write(&path, format!("{}\n", serde_json::to_string_pretty(actual).unwrap())).unwrap();
        return;
    }
    let expected: serde_json::Value = std::fs::read_to_string(&path)
        .map_err(anyhow::Error::from)
        .and_then(|content| serde_json::from_str(&content).map_err(Into::into))
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    assert_eq!(
        actual,
        &expected,
        "{} no longer matches the backend; rerun with UPDATE_WEB_FIXTURES=1 and commit the fixture",
        path.display()
    );
}

pub fn test_surface_identity_record(
    did: &str,
    surface_id: &str,
) -> AgentIdentityRecord {
    let now = chrono::Utc::now();
    AgentIdentityRecord {
        did: did.to_string(),
        identity_hash: did.to_string(),
        created_at: now,
        identity_fields: HashMap::new(),
        usage_count: 1,
        last_used_at: Some(now),
        channel_usage: vec![test_channel_usage(surface_id, Some(IdentityOrigin::Managed))],
        private_key: None,
        vta_context_id: None,
        vta_connection_id: None,
        channel_config_id: Some(surface_id.to_string()),
        is_local: true,
        verified: true,
        origin: None,
        slot: None,
        credential_updated_at: None,
        rotations: Vec::new(),
        rotation_count: 0,
        tenant_id: None,
    }
}

/// One use of an identity on `surface_id` in `role`.
pub fn test_channel_usage(
    surface_id: &str,
    role: Option<IdentityOrigin>,
) -> super::filesystem::ChannelUsage {
    super::filesystem::ChannelUsage {
        channel_config_id: surface_id.to_string(),
        usage_count: 1,
        last_used_at: chrono::Utc::now(),
        role,
    }
}

/// A surface named `name` that issues a managed agent identity, so a managed DID used on it
/// counts as its managed agent.
pub fn test_surface_with_managed_identity(
    surface_id: &str,
    name: &str,
) -> crate::config::agent_surface::AgentSurface {
    let mut surface = crate::config::agent_surface::AgentSurface {
        surface_id: surface_id.to_string(),
        name: name.to_string(),
        ..Default::default()
    };
    surface
        .target
        .identity_injection
        .identity_type = Some("from_jwt_claim".to_string());
    surface
}

pub struct MockIdentityStore {
    records: Arc<RwLock<HashMap<String, AgentIdentityRecord>>>,
}

impl MockIdentityStore {
    pub fn new() -> Self {
        Self {
            records: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

#[async_trait]
impl IdentityStore for MockIdentityStore {
    async fn create(
        &self,
        record: AgentIdentityRecord,
    ) -> Result<()> {
        let mut records = self.records.write().await;
        records.insert(record.identity_hash.clone(), record);
        Ok(())
    }

    async fn find_by_hash(
        &self,
        identity_hash: &str,
    ) -> Result<Option<AgentIdentityRecord>> {
        let records = self.records.read().await;
        Ok(records
            .get(identity_hash)
            .cloned())
    }

    async fn find_by_did(
        &self,
        did: &str,
    ) -> Result<Option<AgentIdentityRecord>> {
        let records = self.records.read().await;
        Ok(records
            .values()
            .find(|r| r.did == did)
            .cloned())
    }

    async fn list_all(&self) -> Result<Vec<AgentIdentityRecord>> {
        let records = self.records.read().await;
        Ok(records
            .values()
            .cloned()
            .collect())
    }

    async fn update_usage(
        &self,
        identity_hash: &str,
        channel_config_id: Option<String>,
        role: Option<IdentityOrigin>,
    ) -> Result<()> {
        let mut records = self.records.write().await;
        if let Some(record) = records.get_mut(identity_hash) {
            let now = chrono::Utc::now();
            record.usage_count += 1;
            record.last_used_at = Some(now);
            if let Some(cid) = channel_config_id {
                record.record_channel_use(&cid, role, now);
            }
        }
        Ok(())
    }

    async fn store_external_did(
        &self,
        did: &str,
        identity_fields: HashMap<String, serde_json::Value>,
        channel_config_id: Option<String>,
        verified: bool,
    ) -> Result<()> {
        let identity_hash = crate::identity::filesystem::calculate_identity_hash(
            &serde_json::to_value(&identity_fields).unwrap_or_default(),
        );

        let record = AgentIdentityRecord {
            did: did.to_string(),
            identity_hash: identity_hash.clone(),
            created_at: chrono::Utc::now(),
            identity_fields,
            usage_count: 0,
            last_used_at: None,
            channel_usage: vec![],
            private_key: None,
            vta_context_id: None,
            vta_connection_id: None,
            channel_config_id,
            is_local: false,
            verified,
            origin: Some(IdentityOrigin::ExternalCaller),
            slot: None,
            credential_updated_at: None,
            rotations: Vec::new(),
            rotation_count: 0,
            tenant_id: None,
        };

        let mut records = self.records.write().await;
        records.insert(identity_hash, record);
        Ok(())
    }

    async fn set_origin(
        &self,
        identity_hash: &str,
        origin: IdentityOrigin,
    ) -> Result<Option<IdentityOrigin>> {
        let mut records = self.records.write().await;
        let record = records
            .get_mut(identity_hash)
            .ok_or_else(|| anyhow::anyhow!("identity record not found: {identity_hash}"))?;
        Ok(Some(
            *record
                .origin
                .get_or_insert(origin),
        ))
    }

    async fn set_tenant_owner(
        &self,
        identity_hash: &str,
        tenant_id: &str,
    ) -> Result<Option<String>> {
        let mut records = self.records.write().await;
        let record = records
            .get_mut(identity_hash)
            .ok_or_else(|| anyhow::anyhow!("identity record not found: {identity_hash}"))?;
        Ok(Some(
            record
                .tenant_id
                .get_or_insert_with(|| tenant_id.to_string())
                .clone(),
        ))
    }

    async fn apply_managed_source(
        &self,
        identity_hash: &str,
        source: &ManagedIdentitySource,
        identity_fields: &HashMap<String, serde_json::Value>,
    ) -> Result<()> {
        let mut records = self.records.write().await;
        let record = records
            .get_mut(identity_hash)
            .ok_or_else(|| anyhow::anyhow!("identity record not found: {identity_hash}"))?;
        record.apply_managed_source(source, identity_fields);
        Ok(())
    }
}

/// A [`MockIdentityStore`] that cannot record an identity origin.
pub struct OriginFailingIdentityStore(pub MockIdentityStore);

#[async_trait]
impl IdentityStore for OriginFailingIdentityStore {
    async fn create(
        &self,
        record: AgentIdentityRecord,
    ) -> Result<()> {
        self.0.create(record).await
    }

    async fn find_by_hash(
        &self,
        identity_hash: &str,
    ) -> Result<Option<AgentIdentityRecord>> {
        self.0
            .find_by_hash(identity_hash)
            .await
    }

    async fn find_by_did(
        &self,
        did: &str,
    ) -> Result<Option<AgentIdentityRecord>> {
        self.0.find_by_did(did).await
    }

    async fn list_all(&self) -> Result<Vec<AgentIdentityRecord>> {
        self.0.list_all().await
    }

    async fn update_usage(
        &self,
        identity_hash: &str,
        channel_config_id: Option<String>,
        role: Option<IdentityOrigin>,
    ) -> Result<()> {
        self.0
            .update_usage(identity_hash, channel_config_id, role)
            .await
    }

    async fn store_external_did(
        &self,
        did: &str,
        identity_fields: HashMap<String, serde_json::Value>,
        channel_config_id: Option<String>,
        verified: bool,
    ) -> Result<()> {
        self.0
            .store_external_did(did, identity_fields, channel_config_id, verified)
            .await
    }

    async fn set_origin(
        &self,
        _identity_hash: &str,
        _origin: IdentityOrigin,
    ) -> Result<Option<IdentityOrigin>> {
        Err(anyhow::anyhow!("origin store unavailable"))
    }
}

/// An identity store whose every lookup and write fails with
/// [`FailingIdentityStore::DETAIL`].
pub struct FailingIdentityStore;

impl FailingIdentityStore {
    pub const DETAIL: &'static str = "identity store offline at shard-7";
}

#[async_trait]
impl IdentityStore for FailingIdentityStore {
    async fn create(
        &self,
        _record: AgentIdentityRecord,
    ) -> Result<()> {
        Err(anyhow::anyhow!(Self::DETAIL))
    }

    async fn find_by_hash(
        &self,
        _identity_hash: &str,
    ) -> Result<Option<AgentIdentityRecord>> {
        Err(anyhow::anyhow!(Self::DETAIL))
    }

    async fn find_by_did(
        &self,
        _did: &str,
    ) -> Result<Option<AgentIdentityRecord>> {
        Err(anyhow::anyhow!(Self::DETAIL))
    }

    async fn list_all(&self) -> Result<Vec<AgentIdentityRecord>> {
        Err(anyhow::anyhow!(Self::DETAIL))
    }

    async fn update_usage(
        &self,
        _identity_hash: &str,
        _channel_config_id: Option<String>,
        _role: Option<IdentityOrigin>,
    ) -> Result<()> {
        Err(anyhow::anyhow!(Self::DETAIL))
    }

    async fn store_external_did(
        &self,
        _did: &str,
        _identity_fields: HashMap<String, serde_json::Value>,
        _channel_config_id: Option<String>,
        _verified: bool,
    ) -> Result<()> {
        Err(anyhow::anyhow!(Self::DETAIL))
    }

    async fn set_origin(
        &self,
        _identity_hash: &str,
        _origin: IdentityOrigin,
    ) -> Result<Option<IdentityOrigin>> {
        Err(anyhow::anyhow!(Self::DETAIL))
    }
}

/// An agent identity presentation signed offline with did:peer keys: one key
/// issues the identity VC as `issuer_did`, another signs the VP as
/// `holder_did`. `issuer` is a `VCIssuer` that verifies it without network
/// resolution; hold `_temporary` for as long as `issuer` is used.
pub struct SignedAgentPresentation {
    pub issuer_did: String,
    pub holder_did: String,
    pub presentation: serde_json::Value,
    pub issuer: Arc<VCIssuer>,
    pub _temporary: tempfile::TempDir,
}

pub async fn signed_agent_presentation() -> SignedAgentPresentation {
    signed_agent_presentation_about(None, PresentationDomain::None, None, 1).await
}

/// A [`signed_agent_presentation`] whose credential names `subject_did`
/// instead of the presentation's holder.
pub async fn signed_agent_presentation_for_another_subject(subject_did: &str) -> SignedAgentPresentation {
    signed_agent_presentation_about(Some(subject_did), PresentationDomain::None, None, 1).await
}

/// A [`signed_agent_presentation`] whose proof names `domain` as its audience.
pub async fn signed_agent_presentation_bound_to(domain: &str) -> SignedAgentPresentation {
    signed_agent_presentation_about(None, PresentationDomain::Named(domain), None, 1).await
}

/// A [`signed_agent_presentation_bound_to`] of `count` credentials.
pub async fn signed_agent_presentation_of_credentials_bound_to(
    count: usize,
    domain: &str,
) -> SignedAgentPresentation {
    signed_agent_presentation_about(None, PresentationDomain::Named(domain), None, count).await
}

/// A [`signed_agent_presentation`] whose proof names the DID of the gateway
/// `issuer` that verifies it.
pub async fn signed_agent_presentation_bound_to_its_gateway() -> SignedAgentPresentation {
    signed_agent_presentation_about(None, PresentationDomain::Gateway, None, 1).await
}

/// A [`signed_agent_presentation`] whose proof carries `challenge`.
pub async fn signed_agent_presentation_with_challenge(challenge: &str) -> SignedAgentPresentation {
    signed_agent_presentation_about(None, PresentationDomain::None, Some(challenge), 1).await
}

enum PresentationDomain<'a> {
    None,
    Named(&'a str),
    Gateway,
}

async fn signed_agent_presentation_about(
    subject_did: Option<&str>,
    domain: PresentationDomain<'_>,
    challenge: Option<&str>,
    credentials: usize,
) -> SignedAgentPresentation {
    use crate::identity::ssi::vc_issuer::{AgentIdentity, IssueVcPayload, LocalVcIssuer, LocalVcSigner, VcIssuer};
    use crate::identity::ssi::vp_issuer::{Credentials, LocalVpIssuer, LocalVpSigner, VpIssuer, VpIssuerPayload};
    use std::borrow::Cow;

    fn peer(key: &ssi::jwk::JWK) -> String {
        crate::identity::ssi::did_utils::create_signing_did_peer(key).unwrap()
    }

    let signing_key = ssi::jwk::JWK::generate_ed25519().unwrap();
    let issuer_did = peer(&signing_key);
    let holder_key = ssi::jwk::JWK::generate_ed25519().unwrap();
    let holder_did = peer(&holder_key);
    let (issuer, _temporary) = test_vc_issuer().await;
    let gateway_did = issuer
        .get_issuer_did()
        .await
        .unwrap();
    let domain = match domain {
        PresentationDomain::None => None,
        PresentationDomain::Named(domain) => Some(domain),
        PresentationDomain::Gateway => Some(gateway_did.as_str()),
    };
    let config = Arc::new(RwLock::new(crate::identity::VCIssuerConfig {
        ml_dsa_87_key: None,
        storage_path: Default::default(),
        proxy_did: issuer_did.clone(),
        signing_key,
    }));
    let signer = Arc::new(LocalVcSigner::new(config.clone()));
    let issuer_of_credentials = LocalVcIssuer::new(config, signer);
    let mut issued = Vec::with_capacity(credentials);
    for _ in 0..credentials {
        let credential = issuer_of_credentials
            .issue(IssueVcPayload::AgentIdentity(AgentIdentity {
                did: Cow::Borrowed(subject_did.unwrap_or(&holder_did)),
                identity_fields: Cow::Owned(HashMap::new()),
                workload_binding: None,
                display_name: None,
            }))
            .await
            .unwrap();
        issued.push(credential);
    }
    let presentation = LocalVpIssuer::new(Arc::new(LocalVpSigner::new()))
        .issue(VpIssuerPayload::Credentials(Credentials {
            holder_key: Some(Cow::Owned(holder_key)),
            holder_did: Cow::Borrowed(&holder_did),
            verifiable_credentials: Cow::Owned(issued),
            challenge: challenge.map(Cow::Borrowed),
            domain: domain.map(Cow::Borrowed),
            proof_purpose: ssi::verification_methods::ProofPurpose::Assertion,
        }))
        .await
        .unwrap();
    SignedAgentPresentation {
        issuer_did,
        holder_did,
        presentation,
        issuer: Arc::new(issuer),
        _temporary,
    }
}

/// The proof `domain` of every presentation in `value`, read inside the JSON
/// text a `verifiablePresentation` carries; `None` for a proof without one.
pub fn presentation_domains(value: &serde_json::Value) -> Vec<Option<String>> {
    presentation_proof_fields(value, "domain")
}

/// The proof `proofValue` of every presentation in `value`, found as
/// [`presentation_domains`] finds the domains.
pub fn presentation_proof_values(value: &serde_json::Value) -> Vec<Option<String>> {
    presentation_proof_fields(value, "proofValue")
}

fn presentation_proof_fields(
    value: &serde_json::Value,
    field: &str,
) -> Vec<Option<String>> {
    let mut found = Vec::new();
    match value {
        serde_json::Value::String(text) => {
            if let Ok(decoded @ serde_json::Value::Object(_)) = serde_json::from_str::<serde_json::Value>(text) {
                found.extend(presentation_proof_fields(&decoded, field));
            }
        }
        serde_json::Value::Array(values) => values
            .iter()
            .for_each(|value| found.extend(presentation_proof_fields(value, field))),
        serde_json::Value::Object(map) => {
            if map.contains_key("verifiableCredential")
                && let Some(proof) = map.get("proof")
            {
                found.push(
                    proof
                        .get(field)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string),
                );
            }
            map.iter()
                .filter(|(key, _)| key.as_str() != "verifiableCredential")
                .for_each(|(_, value)| found.extend(presentation_proof_fields(value, field)));
        }
        _ => {}
    }
    found
}

/// Installs on `issuer` a key directory where the surface `surface_id` signs
/// through a trust agent connection that does not exist, so what that surface
/// issues fails while every other scope signs as before.
pub async fn map_surface_to_unusable_trust_agent(
    issuer: &Arc<VCIssuer>,
    dir: &std::path::Path,
    surface_id: &str,
) {
    let surfaces = Arc::new(
        crate::surfaces::FileSystemAgentSurfaceStore::new(dir.join("surfaces"))
            .await
            .expect("surface store"),
    ) as Arc<dyn crate::surfaces::AgentSurfaceStore>;
    crate::surfaces::AgentSurfaceStore::save(
        surfaces.as_ref(),
        &crate::config::agent_surface::AgentSurface {
            surface_id: surface_id.to_string(),
            signing: Some(crate::config::agent_surface::SurfaceSigningConfig {
                backend: Some(crate::config::agent_surface::SigningBackendKind::Vta),
                connection_id: Some("vta-gone".to_string()),
                context_id: Some("ctx".to_string()),
                key_id: Some("key-1".to_string()),
            }),
            ..Default::default()
        },
    )
    .await
    .expect("save the surface");
    let connections = Arc::new(
        crate::vta::connections::FileSystemVtaConnectionStore::new(dir.join("connections"))
            .await
            .expect("connection store"),
    );
    let registry = Arc::new(crate::vta::registry::VtaConnectionRegistry::new(
        connections,
        None,
        None,
        None,
        std::time::Duration::from_secs(5),
        4,
    ));
    let local: Arc<dyn crate::identity::authority::CredentialAuthority> =
        Arc::new(crate::identity::authority::LocalCredentialAuthority::new(Arc::clone(issuer)));
    let directory = crate::vta::key_directory::KeyDirectory::build(&crate::config::vta::VtaConfig::default(), local)
        .await
        .expect("a disabled [vta] block builds")
        .with_connections(registry)
        .with_surface_store(surfaces);
    issuer
        .set_key_directory(Arc::new(directory))
        .await;
}
