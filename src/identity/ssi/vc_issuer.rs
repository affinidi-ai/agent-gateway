use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Ok, Result};
use async_trait::async_trait;
use serde_json::{Value, json};

use ssi::claims::vc;
use ssi::crypto::ed25519::VerifyingKey;
use ssi::dids::DIDKey;
use ssi::prelude::{AnyMethod, AnySuite, CryptographicSuite, ProofOptions};
use ssi::verification_methods::LocalSigner as SsiLocalSigner;
use ssi::verification_methods::{Multikey, ReferenceOrOwned};
use ssi_json_ld::IriBuf;
use tokio::sync::RwLock;

use crate::identity::VCIssuerConfig;
use crate::identity::ssi::context::{
    CTX_AGENT_IDENTITY_URL, CTX_AGENT_IDENTITY_V1_URL, CTX_WORKLOAD_ATTESTATION_URL, create_signature_environment,
};

pub const VC_LIFETIME_DAYS: i64 = 365;
pub const AGENT_IDENTITY_CREDENTIAL_TYPE: &str = "AgentIdentityCredential";
pub const WORKLOAD_ATTESTATION_CREDENTIAL_TYPE: &str = "WorkloadAttestationCredential";
pub const DEFAULT_SIGNING_KEY_ID: &str = "key-2";

/// The system feature flag that issues agent identity credentials under the published contexts.
pub const FLAG_PUBLISHED_CREDENTIAL_CONTEXTS: &str = "published_credential_contexts";

/// The JSON-LD contexts an agent identity credential is issued under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialContexts {
    /// An `AgentIdentityCredential` under the earlier identity context, which signs a Workload
    /// Binding as one JSON literal. Gateways on every release verify it.
    Earlier,
    /// An `AgentIdentityCredential` under the published identity context, or a
    /// `WorkloadAttestationCredential` under its own published context when it carries a Workload
    /// Binding. Only gateways on this release or later verify it.
    Published,
}

impl CredentialContexts {
    /// `Published` while the `published_credential_contexts` feature flag is on, otherwise
    /// `Earlier`, also when the settings cannot be read.
    pub fn issued() -> Self {
        Self::from_flag(crate::storage::settings_store::system_flag_enabled(FLAG_PUBLISHED_CREDENTIAL_CONTEXTS))
    }

    fn from_flag(published: bool) -> Self {
        if published {
            Self::Published
        } else {
            Self::Earlier
        }
    }
}

pub struct AgentIdentity<'a> {
    pub identity_fields: Cow<'a, HashMap<String, serde_json::Value>>,
    pub did: Cow<'a, str>,
    /// Pre-built workload binding JSON for the credential subject.
    /// When present, replaces the flat `identityFields` with structured `workloadBinding`.
    pub workload_binding: Option<serde_json::Value>,
    /// Surface name of a managed agent, issued as `credentialSubject.name`.
    pub display_name: Option<Cow<'a, str>>,
}

pub enum IssueVcPayload<'a> {
    AgentIdentity(AgentIdentity<'a>),
}

#[async_trait]
pub trait VcSigner: Send + Sync {
    async fn sign(
        &self,
        payload: Value,
    ) -> Result<Value>;
}

#[async_trait]
pub trait VcIssuer: Send + Sync {
    async fn issue<'a>(
        &self,
        payload: IssueVcPayload<'a>,
    ) -> Result<Value>;
}

/// The unsigned agent-identity credential, as `issuer` would issue it.
///
/// Shared by every issuer so a credential signed by the gateway's own key and
/// one signed by a trust agent are the same document apart from the proof: a
/// verifier checking one must not be able to tell the other by shape.
pub fn build_agent_identity_credential(
    issuer_did: &str,
    agent: &AgentIdentity<'_>,
    contexts: CredentialContexts,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Value> {
    // Under the published contexts a workload binding is an attestation of one request, issued
    // under its own type and context; the flat identity fields describe the agent alone.
    let (mut credential_subject, credential_type, context_url) = match (&agent.workload_binding, contexts) {
        (Some(binding), CredentialContexts::Published) => (
            json!({ "id": agent.did.as_ref(), "workloadBinding": binding }),
            WORKLOAD_ATTESTATION_CREDENTIAL_TYPE,
            CTX_WORKLOAD_ATTESTATION_URL,
        ),
        (Some(binding), CredentialContexts::Earlier) => (
            json!({ "id": agent.did.as_ref(), "workloadBinding": binding }),
            AGENT_IDENTITY_CREDENTIAL_TYPE,
            CTX_AGENT_IDENTITY_V1_URL,
        ),
        (None, contexts) => {
            let identity_json =
                serde_json::to_value(&*agent.identity_fields).context("Failed to serialize identity fields")?;
            let context_url = match contexts {
                CredentialContexts::Published => CTX_AGENT_IDENTITY_URL,
                CredentialContexts::Earlier => CTX_AGENT_IDENTITY_V1_URL,
            };
            (
                json!({ "id": agent.did.as_ref(), "identityFields": identity_json }),
                AGENT_IDENTITY_CREDENTIAL_TYPE,
                context_url,
            )
        }
    };
    if let Some(name) = agent.display_name.as_deref() {
        credential_subject["name"] = json!(name);
    }

    Ok(json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            context_url
        ],
        "type": ["VerifiableCredential", credential_type],
        "issuer": issuer_did,
        "validFrom": now.to_rfc3339(),
        "validUntil": (now + chrono::Duration::days(VC_LIFETIME_DAYS)).to_rfc3339(),
        "credentialSubject": credential_subject,
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
    }))
}

pub struct LocalVcIssuer {
    config: Arc<RwLock<VCIssuerConfig>>,
    signer: Arc<dyn VcSigner>,
    /// The contexts to issue under; `None` reads [`CredentialContexts::issued`] per credential.
    contexts: Option<CredentialContexts>,
}

impl LocalVcIssuer {
    pub fn new(
        config: Arc<RwLock<VCIssuerConfig>>,
        signer: Arc<dyn VcSigner>,
    ) -> Self {
        Self { config, signer, contexts: None }
    }

    #[cfg(test)]
    pub(crate) fn with_contexts(
        mut self,
        contexts: CredentialContexts,
    ) -> Self {
        self.contexts = Some(contexts);
        self
    }
}

pub struct LocalVcSigner {
    config: Arc<RwLock<VCIssuerConfig>>,
}

impl LocalVcSigner {
    pub fn new(config: Arc<RwLock<VCIssuerConfig>>) -> Self {
        Self { config }
    }
}

#[async_trait]
impl VcSigner for LocalVcSigner {
    async fn sign(
        &self,
        payload: Value,
    ) -> Result<Value> {
        self.sign_w3c_ldv2(payload.clone())
            .await
    }
}

impl LocalVcSigner {
    async fn sign_w3c_ldv2(
        &self,
        credential: Value,
    ) -> Result<Value> {
        // Read config at signing time for current values
        let config = self
            .config
            .read()
            .await
            .clone();
        if let Some(ml_dsa_87) = &config.ml_dsa_87_key {
            let options = affinidi_data_integrity::SignOptions::new().with_proof_purpose("assertionMethod");
            return Ok(ml_dsa_87
                .sign_document(credential, &config.ml_dsa_87_method(), options)
                .await?);
        }
        let signing_key = config.signing_key;
        let issuer_did = config.proxy_did;

        // Parse as SSI v2 credential
        let vc: vc::v2::SpecializedJsonCredential =
            serde_json::from_value(credential).context("Failed to parse as v2 credential")?;

        // Generate DIDKey from the JWK
        let did_key = DIDKey::generate(&signing_key).context("Failed to generate DID key")?;

        let verification_method_str = format!("{}#{}", issuer_did, DEFAULT_SIGNING_KEY_ID);

        // Setup verification method and resolver
        let mut resolver_map: HashMap<IriBuf, AnyMethod> = HashMap::new();

        // Extract Ed25519 public key from JWK
        let public_key_multicodec = signing_key
            .to_public()
            .to_multicodec()
            .context("Failed to convert public key to multicodec")?;
        let public_key_bytes = public_key_multicodec.as_bytes();

        // Create Ed25519 verifying key (skip first 2 bytes of multicodec prefix)
        let verifying_key = VerifyingKey::from_bytes(
            &public_key_bytes[2..]
                .try_into()
                .map_err(|_| anyhow::anyhow!("Invalid public key length"))?,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create verifying key: {}", e))?;

        // Create verification method
        let verification_method_key = Multikey::from_public_key(
            did_key.into_iri(),
            issuer_did
                .clone()
                .try_into()?,
            &verifying_key,
        );

        let verification_method_unwrapped = AnyMethod::Multikey(verification_method_key.clone());

        let verification_method: ReferenceOrOwned<AnyMethod> = ReferenceOrOwned::Reference(
            verification_method_str
                .clone()
                .try_into()?,
        );

        resolver_map.insert(
            verification_method_str
                .clone()
                .try_into()?,
            verification_method_unwrapped,
        );

        // Create signer
        let signer = SsiLocalSigner(crate::vta::local::VtaSsiSigner::new(crate::vta::local::secret_of(&signing_key)?));

        // Setup proof options
        let options = ProofOptions::from_method_and_options(verification_method, Default::default());

        let env = create_signature_environment(None).await?;

        let suite = AnySuite::EdDsaRdfc2022;

        // Sign the credential
        let signed_vc = suite
            .sign_with(env, vc, &resolver_map, signer, options, Default::default())
            .await
            .map_err(|e| anyhow::anyhow!("Signing failed: {}", e))?;

        // Convert back to JSON Value
        let signed_json = serde_json::to_value(&signed_vc).context("Failed to serialize signed credential")?;

        Ok(signed_json)
    }
}

#[async_trait]
impl VcIssuer for LocalVcIssuer {
    async fn issue<'a>(
        &self,
        payload: IssueVcPayload<'a>,
    ) -> Result<Value> {
        let IssueVcPayload::AgentIdentity(air) = payload;

        // Read issuer DID from config at issuance time
        let config = self.config.read().await;
        let proxy_did = config.proxy_did.clone();
        drop(config);

        let contexts = self
            .contexts
            .unwrap_or_else(CredentialContexts::issued);
        let credential = build_agent_identity_credential(&proxy_did, &air, contexts, chrono::Utc::now())?;

        // Sign using SSI library

        self.signer
            .sign(credential)
            .await
    }
}

#[cfg(test)]
mod tests {
    use crate::identity::VCIssuerConfig;

    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    fn create_test_config() -> VCIssuerConfig {
        let signing_key = crate::identity::test_helpers::test_signing_key();
        VCIssuerConfig {
            ml_dsa_87_key: None,
            published_ml_dsa_87_key: None,
            storage_path: "".into(),
            proxy_did: "did:web:gateway.example.com".to_string(),
            signing_key,
        }
    }

    fn create_test_agent_identity_record() -> AgentIdentity<'static> {
        let mut identity_fields = HashMap::new();
        identity_fields.insert(
            "agentIdentity".to_string(),
            json!({
                "llmInfo": {
                    "model": "gpt-4",
                    "provider": "openai"
                },
                "softwareInfo": {
                    "name": "test-agent",
                    "version": "1.0.0"
                },
                "region": "us-east-1"
            }),
        );

        AgentIdentity {
            did: Cow::Borrowed("did:web:example.com:agent:123"),
            identity_fields: Cow::Owned(identity_fields),
            workload_binding: None,
            display_name: None,
        }
    }

    #[tokio::test]
    async fn test_issue_happy_path() {
        // Arrange
        let config = create_test_config();
        let config = Arc::new(RwLock::new(config));

        let signer = Arc::new(LocalVcSigner::new(config.clone())) as Arc<dyn VcSigner>;
        let vc_issuer = LocalVcIssuer::new(config.clone(), signer);

        let agent_record = create_test_agent_identity_record();
        let agent_did = agent_record.did.clone();
        let payload = IssueVcPayload::AgentIdentity(agent_record);

        // Act
        let result = vc_issuer.issue(payload).await;

        // Assert
        assert!(result.is_ok(), "Expected successful VC issuance");

        let vc = result.unwrap();

        // Verify VC structure
        assert_eq!(vc["type"], json!(["VerifiableCredential", "AgentIdentityCredential"]));
        assert_eq!(vc["issuer"], json!("did:web:gateway.example.com"));

        // Verify credential subject
        let credential_subject = &vc["credentialSubject"];
        assert_eq!(credential_subject["id"], json!(agent_did));
        assert!(credential_subject["identityFields"].is_object());

        // Verify dates are present
        assert!(vc["validFrom"].is_string());
        assert!(vc["validUntil"].is_string());

        // Verify credential ID
        assert!(
            vc["id"]
                .as_str()
                .unwrap()
                .starts_with("urn:uuid:")
        );

        // Verify proof was added by the real signer
        assert!(vc["proof"].is_object());
        let proof = &vc["proof"];
        assert_eq!(proof["type"], json!("DataIntegrityProof"));
        assert_eq!(proof["cryptosuite"], json!("eddsa-rdfc-2022"));
        assert!(proof["created"].is_string());
        // verificationMethod can be either a string or an object
        assert!(!proof["verificationMethod"].is_null());
        assert_eq!(proof["proofPurpose"], json!("assertionMethod"));
        assert!(proof["proofValue"].is_string());

        // Verify context
        let context = vc["@context"]
            .as_array()
            .unwrap();
        assert!(context.contains(&json!("https://www.w3.org/ns/credentials/v2")));
        assert_eq!(
            context[1],
            json!(crate::identity::ssi::context::CTX_AGENT_IDENTITY_V1_URL),
            "with the published_credential_contexts flag off, the earlier context is issued"
        );
    }

    #[tokio::test]
    async fn the_issuer_issues_under_the_contexts_it_is_given() {
        let config = Arc::new(RwLock::new(create_test_config()));
        let signer = Arc::new(LocalVcSigner::new(config.clone())) as Arc<dyn VcSigner>;
        let vc = LocalVcIssuer::new(config, signer)
            .with_contexts(CredentialContexts::Published)
            .issue(IssueVcPayload::AgentIdentity(create_test_agent_identity_record()))
            .await
            .unwrap();

        assert_eq!(vc["@context"][1], json!(crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL));
    }

    fn workload_agent() -> AgentIdentity<'static> {
        AgentIdentity {
            did: Cow::Borrowed("did:web:example.com:agent:123"),
            identity_fields: Cow::Owned(HashMap::new()),
            workload_binding: Some(json!({ "traceId": "4bf92f3577b34da6a3ce929d0e0e4736" })),
            display_name: None,
        }
    }

    #[test]
    fn under_the_published_contexts_a_workload_binding_is_issued_as_a_workload_attestation() {
        let vc = build_agent_identity_credential(
            "did:web:gateway.example.com",
            &workload_agent(),
            CredentialContexts::Published,
            chrono::Utc::now(),
        )
        .unwrap();

        assert_eq!(vc["type"], json!(["VerifiableCredential", "WorkloadAttestationCredential"]));
        assert_eq!(
            vc["@context"],
            json!([
                "https://www.w3.org/ns/credentials/v2",
                crate::identity::ssi::context::CTX_WORKLOAD_ATTESTATION_URL
            ])
        );
        assert!(
            vc["credentialSubject"]
                .get("identityFields")
                .is_none()
        );
    }

    #[test]
    fn under_the_earlier_contexts_a_workload_binding_is_an_agent_identity_credential() {
        let vc = build_agent_identity_credential(
            "did:web:gateway.example.com",
            &workload_agent(),
            CredentialContexts::Earlier,
            chrono::Utc::now(),
        )
        .unwrap();

        assert_eq!(vc["type"], json!(["VerifiableCredential", "AgentIdentityCredential"]));
        assert_eq!(
            vc["@context"],
            json!(["https://www.w3.org/ns/credentials/v2", crate::identity::ssi::context::CTX_AGENT_IDENTITY_V1_URL])
        );
        assert_eq!(vc["credentialSubject"]["workloadBinding"]["traceId"], json!("4bf92f3577b34da6a3ce929d0e0e4736"));
    }

    #[test]
    fn the_published_contexts_are_issued_only_while_the_flag_is_on() {
        assert_eq!(CredentialContexts::from_flag(true), CredentialContexts::Published);
        assert_eq!(CredentialContexts::from_flag(false), CredentialContexts::Earlier);
    }

    #[tokio::test]
    async fn test_issue_sets_name_only_when_display_name_present() {
        let config = Arc::new(RwLock::new(create_test_config()));
        let signer = Arc::new(LocalVcSigner::new(config.clone())) as Arc<dyn VcSigner>;
        let vc_issuer = LocalVcIssuer::new(config, signer);
        let mut named = create_test_agent_identity_record();
        named.display_name = Some(Cow::Borrowed("OXYGEN"));

        let named_vc = vc_issuer
            .issue(IssueVcPayload::AgentIdentity(named))
            .await
            .unwrap();
        let unnamed_vc = vc_issuer
            .issue(IssueVcPayload::AgentIdentity(create_test_agent_identity_record()))
            .await
            .unwrap();

        assert_eq!(named_vc["credentialSubject"]["name"], json!("OXYGEN"));
        assert!(
            unnamed_vc["credentialSubject"]
                .get("name")
                .is_none()
        );
    }
}
