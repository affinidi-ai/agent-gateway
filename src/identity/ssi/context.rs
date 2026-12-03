use std::collections::HashMap;

use anyhow::Result;
use ssi_claims_core::SignatureEnvironment;
use ssi_json_ld::ContextLoader;

/// The context every agent-identity credential is issued with. Byte-identical to the file
/// published at its URL, so a verifier that loads the URL canonicalizes what was signed.
pub const CTX_AGENT_IDENTITY_URL: &str = "https://schema.affinidi.io/TAgentIdentityCredentialV1R1.jsonld";
pub const CTX_AGENT_IDENTITY: &str = include_str!("./contexts/agent-identity-v1r1.jsonld");

/// The context every credential carrying a workload binding is issued with.
pub const CTX_WORKLOAD_ATTESTATION_URL: &str = "https://schema.affinidi.io/TWorkloadAttestationCredentialV1R0.jsonld";
pub const CTX_WORKLOAD_ATTESTATION: &str = include_str!("./contexts/workload-attestation-v1r0.jsonld");

/// The context every delegation credential is issued with.
pub const CTX_AGENT_DELEGATION_URL: &str = "https://schema.affinidi.io/TAgentDelegationCredentialV1R0.jsonld";
pub const CTX_AGENT_DELEGATION: &str = include_str!("./contexts/agent-delegation-v1r0.jsonld");

/// Earlier agent-identity context, no longer issued. Kept so credentials issued with it, and
/// presentations from gateways that still issue it, keep verifying.
pub const CTX_AGENT_IDENTITY_V1_URL: &str = "https://d2oeuqaac90cm.cloudfront.net/TAgentIdentityCredentialV1R0.jsonld";
pub const CTX_AGENT_IDENTITY_V1: &str = include_str!("./contexts/agent-identity-v1.json");

/// Earlier delegation context, no longer issued; kept for verification only.
pub const CTX_DELEGATION_V1_URL: &str = "https://fabric.affinidi.io/credentials/delegation/v1";
pub const CTX_DELEGATION_V1: &str = include_str!("./contexts/delegation-v1.json");

/// Every context the gateway issues with, paired with the URL it is published at.
pub const PUBLISHED_CONTEXTS: [(&str, &str); 3] = [
    (CTX_AGENT_IDENTITY_URL, CTX_AGENT_IDENTITY),
    (CTX_WORKLOAD_ATTESTATION_URL, CTX_WORKLOAD_ATTESTATION),
    (CTX_AGENT_DELEGATION_URL, CTX_AGENT_DELEGATION),
];

const VERIFY_ONLY_CONTEXTS: [(&str, &str); 2] =
    [(CTX_AGENT_IDENTITY_V1_URL, CTX_AGENT_IDENTITY_V1), (CTX_DELEGATION_V1_URL, CTX_DELEGATION_V1)];

/// Contexts are built in and never fetched, so signing and verifying do not depend on the
/// network. `_required_contexts` is unused.
pub async fn create_signature_environment(
    _required_contexts: Option<Vec<String>>
) -> Result<SignatureEnvironment<ContextLoader>> {
    let ctx_map: HashMap<String, String> = PUBLISHED_CONTEXTS
        .iter()
        .chain(VERIFY_ONLY_CONTEXTS.iter())
        .map(|(url, document)| (url.to_string(), document.to_string()))
        .collect();

    let loader = ContextLoader::default()
        .with_context_map_from(ctx_map)
        .map_err(|e| anyhow::anyhow!("Failed to create context loader: {}", e))?;

    Ok(SignatureEnvironment {
        json_ld_loader: loader,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use serde_json::{Value, json};
    use ssi_json_ld::{CompactJsonLd, Expandable};

    use super::*;
    use crate::identity::ssi::vc_issuer::{AgentIdentity, build_agent_identity_credential};

    /// The namespace VC 2.0 gives a term no context defines. A term landing here is signed but
    /// undescribed, so a strict verifier rejects it.
    const ISSUER_DEPENDENT: &str = "https://www.w3.org/ns/credentials/issuer-dependent#";

    fn agent_identity(workload_binding: Option<Value>) -> Value {
        let agent = AgentIdentity {
            did: Cow::Borrowed("did:example:alpha"),
            identity_fields: Cow::Owned(HashMap::from([("region".to_string(), json!("eu"))])),
            workload_binding,
            display_name: Some(Cow::Borrowed("alpha")),
        };
        build_agent_identity_credential("did:example:gateway", &agent, chrono::Utc::now()).expect("credential")
    }

    /// A workload binding built by the gateway's own builder with every input set, plus the
    /// `userIdentity` the request paths add, so a term added to the builder is checked too.
    fn full_workload_binding() -> Value {
        use crate::config::types::{CallerContextSource, WorkloadBindingConfig};
        use crate::proxy::workload_binding::{
            CapturedCallerContext, WorkloadBindingInputs, build_workload_binding_subject,
        };

        let config = WorkloadBindingConfig {
            enabled: true,
            chain_caller_credentials: true,
            ..Default::default()
        };
        let agent_fields = HashMap::from([("region".to_string(), json!("eu"))]);
        let caller = CapturedCallerContext {
            fields: serde_json::Map::from_iter([("sub".to_string(), json!("member@example.test"))]),
            user_hash: Some("sha256:alpha".to_string()),
            source: CallerContextSource::AuthorizationBearerJwt,
        };
        let mut binding = build_workload_binding_subject(
            &config,
            WorkloadBindingInputs {
                agent_identity_fields: Some(&agent_fields),
                caller: Some(&caller),
                chained_caller_credential: Some(json!({ "type": ["VerifiableCredential"] })),
                trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736"),
                intent: Some(json!({ "action": "read" })),
                delegation_actions: Some(json!([{ "provider": "github" }])),
                target: Some("https://bravo.example.test/a2a"),
            },
        );
        binding["userIdentity"] = json!({ "id": "member@example.test" });
        binding
    }

    /// One credential of each kind the gateway issues, with every subject term it can carry.
    fn sample_credentials() -> Vec<Value> {
        vec![
            agent_identity(None),
            agent_identity(Some(full_workload_binding())),
            json!({
                "@context": ["https://www.w3.org/ns/credentials/v2", CTX_AGENT_DELEGATION_URL],
                "type": ["VerifiableCredential", "AgentDelegationCredential"],
                "id": "urn:uuid:1c5d0000-0000-4000-8000-0000000de1e9",
                "issuer": "did:example:gateway",
                "validFrom": "2026-12-03T10:00:00Z",
                "credentialSubject": {
                    "id": "did:example:alpha",
                    "delegationType": "oauth2_on_behalf_of",
                    "delegatedBy": { "identityHash": "sha256:alpha", "claimSource": "jwt_bearer" },
                    "resource": { "providerId": "github", "providerName": "GitHub", "scopes": ["repo"] },
                    "consentedAt": "2026-12-03T10:00:00Z",
                },
            }),
        ]
    }

    /// Why `credential` carries a term its contexts do not define, or `None` when every term is
    /// defined. Expansion either refuses an undefined term or maps it to [`ISSUER_DEPENDENT`].
    async fn undefined_term(
        loader: &ContextLoader,
        credential: &Value,
    ) -> Option<String> {
        let document: CompactJsonLd = serde_json::from_value(credential.clone()).expect("JSON-LD document");
        match document.expand(loader).await {
            Err(e) => Some(format!("expansion failed: {e}")),
            Ok(expanded) => {
                let rendered = format!("{expanded:?}");
                rendered
                    .contains(ISSUER_DEPENDENT)
                    .then(|| format!("a term expands to {ISSUER_DEPENDENT}: {rendered}"))
            }
        }
    }

    async fn assert_every_term_is_defined(
        loader: &ContextLoader,
        credential: &Value,
    ) {
        if let Some(reason) = undefined_term(loader, credential).await {
            panic!("{} has a term its context does not define, {reason}", credential["type"]);
        }
    }

    #[tokio::test]
    async fn every_issued_term_is_defined_by_the_built_in_contexts() {
        let env = create_signature_environment(None)
            .await
            .expect("signature environment");
        for credential in sample_credentials() {
            assert_every_term_is_defined(&env.json_ld_loader, &credential).await;
        }
    }

    #[tokio::test]
    async fn an_undefined_term_is_caught() {
        let env = create_signature_environment(None)
            .await
            .expect("signature environment");
        let mut credential = agent_identity(None);
        credential["credentialSubject"]["undeclared"] = json!("value");
        assert!(
            undefined_term(&env.json_ld_loader, &credential)
                .await
                .is_some(),
            "the check must see an undefined term"
        );
    }

    /// Run by the published-contexts CI job: each built-in context must be byte-identical to the
    /// file at its URL, and issued credentials must expand against the published copies, or a
    /// verifier outside the gateway canonicalizes different statements than were signed.
    #[tokio::test]
    #[ignore = "fetches the published contexts from schema.affinidi.io"]
    async fn the_built_in_contexts_match_the_published_ones() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("HTTP client");
        let mut published = Vec::new();
        for (url, built_in) in PUBLISHED_CONTEXTS {
            let body = client
                .get(url)
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .unwrap_or_else(|e| panic!("fetch {url}: {e}"))
                .text()
                .await
                .unwrap_or_else(|e| panic!("read {url}: {e}"));
            assert_eq!(body, built_in, "the built-in copy of {url} differs from the published file");
            published.push((url.to_string(), body));
        }

        let loader = ContextLoader::default()
            .with_context_map_from(
                published
                    .into_iter()
                    .collect::<HashMap<_, _>>(),
            )
            .expect("loader over the published contexts");
        for credential in sample_credentials() {
            assert_every_term_is_defined(&loader, &credential).await;
        }
    }
}
