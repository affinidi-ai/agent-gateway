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

/// The earlier agent-identity context, issued while the `published_credential_contexts` feature
/// flag is off, and verified from every gateway that issues it.
pub const CTX_AGENT_IDENTITY_V1_URL: &str = "https://d2oeuqaac90cm.cloudfront.net/TAgentIdentityCredentialV1R0.jsonld";
pub const CTX_AGENT_IDENTITY_V1: &str = include_str!("./contexts/agent-identity-v1.json");

/// The earlier delegation context, verified but never issued.
pub const CTX_DELEGATION_V1_URL: &str = "https://fabric.affinidi.io/credentials/delegation/v1";
pub const CTX_DELEGATION_V1: &str = include_str!("./contexts/delegation-v1.json");

/// Every context the gateway issues with, paired with the URL it is published at.
/// `scripts/check-published-contexts.sh` lists the same pairs to compare them with the published files.
pub const PUBLISHED_CONTEXTS: [(&str, &str); 3] = [
    (CTX_AGENT_IDENTITY_URL, CTX_AGENT_IDENTITY),
    (CTX_WORKLOAD_ATTESTATION_URL, CTX_WORKLOAD_ATTESTATION),
    (CTX_AGENT_DELEGATION_URL, CTX_AGENT_DELEGATION),
];

const VERIFY_ONLY_CONTEXTS: [(&str, &str); 2] =
    [(CTX_AGENT_IDENTITY_V1_URL, CTX_AGENT_IDENTITY_V1), (CTX_DELEGATION_V1_URL, CTX_DELEGATION_V1)];

/// What a term a context defines does to the value under it, for finding the contexts JSON-LD
/// processes: the value is a JSON literal, which JSON-LD keeps as data and does not expand, or it is
/// read under the terms of the term's own scoped context.
#[derive(Debug, Clone)]
pub(crate) enum TermValue {
    JsonLiteral,
    Scoped(JsonLiteralTerms),
}

/// The terms of a context whose values are JSON literals, directly or inside a term's scoped
/// context.
pub(crate) type JsonLiteralTerms = HashMap<String, TermValue>;

fn json_literal_terms_of(context: &serde_json::Map<String, serde_json::Value>) -> JsonLiteralTerms {
    context
        .iter()
        .filter_map(|(term, definition)| {
            let definition = definition.as_object()?;
            if definition
                .get("@type")
                .and_then(serde_json::Value::as_str)
                == Some("@json")
            {
                return Some((term.clone(), TermValue::JsonLiteral));
            }
            let scoped = json_literal_terms_of(
                definition
                    .get("@context")?
                    .as_object()?,
            );
            (!scoped.is_empty()).then(|| (term.clone(), TermValue::Scoped(scoped)))
        })
        .collect()
}

/// The JSON literal terms of the built-in context published at `url`, or `None` for a context the
/// gateway does not carry.
pub(crate) fn json_literal_terms(url: &str) -> Option<&'static JsonLiteralTerms> {
    static TERMS: std::sync::LazyLock<HashMap<&'static str, JsonLiteralTerms>> = std::sync::LazyLock::new(|| {
        PUBLISHED_CONTEXTS
            .iter()
            .chain(VERIFY_ONLY_CONTEXTS.iter())
            .map(|(url, document)| {
                let document: serde_json::Value = serde_json::from_str(document).expect("a built-in context is JSON");
                let terms = document
                    .get("@context")
                    .and_then(serde_json::Value::as_object)
                    .map(json_literal_terms_of)
                    .unwrap_or_default();
                (*url, terms)
            })
            .collect()
    });
    TERMS.get(url)
}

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
    use crate::identity::ssi::vc_issuer::{AgentIdentity, CredentialContexts, build_agent_identity_credential};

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
        build_agent_identity_credential(
            "did:example:gateway",
            &agent,
            CredentialContexts::Published,
            chrono::Utc::now(),
        )
        .expect("credential")
    }

    /// The workload bindings the response and Fabric response paths build, with a caller and a
    /// trace so every term they emit is present.
    fn response_workload_bindings() -> Vec<Value> {
        let agent_fields = HashMap::from([("region".to_string(), json!("eu"))]);
        let response = crate::proxy::handler::build_response_workload_binding(
            &agent_fields,
            Some("did:example:member"),
            "4bf92f3577b34da6a3ce929d0e0e4736",
        )
        .expect("a response workload binding");
        let fabric_response = crate::gateways::connection_points::message_processor::fabric_response_workload_binding(
            &agent_fields,
            Some("did:example:member"),
            crate::surface_context::IdentityVerification::Vp,
            Some("4bf92f3577b34da6a3ce929d0e0e4736".to_string()),
        );
        vec![response, fabric_response]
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

    /// A delegation credential built by the gateway's own builder, under a consent time limit so
    /// it carries `validUntil` too.
    async fn delegation() -> Value {
        crate::delegation_vault::oauth::build_delegation_vc(
            "did:example:gateway",
            "did:example:alpha",
            "sha256:alpha",
            &crate::delegation_vault::test_support::provider("cp-alpha", None),
            &["repo".to_string()],
            Some(chrono::Utc::now() + chrono::Duration::hours(1)),
            None,
        )
        .await
        .expect("delegation credential")
    }

    /// One credential of each kind the gateway issues, with every subject term it can carry.
    async fn sample_credentials() -> Vec<Value> {
        let mut credentials = vec![agent_identity(None), agent_identity(Some(full_workload_binding()))];
        credentials.extend(
            response_workload_bindings()
                .into_iter()
                .map(|binding| agent_identity(Some(binding))),
        );
        credentials.push(delegation().await);
        credentials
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
        for credential in sample_credentials().await {
            assert_every_term_is_defined(&env.json_ld_loader, &credential).await;
        }
    }

    #[tokio::test]
    async fn an_undefined_term_is_caught() {
        let env = create_signature_environment(None)
            .await
            .expect("signature environment");
        let mut identity = agent_identity(None);
        identity["credentialSubject"]["undeclared"] = json!("value");
        let mut workload = agent_identity(Some(full_workload_binding()));
        workload["credentialSubject"]["workloadBinding"]["undeclared"] = json!("value");
        let mut delegation_vc = delegation().await;
        delegation_vc["credentialSubject"]["resource"]["undeclared"] = json!("value");

        for credential in [identity, workload, delegation_vc] {
            assert!(
                undefined_term(&env.json_ld_loader, &credential)
                    .await
                    .is_some(),
                "the check must see the undefined term in {}",
                credential["type"]
            );
        }
    }

    /// `scripts/check-published-contexts.sh` compares each published context with the file at its
    /// URL, so it must list every one of them.
    #[test]
    fn the_published_contexts_check_lists_every_published_context() {
        let script = include_str!("../../../scripts/check-published-contexts.sh");
        for (url, built_in) in PUBLISHED_CONTEXTS {
            let file = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src/identity/ssi/contexts"))
                .expect("the contexts directory")
                .filter_map(Result::ok)
                .find(|entry| std::fs::read_to_string(entry.path()).is_ok_and(|text| text == built_in))
                .unwrap_or_else(|| panic!("no file under src/identity/ssi/contexts holds the context of {url}"))
                .file_name();
            let pair = format!("\"{url} {}\"", file.to_string_lossy());
            assert!(script.contains(&pair), "the check must list {pair}");
        }
    }
}
