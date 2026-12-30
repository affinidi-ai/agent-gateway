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

/// The credentials context, which [`JsonLiteralTerms`] treats as defining none of the gateway's
/// JSON literal terms.
const CREDENTIALS_V2_URL: &str = "https://www.w3.org/ns/credentials/v2";

/// The contexts of other specifications the gateway expands, from the copies `ssi` ships: the
/// credentials, security, data integrity, status list and DID contexts and those of the signature suites
/// `ssi` verifies. `ssi` ships others, some of them over 100 KB, which a caller could name many
/// times to make expansion slow; the gateway carries none of them.
const STANDARD_CONTEXTS: [(&str, &str); 11] = [
    (CREDENTIALS_V2_URL, ssi_contexts::CREDENTIALS_V2),
    ("https://www.w3.org/2018/credentials/v1", ssi_contexts::CREDENTIALS_V1),
    ("https://w3id.org/security/v1", ssi_contexts::SECURITY_V1),
    ("https://w3id.org/security/v2", ssi_contexts::SECURITY_V2),
    ("https://w3id.org/security/data-integrity/v1", ssi_contexts::W3ID_DATA_INTEGRITY_V1),
    ("https://w3id.org/security/data-integrity/v2", ssi_contexts::W3ID_DATA_INTEGRITY_V2),
    ("https://w3id.org/security/multikey/v1", ssi_contexts::W3ID_MULTIKEY_V1),
    ("https://w3id.org/security/suites/ed25519-2020/v1", ssi_contexts::W3ID_ED2020_V1),
    ("https://w3id.org/security/suites/jws-2020/v1", ssi_contexts::W3ID_JWS2020_V1),
    ("https://www.w3.org/ns/did/v1", ssi_contexts::DID_V1),
    ("https://w3id.org/vc/status-list/2021/v1", ssi_contexts::STATUS_LIST_2021_V1),
];

/// Every context the gateway expands documents with, by URL.
fn carried_contexts() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    PUBLISHED_CONTEXTS
        .iter()
        .chain(VERIFY_ONLY_CONTEXTS.iter())
        .chain(STANDARD_CONTEXTS.iter())
}

/// Whether the gateway carries the context at `url`, so expanding a document that names it uses
/// only the terms the gateway knows.
pub(crate) fn carries_context(url: &str) -> bool {
    carried_contexts().any(|(carried, _)| *carried == url)
}

/// Calls `read` with each term the carried contexts define, scoped contexts included, and its definition.
#[cfg(test)]
pub(crate) fn for_each_carried_definition(read: &mut impl FnMut(&str, &serde_json::Value)) {
    fn walk(
        value: &serde_json::Value,
        read: &mut impl FnMut(&str, &serde_json::Value),
    ) {
        match value {
            serde_json::Value::Array(items) => items
                .iter()
                .for_each(|item| walk(item, read)),
            serde_json::Value::Object(members) => members
                .iter()
                .for_each(|(term, definition)| {
                    if !term.starts_with('@') {
                        read(term, definition);
                    }
                    walk(definition, read);
                }),
            _ => {}
        }
    }
    for (url, document) in carried_contexts() {
        walk(&serde_json::from_str(document).unwrap_or_else(|error| panic!("{url}: {error}")), read);
    }
}

/// What a term does to the value under it, for finding the contexts JSON-LD processes: the value is
/// a JSON literal, which JSON-LD keeps as data and does not expand, or it is read under the terms of
/// the term's scoped context.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TermValue {
    JsonLiteral,
    Scoped(JsonLiteralTerms),
}

/// The terms of a context whose values are JSON literals, directly or inside a term's scoped
/// context, whichever of the contexts the gateway carries defines the term last.
pub(crate) type JsonLiteralTerms = HashMap<String, TermValue>;

/// Every definition each term has in the contexts the gateway carries, at any depth of their
/// scoped contexts.
type TermDefinitions = HashMap<String, Vec<serde_json::Value>>;

fn collect_definitions(
    context: &serde_json::Map<String, serde_json::Value>,
    definitions: &mut TermDefinitions,
) {
    for (term, definition) in context
        .iter()
        .filter(|(term, _)| !term.starts_with('@'))
    {
        definitions
            .entry(term.clone())
            .or_default()
            .push(definition.clone());
        if let Some(scoped) = definition
            .get("@context")
            .and_then(serde_json::Value::as_object)
        {
            collect_definitions(scoped, definitions);
        }
    }
}

fn is_json_literal(definition: &serde_json::Value) -> bool {
    definition
        .get("@type")
        .and_then(serde_json::Value::as_str)
        == Some("@json")
}

/// The terms of `context` that [`JsonLiteralTerms`] holds: a term every definition of which is a
/// JSON literal, and a term every other definition of which has a scoped context, with the terms
/// all those scoped contexts hold.
fn json_literal_terms_of(
    context: &serde_json::Map<String, serde_json::Value>,
    definitions: &TermDefinitions,
    depth: usize,
) -> JsonLiteralTerms {
    const MAX_SCOPE_DEPTH: usize = 8;
    if depth > MAX_SCOPE_DEPTH {
        return JsonLiteralTerms::new();
    }
    context
        .keys()
        .filter(|term| !term.starts_with('@'))
        .filter_map(|term| {
            let all = definitions.get(term)?;
            if all
                .iter()
                .all(is_json_literal)
            {
                return Some((term.clone(), TermValue::JsonLiteral));
            }
            let scoped = all
                .iter()
                .filter(|definition| !is_json_literal(definition))
                .map(|definition| {
                    definition
                        .get("@context")
                        .and_then(serde_json::Value::as_object)
                        .map(|scoped| json_literal_terms_of(scoped, definitions, depth + 1))
                })
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .reduce(|common, terms| common_terms(&common, &terms))?;
            (!scoped.is_empty()).then(|| (term.clone(), TermValue::Scoped(scoped)))
        })
        .collect()
}

/// The terms `a` and `b` both hold, with what both say of each.
fn common_terms(
    a: &JsonLiteralTerms,
    b: &JsonLiteralTerms,
) -> JsonLiteralTerms {
    a.iter()
        .filter_map(|(term, value)| match (value, b.get(term)?) {
            (TermValue::JsonLiteral, TermValue::JsonLiteral) => Some((term.clone(), TermValue::JsonLiteral)),
            (TermValue::Scoped(x), TermValue::Scoped(y)) => {
                let common = common_terms(x, y);
                (!common.is_empty()).then(|| (term.clone(), TermValue::Scoped(common)))
            }
            _ => None,
        })
        .collect()
}

/// The JSON literal terms of the context published at `url`, or `None` for a context the gateway
/// does not carry, whose terms are unknown.
///
/// A term counts only when every definition the gateway's contexts give it agrees, so a context
/// named after another, or on a nested node, cannot turn a JSON literal back into a node.
pub(crate) fn json_literal_terms(url: &str) -> Option<&'static JsonLiteralTerms> {
    static TERMS: std::sync::LazyLock<HashMap<&'static str, JsonLiteralTerms>> = std::sync::LazyLock::new(|| {
        let contexts: Vec<(&'static str, serde_json::Map<String, serde_json::Value>)> = PUBLISHED_CONTEXTS
            .iter()
            .chain(VERIFY_ONLY_CONTEXTS.iter())
            .map(|(url, document)| {
                let document: serde_json::Value = serde_json::from_str(document).expect("a built-in context is JSON");
                let context = document
                    .get("@context")
                    .and_then(serde_json::Value::as_object)
                    .cloned()
                    .expect("a built-in context is one object");
                (*url, context)
            })
            .collect();
        let mut definitions = TermDefinitions::new();
        for (_, context) in &contexts {
            collect_definitions(context, &mut definitions);
        }
        contexts
            .iter()
            .map(|(url, context)| (*url, json_literal_terms_of(context, &definitions, 0)))
            .chain([(CREDENTIALS_V2_URL, JsonLiteralTerms::new())])
            .collect()
    });
    TERMS.get(url)
}

/// Contexts are built in and never fetched, so signing and verifying do not depend on the
/// network, and only the contexts the gateway carries load. `_required_contexts` is unused.
pub async fn create_signature_environment(
    _required_contexts: Option<Vec<String>>
) -> Result<SignatureEnvironment<ContextLoader>> {
    let ctx_map: HashMap<String, String> = carried_contexts()
        .map(|(url, document)| (url.to_string(), document.to_string()))
        .collect();

    let loader = ContextLoader::empty()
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

    #[tokio::test]
    async fn loads_only_the_contexts_the_gateway_carries() {
        use ssi_json_ld::Loader;
        let loader = create_signature_environment(None)
            .await
            .unwrap()
            .json_ld_loader;
        let load = async |url: &str| {
            loader
                .load(ssi_json_ld::iref::Iri::new(url).unwrap())
                .await
                .is_ok()
        };

        for (url, _) in PUBLISHED_CONTEXTS
            .iter()
            .chain(VERIFY_ONLY_CONTEXTS.iter())
            .chain(STANDARD_CONTEXTS.iter())
        {
            assert!(load(url).await, "{url} is carried");
            assert!(carries_context(url), "{url} is carried");
        }
        for url in ["https://w3id.org/traceability/v1", "https://schema.org/", "https://w3id.org/vaccination/v1"] {
            assert!(!load(url).await, "{url} is not carried");
            assert!(!carries_context(url), "{url} is not carried");
        }
    }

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

    fn terms_at_any_depth(terms: &JsonLiteralTerms) -> Vec<String> {
        terms
            .iter()
            .flat_map(|(term, value)| {
                let mut found = vec![term.clone()];
                if let TermValue::Scoped(scoped) = value {
                    found.extend(terms_at_any_depth(scoped));
                }
                found
            })
            .collect()
    }

    #[tokio::test]
    async fn the_credentials_context_defines_none_of_the_json_literal_terms() {
        use ssi_json_ld::Loader;
        let env = create_signature_environment(None)
            .await
            .expect("signature environment");
        let iri = ssi_json_ld::iref::IriBuf::new(CREDENTIALS_V2_URL.to_string()).expect("an IRI");
        let document = env
            .json_ld_loader
            .load(&iri)
            .await
            .expect("the credentials context is built in")
            .into_document()
            .to_string();
        let context: serde_json::Value = serde_json::from_str(&document).expect("JSON");
        let mut defined = TermDefinitions::new();
        collect_definitions(
            context["@context"]
                .as_object()
                .expect("one object"),
            &mut defined,
        );

        let json_literal_terms: Vec<String> = PUBLISHED_CONTEXTS
            .iter()
            .chain(VERIFY_ONLY_CONTEXTS.iter())
            .flat_map(|(url, _)| terms_at_any_depth(json_literal_terms(url).expect("built in")))
            .collect();

        assert!(json_literal_terms.contains(&"identityFields".to_string()));
        for term in json_literal_terms {
            assert!(!defined.contains_key(&term), "the credentials context defines {term}");
        }
    }

    #[test]
    fn a_term_counts_as_a_json_literal_only_where_every_built_in_definition_agrees() {
        let identity = json_literal_terms(CTX_AGENT_IDENTITY_URL).expect("built in");
        let delegation_v1 = json_literal_terms(CTX_DELEGATION_V1_URL).expect("built in");

        assert_eq!(identity.get("identityFields"), Some(&TermValue::JsonLiteral));
        assert_eq!(delegation_v1.get("delegatedBy"), None, "the delegation context makes it a node");
        assert_eq!(json_literal_terms("https://w3id.org/security/data-integrity/v2"), None);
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
