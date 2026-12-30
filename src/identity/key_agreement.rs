//! The DIDComm key agreement a new `did:web` or `did:webvh` identity publishes, set once at
//! startup from `did.key_agreement_algorithm`, and how the gateway reads the same choice in a
//! peer's document. The envelope itself is built and opened by the messaging SDK.
//!
//! A global rather than a threaded parameter because DIDs are minted on several paths
//! (connection points, pairings, trust registries) that otherwise carry no configuration,
//! following `a2a::version`.

use affinidi_did_common::{Document, DocumentExt, key_negotiation::recipient_ml_kem_key};
use affinidi_tdk_common::secrets_resolver::secrets::{KeyType, Secret};
use anyhow::Result;
use serde_json::{Value, json};

pub use crate::config::network::KeyAgreementAlgorithm;

/// The DIDComm profile a document lists to accept the hybrid post-quantum envelope.
pub use affinidi_did_common::key_negotiation::PQ_HYBRID_PROFILE;

const MULTIKEY_CONTEXT: &str = "https://w3id.org/security/multikey/v1";

static CONFIGURED: std::sync::OnceLock<KeyAgreementAlgorithm> = std::sync::OnceLock::new();

/// Install the configured key agreement. Called once at startup.
pub fn init(algorithm: Option<KeyAgreementAlgorithm>) {
    let _ = CONFIGURED.set(algorithm.unwrap_or_default());
}

/// The key agreement new identities publish; X25519 until [`init`] says otherwise.
pub fn configured() -> KeyAgreementAlgorithm {
    CONFIGURED
        .get()
        .copied()
        .unwrap_or_default()
}

/// Adds the ML-KEM keys `algorithm` asks for to `doc`, the DID document of `did`, named
/// `#key-{first_index}` onwards and published as [`publish_ml_kem_keys`] does: ML-KEM-768 alone,
/// or ML-KEM-1024 then ML-KEM-768. A sender that supports both encrypts to ML-KEM-1024 when it
/// is published, so it uses ML-KEM-768 only when that is published alone. Returns their secrets;
/// none for X25519.
pub fn add_ml_kem_keys(
    doc: &mut Value,
    did: &str,
    first_index: usize,
    algorithm: KeyAgreementAlgorithm,
) -> Result<Vec<Secret>> {
    let secrets = match algorithm {
        KeyAgreementAlgorithm::X25519 => return Ok(Vec::new()),
        KeyAgreementAlgorithm::Mlkem768 => {
            vec![Secret::generate_ml_kem_768(Some(&format!("{did}#key-{first_index}")), None)]
        }
        KeyAgreementAlgorithm::Mlkem1024 => vec![
            Secret::generate_ml_kem_1024(Some(&format!("{did}#key-{first_index}")), None),
            Secret::generate_ml_kem_768(Some(&format!("{did}#key-{}", first_index + 1)), None),
        ],
    };
    publish_ml_kem_keys(doc, did, &secrets)?;
    Ok(secrets)
}

/// Whether a peer's `document` accepts the hybrid post-quantum envelope, as a sender packing to
/// it would read it.
pub fn peer_accepts_post_quantum(document: &Document) -> bool {
    recipient_ml_kem_key(document, &document.find_key_agreement(None)).is_some()
}

/// Whether `secret` is an ML-KEM key-agreement key.
pub fn is_ml_kem(secret: &Secret) -> bool {
    matches!(secret.get_key_type(), KeyType::MlKem1024 | KeyType::MlKem768)
}

/// Lists the ML-KEM `secrets` in `doc`, the DID document of `did`, as Multikeys under
/// `keyAgreement` after the classical keys, and has every `DIDCommMessaging` service accept the
/// hybrid envelope first. A no-op without ML-KEM secrets.
pub fn publish_ml_kem_keys(
    doc: &mut Value,
    did: &str,
    secrets: &[Secret],
) -> Result<()> {
    let mut published = false;
    for secret in secrets
        .iter()
        .filter(|s| is_ml_kem(s))
    {
        let public_key_multibase = secret
            .get_public_keymultibase()
            .map_err(|e| anyhow::anyhow!("Failed to encode ML-KEM public key: {e:?}"))?;
        push(
            doc,
            "verificationMethod",
            json!({
                "id": secret.id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": public_key_multibase
            }),
        )?;
        push(doc, "keyAgreement", json!(secret.id))?;
        published = true;
    }
    if !published {
        return Ok(());
    }
    if let Some(context) = doc
        .get_mut("@context")
        .and_then(Value::as_array_mut)
        && !context
            .iter()
            .any(|c| c == MULTIKEY_CONTEXT)
    {
        context.push(json!(MULTIKEY_CONTEXT));
    }
    accept_pq_hybrid(doc);
    Ok(())
}

/// Re-points secrets minted under a placeholder DID at the final one, keeping their fragments.
pub fn repoint(
    secrets: &mut [Secret],
    did: &str,
) {
    for secret in secrets {
        if let Some((_, fragment)) = secret.id.split_once('#') {
            secret.id = format!("{did}#{fragment}");
        }
    }
}

fn push(
    doc: &mut Value,
    field: &str,
    value: Value,
) -> Result<()> {
    doc.get_mut(field)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("DID document has no '{field}' list"))?
        .push(value);
    Ok(())
}

fn accept_pq_hybrid(doc: &mut Value) {
    let Some(services) = doc
        .get_mut("service")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let is_didcomm = |service: &Value| match &service["type"] {
        Value::String(t) => t == "DIDCommMessaging",
        Value::Array(types) => types
            .iter()
            .any(|t| t == "DIDCommMessaging"),
        _ => false,
    };
    for service in services
        .iter_mut()
        .filter(|s| is_didcomm(s))
    {
        add_profile(service.get_mut("accept"));
        match service.get_mut("serviceEndpoint") {
            Some(Value::Array(endpoints)) => endpoints
                .iter_mut()
                .for_each(|endpoint| add_profile(endpoint.get_mut("accept"))),
            Some(endpoint @ Value::Object(_)) => add_profile(endpoint.get_mut("accept")),
            _ => {}
        }
    }
}

fn add_profile(accept: Option<&mut Value>) {
    if let Some(Value::Array(profiles)) = accept
        && !profiles
            .iter()
            .any(|p| p == PQ_HYBRID_PROFILE)
    {
        profiles.insert(0, json!(PQ_HYBRID_PROFILE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_tdk_common::secrets_resolver::secrets::SecretMaterial;

    fn classical_doc(did: &str) -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{ "id": format!("{did}#key-2"), "type": "JsonWebKey2020" }],
            "keyAgreement": [format!("{did}#key-2")],
            "service": [{
                "id": format!("{did}#service"),
                "type": ["DIDCommMessaging"],
                "serviceEndpoint": [{ "uri": "did:web:mediator", "accept": ["didcomm/v2"] }]
            }]
        })
    }

    #[test]
    fn mlkem1024_publishes_mlkem1024_then_mlkem768_beside_x25519_with_the_pq_profile_first() {
        let did = "did:web:example.com:connection-points:a";
        let mut doc = classical_doc(did);

        let secrets = add_ml_kem_keys(&mut doc, did, 3, KeyAgreementAlgorithm::Mlkem1024).unwrap();

        assert_eq!(
            doc["keyAgreement"],
            json!([format!("{did}#key-2"), format!("{did}#key-3"), format!("{did}#key-4")])
        );
        let methods = doc["verificationMethod"]
            .as_array()
            .unwrap();
        assert_eq!(secrets[0].get_key_type(), KeyType::MlKem1024);
        assert_eq!(secrets[1].get_key_type(), KeyType::MlKem768);
        for (method, secret) in methods[1..]
            .iter()
            .zip(&secrets)
        {
            assert_eq!(
                method["publicKeyMultibase"],
                secret
                    .get_public_keymultibase()
                    .unwrap()
            );
        }
        assert_eq!(methods[1]["type"], "Multikey");
        assert_eq!(doc["service"][0]["serviceEndpoint"][0]["accept"], json!([PQ_HYBRID_PROFILE, "didcomm/v2"]));
        assert!(
            doc["@context"]
                .as_array()
                .unwrap()
                .contains(&json!(MULTIKEY_CONTEXT))
        );
        assert_eq!(
            secrets
                .iter()
                .map(|s| s.id.clone())
                .collect::<Vec<_>>(),
            [format!("{did}#key-3"), format!("{did}#key-4")]
        );
    }

    #[test]
    fn mlkem768_publishes_only_mlkem768_beside_x25519_with_the_pq_profile_first() {
        let did = "did:web:example.com:connection-points:a";
        let mut doc = classical_doc(did);

        let secrets = add_ml_kem_keys(&mut doc, did, 3, KeyAgreementAlgorithm::Mlkem768).unwrap();

        assert_eq!(doc["keyAgreement"], json!([format!("{did}#key-2"), format!("{did}#key-3")]));
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].get_key_type(), KeyType::MlKem768);
        assert_eq!(secrets[0].id, format!("{did}#key-3"));
        assert_eq!(
            doc["verificationMethod"][1]["publicKeyMultibase"],
            secrets[0]
                .get_public_keymultibase()
                .unwrap()
        );
        assert_eq!(doc["service"][0]["serviceEndpoint"][0]["accept"], json!([PQ_HYBRID_PROFILE, "didcomm/v2"]));
    }

    #[test]
    fn the_setting_reads_each_algorithm_by_its_lowercase_name() {
        for (name, algorithm) in [
            ("x25519", KeyAgreementAlgorithm::X25519),
            ("mlkem768", KeyAgreementAlgorithm::Mlkem768),
            ("mlkem1024", KeyAgreementAlgorithm::Mlkem1024),
        ] {
            assert_eq!(serde_json::from_value::<KeyAgreementAlgorithm>(json!(name)).unwrap(), algorithm);
        }
        assert!(serde_json::from_value::<KeyAgreementAlgorithm>(json!("mlkem512")).is_err());
    }

    #[test]
    fn x25519_leaves_the_document_classical() {
        let did = "did:web:example.com:connection-points:a";
        let mut doc = classical_doc(did);

        let secrets = add_ml_kem_keys(&mut doc, did, 3, KeyAgreementAlgorithm::X25519).unwrap();

        assert!(secrets.is_empty());
        assert_eq!(doc, classical_doc(did));
    }

    #[test]
    fn an_ml_kem_secret_reloads_from_its_stored_form() {
        let did = "did:web:example.com:connection-points:a";
        let secrets = add_ml_kem_keys(&mut classical_doc(did), did, 3, KeyAgreementAlgorithm::Mlkem1024).unwrap();

        for secret in &secrets {
            assert!(matches!(secret.secret_material, SecretMaterial::PrivateKeyMultibase(_)));
            let reloaded: Secret = serde_json::from_str(&serde_json::to_string(secret).unwrap()).unwrap();
            assert_eq!(reloaded.id, secret.id);
            assert_eq!(reloaded.get_public_bytes(), secret.get_public_bytes());
            assert_eq!(reloaded.get_key_type(), secret.get_key_type());
        }
    }

    fn peer_document(algorithm: KeyAgreementAlgorithm) -> (affinidi_did_common::Document, Vec<Secret>) {
        let did = "did:web:peer.example.com";
        let x25519 = Secret::generate_x25519(Some(&format!("{did}#key-1")), None).unwrap();
        let mut doc = json!({
            "@context": ["https://www.w3.org/ns/did/v1", MULTIKEY_CONTEXT],
            "id": did,
            "verificationMethod": [{
                "id": x25519.id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": x25519.get_public_keymultibase().unwrap()
            }],
            "keyAgreement": [x25519.id],
            "service": [{
                "id": format!("{did}#service"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": { "uri": "did:web:mediator.example.com", "accept": ["didcomm/v2"] }
            }]
        });
        let secrets = add_ml_kem_keys(&mut doc, did, 2, algorithm).unwrap();
        (serde_json::from_value(doc).unwrap(), secrets)
    }

    #[test]
    fn a_sender_encrypts_to_the_strongest_post_quantum_key_an_algorithm_publishes() {
        use affinidi_did_common::{DocumentExt, key_negotiation::recipient_ml_kem_key};

        let (document, secrets) = peer_document(KeyAgreementAlgorithm::Mlkem1024);

        assert!(peer_accepts_post_quantum(&document));
        let (kid, _) = recipient_ml_kem_key(&document, &document.find_key_agreement(None)).unwrap();
        assert_eq!(kid, secrets[0].id);
        assert_eq!(secrets[0].get_key_type(), KeyType::MlKem1024);
    }

    #[test]
    fn a_sender_encrypts_to_the_ml_kem_768_key_of_a_peer_that_publishes_only_it() {
        use affinidi_did_common::{DocumentExt, key_negotiation::recipient_ml_kem_key};

        let (document, secrets) = peer_document(KeyAgreementAlgorithm::Mlkem768);

        assert!(peer_accepts_post_quantum(&document));
        let (kid, _) = recipient_ml_kem_key(&document, &document.find_key_agreement(None)).unwrap();
        assert_eq!(kid, secrets[0].id);
        assert_eq!(secrets[0].get_key_type(), KeyType::MlKem768);
    }

    #[test]
    fn a_sender_stays_classical_toward_an_x25519_peer() {
        let (document, secrets) = peer_document(KeyAgreementAlgorithm::X25519);

        assert!(secrets.is_empty());
        assert!(!peer_accepts_post_quantum(&document));
    }

    #[test]
    fn ml_kem_keys_without_the_hybrid_profile_are_not_post_quantum() {
        let (document, _) = peer_document(KeyAgreementAlgorithm::Mlkem1024);
        let mut doc = serde_json::to_value(&document).unwrap();
        doc["service"][0]["serviceEndpoint"]["accept"] = json!(["didcomm/v2"]);

        assert!(!peer_accepts_post_quantum(&serde_json::from_value(doc).unwrap()));
    }

    #[test]
    fn repoint_moves_secrets_to_the_final_did() {
        let mut secrets = vec![Secret::generate_ml_kem_768(Some("did:webvh:{SCID}:example.com#key-4"), None)];

        repoint(&mut secrets, "did:webvh:Qm1:example.com");

        assert_eq!(secrets[0].id, "did:webvh:Qm1:example.com#key-4");
    }
}
