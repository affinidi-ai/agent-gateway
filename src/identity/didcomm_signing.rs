//! The DIDComm signing key a new `did:web` or `did:webvh` connection point publishes, set once at
//! startup to the algorithm the gateway identity signs with.
//!
//! A global rather than a threaded parameter because connection-point DIDs are minted on several
//! paths (connection points, pairings, approvals) that otherwise carry no configuration.

use affinidi_tdk_common::secrets_resolver::secrets::{KeyType, Secret};
use anyhow::Result;
use serde_json::{Value, json};

pub use crate::config::vta::ControlKeyAlgorithm;

/// Fragment of the ML-DSA-87 signing key; named so it never takes a numbered `#key-N`.
pub const ML_DSA_87_FRAGMENT: &str = "key-ml-dsa-87";

const MULTIKEY_CONTEXT: &str = "https://w3id.org/security/multikey/v1";

static CONFIGURED: std::sync::OnceLock<ControlKeyAlgorithm> = std::sync::OnceLock::new();

/// Install the configured signing algorithm. Called once at startup.
pub fn init(algorithm: ControlKeyAlgorithm) {
    let _ = CONFIGURED.set(algorithm);
}

/// The signing algorithm new connection points publish a key for; Ed25519 until [`init`] says
/// otherwise.
pub fn configured() -> ControlKeyAlgorithm {
    #[cfg(test)]
    if let Some(algorithm) = test_override::get() {
        return algorithm;
    }
    CONFIGURED
        .get()
        .copied()
        .unwrap_or(ControlKeyAlgorithm::Ed25519)
}

/// Per-thread stand-in for [`init`], so a test can mint ML-DSA-87 identities without changing
/// the process-wide setting other tests read.
#[cfg(test)]
pub(crate) mod test_override {
    use super::ControlKeyAlgorithm;
    use std::cell::Cell;

    thread_local! {
        static OVERRIDE: Cell<Option<ControlKeyAlgorithm>> = const { Cell::new(None) };
    }

    pub(crate) fn get() -> Option<ControlKeyAlgorithm> {
        OVERRIDE.with(Cell::get)
    }

    /// Mint with `algorithm` on this thread until the guard drops.
    pub(crate) fn set(algorithm: ControlKeyAlgorithm) -> Guard {
        OVERRIDE.with(|o| o.set(Some(algorithm)));
        Guard
    }

    pub(crate) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            OVERRIDE.with(|o| o.set(None));
        }
    }
}

/// With ML-DSA-87, adds an ML-DSA-87 Multikey `{did}#key-ml-dsa-87` to `doc`, the DID document of
/// `did`, listed under `authentication` and `assertionMethod` after the Ed25519 key, and returns
/// its secret. Ed25519 leaves `doc` untouched.
pub fn add_ml_dsa_87_key(
    doc: &mut Value,
    did: &str,
    algorithm: ControlKeyAlgorithm,
) -> Result<Option<Secret>> {
    if algorithm != ControlKeyAlgorithm::MlDsa87 {
        return Ok(None);
    }
    let secret = Secret::generate_ml_dsa_87(Some(&format!("{did}#{ML_DSA_87_FRAGMENT}")), None);
    let public_key_multibase = secret
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to encode ML-DSA-87 public key: {e:?}"))?;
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
    push(doc, "authentication", json!(secret.id))?;
    push(doc, "assertionMethod", json!(secret.id))?;
    if let Some(context) = doc
        .get_mut("@context")
        .and_then(Value::as_array_mut)
        && !context
            .iter()
            .any(|c| c == MULTIKEY_CONTEXT)
    {
        context.push(json!(MULTIKEY_CONTEXT));
    }
    Ok(Some(secret))
}

/// The ML-DSA-87 key `did` holds among `secrets`, which signs its DIDComm messages and mediator
/// login. Only ML-DSA-87 identities sign: any other identity, Ed25519 included, sends and logs
/// in unsigned.
pub fn signing_kid(
    did: &str,
    secrets: &[Secret],
) -> Option<String> {
    secrets
        .iter()
        .find(|s| {
            s.get_key_type() == KeyType::MlDsa87
                && s.id
                    .split_once('#')
                    .is_some_and(|(owner, _)| owner == did)
        })
        .map(|s| s.id.clone())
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

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:web:example.com:connection-points:cp";

    fn doc() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": DID,
            "verificationMethod": [],
            "authentication": [format!("{DID}#key-1")],
            "assertionMethod": [format!("{DID}#key-1")],
            "keyAgreement": [format!("{DID}#key-2")]
        })
    }

    #[test]
    fn an_ed25519_gateway_leaves_the_document_untouched() {
        let mut document = doc();
        let added = add_ml_dsa_87_key(&mut document, DID, ControlKeyAlgorithm::Ed25519).unwrap();
        assert!(added.is_none());
        assert_eq!(document, doc());
    }

    #[test]
    fn an_ml_dsa_87_key_is_listed_after_the_ed25519_key() {
        let mut document = doc();
        let secret = add_ml_dsa_87_key(&mut document, DID, ControlKeyAlgorithm::MlDsa87)
            .unwrap()
            .expect("an ML-DSA-87 secret");
        let kid = format!("{DID}#{ML_DSA_87_FRAGMENT}");
        assert_eq!(secret.id, kid);
        assert_eq!(secret.get_key_type(), KeyType::MlDsa87);
        assert_eq!(document["authentication"], json!([format!("{DID}#key-1"), kid]));
        assert_eq!(document["assertionMethod"], json!([format!("{DID}#key-1"), kid]));
        assert_eq!(document["keyAgreement"], json!([format!("{DID}#key-2")]));
        assert_eq!(document["verificationMethod"][0]["type"], "Multikey");
        assert_eq!(
            document["verificationMethod"][0]["publicKeyMultibase"],
            secret
                .get_public_keymultibase()
                .unwrap()
        );
        assert!(
            document["@context"]
                .as_array()
                .unwrap()
                .contains(&json!(MULTIKEY_CONTEXT))
        );
    }

    #[test]
    fn only_an_ml_dsa_87_identity_signs() {
        let ed25519 = Secret::generate_ed25519(Some(&format!("{DID}#key-1")), None);
        let x25519 = Secret::generate_x25519(Some(&format!("{DID}#key-2")), None).unwrap();
        let ml_dsa_87 = Secret::generate_ml_dsa_87(Some(&format!("{DID}#{ML_DSA_87_FRAGMENT}")), None);

        let all = [ed25519.clone(), x25519.clone(), ml_dsa_87.clone()];
        assert_eq!(signing_kid(DID, &all), Some(ml_dsa_87.id.clone()));
        assert_eq!(signing_kid(DID, &[ed25519, x25519]), None);
        assert_eq!(signing_kid("did:web:other", &all), None);
        assert_eq!(signing_kid("did:web:example.com:connection-points:c", &all), None);
    }
}
