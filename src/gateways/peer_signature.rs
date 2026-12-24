//! Requires a DIDComm sender that publishes an ML-DSA-87 authentication key to sign its messages
//! with it.
//!
//! The encryption proves the sender with classical keys only, so a quantum attacker could write
//! in the name of a gateway whose signature nobody asks for. The messaging library already
//! refuses a signature that does not verify or whose signer is not the message's `from`; this
//! module refuses a missing one, or one made with another key. Without
//! `did.require_didcomm_signature` such a message is logged and accepted.

use std::sync::{LazyLock, OnceLock};

use affinidi_messaging_didcomm::Message;
use affinidi_messaging_sdk::messages::compat::UnpackMetadata;
use serde_json::Value;
use tracing::warn;

use super::peer_envelope::{RECORDED_DID_CHARS, capped, did_of};
use crate::comm::didcomm::client::DIDCommClient;
use crate::jwt_bearer::ml_dsa::{MULTICODEC, PUBLIC_KEY_LEN};

static REQUIRED: OnceLock<bool> = OnceLock::new();

/// Whether a multibase key is an ML-DSA-87 one. Decoding base58 of that size takes over a
/// millisecond, too long to repeat for every Fabric stream frame.
static IS_ML_DSA_87: LazyLock<moka::future::Cache<String, bool>> = LazyLock::new(|| moka::future::Cache::new(1_000));

/// Install `did.require_didcomm_signature`. Called once at startup.
pub fn init(required: bool) {
    let _ = REQUIRED.set(required);
}

fn required() -> bool {
    REQUIRED
        .get()
        .copied()
        .unwrap_or(false)
}

/// Whether `message`, delivered to `client`, must be refused. `receiver` names the connection
/// point in logs.
pub async fn refuses(
    receiver: &str,
    client: &DIDCommClient,
    message: &Message,
    metadata: &UnpackMetadata,
) -> bool {
    refuses_when(required(), receiver, client, message, metadata, None).await
}

/// [`refuses`] for a reply to a message sent to `peer_did`, which must also come from that peer:
/// another sender could answer in its place without any signature.
pub async fn refuses_reply(
    receiver: &str,
    client: &DIDCommClient,
    message: &Message,
    metadata: &UnpackMetadata,
    peer_did: &str,
) -> bool {
    refuses_when(required(), receiver, client, message, metadata, Some(peer_did)).await
}

async fn refuses_when(
    required: bool,
    receiver: &str,
    client: &DIDCommClient,
    message: &Message,
    metadata: &UnpackMetadata,
    asked: Option<&str>,
) -> bool {
    let Some(sender) = metadata
        .encrypted_from_kid
        .as_deref()
        .map(did_of)
    else {
        warn!(receiver, refused = required, "DIDComm message without an authenticated sender");
        return required;
    };
    let fault = if asked.is_some_and(|asked| did_of(asked) != sender) {
        Some("it answers for another gateway")
    } else {
        match client
            .resolved_document(sender)
            .await
        {
            Some(document) => fault(&document, sender, &client.profile().inner.did, message, metadata).await,
            None => Some("its sender's DID document could not be resolved"),
        }
    };
    let Some(fault) = fault else {
        return false;
    };
    warn!(
        receiver,
        peer = capped(sender, RECORDED_DID_CHARS),
        refused = required,
        "DIDComm message without the ML-DSA-87 signature expected of its sender: {fault}"
    );
    required
}

/// What is wrong with `message` from `sender`, whose DID document is `document`; nothing when
/// the document lists no ML-DSA-87 authentication key.
async fn fault(
    document: &Value,
    sender: &str,
    recipient: &str,
    message: &Message,
    metadata: &UnpackMetadata,
) -> Option<&'static str> {
    let keys = ml_dsa_87_authentication_keys(document, sender).await;
    if keys.is_empty() {
        return None;
    }
    if !metadata
        .signers
        .iter()
        .any(|signer| keys.contains(signer))
    {
        return Some("it is not signed with the sender's ML-DSA-87 key");
    }
    // Without this a recipient could re-encrypt a peer's signed message to somebody else.
    let addressed = message
        .to
        .iter()
        .flatten()
        .any(|to| did_of(to) == recipient);
    (!addressed).then_some("it is not addressed to this connection point")
}

/// The absolute ids of the ML-DSA-87 keys under `authentication` in `document`, the document of
/// `did`.
async fn ml_dsa_87_authentication_keys(
    document: &Value,
    did: &str,
) -> Vec<String> {
    let absolute = |id: &str| match id.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => id.to_string(),
    };
    let id_of = |method: &Value| {
        method
            .get("id")
            .and_then(Value::as_str)
            .map(absolute)
    };
    let entries = |field: &str| {
        document
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    let methods = entries("authentication").filter_map(|entry| match entry.as_str().map(absolute) {
        Some(id) => entries("verificationMethod")
            .find(|method| id_of(method).as_ref() == Some(&id))
            .map(|method| (id, method)),
        None => id_of(entry).map(|id| (id, entry)),
    });
    let mut keys = Vec::new();
    for (id, method) in methods {
        if is_ml_dsa_87(method).await {
            keys.push(id);
        }
    }
    keys
}

async fn is_ml_dsa_87(method: &Value) -> bool {
    let Some(key) = method
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        // Shorter text cannot hold the key.
        .filter(|key| key.len() > PUBLIC_KEY_LEN)
    else {
        return false;
    };
    IS_ML_DSA_87
        .get_with_by_ref(key, async {
            multibase::decode(key).is_ok_and(|(_, key)| {
                key.strip_prefix(&MULTICODEC)
                    .is_some_and(|key| key.len() == PUBLIC_KEY_LEN)
            })
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::comm::didcomm::client::tests::{ml_dsa_87_of, paired};
    use crate::identity::didcomm_signing::ControlKeyAlgorithm::{Ed25519, MlDsa87};
    use affinidi_tdk_common::secrets_resolver::secrets::Secret;
    use serde_json::json;

    fn did(client: &DIDCommClient) -> String {
        client
            .profile()
            .inner
            .did
            .clone()
    }

    /// Sends a message addressed to `to` from `sender` to `receiver`, signed by `sign_by`, and
    /// returns what `receiver` unpacks.
    async fn deliver(
        sender: &DIDCommClient,
        receiver: &DIDCommClient,
        to: Option<String>,
        sign_by: Option<&str>,
    ) -> (Message, UnpackMetadata) {
        let mut message = Message::build("id-1".to_string(), "https://example.com/test".to_string(), json!({}))
            .from(did(sender))
            .finalize();
        message.to = to.map(|to| vec![to]);
        let (packed, _) = sender
            .atm()
            .pack_encrypted(&message, &did(receiver), Some(&did(sender)), sign_by)
            .await
            .unwrap();
        receiver
            .atm()
            .unpack(&packed)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_peer_that_publishes_an_ml_dsa_87_key_must_sign() {
        let (sender, receiver, _storage) = paired(MlDsa87, Ed25519).await;
        let kid = format!("{}#{}", did(&sender), crate::identity::didcomm_signing::ML_DSA_87_FRAGMENT);
        let to = Some(did(&receiver));

        let (message, metadata) = deliver(&sender, &receiver, to.clone(), Some(&kid)).await;
        assert!(!refuses_when(true, "test", &receiver, &message, &metadata, None).await);

        let (message, metadata) = deliver(&sender, &receiver, to, None).await;
        assert!(refuses_when(true, "test", &receiver, &message, &metadata, None).await);
        assert!(
            !refuses_when(false, "test", &receiver, &message, &metadata, None).await,
            "only logged until the setting is on"
        );
    }

    #[tokio::test]
    async fn a_signature_with_the_peers_ed25519_key_is_not_enough() {
        let (sender, receiver, _storage) = paired(MlDsa87, Ed25519).await;
        let kid = format!("{}#key-1", did(&sender));

        let (message, metadata) = deliver(&sender, &receiver, Some(did(&receiver)), Some(&kid)).await;

        assert_eq!(metadata.signers, vec![kid]);
        assert!(refuses_when(true, "test", &receiver, &message, &metadata, None).await);
    }

    #[tokio::test]
    async fn a_signed_message_must_be_addressed_to_the_receiver() {
        let (sender, receiver, _storage) = paired(MlDsa87, Ed25519).await;
        let kid = format!("{}#{}", did(&sender), crate::identity::didcomm_signing::ML_DSA_87_FRAGMENT);

        for to in [None, Some("did:web:other.example.com".to_string())] {
            let (message, metadata) = deliver(&sender, &receiver, to.clone(), Some(&kid)).await;
            assert!(refuses_when(true, "test", &receiver, &message, &metadata, None).await, "{to:?}");
        }
    }

    #[tokio::test]
    async fn a_reply_must_come_from_the_gateway_that_was_asked() {
        let (sender, receiver, _storage) = paired(Ed25519, Ed25519).await;
        let (message, metadata) = deliver(&sender, &receiver, Some(did(&receiver)), None).await;

        let asked = did(&sender);
        assert!(!refuses_when(true, "test", &receiver, &message, &metadata, Some(&asked)).await);
        let other = "did:web:other.example.com";
        assert!(refuses_when(true, "test", &receiver, &message, &metadata, Some(other)).await);
        assert!(!refuses_when(false, "test", &receiver, &message, &metadata, Some(other)).await);
    }

    #[tokio::test]
    async fn a_from_with_a_fragment_does_not_avoid_the_check() {
        let (sender, receiver, _storage) = paired(MlDsa87, Ed25519).await;
        let (mut message, metadata) = deliver(&sender, &receiver, Some(did(&receiver)), None).await;
        message.from = Some(format!("{}#x", did(&sender)));

        let asked = did(&sender);
        assert!(refuses_when(true, "test", &receiver, &message, &metadata, Some(&asked)).await);
    }

    #[tokio::test]
    async fn a_peer_without_an_ml_dsa_87_key_may_send_unsigned() {
        let (sender, receiver, _storage) = paired(Ed25519, MlDsa87).await;

        let (message, metadata) = deliver(&sender, &receiver, Some(did(&receiver)), None).await;

        assert!(!refuses_when(true, "test", &receiver, &message, &metadata, None).await);
    }

    #[tokio::test]
    async fn a_peer_whose_document_does_not_resolve_is_refused() {
        let (sender, receiver, _storage) = paired(MlDsa87, Ed25519).await;
        let (message, mut metadata) = deliver(&sender, &receiver, Some(did(&receiver)), None).await;
        metadata.encrypted_from_kid = Some("did:unknown:peer#key-1".to_string());

        assert!(refuses_when(true, "test", &receiver, &message, &metadata, None).await);
    }

    #[tokio::test]
    async fn only_ml_dsa_87_authentication_keys_count() {
        let did = "did:web:peer.example.com";
        let ml_dsa_87 = ml_dsa_87_of(did)
            .get_public_keymultibase()
            .unwrap();
        let ed25519 = Secret::generate_ed25519(None, None)
            .get_public_keymultibase()
            .unwrap();
        let method = |id: &str, key: &str| json!({ "id": id, "type": "Multikey", "publicKeyMultibase": key });
        let document = json!({
            "id": did,
            "verificationMethod": [
                method("#relative", &ml_dsa_87),
                method(&format!("{did}#ed25519"), &ed25519),
                method(&format!("{did}#assertion-only"), &ml_dsa_87),
            ],
            "authentication": [
                format!("{did}#relative"),
                "#ed25519",
                "#missing",
                method("#embedded", &ml_dsa_87),
            ],
            "assertionMethod": ["#assertion-only"],
        });

        assert_eq!(
            ml_dsa_87_authentication_keys(&document, did).await,
            vec![format!("{did}#relative"), format!("{did}#embedded")]
        );
        assert!(
            ml_dsa_87_authentication_keys(&json!({}), did)
                .await
                .is_empty()
        );
    }
}
