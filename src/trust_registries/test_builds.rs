//! Test-only stand-in for building a trust registry client: a registry ID or
//! registry DID with installed outcomes gets them in order, the last one
//! repeating, and connects an offline client instead of a mediator session.
//! A registry ID with scripted replies answers each request sent over its
//! connection with them in the same way, and keeps the messages it was sent.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::sync::Notify;

use super::communication::BuildClients;
use crate::comm::didcomm::client::DIDCommClient;

#[derive(Clone)]
pub(crate) enum Outcome {
    Connect,
    Fail(String),
    /// Wait until the gate is notified, then connect.
    Hold(Arc<Notify>),
    /// Create the client, notify the gate, then never finish.
    Stall(Arc<Notify>),
    /// Wait until the gate is notified, then fail.
    HoldThenFail(Arc<Notify>, String),
}

struct Installed {
    outcomes: std::sync::Mutex<VecDeque<Outcome>>,
    calls: AtomicU32,
    shutdowns: AtomicU32,
}

fn installed() -> &'static dashmap::DashMap<String, Arc<Installed>> {
    static INSTALLED: std::sync::OnceLock<dashmap::DashMap<String, Arc<Installed>>> = std::sync::OnceLock::new();
    INSTALLED.get_or_init(dashmap::DashMap::new)
}

pub(crate) fn install(
    key: &str,
    outcomes: Vec<Outcome>,
) {
    installed().insert(
        key.to_string(),
        Arc::new(Installed {
            outcomes: std::sync::Mutex::new(outcomes.into()),
            calls: AtomicU32::new(0),
            shutdowns: AtomicU32::new(0),
        }),
    );
}

pub(crate) fn calls(key: &str) -> u32 {
    installed()
        .get(key)
        .map_or(0, |installed| {
            installed
                .calls
                .load(Ordering::SeqCst)
        })
}

/// How many times a build for `key` shut down clients it had not installed.
pub(crate) fn shutdowns(key: &str) -> u32 {
    installed()
        .get(key)
        .map_or(0, |installed| {
            installed
                .shutdowns
                .load(Ordering::SeqCst)
        })
}

pub(super) fn record_shutdown(key: &str) {
    if let Some(installed) = installed().get(key) {
        installed
            .shutdowns
            .fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) async fn offline_client() -> DIDCommClient {
    DIDCommClient::new("did:example:gateway".to_string(), Vec::new(), None, None)
        .await
        .expect("a client without a mediator builds offline")
}

pub(super) async fn run(
    key: &str,
    clients: &BuildClients,
) -> Option<Result<DIDCommClient, String>> {
    let installed = installed()
        .get(key)
        .map(|installed| Arc::clone(&installed))?;
    installed
        .calls
        .fetch_add(1, Ordering::SeqCst);
    let outcome = {
        let mut outcomes = installed
            .outcomes
            .lock()
            .expect("outcomes lock");
        if outcomes.len() > 1 {
            outcomes.pop_front()
        } else {
            outcomes.front().cloned()
        }
    }?;
    let connect = || async {
        let client = offline_client().await;
        clients.hold(&client);
        client
    };
    match outcome {
        Outcome::Connect => Some(Ok(connect().await)),
        Outcome::Fail(reason) => Some(Err(reason)),
        Outcome::Hold(gate) => {
            gate.notified().await;
            Some(Ok(connect().await))
        }
        Outcome::HoldThenFail(gate, reason) => {
            gate.notified().await;
            Some(Err(reason))
        }
        Outcome::Stall(held) => {
            let _client = connect().await;
            held.notify_one();
            std::future::pending().await
        }
    }
}

struct Scripted {
    replies: std::sync::Mutex<VecDeque<crate::comm::didcomm::trust_registry::PollResult>>,
    sent: std::sync::Mutex<Vec<affinidi_messaging_didcomm::Message>>,
}

fn scripted() -> &'static dashmap::DashMap<String, Arc<Scripted>> {
    static SCRIPTED: std::sync::OnceLock<dashmap::DashMap<String, Arc<Scripted>>> = std::sync::OnceLock::new();
    SCRIPTED.get_or_init(dashmap::DashMap::new)
}

/// Answer each request sent to the registry `key` with the next of `replies`,
/// each a DIDComm message type and body, the last one repeating.
pub(crate) fn script_replies(
    key: &str,
    replies: Vec<(&str, serde_json::Value)>,
) {
    let replies = replies
        .into_iter()
        .map(|(msg_type, body)| crate::comm::didcomm::trust_registry::PollResult {
            msg_type: msg_type.to_string(),
            body,
            from_mediator: false,
        })
        .collect();
    scripted().insert(
        key.to_string(),
        Arc::new(Scripted {
            replies: std::sync::Mutex::new(replies),
            sent: std::sync::Mutex::new(Vec::new()),
        }),
    );
}

/// The messages sent to the registry `key` while it had scripted replies.
pub(crate) fn sent(key: &str) -> Vec<affinidi_messaging_didcomm::Message> {
    scripted()
        .get(key)
        .map(|scripted| {
            scripted
                .sent
                .lock()
                .expect("sent lock")
                .clone()
        })
        .unwrap_or_default()
}

pub(super) fn reply_to(
    key: &str,
    message: &affinidi_messaging_didcomm::Message,
) -> Option<crate::comm::didcomm::trust_registry::PollResult> {
    let scripted = scripted()
        .get(key)
        .map(|scripted| Arc::clone(&scripted))?;
    scripted
        .sent
        .lock()
        .expect("sent lock")
        .push(message.clone());
    let mut replies = scripted
        .replies
        .lock()
        .expect("replies lock");
    if replies.len() > 1 {
        replies.pop_front()
    } else {
        replies.front().cloned()
    }
}

pub(crate) fn admin_did_signer(did: &str) -> super::transport::AdminDidSigner {
    let mut key = affinidi_tdk_common::secrets_resolver::secrets::Secret::generate_ed25519(None, None);
    key.id = format!("{did}#key-1");
    super::transport::AdminDidSigner::from_secrets(did, std::slice::from_ref(&key)).expect("an Ed25519 key-1 signs")
}

/// A did:peer whose one DIDComm service lists `endpoint`, as a mediator's would.
pub(crate) fn peer_did_with_endpoint(endpoint: &str) -> String {
    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint};
    use affinidi_tdk_common::secrets_resolver::secrets::Secret;
    let key = Secret::generate_ed25519(None, None);
    let keys = vec![PeerCreateKey::from_multibase(
        PeerKeyPurpose::Verification,
        key.get_public_keymultibase()
            .expect("an Ed25519 key has a multibase form"),
    )];
    let services = vec![PeerService {
        id: None,
        type_: "dm".into(),
        endpoint: PeerServiceEndpoint::Uri(endpoint.to_string()),
    }];
    DID::generate_peer(&keys, Some(&services))
        .expect("a did:peer generates")
        .0
        .to_string()
}
