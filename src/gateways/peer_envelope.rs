//! The DIDComm envelope each peer last used: hybrid post-quantum or classical.
//!
//! A peer that has sent the hybrid envelope once is expected to keep sending it. A classical
//! message from such a peer is a downgrade: a stripped `accept`, a misconfigured peer, or an
//! attacker relaying classical traffic. It is alerted on and, with
//! `did.refuse_didcomm_downgrade`, refused. The record is sticky: only a new peer DID resets it.

use std::sync::{Arc, OnceLock};

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{error, warn};

use crate::storage::filesystem::{StorableEntity, StorageBackend, cached_storage};

/// The envelope a message arrived in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Envelope {
    PostQuantum,
    Classical,
}

/// What the gateway knows of one peer's envelopes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerEnvelope {
    /// SHA-256 of [`Self::peer_did`], so a DID never becomes a file name.
    pub id: String,
    pub peer_did: String,
    pub last_envelope: Envelope,
    /// When the peer first sent the hybrid envelope; never cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum_since: Option<DateTime<Utc>>,
    /// Classical messages received after [`Self::post_quantum_since`].
    #[serde(default)]
    pub downgrades: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_downgrade_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl StorableEntity for PeerEnvelope {
    fn id(&self) -> &str {
        &self.id
    }
}

/// How one message changed a peer's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    /// Same envelope as last time: nothing to store.
    Unchanged,
    /// First message, or an upgrade to the hybrid envelope.
    Recorded,
    /// Classical from a peer that has sent the hybrid envelope; `first` when the previous
    /// message was still post-quantum.
    Downgrade { first: bool },
}

impl PeerEnvelope {
    /// The record after `peer_did` sent a message in `envelope` at `now`, and what changed.
    pub fn apply(
        previous: Option<&PeerEnvelope>,
        peer_did: &str,
        envelope: Envelope,
        now: DateTime<Utc>,
    ) -> (PeerEnvelope, Observation) {
        let Some(previous) = previous else {
            let record = PeerEnvelope {
                id: record_id(peer_did),
                peer_did: peer_did.to_string(),
                last_envelope: envelope,
                post_quantum_since: (envelope == Envelope::PostQuantum).then_some(now),
                downgrades: 0,
                last_downgrade_at: None,
                updated_at: now,
            };
            return (record, Observation::Recorded);
        };
        let mut record = previous.clone();
        let observation = match (envelope, previous.post_quantum_since) {
            (Envelope::Classical, Some(_)) => {
                record.downgrades = record
                    .downgrades
                    .saturating_add(1);
                record.last_downgrade_at = Some(now);
                Observation::Downgrade {
                    first: previous.last_envelope == Envelope::PostQuantum,
                }
            }
            _ if previous.last_envelope == envelope => return (record, Observation::Unchanged),
            (Envelope::PostQuantum, since) => {
                record.post_quantum_since = since.or(Some(now));
                Observation::Recorded
            }
            (Envelope::Classical, None) => Observation::Recorded,
        };
        record.last_envelope = envelope;
        record.updated_at = now;
        (record, observation)
    }
}

/// The file name a peer's record is stored under.
fn record_id(peer_did: &str) -> String {
    hex::encode(Sha256::digest(peer_did.as_bytes()))
}

/// The peer DID a message is from: its `from` without a fragment.
fn peer_did_of(from: &str) -> &str {
    from.split_once('#')
        .map_or(from, |(did, _)| did)
}

/// The stored envelope records and the downgrade policy.
pub struct PeerEnvelopeStore {
    storage: Box<dyn StorageBackend<PeerEnvelope>>,
    refuse_downgrade: bool,
    // Serialises read-modify-write so concurrent listeners don't lose a downgrade count.
    write: tokio::sync::Mutex<()>,
}

impl PeerEnvelopeStore {
    pub async fn new(
        storage_dir: std::path::PathBuf,
        refuse_downgrade: bool,
    ) -> Result<Self> {
        Ok(Self {
            storage: cached_storage(storage_dir, "peer_envelope").await?,
            refuse_downgrade,
            write: tokio::sync::Mutex::new(()),
        })
    }

    /// Records the envelope of an authenticated, encrypted message from `from` and returns what
    /// changed.
    pub async fn observe(
        &self,
        from: &str,
        post_quantum: bool,
    ) -> Result<Observation> {
        let peer_did = peer_did_of(from);
        let envelope = if post_quantum {
            Envelope::PostQuantum
        } else {
            Envelope::Classical
        };
        let _guard = self.write.lock().await;
        let previous = self
            .storage
            .get(&record_id(peer_did))
            .await?;
        let (record, observation) = PeerEnvelope::apply(previous.as_ref(), peer_did, envelope, Utc::now());
        if observation != Observation::Unchanged {
            self.storage
                .save(&record)
                .await?;
        }
        Ok(observation)
    }

    /// The record for `peer_did`, if a message from it has been seen.
    pub async fn get(
        &self,
        peer_did: &str,
    ) -> Result<Option<PeerEnvelope>> {
        self.storage
            .get(&record_id(peer_did_of(peer_did)))
            .await
    }

    pub fn refuses_downgrade(&self) -> bool {
        self.refuse_downgrade
    }
}

static STORE: OnceLock<Arc<PeerEnvelopeStore>> = OnceLock::new();

/// Install the process-wide store. Called once at startup.
pub fn init(store: Arc<PeerEnvelopeStore>) {
    let _ = STORE.set(store);
}

/// The process-wide store, once [`init`] has run.
pub fn global() -> Option<Arc<PeerEnvelopeStore>> {
    STORE.get().cloned()
}

/// Records an inbound message's envelope, alerting on a downgrade. Returns whether the message
/// must be refused. Only an encrypted message whose sender the envelope authenticates counts:
/// anyone can send an anonymous classical message in a peer's name.
pub async fn check_inbound(
    connection_point: &str,
    from: Option<&str>,
    encrypted: bool,
    authenticated: bool,
    post_quantum: bool,
) -> bool {
    let (Some(store), Some(from), true, true) = (global(), from, encrypted, authenticated) else {
        return false;
    };
    let observation = match store
        .observe(from, post_quantum)
        .await
    {
        Ok(observation) => observation,
        Err(e) => {
            error!(connection_point, peer = from, error = %e, "Recording the DIDComm envelope of a peer failed");
            return false;
        }
    };
    let Observation::Downgrade { first } = observation else {
        return false;
    };
    let refused = store.refuses_downgrade();
    warn!(
        connection_point,
        peer = from,
        refused,
        "DIDComm downgrade: a classical message from a peer that has used the post-quantum envelope"
    );
    if first {
        alert(connection_point, peer_did_of(from), refused).await;
    }
    refused
}

async fn alert(
    connection_point: &str,
    peer_did: &str,
    refused: bool,
) {
    use crate::integrations::NotificationStore as _;

    let Some(notifications) = crate::gateways::connection_points::message_processor::notification_store() else {
        return;
    };
    let action = if refused {
        "The message was refused (did.refuse_didcomm_downgrade)."
    } else {
        "The message was accepted; set did.refuse_didcomm_downgrade to refuse such messages."
    };
    let notification = crate::integrations::Notification::new(
        crate::integrations::types::NotificationType::System,
        "DIDComm downgrade from a peer".to_string(),
        format!(
            "Connection point '{connection_point}' received a classical DIDComm message from {peer_did}, which has \
             sent post-quantum messages before. {action}"
        ),
        serde_json::json!({ "peer_did": peer_did, "connection_point": connection_point, "refused": refused }),
    );
    if let Err(e) = notifications
        .create(&notification)
        .await
    {
        error!(error = %e, "Recording the DIDComm downgrade notification failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: &str = "did:web:peer.example.com";

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(seconds, 0).unwrap()
    }

    fn after(envelopes: &[Envelope]) -> (PeerEnvelope, Observation) {
        let mut state = None;
        let mut last = Observation::Unchanged;
        for (i, envelope) in envelopes.iter().enumerate() {
            let (record, observation) = PeerEnvelope::apply(state.as_ref(), PEER, *envelope, at(i as i64));
            state = Some(record);
            last = observation;
        }
        (state.unwrap(), last)
    }

    #[test]
    fn a_classical_peer_is_never_a_downgrade() {
        let (record, observation) = after(&[Envelope::Classical, Envelope::Classical]);

        assert_eq!(observation, Observation::Unchanged);
        assert_eq!(record.post_quantum_since, None);
        assert_eq!(record.downgrades, 0);
    }

    #[test]
    fn an_upgrade_is_recorded_and_not_a_downgrade() {
        let (record, observation) = after(&[Envelope::Classical, Envelope::PostQuantum]);

        assert_eq!(observation, Observation::Recorded);
        assert_eq!(record.post_quantum_since, Some(at(1)));
    }

    #[test]
    fn a_classical_message_after_a_post_quantum_one_is_a_first_downgrade() {
        let (record, observation) = after(&[Envelope::PostQuantum, Envelope::PostQuantum, Envelope::Classical]);

        assert_eq!(observation, Observation::Downgrade { first: true });
        assert_eq!(record.last_envelope, Envelope::Classical);
        assert_eq!(record.downgrades, 1);
        assert_eq!(record.last_downgrade_at, Some(at(2)));
        assert_eq!(record.post_quantum_since, Some(at(0)));
    }

    #[test]
    fn every_later_classical_message_stays_a_downgrade_and_only_the_first_alerts() {
        let (record, observation) = after(&[Envelope::PostQuantum, Envelope::Classical, Envelope::Classical]);

        assert_eq!(observation, Observation::Downgrade { first: false });
        assert_eq!(record.downgrades, 2);
    }

    #[test]
    fn a_return_to_post_quantum_keeps_the_downgrade_history() {
        let (record, observation) = after(&[Envelope::PostQuantum, Envelope::Classical, Envelope::PostQuantum]);

        assert_eq!(observation, Observation::Recorded);
        assert_eq!(record.downgrades, 1);
        assert_eq!(record.post_quantum_since, Some(at(0)));
    }

    #[test]
    fn a_record_is_named_by_the_hash_of_the_peer_did_without_its_fragment() {
        assert_eq!(peer_did_of("did:web:peer.example.com#key-2"), PEER);
        let id = record_id(PEER);
        assert_eq!(id.len(), 64);
        assert!(!id.contains(':'));
    }

    #[tokio::test]
    async fn the_store_persists_a_downgrade_and_reloads_it() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();

        assert_eq!(
            store
                .observe(&format!("{PEER}#key-2"), true)
                .await
                .unwrap(),
            Observation::Recorded
        );
        assert_eq!(
            store
                .observe(PEER, true)
                .await
                .unwrap(),
            Observation::Unchanged
        );
        assert_eq!(
            store
                .observe(PEER, false)
                .await
                .unwrap(),
            Observation::Downgrade { first: true }
        );

        let reopened = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();
        let record = reopened
            .get(PEER)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.downgrades, 1);
        assert_eq!(record.last_envelope, Envelope::Classical);
        assert!(reopened.refuses_downgrade());
    }
}
