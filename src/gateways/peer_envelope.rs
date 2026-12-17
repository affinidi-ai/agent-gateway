//! The DIDComm envelope each peer last used toward each of the gateway's ML-KEM identities:
//! hybrid post-quantum or classical.
//!
//! A peer that has sent the hybrid envelope to an identity that publishes ML-KEM keys is
//! expected to keep sending it there. A classical message on that pair is a downgrade: a
//! stripped `accept`, a misconfigured peer, or an attacker relaying classical traffic. It is
//! alerted on and, with `did.refuse_didcomm_downgrade`, refused. The record is sticky: only a new
//! peer or receiving DID starts a new one. A classical message to an identity without ML-KEM
//! keys is never a downgrade and is not recorded. Nor is one during the grace after an identity
//! starts publishing ML-KEM keys, while peers may still encrypt to its cached classical document.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use affinidi_messaging_sdk::messages::compat::UnpackMetadata;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{error, warn};

use crate::storage::filesystem::{CachedFilesystemStorage, StorableEntity, cached_filesystem_storage};

/// The most peer and identity pairs recorded; a new pair beyond it is not tracked.
pub const MAX_PEER_ENVELOPE_RECORDS: usize = 10_000;

/// The least time between two administrator alerts for one pair.
const ALERT_INTERVAL: chrono::Duration = chrono::Duration::hours(1);

/// The longest sender DID shown in a notification's text.
const NOTIFICATION_DID_CHARS: usize = 50;

/// The longest sender DID kept in notification metadata and log fields.
const RECORDED_DID_CHARS: usize = 256;

/// The envelope a message arrived in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Envelope {
    PostQuantum,
    Classical,
}

/// What the gateway knows of one peer's envelopes toward one of its identities.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerEnvelope {
    /// SHA-256 of [`Self::peer_did`] and [`Self::recipient_did`], so a DID never becomes a file
    /// name.
    pub id: String,
    pub peer_did: String,
    /// The gateway identity the peer wrote to.
    pub recipient_did: String,
    pub last_envelope: Envelope,
    /// When the peer first sent the hybrid envelope; never cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum_since: Option<DateTime<Utc>>,
    /// Classical messages received after [`Self::post_quantum_since`].
    #[serde(default)]
    pub downgrades: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_downgrade_at: Option<DateTime<Utc>>,
    /// Whether the administrators were last told a downgrade was refused; `None` until they are
    /// alerted. Kept when the peer returns to the hybrid envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerted_refused: Option<bool>,
    /// When the administrators were last alerted to a downgrade on this pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_alerted_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl StorableEntity for PeerEnvelope {
    fn id(&self) -> &str {
        &self.id
    }
}

/// How one message changed a pair's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    /// Nothing to store: the same envelope as last time, or a classical message from a peer
    /// never seen post-quantum.
    Unchanged,
    /// The first post-quantum message, or a return to the hybrid envelope.
    Recorded,
    /// Classical from a peer that has sent the hybrid envelope; `alert` when the administrators
    /// were not told with the current refusal policy, or not within the last [`ALERT_INTERVAL`].
    Downgrade { alert: bool },
}

impl PeerEnvelope {
    /// The record after `peer_did` sent `recipient_did` a message in `envelope` at `now`, while
    /// downgrades are `refused` or not, and what changed. `None` while there is nothing worth
    /// recording.
    pub fn apply(
        previous: Option<&PeerEnvelope>,
        peer_did: &str,
        recipient_did: &str,
        envelope: Envelope,
        refused: bool,
        now: DateTime<Utc>,
    ) -> (Option<PeerEnvelope>, Observation) {
        let Some(previous) = previous else {
            if envelope == Envelope::Classical {
                return (None, Observation::Unchanged);
            }
            let record = PeerEnvelope {
                id: record_id(peer_did, recipient_did),
                peer_did: peer_did.to_string(),
                recipient_did: recipient_did.to_string(),
                last_envelope: envelope,
                post_quantum_since: Some(now),
                downgrades: 0,
                last_downgrade_at: None,
                alerted_refused: None,
                last_alerted_at: None,
                updated_at: now,
            };
            return (Some(record), Observation::Recorded);
        };
        let mut record = previous.clone();
        let observation = match envelope {
            Envelope::Classical => {
                record.downgrades = record
                    .downgrades
                    .saturating_add(1);
                record.last_downgrade_at = Some(now);
                let alert = previous.alerted_refused != Some(refused)
                    || previous
                        .last_alerted_at
                        .is_none_or(|at| now - at >= ALERT_INTERVAL);
                if alert {
                    record.alerted_refused = Some(refused);
                    record.last_alerted_at = Some(now);
                }
                Observation::Downgrade { alert }
            }
            Envelope::PostQuantum if previous.last_envelope == envelope => {
                return (Some(record), Observation::Unchanged);
            }
            Envelope::PostQuantum => {
                record.post_quantum_since = previous
                    .post_quantum_since
                    .or(Some(now));
                Observation::Recorded
            }
        };
        record.last_envelope = envelope;
        record.updated_at = now;
        (Some(record), observation)
    }
}

/// The file name a pair's record is stored under.
fn record_id(
    peer_did: &str,
    recipient_did: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(peer_did.as_bytes());
    hasher.update([0]);
    hasher.update(recipient_did.as_bytes());
    hex::encode(hasher.finalize())
}

/// `did` cut to at most `max` characters.
fn capped(
    did: &str,
    max: usize,
) -> &str {
    did.char_indices()
        .nth(max)
        .map_or(did, |(end, _)| &did[..end])
}

/// When one of the gateway's identities started publishing ML-KEM keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlKemKeysAdded {
    /// SHA-256 of [`Self::did`].
    pub id: String,
    pub did: String,
    pub added_at: DateTime<Utc>,
}

impl StorableEntity for MlKemKeysAdded {
    fn id(&self) -> &str {
        &self.id
    }
}

fn keys_added_id(did: &str) -> String {
    hex::encode(Sha256::digest(did.as_bytes()))
}

/// The DID of a key id: the part before any fragment.
fn did_of(kid: &str) -> &str {
    kid.split_once('#')
        .map_or(kid, |(did, _)| did)
}

/// The stored envelope records and the downgrade policy.
pub struct PeerEnvelopeStore {
    // Read from the cache only: a miss, as for every classical-only peer, must not rescan disk.
    storage: CachedFilesystemStorage<PeerEnvelope>,
    keys_added: CachedFilesystemStorage<MlKemKeysAdded>,
    // How long after an identity adds ML-KEM keys its peers' classical messages are expected.
    grace: chrono::Duration,
    refuse_downgrade: bool,
    max_records: usize,
    records: AtomicUsize,
    warned_full: AtomicBool,
    // Serialises read-modify-write so concurrent listeners don't lose a downgrade count.
    write: tokio::sync::Mutex<()>,
}

impl PeerEnvelopeStore {
    pub async fn new(
        storage_dir: std::path::PathBuf,
        refuse_downgrade: bool,
    ) -> Result<Self> {
        Self::with_capacity(storage_dir, refuse_downgrade, MAX_PEER_ENVELOPE_RECORDS).await
    }

    async fn with_capacity(
        storage_dir: std::path::PathBuf,
        refuse_downgrade: bool,
        max_records: usize,
    ) -> Result<Self> {
        let keys_added = cached_filesystem_storage(storage_dir.join("ml_kem_keys_added"), "ml_kem_keys_added").await?;
        let storage = cached_filesystem_storage(storage_dir, "peer_envelope").await?;
        let records = storage
            .list_all()
            .await?
            .len();
        Ok(Self {
            storage,
            keys_added,
            grace: chrono::Duration::seconds(crate::gateways::did_cache::peer_did_cache_secs(0)),
            refuse_downgrade,
            max_records,
            records: AtomicUsize::new(records),
            warned_full: AtomicBool::new(false),
            write: tokio::sync::Mutex::new(()),
        })
    }

    /// Records the envelope of an authenticated, encrypted message from `peer_did` to
    /// `recipient_did`, one of the gateway's ML-KEM identities, and returns what changed.
    pub async fn observe(
        &self,
        peer_did: &str,
        recipient_did: &str,
        post_quantum: bool,
    ) -> Result<Observation> {
        let envelope = if post_quantum {
            Envelope::PostQuantum
        } else {
            Envelope::Classical
        };
        if !post_quantum && self.in_grace(recipient_did, Utc::now()) {
            return Ok(Observation::Unchanged);
        }
        let id = record_id(peer_did, recipient_did);
        let unchanged = |previous: Option<&PeerEnvelope>| {
            PeerEnvelope::apply(previous, peer_did, recipient_did, envelope, self.refuse_downgrade, Utc::now()).1
                == Observation::Unchanged
        };
        if unchanged(
            self.storage
                .get_cached(&id)
                .as_ref(),
        ) {
            return Ok(Observation::Unchanged);
        }
        let _guard = self.write.lock().await;
        let previous = self.storage.get_cached(&id);
        let (record, observation) = PeerEnvelope::apply(
            previous.as_ref(),
            peer_did,
            recipient_did,
            envelope,
            self.refuse_downgrade,
            Utc::now(),
        );
        let Some(record) = record.filter(|_| observation != Observation::Unchanged) else {
            return Ok(observation);
        };
        if previous.is_none()
            && self
                .records
                .load(Ordering::Relaxed)
                >= self.max_records
        {
            if !self
                .warned_full
                .swap(true, Ordering::Relaxed)
            {
                warn!(
                    max = self.max_records,
                    "The DIDComm peer envelope store is full; new peers are not checked for downgrades"
                );
            }
            return Ok(Observation::Unchanged);
        }
        self.storage
            .save(&record)
            .await?;
        if previous.is_none() {
            self.records
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(observation)
    }

    /// The record of what `peer_did` sent `recipient_did`, if it has sent the hybrid envelope.
    pub fn get(
        &self,
        peer_did: &str,
        recipient_did: &str,
    ) -> Option<PeerEnvelope> {
        self.storage
            .get_cached(&record_id(did_of(peer_did), did_of(recipient_did)))
    }

    /// Records that `did` started publishing ML-KEM keys at `added_at`: until its peers' DID
    /// caches expire, their classical messages to it are not downgrades.
    pub async fn ml_kem_keys_added(
        &self,
        did: &str,
        added_at: DateTime<Utc>,
    ) -> Result<()> {
        self.keys_added
            .save(&MlKemKeysAdded {
                id: keys_added_id(did),
                did: did.to_string(),
                added_at,
            })
            .await
    }

    /// When `did` started publishing ML-KEM keys, if recorded.
    pub fn keys_added_at(
        &self,
        did: &str,
    ) -> Option<DateTime<Utc>> {
        self.keys_added
            .get_cached(&keys_added_id(did))
            .map(|added| added.added_at)
    }

    /// Whether `did`'s start of publishing ML-KEM keys is recorded.
    pub fn has_keys_added(
        &self,
        did: &str,
    ) -> bool {
        self.keys_added_at(did)
            .is_some()
    }

    /// Lets a peer's classical messages through for `seconds` after an ML-KEM update; see
    /// [`crate::gateways::did_cache::peer_did_cache_secs`].
    pub fn with_peer_cache_seconds(
        mut self,
        seconds: i64,
    ) -> Self {
        self.grace = chrono::Duration::seconds(seconds);
        self
    }

    fn in_grace(
        &self,
        recipient_did: &str,
        now: DateTime<Utc>,
    ) -> bool {
        self.keys_added
            .get_cached(&keys_added_id(recipient_did))
            .is_some_and(|added| now < added.added_at + self.grace)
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

/// The authenticated sender and the receiving identity of an inbound message, when it was
/// encrypted to `ml_kem_identity`. Only an encrypted message whose sender the envelope
/// authenticates counts: anyone can send an anonymous classical message in a peer's name.
fn sender_and_recipient<'a>(
    metadata: &'a UnpackMetadata,
    ml_kem_identity: &str,
) -> Option<(&'a str, &'a str)> {
    if !(metadata.encrypted && metadata.authenticated) {
        return None;
    }
    let sender = did_of(
        metadata
            .encrypted_from_kid
            .as_deref()?,
    );
    let recipient = did_of(
        metadata
            .encrypted_to_kids
            .last()?,
    );
    (recipient == did_of(ml_kem_identity)).then_some((sender, recipient))
}

/// Records an inbound message's envelope, alerting on a downgrade, and returns whether the
/// message must be refused. `ml_kem_identity` is the receiving DID when it publishes ML-KEM
/// keys; without it nothing is expected to be post-quantum. `receiver` names the receiving
/// connection in logs and the alert, e.g. `Connection point 'acme'`. `admitted` says whether the
/// authenticated sender DID is a known peer of the receiver (on its peer list, or the trust
/// registry); only known peers are recorded, and only their post-quantum messages refresh a cached
/// classical document of theirs
/// (see [`crate::gateways::peer_document`]).
pub async fn check_inbound(
    receiver: &str,
    metadata: &UnpackMetadata,
    ml_kem_identity: Option<&str>,
    admitted: impl FnOnce(&str) -> bool,
) -> bool {
    check_inbound_in(global().as_deref(), receiver, metadata, ml_kem_identity, admitted).await
}

/// [`check_inbound`] for a reply to a message sent to `peer_did`: only a reply that peer
/// authenticated, and `admitted` accepts, is recorded.
pub async fn check_reply(
    receiver: &str,
    metadata: &UnpackMetadata,
    ml_kem_identity: Option<&str>,
    peer_did: &str,
    admitted: impl FnOnce(&str) -> bool,
) -> bool {
    check_reply_in(global().as_deref(), receiver, metadata, ml_kem_identity, peer_did, admitted).await
}

async fn check_reply_in(
    store: Option<&PeerEnvelopeStore>,
    receiver: &str,
    metadata: &UnpackMetadata,
    ml_kem_identity: Option<&str>,
    peer_did: &str,
    admitted: impl FnOnce(&str) -> bool,
) -> bool {
    check_inbound_in(store, receiver, metadata, ml_kem_identity, |sender| {
        sender == did_of(peer_did) && admitted(sender)
    })
    .await
}

async fn check_inbound_in(
    store: Option<&PeerEnvelopeStore>,
    receiver: &str,
    metadata: &UnpackMetadata,
    ml_kem_identity: Option<&str>,
    admitted: impl FnOnce(&str) -> bool,
) -> bool {
    let Some(ml_kem_identity) = ml_kem_identity else {
        return false;
    };
    let Some((peer_did, recipient_did)) = sender_and_recipient(metadata, ml_kem_identity) else {
        return false;
    };
    if !admitted(peer_did) {
        return false;
    }
    let post_quantum = metadata.post_quantum;
    if post_quantum {
        crate::gateways::peer_document::on_post_quantum_from(peer_did).await;
    }
    let Some(store) = store else {
        return false;
    };
    let observation = match store
        .observe(peer_did, recipient_did, post_quantum)
        .await
    {
        Ok(observation) => observation,
        Err(e) => {
            let refused = store.refuses_downgrade() && !post_quantum;
            error!(receiver, peer = capped(peer_did, RECORDED_DID_CHARS), refused, error = %e, "Recording the DIDComm envelope of a peer failed");
            return refused;
        }
    };
    let Observation::Downgrade { alert: needs_alert } = observation else {
        return false;
    };
    let refused = store.refuses_downgrade();
    warn!(
        receiver,
        peer = capped(peer_did, RECORDED_DID_CHARS),
        refused,
        "DIDComm downgrade: a classical message from a peer that has used the post-quantum envelope"
    );
    if needs_alert {
        alert(receiver, peer_did, refused).await;
    }
    refused
}

async fn alert(
    receiver: &str,
    peer_did: &str,
    refused: bool,
) {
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
            "{receiver} received a classical DIDComm message from {}, which has sent post-quantum messages \
             to it before. {action}",
            capped(peer_did, NOTIFICATION_DID_CHARS)
        ),
        serde_json::json!({ "peer_did": capped(peer_did, RECORDED_DID_CHARS), "receiver": receiver, "refused": refused }),
    );
    if let Err(e) = notifications
        .notify_administrators(&notification)
        .await
    {
        error!(error = %e, "Recording the DIDComm downgrade notification failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: &str = "did:web:peer.example.com";
    const US: &str = "did:web:us.example.com";

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(seconds, 0).unwrap()
    }

    fn after(envelopes: &[Envelope]) -> (Option<PeerEnvelope>, Observation) {
        let mut state = None;
        let mut last = Observation::Unchanged;
        for (i, envelope) in envelopes.iter().enumerate() {
            let (record, observation) = PeerEnvelope::apply(state.as_ref(), PEER, US, *envelope, false, at(i as i64));
            state = record;
            last = observation;
        }
        (state, last)
    }

    fn metadata(
        from: &str,
        to: &str,
        post_quantum: bool,
    ) -> UnpackMetadata {
        let mut metadata = UnpackMetadata::default();
        metadata.encrypted = true;
        metadata.authenticated = true;
        metadata.encrypted_from_kid = Some(format!("{from}#key-2"));
        metadata.encrypted_to_kids = vec![format!("{to}#key-2")];
        metadata.post_quantum = post_quantum;
        metadata
    }

    #[test]
    fn a_classical_peer_is_never_recorded() {
        let (record, observation) = after(&[Envelope::Classical, Envelope::Classical]);

        assert_eq!(observation, Observation::Unchanged);
        assert_eq!(record, None);
    }

    #[test]
    fn the_first_post_quantum_message_is_recorded() {
        let (record, observation) = after(&[Envelope::Classical, Envelope::PostQuantum]);

        assert_eq!(observation, Observation::Recorded);
        let record = record.unwrap();
        assert_eq!(record.post_quantum_since, Some(at(1)));
        assert_eq!(record.recipient_did, US);
    }

    #[test]
    fn a_classical_message_after_a_post_quantum_one_is_an_alerted_downgrade() {
        let (record, observation) = after(&[Envelope::PostQuantum, Envelope::PostQuantum, Envelope::Classical]);

        assert_eq!(observation, Observation::Downgrade { alert: true });
        let record = record.unwrap();
        assert_eq!(record.last_envelope, Envelope::Classical);
        assert_eq!(record.downgrades, 1);
        assert_eq!(record.last_downgrade_at, Some(at(2)));
        assert_eq!(record.post_quantum_since, Some(at(0)));
    }

    #[test]
    fn every_later_classical_message_stays_a_downgrade_and_only_the_first_alerts() {
        let (record, observation) = after(&[Envelope::PostQuantum, Envelope::Classical, Envelope::Classical]);

        assert_eq!(observation, Observation::Downgrade { alert: false });
        assert_eq!(record.unwrap().downgrades, 2);
    }

    #[test]
    fn a_downgrade_is_alerted_again_when_its_refusal_changes() {
        let (record, _) = after(&[Envelope::PostQuantum, Envelope::Classical]);
        let apply = |previous: &PeerEnvelope, refused: bool| {
            PeerEnvelope::apply(Some(previous), PEER, US, Envelope::Classical, refused, at(9))
        };

        let (refusing, observation) = apply(record.as_ref().unwrap(), true);
        assert_eq!(observation, Observation::Downgrade { alert: true }, "refusal started");
        let refusing = refusing.unwrap();
        assert_eq!(apply(&refusing, true).1, Observation::Downgrade { alert: false });
        assert_eq!(apply(&refusing, false).1, Observation::Downgrade { alert: true }, "refusal stopped");
    }

    #[test]
    fn a_pair_that_alternates_envelopes_alerts_once_an_hour() {
        let mut state = None;
        let mut alerts = 0;
        for (i, envelope) in [Envelope::PostQuantum, Envelope::Classical]
            .into_iter()
            .cycle()
            .take(20)
            .enumerate()
        {
            let (record, observation) =
                PeerEnvelope::apply(state.as_ref(), PEER, US, envelope, false, at(i as i64 * 60));
            state = record;
            if observation == (Observation::Downgrade { alert: true }) {
                alerts += 1;
            }
        }

        assert_eq!(alerts, 1);
        assert_eq!(state.unwrap().downgrades, 10, "every downgrade is still counted");
    }

    #[test]
    fn a_downgrade_is_alerted_again_after_the_interval() {
        let (record, _) = after(&[Envelope::PostQuantum, Envelope::Classical, Envelope::PostQuantum]);
        let record = record.unwrap();
        let classical = |previous: &PeerEnvelope, seconds: i64| {
            PeerEnvelope::apply(Some(previous), PEER, US, Envelope::Classical, false, at(seconds)).1
        };
        let interval = ALERT_INTERVAL.num_seconds();

        assert_eq!(classical(&record, interval), Observation::Downgrade { alert: false });
        assert_eq!(classical(&record, 1 + interval), Observation::Downgrade { alert: true });
    }

    #[test]
    fn a_record_saved_before_alerts_were_timed_loads_and_alerts() {
        let json = serde_json::json!({
            "id": "x", "peer_did": PEER, "recipient_did": US, "last_envelope": "post_quantum",
            "downgrades": 1, "alerted_refused": false, "updated_at": "2026-12-01T00:00:00Z"
        });
        let record: PeerEnvelope = serde_json::from_value(json).unwrap();

        assert_eq!(record.last_alerted_at, None);
        assert_eq!(
            PeerEnvelope::apply(Some(&record), PEER, US, Envelope::Classical, false, at(0)).1,
            Observation::Downgrade { alert: true }
        );
    }

    #[test]
    fn a_return_to_post_quantum_keeps_the_downgrade_history() {
        let (record, observation) = after(&[Envelope::PostQuantum, Envelope::Classical, Envelope::PostQuantum]);

        assert_eq!(observation, Observation::Recorded);
        let record = record.unwrap();
        assert_eq!(record.downgrades, 1);
        assert_eq!(record.post_quantum_since, Some(at(0)));
    }

    #[test]
    fn a_did_is_cut_to_a_number_of_characters() {
        assert_eq!(capped("did:web:example.com", 256), "did:web:example.com");
        assert_eq!(capped("did:web:example.com", 7), "did:web");
        assert_eq!(capped("did:web:ü.example", 9), "did:web:ü");
        assert_eq!(capped("", 3), "");
    }

    #[test]
    fn a_record_is_named_by_the_hash_of_the_peer_and_receiving_dids() {
        let id = record_id(PEER, US);
        assert_eq!(id.len(), 64);
        assert!(!id.contains(':'));
        assert_ne!(id, record_id(PEER, "did:web:other.example.com"));
    }

    #[test]
    fn only_a_message_authenticated_and_encrypted_to_the_ml_kem_identity_counts() {
        let message = metadata(PEER, US, false);
        assert_eq!(sender_and_recipient(&message, US), Some((PEER, US)));
        assert_eq!(sender_and_recipient(&message, "did:web:other.example.com"), None);

        let mut anonymous = metadata(PEER, US, false);
        anonymous.authenticated = false;
        assert_eq!(sender_and_recipient(&anonymous, US), None);
    }

    #[tokio::test]
    async fn the_store_keys_records_by_peer_and_receiving_identity_and_reloads_them() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();
        let other = "did:web:other.example.com";

        assert_eq!(
            store
                .observe(PEER, US, true)
                .await
                .unwrap(),
            Observation::Recorded
        );
        assert_eq!(
            store
                .observe(PEER, US, true)
                .await
                .unwrap(),
            Observation::Unchanged
        );
        assert_eq!(
            store
                .observe(PEER, other, false)
                .await
                .unwrap(),
            Observation::Unchanged
        );
        assert_eq!(
            store
                .observe(PEER, US, false)
                .await
                .unwrap(),
            Observation::Downgrade { alert: true }
        );

        let reopened = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();
        let record = reopened
            .get(&format!("{PEER}#key-2"), US)
            .unwrap();
        assert_eq!(record.downgrades, 1);
        assert_eq!(record.last_envelope, Envelope::Classical);
        assert_eq!(reopened.get(PEER, other), None);
        assert!(reopened.refuses_downgrade());
    }

    #[tokio::test]
    async fn a_full_store_tracks_no_new_pairs_but_keeps_checking_known_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::with_capacity(tmp.path().to_path_buf(), false, 1)
            .await
            .unwrap();
        let newcomer = "did:web:newcomer.example.com";

        assert_eq!(
            store
                .observe(PEER, US, true)
                .await
                .unwrap(),
            Observation::Recorded
        );
        assert_eq!(
            store
                .observe(newcomer, US, true)
                .await
                .unwrap(),
            Observation::Unchanged
        );
        assert_eq!(store.get(newcomer, US), None);
        assert_eq!(
            store
                .observe(PEER, US, false)
                .await
                .unwrap(),
            Observation::Downgrade { alert: true }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_save_does_not_use_up_a_place_in_the_store() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::with_capacity(tmp.path().to_path_buf(), false, 1)
            .await
            .unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let failed = store
            .observe(PEER, US, true)
            .await;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(failed.is_err());
        assert_eq!(
            store
                .observe(PEER, US, true)
                .await
                .unwrap(),
            Observation::Recorded
        );
        assert_eq!(
            store
                .get(PEER, US)
                .unwrap()
                .last_envelope,
            Envelope::PostQuantum
        );
    }

    #[tokio::test]
    async fn the_start_of_publishing_ml_kem_keys_is_known_once_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(tmp.path().to_path_buf(), false)
            .await
            .unwrap();
        assert!(!store.has_keys_added(US));

        store
            .ml_kem_keys_added(US, Utc::now())
            .await
            .unwrap();

        assert!(store.has_keys_added(US));
        assert!(!store.has_keys_added("did:web:other.example.com"));
    }

    #[tokio::test]
    async fn a_known_post_quantum_sender_is_checked_without_a_store() {
        let message = metadata(PEER, US, true);
        let mut checked = false;

        let refused = check_inbound_in(None, "test", &message, Some(US), |sender| {
            checked = sender == PEER;
            checked
        })
        .await;

        assert!(!refused);
        assert!(checked, "the sender must be admitted-checked even when no store is open");
    }

    #[tokio::test]
    async fn only_a_sender_the_receiver_knows_is_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(tmp.path().to_path_buf(), false)
            .await
            .unwrap();
        let message = metadata(PEER, US, true);

        assert!(!check_inbound_in(Some(&store), "test", &message, Some(US), |_| false).await);
        assert_eq!(store.get(PEER, US), None, "an open receiver leaves the store empty");

        assert!(!check_inbound_in(Some(&store), "test", &message, Some(US), |sender| sender == PEER).await);
        assert_eq!(
            store
                .get(PEER, US)
                .unwrap()
                .last_envelope,
            Envelope::PostQuantum
        );
    }

    #[tokio::test]
    async fn classical_messages_are_not_downgrades_while_peers_may_cache_the_classical_document() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();
        store
            .ml_kem_keys_added(US, Utc::now())
            .await
            .unwrap();
        store
            .observe(PEER, US, true)
            .await
            .unwrap();

        assert_eq!(
            store
                .observe(PEER, US, false)
                .await
                .unwrap(),
            Observation::Unchanged,
            "a peer whose caches disagree is not downgrading"
        );
        assert_eq!(
            store
                .get(PEER, US)
                .unwrap()
                .downgrades,
            0
        );
        assert_eq!(
            store
                .observe(PEER, "did:web:other.example.com", false)
                .await
                .unwrap(),
            Observation::Unchanged
        );

        let day = crate::gateways::did_cache::peer_did_cache_secs(0);
        assert!(!store.in_grace(US, Utc::now() + chrono::Duration::seconds(day)));
        let two_days = crate::gateways::did_cache::peer_did_cache_secs(2 * day);
        let reopened = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap()
            .with_peer_cache_seconds(two_days);
        assert!(reopened.in_grace(US, Utc::now()), "the grace survives a restart");
        assert!(
            reopened.in_grace(US, Utc::now() + chrono::Duration::seconds(day)),
            "a longer configured DID cache lengthens the grace"
        );
        assert!(!reopened.in_grace(US, Utc::now() + chrono::Duration::seconds(two_days)));
        assert!(!reopened.in_grace("did:web:other.example.com", Utc::now()));
    }

    #[tokio::test]
    async fn a_pair_missing_from_the_cache_is_not_read_from_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();
        let other_node = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();
        other_node
            .observe(PEER, US, true)
            .await
            .unwrap();

        assert_eq!(store.get(PEER, US), None, "a miss must not rescan the store");
        assert_eq!(
            store
                .observe(PEER, US, false)
                .await
                .unwrap(),
            Observation::Unchanged
        );
        assert_eq!(store.get(PEER, US), None);
    }

    #[tokio::test]
    async fn a_classical_reply_from_a_peer_that_replied_post_quantum_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(tmp.path().to_path_buf(), true)
            .await
            .unwrap();
        let reply = |from: &str, post_quantum: bool| metadata(from, US, post_quantum);
        let check = |metadata: UnpackMetadata, admitted: bool| {
            let store = &store;
            async move { check_reply_in(Some(store), "test", &metadata, Some(US), PEER, |_| admitted).await }
        };

        assert!(!check(reply(PEER, true), true).await);
        assert!(check(reply(PEER, false), true).await, "a downgraded reply is refused");

        let stranger = "did:web:stranger.example.com";
        assert!(!check(reply(stranger, true), true).await);
        assert!(!check(reply(stranger, false), true).await, "only the peer asked is recorded");
        assert_eq!(store.get(stranger, US), None);

        let unlisted = "did:web:unlisted.example.com";
        assert!(
            !check_reply_in(Some(&store), "test", &reply(unlisted, true), Some(US), unlisted, |_| false).await,
            "a sender the inbound ACL refuses is not recorded"
        );
        assert_eq!(store.get(unlisted, US), None);
    }
}
