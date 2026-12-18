//! Re-resolves a peer's DID document when the peer sends the hybrid post-quantum envelope but a
//! cached copy of its document does not opt in to it.
//!
//! A peer packs the hybrid envelope only when its own document opts in (an ML-KEM
//! `keyAgreement` key and the `didcomm/v2;env=pq-hybrid` accept profile), so such a message
//! proves the cached copy is out of date: the peer has just added ML-KEM keys. Without a refresh
//! the gateway would keep encrypting to it classically for as long as its caches hold the old
//! copy, a day for the persistent DID cache. The refresh replaces the document in the persistent
//! cache (memory and disk), the shared resolver and every client's resolver, so every pack path
//! uses it. It runs at most once per [`PEER_DOCUMENT_REFRESH_INTERVAL`] for each peer, so a
//! hostile peer cannot force constant re-resolution.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use affinidi_did_common::{Document, DocumentExt, key_negotiation::recipient_ml_kem_key};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_tdk_common::TDKSharedState;
use tracing::{info, warn};

use crate::gateways::did_cache::DIDCache;

/// The shortest time between two refreshes of one peer's document.
pub const PEER_DOCUMENT_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// The most peers whose last refresh is remembered; past it, a new peer waits for room.
const MAX_TRACKED_PEERS: usize = 10_000;

static REFRESHES: LazyLock<Refreshes> = LazyLock::new(Refreshes::default);

/// When each peer's document was last refreshed.
#[derive(Default)]
struct Refreshes(Mutex<HashMap<String, Instant>>);

impl Refreshes {
    /// Whether `did` may be refreshed at `now`, recording it as refreshed when it may.
    fn acquire(
        &self,
        did: &str,
        now: Instant,
    ) -> bool {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recent = |at: &Instant| now.saturating_duration_since(*at) < PEER_DOCUMENT_REFRESH_INTERVAL;
        if last
            .get(did)
            .is_some_and(recent)
        {
            return false;
        }
        if last.len() >= MAX_TRACKED_PEERS && !last.contains_key(did) {
            last.retain(|_, at| recent(at));
            if last.len() >= MAX_TRACKED_PEERS {
                return false;
            }
        }
        last.insert(did.to_string(), now);
        true
    }
}

/// Whether `document` opts in to the hybrid post-quantum envelope, as a sender packing to it
/// would see it.
pub fn opts_in_to_pq_hybrid(document: &Document) -> bool {
    recipient_ml_kem_key(document, &document.find_key_agreement(None)).is_some()
}

/// Whether the persistent `cache`, the `shared` resolver or any of `clients`' resolvers holds a
/// document of `did` that does not opt in to the hybrid envelope.
async fn holds_classical(
    cache: &DIDCache,
    shared: Option<&DIDCacheClient>,
    clients: &[Arc<TDKSharedState>],
    did: &str,
) -> bool {
    if cache
        .peek(did)
        .await
        .is_some_and(|document| !opts_in_to_pq_hybrid(&document))
    {
        return true;
    }
    let key = DIDCacheClient::hash_did(did);
    let resolvers = shared
        .map(DIDCacheClient::get_cache)
        .into_iter()
        .chain(clients.iter().map(|client| {
            client
                .did_resolver()
                .get_cache()
        }));
    for resolver in resolvers {
        if resolver
            .get(&key)
            .await
            .is_some_and(|document| !opts_in_to_pq_hybrid(&document))
        {
            return true;
        }
    }
    false
}

/// Called for an authenticated hybrid post-quantum message from `peer_did` that the receiving
/// identity's inbound ACL admits: re-resolves the peer's document in the background when a
/// cached copy does not opt in to the hybrid envelope.
pub async fn on_post_quantum_from(peer_did: &str) {
    let Some(manager) = crate::gateways::connection_points::message_processor::get_listener_manager() else {
        return;
    };
    let cache = manager.get_did_cache();
    let shared = crate::gateways::did_cache::try_shared_resolver().map(Arc::as_ref);
    let mut clients = manager.tdk_states().await;
    if let Some(registries) =
        crate::gateways::connection_points::message_processor::get_trust_registry_listener_manager()
    {
        clients.extend(registries.tdk_states().await);
    }
    if !holds_classical(&cache, shared, &clients, peer_did).await || !REFRESHES.acquire(peer_did, Instant::now()) {
        return;
    }
    let peer_did = peer_did.to_string();
    tokio::spawn(async move {
        let document = match cache.refresh(&peer_did).await {
            Ok(document) => document,
            Err(e) => {
                warn!(peer = %peer_did, error = %e, "Re-resolving the DID document of a post-quantum peer failed");
                return;
            }
        };
        replace_where_cached(&clients, &peer_did, &document).await;
        info!(
            peer = %peer_did,
            post_quantum = opts_in_to_pq_hybrid(&document),
            "Re-resolved the DID document of a peer that sent a post-quantum message"
        );
    });
}

/// Replaces `did`'s document with `document` in each of `clients`' resolvers that holds one.
async fn replace_where_cached(
    clients: &[Arc<TDKSharedState>],
    did: &str,
    document: &Document,
) {
    let key = DIDCacheClient::hash_did(did);
    for client in clients {
        let cache = client
            .did_resolver()
            .get_cache();
        if cache
            .get(&key)
            .await
            .is_some()
        {
            cache
                .insert(key, document.clone())
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::key_agreement::{KeyAgreementAlgorithm, add_ml_kem_keys};
    use serde_json::json;

    const PEER: &str = "did:web:peer.example.com";

    fn document(algorithm: KeyAgreementAlgorithm) -> Document {
        let mut doc = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": PEER,
            "verificationMethod": [],
            "keyAgreement": [],
            "service": [{
                "id": format!("{PEER}#service"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": { "uri": "did:web:mediator.example.com", "accept": ["didcomm/v2"] }
            }]
        });
        add_ml_kem_keys(&mut doc, PEER, 1, algorithm).unwrap();
        serde_json::from_value(doc).unwrap()
    }

    #[test]
    fn only_a_document_with_ml_kem_keys_and_the_hybrid_profile_opts_in() {
        assert!(opts_in_to_pq_hybrid(&document(KeyAgreementAlgorithm::Mlkem1024)));
        assert!(!opts_in_to_pq_hybrid(&document(KeyAgreementAlgorithm::X25519)));
    }

    #[test]
    fn a_peer_is_refreshed_at_most_once_per_interval() {
        let refreshes = Refreshes::default();
        let now = Instant::now();

        assert!(refreshes.acquire(PEER, now));
        assert!(!refreshes.acquire(PEER, now + PEER_DOCUMENT_REFRESH_INTERVAL / 2));
        assert!(refreshes.acquire("did:web:other.example.com", now));
        assert!(refreshes.acquire(PEER, now + PEER_DOCUMENT_REFRESH_INTERVAL));
    }

    #[test]
    fn past_the_cap_a_new_peer_waits_until_an_old_refresh_expires() {
        let refreshes = Refreshes::default();
        let now = Instant::now();
        for i in 0..MAX_TRACKED_PEERS {
            assert!(refreshes.acquire(&format!("did:web:{i}.example.com"), now));
        }

        assert!(!refreshes.acquire(PEER, now));
        assert!(refreshes.acquire(PEER, now + PEER_DOCUMENT_REFRESH_INTERVAL));
    }

    #[tokio::test]
    async fn only_a_cached_classical_document_needs_a_refresh() {
        let dir = tempfile::tempdir().unwrap();
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        let cache = DIDCache::new(crate::gateways::did_cache::DIDCacheConfig {
            storage_path: dir
                .path()
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        })
        .await
        .unwrap();

        assert!(!holds_classical(&cache, None, &[], PEER).await, "nothing cached");
        cache
            .store(PEER.to_string(), document(KeyAgreementAlgorithm::Mlkem1024), true)
            .await
            .unwrap();
        assert!(!holds_classical(&cache, None, &[], PEER).await, "post-quantum document cached");
        cache
            .store(PEER.to_string(), document(KeyAgreementAlgorithm::X25519), true)
            .await
            .unwrap();
        assert!(holds_classical(&cache, None, &[], PEER).await, "classical document cached");
    }

    #[tokio::test]
    async fn a_classical_document_in_a_client_resolver_needs_a_refresh() {
        let dir = tempfile::tempdir().unwrap();
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        let cache = DIDCache::new(crate::gateways::did_cache::DIDCacheConfig {
            storage_path: dir
                .path()
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
        let client = Arc::new(
            TDKSharedState::new(crate::gateways::did_cache::headless_tdk_config().unwrap())
                .await
                .unwrap(),
        );
        let clients = [Arc::clone(&client)];
        let key = DIDCacheClient::hash_did(PEER);

        assert!(!holds_classical(&cache, None, &clients, PEER).await, "nothing cached");
        client
            .did_resolver()
            .get_cache()
            .insert(key, document(KeyAgreementAlgorithm::Mlkem1024))
            .await;
        assert!(!holds_classical(&cache, None, &clients, PEER).await, "post-quantum copy in the client");
        client
            .did_resolver()
            .get_cache()
            .insert(key, document(KeyAgreementAlgorithm::X25519))
            .await;
        assert!(holds_classical(&cache, None, &clients, PEER).await, "classical copy in the client");
    }

    #[tokio::test]
    async fn a_refreshed_document_replaces_only_cached_copies() {
        let client = || async {
            Arc::new(
                TDKSharedState::new(crate::gateways::did_cache::headless_tdk_config().unwrap())
                    .await
                    .unwrap(),
            )
        };
        let (holding, empty) = (client().await, client().await);
        let key = DIDCacheClient::hash_did(PEER);
        holding
            .did_resolver()
            .get_cache()
            .insert(key, document(KeyAgreementAlgorithm::X25519))
            .await;

        replace_where_cached(
            &[Arc::clone(&holding), Arc::clone(&empty)],
            PEER,
            &document(KeyAgreementAlgorithm::Mlkem1024),
        )
        .await;

        let cached = holding
            .did_resolver()
            .get_cache()
            .get(&key)
            .await
            .unwrap();
        assert!(opts_in_to_pq_hybrid(&cached));
        assert!(
            empty
                .did_resolver()
                .get_cache()
                .get(&key)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn after_a_post_quantum_message_refreshes_a_classical_document_the_next_pack_is_hybrid() {
        use crate::gateways::peer_envelope::test_identities::{envelope_alg, identity, introduce, message};
        use affinidi_messaging_didcomm::jwe::envelope::{ALG_AUTHCRYPT, ALG_AUTHCRYPT_PQ_1024};

        let (gateway, peer) = (identity("gateway.pq-tests.example").await, identity("peer.pq-tests.example").await);
        introduce(&[&gateway, &peer]).await;
        gateway
            .client
            .cache_did_document(&peer.did, peer.classical.clone())
            .await
            .unwrap();
        let pack = || async {
            gateway
                .client
                .pack_for(&message(&gateway, &peer), &peer.did, &gateway.did)
                .await
                .unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        let cache = DIDCache::new(crate::gateways::did_cache::DIDCacheConfig {
            storage_path: dir
                .path()
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
        let clients = [Arc::clone(gateway.client.tdk_state())];

        assert_eq!(envelope_alg(&pack().await), ALG_AUTHCRYPT, "the cached document is classical");
        assert!(holds_classical(&cache, None, &clients, &peer.did).await, "so a post-quantum message refreshes it");
        replace_where_cached(
            &clients,
            &peer.did,
            &crate::gateways::peer_envelope::test_identities::document(&peer.post_quantum),
        )
        .await;

        assert!(!holds_classical(&cache, None, &clients, &peer.did).await);
        let packed = pack().await;
        assert_eq!(envelope_alg(&packed), ALG_AUTHCRYPT_PQ_1024, "the next pack opts in to the hybrid envelope");
        let (_, metadata) = peer
            .client
            .atm()
            .unpack(&packed)
            .await
            .unwrap();
        assert!(metadata.post_quantum);
    }
}
