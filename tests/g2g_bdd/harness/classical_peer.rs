//! A peer that holds a stopped gateway's Connection Point DID and keys but publishes no ML-KEM keys
//! to the DIDComm SDK, so what it sends is packed in the classical envelope while the gateway it
//! writes to still resolves the DID's real document.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
use affinidi_messaging_didcomm::Message;
use affinidi_messaging_sdk::{ATM, config::ATMConfig, profiles::ATMProfile};
use affinidi_tdk_common::TDKSharedState;
use affinidi_tdk_common::config::TDKConfig;
use affinidi_tdk_common::profiles::TDKProfile;
use affinidi_tdk_common::secrets_resolver::secrets::{KeyType, Secret};
use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::bdd_support::mediator::Mediator;

const GATEWAY_PING: &str = "https://affinidi.com/atm/client-actions/gateway-ping";
const GATEWAY_PONG: &str = "https://affinidi.com/atm/client-actions/gateway-pong";
const POST_QUANTUM_ACCEPT: &str = "didcomm/v2;env=pq-hybrid";
const LISTEN_POLL: Duration = Duration::from_secs(1);
const BIND_ATTEMPTS: usize = 50;

/// What the peer does with the messages it receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerBehaviour {
    /// Only sends.
    Silent,
    /// Answers every gateway ping with a classical, threaded pong.
    PongsClassically,
}

pub struct ClassicalPeer {
    behaviour: PeerBehaviour,
    did: String,
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    background: Vec<JoinHandle<()>>,
    /// The first error that stopped the pong loop or failed a pong, for the test to surface.
    failure: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for ClassicalPeer {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("ClassicalPeer")
            .field("did", &self.did)
            .field("behaviour", &self.behaviour)
            .finish()
    }
}

impl ClassicalPeer {
    /// Becomes the Connection Point `did` of a gateway that has been stopped: its keys and DID log
    /// are read from the gateway's `base_dir`, and its DID log is served on the gateway's `port`
    /// so the mediator and its peers still resolve it.
    pub async fn take_over(
        base_dir: &Path,
        port: u16,
        did: &str,
        mediator: &dyn Mediator,
        behaviour: PeerBehaviour,
    ) -> Result<Self> {
        let connection_point = did
            .rsplit(':')
            .next()
            .filter(|id| !id.is_empty() && !id.contains(['/', '\\', '#']))
            .with_context(|| format!("{did} names no Connection Point"))?;
        let dir = base_dir
            .join("_storage/connection_points")
            .join(connection_point);
        let log = std::fs::read_to_string(dir.join("did.jsonl"))
            .with_context(|| format!("read the DID log of Connection Point {connection_point}"))?;
        let secrets = read_secrets(&dir)?;
        let document = classical_document(&log, &secrets)?;
        let mediator_did = mediator.did().to_string();
        let mediator_document = mediator
            .did_document()
            .cloned()
            .context("the mediator publishes no DID document")?;

        let did_log_path = did_log_path(did)?;
        let mut background = vec![serve_did_log(port, did_log_path, log).await?];

        let tdk = Arc::new(
            TDKSharedState::new(
                TDKConfig::builder()
                    .with_load_environment(false)
                    .with_use_atm(false)
                    .with_did_resolver_config(
                        DIDCacheConfigBuilder::default()
                            .with_host_policy(HostPolicy::AllowPrivate)
                            .build(),
                    )
                    .build()
                    .context("build the peer's resolver configuration")?,
            )
            .await
            .map_err(|error| anyhow::anyhow!("create the peer's DID resolver: {error:?}"))?,
        );
        let cache = tdk.did_resolver().get_cache();
        for (cached_did, cached_document) in [(&mediator_did, mediator_document), (&did.to_string(), document)] {
            let parsed: affinidi_did_common::Document =
                serde_json::from_value(cached_document).context("parse a DID document for the peer's resolver")?;
            cache
                .insert(DIDCacheClient::hash_did(cached_did), parsed)
                .await;
        }
        tdk.add_profile(&TDKProfile::new("classical-peer", did, None, secrets))
            .await;
        let atm = Arc::new(
            ATM::new(
                ATMConfig::builder()
                    .build()
                    .context("build the peer's messaging configuration")?,
                tdk,
            )
            .await
            .map_err(|error| anyhow::anyhow!("start the peer's messaging: {error:?}"))?,
        );
        let profile = ATMProfile::new(&atm, Some("classical-peer".into()), did.to_string(), Some(mediator_did))
            .await
            .map_err(|error| anyhow::anyhow!("create the peer's profile: {error:?}"))?;
        let profile = atm
            .profile_add(&profile, true)
            .await
            .map_err(|error| anyhow::anyhow!("connect the peer to the mediator: {error:?}"))?;

        let failure = Arc::new(Mutex::new(None));
        if behaviour == PeerBehaviour::PongsClassically {
            background.push(tokio::spawn(pong_classically(
                Arc::clone(&atm),
                Arc::clone(&profile),
                Arc::clone(&failure),
            )));
        }
        Ok(Self {
            behaviour,
            did: did.to_string(),
            atm,
            profile,
            background,
            failure,
        })
    }

    /// The first error that stopped the pong loop or failed a pong, if any.
    pub fn failure(&self) -> Option<String> {
        self.failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn behaviour(&self) -> PeerBehaviour {
        self.behaviour
    }

    /// Pings `to` in a classical envelope and reports whether its pong came back within `wait`.
    pub async fn ping(
        &self,
        to: &str,
        wait: Duration,
    ) -> Result<bool> {
        if let Some(failure) = self.failure() {
            bail!("the classical peer failed earlier: {failure}");
        }
        let ping = Message::build(
            uuid::Uuid::new_v4().to_string(),
            GATEWAY_PING,
            json!({
                "timestamp": chrono::Utc::now().to_rfc3339(),
            }),
        )
        .from(self.did.clone())
        .to(to.to_string())
        .finalize();
        send(&self.atm, &self.profile, &ping).await?;
        let reply = self
            .atm
            .message_pickup()
            .live_stream_get(&self.profile, &ping.id, Some(wait), true)
            .await
            .map_err(|error| anyhow::anyhow!("wait for the pong: {error:?}"))?;
        Ok(reply.is_some_and(|(pong, _)| pong.typ == GATEWAY_PONG))
    }
}

impl Drop for ClassicalPeer {
    fn drop(&mut self) {
        for task in &self.background {
            task.abort();
        }
        let atm = Arc::clone(&self.atm);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { atm.graceful_shutdown().await });
        }
    }
}

async fn send(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    message: &Message,
) -> Result<()> {
    let from = message
        .from
        .as_deref()
        .context("a peer message has a sender")?;
    let to = match message.to.as_deref() {
        Some([to]) => to.as_str(),
        other => bail!("a peer message has one recipient, got {other:?}"),
    };
    let (packed, _) = atm
        .pack_encrypted(message, to, Some(from), Some(from))
        .await
        .map_err(|error| anyhow::anyhow!("pack the peer's message: {error:?}"))?;
    atm.send_message(profile, &packed, &message.id, false, false)
        .await
        .map_err(|error| anyhow::anyhow!("send the peer's message: {error:?}"))?;
    Ok(())
}

/// Keeps the first failure; a later one is usually a consequence of it.
fn record_failure(
    failure: &Mutex<Option<String>>,
    message: String,
) {
    failure
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get_or_insert(message);
}

async fn pong_classically(
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    failure: Arc<Mutex<Option<String>>>,
) {
    loop {
        let received = atm
            .message_pickup()
            .live_stream_next(&profile, Some(LISTEN_POLL), true)
            .await;
        let (ping, _) = match received {
            Ok(Some(received)) => received,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(error = ?error, "the classical peer stopped listening");
                record_failure(&failure, format!("the peer stopped listening: {error:?}"));
                return;
            }
        };
        let Some(from) = ping
            .from
            .clone()
            .filter(|_| ping.typ == GATEWAY_PING)
        else {
            continue;
        };
        let pong = Message::build(
            uuid::Uuid::new_v4().to_string(),
            GATEWAY_PONG,
            json!({
                "timestamp": chrono::Utc::now().to_rfc3339(),
            }),
        )
        .from(profile.inner.did.clone())
        .to(from)
        .thid(ping.id.clone())
        .finalize();
        if let Err(error) = send(&atm, &profile, &pong).await {
            tracing::warn!(error = %error, "the classical peer could not answer a ping");
            record_failure(&failure, format!("the peer could not answer a ping: {error:#}"));
        }
    }
}

/// The Connection Point's keys, in the order its directory stores them.
fn read_secrets(dir: &Path) -> Result<Vec<Secret>> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("list {}", dir.display()))?
        .filter_map(|entry| {
            entry
                .ok()
                .map(|entry| entry.path())
        })
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("key_") && name.ends_with(".json"))
        })
        .collect();
    paths.sort();
    if paths.is_empty() {
        bail!("{} holds no keys", dir.display());
    }
    paths
        .iter()
        .map(|path| {
            let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
        })
        .collect()
}

/// The DID document of the last entry of `log`, without the ML-KEM keys among `secrets` and the
/// post-quantum `accept` profile, which is what makes the SDK pack to a peer the classical way.
/// Other Multikeys, such as ML-DSA signing keys, stay.
fn classical_document(
    log: &str,
    secrets: &[Secret],
) -> Result<Value> {
    let entry: Value = serde_json::from_str(
        log.lines()
            .rfind(|line| !line.trim().is_empty())
            .context("the DID log is empty")?,
    )?;
    let mut document = entry
        .get("state")
        .cloned()
        .context("the DID log entry has no state")?;
    let ml_kem: Vec<&str> = secrets
        .iter()
        .filter(|secret| matches!(secret.get_key_type(), KeyType::MlKem768 | KeyType::MlKem1024))
        .map(|secret| secret.id.as_str())
        .collect();
    if ml_kem.is_empty() {
        bail!("the Connection Point holds no ML-KEM keys to remove");
    }
    for field in ["verificationMethod", "keyAgreement"] {
        if let Some(entries) = document[field].as_array_mut() {
            entries.retain(|entry| {
                let id = entry
                    .as_str()
                    .or_else(|| entry["id"].as_str());
                !id.is_some_and(|id| ml_kem.contains(&id))
            });
        }
    }
    for service in document["service"]
        .as_array_mut()
        .into_iter()
        .flatten()
    {
        strip_post_quantum_profile(service);
        match &mut service["serviceEndpoint"] {
            Value::Array(endpoints) => endpoints
                .iter_mut()
                .for_each(strip_post_quantum_profile),
            endpoint @ Value::Object(_) => strip_post_quantum_profile(endpoint),
            _ => {}
        }
    }
    Ok(document)
}

fn strip_post_quantum_profile(holder: &mut Value) {
    if let Some(accept) = holder["accept"].as_array_mut() {
        accept.retain(|profile| profile != POST_QUANTUM_ACCEPT);
    }
}

/// The path a `did:webvh` DID's log is served at: its host is followed by path segments, which
/// default to `.well-known`.
fn did_log_path(did: &str) -> Result<String> {
    let mut segments = did.split(':').skip(3);
    segments
        .next()
        .filter(|host| !host.is_empty())
        .with_context(|| format!("{did} is not a did:webvh DID"))?;
    let path: Vec<&str> = segments.collect();
    if path
        .iter()
        .any(|segment| segment.is_empty() || segment.contains(['/', '\\', '#']))
    {
        bail!("{did} has an empty or invalid path segment");
    }
    if path.is_empty() {
        Ok("/.well-known/did.jsonl".to_string())
    } else {
        Ok(format!("/{}/did.jsonl", path.join("/")))
    }
}

/// What the stopped gateway's DID log server answers.
struct DidLogServer {
    path: String,
    log: String,
}

/// Serves `log` at `path` on `port` and answers 404 elsewhere, as the stopped gateway did for
/// this Connection Point.
async fn serve_did_log(
    port: u16,
    path: String,
    log: String,
) -> Result<JoinHandle<()>> {
    let server = Arc::new(DidLogServer { path, log });
    let mut last_error = None;
    for _ in 0..BIND_ATTEMPTS {
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => {
                let app = Router::new()
                    .fallback(did_log)
                    .with_state(Arc::clone(&server));
                return Ok(tokio::spawn(async move {
                    let _ = axum::serve(listener, app).await;
                }));
            }
            Err(error) => {
                last_error = Some(error);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    bail!("the stopped gateway's port {port} did not free up: {last_error:?}")
}

async fn did_log(
    State(server): State<Arc<DidLogServer>>,
    uri: Uri,
) -> Result<String, StatusCode> {
    if uri.path() == server.path {
        Ok(server.log.clone())
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_did_log_path_follows_the_did() {
        assert_eq!(
            super::did_log_path("did:webvh:scid:localhost%3A1:connection-points:cp").expect("a path"),
            "/connection-points/cp/did.jsonl"
        );
        assert_eq!(super::did_log_path("did:webvh:scid:example.com").expect("a path"), "/.well-known/did.jsonl");
        assert!(super::did_log_path("did:key:z6Mk").is_err());
    }

    #[test]
    fn test_classical_document_drops_only_the_ml_kem_keys_and_profile() {
        let did = "did:webvh:x:localhost%3A1:connection-points:cp";
        let ml_kem = super::Secret::generate_ml_kem_1024(Some(&format!("{did}#key-4")), None);
        let state = serde_json::json!({
            "id": did,
            "verificationMethod": [
                { "id": format!("{did}#key-1"), "type": "JsonWebKey2020" },
                { "id": format!("{did}#key-4"), "type": "Multikey", "publicKeyMultibase": "z" },
                { "id": format!("{did}#key-ml-dsa-87"), "type": "Multikey", "publicKeyMultibase": "z" },
            ],
            "keyAgreement": [format!("{did}#key-2"), format!("{did}#key-4")],
            "service": [{
                "accept": [super::POST_QUANTUM_ACCEPT, "didcomm/v2"],
                "serviceEndpoint": [{ "uri": "http://m", "accept": [super::POST_QUANTUM_ACCEPT, "didcomm/v2"] }]
            }],
        });
        let log = format!("{}\n", serde_json::json!({ "state": state }));
        let document = super::classical_document(&log, &[ml_kem]).expect("a classical document");

        assert_eq!(
            document["verificationMethod"],
            serde_json::json!([
                { "id": format!("{did}#key-1"), "type": "JsonWebKey2020" },
                { "id": format!("{did}#key-ml-dsa-87"), "type": "Multikey", "publicKeyMultibase": "z" },
            ])
        );
        assert_eq!(document["keyAgreement"], serde_json::json!([format!("{did}#key-2")]));
        assert_eq!(document["service"][0]["accept"], serde_json::json!(["didcomm/v2"]));
        assert_eq!(document["service"][0]["serviceEndpoint"][0]["accept"], serde_json::json!(["didcomm/v2"]));
    }

    #[test]
    fn test_classical_document_without_ml_kem_keys_errors() {
        let log = format!("{}\n", serde_json::json!({ "state": { "verificationMethod": [] } }));

        assert!(super::classical_document(&log, &[]).is_err());
    }
}
