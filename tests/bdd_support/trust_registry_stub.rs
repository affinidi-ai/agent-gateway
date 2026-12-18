//! A trust registry stand-in reached through its connection point: a DIDComm
//! agent on the scenario mediator that approves a gateway's connection setup,
//! answers its queries, and can send the gateway a refusal on a thread none of
//! its queries started, as a registry or the mediator between them does.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
use affinidi_messaging_didcomm::Message;
use affinidi_messaging_sdk::ATM;
use affinidi_messaging_sdk::config::ATMConfig;
use affinidi_messaging_sdk::profiles::ATMProfile;
use affinidi_tdk_common::TDKSharedState;
use affinidi_tdk_common::config::TDKConfig;
use affinidi_tdk_common::profiles::TDKProfile;
use affinidi_tdk_common::secrets_resolver::secrets::Secret;
use anyhow::{Context, Result, anyhow};
use base64::Engine;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::bdd_support::mediator::Mediator;

const SETUP: &str = "https://affinidi.com/didcomm/protocols/connection/1.0/setup";
const SETUP_APPROVED: &str = "https://affinidi.com/didcomm/protocols/connection/1.0/setup/approved";
const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";
const QUERY_RECOGNITION: &str = "https://affinidi.com/didcomm/protocols/trqp/1.0/query-recognition";
const QUERY_AUTHORIZATION: &str = "https://affinidi.com/didcomm/protocols/trqp/1.0/query-authorization";
const LIST_RECORDS: &str = "https://affinidi.com/didcomm/protocols/tr-admin/1.0/list-records";

pub struct TrustRegistryStub {
    did: String,
    oob_url: String,
    mediator_did: String,
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    gateway_did: Arc<Mutex<Option<String>>>,
    answered: Arc<AtomicUsize>,
    reader: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for TrustRegistryStub {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("TrustRegistryStub")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

impl TrustRegistryStub {
    /// Start the stand-in on `mediator`, reachable through the connection point
    /// invitation [`Self::oob_url`] names.
    pub async fn start(mediator: &dyn Mediator) -> Result<Self> {
        let mediator_did = mediator.did().to_string();
        let mediator_endpoint = mediator
            .did_document()
            .and_then(http_endpoint)
            .context("the scenario mediator advertises no http endpoint")?;
        let (did, secrets) = peer_identity(&mediator_did)?;

        let tdk_config = TDKConfig::builder()
            .with_load_environment(false)
            .with_use_atm(false)
            .with_did_resolver_config(
                DIDCacheConfigBuilder::default()
                    .with_host_policy(HostPolicy::AllowPrivate)
                    .build(),
            )
            .build()
            .map_err(|e| anyhow!("TDK config: {e:?}"))?;
        let tdk = Arc::new(
            TDKSharedState::new(tdk_config)
                .await
                .map_err(|e| anyhow!("TDK state: {e:?}"))?,
        );
        if let Some(document) = mediator.did_document() {
            let document: affinidi_did_common::Document =
                serde_json::from_value(document.clone()).context("the mediator DID document parses")?;
            tdk.did_resolver()
                .get_cache()
                .insert(DIDCacheClient::hash_did(&mediator_did), document)
                .await;
        }
        tdk.add_profile(&TDKProfile::new("trust-registry-stub", &did, None, secrets))
            .await;
        let atm = Arc::new(
            ATM::new(
                ATMConfig::builder()
                    .build()
                    .map_err(|e| anyhow!("ATM config: {e:?}"))?,
                tdk,
            )
            .await
            .map_err(|e| anyhow!("ATM: {e:?}"))?,
        );
        let profile =
            ATMProfile::new(&atm, Some("trust-registry-stub".to_string()), did.clone(), Some(mediator_did.clone()))
                .await
                .map_err(|e| anyhow!("ATM profile: {e:?}"))?;
        let profile = atm
            .profile_add(&profile, true)
            .await
            .map_err(|e| anyhow!("the stand-in's mediator session: {e:?}"))?;

        let invitation = json!({
            "type": "https://didcomm.org/out-of-band/2.0/invitation",
            "id": uuid::Uuid::new_v4().to_string(),
            "from": did,
            "body": { "goal_code": "connect", "accept": ["didcomm/v2"] },
        });
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(invitation.to_string());
        let oob_url = format!("{mediator_endpoint}/oob?_oob={encoded}");

        let gateway_did = Arc::new(Mutex::new(None));
        let answered = Arc::new(AtomicUsize::new(0));
        let reader = tokio::spawn(serve(
            Arc::clone(&atm),
            Arc::clone(&profile),
            did.clone(),
            mediator_did.clone(),
            Arc::clone(&gateway_did),
            Arc::clone(&answered),
        ));

        Ok(Self {
            did,
            oob_url,
            mediator_did,
            atm,
            profile,
            gateway_did,
            answered,
            reader: std::sync::Mutex::new(Some(reader)),
        })
    }

    pub fn oob_url(&self) -> &str {
        &self.oob_url
    }

    /// How many queries the stand-in has answered.
    pub fn answered(&self) -> usize {
        self.answered
            .load(Ordering::SeqCst)
    }

    /// Stop collecting messages from the mediator and close the stand-in's
    /// websocket, so what the gateway sends it stays queued at the mediator.
    pub async fn stop_collecting(&self) {
        if let Some(reader) = self
            .reader
            .lock()
            .ok()
            .and_then(|mut reader| reader.take())
        {
            reader.abort();
        }
        self.atm
            .graceful_shutdown()
            .await;
    }

    /// Send the connected gateway a problem report with `code` on a thread none
    /// of its queries started.
    pub async fn report(
        &self,
        code: &str,
    ) -> Result<()> {
        let gateway = self
            .gateway_did
            .lock()
            .await
            .clone()
            .context("no gateway has connected to the trust registry")?;
        let message = Message::build(
            uuid::Uuid::new_v4().to_string(),
            PROBLEM_REPORT.to_string(),
            json!({ "code": code, "comment": "reported by the trust registry stand-in" }),
        )
        .thid(uuid::Uuid::new_v4().to_string())
        .from(self.did.clone())
        .to(gateway.clone())
        .finalize();
        send(&self.atm, &self.profile, &self.did, &self.mediator_did, &gateway, &message).await
    }
}

impl Drop for TrustRegistryStub {
    fn drop(&mut self) {
        if let Some(reader) = self
            .reader
            .get_mut()
            .ok()
            .and_then(Option::take)
        {
            reader.abort();
        }
        let atm = Arc::clone(&self.atm);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { atm.graceful_shutdown().await });
        }
    }
}

async fn serve(
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    did: String,
    mediator_did: String,
    gateway_did: Arc<Mutex<Option<String>>>,
    answered: Arc<AtomicUsize>,
) {
    loop {
        let next = atm
            .message_pickup()
            .live_stream_next(&profile, Some(Duration::from_secs(30)), true)
            .await;
        let Ok(Some((message, _))) = next else {
            if next.is_err() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            continue;
        };
        let Some(sender) = message.from.clone() else {
            continue;
        };
        let thid = message
            .thid
            .clone()
            .unwrap_or_else(|| message.id.clone());
        let (reply_type, body) = match message.typ.as_str() {
            SETUP => {
                *gateway_did.lock().await = Some(sender.clone());
                (SETUP_APPROVED.to_string(), json!({}))
            }
            QUERY_RECOGNITION => (format!("{QUERY_RECOGNITION}/response"), json!({ "recognized": false })),
            QUERY_AUTHORIZATION => (format!("{QUERY_AUTHORIZATION}/response"), json!({ "authorized": false })),
            LIST_RECORDS => (format!("{LIST_RECORDS}/response"), json!({ "count": 0, "records": [] })),
            _ => continue,
        };
        let reply = Message::build(uuid::Uuid::new_v4().to_string(), reply_type.clone(), body)
            .thid(thid)
            .from(did.clone())
            .to(sender.clone())
            .finalize();
        match send(&atm, &profile, &did, &mediator_did, &sender, &reply).await {
            Ok(()) if reply_type != SETUP_APPROVED => {
                answered.fetch_add(1, Ordering::SeqCst);
            }
            Ok(()) => {}
            Err(e) => eprintln!("[trust registry stand-in] reply not sent: {e:#}"),
        }
    }
}

async fn send(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    from: &str,
    mediator_did: &str,
    to: &str,
    message: &Message,
) -> Result<()> {
    let (packed, _) = atm
        .pack_encrypted(message, to, Some(from), Some(from))
        .await
        .map_err(|e| anyhow!("pack: {e:?}"))?;
    atm.forward_and_send_message(profile, false, &packed, Some(&message.id), mediator_did, to, None, None, false)
        .await
        .map_err(|e| anyhow!("forward: {e:?}"))?;
    Ok(())
}

/// A did:peer whose DIDComm service is `mediator_did`, with its secrets.
fn peer_identity(mediator_did: &str) -> Result<(String, Vec<Secret>)> {
    let mut signing = Secret::generate_ed25519(None, None);
    let mut agreement = Secret::generate_x25519(None, None).map_err(|e| anyhow!("X25519 key: {e:?}"))?;
    let keys = vec![
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Verification,
            signing
                .get_public_keymultibase()
                .map_err(|e| anyhow!("{e:?}"))?,
        ),
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            agreement
                .get_public_keymultibase()
                .map_err(|e| anyhow!("{e:?}"))?,
        ),
    ];
    let services = vec![PeerService {
        id: None,
        type_: "dm".into(),
        endpoint: PeerServiceEndpoint::Uri(mediator_did.to_string()),
    }];
    let (did, _) = DID::generate_peer(&keys, Some(&services)).map_err(|e| anyhow!("did:peer: {e:?}"))?;
    let did = did.to_string();
    signing.id = format!("{did}#key-1");
    agreement.id = format!("{did}#key-2");
    Ok((did, vec![signing, agreement]))
}

fn http_endpoint(document: &Value) -> Option<String> {
    document
        .get("service")?
        .as_array()?
        .iter()
        .filter_map(|service| service.get("serviceEndpoint"))
        .flat_map(|endpoint| match endpoint {
            Value::Array(entries) => entries
                .iter()
                .filter_map(|entry| {
                    entry
                        .get("uri")
                        .and_then(Value::as_str)
                })
                .map(str::to_string)
                .collect::<Vec<_>>(),
            Value::String(uri) => vec![uri.clone()],
            _ => Vec::new(),
        })
        .find(|uri| uri.starts_with("http://") || uri.starts_with("https://"))
        .map(|uri| {
            uri.trim_end_matches('/')
                .to_string()
        })
}
