use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_didcomm::Message as DIDCommMessage;
use affinidi_messaging_sdk::{ATM, config::ATMConfig, messages::compat::UnpackMetadata, profiles::ATMProfile};
use affinidi_tdk_common::{TDKSharedState, profiles::TDKProfile, secrets_resolver::secrets::Secret};
use async_trait::async_trait;
use base64::Engine;
use reqwest::Method;
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use tracing::{debug, info};

use super::mediator::{
    MediatorAuthTestResult, MediatorTrustPingResult, cache_did_document, cache_did_document_in_tdk_state,
    test_authentication, trust_ping,
};
use crate::comm::client::DIDCommContract;
use crate::egress::{EgressError, EgressPolicy, bdd_egress_allowlist, guarded_send_inner};
use crate::gateways::connection_points::first_call_retry::{FirstCallRetry, profile_add};
use crate::http_client::EXTERNAL_TIMEOUT_SECS;

/// Why [`DIDCommClient::pack_and_send`] failed: the message could not be
/// packed, so no byte of it left this gateway, or it was packed and its send
/// failed, so the mediator may hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendFailure {
    NotSent(String),
    MayHaveBeenSent(String),
}

impl std::fmt::Display for SendFailure {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::NotSent(reason) | Self::MayHaveBeenSent(reason) => f.write_str(reason),
        }
    }
}

/// Parse an OOB invitation response body into a DIDComm message.
///
/// Accepts the mediator envelope `{ "data": "<base64url DIDComm message>" }`
/// (the shortened-URL form the SDK expects) and a direct DIDComm invitation
/// JSON, matching the forms the trust-registry OOB path accepts.
fn parse_oob_invitation_message(body: &str) -> Result<DIDCommMessage, String> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Failed to parse OOB invitation response: {}", e))?;

    if let Some(data) = value
        .get("data")
        .and_then(|v| v.as_str())
    {
        let decoded = decode_oob_base64(data).map_err(|e| format!("Failed to decode OOB invitation data: {}", e))?;
        return serde_json::from_slice::<DIDCommMessage>(&decoded)
            .map_err(|e| format!("Failed to deserialize OOB invitation: {}", e));
    }

    serde_json::from_value::<DIDCommMessage>(value).map_err(|e| format!("Failed to deserialize OOB invitation: {}", e))
}

/// Decode a base64 string, trying URL_SAFE_NO_PAD, URL_SAFE, then STANDARD.
fn decode_oob_base64(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(input))
}

#[derive(Clone)]
pub struct DIDCommClient {
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    tdk_state: Arc<TDKSharedState>,
}

#[async_trait]
impl DIDCommContract for DIDCommClient {
    async fn cache_did_document(
        &self,
        did: &str,
        did_document: serde_json::Value,
    ) -> Result<(), String> {
        DIDCommClient::cache_did_document(self, did, did_document).await
    }

    async fn test_mediator_authentication(
        &self,
        mediator_did: &str,
        timeout: Duration,
    ) -> Result<MediatorAuthTestResult, String> {
        DIDCommClient::test_mediator_authentication(self, mediator_did, timeout).await
    }

    async fn trust_ping_mediator(
        &self,
        mediator_did: &str,
        timeout: Duration,
    ) -> Result<MediatorTrustPingResult, String> {
        DIDCommClient::trust_ping_mediator(self, mediator_did, timeout).await
    }
}

impl DIDCommClient {
    pub async fn new(
        did: String,
        secrets: Vec<Secret>,
        mediator_did: Option<String>,
        alias: Option<String>,
    ) -> Result<Self, String> {
        Self::new_with_cache_config(did, secrets, mediator_did, None, alias, None).await
    }

    pub async fn new_with_mediator_document(
        did: String,
        secrets: Vec<Secret>,
        mediator_did: Option<String>,
        mediator_did_document: Option<serde_json::Value>,
        alias: Option<String>,
    ) -> Result<Self, String> {
        Self::new_with_cache_config(did, secrets, mediator_did, mediator_did_document, alias, None).await
    }

    /// A supplied mediator DID document is cached before the ATM profile is
    /// built, so the profile resolves its mediator from it.
    pub async fn new_with_cache_config(
        did: String,
        secrets: Vec<Secret>,
        mediator_did: Option<String>,
        mediator_did_document: Option<serde_json::Value>,
        alias: Option<String>,
        cache_config: Option<&super::gateway::CacheConfig>,
    ) -> Result<Self, String> {
        let tdk_state = Arc::new(
            TDKSharedState::new(
                crate::gateways::did_cache::headless_tdk_config()
                    .map_err(|e| format!("Failed to build TDK config: {:?}", e))?,
            )
            .await
            .map_err(|e| format!("Failed to create TDK shared state: {:?}", e))?,
        );
        if let (Some(doc), Some(med_did)) = (mediator_did_document, mediator_did.as_deref()) {
            cache_did_document_in_tdk_state(&tdk_state, med_did, doc).await?;
        }

        let tdk_profile = TDKProfile::new(
            alias
                .as_deref()
                .unwrap_or("didcomm-client"),
            &did,
            None,
            secrets,
        );

        tdk_state
            .add_profile(&tdk_profile)
            .await;

        let config = atm_config(cache_config)?;

        let atm = Arc::new(
            ATM::new(config, tdk_state.clone())
                .await
                .map_err(|e| format!("Failed to initialize ATM: {}", e))?,
        );
        let shut_down_unless_built = ShutDownOnDrop::new(&atm, &did);

        let profile = ATMProfile::new(&atm, alias, did.clone(), mediator_did)
            .await
            .map_err(|e| format!("Failed to create ATM profile: {:?}", e))?;
        shut_down_unless_built.disarm();

        Ok(Self {
            atm,
            profile: Arc::new(profile),
            tdk_state,
        })
    }

    pub async fn cache_did_document(
        &self,
        did: &str,
        did_document: serde_json::Value,
    ) -> Result<(), String> {
        cache_did_document(self, did, did_document).await
    }

    pub async fn test_mediator_authentication(
        &self,
        mediator_did: &str,
        timeout: Duration,
    ) -> Result<MediatorAuthTestResult, String> {
        test_authentication(self, mediator_did, timeout).await
    }

    pub async fn trust_ping_mediator(
        &self,
        mediator_did: &str,
        timeout: Duration,
    ) -> Result<MediatorTrustPingResult, String> {
        trust_ping(self, mediator_did, timeout).await
    }

    pub async fn enable_websocket(&mut self) -> Result<(), String> {
        self.enable_websocket_with(FirstCallRetry::never())
            .await
    }

    /// Like [`Self::enable_websocket`], repeating the call under `retry` while the
    /// mediator refuses a DID it has not admitted yet.
    pub async fn enable_websocket_with(
        &mut self,
        retry: FirstCallRetry,
    ) -> Result<(), String> {
        let profile = profile_add(&self.atm, &self.profile, true, retry)
            .await
            .map_err(|e| format!("Failed to enable WebSocket: {:?}", e))?;
        self.profile = profile;
        Ok(())
    }

    pub async fn register_profile(&mut self) -> Result<(), String> {
        self.register_profile_with(FirstCallRetry::never())
            .await
    }

    /// Like [`Self::register_profile`], repeating the call under `retry` while the
    /// mediator refuses a DID it has not admitted yet.
    pub async fn register_profile_with(
        &mut self,
        retry: FirstCallRetry,
    ) -> Result<(), String> {
        let profile = profile_add(&self.atm, &self.profile, false, retry)
            .await
            .map_err(|e| format!("Failed to register profile: {:?}", e))?;
        self.profile = profile;
        Ok(())
    }

    pub async fn pack_and_send_message(
        &self,
        message: &DIDCommMessage,
        to_did: &str,
        from_did: &str,
    ) -> Result<(), String> {
        self.pack_and_send(message, to_did, from_did)
            .await
            .map_err(|failure| failure.to_string())
    }

    /// [`Self::pack_and_send_message`], saying on failure whether the
    /// message may have reached the mediator.
    pub async fn pack_and_send(
        &self,
        message: &DIDCommMessage,
        to_did: &str,
        from_did: &str,
    ) -> Result<(), SendFailure> {
        #[cfg(test)]
        if let Some(sent) = test_send_hook::intercept(message, to_did) {
            return sent;
        }
        let packed = self
            .atm
            .pack_encrypted(message, to_did, Some(from_did), Some(from_did))
            .await
            .map_err(|e| SendFailure::NotSent(format!("Failed to pack message: {:?}", e)))?;

        let forward_via = match self
            .profile
            .inner
            .mediator
            .as_ref()
        {
            Some(mediator) => {
                let recipient_uri = self
                    .resolved_document(to_did)
                    .await
                    .and_then(|doc| messaging_service_uri(&doc));
                let own_endpoints: Vec<String> = mediator
                    .rest_endpoint
                    .iter()
                    .cloned()
                    .chain(
                        self.resolved_document(&mediator.did)
                            .await
                            .map(|doc| service_uris(&doc))
                            .unwrap_or_default(),
                    )
                    .collect();
                forward_target(&mediator.did, &own_endpoints, recipient_uri.as_deref())
            }
            None => None,
        };
        match forward_via {
            Some(own_mediator_did) => {
                info!(
                    message_id = %message.id,
                    mediator_did = %own_mediator_did,
                    recipient_did = %to_did,
                    "Recipient is on another mediator; forwarding through our own mediator"
                );
                self.atm
                    .forward_and_send_message(
                        &self.profile,
                        false,
                        &packed.0,
                        Some(&message.id),
                        own_mediator_did,
                        to_did,
                        None,
                        None,
                        false,
                    )
                    .await
                    .map_err(|e| SendFailure::MayHaveBeenSent(format!("Failed to send message: {:?}", e)))?;
            }
            None => {
                self.atm
                    .send_message(&self.profile, &packed.0, &message.id, false, false)
                    .await
                    .map_err(|e| SendFailure::MayHaveBeenSent(format!("Failed to send message: {:?}", e)))?;
            }
        }

        Ok(())
    }

    /// The resolved DID document as JSON, or `None` when it cannot be
    /// resolved. Documents already used for packing come from the resolver
    /// cache.
    async fn resolved_document(
        &self,
        did: &str,
    ) -> Option<serde_json::Value> {
        match self
            .tdk_state
            .did_resolver()
            .resolve(did)
            .await
        {
            Ok(resolved) => serde_json::to_value(&resolved.doc).ok(),
            Err(e) => {
                debug!("Could not resolve {} to choose a route: {:?}", did, e);
                None
            }
        }
    }

    pub async fn live_stream_next(
        &self,
        timeout: Duration,
        auto_delete: bool,
    ) -> Result<Option<(DIDCommMessage, Box<UnpackMetadata>)>, String> {
        self.atm
            .message_pickup()
            .live_stream_next(&self.profile, Some(timeout), auto_delete)
            .await
            .map_err(|e| format!("live_stream_next failed: {:?}", e))
    }

    pub async fn preflight_check(
        &self,
        timeout: Duration,
    ) -> Result<(), String> {
        let result = tokio::time::timeout(
            timeout,
            self.atm
                .message_pickup()
                .send_status_request(&self.profile, true, None),
        )
        .await;

        match result {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(format!("Pre-flight status check failed: {:?}", e)),
            Err(_elapsed) => Err(format!("Pre-flight timed out after {:?}", timeout)),
        }
    }

    pub fn atm(&self) -> &Arc<ATM> {
        &self.atm
    }

    /// A guard that shuts this client's messaging SDK instance down when it is
    /// dropped, on every path out of a one-shot exchange or a cancelled setup,
    /// unless it is disarmed. The SDK keeps an instance alive after its last
    /// handle is dropped, so a client that is not kept must be shut down.
    pub fn shut_down_on_drop(&self) -> ShutDownOnDrop {
        ShutDownOnDrop::new(&self.atm, &self.profile.inner.did)
    }

    pub fn profile(&self) -> &Arc<ATMProfile> {
        &self.profile
    }

    pub fn tdk_state(&self) -> &Arc<TDKSharedState> {
        &self.tdk_state
    }

    /// Retrieve an OOB invitation from a URL.
    ///
    /// The URL is attacker-influenceable (it is posted to `connect-via-oob`), so
    /// the fetch goes through the shared SSRF egress guard ([`EgressPolicy::Strict`]):
    /// the host is validated, resolved once, pinned to that vetted address, and
    /// every redirect hop is re-validated. A loopback/private/link-local/metadata
    /// target — or a redirect to one — fails closed instead of being fetched.
    pub async fn retrieve_oob_invite(url: &str) -> Result<DIDCommMessage, String> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        let response = match guarded_send_inner(
            Method::GET,
            url,
            headers,
            None,
            EgressPolicy::Strict,
            Duration::from_secs(EXTERNAL_TIMEOUT_SECS),
            bdd_egress_allowlist().as_deref(),
        )
        .await
        {
            Ok(response) => response,
            Err(EgressError::Blocked(reason)) => {
                tracing::warn!("OOB invitation fetch blocked by egress policy for {}: {}", url, reason);
                return Err("OOB URL blocked by egress policy".to_string());
            }
            Err(other) => return Err(format!("Failed to retrieve OOB invitation from {}: {}", url, other)),
        };

        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| format!("Failed to read OOB invitation response body: {}", e))?;
        if !status.is_success() {
            return Err(format!("OOB invitation fetch failed with status {}", status));
        }

        parse_oob_invitation_message(&body)
    }
}

/// The ATM configuration every gateway DIDComm client uses. It keeps the SDK's
/// default unpack policy: authcrypt-only envelopes whose `from` must equal the
/// authcrypt sender, so a received message's `from` is the authenticated sender
/// that the listener's mediator and active-peer checks rely on.
pub(crate) fn atm_config(cache_config: Option<&super::gateway::CacheConfig>) -> Result<ATMConfig, String> {
    let mut builder = ATMConfig::builder();
    if let Some(cfg) = cache_config {
        builder = builder
            .with_fetch_cache_limit_count(cfg.inbound_cache_count)
            .with_fetch_cache_limit_bytes(cfg.inbound_cache_bytes);
    }
    builder
        .build()
        .map_err(|e| format!("Failed to build ATM config: {}", e))
}

/// The mediator to send a `routing/2.0/forward` through, or `None` to send
/// directly.
///
/// A recipient whose `DIDCommMessaging` service names another mediator is
/// reached through our own mediator, which relays it on. When the recipient
/// shares our mediator, or the route cannot be told, the message goes
/// directly. URLs are compared by host and port, since connection point DIDs
/// carry the mediator's origin while the profile carries its REST endpoint.
/// Our mediator is known by every endpoint in `own_endpoints` (its REST
/// endpoint and its DID document's service endpoints) and by the origin
/// derived from its `did:web`, because connection point DIDs may carry any of
/// them. DIDs are compared without a trailing `:.well-known`.
fn forward_target<'a>(
    own_mediator_did: &'a str,
    own_endpoints: &[String],
    recipient_uri: Option<&str>,
) -> Option<&'a str> {
    let recipient_uri = recipient_uri?;
    if recipient_uri.starts_with("did:") {
        return (normalized_did(recipient_uri) != normalized_did(own_mediator_did)).then_some(own_mediator_did);
    }
    let recipient = endpoint_authority(recipient_uri)?;
    let derived = crate::gateways::connection_points::extract_mediator_url(own_mediator_did)
        .ok()
        .and_then(|url| endpoint_authority(&url));
    let own: Vec<(String, u16)> = own_endpoints
        .iter()
        .filter_map(|endpoint| endpoint_authority(endpoint))
        .chain(derived)
        .collect();
    if own.is_empty() || own.contains(&recipient) {
        return None;
    }
    Some(own_mediator_did)
}

fn normalized_did(did: &str) -> &str {
    did.strip_suffix(":.well-known")
        .unwrap_or(did)
}

fn endpoint_authority(uri: &str) -> Option<(String, u16)> {
    let url = url::Url::parse(uri).ok()?;
    let host = url
        .host_str()?
        .to_ascii_lowercase();
    Some((host, url.port_or_known_default()?))
}

/// The first `DIDCommMessaging` service endpoint URI in a DID document.
fn messaging_service_uri(doc: &serde_json::Value) -> Option<String> {
    let services = doc
        .get("service")?
        .as_array()?;
    services
        .iter()
        .filter(|service| match service.get("type") {
            Some(serde_json::Value::String(kind)) => kind == "DIDCommMessaging",
            Some(serde_json::Value::Array(kinds)) => kinds
                .iter()
                .any(|kind| kind.as_str() == Some("DIDCommMessaging")),
            _ => false,
        })
        .find_map(|service| endpoint_uri(service.get("serviceEndpoint")?))
}

/// Every service endpoint URI in a DID document, of any service type.
fn service_uris(doc: &serde_json::Value) -> Vec<String> {
    let Some(services) = doc
        .get("service")
        .and_then(|services| services.as_array())
    else {
        return Vec::new();
    };
    services
        .iter()
        .filter_map(|service| service.get("serviceEndpoint"))
        .flat_map(|endpoint| match endpoint {
            serde_json::Value::Array(entries) => entries
                .iter()
                .filter_map(endpoint_uri)
                .collect(),
            other => endpoint_uri(other)
                .into_iter()
                .collect::<Vec<_>>(),
        })
        .collect()
}

fn endpoint_uri(endpoint: &serde_json::Value) -> Option<String> {
    match endpoint {
        serde_json::Value::String(uri) => Some(uri.clone()),
        serde_json::Value::Object(map) => map
            .get("uri")?
            .as_str()
            .map(str::to_string),
        serde_json::Value::Array(entries) => entries
            .iter()
            .find_map(endpoint_uri),
        _ => None,
    }
}

async fn shut_down_atm(
    atm: &ATM,
    did: &str,
) {
    atm.graceful_shutdown().await;
    debug!("Shut down the messaging client of {}", did);
    #[cfg(test)]
    test_shutdowns::record(did);
}

/// Shuts a client's messaging SDK instance down when dropped; see
/// [`DIDCommClient::shut_down_on_drop`].
pub struct ShutDownOnDrop {
    atm: Option<Arc<ATM>>,
    did: String,
}

impl ShutDownOnDrop {
    fn new(
        atm: &Arc<ATM>,
        did: &str,
    ) -> Self {
        Self {
            atm: Some(Arc::clone(atm)),
            did: did.to_string(),
        }
    }

    /// Keep the client running: dropping a disarmed guard does nothing.
    pub fn disarm(mut self) {
        self.atm = None;
    }
}

impl Drop for ShutDownOnDrop {
    fn drop(&mut self) {
        let Some(atm) = self.atm.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let did = std::mem::take(&mut self.did);
        runtime.spawn(async move { shut_down_atm(&atm, &did).await });
    }
}

/// Test-only record of the DIDs whose messaging client was shut down.
#[cfg(test)]
pub(crate) mod test_shutdowns {
    fn shut_down_dids() -> &'static dashmap::DashSet<String> {
        static SHUT_DOWN: std::sync::OnceLock<dashmap::DashSet<String>> = std::sync::OnceLock::new();
        SHUT_DOWN.get_or_init(dashmap::DashSet::new)
    }

    pub(super) fn record(did: &str) {
        shut_down_dids().insert(did.to_string());
    }

    pub(crate) fn was_shut_down(did: &str) -> bool {
        shut_down_dids().contains(did)
    }

    /// Wait up to `within` for `did`'s client to be shut down, which a dropped
    /// guard does on a spawned task.
    pub(crate) async fn wait_for_shut_down(
        did: &str,
        within: std::time::Duration,
    ) -> bool {
        tokio::time::timeout(within, async {
            while !was_shut_down(did) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    }
}

/// Test-only stand-in for a peer gateway: a send to a DID with an installed
/// hook is handed to the hook instead of being packed and sent, so a test can
/// answer it, for example by completing the Fabric response waiter.
#[cfg(test)]
pub(crate) mod test_send_hook {
    use super::DIDCommMessage;

    type Hook = Box<dyn Fn(&DIDCommMessage) + Send + Sync>;

    fn hooks() -> &'static dashmap::DashMap<String, Hook> {
        static HOOKS: std::sync::OnceLock<dashmap::DashMap<String, Hook>> = std::sync::OnceLock::new();
        HOOKS.get_or_init(dashmap::DashMap::new)
    }

    /// Hand every send to `to_did` to `hook` until [`uninstall`] is called.
    pub(crate) fn install(
        to_did: &str,
        hook: impl Fn(&DIDCommMessage) + Send + Sync + 'static,
    ) {
        hooks().insert(to_did.to_string(), Box::new(hook));
    }

    pub(crate) fn uninstall(to_did: &str) {
        hooks().remove(to_did);
        failures().remove(to_did);
    }

    fn failures() -> &'static dashmap::DashMap<String, super::SendFailure> {
        static FAILURES: std::sync::OnceLock<dashmap::DashMap<String, super::SendFailure>> = std::sync::OnceLock::new();
        FAILURES.get_or_init(dashmap::DashMap::new)
    }

    /// Fail every send to `to_did` with `failure` until [`uninstall`] is
    /// called.
    pub(crate) fn fail(
        to_did: &str,
        failure: super::SendFailure,
    ) {
        failures().insert(to_did.to_string(), failure);
    }

    pub(super) fn intercept(
        message: &DIDCommMessage,
        to_did: &str,
    ) -> Option<Result<(), super::SendFailure>> {
        if let Some(failure) = failures().get(to_did) {
            return Some(Err(failure.clone()));
        }
        hooks()
            .get(to_did)
            .map(|hook| hook(message))
            .map(Ok)
    }
}

#[cfg(test)]
mod tests {
    /// The listener trusts `message.from` only because the SDK refuses every
    /// envelope that is not authcrypt and every `from` that differs from the
    /// authcrypt sender. Pin that, so an SDK upgrade cannot relax it silently.
    #[test]
    fn received_messages_are_authcrypt_only_with_a_sender_bound_from() {
        use affinidi_messaging_sdk::config::MessageWrappingType;

        let config = atm_config(None).unwrap();
        let policy = config.unpack_policy();
        assert!(policy.validate_addressing_consistency);
        for wrapping in [
            MessageWrappingType::AuthcryptPlaintext,
            MessageWrappingType::AuthcryptSignPlaintext,
            MessageWrappingType::AnoncryptAuthcryptPlaintext,
        ] {
            assert!(policy.accepts(wrapping), "{wrapping:?}");
        }
        for wrapping in [
            MessageWrappingType::Plaintext,
            MessageWrappingType::SignedPlaintext,
            MessageWrappingType::AnoncryptPlaintext,
            MessageWrappingType::AnoncryptSignPlaintext,
        ] {
            assert!(!policy.accepts(wrapping), "{wrapping:?}");
        }
    }

    use super::*;

    fn sample_invitation() -> DIDCommMessage {
        DIDCommMessage::build(
            "test-invite-id".to_string(),
            "https://didcomm.org/out-of-band/2.0/invitation".to_string(),
            serde_json::json!({}),
        )
        .from("did:example:inviter".to_string())
        .finalize()
    }

    #[test]
    fn parse_oob_invitation_message_accepts_envelope() {
        let msg = sample_invitation();
        let msg_json = serde_json::to_string(&msg).unwrap();
        let data = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(msg_json.as_bytes());
        let body = serde_json::json!({ "data": data }).to_string();

        let parsed = parse_oob_invitation_message(&body).expect("envelope parses");
        assert_eq!(parsed.id, "test-invite-id");
        assert_eq!(parsed.from.as_deref(), Some("did:example:inviter"));
    }

    #[test]
    fn parse_oob_invitation_message_accepts_direct_json() {
        let msg = sample_invitation();
        let body = serde_json::to_string(&msg).unwrap();

        let parsed = parse_oob_invitation_message(&body).expect("direct JSON parses");
        assert_eq!(parsed.id, "test-invite-id");
    }

    #[test]
    fn parse_oob_invitation_message_rejects_garbage() {
        assert!(parse_oob_invitation_message("not json").is_err());
    }

    #[tokio::test]
    async fn retrieve_oob_invite_blocks_loopback() {
        let err = DIDCommClient::retrieve_oob_invite("http://127.0.0.1:9/oob?_oobid=x")
            .await
            .expect_err("loopback must be blocked");
        assert!(err.contains("blocked by egress policy"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn retrieve_oob_invite_blocks_cloud_metadata() {
        let err = DIDCommClient::retrieve_oob_invite("http://169.254.169.254/latest/meta-data/")
            .await
            .expect_err("metadata must be blocked");
        assert!(err.contains("blocked by egress policy"), "unexpected error: {err}");
    }

    const UNREACHABLE_MEDIATOR_DID: &str = "did:web:localhost%3A1";

    fn unreachable_mediator_document() -> serde_json::Value {
        serde_json::json!({
            "id": UNREACHABLE_MEDIATOR_DID,
            "service": [{
                "id": format!("{UNREACHABLE_MEDIATOR_DID}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": "https://localhost:1/mediator/v1", "accept": ["didcomm/v2"] }]
            }]
        })
    }

    #[tokio::test]
    async fn a_supplied_mediator_document_is_cached_before_the_profile_resolves_its_mediator() {
        let client = super::DIDCommClient::new_with_mediator_document(
            "did:example:connection-point".to_string(),
            Vec::new(),
            Some(UNREACHABLE_MEDIATOR_DID.to_string()),
            Some(unreachable_mediator_document()),
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            client
                .profile()
                .get_mediator_rest_endpoint()
                .as_deref(),
            Some("https://localhost:1/mediator/v1")
        );
    }

    #[tokio::test]
    async fn without_a_supplied_document_an_unresolvable_mediator_leaves_the_profile_without_one() {
        let client = super::DIDCommClient::new(
            "did:example:connection-point".to_string(),
            Vec::new(),
            Some(UNREACHABLE_MEDIATOR_DID.to_string()),
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            client
                .profile()
                .get_mediator_rest_endpoint(),
            None
        );
    }

    #[tokio::test]
    async fn a_dropped_shut_down_guard_shuts_the_client_down() {
        let did = "did:example:dropped-shut-down-guard";
        let client = DIDCommClient::new(did.to_string(), Vec::new(), None, None)
            .await
            .unwrap();

        drop(client.shut_down_on_drop());

        assert!(test_shutdowns::wait_for_shut_down(did, Duration::from_secs(5)).await);
    }

    #[tokio::test]
    async fn a_disarmed_shut_down_guard_leaves_the_client_running() {
        let did = "did:example:disarmed-shut-down-guard";
        let client = DIDCommClient::new(did.to_string(), Vec::new(), None, None)
            .await
            .unwrap();

        client
            .shut_down_on_drop()
            .disarm();

        assert!(!test_shutdowns::wait_for_shut_down(did, Duration::from_millis(200)).await);
    }

    #[tokio::test]
    async fn a_held_shut_down_guard_leaves_the_client_running() {
        let did = "did:example:held-shut-down-guard";
        let client = DIDCommClient::new(did.to_string(), Vec::new(), None, None)
            .await
            .unwrap();

        let _guard = client.shut_down_on_drop();
        tokio::task::yield_now().await;

        assert!(!test_shutdowns::was_shut_down(did));
    }

    const OWN_MEDIATOR: &str = "did:web:m1.example.com";

    #[test]
    fn a_recipient_on_our_mediator_is_sent_directly() {
        assert_eq!(
            super::forward_target(
                OWN_MEDIATOR,
                &["https://m1.example.com/mediator/v1".to_string()],
                Some("https://m1.example.com")
            ),
            None
        );
    }

    #[test]
    fn a_recipient_on_another_mediator_is_forwarded_through_ours() {
        assert_eq!(
            super::forward_target(
                OWN_MEDIATOR,
                &["https://m1.example.com/mediator/v1".to_string()],
                Some("https://m2.example.com")
            ),
            Some(OWN_MEDIATOR)
        );
    }

    #[test]
    fn mediators_on_one_host_but_different_ports_are_different_mediators() {
        assert_eq!(
            super::forward_target(OWN_MEDIATOR, &["http://127.0.0.1:7037".to_string()], Some("http://127.0.0.1:7038")),
            Some(OWN_MEDIATOR)
        );
        assert_eq!(
            super::forward_target(
                OWN_MEDIATOR,
                &["http://127.0.0.1:7037/mediator/v1".to_string()],
                Some("http://127.0.0.1:7037")
            ),
            None
        );
    }

    #[test]
    fn a_did_service_uri_is_compared_with_our_mediator_did() {
        assert_eq!(super::forward_target(OWN_MEDIATOR, &[], Some(OWN_MEDIATOR)), None);
        assert_eq!(super::forward_target(OWN_MEDIATOR, &[], Some("did:web:m2.example.com")), Some(OWN_MEDIATOR));
    }

    #[test]
    fn without_a_known_route_the_message_is_sent_directly() {
        assert_eq!(super::forward_target(OWN_MEDIATOR, &["https://m1.example.com".to_string()], None), None);
        assert_eq!(
            super::forward_target(OWN_MEDIATOR, &["https://m1.example.com".to_string()], Some("not a url")),
            None
        );
        assert_eq!(super::forward_target("did:peer:2.mediator", &[], Some("https://m2.example.com")), None);
    }

    #[test]
    fn a_recipient_minted_with_our_did_web_origin_is_on_our_mediator() {
        let own = "did:web:localhost%3A7037";
        assert_eq!(
            super::forward_target(own, &["http://mediator:7037".to_string()], Some("https://localhost:7037")),
            None
        );
        assert_eq!(
            super::forward_target(own, &["http://mediator:7037".to_string()], Some("http://mediator:7037")),
            None
        );
        assert_eq!(
            super::forward_target(own, &["http://mediator:7037".to_string()], Some("http://other:7037")),
            Some(own)
        );
    }

    #[test]
    fn our_rest_endpoint_falls_back_to_the_did_web_origin() {
        assert_eq!(super::forward_target(OWN_MEDIATOR, &[], Some("https://m1.example.com")), None);
        assert_eq!(super::forward_target(OWN_MEDIATOR, &[], Some("https://m2.example.com")), Some(OWN_MEDIATOR));
    }

    #[test]
    fn any_endpoint_in_our_mediator_document_counts_as_our_mediator() {
        let own_endpoints = vec!["https://m1.example.com".to_string(), "http://m1.internal:7037".to_string()];

        assert_eq!(super::forward_target(OWN_MEDIATOR, &own_endpoints, Some("http://m1.internal:7037")), None);
        assert_eq!(
            super::forward_target(OWN_MEDIATOR, &own_endpoints, Some("http://m2.internal:7037")),
            Some(OWN_MEDIATOR)
        );
    }

    #[test]
    fn mediator_dids_are_compared_without_the_well_known_suffix() {
        assert_eq!(super::forward_target(OWN_MEDIATOR, &[], Some("did:web:m1.example.com:.well-known")), None);
        assert_eq!(super::forward_target("did:web:m1.example.com:.well-known", &[], Some(OWN_MEDIATOR)), None);
    }

    #[test]
    fn every_service_uri_is_collected_from_a_document() {
        let doc = serde_json::json!({ "service": [
            { "type": "DIDCommMessaging", "serviceEndpoint": [{ "uri": "https://m1.example.com" }, { "uri": "wss://m1.example.com/ws" }] },
            { "type": "Other", "serviceEndpoint": "http://m1.internal:7037" }
        ]});

        assert_eq!(
            super::service_uris(&doc),
            vec!["https://m1.example.com", "wss://m1.example.com/ws", "http://m1.internal:7037"]
        );
        assert!(super::service_uris(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn the_messaging_service_uri_is_read_from_each_endpoint_shape() {
        let object = serde_json::json!({ "service": [
            { "type": "LinkedDomains", "serviceEndpoint": "https://example.com" },
            { "type": "DIDCommMessaging", "serviceEndpoint": { "uri": "https://m2.example.com" } }
        ]});
        let array = serde_json::json!({ "service": [
            { "type": ["DIDCommMessaging"], "serviceEndpoint": [{ "uri": "did:web:m2.example.com" }] }
        ]});
        let string = serde_json::json!({ "service": [
            { "type": "DIDCommMessaging", "serviceEndpoint": "https://m2.example.com" }
        ]});

        assert_eq!(super::messaging_service_uri(&object).as_deref(), Some("https://m2.example.com"));
        assert_eq!(super::messaging_service_uri(&array).as_deref(), Some("did:web:m2.example.com"));
        assert_eq!(super::messaging_service_uri(&string).as_deref(), Some("https://m2.example.com"));
        assert_eq!(super::messaging_service_uri(&serde_json::json!({})), None);
    }
}
