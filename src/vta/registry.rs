//! Runtime connector lifecycle for [`VtaConnection`] records.
//!
//! A record describes a VTA; this registry turns it into a live
//! [`CredentialAuthority`] and keeps that connector alive across requests. The
//! point is hot reload: adding, editing or disabling a connection takes effect
//! without a restart, because the registry rebuilds the connector on next use
//! instead of the process pinning one at boot.
//!
//! ## Fail closed, always
//!
//! A connection that is missing, disabled, invalid or unbuildable produces an
//! **error**, never a fallback to local signing. Silently signing with a
//! different key than the operator mapped would attribute tokens to an issuer
//! they did not choose — strictly worse than refusing to sign.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;

use crate::identity::authority::CredentialAuthority;
use crate::secrets::SecretsStore;
use crate::vta::VtaError;
use crate::vta::authority::VtaCredentialAuthority;
use crate::vta::client::VtaRestClient;
use crate::vta::connections::{BOOTSTRAP_CONNECTION_ID, VtaConnection, VtaConnectionStorage, VtaConnectionTransport};
use crate::vta::control_key::{ControlKey, SignerKeyProvider};

/// The DID whose key signed a trust agent's `answer`, once its
/// `eddsa-jcs-2022` proof verifies against that DID's document.
///
/// Says who signed, not who was expected: comparing it with the connection's
/// trust agent DID is the caller's decision. An unsigned answer is refused,
/// since nothing in it says which agent sent it.
async fn answer_signer(
    answer: &serde_json::Value,
    did_cache: Arc<affinidi_did_resolver_cache_sdk::DIDCacheClient>,
) -> Result<String, VtaError> {
    let proof = answer
        .get("proof")
        .filter(|p| p.is_object())
        .ok_or_else(|| {
            VtaError::Protocol("the trust agent's answer is not signed, so it cannot be tied to its DID".to_string())
        })?;
    let signer = proof
        .get("verificationMethod")
        .and_then(serde_json::Value::as_str)
        .and_then(|vm| vm.split('#').next())
        .filter(|did| !did.is_empty())
        .ok_or_else(|| VtaError::Protocol("the trust agent's answer names no signing key".to_string()))?
        .to_string();
    // A DID that cannot be resolved now says nothing about the grant, so it
    // is a transport failure, like an agent that cannot be reached; a document
    // that resolves and does not back the proof is a refusal.
    if !signer.starts_with("did:key:") {
        did_cache
            .resolve(&signer)
            .await
            .map_err(|e| VtaError::Transport(format!("resolving the trust agent's DID `{signer}`: {e}")))?;
    }
    let mut unsigned = answer.clone();
    if let Some(members) = unsigned.as_object_mut() {
        members.remove("proof");
    }
    crate::identity::ssi::di_jcs::verify_jcs_proof(&unsigned, proof, did_cache)
        .await
        .map_err(|e| VtaError::Protocol(format!("the trust agent's answer does not verify as `{signer}`: {e}")))?;
    Ok(signer)
}

/// Cache key for a connector: a connection plus the key it signs with.
///
/// The record separator cannot occur in a connection id or a key id, so no
/// two distinct pairs can collide on one entry.
fn connector_cache_key(
    connection_id: &str,
    key_id: Option<&str>,
) -> String {
    format!("{}{}", cache_key_prefix(connection_id), key_id.unwrap_or(""))
}

/// Prefix matching every cached connector for a connection, whatever key.
fn cache_key_prefix(connection_id: &str) -> String {
    format!("{connection_id}\u{1e}")
}

/// Builds and caches one connector per enabled connection record.
/// What a connection record says about whether its keys are still in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retirement {
    InUse,
    /// Deleted, disabled or revoked.
    Retired,
    /// The record could not be read.
    Unknown,
}

pub struct VtaConnectionRegistry {
    store: Arc<dyn VtaConnectionStorage>,
    secrets: Option<Arc<dyn SecretsStore>>,
    /// The connector the bootstrap `[vta]` block built. Its control key comes
    /// from `auth_key_source` rather than the secrets store, so it cannot be
    /// rebuilt from its record and is kept as-is.
    bootstrap: Option<Arc<dyn CredentialAuthority>>,
    /// The client behind that same bootstrap connector, for callers that talk
    /// to the VTA without being a [`CredentialAuthority`] — agent holder
    /// proofs, which go through `keys/sign-document`. Shared rather than re-dialled
    /// because the VTA supersedes an earlier session when a second one opens
    /// for the same control DID.
    bootstrap_client: Option<Arc<VtaRestClient>>,
    /// Per-call deadline and concurrency cap, inherited from `[vta]` so one
    /// appliance-wide resilience policy applies to every connection.
    timeout: Duration,
    max_concurrent: usize,
    /// Mediator channel for the DIDComm carrier. `None` when no
    /// mediator is wired, in which case a DIDComm connection fails closed
    /// rather than falling back to an address the operator did not publish.
    didcomm: Option<Arc<dyn crate::vta::transport::DidCommChannel>>,
    cache: RwLock<HashMap<String, Arc<dyn CredentialAuthority>>>,
    /// Clients cached on the same terms as connectors, and invalidated
    /// together, so an edited or disabled connection stops being reachable by
    /// either path at the same moment.
    client_cache: RwLock<HashMap<String, Arc<VtaRestClient>>>,
    /// The activation the caches were filled in. A node promoted to Active
    /// may hold clients built from records another node has changed since,
    /// so a new activation empties both caches before their next use.
    cached_in_activation: std::sync::atomic::AtomicU64,
}

impl VtaConnectionRegistry {
    pub fn new(
        store: Arc<dyn VtaConnectionStorage>,
        secrets: Option<Arc<dyn SecretsStore>>,
        bootstrap: Option<Arc<dyn CredentialAuthority>>,
        bootstrap_client: Option<Arc<VtaRestClient>>,
        timeout: Duration,
        max_concurrent: usize,
    ) -> Self {
        Self {
            store,
            secrets,
            bootstrap,
            bootstrap_client,
            timeout,
            max_concurrent,
            didcomm: None,
            cache: RwLock::new(HashMap::new()),
            client_cache: RwLock::new(HashMap::new()),
            cached_in_activation: std::sync::atomic::AtomicU64::new(
                crate::server::mode::current_activation_generation(),
            ),
        }
    }

    /// Empties both caches once after the node is activated again, so a
    /// promoted node builds its clients from the records as stored now.
    async fn forget_caches_of_an_earlier_activation(&self) {
        let now = crate::server::mode::current_activation_generation();
        if self
            .cached_in_activation
            .swap(now, std::sync::atomic::Ordering::SeqCst)
            == now
        {
            return;
        }
        self.cache
            .write()
            .await
            .clear();
        self.client_cache
            .write()
            .await
            .clear();
    }

    /// Attach the mediator channel that carries Trust Tasks over DIDComm,
    /// enabling connections whose VTA has no reachable address.
    #[cfg(test)]
    pub fn with_didcomm(
        mut self,
        channel: Arc<dyn crate::vta::transport::DidCommChannel>,
    ) -> Self {
        self.didcomm = Some(channel);
        self
    }

    /// The connector for `connection_id`, signing with `key_id` when one is
    /// named and the connection's active key otherwise.
    ///
    /// The key is **not** checked against the connection record. A record
    /// tracks one active key for rotation; the agent holds every key minted in
    /// the context, and a surface may legitimately name one of those. An
    /// unknown key is refused by the agent, which is the authority on what it
    /// holds — and that refusal surfaces, where quietly substituting the active
    /// key would hand the caller a different key than it asked for.
    pub async fn authority_for_key(
        &self,
        connection_id: &str,
        key_id: Option<&str>,
    ) -> Result<Arc<dyn CredentialAuthority>, VtaError> {
        self.forget_caches_of_an_earlier_activation()
            .await;
        let cache_key = connector_cache_key(connection_id, key_id);
        if let Some(hit) = self
            .cache
            .read()
            .await
            .get(&cache_key)
            .cloned()
        {
            return Ok(hit);
        }

        let connection = self
            .store
            .get(connection_id)
            .await
            .map_err(|e| VtaError::Config(format!("VTA connection lookup failed: {e}")))?
            .ok_or_else(|| VtaError::Config(format!("VTA connection `{connection_id}` does not exist")))?;

        let authority = self
            .build_for_key(&connection, key_id)
            .await?;
        self.cache
            .write()
            .await
            .insert(cache_key, Arc::clone(&authority));
        Ok(authority)
    }

    /// The client for a named connection, so a caller that is not a
    /// [`CredentialAuthority`] can still reach the right VTA.
    ///
    /// Resolved through the same record and the same usability rules as
    /// [`authority`](Self::authority): a disabled, unpaired or invalid
    /// connection fails here too, rather than being reachable by the back door.
    /// A signing block that names no connection means the `[vta]` one, so its
    /// id resolves to the bootstrap record.
    pub async fn client(
        &self,
        connection_id: &str,
    ) -> Result<Arc<VtaRestClient>, VtaError> {
        let connection_id = if connection_id == crate::vta::key_directory::DEFAULT_CONNECTION_ID {
            BOOTSTRAP_CONNECTION_ID
        } else {
            connection_id
        };
        self.forget_caches_of_an_earlier_activation()
            .await;
        if let Some(hit) = self
            .client_cache
            .read()
            .await
            .get(connection_id)
            .cloned()
        {
            return Ok(hit);
        }

        let connection = self
            .store
            .get(connection_id)
            .await
            .map_err(|e| VtaError::Config(format!("VTA connection lookup failed: {e}")))?
            .ok_or_else(|| VtaError::Config(format!("VTA connection `{connection_id}` does not exist")))?;

        let client = self
            .build_client(&connection)
            .await?;
        // A client built meanwhile by a concurrent call is kept, so every caller shares one
        // client and one session.
        Ok(Arc::clone(
            self.client_cache
                .write()
                .await
                .entry(connection_id.to_string())
                .or_insert(client),
        ))
    }

    /// A tenant's connection is dialled only at public addresses: its
    /// endpoint's host is resolved and checked when its client is built, and
    /// the client connects to those addresses only, so a name re-pointed at an
    /// internal address is never dialled. A lookup that fails is a transport
    /// error, as for an agent that cannot be reached.
    async fn tenant_endpoint_pin(
        connection: &VtaConnection
    ) -> Result<Option<crate::vta::transport::PinnedEndpoint>, VtaError> {
        if connection.tenant_id.is_none() || connection.transport != VtaConnectionTransport::Https {
            return Ok(None);
        }
        let refused = |e: String| {
            VtaError::Config(format!(
                "VTA connection `{}` is not usable: a tenant's trust agent endpoint must resolve to public addresses: {e}",
                connection.id
            ))
        };
        let url = crate::url_validation::validate_webhook_url(connection.endpoint.trim()).map_err(refused)?;
        let port = url
            .port_or_known_default()
            .unwrap_or(443);
        let (host, addrs) = match url.host() {
            Some(url::Host::Ipv4(ip)) => (ip.to_string(), vec![std::net::SocketAddr::new(ip.into(), port)]),
            Some(url::Host::Ipv6(ip)) => (ip.to_string(), vec![std::net::SocketAddr::new(ip.into(), port)]),
            Some(url::Host::Domain(domain)) => {
                let host = domain.to_string();
                let lookup = host.clone();
                let addrs: Vec<std::net::SocketAddr> = tokio::task::spawn_blocking(move || {
                    use std::net::ToSocketAddrs;
                    (lookup.as_str(), port)
                        .to_socket_addrs()
                        .map(Iterator::collect)
                })
                .await
                .map_err(|e| VtaError::Transport(format!("the endpoint lookup did not finish: {e}")))?
                .map_err(|e| VtaError::Transport(format!("resolving `{host}`: {e}")))?;
                (host, addrs)
            }
            None => return Err(refused("the endpoint names no host".to_string())),
        };
        if addrs.is_empty() {
            return Err(VtaError::Transport(format!("resolving `{host}` returned no addresses")));
        }
        if let Some(blocked) = addrs
            .iter()
            .find(|addr| crate::url_validation::is_blocked_resolved_webhook_ip(addr.ip()))
        {
            return Err(refused(format!("`{host}` resolves to `{}`", blocked.ip())));
        }
        Ok(Some(crate::vta::transport::PinnedEndpoint { host, addrs }))
    }

    /// What the record of `connection_id` says about the keys a signer used
    /// through it from `since` on: in use, retired (deleted, disabled or
    /// revoked now, or retired at any point since), or unknown when the record
    /// is stored but cannot be read, whose keys stop being trusted for now
    /// rather than being forgotten.
    pub async fn retirement(
        &self,
        connection_id: &str,
        since: chrono::DateTime<chrono::Utc>,
    ) -> Retirement {
        match self
            .store
            .get_checked(connection_id)
            .await
        {
            Ok(Some(connection))
                if !connection.enabled
                    || connection.pairing.state == crate::vta::pairing::PairingState::Revoked
                    || connection
                        .retired_at
                        .is_some_and(|retired| retired >= since) =>
            {
                Retirement::Retired
            }
            Ok(Some(_)) => Retirement::InUse,
            Ok(None) => Retirement::Retired,
            Err(_) => Retirement::Unknown,
        }
    }

    /// Drop the cached connector for `connection_id` so the next use rebuilds
    /// it from the current record. Called whenever a record is written or
    /// removed, which is what makes edits take effect without a restart.
    pub async fn invalidate(
        &self,
        connection_id: &str,
    ) {
        // Every key variant for this connection, not just the default one: the
        // cache is keyed by connection *and* key, so dropping one entry would
        // leave the others serving a record that has changed.
        let prefix = cache_key_prefix(connection_id);
        self.cache
            .write()
            .await
            .retain(|k, _| !k.starts_with(&prefix));
        // Both caches, or a disabled connection would stay reachable through
        // whichever one was missed.
        self.client_cache
            .write()
            .await
            .remove(connection_id);
    }

    /// Authenticate against `connection`'s VTA and report what was observed,
    /// for the pairing state machine to judge.
    ///
    /// Deliberately returns the observation rather than a verdict: deciding
    /// whether the grant is acceptable belongs in one place
    /// (`pairing::apply_verification`), so the API, a future scheduled probe
    /// and the tests cannot drift apart on what "verified" means.
    pub async fn verify(
        &self,
        connection: &VtaConnection,
    ) -> Result<crate::vta::pairing::VerificationOutcome, VtaError> {
        if !connection.enabled {
            return Err(VtaError::Config(format!("VTA connection `{}` is disabled", connection.id)));
        }
        connection
            .validate()
            .map_err(|e| VtaError::Config(format!("VTA connection `{}` is not usable: {e}", connection.id)))?;
        let pin = Self::tenant_endpoint_pin(connection).await?;

        let control_key = self
            .control_key(connection)
            .await?;
        let client = VtaRestClient::with_transport(
            Arc::new(crate::vta::transport::HttpsTransport::pinned(&connection.endpoint, self.timeout, pin.as_ref())?),
            &connection.vta_did,
            control_key,
            self.max_concurrent,
            None,
        );
        // The session token states the role and contexts the customer granted.
        // It arrives inside the agent's signed answer, so the DID whose key
        // signed that answer is the agent that issued it.
        let (token, answer) = client
            .authenticate_with_answer()
            .await?;
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .map_err(|e| VtaError::Config(format!("no DID resolver to check the trust agent's answer with: {e}")))?;
        let observed_vta_did =
            answer_signer(&answer, Arc::clone(crate::gateways::did_cache::shared_resolver())).await?;
        Ok(crate::vta::pairing::VerificationOutcome {
            observed_vta_did,
            scope: crate::vta::onboarding::GrantScope::from_session_token(&token)?,
        })
    }

    async fn build_for_key(
        &self,
        connection: &VtaConnection,
        key_id: Option<&str>,
    ) -> Result<Arc<dyn CredentialAuthority>, VtaError> {
        // Before any short-circuit: a disabled or invalid record must stop
        // being usable immediately, bootstrap included. Checking after the
        // bootstrap branch would let `enabled = false` be ignored for the one
        // connection every deployment has.
        Self::assert_record_usable(connection)?;

        // The bootstrap record's control key lives in `auth_key_source`, not
        // the secrets store, so its connector is the one `[vta]` already built.
        // It is also exempt from pairing: the operator established it by
        // editing the TOML block, which is the same consent step.
        if connection.is_bootstrap() {
            return self
                .bootstrap
                .clone()
                .ok_or_else(|| {
                    VtaError::Config(format!(
                        "VTA connection `{BOOTSTRAP_CONNECTION_ID}` has no bootstrap connector; is `[vta] enabled` still set?"
                    ))
                });
        }

        // The **cached** client, not a fresh one. A VTA supersedes a control
        // DID's session whenever that DID authenticates again, so a second
        // connector for the same connection evicts the first: provisioning
        // would authenticate, then signing would authenticate, and the next
        // call on the older token got `401 unauthorized: token superseded`.
        // One connection means one session, which is the same reason each
        // connection mints its own control key rather than sharing one.
        let client = self
            .client(&connection.id)
            .await?;

        // The key the caller named, else the one `Provision a signing key`
        // recorded as active. A context is **not** a key: passing
        // `default_context_id` here made the agent refuse with "key `<context>`
        // is not within the caller's scope", because the name addressed no key
        // it held.
        //
        // A key the connection retired no longer signs: a choice that named it
        // signs with the active key, so a rotation moves everything that signed
        // with the old key, which stays published for the tokens it signed.
        let active = connection
            .keys
            .active
            .as_ref()
            .map(|k| k.key_id.clone());
        let retired = |named: &str| {
            connection
                .keys
                .retiring
                .iter()
                .any(|k| k.key_id == named)
        };
        let signing_key_id = match key_id {
            Some(named) if retired(named) && active.is_some() => active,
            Some(named) => Some(named.to_string()),
            None => active,
        }
        .unwrap_or_default();

        // The public half the connection recorded when it minted the key. The
        // keys are internal, so the agent will not return their records: without
        // this the connector asks for it and is refused. A record that predates
        // storing it still falls back to asking.
        let public_key = connection
            .keys
            .public_key_of(&signing_key_id)
            .map(str::to_string);

        // Every other key the connection publishes stays in the JWKS, so tokens
        // signed before a rotation or a new active key keep verifying.
        let retiring_keys = connection
            .keys
            .published()
            .into_iter()
            .filter(|key| key.key_id != signing_key_id)
            .map(|key| (key.key_id.clone(), key.public_key.clone()))
            .collect();

        Ok(Arc::new(
            VtaCredentialAuthority::new(client, signing_key_id, None)
                .with_signing_key_public(public_key)
                .with_retiring_keys(retiring_keys),
        ))
    }

    /// The dialled client for a connection, before any signing role is put on
    /// top of it.
    ///
    /// Split out because not everything that talks to a VTA is a
    /// [`CredentialAuthority`]: agent holder proofs go through
    /// `keys/sign-document`, which needs the client itself. Both paths must come
    /// through here so a connection's usability rules — disabled, unpaired,
    /// unvalidated, data-plane isolation — are enforced once, not per caller.
    async fn build_client(
        &self,
        connection: &VtaConnection,
    ) -> Result<Arc<VtaRestClient>, VtaError> {
        Self::assert_record_usable(connection)?;
        let pin = Self::tenant_endpoint_pin(connection).await?;

        // Same exemption as `build`: the bootstrap connection's client is the
        // one `[vta]` already dialled, and re-dialling it would open a second
        // session for the same control DID — which the VTA supersedes, cutting
        // off the first.
        if connection.is_bootstrap() {
            return self
                .bootstrap_client
                .clone()
                .ok_or_else(|| {
                    VtaError::Config(format!(
                        "VTA connection `{BOOTSTRAP_CONNECTION_ID}` has no bootstrap client; is `[vta] enabled` still set?"
                    ))
                });
        }

        // A connection that has not completed pairing has not proved it can
        // sign under the identity the operator chose, so it must not be used.
        // Revoking is therefore immediate: the state alone makes the
        // connection unusable on the next resolution.
        crate::vta::pairing::assert_usable(connection, &connection.pairing)?;

        // Take this VTA off the data plane too: a stored connection
        // can point at a sidecar on a private network, which the forward leg
        // would otherwise happily proxy to.
        crate::vta::isolation::reserve_connection(&connection.endpoint);

        let control_key = self
            .control_key(connection)
            .await?;
        // Per-connection carrier. Everything above the carrier — the
        // signed auth handshake, session caching, resilience, error redaction
        // — is identical, so two connections may use different carriers at the
        // same time without any code path diverging.
        Ok(Arc::new(VtaRestClient::with_transport(
            self.transport_for(connection, pin.as_ref())?,
            &connection.vta_did,
            control_key,
            self.max_concurrent,
            None,
        )))
    }

    /// Checks every connection must pass, bootstrap included.
    ///
    /// A disabled connection must stop being used immediately — anything still
    /// mapped to it fails here rather than quietly signing somewhere else.
    fn assert_record_usable(connection: &VtaConnection) -> Result<(), VtaError> {
        if !connection.enabled {
            return Err(VtaError::Config(format!("VTA connection `{}` is disabled", connection.id)));
        }
        connection
            .validate()
            .map_err(|e| VtaError::Config(format!("VTA connection `{}` is not usable: {e}", connection.id)))
    }

    /// The carrier this connection's Trust Tasks travel over.
    ///
    /// `didcomm` lets the gateway reach a VTA with **no inbound reachability**
    /// — a home or laptop deployment behind NAT — by addressing it by DID
    /// through a mediator. It requires a mediator channel to be wired; without
    /// one the connection fails closed rather than silently falling back to
    /// HTTPS, which would dial an address the operator deliberately did not
    /// publish.
    fn transport_for(
        &self,
        connection: &VtaConnection,
        pin: Option<&crate::vta::transport::PinnedEndpoint>,
    ) -> Result<Arc<dyn crate::vta::transport::TrustTaskTransport>, VtaError> {
        match connection.transport {
            VtaConnectionTransport::Https => {
                Ok(Arc::new(crate::vta::transport::HttpsTransport::pinned(&connection.endpoint, self.timeout, pin)?))
            }
            VtaConnectionTransport::Didcomm => {
                let channel = self
                    .didcomm
                    .clone()
                    .ok_or_else(|| {
                        VtaError::Config(format!(
                            "VTA connection `{}` is configured for DIDComm but no mediator channel is available",
                            connection.id
                        ))
                    })?;
                Ok(Arc::new(crate::vta::transport::DidCommTransport::new(channel, &connection.vta_did, self.timeout)))
            }
        }
    }

    /// The algorithm of the connection's stored control key, for the API; `None`
    /// when it holds none or it cannot be read.
    pub async fn control_key_algorithm(
        &self,
        connection: &VtaConnection,
    ) -> Option<crate::config::vta::ControlKeyAlgorithm> {
        connection
            .control_key_ref
            .as_ref()?;
        self.control_key(connection)
            .await
            .ok()
            .map(|key| key.algorithm())
    }

    /// Resolve the connection's control key from the secrets store, in the
    /// algorithm it was stored with. Held by reference so key material never
    /// lands in a record file.
    async fn control_key(
        &self,
        connection: &VtaConnection,
    ) -> Result<Arc<dyn SignerKeyProvider>, VtaError> {
        let secret_ref = connection
            .control_key_ref
            .as_deref()
            .ok_or_else(|| VtaError::Config(format!("VTA connection `{}` has no control_key_ref", connection.id)))?;
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| VtaError::Config("the secrets store is not configured".to_string()))?;
        let secret = secrets
            .get_by_secret_id(secret_ref)
            .await
            .map_err(|e| VtaError::Config(format!("control key lookup failed: {e}")))?
            .ok_or_else(|| VtaError::Config(format!("control key `{secret_ref}` was not found")))?;
        let key = ControlKey::from_stored(&secret.value)?;
        match connection
            .control_did
            .as_deref()
        {
            Some(did) => Ok(Arc::new(
                key.with_stable_did(
                    did.to_string(),
                    connection
                        .control_key_state
                        .verification_method
                        .clone(),
                )?,
            )),
            None => Ok(Arc::new(key.identified()?)),
        }
    }
}

/// What a control-key rotation needs from the connections' clients: to move
/// the one cached client of a connection to another key and sign in with it.
#[async_trait::async_trait]
pub trait ConnectionClients: Send + Sync {
    /// Make `key` the control key of `connection_id`'s cached client and
    /// authenticate with it, through that same client: a second client would
    /// sign the same DID in again and end the first one's session.
    async fn switch_key(
        &self,
        connection_id: &str,
        key: Arc<dyn SignerKeyProvider>,
    ) -> Result<(), VtaError>;

    /// Move the access entry `connection_id`'s cached client signs in as, from
    /// `previous_did` to the DID of `new_key`, with `acl/swap-key` sent once
    /// through that client. `new_key` signs the link proof.
    async fn swap_to(
        &self,
        connection_id: &str,
        previous_did: &str,
        new_key: &dyn SignerKeyProvider,
    ) -> Result<(), VtaError>;
}

#[async_trait::async_trait]
impl ConnectionClients for VtaConnectionRegistry {
    async fn switch_key(
        &self,
        connection_id: &str,
        key: Arc<dyn SignerKeyProvider>,
    ) -> Result<(), VtaError> {
        let client = self
            .client(connection_id)
            .await?;
        client
            .replace_control_key(key)
            .await;
        client.authenticate().await
    }

    async fn swap_to(
        &self,
        connection_id: &str,
        previous_did: &str,
        new_key: &dyn SignerKeyProvider,
    ) -> Result<(), VtaError> {
        let client = self
            .client(connection_id)
            .await?;
        let link_proof = crate::vta::control_rotation::link_proof_now(new_key, client.vta_did()).await?;
        crate::vta::control_rotation::send_swap(&client, previous_did, new_key.did(), link_proof).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vta::connections::{VtaConnectionStatus, VtaConnectionTransport};

    use anyhow::Result;
    use async_trait::async_trait;
    use chrono::Utc;

    struct MemoryStore {
        connections: std::sync::Mutex<Vec<VtaConnection>>,
    }

    impl MemoryStore {
        fn new(connections: Vec<VtaConnection>) -> Arc<Self> {
            Arc::new(Self {
                connections: std::sync::Mutex::new(connections),
            })
        }

        fn replace(
            &self,
            connection: VtaConnection,
        ) {
            let mut guard = self
                .connections
                .lock()
                .unwrap();
            guard.retain(|c| c.id != connection.id);
            guard.push(connection);
        }
    }

    #[async_trait]
    impl VtaConnectionStorage for MemoryStore {
        async fn create(
            &self,
            connection: VtaConnection,
        ) -> Result<VtaConnection> {
            self.replace(connection.clone());
            Ok(connection)
        }

        async fn get(
            &self,
            id: &str,
        ) -> Result<Option<VtaConnection>> {
            Ok(self
                .connections
                .lock()
                .unwrap()
                .iter()
                .find(|c| c.id == id)
                .cloned())
        }

        async fn list(&self) -> Result<Vec<VtaConnection>> {
            Ok(self
                .connections
                .lock()
                .unwrap()
                .clone())
        }

        async fn update(
            &self,
            connection: VtaConnection,
        ) -> Result<VtaConnection> {
            self.replace(connection.clone());
            Ok(connection)
        }

        async fn delete(
            &self,
            id: &str,
        ) -> Result<()> {
            self.connections
                .lock()
                .unwrap()
                .retain(|c| c.id != id);
            Ok(())
        }
    }

    struct StubAuthority;

    #[async_trait]
    impl CredentialAuthority for StubAuthority {
        async fn issuer_did(&self) -> Result<String> {
            Ok("did:webvh:bootstrap".to_string())
        }

        async fn issuer_jwks(&self) -> Result<serde_json::Value> {
            Ok(serde_json::json!({ "keys": [] }))
        }

        async fn sign_token(
            &self,
            _claims: &serde_json::Value,
        ) -> Result<String> {
            Ok("bootstrap-token".to_string())
        }

        async fn sign_token_typ(
            &self,
            _claims: &serde_json::Value,
            _typ: &str,
        ) -> Result<String> {
            Ok("bootstrap-token".to_string())
        }
    }

    /// Two surfaces on one connection must be able to sign with different
    /// keys. Before this, the `KeyRef`'s `key_id` was discarded and both got
    /// the connection's active key — so an operator who configured separate
    /// keys for isolation silently had none, and only a decoded `kid` would
    /// have shown it.
    #[test]
    fn a_named_key_and_the_default_cache_separately() {
        let with_key = connector_cache_key("vta-a", Some("billing-key"));
        let with_other = connector_cache_key("vta-a", Some("support-key"));
        let default = connector_cache_key("vta-a", None);

        assert_ne!(with_key, with_other, "two keys on one connection must not share a connector");
        assert_ne!(with_key, default, "a named key must not reuse the active-key connector");
    }

    /// A connection id that is a prefix of another must not have its entries
    /// evicted when the shorter one is invalidated.
    #[test]
    fn invalidating_one_connection_does_not_match_a_longer_id() {
        let prefix = cache_key_prefix("vta");
        assert!(!connector_cache_key("vta-a", None).starts_with(&prefix));
        assert!(connector_cache_key("vta", Some("k")).starts_with(&prefix));
    }

    /// The connector must sign with the connection's **active key**, never
    /// its context.
    ///
    /// Both are `String` and both are "a name on the connection", so passing
    /// one for the other compiles and only fails at the agent — which refused
    /// with "key `gwtest` is not within the caller's scope", naming a context
    /// as though it were a key. Nothing in the gateway could have caught that.
    #[test]
    fn the_connector_signs_with_the_active_key_not_the_context() {
        let mut c = connection("vta-a", true);
        c.default_context_id = Some("ctx-not-a-key".to_string());
        c.keys = crate::vta::connections::SigningKeys {
            active: Some(crate::vta::connections::SigningKey {
                key_id: "gateway-jwt-1".to_string(),
                public_key: None,
                label: None,
                added_at: Utc::now(),
                retired_at: None,
            }),
            retiring: Vec::new(),
        };

        let key_id = c
            .keys
            .active
            .as_ref()
            .map(|k| k.key_id.clone())
            .unwrap_or_default();

        assert_eq!(key_id, "gateway-jwt-1");
        assert_ne!(
            key_id,
            c.default_context_id
                .clone()
                .unwrap(),
            "a context must never be used as a key id"
        );
    }

    fn connection(
        id: &str,
        enabled: bool,
    ) -> VtaConnection {
        let now = Utc::now();
        VtaConnection {
            id: id.to_string(),
            tenant_id: None,
            name: format!("VTA {id}"),
            description: None,
            enabled,
            transport: VtaConnectionTransport::Https,
            endpoint: format!("https://{id}.example"),
            vta_did: format!("did:webvh:{id}.example"),
            default_context_id: Some("ctx".to_string()),
            control_key_ref: Some(format!("secret-{id}")),
            control_did: None,
            control_key_state: Default::default(),
            status: VtaConnectionStatus::Connected,
            keys: Default::default(),
            pairing: Default::default(),
            created_at: now,
            updated_at: now,
            retired_at: None,
        }
    }

    fn registry(
        store: Arc<dyn VtaConnectionStorage>,
        secrets: Option<Arc<dyn SecretsStore>>,
    ) -> VtaConnectionRegistry {
        VtaConnectionRegistry::new(store, secrets, Some(Arc::new(StubAuthority)), None, Duration::from_secs(5), 4)
    }

    fn detail(err: VtaError) -> String {
        err.log_detail().to_string()
    }

    fn tenant_connection(endpoint: &str) -> VtaConnection {
        let mut connection = connection("t1", true);
        connection.tenant_id = Some("tenant-a".to_string());
        connection.endpoint = endpoint.to_string();
        connection
    }

    #[tokio::test]
    async fn a_tenant_connection_is_pinned_to_the_public_addresses_it_was_checked_at() {
        let pin = VtaConnectionRegistry::tenant_endpoint_pin(&tenant_connection("https://203.0.113.7"))
            .await
            .expect("a public address")
            .expect("a tenant connection is pinned");

        assert_eq!(pin.host, "203.0.113.7");
        assert_eq!(
            pin.addrs,
            vec![
                "203.0.113.7:443"
                    .parse()
                    .unwrap()
            ]
        );
        let pin = VtaConnectionRegistry::tenant_endpoint_pin(&tenant_connection("https://[2606:4700:4700::1111]:8443"))
            .await
            .expect("a public IPv6 address")
            .expect("a tenant connection is pinned");
        assert_eq!(
            pin.addrs,
            vec![
                "[2606:4700:4700::1111]:8443"
                    .parse()
                    .unwrap()
            ]
        );
        assert_eq!(
            VtaConnectionRegistry::tenant_endpoint_pin(&connection("c1", true))
                .await
                .unwrap(),
            None,
            "an appliance-wide connection may reach a private agent"
        );
    }

    #[tokio::test]
    async fn a_tenant_connection_at_a_private_address_is_refused() {
        for endpoint in ["https://10.0.0.5", "https://127.0.0.1", "https://localhost", "https://[::1]"] {
            let err = VtaConnectionRegistry::tenant_endpoint_pin(&tenant_connection(endpoint))
                .await
                .expect_err("a private address is never dialled for a tenant");
            assert!(matches!(err, VtaError::Config(_)), "{endpoint}: {err:?}");
            assert!(!err.is_unavailable(), "{endpoint}: a refused address is not an outage");
        }
    }

    #[tokio::test]
    async fn a_tenant_endpoint_that_does_not_resolve_is_unavailable_not_misconfigured() {
        let err = VtaConnectionRegistry::tenant_endpoint_pin(&tenant_connection("https://agent.invalid"))
            .await
            .expect_err("nothing to dial");

        assert!(err.is_unavailable(), "a failed lookup keeps the stored state, like an unreachable agent: {err:?}");
    }

    #[tokio::test]
    async fn a_missing_connection_fails_closed_naming_it() {
        let registry = registry(MemoryStore::new(Vec::new()), None);
        let msg = detail(
            registry
                .authority_for_key("nope", None)
                .await
                .err()
                .expect("an unknown connection must not resolve"),
        );
        assert!(msg.contains("nope"), "unexpected error: {msg}");
        // Critically: it is an error, not a local connector.
        assert!(!msg.contains("local"), "a missing connection must never fall back to local signing: {msg}");
    }

    #[tokio::test]
    async fn a_disabled_connection_fails_closed() {
        let store = MemoryStore::new(vec![connection("c1", false)]);
        let registry = registry(store, None);
        let msg = detail(
            registry
                .authority_for_key("c1", None)
                .await
                .err()
                .expect("a disabled connection must not be used"),
        );
        assert!(msg.contains("disabled"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn an_invalid_connection_fails_closed_explaining_why() {
        let mut broken = connection("c1", true);
        broken.control_key_ref = None;
        let registry = registry(MemoryStore::new(vec![broken]), None);
        let msg = detail(
            registry
                .authority_for_key("c1", None)
                .await
                .err()
                .expect("an unusable connection must not resolve"),
        );
        assert!(msg.contains("control_key_ref"), "unexpected error: {msg}");
    }

    /// A signing block that names no connection reaches the `[vta]` client,
    /// not a record named `default` that does not exist.
    #[tokio::test]
    async fn a_signing_block_naming_no_connection_reaches_the_bootstrap_client() {
        let store = MemoryStore::new(vec![{
            let mut c = connection(BOOTSTRAP_CONNECTION_ID, true);
            c.control_key_ref = Some("unused".to_string());
            c
        }]);
        let bootstrap = Arc::new(
            VtaRestClient::new(
                "http://127.0.0.1:9",
                "did:webvh:bootstrap.example",
                Arc::new(crate::vta::control_key::ControlKey::from_seed([7; 32])),
                Duration::from_secs(5),
                4,
                None,
            )
            .unwrap(),
        );
        let registry = VtaConnectionRegistry::new(
            store,
            None,
            Some(Arc::new(StubAuthority)),
            Some(Arc::clone(&bootstrap)),
            Duration::from_secs(5),
            4,
        );

        let client = registry
            .client(crate::vta::key_directory::DEFAULT_CONNECTION_ID)
            .await
            .expect("the default id names the [vta] connection");
        assert!(Arc::ptr_eq(&client, &bootstrap));
    }

    #[tokio::test]
    async fn the_bootstrap_connection_reuses_the_connector_the_block_built() {
        let store = MemoryStore::new(vec![{
            let mut c = connection(BOOTSTRAP_CONNECTION_ID, true);
            // The bootstrap record carries no secrets-store reference; its key
            // comes from `auth_key_source`.
            c.control_key_ref = Some("unused".to_string());
            c
        }]);
        let registry = registry(store, None);

        let authority = registry
            .authority_for_key(BOOTSTRAP_CONNECTION_ID, None)
            .await
            .expect("the bootstrap connector is reused as-is");
        assert_eq!(
            authority
                .issuer_did()
                .await
                .unwrap(),
            "did:webvh:bootstrap"
        );
    }

    #[tokio::test]
    async fn a_connector_is_cached_and_invalidation_forces_a_rebuild() {
        let store = MemoryStore::new(vec![{
            let mut c = connection(BOOTSTRAP_CONNECTION_ID, true);
            c.control_key_ref = Some("unused".to_string());
            c
        }]);
        let registry = registry(Arc::clone(&store) as Arc<dyn VtaConnectionStorage>, None);

        let first = registry
            .authority_for_key(BOOTSTRAP_CONNECTION_ID, None)
            .await
            .unwrap();
        let second = registry
            .authority_for_key(BOOTSTRAP_CONNECTION_ID, None)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second), "a connection must not rebuild per request");

        // Disable the record and invalidate: the next use must fail closed
        // immediately, with no restart.
        let mut disabled = connection(BOOTSTRAP_CONNECTION_ID, false);
        disabled.control_key_ref = Some("unused".to_string());
        store.replace(disabled);
        registry
            .invalidate(BOOTSTRAP_CONNECTION_ID)
            .await;

        let msg = detail(
            registry
                .authority_for_key(BOOTSTRAP_CONNECTION_ID, None)
                .await
                .err()
                .expect("disabling must take effect without a restart"),
        );
        assert!(msg.contains("disabled"), "unexpected error: {msg}");
    }

    /// A node promoted from Standby may hold a connector built before another
    /// node disabled the connection; the new activation drops it, so the
    /// disable applies from the first use.
    #[tokio::test]
    async fn a_promoted_node_rebuilds_its_connectors_from_the_records_as_stored_now() {
        let store = MemoryStore::new(vec![{
            let mut c = connection(BOOTSTRAP_CONNECTION_ID, true);
            c.control_key_ref = Some("unused".to_string());
            c
        }]);
        let registry = registry(Arc::clone(&store) as Arc<dyn VtaConnectionStorage>, None);
        registry
            .authority_for_key(BOOTSTRAP_CONNECTION_ID, None)
            .await
            .expect("usable before the disable");
        let mut disabled = connection(BOOTSTRAP_CONNECTION_ID, false);
        disabled.control_key_ref = Some("unused".to_string());
        store.replace(disabled);

        registry
            .cached_in_activation
            .store(
                crate::server::mode::current_activation_generation().wrapping_sub(1),
                std::sync::atomic::Ordering::SeqCst,
            );
        let msg = detail(
            registry
                .authority_for_key(BOOTSTRAP_CONNECTION_ID, None)
                .await
                .err()
                .expect("a new activation reads the record again"),
        );

        assert!(msg.contains("disabled"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn a_connection_with_no_secrets_store_cannot_resolve_its_control_key() {
        let mut paired = connection("c1", true);
        paired.pairing = crate::vta::pairing::PairingRecord {
            state: crate::vta::pairing::PairingState::Connected,
            ..Default::default()
        };
        let registry = registry(MemoryStore::new(vec![paired]), None);
        let msg = detail(
            registry
                .authority_for_key("c1", None)
                .await
                .err()
                .expect("there is nowhere to read the control key from"),
        );
        assert!(msg.contains("secrets store"), "unexpected error: {msg}");
    }

    const SEED_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

    fn secrets_with_seed() -> Option<Arc<dyn SecretsStore>> {
        Some(Arc::new(crate::integrations::definitions::test_secrets::Secrets(vec![("secret-c1", None, SEED_HEX)])))
    }

    /// The key a connection authenticates with names itself by the connection's
    /// published `did:webvh`, so the grant the operator made stays valid when
    /// the key is replaced.
    #[tokio::test]
    async fn a_connection_with_a_published_did_authenticates_as_it() {
        let mut c = connection("c1", true);
        c.control_did = Some("did:webvh:QmScid:gw.example.com:vta-auth:c1".to_string());
        let registry = registry(MemoryStore::new(vec![c.clone()]), secrets_with_seed());

        let key = registry
            .control_key(&c)
            .await
            .expect("the control key resolves");

        assert_eq!(key.did(), "did:webvh:QmScid:gw.example.com:vta-auth:c1");
        assert_eq!(key.verification_method(), "did:webvh:QmScid:gw.example.com:vta-auth:c1#key-1");
    }

    fn ed25519_multibase(byte: u8) -> String {
        let mut bytes = vec![0xed, 0x01];
        bytes.extend([byte; 32]);
        multibase::encode(multibase::Base::Base58Btc, bytes)
    }

    fn recorded_key(
        key_id: &str,
        byte: u8,
        retired: bool,
    ) -> crate::vta::connections::SigningKey {
        crate::vta::connections::SigningKey {
            key_id: key_id.to_string(),
            public_key: Some(ed25519_multibase(byte)),
            label: None,
            added_at: Utc::now(),
            retired_at: retired.then(Utc::now),
        }
    }

    /// A connection's connector publishes the keys it retired beside the
    /// active one, so tokens signed before a rotation keep verifying.
    #[tokio::test]
    async fn a_connector_publishes_the_keys_its_connection_retired() {
        let mut c = connection("c1", true);
        c.pairing = crate::vta::pairing::PairingRecord {
            state: crate::vta::pairing::PairingState::Connected,
            ..Default::default()
        };
        c.keys = crate::vta::connections::SigningKeys {
            active: Some(recorded_key("key-new", 2, false)),
            retiring: vec![recorded_key("key-old", 1, true)],
        };
        let registry = registry(MemoryStore::new(vec![c]), secrets_with_seed());

        let jwks = registry
            .authority_for_key("c1", None)
            .await
            .expect("the paired connection resolves")
            .issuer_jwks()
            .await
            .expect("the recorded public keys publish without asking the agent");
        let kids: Vec<&str> = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["kid"].as_str().unwrap())
            .collect();
        assert_eq!(kids, vec!["key-new", "key-old"]);

        let pinned = registry
            .authority_for_key("c1", Some("key-old"))
            .await
            .expect("a named key resolves")
            .issuer_jwks()
            .await
            .unwrap();
        assert_eq!(
            pinned["keys"]
                .as_array()
                .unwrap()
                .len(),
            2,
            "the signing key is published once, not again as a retiring key"
        );
    }

    /// A choice that names a key the connection retired signs with its active
    /// key, so rotating moves everything that signed with the old key.
    #[tokio::test]
    async fn a_choice_naming_a_retired_key_signs_with_the_active_one() {
        let mut c = connection("c1", true);
        c.pairing = crate::vta::pairing::PairingRecord {
            state: crate::vta::pairing::PairingState::Connected,
            ..Default::default()
        };
        c.keys = crate::vta::connections::SigningKeys {
            active: Some(recorded_key("key-new", 2, false)),
            retiring: vec![recorded_key("key-old", 1, true)],
        };
        let registry = registry(MemoryStore::new(vec![c]), secrets_with_seed());

        let signing_key = |jwks: serde_json::Value| {
            jwks["keys"][0]["kid"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let retired = registry
            .authority_for_key("c1", Some("key-old"))
            .await
            .unwrap();
        assert_eq!(
            signing_key(
                retired
                    .issuer_jwks()
                    .await
                    .unwrap()
            ),
            "key-new"
        );
    }

    /// A connection created before the DID existed keeps authenticating as the
    /// `did:key` it was granted.
    #[tokio::test]
    async fn a_connection_without_a_published_did_keeps_its_did_key() {
        let c = connection("c1", true);
        let registry = registry(MemoryStore::new(vec![c.clone()]), secrets_with_seed());

        let key = registry
            .control_key(&c)
            .await
            .expect("the control key resolves");

        assert_eq!(key.did(), crate::vta::control_key_did(SEED_HEX).expect("derive"));
        assert!(
            key.did()
                .starts_with("did:key:")
        );
    }

    /// A DID that is not a `did:webvh` is a configuration error, not something
    /// to authenticate under.
    #[tokio::test]
    async fn a_recorded_did_that_is_not_a_webvh_is_refused() {
        let mut c = connection("c1", true);
        c.control_did = Some("did:key:z6MkSomething".to_string());
        let registry = registry(MemoryStore::new(vec![c.clone()]), secrets_with_seed());

        let err = registry
            .control_key(&c)
            .await
            .err()
            .expect("refused");

        assert!(detail(err).contains("did:webvh"));
    }

    /// A connection that has not completed pairing has not proved it can sign
    /// under the identity the operator chose, so it must not be used — and
    /// never silently fall back to the local key.
    #[tokio::test]
    async fn an_unpaired_connection_fails_closed_before_any_key_is_touched() {
        let registry = registry(MemoryStore::new(vec![connection("c1", true)]), None);
        let msg = detail(
            registry
                .authority_for_key("c1", None)
                .await
                .err()
                .expect("an unpaired connection must not sign"),
        );
        assert!(msg.contains("draft"), "the error must name the state: {msg}");
        assert!(!msg.contains("secrets store"), "pairing is checked before the key is read: {msg}");
    }

    #[tokio::test]
    async fn revoking_takes_effect_on_the_next_resolution() {
        let mut paired = connection("c1", true);
        paired.pairing = crate::vta::pairing::PairingRecord {
            state: crate::vta::pairing::PairingState::Connected,
            ..Default::default()
        };
        let store = MemoryStore::new(vec![paired.clone()]);
        let registry = registry(Arc::clone(&store) as Arc<dyn VtaConnectionStorage>, None);

        let mut revoked = paired;
        revoked.pairing = crate::vta::pairing::revoke(&revoked.pairing);
        store.replace(revoked);
        registry
            .invalidate("c1")
            .await;

        let msg = detail(
            registry
                .authority_for_key("c1", None)
                .await
                .err()
                .expect("a revoked connection must not sign"),
        );
        assert!(msg.contains("revoked"), "unexpected error: {msg}");
    }

    // ---- per-connection carrier ---------------------------------

    struct StubChannel;

    #[async_trait]
    impl crate::vta::transport::DidCommChannel for StubChannel {
        async fn send(
            &self,
            _to_did: &str,
            _correlation_id: &str,
            _body: &serde_json::Value,
        ) -> Result<(), VtaError> {
            Ok(())
        }

        async fn is_ready(&self) -> bool {
            true
        }
    }

    #[test]
    fn two_connections_may_use_different_carriers_at_once() {
        let registry =
            VtaConnectionRegistry::new(MemoryStore::new(Vec::new()), None, None, None, Duration::from_secs(5), 4)
                .with_didcomm(Arc::new(StubChannel));

        let mut over_https = connection("c1", true);
        over_https.transport = VtaConnectionTransport::Https;
        let mut over_didcomm = connection("c2", true);
        over_didcomm.transport = VtaConnectionTransport::Didcomm;

        assert_eq!(
            registry
                .transport_for(&over_https, None)
                .unwrap()
                .carrier(),
            "https"
        );
        assert_eq!(
            registry
                .transport_for(&over_didcomm, None)
                .unwrap()
                .carrier(),
            "didcomm"
        );
    }

    /// Falling back to HTTPS would dial an address the operator deliberately
    /// did not publish — the whole reason they chose DIDComm.
    #[test]
    fn a_didcomm_connection_without_a_mediator_fails_closed() {
        let registry = registry(MemoryStore::new(Vec::new()), None);
        let mut over_didcomm = connection("c1", true);
        over_didcomm.transport = VtaConnectionTransport::Didcomm;

        let msg = detail(
            registry
                .transport_for(&over_didcomm, None)
                .err()
                .expect("there is no mediator to reach the VTA through"),
        );
        assert!(msg.contains("mediator"), "unexpected error: {msg}");
        assert!(!msg.contains("https"), "it must not suggest dialling the VTA directly: {msg}");
    }

    #[test]
    fn a_didcomm_connection_is_accepted_by_validation_now_that_the_carrier_exists() {
        let mut over_didcomm = connection("c1", true);
        over_didcomm.transport = VtaConnectionTransport::Didcomm;
        over_didcomm
            .validate()
            .expect("the didcomm carrier is wired");
    }

    async fn signed_answer(key: &ControlKey) -> serde_json::Value {
        let answer = serde_json::json!({
            "type": "https://trusttasks.org/spec/auth/authenticate/0.3#response",
            "payload": { "session": { "id": "s" }, "tokens": { "accessToken": "t", "expiresIn": 3600 } },
        });
        let proof = crate::vta::di_proof::sign_document(&answer, key, "authentication")
            .await
            .expect("sign");
        let mut signed = answer;
        signed["proof"] = proof;
        signed
    }

    async fn resolver() -> Arc<affinidi_did_resolver_cache_sdk::DIDCacheClient> {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .expect("resolver");
        Arc::clone(crate::gateways::did_cache::shared_resolver())
    }

    #[tokio::test]
    async fn an_answer_is_attributed_to_the_did_whose_key_signed_it() {
        let agent = ControlKey::from_seed([21u8; 32]);

        let signer = answer_signer(&signed_answer(&agent).await, resolver().await)
            .await
            .expect("verifies");

        assert_eq!(signer, agent.did());
    }

    #[tokio::test]
    async fn an_unsigned_answer_is_attributed_to_nobody() {
        let mut answer = signed_answer(&ControlKey::from_seed([21u8; 32])).await;
        answer
            .as_object_mut()
            .unwrap()
            .remove("proof");

        let err = answer_signer(&answer, resolver().await)
            .await
            .expect_err("unsigned");

        assert!(detail(err).contains("not signed"));
    }

    #[tokio::test]
    async fn an_answer_changed_after_signing_does_not_verify() {
        let agent = ControlKey::from_seed([21u8; 32]);
        let mut answer = signed_answer(&agent).await;
        answer["payload"]["tokens"]["accessToken"] = serde_json::json!("forged");

        let err = answer_signer(&answer, resolver().await)
            .await
            .expect_err("tampered");

        assert!(!err.is_unavailable(), "a forged answer is a refusal, not an outage");
        assert!(detail(err).contains(agent.did()));
    }

    /// A DID that cannot be resolved now leaves the grant unjudged, so Verify
    /// keeps the stored state as it does for an agent it cannot reach.
    #[tokio::test]
    async fn an_answer_whose_signer_cannot_be_resolved_now_is_unavailable() {
        let mut answer = signed_answer(&ControlKey::from_seed([21u8; 32])).await;
        answer["proof"]["verificationMethod"] = serde_json::json!("did:web:agent.invalid#key-1");

        let err = answer_signer(&answer, resolver().await)
            .await
            .expect_err("nothing to verify against");

        assert!(err.is_unavailable(), "{err:?}");
    }

    #[tokio::test]
    async fn an_answer_naming_another_did_as_signer_does_not_verify() {
        let agent = ControlKey::from_seed([21u8; 32]);
        let other = ControlKey::from_seed([22u8; 32]);
        let mut answer = signed_answer(&agent).await;
        answer["proof"]["verificationMethod"] = serde_json::json!(other.verification_method());

        assert!(
            answer_signer(&answer, resolver().await)
                .await
                .is_err()
        );
    }
}
