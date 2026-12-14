//! Rotating the gateway's control key on a trust agent with `acl/swap-key/0.1`.
//!
//! The control key is the credential the gateway authenticates with, and for a
//! `did:key` the identifier *is* the key, so replacing it means moving the
//! gateway's access entry to a new DID. The trust agent does that in one atomic
//! step: the gateway, authenticated with its **current** key, names the new DID
//! and sends a short proof, signed by the **new** key, that the new key agrees
//! to take the entry over. The agent copies the entry exactly (role, contexts,
//! capabilities, expiry), so a swap can never widen access, and writes the new
//! entry before deleting the old one, so a failure part-way never locks the
//! gateway out.
//!
//! The same risk as any key rotation applies: whoever holds the current key can
//! rotate it to one of their own. Recovery is an operator re-granting the
//! gateway on the trust agent, and the agent audits every swap.
//!
//! ## Order matters
//!
//! The new key is persisted as *pending* before the swap is sent, so a crash
//! between the swap and the promotion loses nothing: [`settle_pending`] finds
//! the pending key at the next start and finishes the job. Both keys exist
//! until the new one has authenticated once.
//!
//! The swap is sent once, never retried, and the pending key is dropped only
//! when the trust agent refuses it outright. Any other failure (a timeout, a
//! rate limit, a proxy's error) may have followed an applied swap, so the
//! pending key stays for [`settle_pending`].
//!
//! ## Rotating while the gateway runs
//!
//! [`rotate_live`] (behind `POST /v1/vta/control-key/rotate` and the rotation
//! schedule) swaps through the running connector's own client and then moves
//! that client to the new key. The old DID never authenticates a second time,
//! which would make the trust agent supersede the session in use.
//!
//! ## A `did:webvh` the gateway publishes
//!
//! [`rotate_published_webvh`] keeps the DID and replaces the key inside it with
//! a new ML-DSA-87 key: introduce it beside the old one, sign in with it, then
//! retire the old one. A refused sign-in puts the old key back. The key file
//! and the log are the whole state: at start, [`settle_at_start`] leaves the
//! log declaring only the key in the file, on an Active node.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde_json::{Value, json};

use super::client::VtaRestClient;
use super::control_key::{ControlKey, SignerKeyProvider};
use super::error::VtaError;
use crate::config::vta::VtaConfig;

const TASK_ACL_SWAP_KEY: &str = "https://trusttasks.org/spec/acl/swap-key/0.1";

/// How long the new key's proof of consent is valid. Short: it is used at once.
const LINK_PROOF_TTL_SECS: u64 = 120;

/// The pending key, beside the current one so it inherits encryption at rest.
pub fn pending_key_path(control_key_path: &Path) -> PathBuf {
    let mut name = control_key_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".next");
    control_key_path.with_file_name(name)
}

/// The proof, signed by the **new** key, that it agrees to take over the
/// gateway's access entry: a compact EdDSA JWS carrying a presentation of the
/// type the trust agent expects, bound to that agent by `aud` and to a short
/// lifetime by `exp`.
pub async fn build_link_proof(
    new_key: &dyn SignerKeyProvider,
    vta_did: &str,
    now: u64,
    ttl_secs: u64,
) -> Result<String, VtaError> {
    if new_key.algorithm() != crate::config::vta::ControlKeyAlgorithm::Ed25519 {
        return Err(VtaError::Signing(
            "an acl/swap-key link proof is an EdDSA JWS and needs an Ed25519 key".to_string(),
        ));
    }
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": new_key.verification_method() });
    let payload = json!({
        "iss": new_key.did(),
        "aud": vta_did,
        "exp": now + ttl_secs,
        "vp": {
            "type": ["VerifiablePresentation", "AclSwapRequest"],
            "holder": new_key.did(),
        },
    });
    let encode = |value: &Value| -> Result<String, VtaError> {
        serde_json::to_vec(value)
            .map(|bytes| B64URL.encode(bytes))
            .map_err(|e| VtaError::Signing(format!("could not encode the link proof: {e}")))
    };
    let signing_input = format!("{}.{}", encode(&header)?, encode(&payload)?);
    let signature = new_key
        .sign(signing_input.as_bytes())
        .await?;
    Ok(format!("{signing_input}.{}", B64URL.encode(signature)))
}

/// What a rotation changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotated {
    pub previous_did: String,
    pub new_did: String,
}

/// The Ed25519 seed stored at `path`. Only an Ed25519 `did:key` rotates this
/// way, so a key stored with another algorithm is refused, never read as one.
async fn read_seed(path: &Path) -> Result<Option<[u8; 32]>, VtaError> {
    match crate::encryption::secret_file::read_secret_file(path)
        .await
        .map_err(|e| VtaError::Config(format!("could not read a control key: {e}")))?
    {
        Some(stored) => {
            let stored = zeroize::Zeroizing::new(stored);
            if ControlKey::from_stored(&stored)?.algorithm() != crate::config::vta::ControlKeyAlgorithm::Ed25519 {
                return Err(VtaError::Config(
                    "the stored control key is not Ed25519; only an Ed25519 did:key rotates through acl/swap-key"
                        .to_string(),
                ));
            }
            Ok(Some(super::decode_hex_seed(stored.trim())?))
        }
        None => Ok(None),
    }
}

/// The DID of the control key stored at `path`, if there is one. Public data:
/// what an operator re-grants after restoring a backup taken before a rotation.
pub async fn stored_control_did(path: &Path) -> Result<Option<String>, VtaError> {
    Ok(read_seed(path)
        .await?
        .map(|seed| {
            ControlKey::from_seed(seed)
                .did()
                .to_string()
        }))
}

async fn write_seed(
    path: &Path,
    key: &ControlKey,
) -> Result<(), VtaError> {
    crate::encryption::secret_file::write_secret_file(path, &key.stored_value())
        .await
        .map_err(|e| VtaError::Config(format!("could not persist a control key: {e}")))
}

async fn remove_secret(path: &Path) {
    for candidate in [path.to_path_buf(), crate::encryption::secret_file::secret_enc_path(path)] {
        let _ = tokio::fs::remove_file(candidate).await;
    }
}

fn client_for(
    config: &VtaConfig,
    vta_did: &str,
    key: ControlKey,
) -> Result<VtaRestClient, VtaError> {
    let base_url = config
        .base_url
        .as_deref()
        .ok_or_else(|| VtaError::Config("[vta] base_url is required".to_string()))?;
    VtaRestClient::new(
        base_url,
        vta_did,
        Arc::new(key) as Arc<dyn SignerKeyProvider>,
        Duration::from_millis(config.timeout_ms),
        config.max_concurrent,
        None,
    )
}

/// Promote the pending key to the current one and drop the old.
async fn promote(
    control_key_path: &Path,
    new_key: &ControlKey,
) -> Result<(), VtaError> {
    write_seed(control_key_path, new_key).await?;
    remove_secret(&pending_key_path(control_key_path)).await;
    Ok(())
}

/// Why a live rotation did not happen.
#[derive(Debug)]
pub enum RotateLiveError {
    /// Another rotation is already running in this process.
    InProgress,
    /// The `did:webvh` log has no room for a rotation's entries.
    LogFull,
    Failed(VtaError),
}

impl From<VtaError> for RotateLiveError {
    fn from(e: VtaError) -> Self {
        Self::Failed(e)
    }
}

static ROTATING: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> = std::sync::OnceLock::new();

fn rotating() -> &'static std::sync::Mutex<std::collections::HashSet<PathBuf>> {
    ROTATING.get_or_init(Default::default)
}

/// Marks the control key at a path as being rotated, until dropped.
struct Rotating(PathBuf);

impl Rotating {
    fn begin(path: &Path) -> Option<Self> {
        let mut running = rotating()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        running
            .insert(path.to_path_buf())
            .then(|| Self(path.to_path_buf()))
    }
}

/// Whether the control key at `path` is being rotated right now.
pub fn is_rotating(path: &Path) -> bool {
    rotating()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(path)
}

impl Drop for Rotating {
    fn drop(&mut self) {
        rotating()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.0);
    }
}

/// Whether the trust agent's answer to a swap it was sent once says the swap
/// did not happen: the request was malformed (`400`) or not allowed (`401`,
/// `403`). A `409` or `422` can answer a repeat of a swap already applied, and
/// a `408`, `429` or any other status can come from something in front of the
/// agent, so none of them proves the old key is still the live one.
pub(crate) fn swap_refused(e: &VtaError) -> bool {
    matches!(e, VtaError::Http { status: 400 | 401 | 403, .. })
}

/// Send `acl/swap-key` once through `client`, which is signed in as
/// `previous_did`, and check the trust agent says the entry moved to `new_did`.
pub(crate) async fn send_swap(
    client: &VtaRestClient,
    previous_did: &str,
    new_did: &str,
    link_proof: String,
) -> Result<(), VtaError> {
    let response: Value = client
        .dispatch_signed_at_most_once(
            TASK_ACL_SWAP_KEY,
            json!({
                "currentSubject": previous_did,
                "newSubject": new_did,
                "linkProof": link_proof,
            }),
        )
        .await?;
    let body = super::context_identity::payload_of(&response);
    let moved_to = body
        .get("entry")
        .and_then(|e| e.get("subject"))
        .and_then(Value::as_str);
    if moved_to != Some(new_did) {
        return Err(VtaError::Protocol(format!(
            "the trust agent answered the swap with subject {moved_to:?}, not the new DID"
        )));
    }
    Ok(())
}

/// The link proof for moving an access entry to `key`'s DID, valid from now.
pub(crate) async fn link_proof_now(
    key: &dyn SignerKeyProvider,
    vta_did: &str,
) -> Result<String, VtaError> {
    let now = chrono::Utc::now()
        .timestamp()
        .max(0) as u64;
    build_link_proof(key, vta_did, now, LINK_PROOF_TTL_SECS).await
}

/// Move the access entry that `client` authenticates as to a new key, through
/// `client` itself. The old DID is never authenticated a second time, which
/// would supersede the session the caller is using.
async fn swap_to_new_key(
    client: &VtaRestClient,
    config: &VtaConfig,
    vta_did: &str,
    control_key_path: &Path,
    previous_did: &str,
) -> Result<(Rotated, ControlKey), VtaError> {
    let new_key = ControlKey::generate();
    let new_did = new_key.did().to_string();
    // Before the swap, never after: a crash in between must lose nothing.
    write_seed(&pending_key_path(control_key_path), &new_key).await?;

    let link_proof = link_proof_now(&new_key, vta_did).await?;
    if let Err(e) = send_swap(client, previous_did, &new_did, link_proof).await {
        if swap_refused(&e) {
            remove_secret(&pending_key_path(control_key_path)).await;
        }
        return Err(e);
    }

    let proof_of_life = client_for(config, vta_did, new_key.clone())?;
    proof_of_life
        .authenticate()
        .await?;
    promote(control_key_path, &new_key).await?;
    Ok((
        Rotated {
            previous_did: previous_did.to_string(),
            new_did,
        },
        new_key,
    ))
}

/// The control key stored at `path`, in the algorithm it was stored with.
async fn read_key(path: &Path) -> Result<Option<ControlKey>, VtaError> {
    match crate::encryption::secret_file::read_secret_file(path)
        .await
        .map_err(|e| VtaError::Config(format!("could not read a control key: {e}")))?
    {
        Some(stored) => ControlKey::from_stored(&zeroize::Zeroizing::new(stored)).map(Some),
        None => Ok(None),
    }
}

/// Drop a pending key that no rotation of a `did:webvh` the gateway publishes
/// will use: those rotations settle from the key file and the log alone.
pub async fn discard_pending(control_key_path: &Path) {
    remove_secret(&pending_key_path(control_key_path)).await;
}

/// The fragment the published auth DID declares `key` under, at start. An
/// Active node also settles the log and drops a pending key; a Standby shares
/// both with the Active node, so it only reads.
pub async fn settle_at_start(
    auth_dir: &Path,
    did: &str,
    key: &ControlKey,
    control_key_path: Option<&Path>,
    standby: bool,
) -> Result<String, VtaError> {
    let fragment = super::auth_did::adopt_at_start(auth_dir, did, key, standby).await;
    if !standby && let Some(path) = control_key_path {
        discard_pending(path).await;
    }
    fragment
}

/// Replace the key inside the `did:webvh` the gateway publishes for its `[vta]`
/// block with a new key of `algorithm`, or else of the current key's algorithm,
/// through the running `client`. The DID, and the grant on the trust agent,
/// stay as they are.
pub async fn rotate_published_webvh(
    client: &VtaRestClient,
    auth_dir: &Path,
    did: &str,
    control_key_path: &Path,
    algorithm: Option<crate::config::vta::ControlKeyAlgorithm>,
) -> Result<Rotated, RotateLiveError> {
    use super::auth_did::{introduce_key, keep_only_key, next_key_fragment, settle_to_key};

    let _running = Rotating::begin(control_key_path).ok_or(RotateLiveError::InProgress)?;
    let current = read_key(control_key_path)
        .await?
        .ok_or_else(|| VtaError::Config("there is no control key to rotate".to_string()))?;
    let current_fragment = settle_to_key(auth_dir, did, &current).await?;
    let named = |key: &ControlKey, fragment: &str| -> Result<Arc<dyn SignerKeyProvider>, VtaError> {
        Ok(Arc::new(
            key.clone()
                .with_stable_did(did.to_string(), Some(format!("#{fragment}")))?,
        ))
    };

    let raw = crate::storage::did_artifacts::read_did_log_raw(auth_dir)
        .await
        .map_err(|e| VtaError::Config(format!("could not read the auth DID log: {e}")))?
        .unwrap_or_default();
    let next_fragment = next_key_fragment(&raw);
    let next = ControlKey::generate_for(algorithm.unwrap_or_else(|| current.algorithm()));
    if !super::auth_did::room_for_rotation(&raw, &next) {
        return Err(RotateLiveError::LogFull);
    }
    let pending = pending_key_path(control_key_path);
    write_seed(&pending, &next).await?;
    if let Err(e) = introduce_key(auth_dir, did, &current, &next_fragment, &next).await {
        remove_secret(&pending).await;
        return Err(e.into());
    }

    client
        .replace_control_key(named(&next, &next_fragment)?)
        .await;
    let switched = match client.authenticate().await {
        Ok(()) => promote(control_key_path, &next).await,
        Err(e) => Err(e),
    };
    if let Err(e) = switched {
        client
            .replace_control_key(named(&current, &current_fragment)?)
            .await;
        if let Err(undo) = keep_only_key(auth_dir, did, &current, &current_fragment).await {
            tracing::warn!(target: "vta_audit", "could not retire the new control key; the next start does: {}", undo.log_detail());
        }
        remove_secret(&pending).await;
        return Err(e.into());
    }
    if let Err(e) = keep_only_key(auth_dir, did, &next, &next_fragment).await {
        tracing::warn!(target: "vta_audit", "could not retire the previous control key; the next start does: {}", e.log_detail());
    }
    Ok(Rotated {
        previous_did: did.to_string(),
        new_did: did.to_string(),
    })
}

/// Finds the control key stored for the bundled trust agent, finishing a
/// rotation that a crash interrupted first.
pub struct StoredKeyReloader {
    config: VtaConfig,
    vta_did: String,
    control_key_path: PathBuf,
}

impl StoredKeyReloader {
    pub fn new(
        config: VtaConfig,
        vta_did: String,
        control_key_path: PathBuf,
    ) -> Self {
        Self {
            config,
            vta_did,
            control_key_path,
        }
    }
}

#[async_trait::async_trait]
impl super::control_key::ControlKeyReloader for StoredKeyReloader {
    async fn reload(&self) -> Option<Arc<dyn SignerKeyProvider>> {
        // A rotation running right now settles its own pending key.
        let _quiet = Rotating::begin(&self.control_key_path)?;
        if let Err(e) = settle_pending_unless_standby(
            crate::server::mode::is_standby(),
            &self.config,
            &self.vta_did,
            &self.control_key_path,
        )
        .await
        {
            tracing::warn!(target: "vta_audit", "could not settle a pending control key: {}", e.log_detail());
        }
        let seed = read_seed(&self.control_key_path)
            .await
            .ok()??;
        Some(Arc::new(ControlKey::from_seed(seed)))
    }
}

/// Finds the key stored behind the `did:webvh` the gateway publishes for its
/// `[vta]` block, named by the fragment the DID declares it under. Only reads:
/// the Active node settles the log, and a node that started before another
/// rotated the key signs in with the key that rotation left.
pub struct PublishedKeyReloader {
    control_key_path: PathBuf,
    did: String,
    auth_dir: PathBuf,
}

impl PublishedKeyReloader {
    pub fn new(
        control_key_path: PathBuf,
        did: String,
        auth_dir: PathBuf,
    ) -> Self {
        Self {
            control_key_path,
            did,
            auth_dir,
        }
    }
}

#[async_trait::async_trait]
impl super::control_key::ControlKeyReloader for PublishedKeyReloader {
    async fn reload(&self) -> Option<Arc<dyn SignerKeyProvider>> {
        let _quiet = Rotating::begin(&self.control_key_path)?;
        let key = read_key(&self.control_key_path)
            .await
            .ok()??;
        let (fragment, _) = super::auth_did::declared_fragment(&self.auth_dir, &self.did, &key)
            .await
            .map_err(|e| tracing::warn!(target: "vta_audit", "the auth DID does not declare the stored control key: {}", e.log_detail()))
            .ok()?;
        let named = key
            .with_stable_did(self.did.clone(), Some(format!("#{fragment}")))
            .ok()?;
        Some(Arc::new(named))
    }
}

/// Rotate the control key while the gateway runs, through its shared `client`,
/// which authenticates as the new DID from then on.
///
/// A pending key left by an interrupted rotation is settled first rather than
/// overwritten: if its swap happened it is the only key the trust agent
/// accepts. Only one rotation runs at a time.
pub async fn rotate_live(
    client: &VtaRestClient,
    config: &VtaConfig,
    vta_did: &str,
    control_key_path: &Path,
) -> Result<Rotated, RotateLiveError> {
    let _running = Rotating::begin(control_key_path).ok_or(RotateLiveError::InProgress)?;

    if let Some(settled) = settle_pending(config, vta_did, control_key_path).await? {
        let seed = read_seed(control_key_path)
            .await?
            .ok_or_else(|| VtaError::Config("the settled control key is missing".to_string()))?;
        client
            .replace_control_key(Arc::new(ControlKey::from_seed(seed)))
            .await;
        return Ok(settled);
    }

    let seed = read_seed(control_key_path)
        .await?
        .ok_or_else(|| VtaError::Config("there is no control key to rotate".to_string()))?;
    let on_disk = ControlKey::from_seed(seed);
    if on_disk.did() != client.control_did() {
        client
            .replace_control_key(Arc::new(on_disk))
            .await;
    }
    let previous_did = client.control_did();
    let (rotated, new_key) = swap_to_new_key(client, config, vta_did, control_key_path, &previous_did).await?;
    client
        .replace_control_key(Arc::new(new_key))
        .await;
    Ok(rotated)
}

/// Finish, or abandon, a rotation that a crash interrupted.
///
/// If the pending key can authenticate, the swap happened: promote it. If the
/// trust agent refuses it, the swap never happened: the current key is still
/// the one, so drop the pending key. If the agent cannot be reached the answer
/// is unknown, and the error says so rather than guessing.
/// [`settle_pending`] on the Active node only. A Standby sharing storage with
/// the Active node could otherwise drop the key the Active node is switching
/// to, before the trust agent has taken it.
pub async fn settle_pending_unless_standby(
    standby: bool,
    config: &VtaConfig,
    vta_did: &str,
    control_key_path: &Path,
) -> Result<Option<Rotated>, VtaError> {
    if standby {
        return Ok(None);
    }
    settle_pending(config, vta_did, control_key_path).await
}

pub async fn settle_pending(
    config: &VtaConfig,
    vta_did: &str,
    control_key_path: &Path,
) -> Result<Option<Rotated>, VtaError> {
    let pending_path = pending_key_path(control_key_path);
    let Some(pending_seed) = read_seed(&pending_path).await? else {
        return Ok(None);
    };
    let pending = ControlKey::from_seed(pending_seed);
    let client = client_for(config, vta_did, ControlKey::from_seed(pending_seed))?;
    match client.authenticate().await {
        Ok(()) => {
            let previous_did = match read_seed(control_key_path).await? {
                Some(seed) => ControlKey::from_seed(seed)
                    .did()
                    .to_string(),
                None => String::new(),
            };
            promote(control_key_path, &pending).await?;
            Ok(Some(Rotated {
                previous_did,
                new_did: pending.did().to_string(),
            }))
        }
        Err(VtaError::Http { status: 401 | 403, .. }) => {
            remove_secret(&pending_path).await;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    const VTA: &str = "did:key:z6MkvnxZrB5vsAFb8AGaDVAqSYYNoz5y2Rgvhccn7xSvx3Aj";

    fn segments(proof: &str) -> (Value, Value, Vec<u8>, String) {
        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3, "a compact JWS has three segments");
        let decode = |s: &str| {
            B64URL
                .decode(s)
                .expect("base64url")
        };
        (
            serde_json::from_slice(&decode(parts[0])).expect("header"),
            serde_json::from_slice(&decode(parts[1])).expect("payload"),
            decode(parts[2]),
            format!("{}.{}", parts[0], parts[1]),
        )
    }

    #[tokio::test]
    async fn the_link_proof_has_the_shape_the_trust_agent_verifies() {
        let key = ControlKey::from_seed([9u8; 32]);

        let proof = build_link_proof(&key, VTA, 1_000, 120)
            .await
            .expect("proof");

        let (header, payload, _, _) = segments(&proof);
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"], key.verification_method(), "the kid names the new did:key's own method");
        assert_eq!(payload["iss"], key.did());
        assert_eq!(payload["aud"], VTA, "bound to this trust agent");
        assert_eq!(payload["exp"], 1_120, "short-lived");
        assert_eq!(payload["vp"]["holder"], key.did());
        assert_eq!(payload["vp"]["type"], json!(["VerifiablePresentation", "AclSwapRequest"]));
    }

    #[tokio::test]
    async fn the_link_proof_is_signed_by_the_new_key_and_by_nothing_else() {
        let key = ControlKey::from_seed([9u8; 32]);
        let other = ControlKey::from_seed([10u8; 32]);
        let proof = build_link_proof(&key, VTA, 1_000, 120)
            .await
            .expect("proof");
        let (_, _, signature, input) = segments(&proof);
        let signature = Signature::from_slice(&signature).expect("64 bytes");

        let verifying = |seed: [u8; 32]| ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        assert!(
            verifying([9u8; 32])
                .verify(input.as_bytes(), &signature)
                .is_ok()
        );
        assert!(
            verifying(other.seed_bytes())
                .verify(input.as_bytes(), &signature)
                .is_err(),
            "another key's signature must not verify"
        );
    }

    #[test]
    fn the_pending_key_sits_beside_the_current_one() {
        let path = Path::new("/store/vta_appliance_control_key");
        assert_eq!(pending_key_path(path), Path::new("/store/vta_appliance_control_key.next"));
    }

    use std::sync::Mutex;

    use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post};

    #[derive(Clone)]
    struct Mock(Arc<Mutex<MockVta>>);

    /// What the mock answers a swap with instead of its success response.
    #[derive(Clone, Copy)]
    enum SwapAnswer {
        Applied,
        /// Refuses with this status without moving the entry.
        Refused(u16),
        /// Moves the entry, then the answer is lost behind this status.
        AppliedThenLost(u16),
    }

    struct MockVta {
        allowed: Vec<String>,
        swap_answer: SwapAnswer,
        swap_attempts: usize,
        swaps: Vec<(String, String)>,
        auths: Vec<String>,
        challenges: Vec<String>,
        wrong_subject: bool,
        /// The verification method fragment of every accepted sign-in.
        methods: Vec<String>,
        /// A fragment the mock refuses to sign in as.
        refused_fragment: Option<String>,
        /// The status that refusal is answered with.
        refused_fragment_status: StatusCode,
    }

    /// The new subject's public key, read out of its did:key as the trust agent
    /// does, to check the link proof's signature.
    fn verifying_key(did: &str) -> ed25519_dalek::VerifyingKey {
        let (_, bytes) = multibase::decode(
            did.strip_prefix("did:key:")
                .expect("did:key"),
        )
        .expect("multibase");
        ed25519_dalek::VerifyingKey::from_bytes(
            bytes[2..]
                .try_into()
                .expect("32 bytes"),
        )
        .expect("key")
    }

    fn check_link_proof(
        proof: &str,
        new_subject: &str,
    ) -> Result<(), String> {
        let (header, payload, signature, input) = segments(proof);
        let now = chrono::Utc::now().timestamp() as u64;
        if payload["aud"] != VTA {
            return Err("audience is not this trust agent".into());
        }
        if payload["exp"]
            .as_u64()
            .unwrap_or(0)
            <= now
        {
            return Err("the proof has expired".into());
        }
        if payload["iss"] != new_subject || payload["vp"]["holder"] != new_subject {
            return Err("the proof is not by the new subject".into());
        }
        if header["kid"]
            .as_str()
            .is_none_or(|k| !k.starts_with(new_subject))
        {
            return Err("the kid is not the new subject's".into());
        }
        let signature = Signature::from_slice(&signature).map_err(|e| e.to_string())?;
        verifying_key(new_subject)
            .verify(input.as_bytes(), &signature)
            .map_err(|e| e.to_string())
    }

    async fn trust_tasks(
        State(mock): State<Mock>,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        let task = body["type"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let mut vta = mock.0.lock().unwrap();
        let issuer = body["issuer"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let denied =
            || (StatusCode::FORBIDDEN, Json(json!({ "payload": { "code": "permissionDenied" } }))).into_response();
        if task.contains("auth/challenge") {
            vta.challenges.push(
                body["payload"]["subject"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            );
            return Json(json!({ "challenge": "c", "sessionId": "s" })).into_response();
        }
        if task.contains("auth/authenticate") {
            let fragment = body["proof"]["verificationMethod"]
                .as_str()
                .and_then(|m| m.rsplit('#').next())
                .unwrap_or_default()
                .to_string();
            if vta
                .refused_fragment
                .as_deref()
                == Some(fragment.as_str())
            {
                return (vta.refused_fragment_status, Json(json!({ "payload": { "code": "proofInvalid" } })))
                    .into_response();
            }
            if !vta.allowed.contains(&issuer) {
                return denied();
            }
            vta.auths.push(issuer.clone());
            vta.methods.push(fragment);
            return Json(json!({ "session": { "id": "s" }, "tokens": { "accessToken": "t", "expiresIn": 3600 } }))
                .into_response();
        }
        if task.contains("acl/swap-key") {
            vta.swap_attempts += 1;
            if let SwapAnswer::Refused(status) = vta.swap_answer {
                return (
                    StatusCode::from_u16(status).unwrap(),
                    Json(json!({ "error": "refused", "retryAfterSecs": 0.01 })),
                )
                    .into_response();
            }
            let payload = &body["payload"];
            let (current, new) = (
                payload["currentSubject"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                payload["newSubject"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            );
            if current != issuer || !vta.allowed.contains(&current) || body.get("proof").is_none() {
                return denied();
            }
            if check_link_proof(
                payload["linkProof"]
                    .as_str()
                    .unwrap_or_default(),
                &new,
            )
            .is_err()
            {
                return denied();
            }
            vta.allowed
                .retain(|d| d != &current);
            vta.allowed.push(new.clone());
            vta.swaps
                .push((current.clone(), new.clone()));
            if let SwapAnswer::AppliedThenLost(status) = vta.swap_answer {
                return (
                    StatusCode::from_u16(status).unwrap(),
                    Json(json!({ "error": "lost", "retryAfterSecs": 0.01 })),
                )
                    .into_response();
            }
            let reported = if vta.wrong_subject {
                current.clone()
            } else {
                new
            };
            return Json(json!({ "payload": { "entry": { "subject": reported }, "previousSubject": current } }))
                .into_response();
        }
        (StatusCode::BAD_REQUEST, Json(json!({ "error": "unexpected task" }))).into_response()
    }

    async fn serve(mock: &Mock) -> String {
        let app = Router::new()
            .route("/trust-tasks", post(trust_tasks))
            .with_state(mock.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap()
        });
        format!("http://{addr}")
    }

    /// Live check of `acl/swap-key` against a real trust agent: the access entry
    /// of the control key moves to a new key, the running client signs in as the
    /// new key, and the old key is refused afterwards.
    ///
    /// Needs a running vta-service whose access list holds the fixed test
    /// control `did:key` (seed `[42u8; 32]`), scoped like the gateway's own grant:
    /// `vta acl create --did did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn --role initiator --contexts <context> --capabilities context-create,key-mint,sign-jws,sign-document --label agent-gateway`.
    /// The swap keeps the entry's role and scope and moves it to the new key, so
    /// grant the test key again before the next run.
    #[tokio::test]
    #[ignore = "requires a running vta-service with the test control did:key granted; run manually"]
    async fn live_swap_key_moves_the_access_entry_and_the_new_key_signs_in() {
        let url = std::env::var("VTA_LIVE_URL").unwrap_or_else(|_| "http://127.0.0.1:3000".to_string());
        let vta_did = std::env::var("VTA_LIVE_DID").expect("set VTA_LIVE_DID to the VTA did");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control_key");
        let old = ControlKey::from_seed([42u8; 32]);
        write_seed(&path, &old)
            .await
            .expect("seed");
        let client = client_for(&config(&url), &vta_did, ControlKey::from_seed([42u8; 32])).expect("client");
        client
            .authenticate()
            .await
            .expect("the granted key signs in before the swap");

        let rotated = rotate_live(&client, &config(&url), &vta_did, &path)
            .await
            .expect("the trust agent accepts the swap");

        assert_eq!(rotated.previous_did, old.did());
        assert_ne!(rotated.new_did, old.did());
        assert_eq!(client.control_did(), rotated.new_did, "the running client signs in as the new key");
        client
            .whoami()
            .await
            .expect("the new key's session works");
        assert_eq!(
            stored_control_did(&path)
                .await
                .expect("read")
                .as_deref(),
            Some(rotated.new_did.as_str()),
            "the stored key is the new one"
        );
        assert!(
            settle_pending(&config(&url), &vta_did, &path)
                .await
                .expect("settle")
                .is_none()
        );
        let refused = client_for(&config(&url), &vta_did, ControlKey::from_seed([42u8; 32]))
            .expect("client")
            .authenticate()
            .await;
        assert!(
            matches!(refused, Err(VtaError::Http { status: 401 | 403, .. })),
            "the old key is refused: {refused:?}"
        );
        eprintln!("LIVE_OK: swapped {} -> {}", rotated.previous_did, rotated.new_did);
    }

    fn config(base_url: &str) -> VtaConfig {
        VtaConfig {
            base_url: Some(base_url.to_string()),
            ..VtaConfig::default()
        }
    }

    async fn enrolled_gateway(
        mock: &Mock,
        dir: &Path,
    ) -> (PathBuf, ControlKey) {
        let key = ControlKey::generate();
        mock.0
            .lock()
            .unwrap()
            .allowed
            .push(key.did().to_string());
        let path = dir.join("vta_appliance_control_key");
        write_seed(&path, &key)
            .await
            .unwrap();
        (path, key)
    }

    fn new_mock() -> Mock {
        Mock(Arc::new(Mutex::new(MockVta {
            allowed: Vec::new(),
            swap_answer: SwapAnswer::Applied,
            swap_attempts: 0,
            swaps: Vec::new(),
            auths: Vec::new(),
            challenges: Vec::new(),
            wrong_subject: false,
            methods: Vec::new(),
            refused_fragment: None,
            refused_fragment_status: StatusCode::FORBIDDEN,
        })))
    }

    /// A gateway that publishes its own `did:webvh` with an Ed25519 key as
    /// `#key-1`, granted on the mock, and its client signed in as it.
    async fn published_webvh_gateway(
        mock: &Mock,
        dir: &Path,
        url: &str,
    ) -> (PathBuf, ControlKey, String, VtaRestClient) {
        let key = ControlKey::generate();
        let did = super::super::auth_did::ensure_auth_did(dir, "gw.example", &key)
            .await
            .unwrap();
        mock.0
            .lock()
            .unwrap()
            .allowed
            .push(did.clone());
        let path = dir.join("vta_appliance_control_key");
        write_seed(&path, &key)
            .await
            .unwrap();
        let named = key
            .clone()
            .with_stable_did(did.clone(), Some("#key-1".to_string()))
            .unwrap();
        let client = client_for(&config(url), VTA, named).expect("client");
        client
            .authenticate()
            .await
            .unwrap();
        (path, key, did, client)
    }

    #[tokio::test]
    async fn a_published_did_webvh_gets_an_ml_dsa_87_key_and_keeps_its_did() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let url = serve(&mock).await;
        let (path, old, did, client) = published_webvh_gateway(&mock, dir.path(), &url).await;
        let auth_dir = super::super::auth_did::auth_did_dir(dir.path());

        let rotated = rotate_published_webvh(
            &client,
            &auth_dir,
            &did,
            &path,
            Some(crate::config::vta::ControlKeyAlgorithm::MlDsa87),
        )
        .await
        .expect("rotate");

        assert_eq!((rotated.previous_did.as_str(), rotated.new_did.as_str()), (did.as_str(), did.as_str()));
        assert_eq!(client.control_did(), did);
        let current = read_key(&path)
            .await
            .unwrap()
            .expect("a key");
        assert_eq!(current.algorithm(), crate::config::vta::ControlKeyAlgorithm::MlDsa87);
        let raw = crate::storage::did_artifacts::read_did_log_raw(&auth_dir)
            .await
            .unwrap()
            .unwrap();
        let keys = super::super::auth_did::declared_keys(&raw);
        assert_eq!(keys.len(), 1, "{keys:?}");
        assert_eq!(keys[0].fragment, "key-2");
        assert_eq!(keys[0].multibase, current.public_key_multibase());
        assert_ne!(keys[0].multibase, old.public_key_multibase());
        for line in raw
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            let entry: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(
                entry["parameters"]["nextKeyHashes"]
                    .as_array()
                    .is_some_and(|h| h.len() == 1),
                "every entry commits to its next update key: {entry}"
            );
        }
        assert_eq!(mock.0.lock().unwrap().methods, ["key-1", "key-2"], "signed in once as the new key");
        assert!(
            mock.0
                .lock()
                .unwrap()
                .swaps
                .is_empty(),
            "the grant did not move"
        );
        assert!(
            read_key(&pending_key_path(&path))
                .await
                .unwrap()
                .is_none()
        );
    }

    /// A Standby that started before the Active node rotated the published
    /// `did:webvh` still holds the retired `#key-1`. Once that is refused it
    /// signs in with the stored key under the fragment the DID now declares.
    #[tokio::test]
    async fn a_standby_holding_a_retired_published_key_signs_in_with_the_stored_one() {
        for status in [StatusCode::FORBIDDEN, StatusCode::UNPROCESSABLE_ENTITY] {
            a_standby_signs_in_with_the_stored_key_after_a_refusal_of(status).await;
        }
    }

    async fn a_standby_signs_in_with_the_stored_key_after_a_refusal_of(status: StatusCode) {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let url = serve(&mock).await;
        let (path, old, did, active) = published_webvh_gateway(&mock, dir.path(), &url).await;
        let auth_dir = super::super::auth_did::auth_did_dir(dir.path());
        let standby = client_for(
            &config(&url),
            VTA,
            old.clone()
                .with_stable_did(did.clone(), Some("#key-1".to_string()))
                .unwrap(),
        )
        .expect("client")
        .with_key_reloader(Arc::new(PublishedKeyReloader::new(path.clone(), did.clone(), auth_dir.clone())));

        rotate_published_webvh(&active, &auth_dir, &did, &path, Some(crate::config::vta::ControlKeyAlgorithm::MlDsa87))
            .await
            .expect("rotate");
        mock.0
            .lock()
            .unwrap()
            .refused_fragment = Some("key-1".to_string());
        mock.0
            .lock()
            .unwrap()
            .refused_fragment_status = status;

        standby
            .authenticate()
            .await
            .unwrap_or_else(|e| panic!("after a {status} the Standby signs in with the stored key: {e:?}"));
        assert_eq!(standby.control_did(), did, "the DID did not change");
        assert_eq!(standby.control_algorithm(), crate::config::vta::ControlKeyAlgorithm::MlDsa87);
        assert_eq!(mock.0.lock().unwrap().methods, ["key-1", "key-2", "key-2"]);
    }

    /// The reloader leaves a rotation running on this node alone: the stored
    /// key is not offered while the rotation decides which key stays.
    #[tokio::test]
    async fn the_published_key_reloader_offers_nothing_while_a_rotation_runs() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let url = serve(&mock).await;
        let (path, _old, did, _client) = published_webvh_gateway(&mock, dir.path(), &url).await;
        let reloader = PublishedKeyReloader::new(path.clone(), did, super::super::auth_did::auth_did_dir(dir.path()));
        use super::super::control_key::ControlKeyReloader;

        let running = Rotating::begin(&path).expect("no rotation yet");
        assert!(
            reloader
                .reload()
                .await
                .is_none()
        );
        drop(running);
        let stored = reloader
            .reload()
            .await
            .expect("the stored key");
        assert_eq!(stored.verification_method(), format!("{}#key-1", stored.did()));
    }

    /// A rotation whose entries would take the log past what a resolver
    /// fetches is refused before anything is written; one below it rotates.
    #[tokio::test]
    async fn a_rotation_a_nearly_full_log_has_no_room_for_is_refused_and_writes_nothing() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let url = serve(&mock).await;
        let (path, old, did, client) = published_webvh_gateway(&mock, dir.path(), &url).await;
        let auth_dir = super::super::auth_did::auth_did_dir(dir.path());
        let raw = crate::storage::did_artifacts::read_did_log_raw(&auth_dir)
            .await
            .unwrap()
            .expect("a log");
        let next = ControlKey::generate_for(crate::config::vta::ControlKeyAlgorithm::MlDsa87);
        assert!(super::super::auth_did::room_for_rotation(&raw, &next), "a fresh log has room");

        // The last entry repeated until one more ML-DSA-87 rotation would pass the cap.
        let entry = raw
            .lines()
            .last()
            .expect("an entry");
        let mut full = raw.clone();
        while super::super::auth_did::room_for_rotation(&full, &next) {
            full.push_str(entry);
            full.push('\n');
        }
        assert!(full.len() < crate::storage::did_artifacts::DID_LOG_BUDGET_BYTES, "refused before the cap");
        crate::storage::did_artifacts::write_did_log_raw(&auth_dir, full.trim_end())
            .await
            .unwrap();
        let before = std::fs::read(auth_dir.join("did.jsonl")).unwrap();

        let refused = rotate_published_webvh(
            &client,
            &auth_dir,
            &did,
            &path,
            Some(crate::config::vta::ControlKeyAlgorithm::MlDsa87),
        )
        .await;

        assert!(matches!(refused, Err(RotateLiveError::LogFull)), "{refused:?}");
        assert_eq!(std::fs::read(auth_dir.join("did.jsonl")).unwrap(), before, "no entry was written");
        assert_eq!(
            read_key(&path)
                .await
                .unwrap()
                .expect("a key")
                .public_key_multibase(),
            old.public_key_multibase()
        );
        assert!(
            read_key(&pending_key_path(&path))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_published_did_webvh_asked_for_no_algorithm_keeps_its_keys_algorithm() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let url = serve(&mock).await;
        let (path, old, did, client) = published_webvh_gateway(&mock, dir.path(), &url).await;
        assert_eq!(old.algorithm(), crate::config::vta::ControlKeyAlgorithm::Ed25519);
        let auth_dir = super::super::auth_did::auth_did_dir(dir.path());

        rotate_published_webvh(&client, &auth_dir, &did, &path, None)
            .await
            .expect("rotate");

        let current = read_key(&path)
            .await
            .unwrap()
            .expect("a key");
        assert_eq!(current.algorithm(), crate::config::vta::ControlKeyAlgorithm::Ed25519);
        assert_eq!(client.control_did(), did);
    }

    #[tokio::test]
    async fn an_ml_dsa_87_key_the_trust_agent_refuses_is_rolled_back_and_the_old_key_keeps_working() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let url = serve(&mock).await;
        let (path, old, did, client) = published_webvh_gateway(&mock, dir.path(), &url).await;
        let auth_dir = super::super::auth_did::auth_did_dir(dir.path());
        mock.0
            .lock()
            .unwrap()
            .refused_fragment = Some("key-2".to_string());

        let refused = rotate_published_webvh(
            &client,
            &auth_dir,
            &did,
            &path,
            Some(crate::config::vta::ControlKeyAlgorithm::MlDsa87),
        )
        .await;

        assert!(
            matches!(refused, Err(RotateLiveError::Failed(VtaError::MlDsa87SignInRefused { status: 403, .. }))),
            "{refused:?}"
        );
        let current = read_key(&path)
            .await
            .unwrap()
            .expect("a key");
        assert_eq!(current.public_key_multibase(), old.public_key_multibase(), "the old key stays");
        let raw = crate::storage::did_artifacts::read_did_log_raw(&auth_dir)
            .await
            .unwrap()
            .unwrap();
        let keys = super::super::auth_did::declared_keys(&raw);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].fragment, "key-1");
        assert!(
            read_key(&pending_key_path(&path))
                .await
                .unwrap()
                .is_none()
        );
        client
            .authenticate()
            .await
            .expect("the old key still signs in");
        assert_eq!(
            mock.0
                .lock()
                .unwrap()
                .methods
                .last()
                .map(String::as_str),
            Some("key-1")
        );
    }

    #[tokio::test]
    async fn an_ml_dsa_87_key_rotates_to_another_ml_dsa_87_key() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let url = serve(&mock).await;
        let (path, _, did, client) = published_webvh_gateway(&mock, dir.path(), &url).await;
        let auth_dir = super::super::auth_did::auth_did_dir(dir.path());
        rotate_published_webvh(&client, &auth_dir, &did, &path, Some(crate::config::vta::ControlKeyAlgorithm::MlDsa87))
            .await
            .expect("to ML-DSA-87");
        let first = read_key(&path)
            .await
            .unwrap()
            .unwrap();

        rotate_published_webvh(&client, &auth_dir, &did, &path, Some(crate::config::vta::ControlKeyAlgorithm::MlDsa87))
            .await
            .expect("to another ML-DSA-87 key");

        let second = read_key(&path)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second.algorithm(), crate::config::vta::ControlKeyAlgorithm::MlDsa87);
        assert_ne!(second.public_key_multibase(), first.public_key_multibase());
        let raw = crate::storage::did_artifacts::read_did_log_raw(&auth_dir)
            .await
            .unwrap()
            .unwrap();
        let keys = super::super::auth_did::declared_keys(&raw);
        assert_eq!(
            keys,
            vec![super::super::auth_did::DeclaredKey {
                fragment: "key-3".to_string(),
                multibase: second.public_key_multibase()
            }]
        );
    }

    #[tokio::test]
    async fn a_rotation_moves_the_access_entry_and_the_gateway_signs_in_as_the_new_key() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let client = running_client(&url, &old);

        let rotated = rotate_live(&client, &config(&url), VTA, &path)
            .await
            .expect("rotate");

        assert_eq!(rotated.previous_did, old.did());
        assert_ne!(rotated.new_did, old.did());
        assert_eq!(
            mock.0.lock().unwrap().allowed,
            std::slice::from_ref(&rotated.new_did),
            "the entry moved; the old DID is gone"
        );
        assert_eq!(mock.0.lock().unwrap().swaps, [(old.did().to_string(), rotated.new_did.clone())]);
        let current = ControlKey::from_seed(
            read_seed(&path)
                .await
                .unwrap()
                .expect("current"),
        );
        assert_eq!(current.did(), rotated.new_did, "the current key is the new one");
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_none(),
            "nothing is left pending"
        );
    }

    fn running_client(
        url: &str,
        key: &ControlKey,
    ) -> VtaRestClient {
        client_for(&config(url), VTA, ControlKey::from_seed(key.seed_bytes())).expect("client")
    }

    fn auths_as(
        mock: &Mock,
        did: &str,
    ) -> usize {
        mock.0
            .lock()
            .unwrap()
            .auths
            .iter()
            .filter(|d| d.as_str() == did)
            .count()
    }

    #[tokio::test]
    async fn a_live_rotation_moves_the_entry_without_authenticating_the_old_did_again() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let client = running_client(&url, &old);
        client
            .authenticate()
            .await
            .unwrap();

        let rotated = rotate_live(&client, &config(&url), VTA, &path)
            .await
            .expect("rotate");

        assert_eq!(rotated.previous_did, old.did());
        assert_eq!(auths_as(&mock, old.did()), 1, "the old DID signed in once, before the rotation");
        assert_eq!(mock.0.lock().unwrap().allowed, std::slice::from_ref(&rotated.new_did));
    }

    #[tokio::test]
    async fn a_live_rotation_switches_the_running_client_to_the_new_did() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let client = running_client(&url, &old);
        client
            .authenticate()
            .await
            .unwrap();

        let rotated = rotate_live(&client, &config(&url), VTA, &path)
            .await
            .expect("rotate");

        assert_eq!(client.control_did(), rotated.new_did);
        client
            .access_token()
            .await
            .expect("the client signs in as the new DID");
        assert_eq!(auths_as(&mock, &rotated.new_did), 2, "the proof of life, then the running client");
        assert_eq!(
            ControlKey::from_seed(
                read_seed(&path)
                    .await
                    .unwrap()
                    .unwrap()
            )
            .did(),
            rotated.new_did,
            "the new key is the one on disk"
        );
    }

    fn reloading_client(
        url: &str,
        held: &ControlKey,
        path: &Path,
    ) -> VtaRestClient {
        running_client(url, held).with_key_reloader(Arc::new(StoredKeyReloader::new(
            config(url),
            VTA.to_string(),
            path.to_path_buf(),
        )))
    }

    #[tokio::test]
    async fn a_refused_authentication_reloads_a_rotated_key_and_retries_once() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, _enrolled) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let held_by_the_client = ControlKey::generate();

        let client = reloading_client(&url, &held_by_the_client, &path);
        client
            .authenticate()
            .await
            .expect("the stored key signs in");

        let stored = ControlKey::from_seed(
            read_seed(&path)
                .await
                .unwrap()
                .unwrap(),
        );
        assert_eq!(client.control_did(), stored.did());
        assert_eq!(auths_as(&mock, stored.did()), 1);
        assert_eq!(
            mock.0
                .lock()
                .unwrap()
                .challenges,
            [
                held_by_the_client
                    .did()
                    .to_string(),
                stored.did().to_string()
            ],
            "one try with the held key, one with the stored one"
        );
    }

    #[tokio::test]
    async fn a_refused_authentication_with_the_same_key_on_disk_fails_as_before() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("vta_appliance_control_key");
        let refused = ControlKey::generate();
        write_seed(&path, &refused)
            .await
            .unwrap();
        let url = serve(&mock).await;
        let client = reloading_client(&url, &refused, &path);

        let err = client
            .authenticate()
            .await
            .expect_err("refused");

        assert!(matches!(err, VtaError::Http { status: 403, .. }), "{err:?}");
        assert_eq!(
            mock.0
                .lock()
                .unwrap()
                .challenges
                .len(),
            1,
            "no second attempt with the same key"
        );
    }

    #[tokio::test]
    async fn a_pending_key_found_on_refusal_is_settled_first() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("vta_appliance_control_key");
        let old = ControlKey::generate();
        let pending = ControlKey::generate();
        write_seed(&path, &old)
            .await
            .unwrap();
        write_seed(&pending_key_path(&path), &pending)
            .await
            .unwrap();
        mock.0.lock().unwrap().allowed = vec![pending.did().to_string()];
        let url = serve(&mock).await;
        let client = reloading_client(&url, &old, &path);

        client
            .authenticate()
            .await
            .expect("the pending key was settled and used");

        assert_eq!(client.control_did(), pending.did());
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_none(),
            "promoted"
        );
        assert_eq!(
            read_seed(&path)
                .await
                .unwrap()
                .unwrap(),
            pending.seed_bytes()
        );
    }

    #[tokio::test]
    async fn the_stored_control_did_is_the_one_on_disk_and_only_that() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = enrolled_gateway(&mock, dir.path()).await;

        assert_eq!(
            stored_control_did(&path)
                .await
                .unwrap()
                .as_deref(),
            Some(key.did())
        );
        assert_eq!(
            stored_control_did(&dir.path().join("absent"))
                .await
                .unwrap(),
            None
        );
    }

    fn current_did(seed: Option<[u8; 32]>) -> String {
        ControlKey::from_seed(seed.expect("a current key"))
            .did()
            .to_string()
    }

    #[tokio::test]
    async fn a_refused_live_swap_keeps_the_old_key_and_removes_the_pending_one() {
        for status in [400u16, 401, 403] {
            let mock = new_mock();
            mock.0
                .lock()
                .unwrap()
                .swap_answer = SwapAnswer::Refused(status);
            let dir = tempfile::tempdir().unwrap();
            let (path, old) = enrolled_gateway(&mock, dir.path()).await;
            let url = serve(&mock).await;
            let client = running_client(&url, &old);

            let err = rotate_live(&client, &config(&url), VTA, &path)
                .await
                .expect_err("refused");

            assert!(
                matches!(&err, RotateLiveError::Failed(VtaError::Http { status: s, .. }) if *s == status),
                "{status}: {err:?}"
            );
            assert_eq!(client.control_did(), old.did());
            assert_eq!(
                current_did(
                    read_seed(&path)
                        .await
                        .unwrap()
                ),
                old.did(),
                "{status}: still the old key"
            );
            assert!(
                read_seed(&pending_key_path(&path))
                    .await
                    .unwrap()
                    .is_none(),
                "{status}: a definitive refusal clears the pending key"
            );
            assert_eq!(mock.0.lock().unwrap().allowed, [old.did().to_string()]);
        }
    }

    #[tokio::test]
    async fn a_swap_whose_answer_is_lost_keeps_the_pending_key_and_settling_promotes_it() {
        for status in [408u16, 409, 422, 429, 502] {
            let mock = new_mock();
            mock.0
                .lock()
                .unwrap()
                .swap_answer = SwapAnswer::AppliedThenLost(status);
            let dir = tempfile::tempdir().unwrap();
            let (path, old) = enrolled_gateway(&mock, dir.path()).await;
            let url = serve(&mock).await;
            let client = running_client(&url, &old);

            let err = rotate_live(&client, &config(&url), VTA, &path)
                .await
                .expect_err("the answer was lost");

            assert!(
                matches!(&err, RotateLiveError::Failed(VtaError::Http { status: s, .. }) if *s == status),
                "{status}: {err:?}"
            );
            let pending = read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .expect("the pending key is kept");
            let pending_did = current_did(Some(pending));
            assert_eq!(
                mock.0.lock().unwrap().allowed,
                std::slice::from_ref(&pending_did),
                "{status}: the swap was applied"
            );

            let settled = settle_pending(&config(&url), VTA, &path)
                .await
                .expect("settle")
                .expect("the pending key is the live one");

            assert_eq!(settled.previous_did, old.did());
            assert_eq!(settled.new_did, pending_did);
            assert_eq!(
                current_did(
                    read_seed(&path)
                        .await
                        .unwrap()
                ),
                pending_did,
                "{status}: promoted"
            );
        }
    }

    #[tokio::test]
    async fn a_swap_refused_for_a_reason_that_proves_nothing_is_settled_later_and_dropped() {
        for status in [408u16, 429] {
            let mock = new_mock();
            mock.0
                .lock()
                .unwrap()
                .swap_answer = SwapAnswer::Refused(status);
            let dir = tempfile::tempdir().unwrap();
            let (path, old) = enrolled_gateway(&mock, dir.path()).await;
            let url = serve(&mock).await;
            let client = running_client(&url, &old);

            rotate_live(&client, &config(&url), VTA, &path)
                .await
                .expect_err("refused");

            assert!(
                read_seed(&pending_key_path(&path))
                    .await
                    .unwrap()
                    .is_some(),
                "{status}: kept until the trust agent says which key is live"
            );
            assert!(
                settle_pending(&config(&url), VTA, &path)
                    .await
                    .expect("settle")
                    .is_none(),
                "{status}: the swap did not happen"
            );
            assert!(
                read_seed(&pending_key_path(&path))
                    .await
                    .unwrap()
                    .is_none(),
                "{status}: dropped once refused"
            );
            assert_eq!(
                current_did(
                    read_seed(&path)
                        .await
                        .unwrap()
                ),
                old.did()
            );
        }
    }

    #[tokio::test]
    async fn the_swap_is_sent_once_even_when_its_answer_invites_a_retry() {
        let mock = new_mock();
        mock.0
            .lock()
            .unwrap()
            .swap_answer = SwapAnswer::AppliedThenLost(429);
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let client = running_client(&url, &old);

        rotate_live(&client, &config(&url), VTA, &path)
            .await
            .expect_err("rate limited");

        assert_eq!(
            mock.0
                .lock()
                .unwrap()
                .swap_attempts,
            1
        );
    }

    #[tokio::test]
    async fn a_timed_out_live_swap_keeps_the_pending_key_for_the_next_start() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let client = running_client("http://127.0.0.1:1", &old);

        let err = rotate_live(&client, &config("http://127.0.0.1:1"), VTA, &path)
            .await
            .expect_err("unreachable");

        assert!(matches!(err, RotateLiveError::Failed(VtaError::Transport(_))), "{err:?}");
        assert_eq!(client.control_did(), old.did());
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_present_pending_key_is_settled_not_overwritten() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let pending = ControlKey::generate();
        {
            let mut vta = mock.0.lock().unwrap();
            vta.allowed = vec![pending.did().to_string()];
        }
        write_seed(&pending_key_path(&path), &pending)
            .await
            .unwrap();
        let client = running_client(&url, &old);

        let rotated = rotate_live(&client, &config(&url), VTA, &path)
            .await
            .expect("settled");

        assert_eq!(rotated.new_did, pending.did());
        assert_eq!(client.control_did(), pending.did());
        assert!(
            mock.0
                .lock()
                .unwrap()
                .swaps
                .is_empty(),
            "no second swap was sent"
        );
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn two_rotations_at_once_are_refused() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let client = running_client(&url, &old);
        let _running = Rotating::begin(&path).expect("first");

        let err = rotate_live(&client, &config(&url), VTA, &path)
            .await
            .expect_err("busy");

        assert!(matches!(err, RotateLiveError::InProgress), "{err:?}");
        assert!(
            mock.0
                .lock()
                .unwrap()
                .swaps
                .is_empty()
        );
    }

    #[tokio::test]
    async fn the_answer_must_name_the_new_did() {
        let mock = new_mock();
        mock.0
            .lock()
            .unwrap()
            .wrong_subject = true;
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        let client = running_client(&url, &old);

        let err = rotate_live(&client, &config(&url), VTA, &path)
            .await
            .expect_err("wrong subject");

        assert!(matches!(err, RotateLiveError::Failed(VtaError::Protocol(_))), "{err:?}");
        assert_eq!(client.control_did(), old.did(), "the running client did not move");
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_some(),
            "left for the next start to settle"
        );
    }

    #[tokio::test]
    async fn settling_with_the_trust_agent_unreachable_reports_it_rather_than_guessing() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = enrolled_gateway(&mock, dir.path()).await;
        write_seed(&pending_key_path(&path), &ControlKey::generate())
            .await
            .unwrap();

        let err = settle_pending(&config("http://127.0.0.1:1"), VTA, &path)
            .await
            .expect_err("cannot decide");

        assert!(matches!(err, VtaError::Transport(_)), "{err:?}");
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_some(),
            "nothing was discarded"
        );
    }

    #[tokio::test]
    async fn a_standby_leaves_a_pending_key_for_the_active_node() {
        let mock = new_mock();
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = enrolled_gateway(&mock, dir.path()).await;
        let url = serve(&mock).await;
        write_seed(&pending_key_path(&path), &ControlKey::generate())
            .await
            .unwrap();

        settle_pending_unless_standby(true, &config(&url), VTA, &path)
            .await
            .expect("a standby does nothing");
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_some(),
            "the Active node may still be switching to it"
        );

        settle_pending_unless_standby(false, &config(&url), VTA, &path)
            .await
            .expect("settled");
        assert!(
            read_seed(&pending_key_path(&path))
                .await
                .unwrap()
                .is_none(),
            "the Active node drops a key the trust agent refuses"
        );
    }

    #[tokio::test]
    async fn a_link_proof_for_another_trust_agent_or_signed_by_another_key_is_refused() {
        let new_key = ControlKey::from_seed([5u8; 32]);
        let now = chrono::Utc::now().timestamp() as u64;
        let good = build_link_proof(&new_key, VTA, now, 120)
            .await
            .unwrap();
        check_link_proof(&good, new_key.did()).expect("the mock's own check accepts a good proof");

        let elsewhere = build_link_proof(&new_key, "did:key:z6MkOther", now, 120)
            .await
            .unwrap();
        assert!(check_link_proof(&elsewhere, new_key.did()).is_err(), "another audience");
        let expired = build_link_proof(&new_key, VTA, now - 1_000, 120)
            .await
            .unwrap();
        assert!(check_link_proof(&expired, new_key.did()).is_err(), "expired");
        let other = ControlKey::from_seed([6u8; 32]);
        assert!(check_link_proof(&good, other.did()).is_err(), "claims a different subject");
    }

    #[tokio::test]
    async fn a_standby_start_reads_the_auth_did_and_writes_nothing() {
        use super::super::auth_did::{auth_did_dir, ensure_auth_did, introduce_key};
        for standby in [true, false] {
            let storage = tempfile::tempdir().expect("tempdir");
            let dir = auth_did_dir(storage.path());
            let old = ControlKey::from_seed([31u8; 32]);
            let did = ensure_auth_did(storage.path(), "example.com", &old)
                .await
                .unwrap();
            let new = ControlKey::ml_dsa_87_from_seeds([32u8; 32], [33u8; 32]);
            introduce_key(&dir, &did, &old, "key-2", &new)
                .await
                .unwrap();
            let key_path = storage
                .path()
                .join("control_key");
            write_seed(&pending_key_path(&key_path), &new)
                .await
                .unwrap();
            let before = crate::storage::did_artifacts::read_did_log_raw(&dir)
                .await
                .unwrap();

            let fragment = settle_at_start(&dir, &did, &new, Some(&key_path), standby)
                .await
                .expect("declared");

            let after = crate::storage::did_artifacts::read_did_log_raw(&dir)
                .await
                .unwrap();
            let pending = read_key(&pending_key_path(&key_path))
                .await
                .unwrap();
            assert_eq!(fragment, "key-2");
            assert_eq!(before == after, standby, "only an Active node settles the log");
            assert_eq!(pending.is_some(), standby, "only an Active node drops the pending key");
        }
    }
}
