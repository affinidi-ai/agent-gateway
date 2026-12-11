//! Verifiable Trust Agent (VTA) **signing connector**.
//!
//! The gateway delegates its private-key operations to a VTA by acting as a
//! thin REST/Trust-Task **client** of the VTA (`POST {base_url}/trust-tasks`).
//! The gateway and VTA are separate services; this module speaks the VTA's HTTP
//! surface with the gateway's own `reqwest`/crypto and does **not** link
//! `vta-sdk`.
//!
//! ## Pluggable signing connectors
//!
//! [`crate::identity::authority::CredentialAuthority`] is the connector
//! interface. Two connectors exist today:
//!
//! - **local** — the in-process issuer key (`LocalCredentialAuthority`).
//! - **vta** — this module ([`authority::VtaCredentialAuthority`]).
//!
//! [`select_credential_authority`] is the connector registry: it picks the
//! active connector from `[vta]` config. A future third signing backend (an
//! HSM/KMS service, or any external signer that is *not* a VTA) is added by
//! implementing `CredentialAuthority` and adding one arm here — no signing call
//! site changes.

pub mod agent_contexts;
pub mod appliance_di;
pub mod audit;
pub mod auth_did;
pub mod authority;
pub mod client;
pub mod connection_key_rotation;
pub mod connections;
pub mod connections_admin;
pub mod context_creator;
pub mod context_did;
pub mod context_identity;
pub mod context_signer;
pub mod control_key;
pub mod control_key_live;
pub mod control_key_schedule;
pub mod control_rotation;
pub mod di_proof;
pub mod error;
pub mod inventory;
pub mod isolation;
pub mod key_directory;
pub mod key_surfaces;
pub mod local;
pub mod onboarding;
pub mod onboarding_default;
pub mod pairing;
pub mod provisioning;
pub mod quota;
pub mod registry;
pub mod resilience;
pub mod transport;
pub mod vc_issuer;
pub mod vp_issuer;
pub mod wire;

pub use error::VtaError;

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::config::vta::{ControlKeyAlgorithm, VtaConfig};
use crate::identity::authority::CredentialAuthority;
use authority::VtaCredentialAuthority;
use client::VtaRestClient;
use control_key::{ControlKey, SignerKeyProvider};

/// The signing backends `[vta]` selects, built from **one** client.
///
/// One client because one control DID gets one VTA session: a second client
/// authenticating as the same DID supersedes the first, and the superseded one
/// then fails with `401 unauthorized: token superseded`. So the credential
/// authority and the Data-Integrity issuer share a connection rather than each
/// opening their own.
pub struct SelectedSigning {
    /// Signs JWT-shaped artifacts: STS tokens, ID-JAGs, payment receipts, and
    /// the JWT agent-identity credential.
    pub authority: Arc<dyn CredentialAuthority>,
    /// Issues the Data-Integrity agent-identity credential embedded in the
    /// forwarding VP. `None` when `[vta]` is disabled, in which case
    /// the local issuer stays in place.
    pub di_vc_issuer: Option<Arc<dyn crate::identity::ssi::vc_issuer::VcIssuer>>,
    /// Creates per-surface contexts under the gateway's own. `None`
    /// when `[vta]` is disabled or the operator has not opted into
    /// auto-provisioning, in which case an unmapped surface is a configuration
    /// error rather than something provisioned behind the operator's back.
    pub context_creator: Option<Arc<dyn crate::vta::provisioning::ContextCreator>>,
    /// Provisions a per-agent context so an agent's holder key lives in the
    /// VTA rather than on this host. `None` under the same conditions
    /// as `context_creator`, and for the same reason: provisioning a context
    /// per managed agent is not something to start doing silently.
    pub agent_provisioner: Option<Arc<dyn crate::vta::agent_contexts::AgentKeyProvisioner>>,
    /// The client the holder-proof issuer dials.
    ///
    /// Handed out rather than used here because that issuer needs the identity
    /// store to map an agent to its context, and the store is not available
    /// this early. Sharing the client matters: the VTA supersedes an earlier
    /// session when a second one opens for the same control DID, so a separate
    /// client would knock this one out.
    pub client: Option<Arc<crate::vta::client::VtaRestClient>>,
}

/// Select the active signing connector from `[vta]` config.
///
/// When the block is disabled (the default) the `local` connector is returned
/// unchanged — a zero-cost no-op. When enabled, the VTA connector is built from
/// the configured coordinates. Fails closed: an enabled-but-unbuildable
/// connector is a startup error, never a silent fallback to local signing.
///
/// Returns the Data-Integrity issuer alongside it, sharing the same client.
pub async fn select_signing_backends(
    config: &VtaConfig,
    local: Arc<dyn CredentialAuthority>,
) -> Result<SelectedSigning, VtaError> {
    if !config.enabled {
        return Ok(SelectedSigning {
            authority: local,
            di_vc_issuer: None,
            context_creator: None,
            agent_provisioner: None,
            client: None,
        });
    }
    let base_url = config
        .base_url
        .as_deref()
        .ok_or_else(|| VtaError::Config("[vta] base_url is required when enabled".to_string()))?;

    // Take the VTA's address off the data plane before anything can forward to
    // it. A trust agent can live on loopback or a private network — addresses a
    // surface is otherwise allowed to reach — so without this a caller could
    // drive the agent holding this gateway's signing keys through the proxy
    // pipeline.
    isolation::reserve(base_url);

    let vta_did = config
        .vta_did
        .as_deref()
        .ok_or_else(|| VtaError::Config("[vta] vta_did is required when enabled".to_string()))?;
    let context_id = config
        .context_id
        .as_deref()
        .ok_or_else(|| VtaError::Config("[vta] context_id is required when enabled".to_string()))?;
    let signing_key_id = config
        .signing_key_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| VtaError::Config("[vta] signing_key_id is required when enabled".to_string()))?
        .to_string();

    let rotatable_key_path = rotatable_control_key_path(config);
    if let Some(path) = &rotatable_key_path
        && let Err(e) =
            control_rotation::settle_pending_unless_standby(crate::server::mode::is_standby(), config, vta_did, path)
                .await
    {
        tracing::warn!(target: "vta_audit", "could not settle a pending control key: {}", e.log_detail());
    }
    let control_key = build_control_key(config).await?;
    // Customer-sovereign onboarding: print the exact one-consent-step
    // grant command the customer runs on their VTA, and set up the post-auth
    // grant-scope + record checks. The gateway never holds VTA admin itself.
    tracing::info!(
        target: "vta_audit",
        control_did = %control_key.did(),
        "VTA connector enabled — grant this gateway with: {}",
        if config.auto_provision_contexts {
            onboarding::grant_command_with_provisioning(control_key.did(), context_id)
        } else {
            onboarding::grant_command(control_key.did(), context_id)
        }
    );
    let record_path = onboarding_record_path(config);
    let onboarding = onboarding::OnboardingState::new(
        record_path,
        context_id.to_string(),
        vta_did.to_string(),
        std::time::Duration::from_secs(ROTATION_MIN_INTERVAL_SECS),
    );

    let mut client = VtaRestClient::new(
        base_url,
        vta_did,
        control_key,
        Duration::from_millis(config.timeout_ms),
        config.max_concurrent,
        Some(onboarding),
    )?;
    if let Some(path) = rotatable_key_path {
        client = client.with_key_reloader(Arc::new(control_rotation::StoredKeyReloader::new(
            config.clone(),
            vta_did.to_string(),
            path,
        )));
    }
    let client = Arc::new(client);

    // Optional audit sink: bounded, data-minimized, non-blocking. Off by
    // default; when enabled it logs hashes-only records on the `vta_audit`
    // target and can never block or fail a signing request.
    let audit = config
        .audit_enabled
        .then(|| audit::VtaAuditSink::spawn(config.audit_queue_capacity, Arc::new(audit::LogAuditEmitter)));

    // Keep the local issuer's **public** key in the published JWKS.
    // Migrating surface by surface means tokens signed by the local key are
    // still in flight; dropping it from the JWKS would break them. A failure
    // here must not block startup — it only costs the carried-over key.
    let carried_over_jwks = match local.issuer_jwks().await {
        Ok(jwks) => jwks
            .get("keys")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        Err(e) => {
            tracing::warn!(
                target: "vta_audit",
                error = %e,
                "local issuer JWKS unavailable; VTA-signed tokens will publish without it",
            );
            Vec::new()
        }
    };

    let di_vc_issuer: Arc<dyn crate::identity::ssi::vc_issuer::VcIssuer> =
        Arc::new(vc_issuer::VtaVcIssuer::new(Arc::clone(&client), context_id.to_string()));

    // Provisioning uses the narrow `context-create` capability, never
    // super-admin: every context it creates is a child of the one the gateway
    // was granted, which is also the only place the capability reaches
    //. Opt-in, because a gateway whose grant lacks the capability
    // should be told so at surface-write time rather than discover it at the
    // first signing call.
    let provisioner: Option<Arc<dyn crate::vta::provisioning::ContextCreator>> = config
        .auto_provision_contexts
        .then(|| {
            Arc::new(context_creator::GatewayContextCreator::new(Arc::clone(&client), context_id.to_string()))
                as Arc<dyn crate::vta::provisioning::ContextCreator>
        });

    // The agent provisioner branches from the same grant, but designates its
    // contexts for `authentication` as well: a holder signs a presentation,
    // and the VTA resolves a different key for that purpose.
    let agent_provisioner: Option<Arc<dyn crate::vta::agent_contexts::AgentKeyProvisioner>> = config
        .auto_provision_contexts
        .then(|| {
            Arc::new(agent_contexts::VtaAgentProvisioner::new(
                context_creator::GatewayContextCreator::new(Arc::clone(&client), context_id.to_string()),
                connections::BOOTSTRAP_CONNECTION_ID.to_string(),
            )) as Arc<dyn crate::vta::agent_contexts::AgentKeyProvisioner>
        });

    Ok(SelectedSigning {
        authority: Arc::new(
            VtaCredentialAuthority::new(Arc::clone(&client), signing_key_id, audit)
                .with_signing_key_public(
                    config
                        .signing_key_public
                        .clone(),
                )
                .with_retiring_keys(
                    config
                        .retiring_keys
                        .iter()
                        .map(|k| (k.key_id.clone(), k.public_key.clone()))
                        .collect(),
                )
                .with_carried_over_jwks(carried_over_jwks)
                .with_quota(quota::SignQuota::new(config.sign_quota_max, config.sign_quota_window_secs)),
        ),
        di_vc_issuer: Some(di_vc_issuer),
        context_creator: provisioner,
        agent_provisioner,
        client: Some(Arc::clone(&client)),
    })
}

/// Minimum interval between control-DID changes before a rotation is flagged
/// off-schedule (24h).
const ROTATION_MIN_INTERVAL_SECS: u64 = 86_400;

/// The stored `did:key` control key the gateway can move to a new key with
/// `acl/swap-key`: one it holds in a `file://` seed. A `did:webvh` control
/// identity rotates by updating its published DID instead, and an `env://` or
/// ephemeral key has nowhere to keep a new one.
pub fn rotatable_control_key_path(config: &VtaConfig) -> Option<std::path::PathBuf> {
    if config.effective_control_did_method() != crate::config::vta::ControlDidMethod::DidKey
        || config.auth_did.is_some()
    {
        return None;
    }
    config
        .auth_key_source
        .as_deref()
        .and_then(|source| source.strip_prefix("file://"))
        .map(std::path::PathBuf::from)
}

/// The control key the `[vta]` block can rotate while the gateway runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotatableKey {
    /// A `did:key` held in a file, moved to a new key with `acl/swap-key`.
    DidKey(std::path::PathBuf),
    /// A key held in a file behind the `did:webvh` the gateway publishes,
    /// replaced inside that DID by a new ML-DSA-87 key.
    PublishedWebvh { path: std::path::PathBuf, did: String, auth_dir: std::path::PathBuf },
}

/// The key `[vta]` can rotate, or why it has none. `published_auth_dir` is
/// where the gateway keeps the log of the `did:webvh` it published for this
/// block at start, when it did; an `auth_did` the operator hosts is rotated
/// off this host.
pub fn rotatable_key(
    config: &VtaConfig,
    published_auth_dir: Option<&std::path::Path>,
) -> Result<RotatableKey, &'static str> {
    if let Some(path) = rotatable_control_key_path(config) {
        return Ok(RotatableKey::DidKey(path));
    }
    let path = config
        .auth_key_source
        .as_deref()
        .and_then(|source| source.strip_prefix("file://"))
        .map(std::path::PathBuf::from);
    match (config.auth_did.as_deref(), published_auth_dir, path) {
        (Some(did), Some(auth_dir), Some(path)) if did.starts_with("did:webvh:") => Ok(RotatableKey::PublishedWebvh {
            path,
            did: did.to_string(),
            auth_dir: auth_dir.to_path_buf(),
        }),
        (_, _, None) => {
            Err("the control key comes from an environment variable or is generated at each start, so the gateway has \
             nowhere to keep a new one")
        }
        _ => Err("the operator hosts this gateway's auth DID, so its key is rotated where that DID is published"),
    }
}

/// Where to persist the onboarding record, encrypted at rest: alongside a
/// `file://` control key (so key + grant travel together). `None` for
/// ephemeral / `env://` keys, which are not persisted.
fn onboarding_record_path(config: &VtaConfig) -> Option<std::path::PathBuf> {
    let source = config
        .auth_key_source
        .as_deref()?;
    let key_path = source.strip_prefix("file://")?;
    std::path::Path::new(key_path)
        .parent()
        .map(|dir| dir.join(onboarding::ONBOARDING_RECORD_FILE))
}

/// Source the gateway's control key behind the [`SignerKeyProvider`]
/// seam (so a non-exportable KMS key can replace it later without changing the
/// handshake). An ML-DSA-87 key without a `did:webvh` is refused.
///
/// - no `auth_key_source` → **ephemeral** key (regenerated each start),
/// - `env://VAR` → a stored key (a 32-byte Ed25519 hex seed, or `mldsa87:…`)
///   from the environment,
/// - `file://path` → a seed persisted **encrypted at rest** (whole-file `.enc`
///   via the shared secret-file helper) and generated on first boot.
async fn build_control_key(config: &VtaConfig) -> Result<Arc<dyn SignerKeyProvider>, VtaError> {
    let key = build_control_key_material(config, appliance_control_key_algorithm(config, None)).await?;
    // A stable identifier is applied *after* the key is sourced, because the
    // two are independent by design: the key rotates, the identifier does not
    //. Nothing here can rewrite the DID document — the update key
    // that could lives off this host.
    let Some(auth_did) = config.auth_did.as_deref() else {
        return Ok(Arc::new(key.identified()?));
    };
    let key = key.with_stable_did(
        auth_did.to_string(),
        config
            .auth_verification_method
            .clone(),
    )?;
    verify_stable_did_declares_key(&key).await?;
    Ok(Arc::new(key))
}

/// Check that the DID document `key`'s identifier resolves to actually declares
/// the key the gateway holds.
///
/// A stable identifier decouples the key from the DID, which is the point — and
/// also the new failure mode: a rotation that was *intended* but never
/// published leaves the gateway signing with a key its own DID document does
/// not name, and every authentication fails with a signature error that says
/// nothing about why.
///
/// Resolution failure and mismatch are treated differently on purpose. Failing
/// to resolve may be transient or an ordering problem at boot, so it warns.
/// Resolving to a document that does not declare this key is a configuration
/// error that will never succeed, so it fails closed at startup rather than at
/// the first request.
async fn verify_stable_did_declares_key(key: &ControlKey) -> Result<(), VtaError> {
    let did = key.did();
    let resolved = match crate::gateways::did_cache::shared_resolver()
        .resolve(did)
        .await
    {
        Ok(resolved) => resolved,
        Err(e) => {
            tracing::warn!(
                target: "vta_audit",
                auth_did = %did,
                error = %e,
                "could not resolve the gateway's auth DID at startup; authentication will fail \
                 until it resolves \u{2014} check the did.jsonl is published and reachable",
            );
            return Ok(());
        }
    };

    let document = serde_json::to_value(&resolved.doc)
        .map_err(|e| VtaError::Config(format!("[vta] auth_did document could not be read: {e}")))?;
    let expected = key.public_key_multibase();
    let vm = key.verification_method();

    let declares = document
        .get("verificationMethod")
        .and_then(|m| m.as_array())
        .is_some_and(|methods| {
            methods.iter().any(|method| {
                let id_matches = method
                    .get("id")
                    .and_then(|i| i.as_str())
                    .is_some_and(|id| {
                        id == vm
                            || id.strip_prefix('#')
                                == vm
                                    .split_once('#')
                                    .map(|(_, f)| f)
                    });
                let key_matches = method
                    .get("publicKeyMultibase")
                    .and_then(|k| k.as_str())
                    .is_some_and(|k| k == expected);
                id_matches && key_matches
            })
        });

    if !declares {
        return Err(VtaError::Config(format!(
            "[vta] auth_did `{did}` resolves, but its DID document does not declare `{vm}` with \
             the signing key this gateway holds. Publish the rotation to the did.jsonl, or point \
             auth_verification_method at the method this key actually backs."
        )));
    }

    tracing::info!(
        target: "vta_audit",
        auth_did = %did,
        verification_method = %vm,
        "gateway auth DID resolves and declares the held signing key",
    );
    Ok(())
}

/// Source the control key material itself, before any identifier is applied.
///
/// A key minted here gets `algorithm`; a key read back keeps the algorithm it
/// was stored with.
pub(crate) async fn build_control_key_material(
    config: &VtaConfig,
    algorithm: ControlKeyAlgorithm,
) -> Result<ControlKey, VtaError> {
    let Some(source) = config
        .auth_key_source
        .as_deref()
    else {
        return Ok(ControlKey::generate_for(algorithm));
    };
    if let Some(var) = source.strip_prefix("env://") {
        let value = zeroize::Zeroizing::new(
            std::env::var(var)
                .map_err(|_| VtaError::Config(format!("[vta] auth_key_source env var `{var}` is not set")))?,
        );
        return ControlKey::from_stored(&value);
    }
    if let Some(path) = source.strip_prefix("file://") {
        return load_or_create_file_key(std::path::Path::new(path), algorithm).await;
    }
    Err(VtaError::Config(format!("[vta] auth_key_source scheme is not supported (use env:// or file://): {source}")))
}

/// The algorithm the `[vta]` block's control key gets when the gateway mints
/// it: `control_key_algorithm` when set; otherwise ML-DSA-87 when the gateway
/// authenticates as a `did:webvh` it can have (its own `auth_did`, or one it
/// publishes under `domain`), and Ed25519 when it would be a `did:key`.
pub fn appliance_control_key_algorithm(
    config: &VtaConfig,
    domain: Option<&str>,
) -> ControlKeyAlgorithm {
    if let Some(algorithm) = config.control_key_algorithm {
        return algorithm;
    }
    let has_webvh = config.auth_did.is_some()
        || domain
            .map(str::trim)
            .is_some_and(|d| !d.is_empty());
    if config.effective_control_did_method() == crate::config::vta::ControlDidMethod::DidWebvh && has_webvh {
        ControlKeyAlgorithm::MlDsa87
    } else {
        ControlKeyAlgorithm::Ed25519
    }
}

/// Where the appliance's own VTA control key is persisted.
///
/// One per gateway, beside the issuer's other key material so it inherits
/// encryption at rest.
pub fn appliance_control_key_path(issuer_storage: &std::path::Path) -> std::path::PathBuf {
    issuer_storage.join("vta_appliance_control_key")
}

/// `config` with the appliance's stored control key as its key, when it names
/// none: the key the gateway signs in with by default.
pub fn with_default_control_key_source(
    mut config: VtaConfig,
    issuer_storage: &std::path::Path,
) -> VtaConfig {
    if config
        .auth_key_source
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .is_none()
    {
        config.auth_key_source = Some(format!("file://{}", appliance_control_key_path(issuer_storage).display()));
    }
    config
}

/// Mint the appliance's VTA control key with `algorithm`, or adopt the one
/// already stored, whatever its algorithm.
///
/// **Idempotent, and that is the whole point.** This key is the gateway's
/// identity to a trust agent, and an operator grants that identity by hand. A
/// restart that minted a second key would silently invalidate a grant that had
/// already been made, and the failure would surface later as an
/// authentication error with no obvious cause.
pub async fn ensure_appliance_control_key(
    issuer_storage: &std::path::Path,
    algorithm: ControlKeyAlgorithm,
) -> Result<ControlKey, VtaError> {
    load_or_create_file_key(&appliance_control_key_path(issuer_storage), algorithm).await
}

/// Load the control key from `path`, generating and persisting a fresh one of
/// `algorithm` on first boot. A stored key keeps its own algorithm.
/// Persistence goes through the encrypted secret-file helper, so the key is
/// written as a whole-file `.enc` blob when encryption at rest is active and
/// never lingers in plaintext.
async fn load_or_create_file_key(
    path: &std::path::Path,
    algorithm: ControlKeyAlgorithm,
) -> Result<ControlKey, VtaError> {
    match crate::encryption::secret_file::read_secret_file(path).await {
        Ok(Some(stored)) => {
            let stored = zeroize::Zeroizing::new(stored);
            let key = ControlKey::from_stored(&stored)?;
            if key.algorithm() != algorithm {
                tracing::debug!(
                    target: "vta_audit",
                    stored = key.algorithm().as_str(),
                    configured = algorithm.as_str(),
                    "the stored control key keeps its algorithm; the setting applies to keys minted from now on",
                );
            }
            Ok(key)
        }
        Ok(None) => {
            let key = ControlKey::generate_for(algorithm);
            crate::encryption::secret_file::write_secret_file(path, &key.stored_value())
                .await
                .map_err(|e| VtaError::Config(format!("[vta] persist control key: {e}")))?;
            Ok(key)
        }
        Err(e) => Err(VtaError::Config(format!("[vta] read control key: {e}"))),
    }
}

/// The `did:key` of a stored Ed25519 control key, without holding the key.
///
/// Derived rather than stored on the connection record, so the DID the customer
/// is asked to grant and the key the gateway will actually authenticate with
/// cannot drift apart. An ML-DSA-87 key has no `did:key` and is refused.
pub fn control_key_did(stored: &str) -> Result<String, VtaError> {
    Ok(ControlKey::from_stored(stored)?
        .identified()?
        .did()
        .to_string())
}

/// Decode a 64-character hex string into a 32-byte Ed25519 seed.
fn decode_hex_seed(hex: &str) -> Result<[u8; 32], VtaError> {
    if hex.len() != 64 {
        return Err(VtaError::Config("[vta] control-key seed must be 32 bytes (64 hex chars)".to_string()));
    }
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        let hi = hex_nibble(hex.as_bytes()[i * 2])?;
        let lo = hex_nibble(hex.as_bytes()[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    Ok(seed)
}

fn hex_nibble(c: u8) -> Result<u8, VtaError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(VtaError::Config("[vta] control-key seed is not valid hex".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::authority::LocalCredentialAuthority;

    async fn local_authority() -> (Arc<dyn CredentialAuthority>, tempfile::TempDir) {
        let (issuer, tmp) = crate::identity::test_helpers::test_vc_issuer().await;
        (Arc::new(LocalCredentialAuthority::new(Arc::new(issuer))), tmp)
    }

    fn did_key_block(extra: &str) -> VtaConfig {
        toml::from_str(&format!(
            "enabled = true\nbase_url = \"http://127.0.0.1:8100\"\nvta_did = \"did:key:z6MkVta\"\n\
             context_id = \"gateway\"\nsigning_key_id = \"k\"\n{extra}"
        ))
        .expect("parse")
    }

    /// With no key named, the stored appliance key is the one printed and
    /// rotated; a key named in the block is kept.
    #[tokio::test]
    async fn the_stored_appliance_key_is_the_control_key_when_none_is_named() {
        let storage = tempfile::tempdir().expect("tempdir");
        let key = ensure_appliance_control_key(storage.path(), ControlKeyAlgorithm::Ed25519)
            .await
            .expect("key");
        let config = with_default_control_key_source(did_key_block("control_did_method = \"did_key\""), storage.path());
        let path = rotatable_control_key_path(&config).expect("the stored key is rotatable");
        assert_eq!(path, appliance_control_key_path(storage.path()));
        assert_eq!(
            control_rotation::stored_control_did(&path)
                .await
                .expect("read"),
            Some(key.did().to_string())
        );

        let named = with_default_control_key_source(
            did_key_block("control_did_method = \"did_key\"\nauth_key_source = \"file:///keys/control\""),
            storage.path(),
        );
        assert_eq!(rotatable_control_key_path(&named), Some(std::path::PathBuf::from("/keys/control")));
    }

    #[test]
    fn a_did_key_control_key_in_a_file_is_rotatable() {
        let config = did_key_block("control_did_method = \"did_key\"\nauth_key_source = \"file:///keys/control\"");
        assert_eq!(rotatable_control_key_path(&config), Some(std::path::PathBuf::from("/keys/control")));
    }

    #[test]
    fn a_file_key_behind_a_published_did_webvh_rotates_inside_it_and_others_say_why_not() {
        let did = "did:webvh:Qm:gw.example:vta-auth";
        let auth_dir = std::path::Path::new("/storage/vta_auth");
        let published = did_key_block(&format!("auth_did = \"{did}\"\nauth_key_source = \"file:///keys/control\""));
        assert_eq!(
            rotatable_key(&published, Some(auth_dir)),
            Ok(RotatableKey::PublishedWebvh {
                path: std::path::PathBuf::from("/keys/control"),
                did: did.to_string(),
                auth_dir: auth_dir.to_path_buf(),
            })
        );
        assert!(
            rotatable_key(&published, None).is_err_and(|why| why.contains("operator hosts")),
            "an auth DID the gateway did not publish is rotated where it is published"
        );
        let from_env = did_key_block(&format!("auth_did = \"{did}\"\nauth_key_source = \"env://CONTROL_SEED\""));
        assert!(rotatable_key(&from_env, Some(auth_dir)).is_err_and(|why| why.contains("nowhere to keep a new one")));
        let did_key = did_key_block("control_did_method = \"did_key\"\nauth_key_source = \"file:///keys/control\"");
        assert_eq!(rotatable_key(&did_key, None), Ok(RotatableKey::DidKey(std::path::PathBuf::from("/keys/control"))));
    }

    #[test]
    fn a_control_key_that_is_not_a_stored_did_key_is_not_rotatable() {
        let webvh = did_key_block("auth_key_source = \"file:///keys/control\"");
        assert_eq!(rotatable_control_key_path(&webvh), None, "did:webvh is the default method");

        let from_env = did_key_block("control_did_method = \"did_key\"\nauth_key_source = \"env://CONTROL_SEED\"");
        assert_eq!(rotatable_control_key_path(&from_env), None, "an environment seed has nowhere to keep a new key");

        let ephemeral = did_key_block("control_did_method = \"did_key\"");
        assert_eq!(rotatable_control_key_path(&ephemeral), None);

        let own_did = did_key_block("auth_did = \"did:key:z6MkGw\"\nauth_key_source = \"file:///keys/control\"");
        assert_eq!(rotatable_control_key_path(&own_did), None, "a named auth DID keeps its own identifier");
    }

    #[tokio::test]
    async fn disabled_config_returns_the_local_connector() {
        let (local, _tmp) = local_authority().await;
        let config = VtaConfig::default();
        let selected = select_signing_backends(&config, Arc::clone(&local))
            .await
            .expect("select");
        // Disabled → the very same local authority is handed back.
        assert!(Arc::ptr_eq(&local, &selected.authority));
    }

    #[tokio::test]
    async fn enabled_config_builds_the_vta_connector() {
        let (local, _tmp) = local_authority().await;
        let config = VtaConfig {
            enabled: true,
            base_url: Some("http://localhost:3000".to_string()),
            vta_did: Some("did:webvh:vta.example".to_string()),
            context_id: Some("ctx".to_string()),
            signing_key_id: Some("key-gateway-jwt".to_string()),
            ..VtaConfig::default()
        };
        let selected = select_signing_backends(&config, Arc::clone(&local))
            .await
            .expect("select");
        // Enabled → a different (VTA) connector, not the local one.
        assert!(!Arc::ptr_eq(&local, &selected.authority));
    }

    #[tokio::test]
    async fn enabled_without_a_signing_key_fails_closed() {
        let (local, _tmp) = local_authority().await;
        let config = VtaConfig {
            enabled: true,
            base_url: Some("http://localhost:3000".to_string()),
            vta_did: Some("did:webvh:vta.example".to_string()),
            context_id: Some("ctx".to_string()),
            signing_key_id: None,
            ..VtaConfig::default()
        };
        let err = match select_signing_backends(&config, Arc::clone(&local)).await {
            Ok(_) => panic!("no pinned signing key must fail closed"),
            Err(e) => e,
        };
        assert!(matches!(err, VtaError::Config(_)), "config error, got {err:?}");
    }

    #[tokio::test]
    async fn file_control_key_is_persisted_and_reloaded_stably() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("vta_control_key");
        let source = format!("file://{}", path.display());

        // First boot: generates + persists the seed, and the file now exists
        // (plaintext seed when encryption at rest is inactive in tests).
        let first = build_control_key(&VtaConfig {
            auth_key_source: Some(source.clone()),
            ..VtaConfig::default()
        })
        .await
        .expect("first build");
        assert!(path.exists() || crate::encryption::secret_file::secret_enc_path(&path).exists());

        // Second boot: reloads the same seed → the same control did:key.
        let second = build_control_key(&VtaConfig {
            auth_key_source: Some(source),
            ..VtaConfig::default()
        })
        .await
        .expect("second build");
        assert_eq!(first.did(), second.did(), "persisted key reloads to the same identity");
    }

    #[test]
    fn hex_seed_decodes_32_bytes() {
        let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let seed = decode_hex_seed(hex).expect("valid seed");
        assert_eq!(seed[0], 0x00);
        assert_eq!(seed[1], 0x11);
        assert_eq!(seed[31], 0xff);
    }

    #[test]
    fn hex_seed_rejects_wrong_length() {
        assert!(decode_hex_seed("abcd").is_err());
    }

    /// The property the whole startup mint depends on. An operator grants this
    /// gateway's DID by hand on their trust agent; a restart that minted a
    /// second key would silently invalidate that grant, and the failure would
    /// surface later as an authentication error with no obvious cause.
    #[tokio::test]
    async fn the_appliance_control_key_survives_a_restart() {
        let tmp = tempfile::tempdir().expect("tempdir");

        let first = ensure_appliance_control_key(tmp.path(), ControlKeyAlgorithm::Ed25519)
            .await
            .expect("mints on first boot");
        let second = ensure_appliance_control_key(tmp.path(), ControlKeyAlgorithm::Ed25519)
            .await
            .expect("adopts on the next boot");

        assert_eq!(first.did(), second.did(), "a restart must not change the identity the operator already granted");
    }

    /// A fresh gateway has no key until asked, and asking creates exactly one.
    #[tokio::test]
    async fn the_appliance_control_key_is_created_on_first_use() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = appliance_control_key_path(tmp.path());
        assert!(!path.exists(), "nothing is created before it is asked for");

        let key = ensure_appliance_control_key(tmp.path(), ControlKeyAlgorithm::Ed25519)
            .await
            .expect("mints");

        assert!(
            key.did()
                .starts_with("did:key:"),
            "the appliance identity must be a resolvable did:key, got {}",
            key.did()
        );
    }

    #[tokio::test]
    async fn an_ml_dsa_87_appliance_key_survives_a_restart_with_its_algorithm() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = ensure_appliance_control_key(tmp.path(), ControlKeyAlgorithm::MlDsa87)
            .await
            .expect("mints");
        let second = ensure_appliance_control_key(tmp.path(), ControlKeyAlgorithm::Ed25519)
            .await
            .expect("adopts");

        assert_eq!(second.algorithm(), ControlKeyAlgorithm::MlDsa87, "the stored algorithm wins over the setting");
        assert_eq!(first.public_key_multibase(), second.public_key_multibase());
    }

    /// A gateway that already holds an Ed25519 key keeps it when the setting
    /// asks new keys to be ML-DSA-87.
    #[tokio::test]
    async fn a_stored_ed25519_appliance_key_is_not_read_as_ml_dsa_87() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ed25519 = ensure_appliance_control_key(tmp.path(), ControlKeyAlgorithm::Ed25519)
            .await
            .expect("mints");
        let adopted = ensure_appliance_control_key(tmp.path(), ControlKeyAlgorithm::MlDsa87)
            .await
            .expect("adopts");

        assert_eq!(adopted.algorithm(), ControlKeyAlgorithm::Ed25519);
        assert_eq!(adopted.did(), ed25519.did());
    }

    #[test]
    fn a_new_appliance_key_is_ml_dsa_87_only_behind_a_did_webvh_it_can_have() {
        let webvh = did_key_block("");
        assert_eq!(appliance_control_key_algorithm(&webvh, Some("gw.example")), ControlKeyAlgorithm::MlDsa87);
        assert_eq!(
            appliance_control_key_algorithm(&webvh, Some(" ")),
            ControlKeyAlgorithm::Ed25519,
            "no domain to publish under means a did:key"
        );
        assert_eq!(appliance_control_key_algorithm(&webvh, None), ControlKeyAlgorithm::Ed25519);
        let own = did_key_block("auth_did = \"did:webvh:Qm:gw.example:vta-auth\"");
        assert_eq!(appliance_control_key_algorithm(&own, None), ControlKeyAlgorithm::MlDsa87);
        let did_key = did_key_block("control_did_method = \"did_key\"");
        assert_eq!(appliance_control_key_algorithm(&did_key, Some("gw.example")), ControlKeyAlgorithm::Ed25519);
        let named = did_key_block("control_key_algorithm = \"ed25519\"");
        assert_eq!(appliance_control_key_algorithm(&named, Some("gw.example")), ControlKeyAlgorithm::Ed25519);
    }

    #[test]
    fn an_ml_dsa_87_key_has_no_did_key_to_show() {
        let stored = ControlKey::ml_dsa_87_from_seeds([1u8; 32], [2u8; 32]).stored_value();
        assert!(control_key_did(&stored).is_err());
    }
}
