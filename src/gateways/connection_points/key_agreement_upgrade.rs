//! Moves an existing connection point's DIDComm identity to ML-KEM key agreement: a new
//! `did:webvh` log version, or a new `did:web` document, publishes an ML-KEM-1024 and an
//! ML-KEM-768 key beside the classical keys, which classical peers keep using. `did:peer` and
//! `did:key` identities cannot be updated and stay classical.

use std::path::{Path, PathBuf};

use affinidi_tdk_common::secrets_resolver::secrets::Secret;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use super::types::{ConnectionPointDidMethod, GatewayConnectionPoint};
use crate::identity::key_agreement::{self, KeyAgreementAlgorithm};

const LOCK_FILE: &str = ".did.lock";

const LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const LISTENER_RESTART_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Whether a DIDComm identity publishes an ML-KEM-1024 key agreement key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAgreementPosture {
    PostQuantum,
    Classical,
    /// A `did:peer` or `did:key` identity, which only a new `did:webvh` identity can replace.
    NeedsWebvhDomain,
}

/// A gateway's posture from its connection points': classical while any of them can still move,
/// post-quantum once all that can have, `None` without connection points.
pub fn gateway_posture(postures: impl IntoIterator<Item = KeyAgreementPosture>) -> Option<KeyAgreementPosture> {
    postures
        .into_iter()
        .min_by_key(|posture| match posture {
            KeyAgreementPosture::Classical => 0,
            KeyAgreementPosture::PostQuantum => 1,
            KeyAgreementPosture::NeedsWebvhDomain => 2,
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Upgrade {
    /// The document already published an ML-KEM-1024 key.
    Unchanged,
    Upgraded,
}

#[derive(Debug, thiserror::Error)]
pub enum UpgradeError {
    #[error("{0} cannot carry ML-KEM keys; it needs a did:webvh domain")]
    NeedsWebvhDomain(String),
    #[error("another update of {0} is in progress")]
    Busy(String),
    #[error(transparent)]
    Failed(#[from] anyhow::Error),
}

fn cannot_carry_ml_kem(connection_point: &GatewayConnectionPoint) -> bool {
    connection_point.did_method == ConnectionPointDidMethod::Peer
        || connection_point
            .connection_point_did
            .starts_with("did:key:")
}

/// The posture of `connection_point`, from its stored DID document under `storage_path`.
pub async fn posture(
    connection_point: &GatewayConnectionPoint,
    storage_path: &Path,
) -> KeyAgreementPosture {
    if cannot_carry_ml_kem(connection_point) {
        return KeyAgreementPosture::NeedsWebvhDomain;
    }
    let document = super::handlers::load_connection_point_did_document(
        &connection_point.id,
        storage_path,
        &connection_point.did_method,
    )
    .await;
    match document {
        Some(document) if publishes_ml_kem_1024(&document) => KeyAgreementPosture::PostQuantum,
        _ => KeyAgreementPosture::Classical,
    }
}

/// Whether `document` lists an ML-KEM-1024 Multikey under `keyAgreement`.
pub fn publishes_ml_kem_1024(document: &Value) -> bool {
    use affinidi_tdk_common::secrets_resolver::multicodec::{ML_KEM_1024_PUB, MultiEncoded};

    let methods = verification_methods(document);
    document
        .get("keyAgreement")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry {
            Value::String(id) => methods.iter().find(|method| {
                method
                    .get("id")
                    .and_then(Value::as_str)
                    == Some(id)
            }),
            embedded => Some(embedded),
        })
        .filter_map(|method| {
            method
                .get("publicKeyMultibase")?
                .as_str()?
                .strip_prefix('z')
        })
        .filter_map(|key| {
            bs58::decode(key)
                .into_vec()
                .ok()
        })
        .any(|bytes| MultiEncoded::new(&bytes).is_ok_and(|encoded| encoded.codec() == ML_KEM_1024_PUB))
}

fn verification_methods(document: &Value) -> &[Value] {
    document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// Publishes an ML-KEM-1024 and an ML-KEM-768 key agreement key in the DID document of
/// `connection_point`, whose key folder is under `storage_path`, and stores their secrets after
/// its other keys. When anything fails, the published document and the stored keys stay as they
/// were. Once a did:webvh log version is appended, a failure to refresh its did:web form or the
/// DID log storage no longer undoes it: the upgrade is returned with that failure.
pub async fn add_ml_kem_keys(
    connection_point: &GatewayConnectionPoint,
    storage_path: &Path,
    log_storage: Option<&std::sync::Arc<dyn crate::storage::DidLogStorage>>,
) -> std::result::Result<(Upgrade, Option<String>), UpgradeError> {
    use crate::storage::file_lock::LockOutcome;

    let did = &connection_point.connection_point_did;
    if cannot_carry_ml_kem(connection_point) {
        return Err(UpgradeError::NeedsWebvhDomain(did.clone()));
    }
    let dir = storage_path.join(&connection_point.id);
    let _held = match crate::storage::file_lock::lock_exclusive(&dir.join(LOCK_FILE), LOCK_TIMEOUT).await {
        LockOutcome::Acquired(held) => held,
        LockOutcome::TimedOut => return Err(UpgradeError::Busy(did.clone())),
        LockOutcome::Unavailable(e) => {
            return Err(UpgradeError::Failed(e.context("the connection point DID lock is unavailable")));
        }
    };
    #[cfg(not(feature = "didwebvh"))]
    let _ = log_storage;
    let upgrade = match connection_point.did_method {
        #[cfg(feature = "didwebvh")]
        ConnectionPointDidMethod::Webvh => upgrade_webvh(&dir, did, log_storage).await?,
        ConnectionPointDidMethod::Web => (upgrade_web(&dir, did).await?, None),
        ConnectionPointDidMethod::Peer => return Err(UpgradeError::NeedsWebvhDomain(did.clone())),
    };
    Ok(upgrade)
}

/// What moving one connection point to ML-KEM did.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionPointUpgrade {
    pub connection_point_id: String,
    pub did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Upgrade>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Why the listener did not restart after an upgrade: the document advertises the ML-KEM
    /// keys, but the running listener holds only the earlier secrets until the gateway restarts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart_error: Option<String>,
    /// Why the new DID version did not reach every place peers read it after an upgrade: the
    /// DID log is updated, but the did:web form or the DID log storage is not, so it stays
    /// classical there until it is published by hand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publish_error: Option<String>,
}

/// Whether a connection point's listener must pick up its published ML-KEM keys: it was just
/// `outcome`-ed, or its document already had them but the running listener holds none, as after
/// an interrupted update. `listener_has_ml_kem` is `None` without a running listener.
fn needs_follow_up(
    outcome: Upgrade,
    listener_has_ml_kem: Option<bool>,
) -> bool {
    match outcome {
        Upgrade::Upgraded => true,
        Upgrade::Unchanged => listener_has_ml_kem == Some(false),
    }
}

/// What an update failure tells an operator; details stay in the log, as they carry storage paths.
fn failure_message(error: &UpgradeError) -> String {
    match error {
        UpgradeError::NeedsWebvhDomain(_) | UpgradeError::Busy(_) => error.to_string(),
        UpgradeError::Failed(_) => "the ML-KEM keys could not be added".to_string(),
    }
}

/// Moves every connection point in `connection_points` that can carry ML-KEM keys to them, then,
/// for each one upgraded, or already upgraded but with a listener that holds no ML-KEM keys,
/// starts its DIDComm downgrade grace (once), drops its DID from this gateway's resolver cache
/// and restarts its listener so it loads the keys. Returns one result per connection point tried;
/// `None` when none can carry ML-KEM keys.
pub async fn upgrade_connection_points(
    connection_points: &[GatewayConnectionPoint],
    storage_path: &Path,
    log_storage: Option<&std::sync::Arc<dyn crate::storage::DidLogStorage>>,
    listener_manager: Option<&super::ws_listener::ConnectionPointListenerManager>,
) -> Option<Vec<ConnectionPointUpgrade>> {
    let upgradable: Vec<_> = connection_points
        .iter()
        .filter(|point| !cannot_carry_ml_kem(point))
        .collect();
    if upgradable.is_empty() {
        return None;
    }
    let mut results = Vec::with_capacity(upgradable.len());
    for point in upgradable {
        let did = point
            .connection_point_did
            .clone();
        let (result, publish_error) = match add_ml_kem_keys(point, storage_path, log_storage).await {
            Ok((outcome, publish_error)) => (Ok(outcome), publish_error),
            Err(e) => (Err(e), None),
        };
        let mut restart_error = None;
        let listener_has_ml_kem = match listener_manager {
            Some(manager) => manager
                .get_listener(&point.id)
                .await
                .map(|listener| {
                    listener
                        .client
                        .ml_kem_identity()
                        .is_some()
                }),
            None => None,
        };
        if let Ok(outcome) = &result
            && needs_follow_up(*outcome, listener_has_ml_kem)
        {
            if let Some(store) = crate::gateways::peer_envelope::global()
                && (*outcome == Upgrade::Upgraded || !store.has_keys_added(&did))
                && let Err(e) = store
                    .ml_kem_keys_added(&did, chrono::Utc::now())
                    .await
            {
                tracing::warn!("Classical messages to {did} may be taken for DIDComm downgrades: {e:#}");
            }
            if let Some(resolver) = crate::gateways::did_cache::try_shared_resolver() {
                resolver.remove(&did).await;
            }
            if let Some(manager) = listener_manager
                && listener_has_ml_kem.is_some()
                && let Err(e) = manager
                    .restart_listener(&point.id, LISTENER_RESTART_TIMEOUT)
                    .await
            {
                tracing::warn!("Connection point {} uses its ML-KEM keys after its next restart: {e}", point.id);
                restart_error = Some("the listener did not restart".to_string());
            }
        }
        let (outcome, error) = match result {
            Ok(outcome) => (Some(outcome), None),
            Err(e) => {
                tracing::warn!("Could not add ML-KEM keys to connection point {}: {e:#}", point.id);
                (None, Some(failure_message(&e)))
            }
        };
        results.push(ConnectionPointUpgrade {
            connection_point_id: point.id.clone(),
            did,
            outcome,
            error,
            restart_error,
            publish_error,
        });
    }
    Some(results)
}

async fn upgrade_web(
    dir: &Path,
    did: &str,
) -> Result<Upgrade> {
    let current = crate::storage::did_artifacts::read_did_document(dir)
        .await?
        .context("the connection point has no did.json")?;
    let mut document: Value = serde_json::from_str(&current).context("the connection point did.json is invalid")?;
    if publishes_ml_kem_1024(&document) {
        return Ok(Upgrade::Unchanged);
    }
    let existing = stored_secrets_without_strays(dir, &document).await?;
    let index = next_key_index(&document);
    let ml_kem = key_agreement::add_ml_kem_keys(&mut document, did, index, KeyAgreementAlgorithm::Mlkem1024)?;
    let written = write_secrets(dir, existing.len(), &ml_kem).await?;
    if let Err(e) =
        crate::storage::did_artifacts::write_did_document(dir, &serde_json::to_string_pretty(&document)?).await
    {
        remove_secret_files(&written).await;
        return Err(e);
    }
    Ok(Upgrade::Upgraded)
}

#[cfg(feature = "didwebvh")]
async fn upgrade_webvh(
    dir: &Path,
    did: &str,
    log_storage: Option<&std::sync::Arc<dyn crate::storage::DidLogStorage>>,
) -> Result<(Upgrade, Option<String>)> {
    use crate::identity::didwebvh::handlers::{build_signing_secret, build_webvh_state, generate_parallel_did_web};
    use crate::identity::didwebvh::signing_key_repair::{latest_entry, log_entries, wait_before_next_version};
    use affinidi_tdk_common::secrets_resolver::secrets::SecretMaterial;

    let log = crate::storage::did_artifacts::read_did_log_raw(dir)
        .await?
        .context("the connection point has no did.jsonl")?;
    let mut entries = log_entries(&log);
    let state = build_webvh_state(did, &entries)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    let latest = latest_entry(&log)?;
    let mut document = latest
        .get("state")
        .cloned()
        .context("DID log entry has no state")?;
    if publishes_ml_kem_1024(&document) {
        return Ok((Upgrade::Unchanged, None));
    }
    let existing = stored_secrets_without_strays(dir, &document).await?;
    let update_key = match existing
        .first()
        .map(|secret| &secret.secret_material)
    {
        Some(SecretMaterial::JWK(jwk)) => serde_json::to_value(jwk)?,
        _ => anyhow::bail!("the connection point's first key is not its Ed25519 update key"),
    };
    let index = next_key_index(&document);
    let ml_kem = key_agreement::add_ml_kem_keys(&mut document, did, index, KeyAgreementAlgorithm::Mlkem1024)?;

    let previous_time = chrono::DateTime::parse_from_rfc3339(
        latest["versionTime"]
            .as_str()
            .context("DID log entry has no versionTime")?,
    )?;
    if let Some(wait) = wait_before_next_version(previous_time.to_utc(), chrono::Utc::now())? {
        tokio::time::sleep(wait).await;
    }
    let config = didwebvh_rs::prelude::UpdateDIDConfig::<
        crate::vta::local::VtaDiSigner,
        crate::vta::local::VtaDiSigner,
    >::builder_generic()
    .state(state)
    .document(document)
    .signing_key(build_signing_secret(&update_key).map_err(|e| anyhow::anyhow!(e))?);
    let update = didwebvh_rs::prelude::update_did(config.build()?).await?;
    let entry_json = serde_json::to_string(update.log_entry())?;
    entries.push(entry_json.clone());
    build_webvh_state(did, &entries)
        .await
        .map_err(|e| anyhow::anyhow!("the new DID log version does not verify: {e}"))?;

    let written = write_secrets(dir, existing.len(), &ml_kem).await?;
    if let Err(e) = crate::storage::did_artifacts::append_did_log_raw(dir, &log, &entry_json).await {
        remove_secret_files(&written).await;
        return Err(e);
    }

    let mut publish_errors = Vec::new();
    let entry: Value = serde_json::from_str(&entry_json)?;
    if let Some(scid) = did.split(':').nth(2) {
        let parallel = generate_parallel_did_web(&entry["state"], did, scid);
        if let Err(e) =
            crate::storage::did_artifacts::write_did_document(dir, &serde_json::to_string_pretty(&parallel)?).await
        {
            tracing::warn!("Could not refresh the did:web form of {did}: {e:#}");
            publish_errors.push("the did:web form was not refreshed".to_string());
        }
    }
    if let Some(storage) = log_storage
        && let Err(e) = storage
            .append_raw(did, &entry_json)
            .await
    {
        tracing::warn!("Could not add the new version of {did} to the DID log storage: {e:#}");
        publish_errors.push("the DID log storage was not updated".to_string());
    }
    Ok((Upgrade::Upgraded, (!publish_errors.is_empty()).then(|| publish_errors.join("; "))))
}

/// One past the highest `#key-N` fragment in `document`.
fn next_key_index(document: &Value) -> usize {
    verification_methods(document)
        .iter()
        .filter_map(|method| {
            method
                .get("id")?
                .as_str()?
                .rsplit_once("#key-")?
                .1
                .parse::<usize>()
                .ok()
        })
        .max()
        .unwrap_or(0)
        + 1
}

fn key_file(
    dir: &Path,
    index: usize,
) -> PathBuf {
    dir.join(format!("key_{index}.json"))
}

/// The stored secrets in `dir`, after removing trailing ML-KEM secrets that `document` does not
/// publish, which an update that did not finish leaves behind.
async fn stored_secrets_without_strays(
    dir: &Path,
    document: &Value,
) -> Result<Vec<Secret>> {
    let parent = dir
        .parent()
        .context("the connection point key folder has no parent")?;
    let id = dir
        .file_name()
        .and_then(|name| name.to_str())
        .context("the connection point key folder has no name")?;
    let mut secrets = super::handlers::load_connection_point_secrets(id, parent).await?;
    let methods = verification_methods(document);
    while let Some(last) = secrets.last()
        && key_agreement::is_ml_kem(last)
        && !methods.iter().any(|method| {
            method
                .get("id")
                .and_then(Value::as_str)
                == Some(last.id.as_str())
        })
    {
        remove_secret_files(&[key_file(dir, secrets.len() - 1)]).await;
        secrets.pop();
    }
    Ok(secrets)
}

/// Stores `secrets` as the key files from `first_index` on and returns their paths; when one
/// cannot be stored, removes those already written.
async fn write_secrets(
    dir: &Path,
    first_index: usize,
    secrets: &[Secret],
) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    for (offset, secret) in secrets.iter().enumerate() {
        let path = key_file(dir, first_index + offset);
        let json = serde_json::to_string_pretty(secret)?;
        let result = crate::encryption::secret_file::write_secret_file(&path, &json).await;
        written.push(path);
        if let Err(e) = result {
            remove_secret_files(&written).await;
            return Err(e.context("could not store the ML-KEM keys"));
        }
    }
    Ok(written)
}

async fn remove_secret_files(paths: &[PathBuf]) {
    for path in paths {
        for file in [path.clone(), crate::encryption::secret_file::secret_enc_path(path)] {
            match tokio::fs::remove_file(&file).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!("Could not remove {}: {e}", file.display()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateways::connection_points::handlers::{
        generate_connection_point_identity_peer, generate_connection_point_identity_web, load_connection_point_secrets,
    };
    use crate::gateways::connection_points::types::ConnectionPointType;

    fn connection_point(
        id: &str,
        did: &str,
        did_method: ConnectionPointDidMethod,
    ) -> GatewayConnectionPoint {
        let mut point = GatewayConnectionPoint::new(
            "gw-1".to_string(),
            "mediator-1".to_string(),
            did.to_string(),
            "Orders".to_string(),
            String::new(),
            "oob-1".to_string(),
            "https://example.com/oob".to_string(),
            serde_json::json!({}),
            None,
            ConnectionPointType::User,
            String::new(),
        );
        point.id = id.to_string();
        point.did_method = did_method;
        point
    }

    fn key_agreement_ids(document: &Value) -> Vec<String> {
        document["keyAgreement"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| {
                id.as_str()
                    .unwrap()
                    .rsplit_once('#')
                    .unwrap()
                    .1
                    .to_string()
            })
            .collect()
    }

    async fn web_connection_point(storage: &Path) -> GatewayConnectionPoint {
        let id = uuid::Uuid::new_v4().to_string();
        let (did, _, _) =
            generate_connection_point_identity_web(&id, "example.com", storage, "https://mediator.example.com")
                .await
                .unwrap();
        connection_point(&id, &did, ConnectionPointDidMethod::Web)
    }

    /// Asserts that every stored secret of `point` is a key its document publishes, in order.
    async fn assert_secrets_match(
        point: &GatewayConnectionPoint,
        storage: &Path,
        document: &Value,
    ) {
        let secrets = load_connection_point_secrets(&point.id, storage)
            .await
            .unwrap();
        let published: Vec<&str> = verification_methods(document)
            .iter()
            .map(|method| method["id"].as_str().unwrap())
            .collect();
        let stored: Vec<&str> = secrets
            .iter()
            .map(|secret| secret.id.as_str())
            .collect();
        assert_eq!(stored, published);
    }

    #[tokio::test]
    async fn did_web_gains_ml_kem_keys_and_pq_hybrid_profile_once() {
        let storage = tempfile::tempdir().unwrap();
        let point = web_connection_point(storage.path()).await;
        assert_eq!(posture(&point, storage.path()).await, KeyAgreementPosture::Classical);

        let (outcome, publish_error) = add_ml_kem_keys(&point, storage.path(), None)
            .await
            .unwrap();

        assert_eq!(outcome, Upgrade::Upgraded);
        assert_eq!(publish_error, None);
        let document = load_did_json(storage.path(), &point).await;
        assert_eq!(key_agreement_ids(&document), ["key-2", "key-3", "key-4"]);
        assert!(publishes_ml_kem_1024(&document));
        assert!(
            document
                .to_string()
                .contains(key_agreement::PQ_HYBRID_PROFILE)
        );
        assert_secrets_match(&point, storage.path(), &document).await;
        assert_eq!(posture(&point, storage.path()).await, KeyAgreementPosture::PostQuantum);

        assert_eq!(
            add_ml_kem_keys(&point, storage.path(), None)
                .await
                .unwrap(),
            (Upgrade::Unchanged, None)
        );
        assert_eq!(load_did_json(storage.path(), &point).await, document);
    }

    #[tokio::test]
    async fn keys_left_by_an_unfinished_update_are_replaced() {
        let storage = tempfile::tempdir().unwrap();
        let point = web_connection_point(storage.path()).await;
        let dir = storage.path().join(&point.id);
        let mut scratch = serde_json::json!({"verificationMethod": [], "keyAgreement": []});
        let strays = key_agreement::add_ml_kem_keys(
            &mut scratch,
            &point.connection_point_did,
            3,
            KeyAgreementAlgorithm::Mlkem1024,
        )
        .unwrap();
        write_secrets(&dir, 2, &strays)
            .await
            .unwrap();

        add_ml_kem_keys(&point, storage.path(), None)
            .await
            .unwrap();

        let document = load_did_json(storage.path(), &point).await;
        assert_secrets_match(&point, storage.path(), &document).await;
    }

    #[tokio::test]
    async fn did_peer_needs_a_did_webvh_domain() {
        let storage = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let (did, _, _) = generate_connection_point_identity_peer(&id, storage.path(), "https://mediator.example.com")
            .await
            .unwrap();
        let point = connection_point(&id, &did, ConnectionPointDidMethod::Peer);

        assert_eq!(posture(&point, storage.path()).await, KeyAgreementPosture::NeedsWebvhDomain);
        assert!(matches!(add_ml_kem_keys(&point, storage.path(), None).await, Err(UpgradeError::NeedsWebvhDomain(_))));
        assert!(
            upgrade_connection_points(std::slice::from_ref(&point), storage.path(), None, None)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_gateway_is_upgraded_one_connection_point_at_a_time_skipping_did_peer() {
        let storage = tempfile::tempdir().unwrap();
        let web = web_connection_point(storage.path()).await;
        let peer = connection_point("peer-1", "did:peer:2.peer", ConnectionPointDidMethod::Peer);
        let broken = connection_point("broken-1", "did:web:example.com:broken", ConnectionPointDidMethod::Web);

        let results = upgrade_connection_points(&[web.clone(), peer, broken], storage.path(), None, None)
            .await
            .unwrap();

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].connection_point_id, web.id);
        assert_eq!(results[0].outcome, Some(Upgrade::Upgraded));
        assert_eq!(results[1].connection_point_id, "broken-1");
        assert!(results[1].outcome.is_none());
        assert_eq!(results[1].error.as_deref(), Some("the ML-KEM keys could not be added"));
    }

    #[test]
    fn a_follow_up_is_due_after_an_upgrade_or_for_a_listener_without_ml_kem_keys() {
        assert!(needs_follow_up(Upgrade::Upgraded, None));
        assert!(needs_follow_up(Upgrade::Upgraded, Some(true)));
        assert!(needs_follow_up(Upgrade::Unchanged, Some(false)));
        assert!(!needs_follow_up(Upgrade::Unchanged, Some(true)));
        assert!(!needs_follow_up(Upgrade::Unchanged, None));
    }

    #[tokio::test]
    async fn a_listener_that_does_not_restart_is_reported_with_the_upgrade() {
        use crate::gateways::test_helpers::{test_listener, test_listener_manager};

        let storage = tempfile::tempdir().unwrap();
        let (did, _, _) = generate_connection_point_identity_web(
            "cp-1",
            "example.com",
            storage.path(),
            "https://mediator.example.com",
        )
        .await
        .unwrap();
        let point = connection_point("cp-1", &did, ConnectionPointDidMethod::Web);
        let root = tempfile::tempdir().unwrap();
        let (manager, _issuer_dir) = test_listener_manager(root.path()).await;
        manager
            .register_test_listener(test_listener("running").await)
            .await;

        let results = upgrade_connection_points(std::slice::from_ref(&point), storage.path(), None, Some(&manager))
            .await
            .unwrap();

        assert_eq!(results[0].outcome, Some(Upgrade::Upgraded));
        assert!(results[0].error.is_none());
        assert_eq!(
            results[0]
                .restart_error
                .as_deref(),
            Some("the listener did not restart")
        );
    }

    #[test]
    fn a_gateway_is_classical_while_any_connection_point_can_still_move() {
        use KeyAgreementPosture::*;
        assert_eq!(gateway_posture([PostQuantum, NeedsWebvhDomain, Classical]), Some(Classical));
        assert_eq!(gateway_posture([NeedsWebvhDomain, PostQuantum]), Some(PostQuantum));
        assert_eq!(gateway_posture([NeedsWebvhDomain]), Some(NeedsWebvhDomain));
        assert_eq!(gateway_posture([]), None);
    }

    async fn load_did_json(
        storage: &Path,
        point: &GatewayConnectionPoint,
    ) -> Value {
        let raw = crate::storage::did_artifacts::read_did_document(&storage.join(&point.id))
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn did_webvh_gets_a_verified_log_version_publishing_ml_kem_keys() {
        use crate::gateways::connection_points::handlers::generate_connection_point_identity_webvh;
        use crate::identity::didwebvh::signing_key_repair::{latest_entry, log_entries};

        let storage = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let (did, _, _) = generate_connection_point_identity_webvh(
            &id,
            "example.com",
            storage.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();
        let point = connection_point(&id, &did, ConnectionPointDidMethod::Webvh);
        assert_eq!(posture(&point, storage.path()).await, KeyAgreementPosture::Classical);

        let (outcome, publish_error) = add_ml_kem_keys(&point, storage.path(), None)
            .await
            .unwrap();

        assert_eq!(outcome, Upgrade::Upgraded);
        assert_eq!(publish_error, None);
        let dir = storage.path().join(&id);
        let log = crate::storage::did_artifacts::read_did_log_raw(&dir)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(log_entries(&log).len(), 2);
        crate::identity::didwebvh::handlers::build_webvh_state(&did, &log_entries(&log))
            .await
            .expect("the new log verifies");
        let state = latest_entry(&log).unwrap()["state"].clone();
        assert!(publishes_ml_kem_1024(&state));
        assert_eq!(key_agreement_ids(&state), ["key-2", "key-3", "key-4", "key-5"]);
        assert_secrets_match(&point, storage.path(), &state).await;
        assert!(publishes_ml_kem_1024(&load_did_json(storage.path(), &point).await));
        assert_eq!(posture(&point, storage.path()).await, KeyAgreementPosture::PostQuantum);
        assert_eq!(
            add_ml_kem_keys(&point, storage.path(), None)
                .await
                .unwrap(),
            (Upgrade::Unchanged, None)
        );
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_web_form_that_cannot_be_refreshed_is_reported_with_the_upgrade() {
        use crate::gateways::connection_points::handlers::generate_connection_point_identity_webvh;

        let storage = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let (did, _, _) = generate_connection_point_identity_webvh(
            &id,
            "example.com",
            storage.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();
        let point = connection_point(&id, &did, ConnectionPointDidMethod::Webvh);
        let did_json = storage
            .path()
            .join(&id)
            .join("did.json");
        tokio::fs::remove_file(&did_json)
            .await
            .unwrap();
        tokio::fs::create_dir(&did_json)
            .await
            .unwrap();

        let results = upgrade_connection_points(std::slice::from_ref(&point), storage.path(), None, None)
            .await
            .unwrap();

        assert_eq!(results[0].outcome, Some(Upgrade::Upgraded));
        assert!(results[0].error.is_none());
        assert_eq!(
            results[0]
                .publish_error
                .as_deref(),
            Some("the did:web form was not refreshed")
        );
    }
}
