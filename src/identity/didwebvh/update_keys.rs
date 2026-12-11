//! Pre-rotated update keys of a `did:webvh` log this host signs.
//!
//! Every entry commits, as `nextKeyHashes`, to the SHA-256 hash of one fresh
//! Ed25519 update key, and the next entry is signed by that key, which it
//! reveals as its only `updateKeys`. Each update key signs exactly one entry
//! and is published only in the entry it signs, so no published key can sign
//! a later entry. The seed of the committed key waits beside the log in an
//! owner-only secret file, encrypted at rest when encryption is on, one hex
//! seed per line. Writes add to the file, and once an entry is published the
//! file is cut to the one seed that entry commits to, read back from the
//! published log, so seeds of attempts never published do not pile up.

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// The secret file, beside a log, holding the seed of the update key the log
/// committed to last, and while an entry is being published the seed of the
/// key it commits to next.
const UPDATE_KEYS_FILE: &str = "update_keys";

/// The seed of an Ed25519 update key.
pub(crate) type Seed = Zeroizing<[u8; 32]>;

pub(crate) fn fresh_seed() -> Seed {
    crate::vta::control_key::random_seed()
}

/// The `did:webvh` log signer of the update key with `seed`: a log is signed
/// with `eddsa-jcs-2022`. The seed goes straight into the signer's zeroizing
/// buffer, never into a JSON value.
pub(crate) fn signer(seed: &[u8; 32]) -> Result<crate::vta::local::VtaDiSigner> {
    vta_signing::SigningSecret::ed25519_from_slice(seed)
        .map(crate::vta::local::VtaDiSigner::from_secret)
        .map_err(|e| anyhow::anyhow!("build the update key: {e}"))
}

/// The update key with `seed` as a private JWK.
#[cfg(test)]
pub(crate) fn private_jwk(seed: &[u8; 32]) -> Value {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let public = ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes();
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(public),
        "d": URL_SAFE_NO_PAD.encode(seed.as_slice()),
    })
}

/// The seed of the Ed25519 private JWK `jwk`.
pub(crate) fn seed_of(jwk: &ssi::jwk::JWK) -> Result<Seed> {
    let ssi::jwk::Params::OKP(okp) = &jwk.params else {
        anyhow::bail!("the key is not an Ed25519 key");
    };
    let private = okp
        .private_key
        .as_ref()
        .context("the key has no private part")?;
    let mut seed = Zeroizing::new([0u8; 32]);
    anyhow::ensure!(private.0.len() == 32, "the key is not an Ed25519 key");
    seed.copy_from_slice(&private.0);
    Ok(seed)
}

/// The update key with `seed` as a log names it in `updateKeys`.
pub(crate) fn multibase(seed: &[u8; 32]) -> String {
    crate::vta::control_key::ed25519_seed_multibase(seed)
}

/// The `nextKeyHashes` entry committing to the update key with `seed`.
pub(crate) fn commitment(seed: &[u8; 32]) -> Result<String> {
    affinidi_secrets_resolver::secrets::Secret::base58_hash_string(&multibase(seed))
        .map_err(|e| anyhow::anyhow!("hash the next update key: {e}"))
}

/// The update key seeds kept beside the log in `dir`; none for a log that
/// predates key pre-rotation.
pub(crate) async fn read_seeds(dir: &Path) -> Result<Vec<Seed>> {
    let stored = crate::encryption::secret_file::read_secret_file(&dir.join(UPDATE_KEYS_FILE))
        .await
        .context("read the update keys")?;
    let Some(stored) = stored.map(Zeroizing::new) else {
        return Ok(Vec::new());
    };
    stored
        .split_whitespace()
        .map(|hex| {
            let mut seed = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(hex, seed.as_mut_slice()).context("a stored update key is not a 32-byte seed")?;
            Ok(seed)
        })
        .collect()
}

/// Adds `seed` to the update key seeds kept beside the log in `dir`, keeping every one already
/// there: seeds leave the file only once an entry is published (see [`drop_spent`]), so no
/// write can lose the seed a log commits to. Call it under the log's lock.
pub(crate) async fn store_seed(
    dir: &Path,
    seed: &[u8; 32],
) -> Result<()> {
    let mut stored = read_seeds(dir).await?;
    if !stored
        .iter()
        .any(|kept| **kept == *seed)
    {
        stored.push(Zeroizing::new(*seed));
    }
    write_seeds(
        dir,
        &stored
            .iter()
            .map(|kept| &**kept)
            .collect::<Vec<_>>(),
    )
    .await
}

/// Replace the update key seeds kept beside the log in `dir` with `seeds`.
pub(crate) async fn write_seeds(
    dir: &Path,
    seeds: &[&[u8; 32]],
) -> Result<()> {
    let mut stored = Zeroizing::new(String::with_capacity(seeds.len() * 65));
    for seed in seeds {
        crate::vta::control_key::push_hex(&mut stored, seed.as_slice());
        stored.push('\n');
    }
    crate::encryption::secret_file::write_secret_file(&dir.join(UPDATE_KEYS_FILE), &stored)
        .await
        .context("store the update keys")
}

/// The keys that sign and commit the next entry of a log.
pub(crate) struct NextEntryKeys {
    /// Signs the entry and is its only `updateKeys`.
    pub signer: Seed,
    /// The key the entry commits to.
    pub next: Seed,
}

impl NextEntryKeys {
    pub(crate) fn update_keys(&self) -> Vec<didwebvh_rs::Multibase> {
        vec![didwebvh_rs::Multibase::new(multibase(&self.signer))]
    }

    pub(crate) fn next_key_hashes(&self) -> Result<Vec<didwebvh_rs::Multibase>> {
        Ok(vec![didwebvh_rs::Multibase::new(commitment(&self.next)?)])
    }

    pub(crate) fn signing_key(&self) -> Result<crate::vta::local::VtaDiSigner> {
        signer(&self.signer)
    }
}

/// Picks the update key that signs the next entry of the log in `dir`, whose
/// verified state is `state`, and a fresh key for that entry to commit to.
/// The signer is the stored key the newest entry committed to; a log without
/// a commitment is signed by `legacy`, the key it already trusts, and the
/// entry turns pre-rotation on. The next key is added to the stored ones
/// before the entry is published, so a restart at any point leaves the seed
/// the log commits to on disk; call [`drop_spent`] once it is. Call it under
/// the log's lock.
pub(crate) async fn next_entry_keys(
    dir: &Path,
    state: &didwebvh_rs::DIDWebVHState,
    legacy: Seed,
) -> Result<NextEntryKeys> {
    let committed: Option<Vec<String>> = state
        .log_entries()
        .last()
        .and_then(|entry| {
            entry
                .validated_parameters
                .next_key_hashes
                .as_ref()
        })
        .map(|hashes| {
            hashes
                .iter()
                .map(|h| h.as_str().to_string())
                .collect()
        });
    let next = fresh_seed();
    let Some(hashes) = committed else {
        store_seed(dir, &next).await?;
        return Ok(NextEntryKeys { signer: legacy, next });
    };
    let mut signer = None;
    for seed in read_seeds(dir).await? {
        if hashes.contains(&commitment(&seed)?) {
            signer = Some(seed);
            break;
        }
    }
    let signer = signer.context("no stored update key matches the key the log committed to")?;
    store_seed(dir, &next).await?;
    Ok(NextEntryKeys { signer, next })
}

/// Once the entry `keys` built is published, keeps only the seed it commits
/// to, as read back from the published log: the spent signer and seeds of
/// attempts never published go. When the published log does not show that
/// entry as its last, drops only the spent signer, so the seed the log commits
/// to is never lost. A failure only leaves seeds stored. Call it under the
/// log's lock, which the append it follows holds.
pub(crate) async fn drop_spent(
    dir: &Path,
    keys: &NextEntryKeys,
) {
    let kept = async {
        let stored = read_seeds(dir).await?;
        let committed = published_commitment(dir, keys)
            .await
            .unwrap_or_else(|e| {
                tracing::debug!(error = %format!("{e:#}"), "the published log is not confirmed; only the spent update key is dropped");
                None
            });
        let mut keep = Vec::with_capacity(stored.len());
        for seed in &stored {
            let kept = match &committed {
                Some(hash) => commitment(seed)? == *hash,
                None => **seed != *keys.signer,
            };
            if kept {
                keep.push(&**seed);
            }
        }
        anyhow::ensure!(
            committed.is_none() || keep.len() == 1,
            "the update key the published log commits to is not stored once"
        );
        write_seeds(dir, &keep).await
    };
    if let Err(e) = kept.await {
        tracing::warn!(error = %format!("{e:#}"), "update keys stay stored beside their did:webvh log until the next entry");
    }
}

/// The commitment of the newest entry of the log in `dir`, when that entry is
/// the one `keys` built: signed by `keys.signer` alone and committing to
/// `keys.next` alone.
async fn published_commitment(
    dir: &Path,
    keys: &NextEntryKeys,
) -> Result<Option<String>> {
    let Some(log) = crate::storage::did_artifacts::read_did_log_raw(dir).await? else {
        return Ok(None);
    };
    let Some(last) = log
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
    else {
        return Ok(None);
    };
    let entry: Value = serde_json::from_str(last).context("parse the newest log entry")?;
    let expected = commitment(&keys.next)?;
    let ours = entry["parameters"]["nextKeyHashes"] == json!([expected])
        && entry["parameters"]["updateKeys"] == json!([multibase(&keys.signer)]);
    Ok(ours.then_some(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pre-rotated birth log in `dir`; returns its DID and verified state.
    async fn born(dir: &Path) -> (String, didwebvh_rs::DIDWebVHState) {
        let next = fresh_seed();
        store_seed(dir, &next)
            .await
            .unwrap();
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:webvh:{SCID}:example.com",
        });
        let created = crate::identity::didwebvh::create::create_webvh_did_committing(
            signer(&fresh_seed()).unwrap(),
            document,
            "https://example.com/",
            Some(commitment(&next).unwrap()),
        )
        .await
        .unwrap();
        crate::storage::did_artifacts::write_did_log_raw(dir, &created.log_entry_json)
            .await
            .unwrap();
        let state = state_of(dir, &created.final_did).await;
        (created.final_did, state)
    }

    async fn state_of(
        dir: &Path,
        did: &str,
    ) -> didwebvh_rs::DIDWebVHState {
        let log = crate::storage::did_artifacts::read_did_log_raw(dir)
            .await
            .unwrap()
            .unwrap();
        crate::identity::didwebvh::handlers::build_webvh_state(
            did,
            &crate::identity::didwebvh::signing_key_repair::log_entries(&log),
        )
        .await
        .unwrap()
    }

    async fn stored_hashes(dir: &Path) -> Vec<String> {
        read_seeds(dir)
            .await
            .unwrap()
            .iter()
            .map(|seed| commitment(seed).unwrap())
            .collect()
    }

    /// Publishes the entry `keys` signs to the log in `dir`.
    async fn publish(
        dir: &Path,
        state: didwebvh_rs::DIDWebVHState,
        keys: &NextEntryKeys,
    ) {
        // A version must be timed after the one before, to the second.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let log = crate::storage::did_artifacts::read_did_log_raw(dir)
            .await
            .unwrap()
            .unwrap();
        let document = state
            .log_entries()
            .last()
            .unwrap()
            .get_state()
            .clone();
        let updated = didwebvh_rs::prelude::update_did(
            didwebvh_rs::prelude::UpdateDIDConfig::<crate::vta::local::VtaDiSigner, crate::vta::local::VtaDiSigner>::builder_generic()
                .state(state)
                .signing_key(keys.signing_key().unwrap())
                .update_keys(keys.update_keys())
                .next_key_hashes(keys.next_key_hashes().unwrap())
                .document(document)
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        crate::storage::did_artifacts::append_did_log_raw(
            dir,
            &log,
            &serde_json::to_string(updated.log_entry()).unwrap(),
        )
        .await
        .unwrap();
    }

    /// After a publish, the file holds only the seed the published entry commits to: seeds of
    /// attempts never published go, and the kept one signs the entry after.
    #[tokio::test]
    async fn seeds_of_abandoned_attempts_go_once_an_entry_is_published() {
        let dir = tempfile::tempdir().unwrap();
        let (did, state) = born(dir.path()).await;
        let abandoned = next_entry_keys(dir.path(), &state, fresh_seed())
            .await
            .unwrap();
        let keys = next_entry_keys(dir.path(), &state, fresh_seed())
            .await
            .unwrap();
        assert_eq!(
            stored_hashes(dir.path())
                .await
                .len(),
            3
        );

        publish(dir.path(), state, &keys).await;
        drop_spent(dir.path(), &keys).await;

        assert_eq!(stored_hashes(dir.path()).await, vec![commitment(&keys.next).unwrap()]);
        assert!(
            !stored_hashes(dir.path())
                .await
                .contains(&commitment(&abandoned.next).unwrap())
        );
        let after = next_entry_keys(dir.path(), &state_of(dir.path(), &did).await, fresh_seed())
            .await
            .expect("the committed seed signs the next entry");
        assert_eq!(*after.signer, *keys.next);
    }

    /// When the published log does not show the entry as its newest, nothing but the spent key
    /// goes, so the seed the log commits to stays.
    #[tokio::test]
    async fn without_a_confirmed_publish_only_the_spent_key_goes() {
        let dir = tempfile::tempdir().unwrap();
        let (_did, state) = born(dir.path()).await;
        let committed = stored_hashes(dir.path()).await;
        let other = next_entry_keys(dir.path(), &state, fresh_seed())
            .await
            .unwrap();
        let keys = next_entry_keys(dir.path(), &state, fresh_seed())
            .await
            .unwrap();
        publish(dir.path(), state, &other).await;

        drop_spent(dir.path(), &keys).await;
        let stored = stored_hashes(dir.path()).await;
        assert!(stored.contains(&commitment(&other.next).unwrap()), "the seed the log commits to stays");
        assert!(stored.contains(&commitment(&keys.next).unwrap()));
        assert!(!stored.contains(&committed[0]), "the spent key goes");

        std::fs::write(dir.path().join("did.jsonl"), "not a log\n").unwrap();
        drop_spent(dir.path(), &other).await;
        assert!(
            stored_hashes(dir.path())
                .await
                .contains(&commitment(&other.next).unwrap()),
            "an unreadable log prunes nothing more"
        );
    }

    /// Two writers preparing from the same log: the first publishes and drops its spent key,
    /// the second, working from the log as it was, finds that key gone and stores nothing in
    /// its place. The key the published entry commits to stays stored, and so does every
    /// other unspent key.
    #[tokio::test]
    async fn a_writer_racing_another_never_loses_the_key_the_log_commits_to() {
        let dir = tempfile::tempdir().unwrap();
        let (_did, state) = born(dir.path()).await;

        let first = next_entry_keys(dir.path(), &state, fresh_seed())
            .await
            .unwrap();
        let second = next_entry_keys(dir.path(), &state, fresh_seed())
            .await
            .unwrap();
        drop_spent(dir.path(), &first).await;
        let late = next_entry_keys(dir.path(), &state, fresh_seed()).await;

        assert!(late.is_err(), "the spent key cannot sign again");
        let stored = stored_hashes(dir.path()).await;
        assert!(stored.contains(&commitment(&first.next).unwrap()), "the published commitment is kept");
        assert!(stored.contains(&commitment(&second.next).unwrap()), "an unpublished next key is kept");
        assert!(!stored.contains(&commitment(&first.signer).unwrap()), "the spent key is dropped");
    }

    /// A file holding the one seed earlier versions wrote, without a trailing newline, is read,
    /// signs, and is kept beside the next key until the entry it signs is published.
    #[tokio::test]
    async fn a_single_seed_file_from_an_earlier_version_still_signs() {
        let dir = tempfile::tempdir().unwrap();
        let (_did, state) = born(dir.path()).await;
        let [committed] = read_seeds(dir.path())
            .await
            .unwrap()
            .try_into()
            .map_err(|_| ())
            .expect("one seed");
        crate::encryption::secret_file::write_secret_file(
            &dir.path()
                .join(UPDATE_KEYS_FILE),
            &hex::encode(committed.as_slice()),
        )
        .await
        .unwrap();

        let keys = next_entry_keys(dir.path(), &state, fresh_seed())
            .await
            .unwrap();

        assert_eq!(*keys.signer, *committed);
        assert_eq!(
            stored_hashes(dir.path()).await,
            vec![commitment(&committed).unwrap(), commitment(&keys.next).unwrap()]
        );
    }

    /// A log without a commitment is signed by the key it trusts, and the keys already stored
    /// stay beside the new next key.
    #[tokio::test]
    async fn turning_pre_rotation_on_keeps_the_keys_already_stored() {
        let dir = tempfile::tempdir().unwrap();
        let kept = fresh_seed();
        store_seed(dir.path(), &kept)
            .await
            .unwrap();
        let legacy = fresh_seed();
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:webvh:{SCID}:example.com",
        });
        let created = crate::identity::didwebvh::create::create_webvh_did(
            &private_jwk(&legacy),
            document,
            "https://example.com/",
        )
        .await
        .unwrap();
        crate::storage::did_artifacts::write_did_log_raw(dir.path(), &created.log_entry_json)
            .await
            .unwrap();
        let state = state_of(dir.path(), &created.final_did).await;

        let keys = next_entry_keys(dir.path(), &state, Zeroizing::new(*legacy))
            .await
            .unwrap();

        assert_eq!(*keys.signer, *legacy);
        assert_eq!(stored_hashes(dir.path()).await, vec![commitment(&kept).unwrap(), commitment(&keys.next).unwrap()]);
    }
}
