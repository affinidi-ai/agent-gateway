//! Pre-rotated update keys of a `did:webvh` log this host signs.
//!
//! Every entry commits, as `nextKeyHashes`, to the SHA-256 hash of one fresh
//! Ed25519 update key, and the next entry is signed by that key, which it
//! reveals as its only `updateKeys`. Each update key signs exactly one entry
//! and is published only in the entry it signs, so no published key can sign
//! a later entry. The seed of the committed key waits beside the log in an
//! owner-only secret file, encrypted at rest when encryption is on.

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
    Zeroizing::new(rand::random::<[u8; 32]>())
}

/// The update key with `seed` as a private JWK, which is what the `did:webvh`
/// signer takes: a log is signed with `eddsa-jcs-2022`.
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
        crate::vta::local::VtaDiSigner::from_jwk(&private_jwk(&self.signer))
            .map_err(|e| anyhow::anyhow!("build the update key: {}", e.log_detail()))
    }
}

/// Picks the update key that signs the next entry of the log in `dir`, whose
/// verified state is `state`, and a fresh key for that entry to commit to.
/// The signer is the stored key the newest entry committed to; a log without
/// a commitment is signed by `legacy`, the key it already trusts, and the
/// entry turns pre-rotation on. Both are stored before the entry is
/// published, so a restart at any point leaves the seed the log commits to
/// on disk; call [`drop_spent`] once it is.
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
        write_seeds(dir, &[&next]).await?;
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
    write_seeds(dir, &[&signer, &next]).await?;
    Ok(NextEntryKeys { signer, next })
}

/// Drops the spent update key once the entry it signed is published. A
/// failure only leaves it stored until the next entry.
pub(crate) async fn drop_spent(
    dir: &Path,
    keys: &NextEntryKeys,
) {
    if let Err(e) = write_seeds(dir, &[&keys.next]).await {
        tracing::warn!(error = %format!("{e:#}"), "the spent update key stays stored beside its did:webvh log until the next entry");
    }
}
