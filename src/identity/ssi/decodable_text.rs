//! The limit on what verifying a presentation may decode before its signature is checked.
//!
//! Decoding base58 takes time in proportion to the square of its length. Every key and signature
//! decoded to verify a presentation is text in one of two places its sender controls: a proof, which
//! holds the signature, the DID that names the key and sometimes the key itself, or the DID document
//! fetched for that DID. Both are checked whole, whatever member holds the text, so a member a
//! library decodes is covered without being listed here.

use std::sync::Arc;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use anyhow::{Context, Result};
use serde_json::Value;

/// The longest text a proof or a signer's DID document may hold. The longest the gateway accepts,
/// an ML-DSA-87 signature and public key, take about 6,320 and 3,550 characters in base58.
const MAX_DECODED_TEXT_BYTES: usize = 8 * 1024;

/// Refuses `value` when any text in it is longer than [`MAX_DECODED_TEXT_BYTES`].
fn ensure_texts_are_short_enough_to_decode(
    value: &Value,
    what: &str,
) -> Result<()> {
    fn holds_long_text(value: &Value) -> bool {
        match value {
            Value::String(text) => text.len() > MAX_DECODED_TEXT_BYTES,
            Value::Array(items) => items
                .iter()
                .any(holds_long_text),
            Value::Object(members) => members
                .values()
                .any(holds_long_text),
            _ => false,
        }
    }
    anyhow::ensure!(
        !holds_long_text(value),
        "{what} holds a text longer than the {MAX_DECODED_TEXT_BYTES} bytes the gateway decodes"
    );
    Ok(())
}

/// Refuses a presentation or credential with a proof holding a text too long to decode, before
/// anything in the proof is parsed.
pub(super) fn ensure_proofs_are_decodable(
    document: &Value,
    what: &str,
) -> Result<()> {
    document
        .get("proof")
        .map_or(Ok(()), |proof| ensure_texts_are_short_enough_to_decode(proof, &format!("{what} proof")))
}

/// A signer's DID document, with no text too long to decode.
pub(super) struct SignerDocument {
    pub document: Value,
    pub from_cache: bool,
}

/// Resolves the DID document of a signer, refusing one that holds a text too long to decode. Proof
/// verification must get the documents it reads keys from here. `did:key` and the other DIDs that hold
/// their own key need no document: they are text in a proof.
pub(super) async fn resolve_signer_document(
    did_cache: &Arc<DIDCacheClient>,
    did: &str,
) -> Result<SignerDocument> {
    let resolved = did_cache
        .resolve(did)
        .await
        .map_err(|e| anyhow::anyhow!("resolve {did}: {e}"))?;
    let document = serde_json::to_value(&resolved.doc).context("serialize DID document")?;
    ensure_texts_are_short_enough_to_decode(&document, "the DID document")?;
    Ok(SignerDocument {
        document,
        from_cache: resolved.cache_hit,
    })
}
