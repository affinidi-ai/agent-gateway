//! `eddsa-jcs-2022` and `mldsa87-jcs-2024` Data-Integrity verification.
//!
//! `ssi` implements no JCS cryptosuite at any released version, and none exists
//! upstream either — so a credential signed by the Verifiable Trust Agent
//! (which signs `eddsa-jcs-2022` with an Ed25519 key and `mldsa87-jcs-2024`
//! with an ML-DSA-87 one) cannot be verified through the `ssi` pipeline the
//! rest of this module uses. This supplies those two suites itself — the
//! procedure the VTA signs with: `H(JCS(proof options)) || H(JCS(document))`,
//! SHA-256 and Ed25519 for `eddsa-jcs-2022`, SHA-512 and ML-DSA-87 for
//! `mldsa87-jcs-2024`. Each suite is defined over one key type, and a proof is
//! accepted only under a key of that type.
//!
//! **Scope is deliberately narrow.** This decides nothing: it answers "do these
//! bytes verify under this key" and nothing else. Proof presence, the
//! `verificationMethod`-belongs-to-the-controller binding, credential lifetime,
//! subject/holder agreement and revocation are all enforced once, on raw JSON,
//! in [`super::verifier`] — so they apply to every cryptosuite automatically
//! and cannot drift between the two verification paths.
//!
//! The reverse split is not possible: `affinidi-data-integrity` *does* support
//! `eddsa-rdfc-2022`, but its RDFC path expands JSON-LD against three hardcoded
//! bundled contexts and never fetches, so it cannot canonicalize a credential
//! carrying this gateway's own `AgentIdentityCredential` context. JCS needs no
//! context resolution at all, which is why only this direction works.

use affinidi_data_integrity::DataIntegrityError;
use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::did_vm::{DidKeyResolver, ResolvedKey, VerificationMethodResolver};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_secrets_resolver::multicodec::{ML_DSA_87_PUB, MultiEncoded};
use affinidi_secrets_resolver::secrets::KeyType;
use anyhow::{Context as AnyhowContext, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::sync::Arc;

/// Bytes of an ML-DSA-87 public key.
const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

/// A JCS Data Integrity cryptosuite this module verifies, each defined over
/// exactly one key type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JcsSuite {
    EddsaJcs2022,
    MlDsa87Jcs2024,
}

impl JcsSuite {
    /// The suite a proof's `cryptosuite` names, `None` for any other.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "eddsa-jcs-2022" => Some(Self::EddsaJcs2022),
            "mldsa87-jcs-2024" => Some(Self::MlDsa87Jcs2024),
            _ => None,
        }
    }

    /// The suite of `proof`, `None` when it names no suite this module verifies.
    pub fn of(proof: &Value) -> Option<Self> {
        proof
            .get("cryptosuite")
            .and_then(Value::as_str)
            .and_then(Self::named)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::EddsaJcs2022 => "eddsa-jcs-2022",
            Self::MlDsa87Jcs2024 => "mldsa87-jcs-2024",
        }
    }

    /// The one key type the suite is defined over.
    pub fn key_type(self) -> KeyType {
        match self {
            Self::EddsaJcs2022 => KeyType::Ed25519,
            Self::MlDsa87Jcs2024 => KeyType::MlDsa87,
        }
    }

    fn digest(
        self,
        data: &[u8],
    ) -> Vec<u8> {
        match self {
            Self::EddsaJcs2022 => Sha256::digest(data).to_vec(),
            Self::MlDsa87Jcs2024 => Sha512::digest(data).to_vec(),
        }
    }
}

/// Resolves a `verificationMethod` URI to its public key, for DID methods the
/// gateway already serves.
///
/// `did:key` is answered locally by the crate's own resolver (no I/O); anything
/// else goes through the shared DID cache, the same resolver the `ssi` path
/// uses — so both suites resolve identity from one source of truth rather than
/// two.
pub struct GatewayVmResolver {
    did_cache: Arc<DIDCacheClient>,
}

impl GatewayVmResolver {
    pub fn new(did_cache: Arc<DIDCacheClient>) -> Self {
        Self { did_cache }
    }

    /// Resolve `vm`'s key, requiring the DID document to list `vm` under the
    /// verification relationship `purpose` (the proof's `proofPurpose`).
    ///
    /// A `did:key` document lists its one key under every proof relationship,
    /// so only the purpose itself is checked there.
    async fn resolve_for_purpose(
        &self,
        vm: &str,
        purpose: &str,
    ) -> Result<ResolvedKey> {
        if !PROOF_RELATIONSHIPS.contains(&purpose) {
            anyhow::bail!("proofPurpose `{purpose}` is not a verification relationship a proof can use");
        }
        if vm.starts_with("did:key:") {
            return DidKeyResolver
                .resolve_vm(vm)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"));
        }

        let did = vm
            .split('#')
            .next()
            .filter(|d| !d.is_empty())
            .ok_or_else(|| anyhow::anyhow!("verification method has no DID: {vm}"))?;
        let resolved = self
            .did_cache
            .resolve(did)
            .await
            .map_err(|e| anyhow::anyhow!("resolve {did}: {e}"))?;
        let doc = serde_json::to_value(&resolved.doc).context("serialize DID document")?;
        ensure_keys_are_short_enough_to_decode(&doc)?;
        if !relationship_lists(&doc, purpose, vm) {
            anyhow::bail!("DID document for {did} does not list {vm} under {purpose}");
        }
        let method = find_verification_method(&doc, vm)
            .ok_or_else(|| anyhow::anyhow!("DID document for {did} declares no verification method {vm}"))?;
        public_key_from_method(&method, vm).map_err(|e| anyhow::anyhow!("{e}"))
    }
}

/// The members of a DID document that can hold a verification method: `verificationMethod`, and
/// every relationship a proof can use, which may embed one.
const METHOD_SECTIONS: &[&str] =
    &["verificationMethod", "authentication", "assertionMethod", "capabilityInvocation", "capabilityDelegation"];

/// Refuses a DID document with a verification method holding a text longer than
/// [`MAX_KEY_TEXT_BYTES`], before any key in it is decoded. The document's owner chooses its
/// keys, and decoding base58 takes time in proportion to the square of its length.
pub(super) fn ensure_keys_are_short_enough_to_decode(document: &Value) -> Result<()> {
    fn holds_long_text(value: &Value) -> bool {
        match value {
            Value::String(text) => text.len() > MAX_KEY_TEXT_BYTES,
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
        !METHOD_SECTIONS
            .iter()
            .filter_map(|section| document.get(section))
            .any(holds_long_text),
        "the DID document has a key longer than the {MAX_KEY_TEXT_BYTES} bytes the gateway decodes"
    );
    Ok(())
}

/// The longest text a DID document's verification method may hold. An ML-DSA-87 public key, the
/// longest the gateway accepts, takes about 3,550 characters.
const MAX_KEY_TEXT_BYTES: usize = 8 * 1024;

/// The verification relationships a Data Integrity proof's `proofPurpose` can name.
const PROOF_RELATIONSHIPS: &[&str] =
    &["authentication", "assertionMethod", "capabilityInvocation", "capabilityDelegation"];

/// Whether `doc` lists `vm` under the relationship `purpose`, by reference
/// (full URI or `#fragment`) or as an embedded method.
fn relationship_lists(
    doc: &Value,
    purpose: &str,
    vm: &str,
) -> bool {
    let fragment = vm
        .split_once('#')
        .map(|(_, f)| f);
    doc.get(purpose)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            entry.as_str().or_else(|| {
                entry
                    .get("id")
                    .and_then(Value::as_str)
            })
        })
        .any(|id| id == vm || fragment.is_some_and(|f| id.strip_prefix('#') == Some(f)))
}

/// Find the verification method `vm` in a DID document.
///
/// Matches on the full URI and on the bare fragment, because a document may
/// write its method ids either way (`did:x:y#key-1` or `#key-1`).
fn find_verification_method(
    doc: &Value,
    vm: &str,
) -> Option<Value> {
    let fragment = vm
        .split_once('#')
        .map(|(_, f)| f);

    let matches = |entry: &Value| -> bool {
        let Some(id) = entry
            .get("id")
            .and_then(|i| i.as_str())
        else {
            return false;
        };
        id == vm || fragment.is_some_and(|f| id.strip_prefix('#') == Some(f))
    };

    for section in METHOD_SECTIONS {
        let entries = doc
            .get(section)
            .and_then(|s| s.as_array());
        if let Some(found) = entries
            .into_iter()
            .flatten()
            .find(|entry| entry.is_object() && matches(entry))
        {
            return Some(found.clone());
        }
    }
    None
}

/// Extract the public key of a verification method: Ed25519 (multibase or
/// JWK) or ML-DSA-87 (multibase).
///
/// Any other key type is a rejection rather than something to coerce: each
/// suite is defined over one key type, and the caller checks the proof's suite
/// against the type returned here.
fn public_key_from_method(
    method: &Value,
    vm: &str,
) -> std::result::Result<ResolvedKey, DataIntegrityError> {
    let bad = DataIntegrityError::Resolver;

    if let Some(multibase) = method
        .get("publicKeyMultibase")
        .and_then(|k| k.as_str())
    {
        return public_key_from_multibase(multibase).map_err(|e| bad(format!("{vm}: {e}")));
    }

    if let Some(jwk) = method.get("publicKeyJwk") {
        let kty = jwk
            .get("kty")
            .and_then(|v| v.as_str());
        let crv = jwk
            .get("crv")
            .and_then(|v| v.as_str());
        if kty != Some("OKP") || crv != Some("Ed25519") {
            return Err(bad(format!("{vm}: publicKeyJwk is {kty:?}/{crv:?}, expected OKP/Ed25519")));
        }
        let x = jwk
            .get("x")
            .and_then(|v| v.as_str())
            .ok_or_else(|| bad(format!("{vm}: publicKeyJwk has no `x`")))?;
        let key = base64_url_decode(x).map_err(|e| bad(format!("{vm}: publicKeyJwk `x`: {e}")))?;
        if key.len() != 32 {
            return Err(bad(format!("{vm}: Ed25519 key is {} bytes, expected 32", key.len())));
        }
        return Ok(ResolvedKey::new(KeyType::Ed25519, key));
    }

    Err(bad(format!("{vm}: verification method carries neither publicKeyMultibase nor publicKeyJwk")))
}

/// The key a `publicKeyMultibase` encodes: multicodec `ed25519-pub` (`0xed01`)
/// with 32 key bytes, or `mldsa-87-pub` with 2,592.
fn public_key_from_multibase(multibase: &str) -> std::result::Result<ResolvedKey, String> {
    let (_base, bytes) =
        multibase::decode(multibase).map_err(|e| format!("publicKeyMultibase is not multibase: {e}"))?;
    if let [0xed, 0x01, key @ ..] = bytes.as_slice() {
        if key.len() != 32 {
            return Err(format!("Ed25519 key is {} bytes, expected 32", key.len()));
        }
        return Ok(ResolvedKey::new(KeyType::Ed25519, key.to_vec()));
    }
    match MultiEncoded::new(&bytes) {
        Ok(encoded) if encoded.codec() == ML_DSA_87_PUB => {
            if encoded.data().len() != ML_DSA_87_PUBLIC_KEY_LEN {
                return Err(format!(
                    "ML-DSA-87 key is {} bytes, expected {ML_DSA_87_PUBLIC_KEY_LEN}",
                    encoded.data().len()
                ));
            }
            Ok(ResolvedKey::new(KeyType::MlDsa87, encoded.data().to_vec()))
        }
        _ => Err("publicKeyMultibase is not an Ed25519 or ML-DSA-87 key".to_string()),
    }
}

fn base64_url_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .context("invalid base64url")
}

/// Verify one `eddsa-jcs-2022` or `mldsa87-jcs-2024` proof over `document`.
///
/// `document` must be the credential or presentation **with its `proof` member
/// already removed** — JCS canonicalization is presence-sensitive, so hashing a
/// document that still carried a proof reproduces nothing a signer produced.
///
/// The signed bytes are `H(JCS(proof options)) || H(JCS(document))`, where the
/// proof options are every member of the proof except `proofValue` and `H` is
/// the suite's hash. That includes a `challenge`, a `domain` and an `@context`
/// when the proof carries them, which is the reason this is done here rather
/// than by `affinidi-data-integrity`'s typed proof: every member the signer
/// hashed is hashed again, whatever it is.
///
/// The key the verification method resolves to must be the suite's key type,
/// so a proof cannot be checked under a weaker key than its suite names. What
/// the key is *allowed* to sign for stays decided in [`super::verifier`].
pub async fn verify_jcs_proof(
    document: &Value,
    proof: &Value,
    did_cache: Arc<DIDCacheClient>,
) -> Result<()> {
    let signed = JcsSigningInput::of(document, proof)?;
    let suite = signed.suite.name();
    let key = GatewayVmResolver::new(did_cache)
        .resolve_for_purpose(signed.verification_method, signed.purpose)
        .await
        .map_err(|e| anyhow::anyhow!("{suite} proof verification failed: {e}"))?;
    signed.verify_with(&key)
}

/// Verify an `eddsa-jcs-2022` or `mldsa87-jcs-2024` `proof` over `document`
/// against a known public key (`publicKeyMultibase`), without resolving the DID
/// it names: for a signer whose key is already known.
pub fn verify_jcs_proof_with_key(
    document: &Value,
    proof: &Value,
    public_key_multibase: &str,
) -> Result<()> {
    let key = public_key_from_multibase(public_key_multibase).map_err(|e| anyhow::anyhow!("the public key: {e}"))?;
    JcsSigningInput::of(document, proof)?.verify_with(&key)
}

/// What a JCS proof signs, and its signature.
struct JcsSigningInput<'a> {
    suite: JcsSuite,
    verification_method: &'a str,
    purpose: &'a str,
    hash_data: Vec<u8>,
    signature: Vec<u8>,
}

impl<'a> JcsSigningInput<'a> {
    fn of(
        document: &Value,
        proof: &'a Value,
    ) -> Result<Self> {
        let members = proof
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("proof is not a Data Integrity proof"))?;
        let text = |name: &str| {
            members
                .get(name)
                .and_then(Value::as_str)
        };
        if text("type") != Some("DataIntegrityProof") {
            anyhow::bail!("proof is not a Data Integrity proof");
        }
        let suite = text("cryptosuite")
            .and_then(JcsSuite::named)
            .ok_or_else(|| anyhow::anyhow!("JCS verification was given a {:?} proof", text("cryptosuite")))?;
        let name = suite.name();
        let verification_method =
            text("verificationMethod").ok_or_else(|| anyhow::anyhow!("proof names no verification method"))?;
        let purpose = text("proofPurpose").ok_or_else(|| anyhow::anyhow!("proof names no proofPurpose"))?;
        let proof_value = text("proofValue").ok_or_else(|| anyhow::anyhow!("proof carries no proofValue"))?;

        let (base, signature) = multibase::decode(proof_value).context("proofValue is not multibase")?;
        match suite {
            JcsSuite::EddsaJcs2022 => {
                Signature::from_slice(&signature)
                    .map_err(|e| anyhow::anyhow!("proofValue is not an Ed25519 signature: {e}"))?;
            }
            JcsSuite::MlDsa87Jcs2024 if base != multibase::Base::Base58Btc => {
                anyhow::bail!("{name} proofValue is not base58btc");
            }
            JcsSuite::MlDsa87Jcs2024 => {}
        }

        let mut options = members.clone();
        options.remove("proofValue");
        let canonical = |value: &Value| {
            serde_json_canonicalizer::to_string(value).map_err(|e| anyhow::anyhow!("canonicalising for {name}: {e}"))
        };
        let mut hash_data = suite.digest(canonical(&Value::Object(options))?.as_bytes());
        hash_data.extend_from_slice(&suite.digest(canonical(document)?.as_bytes()));
        Ok(Self {
            suite,
            verification_method,
            purpose,
            hash_data,
            signature,
        })
    }

    /// Verify under `key`, which must be of the suite's key type.
    fn verify_with(
        &self,
        key: &ResolvedKey,
    ) -> Result<()> {
        let name = self.suite.name();
        if key.key_type != self.suite.key_type() {
            anyhow::bail!(
                "{name} proof verification failed: {} is not an {:?} key",
                self.verification_method,
                self.suite.key_type()
            );
        }
        match self.suite {
            JcsSuite::EddsaJcs2022 => {
                let public: [u8; 32] = key
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("{name} proof verification failed: the key is not 32 bytes"))?;
                let signature = Signature::from_slice(&self.signature)
                    .map_err(|e| anyhow::anyhow!("proofValue is not an Ed25519 signature: {e}"))?;
                VerifyingKey::from_bytes(&public)
                    .and_then(|public| public.verify_strict(&self.hash_data, &signature))
                    .map_err(|e| anyhow::anyhow!("{name} proof verification failed: {e}"))
            }
            JcsSuite::MlDsa87Jcs2024 => CryptoSuite::MlDsa87Jcs2024
                .verify(&key.public_key_bytes, &self.hash_data, &self.signature)
                .map_err(|e| anyhow::anyhow!("{name} proof verification failed: {e}")),
        }
    }
}

/// Attach an `mldsa87-jcs-2024` proof to `config` over `document`, the way the
/// trust agent builds one: `config` is every proof member but `proofValue`.
#[cfg(test)]
pub(crate) async fn ml_dsa_87_jcs_proof(
    document: &Value,
    mut config: Value,
    key: &dyn crate::vta::control_key::SignerKeyProvider,
) -> Value {
    let suite = JcsSuite::MlDsa87Jcs2024;
    let jcs = |value: &Value| serde_json_canonicalizer::to_string(value).expect("canonical JSON");
    let mut hash_data = suite.digest(jcs(&config).as_bytes());
    hash_data.extend_from_slice(&suite.digest(jcs(document).as_bytes()));
    let signature = key
        .sign(&hash_data)
        .await
        .expect("ML-DSA-87 signs");
    config["proofValue"] = Value::String(multibase::encode(multibase::Base::Base58Btc, signature));
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::vta::control_key::ControlKey;

    fn ml_dsa_87_key(seed: u8) -> ControlKey {
        ControlKey::ml_dsa_87_from_seeds([seed; 32], [seed.wrapping_add(1); 32])
    }

    fn credential() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": "did:webvh:QmScid:vta.example",
            "credentialSubject": { "id": "did:key:zAgent" },
        })
    }

    fn ml_dsa_87_config() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": "DataIntegrityProof",
            "cryptosuite": "mldsa87-jcs-2024",
            "created": "2026-01-01T00:00:00Z",
            "verificationMethod": "did:webvh:QmScid:vta.example#key-0",
            "proofPurpose": "assertionMethod",
            "challenge": "nonce-1",
            "domain": "verifier.example",
        })
    }

    #[tokio::test]
    async fn an_ml_dsa_87_proof_verifies_under_its_key_with_every_member_it_carries() {
        let key = ml_dsa_87_key(11);
        let proof = ml_dsa_87_jcs_proof(&credential(), ml_dsa_87_config(), &key).await;
        verify_jcs_proof_with_key(&credential(), &proof, &key.public_key_multibase()).expect("verifies");
    }

    #[tokio::test]
    async fn an_ml_dsa_87_proof_over_another_document_or_from_another_key_is_refused() {
        let key = ml_dsa_87_key(11);
        let proof = ml_dsa_87_jcs_proof(&credential(), ml_dsa_87_config(), &key).await;

        let mut altered = credential();
        altered["credentialSubject"]["id"] = json!("did:key:zSomeoneElse");
        let err = verify_jcs_proof_with_key(&altered, &proof, &key.public_key_multibase())
            .expect_err("a changed document does not verify");
        assert!(
            err.to_string()
                .contains("mldsa87-jcs-2024 proof verification failed"),
            "{err}"
        );

        let forger = ml_dsa_87_key(12);
        let forged = ml_dsa_87_jcs_proof(&credential(), ml_dsa_87_config(), &forger).await;
        verify_jcs_proof_with_key(&credential(), &forged, &key.public_key_multibase())
            .expect_err("a proof from another ML-DSA-87 key does not verify");

        let mut rebound = proof.clone();
        rebound["challenge"] = json!("nonce-2");
        verify_jcs_proof_with_key(&credential(), &rebound, &key.public_key_multibase())
            .expect_err("a proof moved to another challenge does not verify");
    }

    /// Each suite is checked only under its own key type, so a proof cannot be
    /// passed off under a key its suite does not name.
    #[tokio::test]
    async fn a_suite_is_checked_only_under_its_own_key_type() {
        let ml_dsa = ml_dsa_87_key(11);
        let ed25519 = ControlKey::from_seed([5u8; 32]);
        let ed25519_key = crate::vta::control_key::SignerKeyProvider::did(&ed25519)
            .strip_prefix("did:key:")
            .expect("a did:key")
            .to_string();

        let ml_dsa_proof = ml_dsa_87_jcs_proof(&credential(), ml_dsa_87_config(), &ml_dsa).await;
        let err = verify_jcs_proof_with_key(&credential(), &ml_dsa_proof, &ed25519_key)
            .expect_err("an ML-DSA-87 proof under an Ed25519 key");
        assert!(
            err.to_string()
                .contains("is not an MlDsa87 key"),
            "{err}"
        );

        let mut claimed = ml_dsa_proof.clone();
        claimed["cryptosuite"] = json!("eddsa-jcs-2022");
        verify_jcs_proof_with_key(&credential(), &claimed, &ml_dsa.public_key_multibase())
            .expect_err("an ML-DSA-87 signature relabelled eddsa-jcs-2022");

        let mut relabelled = ml_dsa_proof.clone();
        relabelled["cryptosuite"] = json!("mldsa44-jcs-2024");
        let err = verify_jcs_proof_with_key(&credential(), &relabelled, &ml_dsa.public_key_multibase())
            .expect_err("a suite this module does not verify");
        assert!(
            err.to_string()
                .contains("mldsa44-jcs-2024"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_ml_dsa_87_proof_value_must_be_base58btc() {
        let key = ml_dsa_87_key(11);
        let mut proof = ml_dsa_87_jcs_proof(&credential(), ml_dsa_87_config(), &key).await;
        let (_, signature) = multibase::decode(
            proof["proofValue"]
                .as_str()
                .expect("a proofValue"),
        )
        .expect("multibase");
        proof["proofValue"] = json!(multibase::encode(multibase::Base::Base64Url, signature));
        let err = verify_jcs_proof_with_key(&credential(), &proof, &key.public_key_multibase())
            .expect_err("base64url is not the suite's encoding");
        assert!(
            err.to_string()
                .contains("base58btc"),
            "{err}"
        );
    }

    #[test]
    fn a_multibase_ml_dsa_87_key_is_extracted() {
        let key = ml_dsa_87_key(11);
        let method = json!({ "id": "did:webvh:x#key-0", "publicKeyMultibase": key.public_key_multibase() });
        let resolved = public_key_from_method(&method, "did:webvh:x#key-0").expect("key extracted");
        assert_eq!(resolved.key_type, KeyType::MlDsa87);
        assert_eq!(
            resolved
                .public_key_bytes
                .len(),
            ML_DSA_87_PUBLIC_KEY_LEN
        );
    }

    #[test]
    fn a_multibase_ed25519_key_is_extracted() {
        // did:key z6Mk… multibase encodes 0xed01 ++ 32 key bytes.
        let key_bytes = [7u8; 32];
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(&key_bytes);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec);

        let method = json!({ "id": "did:web:x#k1", "publicKeyMultibase": multibase });
        let resolved = public_key_from_method(&method, "did:web:x#k1").expect("key extracted");
        assert_eq!(resolved.public_key_bytes, key_bytes.to_vec());
    }

    #[test]
    fn a_jwk_ed25519_key_is_extracted() {
        use base64::Engine;
        let key_bytes = [9u8; 32];
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_bytes);
        let method = json!({
            "id": "did:web:x#k1",
            "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": x },
        });
        let resolved = public_key_from_method(&method, "did:web:x#k1").expect("key extracted");
        assert_eq!(resolved.public_key_bytes, key_bytes.to_vec());
    }

    /// `eddsa-jcs-2022` is Ed25519-only, so a P-256 method is a rejection and
    /// never something to coerce into a key.
    #[test]
    fn a_non_ed25519_key_is_refused() {
        let method = json!({
            "id": "did:web:x#k1",
            "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "AA", "y": "BB" },
        });
        let err = public_key_from_method(&method, "did:web:x#k1")
            .err()
            .map(|e| e.to_string())
            .expect("a P-256 method must be refused");
        assert!(err.contains("expected OKP/Ed25519"), "got: {err}");
    }

    #[test]
    fn a_method_with_no_key_material_is_refused() {
        let method = json!({ "id": "did:web:x#k1", "type": "Multikey" });
        assert!(public_key_from_method(&method, "did:web:x#k1").is_err());
    }

    #[test]
    fn a_truncated_key_is_refused() {
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(&[1u8; 16]);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec);
        let method = json!({ "id": "did:web:x#k1", "publicKeyMultibase": multibase });
        let err = public_key_from_method(&method, "did:web:x#k1")
            .err()
            .map(|e| e.to_string())
            .expect("a short key must be refused");
        assert!(err.contains("expected 32"), "got: {err}");
    }

    #[test]
    fn a_method_is_found_by_full_uri_and_by_fragment() {
        let doc = json!({
            "verificationMethod": [{ "id": "did:web:x#k1", "publicKeyMultibase": "z1" }],
            "assertionMethod": [{ "id": "#k2", "publicKeyMultibase": "z2" }],
        });
        assert!(find_verification_method(&doc, "did:web:x#k1").is_some());
        assert!(
            find_verification_method(&doc, "did:web:x#k2").is_some(),
            "a method written as a bare fragment must still be found"
        );
        assert!(find_verification_method(&doc, "did:web:x#missing").is_none());
    }

    /// Relationship arrays hold bare *references* as strings as well as
    /// embedded methods; a reference carries no key and must not be mistaken
    /// for one.
    #[test]
    fn a_string_reference_is_not_mistaken_for_a_method() {
        let doc = json!({ "authentication": ["did:web:x#k1"] });
        assert!(find_verification_method(&doc, "did:web:x#k1").is_none());
    }

    #[test]
    fn a_relationship_lists_a_method_by_reference_or_embedded() {
        let doc = json!({
            "authentication": ["did:web:x#k1", { "id": "#k2", "publicKeyMultibase": "z2" }],
            "assertionMethod": ["#k3"],
        });
        assert!(relationship_lists(&doc, "authentication", "did:web:x#k1"));
        assert!(relationship_lists(&doc, "authentication", "did:web:x#k2"), "an embedded method by fragment");
        assert!(relationship_lists(&doc, "assertionMethod", "did:web:x#k3"), "a bare fragment reference");
    }

    #[test]
    fn a_method_under_another_relationship_is_not_listed() {
        let doc = json!({
            "verificationMethod": [{ "id": "did:web:x#k1", "publicKeyMultibase": "z1" }],
            "keyAgreement": ["did:web:x#k1"],
            "authentication": ["did:web:x#k2"],
        });
        assert!(!relationship_lists(&doc, "authentication", "did:web:x#k1"));
        assert!(!relationship_lists(&doc, "assertionMethod", "did:web:x#k1"));
    }
}
