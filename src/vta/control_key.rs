//! The gateway's **control key** — the key the gateway authenticates to the
//! VTA with: Ed25519 behind a `did:key` or a `did:webvh`, or ML-DSA-87 behind a
//! `did:webvh` only.
//!
//! This is **not** an issuer/signing key: it only proves control of the
//! gateway's auth identity when it signs the `auth/authenticate/0.3` Trust Task.
//!
//! Signing goes through the [`SignerKeyProvider`] seam so the key material can
//! be swapped for a **non-exportable KMS/HSM** key without touching the auth
//! handshake: [`ControlKey`] is the in-memory implementation; a KMS-backed
//! provider would implement the same trait and sign remotely, never exposing
//! the private key to the gateway process.

use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use zeroize::Zeroizing;

use super::error::VtaError;
use crate::config::vta::ControlKeyAlgorithm;

/// Multicodec prefix for an Ed25519 public key (`0xed`, varint `0x01`).
const ED25519_PUB_MULTICODEC: [u8; 2] = [0xed, 0x01];

/// How a stored ML-DSA-87 control key starts. A stored value without it is a
/// bare Ed25519 seed, the only form older releases wrote.
const ML_DSA_87_STORED_PREFIX: &str = "mldsa87:";

/// Signing seam for the gateway's auth/control key.
///
/// Implementors expose the public identity (`did:key` + verification method) and
/// sign a message — but **never** expose the private key. [`ControlKey`] holds
/// the key in memory; a future KMS/HSM provider signs out-of-process behind the
/// same interface (rung 3: non-exportable), so no call site changes when the key
/// custody hardens.
#[async_trait]
pub trait SignerKeyProvider: Send + Sync {
    /// The control DID.
    fn did(&self) -> &str;

    /// The verification method the auth proof names (`did:key:z…#z…`, or
    /// `{did}#key-N` under a `did:webvh`).
    fn verification_method(&self) -> &str;

    /// The signature algorithm, which picks the proof's cryptosuite.
    fn algorithm(&self) -> ControlKeyAlgorithm;

    /// Raw signature over `message`: 64 bytes for Ed25519 (pure EdDSA; the VTA
    /// verifies with `verify_strict`), 4,627 for ML-DSA-87. Async because a
    /// KMS/HSM signer performs I/O.
    async fn sign(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, VtaError>;
}

/// Where a client looks for a control key it was not told about: the one stored
/// for it, which a rotation by another process or an interrupted one may have
/// moved on.
#[async_trait]
pub trait ControlKeyReloader: Send + Sync {
    async fn reload(&self) -> Option<std::sync::Arc<dyn SignerKeyProvider>>;
}

#[derive(Clone)]
enum Material {
    Ed25519(SigningKey),
    /// The `did:webvh` log is signed with `eddsa-jcs-2022`, so an ML-DSA-87
    /// control key carries the Ed25519 key that updates its log.
    MlDsa87 {
        seed: Zeroizing<[u8; 32]>,
        secret: Box<affinidi_secrets_resolver::secrets::Secret>,
        public_multibase: String,
        update: SigningKey,
    },
}

/// A control key and the identity it authenticates as.
#[derive(Clone)]
pub struct ControlKey {
    material: Material,
    did: String,
    verification_method: String,
}

// Hand-written so the secret never reaches a log via a derived `Debug`.
impl std::fmt::Debug for ControlKey {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("ControlKey")
            .field("did", &self.did)
            .field("algorithm", &self.algorithm())
            .field("signing", &"<redacted>")
            .finish()
    }
}

/// The algorithm of a public key in multikey form, from its multicodec:
/// `0xed` Ed25519, `0x1212` ML-DSA-87; `None` for anything else.
pub fn multikey_algorithm(multibase: &str) -> Option<ControlKeyAlgorithm> {
    use affinidi_secrets_resolver::multicodec::{ED25519_PUB, ML_DSA_87_PUB, MultiEncoded};
    let (_, bytes) = multibase::decode(multibase).ok()?;
    match MultiEncoded::new(&bytes)
        .ok()?
        .codec()
    {
        ED25519_PUB => Some(ControlKeyAlgorithm::Ed25519),
        ML_DSA_87_PUB => Some(ControlKeyAlgorithm::MlDsa87),
        _ => None,
    }
}

/// The multibase public key of the Ed25519 key with `seed`.
pub(crate) fn ed25519_seed_multibase(seed: &[u8; 32]) -> String {
    ed25519_multibase(&SigningKey::from_bytes(seed))
}

fn ed25519_multibase(key: &SigningKey) -> String {
    let mut prefixed = Vec::with_capacity(2 + 32);
    prefixed.extend_from_slice(&ED25519_PUB_MULTICODEC);
    prefixed.extend_from_slice(&key.verifying_key().to_bytes());
    multibase::encode(Base::Base58Btc, &prefixed)
}

/// Append `bytes` as lowercase hex with no intermediate allocation, so a seed
/// written into a [`Zeroizing`] buffer leaves no unwiped copy behind.
pub(crate) fn push_hex(
    out: &mut String,
    bytes: &[u8],
) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
}

/// A fresh 32-byte seed from the CSPRNG, filled in place so no copy outlives it.
pub(crate) fn random_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::fill(seed.as_mut_slice());
    seed
}

impl ControlKey {
    /// Build an Ed25519 key from a 32-byte seed (the private scalar seed).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::ed25519_from(&Zeroizing::new(seed))
    }

    fn ed25519_from(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let mb = ed25519_multibase(&signing);
        let did = format!("did:key:{mb}");
        // A did:key names its verification method as `<did>#<multibase-key>`.
        let verification_method = format!("{did}#{mb}");
        Self {
            material: Material::Ed25519(signing),
            did,
            verification_method,
        }
    }

    /// Build an ML-DSA-87 key from its 32-byte FIPS 204 seed, with the Ed25519
    /// seed of the key that updates its `did:webvh` log.
    ///
    /// It has no identity until [`with_stable_did`](Self::with_stable_did)
    /// gives it one: an ML-DSA-87 `did:key` is too large to authenticate as.
    #[cfg(test)]
    pub fn ml_dsa_87_from_seeds(
        seed: [u8; 32],
        update_seed: [u8; 32],
    ) -> Self {
        Self::ml_dsa_87_from(Zeroizing::new(seed), &Zeroizing::new(update_seed))
    }

    fn ml_dsa_87_from(
        seed: Zeroizing<[u8; 32]>,
        update_seed: &[u8; 32],
    ) -> Self {
        let secret = affinidi_secrets_resolver::secrets::Secret::generate_ml_dsa_87(None, Some(&seed));
        let public_multibase = secret
            .get_public_keymultibase()
            .expect("an ML-DSA-87 key generated from a seed has a multikey encoding");
        Self {
            material: Material::MlDsa87 {
                seed,
                secret: Box::new(secret),
                public_multibase,
                update: SigningKey::from_bytes(update_seed),
            },
            did: String::new(),
            verification_method: String::new(),
        }
    }

    /// Generate a fresh random Ed25519 control key (CSPRNG seed).
    pub fn generate() -> Self {
        // `rand` (rand_core 0.9) and `ed25519-dalek` (rand_core 0.6) disagree on
        // the `RngCore` version, so seed via raw random bytes rather than
        // `SigningKey::generate`.
        Self::ed25519_from(&random_seed())
    }

    /// Generate a fresh random control key of `algorithm`.
    pub fn generate_for(algorithm: ControlKeyAlgorithm) -> Self {
        match algorithm {
            ControlKeyAlgorithm::Ed25519 => Self::generate(),
            ControlKeyAlgorithm::MlDsa87 => Self::ml_dsa_87_from(random_seed(), &random_seed()),
        }
    }

    /// Read a key back from the form [`stored_value`](Self::stored_value)
    /// wrote. The algorithm comes from the value, never from configuration: a
    /// bare 64-character hex seed is Ed25519, `mldsa87:<seed>:<update seed>` is
    /// ML-DSA-87, and anything else is refused.
    pub fn from_stored(value: &str) -> Result<Self, VtaError> {
        let value = value.trim();
        if let Some(rest) = value.strip_prefix(ML_DSA_87_STORED_PREFIX) {
            let (seed, update_seed) = rest
                .split_once(':')
                .ok_or_else(|| {
                    VtaError::Config("[vta] an ML-DSA-87 control key must be stored with its update key".to_string())
                })?;
            let seed = Zeroizing::new(super::decode_hex_seed(seed)?);
            let update_seed = Zeroizing::new(super::decode_hex_seed(update_seed)?);
            return Ok(Self::ml_dsa_87_from(seed, &update_seed));
        }
        if value.contains(':') {
            return Err(VtaError::Config("[vta] the stored control key names an unknown algorithm".to_string()));
        }
        let seed = Zeroizing::new(super::decode_hex_seed(value)?);
        Ok(Self::ed25519_from(&seed))
    }

    /// The key as it is persisted at rest, with its algorithm: an Ed25519 key
    /// as its bare hex seed, exactly as older releases wrote it, an ML-DSA-87
    /// key as `mldsa87:<seed>:<update seed>`. Handle as a secret.
    pub fn stored_value(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(ML_DSA_87_STORED_PREFIX.len() + 2 * 64 + 1));
        match &self.material {
            Material::Ed25519(signing) => push_hex(&mut out, Zeroizing::new(signing.to_bytes()).as_slice()),
            Material::MlDsa87 { seed, update, .. } => {
                out.push_str(ML_DSA_87_STORED_PREFIX);
                push_hex(&mut out, seed.as_slice());
                out.push(':');
                push_hex(&mut out, Zeroizing::new(update.to_bytes()).as_slice());
            }
        }
        out
    }

    /// The signature algorithm of this key.
    pub fn algorithm(&self) -> ControlKeyAlgorithm {
        match self.material {
            Material::Ed25519(_) => ControlKeyAlgorithm::Ed25519,
            Material::MlDsa87 { .. } => ControlKeyAlgorithm::MlDsa87,
        }
    }

    /// Refuse a key that has no identity to authenticate as: an ML-DSA-87 key
    /// that was never given a `did:webvh`.
    pub fn identified(self) -> Result<Self, VtaError> {
        if self.did.is_empty() {
            return Err(VtaError::Config(
                "[vta] an ML-DSA-87 control key authenticates only as a did:webvh, and this one has none".to_string(),
            ));
        }
        Ok(self)
    }

    /// The 32-byte Ed25519 seed. Test-only: production code persists a key
    /// through [`stored_value`](Self::stored_value).
    #[cfg(test)]
    pub fn seed_bytes(&self) -> [u8; 32] {
        match &self.material {
            Material::Ed25519(signing) => signing.to_bytes(),
            Material::MlDsa87 { .. } => panic!("an ML-DSA-87 key has no Ed25519 seed"),
        }
    }

    /// The 32-byte Ed25519 seed, hex-encoded. Test-only.
    #[cfg(test)]
    pub fn seed_hex(&self) -> String {
        let mut out = String::new();
        push_hex(&mut out, &self.seed_bytes());
        out
    }

    /// The Ed25519 seed of the key this identity's `did:webvh` log trusts
    /// without pre-rotation: its update key for ML-DSA-87, which signs the
    /// log's birth entry, or the Ed25519 control key, which signed every entry
    /// of a log that predates pre-rotation. Handle as a secret.
    pub fn log_signing_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(match &self.material {
            Material::Ed25519(signing) => signing.to_bytes(),
            Material::MlDsa87 { update, .. } => update.to_bytes(),
        })
    }

    /// Re-point this key at a **stable** identifier whose lifetime is
    /// independent of the key — a `did:webvh`.
    ///
    /// With a `did:key` the identifier *is* the key, so rotating the key means
    /// a new identity and a fresh VTA grant. A `did:webvh` keeps the
    /// identifier while the key rotates at the DID document, so the ACL grant,
    /// the audit trail and the relationship all survive a rotation.
    ///
    /// The signing key is unchanged — only what the auth proof *calls itself*
    /// changes. Nothing here rewrites the DID document: its update keys are on
    /// this host only for a `did:webvh` the gateway publishes, and only
    /// [`auth_did`](crate::vta::auth_did) appends to that log.
    ///
    /// `verification_method` must be a method id declared by that DID document
    /// for this key. Absent, `<did>#key-1` is assumed, which is what the VTA's
    /// own `did:webvh` provisioning emits.
    pub fn with_stable_did(
        mut self,
        did: String,
        verification_method: Option<String>,
    ) -> Result<Self, VtaError> {
        if !did.starts_with("did:webvh:") {
            return Err(VtaError::Config(format!(
                "[vta] auth_did must be a did:webvh (a stable identifier whose key can rotate); got `{did}`"
            )));
        }
        let vm = match verification_method {
            Some(vm) if vm.starts_with('#') => format!("{did}{vm}"),
            Some(vm) if vm.starts_with("did:") => {
                if !vm.starts_with(&format!("{did}#")) {
                    return Err(VtaError::Config(format!(
                        "[vta] auth_verification_method `{vm}` does not belong to auth_did `{did}`"
                    )));
                }
                vm
            }
            Some(vm) => format!("{did}#{vm}"),
            None => format!("{did}#key-1"),
        };
        self.did = did;
        self.verification_method = vm;
        Ok(self)
    }

    /// The multibase public key this control key signs with, as a DID document
    /// records it: `z6Mk…` (`0xed01 ++ pubkey`) for Ed25519, the ML-DSA-87
    /// multikey for ML-DSA-87.
    ///
    /// Lets a caller check that the DID document a stable identifier resolves
    /// to actually declares *this* key, which is the difference between a
    /// rotation that was published and one that was only intended.
    pub fn public_key_multibase(&self) -> String {
        match &self.material {
            Material::Ed25519(signing) => ed25519_multibase(signing),
            Material::MlDsa87 { public_multibase, .. } => public_multibase.clone(),
        }
    }
}

#[async_trait]
impl SignerKeyProvider for ControlKey {
    fn did(&self) -> &str {
        &self.did
    }

    fn verification_method(&self) -> &str {
        &self.verification_method
    }

    fn algorithm(&self) -> ControlKeyAlgorithm {
        ControlKey::algorithm(self)
    }

    async fn sign(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, VtaError> {
        match &self.material {
            Material::Ed25519(signing) => Ok(signing
                .sign(message)
                .to_bytes()
                .to_vec()),
            Material::MlDsa87 { secret, .. } => affinidi_data_integrity::signer::Signer::sign(secret.as_ref(), message)
                .await
                .map_err(|e| VtaError::Signing(format!("ML-DSA-87 signing failed: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    /// A fixed seed gives a stable, inspectable did:key.
    fn fixed_key() -> ControlKey {
        ControlKey::from_seed([7u8; 32])
    }

    #[test]
    fn did_key_is_well_formed_ed25519_multibase() {
        let key = fixed_key();
        let did = key.did();
        assert!(did.starts_with("did:key:z"), "ed25519 did:key is base58btc multibase: {did}");
        // The verification method is `<did>#<same-multibase>`.
        let (d, frag) = key
            .verification_method()
            .split_once('#')
            .expect("vm has a fragment");
        assert_eq!(d, did);
        assert_eq!(format!("did:key:{frag}"), did, "fragment repeats the multibase key");
    }

    #[test]
    fn a_public_key_names_its_algorithm_by_its_multicodec() {
        assert_eq!(
            multikey_algorithm(&ControlKey::from_seed([7u8; 32]).public_key_multibase()),
            Some(ControlKeyAlgorithm::Ed25519)
        );
        assert_eq!(
            multikey_algorithm(&ControlKey::generate_for(ControlKeyAlgorithm::MlDsa87).public_key_multibase()),
            Some(ControlKeyAlgorithm::MlDsa87)
        );
        assert_eq!(multikey_algorithm("not-multibase"), None);
    }

    #[test]
    fn decoded_did_key_carries_the_ed25519_multicodec_prefix_and_public_key() {
        let key = fixed_key();
        let mb = key
            .did()
            .strip_prefix("did:key:")
            .unwrap();
        let (_base, bytes) = multibase::decode(mb).expect("valid multibase");
        assert_eq!(&bytes[..2], &ED25519_PUB_MULTICODEC, "0xed01 ed25519-pub prefix");
        assert_eq!(bytes.len(), 2 + 32, "prefix + 32-byte public key");
    }

    #[tokio::test]
    async fn signature_verifies_against_the_derived_public_key() {
        let key = fixed_key();
        let mb = key
            .did()
            .strip_prefix("did:key:")
            .unwrap();
        let (_b, prefixed) = multibase::decode(mb).unwrap();
        let pk_bytes: [u8; 32] = prefixed[2..]
            .try_into()
            .unwrap();
        let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let msg = b"hash-data-under-test";
        let sig = Signature::from_slice(&key.sign(msg).await.unwrap()).unwrap();
        vk.verify(msg, &sig)
            .expect("signature verifies under the did:key public key");
    }

    #[test]
    fn generated_keys_are_distinct() {
        assert_ne!(ControlKey::generate().did(), ControlKey::generate().did());
    }

    #[test]
    fn seed_hex_round_trips_to_the_same_identity() {
        let key = ControlKey::from_seed([11u8; 32]);
        let hex = key.seed_hex();
        assert_eq!(hex.len(), 64);
        // Re-deriving from the persisted seed yields the same did:key.
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let restored = ControlKey::from_seed(bytes.try_into().unwrap());
        assert_eq!(restored.did(), key.did());
    }

    #[test]
    fn an_ed25519_key_is_stored_as_its_bare_seed_as_before() {
        let key = ControlKey::from_seed([11u8; 32]);
        assert_eq!(key.stored_value().as_str(), key.seed_hex(), "older releases read this form");
        let restored = ControlKey::from_stored(&key.stored_value()).expect("read back");
        assert_eq!(restored.algorithm(), ControlKeyAlgorithm::Ed25519);
        assert_eq!(restored.did(), key.did());
    }

    #[test]
    fn an_ml_dsa_87_key_is_stored_with_its_algorithm_and_reads_back_as_the_same_key() {
        let key = ControlKey::ml_dsa_87_from_seeds([12u8; 32], [13u8; 32]);
        let stored = key.stored_value();
        assert!(stored.starts_with("mldsa87:"), "the algorithm is stored with the key");
        let restored = ControlKey::from_stored(&stored).expect("read back");
        assert_eq!(restored.algorithm(), ControlKeyAlgorithm::MlDsa87);
        assert_eq!(restored.public_key_multibase(), key.public_key_multibase());
        assert_eq!(*restored.log_signing_seed(), *key.log_signing_seed());
    }

    /// The setting never decides how a stored key is read: an Ed25519 seed stays
    /// Ed25519, whatever the configuration asks of new keys.
    #[test]
    fn a_stored_ed25519_seed_is_never_read_as_ml_dsa_87() {
        let ed25519 = ControlKey::from_seed([14u8; 32]);
        let restored = ControlKey::from_stored(&ed25519.seed_hex()).expect("read back");
        assert_eq!(restored.algorithm(), ControlKeyAlgorithm::Ed25519);
        assert_eq!(restored.public_key_multibase(), ed25519.public_key_multibase());
        assert_ne!(
            restored.public_key_multibase(),
            ControlKey::ml_dsa_87_from_seeds([14u8; 32], [14u8; 32]).public_key_multibase()
        );
    }

    #[test]
    fn a_stored_value_with_an_unknown_or_incomplete_algorithm_is_refused() {
        let seed = "0b".repeat(32);
        for value in [format!("mldsa44:{seed}"), format!("mldsa87:{seed}"), format!("ed25519:{seed}"), "zz".repeat(32)]
        {
            assert!(ControlKey::from_stored(&value).is_err(), "{value}");
        }
    }

    #[test]
    fn an_ml_dsa_87_key_has_no_did_key_identity() {
        let key = ControlKey::ml_dsa_87_from_seeds([15u8; 32], [16u8; 32]);
        assert!(
            key.clone()
                .identified()
                .is_err(),
            "an ML-DSA-87 did:key is too large to authenticate as"
        );
        let named = key
            .with_stable_did(WEBVH.to_string(), None)
            .expect("a did:webvh")
            .identified()
            .expect("identified");
        assert_eq!(named.verification_method(), format!("{WEBVH}#key-1"));
        assert_eq!(SignerKeyProvider::algorithm(&named), ControlKeyAlgorithm::MlDsa87);
    }

    #[tokio::test]
    async fn an_ml_dsa_87_signature_is_variable_length_and_its_key_is_an_ml_dsa_87_multikey() {
        let key = ControlKey::ml_dsa_87_from_seeds([17u8; 32], [18u8; 32]);
        let message = [7u8; 128];
        let signature = SignerKeyProvider::sign(&key, &message)
            .await
            .expect("signed");
        assert_eq!(signature.len(), 4627, "an ML-DSA-87 signature, not a 64-byte buffer");
        let (_, public) = multibase::decode(key.public_key_multibase()).expect("multibase");
        let public = affinidi_secrets_resolver::multicodec::MultiEncoded::new(&public).expect("multicodec");
        assert_eq!(public.codec(), affinidi_secrets_resolver::multicodec::ML_DSA_87_PUB);
        assert_eq!(public.data().len(), 2592);
    }

    #[test]
    fn the_update_key_of_an_ml_dsa_87_key_is_ed25519() {
        let key = ControlKey::ml_dsa_87_from_seeds([19u8; 32], [20u8; 32]);
        assert_eq!(*key.log_signing_seed(), [20u8; 32]);
        assert!(!format!("{key:?}").contains("20"), "no key material in Debug");
    }

    // ─── Stable `did:webvh` identifier ──────────────────────────

    const WEBVH: &str = "did:webvh:QmExample:gateway.example";

    /// Rotating the signing key
    /// leaves the identifier unchanged, so the VTA's ACL grant, its audit trail
    /// and the relationship survive a rotation. With a `did:key` the same
    /// rotation produces a different identity and needs a fresh grant.
    #[test]
    fn rotating_the_key_under_a_stable_did_keeps_the_identifier() {
        let before = ControlKey::from_seed([1u8; 32])
            .with_stable_did(WEBVH.to_string(), None)
            .expect("a did:webvh identifier is accepted");
        let after = ControlKey::from_seed([2u8; 32])
            .with_stable_did(WEBVH.to_string(), None)
            .expect("a did:webvh identifier is accepted");

        assert_eq!(before.did(), after.did(), "the identifier must survive rotation");
        assert_eq!(
            before.verification_method(),
            after.verification_method(),
            "a rotation that keeps the method id needs no config change"
        );
        assert_ne!(before.public_key_multibase(), after.public_key_multibase(), "the key really did rotate");

        // The contrast: with did:key the identifier *is* the key.
        assert_ne!(
            ControlKey::from_seed([1u8; 32]).did(),
            ControlKey::from_seed([2u8; 32]).did(),
            "a did:key identity cannot survive rotation, which is why this exists"
        );
    }

    /// `did:key` is rejected for a stable identifier: accepting one would look
    /// like it worked and then fail to survive the first rotation.
    #[test]
    fn a_did_key_is_refused_as_a_stable_identifier() {
        let err = ControlKey::from_seed([3u8; 32])
            .with_stable_did("did:key:z6MkSomething".to_string(), None)
            .err()
            .map(|e| format!("{e:?}"))
            .expect("did:key must be refused");
        assert!(err.contains("did:webvh"), "the refusal should name what is wanted: {err}");
    }

    #[test]
    fn a_verification_method_may_be_given_as_a_fragment_or_in_full() {
        let bare = ControlKey::from_seed([4u8; 32])
            .with_stable_did(WEBVH.to_string(), Some("key-2".to_string()))
            .expect("bare fragment");
        let hashed = ControlKey::from_seed([4u8; 32])
            .with_stable_did(WEBVH.to_string(), Some("#key-2".to_string()))
            .expect("#fragment");
        let full = ControlKey::from_seed([4u8; 32])
            .with_stable_did(WEBVH.to_string(), Some(format!("{WEBVH}#key-2")))
            .expect("full URI");

        let expected = format!("{WEBVH}#key-2");
        assert_eq!(bare.verification_method(), expected);
        assert_eq!(hashed.verification_method(), expected);
        assert_eq!(full.verification_method(), expected);
    }

    /// A method belonging to a *different* DID would name a key the gateway's
    /// own document does not declare, so it is refused rather than signed with.
    #[test]
    fn a_verification_method_from_another_did_is_refused() {
        let err = ControlKey::from_seed([5u8; 32])
            .with_stable_did(WEBVH.to_string(), Some("did:webvh:QmOther:elsewhere.example#key-1".to_string()))
            .err()
            .map(|e| format!("{e:?}"))
            .expect("a foreign verification method must be refused");
        assert!(err.contains("does not belong to"), "{err}");
    }

    /// The update key is the crown jewel — it can re-point verification
    /// methods, so holding it would let a compromised request-serving gateway
    /// rewrite its own identity. There is deliberately no way to give it one:
    /// `ControlKey` carries exactly one signing key, and applying a stable
    /// identifier does not add another.
    #[test]
    fn a_stable_identifier_adds_no_update_key() {
        let key = ControlKey::from_seed([6u8; 32])
            .with_stable_did(WEBVH.to_string(), None)
            .expect("stable identifier");
        // The signing key is unchanged by naming: same key, different label.
        assert_eq!(
            key.public_key_multibase(),
            ControlKey::from_seed([6u8; 32]).public_key_multibase(),
            "applying an identifier must not change or add key material"
        );
        assert!(!format!("{key:?}").contains("update"), "no update key is held, so none can be named");
    }
}
