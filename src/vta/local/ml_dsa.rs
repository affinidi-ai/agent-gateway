//! The gateway's own ML-DSA-87 signing key.
//!
//! `vta-signing` has no ML-DSA at the version the gateway links, so tokens are
//! signed here as RFC 9964 defines them and Data Integrity proofs through
//! `affinidi-data-integrity` with `mldsa87-jcs-2024` named explicitly.

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::signer::Signer as DiSigner;
use affinidi_data_integrity::{DataIntegrityError, DataIntegrityProof, SignOptions};
use affinidi_secrets_resolver::secrets::KeyType;
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::super::error::VtaError;
use crate::jwt_bearer::ml_dsa::{ALG, MULTICODEC};

/// An ML-DSA-87 key held as its 32-byte FIPS 204 seed.
pub struct MlDsa87Key {
    seed: Zeroizing<[u8; 32]>,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for MlDsa87Key {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("MlDsa87Key")
            .field("public_key", &self.public_key_multibase())
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl MlDsa87Key {
    /// A new key from a CSPRNG seed.
    pub fn generate() -> Self {
        Self::from_seed(crate::vta::control_key::random_seed())
    }

    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let pair = affinidi_crypto::ml_dsa::generate_ml_dsa_87(Some(&seed));
        Self {
            public_key: pair.public_bytes.clone(),
            seed,
        }
    }

    /// The key from its seed as [`Self::seed_hex`] wrote it.
    pub fn from_seed_hex(hex_seed: &str) -> Result<Self, VtaError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(hex_seed.trim(), seed.as_mut_slice())
            .map_err(|_| VtaError::Config("an ML-DSA-87 key seed must be 64 hex characters".to_string()))?;
        Ok(Self::from_seed(seed))
    }

    /// The seed as lowercase hex. Handle as a secret.
    pub fn seed_hex(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(64));
        crate::vta::control_key::push_hex(&mut out, self.seed.as_slice());
        out
    }

    /// The FIPS 204 encoded public key (2,592 bytes).
    #[cfg(test)]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The public key as a DID document's `publicKeyMultibase` (`mldsa-87-pub`).
    pub fn public_key_multibase(&self) -> String {
        let mut prefixed = Vec::with_capacity(MULTICODEC.len() + self.public_key.len());
        prefixed.extend_from_slice(&MULTICODEC);
        prefixed.extend_from_slice(&self.public_key);
        multibase::encode(multibase::Base::Base58Btc, prefixed)
    }

    /// The `AKP` JWK that verifies tokens this key signs under `kid`.
    pub fn public_jwk(
        &self,
        kid: &str,
    ) -> Value {
        crate::jwt_bearer::ml_dsa::public_jwk(&self.public_key, kid)
    }

    fn sign(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, VtaError> {
        affinidi_crypto::ml_dsa::sign_ml_dsa_87(self.seed.as_slice(), message)
            .map_err(|e| VtaError::Signing(format!("local signing: ML-DSA-87: {e}")))
    }

    /// A compact JWS of `payload` under the header `{alg: ML-DSA-87, kid, typ}`.
    /// The payload is signed as the gateway serialises it, byte for byte.
    pub fn sign_jwt(
        &self,
        kid: &str,
        typ: &str,
        payload: &Value,
    ) -> Result<String, VtaError> {
        let header = json!({ "alg": ALG, "kid": kid, "typ": typ });
        let encode = |value: &Value| {
            serde_json::to_vec(value)
                .map(|bytes| B64URL.encode(bytes))
                .map_err(|e| VtaError::Signing(format!("local signing: {e}")))
        };
        let signing_input = format!("{}.{}", encode(&header)?, encode(payload)?);
        let signature = self.sign(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", B64URL.encode(signature)))
    }

    /// `document` with an `mldsa87-jcs-2024` proof by `verification_method`.
    /// The proof carries the document's `@context`; `options` sets the rest of
    /// the proof configuration but never the cryptosuite.
    pub async fn sign_document(
        &self,
        document: Value,
        verification_method: &str,
        options: SignOptions,
    ) -> Result<Value, VtaError> {
        let context = match document.get("@context") {
            Some(Value::String(one)) => vec![one.clone()],
            Some(Value::Array(list)) => list
                .iter()
                .map(|entry| {
                    entry
                        .as_str()
                        .map(str::to_string)
                        .ok_or_else(|| VtaError::Signing("local signing: an @context entry is not a URL".to_string()))
                })
                .collect::<Result<_, _>>()?,
            _ => return Err(VtaError::Signing("local signing: the document has no @context".to_string())),
        };
        let signer = MethodSigner { key: self, verification_method };
        let options = options
            .with_cryptosuite(CryptoSuite::MlDsa87Jcs2024)
            .with_context(context);
        let proof = DataIntegrityProof::sign(&document, &signer, options)
            .await
            .map_err(|e| VtaError::Signing(format!("local signing: mldsa87-jcs-2024: {e}")))?;
        let mut secured = document;
        secured["proof"] = serde_json::to_value(proof).map_err(|e| VtaError::Signing(format!("local signing: {e}")))?;
        Ok(secured)
    }
}

struct MethodSigner<'a> {
    key: &'a MlDsa87Key,
    verification_method: &'a str,
}

#[async_trait]
impl DiSigner for MethodSigner<'_> {
    fn key_type(&self) -> KeyType {
        KeyType::MlDsa87
    }

    fn verification_method(&self) -> &str {
        self.verification_method
    }

    async fn sign(
        &self,
        data: &[u8],
    ) -> Result<Vec<u8>, DataIntegrityError> {
        self.key
            .sign(data)
            .map_err(|e| DataIntegrityError::Signing(Box::new(std::io::Error::other(e.to_string()))))
    }

    fn cryptosuite(&self) -> CryptoSuite {
        CryptoSuite::MlDsa87Jcs2024
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MlDsa87Key {
        MlDsa87Key::from_seed(Zeroizing::new([7u8; 32]))
    }

    fn credential() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://example.org/agent/v1"],
            "type": ["VerifiableCredential"],
            "issuer": "did:webvh:QmScid:gw.example",
            "credentialSubject": { "id": "did:webvh:QmAgent:gw.example:surface:a" },
        })
    }

    #[test]
    fn test_seed_hex_round_trips_to_the_same_key() {
        let key = key();
        let again = MlDsa87Key::from_seed_hex(&key.seed_hex()).expect("hex seed");
        assert_eq!(again.public_key(), key.public_key());
        assert_eq!(key.public_key().len(), crate::jwt_bearer::ml_dsa::PUBLIC_KEY_LEN);
    }

    #[test]
    fn test_seed_that_is_not_32_hex_bytes_is_refused() {
        assert!(matches!(MlDsa87Key::from_seed_hex("abcd"), Err(VtaError::Config(_))));
        assert!(matches!(MlDsa87Key::from_seed_hex(&"zz".repeat(32)), Err(VtaError::Config(_))));
    }

    #[test]
    fn test_debug_redacts_the_seed() {
        let key = key();
        let shown = format!("{key:?}");
        assert!(!shown.contains(key.seed_hex().as_str()), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn test_token_names_ml_dsa_87_and_verifies_under_the_published_key() {
        let key = key();
        let kid = "did:webvh:QmScid:gw.example#key-3";
        let payload = json!({ "sub": "agent", "n": { "b": 1, "a": "x" } });

        let jwt = key
            .sign_jwt(kid, "at+jwt", &payload)
            .expect("signed");

        let parts: Vec<&str> = jwt.split('.').collect();
        let header: Value = serde_json::from_slice(
            &B64URL
                .decode(parts[0])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header, json!({ "alg": "ML-DSA-87", "kid": kid, "typ": "at+jwt" }));
        assert_eq!(
            B64URL
                .decode(parts[1])
                .unwrap(),
            serde_json::to_vec(&payload).unwrap()
        );
        let public =
            crate::jwt_bearer::ml_dsa::public_key_of(&serde_json::from_value(key.public_jwk(kid)).expect("an AKP JWK"))
                .expect("an ML-DSA-87 key");
        crate::jwt_bearer::ml_dsa::verify_compact(&jwt, &public).expect("verifies");
    }

    #[test]
    fn test_token_from_another_key_does_not_verify() {
        let kid = "did:webvh:QmScid:gw.example#key-3";
        let jwt = MlDsa87Key::from_seed(Zeroizing::new([8u8; 32]))
            .sign_jwt(kid, "JWT", &json!({}))
            .expect("signed");

        assert!(crate::jwt_bearer::ml_dsa::verify_compact(&jwt, key().public_key()).is_err());
    }

    #[tokio::test]
    async fn test_document_proof_is_mldsa87_jcs_2024_with_the_documents_context() {
        let key = key();
        let vm = "did:webvh:QmScid:gw.example#key-3";

        let secured = key
            .sign_document(credential(), vm, SignOptions::new().with_proof_purpose("assertionMethod"))
            .await
            .expect("signed");

        let proof = &secured["proof"];
        assert_eq!(proof["type"], "DataIntegrityProof");
        assert_eq!(proof["cryptosuite"], "mldsa87-jcs-2024");
        assert_eq!(proof["verificationMethod"], vm);
        assert_eq!(proof["proofPurpose"], "assertionMethod");
        assert_eq!(proof["@context"], credential()["@context"]);
        assert!(
            proof["proofValue"]
                .as_str()
                .is_some_and(|value| value.starts_with('z')),
            "{proof}"
        );
        let mut document = secured.clone();
        document
            .as_object_mut()
            .unwrap()
            .remove("proof");
        crate::identity::ssi::di_jcs::verify_jcs_proof_with_key(&document, proof, &key.public_key_multibase())
            .expect("verifies under the key with the gateway's own JCS verifier");
    }

    #[tokio::test]
    async fn test_document_proof_over_a_changed_document_or_from_another_key_is_refused() {
        let key = key();
        let vm = "did:webvh:QmScid:gw.example#key-3";
        let secured = key
            .sign_document(credential(), vm, SignOptions::new())
            .await
            .expect("signed");
        let proof = secured["proof"].clone();

        let mut altered = credential();
        altered["credentialSubject"]["id"] = json!("did:webvh:QmOther:gw.example:surface:b");
        let err =
            crate::identity::ssi::di_jcs::verify_jcs_proof_with_key(&altered, &proof, &key.public_key_multibase())
                .expect_err("a changed document does not verify");
        assert!(
            err.to_string()
                .contains("mldsa87-jcs-2024 proof verification failed"),
            "{err}"
        );

        let other = MlDsa87Key::from_seed(Zeroizing::new([9u8; 32]));
        crate::identity::ssi::di_jcs::verify_jcs_proof_with_key(&credential(), &proof, &other.public_key_multibase())
            .expect_err("another key does not verify it");
    }

    #[tokio::test]
    async fn test_document_without_context_is_not_signed() {
        let refused = key()
            .sign_document(json!({ "type": ["VerifiableCredential"] }), "did:webvh:x:y#key-3", SignOptions::new())
            .await;

        assert!(matches!(refused, Err(VtaError::Signing(_))), "{refused:?}");
    }

    /// The `mldsa87-jcs-2024` reference vector, copied from
    /// `vta-signing/tests/fixtures/mldsa87-jcs-2024.json` in verifiable-trust-infrastructure.
    fn reference_vector() -> Value {
        serde_json::from_str(include_str!("../../../tests/fixtures/data_integrity/mldsa87-jcs-2024.json"))
            .expect("the reference vector is JSON")
    }

    /// The reference hash data as `mldsa87-jcs-2024` defines it:
    /// `SHA-512(JCS(proof configuration)) || SHA-512(JCS(document))`.
    fn reference_hash_data(vector: &Value) -> Vec<u8> {
        use sha2::{Digest, Sha512};
        let mut config = vector["expected_proof"].clone();
        config
            .as_object_mut()
            .expect("a proof object")
            .remove("proofValue");
        let jcs = |value: &Value| serde_json_canonicalizer::to_string(value).expect("canonical JSON");
        let mut hash_data = Sha512::digest(jcs(&config).as_bytes()).to_vec();
        hash_data.extend_from_slice(&Sha512::digest(jcs(&vector["document"]).as_bytes()));
        hash_data
    }

    #[test]
    fn test_reference_mldsa87_jcs_2024_proof_verifies_with_the_gateway_verifier() {
        let vector = reference_vector();
        let key = MlDsa87Key::from_seed_hex(
            vector["seed_hex"]
                .as_str()
                .expect("a seed"),
        )
        .expect("the seed");

        crate::identity::ssi::di_jcs::verify_jcs_proof_with_key(
            &vector["document"],
            &vector["expected_proof"],
            &key.public_key_multibase(),
        )
        .expect("the reference proof verifies under the key its seed gives");

        let mut changed = vector["document"].clone();
        changed["credentialSubject"]["name"] = json!("Mallory");
        assert!(
            crate::identity::ssi::di_jcs::verify_jcs_proof_with_key(
                &changed,
                &vector["expected_proof"],
                &key.public_key_multibase()
            )
            .is_err()
        );
    }

    /// ML-DSA-87 here signs deterministically, so the gateway's signing stack
    /// over the reference configuration reproduces the reference proof byte for
    /// byte: the same hash data, suite and encoding.
    #[tokio::test]
    async fn test_gateway_signing_reproduces_the_reference_mldsa87_jcs_2024_proof() {
        let vector = reference_vector();
        let key = MlDsa87Key::from_seed_hex(
            vector["seed_hex"]
                .as_str()
                .expect("a seed"),
        )
        .expect("the seed");
        let expected = &vector["expected_proof"];
        let created = chrono::DateTime::parse_from_rfc3339(
            vector["created"]
                .as_str()
                .expect("created"),
        )
        .expect("an RFC 3339 time")
        .with_timezone(&chrono::Utc);
        let signer = MethodSigner {
            key: &key,
            verification_method: expected["verificationMethod"]
                .as_str()
                .expect("a method"),
        };
        let options = SignOptions::new()
            .with_cryptosuite(CryptoSuite::MlDsa87Jcs2024)
            .with_proof_purpose(
                vector["proof_purpose"]
                    .as_str()
                    .expect("a purpose"),
            )
            .with_created(std::time::SystemTime::from(created));

        let proof = DataIntegrityProof::sign(&vector["document"], &signer, options)
            .await
            .expect("signed");

        assert_eq!(&serde_json::to_value(proof).expect("a proof"), expected);
    }

    /// The JWS path signs and verifies raw bytes with the same pure ML-DSA-87
    /// (empty context) as the reference: its signer reproduces the reference
    /// signature over the reference hash data, and its verifier accepts it.
    #[test]
    fn test_jws_signer_and_verifier_agree_with_the_reference_signature() {
        let vector = reference_vector();
        let key = MlDsa87Key::from_seed_hex(
            vector["seed_hex"]
                .as_str()
                .expect("a seed"),
        )
        .expect("the seed");
        let (base, reference) = multibase::decode(
            vector["expected_proof"]["proofValue"]
                .as_str()
                .expect("a proofValue"),
        )
        .expect("multibase");
        assert_eq!(base, multibase::Base::Base58Btc);
        let hash_data = reference_hash_data(&vector);

        assert!(crate::jwt_bearer::ml_dsa::verifies(key.public_key(), &hash_data, &reference));
        assert_eq!(
            key.sign(&hash_data)
                .expect("signed"),
            reference
        );
    }
}
