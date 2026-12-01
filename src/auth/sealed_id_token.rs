//! The ID token a dashboard session keeps to name its OpenID provider sign-in when the person signs
//! out there (`id_token_hint`), sealed under a key derived from the session token.
//!
//! The session record stores only a hash of its token, so the key is not on disk: HKDF-SHA256
//! derives it from the token the browser (or the CLI it was handed to) presents, and AES-256-GCM
//! seals the ID token with a random 96-bit nonce. The associated data names the record (its token
//! hash) and the provider account (issuer and subject), so a sealed token moved to another record
//! does not open. The key is derived inside `ring`, so neither it nor the HKDF pseudorandom key
//! sits in a plain buffer, and the buffers that hold the ID token are zeroized.
//! `crate::encryption::aes_gcm::AesGcmEncryptor` is not reused: it takes the key as plain bytes and
//! returns the plaintext in a buffer it does not zeroize.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// What the key is derived for, so it differs from any other key derived from a session token.
const KEY_INFO: &[u8] = b"agent-gateway oidc id_token_hint v1";

/// The version of the sealed form this module writes and the only one it opens.
const VERSION: u8 = 1;

/// What a sealed ID token belongs to: the session record and the provider account it signed in.
pub(crate) struct SealedFor<'a> {
    pub(crate) token_hash: &'a str,
    pub(crate) issuer: &'a str,
    pub(crate) subject: &'a str,
}

impl SealedFor<'_> {
    /// The associated data: the version, then each value preceded by its length as four
    /// big-endian bytes, so no value can run into the next.
    fn aad(&self) -> Vec<u8> {
        let fields = [self.token_hash, self.issuer, self.subject];
        let mut aad = Vec::with_capacity(
            1 + fields
                .iter()
                .map(|field| 4 + field.len())
                .sum::<usize>(),
        );
        aad.push(VERSION);
        for field in fields {
            aad.extend_from_slice(&(field.len() as u32).to_be_bytes());
            aad.extend_from_slice(field.as_bytes());
        }
        aad
    }
}

/// An ID token sealed under its session's token: the version of the sealed form, the nonce and
/// the ciphertext with its tag, each base64url without padding.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedIdToken {
    v: u8,
    nonce: String,
    ciphertext: String,
}

impl std::fmt::Debug for SealedIdToken {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.write_str(crate::observability::loggable::REDACTED)
    }
}

/// The AES-256-GCM key HKDF-SHA256 derives from `session_token`.
fn key(session_token: &str) -> Option<LessSafeKey> {
    let info = [KEY_INFO];
    let prk = Salt::new(HKDF_SHA256, &[]).extract(session_token.as_bytes());
    let okm = prk
        .expand(&info, &AES_256_GCM)
        .ok()?;
    Some(LessSafeKey::new(UnboundKey::from(okm)))
}

impl SealedIdToken {
    /// Seal `id_token` under `session_token` for the record and account `sealed_for` names.
    /// `None` only when the system cannot give random bytes.
    pub(crate) fn seal(
        id_token: &str,
        session_token: &str,
        sealed_for: &SealedFor<'_>,
    ) -> Option<Self> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .ok()?;
        let mut sealed = Zeroizing::new(Vec::with_capacity(id_token.len() + AES_256_GCM.tag_len()));
        sealed.extend_from_slice(id_token.as_bytes());
        key(session_token)?
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(sealed_for.aad()), &mut *sealed)
            .ok()?;
        Some(Self {
            v: VERSION,
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            ciphertext: URL_SAFE_NO_PAD.encode(&*sealed),
        })
    }

    /// The ID token, when this was sealed in this version's form under `session_token` for the
    /// record and account `sealed_for` names and has not been altered; `None` otherwise.
    pub(crate) fn open(
        &self,
        session_token: &str,
        sealed_for: &SealedFor<'_>,
    ) -> Option<Zeroizing<String>> {
        if self.v != VERSION {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = URL_SAFE_NO_PAD
            .decode(&self.nonce)
            .ok()?
            .try_into()
            .ok()?;
        let mut sealed = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(&self.ciphertext)
                .ok()?,
        );
        let opened = key(session_token)?
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(sealed_for.aad()), &mut sealed[..])
            .ok()?;
        std::str::from_utf8(opened)
            .ok()
            .map(|id_token| Zeroizing::new(id_token.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "eyJhbGciOiJFUzI1NiJ9";
    const PAYLOAD: &str = "eyJzdWIiOiJ1c2VyLTEiLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIn0";
    const SESSION_TOKEN: &str = "0f2c9d7e-1b3a-4c5d-8e9f-a0b1c2d3e4f5";

    fn id_token() -> String {
        format!("{HEADER}.{PAYLOAD}.signature-value")
    }

    fn sealed_for<'a>(token_hash: &'a str) -> SealedFor<'a> {
        SealedFor {
            token_hash,
            issuer: "https://idp.example.com",
            subject: "user-1",
        }
    }

    #[test]
    fn a_sealed_id_token_opens_with_its_session_token_and_shows_nothing_of_it() {
        let sealed = SealedIdToken::seal(&id_token(), SESSION_TOKEN, &sealed_for("hash-1")).unwrap();

        let opened = sealed.open(SESSION_TOKEN, &sealed_for("hash-1"));
        let stored = serde_json::to_value(&sealed).unwrap();

        assert_eq!(opened.as_deref(), Some(&id_token()));
        let text = stored.to_string();
        for plain in [id_token().as_str(), HEADER, PAYLOAD, "signature-value", SESSION_TOKEN] {
            assert!(!text.contains(plain), "the sealed form holds {plain:?}: {text}");
        }
        let mut fields: Vec<&String> = stored
            .as_object()
            .unwrap()
            .keys()
            .collect();
        fields.sort();
        assert_eq!(fields, ["ciphertext", "nonce", "v"]);
        assert_eq!(stored["v"], 1);
        assert_eq!(format!("{sealed:?}"), crate::observability::loggable::REDACTED);
    }

    #[test]
    fn sealing_twice_gives_different_nonces_and_ciphertexts() {
        let first = SealedIdToken::seal(&id_token(), SESSION_TOKEN, &sealed_for("hash-1")).unwrap();
        let second = SealedIdToken::seal(&id_token(), SESSION_TOKEN, &sealed_for("hash-1")).unwrap();

        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(&first.nonce)
                .unwrap()
                .len(),
            NONCE_LEN
        );
    }

    #[test]
    fn a_sealed_id_token_does_not_open_with_another_token_record_or_account() {
        let sealed = SealedIdToken::seal(&id_token(), SESSION_TOKEN, &sealed_for("hash-1")).unwrap();
        let other_account = SealedFor {
            token_hash: "hash-1",
            issuer: "https://idp.example.com",
            subject: "user-2",
        };
        let other_issuer = SealedFor {
            token_hash: "hash-1",
            issuer: "https://other.example.com",
            subject: "user-1",
        };
        let shifted = SealedFor {
            token_hash: "hash-1https://idp.example.com",
            issuer: "",
            subject: "user-1",
        };

        for (case, token, record) in [
            ("another token", "another-session-token", &sealed_for("hash-1")),
            ("another record", SESSION_TOKEN, &sealed_for("hash-2")),
            ("another account", SESSION_TOKEN, &other_account),
            ("another issuer", SESSION_TOKEN, &other_issuer),
            ("the same bytes split differently", SESSION_TOKEN, &shifted),
        ] {
            assert!(
                sealed
                    .open(token, record)
                    .is_none(),
                "{case}"
            );
        }
    }

    #[test]
    fn an_altered_or_unknown_version_of_a_sealed_id_token_does_not_open() {
        let sealed = SealedIdToken::seal(&id_token(), SESSION_TOKEN, &sealed_for("hash-1")).unwrap();
        let mut ciphertext = URL_SAFE_NO_PAD
            .decode(&sealed.ciphertext)
            .unwrap();
        ciphertext[0] ^= 1;
        let altered = [
            SealedIdToken {
                ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
                ..sealed.clone()
            },
            SealedIdToken {
                nonce: URL_SAFE_NO_PAD.encode([0u8; 4]),
                ..sealed.clone()
            },
            SealedIdToken {
                ciphertext: "not base64!".to_string(),
                ..sealed.clone()
            },
            SealedIdToken { v: 2, ..sealed.clone() },
        ];

        for altered in altered {
            assert!(
                altered
                    .open(SESSION_TOKEN, &sealed_for("hash-1"))
                    .is_none(),
                "version {}",
                altered.v
            );
        }
        assert!(
            sealed
                .open(SESSION_TOKEN, &sealed_for("hash-1"))
                .is_some()
        );
    }

    #[test]
    fn the_associated_data_puts_the_length_before_each_value() {
        let aad = sealed_for("hash").aad();

        let mut expected = vec![VERSION];
        for field in ["hash", "https://idp.example.com", "user-1"] {
            expected.extend_from_slice(&(field.len() as u32).to_be_bytes());
            expected.extend_from_slice(field.as_bytes());
        }
        assert_eq!(aad, expected);
    }
}
