//! DID Auth challenges. A challenge is a signed token that carries what it is for, so the
//! gateway stores nothing when it issues one: a request that never completes costs no memory,
//! and one caller's requests cannot push out another caller's challenge.

use base64::Engine as _;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::sessions::SessionView;

const PREFIX: &str = "v1";

/// The key that signs challenges. It is random and lives as long as the process, so a challenge
/// never outlives a restart: an answer captured before one cannot be replayed after it, and the
/// answered-nonce set, which is in memory, never has to remember anything older than the key.
fn key() -> &'static [u8; 32] {
    static KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key
    });
    &KEY
}

#[derive(Serialize, Deserialize)]
struct Claims {
    did: String,
    surface: String,
    variant: Option<String>,
    exp: i64,
    nonce: String,
}

/// A challenge that checked out: issued here, for this DID, on this view, and not expired.
#[derive(Debug, PartialEq, Eq)]
pub struct OpenChallenge {
    pub nonce: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChallengeRefusal {
    Unknown,
    Expired,
}

fn mac(payload: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key()).expect("HMAC key");
    mac.update(payload);
    mac
}

fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

/// A challenge for `did` on `view`, valid for `ttl_seconds`.
pub fn issue(
    did: &str,
    view: &SessionView<'_>,
    ttl_seconds: u64,
    now: DateTime<Utc>,
) -> String {
    let claims = Claims {
        did: did.to_string(),
        surface: view.surface_id.to_string(),
        variant: view
            .variant_id
            .map(str::to_string),
        exp: now.timestamp() + ttl_seconds as i64,
        nonce: uuid::Uuid::new_v4().to_string(),
    };
    let payload = serde_json::to_vec(&claims).expect("claims serialize");
    let tag = mac(&payload)
        .finalize()
        .into_bytes();
    format!("{PREFIX}.{}.{}", encode(&payload), encode(&tag))
}

/// Check that `token` was issued by this gateway for `did` on `view` and has not expired.
pub fn open(
    token: &str,
    did: &str,
    view: &SessionView<'_>,
    now: DateTime<Utc>,
) -> Result<OpenChallenge, ChallengeRefusal> {
    let mut parts = token.split('.');
    let (Some(PREFIX), Some(payload), Some(tag), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ChallengeRefusal::Unknown);
    };
    let (Some(payload), Some(tag)) = (decode(payload), decode(tag)) else {
        return Err(ChallengeRefusal::Unknown);
    };
    mac(&payload)
        .verify_slice(&tag)
        .map_err(|_| ChallengeRefusal::Unknown)?;
    let claims: Claims = serde_json::from_slice(&payload).map_err(|_| ChallengeRefusal::Unknown)?;
    if claims.did != did || claims.surface != view.surface_id || claims.variant.as_deref() != view.variant_id {
        return Err(ChallengeRefusal::Unknown);
    }
    if now.timestamp() >= claims.exp {
        return Err(ChallengeRefusal::Expired);
    }
    Ok(OpenChallenge {
        nonce: claims.nonce,
        expires_at: DateTime::from_timestamp(claims.exp, 0).unwrap_or(now),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view<'a>(
        surface: &'a str,
        variant: Option<&'a str>,
    ) -> SessionView<'a> {
        SessionView {
            surface_id: surface,
            variant_id: variant,
            tenant_id: None,
        }
    }

    #[test]
    fn a_challenge_opens_for_the_did_and_view_it_was_issued_for() {
        let now = Utc::now();
        let token = issue("did:example:alice", &view("s", None), 300, now);
        let open = open(&token, "did:example:alice", &view("s", None), now).unwrap();
        assert_eq!(open.expires_at.timestamp(), now.timestamp() + 300);
        assert!(!open.nonce.is_empty());
    }

    #[test]
    fn two_challenges_for_one_did_are_both_valid_and_differ() {
        let now = Utc::now();
        let first = issue("did:example:alice", &view("s", None), 300, now);
        let second = issue("did:example:alice", &view("s", None), 300, now);
        assert_ne!(first, second);
        for token in [&first, &second] {
            assert!(open(token, "did:example:alice", &view("s", None), now).is_ok());
        }
    }

    #[test]
    fn a_challenge_is_refused_for_another_did_surface_or_variant() {
        let now = Utc::now();
        let token = issue("did:example:alice", &view("s", Some("v")), 300, now);
        for (did, view) in [
            ("did:example:bob", view("s", Some("v"))),
            ("did:example:alice", view("other", Some("v"))),
            ("did:example:alice", view("s", None)),
            ("did:example:alice", view("s", Some("w"))),
        ] {
            assert_eq!(open(&token, did, &view, now), Err(ChallengeRefusal::Unknown));
        }
    }

    #[test]
    fn an_expired_challenge_is_refused_as_expired() {
        let now = Utc::now();
        let token = issue("did:example:alice", &view("s", None), 60, now);
        let later = now + chrono::Duration::seconds(61);
        assert_eq!(open(&token, "did:example:alice", &view("s", None), later), Err(ChallengeRefusal::Expired));
    }

    #[test]
    fn a_challenge_that_was_altered_or_made_up_is_refused() {
        let now = Utc::now();
        let token = issue("did:example:alice", &view("s", None), 300, now);
        let forged_claims =
            encode(br#"{"did":"did:example:alice","surface":"s","variant":null,"exp":99999999999,"nonce":"x"}"#);
        let tag = token
            .rsplit('.')
            .next()
            .unwrap();
        let mut flipped = token.clone();
        flipped.pop();
        flipped.push(if token.ends_with('A') {
            'B'
        } else {
            'A'
        });
        for bad in [
            format!("v1.{forged_claims}.{tag}"),
            flipped,
            "v1.a.b".to_string(),
            "garbage".to_string(),
            String::new(),
            format!("{token}.extra"),
            "v2.a.b".to_string(),
        ] {
            assert_eq!(open(&bad, "did:example:alice", &view("s", None), now), Err(ChallengeRefusal::Unknown), "{bad}");
        }
    }
}
