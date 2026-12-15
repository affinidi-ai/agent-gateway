//! ML-DSA-87 for JOSE, as RFC 9964 defines it: the `ML-DSA-87` algorithm and
//! its `AKP` public key (`kty`, `alg`, `pub`).
//!
//! `jsonwebtoken` has no ML-DSA, so a token under this algorithm is verified
//! here: the signature over the signing input, under exactly one key type.

use base64::Engine as _;
use serde_json::{Value, json};

use crate::jwt_bearer::errors::{JwtBearerError, JwtBearerResult};
use crate::jwt_bearer::jwks::Jwk;

/// The JOSE `alg` (and the `alg` of its `AKP` key).
pub const ALG: &str = "ML-DSA-87";

/// The JWK key type for ML-DSA public keys.
pub const KTY: &str = "AKP";

/// FIPS 204 ML-DSA-87 public key length in bytes.
pub const PUBLIC_KEY_LEN: usize = 2592;

/// Multicodec `mldsa-87-pub` (`0x1212`, varint `0x92 0x24`).
pub const MULTICODEC: [u8; 2] = [0x92, 0x24];

/// The `AKP` JWK publishing `public_key` under `kid`.
pub fn public_jwk(
    public_key: &[u8],
    kid: &str,
) -> Value {
    json!({
        "kty": KTY,
        "alg": ALG,
        "pub": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key),
        "use": "sig",
        "kid": kid,
    })
}

/// The raw public key of an `AKP` JWK for `ML-DSA-87`. Any other key type,
/// algorithm or length is refused, so the key alone decides the algorithm, and
/// so is a JWK carrying the private key.
pub fn public_key_of(jwk: &Jwk) -> JwtBearerResult<Vec<u8>> {
    if jwk.kty != KTY || jwk.alg.as_deref() != Some(ALG) {
        return Err(JwtBearerError::InvalidToken(format!("an {ALG} token needs an {KTY} key whose alg is {ALG}")));
    }
    if jwk.carries_private_key {
        return Err(JwtBearerError::InvalidToken(format!("a public {KTY} JWK must not carry 'priv'")));
    }
    let public_key = jwk
        .public_key
        .as_deref()
        .and_then(|encoded| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .ok()
        })
        .ok_or_else(|| JwtBearerError::InvalidToken(format!("{KTY} JWK has no base64url 'pub'")))?;
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(JwtBearerError::InvalidToken(format!(
            "{KTY} JWK 'pub' must be {PUBLIC_KEY_LEN} bytes, got {}",
            public_key.len()
        )));
    }
    Ok(public_key)
}

/// Whether `signature` over `signing_input` verifies under `public_key`.
pub fn verifies(
    public_key: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> bool {
    affinidi_crypto::ml_dsa::verify_ml_dsa_87(public_key, signing_input, signature).is_ok()
}

/// Verify the signature of the compact JWS `token` under `public_key`, and
/// return its payload segment: a compact JWS is exactly three non-empty
/// segments.
pub fn verify_compact<'t>(
    token: &'t str,
    public_key: &[u8],
) -> JwtBearerResult<&'t str> {
    let not_compact = || JwtBearerError::InvalidToken("JWT is not compact".to_string());
    let mut segments = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (segments.next(), segments.next(), segments.next(), segments.next())
    else {
        return Err(not_compact());
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(not_compact());
    }
    let signing_input = &token[..header.len() + 1 + payload.len()];
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| JwtBearerError::InvalidToken("JWT signature is not base64url".to_string()))?;
    if verifies(public_key, signing_input.as_bytes(), &signature) {
        Ok(payload)
    } else {
        Err(JwtBearerError::InvalidToken(format!("JWT verification failed: {ALG} signature does not verify")))
    }
}

#[cfg(test)]
pub(crate) mod test_key {
    use super::*;

    /// A deterministic ML-DSA-87 key: `(seed, public key)`.
    pub fn key(seed_byte: u8) -> ([u8; 32], Vec<u8>) {
        let seed = [seed_byte; 32];
        let pair = affinidi_crypto::ml_dsa::generate_ml_dsa_87(Some(&seed));
        (seed, pair.public_bytes.clone())
    }

    /// Sign `header` and `claims` into a compact JWS with the key of `seed`.
    pub fn sign(
        seed: &[u8; 32],
        header: &Value,
        claims: &Value,
    ) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let input = format!(
            "{}.{}",
            b64.encode(serde_json::to_vec(header).expect("header")),
            b64.encode(serde_json::to_vec(claims).expect("claims"))
        );
        let signature = affinidi_crypto::ml_dsa::sign_ml_dsa_87(seed, input.as_bytes()).expect("sign");
        format!("{input}.{}", b64.encode(signature))
    }
}

#[cfg(test)]
mod tests {
    use super::test_key::{key, sign};
    use super::*;

    fn jwk_of(value: Value) -> Jwk {
        serde_json::from_value(value).expect("a JWK")
    }

    #[test]
    fn test_public_jwk_round_trips_through_public_key_of() {
        let (_, public) = key(1);
        let jwk = jwk_of(public_jwk(&public, "did:webvh:x:example.com#key-0"));
        assert_eq!(jwk.kid.as_deref(), Some("did:webvh:x:example.com#key-0"));
        assert_eq!(public_key_of(&jwk).expect("an ML-DSA-87 key"), public);
    }

    #[test]
    fn test_public_key_of_refuses_another_alg_or_key_type() {
        let (_, public) = key(1);
        let mut other_alg = public_jwk(&public, "k");
        other_alg["alg"] = json!("ML-DSA-44");
        let mut other_kty = public_jwk(&public, "k");
        other_kty["kty"] = json!("OKP");
        let mut short = public_jwk(&public, "k");
        short["pub"] = json!("AAAA");
        for jwk in [other_alg, other_kty, short] {
            assert!(matches!(public_key_of(&jwk_of(jwk.clone())), Err(JwtBearerError::InvalidToken(_))), "{jwk}");
        }
    }

    #[test]
    fn test_public_key_of_refuses_a_jwk_carrying_priv() {
        let (_, public) = key(1);
        let mut with_priv = public_jwk(&public, "k");
        with_priv["priv"] = json!("c2VjcmV0LXNlZWQ");
        let jwk = jwk_of(with_priv);

        let err = public_key_of(&jwk).expect_err("a JWK with 'priv' is not a public key");
        assert!(matches!(&err, JwtBearerError::InvalidToken(reason) if reason.contains("'priv'")), "{err:?}");
        let printed = format!("{jwk:?}");
        assert!(!printed.contains("c2VjcmV0LXNlZWQ"), "the private key is never kept: {printed}");
        assert!(
            !serde_json::to_value(&jwk)
                .expect("serialises")
                .as_object()
                .expect("object")
                .contains_key("priv")
        );
    }

    #[test]
    fn test_verify_compact_accepts_the_signer_and_refuses_others() {
        let (seed, public) = key(2);
        let (_, other) = key(3);
        let token = sign(&seed, &json!({ "alg": ALG, "kid": "k" }), &json!({ "sub": "a" }));
        assert!(verify_compact(&token, &public).is_ok());
        assert!(verify_compact(&token, &other).is_err());
        let (input, _) = token
            .rsplit_once('.')
            .unwrap();
        let forged = format!("{input}.{}", "A".repeat(6170));
        assert!(verify_compact(&forged, &public).is_err());
    }

    #[test]
    fn test_verify_compact_refuses_anything_but_three_non_empty_segments() {
        let (seed, public) = key(4);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let signed_over = |input: &str| {
            let signature = affinidi_crypto::ml_dsa::sign_ml_dsa_87(&seed, input.as_bytes()).expect("sign");
            format!("{input}.{}", b64.encode(signature))
        };
        let token = sign(&seed, &json!({ "alg": ALG }), &json!({ "sub": "a" }));
        let (header, payload) = token
            .split_once('.')
            .map(|(h, rest)| {
                (
                    h,
                    rest.split('.')
                        .next()
                        .unwrap(),
                )
            })
            .unwrap();
        assert_eq!(verify_compact(&token, &public).ok(), Some(payload));
        let four = signed_over(&format!("{header}.{payload}.X"));
        assert!(verify_compact(&four, &public).is_err(), "H.P.X.S");
        let two = signed_over(header);
        assert!(verify_compact(&two, &public).is_err(), "H.S");
        let empty_payload = signed_over(&format!("{header}."));
        assert!(verify_compact(&empty_payload, &public).is_err(), "H..S");
    }
}
