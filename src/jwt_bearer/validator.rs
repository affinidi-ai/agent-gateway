//! JWT Bearer token verification
//!
//! [`JwtBearerVerifier`] performs local JWT verification:
//! 1. Decode the JWT header to extract the `kid`.
//! 2. Fetch the matching JWK via [`crate::jwt_bearer::jwks::JwksClient`] (Remote) or
//!    [`crate::jwt_bearer::jwks::get_static_key`] (Static).
//! 3. Verify the signature and standard claims (`exp`, `iss`, `aud`).
//! 4. Return all decoded claims as [`serde_json::Value`].

use std::sync::Arc;

use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, decode_header};
use serde_json::Value;
use tracing::{debug, info, warn};

use crate::jwt_bearer::{
    errors::{JwtBearerError, JwtBearerResult},
    jwks::JwksClient,
    ml_dsa,
    models::{AudienceClaim, JwksSource, JwtVerificationStrategy},
};

/// All decoded JWT claims, returned on successful validation.
pub type Claims = Value;

const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Extract the bearer token from a raw header value.
///
/// `scheme` is the authentication scheme keyword (e.g. `Bearer`). When non-empty,
/// the header value must start with `"{scheme} "` and the prefix is stripped.
/// When empty, the entire trimmed header value is treated as the token.
///
/// Returns `MissingToken` when the header is absent, the scheme prefix is required
/// but absent, or the resulting token portion is empty after trimming.
pub fn extract_bearer_with_scheme<'a>(
    header_value: Option<&'a str>,
    scheme: &str,
) -> JwtBearerResult<&'a str> {
    let raw = header_value.ok_or(JwtBearerError::MissingToken)?;
    let token = if scheme.is_empty() {
        raw.trim()
    } else {
        let prefix = format!("{} ", scheme);
        raw.strip_prefix(prefix.as_str())
            .ok_or(JwtBearerError::MissingToken)?
            .trim()
    };
    if token.is_empty() {
        return Err(JwtBearerError::MissingToken);
    }
    Ok(token)
}

/// Validates incoming bearer tokens against a `JwtVerificationStrategy` configuration.
pub struct JwtBearerVerifier {
    jwks_client: Arc<JwksClient>,
}

impl JwtBearerVerifier {
    /// Create a new verifier backed by the given JWKS client.
    pub fn new(jwks_client: Arc<JwksClient>) -> Self {
        Self { jwks_client }
    }

    /// Return the underlying JWKS client.
    pub fn jwks_client(&self) -> Arc<JwksClient> {
        Arc::clone(&self.jwks_client)
    }

    /// Validate `token` against `strategy` and check `audience_claim` against
    /// `audiences`.
    ///
    /// On success returns the full decoded claims payload.
    /// On any failure returns a specific [`JwtBearerError`] variant.
    pub async fn validate(
        &self,
        token: &str,
        strategy: &JwtVerificationStrategy,
        audiences: &[String],
        audience_claim: AudienceClaim,
    ) -> JwtBearerResult<Claims> {
        if audiences.is_empty() && !audience_claim.is_aud() {
            return Err(JwtBearerError::InvalidAudience);
        }

        // 1. Read the header for kid and algorithm
        let header = protected_header(token)?;
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        debug!(strategy_id = %strategy.id, kid = %kid, "Validating JWT");
        let classical = match header
            .get("alg")
            .and_then(Value::as_str)
        {
            Some(ml_dsa::ALG) => None,
            _ => Some(
                decode_header(token)
                    .map_err(|e| JwtBearerError::InvalidToken(format!("Failed to decode JWT header: {}", e)))?,
            ),
        };

        // 2. Fetch the matching JWK from the configured source
        let jwk = match &strategy.jwks_source {
            JwksSource::Remote { jwks_uri } => {
                self.jwks_client
                    .get_key(&strategy.id, jwks_uri, &kid)
                    .await?
            }
            JwksSource::Static { jwks } => crate::jwt_bearer::jwks::get_static_key(jwks, &kid)?,
        };

        // A save refuses an empty list; one stored before that rule skips the
        // audience check, so a token minted for another service of the same
        // issuer is accepted.
        if audience_claim.is_aud() && audiences.is_empty() {
            warn!(
                strategy_id = %strategy.id,
                "No audience allow-list configured: a token minted for another service of the same issuer will be accepted"
            );
        }
        let claims = match classical {
            Some(classical) => verify_with_jsonwebtoken(token, &classical, &jwk, strategy, audiences, audience_claim)?,
            None => verify_ml_dsa_87(token, &header, &jwk, &strategy.expected_issuer, audiences, audience_claim)?,
        };
        if !audience_claim.is_aud() {
            let matched = claims
                .get(audience_claim.as_str())
                .and_then(Value::as_str)
                .is_some_and(|value| {
                    audiences
                        .iter()
                        .any(|audience| audience == value)
                });
            if !matched {
                return Err(JwtBearerError::InvalidAudience);
            }
        }

        info!(
            strategy_id = %strategy.id,
            iss = %claims.get("iss").and_then(|v| v.as_str()).unwrap_or("<none>"),
            "JWT validation successful"
        );

        Ok(claims)
    }
}

/// The decoded protected header of a compact JWS.
fn protected_header(token: &str) -> JwtBearerResult<Value> {
    let header = token
        .split('.')
        .next()
        .ok_or_else(|| JwtBearerError::InvalidToken("Failed to decode JWT header".to_string()))?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object)
        .ok_or_else(|| JwtBearerError::InvalidToken("Failed to decode JWT header: not base64url JSON".to_string()))
}

/// Verify a token under a classical algorithm with `jsonwebtoken`: signature,
/// `exp`, `nbf`, `iss` and, when asked, `aud`.
fn verify_with_jsonwebtoken(
    token: &str,
    header: &Header,
    jwk: &crate::jwt_bearer::jwks::Jwk,
    strategy: &JwtVerificationStrategy,
    audiences: &[String],
    audience_claim: AudienceClaim,
) -> JwtBearerResult<Claims> {
    let decoding_key = decoding_key_from_jwk(jwk)?;
    let algorithm = algorithm_from_jwk(jwk, header)?;

    let mut validation = Validation::new(algorithm);

    // Delegate iss validation to jsonwebtoken.
    validation.set_issuer(&[strategy
        .expected_issuer
        .as_str()]);

    let mut required_spec_claims = vec!["iss", "exp"];

    if !audience_claim.is_aud() || audiences.is_empty() {
        validation.validate_aud = false;
    } else {
        validation.set_audience(audiences);
        required_spec_claims.push("aud");
    }

    validation.set_required_spec_claims(&required_spec_claims);
    // A token is not valid before its `nbf` (RFC 7519 section 4.1.5);
    // jsonwebtoken checks it only when asked, with the same leeway as `exp`.
    validation.validate_nbf = true;

    decode::<Value>(token, &decoding_key, &validation)
        .map(|token_data| token_data.claims)
        .map_err(|e| {
            use jsonwebtoken::errors::ErrorKind;
            match e.kind() {
                ErrorKind::ExpiredSignature => JwtBearerError::ExpiredToken,
                ErrorKind::ImmatureSignature => JwtBearerError::InvalidToken("JWT is not valid yet (nbf)".to_string()),
                ErrorKind::InvalidIssuer => JwtBearerError::InvalidIssuer,
                ErrorKind::MissingRequiredClaim(claim) if claim == "iss" => JwtBearerError::InvalidIssuer,
                ErrorKind::InvalidAudience => JwtBearerError::InvalidAudience,
                ErrorKind::MissingRequiredClaim(claim) if claim == "aud" => JwtBearerError::InvalidAudience,
                _ => JwtBearerError::InvalidToken(format!("JWT verification failed: {}", e)),
            }
        })
}

/// Leeway on `exp` and `nbf`, as `jsonwebtoken` applies by default.
const CLOCK_LEEWAY_SECS: i64 = 60;

/// Verify an `ML-DSA-87` token: the key must be an `ML-DSA-87` `AKP` key, the
/// header may mark nothing critical, and the registered claims are checked by
/// the same rules as [`verify_with_jsonwebtoken`].
fn verify_ml_dsa_87(
    token: &str,
    header: &Value,
    jwk: &crate::jwt_bearer::jwks::Jwk,
    expected_issuer: &str,
    audiences: &[String],
    audience_claim: AudienceClaim,
) -> JwtBearerResult<Claims> {
    if header.get("crit").is_some() {
        return Err(JwtBearerError::InvalidToken("JWT header marks members critical".to_string()));
    }
    let public_key = ml_dsa::public_key_of(jwk)?;
    ml_dsa::verify_compact(token, &public_key)?;
    let claims = token
        .split('.')
        .nth(1)
        .and_then(|payload| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .ok()
        })
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object)
        .ok_or_else(|| JwtBearerError::InvalidToken("JWT payload is not a JSON object".to_string()))?;
    let now = chrono::Utc::now().timestamp();
    check_registered_claims(
        &claims,
        expected_issuer,
        audience_claim
            .is_aud()
            .then_some(audiences),
        now,
    )?;
    Ok(claims)
}

/// A NumericDate (RFC 7519 section 2): seconds since the epoch, which may
/// have a fraction.
fn numeric_date(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .filter(|seconds| seconds.is_finite())
}

/// `exp` (required), `nbf`, `iss` (required, equal to `expected_issuer`) and,
/// with a non-empty `audiences`, `aud` (required, one of them).
fn check_registered_claims(
    claims: &Value,
    expected_issuer: &str,
    audiences: Option<&[String]>,
    now: i64,
) -> JwtBearerResult<()> {
    let exp = claims
        .get("exp")
        .and_then(numeric_date)
        .ok_or_else(|| JwtBearerError::InvalidToken("JWT verification failed: missing or invalid exp".to_string()))?;
    if exp < now.saturating_sub(CLOCK_LEEWAY_SECS) as f64 {
        return Err(JwtBearerError::ExpiredToken);
    }
    match claims.get("nbf") {
        None => {}
        Some(nbf) => match numeric_date(nbf) {
            Some(nbf) if nbf <= now.saturating_add(CLOCK_LEEWAY_SECS) as f64 => {}
            Some(_) => return Err(JwtBearerError::InvalidToken("JWT is not valid yet (nbf)".to_string())),
            None => return Err(JwtBearerError::InvalidToken("JWT verification failed: invalid nbf".to_string())),
        },
    }
    if claims
        .get("iss")
        .and_then(Value::as_str)
        != Some(expected_issuer)
    {
        return Err(JwtBearerError::InvalidIssuer);
    }
    let Some(audiences) = audiences.filter(|audiences| !audiences.is_empty()) else {
        return Ok(());
    };
    let accepted = |value: &Value| {
        value
            .as_str()
            .is_some_and(|aud| {
                audiences
                    .iter()
                    .any(|a| a == aud)
            })
    };
    let matched = match claims.get("aud") {
        Some(Value::Array(values)) => values.iter().any(accepted),
        Some(value) => accepted(value),
        None => false,
    };
    if matched {
        Ok(())
    } else {
        Err(JwtBearerError::InvalidAudience)
    }
}

// ── Key and algorithm helpers ─────────────────────────────────────────────────

/// Build a [`DecodingKey`] from a [`crate::jwt_bearer::jwks::Jwk`].
pub(crate) fn decoding_key_from_jwk(jwk: &crate::jwt_bearer::jwks::Jwk) -> JwtBearerResult<DecodingKey> {
    match jwk.kty.as_str() {
        "RSA" => {
            let n = jwk
                .n
                .as_deref()
                .ok_or_else(|| JwtBearerError::InvalidToken("RSA JWK missing 'n'".to_string()))?;
            let e = jwk
                .e
                .as_deref()
                .ok_or_else(|| JwtBearerError::InvalidToken("RSA JWK missing 'e'".to_string()))?;
            DecodingKey::from_rsa_components(n, e)
                .map_err(|e| JwtBearerError::InvalidToken(format!("Failed to build RSA decoding key: {}", e)))
        }
        "EC" => {
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| JwtBearerError::InvalidToken("EC JWK missing 'x'".to_string()))?;
            let y = jwk
                .y
                .as_deref()
                .ok_or_else(|| JwtBearerError::InvalidToken("EC JWK missing 'y'".to_string()))?;
            DecodingKey::from_ec_components(x, y)
                .map_err(|e| JwtBearerError::InvalidToken(format!("Failed to build EC decoding key: {}", e)))
        }
        "OKP" => {
            if let Some(crv) = jwk
                .crv
                .as_deref()
                .filter(|crv| *crv != "Ed25519")
            {
                return Err(JwtBearerError::InvalidToken(format!("OKP JWK curve must be Ed25519, got {crv}")));
            }
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| JwtBearerError::InvalidToken("OKP JWK missing 'x'".to_string()))?;
            let key_len = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(x)
                .map(|bytes| bytes.len())
                .map_err(|_| JwtBearerError::InvalidToken("OKP JWK 'x' is not base64url".to_string()))?;
            if key_len != ED25519_PUBLIC_KEY_LEN {
                return Err(JwtBearerError::InvalidToken(format!(
                    "OKP JWK 'x' must be {ED25519_PUBLIC_KEY_LEN} bytes, got {key_len}"
                )));
            }
            DecodingKey::from_ed_components(x)
                .map_err(|e| JwtBearerError::InvalidToken(format!("Failed to build EdDSA decoding key: {}", e)))
        }
        other => Err(JwtBearerError::InvalidToken(format!("Unsupported JWK key type: {}", other))),
    }
}

/// Determine the [`Algorithm`] to use, preferring the JWK `alg` field,
/// then falling back to the JWT header `alg`.
fn algorithm_from_jwk(
    jwk: &crate::jwt_bearer::jwks::Jwk,
    header: &Header,
) -> JwtBearerResult<Algorithm> {
    let alg_str = jwk
        .alg
        .as_deref()
        .unwrap_or_else(|| algorithm_str_from_jsonwebtoken(header.alg));

    parse_algorithm(alg_str)
}

fn algorithm_str_from_jsonwebtoken(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::RS256 => "RS256",
        Algorithm::RS384 => "RS384",
        Algorithm::RS512 => "RS512",
        Algorithm::ES256 => "ES256",
        Algorithm::ES384 => "ES384",
        Algorithm::EdDSA => "EdDSA",
        _ => "RS256",
    }
}

fn parse_algorithm(s: &str) -> JwtBearerResult<Algorithm> {
    match s {
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        "EdDSA" => Ok(Algorithm::EdDSA),
        other => Err(JwtBearerError::InvalidToken(format!("Unsupported JWT algorithm: {}", other))),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt_bearer::{
        jwks::JwksClient,
        models::{JwksSource, JwtVerificationStrategy},
    };
    use chrono::Utc;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    // ── test key helpers ──────────────────────────────────────────────────────

    // RSA 2048-bit test key pair — PKCS#8 format required by jsonwebtoken
    // Generated with: openssl genrsa 2048 | openssl pkcs8 -topk8 -nocrypt
    const RSA_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCfb6QB1jGDn74Z
eMrQxOmWjkCr3M9M2PAx2Y++MRNu7iARmPnVCNu5WTcSXVJdkq85YBZPg1G37OH2
8ULyedS5C70cofqowAaRYAwiB0QzRczQD6ixHMFr2QsHzEwv6ZN7K4f9yImAxRys
XpH4jznguqKa3FdPlVHT1RW8wd2Rq+EIGxE8VVs7OumHy+oS2NXmFCVDgvUBmxZQ
8MemA0E6WA3Pnlpw4g1XWcO6q6a5d8pDOcVjjhVhIZU27JGBLckYSpoRoXKFHWrj
k2M9AT3wZl3qL5seUN/MzOH8+13pTCnRQ1KptgRpdBONhHoCnCgA/6LHWEfs7D4E
e3OXGuEBAgMBAAECggEAKklL8IjE3SozG0JkWHbBlYLpOCv6d2FaY35Wl5UgmF1j
+AbgzFXrIP++kYpa3CKZgtgvUqt7sxKK5BodLX6Oov2wDLYRa0xy8X/N+ACBYC/1
IIHmtgLwchBA0rKmylZjHVnwWakkfxjIgBcdFBW4vhgCJJyoM51g9JQhjczFXWsT
NrCJE1HxKKseEE9mKmBQLDr6eu1FmKsDPSr6WfXPBAmeD1lZdAxR2XQxFGsxvl0T
01047FywcJ3mz6rK7FmoEJVlKP1wR14YIoUFutyarw/UdraxKuTzdgv+W/+ZFNXZ
sxv0ZSK/xdEh7T8lhWgvl+WVvb+qXVS8xz9fyfJzmQKBgQDe5ZFmY6MsSRh3l4Su
jocOCO2tTsMcnynzZ/oh4tEUlElQFaBj1H7Ks0kzvmpsA2mPjPlhl9rrv5SeA0rL
pyKmbE9VXHhqFPRAJ12nUElOL/piPQqDk+NkIZMa/zS7JUMvP+OincCO6h9by+gk
DX1FinBHPL2GPZ5kuAnOUMRxnwKBgQC3HVPqAHJB4HyKGcoRZgCfPILU1No62ySF
95IBF0oyKL5TUW7L6K52XlehntEtX8wKGnlaYEA+b+IZ6CwPF2QskL4uUMuyzGGc
iw+GurKcmlt+sAO4Z5v1gzuY+0XW3dqjEfQIwFvGX+Nnv7WvlU4tA7HTfr4aERxF
7oHcR1XpXwKBgBsNXbJBkYJEdNW+6/mLjtSjPMV187Q7lQnXqsIGFz4aKTOxDEBR
f/n1/IJtL9lgKKWlhHbVyVonbFApMiC5bjkomBBSIsMtO9+1Z2ZxFhSJOihGJEqH
3mc+s+3o32t/QEIxzNzlrIMr4xZvDwOhJ30TKkFbG915CQpMU9RYdR8dAoGBAJox
dgHr0kqqz/QydzdjX063U6wIeKNq+TxeFnIYvH+0U2AxiEzoaFCAbOZJp/a/Xj97
v4hc2Hw7FneeS8uBdPcaAytZGc470E5TwwU+nTzFthnd+aQEiw2YLk1J+atPMdZz
Pb1IzX8kK4enpURvQ18gZ1OivE2S7u3sQynMYAmdAoGBAKhcBN0NawbQai9ZKFl1
HGdtaC/rYGbGsQ6K0m73pyRsPNv7HN6YMiNm+6i+xapEZ5FLWTFbQpahIwCw9jKa
qcCMWzlqjbrYRlpUKNFD3/iAu6qiowZSpTXCgUaxxOz459ii+/JN6xkZ0fSneMGn
BNGV7kU9kiKxYO6H5k+Yb+kp
-----END PRIVATE KEY-----";

    // The base64url-encoded `n` and `e` components of the public key above.
    // Derived from the PKCS#8 private key using the RSA modulus and public exponent.
    // n is the base64url of the 2048-bit modulus (big-endian, no leading zero padding)
    // e = AQAB = 65537
    const RSA_JWK_N: &str = "n2-kAdYxg5--GXjK0MTplo5Aq9zPTNjwMdmPvjETbu4gEZj51QjbuVk3El1SXZKvOWAWT4NRt-zh9vFC8nnUuQu9HKH6qMAGkWAMIgdEM0XM0A-osRzBa9kLB8xML-mTeyuH_ciJgMUcrF6R-I854LqimtxXT5VR09UVvMHdkavhCBsRPFVbOzrph8vqEtjV5hQlQ4L1AZsWUPDHpgNBOlgNz55acOINV1nDuqumuXfKQznFY44VYSGVNuyRgS3JGEqaEaFyhR1q45NjPQE98GZd6i-bHlDfzMzh_Ptd6Uwp0UNSqbYEaXQTjYR6ApwoAP-ix1hH7Ow-BHtzlxrhAQ";
    const RSA_JWK_E: &str = "AQAB";

    fn make_strategy() -> JwtVerificationStrategy {
        JwtVerificationStrategy {
            principal_claim: None,
            id: "test-strategy-id".to_string(),
            tenant_id: None,
            name: "Test IdP".to_string(),
            expected_issuer: "https://issuer.example.com".to_string(),
            jwks_source: JwksSource::Remote {
                jwks_uri: String::new(), // overridden per-test
            },
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Build a signed RS256 JWT with the given claims payload.
    fn make_token(
        claims: serde_json::Value,
        kid: &str,
    ) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        let key = EncodingKey::from_rsa_pem(RSA_PRIVATE_PEM.as_bytes()).unwrap();
        encode(&header, &claims, &key).unwrap()
    }

    // ── stub JWKS client backed by the test RSA public key ────────────────────

    use crate::jwt_bearer::test_utils::{TestServer, rsa_jwks_body, start_jwks_server};

    async fn start_test_jwks_server(kid: &str) -> (String, TestServer) {
        start_jwks_server(rsa_jwks_body(kid, RSA_JWK_N, RSA_JWK_E), Some(3600)).await
    }

    fn make_validator_with_pem_key(jwks_base_url: &str) -> (JwtBearerVerifier, JwtVerificationStrategy) {
        let jwks_client = Arc::new(JwksClient::new());
        let validator = JwtBearerVerifier::new(Arc::clone(&jwks_client));
        let mut strategy = make_strategy();
        strategy.jwks_source = JwksSource::Remote {
            jwks_uri: format!("{}/.well-known/jwks.json", jwks_base_url),
        };
        (validator, strategy)
    }

    // ── validator tests using in-process JWKS server ──────────────────────────

    #[tokio::test]
    async fn test_valid_token_returns_claims() {
        let kid = "test-key-1";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() + 3600;
        let claims = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-123",
            "aud": "https://api.example.com",
            "exp": exp
        });
        let token = make_token(claims, kid);

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        let decoded = result.expect("valid token should pass validation");
        assert_eq!(decoded["sub"], "user-123");
        assert_eq!(decoded["iss"], "https://issuer.example.com");
        assert_eq!(decoded["aud"], "https://api.example.com");
    }

    #[tokio::test]
    async fn test_wrong_signature_returns_error() {
        let kid = "test-key-sig";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() + 3600;
        let claims = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-123",
            "aud": "https://api.example.com",
            "exp": exp
        });

        let token = make_token(claims, kid);
        let tampered = format!("{}X", token);

        let result = validator
            .validate(&tampered, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        assert!(matches!(result, Err(JwtBearerError::InvalidToken(_))), "tampered token should be rejected");
    }

    #[tokio::test]
    async fn test_wrong_issuer_returns_error() {
        let kid = "test-key-iss";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() + 3600;
        let claims = json!({
            "iss": "https://evil.example.com",
            "sub": "user-123",
            "aud": "https://api.example.com",
            "exp": exp
        });
        let token = make_token(claims, kid);

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        assert!(matches!(result, Err(JwtBearerError::InvalidIssuer)), "wrong issuer should be rejected");
    }

    #[tokio::test]
    async fn test_wrong_audience_returns_error() {
        let kid = "test-key-aud";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() + 3600;
        let claims = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-123",
            "aud": "https://wrong.example.com",
            "exp": exp
        });
        let token = make_token(claims, kid);

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        assert!(matches!(result, Err(JwtBearerError::InvalidAudience)), "wrong audience should be rejected");
    }

    #[tokio::test]
    async fn test_missing_aud_claim_rejected_when_audiences_configured() {
        let kid = "test-key-aud-missing";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() + 3600;
        let claims = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-123",
            "exp": exp
        });
        let token = make_token(claims, kid);

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        if let Ok(claims) = &result {
            info!("why");
            panic!(
                "token with no aud claim should be rejected when audiences are configured, but got claims: {:?}",
                claims
            );
        }

        assert!(
            matches!(result, Err(JwtBearerError::InvalidAudience)),
            "token with no aud claim should be rejected when audiences are configured"
        );
    }

    #[tokio::test]
    async fn test_array_audience_accepted_when_one_matches() {
        let kid = "test-key-aud-arr";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() + 3600;
        let claims = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-123",
            "aud": ["https://other.example.com", "https://api.example.com"],
            "exp": exp
        });
        let token = make_token(claims, kid);

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        assert!(result.is_ok(), "token with matching aud in array should pass");
    }

    #[tokio::test]
    async fn test_stored_empty_audiences_skip_aud_validation() {
        let kid = "test-key-no-aud";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() + 3600;
        let claims = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-no-aud",
            "exp": exp,
        });
        let token = make_token(claims, kid);

        validator
            .validate(&token, &strategy, &[], AudienceClaim::Aud)
            .await
            .expect("a method stored with no allow-list keeps skipping the audience check");
    }

    async fn validate_client_bound(
        kid: &str,
        claims: Value,
        audiences: &[&str],
        audience_claim: AudienceClaim,
    ) -> JwtBearerResult<Claims> {
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);
        let audiences: Vec<String> = audiences
            .iter()
            .map(|audience| audience.to_string())
            .collect();
        validator
            .validate(&make_token(claims, kid), &strategy, &audiences, audience_claim)
            .await
    }

    #[tokio::test]
    async fn client_id_bound_method_accepts_a_token_with_no_aud_from_a_listed_client() {
        let claims = validate_client_bound(
            "client-id-ok",
            json!({ "iss": "https://issuer.example.com", "sub": "user-1", "client_id": "app-1", "exp": now_secs() + 3600 }),
            &["app-1"],
            AudienceClaim::ClientId,
        )
        .await
        .expect("a token whose client_id is listed is accepted without aud");
        assert_eq!(claims["sub"], "user-1");
    }

    #[tokio::test]
    async fn azp_bound_method_accepts_a_listed_azp() {
        let claims = validate_client_bound(
            "azp-ok",
            json!({ "iss": "https://issuer.example.com", "sub": "user-2", "azp": "app-2", "exp": now_secs() + 3600 }),
            &["app-2"],
            AudienceClaim::Azp,
        )
        .await
        .expect("a token whose azp is listed is accepted");
        assert_eq!(claims["sub"], "user-2");
    }

    #[tokio::test]
    async fn client_bound_method_refuses_an_unlisted_missing_or_non_string_client() {
        for (case, client_id) in
            [("unlisted", Some(json!("other-app"))), ("missing", None), ("not a string", Some(json!(["app-1"])))]
        {
            let mut claims = json!({ "iss": "https://issuer.example.com", "sub": "user-1", "exp": now_secs() + 3600 });
            if let Some(client_id) = client_id {
                claims["client_id"] = client_id;
            }
            let result =
                validate_client_bound(&format!("client-id-{case}"), claims, &["app-1"], AudienceClaim::ClientId).await;
            assert!(
                matches!(result, Err(JwtBearerError::InvalidAudience)),
                "{case} client_id should be InvalidAudience, got {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn client_bound_method_with_no_allow_list_refuses_every_token() {
        let result = validate_client_bound(
            "client-id-empty",
            json!({ "iss": "https://issuer.example.com", "sub": "user-1", "client_id": "app-1", "exp": now_secs() + 3600 }),
            &[],
            AudienceClaim::ClientId,
        )
        .await;
        assert!(matches!(result, Err(JwtBearerError::InvalidAudience)), "got {result:?}");
    }

    #[tokio::test]
    async fn client_bound_method_still_checks_the_signature_issuer_and_expiry() {
        let result = validate_client_bound(
            "client-id-wrong-iss",
            json!({ "iss": "https://other.example.com", "sub": "user-1", "client_id": "app-1", "exp": now_secs() + 3600 }),
            &["app-1"],
            AudienceClaim::ClientId,
        )
        .await;
        assert!(matches!(result, Err(JwtBearerError::InvalidIssuer)), "got {result:?}");
        let result = validate_client_bound(
            "client-id-expired",
            json!({ "iss": "https://issuer.example.com", "sub": "user-1", "client_id": "app-1", "exp": now_secs() - 3600 }),
            &["app-1"],
            AudienceClaim::ClientId,
        )
        .await;
        assert!(matches!(result, Err(JwtBearerError::ExpiredToken)), "got {result:?}");
    }

    #[tokio::test]
    async fn test_expired_token_returns_expired_error() {
        let kid = "test-key-exp";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);

        let exp = now_secs() - 3600;
        let claims = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-123",
            "aud": "https://api.example.com",
            "exp": exp
        });
        let token = make_token(claims, kid);

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        assert!(matches!(result, Err(JwtBearerError::ExpiredToken)), "expired token should be rejected");
    }

    #[tokio::test]
    async fn test_token_used_before_its_nbf_is_rejected() {
        let kid = "test-key-nbf";
        let (base, _handle) = start_test_jwks_server(kid).await;
        let (validator, strategy) = make_validator_with_pem_key(&base);
        let audiences = ["https://api.example.com".to_string()];
        let token = |nbf: u64| {
            make_token(
                json!({
                    "iss": "https://issuer.example.com",
                    "sub": "user-123",
                    "aud": "https://api.example.com",
                    "nbf": nbf,
                    "exp": now_secs() + 7200
                }),
                kid,
            )
        };

        let early = validator
            .validate(&token(now_secs() + 3600), &strategy, &audiences, AudienceClaim::Aud)
            .await;
        assert!(matches!(early, Err(JwtBearerError::InvalidToken(_))), "a token before its nbf should be rejected");
        validator
            .validate(&token(now_secs() + 30), &strategy, &audiences, AudienceClaim::Aud)
            .await
            .expect("an nbf within the 60 s leeway is accepted");
        validator
            .validate(&token(now_secs() - 60), &strategy, &audiences, AudienceClaim::Aud)
            .await
            .expect("a token past its nbf is accepted");
    }

    #[test]
    fn test_parse_algorithm_supported() {
        assert!(matches!(parse_algorithm("RS256"), Ok(Algorithm::RS256)));
        assert!(matches!(parse_algorithm("RS384"), Ok(Algorithm::RS384)));
        assert!(matches!(parse_algorithm("RS512"), Ok(Algorithm::RS512)));
        assert!(matches!(parse_algorithm("ES256"), Ok(Algorithm::ES256)));
        assert!(matches!(parse_algorithm("ES384"), Ok(Algorithm::ES384)));
    }

    #[test]
    fn test_parse_algorithm_unsupported_returns_error() {
        assert!(parse_algorithm("HS256").is_err());
        assert!(parse_algorithm("none").is_err());
    }

    // ── static JwksSource tests ───────────────────────────────────────────────

    /// Build a [`JwtVerificationStrategy`] whose JWKS is provided inline (static),
    /// using the same RSA public-key components as the remote-server tests.
    fn make_static_strategy(kid: &str) -> JwtVerificationStrategy {
        use crate::jwt_bearer::jwks::Jwk;
        let jwk = Jwk {
            kty: "RSA".to_string(),
            key_use: Some("sig".to_string()),
            kid: Some(kid.to_string()),
            alg: Some("RS256".to_string()),
            n: Some(RSA_JWK_N.to_string()),
            e: Some(RSA_JWK_E.to_string()),
            crv: None,
            x: None,
            y: None,
            public_key: None,
            carries_private_key: false,
        };
        JwtVerificationStrategy {
            principal_claim: None,
            id: "static-strategy-id".to_string(),
            tenant_id: None,
            name: "Static Test IdP".to_string(),
            expected_issuer: "https://issuer.example.com".to_string(),
            jwks_source: JwksSource::Static { jwks: vec![jwk] },
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn test_static_jwks_valid_token_returns_claims() {
        let kid = "static-key-1";
        let strategy = make_static_strategy(kid);

        // Validator still needs a JwksClient even though static mode never calls it.
        let validator = JwtBearerVerifier::new(Arc::new(JwksClient::new()));

        let exp = now_secs() + 3600;
        let token = make_token(
            json!({
                "iss": "https://issuer.example.com",
                "sub": "static-user",
                "aud": "https://api.example.com",
                "exp": exp,
            }),
            kid,
        );

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        let decoded = result.expect("valid token with static JWK should pass validation");
        assert_eq!(decoded["sub"], "static-user");
        assert_eq!(decoded["iss"], "https://issuer.example.com");
    }

    #[tokio::test]
    async fn test_static_jwks_missing_kid_returns_key_not_found() {
        // Strategy carries a key for "static-key-present" but the token uses "missing-kid".
        let strategy = make_static_strategy("static-key-present");

        let validator = JwtBearerVerifier::new(Arc::new(JwksClient::new()));

        let exp = now_secs() + 3600;
        let token = make_token(
            json!({
                "iss": "https://issuer.example.com",
                "sub": "static-user",
                "aud": "https://api.example.com",
                "exp": exp,
            }),
            "missing-kid", // kid not present in static JWKS
        );

        let result = validator
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;

        assert!(
            matches!(result, Err(JwtBearerError::KeyNotFound(_))),
            "token referencing an unknown kid should return KeyNotFound, got: {:?}",
            result
        );
    }

    // ── OKP key length ────────────────────────────────────────────────────────

    async fn validate_with_okp_x(x: &str) -> JwtBearerResult<Claims> {
        validate_with_okp_key(x, Some("Ed25519")).await
    }

    async fn validate_with_okp_key(
        x: &str,
        crv: Option<&str>,
    ) -> JwtBearerResult<Claims> {
        use crate::jwt_bearer::test_utils::{sign_ed25519_jwt, static_okp_strategy};
        let mut strategy = static_okp_strategy("okp", None, "https://issuer.example.com", "okp-key", x);
        if let JwksSource::Static { jwks } = &mut strategy.jwks_source {
            jwks[0].crv = crv.map(str::to_string);
        }
        let token = sign_ed25519_jwt(
            &json!({ "iss": "https://issuer.example.com", "sub": "okp-user", "exp": now_secs() + 3600 }),
            "okp-key",
        );
        JwtBearerVerifier::new(Arc::new(JwksClient::new()))
            .validate(&token, &strategy, &[], AudienceClaim::Aud)
            .await
    }

    #[tokio::test]
    async fn okp_jwk_with_a_32_byte_x_verifies_an_eddsa_token() {
        let claims = validate_with_okp_x(crate::jwt_bearer::test_utils::ED25519_JWK_X)
            .await
            .expect("a well-formed Ed25519 JWK must verify its own signature");
        assert_eq!(claims["sub"], "okp-user");
    }

    #[tokio::test]
    async fn okp_jwk_with_an_empty_or_short_x_is_refused_without_panicking() {
        let short = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 31]);
        let long = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 33]);
        for x in ["", short.as_str(), long.as_str()] {
            let result = validate_with_okp_x(x).await;
            assert!(
                matches!(&result, Err(JwtBearerError::InvalidToken(message)) if message.contains("must be 32 bytes")),
                "x of {} chars must be refused as InvalidToken, got {result:?}",
                x.len()
            );
        }
    }

    #[tokio::test]
    async fn okp_jwk_on_another_curve_is_refused_even_with_a_32_byte_x() {
        let result = validate_with_okp_key(crate::jwt_bearer::test_utils::ED25519_JWK_X, Some("X25519")).await;
        assert!(
            matches!(&result, Err(JwtBearerError::InvalidToken(message)) if message.contains("curve must be Ed25519")),
            "got {result:?}"
        );
    }

    #[tokio::test]
    async fn okp_jwk_without_a_curve_is_read_as_ed25519() {
        let claims = validate_with_okp_key(crate::jwt_bearer::test_utils::ED25519_JWK_X, None)
            .await
            .expect("an Ed25519 key without crv still verifies");
        assert_eq!(claims["sub"], "okp-user");
    }

    #[tokio::test]
    async fn okp_jwk_with_a_non_base64url_x_is_refused() {
        let result = validate_with_okp_x("not base64url!").await;
        assert!(
            matches!(&result, Err(JwtBearerError::InvalidToken(message)) if message.contains("not base64url")),
            "got {result:?}"
        );
    }

    // ── extract_bearer_with_scheme ────────────────────────────────────────────

    #[test]
    fn extract_bearer_with_scheme_default_bearer_ok() {
        assert_eq!(extract_bearer_with_scheme(Some("Bearer abc"), "Bearer").unwrap(), "abc");
    }

    #[test]
    fn extract_bearer_with_scheme_custom_scheme_ok() {
        assert_eq!(extract_bearer_with_scheme(Some("Token abc"), "Token").unwrap(), "abc");
    }

    #[test]
    fn extract_bearer_with_scheme_empty_scheme_returns_raw() {
        assert_eq!(extract_bearer_with_scheme(Some(" abc "), "").unwrap(), "abc");
    }

    #[test]
    fn extract_bearer_with_scheme_wrong_scheme_is_missing() {
        assert!(matches!(extract_bearer_with_scheme(Some("Basic abc"), "Bearer"), Err(JwtBearerError::MissingToken)));
    }

    #[test]
    fn extract_bearer_with_scheme_absent_header_is_missing() {
        assert!(matches!(extract_bearer_with_scheme(None, "Bearer"), Err(JwtBearerError::MissingToken)));
    }

    #[test]
    fn extract_bearer_with_scheme_empty_token_is_missing() {
        assert!(matches!(extract_bearer_with_scheme(Some("Bearer  "), "Bearer"), Err(JwtBearerError::MissingToken)));
        assert!(matches!(extract_bearer_with_scheme(Some("   "), ""), Err(JwtBearerError::MissingToken)));
    }

    // ── ML-DSA-87 ─────────────────────────────────────────────────────────────

    #[test]
    fn registered_claims_accept_fractional_numeric_dates_within_the_leeway() {
        let now = 1_800_000_000;
        let claims = |exp: Value, nbf: Value| serde_json::json!({"iss": "i", "exp": exp, "nbf": nbf});
        assert!(
            check_registered_claims(&claims(json!(now as f64 + 0.5), json!(now as f64 - 0.5)), "i", None, now).is_ok()
        );
        assert!(
            check_registered_claims(&claims(json!((now - 59) as f64 - 0.5), json!(now as f64 + 59.5)), "i", None, now)
                .is_ok()
        );
        assert!(matches!(
            check_registered_claims(&claims(json!((now - 60) as f64 - 0.5), json!(now)), "i", None, now),
            Err(JwtBearerError::ExpiredToken)
        ));
        assert!(matches!(
            check_registered_claims(&claims(json!(now + 600), json!(now as f64 + 60.5)), "i", None, now),
            Err(JwtBearerError::InvalidToken(_))
        ));
        assert!(matches!(
            check_registered_claims(&claims(json!("soon"), json!(now)), "i", None, now),
            Err(JwtBearerError::InvalidToken(_))
        ));
    }

    const ML_DSA_ISSUER: &str = "did:webvh:QmScid:gateway.example.com:issuer";

    fn ml_dsa_kid() -> String {
        format!("{ML_DSA_ISSUER}#key-0")
    }

    fn ml_dsa_strategy(public_key: &[u8]) -> JwtVerificationStrategy {
        let jwk: crate::jwt_bearer::jwks::Jwk =
            serde_json::from_value(crate::jwt_bearer::ml_dsa::public_jwk(public_key, &ml_dsa_kid())).expect("AKP JWK");
        JwtVerificationStrategy {
            principal_claim: None,
            id: "ml-dsa-strategy".to_string(),
            tenant_id: None,
            name: "ML-DSA-87 issuer".to_string(),
            expected_issuer: ML_DSA_ISSUER.to_string(),
            jwks_source: JwksSource::Static { jwks: vec![jwk] },
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn ml_dsa_claims() -> Value {
        json!({ "iss": ML_DSA_ISSUER, "sub": "user-1", "aud": "https://api.example.com", "exp": now_secs() + 600 })
    }

    async fn validate_ml_dsa(
        token: &str,
        public_key: &[u8],
    ) -> JwtBearerResult<Claims> {
        JwtBearerVerifier::new(Arc::new(JwksClient::new()))
            .validate(token, &ml_dsa_strategy(public_key), &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await
    }

    #[tokio::test]
    async fn test_ml_dsa_87_token_verifies_under_its_akp_key() {
        use crate::jwt_bearer::ml_dsa::test_key::{key, sign};
        let (seed, public) = key(11);
        let token = sign(&seed, &json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": ml_dsa_kid() }), &ml_dsa_claims());
        let claims = validate_ml_dsa(&token, &public)
            .await
            .expect("an ML-DSA-87 token signed by the published key verifies");
        assert_eq!(claims["sub"], "user-1");
    }

    #[tokio::test]
    async fn test_ml_dsa_87_token_with_a_forged_signature_is_refused() {
        use crate::jwt_bearer::ml_dsa::test_key::{key, sign};
        let (_, public) = key(11);
        let (other_seed, _) = key(12);
        let token = sign(&other_seed, &json!({ "alg": "ML-DSA-87", "kid": ml_dsa_kid() }), &ml_dsa_claims());
        let result = validate_ml_dsa(&token, &public).await;
        assert!(matches!(result, Err(JwtBearerError::InvalidToken(_))), "got {result:?}");
    }

    #[tokio::test]
    async fn test_a_token_whose_alg_does_not_match_its_ml_dsa_87_key_is_refused() {
        use crate::jwt_bearer::ml_dsa::test_key::{key, sign};
        let (seed, public) = key(11);
        let ed = crate::jwt_bearer::test_utils::sign_ed25519_jwt(&ml_dsa_claims(), &ml_dsa_kid());
        for token in [
            ed,
            sign(&seed, &json!({ "alg": "none", "kid": ml_dsa_kid() }), &ml_dsa_claims()),
            sign(&seed, &json!({ "alg": "ML-DSA-65", "kid": ml_dsa_kid() }), &ml_dsa_claims()),
            sign(&seed, &json!({ "alg": "ML-DSA-87", "kid": ml_dsa_kid(), "crit": ["exp"] }), &ml_dsa_claims()),
        ] {
            let result = validate_ml_dsa(&token, &public).await;
            assert!(matches!(result, Err(JwtBearerError::InvalidToken(_))), "got {result:?}");
        }
    }

    #[tokio::test]
    async fn test_an_ml_dsa_87_token_is_refused_under_a_classical_key() {
        use crate::jwt_bearer::ml_dsa::test_key::{key, sign};
        let (seed, _) = key(11);
        let token = sign(&seed, &json!({ "alg": "ML-DSA-87", "kid": "key-1" }), &ml_dsa_claims());
        let mut strategy = make_static_strategy("key-1");
        strategy.expected_issuer = ML_DSA_ISSUER.to_string();
        let result = JwtBearerVerifier::new(Arc::new(JwksClient::new()))
            .validate(&token, &strategy, &["https://api.example.com".to_string()], AudienceClaim::Aud)
            .await;
        assert!(matches!(result, Err(JwtBearerError::InvalidToken(_))), "got {result:?}");
    }

    #[tokio::test]
    async fn test_ml_dsa_87_token_claims_are_checked_like_any_other() {
        use crate::jwt_bearer::ml_dsa::test_key::{key, sign};
        let (seed, public) = key(11);
        let header = json!({ "alg": "ML-DSA-87", "kid": ml_dsa_kid() });
        let with = |patch: Value| {
            let mut claims = ml_dsa_claims();
            for (name, value) in patch
                .as_object()
                .expect("object")
            {
                if value.is_null() {
                    claims
                        .as_object_mut()
                        .unwrap()
                        .remove(name);
                } else {
                    claims[name] = value.clone();
                }
            }
            sign(&seed, &header, &claims)
        };
        let expired = validate_ml_dsa(&with(json!({ "exp": now_secs() - 3600 })), &public).await;
        assert!(matches!(expired, Err(JwtBearerError::ExpiredToken)), "got {expired:?}");
        let no_exp = validate_ml_dsa(&with(json!({ "exp": null })), &public).await;
        assert!(matches!(no_exp, Err(JwtBearerError::InvalidToken(_))), "got {no_exp:?}");
        let early = validate_ml_dsa(&with(json!({ "nbf": now_secs() + 3600 })), &public).await;
        assert!(matches!(early, Err(JwtBearerError::InvalidToken(_))), "got {early:?}");
        let issuer = validate_ml_dsa(&with(json!({ "iss": "did:webvh:other:example.com" })), &public).await;
        assert!(matches!(issuer, Err(JwtBearerError::InvalidIssuer)), "got {issuer:?}");
        let audience = validate_ml_dsa(&with(json!({ "aud": ["https://other.example.com"] })), &public).await;
        assert!(matches!(audience, Err(JwtBearerError::InvalidAudience)), "got {audience:?}");
        let listed = validate_ml_dsa(&with(json!({ "aud": ["x", "https://api.example.com"] })), &public).await;
        assert!(listed.is_ok(), "got {listed:?}");
    }
}
