//! Credential/token *issuing authority* port.
//!
//! The gateway signs STS access tokens / ID-JAGs, payment-receipt presentations
//! and AP2 presentations with its local Ed25519 *issuer* key (owned by
//! [`VCIssuer`]). So that a Verifiable Trust Agent (VTA) can take over those
//! private-key operations, every such caller goes through the
//! [`CredentialAuthority`] port instead of binding to `VCIssuer` directly.
//!
//! [`LocalCredentialAuthority`] delegates to the in-process `VCIssuer`; the
//! trust agent implementation (`VtaCredentialAuthority`) dispatches the
//! `keys/sign-jws/0.1` Trust Task.
//!
//! Verification stays local by design and is deliberately **not** part of this
//! port — a VTA is an *issuing* authority, not a verifier.

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use serde_json::Value;

use crate::identity::VCIssuer;

/// The gateway's credential/token issuing authority: the private-key operations
/// — sign a JWT with the issuer key, report the issuer DID and public JWKS —
/// that a VTA will later perform on the gateway's behalf.
#[async_trait]
pub trait CredentialAuthority: Send + Sync {
    /// DID of the issuer whose key signs tokens (the gateway `proxy_did` today).
    async fn issuer_did(&self) -> Result<String>;

    /// Public JWKS (private `d` component stripped) for verifying
    /// issuer-signed JWTs without resolving the issuer DID document.
    async fn issuer_jwks(&self) -> Result<Value>;

    /// Issuer DIDs this gateway signed tokens as before, whose keys it still
    /// publishes in [`Self::issuer_jwks`]. None by default.
    async fn earlier_issuer_dids(&self) -> Vec<String> {
        Vec::new()
    }

    /// The keys of [`Self::issuer_jwks`] a token claiming `did` may be signed with. By
    /// default those whose own form names `did` ([`is_key_of`]).
    async fn issuer_jwks_of(
        &self,
        did: &str,
    ) -> Result<Value> {
        Ok(keys_of(&self.issuer_jwks().await?, did))
    }

    /// Sign `claims` into a compact JWS (JWT) with the issuer key.
    async fn sign_token(
        &self,
        claims: &Value,
    ) -> Result<String>;

    /// Sign `claims` into a compact JWS carrying an explicit JOSE `typ` header
    /// (e.g. `oauth-id-jag+jwt`), so a verifier can reject a token presented in
    /// the wrong context (RFC 8725 explicit typing).
    async fn sign_token_typ(
        &self,
        claims: &Value,
        typ: &str,
    ) -> Result<String>;
}

/// [`CredentialAuthority`] backed by the in-process [`VCIssuer`] (gateway
/// Ed25519 key). This is the default implementation and preserves today's
/// behaviour exactly — it only forwards to existing `VCIssuer` methods.
pub struct LocalCredentialAuthority {
    issuer: Arc<VCIssuer>,
}

impl LocalCredentialAuthority {
    pub fn new(issuer: Arc<VCIssuer>) -> Self {
        Self { issuer }
    }
}

#[async_trait]
impl CredentialAuthority for LocalCredentialAuthority {
    async fn issuer_did(&self) -> Result<String> {
        self.issuer
            .get_issuer_did()
            .await
    }

    async fn issuer_jwks(&self) -> Result<Value> {
        self.issuer
            .signing_public_jwks()
            .await
    }

    /// Every key for the gateway DID: the gateway's tokens carry the bare `kid` of its key.
    async fn issuer_jwks_of(
        &self,
        did: &str,
    ) -> Result<Value> {
        let jwks = self.issuer_jwks().await?;
        if self.issuer_did().await? == did {
            return Ok(jwks);
        }
        Ok(keys_of(&jwks, did))
    }

    async fn sign_token(
        &self,
        claims: &Value,
    ) -> Result<String> {
        self.issuer
            .sign_jwt_with_gateway_key(claims)
            .await
    }

    async fn sign_token_typ(
        &self,
        claims: &Value,
        typ: &str,
    ) -> Result<String> {
        self.issuer
            .sign_jwt_with_gateway_key_typ(claims, typ)
            .await
    }
}

/// The keys of `jwks` that [`is_key_of`] `did`, as a JWKS.
pub fn keys_of(
    jwks: &Value,
    did: &str,
) -> Value {
    let keys: Vec<&Value> = jwks
        .get("keys")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|key| is_key_of(key, did))
        .collect();
    serde_json::json!({ "keys": keys })
}

/// Whether the key itself names `did`: it is the Ed25519 key a `did:key` is, or its `kid`
/// is a verification method of a `did:webvh`.
pub fn is_key_of(
    jwk: &Value,
    did: &str,
) -> bool {
    use base64::Engine;
    if let Some(multibase_key) = did.strip_prefix("did:key:") {
        let Ok((_base, bytes)) = multibase::decode(multibase_key) else {
            return false;
        };
        return bytes.len() == 34
            && bytes[..2] == [0xed, 0x01]
            && jwk
                .get("crv")
                .and_then(Value::as_str)
                == Some("Ed25519")
            && jwk
                .get("x")
                .and_then(Value::as_str)
                == Some(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(&bytes[2..])
                        .as_str(),
                );
    }
    did.starts_with("did:webvh:")
        && jwk
            .get("kid")
            .and_then(Value::as_str)
            .is_some_and(|kid| is_method_of(kid, did))
}

/// Whether `kid` names a verification method of `did`: `{did}#` and a non-empty fragment.
pub fn is_method_of(
    kid: &str,
    did: &str,
) -> bool {
    kid.strip_prefix(did)
        .and_then(|rest| rest.strip_prefix('#'))
        .is_some_and(|fragment| !fragment.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use serde_json::json;

    async fn local_authority() -> (LocalCredentialAuthority, Arc<VCIssuer>, tempfile::TempDir) {
        let (issuer, temp_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let issuer = Arc::new(issuer);
        (LocalCredentialAuthority::new(Arc::clone(&issuer)), issuer, temp_dir)
    }

    fn decode_jwt_header(jwt: &str) -> Value {
        let header_b64 = jwt
            .split('.')
            .next()
            .expect("jwt has a header segment");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .expect("header is valid base64url");
        serde_json::from_slice(&bytes).expect("header is valid JSON")
    }

    #[tokio::test]
    async fn issuer_did_matches_wrapped_issuer() {
        let (authority, issuer, _tmp) = local_authority().await;
        let via_port = authority
            .issuer_did()
            .await
            .expect("issuer_did via port");
        let direct = issuer
            .get_issuer_did()
            .await
            .expect("issuer_did direct");
        assert_eq!(via_port, direct);
        assert!(via_port.starts_with("did:"), "issuer DID is a DID: {via_port}");
    }

    #[tokio::test]
    async fn issuer_jwks_matches_wrapped_issuer() {
        let (authority, issuer, _tmp) = local_authority().await;
        let via_port = authority
            .issuer_jwks()
            .await
            .expect("issuer_jwks via port");
        let direct = issuer
            .signing_public_jwks()
            .await
            .expect("signing_public_jwks direct");
        assert_eq!(via_port, direct);
        // The projected JWKS must never leak the private component.
        let key = &via_port["keys"][0];
        assert!(key.get("d").is_none(), "public JWKS must not contain private 'd'");
        assert_eq!(key["use"], json!("sig"));
    }

    /// The gateway's key, published under its bare `kid`, signs as the gateway DID and as no other.
    #[tokio::test]
    async fn the_local_keys_belong_to_the_gateway_did_only() {
        let (authority, _issuer, _tmp) = local_authority().await;
        let did = authority
            .issuer_did()
            .await
            .expect("issuer did");
        let all = authority
            .issuer_jwks()
            .await
            .expect("jwks");
        assert_eq!(all["keys"][0]["kid"], "key-1");
        assert_eq!(
            authority
                .issuer_jwks_of(&did)
                .await
                .expect("own keys"),
            all
        );
        let other = authority
            .issuer_jwks_of("did:webvh:QmOther:gateway.example.com")
            .await
            .expect("other keys");
        assert_eq!(other, json!({ "keys": [] }));
    }

    #[test]
    fn a_key_is_a_did_keys_only_when_it_is_that_key() {
        let x_bytes = [7u8; 32];
        let mut prefixed = vec![0xed, 0x01];
        prefixed.extend_from_slice(&x_bytes);
        let did = format!("did:key:{}", multibase::encode(multibase::Base::Base58Btc, &prefixed));
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x_bytes);

        assert!(is_key_of(&json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k" }), &did));
        assert!(!is_key_of(&json!({ "kty": "OKP", "crv": "Ed25519", "x": "AAAA", "kid": "k" }), &did));
        assert!(!is_key_of(&json!({ "kty": "OKP", "crv": "X25519", "x": x }), &did));
        assert!(!is_key_of(&json!({ "crv": "Ed25519", "x": x, "kid": format!("{did}#k") }), "did:web:example.com"));
        assert!(!is_key_of(&json!({ "crv": "Ed25519", "x": x }), "did:key:not-multibase!"));
    }

    #[test]
    fn a_key_is_a_did_webvh_key_only_under_one_of_its_methods() {
        let did = "did:webvh:QmScid:gateway.example.com:orders";
        let method = json!({ "kty": "AKP", "alg": "ML-DSA-87", "pub": "AA", "kid": format!("{did}#key-0") });
        assert!(is_key_of(&method, did));
        assert!(!is_key_of(&method, "did:webvh:QmScid:gateway.example.com"), "a prefix DID is not its DID");
        assert!(!is_key_of(&method, "did:webvh:QmOther:gateway.example.com:orders"));
        assert!(!is_key_of(&json!({ "kty": "AKP", "kid": format!("{did}#") }), did), "no fragment, no method");
        assert!(!is_key_of(&json!({ "kty": "OKP", "kid": "key-1" }), did), "a bare kid names no DID");
        assert_eq!(keys_of(&json!({ "keys": [method.clone(), { "kid": "key-1" }] }), did), json!({ "keys": [method] }));
    }

    #[test]
    fn a_kid_is_a_method_of_a_did_only_with_a_fragment() {
        let did = "did:webvh:QmScid:gateway.example.com:a";
        assert!(is_method_of(&format!("{did}#key-0"), did));
        assert!(!is_method_of(&format!("{did}#"), did));
        assert!(!is_method_of(did, did));
        assert!(!is_method_of(&format!("{did}:b#key-0"), did));
        assert!(!is_method_of("did:webvh:QmScid:gateway.example.com:b#key-0", did));
    }

    #[tokio::test]
    async fn sign_token_is_byte_identical_to_direct_signing() {
        let (authority, issuer, _tmp) = local_authority().await;
        let claims = json!({ "iss": "did:example:gw", "sub": "agent-1", "aud": "svc" });
        let via_port = authority
            .sign_token(&claims)
            .await
            .expect("sign_token via port");
        let direct = issuer
            .sign_jwt_with_gateway_key(&claims)
            .await
            .expect("sign_jwt_with_gateway_key direct");
        // Ed25519 over a verbatim payload is deterministic (RFC 8032), so the
        // port must reproduce the pre-seam output byte-for-byte.
        assert_eq!(via_port, direct);
        assert_eq!(via_port.split('.').count(), 3, "compact JWS has three segments");
        assert_eq!(decode_jwt_header(&via_port)["typ"], json!("JWT"));
    }

    #[tokio::test]
    async fn sign_token_typ_sets_explicit_typ_and_is_byte_identical() {
        let (authority, issuer, _tmp) = local_authority().await;
        let claims = json!({ "iss": "did:example:gw", "sub": "agent-1" });
        let via_port = authority
            .sign_token_typ(&claims, "oauth-id-jag+jwt")
            .await
            .expect("sign_token_typ via port");
        let direct = issuer
            .sign_jwt_with_gateway_key_typ(&claims, "oauth-id-jag+jwt")
            .await
            .expect("sign_jwt_with_gateway_key_typ direct");
        assert_eq!(via_port, direct);
        assert_eq!(decode_jwt_header(&via_port)["typ"], json!("oauth-id-jag+jwt"));
    }
}
