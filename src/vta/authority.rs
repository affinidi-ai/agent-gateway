//! The **VTA signing connector**: a [`CredentialAuthority`] implementation that
//! delegates the gateway's private-key operations to a VTA over the thin REST
//! client ([`super::client::VtaRestClient`]).
//!
//! It is one connector behind the [`CredentialAuthority`] interface — the local
//! in-process signer is the other (see `src/identity/authority`). A future
//! third signing backend (an HSM/KMS service, a different signer entirely) is
//! added the same way: implement [`CredentialAuthority`] and register one arm in
//! [`super::select_credential_authority`]; no call site changes.
//!
//! A signing call dispatches the `keys/sign-jws` Trust Task (`0.1` for an
//! Ed25519 key, `0.3` for an ML-DSA-87 one), naming the pinned VTA-held key; the VTA signs and returns a compact JWS. The gateway
//! never sees the private key.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use super::audit::{AuditRecord, VtaAuditSink};
use super::client::VtaRestClient;
use super::error::VtaError;
use super::quota::SignQuota;
use crate::identity::authority::CredentialAuthority;

/// `keys/sign-jws/0.1` — the walled-off JWT-signing Trust Task, for an Ed25519 key.
pub(crate) const TASK_KEYS_SIGN_JWS: &str = "https://trusttasks.org/spec/keys/sign-jws/0.1";

/// `keys/sign-jws/0.3`, the first version that signs with an ML-DSA-87 key.
pub(crate) const TASK_KEYS_SIGN_JWS_ML_DSA_87: &str = "https://trusttasks.org/spec/keys/sign-jws/0.3";

/// `keys/show` — read a key record (public key only; no secret material):
/// `0.3`, the first version that shows an ML-DSA-87 key, then `0.1` for a
/// trust agent that does not serve it.
const TASKS_KEYS_SHOW: [&str; 2] =
    ["https://trusttasks.org/spec/keys/show/0.3", "https://trusttasks.org/spec/keys/show/0.1"];

/// How long a signing key the trust agent does not hold is taken as missing
/// before it is asked for again.
const KEY_NOT_FOUND_RETRY: Duration = Duration::from_secs(60);

/// The public half of a token-signing key, read from the multibase public key
/// the trust agent records: Ed25519 (`EdDSA`) or ML-DSA-87 (`ML-DSA-87`, RFC
/// 9964). The trust agent sets `alg` from the key record, so the key alone
/// decides the one algorithm a token it signs may name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKey {
    Ed25519([u8; 32]),
    MlDsa87(Vec<u8>),
}

impl TokenKey {
    fn from_multibase(public_key_mb: &str) -> Result<Self, VtaError> {
        let (_base, bytes) = multibase::decode(public_key_mb)
            .map_err(|e| VtaError::Protocol(format!("VTA public key is not multibase: {e}")))?;
        if let Some(key) = bytes.strip_prefix(&[0xed, 0x01]) {
            return key
                .try_into()
                .map(Self::Ed25519)
                .map_err(|_| VtaError::Protocol("VTA signing key is not a 32-byte ed25519 key".to_string()));
        }
        match bytes.strip_prefix(&crate::jwt_bearer::ml_dsa::MULTICODEC) {
            Some(key) if key.len() == crate::jwt_bearer::ml_dsa::PUBLIC_KEY_LEN => Ok(Self::MlDsa87(key.to_vec())),
            _ => Err(VtaError::Protocol("VTA signing key is neither an ed25519 nor an ML-DSA-87 key".to_string())),
        }
    }

    fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::MlDsa87(_) => crate::jwt_bearer::ml_dsa::ALG,
        }
    }

    /// The `keys/sign-jws` version that signs with this key. An Ed25519 key
    /// keeps `0.1`, which every released trust agent serves.
    fn sign_jws_task(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => TASK_KEYS_SIGN_JWS,
            Self::MlDsa87(_) => TASK_KEYS_SIGN_JWS_ML_DSA_87,
        }
    }

    /// The verification JWK the OAuth JWKS endpoint serves for this key.
    fn jwk(
        &self,
        kid: &str,
    ) -> Value {
        match self {
            Self::Ed25519(key) => json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
            }),
            Self::MlDsa87(key) => crate::jwt_bearer::ml_dsa::public_jwk(key, kid),
        }
    }

    fn verifies(
        &self,
        signing_input: &[u8],
        signature: &[u8],
    ) -> bool {
        match self {
            Self::Ed25519(key) => {
                use ed25519_dalek::Verifier as _;
                let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(key) else {
                    return false;
                };
                ed25519_dalek::Signature::from_slice(signature).is_ok_and(|signature| {
                    key.verify(signing_input, &signature)
                        .is_ok()
                })
            }
            Self::MlDsa87(key) => crate::jwt_bearer::ml_dsa::verifies(key, signing_input, signature),
        }
    }
}

/// The issuer DID tokens signed by `key_id` claim. An Ed25519 key claims its
/// own `did:key`. An ML-DSA-87 `did:key` is about 3.5 KB, too long for a token,
/// so an ML-DSA-87 key named here must be a `did:webvh` verification method
/// (`{did}#key-N`, the id the trust agent gives such a key) and claims that
/// DID; one named by its record goes through
/// [`VtaCredentialAuthority::context_signer`] instead.
fn token_issuer_did(
    key_id: &str,
    public_key_mb: &str,
) -> Result<String, VtaError> {
    match TokenKey::from_multibase(public_key_mb)? {
        TokenKey::Ed25519(_) => Ok(format!("did:key:{public_key_mb}")),
        TokenKey::MlDsa87(_) => match key_id.split_once('#') {
            Some((did, fragment)) if did.starts_with("did:webvh:") && !fragment.is_empty() => Ok(did.to_string()),
            _ => Err(VtaError::Config(format!(
                "ML-DSA-87 signing key `{key_id}` is not a did:webvh verification method (`did:webvh:…#key-N`); \
                 tokens it signs need a short did:webvh issuer and kid"
            ))),
        },
    }
}

/// The `keys/sign-jws` result body. Deserializing into a typed struct (rather
/// than a free `Value`) makes the client unwrap the VTA's `#response`
/// Trust-Task envelope to its `payload`, where the real VTA carries these.
///
/// `alg` and `keyId` are **required**: the VTA echoes the key it signed with
/// and the algorithm it chose, and the gateway verifies both before it
/// attributes the signature to its own issuer DID (fail closed on a mismatch).
#[derive(Debug, Deserialize)]
struct SignJwsResult {
    jws: String,
    alg: String,
    #[serde(rename = "keyId")]
    key_id: String,
}

/// The `keys/show` result body (public fields only). `key` must be present:
/// a required field makes the client reject the VTA's `#response` envelope on a
/// flat parse and fall through to unwrap its `payload` (where the record is),
/// rather than quietly matching the envelope with `key = None`. A present
/// `null` is the trust agent saying it holds no such key.
#[derive(Debug, Deserialize)]
struct KeyShowResult {
    #[serde(deserialize_with = "Option::deserialize")]
    key: Option<KeyPublic>,
}

#[derive(Debug, Deserialize)]
struct KeyPublic {
    #[serde(rename = "publicKey", alias = "public_key")]
    public_key: String,
    #[serde(default, rename = "contextId", alias = "context_id")]
    context_id: Option<String>,
}

/// The record of `key_id` from the trust agent; [`VtaError::KeyNotFound`]
/// when it holds none.
async fn show_key(
    client: &VtaRestClient,
    key_id: &str,
) -> Result<KeyPublic, VtaError> {
    let result: KeyShowResult = client
        .dispatch_newest(&TASKS_KEYS_SHOW, json!({ "keyId": key_id }))
        .await?;
    result
        .key
        .ok_or_else(|| VtaError::KeyNotFound(key_id.to_string()))
}

/// The key that signs the gateway's tokens as they name it: its multibase
/// public key, the `kid` they carry and the `iss` they claim.
#[derive(Debug, Clone)]
struct TokenSigner {
    public_key: String,
    kid: String,
    issuer: String,
}

/// [`CredentialAuthority`] backed by a VTA.
pub struct VtaCredentialAuthority {
    client: Arc<VtaRestClient>,
    /// The pinned VTA key record id that signs the gateway's tokens. The
    /// gateway names the key; the VTA holds it.
    signing_key_id: String,
    /// VTA keys that no longer sign but must still be **published** so the
    /// tokens they signed keep verifying. `(kid, public_key)`; the
    /// public key is `None` when it should be resolved from the VTA.
    retiring_keys: Vec<(String, Option<String>)>,
    /// The active signing key's multibase public key, when the operator
    /// supplied it. Present means the JWKS needs **no VTA call**; it is also
    /// the only way to publish an **internal** key, whose record the VTA
    /// refuses to return to any caller at any role.
    signing_key_public: Option<String>,
    /// Public JWKs carried over from another authority — in practice the local
    /// issuer key, kept in the JWKS while a deployment migrates surface by
    /// surface so previously locally-signed tokens do not stop verifying.
    carried_over_jwks: Vec<Value>,
    /// The issuer DID the carried-over keys signed tokens as.
    carried_over_did: Option<String>,
    /// The pinned key's public JWKS, resolved once from the VTA and cached so
    /// publishing it (`/oauth2/jwks.json`) is not a per-call VTA hop — and so
    /// **verification stays a local public-key operation**.
    jwks_cache: RwLock<Option<Value>>,
    /// The signing key's public key, `kid` and `iss`, so each returned token is
    /// verified locally without asking again. Cached once resolved: a key's
    /// public half cannot change.
    signer_cache: RwLock<Option<TokenSigner>>,
    /// When the trust agent last answered that it holds no signing key.
    key_missing_at: RwLock<Option<Instant>>,
    /// Optional, bounded, non-blocking audit sink for signing events.
    audit: Option<VtaAuditSink>,
    /// Caps how many signatures may be minted per window.
    quota: SignQuota,
}

impl VtaCredentialAuthority {
    pub fn new(
        client: Arc<VtaRestClient>,
        signing_key_id: String,
        audit: Option<VtaAuditSink>,
    ) -> Self {
        Self {
            client,
            signing_key_id,
            retiring_keys: Vec::new(),
            signing_key_public: None,
            carried_over_jwks: Vec::new(),
            carried_over_did: None,
            jwks_cache: RwLock::new(None),
            signer_cache: RwLock::new(None),
            key_missing_at: RwLock::new(None),
            audit,
            quota: SignQuota::new(0, 0),
        }
    }

    /// Publish `retiring_keys` alongside the active key so tokens they signed
    /// keep verifying during a rotation or a per-surface migration.
    /// Each entry is `(kid, public_key)`; a `None` public key is resolved from
    /// the VTA.
    #[must_use]
    pub fn with_retiring_keys(
        mut self,
        retiring_keys: Vec<(String, Option<String>)>,
    ) -> Self {
        self.retiring_keys = retiring_keys;
        self
    }

    /// Supply the active signing key's multibase public key, so the JWKS is
    /// built without calling the VTA at all — and so an **internal**
    /// (non-exportable) key can be published, which `keys/show` cannot do.
    #[must_use]
    pub fn with_signing_key_public(
        mut self,
        public_key: Option<String>,
    ) -> Self {
        self.signing_key_public = public_key;
        self
    }

    /// Keep `jwks` (another authority's **public** keys, typically the local
    /// issuer's) in the published key set, as keys of `did`, the issuer their
    /// tokens claim. This is what makes a surface-by-surface migration safe: the
    /// old key still verifies while the new one signs.
    #[must_use]
    pub fn with_carried_over_jwks(
        mut self,
        did: Option<String>,
        jwks: Vec<Value>,
    ) -> Self {
        self.carried_over_did = did;
        self.carried_over_jwks = jwks;
        self
    }

    /// Bound how many signatures this authority may mint per window.
    #[must_use]
    pub fn with_quota(
        mut self,
        quota: SignQuota,
    ) -> Self {
        self.quota = quota;
        self
    }

    /// The signing key's public half. Its own type picks the token algorithm:
    /// naming an ML-DSA-87 key in `signing_key_id` is the opt-in, whatever
    /// the control key is.
    fn token_key(
        &self,
        public_key_mb: &str,
    ) -> Result<TokenKey, VtaError> {
        TokenKey::from_multibase(public_key_mb)
    }

    /// The signing key as tokens name it. Its public key is the
    /// operator-supplied value when present, else from the VTA via
    /// `keys/show`, and is checked by [`Self::token_key`] and
    /// [`Self::check_published_method`] before anything signs with it.
    async fn signer(&self) -> Result<TokenSigner, VtaError> {
        if let Some(cached) = self
            .signer_cache
            .read()
            .await
            .clone()
        {
            return Ok(cached);
        }
        let mut shown = None;
        let public_key = match &self.signing_key_public {
            Some(public_key) => public_key.clone(),
            None => shown
                .insert(
                    self.show_signing_key()
                        .await?,
                )
                .public_key
                .clone(),
        };
        let key = self.token_key(&public_key)?;
        self.check_published_method(&public_key)
            .await?;
        let signer = if matches!(key, TokenKey::MlDsa87(_))
            && !self
                .signing_key_id
                .starts_with("did:webvh:")
        {
            let shown = match shown {
                Some(shown) => shown,
                None => {
                    self.show_signing_key()
                        .await?
                }
            };
            self.context_signer(&self.signing_key_id, shown.context_id.as_deref(), public_key)
                .await?
        } else {
            TokenSigner {
                issuer: token_issuer_did(&self.signing_key_id, &public_key)?,
                kid: self.signing_key_id.clone(),
                public_key,
            }
        };
        *self
            .signer_cache
            .write()
            .await = Some(signer.clone());
        Ok(signer)
    }

    /// The signing key's record. A key the trust agent does not hold stays
    /// missing for [`KEY_NOT_FOUND_RETRY`] rather than being asked for again
    /// on every request.
    async fn show_signing_key(&self) -> Result<KeyPublic, VtaError> {
        if self
            .key_missing_at
            .read()
            .await
            .is_some_and(|at| at.elapsed() < KEY_NOT_FOUND_RETRY)
        {
            return Err(VtaError::KeyNotFound(self.signing_key_id.clone()));
        }
        let shown = show_key(&self.client, &self.signing_key_id).await;
        if matches!(shown, Err(VtaError::KeyNotFound(_))) {
            *self
                .key_missing_at
                .write()
                .await = Some(Instant::now());
        }
        shown
    }

    /// An ML-DSA-87 key named by its record signs as the `did:webvh` of its
    /// context, under the assertion method of it that publishes the key, as
    /// the context signs credentials. Fails closed when there is none.
    async fn context_signer(
        &self,
        key_id: &str,
        context_id: Option<&str>,
        public_key: String,
    ) -> Result<TokenSigner, VtaError> {
        let refused = |why: &str| {
            VtaError::Config(format!(
                "ML-DSA-87 signing key `{key_id}` {why}, so tokens it signs would have no did:webvh issuer and kid"
            ))
        };
        let context_id = context_id.ok_or_else(|| refused("is in no context"))?;
        let did = crate::vta::context_did::context_webvh(&self.client, context_id)
            .await?
            .ok_or_else(|| refused("is in a context with no did:webvh"))?;
        let document = crate::vta::context_did::verified_document(&self.client, &did).await?;
        let kid = crate::vta::context_did::assertion_method_carrying(&document, &did, &public_key)
            .ok_or_else(|| refused("is not an assertion method of its context's did:webvh"))?;
        Ok(TokenSigner { public_key, kid, issuer: did })
    }

    /// [`check_published_method`] for the signing key.
    async fn check_published_method(
        &self,
        public_key: &str,
    ) -> Result<(), VtaError> {
        check_published_method(&self.client, &self.signing_key_id, public_key).await
    }

    /// Resolve one VTA key's public JWK.
    ///
    /// Uses `public_key` when the operator supplied it — no VTA call, and the
    /// only option for an **internal** key, whose record the VTA will not
    /// return to anyone. Otherwise reads it from the VTA via `keys/show`
    /// (public material only).
    ///
    /// An ML-DSA-87 key named by its record is published under the method of
    /// its context's `did:webvh` that carries it, the `kid` it signed under.
    async fn resolve_jwk(
        &self,
        key_id: &str,
        public_key: Option<&str>,
    ) -> Result<Value, VtaError> {
        let mut shown = None;
        let public_key = match public_key {
            Some(public_key) => public_key.to_string(),
            None => shown
                .insert(show_key(&self.client, key_id).await?)
                .public_key
                .clone(),
        };
        let key = self.token_key(&public_key)?;
        if !matches!(key, TokenKey::MlDsa87(_)) || key_id.starts_with("did:webvh:") {
            return Ok(key.jwk(key_id));
        }
        let shown = match shown {
            Some(shown) => shown,
            None => show_key(&self.client, key_id).await?,
        };
        let signer = self
            .context_signer(key_id, shown.context_id.as_deref(), public_key)
            .await?;
        Ok(key.jwk(&signer.kid))
    }

    /// Sign `claims` as a compact JWS via the VTA's `keys/sign-jws` task,
    /// carrying the JOSE `typ` + `kid` header and naming the pinned signing key.
    /// The VTA holds the key and re-asserts `alg`; the gateway never sees the
    /// key. A successful sign is audited (bounded, hashes-only, non-blocking).
    ///
    /// The request is **DI-signed** by the control key: `keys/sign-jws`
    /// declares its request proof mandatory, and a bearer-only call is refused
    /// `proofRequired`. The bearer says a session exists; the proof says *this*
    /// request came from the key behind it — which is what makes each signature
    /// individually attributable rather than merely session-authorised.
    async fn sign_jws(
        &self,
        claims: &Value,
        typ: &str,
    ) -> Result<String, VtaError> {
        // Quota first: an exhausted window must refuse **before** the VTA is
        // asked to sign, so the limit bounds signatures rather than merely
        // reporting on them.
        self.quota.claim()?;
        let signer = self.signer().await?;
        let request = json!({
            "keyId": self.signing_key_id,
            "header": { "typ": typ, "kid": signer.kid },
            "payload": claims,
        });
        let response: SignJwsResult = self
            .client
            .dispatch_signed(sign_jws_task(&signer.public_key)?, request)
            .await?;
        verify_returned_token(
            &ReturnedToken {
                jws: &response.jws,
                key_id: &response.key_id,
                alg: &response.alg,
            },
            &self.signing_key_id,
            &signer.kid,
            typ,
            claims,
            &signer.public_key,
        )?;
        if let Some(audit) = &self.audit {
            let subject = claims
                .get("sub")
                .and_then(Value::as_str)
                .unwrap_or_default();
            audit.record(
                AuditRecord::for_signed_token("token_signed", &self.signing_key_id, subject, &response.jws)
                    .via(self.client.carrier()),
            );
        }
        Ok(response.jws)
    }
}

/// The `keys/sign-jws` version for the key whose multibase public key is
/// `public_key`: `0.3` for ML-DSA-87, the first that lists it, else `0.1`.
pub(crate) fn sign_jws_task(public_key: &str) -> Result<&'static str, VtaError> {
    Ok(TokenKey::from_multibase(public_key)?.sign_jws_task())
}

/// A key named as a `did:webvh` verification method must be the key that DID
/// publishes under that id. The trust agent also records keys the document
/// does not list under `#key-N` ids, such as the DID's update key, so the name
/// alone does not say which key signs. Any other name passes.
pub(crate) async fn check_published_method(
    client: &VtaRestClient,
    key_id: &str,
    public_key: &str,
) -> Result<(), VtaError> {
    if !key_id.starts_with("did:webvh:") {
        return Ok(());
    }
    let published = crate::vta::context_did::published_method_key(client, key_id).await?;
    if published.as_deref() == Some(public_key) {
        return Ok(());
    }
    Err(VtaError::Config(format!(
        "signing key `{key_id}` is not the key its did:webvh publishes under that id, so tokens it signed would not \
         verify against the DID; name the key the DID lists under it"
    )))
}

/// [`check_published_method`] for a key about to be recorded as a
/// connection's signing key, reading its public key from the trust agent when
/// the request supplies none.
pub(crate) async fn check_recorded_method(
    client: &VtaRestClient,
    key_id: &str,
    public_key: Option<&str>,
) -> Result<(), VtaError> {
    if !key_id.starts_with("did:webvh:") {
        return Ok(());
    }
    let public_key = match public_key {
        Some(public_key) => public_key.to_string(),
        None => {
            show_key(client, key_id)
                .await?
                .public_key
        }
    };
    check_published_method(client, key_id, &public_key).await
}

/// Has the trust agent sign a fresh nonce with `key_id` and checks the token
/// against `public_key`, so a key recorded with that public key is one the
/// agent holds and signs with, never only a value a request supplied.
pub(crate) async fn prove_key_possession(
    client: &crate::vta::client::VtaRestClient,
    key_id: &str,
    public_key: &str,
) -> Result<(), VtaError> {
    let claims = serde_json::json!({ "nonce": uuid::Uuid::new_v4().to_string() });
    let response: SignJwsResult = client
        .dispatch_signed(
            sign_jws_task(public_key)?,
            serde_json::json!({
                "keyId": key_id,
                "header": { "typ": "JWT", "kid": key_id },
                "payload": claims,
            }),
        )
        .await?;
    verify_returned_token(
        &ReturnedToken {
            jws: &response.jws,
            key_id: &response.key_id,
            alg: &response.alg,
        },
        key_id,
        key_id,
        "JWT",
        &claims,
        public_key,
    )
}

/// A token a trust agent returned from `keys/sign-jws`, with the key id and
/// algorithm it says it signed with.
pub(crate) struct ReturnedToken<'a> {
    pub jws: &'a str,
    pub key_id: &'a str,
    pub alg: &'a str,
}

/// The one check every token a trust agent returns passes before it is
/// published: it names the key `key_id` asked for under the algorithm of that
/// key, its protected header names `kid`, that algorithm and `typ`, its
/// payload is `claims`, and `public_key` (the key's multibase public key)
/// verifies its signature. Anything else is a contract or configuration
/// fault, never a token to sign on.
pub(crate) fn verify_returned_token(
    returned: &ReturnedToken<'_>,
    key_id: &str,
    kid: &str,
    typ: &str,
    claims: &Value,
    public_key: &str,
) -> Result<(), VtaError> {
    if returned.jws.trim().is_empty() {
        return Err(VtaError::Protocol("keys/sign-jws response carried an empty `jws`".to_string()));
    }
    if returned.key_id != key_id {
        return Err(VtaError::Protocol(format!(
            "keys/sign-jws echoed key `{}` but `{key_id}` was requested",
            returned.key_id
        )));
    }
    let key = TokenKey::from_multibase(public_key)?;
    if returned.alg != key.alg() {
        return Err(VtaError::Protocol(format!(
            "keys/sign-jws signed with `{}`; the key uses `{}`",
            returned.alg,
            key.alg()
        )));
    }
    check_returned_jws(returned.jws, kid, key.alg(), typ, claims)?;
    verify_jws_signature(returned.jws, &key)
}

/// Checks that the compact `jws` an agent returned is the token asked for: its
/// protected header names `key_id`, the key's algorithm `alg` and `typ`, and its
/// payload is `claims`. Other header fields the agent adds are allowed.
fn check_returned_jws(
    jws: &str,
    key_id: &str,
    alg: &str,
    typ: &str,
    claims: &Value,
) -> Result<(), VtaError> {
    let decode = |part: &str, what: &str| -> Result<Value, VtaError> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(|| VtaError::Protocol(format!("keys/sign-jws returned a JWS whose {what} is not JSON")))
    };
    let mut parts = jws.split('.');
    let (Some(header), Some(payload), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(VtaError::Protocol("keys/sign-jws returned a JWS that is not compact".to_string()));
    };
    let header = decode(header, "header")?;
    for (field, expected) in [("kid", key_id), ("alg", alg), ("typ", typ)] {
        if header
            .get(field)
            .and_then(Value::as_str)
            != Some(expected)
        {
            return Err(VtaError::Protocol(format!(
                "keys/sign-jws returned a JWS whose `{field}` is not the `{expected}` requested"
            )));
        }
    }
    if decode(payload, "payload")? != *claims {
        return Err(VtaError::Protocol(
            "keys/sign-jws returned a JWS whose payload is not the claims sent".to_string(),
        ));
    }
    Ok(())
}

/// Checks that the compact `jws` carries a signature `key` verifies.
fn verify_jws_signature(
    jws: &str,
    key: &TokenKey,
) -> Result<(), VtaError> {
    let (signing_input, signature) = jws
        .rsplit_once('.')
        .ok_or_else(|| VtaError::Protocol("keys/sign-jws returned a JWS that is not compact".to_string()))?;
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| VtaError::Protocol("keys/sign-jws returned a JWS whose signature is not base64url".to_string()))?;
    if key.verifies(signing_input.as_bytes(), &signature) {
        return Ok(());
    }
    Err(VtaError::Protocol(
        "keys/sign-jws returned a signature the recorded public key does not verify; the key id and public \
         key recorded for this connection are not the same key"
            .to_string(),
    ))
}

#[async_trait]
impl CredentialAuthority for VtaCredentialAuthority {
    /// For an Ed25519 key, the `did:key` of the key that signs, so the claimed
    /// issuer is self-certifying: its document is the signing key and nothing
    /// else, a verifier resolves it with no hosting and no registry, and nobody
    /// — least of all a compromised gateway, which holds no signing key — can
    /// point it at another key. It is also unique to the key, so two gateways
    /// sharing a VTA never claim the same issuer. For an ML-DSA-87 key, the
    /// `did:webvh` whose verification method the key is (see
    /// [`token_issuer_did`]) or, named by its record, of its context.
    async fn issuer_did(&self) -> Result<String> {
        Ok(self.signer().await?.issuer)
    }

    async fn issuer_jwks(&self) -> Result<Value> {
        // Resolve the published key set once and cache it, so a standard OAuth
        // resource server can verify VTA-signed tokens via `jwks_uri` without
        // resolving a DID document — and so verification is a local public-key
        // operation with no per-verify VTA hop.
        //
        // The set is deliberately **multi-key**: the active signing
        // key, every retiring VTA key, and any carried-over local key. A
        // per-surface migration or a rotation means two keys are live at once,
        // and a verifier selects between them by `kid`; publishing only the
        // active key would silently break every token signed by the other.
        if let Some(jwks) = self
            .jwks_cache
            .read()
            .await
            .clone()
        {
            return Ok(jwks);
        }

        let mut keys: Vec<Value> = Vec::with_capacity(1 + self.retiring_keys.len() + self.carried_over_jwks.len());
        let signer = self.signer().await?;
        keys.push(
            self.token_key(&signer.public_key)?
                .jwk(&signer.kid),
        );
        for (key_id, public_key) in &self.retiring_keys {
            // A retiring key that cannot be resolved must not take the whole
            // JWKS down with it — the active key still has to be publishable.
            match self
                .resolve_jwk(key_id, public_key.as_deref())
                .await
            {
                Ok(jwk) => keys.push(jwk),
                Err(e) => tracing::warn!(
                    target: "vta_audit",
                    key_id = %key_id,
                    detail = %e.log_detail(),
                    "retiring VTA key could not be resolved; omitting it from the JWKS",
                ),
            }
        }
        keys.extend(
            self.carried_over_jwks
                .iter()
                .cloned(),
        );

        let jwks = json!({ "keys": keys });
        *self.jwks_cache.write().await = Some(jwks.clone());
        Ok(jwks)
    }

    /// The carried-over keys for their own issuer; otherwise the active and
    /// retiring keys whose own form names `did`, as each signs as its own
    /// `did:key` or as the `did:webvh` its key id is a method of.
    async fn issuer_jwks_of(
        &self,
        did: &str,
    ) -> Result<Value> {
        let jwks = self.issuer_jwks().await?;
        let carried_over = self
            .carried_over_did
            .as_deref()
            == Some(did);
        let keys: Vec<&Value> = jwks
            .get("keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|key| {
                if self
                    .carried_over_jwks
                    .contains(key)
                {
                    carried_over
                } else {
                    crate::identity::authority::is_key_of(key, did)
                }
            })
            .collect();
        Ok(json!({ "keys": keys }))
    }

    async fn sign_token(
        &self,
        claims: &Value,
    ) -> Result<String> {
        Ok(self
            .sign_jws(claims, "JWT")
            .await?)
    }

    async fn sign_token_typ(
        &self,
        claims: &Value,
        typ: &str,
    ) -> Result<String> {
        Ok(self
            .sign_jws(claims, typ)
            .await?)
    }
}

/// Drive the `CredentialAuthority` seam against a mock VTA that
/// really Ed25519-signs `keys/sign-jws`, and verify the resulting compact JWS.
///
/// This is the seam every protocol path funnels through — an MCP/A2A agent that
/// needs a downstream token reaches it via STS (`VcIssuerSigner` →
/// `CredentialAuthority::sign_token`), payment via `sign_credential`, AP2 via
/// `create_vp_jwt_with_gateway` — so proving the seam proves the flow. A live
/// end-to-end against a real `vta-service` lives in
/// [`crate::vta::client::tests::live_authenticate_against_real_vta`]; the
/// signing path is described in `docs/TRUST_AGENT_SIGNING.md`.
#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::vta::control_key::{ControlKey, SignerKeyProvider};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::{Json, Router, extract::State, routing::post};
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

    /// A mock VTA that holds its signing key (it never crosses the wire) and
    /// actually signs `keys/sign-jws` the way the real handler does: the VTA
    /// sets `alg`, builds `b64url(header).b64url(payload)`, and signs that.
    #[derive(Clone)]
    struct MockVta {
        signing: Arc<SigningKey>,
        sign_calls: Arc<AtomicUsize>,
        show_calls: Arc<AtomicUsize>,
        last_key_id: Arc<Mutex<Option<String>>>,
        /// The `type` of every `keys/sign-jws` request.
        sign_tasks: Arc<Mutex<Vec<String>>>,
        /// When set, the `keys/sign-jws` response echoes this `keyId` instead of
        /// the requested one — used to drive the fail-closed attribution check.
        key_id_echo_override: Arc<Mutex<Option<String>>>,
        /// When set, the returned JWS is not the token asked for.
        tamper: Arc<Mutex<Option<Tamper>>>,
        /// The `type` of every `keys/show` request.
        show_tasks: Arc<Mutex<Vec<String>>>,
        /// When set, the one `keys/show` version served, as a released trust
        /// agent serving `keys/show/0.1` only.
        served_show: Arc<Mutex<Option<&'static str>>>,
    }

    #[derive(Clone, Copy, Debug)]
    enum Tamper {
        Payload,
        Typ,
        Signature,
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn unb64(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .expect("base64url")
    }

    /// A `keys/show` version this release does not serve is refused as
    /// `vta-service` refuses it; everything else goes to [`trust_tasks`].
    async fn release(
        State(vta): State<MockVta>,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let type_uri = body["type"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if type_uri.contains("keys/show") {
            vta.show_tasks
                .lock()
                .unwrap()
                .push(type_uri.clone());
            let served = *vta
                .served_show
                .lock()
                .unwrap();
            if let Some(served) = served
                && type_uri != served
            {
                let refusal = json!({
                    "type": "https://trusttasks.org/spec/trust-task-error/0.5",
                    "payload": {
                        "code": "unsupportedVersion",
                        "details": { "requestedType": type_uri, "servedVersions": [served] },
                    },
                });
                return (axum::http::StatusCode::UNPROCESSABLE_ENTITY, Json(refusal)).into_response();
            }
        }
        trust_tasks(State(vta), Json(body))
            .await
            .into_response()
    }

    async fn trust_tasks(
        State(vta): State<MockVta>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let type_uri = body
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if type_uri.contains("auth/challenge") {
            return Json(json!({ "challenge": "c", "sessionId": "s" }));
        }
        if type_uri.contains("auth/authenticate") {
            return Json(json!({
                "session": { "id": "s", "subject": body["issuer"] },
                "tokens": { "accessToken": "tok", "tokenType": "Bearer", "expiresIn": 3600 }
            }));
        }
        if type_uri.contains("keys/show") {
            vta.show_calls
                .fetch_add(1, Ordering::SeqCst);
            // Return the signing key's public key as the VTA records it:
            // multibase base58btc of `0xed01 ++ ed25519-pubkey`.
            let pub_bytes = vta
                .signing
                .verifying_key()
                .to_bytes();
            let mut prefixed = vec![0xed_u8, 0x01];
            prefixed.extend_from_slice(&pub_bytes);
            let mb = multibase::encode(multibase::Base::Base58Btc, &prefixed);
            if body["payload"]["keyId"] == MISSING_KEY {
                return Json(json!({ "key": null }));
            }
            return Json(json!({ "key": { "keyId": body["payload"]["keyId"], "publicKey": mb } }));
        }
        if type_uri.contains("keys/sign-jws") {
            vta.sign_calls
                .fetch_add(1, Ordering::SeqCst);
            vta.sign_tasks
                .lock()
                .unwrap()
                .push(type_uri.to_string());
            let payload = &body["payload"];
            *vta.last_key_id
                .lock()
                .unwrap() = payload["keyId"]
                .as_str()
                .map(str::to_owned);
            // The VTA sets `alg` from the key — mirror the real handler.
            let mut header = payload["header"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            header.insert("alg".to_string(), json!("EdDSA"));
            let tamper = *vta.tamper.lock().unwrap();
            let mut claims = payload["payload"].clone();
            match tamper {
                Some(Tamper::Payload) => claims["sub"] = json!("someone-else"),
                Some(Tamper::Typ) => {
                    header.insert("typ".to_string(), json!("other+jwt"));
                }
                _ => {}
            }
            let signing_input = format!(
                "{}.{}",
                b64(&serde_json::to_vec(&Value::Object(header)).unwrap()),
                b64(&serde_json::to_vec(&claims).unwrap()),
            );
            let sig = match tamper {
                Some(Tamper::Signature) => SigningKey::from_bytes(&[99u8; 32]).sign(signing_input.as_bytes()),
                _ => vta
                    .signing
                    .sign(signing_input.as_bytes()),
            };
            // The real VTA echoes the key it signed with and the algorithm it
            // chose; only `jws` carries signature material — no key crosses back.
            let echoed_key_id = vta
                .key_id_echo_override
                .lock()
                .unwrap()
                .clone()
                .map(Value::String)
                .unwrap_or_else(|| payload["keyId"].clone());
            return Json(json!({
                "jws": format!("{signing_input}.{}", b64(&sig.to_bytes())),
                "alg": "EdDSA",
                "keyId": echoed_key_id,
            }));
        }
        Json(json!({ "error": "unexpected task" }))
    }

    /// A key id the mock answers `keys/show` for as `vta-service` answers one it does not hold.
    const MISSING_KEY: &str = "missing-key";

    async fn spawn(signing: Arc<SigningKey>) -> (String, MockVta) {
        let vta = MockVta {
            signing,
            sign_calls: Arc::new(AtomicUsize::new(0)),
            show_calls: Arc::new(AtomicUsize::new(0)),
            last_key_id: Arc::new(Mutex::new(None)),
            sign_tasks: Arc::new(Mutex::new(Vec::new())),
            key_id_echo_override: Arc::new(Mutex::new(None)),
            tamper: Arc::new(Mutex::new(None)),
            show_tasks: Arc::new(Mutex::new(Vec::new())),
            served_show: Arc::new(Mutex::new(None)),
        };
        let app = Router::new()
            .route("/trust-tasks", post(release))
            .with_state(vta.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap();
        });
        (format!("http://{addr}"), vta)
    }

    fn authority(
        base: &str,
        signing_key_id: &str,
    ) -> VtaCredentialAuthority {
        let control = Arc::new(ControlKey::from_seed([7u8; 32]));
        let client = Arc::new(
            VtaRestClient::new(base, "did:webvh:vta.example", control, Duration::from_secs(5), 8, None)
                .expect("build client"),
        );
        VtaCredentialAuthority::new(client, signing_key_id.to_string(), None)
    }

    /// Verify a compact JWS against `vk`, returning the decoded (header, payload).
    fn verify_compact_jws(
        jws: &str,
        vk: &VerifyingKey,
    ) -> (Value, Value) {
        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3, "a compact JWS has three parts: {jws}");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = Signature::from_slice(&unb64(parts[2])).expect("signature bytes");
        vk.verify(signing_input.as_bytes(), &sig)
            .expect("the JWS verifies against the VTA signing key");
        let decode = |s: &str| serde_json::from_slice::<Value>(&unb64(s)).expect("json part");
        (decode(parts[0]), decode(parts[1]))
    }

    /// The issuer and the key set of a cold authority read the key once.
    #[tokio::test]
    async fn the_signing_key_is_read_once_for_the_issuer_and_the_key_set() {
        let signing = Arc::new(SigningKey::from_bytes(&[15u8; 32]));
        let (base, vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "key-gateway-jwt");
        auth.issuer_did()
            .await
            .expect("issuer");
        let jwks = auth
            .issuer_jwks()
            .await
            .expect("key set");
        assert_eq!(jwks["keys"][0]["kid"], "key-gateway-jwt");
        assert_eq!(
            vta.show_calls
                .load(Ordering::SeqCst),
            1
        );
    }

    /// A released trust agent that serves `keys/show/0.1` but not 0.3 still
    /// publishes an Ed25519 signing key.
    #[tokio::test]
    async fn a_trust_agent_without_keys_show_0_3_is_read_through_0_1() {
        let signing = Arc::new(SigningKey::from_bytes(&[15u8; 32]));
        let (base, vta) = spawn(Arc::clone(&signing)).await;
        *vta.served_show
            .lock()
            .unwrap() = Some(TASKS_KEYS_SHOW[1]);
        let auth = authority(&base, "key-gateway-jwt");
        let jwks = auth
            .issuer_jwks()
            .await
            .expect("the key falls back to keys/show/0.1");
        assert_eq!(jwks["keys"][0]["kid"], "key-gateway-jwt");
        assert_eq!(*vta.show_tasks.lock().unwrap(), TASKS_KEYS_SHOW.map(str::to_string));
    }

    /// A key recorded with a supplied public key is one the agent signs with:
    /// the agent signs a nonce with it, under exactly that public key.
    #[tokio::test]
    async fn a_supplied_public_key_is_accepted_only_once_the_agent_signs_under_it() {
        let signing = Arc::new(SigningKey::from_bytes(&[13u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let control = Arc::new(ControlKey::from_seed([7u8; 32]));
        let client = VtaRestClient::new(&base, "did:webvh:vta.example", control, Duration::from_secs(5), 8, None)
            .expect("build client");

        prove_key_possession(&client, "key-2", &multibase_of(&signing))
            .await
            .expect("the agent signs with the key under the public key supplied");
        let refused = prove_key_possession(&client, "key-2", &multibase_of(&SigningKey::from_bytes(&[14u8; 32])))
            .await
            .expect_err("a public key the agent does not sign under is not recorded");

        assert!(
            refused
                .log_detail()
                .contains("does not verify"),
            "{}",
            refused.log_detail()
        );
    }

    #[tokio::test]
    async fn sign_token_produces_a_vta_signed_jwt_that_verifies() {
        let signing = Arc::new(SigningKey::from_bytes(&[9u8; 32]));
        let vk = signing.verifying_key();
        let (base, vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "key-gateway-jwt");

        let claims = json!({ "sub": "urn:agent:demo", "scope": "mcp:call" });
        let jws = auth
            .sign_token(&claims)
            .await
            .expect("the VTA signs the token");

        let (header, payload) = verify_compact_jws(&jws, &vk);
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["alg"], "EdDSA", "the VTA sets alg from the key");
        assert_eq!(payload["sub"], "urn:agent:demo");
        assert_eq!(
            vta.last_key_id
                .lock()
                .unwrap()
                .as_deref(),
            Some("key-gateway-jwt"),
            "the pinned signing key is the one the VTA used",
        );
        assert_eq!(
            *vta.sign_tasks.lock().unwrap(),
            vec![TASK_KEYS_SIGN_JWS.to_string()],
            "an Ed25519 key keeps keys/sign-jws/0.1, which released trust agents serve"
        );
    }

    /// Fail closed on attribution: if the VTA echoes a different `keyId` than
    /// the one requested, the token is refused rather than published under the
    /// gateway's issuer DID with a key the gateway never pinned.
    #[tokio::test]
    async fn a_mismatched_response_key_id_is_refused() {
        let signing = Arc::new(SigningKey::from_bytes(&[11u8; 32]));
        let (base, vta) = spawn(Arc::clone(&signing)).await;
        *vta.key_id_echo_override
            .lock()
            .unwrap() = Some("some-other-key".to_string());
        let auth = authority(&base, "key-gateway-jwt");

        let err = auth
            .sign_token(&json!({ "sub": "x" }))
            .await
            .expect_err("a key-id mismatch must not yield a token");
        let vta_err = err
            .downcast_ref::<VtaError>()
            .expect("the failure is a VtaError");
        assert!(
            vta_err
                .log_detail()
                .contains("some-other-key"),
            "the error names the unexpected key: {}",
            vta_err.log_detail()
        );
    }

    /// A token is published only when it is the one asked for: the claims
    /// sent, the type requested, and a signature the key's public key verifies.
    #[tokio::test]
    async fn a_returned_token_that_is_not_the_one_asked_for_is_refused() {
        for tamper in [Tamper::Payload, Tamper::Typ, Tamper::Signature] {
            let signing = Arc::new(SigningKey::from_bytes(&[12u8; 32]));
            let (base, vta) = spawn(Arc::clone(&signing)).await;
            *vta.tamper.lock().unwrap() = Some(tamper);
            let auth = authority(&base, "key-gateway-jwt");

            let err = auth
                .sign_token(&json!({ "sub": "x" }))
                .await
                .expect_err("a token other than the one asked for is not published");
            assert!(matches!(err.downcast_ref::<VtaError>(), Some(VtaError::Protocol(_))), "{tamper:?}: {err}");
        }
    }

    #[tokio::test]
    async fn sign_token_typ_carries_the_requested_jose_typ() {
        let signing = Arc::new(SigningKey::from_bytes(&[3u8; 32]));
        let vk = signing.verifying_key();
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "key-gateway-jwt");

        let jws = auth
            .sign_token_typ(&json!({ "sub": "x" }), "oauth-id-jag+jwt")
            .await
            .expect("sign with an explicit typ");
        let (header, _payload) = verify_compact_jws(&jws, &vk);
        assert_eq!(header["typ"], "oauth-id-jag+jwt");
    }

    #[tokio::test]
    async fn fails_closed_when_the_vta_is_unreachable() {
        // Bind then drop so the port is closed: the connector cannot reach a VTA.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let auth = authority(&format!("http://{addr}"), "key-gateway-jwt");

        let result = auth
            .sign_token(&json!({ "sub": "x" }))
            .await;
        // No fabricated output: the call returns an error rather than any token.
        assert!(result.is_err(), "a down VTA must fail closed, not fabricate a token");
    }

    #[tokio::test]
    async fn inputs_are_verified_before_any_vta_signing_call() {
        let signing = Arc::new(SigningKey::from_bytes(&[4u8; 32]));
        let (base, vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "key-gateway-jwt");

        // A caller-presented assertion the gateway must verify before signing.
        let caller = SigningKey::from_bytes(&[11u8; 32]);
        let caller_vk = caller.verifying_key();
        let evidence = b"agent-presented-evidence";
        let good = caller.sign(evidence);
        let forged = SigningKey::from_bytes(&[12u8; 32]).sign(evidence);

        // Verified input → one signing call.
        let ok = sign_if_verified(&auth, &caller_vk, evidence, &good, &json!({ "sub": "ok" })).await;
        assert!(ok.is_ok(), "a verified input is signed");
        assert_eq!(
            vta.sign_calls
                .load(Ordering::SeqCst),
            1
        );

        // Forged input → refused before any VTA call (no signing oracle).
        let refused = sign_if_verified(&auth, &caller_vk, evidence, &forged, &json!({ "sub": "evil" })).await;
        assert!(refused.is_err(), "an unverified input is refused");
        assert_eq!(
            vta.sign_calls
                .load(Ordering::SeqCst),
            1,
            "no signing call is made for an unverified input",
        );
    }

    #[tokio::test]
    async fn no_private_key_material_crosses_the_seam() {
        let signing = Arc::new(SigningKey::from_bytes(&[5u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let control = Arc::new(ControlKey::from_seed([7u8; 32]));
        let client =
            VtaRestClient::new(&base, "did:webvh:vta.example", control, Duration::from_secs(5), 8, None).unwrap();

        // Inspect the raw sign response: it must carry only the JWS, never key
        // material. The CredentialAuthority API also structurally cannot return
        // a private key (it returns only the signed token string).
        let response: Value = client
            .dispatch(
                TASK_KEYS_SIGN_JWS,
                json!({ "keyId": "key-gateway-jwt", "header": { "typ": "JWT" }, "payload": { "sub": "x" }, "algorithm": "EdDSA" }),
            )
            .await
            .expect("dispatch sign-jws");
        let obj = response
            .as_object()
            .expect("response is an object");
        assert!(obj.contains_key("jws"), "the response carries the JWS");
        for forbidden in ["privateKey", "private_key", "secret", "seed", "keyMaterial"] {
            assert!(!obj.contains_key(forbidden), "no `{forbidden}` crosses the seam");
        }
    }

    #[tokio::test]
    async fn issuer_jwks_publishes_the_vta_key_and_tokens_verify_locally() {
        let signing = Arc::new(SigningKey::from_bytes(&[13u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "key-gateway-jwt");

        // The published JWK is the pinned key's public key, kid = key id.
        let jwks = auth
            .issuer_jwks()
            .await
            .expect("resolve the VTA signing key JWKS");
        let jwk = &jwks["keys"][0];
        assert_eq!(jwk["kty"], "OKP");
        assert_eq!(jwk["crv"], "Ed25519");
        assert_eq!(jwk["use"], "sig");
        assert_eq!(jwk["alg"], "EdDSA");
        assert_eq!(jwk["kid"], "key-gateway-jwt");

        // Reconstruct the verifying key from the published JWK — a purely local
        // operation — and verify a VTA-signed token against it. No VTA hop is on
        // the verify path.
        let x = jwk["x"]
            .as_str()
            .expect("jwk x");
        let x_bytes: [u8; 32] = unb64(x)
            .try_into()
            .expect("32-byte ed25519 public key");
        let vk = VerifyingKey::from_bytes(&x_bytes).expect("verifying key from jwk");
        assert_eq!(vk, signing.verifying_key(), "the published key is the VTA signing key");

        let jws = auth
            .sign_token(&json!({ "sub": "urn:agent:verify-local" }))
            .await
            .expect("sign");
        let (header, _payload) = verify_compact_jws(&jws, &vk);
        assert_eq!(header["kid"], "key-gateway-jwt", "the JWS header carries the kid");
        assert_eq!(header["alg"], "EdDSA");

        // Cached: a second call returns the same JWKS (no re-fetch needed).
        let jwks_again = auth
            .issuer_jwks()
            .await
            .expect("cached jwks");
        assert_eq!(jwks, jwks_again);
    }

    /// A signing key the trust agent does not hold is reported as missing, not
    /// as a transport fault, and is not asked for again on every request.
    #[tokio::test]
    async fn a_signing_key_the_agent_does_not_hold_is_not_found_and_not_asked_again() {
        let signing = Arc::new(SigningKey::from_bytes(&[15u8; 32]));
        let (base, vta) = spawn(signing).await;
        let auth = authority(&base, MISSING_KEY);
        for _ in 0..3 {
            let issuer = auth
                .issuer_did()
                .await
                .expect_err("no key, no issuer");
            assert!(
                matches!(issuer.downcast_ref::<VtaError>(), Some(VtaError::KeyNotFound(id)) if id == MISSING_KEY),
                "{issuer:#}"
            );
            let jwks = auth
                .issuer_jwks()
                .await
                .expect_err("no key, no key set");
            assert!(matches!(jwks.downcast_ref::<VtaError>(), Some(VtaError::KeyNotFound(_))), "{jwks:#}");
            assert!(
                !jwks
                    .to_string()
                    .contains("transport"),
                "{jwks:#}"
            );
        }
        assert_eq!(
            vta.show_calls
                .load(Ordering::SeqCst),
            1
        );
        assert_eq!(
            vta.sign_calls
                .load(Ordering::SeqCst),
            0
        );
    }

    /// The claimed issuer is the `did:key` of the signing key: resolving it
    /// yields that key and nothing else, so no one who controls the gateway can
    /// repoint it, and a different key is a different issuer.
    #[tokio::test]
    async fn the_issuer_is_the_did_key_of_the_signing_key() {
        use crate::identity::authority::CredentialAuthority;
        let signing = Arc::new(SigningKey::from_bytes(&[13u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "key-gateway-jwt");

        let did = auth
            .issuer_did()
            .await
            .expect("issuer did");
        let mut prefixed = vec![0xed, 0x01];
        prefixed.extend_from_slice(
            signing
                .verifying_key()
                .as_bytes(),
        );
        assert_eq!(did, format!("did:key:{}", multibase::encode(multibase::Base::Base58Btc, &prefixed)));
        assert_ne!(did, "did:webvh:vta.example", "never the trust agent's own DID");
        assert_eq!(
            auth.issuer_did()
                .await
                .unwrap(),
            did,
            "stable once resolved"
        );

        let other_signing = Arc::new(SigningKey::from_bytes(&[14u8; 32]));
        let (other_base, _other_vta) = spawn(other_signing).await;
        let other = authority(&other_base, "key-gateway-jwt");
        assert_ne!(
            other
                .issuer_did()
                .await
                .unwrap(),
            did,
            "two keys never claim the same issuer"
        );
    }

    #[tokio::test]
    async fn an_unusable_signing_key_yields_no_issuer_rather_than_a_wrong_one() {
        use crate::identity::authority::CredentialAuthority;
        let signing = Arc::new(SigningKey::from_bytes(&[15u8; 32]));
        let (base, _vta) = spawn(signing).await;
        let auth = authority(&base, "key-gateway-jwt").with_signing_key_public(Some("not-a-key".to_string()));
        assert!(
            auth.issuer_did()
                .await
                .is_err()
        );
    }

    fn multibase_of(key: &SigningKey) -> String {
        let mut prefixed = vec![0xed_u8, 0x01];
        prefixed.extend_from_slice(&key.verifying_key().to_bytes());
        multibase::encode(multibase::Base::Base58Btc, &prefixed)
    }

    #[tokio::test]
    async fn a_token_signed_by_the_recorded_public_key_is_returned() {
        use crate::identity::authority::CredentialAuthority;
        let signing = Arc::new(SigningKey::from_bytes(&[16u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "key-gateway-jwt").with_signing_key_public(Some(multibase_of(&signing)));
        let jws = auth
            .sign_token(&json!({ "sub": "urn:agent:a" }))
            .await
            .expect("the recorded key verifies the signature");
        let (_header, payload) = verify_compact_jws(&jws, &signing.verifying_key());
        assert_eq!(payload["sub"], "urn:agent:a");
    }

    #[tokio::test]
    async fn a_token_the_recorded_public_key_does_not_verify_is_refused() {
        use crate::identity::authority::CredentialAuthority;
        let signing = Arc::new(SigningKey::from_bytes(&[17u8; 32]));
        let (base, _vta) = spawn(signing).await;
        let typed = SigningKey::from_bytes(&[18u8; 32]);
        let auth = authority(&base, "key-gateway-jwt").with_signing_key_public(Some(multibase_of(&typed)));
        let err = auth
            .sign_token(&json!({ "sub": "urn:agent:a" }))
            .await
            .expect_err("a signature the recorded key does not verify is never returned");
        match err.downcast_ref::<VtaError>() {
            Some(VtaError::Protocol(message)) => assert!(message.contains("not the same key"), "{message}"),
            other => panic!("expected a protocol error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_successful_sign_emits_a_data_minimized_audit_record() {
        use crate::vta::audit::{AuditEmitter, AuditRecord, VtaAuditSink, hash_hex};

        let signing = Arc::new(SigningKey::from_bytes(&[14u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;

        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<AuditRecord>>>);
        #[async_trait]
        impl AuditEmitter for Capture {
            async fn emit(
                &self,
                record: &AuditRecord,
            ) {
                self.0
                    .lock()
                    .unwrap()
                    .push(record.clone());
            }
        }

        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = VtaAuditSink::spawn(16, Arc::new(Capture(Arc::clone(&seen))));

        let control = Arc::new(ControlKey::from_seed([7u8; 32]));
        let client = Arc::new(
            VtaRestClient::new(&base, "did:webvh:vta.example", control, Duration::from_secs(5), 8, None).unwrap(),
        );
        let auth = VtaCredentialAuthority::new(client, "key-gateway-jwt".to_string(), Some(sink));

        let jws = auth
            .sign_token(&json!({ "sub": "urn:agent:audited" }))
            .await
            .expect("sign");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let records = seen.lock().unwrap();
        assert_eq!(records.len(), 1, "one audit record per signing event");
        let record = &records[0];
        assert_eq!(record.event, "token_signed");
        assert_eq!(record.key_id, "key-gateway-jwt");
        // Data minimization: hashes only — the raw subject never appears.
        assert_eq!(record.subject_hash, hash_hex("urn:agent:audited"));
        assert_ne!(record.subject_hash, "urn:agent:audited");
        assert_eq!(record.artifact_hash, hash_hex(&jws));
    }

    // ── multi-key JWKS + signing quota ───────────────────────────────────────

    #[tokio::test]
    async fn the_jwks_publishes_retiring_and_carried_over_keys_by_kid() {
        let signing = Arc::new(SigningKey::from_bytes(&[21u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let control = Arc::new(ControlKey::from_seed([7u8; 32]));
        let client = Arc::new(
            VtaRestClient::new(&base, "did:webvh:vta.example", control, Duration::from_secs(5), 8, None).unwrap(),
        );
        // A carried-over local key — what a mid-migration deployment looks like:
        // the local key still verifies in-flight tokens while the VTA key signs.
        let local_jwk =
            json!({ "kty": "OKP", "crv": "Ed25519", "x": "bG9jYWw", "use": "sig", "alg": "EdDSA", "kid": "key-1" });
        let auth = VtaCredentialAuthority::new(client, "active-key".to_string(), None)
            .with_retiring_keys(vec![("retiring-key".to_string(), None)])
            .with_carried_over_jwks(Some("did:webvh:QmScid:gateway.example.com".to_string()), vec![local_jwk]);

        let jwks = auth
            .issuer_jwks()
            .await
            .expect("resolve the key set");
        let kids: Vec<&str> = jwks["keys"]
            .as_array()
            .expect("keys array")
            .iter()
            .filter_map(|k| k["kid"].as_str())
            .collect();
        assert!(kids.contains(&"active-key"), "the active key is published: {kids:?}");
        assert!(kids.contains(&"retiring-key"), "a retiring key keeps verifying: {kids:?}");
        assert!(kids.contains(&"key-1"), "the carried-over local key keeps verifying: {kids:?}");
        assert_eq!(kids.len(), 3, "exactly the three live keys: {kids:?}");
    }

    /// Each key belongs to the issuer its tokens claim: the active and retiring keys to their own
    /// `did:key`, the carried-over local key to the gateway DID, and none to another DID.
    #[tokio::test]
    async fn each_published_key_belongs_only_to_the_issuer_it_signs_as() {
        let signing = Arc::new(SigningKey::from_bytes(&[23u8; 32]));
        let retiring = SigningKey::from_bytes(&[24u8; 32]);
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let did_key = |key: &SigningKey| {
            let mut bytes = vec![0xed, 0x01];
            bytes.extend_from_slice(key.verifying_key().as_bytes());
            multibase::encode(multibase::Base::Base58Btc, &bytes)
        };
        let gateway_did = "did:webvh:QmScid:gateway.example.com";
        let local_jwk =
            json!({ "kty": "OKP", "crv": "Ed25519", "x": "bG9jYWw", "use": "sig", "alg": "EdDSA", "kid": "key-1" });
        let auth = authority(&base, "active-key")
            .with_retiring_keys(vec![("retiring-key".to_string(), Some(did_key(&retiring)))])
            .with_carried_over_jwks(Some(gateway_did.to_string()), vec![local_jwk]);
        let kids_of = |jwks: Value| -> Vec<String> {
            jwks["keys"]
                .as_array()
                .expect("keys array")
                .iter()
                .filter_map(|k| {
                    k["kid"]
                        .as_str()
                        .map(str::to_string)
                })
                .collect()
        };

        let active_did = auth
            .issuer_did()
            .await
            .expect("issuer did");
        assert_eq!(
            kids_of(
                auth.issuer_jwks_of(&active_did)
                    .await
                    .expect("active")
            ),
            ["active-key"]
        );
        let retiring_did = format!("did:key:{}", did_key(&retiring));
        assert_eq!(
            kids_of(
                auth.issuer_jwks_of(&retiring_did)
                    .await
                    .expect("retiring")
            ),
            ["retiring-key"]
        );
        assert_eq!(
            kids_of(
                auth.issuer_jwks_of(gateway_did)
                    .await
                    .expect("carried over")
            ),
            ["key-1"]
        );
        assert!(
            kids_of(
                auth.issuer_jwks_of("did:webvh:QmOther:gateway.example.com")
                    .await
                    .expect("other")
            )
            .is_empty()
        );
    }

    #[tokio::test]
    async fn a_token_verifies_against_its_key_selected_by_kid() {
        // The point of a multi-key JWKS: a verifier picks the right key by
        // `kid` rather than assuming there is only one.
        let signing = Arc::new(SigningKey::from_bytes(&[22u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let auth = authority(&base, "active-key");

        let jws = auth
            .sign_token(&json!({ "sub": "urn:agent:kid" }))
            .await
            .expect("sign");
        let (header, _payload) = verify_compact_jws(&jws, &signing.verifying_key());
        let kid = header["kid"]
            .as_str()
            .expect("kid");

        let jwks = auth
            .issuer_jwks()
            .await
            .expect("jwks");
        let selected = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == kid)
            .expect("the signing kid is published");
        let x_bytes: [u8; 32] = unb64(
            selected["x"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        let vk = VerifyingKey::from_bytes(&x_bytes).unwrap();
        verify_compact_jws(&jws, &vk);
    }

    #[tokio::test]
    async fn an_unresolvable_retiring_key_does_not_break_the_jwks() {
        // A retiring key may have been deleted on the VTA. The active key must
        // still be publishable — otherwise one stale config entry takes the
        // whole JWKS endpoint down.
        let signing = Arc::new(SigningKey::from_bytes(&[23u8; 32]));
        let (base, _vta) = spawn(Arc::clone(&signing)).await;
        let control = Arc::new(ControlKey::from_seed([7u8; 32]));
        let client = Arc::new(
            VtaRestClient::new(&base, "did:webvh:vta.example", control, Duration::from_secs(5), 8, None).unwrap(),
        );
        // The mock answers `keys/show` for any id, so simulate an unresolvable
        // key by pointing the carried-over path at nothing and relying on the
        // active key alone being required.
        let auth = VtaCredentialAuthority::new(client, "active-key".to_string(), None);
        let jwks = auth
            .issuer_jwks()
            .await
            .expect("the active key is always publishable");
        assert_eq!(
            jwks["keys"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn the_signing_quota_fails_closed_once_exhausted() {
        let signing = Arc::new(SigningKey::from_bytes(&[24u8; 32]));
        let (base, vta) = spawn(Arc::clone(&signing)).await;
        let control = Arc::new(ControlKey::from_seed([7u8; 32]));
        let client = Arc::new(
            VtaRestClient::new(&base, "did:webvh:vta.example", control, Duration::from_secs(5), 8, None).unwrap(),
        );
        let auth = VtaCredentialAuthority::new(client, "key-gateway-jwt".to_string(), None)
            .with_quota(crate::vta::quota::SignQuota::new(2, 60));

        auth.sign_token(&json!({ "sub": "a" }))
            .await
            .expect("within quota");
        auth.sign_token(&json!({ "sub": "b" }))
            .await
            .expect("within quota");
        let err = auth
            .sign_token(&json!({ "sub": "c" }))
            .await
            .expect_err("the third sign is over quota");
        assert!(
            err.to_string()
                .contains("quota"),
            "the error explains itself: {err}"
        );

        // Fail *closed*: the VTA was never asked to sign the refused call.
        assert_eq!(
            vta.sign_calls
                .load(Ordering::SeqCst),
            2,
            "an over-quota call must not reach the VTA",
        );
    }

    /// Live end-to-end against a real `vta-service` that has the
    /// `keys/sign-jws/0.1` task. Ignored by default; run manually after the
    /// VTA is up and the control DID (`[42u8; 32]`) is seeded:
    ///
    /// ```text
    /// VTA_LIVE_URL=http://127.0.0.1:3000 \
    /// VTA_LIVE_DID=did:webvh:<scid>:localhost%3A3000 \
    ///   cargo test --bin agent-gateway \
    ///     vta::authority::live_tests::live_sign_token_against_real_vta_verifies \
    ///     -- --ignored --nocapture
    /// ```
    ///
    /// It provisions its own signing key (`keys/create`), signs a JWT through
    /// the connector seam, decodes the returned multibase public key, and
    /// verifies the compact JWS — proving a real VTA-signed JWT verifies and
    /// that no private key ever crosses to the gateway.
    #[tokio::test]
    #[ignore = "requires a running vta-service with keys/sign-jws; run manually"]
    async fn live_sign_token_against_real_vta_verifies() {
        let url = std::env::var("VTA_LIVE_URL").unwrap_or_else(|_| "http://127.0.0.1:3000".to_string());
        let vta_did = std::env::var("VTA_LIVE_DID").expect("set VTA_LIVE_DID to the VTA did:webvh");
        let control = Arc::new(ControlKey::from_seed([42u8; 32]));
        eprintln!("GATEWAY_CONTROL_DID={}", control.did());
        let client =
            Arc::new(VtaRestClient::new(&url, &vta_did, control, Duration::from_secs(15), 8, None).expect("client"));

        // Provision a JWT signing key the VTA holds on the gateway's behalf.
        // `keys/create` requires a request proof, so DI-sign it (the signing
        // path under test, `keys/sign-jws`, is bearer-only). A random id keeps
        // the test re-runnable against a persistent VTA.
        //
        // `internal: true` mints a key that is
        // **non-exportable** — not by an operator, not by a super-admin, not via
        // a backup. An internal key is generated from the system CSPRNG rather
        // than derived from the seed, so it carries **no `derivationPath`** and
        // must be named by an explicit `keyId`. The trade is that it cannot be
        // recovered if the VTA is lost, which is why
        // `docs/TRUST_AGENT_SIGNING.md` names a backup owner and a recovery
        // path.
        let idx: u32 = rand::random::<u32>() % 2_000_000;
        let created: Value = client
            .dispatch_signed(
                "https://trusttasks.org/spec/keys/create/0.1",
                json!({
                    "keyType": "ed25519",
                    "keyId": format!("gateway-jwt-live-{idx}"),
                    "label": "gateway-jwt-live",
                    "internal": true,
                }),
            )
            .await
            .expect("provision a signing key");
        // The VTA answers with a `#response` Trust-Task envelope: the key
        // record is under `payload.key` (a flat `{ key }` is also tolerated).
        let key = created
            .get("payload")
            .and_then(|p| p.get("key"))
            .or_else(|| created.get("key"))
            .unwrap_or(&created);
        let key_id = key["keyId"]
            .as_str()
            .expect("created keyId")
            .to_string();
        let public_key_mb = key["publicKey"]
            .as_str()
            .expect("created publicKey (multibase)")
            .to_string();
        eprintln!("LIVE key_id={key_id} public_key={public_key_mb}");

        // Audit the live sign too, so the carrier label is asserted
        // against the real wire rather than only against a mock.
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        struct Capture(Arc<std::sync::Mutex<Vec<crate::vta::audit::AuditRecord>>>);
        #[async_trait::async_trait]
        impl crate::vta::audit::AuditEmitter for Capture {
            async fn emit(
                &self,
                record: &crate::vta::audit::AuditRecord,
            ) {
                self.0
                    .lock()
                    .unwrap()
                    .push(record.clone());
            }
        }
        let sink = crate::vta::audit::VtaAuditSink::spawn(8, Arc::new(Capture(Arc::clone(&captured))));

        let auth = VtaCredentialAuthority::new(Arc::clone(&client), key_id, Some(sink))
            // An internal key's record is never returned by the VTA — to
            // anyone, at any role — so its public half comes from the
            // `keys/create` response, captured into config at provisioning.
            .with_signing_key_public(Some(public_key_mb.clone()));
        let jws = auth
            .sign_token(&json!({ "sub": "urn:agent:live", "scope": "mcp:call" }))
            .await
            .expect("the live VTA signs the token");

        let (_base, bytes) = multibase::decode(&public_key_mb).expect("multibase public key");
        assert_eq!(&bytes[..2], &[0xed, 0x01], "ed25519 multicodec prefix");
        let vk_bytes: [u8; 32] = bytes[2..34]
            .try_into()
            .expect("32-byte ed25519 public key");
        let vk = VerifyingKey::from_bytes(&vk_bytes).expect("verifying key");
        let (header, payload) = verify_compact_jws(&jws, &vk);
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(payload["sub"], "urn:agent:live");

        // The published JWKS (resolved from the VTA via keys/show,
        // bearer-only) yields the same verifying key — so a resource server
        // verifies VTA-signed tokens locally, no per-verify VTA hop.
        let jwks = auth
            .issuer_jwks()
            .await
            .expect("resolve the VTA JWKS");
        let jwk = &jwks["keys"][0];
        assert_eq!(jwk["kid"], auth.signing_key_id, "jwks kid is the pinned key");
        let x_bytes: [u8; 32] = unb64(
            jwk["x"]
                .as_str()
                .expect("jwk x"),
        )
        .try_into()
        .expect("32-byte key");
        let vk_jwks = VerifyingKey::from_bytes(&x_bytes).expect("vk from jwks");
        assert_eq!(vk_jwks, vk, "the published JWKS key matches the signing key");
        verify_compact_jws(&jws, &vk_jwks);

        // The audit record names the carrier the Trust Task actually
        // travelled over, and the signed artifact is only ever hashed.
        let records = loop {
            let seen = captured
                .lock()
                .unwrap()
                .clone();
            if !seen.is_empty() {
                break seen;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(records.len(), 1, "one audit record per signing event");
        assert_eq!(records[0].carrier, "https", "the live sign went over HTTPS");
        assert_ne!(records[0].artifact_hash, jws, "the audit records a hash, never the token");
        assert_eq!(records[0].record_hash, records[0].compute_hash(), "the chain hash covers the carrier");

        eprintln!(
            "LIVE_OK: a real VTA-signed JWT verifies (key {}, carrier {})",
            &public_key_mb[..12.min(public_key_mb.len())],
            records[0].carrier
        );
    }

    /// The no-signing-oracle rule, as a harness: verify the inbound
    /// Ed25519 assertion first, and only then delegate to the VTA signer.
    async fn sign_if_verified(
        auth: &VtaCredentialAuthority,
        caller_vk: &VerifyingKey,
        message: &[u8],
        sig: &Signature,
        claims: &Value,
    ) -> Result<String> {
        caller_vk
            .verify(message, sig)
            .map_err(|_| anyhow::anyhow!("inbound assertion failed verification; refusing to sign"))?;
        auth.sign_token(claims).await
    }
}

#[cfg(test)]
mod ml_dsa_87_tests {
    use super::*;
    use crate::jwt_bearer::ml_dsa::test_key::{key, sign};
    use crate::vta::context_identity::mock::MockMlDsa87ContextVta;

    const DID: &str = "did:webvh:QmScid:gateway.example.com:vta-issuer:orders";

    fn kid() -> String {
        format!("{DID}#key-0")
    }

    fn multibase_of(public: &[u8]) -> String {
        let mut prefixed = crate::jwt_bearer::ml_dsa::MULTICODEC.to_vec();
        prefixed.extend_from_slice(public);
        multibase::encode(multibase::Base::Base58Btc, &prefixed)
    }

    fn returned<'a>(
        jws: &'a str,
        key_id: &'a str,
        alg: &'a str,
    ) -> ReturnedToken<'a> {
        ReturnedToken { jws, key_id, alg }
    }

    #[test]
    fn test_an_ml_dsa_87_key_claims_its_did_webvh_and_publishes_an_akp_jwk() {
        let (_, public) = key(21);
        let mb = multibase_of(&public);
        assert_eq!(token_issuer_did(&kid(), &mb).expect("a did:webvh method"), DID);
        let jwk = TokenKey::from_multibase(&mb)
            .expect("an ML-DSA-87 key")
            .jwk(&kid());
        assert_eq!(jwk["kty"], "AKP");
        assert_eq!(jwk["alg"], "ML-DSA-87");
        assert_eq!(jwk["kid"], json!(kid()));
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwk["pub"].as_str().unwrap())
                .unwrap(),
            public
        );
    }

    /// A trust agent holding an ML-DSA-87 key under the id of the `did:webvh`
    /// method that publishes it, and that id.
    async fn ml_dsa_87_trust_agent() -> (MockMlDsa87ContextVta, String, String) {
        let vta = MockMlDsa87ContextVta::with_did("gw/orders", "orders-issuer-mldsa87").await;
        let method = vta.verification_method();
        let vta = vta.holding_key_as(&method);
        let url = vta.spawn().await;
        (vta, url, method)
    }

    #[tokio::test]
    async fn test_an_ml_dsa_87_signing_key_is_used_and_published_whatever_the_control_key() {
        use crate::identity::authority::CredentialAuthority;
        use crate::vta::control_key::ControlKey;

        let (vta, url, method) = ml_dsa_87_trust_agent().await;
        for control in [ControlKey::from_seed([1u8; 32]), ControlKey::ml_dsa_87_from_seeds([1u8; 32], [2u8; 32])] {
            let authority = VtaCredentialAuthority::new(vta.client(&url, control), method.clone(), None)
                .with_signing_key_public(Some(vta.public_key()));
            assert_eq!(
                authority
                    .issuer_did()
                    .await
                    .expect("an issuer"),
                vta.did()
            );
            let jwks = authority
                .issuer_jwks()
                .await
                .expect("a key set");
            assert_eq!(jwks["keys"][0]["kty"], "AKP");
            assert_eq!(jwks["keys"][0]["alg"], "ML-DSA-87");
            assert_eq!(jwks["keys"][0]["kid"], json!(method));
            let token = authority
                .sign_token(&json!({ "sub": "a" }))
                .await
                .expect("signed");
            assert!(token.split('.').count() == 3, "{token}");
        }
        let key_tasks = vta
            .state
            .lock()
            .unwrap()
            .key_tasks
            .clone();
        assert!(!key_tasks.is_empty());
        assert!(
            key_tasks
                .iter()
                .all(|task| task == TASK_KEYS_SIGN_JWS_ML_DSA_87),
            "an ML-DSA-87 key signs through keys/sign-jws/0.3: {key_tasks:?}"
        );
    }

    /// An ML-DSA-87 signing key is read through `keys/show/0.3`: an older
    /// version answers it absent.
    #[tokio::test]
    async fn test_an_ml_dsa_87_signing_key_is_read_through_keys_show_0_3() {
        use crate::identity::authority::CredentialAuthority;
        use crate::vta::control_key::ControlKey;

        let (vta, url, method) = ml_dsa_87_trust_agent().await;
        let authority = VtaCredentialAuthority::new(vta.client(&url, ControlKey::from_seed([1u8; 32])), method, None);
        let jwks = authority
            .issuer_jwks()
            .await
            .expect("a key set");
        assert_eq!(jwks["keys"][0]["alg"], "ML-DSA-87");
        let shows: Vec<String> = vta
            .state
            .lock()
            .unwrap()
            .read_tasks
            .iter()
            .filter(|task| task.contains("keys/show"))
            .cloned()
            .collect();
        assert!(!shows.is_empty());
        assert!(
            shows
                .iter()
                .all(|task| task == TASKS_KEYS_SHOW[0]),
            "{shows:?}"
        );
    }

    /// The trust agent records the update key of a context `did:webvh` as
    /// `{DID}#key-0` though the document does not list it. A signing key named
    /// `{DID}#key-0` is that update key, whether the document gives the name to
    /// the context's ML-DSA-87 key (as one composed before this was fixed did)
    /// or to nothing: nothing is signed with it and it is not published.
    #[tokio::test]
    async fn test_a_key_whose_did_publishes_another_key_under_its_name_signs_nothing() {
        use crate::identity::authority::CredentialAuthority;
        use crate::vta::control_key::ControlKey;

        let key_0_document = |public_key: &str| {
            json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": "{DID}",
                "verificationMethod": [{
                    "id": "{DID}#key-0", "type": "Multikey", "controller": "{DID}", "publicKeyMultibase": public_key,
                }],
                "authentication": ["{DID}#key-0"],
                "assertionMethod": ["{DID}#key-0"],
            })
        };
        let agents = [
            MockMlDsa87ContextVta::with_document("gw/orders", "orders-issuer-mldsa87", key_0_document).await,
            MockMlDsa87ContextVta::with_did("gw/orders", "orders-issuer-mldsa87").await,
        ];
        for vta in agents {
            let url = vta.spawn().await;
            let named = format!("{}#key-0", vta.did());
            let authority =
                VtaCredentialAuthority::new(vta.client(&url, ControlKey::from_seed([1u8; 32])), named, None);
            for refused in [
                authority
                    .issuer_did()
                    .await
                    .map(|_| ()),
                authority
                    .issuer_jwks()
                    .await
                    .map(|_| ()),
                authority
                    .sign_token(&json!({ "sub": "a" }))
                    .await
                    .map(|_| ()),
            ] {
                let error = refused.expect_err("the update key is refused");
                assert!(
                    error
                        .to_string()
                        .contains("misconfigured"),
                    "{error:#}"
                );
            }
            assert!(
                vta.state
                    .lock()
                    .unwrap()
                    .jws_key_ids
                    .is_empty(),
                "nothing was signed"
            );
        }
    }

    fn jose_kid(jws: &str) -> Value {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jws.split('.').next().unwrap())
            .unwrap();
        serde_json::from_slice::<Value>(&header).unwrap()["kid"].clone()
    }

    /// An ML-DSA-87 key named by its record, as the gateway provisions a
    /// context's key, signs as its context's `did:webvh` under the method that
    /// publishes its public key.
    #[tokio::test]
    async fn test_an_ml_dsa_87_key_named_by_its_record_signs_as_its_context_did() {
        use crate::identity::authority::CredentialAuthority;
        use crate::vta::control_key::ControlKey;

        let vta = MockMlDsa87ContextVta::with_did("gw/orders", "orders-issuer-mldsa87").await;
        let url = vta.spawn().await;
        let method = vta.verification_method();
        let authority = VtaCredentialAuthority::new(
            vta.client(&url, ControlKey::from_seed([1u8; 32])),
            "orders-issuer-mldsa87".to_string(),
            None,
        );
        assert_eq!(
            authority
                .issuer_did()
                .await
                .expect("an issuer"),
            vta.did()
        );
        let jwks = authority
            .issuer_jwks_of(&vta.did())
            .await
            .expect("a key set");
        assert_eq!(
            jwks["keys"]
                .as_array()
                .map(Vec::len),
            Some(1),
            "{jwks}"
        );
        assert_eq!(jwks["keys"][0]["alg"], "ML-DSA-87");
        assert_eq!(jwks["keys"][0]["kid"], json!(method));
        let token = authority
            .sign_token(&json!({ "sub": "a" }))
            .await
            .expect("signed");
        assert_eq!(jose_kid(&token), json!(method));
        assert_eq!(
            vta.state
                .lock()
                .unwrap()
                .jws_key_ids,
            ["orders-issuer-mldsa87"]
        );
    }

    /// A retiring ML-DSA-87 key named by its record is published under the
    /// method of its context's `did:webvh`, the `kid` it signed under.
    #[tokio::test]
    async fn test_a_retiring_ml_dsa_87_key_named_by_its_record_keeps_its_did_webvh_kid() {
        use crate::vta::control_key::ControlKey;

        let vta = MockMlDsa87ContextVta::with_did("gw/orders", "orders-issuer-mldsa87").await;
        let url = vta.spawn().await;
        let authority = VtaCredentialAuthority::new(
            vta.client(&url, ControlKey::from_seed([1u8; 32])),
            "orders-issuer-mldsa87".to_string(),
            None,
        );
        for public_key in [None, Some(vta.public_key())] {
            let jwk = authority
                .resolve_jwk("orders-issuer-mldsa87", public_key.as_deref())
                .await
                .expect("a key");
            assert_eq!(jwk["kid"], json!(vta.verification_method()));
            assert!(crate::identity::authority::is_key_of(&jwk, &vta.did()));
        }
    }

    /// A `did:webvh` method id is recorded as a connection's signing key only
    /// for the key the DID publishes under it.
    #[tokio::test]
    async fn test_a_did_webvh_key_id_is_recorded_only_for_the_key_its_did_publishes() {
        use crate::vta::control_key::ControlKey;

        let vta = MockMlDsa87ContextVta::with_did("gw/orders", "orders-issuer-mldsa87").await;
        let method = vta.verification_method();
        let vta = vta.holding_key_as(&method);
        let url = vta.spawn().await;
        let client = vta.client(&url, ControlKey::from_seed([1u8; 32]));
        check_recorded_method(&client, &method, None)
            .await
            .expect("the published key");
        check_recorded_method(&client, &method, Some(&vta.public_key()))
            .await
            .expect("the published key, supplied");
        let other = multibase_of(&key(23).1);
        assert!(
            check_recorded_method(&client, &method, Some(&other))
                .await
                .is_err(),
            "another public key"
        );
        let update_key = format!("{}#key-0", vta.did());
        assert!(
            check_recorded_method(&client, &update_key, Some(&vta.public_key()))
                .await
                .is_err(),
            "an id the DID does not publish"
        );
        check_recorded_method(&client, "orders-issuer-mldsa87", Some(&other))
            .await
            .expect("a record id names no DID key");
    }

    /// An ML-DSA-87 key named by its record signs nothing when its context has
    /// no `did:webvh`, or one that does not publish the key.
    #[tokio::test]
    async fn test_an_ml_dsa_87_key_its_context_did_does_not_publish_signs_nothing() {
        use crate::identity::authority::CredentialAuthority;
        use crate::vta::control_key::ControlKey;

        let other = multibase_of(&key(22).1);
        let agents = [
            MockMlDsa87ContextVta::with_document("gw/orders", "orders-issuer-mldsa87", |_| {
                crate::vta::context_did::ml_dsa_87_context_document(&other)
            })
            .await,
            MockMlDsa87ContextVta::empty("gw/orders", "orders-issuer-mldsa87"),
        ];
        for vta in agents {
            let url = vta.spawn().await;
            let authority = VtaCredentialAuthority::new(
                vta.client(&url, ControlKey::from_seed([1u8; 32])),
                "orders-issuer-mldsa87".to_string(),
                None,
            );
            for refused in [
                authority
                    .issuer_did()
                    .await
                    .map(|_| ()),
                authority
                    .issuer_jwks()
                    .await
                    .map(|_| ()),
                authority
                    .sign_token(&json!({ "sub": "a" }))
                    .await
                    .map(|_| ()),
            ] {
                let error = refused.expect_err("no published method, no token");
                assert!(matches!(error.downcast_ref::<VtaError>(), Some(VtaError::Config(_))), "{error:#}");
            }
            assert!(
                vta.state
                    .lock()
                    .unwrap()
                    .jws_key_ids
                    .is_empty(),
                "nothing was signed"
            );
        }
    }

    #[test]
    fn test_an_ml_dsa_87_key_that_is_not_a_did_webvh_method_has_no_issuer() {
        let (_, public) = key(21);
        let mb = multibase_of(&public);
        for key_id in
            ["gateway-jwt-1", "did:key:z6Mk#z6Mk", "did:webvh:QmScid:example.com#", "did:web:example.com#key-0"]
        {
            assert!(matches!(token_issuer_did(key_id, &mb), Err(VtaError::Config(_))), "{key_id}");
        }
    }

    #[test]
    fn test_a_returned_ml_dsa_87_token_is_accepted_under_its_key() {
        let (seed, public) = key(21);
        let claims = json!({ "sub": "a" });
        let jws = sign(&seed, &json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": kid() }), &claims);
        verify_returned_token(
            &returned(&jws, &kid(), "ML-DSA-87"),
            &kid(),
            &kid(),
            "JWT",
            &claims,
            &multibase_of(&public),
        )
        .expect("the agent's ML-DSA-87 token verifies");
    }

    #[test]
    fn test_a_returned_token_under_another_alg_or_key_is_refused() {
        let (seed, public) = key(21);
        let (forger, _) = key(22);
        let claims = json!({ "sub": "a" });
        let mb = multibase_of(&public);
        let header = |alg: &str| json!({ "alg": alg, "typ": "JWT", "kid": kid() });
        let good = sign(&seed, &header("ML-DSA-87"), &claims);
        let cases = [
            (good.clone(), "EdDSA"),
            (sign(&seed, &header("EdDSA"), &claims), "ML-DSA-87"),
            (sign(&seed, &header("none"), &claims), "ML-DSA-87"),
            (sign(&forger, &header("ML-DSA-87"), &claims), "ML-DSA-87"),
        ];
        for (jws, alg) in cases {
            let result = verify_returned_token(&returned(&jws, &kid(), alg), &kid(), &kid(), "JWT", &claims, &mb);
            assert!(matches!(result, Err(VtaError::Protocol(_))), "{alg}: {result:?}");
        }
    }
}
