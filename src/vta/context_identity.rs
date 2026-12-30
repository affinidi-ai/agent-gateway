//! A VTA context as a DID that signs.
//!
//! A context the gateway provisions signs as its own `did:key`, and that DID is
//! the `did:key` of one Ed25519 key held in the context. So the whole identity
//! is recoverable from two reads the trust agent already answers: the context's
//! `did`, and the key in that context whose public half the DID names. Nothing
//! has to be *designated*, which is why there is no designation to keep in step.
//! A context that signs as a `did:webvh` signs with the key its document lists
//! under `assertionMethod`: Ed25519, or ML-DSA-87, whose public key is too large
//! for a `did:key`.
//!
//! Signing a document goes through `keys/sign-document`: `0.1` for an Ed25519
//! key, `0.3` for an ML-DSA-87 one, the first version that signs with it; a
//! token goes through `keys/sign-jws` at the same versions. The key decides the
//! cryptosuite, and the answer must carry exactly that one. The trust agent
//! builds the proof itself and signs only as the DID the document names, only
//! with a key that DID's own document lists for the requested proof purpose, so
//! a request cannot point the signature at a key that is not the document's
//! signer. This module still checks the answer against what it asked for before
//! anything is attributed to the context: a proof from some other key, or over
//! some other document, is refused rather than passed on.

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::identity::ssi::di_jcs::JcsSuite;
use crate::vta::authority::{TASK_KEYS_SIGN_JWS, TASK_KEYS_SIGN_JWS_ML_DSA_87};
use crate::vta::client::VtaRestClient;

/// `vta/contexts/get/1.0`.
const TASK_CONTEXTS_GET: &str = "https://trusttasks.org/spec/vta/contexts/get/1.0";

/// `keys/list/0.4`, the first version that lists an ML-DSA-87 key, then
/// `keys/list/0.2` for a trust agent that does not serve it.
///
/// Not `keys/show`: that refuses an **internal** key outright, because the
/// guard is on the key's origin rather than on what is read. `list` returns the
/// same public records.
const TASKS_KEYS_LIST: [&str; 2] =
    ["https://trusttasks.org/spec/keys/list/0.4", "https://trusttasks.org/spec/keys/list/0.2"];

/// `keys/sign-document/0.1`, for an Ed25519 key.
const TASK_KEYS_SIGN_DOCUMENT: &str = "https://trusttasks.org/spec/keys/sign-document/0.1";

/// `keys/sign-document/0.3`, the first version that signs with an ML-DSA-87 key.
const TASK_KEYS_SIGN_DOCUMENT_ML_DSA_87: &str = "https://trusttasks.org/spec/keys/sign-document/0.3";

/// The `keys/sign-jws` result. `alg` and `keyId` are echoed by the VTA and
/// verified before the signature is attributed to the context DID.
#[derive(Debug, Deserialize)]
struct SignJwsResult {
    jws: String,
    alg: String,
    #[serde(rename = "keyId")]
    key_id: String,
}

/// The verification relationship a credential's issuer signs under.
pub const PURPOSE_ASSERTION_METHOD: &str = "assertionMethod";

/// The verification relationship a DID signs under to present something as
/// itself, such as a holder proof on a presentation.
pub const PURPOSE_AUTHENTICATION: &str = "authentication";

/// Keys asked for per page of a listing.
const KEY_LISTING_LIMIT: u64 = 100;

/// Pages followed before giving up. A provisioned context holds a handful of
/// keys, so reaching this means something is wrong, not that the context is big.
const KEY_LISTING_MAX_PAGES: usize = 20;

/// The body of a Trust Task response.
///
/// Every answer arrives wrapped in an envelope that carries its own fields,
/// including a top-level `id`. Reading through `payload` first keeps a caller
/// from binding to the envelope's uuid instead of the thing it asked for;
/// falling back to the whole value keeps the flat shape working.
pub(crate) fn payload_of(response: &Value) -> &Value {
    response
        .get("payload")
        .unwrap_or(response)
}

/// Every key record in `context_id`, following the listing's cursor to the end.
///
/// `keys/list` is paged and says a producer that stops while it still
/// returns a `nextCursor` has silently skipped every key past the page
/// boundary. A caller looking for one key would then report it missing when it
/// was merely on the next page, so the whole listing is read.
pub(crate) async fn list_context_keys(
    client: &VtaRestClient,
    context_id: &str,
    status: Option<&str>,
) -> Result<Vec<Value>> {
    let mut keys = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..KEY_LISTING_MAX_PAGES {
        let mut request = json!({ "contextId": context_id, "limit": KEY_LISTING_LIMIT });
        if let Some(status) = status {
            request["status"] = json!(status);
        }
        if let Some(cursor) = &cursor {
            request["cursor"] = json!(cursor);
        }
        let response = client
            .dispatch_signed_newest::<Value>(&TASKS_KEYS_LIST, request)
            .await
            .map_err(|e| anyhow!("listing the keys of context `{context_id}`: {e}"))?;
        let page = payload_of(&response);
        keys.extend(
            page.get("keys")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .cloned(),
        );
        match page
            .get("nextCursor")
            .and_then(Value::as_str)
        {
            Some(next) => cursor = Some(next.to_string()),
            None => return Ok(keys),
        }
    }
    bail!("the key listing of context `{context_id}` did not end within {KEY_LISTING_MAX_PAGES} pages")
}

/// The DID a context signs as, the key that DID is, its multibase public key,
/// the verification method a verifier resolves for it, and the cryptosuite the
/// key signs documents with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextIdentity {
    pub did: String,
    pub key_id: String,
    pub public_key: String,
    pub verification_method: String,
    pub suite: JcsSuite,
}

impl ContextIdentity {
    /// The `keys/sign-document` version that signs with this identity's key.
    fn sign_document_task(&self) -> &'static str {
        match self.suite {
            JcsSuite::EddsaJcs2022 => TASK_KEYS_SIGN_DOCUMENT,
            JcsSuite::MlDsa87Jcs2024 => TASK_KEYS_SIGN_DOCUMENT_ML_DSA_87,
        }
    }

    /// The `keys/sign-jws` version that signs with this identity's key.
    fn sign_jws_task(&self) -> &'static str {
        match self.suite {
            JcsSuite::EddsaJcs2022 => TASK_KEYS_SIGN_JWS,
            JcsSuite::MlDsa87Jcs2024 => TASK_KEYS_SIGN_JWS_ML_DSA_87,
        }
    }
}

/// Work out a context's identity from its record and a listing of its keys.
///
/// Fails closed: a context with no DID, a DID that is not a `did:key`, or a DID
/// that no active Ed25519 key in the context backs has no identity it can sign
/// as, and saying so here is better than a refusal from the signing task.
fn identity_from_records(
    context_id: &str,
    context: &Value,
    keys: &Value,
) -> Result<ContextIdentity> {
    let did = context
        .get("did")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("context `{context_id}` has no DID, so nothing it signs would be attributable"))?;
    let public_key = did
        .strip_prefix("did:key:")
        .ok_or_else(|| anyhow!("context `{context_id}` has DID `{did}`; only a did:key context signs through here"))?;

    let backing = held_key(keys, public_key)
        .filter(|(_, suite)| *suite == JcsSuite::EddsaJcs2022)
        .ok_or_else(|| {
            anyhow!(
                "context `{context_id}` holds no active Ed25519 key for its DID `{did}`, so it cannot sign as itself"
            )
        })?;

    Ok(ContextIdentity {
        did: did.to_string(),
        key_id: backing.0,
        public_key: public_key.to_string(),
        verification_method: format!("{did}#{public_key}"),
        suite: backing.1,
    })
}

/// The id of the active key with `public_key` in a listing of a context's keys,
/// and the suite it signs with: an Ed25519 or ML-DSA-87 key, the only kinds a
/// context signs as.
fn held_key(
    keys: &Value,
    public_key: &str,
) -> Option<(String, JcsSuite)> {
    keys.get("keys")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|key| {
            key.get("publicKey")
                .and_then(Value::as_str)
                == Some(public_key)
                && key
                    .get("status")
                    .and_then(Value::as_str)
                    == Some("active")
        })
        .find_map(|key| {
            let suite = match key
                .get("keyType")
                .and_then(Value::as_str)?
            {
                "ed25519" => JcsSuite::EddsaJcs2022,
                "mldsa87" => JcsSuite::MlDsa87Jcs2024,
                _ => return None,
            };
            let key_id = key
                .get("keyId")
                .and_then(Value::as_str)?;
            Some((key_id.to_string(), suite))
        })
}

/// Work out the identity of a context that signs as `did` (a `did:webvh`) from
/// that DID's current document and a listing of the context's keys: the first
/// `assertionMethod` whose key is an active Ed25519 or ML-DSA-87 key the
/// context holds.
///
/// Fails closed when none is: a DID whose methods the context does not hold
/// is not one it can sign as.
fn webvh_identity_from_document(
    context_id: &str,
    did: &str,
    document: &Value,
    keys: &Value,
) -> Result<ContextIdentity> {
    let absolute = |id: &str| match id.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => id.to_string(),
    };
    let methods: Vec<Value> = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let held = |public_key: &str| held_key(keys, public_key);
    for entry in document
        .get("assertionMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (id, method) = match entry {
            Value::String(reference) => {
                let id = absolute(reference);
                let method = methods
                    .iter()
                    .find(|m| {
                        m.get("id")
                            .and_then(Value::as_str)
                            .map(absolute)
                            .as_deref()
                            == Some(id.as_str())
                    })
                    .cloned();
                (id, method)
            }
            Value::Object(_) => match entry
                .get("id")
                .and_then(Value::as_str)
            {
                Some(id) => (absolute(id), Some(entry.clone())),
                None => continue,
            },
            _ => continue,
        };
        let Some(public_key) = method
            .as_ref()
            .and_then(|m| m.get("publicKeyMultibase"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        if let Some((key_id, suite)) = held(public_key) {
            return Ok(ContextIdentity {
                did: did.to_string(),
                key_id,
                public_key: public_key.to_string(),
                verification_method: id,
                suite,
            });
        }
    }
    bail!(
        "context `{context_id}` signs as `{did}`, but no assertionMethod of it is an active Ed25519 or ML-DSA-87 key \
         the context holds"
    )
}

/// The members of a `keys/sign-document` answer the gateway consumes.
#[derive(Debug, Deserialize)]
struct SignDocumentResult {
    document: Value,
    proof: Value,
    #[serde(rename = "keyId")]
    key_id: String,
    #[serde(rename = "signerDid")]
    signer_did: String,
}

/// What a signed document must still be, however the trust agent answered.
///
/// The check is against the **request**, not against the response's own
/// claims: a proof is attributed to the context only if its key, signer,
/// verification method and purpose are the ones asked for, the document is
/// exactly what was sent plus that proof, and any challenge or domain the
/// caller bound it to came back in the proof.
fn verify_signed_document(
    identity: &ContextIdentity,
    requested: &Value,
    purpose: &str,
    challenge: Option<&str>,
    domain: Option<&str>,
    result: &SignDocumentResult,
) -> Result<()> {
    if result.key_id != identity.key_id {
        bail!("the trust agent signed with key `{}` but `{}` was requested", result.key_id, identity.key_id);
    }
    if result.signer_did != identity.did {
        bail!("the trust agent signed as `{}` but `{}` was requested", result.signer_did, identity.did);
    }
    let proof_member = |name: &str| {
        result
            .proof
            .get(name)
            .and_then(Value::as_str)
    };
    if proof_member("verificationMethod")
        != Some(
            identity
                .verification_method
                .as_str(),
        )
    {
        bail!(
            "the proof names verification method {:?}, not `{}`",
            proof_member("verificationMethod"),
            identity.verification_method
        );
    }
    if proof_member("proofPurpose") != Some(purpose) {
        bail!("the proof carries purpose {:?}, not `{purpose}`", proof_member("proofPurpose"));
    }
    let suite = identity.suite.name();
    if proof_member("cryptosuite") != Some(suite) {
        bail!("the proof uses cryptosuite {:?}, not `{suite}`", proof_member("cryptosuite"));
    }
    if proof_member("proofValue").is_none() {
        bail!("the proof carries no `proofValue`");
    }
    if proof_member("challenge") != challenge {
        bail!("the proof's challenge is {:?}, not the {challenge:?} it was asked to carry", proof_member("challenge"));
    }
    if proof_member("domain") != domain {
        bail!("the proof's domain is {:?}, not the {domain:?} it was asked to carry", proof_member("domain"));
    }

    let mut secured = result.document.clone();
    let attached = secured
        .as_object_mut()
        .and_then(|members| members.remove("proof"));
    if attached.as_ref() != Some(&result.proof) {
        bail!("the signed document does not carry the proof that was returned beside it");
    }
    if &secured != requested {
        bail!("the signed document is not the document that was sent");
    }
    crate::identity::ssi::di_jcs::verify_jcs_proof_with_key(&secured, &result.proof, &identity.public_key)
        .map_err(|e| anyhow!("the proof does not verify under the context's key: {e}"))
}

/// Resolves, and signs as, one VTA context.
pub struct ContextIdentityResolver {
    client: Arc<VtaRestClient>,
    context_id: String,
    /// Resolved once and kept. A context's DID is write-once and names a key
    /// that stays in it, so reading them per signature would add two round
    /// trips for values that cannot change.
    cached: RwLock<Option<ContextIdentity>>,
    /// For a `did:webvh` identity, how many log entries it was read from. The
    /// trust agent's operator may rotate its key at any time, so a signature
    /// first checks the log has not grown since.
    webvh_entries: RwLock<Option<u64>>,
    /// Where this gateway writes the logs of the `did:webvh` DIDs it hosts, so a
    /// re-read republishes the current one. `None` when it hosts none.
    hosted_logs: Option<std::path::PathBuf>,
}

impl ContextIdentityResolver {
    pub fn new(
        client: Arc<VtaRestClient>,
        context_id: String,
    ) -> Self {
        Self {
            client,
            context_id,
            cached: RwLock::new(None),
            webvh_entries: RwLock::new(None),
            hosted_logs: crate::vta::context_did::current().and_then(|policy| match policy.hosting {
                crate::vta::context_did::Hosting::Gateway { storage, .. } => Some(storage),
                crate::vta::context_did::Hosting::VtaServer { .. } => None,
            }),
        }
    }

    /// The same resolver, republishing hosted logs under `storage` instead of
    /// where the installed policy says.
    #[cfg(test)]
    pub fn with_hosted_logs(
        mut self,
        storage: Option<std::path::PathBuf>,
    ) -> Self {
        self.hosted_logs = storage;
        self
    }

    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// The context's identity: read once for a `did:key`, and again for a
    /// `did:webvh` whenever its log has grown since it was read.
    pub async fn identity(&self) -> Result<ContextIdentity> {
        let cached = self
            .cached
            .read()
            .await
            .clone();
        if let Some(identity) = cached {
            if !identity
                .did
                .starts_with("did:webvh:")
            {
                return Ok(identity);
            }
            let entries = crate::vta::context_did::webvh_log_entries(&self.client, &identity.did)
                .await
                .map_err(|e| {
                    let context = format!("checking the log of `{}`: {}", identity.did, e.log_detail());
                    anyhow::Error::new(e).context(context)
                })?;
            if *self
                .webvh_entries
                .read()
                .await
                == Some(entries)
            {
                return Ok(identity);
            }
        }

        let context = self
            .client
            .dispatch_signed::<Value>(TASK_CONTEXTS_GET, json!({ "id": self.context_id }))
            .await
            .map_err(|e| {
                let context = format!("reading context `{}` to sign as it: {e}", self.context_id);
                anyhow::Error::new(e).context(context)
            })?;
        let keys = json!({ "keys": list_context_keys(&self.client, &self.context_id, Some("active")).await? });

        let record = payload_of(&context);
        let named = record
            .get("did")
            .and_then(Value::as_str)
            .map(str::to_string);
        let webvh = match named {
            Some(did) => did
                .starts_with("did:webvh:")
                .then_some(did),
            None => crate::vta::context_did::context_webvh(&self.client, &self.context_id)
                .await
                .map_err(|e| {
                    let context = format!("finding the did:webvh of context `{}`: {}", self.context_id, e.log_detail());
                    anyhow::Error::new(e).context(context)
                })?,
        };
        let identity = match webvh {
            Some(did) => {
                self.webvh_identity(&did, &keys)
                    .await?
            }
            None => identity_from_records(&self.context_id, record, &keys)?,
        };
        *self.cached.write().await = Some(identity.clone());
        Ok(identity)
    }

    /// The identity of a context that signs as a `did:webvh` the trust agent
    /// holds: its log, verified, names under `assertionMethod` a key the
    /// context holds. Republishes the log when this gateway serves it, so what
    /// verifiers resolve follows the trust agent's current key.
    async fn webvh_identity(
        &self,
        did: &str,
        keys: &Value,
    ) -> Result<ContextIdentity> {
        let log = crate::vta::context_did::webvh_log(&self.client, did)
            .await
            .map_err(|e| {
                let context = format!("reading the log of `{did}`: {}", e.log_detail());
                anyhow::Error::new(e).context(context)
            })?;
        let entries: Vec<String> = log
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        crate::identity::didwebvh::resolver::verify_log_with_library(did, &entries)
            .await
            .map_err(|e| anyhow!("the log of `{did}` does not verify: {e}"))?;
        let current = entries
            .last()
            .and_then(|entry| serde_json::from_str::<Value>(entry).ok())
            .and_then(|entry| entry.get("state").cloned())
            .ok_or_else(|| anyhow!("the log of `{did}` has no current document"))?;
        let identity = webvh_identity_from_document(&self.context_id, did, &current, keys)?;
        if let Some(storage) = &self.hosted_logs {
            crate::vta::context_did::refresh_hosted_log(storage, did, &log).await;
        }
        *self
            .webvh_entries
            .write()
            .await = Some(entries.len() as u64);
        Ok(identity)
    }

    /// Forget a cached `did:webvh` identity, so the next signature reads the
    /// current key. Returns whether there was one: a `did:key` identity never
    /// changes, so it is kept.
    async fn forget_rotatable_identity(&self) -> bool {
        let mut cached = self.cached.write().await;
        if cached
            .as_ref()
            .is_some_and(|identity| {
                identity
                    .did
                    .starts_with("did:webvh:")
            })
        {
            *cached = None;
            return true;
        }
        false
    }

    /// Attach a Data-Integrity proof to `document` as this context.
    ///
    /// The document must already name this context's DID as its signer. The
    /// trust agent refuses a document that names any other, or that already
    /// carries a proof, so neither can be signed through here by accident.
    pub async fn sign_document(
        &self,
        document: Value,
        purpose: &str,
        challenge: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Value> {
        match self
            .sign_document_once(document.clone(), purpose, challenge, domain)
            .await
        {
            // The operator may have rotated a `did:webvh`'s key since it was
            // read; one fresh read of the identity covers that.
            Err(_)
                if self
                    .forget_rotatable_identity()
                    .await =>
            {
                self.sign_document_once(document, purpose, challenge, domain)
                    .await
            }
            outcome => outcome,
        }
    }

    async fn sign_document_once(
        &self,
        document: Value,
        purpose: &str,
        challenge: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Value> {
        let identity = self.identity().await?;
        let mut request = json!({
            "keyId": identity.key_id,
            "document": document,
            "proofPurpose": purpose,
        });
        if let Some(challenge) = challenge {
            request["challenge"] = json!(challenge);
        }
        if let Some(domain) = domain {
            request["domain"] = json!(domain);
        }
        let result: SignDocumentResult = self
            .client
            .dispatch_signed(identity.sign_document_task(), request)
            .await
            .map_err(|e| {
                let context = format!("signing a document as context `{}`: {e}", self.context_id);
                anyhow::Error::new(e).context(context)
            })?;
        verify_signed_document(&identity, &document, purpose, challenge, domain, &result)
            .map_err(|e| anyhow!("signing a document as context `{}`: {e}", self.context_id))?;
        Ok(result.document)
    }

    /// Sign `claims` into a compact JWS with an explicit JOSE `typ`, as this
    /// context: the key that backs its DID signs, and `kid` names the DID's
    /// verification method, so a verifier that resolves the DID finds the key.
    pub async fn sign_jws(
        &self,
        claims: &Value,
        typ: &str,
    ) -> Result<String> {
        match self
            .sign_jws_once(claims, typ)
            .await
        {
            Err(_)
                if self
                    .forget_rotatable_identity()
                    .await =>
            {
                self.sign_jws_once(claims, typ)
                    .await
            }
            outcome => outcome,
        }
    }

    async fn sign_jws_once(
        &self,
        claims: &Value,
        typ: &str,
    ) -> Result<String> {
        let identity = self.identity().await?;
        let request = json!({
            "keyId": identity.key_id,
            "header": { "typ": typ, "kid": identity.verification_method },
            "payload": claims,
        });
        let response: SignJwsResult = self
            .client
            .dispatch_signed(identity.sign_jws_task(), request)
            .await
            .map_err(|e| {
                let context = format!("signing as context `{}`: {e}", self.context_id);
                anyhow::Error::new(e).context(context)
            })?;
        // Fail closed on attribution: a verifier resolves the claimed DID and
        // demands the signing key be declared there, so the token must be the
        // one asked for, signed by exactly the key this context designates.
        crate::vta::authority::verify_returned_token(
            &crate::vta::authority::ReturnedToken {
                jws: &response.jws,
                key_id: &response.key_id,
                alg: &response.alg,
            },
            &identity.key_id,
            &identity.verification_method,
            typ,
            claims,
            &identity.public_key,
        )
        .map_err(|e| anyhow!("signing as context `{}`: {}", self.context_id, e.log_detail()))?;
        Ok(response.jws)
    }
}

#[cfg(test)]
pub(crate) mod mock {
    //! A trust agent that holds one context's key and really signs.
    //!
    //! It answers the reads this module makes and `keys/sign-document` the way
    //! the real handler does — builds the `eddsa-jcs-2022` proof itself and
    //! signs as the document's own issuer or holder — so what comes back
    //! verifies for real. Each flag below breaks exactly one property, to drive
    //! the checks that refuse an answer the gateway did not ask for.

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Json, Router, extract::State, routing::post};
    use sha2::{Digest, Sha256};

    use super::*;

    #[derive(Clone, Copy)]
    pub(crate) enum JwsTamper {
        Claims,
        Header,
        Key,
    }

    #[derive(Clone)]
    pub(crate) struct MockContextVta {
        pub context_id: String,
        pub did: Option<String>,
        pub key_id: String,
        pub public_key: String,
        pub key_status: &'static str,
        signing: Arc<ed25519_dalek::SigningKey>,
        pub sign_calls: Arc<AtomicUsize>,
        pub last_sign_request: Arc<Mutex<Option<Value>>>,
        pub last_context_read: Arc<Mutex<Option<String>>>,
        pub echo_key_id: Arc<Mutex<Option<String>>>,
        pub tamper_document: Arc<Mutex<bool>>,
        /// Return a JWS that is not the one asked for, while the echoed key id
        /// and algorithm stay right.
        pub tamper_jws: Arc<Mutex<Option<JwsTamper>>>,
        pub refuse_signing: Arc<Mutex<bool>>,
        /// Serve the listing in two pages, the real key on the second, so a
        /// caller that stops at the first `nextCursor` would miss it.
        pub paged_listing: Arc<Mutex<bool>>,
        pub list_requests: Arc<Mutex<Vec<Value>>>,
        /// The `type` of every `keys/list` request.
        pub list_types: Arc<Mutex<Vec<String>>>,
        /// Answer like a trust agent release that serves `keys/list/0.1` only.
        pub older_release: Arc<Mutex<bool>>,
        /// Answer like a released trust agent that serves `keys/list/0.2` but
        /// not `keys/list/0.4`.
        pub released_listing: Arc<Mutex<bool>>,
    }

    impl MockContextVta {
        pub(crate) fn new(
            context_id: &str,
            key_id: &str,
        ) -> Self {
            let mut seed = [0u8; 32];
            seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
            let mut multicodec = vec![0xed, 0x01];
            multicodec.extend_from_slice(
                signing
                    .verifying_key()
                    .as_bytes(),
            );
            let public_key = multibase::encode(multibase::Base::Base58Btc, &multicodec);
            Self {
                context_id: context_id.to_string(),
                did: Some(format!("did:key:{public_key}")),
                key_id: key_id.to_string(),
                public_key,
                key_status: "active",
                signing: Arc::new(signing),
                sign_calls: Arc::new(AtomicUsize::new(0)),
                last_sign_request: Arc::new(Mutex::new(None)),
                last_context_read: Arc::new(Mutex::new(None)),
                echo_key_id: Arc::new(Mutex::new(None)),
                tamper_document: Arc::new(Mutex::new(false)),
                tamper_jws: Arc::new(Mutex::new(None)),
                refuse_signing: Arc::new(Mutex::new(false)),
                paged_listing: Arc::new(Mutex::new(false)),
                list_requests: Arc::new(Mutex::new(Vec::new())),
                list_types: Arc::new(Mutex::new(Vec::new())),
                older_release: Arc::new(Mutex::new(false)),
                released_listing: Arc::new(Mutex::new(false)),
            }
        }

        pub(crate) fn did(&self) -> String {
            self.did
                .clone()
                .expect("this mock context has a DID")
        }

        pub(crate) fn verification_method(&self) -> String {
            format!("{}#{}", self.did(), self.public_key)
        }

        pub(crate) fn sign_calls(&self) -> usize {
            self.sign_calls
                .load(Ordering::SeqCst)
        }

        pub(crate) async fn spawn(&self) -> String {
            let app = Router::new()
                .route("/trust-tasks", post(handle_release))
                .with_state(self.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener
                .local_addr()
                .expect("addr");
            tokio::spawn(async move {
                axum::serve(listener, app)
                    .await
                    .expect("serve");
            });
            format!("http://{addr}")
        }

        pub(crate) fn client(
            &self,
            url: &str,
        ) -> Arc<VtaRestClient> {
            Arc::new(
                VtaRestClient::new(
                    url,
                    "did:webvh:vta.example",
                    Arc::new(crate::vta::control_key::ControlKey::from_seed([7u8; 32])),
                    std::time::Duration::from_secs(5),
                    4,
                    None,
                )
                .expect("build client"),
            )
        }
    }

    /// What a release answers a `keys/list` version it does not serve with, as
    /// `vta-service` builds it: one serving `keys/list/0.1` only refuses 0.4
    /// and 0.2, one serving 0.2 refuses 0.4.
    async fn handle_release(
        State(vta): State<MockContextVta>,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let type_uri = body["type"]
            .as_str()
            .unwrap_or_default();
        if type_uri.contains("keys/list") {
            vta.list_types
                .lock()
                .unwrap()
                .push(type_uri.to_string());
        }
        let served = if *vta
            .older_release
            .lock()
            .unwrap()
        {
            Some("https://trusttasks.org/spec/keys/list/0.1")
        } else if *vta
            .released_listing
            .lock()
            .unwrap()
        {
            Some(TASKS_KEYS_LIST[1])
        } else {
            None
        };
        if let Some(served) = served
            && type_uri.contains("keys/list")
            && type_uri != served
        {
            let refusal = json!({
                "type": "https://trusttasks.org/spec/trust-task-error/0.5",
                "payload": {
                    "code": "unsupportedVersion",
                    "inResponseTo": { "typeUri": type_uri },
                    "details": {
                        "requestedType": type_uri,
                        "servedVersions": [served],
                    },
                },
            });
            return (axum::http::StatusCode::UNPROCESSABLE_ENTITY, Json(refusal)).into_response();
        }
        handle(State(vta), Json(body))
            .await
            .into_response()
    }

    async fn handle(
        State(vta): State<MockContextVta>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let type_uri = body
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let payload = body
            .get("payload")
            .cloned()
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
        if type_uri.contains("contexts/get") {
            *vta.last_context_read
                .lock()
                .unwrap() = payload["id"]
                .as_str()
                .map(str::to_owned);
            let mut record = json!({ "id": vta.context_id, "name": "ctx", "baseDerivationPath": "m/26'/2'/1'" });
            if let Some(did) = &vta.did {
                record["did"] = json!(did);
            }
            return Json(json!({ "id": "urn:uuid:envelope", "payload": record }));
        }
        if type_uri.contains("keys/list") {
            vta.list_requests
                .lock()
                .unwrap()
                .push(payload.clone());
            let real = json!({
                "keyId": vta.key_id,
                "keyType": "ed25519",
                "status": vta.key_status,
                "publicKey": vta.public_key,
                "contextId": vta.context_id,
            });
            let decoy = json!({
                "keyId": "a-decoy",
                "keyType": "ed25519",
                "status": "active",
                "publicKey": "z6MkNotTheContextsKey",
                "contextId": vta.context_id,
            });
            let paged = *vta
                .paged_listing
                .lock()
                .unwrap();
            let page = match (paged, payload["cursor"].as_str()) {
                (true, None) => json!({ "keys": [decoy], "nextCursor": "page-2" }),
                (true, Some(_)) => json!({ "keys": [real] }),
                (false, _) => json!({ "keys": [real] }),
            };
            return Json(json!({ "id": "urn:uuid:envelope", "payload": page }));
        }
        if type_uri.contains("keys/sign-document") {
            vta.sign_calls
                .fetch_add(1, Ordering::SeqCst);
            *vta.last_sign_request
                .lock()
                .unwrap() = Some(payload.clone());
            if *vta
                .refuse_signing
                .lock()
                .unwrap()
            {
                return Json(json!({ "error": "keys:documentInvalid: noSigner" }));
            }
            let mut document = payload["document"].clone();
            let purpose = payload["proofPurpose"]
                .as_str()
                .unwrap_or("assertionMethod");
            // The proof is built here, as the real handler builds it: the
            // configuration carries the verification method, purpose and any
            // challenge or domain, and the signature covers
            // `SHA-256(JCS(config)) || SHA-256(JCS(document))`.
            let mut config = json!({
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "created": "2026-01-01T00:00:00Z",
                "verificationMethod": vta.verification_method(),
                "proofPurpose": purpose,
            });
            if let Some(context) = document.get("@context") {
                config["@context"] = context.clone();
            }
            if let Some(challenge) = payload["challenge"].as_str() {
                config["challenge"] = json!(challenge);
            }
            if let Some(domain) = payload["domain"].as_str() {
                config["domain"] = json!(domain);
            }
            let jcs = |value: &Value| serde_json_canonicalizer::to_string(value).expect("canonicalise");
            let mut hash_data = Vec::with_capacity(64);
            hash_data.extend_from_slice(&Sha256::digest(jcs(&config).as_bytes()));
            hash_data.extend_from_slice(&Sha256::digest(jcs(&document).as_bytes()));
            let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
            let signing = match *vta.tamper_jws.lock().unwrap() {
                Some(JwsTamper::Key) => &other_key,
                _ => &*vta.signing,
            };
            let signature = ed25519_dalek::Signer::sign(signing, &hash_data);
            let mut proof = config;
            proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, signature.to_bytes()));
            document["proof"] = proof.clone();
            if *vta
                .tamper_document
                .lock()
                .unwrap()
            {
                document["credentialSubject"] = json!({ "id": "did:key:zSomeoneElse" });
            }
            let echoed = vta
                .echo_key_id
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| vta.key_id.clone());
            return Json(json!({
                "id": "urn:uuid:envelope",
                "payload": {
                    "document": document,
                    "proof": proof,
                    "keyId": echoed,
                    "signerDid": vta.did(),
                }
            }));
        }
        if type_uri.contains("keys/sign-jws") {
            vta.sign_calls
                .fetch_add(1, Ordering::SeqCst);
            *vta.last_sign_request
                .lock()
                .unwrap() = Some(payload.clone());
            let mut header = payload["header"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            header.insert("alg".to_string(), json!("EdDSA"));
            let tamper = *vta.tamper_jws.lock().unwrap();
            let mut claims = payload["payload"].clone();
            let mut signing = (*vta.signing).clone();
            match tamper {
                Some(JwsTamper::Claims) => claims["injected"] = json!(true),
                Some(JwsTamper::Header) => {
                    header.insert("kid".to_string(), json!("did:key:zOther#zOther"));
                }
                Some(JwsTamper::Key) => signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]),
                None => {}
            }
            let b64 = |bytes: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes);
            let signing_input = format!(
                "{}.{}",
                b64(&serde_json::to_vec(&Value::Object(header)).unwrap()),
                b64(&serde_json::to_vec(&claims).unwrap()),
            );
            let signature = ed25519_dalek::Signer::sign(&signing, signing_input.as_bytes());
            return Json(json!({
                "id": "urn:uuid:envelope",
                "payload": {
                    "jws": format!("{signing_input}.{}", b64(&signature.to_bytes())),
                    "alg": "EdDSA",
                    "keyId": payload["keyId"],
                }
            }));
        }
        Json(json!({ "error": "unexpected task" }))
    }

    /// What the ML-DSA-87 mock has been asked, and what it holds.
    #[derive(Default)]
    pub(crate) struct MlDsa87State {
        pub did: Option<String>,
        pub log: Option<String>,
        pub key_minted: bool,
        /// Every `keys/create` request, as sent.
        pub key_requests: Vec<Value>,
        /// The `type` of every `keys/create` and `keys/sign-jws` request.
        pub key_tasks: Vec<String>,
        /// Every `webvh/dids/create` request, as sent.
        pub webvh_requests: Vec<Value>,
        /// Answer `webvh/dids/create` with a `403`, after giving the context
        /// `raced_did` as another gateway process would.
        pub refuse_webvh: bool,
        /// Has the built-in template of an ML-DSA-87 context.
        pub has_template: bool,
        /// The key that template publishes, when not the context's own.
        pub template_key: Option<String>,
        pub raced_did: Option<String>,
        /// The `type` of every `keys/sign-document` request.
        pub sign_tasks: Vec<String>,
        /// Sign with a key other than the context's, keeping everything else.
        pub forge: bool,
        /// The DID's Ed25519 update key, which the trust agent records as
        /// `{DID}#key-0` though the document does not list it.
        pub update_key: Option<String>,
        /// The `keyId` of every `keys/sign-jws` request.
        pub jws_key_ids: Vec<String>,
        /// The `type` of every `keys/list` and `keys/show` request.
        pub read_tasks: Vec<String>,
    }

    /// A trust agent holding one context whose `did:webvh` signs with an
    /// ML-DSA-87 key, as `vta-service` serves `keys/sign-document/0.3`: the
    /// `mldsa87-jcs-2024` proof over `SHA-512(JCS(config)) || SHA-512(JCS(document))`,
    /// carrying the document's `@context`. Older versions refuse the key with
    /// `keyTypeUnsupported`, `keys/list` before 0.4 leaves it out, `keys/show`
    /// before 0.3 answers it absent, and an internal ML-DSA-87 key is refused.
    #[derive(Clone)]
    pub(crate) struct MockMlDsa87ContextVta {
        pub context_id: String,
        pub key_id: String,
        signing: Arc<crate::vta::control_key::ControlKey>,
        pub state: Arc<Mutex<MlDsa87State>>,
    }

    impl MockMlDsa87ContextVta {
        /// A context with no DID and no key yet.
        pub(crate) fn empty(
            context_id: &str,
            key_id: &str,
        ) -> Self {
            let mut seed = [0u8; 32];
            seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            Self {
                context_id: context_id.to_string(),
                key_id: key_id.to_string(),
                signing: Arc::new(crate::vta::control_key::ControlKey::ml_dsa_87_from_seeds(seed, [3u8; 32])),
                state: Arc::new(Mutex::new(MlDsa87State::default())),
            }
        }

        /// A context that already signs as a `did:webvh` listing its ML-DSA-87 key.
        pub(crate) async fn with_did(
            context_id: &str,
            key_id: &str,
        ) -> Self {
            Self::with_document(context_id, key_id, crate::vta::context_did::ml_dsa_87_context_document).await
        }

        /// A context that already signs as a `did:webvh` whose document
        /// `document` makes from the context's ML-DSA-87 public key.
        pub(crate) async fn with_document(
            context_id: &str,
            key_id: &str,
            document: impl FnOnce(&str) -> Value,
        ) -> Self {
            let vta = Self::empty(context_id, key_id);
            let (did, log, update_key) = create_webvh(document(&vta.public_key()), "https://vta.example/ctx").await;
            {
                let mut state = vta.state.lock().unwrap();
                state.key_minted = true;
                state.did = Some(did);
                state.log = Some(log);
                state.update_key = Some(update_key);
            }
            vta
        }

        /// The same trust agent, holding the ML-DSA-87 key under `key_id`.
        pub(crate) fn holding_key_as(
            mut self,
            key_id: &str,
        ) -> Self {
            self.key_id = key_id.to_string();
            self
        }

        pub(crate) fn public_key(&self) -> String {
            self.signing
                .public_key_multibase()
        }

        pub(crate) fn did(&self) -> String {
            self.state
                .lock()
                .unwrap()
                .did
                .clone()
                .expect("the context has a DID")
        }

        pub(crate) fn verification_method(&self) -> String {
            format!("{}#{}", self.did(), crate::vta::context_did::ML_DSA_87_METHOD_FRAGMENT)
        }

        pub(crate) fn forge(&self) {
            self.state
                .lock()
                .unwrap()
                .forge = true;
        }

        pub(crate) async fn spawn(&self) -> String {
            let app = Router::new()
                .route("/trust-tasks", post(handle_ml_dsa_87))
                .with_state(self.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener
                .local_addr()
                .expect("addr");
            tokio::spawn(async move {
                axum::serve(listener, app)
                    .await
                    .expect("serve");
            });
            format!("http://{addr}")
        }

        /// A client that signs in with `control`.
        pub(crate) fn client(
            &self,
            url: &str,
            control: crate::vta::control_key::ControlKey,
        ) -> Arc<VtaRestClient> {
            Arc::new(
                VtaRestClient::new(
                    url,
                    "did:webvh:vta.example",
                    Arc::new(control),
                    std::time::Duration::from_secs(5),
                    4,
                    None,
                )
                .expect("build client"),
            )
        }
    }

    /// A `did:webvh` publishing `document` at `url`, its log signed by a fresh
    /// Ed25519 update key: the DID and its one-line log.
    async fn create_webvh(
        document: Value,
        url: &str,
    ) -> (String, String, String) {
        use didwebvh_rs::prelude::{CreateDIDConfig, KeyType, Parameters, create_did, generate_did_key};
        let (_, update_key) = generate_did_key(KeyType::Ed25519).expect("an update key");
        let update_multibase = update_key
            .get_public_keymultibase()
            .expect("a multibase key");
        let parameters = Parameters {
            update_keys: Some(Arc::new(vec![didwebvh_rs::Multibase::new(update_multibase.clone())])),
            ..Default::default()
        };
        let config = CreateDIDConfig::builder()
            .address(url)
            .authorization_key(update_key)
            .did_document(document)
            .parameters(parameters)
            .build()
            .expect("a did:webvh config");
        let created = create_did(config)
            .await
            .expect("a did:webvh");
        let log = serde_json::to_string(created.log_entry()).expect("a log entry");
        (created.did().to_string(), log, update_multibase)
    }

    fn refusal(code: &str) -> axum::response::Response {
        use axum::response::IntoResponse;
        let body = json!({
            "type": "https://trusttasks.org/spec/trust-task-error/0.5",
            "payload": { "code": code, "message": code },
        });
        (axum::http::StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response()
    }

    async fn handle_ml_dsa_87(
        State(vta): State<MockMlDsa87ContextVta>,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let type_uri = body["type"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let payload = body
            .get("payload")
            .cloned()
            .unwrap_or_default();
        let envelope = |payload: Value| Json(json!({ "id": "urn:uuid:envelope", "payload": payload })).into_response();
        if type_uri.contains("auth/challenge") {
            return Json(json!({ "challenge": "c", "sessionId": "s" })).into_response();
        }
        if type_uri.contains("auth/authenticate") {
            return Json(json!({
                "session": { "id": "s", "subject": body["issuer"] },
                "tokens": { "accessToken": "tok", "tokenType": "Bearer", "expiresIn": 3600 }
            }))
            .into_response();
        }
        let key_record = || {
            json!({
                "keyId": vta.key_id, "keyType": "mldsa87", "status": "active",
                "publicKey": vta.public_key(), "contextId": vta.context_id,
            })
        };
        let update_record = || {
            let state = vta.state.lock().unwrap();
            let (did, key) = (state.did.clone()?, state.update_key.clone()?);
            Some(json!({
                "keyId": format!("{did}#key-0"), "keyType": "ed25519", "status": "active",
                "publicKey": key, "contextId": vta.context_id,
            }))
        };
        if type_uri.contains("contexts/create") {
            return envelope(json!({ "id": vta.context_id }));
        }
        if type_uri.contains("contexts/get") {
            let mut record = json!({ "id": vta.context_id, "name": "ctx" });
            if let Some(did) = &vta.state.lock().unwrap().did {
                record["did"] = json!(did);
            }
            return envelope(record);
        }
        if type_uri.contains("dids/list") {
            let did = vta
                .state
                .lock()
                .unwrap()
                .did
                .clone();
            let dids: Vec<Value> = did
                .into_iter()
                .map(|did| json!({ "did": did, "contextId": vta.context_id }))
                .collect();
            return envelope(json!({ "dids": dids }));
        }
        if type_uri.contains("webvh/dids/get") {
            let log = vta
                .state
                .lock()
                .unwrap()
                .log
                .clone()
                .unwrap_or_default();
            return envelope(json!({ "log": log, "record": { "logEntryCount": 1 } }));
        }
        if type_uri.contains("keys/create") {
            let mut state = vta.state.lock().unwrap();
            state
                .key_requests
                .push(payload.clone());
            state
                .key_tasks
                .push(type_uri.clone());
            if !type_uri.ends_with("/0.3") {
                return refusal("keys:invalidArgument");
            }
            if payload["keyType"] != "mldsa87" || payload["internal"] == json!(true) {
                return refusal("keys:invalidArgument");
            }
            if payload["keyId"] != json!(vta.key_id) {
                return refusal("keys:invalidArgument");
            }
            state.key_minted = true;
            return envelope(json!({ "key": key_record() }));
        }
        if type_uri.contains("keys/list") || type_uri.contains("keys/show") {
            vta.state
                .lock()
                .unwrap()
                .read_tasks
                .push(type_uri.clone());
        }
        if type_uri.contains("keys/list") {
            let mut keys = if vta
                .state
                .lock()
                .unwrap()
                .key_minted
                && type_uri.ends_with("/0.4")
            {
                vec![key_record()]
            } else {
                Vec::new()
            };
            keys.extend(update_record());
            return envelope(json!({ "keys": keys }));
        }
        if type_uri.contains("keys/show") {
            let update = update_record();
            if let Some(update) = update.filter(|record| record["keyId"] == payload["keyId"]) {
                return envelope(json!({ "key": update }));
            }
            if payload["keyId"] != json!(vta.key_id) {
                return refusal("keys:notFound");
            }
            if !type_uri.ends_with("/0.3") {
                return envelope(json!({ "key": null }));
            }
            return envelope(json!({ "key": key_record() }));
        }
        if type_uri.contains("webvh/dids/create") {
            vta.state
                .lock()
                .unwrap()
                .webvh_requests
                .push(payload.clone());
            {
                let mut state = vta.state.lock().unwrap();
                if state.refuse_webvh {
                    state.did = state.raced_did.take();
                    return (axum::http::StatusCode::FORBIDDEN, Json(json!({ "code": "permissionDenied" })))
                        .into_response();
                }
            }
            let document = match (payload.get("template"), payload.get("didDocument")) {
                (Some(template), None) => {
                    let mut state = vta.state.lock().unwrap();
                    if !state.has_template || *template != json!(crate::vta::context_did::ML_DSA_87_TEMPLATE) {
                        let name = template
                            .as_str()
                            .unwrap_or_default();
                        let body = json!({ "payload": {
                            "code": "taskFailed",
                            "message": format!("not found: DID template '{name}' not found (searched global, builtin)"),
                            "details": { "reason": "not_found" },
                        }});
                        return (axum::http::StatusCode::NOT_FOUND, Json(body)).into_response();
                    }
                    state.key_minted = true;
                    let key = state
                        .template_key
                        .clone()
                        .unwrap_or_else(|| vta.public_key());
                    crate::vta::context_did::ml_dsa_87_context_document(&key)
                }
                (None, Some(document)) => document.clone(),
                _ => return refusal("invalidArgument"),
            };
            let url = payload["url"]
                .as_str()
                .unwrap_or("https://vta.example/ctx")
                .to_string();
            let (did, log, update_key) = create_webvh(document, &url).await;
            let mut state = vta.state.lock().unwrap();
            state.did = Some(did.clone());
            state.log = Some(log.clone());
            state.update_key = Some(update_key);
            return envelope(json!({ "did": did, "logEntry": log }));
        }
        if type_uri.contains("keys/sign-document") {
            vta.state
                .lock()
                .unwrap()
                .sign_tasks
                .push(type_uri.clone());
            if !type_uri.ends_with("/0.3") {
                return refusal("keys/sign-document:keyTypeUnsupported");
            }
            if payload["keyId"] != json!(vta.key_id) {
                return refusal("keys:notFound");
            }
            let mut document = payload["document"].clone();
            let mut config = json!({
                "type": "DataIntegrityProof",
                "cryptosuite": "mldsa87-jcs-2024",
                "created": "2026-01-01T00:00:00Z",
                "verificationMethod": vta.verification_method(),
                "proofPurpose": payload["proofPurpose"].as_str().unwrap_or("assertionMethod"),
            });
            if let Some(context) = document.get("@context") {
                config["@context"] = context.clone();
            }
            for member in ["challenge", "domain"] {
                if let Some(value) = payload[member].as_str() {
                    config[member] = json!(value);
                }
            }
            let forger = crate::vta::control_key::ControlKey::ml_dsa_87_from_seeds([42u8; 32], [43u8; 32]);
            let forge = vta
                .state
                .lock()
                .unwrap()
                .forge;
            let signer: &dyn crate::vta::control_key::SignerKeyProvider = if forge {
                &forger
            } else {
                vta.signing.as_ref()
            };
            let proof = crate::identity::ssi::di_jcs::ml_dsa_87_jcs_proof(&document, config, signer).await;
            document["proof"] = proof.clone();
            return envelope(json!({
                "document": document,
                "proof": proof,
                "keyId": vta.key_id,
                "signerDid": vta.did(),
            }));
        }
        if type_uri.contains("keys/sign-jws") {
            {
                let mut state = vta.state.lock().unwrap();
                state.jws_key_ids.push(
                    payload["keyId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                );
                state
                    .key_tasks
                    .push(type_uri.clone());
            }
            if !type_uri.ends_with("/0.3") {
                return refusal("keys/sign-jws:keyTypeUnsupported");
            }
            if payload["keyId"] != json!(vta.key_id) {
                return refusal("keys:notFound");
            }
            let b64 = |bytes: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes);
            let mut header = payload["header"].clone();
            header["alg"] = json!(crate::jwt_bearer::ml_dsa::ALG);
            let input = format!(
                "{}.{}",
                b64(&serde_json::to_vec(&header).expect("header")),
                b64(&serde_json::to_vec(&payload["payload"]).expect("payload")),
            );
            let signature = crate::vta::control_key::SignerKeyProvider::sign(vta.signing.as_ref(), input.as_bytes())
                .await
                .expect("ML-DSA-87 signs");
            return envelope(json!({
                "jws": format!("{input}.{}", b64(&signature)),
                "alg": crate::jwt_bearer::ml_dsa::ALG,
                "keyId": vta.key_id,
            }));
        }
        Json(json!({ "error": "unexpected task" })).into_response()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::mock::{MockContextVta, MockMlDsa87ContextVta};
    use super::*;

    fn credential(did: &str) -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": did,
            "credentialSubject": { "id": "did:key:zAgent" },
        })
    }

    #[test]
    fn the_identity_is_the_did_and_the_active_ed25519_key_it_names() {
        let context = json!({ "did": "did:key:z6MkAbc" });
        let keys = json!({ "keys": [
            { "keyId": "other", "keyType": "ed25519", "status": "active", "publicKey": "z6MkOther" },
            { "keyId": "ctx-issuer", "keyType": "ed25519", "status": "active", "publicKey": "z6MkAbc" },
        ]});
        let identity = identity_from_records("ctx", &context, &keys).expect("an identity");
        assert_eq!(identity.did, "did:key:z6MkAbc");
        assert_eq!(identity.key_id, "ctx-issuer");
        assert_eq!(identity.verification_method, "did:key:z6MkAbc#z6MkAbc");
    }

    const WEBVH: &str = "did:webvh:QmScid:gw.example.com:vta-issuer:ctx-0123456789abcdef0123";

    fn context_keys() -> Value {
        json!({ "keys": [
            { "keyId": "old", "keyType": "ed25519", "status": "revoked", "publicKey": "z6MkOld" },
            { "keyId": "did-key-0", "keyType": "ed25519", "status": "active", "publicKey": "z6MkCurrent" },
        ]})
    }

    /// A context that signs as a `did:webvh` signs with the `assertionMethod`
    /// whose key it holds, named as the document names it.
    #[test]
    fn a_did_webvh_identity_is_its_assertion_method_the_context_holds() {
        for (shape, document) in [
            (
                "a full reference",
                json!({
                    "verificationMethod": [{ "id": format!("{WEBVH}#key-0"), "publicKeyMultibase": "z6MkCurrent" }],
                    "assertionMethod": [format!("{WEBVH}#key-0")],
                }),
            ),
            (
                "a relative reference",
                json!({
                    "verificationMethod": [{ "id": "#key-0", "publicKeyMultibase": "z6MkCurrent" }],
                    "assertionMethod": ["#key-0"],
                }),
            ),
            (
                "an embedded method",
                json!({ "assertionMethod": [{ "id": format!("{WEBVH}#key-0"), "publicKeyMultibase": "z6MkCurrent" }] }),
            ),
        ] {
            let identity = webvh_identity_from_document("ctx", WEBVH, &document, &context_keys())
                .unwrap_or_else(|e| panic!("{shape}: {e}"));
            assert_eq!(identity.did, WEBVH, "{shape}");
            assert_eq!(identity.key_id, "did-key-0", "{shape}");
            assert_eq!(identity.verification_method, format!("{WEBVH}#key-0"), "{shape}");
        }
    }

    /// A `did:webvh` whose methods the context does not hold, or holds only as
    /// a revoked key, or lists only for authentication, is not one it signs as.
    #[test]
    fn a_did_webvh_the_context_does_not_hold_is_refused() {
        for (what, document) in [
            (
                "a key held elsewhere",
                json!({
                    "verificationMethod": [{ "id": "#key-0", "publicKeyMultibase": "z6MkSomeoneElse" }],
                    "assertionMethod": ["#key-0"],
                }),
            ),
            (
                "a revoked key",
                json!({
                    "verificationMethod": [{ "id": "#key-0", "publicKeyMultibase": "z6MkOld" }],
                    "assertionMethod": ["#key-0"],
                }),
            ),
            (
                "authentication only",
                json!({
                    "verificationMethod": [{ "id": "#key-0", "publicKeyMultibase": "z6MkCurrent" }],
                    "authentication": ["#key-0"],
                }),
            ),
        ] {
            let err = webvh_identity_from_document("ctx", WEBVH, &document, &context_keys())
                .expect_err(what)
                .to_string();
            assert!(err.contains("no assertionMethod"), "{what}: {err}");
        }
    }

    #[test]
    fn a_context_without_an_identity_is_refused_with_the_reason() {
        let keys =
            json!({ "keys": [{ "keyId": "k", "keyType": "ed25519", "status": "active", "publicKey": "z6MkAbc" }] });
        for (what, context, needle) in [
            ("no DID", json!({}), "no DID"),
            ("a did:web", json!({ "did": "did:web:example.com" }), "only a did:key"),
            ("a DID no key backs", json!({ "did": "did:key:z6MkNobody" }), "no active Ed25519 key"),
        ] {
            let err = identity_from_records("ctx", &context, &keys)
                .expect_err(what)
                .to_string();
            assert!(err.contains(needle), "{what}: {err}");
        }
    }

    #[test]
    fn a_revoked_or_non_ed25519_key_does_not_back_the_did() {
        let context = json!({ "did": "did:key:z6MkAbc" });
        for (status, key_type) in [("revoked", "ed25519"), ("active", "p256")] {
            let keys =
                json!({ "keys": [{ "keyId": "k", "keyType": key_type, "status": status, "publicKey": "z6MkAbc" }] });
            assert!(
                identity_from_records("ctx", &context, &keys).is_err(),
                "a {status} {key_type} key must not be the context's identity"
            );
        }
    }

    #[tokio::test]
    async fn a_document_is_signed_as_the_context_and_the_proof_is_the_one_that_verifies() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let signed = resolver
            .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, None, None)
            .await
            .expect("signed");

        assert_eq!(signed["proof"]["verificationMethod"], json!(vta.verification_method()));
        assert_eq!(signed["proof"]["proofPurpose"], json!("assertionMethod"));
        assert_eq!(signed["proof"]["cryptosuite"], json!("eddsa-jcs-2022"));
        let request = vta
            .last_sign_request
            .lock()
            .unwrap()
            .clone()
            .expect("a request");
        assert_eq!(request["keyId"], json!("ctx-issuer"), "the key is named, resolved from the context");
        assert!(
            request
                .get("challenge")
                .is_none()
                && request
                    .get("domain")
                    .is_none()
        );
    }

    /// The proof the mock builds is accepted by the library the gateway verifies
    /// with — so the other tests, which sign through the mock, are not testing
    /// a proof no verifier would accept.
    #[tokio::test]
    async fn the_proof_verifies_with_the_gateways_own_library() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let signed = resolver
            .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, None, None)
            .await
            .expect("signed");

        let proof: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(signed["proof"].clone()).expect("proof deserialises");
        let mut unsigned = signed.clone();
        unsigned
            .as_object_mut()
            .unwrap()
            .remove("proof");
        let (_, public) = multibase::decode(&vta.public_key).expect("multibase");
        proof
            .verify_with_public_key(&unsigned, &public[2..], affinidi_data_integrity::VerifyOptions::default())
            .expect("the proof must verify");
    }

    #[tokio::test]
    async fn a_challenge_and_domain_are_carried_into_the_proof() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let signed = resolver
            .sign_document(credential(&vta.did()), PURPOSE_AUTHENTICATION, Some("nonce-123"), Some("verifier.example"))
            .await
            .expect("signed");

        assert_eq!(signed["proof"]["challenge"], json!("nonce-123"));
        assert_eq!(signed["proof"]["domain"], json!("verifier.example"));
        assert_eq!(signed["proof"]["proofPurpose"], json!("authentication"));
    }

    #[tokio::test]
    async fn a_response_echoing_a_different_key_is_refused() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        *vta.echo_key_id
            .lock()
            .unwrap() = Some("some-other-key".to_string());
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let err = resolver
            .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, None, None)
            .await
            .expect_err("an attribution mismatch must not yield a document")
            .to_string();
        assert!(err.contains("some-other-key"), "{err}");
    }

    /// The echoed key id and algorithm are right, but the token is not the one
    /// asked for: other claims, another key named in its header, or a signature
    /// the context's key does not verify. Each is refused, never passed on.
    #[tokio::test]
    async fn a_returned_jws_that_is_not_the_token_asked_for_is_refused() {
        use super::mock::JwsTamper;
        for (tamper, expected) in [
            (JwsTamper::Claims, "payload is not the claims sent"),
            (JwsTamper::Header, "`kid`"),
            (JwsTamper::Key, "does not verify"),
        ] {
            let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
            *vta.tamper_jws.lock().unwrap() = Some(tamper);
            let url = vta.spawn().await;
            let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

            let err = resolver
                .sign_jws(&json!({ "iss": vta.did(), "sub": "task" }), "JWT")
                .await
                .expect_err("a token that is not the one asked for must not be published")
                .to_string();
            assert!(err.contains(expected), "{expected}: {err}");
        }
    }

    #[tokio::test]
    async fn a_returned_jws_is_the_token_asked_for_and_verifies() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());
        let claims = json!({ "iss": vta.did(), "sub": "task" });

        let jws = resolver
            .sign_jws(&claims, "JWT")
            .await
            .expect("a token the context's key signed");

        crate::vta::authority::verify_returned_token(
            &crate::vta::authority::ReturnedToken {
                jws: &jws,
                key_id: "ctx-issuer",
                alg: "EdDSA",
            },
            "ctx-issuer",
            &vta.verification_method(),
            "JWT",
            &claims,
            &vta.public_key,
        )
        .expect("the token asked for, signed by the context's key");
    }

    /// A proof that names the context's key and the document sent, but that
    /// the context's key did not make, is refused rather than published.
    #[tokio::test]
    async fn a_document_proof_another_key_made_is_refused() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        *vta.tamper_jws.lock().unwrap() = Some(super::mock::JwsTamper::Key);
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let err = resolver
            .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, None, None)
            .await
            .expect_err("a proof the context's key did not make must not be passed on")
            .to_string();

        assert!(err.contains("does not verify"), "{err}");
    }

    #[tokio::test]
    async fn a_document_changed_in_transit_is_refused() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        *vta.tamper_document
            .lock()
            .unwrap() = true;
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let err = resolver
            .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, None, None)
            .await
            .expect_err("a document that is not the one sent must not be passed on")
            .to_string();
        assert!(err.contains("not the document that was sent"), "{err}");
    }

    /// The listing is paged, and a key on a later page is still the context's
    /// key: stopping at the first `nextCursor` would report it missing.
    #[tokio::test]
    async fn a_key_on_a_later_page_of_the_listing_is_found() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        *vta.paged_listing
            .lock()
            .unwrap() = true;
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let identity = resolver
            .identity()
            .await
            .expect("the key on the second page must be found");

        assert_eq!(identity.key_id, "ctx-issuer");
        let requests = vta
            .list_requests
            .lock()
            .unwrap()
            .clone();
        assert_eq!(requests.len(), 2, "both pages must be read");
        assert_eq!(requests[1]["cursor"], json!("page-2"), "the cursor must be passed back unchanged");
        assert_eq!(requests[0]["status"], json!("active"));
    }

    /// A trust agent older than the gateway supports is named as such: the
    /// task it does not serve, what it serves instead, and the oldest release
    /// that works.
    #[tokio::test]
    async fn a_trust_agent_that_does_not_serve_the_key_listing_is_named_as_too_old() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        *vta.older_release
            .lock()
            .unwrap() = true;
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let err = resolver
            .identity()
            .await
            .expect_err("a trust agent that cannot list the context's keys gives it no identity")
            .to_string();

        assert_eq!(
            err,
            "listing the keys of context `gw/ctx`: VTA returned HTTP 422 (unsupportedVersion): the trust agent \
             does not serve keys/list/0.2 (it serves keys/list/0.1); this gateway needs VTA 0.79.0 or later"
        );
    }

    /// A released trust agent that serves `keys/list/0.2` but not 0.4 still
    /// gives an Ed25519 context its identity.
    #[tokio::test]
    async fn a_trust_agent_without_keys_list_0_4_is_listed_through_0_2() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        *vta.released_listing
            .lock()
            .unwrap() = true;
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let identity = resolver
            .identity()
            .await
            .expect("the listing falls back to keys/list/0.2");

        assert_eq!(identity.key_id, "ctx-issuer");
        assert_eq!(*vta.list_types.lock().unwrap(), TASKS_KEYS_LIST.map(str::to_string));
    }
    #[tokio::test]
    async fn the_identity_is_resolved_once() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(vta.client(&url), "gw/ctx".to_string());

        let first = resolver
            .identity()
            .await
            .expect("identity");
        let second = resolver
            .identity()
            .await
            .expect("identity");
        assert_eq!(first, second);
        for _ in 0..2 {
            resolver
                .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, None, None)
                .await
                .expect("signed");
        }
        assert_eq!(
            vta.sign_calls
                .load(Ordering::SeqCst),
            2
        );
    }

    /// An ML-DSA-87 context key is found through `keys/list/0.4`: an older
    /// listing leaves it out.
    #[tokio::test]
    async fn an_ml_dsa_87_context_identity_is_listed_through_keys_list_0_4() {
        let vta = MockMlDsa87ContextVta::with_did("gw/ctx", "ctx-issuer-mldsa87").await;
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(
            vta.client(&url, crate::vta::control_key::ControlKey::from_seed([7u8; 32])),
            "gw/ctx".to_string(),
        )
        .with_hosted_logs(None);

        let identity = resolver
            .identity()
            .await
            .expect("identity");

        assert_eq!(identity.key_id, "ctx-issuer-mldsa87");
        let read_tasks = vta
            .state
            .lock()
            .unwrap()
            .read_tasks
            .clone();
        assert!(!read_tasks.is_empty());
        assert!(
            read_tasks
                .iter()
                .all(|task| task == TASKS_KEYS_LIST[0]),
            "{read_tasks:?}"
        );
    }

    /// A context that signs as a `did:webvh` listing an ML-DSA-87 key signs
    /// through `keys/sign-document/0.3`, and what comes back carries an
    /// `mldsa87-jcs-2024` proof that verifies under that key.
    #[tokio::test]
    async fn an_ml_dsa_87_context_signs_with_mldsa87_jcs_2024_through_sign_document_0_3() {
        let vta = MockMlDsa87ContextVta::with_did("gw/ctx", "ctx-issuer-mldsa87").await;
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(
            vta.client(&url, crate::vta::control_key::ControlKey::from_seed([7u8; 32])),
            "gw/ctx".to_string(),
        )
        .with_hosted_logs(None);

        let identity = resolver
            .identity()
            .await
            .expect("identity");
        assert_eq!(identity.suite, JcsSuite::MlDsa87Jcs2024);
        assert_eq!(identity.key_id, "ctx-issuer-mldsa87");
        assert_eq!(identity.verification_method, vta.verification_method());

        let signed = resolver
            .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, Some("nonce-1"), Some("verifier.example"))
            .await
            .expect("signed");
        assert_eq!(signed["proof"]["cryptosuite"], json!("mldsa87-jcs-2024"));
        assert_eq!(signed["proof"]["@context"], credential(&vta.did())["@context"]);
        let mut unsigned = signed.clone();
        let proof = unsigned
            .as_object_mut()
            .and_then(|members| members.remove("proof"))
            .expect("a proof");
        crate::identity::ssi::di_jcs::verify_jcs_proof_with_key(&unsigned, &proof, &vta.public_key())
            .expect("the proof verifies under the context's ML-DSA-87 key");
        assert_eq!(
            vta.state
                .lock()
                .unwrap()
                .sign_tasks,
            vec![TASK_KEYS_SIGN_DOCUMENT_ML_DSA_87.to_string()]
        );
    }

    #[tokio::test]
    async fn a_forged_ml_dsa_87_proof_from_the_trust_agent_is_refused() {
        let vta = MockMlDsa87ContextVta::with_did("gw/ctx", "ctx-issuer-mldsa87").await;
        vta.forge();
        let url = vta.spawn().await;
        let resolver = ContextIdentityResolver::new(
            vta.client(&url, crate::vta::control_key::ControlKey::from_seed([7u8; 32])),
            "gw/ctx".to_string(),
        )
        .with_hosted_logs(None);

        let err = resolver
            .sign_document(credential(&vta.did()), PURPOSE_ASSERTION_METHOD, None, None)
            .await
            .expect_err("a proof from another key is not the context's");
        assert!(
            err.to_string()
                .contains("does not verify under the context's key"),
            "{err}"
        );
    }

    /// The suite is the key's: an ML-DSA-87 identity accepts nothing but
    /// `mldsa87-jcs-2024`, and an Ed25519 one nothing but `eddsa-jcs-2022`.
    #[test]
    fn a_proof_in_a_suite_other_than_the_keys_is_refused() {
        let identity = |suite| ContextIdentity {
            did: WEBVH.to_string(),
            key_id: "k".to_string(),
            public_key: "z".to_string(),
            verification_method: format!("{WEBVH}#key-0"),
            suite,
        };
        let document = credential(WEBVH);
        for (suite, claimed) in
            [(JcsSuite::MlDsa87Jcs2024, "eddsa-jcs-2022"), (JcsSuite::EddsaJcs2022, "mldsa87-jcs-2024")]
        {
            let proof = json!({
                "type": "DataIntegrityProof",
                "cryptosuite": claimed,
                "verificationMethod": format!("{WEBVH}#key-0"),
                "proofPurpose": PURPOSE_ASSERTION_METHOD,
                "proofValue": "z1",
            });
            let mut secured = document.clone();
            secured["proof"] = proof.clone();
            let result = SignDocumentResult {
                document: secured,
                proof,
                key_id: "k".to_string(),
                signer_did: WEBVH.to_string(),
            };
            let err =
                verify_signed_document(&identity(suite), &document, PURPOSE_ASSERTION_METHOD, None, None, &result)
                    .expect_err("a weaker or other suite");
            assert!(
                err.to_string()
                    .contains(&format!("not `{}`", suite.name())),
                "{err}"
            );
        }
    }

    /// An ML-DSA-87 key backs a `did:webvh`, never a context's `did:key`.
    #[test]
    fn an_ml_dsa_87_key_is_never_a_did_key_identity() {
        let context = json!({ "did": "did:key:zMlDsa" });
        let keys = json!({ "keys": [
            { "keyId": "k", "keyType": "mldsa87", "status": "active", "publicKey": "zMlDsa" },
        ]});
        let err = identity_from_records("ctx", &context, &keys).expect_err("no ML-DSA-87 did:key");
        assert!(
            err.to_string()
                .contains("no active Ed25519 key"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_unreachable_agent_is_an_error_and_never_a_fallback() {
        let vta = MockContextVta::new("gw/ctx", "ctx-issuer");
        let resolver = ContextIdentityResolver::new(vta.client("http://127.0.0.1:1"), "gw/ctx".to_string());
        assert!(
            resolver
                .identity()
                .await
                .is_err()
        );
        assert!(
            resolver
                .sign_document(credential("did:key:zX"), PURPOSE_ASSERTION_METHOD, None, None)
                .await
                .is_err()
        );
    }
}
