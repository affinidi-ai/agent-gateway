//! A mock trust agent, in the test process, that really signs.
//!
//! It holds one context and one Ed25519 key, and the context signs as the
//! `did:key` of that key. It answers the authentication handshake with a
//! session token scoped to that context, the key and context reads, and
//! `keys/sign-jws` and `keys/sign-document` the way the real agent does, so
//! what the gateway hands out verifies against the key only this mock holds.
//! Stopping it leaves the gateway with an agent it cannot reach. It can also
//! hold an ML-DSA-87 token key, named as a verification method of a
//! `did:webvh` the way a trust agent names such keys, and signing
//! `keys/sign-jws/0.3` with `alg: ML-DSA-87`, refusing it at older versions as
//! a conforming trust agent does, as it leaves the key out of `keys/list`
//! before 0.4 and answers it absent at `keys/show` before 0.3. Started with an
//! ML-DSA-87 context, that `did:webvh` is real: the context signs as it, the
//! mock serves its log, and `keys/sign-document/0.3` signs `mldsa87-jcs-2024`
//! with the key, while the trust agent's own DID stays the `did:key` of its
//! Ed25519 key.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Debug)]
struct Agent {
    context_id: String,
    key_id: String,
    signing: SigningKey,
    public_multibase: String,
    older_release: AtomicBool,
    /// Refuse every signing request with `403 permissionDenied`, as a trust
    /// agent does once the grant no longer carries the signing capabilities.
    grant_withdrawn: AtomicBool,
    /// Refuse `keys/sign-document` with `403 permissionDenied` while still
    /// signing tokens, as a trust agent whose grant keeps `sign-jws` but not
    /// `sign-document` does.
    document_signing_withdrawn: AtomicBool,
    /// Serve `keys/list/0.2` and `keys/show/0.1` only, as a released trust
    /// agent does.
    released: AtomicBool,
    ml_dsa_token_key: Option<MlDsaTokenKey>,
    /// The `type` of every `keys/sign-jws` request.
    sign_jws_tasks: std::sync::Mutex<Vec<String>>,
    /// The `type` of every `keys/list` and `keys/show` request.
    key_read_tasks: std::sync::Mutex<Vec<String>>,
}

const KEYS_LIST_0_1: &str = "https://trusttasks.org/spec/keys/list/0.1";
const KEYS_LIST_0_2: &str = "https://trusttasks.org/spec/keys/list/0.2";
const KEYS_SHOW_0_1: &str = "https://trusttasks.org/spec/keys/show/0.1";

#[derive(Debug)]
struct MlDsaTokenKey {
    key_id: String,
    seed: [u8; 32],
    public: Vec<u8>,
    /// The `did:webvh` that lists the key as `#key-0`, and its log.
    did: String,
    log: String,
    /// Present when the context signs as that `did:webvh`.
    context: Option<MlDsaContext>,
}

#[derive(Debug)]
struct MlDsaContext {
    /// Sign the context's documents with another ML-DSA-87 key.
    forge: AtomicBool,
}

fn ml_dsa_87_multibase(public: &[u8]) -> String {
    let mut multicodec = vec![0x92, 0x24];
    multicodec.extend_from_slice(public);
    multibase::encode(multibase::Base::Base58Btc, &multicodec)
}

fn mldsa87_jcs_hash(
    config: &Value,
    document: &Value,
) -> Vec<u8> {
    let mut hash = Sha512::digest(jcs(config).as_bytes()).to_vec();
    hash.extend(Sha512::digest(jcs(document).as_bytes()));
    hash
}

/// The proof configuration `keys/sign-document` builds for `request`, in `cryptosuite`.
fn proof_config(
    cryptosuite: &str,
    verification_method: String,
    request: &Value,
) -> Value {
    let mut proof = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": cryptosuite,
        "created": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "verificationMethod": verification_method,
        "proofPurpose": request["proofPurpose"].as_str().unwrap_or("assertionMethod"),
    });
    if let Some(context) = request["document"].get("@context") {
        proof["@context"] = context.clone();
    }
    for member in ["challenge", "domain"] {
        if let Some(value) = request[member].as_str() {
            proof[member] = json!(value);
        }
    }
    proof
}

impl MlDsaTokenKey {
    /// A fresh ML-DSA-87 key, published as `#key-0` of a new `did:webvh`.
    async fn published(
        context_id: &str,
        context: Option<MlDsaContext>,
    ) -> Self {
        use didwebvh_rs::prelude::{CreateDIDConfig, KeyType, Parameters, create_did, generate_did_key};
        let mut seed = [0u8; 32];
        seed.copy_from_slice(
            &uuid::Uuid::new_v4()
                .as_bytes()
                .repeat(2),
        );
        let public = affinidi_crypto::ml_dsa::generate_ml_dsa_87(Some(&seed))
            .public_bytes
            .clone();
        let (_, update_key) = generate_did_key(KeyType::Ed25519).expect("an update key");
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"],
            "id": "{DID}",
            "verificationMethod": [{
                "id": "{DID}#key-0", "type": "Multikey", "controller": "{DID}",
                "publicKeyMultibase": ml_dsa_87_multibase(&public),
            }],
            "authentication": ["{DID}#key-0"],
            "assertionMethod": ["{DID}#key-0"],
        });
        let created = create_did(
            CreateDIDConfig::builder()
                .address(format!("https://trust-agent.example.com/{context_id}"))
                .authorization_key(update_key.clone())
                .did_document(document)
                .parameters(Parameters {
                    update_keys: Some(Arc::new(vec![didwebvh_rs::Multibase::new(
                        update_key
                            .get_public_keymultibase()
                            .expect("a multibase key"),
                    )])),
                    ..Default::default()
                })
                .build()
                .expect("a did:webvh create config"),
        )
        .await
        .expect("create the did:webvh");
        let did = created.did().to_string();
        Self {
            key_id: format!("{did}#key-0"),
            seed,
            public,
            log: serde_json::to_string(created.log_entry()).expect("a log entry"),
            did,
            context,
        }
    }

    fn record(
        &self,
        context_id: &str,
    ) -> Value {
        json!({
            "keyId": self.key_id, "keyType": "mldsa87", "status": "active",
            "publicKey": ml_dsa_87_multibase(&self.public), "contextId": context_id,
        })
    }

    /// `keys/sign-document/0.3` as the context's `did:webvh`.
    fn sign_document(
        &self,
        context: &MlDsaContext,
        request: &Value,
    ) -> Value {
        let mut document = request["document"].clone();
        let mut proof = proof_config("mldsa87-jcs-2024", self.key_id.clone(), request);
        let seed = if context
            .forge
            .load(Ordering::SeqCst)
        {
            [42u8; 32]
        } else {
            self.seed
        };
        let signature = affinidi_crypto::ml_dsa::sign_ml_dsa_87(&seed, &mldsa87_jcs_hash(&proof, &document))
            .expect("ML-DSA-87 sign");
        proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, signature));
        document["proof"] = proof.clone();
        json!({ "document": document, "proof": proof, "keyId": self.key_id, "signerDid": self.did })
    }

    fn sign_jws(
        &self,
        request: &Value,
    ) -> Value {
        let mut header = request["header"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        header.insert("alg".to_string(), json!("ML-DSA-87"));
        let input = format!(
            "{}.{}",
            b64(&serde_json::to_vec(&Value::Object(header)).expect("header")),
            b64(&serde_json::to_vec(&request["payload"]).expect("payload")),
        );
        let signature = affinidi_crypto::ml_dsa::sign_ml_dsa_87(&self.seed, input.as_bytes()).expect("ML-DSA-87 sign");
        json!({ "jws": format!("{input}.{}", b64(&signature)), "alg": "ML-DSA-87", "keyId": self.key_id })
    }
}

impl Agent {
    fn did(&self) -> String {
        format!("did:key:{}", self.public_multibase)
    }

    /// The one version of the `keys/list` or `keys/show` `task` this release
    /// serves, when it does not serve them all.
    fn served_key_read(
        &self,
        task: &str,
    ) -> Option<&'static str> {
        let listing = task.contains("keys/list");
        if listing
            && self
                .older_release
                .load(Ordering::SeqCst)
        {
            return Some(KEYS_LIST_0_1);
        }
        self.released
            .load(Ordering::SeqCst)
            .then_some(if listing {
                KEYS_LIST_0_2
            } else {
                KEYS_SHOW_0_1
            })
    }

    fn ml_dsa_context(&self) -> Option<(&MlDsaTokenKey, &MlDsaContext)> {
        self.ml_dsa_token_key
            .as_ref()
            .and_then(|key| {
                key.context
                    .as_ref()
                    .map(|context| (key, context))
            })
    }

    fn context_did(&self) -> String {
        self.ml_dsa_context()
            .map_or_else(|| self.did(), |(key, _)| key.did.clone())
    }

    fn verification_method(&self) -> String {
        format!("{}#{}", self.did(), self.public_multibase)
    }

    fn key_record(&self) -> Value {
        json!({
            "keyId": self.key_id, "keyType": "ed25519", "status": "active",
            "publicKey": self.public_multibase, "contextId": self.context_id,
        })
    }
}

#[derive(Debug)]
pub struct SigningTrustAgent {
    pub url: String,
    agent: Arc<Agent>,
    server: JoinHandle<()>,
    /// The key the gateway is told to sign with, when not the one it holds
    /// for tokens.
    named_key_id: Option<String>,
}

impl Drop for SigningTrustAgent {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn jcs(value: &Value) -> String {
    serde_json_canonicalizer::to_string(value).expect("canonical JSON")
}

fn eddsa_jcs_hash(
    config: &Value,
    document: &Value,
) -> Vec<u8> {
    let mut hash = Sha256::digest(jcs(config).as_bytes()).to_vec();
    hash.extend(Sha256::digest(jcs(document).as_bytes()));
    hash
}

async fn health() -> &'static str {
    "ok"
}

fn answer(payload: Value) -> axum::response::Response {
    Json(json!({ "payload": payload })).into_response()
}

fn sign_jws(
    agent: &Agent,
    request: &Value,
) -> Value {
    let mut header = request["header"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    header.insert("alg".to_string(), json!("EdDSA"));
    let input = format!(
        "{}.{}",
        b64(&serde_json::to_vec(&Value::Object(header)).expect("header")),
        b64(&serde_json::to_vec(&request["payload"]).expect("payload")),
    );
    let signature = agent
        .signing
        .sign(input.as_bytes());
    json!({ "jws": format!("{input}.{}", b64(&signature.to_bytes())), "alg": "EdDSA", "keyId": agent.key_id })
}

/// Attach the `eddsa-jcs-2022` proof a trust agent puts on its answers, made with the key of its DID.
fn sign_answer(
    agent: &Agent,
    mut answer: Value,
) -> Value {
    let mut proof = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": "2026-01-01T00:00:00Z",
        "verificationMethod": agent.verification_method(),
        "proofPurpose": "authentication",
    });
    let signature = agent
        .signing
        .sign(&eddsa_jcs_hash(&proof, &answer));
    proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, signature.to_bytes()));
    answer["proof"] = proof;
    answer
}

fn sign_document(
    agent: &Agent,
    request: &Value,
) -> Value {
    let mut document = request["document"].clone();
    let mut proof = proof_config("eddsa-jcs-2022", agent.verification_method(), request);
    let signature = agent
        .signing
        .sign(&eddsa_jcs_hash(&proof, &document));
    proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, signature.to_bytes()));
    document["proof"] = proof.clone();
    json!({ "document": document, "proof": proof, "keyId": agent.key_id, "signerDid": agent.did() })
}

/// How a trust agent refuses a request it cannot serve.
fn refusal(code: &str) -> axum::response::Response {
    let refusal = json!({
        "type": "https://trusttasks.org/spec/trust-task-error/0.5",
        "payload": { "code": code, "message": code },
    });
    (StatusCode::UNPROCESSABLE_ENTITY, Json(refusal)).into_response()
}

/// How a release refuses a `task` version it does not serve, naming the one it does.
fn unserved_refusal(
    task: &str,
    served: &str,
) -> axum::response::Response {
    let refusal = json!({
        "type": "https://trusttasks.org/spec/trust-task-error/0.5",
        "payload": {
            "code": "unsupportedVersion",
            "inResponseTo": { "typeUri": task },
            "details": {
                "requestedType": task,
                "servedVersions": [served],
            },
        },
    });
    (StatusCode::UNPROCESSABLE_ENTITY, Json(refusal)).into_response()
}

async fn trust_tasks(
    State(agent): State<Arc<Agent>>,
    Json(body): Json<Value>,
) -> axum::response::Response {
    let task = body["type"]
        .as_str()
        .unwrap_or_default();
    let request = &body["payload"];
    if task.contains("keys/sign-jws") {
        agent
            .sign_jws_tasks
            .lock()
            .expect("the sign-jws log")
            .push(task.to_string());
    }
    let refused = (task.contains("keys/sign-jws") || task.contains("keys/sign-document"))
        && agent
            .grant_withdrawn
            .load(Ordering::SeqCst)
        || task.contains("keys/sign-document")
            && agent
                .document_signing_withdrawn
                .load(Ordering::SeqCst);
    if refused {
        let refusal = json!({
            "type": "https://trusttasks.org/spec/trust-task-error/0.5",
            "payload": { "code": "permissionDenied", "message": "permissionDenied" },
        });
        return (StatusCode::FORBIDDEN, Json(refusal)).into_response();
    }
    if task.contains("auth/challenge") {
        return Json(json!({ "challenge": "c", "sessionId": "s" })).into_response();
    }
    if task.contains("auth/authenticate") {
        let claims = json!({ "role": "initiator", "contexts": [agent.context_id] });
        let token = format!("h.{}.s", b64(claims.to_string().as_bytes()));
        let answer = json!({
            "threadId": body["id"],
            "session": { "id": body["issuer"], "subject": body["issuer"] },
            "tokens": { "accessToken": token, "expiresIn": 3600 },
        });
        return Json(sign_answer(&agent, answer)).into_response();
    }
    if task.contains("auth/whoami") {
        return answer(json!({
            "roles": ["initiator"], "scopes": [format!("ctx:{}", agent.context_id)],
            "capabilities": ["sign-jws", "sign-document"],
        }));
    }
    if task.contains("contexts/get") {
        return answer(json!({ "id": agent.context_id, "did": agent.context_did() }));
    }
    if let Some(key) = &agent.ml_dsa_token_key
        && task.contains("dids/list")
    {
        return answer(json!({ "dids": [{ "did": key.did, "contextId": agent.context_id }] }));
    }
    if let Some(key) = &agent.ml_dsa_token_key
        && task.contains("webvh/dids/get")
        && request["did"] == key.did
    {
        return answer(json!({ "log": key.log, "record": { "logEntryCount": 1 } }));
    }
    if task.contains("keys/list") || task.contains("keys/show") {
        agent
            .key_read_tasks
            .lock()
            .expect("the key read log")
            .push(task.to_string());
        if let Some(served) = agent.served_key_read(task)
            && task != served
        {
            return unserved_refusal(task, served);
        }
    }
    if task.contains("keys/list") {
        let mut keys = vec![agent.key_record()];
        if task.ends_with("/0.4") {
            keys.extend(
                agent
                    .ml_dsa_token_key
                    .iter()
                    .map(|key| key.record(&agent.context_id)),
            );
        }
        return answer(json!({ "keys": keys }));
    }
    if let Some(key) = agent
        .ml_dsa_token_key
        .as_ref()
        .filter(|key| request["keyId"] == key.key_id)
    {
        if task.contains("keys/show") {
            if !task.ends_with("/0.3") {
                return answer(json!({ "key": null }));
            }
            return answer(json!({ "key": key.record(&agent.context_id) }));
        }
        if task.contains("keys/sign-jws") {
            if !task.ends_with("/0.3") {
                return refusal("keys/sign-jws:keyTypeUnsupported");
            }
            return answer(key.sign_jws(request));
        }
        if let Some(context) = &key.context
            && task.contains("keys/sign-document")
        {
            if !task.ends_with("/0.3") {
                return refusal("keys/sign-document:keyTypeUnsupported");
            }
            return answer(key.sign_document(context, request));
        }
    }
    if task.contains("keys/show") && request["keyId"] == agent.key_id {
        return answer(json!({ "key": agent.key_record() }));
    }
    if task.contains("keys/sign-jws") && request["keyId"] == agent.key_id {
        return answer(sign_jws(&agent, request));
    }
    if task.contains("keys/sign-document") && request["keyId"] == agent.key_id {
        return answer(sign_document(&agent, request));
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "unexpected task" }))).into_response()
}

impl SigningTrustAgent {
    pub async fn start(
        context_id: &str,
        key_id: &str,
    ) -> Self {
        Self::spawn(context_id, key_id, None).await
    }

    /// An agent whose context also holds an ML-DSA-87 token key, the method
    /// `#key-0` of a `did:webvh` and held under that id; [`Self::key_id`]
    /// names that key.
    pub async fn start_with_ml_dsa_87_token_key(context_id: &str) -> Self {
        let key = MlDsaTokenKey::published(context_id, None).await;
        Self::spawn(context_id, &format!("{context_id}-ed25519"), Some(key)).await
    }

    /// [`Self::start_with_ml_dsa_87_token_key`], but holding the key under a
    /// record name, as the gateway provisions a context's key.
    pub async fn start_with_ml_dsa_87_token_key_by_record(context_id: &str) -> Self {
        let mut key = MlDsaTokenKey::published(context_id, None).await;
        key.key_id = format!("{context_id}-issuer-mldsa87");
        Self::spawn(context_id, &format!("{context_id}-ed25519"), Some(key)).await
    }

    /// An agent whose context signs as a real `did:webvh` listing an ML-DSA-87
    /// key, under `assertionMethod` and `authentication`; [`Self::key_id`]
    /// names that key, `#key-0` of the DID.
    pub async fn start_with_ml_dsa_87_context(context_id: &str) -> Self {
        let context = MlDsaContext { forge: AtomicBool::new(false) };
        let key = MlDsaTokenKey::published(context_id, Some(context)).await;
        Self::spawn(context_id, &format!("{context_id}-ed25519"), Some(key)).await
    }

    /// An agent whose `did:webvh` publishes an ML-DSA-87 key as `#key-0`,
    /// while the agent holds its Ed25519 key under that id, as a trust agent
    /// holds a DID's update key; [`Self::key_id`] names that id.
    pub async fn start_with_update_key_named_as_its_ml_dsa_87_method(context_id: &str) -> Self {
        let mut key = MlDsaTokenKey::published(context_id, None).await;
        let method = std::mem::replace(&mut key.key_id, format!("{context_id}-issuer-mldsa87"));
        let mut agent = Self::spawn(context_id, &method, Some(key)).await;
        agent.named_key_id = Some(method);
        agent
    }

    async fn spawn(
        context_id: &str,
        key_id: &str,
        ml_dsa_token_key: Option<MlDsaTokenKey>,
    ) -> Self {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let signing = SigningKey::from_bytes(&seed);
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(
            signing
                .verifying_key()
                .as_bytes(),
        );
        let agent = Arc::new(Agent {
            context_id: context_id.to_string(),
            key_id: key_id.to_string(),
            public_multibase: multibase::encode(multibase::Base::Base58Btc, &multicodec),
            signing,
            older_release: AtomicBool::new(false),
            grant_withdrawn: AtomicBool::new(false),
            document_signing_withdrawn: AtomicBool::new(false),
            released: AtomicBool::new(false),
            ml_dsa_token_key,
            sign_jws_tasks: std::sync::Mutex::new(Vec::new()),
            key_read_tasks: std::sync::Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route("/health", get(health))
            .route("/trust-tasks", post(trust_tasks))
            .with_state(Arc::clone(&agent));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the mock signing trust agent");
        let url = format!(
            "http://{}",
            listener
                .local_addr()
                .expect("local address")
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            url,
            agent,
            server,
            named_key_id: None,
        }
    }

    /// Answer from now on like a release that serves `keys/list/0.1` only.
    pub fn become_older_release(&self) {
        self.agent
            .older_release
            .store(true, Ordering::SeqCst);
    }

    /// Refuse every signing request from now on, as a trust agent does once
    /// the gateway's grant no longer carries `sign-jws` and `sign-document`.
    pub fn withdraw_grant(&self) {
        self.agent
            .grant_withdrawn
            .store(true, Ordering::SeqCst);
    }

    /// Refuse every document signing request from now on while still signing
    /// tokens, as a trust agent whose grant no longer carries `sign-document`.
    pub fn withdraw_document_signing(&self) {
        self.agent
            .document_signing_withdrawn
            .store(true, Ordering::SeqCst);
    }

    /// Answer from now on like a released trust agent, which serves
    /// `keys/list/0.2` and `keys/show/0.1` but no newer version of either.
    pub fn become_released_trust_agent(&self) {
        self.agent
            .released
            .store(true, Ordering::SeqCst);
    }

    /// The `type` of every `keys/list` and `keys/show` request this agent was sent.
    pub fn key_read_tasks(&self) -> Vec<String> {
        self.agent
            .key_read_tasks
            .lock()
            .expect("the key read log")
            .clone()
    }

    /// The `type` of every `keys/sign-jws` request this agent was sent.
    pub fn sign_jws_tasks(&self) -> Vec<String> {
        self.agent
            .sign_jws_tasks
            .lock()
            .expect("the sign-jws log")
            .clone()
    }

    /// Stop answering: the gateway can no longer reach this trust agent.
    pub fn stop(&self) {
        self.server.abort();
    }

    pub fn context_id(&self) -> &str {
        &self.agent.context_id
    }

    /// The key the gateway is told to sign tokens with: the ML-DSA-87 one
    /// when the agent holds it.
    pub fn key_id(&self) -> &str {
        if let Some(named) = &self.named_key_id {
            return named;
        }
        self.agent
            .ml_dsa_token_key
            .as_ref()
            .map_or(&self.agent.key_id, |key| &key.key_id)
    }

    /// The `did:webvh` that publishes the ML-DSA-87 token key, and its method
    /// that does.
    pub fn ml_dsa_87_method(&self) -> (String, String) {
        let key = self
            .agent
            .ml_dsa_token_key
            .as_ref()
            .expect("the agent holds an ML-DSA-87 token key");
        (key.did.clone(), format!("{}#key-0", key.did))
    }

    /// The raw public key of the ML-DSA-87 token key.
    pub fn ml_dsa_87_public_key(&self) -> &[u8] {
        &self
            .agent
            .ml_dsa_token_key
            .as_ref()
            .expect("the agent holds an ML-DSA-87 token key")
            .public
    }

    /// The base64url ML-DSA-87 signature of the token key over a JWS signing input.
    pub fn ml_dsa_87_signature(
        &self,
        input: &str,
    ) -> String {
        let key = self
            .agent
            .ml_dsa_token_key
            .as_ref()
            .expect("the agent holds an ML-DSA-87 token key");
        b64(&affinidi_crypto::ml_dsa::sign_ml_dsa_87(&key.seed, input.as_bytes()).expect("ML-DSA-87 sign"))
    }

    /// Whether a compact JWS was signed by the ML-DSA-87 token key.
    pub fn signed_ml_dsa_87_jws(
        &self,
        jws: &str,
    ) -> bool {
        let Some((input, signature)) = jws.rsplit_once('.') else {
            return false;
        };
        let Ok(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature) else {
            return false;
        };
        affinidi_crypto::ml_dsa::verify_ml_dsa_87(self.ml_dsa_87_public_key(), input.as_bytes(), &signature).is_ok()
    }

    /// The DID the context signs as: the `did:key` of its Ed25519 key, or its
    /// ML-DSA-87 `did:webvh`.
    pub fn context_did(&self) -> String {
        self.agent.context_did()
    }

    /// The trust agent's own DID, which signs its answers.
    pub fn vta_did(&self) -> String {
        self.agent.did()
    }

    /// Sign the ML-DSA-87 context's documents with another key from now on.
    pub fn forge_ml_dsa_87_proofs(&self) {
        self.agent
            .ml_dsa_context()
            .expect("an ML-DSA-87 context")
            .1
            .forge
            .store(true, Ordering::SeqCst);
    }

    /// The method the context's documents are proved with.
    pub fn verification_method(&self) -> String {
        self.agent
            .ml_dsa_context()
            .map_or_else(
                || {
                    self.agent
                        .verification_method()
                },
                |(key, _)| key.key_id.clone(),
            )
    }

    /// The public key as the `x` of an Ed25519 JWK.
    pub fn public_jwk_x(&self) -> String {
        b64(self
            .agent
            .signing
            .verifying_key()
            .as_bytes())
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.agent
            .signing
            .verifying_key()
    }

    /// Whether a compact JWS was signed by this agent's key.
    pub fn signed_jws(
        &self,
        jws: &str,
    ) -> bool {
        let parts: Vec<&str> = jws.split('.').collect();
        let [header, payload, signature] = parts[..] else {
            return false;
        };
        let Ok(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature) else {
            return false;
        };
        let Ok(signature) = ed25519_dalek::Signature::from_slice(&signature) else {
            return false;
        };
        self.verifying_key()
            .verify(format!("{header}.{payload}").as_bytes(), &signature)
            .is_ok()
    }

    /// Whether a document carries an `eddsa-jcs-2022` proof, or an
    /// `mldsa87-jcs-2024` one for an ML-DSA-87 context, made by the context's
    /// key over exactly its content.
    pub fn proved_document(
        &self,
        document: &Value,
    ) -> bool {
        let Some(proof) = document.get("proof") else {
            return false;
        };
        let Some(Ok((_, signature))) = proof["proofValue"]
            .as_str()
            .map(multibase::decode)
        else {
            return false;
        };
        let mut unsecured = document.clone();
        unsecured
            .as_object_mut()
            .map(|members| members.remove("proof"));
        let mut config = proof.clone();
        config
            .as_object_mut()
            .map(|members| members.remove("proofValue"));
        if let Some((key, _)) = self.agent.ml_dsa_context() {
            return proof["cryptosuite"] == "mldsa87-jcs-2024"
                && affinidi_crypto::ml_dsa::verify_ml_dsa_87(
                    &key.public,
                    &mldsa87_jcs_hash(&config, &unsecured),
                    &signature,
                )
                .is_ok();
        }
        let Ok(signature) = ed25519_dalek::Signature::from_slice(&signature) else {
            return false;
        };
        self.verifying_key()
            .verify(&eddsa_jcs_hash(&config, &unsecured), &signature)
            .is_ok()
    }
}
