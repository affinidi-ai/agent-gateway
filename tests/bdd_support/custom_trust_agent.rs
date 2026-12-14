//! A mock custom trust agent, in the test process, for scenarios about the
//! control key of a connection an operator added.
//!
//! It behaves as the real one does where that matters to a key rotation: on
//! every authentication it fetches the gateway's published `did.jsonl`, finds
//! the verification method the proof names among the document's
//! `authentication` keys, and checks the proof's signature against that key. A
//! DID that was never granted is refused, and a DID that signs in again ends
//! the session it had, so a call on the old token answers `token superseded`.
//! Its answer to authentication is signed by its own `did:key`, as the real
//! one signs every answer, unless a scenario makes it sign as another DID or
//! not at all. It verifies `eddsa-jcs-2022` and `mldsa87-jcs-2024` proofs, the
//! latter through `affinidi-data-integrity` as the real one does, and can play
//! a trust agent without ML-DSA-87, which refuses such a proof as it refuses a
//! bad one. A `did:key` issuer is its own key. Every signed Trust Task's proof
//! is checked the same way as the sign-in's. It moves a grant with
//! `acl/swap-key` as the real one does: the caller names its own DID as the
//! current subject, and the link proof is an EdDSA JWS by a key the new DID's
//! document declares, whatever that DID's method. It can refuse every swap.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const AGENT_SEED: [u8; 32] = [0x5a; 32];
const IMPOSTOR_SEED: [u8; 32] = [0x5b; 32];

fn did_key_of(seed: &[u8; 32]) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes();
    let mut bytes = vec![0xed, 0x01];
    bytes.extend_from_slice(&public);
    format!("did:key:{}", multibase::encode(multibase::Base::Base58Btc, bytes))
}

/// The DID the mock custom trust agent signs its answers as.
pub fn custom_trust_agent_did() -> String {
    did_key_of(&AGENT_SEED)
}

/// Who signs the agent's answer to authentication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AnswerSigner {
    #[default]
    Agent,
    Impostor,
    Nobody,
}

/// Attach the `eddsa-jcs-2022` proof the real trust agent puts on its answers.
fn sign_answer(
    mut answer: Value,
    seed: &[u8; 32],
) -> Value {
    use ed25519_dalek::Signer;
    let did = did_key_of(seed);
    let fragment = did
        .strip_prefix("did:key:")
        .unwrap_or_default();
    let mut proof = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": "2026-01-01T00:00:00Z",
        "verificationMethod": format!("{did}#{fragment}"),
        "proofPurpose": "authentication",
    });
    let mut hash = Sha256::digest(jcs(&proof).as_bytes()).to_vec();
    hash.extend(Sha256::digest(jcs(&answer).as_bytes()));
    let signature = ed25519_dalek::SigningKey::from_bytes(seed).sign(&hash);
    proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, signature.to_bytes()));
    answer["proof"] = proof;
    answer
}

#[derive(Debug, Default)]
struct AgentState {
    gateway_root: Option<String>,
    granted: HashSet<String>,
    sessions: HashMap<String, String>,
    counter: u64,
    only_accepts: Option<String>,
    signed_in: Vec<(String, String)>,
    refused: Vec<String>,
    answer_signer: AnswerSigner,
    unavailable: bool,
    without_ml_dsa_87: bool,
    proof_suites: Vec<String>,
    refuses_swaps: bool,
    swaps: Vec<(String, String)>,
}

#[derive(Debug)]
pub struct CustomTrustAgent {
    pub url: String,
    state: Arc<Mutex<AgentState>>,
    server: JoinHandle<()>,
}

impl Drop for CustomTrustAgent {
    fn drop(&mut self) {
        self.server.abort();
    }
}

type Shared = Arc<Mutex<AgentState>>;

async fn health() -> &'static str {
    "ok"
}

fn connection_id_of(did: &str) -> Option<String> {
    did.split(':')
        .next_back()
        .map(str::to_string)
}

fn jcs(value: &Value) -> String {
    serde_json_canonicalizer::to_string(value).expect("canonical JSON")
}

/// The check the real trust agent makes, in the proof's cryptosuite.
fn proof_verifies(
    document: &Value,
    public_multibase: &str,
    without_ml_dsa_87: bool,
) -> bool {
    match document["proof"]["cryptosuite"].as_str() {
        Some("eddsa-jcs-2022") => eddsa_proof_verifies(document, public_multibase),
        Some("mldsa87-jcs-2024") if !without_ml_dsa_87 => ml_dsa_87_proof_verifies(document, public_multibase),
        _ => false,
    }
}

fn ml_dsa_87_proof_verifies(
    document: &Value,
    public_multibase: &str,
) -> bool {
    use affinidi_secrets_resolver::multicodec::{ML_DSA_87_PUB, MultiEncoded};
    let Ok(proof) = serde_json::from_value::<affinidi_data_integrity::DataIntegrityProof>(document["proof"].clone())
    else {
        return false;
    };
    let mut unsecured = document.clone();
    unsecured
        .as_object_mut()
        .map(|o| o.remove("proof"));
    let Ok((_, key)) = multibase::decode(public_multibase) else {
        return false;
    };
    let Ok(key) = MultiEncoded::new(&key) else {
        return false;
    };
    key.codec() == ML_DSA_87_PUB
        && proof
            .verify_with_public_key(&unsecured, key.data(), affinidi_data_integrity::VerifyOptions::new())
            .is_ok()
}

fn eddsa_proof_verifies(
    document: &Value,
    public_multibase: &str,
) -> bool {
    use ed25519_dalek::Verifier;
    let Some(proof) = document.get("proof") else {
        return false;
    };
    let Some(proof_value) = proof["proofValue"].as_str() else {
        return false;
    };
    let mut unsecured = document.clone();
    unsecured
        .as_object_mut()
        .map(|o| o.remove("proof"));
    let mut config = proof.clone();
    config
        .as_object_mut()
        .map(|o| o.remove("proofValue"));
    let mut hash = Sha256::digest(jcs(&config).as_bytes()).to_vec();
    hash.extend(Sha256::digest(jcs(&unsecured).as_bytes()));
    let Ok((_, signature)) = multibase::decode(proof_value) else {
        return false;
    };
    let Ok(signature) = ed25519_dalek::Signature::from_slice(&signature) else {
        return false;
    };
    let Ok((_, key)) = multibase::decode(public_multibase) else {
        return false;
    };
    let Some(key) = key
        .get(2..)
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
    else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .map(|k| {
            k.verify(&hash, &signature)
                .is_ok()
        })
        .unwrap_or(false)
}

/// The keys the newest entry of a published log declares for authentication, as
/// `(fragment, publicKeyMultibase)`.
fn keys_declared(log: &str) -> Vec<(String, String)> {
    let Some(last) = log
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str::<Value>(l).ok())
    else {
        return Vec::new();
    };
    let state = &last["state"];
    let authenticating: Vec<String> = state["authentication"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    state["verificationMethod"]
        .as_array()
        .map(|methods| {
            methods
                .iter()
                .filter_map(|m| {
                    let id = m["id"].as_str()?;
                    authenticating
                        .iter()
                        .any(|a| a == id)
                        .then(|| {
                            (
                                id.rsplit('#')
                                    .next()
                                    .unwrap_or_default()
                                    .to_string(),
                                m["publicKeyMultibase"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_string(),
                            )
                        })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The keys `did` declares for authentication: its own key for a `did:key`,
/// the published log's otherwise.
async fn declared_keys_of(
    root: &str,
    did: &str,
) -> Option<Vec<(String, String)>> {
    if let Some(multibase) = did.strip_prefix("did:key:") {
        return Some(vec![(multibase.to_string(), multibase.to_string())]);
    }
    fetch_log(root, did)
        .await
        .map(|log| keys_declared(&log))
}

async fn fetch_log(
    root: &str,
    did: &str,
) -> Option<String> {
    let id = connection_id_of(did)?;
    reqwest::get(format!("{root}/vta-auth/{id}/did.jsonl"))
        .await
        .ok()?
        .text()
        .await
        .ok()
}

fn denied(code: &str) -> axum::response::Response {
    (StatusCode::FORBIDDEN, Json(json!({ "payload": { "code": code } }))).into_response()
}

async fn trust_tasks(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> axum::response::Response {
    let task = body["type"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let issuer = body["issuer"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    if state
        .lock()
        .expect("mock state")
        .unavailable
    {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "restarting" }))).into_response();
    }

    if task.contains("auth/challenge") {
        return Json(json!({ "challenge": "c", "sessionId": "s" })).into_response();
    }

    if let Some(suite) = body["proof"]["cryptosuite"].as_str() {
        state
            .lock()
            .expect("mock state")
            .proof_suites
            .push(suite.to_string());
    }

    if task.contains("auth/authenticate") {
        let (root, granted) = {
            let s = state
                .lock()
                .expect("mock state");
            (s.gateway_root.clone(), s.granted.contains(&issuer))
        };
        if !granted {
            return denied("permissionDenied");
        }
        let Some(declared) = declared_keys_of(
            root.as_deref()
                .unwrap_or_default(),
            &issuer,
        )
        .await
        else {
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "payload": { "code": "didUnresolvable" } })))
                .into_response();
        };
        let method = body["proof"]["verificationMethod"]
            .as_str()
            .unwrap_or_default();
        let fragment = method
            .rsplit('#')
            .next()
            .unwrap_or_default()
            .to_string();
        let public = declared
            .iter()
            .find(|(f, _)| *f == fragment)
            .map(|(_, mb)| mb.clone());
        let mut s = state
            .lock()
            .expect("mock state");
        let accepted = public
            .as_deref()
            .is_some_and(|mb| proof_verifies(&body, mb, s.without_ml_dsa_87))
            && s.only_accepts
                .as_deref()
                .is_none_or(|only| only == fragment);
        if !accepted {
            s.refused.push(fragment);
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "payload": { "code": "proofInvalid" } })))
                .into_response();
        }
        s.counter += 1;
        let claims = json!({ "role": "initiator", "contexts": ["custom"], "n": s.counter });
        let token =
            format!("h.{}.s{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string()), s.counter);
        s.sessions
            .insert(issuer.clone(), token.clone());
        s.signed_in
            .push((issuer, fragment));
        let answer = json!({
            "threadId": body["id"],
            "session": { "id": body["issuer"], "subject": body["issuer"] },
            "tokens": { "accessToken": token, "expiresIn": 3600 },
        });
        let answer = match s.answer_signer {
            AnswerSigner::Agent => sign_answer(answer, &AGENT_SEED),
            AnswerSigner::Impostor => sign_answer(answer, &IMPOSTOR_SEED),
            AnswerSigner::Nobody => answer,
        };
        return Json(answer).into_response();
    }

    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string();
    let current = state
        .lock()
        .expect("mock state")
        .sessions
        .get(&issuer)
        .cloned();
    if current.as_deref() != Some(bearer.as_str()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized: token superseded" }))).into_response();
    }
    if body.get("proof").is_some() {
        let (root, without_ml_dsa_87) = {
            let s = state
                .lock()
                .expect("mock state");
            (s.gateway_root.clone(), s.without_ml_dsa_87)
        };
        let fragment = body["proof"]["verificationMethod"]
            .as_str()
            .and_then(|m| m.rsplit('#').next())
            .unwrap_or_default()
            .to_string();
        let declared = declared_keys_of(
            root.as_deref()
                .unwrap_or_default(),
            &issuer,
        )
        .await
        .unwrap_or_default();
        let verified = declared
            .iter()
            .find(|(f, _)| *f == fragment)
            .is_some_and(|(_, mb)| proof_verifies(&body, mb, without_ml_dsa_87));
        if !verified {
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "payload": { "code": "proofInvalid" } })))
                .into_response();
        }
    }
    if task.contains("acl/swap-key") {
        return swap_key(&state, &issuer, &body["payload"]).await;
    }
    if task.contains("auth/whoami") {
        return Json(json!({ "payload": {
            "roles": ["initiator"], "scopes": ["ctx:custom"],
            "capabilities": ["context-create", "key-mint", "sign-jws", "sign-document"],
        } }))
        .into_response();
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "unexpected task" }))).into_response()
}

/// Move the caller's grant to `newSubject`, as the real agent does.
async fn swap_key(
    state: &Shared,
    issuer: &str,
    payload: &Value,
) -> axum::response::Response {
    let current = payload["currentSubject"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let new = payload["newSubject"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let (root, refuses, granted) = {
        let s = state
            .lock()
            .expect("mock state");
        (s.gateway_root.clone(), s.refuses_swaps, s.granted.contains(&current))
    };
    if refuses || current != issuer || !granted || current == new {
        return denied("permissionDenied");
    }
    let proof = payload["linkProof"]
        .as_str()
        .unwrap_or_default();
    if !link_proof_verifies(
        proof,
        &new,
        root.as_deref()
            .unwrap_or_default(),
    )
    .await
    {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "payload": { "code": "invalidProof" } }))).into_response();
    }
    let mut s = state
        .lock()
        .expect("mock state");
    s.granted.remove(&current);
    s.granted.insert(new.clone());
    s.swaps
        .push((current.clone(), new.clone()));
    Json(json!({ "payload": { "entry": { "subject": new }, "previousSubject": current } })).into_response()
}

/// An EdDSA JWS for this agent, current, by `new_subject`, signed by the
/// Ed25519 key its `kid` names in `new_subject`'s document.
async fn link_proof_verifies(
    proof: &str,
    new_subject: &str,
    root: &str,
) -> bool {
    use ed25519_dalek::Verifier;
    let parts: Vec<&str> = proof.split('.').collect();
    let [header, claims, signature] = parts.as_slice() else {
        return false;
    };
    let decode = |part: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .ok()
    };
    let (Some(header_json), Some(claims_json), Some(signature)) = (decode(header), decode(claims), decode(signature))
    else {
        return false;
    };
    let (Ok(head), Ok(body)) =
        (serde_json::from_slice::<Value>(&header_json), serde_json::from_slice::<Value>(&claims_json))
    else {
        return false;
    };
    let kid = head["kid"]
        .as_str()
        .unwrap_or_default();
    let now = chrono::Utc::now().timestamp() as u64;
    if head["alg"] != "EdDSA"
        || body["aud"] != custom_trust_agent_did()
        || body["exp"]
            .as_u64()
            .unwrap_or(0)
            <= now
        || body["iss"] != new_subject
        || body["vp"]["holder"] != new_subject
        || kid.split('#').next() != Some(new_subject)
    {
        return false;
    }
    let fragment = kid
        .rsplit('#')
        .next()
        .unwrap_or_default();
    let Some(public) = declared_keys_of(root, new_subject)
        .await
        .and_then(|keys| {
            keys.into_iter()
                .find(|(f, _)| f == fragment)
        })
        .and_then(|(_, mb)| multibase::decode(mb).ok())
        .and_then(|(_, bytes)| {
            bytes
                .get(2..)
                .and_then(|k| <[u8; 32]>::try_from(k).ok())
        })
    else {
        return false;
    };
    let (Ok(key), Ok(signature)) =
        (ed25519_dalek::VerifyingKey::from_bytes(&public), ed25519_dalek::Signature::from_slice(&signature))
    else {
        return false;
    };
    key.verify(format!("{header}.{claims}").as_bytes(), &signature)
        .is_ok()
}

impl CustomTrustAgent {
    pub async fn start() -> Self {
        let state: Shared = Arc::default();
        let app = Router::new()
            .route("/health", get(health))
            .route("/trust-tasks", post(trust_tasks))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the mock custom trust agent");
        let url = format!(
            "http://{}",
            listener
                .local_addr()
                .expect("local address")
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { url, state, server }
    }

    /// Where the agent reads the gateway's published DIDs from.
    pub fn read_dids_from(
        &self,
        gateway_root: &str,
    ) {
        self.state
            .lock()
            .expect("mock state")
            .gateway_root = Some(gateway_root.to_string());
    }

    /// The operator granted this DID on the trust agent.
    pub fn grant(
        &self,
        did: &str,
    ) {
        self.state
            .lock()
            .expect("mock state")
            .granted
            .insert(did.to_string());
    }

    /// Accept sign-ins only as this verification method fragment: a trust agent
    /// that does not take a new key.
    pub fn only_accept(
        &self,
        fragment: &str,
    ) {
        self.state
            .lock()
            .expect("mock state")
            .only_accepts = Some(fragment.to_string());
    }

    /// Who signs the agent's answers to authentication from now on.
    pub fn sign_answers_as(
        &self,
        signer: AnswerSigner,
    ) {
        self.state
            .lock()
            .expect("mock state")
            .answer_signer = signer;
    }

    /// Answer every task with `503`, as an agent that is restarting does.
    pub fn become_unavailable(&self) {
        self.state
            .lock()
            .expect("mock state")
            .unavailable = true;
    }

    /// Play a trust agent that has no `mldsa87-jcs-2024`: it refuses such a
    /// proof with the answer it gives any proof it cannot verify.
    pub fn without_ml_dsa_87(&self) {
        self.state
            .lock()
            .expect("mock state")
            .without_ml_dsa_87 = true;
    }

    /// Refuse every `acl/swap-key`, as an agent whose operator forbids it.
    pub fn refuse_swaps(&self) {
        self.state
            .lock()
            .expect("mock state")
            .refuses_swaps = true;
    }

    /// Every `(from, to)` move of a grant.
    pub fn swaps(&self) -> Vec<(String, String)> {
        self.state
            .lock()
            .expect("mock state")
            .swaps
            .clone()
    }

    /// Whether the agent grants `did` now.
    pub fn grants(
        &self,
        did: &str,
    ) -> bool {
        self.state
            .lock()
            .expect("mock state")
            .granted
            .contains(did)
    }

    /// The cryptosuite of every signed Trust Task the gateway sent, in order.
    pub fn proof_suites(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("mock state")
            .proof_suites
            .clone()
    }

    /// The DID an impostor signs its answers as.
    pub fn impostor_did() -> String {
        did_key_of(&IMPOSTOR_SEED)
    }

    /// The fragment of the key the gateway last signed in with.
    pub fn last_signed_in_as(&self) -> Option<String> {
        self.state
            .lock()
            .expect("mock state")
            .signed_in
            .last()
            .map(|(_, f)| f.clone())
    }

    pub fn refused_fragments(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("mock state")
            .refused
            .clone()
    }

    /// The published log of `did`, as the agent fetches it.
    pub async fn published_log(
        &self,
        did: &str,
    ) -> String {
        let root = self
            .state
            .lock()
            .expect("mock state")
            .gateway_root
            .clone()
            .unwrap_or_default();
        fetch_log(&root, did)
            .await
            .unwrap_or_default()
    }

    /// The `(fragment, publicKeyMultibase)` of every key the published DID of
    /// `did` declares for authentication now.
    pub async fn published_keys(
        &self,
        did: &str,
    ) -> Vec<(String, String)> {
        keys_declared(&self.published_log(did).await)
    }

    /// Resolve the published DID of `did` now and list the fragments it
    /// declares for authentication.
    pub async fn published_fragments(
        &self,
        did: &str,
    ) -> Vec<String> {
        let root = self
            .state
            .lock()
            .expect("mock state")
            .gateway_root
            .clone()
            .unwrap_or_default();
        let log = fetch_log(&root, did)
            .await
            .unwrap_or_default();
        keys_declared(&log)
            .into_iter()
            .map(|(f, _)| f)
            .collect()
    }
}
