//! A mock trust agent, in the test process, for scenarios about the control key
//! the gateway holds for its configured `[vta]` trust agent.
//!
//! It answers what the gateway asks of a trust agent while it connects and
//! rotates: a health check, the authentication handshake, `auth/whoami`, the
//! key listing and creation, and `acl/swap-key`. It can behave as a trust agent
//! that moves the gateway's access entry to a new key, or one that refuses to,
//! and can refuse to sign the gateway in as one verification method, as a trust
//! agent that does not take a new key inside a `did:webvh`.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub const TRUST_AGENT_DID: &str = "did:key:z6MkvnxZrB5vsAFb8AGaDVAqSYYNoz5y2Rgvhccn7xSvx3Aj";

/// What the mock does when the gateway talks to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    /// Knows the gateway by the first key it signs in with and moves that
    /// access entry to a new key on request.
    Accepting,
    /// Knows the gateway the same way, but refuses to move its access entry to
    /// another key.
    RefusingSwap,
}

#[derive(Debug)]
struct AgentState {
    behaviour: Behaviour,
    keys: Vec<Value>,
    creates: usize,
    context_did: Option<String>,
    /// The one DID the gateway is known as. The first DID to authenticate is
    /// taken to be the one the operator granted.
    entry: Option<String>,
    swaps: Vec<(String, String)>,
    refused: usize,
    /// The verification method fragment of every accepted sign-in.
    signed_in_as: Vec<String>,
    /// A fragment it refuses to sign in as: a key it does not take.
    refuses_fragment: Option<String>,
}

#[derive(Debug)]
pub struct MockTrustAgent {
    pub url: String,
    pub key_dir: tempfile::TempDir,
    state: Arc<Mutex<AgentState>>,
    server: JoinHandle<()>,
}

impl Drop for MockTrustAgent {
    fn drop(&mut self) {
        self.server.abort();
    }
}

type Shared = Arc<Mutex<AgentState>>;

async fn health() -> &'static str {
    "ok"
}

async fn trust_tasks(
    State(state): State<Shared>,
    Json(body): Json<Value>,
) -> axum::response::Response {
    let task = body["type"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let mut agent = state
        .lock()
        .expect("mock trust agent state");
    let issuer = body["issuer"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if task.contains("auth/challenge") {
        return Json(json!({ "challenge": "c", "sessionId": "s" })).into_response();
    }
    if task.contains("auth/authenticate") {
        let fragment = body["proof"]["verificationMethod"]
            .as_str()
            .and_then(|m| m.rsplit('#').next())
            .unwrap_or_default()
            .to_string();
        if agent
            .refuses_fragment
            .as_deref()
            == Some(fragment.as_str())
        {
            agent.refused += 1;
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "payload": { "code": "proofInvalid" } })))
                .into_response();
        }
        match &agent.entry {
            None => agent.entry = Some(issuer),
            Some(entry) if *entry != issuer => {
                agent.refused += 1;
                return (StatusCode::FORBIDDEN, Json(json!({ "payload": { "code": "permissionDenied" } })))
                    .into_response();
            }
            Some(_) => {}
        }
        agent
            .signed_in_as
            .push(fragment);
        return Json(json!({
            "threadId": body["id"],
            "session": { "id": body["issuer"], "subject": body["issuer"] },
            "tokens": { "accessToken": "t", "expiresIn": 3600 },
        }))
        .into_response();
    }
    if task.contains("auth/whoami") {
        return Json(json!({ "payload": {
            "roles": ["initiator"], "scopes": ["ctx:gateway"],
            "capabilities": ["context-create", "key-mint", "sign-jws", "sign-document"],
        } }))
        .into_response();
    }
    if task.contains("acl/swap-key") {
        let payload = &body["payload"];
        let current = payload["currentSubject"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let new = payload["newSubject"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let denied = || (StatusCode::FORBIDDEN, Json(json!({ "payload": { "code": "permissionDenied" } })));
        if agent.behaviour == Behaviour::RefusingSwap
            || agent.entry.as_deref() != Some(current.as_str())
            || issuer != current
            || body.get("proof").is_none()
            || link_proof_is_valid(
                payload["linkProof"]
                    .as_str()
                    .unwrap_or_default(),
                &new,
            )
            .is_err()
        {
            return denied().into_response();
        }
        agent.entry = Some(new.clone());
        agent
            .swaps
            .push((current.clone(), new.clone()));
        return Json(json!({ "payload": { "entry": { "subject": new }, "previousSubject": current } })).into_response();
    }
    if task.contains("keys/list") {
        return Json(json!({ "payload": { "keys": agent.keys } })).into_response();
    }
    if task.contains("contexts/get") {
        return Json(json!({ "payload": { "id": "gateway", "did": agent.context_did } })).into_response();
    }
    if task.contains("contexts/update-did") {
        agent.context_did = body["payload"]["did"]
            .as_str()
            .map(str::to_string);
        return Json(json!({ "payload": { "id": "gateway" } })).into_response();
    }
    if task.contains("keys/create") {
        if !body["payload"]["keyId"]
            .as_str()
            .is_some_and(|id| id.ends_with("-issuer"))
        {
            agent.creates += 1;
        }
        let record = json!({
            "keyId": body["payload"]["keyId"], "keyType": "ed25519", "status": "active",
            "publicKey": "z6MkBddMintedPublicKey",
        });
        agent
            .keys
            .push(record.clone());
        return Json(json!({ "payload": { "key": record } })).into_response();
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "unexpected task" }))).into_response()
}

/// What a real trust agent checks before it lets a key take over an access
/// entry: the proof is for this trust agent, is current, and is signed by the
/// new key itself.
fn link_proof_is_valid(
    proof: &str,
    new_subject: &str,
) -> Result<(), String> {
    use base64::Engine;
    use ed25519_dalek::Verifier;
    let parts: Vec<&str> = proof.split('.').collect();
    if parts.len() != 3 {
        return Err("not a compact JWS".to_string());
    }
    let decode = |part: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|e| e.to_string())
    };
    let payload: Value = serde_json::from_slice(&decode(parts[1])?).map_err(|e| e.to_string())?;
    if payload["aud"] != TRUST_AGENT_DID {
        return Err("not for this trust agent".to_string());
    }
    let now = chrono::Utc::now().timestamp() as u64;
    if payload["exp"]
        .as_u64()
        .unwrap_or(0)
        <= now
    {
        return Err("expired".to_string());
    }
    if payload["iss"] != new_subject || payload["vp"]["holder"] != new_subject {
        return Err("not by the new subject".to_string());
    }
    let (_, key_bytes) = multibase::decode(
        new_subject
            .strip_prefix("did:key:")
            .ok_or("not a did:key")?,
    )
    .map_err(|e| e.to_string())?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(
        key_bytes[2..]
            .try_into()
            .map_err(|_| "key length".to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let signature = ed25519_dalek::Signature::from_slice(&decode(parts[2])?).map_err(|e| e.to_string())?;
    key.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .map_err(|e| e.to_string())
}

impl MockTrustAgent {
    pub async fn start(behaviour: Behaviour) -> Self {
        let state = Arc::new(Mutex::new(AgentState {
            behaviour,
            keys: Vec::new(),
            creates: 0,
            context_did: None,
            entry: None,
            swaps: Vec::new(),
            refused: 0,
            signed_in_as: Vec::new(),
            refuses_fragment: None,
        }));
        let app = Router::new()
            .route("/health", get(health))
            .route("/trust-tasks", post(trust_tasks))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the mock trust agent");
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
            key_dir: tempfile::tempdir().expect("a folder for the control key"),
            state,
            server,
        }
    }

    /// Where the gateway keeps its control key.
    pub fn control_key_path(&self) -> std::path::PathBuf {
        self.key_dir
            .path()
            .join("vta_control_key")
    }

    pub fn signing_keys_created(&self) -> usize {
        self.state
            .lock()
            .expect("mock trust agent state")
            .creates
    }

    /// The DID the trust agent currently knows the gateway by.
    pub fn gateway_entry(&self) -> Option<String> {
        self.state
            .lock()
            .expect("mock trust agent state")
            .entry
            .clone()
    }

    /// Every `(from, to)` move of the gateway's access entry.
    pub fn swaps(&self) -> Vec<(String, String)> {
        self.state
            .lock()
            .expect("mock trust agent state")
            .swaps
            .clone()
    }

    /// The verification method fragment of every sign-in it accepted.
    pub fn signed_in_as(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("mock trust agent state")
            .signed_in_as
            .clone()
    }

    /// Refuse every sign-in as this verification method fragment.
    pub fn refuse_fragment(
        &self,
        fragment: &str,
    ) {
        self.state
            .lock()
            .expect("mock trust agent state")
            .refuses_fragment = Some(fragment.to_string());
    }

    /// How many sign-ins were refused because they came from a DID that no
    /// longer holds the entry, or as a key it does not take.
    pub fn refused_sign_ins(&self) -> usize {
        self.state
            .lock()
            .expect("mock trust agent state")
            .refused
    }
}
