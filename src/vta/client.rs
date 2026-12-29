//! Thin REST/Trust-Task **client** of the VTA (`POST {base_url}/trust-tasks`).
//!
//! The gateway and VTA are separate services; this client speaks the VTA's HTTP
//! Trust-Task surface with the gateway's own `reqwest` stack — it does **not**
//! link `vta-sdk`. It performs the DI-signed auth handshake
//! (`auth/challenge/0.1` → `auth/authenticate/0.3`), caches the session tokens
//! **in memory only**, and dispatches further Trust Tasks with the bearer token.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use uuid::Uuid;

use super::control_key::{ControlKeyReloader, SignerKeyProvider};
use super::di_proof::{PROOF_PURPOSE_AUTHENTICATION, sign_document};
use super::error::VtaError;
use super::onboarding::OnboardingState;
use super::resilience::Resilience;
use super::transport::{HttpsTransport, TrustTaskTransport};
use super::wire::{AuthenticateResponse, ChallengeResponse};
use zeroize::Zeroizing;

pub(crate) const TRUST_TASKS_PATH: &str = "/trust-tasks";
const TASK_AUTH_CHALLENGE: &str = "https://trusttasks.org/spec/auth/challenge/0.1";
const TASK_AUTH_AUTHENTICATE: &str = "https://trusttasks.org/spec/auth/authenticate/0.3";
#[cfg(test)]
const TASK_AUTH_WHOAMI: &str = "https://trusttasks.org/spec/auth/whoami/0.1";

/// A cached, memory-only session. Tokens never touch disk, are **zeroized** when
/// this value is dropped (re-auth replaces it), and carry no `Debug`.
struct Session {
    /// Zeroized on drop so a rotated token does not linger in freed heap.
    access_token: Zeroizing<String>,
    /// Monotonic instant after which the access token is treated as expired.
    expires_at: Instant,
    /// The control key this session was opened with, and which generation of
    /// the client's key that was: a call signs with the key its token belongs
    /// to, even if the key is replaced while the call is being built.
    generation: u64,
    key: Arc<dyn SignerKeyProvider>,
}

/// Thin VTA Trust-Task client. One per configured VTA.
///
/// Carrier-agnostic: the auth handshake, session caching, resilience and error
/// redaction all sit above [`TrustTaskTransport`], so a connection reached over
/// DIDComm behaves identically to one reached over HTTPS.
pub struct VtaRestClient {
    transport: Arc<dyn TrustTaskTransport>,
    vta_did: String,
    /// The current control key and its generation. Replaced when the gateway
    /// rotates its control key; never held across an `.await`.
    control: std::sync::RwLock<(u64, Arc<dyn SignerKeyProvider>)>,
    session: RwLock<Option<Session>>,
    /// Held while a session is opened, so concurrent calls sign in once.
    signing_in: tokio::sync::Mutex<()>,
    /// Back-pressure + circuit breaker so a slow/hung VTA fails fast.
    resilience: Resilience,
    /// Customer-sovereign onboarding checks run after the first auth.
    onboarding: Option<OnboardingState>,
    /// Asked for a newer control key when the trust agent refuses this one.
    key_reloader: std::sync::OnceLock<Arc<dyn ControlKeyReloader>>,
    /// Treat the access token as expired this many seconds early, so a call
    /// started just before expiry does not race the VTA's own clock.
    expiry_skew: Duration,
    /// The last sign-in the trust agent refused, with the key generation it
    /// was for and when. Calls within [`Self::refused_sign_in_ttl`] get the
    /// same refusal instead of signing in again: one request can reach the
    /// same trust agent several times, and an ML-DSA-87 sign-in is ~7 KB.
    refused: std::sync::Mutex<Option<(u64, Instant, VtaError)>>,
    refused_sign_in_ttl: Duration,
}

/// How long a refused sign-in is answered from memory.
const REFUSED_SIGN_IN_TTL: Duration = Duration::from_secs(5);

impl VtaRestClient {
    /// Build a client for `base_url` with a per-call `timeout`, authenticating
    /// as `control_key` to the VTA identified by `vta_did`. `max_concurrent`
    /// bounds in-flight VTA calls; `onboarding` (optional) runs the
    /// grant-scope + record checks after the first authentication.
    pub fn new(
        base_url: &str,
        vta_did: &str,
        control_key: Arc<dyn SignerKeyProvider>,
        timeout: Duration,
        max_concurrent: usize,
        onboarding: Option<OnboardingState>,
    ) -> Result<Self, VtaError> {
        Ok(Self::with_transport(
            Arc::new(HttpsTransport::new(base_url, timeout)?),
            vta_did,
            control_key,
            max_concurrent,
            onboarding,
        ))
    }

    /// Build a client over an explicit carrier. Everything above the
    /// carrier is identical, which is what makes transport a per-connection
    /// choice rather than a code path.
    pub fn with_transport(
        transport: Arc<dyn TrustTaskTransport>,
        vta_did: &str,
        control_key: Arc<dyn SignerKeyProvider>,
        max_concurrent: usize,
        onboarding: Option<OnboardingState>,
    ) -> Self {
        Self {
            transport,
            vta_did: vta_did.to_string(),
            control: std::sync::RwLock::new((0, control_key)),
            session: RwLock::new(None),
            signing_in: tokio::sync::Mutex::new(()),
            resilience: Resilience::new(max_concurrent),
            onboarding,
            key_reloader: std::sync::OnceLock::new(),
            expiry_skew: Duration::from_secs(30),
            refused: std::sync::Mutex::new(None),
            refused_sign_in_ttl: REFUSED_SIGN_IN_TTL,
        }
    }

    /// Ask `reloader` for the stored control key when the trust agent refuses
    /// the one this client holds, and try once more if it is a different one.
    pub fn with_key_reloader(
        self,
        reloader: Arc<dyn ControlKeyReloader>,
    ) -> Self {
        self.set_key_reloader(reloader);
        self
    }

    /// [`Self::with_key_reloader`] on a client already shared. Only the first
    /// reloader set is kept; returns whether this one was.
    pub fn set_key_reloader(
        &self,
        reloader: Arc<dyn ControlKeyReloader>,
    ) -> bool {
        self.key_reloader
            .set(reloader)
            .is_ok()
    }

    /// The carrier this client is using, for metrics and diagnostics.
    /// The trust agent's own DID, as this client was configured with it.
    pub fn vta_did(&self) -> &str {
        &self.vta_did
    }

    pub fn carrier(&self) -> &'static str {
        self.transport.carrier()
    }

    fn current_control(&self) -> (u64, Arc<dyn SignerKeyProvider>) {
        let guard = self
            .control
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.0, Arc::clone(&guard.1))
    }

    /// The DID this client currently authenticates as.
    pub fn control_did(&self) -> String {
        self.current_control()
            .1
            .did()
            .to_string()
    }

    /// The algorithm of the control key this client currently authenticates with.
    #[cfg(test)]
    pub fn control_algorithm(&self) -> crate::config::vta::ControlKeyAlgorithm {
        self.current_control()
            .1
            .algorithm()
    }

    /// Authenticate as `key` from now on.
    ///
    /// The cached session is dropped (its token is zeroized), so the next call
    /// opens a new one as the new DID, and the onboarding check runs again so
    /// the recorded control DID follows the key.
    pub async fn replace_control_key(
        &self,
        key: Arc<dyn SignerKeyProvider>,
    ) {
        {
            let mut guard = self
                .control
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.0 += 1;
            guard.1 = key;
        }
        *self.session.write().await = None;
        if let Some(onboarding) = &self.onboarding {
            onboarding.reset_verified();
        }
    }

    /// Build an unsigned Trust Task document (no `proof`).
    fn build_doc(
        &self,
        issuer: &str,
        type_uri: &str,
        payload: Value,
    ) -> Value {
        json!({
            "id": format!("urn:uuid:{}", Uuid::new_v4()),
            "type": type_uri,
            "issuer": issuer,
            "recipient": self.vta_did,
            "issuedAt": chrono::Utc::now().to_rfc3339(),
            "payload": payload,
        })
    }

    /// POST a Trust Task document through the resilience layer (bounded
    /// concurrency, circuit breaker, ≤1 idempotent retry, metrics). `operation`
    /// labels the metrics.
    async fn post_trust_task<T: DeserializeOwned>(
        &self,
        operation: &str,
        doc: &Value,
        bearer: Option<&str>,
    ) -> Result<T, VtaError> {
        self.resilience
            .run(operation, || self.post_trust_task_once(doc, bearer))
            .await
    }

    /// One carrier attempt, no back-pressure. Response parsing stays here
    /// rather than in the carrier: the flat-vs-envelope shape is a property of
    /// the Trust Task protocol, not of how the document travelled.
    async fn post_trust_task_once<T: DeserializeOwned>(
        &self,
        doc: &Value,
        bearer: Option<&str>,
    ) -> Result<T, VtaError> {
        let body = self
            .transport
            .deliver(doc, bearer)
            .await?;
        parse_response(&body)
    }

    /// Run the full DI-signed auth handshake and cache the session tokens.
    pub async fn authenticate(&self) -> Result<(), VtaError> {
        self.establish()
            .await
            .map(|_| ())
    }

    /// Open a session with the current control key and return its token with the
    /// key it belongs to.
    ///
    /// A refusal (`401`, `403`, or `422`, which a trust agent answers to a proof
    /// it cannot verify) with a reloader set asks it for the stored key; if
    /// that is a different key (another DID, or another fragment of the same
    /// `did:webvh`) the client moves to it and tries once more. Never
    /// more than once, and never anything but the control key: a trust agent that
    /// still refuses is reported as it always was.
    async fn establish(&self) -> Result<(String, Arc<dyn SignerKeyProvider>), VtaError> {
        let first = self.establish_once().await;
        let (Err(VtaError::Http { status: 401 | 403 | 422, .. })
        | Err(VtaError::MlDsa87SignInRefused { status: 401 | 403 | 422, .. })) = &first
        else {
            return first;
        };
        let Some(reloader) = self.key_reloader.get() else {
            return first;
        };
        match reloader.reload().await {
            Some(stored)
                if stored.verification_method()
                    != self
                        .current_control()
                        .1
                        .verification_method() =>
            {
                self.replace_control_key(stored)
                    .await;
                self.establish_once().await
            }
            _ => first,
        }
    }

    async fn establish_once(&self) -> Result<(String, Arc<dyn SignerKeyProvider>), VtaError> {
        self.handshake()
            .await
            .map(|(token, key, _, _)| (token, key))
    }

    /// Open a fresh session and return its access token with the trust agent's
    /// answer as received, proof included, for a caller that has to check who
    /// signed it. The answer holds the token: never log it.
    ///
    /// The answer must be for this sign-in: its `threadId` names the request
    /// it answers, and the session it opened is for this gateway's control DID.
    /// Both are inside what the agent signs, so a caller that checks the
    /// signature has an answer bound to this sign-in, not a replayed one.
    pub async fn authenticate_with_answer(&self) -> Result<(String, Value), VtaError> {
        let (token, key, answer, request_id) = self.handshake().await?;
        if answer
            .get("threadId")
            .and_then(Value::as_str)
            != Some(request_id.as_str())
        {
            return Err(VtaError::Protocol(
                "the trust agent's answer is not for the sign-in request this gateway sent".to_string(),
            ));
        }
        let session = answer
            .get("payload")
            .and_then(|payload| payload.get("session"))
            .or_else(|| answer.get("session"));
        if session
            .and_then(|session| session.get("subject"))
            .and_then(Value::as_str)
            != Some(key.did())
        {
            return Err(VtaError::Protocol(
                "the trust agent's answer opened a session for another DID than this gateway's control DID".to_string(),
            ));
        }
        Ok((token, answer))
    }

    async fn handshake(&self) -> Result<(String, Arc<dyn SignerKeyProvider>, Value, String), VtaError> {
        let (generation, key) = self.current_control();
        // 1. challenge (unsigned): payload = { subject: <control did> }.
        let challenge_doc = self.build_doc(key.did(), TASK_AUTH_CHALLENGE, json!({ "subject": key.did() }));
        let challenge: ChallengeResponse = self
            .post_trust_task("auth", &challenge_doc, None)
            .await?;

        // 2. authenticate (eddsa-jcs-2022 signed): payload = { challenge,
        //    sessionId, scope: [] }.
        let mut auth_doc = self.build_doc(
            key.did(),
            TASK_AUTH_AUTHENTICATE,
            json!({
                "challenge": challenge.challenge,
                "sessionId": challenge.session_id,
                "scope": [],
            }),
        );
        let request_id = auth_doc["id"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let proof = sign_document(&auth_doc, key.as_ref(), PROOF_PURPOSE_AUTHENTICATION).await?;
        auth_doc
            .as_object_mut()
            .expect("auth doc is an object")
            .insert("proof".to_string(), proof);

        let answer: Value = self
            .post_trust_task("auth", &auth_doc, None)
            .await
            .map_err(|e| refusal_of(key.algorithm(), e))?;
        let auth: AuthenticateResponse = parse_answer(&answer)?;

        let expires_at = Instant::now() + Duration::from_secs(auth.tokens.expires_in).saturating_sub(self.expiry_skew);
        let access_token = auth.tokens.access_token;
        // Verify the grant scope + persist the onboarding record once,
        // from the first session token (advisory — never fails the handshake).
        if let Some(onboarding) = &self.onboarding {
            onboarding
                .on_authenticated(key.did(), &access_token)
                .await;
        }
        let token = access_token.clone();
        *self.session.write().await = Some(Session {
            access_token: Zeroizing::new(access_token),
            expires_at,
            generation,
            key: Arc::clone(&key),
        });
        Ok((token, key, answer, request_id))
    }

    /// A live session's token and the key it was opened with, authenticating
    /// when there is none, it has expired, or the control key was replaced.
    async fn session_token(&self) -> Result<(String, Arc<dyn SignerKeyProvider>), VtaError> {
        if let Some(live) = self.live_session().await {
            return Ok(live);
        }
        let _signing_in = self.signing_in.lock().await;
        if let Some(live) = self.live_session().await {
            return Ok(live);
        }
        if let Some(refused) = self.recent_refusal() {
            return Err(refused);
        }
        let established = self.establish().await;
        if let Err(e @ (VtaError::Http { status: 400..=499, .. } | VtaError::MlDsa87SignInRefused { .. })) =
            &established
        {
            *self
                .refused
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some((self.current_control().0, Instant::now(), e.clone()));
        }
        established
    }

    /// The refusal of a sign-in with the current key made moments ago.
    fn recent_refusal(&self) -> Option<VtaError> {
        let generation = self.current_control().0;
        self.refused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .filter(|(refused_for, at, _)| *refused_for == generation && at.elapsed() < self.refused_sign_in_ttl)
            .map(|(_, _, error)| error.clone())
    }

    async fn live_session(&self) -> Option<(String, Arc<dyn SignerKeyProvider>)> {
        let generation = self.current_control().0;
        self.session
            .read()
            .await
            .as_ref()
            .filter(|session| session.generation == generation && Instant::now() < session.expires_at)
            .map(|session| {
                (
                    session
                        .access_token
                        .as_str()
                        .to_owned(),
                    Arc::clone(&session.key),
                )
            })
    }

    /// Drop the session `token` belongs to, after the trust agent superseded it, so the next call
    /// signs in again. A session opened since is kept.
    async fn forget_session(
        &self,
        token: &str,
    ) {
        let mut session = self.session.write().await;
        if session
            .as_ref()
            .is_some_and(|session| session.access_token.as_str() == token)
        {
            *session = None;
        }
    }

    /// A valid access token, authenticating (or re-authenticating on expiry)
    /// as needed. Tokens are cloned out of the memory-only cache for the call.
    #[cfg(test)]
    pub async fn access_token(&self) -> Result<String, VtaError> {
        self.session_token()
            .await
            .map(|(token, _)| token)
    }

    /// What the trust agent says this gateway may do right now
    /// (`auth/whoami/0.1`): its role, its context scopes and its **effective**
    /// capabilities, freshly resolved from the agent's access control entry.
    ///
    /// The task's specification declares its request proof mandatory, so this
    /// is dispatched signed; a bearer-only call is refused `proofRequired`.
    #[cfg(test)]
    pub async fn whoami(&self) -> Result<super::onboarding::Whoami, VtaError> {
        self.dispatch_signed(TASK_AUTH_WHOAMI, json!({}))
            .await
    }

    /// Dispatch a session-authenticated Trust Task, returning its parsed
    /// response payload.
    pub async fn dispatch<T: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: Value,
    ) -> Result<T, VtaError> {
        match self
            .dispatch_once(type_uri, payload.clone())
            .await
        {
            Err(e) if e.is_superseded() => {
                self.dispatch_once(type_uri, payload)
                    .await
            }
            other => other,
        }
    }

    async fn dispatch_once<T: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: Value,
    ) -> Result<T, VtaError> {
        let (token, key) = self.session_token().await?;
        let doc = self.build_doc(key.did(), type_uri, payload);
        // Label metrics by the Trust Task slug (the path segment before the
        // version), e.g. `keys/sign-jws/0.1` → `sign-jws`.
        let operation = type_uri
            .trim_end_matches('/')
            .rsplit('/')
            .nth(1)
            .unwrap_or("dispatch");
        let answer = self
            .post_trust_task(operation, &doc, Some(&token))
            .await;
        self.forget_superseded(&answer, &token)
            .await;
        answer
    }

    async fn forget_superseded<T>(
        &self,
        answer: &Result<T, VtaError>,
        token: &str,
    ) {
        if answer
            .as_ref()
            .is_err_and(VtaError::is_superseded)
        {
            self.forget_session(token)
                .await;
        }
    }

    /// Dispatch a Trust Task whose request document is **DI-signed** by the
    /// control key (proof-of-possession) in addition to carrying the session
    /// bearer — for write tasks whose specification requires a request proof.
    ///
    /// The bearer says a session exists; the proof says *this* request came
    /// from the key behind it. `keys/create` and `contexts/create` both answer
    /// `proofRequired` without one.
    ///
    /// Used in production by context provisioning: a gateway holding
    /// the narrow `context-create` capability creates its own per-surface
    /// contexts, so provisioning is no longer out-of-band. The signing path
    /// (`keys/sign-jws`) uses it too — that specification declares its request
    /// proof mandatory, so a bearer-only call is refused `proofRequired`.
    pub async fn dispatch_signed<T: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: Value,
    ) -> Result<T, VtaError> {
        match self
            .dispatch_signed_once(type_uri, payload.clone(), true)
            .await
        {
            Err(e) if e.is_superseded() => {
                self.dispatch_signed_once(type_uri, payload, true)
                    .await
            }
            other => other,
        }
    }

    /// [`dispatch_signed`](Self::dispatch_signed) for a task that must not be
    /// sent twice, such as `acl/swap-key`: the document goes out at most once,
    /// so any refusal is the trust agent's answer to this request and not to a
    /// repeat of one it already applied.
    pub async fn dispatch_signed_at_most_once<T: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: Value,
    ) -> Result<T, VtaError> {
        self.dispatch_signed_once(type_uri, payload, false)
            .await
    }

    /// [`dispatch_signed`](Self::dispatch_signed) for a task the trust agent's
    /// releases serve under different types: `type_uris` lists them newest
    /// first, and one this trust agent does not serve gives way to the next.
    pub async fn dispatch_signed_newest<T: DeserializeOwned>(
        &self,
        type_uris: &[&str],
        payload: Value,
    ) -> Result<T, VtaError> {
        first_served(type_uris, |type_uri| self.dispatch_signed(type_uri, payload.clone())).await
    }

    /// [`dispatch`](Self::dispatch) over `type_uris`, newest first, as
    /// [`dispatch_signed_newest`](Self::dispatch_signed_newest) does.
    pub async fn dispatch_newest<T: DeserializeOwned>(
        &self,
        type_uris: &[&str],
        payload: Value,
    ) -> Result<T, VtaError> {
        first_served(type_uris, |type_uri| self.dispatch(type_uri, payload.clone())).await
    }

    async fn dispatch_signed_once<T: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: Value,
        retry: bool,
    ) -> Result<T, VtaError> {
        let (token, key) = self.session_token().await?;
        let mut doc = self.build_doc(key.did(), type_uri, payload);
        let proof = sign_document(&doc, key.as_ref(), PROOF_PURPOSE_AUTHENTICATION).await?;
        doc.as_object_mut()
            .expect("doc is an object")
            .insert("proof".to_string(), proof);
        let operation = type_uri
            .trim_end_matches('/')
            .rsplit('/')
            .nth(1)
            .unwrap_or("dispatch");
        let answer = if retry {
            self.post_trust_task(operation, &doc, Some(&token))
                .await
        } else {
            self.resilience
                .run_once(operation, || self.post_trust_task_once(&doc, Some(&token)))
                .await
        };
        self.forget_superseded(&answer, &token)
            .await;
        answer
    }
}

/// `send` over `type_uris`, newest first: a type the trust agent does not serve
/// gives way to the next, and the last such refusal is returned when none is.
async fn first_served<'a, T, F, Fut>(
    type_uris: &[&'a str],
    mut send: F,
) -> Result<T, VtaError>
where
    F: FnMut(&'a str) -> Fut,
    Fut: std::future::Future<Output = Result<T, VtaError>>,
{
    let mut unserved = None;
    for &type_uri in type_uris {
        match send(type_uri).await {
            Err(e) if e.is_unserved_task() => unserved = Some(e),
            other => return other,
        }
    }
    Err(unserved.unwrap_or_else(|| VtaError::Config("no trust task type to dispatch".to_string())))
}

/// A refused sign-in with an ML-DSA-87 key, said as one: the VTA refuses a
/// cryptosuite it does not have exactly as it refuses a bad proof. Nothing
/// retries with another algorithm.
fn refusal_of(
    algorithm: crate::config::vta::ControlKeyAlgorithm,
    error: VtaError,
) -> VtaError {
    match error {
        VtaError::Http {
            status: status @ (400 | 401 | 403 | 422),
            body,
        } if algorithm == crate::config::vta::ControlKeyAlgorithm::MlDsa87 => {
            VtaError::MlDsa87SignInRefused { status, body }
        }
        other => other,
    }
}

/// Parse a VTA response body: either the flat shape, or a Trust-Task
/// `#response` document whose `payload` is the body (the VTA emits the latter;
/// mocks may emit the former).
fn parse_response<T: DeserializeOwned>(body: &str) -> Result<T, VtaError> {
    if let Ok(flat) = serde_json::from_str::<T>(body) {
        return Ok(flat);
    }
    let envelope: Value =
        serde_json::from_str(body).map_err(|e| VtaError::Protocol(format!("response is not JSON: {e}")))?;
    payload_of(&envelope)
}

/// [`parse_response`] over an answer already parsed as JSON.
fn parse_answer<T: DeserializeOwned>(answer: &Value) -> Result<T, VtaError> {
    match <T as serde::Deserialize>::deserialize(answer) {
        Ok(flat) => Ok(flat),
        Err(_) => payload_of(answer),
    }
}

fn payload_of<T: DeserializeOwned>(envelope: &Value) -> Result<T, VtaError> {
    let payload = envelope
        .get("payload")
        .ok_or_else(|| VtaError::Protocol("response has neither the expected shape nor a payload".to_string()))?;
    serde_json::from_value(payload.clone())
        .map_err(|e| VtaError::Protocol(format!("response payload has an unexpected shape: {e}")))
}

/// Trust agents for tests elsewhere in the crate.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A trust agent that refuses every sign-in, counting the attempts.
    pub(crate) async fn spawn_refusing_trust_agent() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use axum::response::IntoResponse;
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        let app = axum::Router::new().route(
            TRUST_TASKS_PATH,
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let counted = Arc::clone(&counted);
                async move {
                    if body["type"]
                        .as_str()
                        .is_some_and(|t| t.contains("auth/authenticate"))
                    {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        return (axum::http::StatusCode::FORBIDDEN, axum::Json(json!({ "error": "forbidden" })))
                            .into_response();
                    }
                    axum::Json(json!({ "challenge": "c", "sessionId": "s" })).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener
            .local_addr()
            .expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), attempts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vta::control_key::ControlKey;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Json, Router, extract::State, routing::post};

    /// Mock-VTA state: counts authenticate calls and controls token lifetime.
    #[derive(Clone)]
    struct MockState {
        auth_count: Arc<AtomicUsize>,
        token_expires_in: u64,
        issuers: Arc<std::sync::Mutex<Vec<String>>>,
        binding: Binding,
    }

    /// How the mock's sign-in answer names the sign-in it answers.
    #[derive(Clone, Copy)]
    enum Binding {
        /// The request's id as `threadId`, and the caller's DID as subject.
        ThisSignIn,
        AnotherRequest,
        AnotherSubject,
    }

    /// Mock `POST /api/trust-tasks`: routes by the Trust Task `type`, asserts the
    /// authenticate document carries an `eddsa-jcs-2022` proof, and returns
    /// canned challenge / token responses.
    async fn trust_tasks(
        State(state): State<MockState>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let type_uri = body
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if type_uri.contains("auth/challenge") {
            return Json(json!({ "challenge": "chal-123", "sessionId": "sess-123" }));
        }
        if type_uri.contains("auth/authenticate") {
            let proof = body
                .get("proof")
                .expect("authenticate document must carry a proof");
            assert_eq!(proof["cryptosuite"], json!("eddsa-jcs-2022"), "eddsa-jcs-2022 proof");
            let proof_value = proof["proofValue"]
                .as_str()
                .expect("proofValue");
            assert!(proof_value.starts_with('z'), "multibase proofValue: {proof_value}");
            let n = state
                .auth_count
                .fetch_add(1, Ordering::SeqCst)
                + 1;
            state
                .issuers
                .lock()
                .unwrap()
                .push(
                    body["issuer"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                );
            let (thread, subject) = match state.binding {
                Binding::ThisSignIn => (body["id"].clone(), body["issuer"].clone()),
                Binding::AnotherRequest => (json!("urn:uuid:another-request"), body["issuer"].clone()),
                Binding::AnotherSubject => (body["id"].clone(), json!("did:key:z6MkSomeoneElse")),
            };
            return Json(json!({
                "threadId": thread,
                "session": { "id": subject, "subject": subject },
                "tokens": {
                    "accessToken": format!("access-token-{n}"),
                    "tokenType": "Bearer",
                    "expiresIn": state.token_expires_in,
                }
            }));
        }
        if type_uri.contains("auth/whoami") {
            assert!(body.get("proof").is_some(), "auth/whoami declares its request proof mandatory");
            return Json(json!({
                "type": "https://trusttasks.org/spec/auth/whoami/0.1#response",
                "payload": {
                    "session": { "id": "s", "subject": "did:key:z6MkGw" },
                    "roles": ["initiator"],
                    "scopes": ["ctx:gateway"],
                    "capabilities": ["context-create", "key-mint", "sign-jws", "sign-document"],
                }
            }));
        }
        Json(json!({ "error": "unexpected task" }))
    }

    async fn spawn_mock_vta(token_expires_in: u64) -> (String, Arc<AtomicUsize>) {
        let (base, auth_count, _) = spawn_recording_vta(token_expires_in).await;
        (base, auth_count)
    }

    /// Also records the DID each authentication was made as.
    async fn spawn_recording_vta(
        token_expires_in: u64
    ) -> (String, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<String>>>) {
        spawn_binding_vta(token_expires_in, Binding::ThisSignIn).await
    }

    async fn spawn_binding_vta(
        token_expires_in: u64,
        binding: Binding,
    ) -> (String, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<String>>>) {
        let auth_count = Arc::new(AtomicUsize::new(0));
        let issuers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let state = MockState {
            auth_count: Arc::clone(&auth_count),
            token_expires_in,
            issuers: Arc::clone(&issuers),
            binding,
        };
        let app = Router::new()
            .route(TRUST_TASKS_PATH, post(trust_tasks))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap();
        });
        (format!("http://{addr}"), auth_count, issuers)
    }

    fn test_client(
        base_url: &str,
        control_key: Arc<ControlKey>,
    ) -> VtaRestClient {
        VtaRestClient::new(base_url, "did:webvh:vta.example", control_key, Duration::from_secs(5), 8, None)
            .expect("build client")
    }

    /// Verify takes only an answer to its own sign-in: one naming another
    /// request, or a session for another DID, is refused.
    #[tokio::test]
    async fn an_answer_for_another_sign_in_is_refused() {
        for (binding, accepted) in
            [(Binding::ThisSignIn, true), (Binding::AnotherRequest, false), (Binding::AnotherSubject, false)]
        {
            let (base, _, _) = spawn_binding_vta(3600, binding).await;
            let client = test_client(&base, Arc::new(ControlKey::from_seed([5u8; 32])));
            let outcome = client
                .authenticate_with_answer()
                .await;
            assert_eq!(outcome.is_ok(), accepted, "{outcome:?}");
            if !accepted {
                assert!(matches!(outcome, Err(VtaError::Protocol(_))));
            }
        }
    }

    #[tokio::test]
    async fn authenticates_and_returns_a_session_token() {
        let (base, auth_count) = spawn_mock_vta(3600).await;
        let key = Arc::new(ControlKey::from_seed([5u8; 32]));
        let client = test_client(&base, key);

        let token = client
            .access_token()
            .await
            .expect("authenticate");
        assert_eq!(token, "access-token-1");
        assert_eq!(auth_count.load(Ordering::SeqCst), 1, "one auth handshake");
    }

    #[tokio::test]
    async fn replacing_the_control_key_authenticates_as_the_new_did_on_the_next_call() {
        let (base, _, issuers) = spawn_recording_vta(3600).await;
        let old = Arc::new(ControlKey::from_seed([11u8; 32]));
        let new = Arc::new(ControlKey::from_seed([12u8; 32]));
        let (old_did, new_did) = (old.did().to_string(), new.did().to_string());
        let client = test_client(&base, old);
        client
            .access_token()
            .await
            .unwrap();

        client
            .replace_control_key(new)
            .await;
        client
            .access_token()
            .await
            .unwrap();

        assert_eq!(*issuers.lock().unwrap(), vec![old_did, new_did.clone()]);
        assert_eq!(client.control_did(), new_did);
    }

    #[tokio::test]
    async fn replacing_the_control_key_drops_the_cached_session() {
        let (base, auth_count, _) = spawn_recording_vta(3600).await;
        let client = test_client(&base, Arc::new(ControlKey::from_seed([13u8; 32])));
        let first = client
            .access_token()
            .await
            .unwrap();

        client
            .replace_control_key(Arc::new(ControlKey::from_seed([14u8; 32])))
            .await;
        let second = client
            .access_token()
            .await
            .unwrap();

        assert_ne!(first, second, "the old token is not reused for the new key");
        assert_eq!(auth_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_signed_call_after_replacement_is_made_as_the_new_did() {
        let (base, _, issuers) = spawn_recording_vta(3600).await;
        let client = test_client(&base, Arc::new(ControlKey::from_seed([15u8; 32])));
        client.whoami().await.unwrap();
        let new = Arc::new(ControlKey::from_seed([16u8; 32]));
        let new_did = new.did().to_string();

        client
            .replace_control_key(new)
            .await;
        client.whoami().await.unwrap();

        assert_eq!(issuers.lock().unwrap().last(), Some(&new_did));
    }

    #[tokio::test]
    async fn the_onboarding_check_runs_again_after_a_key_replacement() {
        let (base, _, _) = spawn_recording_vta(3600).await;
        let dir = tempfile::tempdir().unwrap();
        let record = dir
            .path()
            .join("vta_onboarding");
        let onboarding = OnboardingState::new(
            Some(record.clone()),
            "gateway".to_string(),
            "did:webvh:vta.example".to_string(),
            Duration::from_secs(0),
        );
        let old = Arc::new(ControlKey::from_seed([17u8; 32]));
        let new = Arc::new(ControlKey::from_seed([18u8; 32]));
        let new_did = new.did().to_string();
        let client =
            VtaRestClient::new(&base, "did:webvh:vta.example", old, Duration::from_secs(5), 8, Some(onboarding))
                .unwrap();
        client
            .authenticate()
            .await
            .unwrap();

        client
            .replace_control_key(new)
            .await;
        client
            .authenticate()
            .await
            .unwrap();

        let saved = crate::vta::onboarding::OnboardingRecord::load(&record)
            .await
            .unwrap()
            .expect("a record");
        assert_eq!(saved.control_did, new_did);
    }

    type Replacement = (Arc<tokio::sync::OnceCell<Arc<VtaRestClient>>>, Arc<ControlKey>);

    #[derive(Clone)]
    struct SupersedeState {
        calls: Arc<AtomicUsize>,
        status: u16,
        body: &'static str,
        replace_on_first: Arc<std::sync::Mutex<Option<Replacement>>>,
    }

    async fn echo(
        State(state): State<SupersedeState>,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let task = body["type"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if task.contains("auth/challenge") {
            return Json(json!({ "challenge": "c", "sessionId": "s" })).into_response();
        }
        if task.contains("auth/authenticate") {
            return Json(json!({ "session": { "id": "s" }, "tokens": { "accessToken": "t", "expiresIn": 3600 } }))
                .into_response();
        }
        let n = state
            .calls
            .fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            let pending = state
                .replace_on_first
                .lock()
                .unwrap()
                .take();
            if let Some((cell, key)) = pending {
                cell.get()
                    .unwrap()
                    .replace_control_key(key)
                    .await;
            }
            return (axum::http::StatusCode::from_u16(state.status).unwrap(), state.body.to_string()).into_response();
        }
        Json(json!({ "payload": { "ok": true } })).into_response()
    }

    const SUPERSEDED: &str = r#"{"error":"unauthorized: token superseded"}"#;

    async fn supersede_client(
        status: u16,
        body: &'static str,
        replace_during_first: bool,
    ) -> (Arc<VtaRestClient>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let cell = Arc::new(tokio::sync::OnceCell::new());
        let replacement =
            replace_during_first.then(|| (Arc::clone(&cell), Arc::new(ControlKey::from_seed([22u8; 32]))));
        let state = SupersedeState {
            calls: Arc::clone(&calls),
            status,
            body,
            replace_on_first: Arc::new(std::sync::Mutex::new(replacement)),
        };
        let app = Router::new()
            .route(TRUST_TASKS_PATH, post(echo))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap();
        });
        let client = Arc::new(test_client(&format!("http://{addr}"), Arc::new(ControlKey::from_seed([21u8; 32]))));
        cell.set(Arc::clone(&client))
            .ok();
        (client, calls)
    }

    const NEW_TASK: &str = "https://trusttasks.org/spec/test/listing/0.2";
    const OLD_TASK: &str = "https://trusttasks.org/spec/test/listing/0.1";

    /// A trust agent that serves only `served` of the listing tasks, refuses
    /// one of them outright when `refused`, and records every type asked for.
    #[derive(Clone)]
    struct ReleaseState {
        auth: MockState,
        served: Vec<&'static str>,
        refused: Option<&'static str>,
        asked: Arc<std::sync::Mutex<Vec<String>>>,
    }

    async fn release(
        State(state): State<ReleaseState>,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let type_uri = body["type"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if type_uri.contains("/auth/") {
            return trust_tasks(State(state.auth), Json(body))
                .await
                .into_response();
        }
        state
            .asked
            .lock()
            .unwrap()
            .push(type_uri.clone());
        if state.refused == Some(type_uri.as_str()) {
            return (axum::http::StatusCode::FORBIDDEN, Json(json!({ "payload": { "code": "permissionDenied" } })))
                .into_response();
        }
        if state
            .served
            .contains(&type_uri.as_str())
        {
            return Json(json!({ "payload": { "servedAs": type_uri } })).into_response();
        }
        let code = if type_uri.ends_with("/0.1") {
            "unsupportedType"
        } else {
            "unsupportedVersion"
        };
        (
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "payload": { "code": code, "details": { "requestedType": type_uri } } })),
        )
            .into_response()
    }

    async fn release_client(
        served: Vec<&'static str>,
        refused: Option<&'static str>,
    ) -> (VtaRestClient, Arc<std::sync::Mutex<Vec<String>>>) {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let state = ReleaseState {
            auth: MockState {
                auth_count: Arc::new(AtomicUsize::new(0)),
                token_expires_in: 3600,
                issuers: Arc::new(std::sync::Mutex::new(Vec::new())),
                binding: Binding::ThisSignIn,
            },
            served,
            refused,
            asked: Arc::clone(&asked),
        };
        let app = Router::new()
            .route(TRUST_TASKS_PATH, post(release))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap();
        });
        (test_client(&format!("http://{addr}"), Arc::new(ControlKey::from_seed([31u8; 32]))), asked)
    }

    fn asked(log: &Arc<std::sync::Mutex<Vec<String>>>) -> Vec<String> {
        log.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn the_newest_task_a_trust_agent_serves_is_used() {
        let (client, log) = release_client(vec![NEW_TASK, OLD_TASK], None).await;

        let reply: Value = client
            .dispatch_signed_newest(&[NEW_TASK, OLD_TASK], json!({}))
            .await
            .expect("served");

        assert_eq!(reply["payload"]["servedAs"], NEW_TASK);
        assert_eq!(asked(&log), vec![NEW_TASK.to_string()]);
    }

    #[tokio::test]
    async fn a_trust_agent_released_before_the_newest_task_is_asked_the_older_one() {
        let (client, log) = release_client(vec![OLD_TASK], None).await;

        let reply: Value = client
            .dispatch_signed_newest(&[NEW_TASK, OLD_TASK], json!({}))
            .await
            .expect("served by the older task");

        assert_eq!(reply["payload"]["servedAs"], OLD_TASK);
        assert_eq!(asked(&log), vec![NEW_TASK.to_string(), OLD_TASK.to_string()]);
    }

    #[tokio::test]
    async fn a_refusal_is_final_and_never_retried_as_an_older_task() {
        let (client, log) = release_client(vec![NEW_TASK, OLD_TASK], Some(NEW_TASK)).await;

        let err = client
            .dispatch_signed_newest::<Value>(&[NEW_TASK, OLD_TASK], json!({}))
            .await
            .expect_err("refused");

        assert_eq!(
            err.trust_task_code()
                .as_deref(),
            Some("permissionDenied")
        );
        assert_eq!(asked(&log), vec![NEW_TASK.to_string()]);
    }

    #[tokio::test]
    async fn a_trust_agent_serving_none_of_the_tasks_says_so() {
        let (client, log) = release_client(vec![], None).await;

        let err = client
            .dispatch_signed_newest::<Value>(&[NEW_TASK, OLD_TASK], json!({}))
            .await
            .expect_err("served by neither");

        assert!(err.is_unserved_task(), "{err:?}");
        assert_eq!(asked(&log).len(), 2);
    }

    #[tokio::test]
    async fn a_call_superseded_by_the_clients_own_key_change_is_retried_once() {
        let (client, calls) = supersede_client(401, SUPERSEDED, true).await;

        let reply: Value = client
            .dispatch("https://trusttasks.org/spec/test/echo/0.1", json!({}))
            .await
            .expect("retried");

        assert_eq!(reply["payload"]["ok"], true);
        assert_eq!(calls.load(Ordering::SeqCst), 2, "one refused, one retried");
    }

    #[tokio::test]
    async fn a_signed_call_superseded_by_the_clients_own_key_change_is_retried_once() {
        let (client, calls) = supersede_client(401, SUPERSEDED, true).await;

        let reply: Value = client
            .dispatch_signed("https://trusttasks.org/spec/test/echo/0.1", json!({}))
            .await
            .expect("retried");

        assert_eq!(reply["payload"]["ok"], true);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_session_another_sign_in_superseded_is_dropped_and_the_call_signs_in_once_more() {
        let (client, calls) = supersede_client(401, SUPERSEDED, false).await;

        let reply: Value = client
            .dispatch("https://trusttasks.org/spec/test/echo/0.1", json!({}))
            .await
            .expect("signed in again and retried");

        assert_eq!(reply["payload"]["ok"], true);
        assert_eq!(calls.load(Ordering::SeqCst), 2, "one refused, one retried");
    }

    #[tokio::test]
    async fn a_task_sent_at_most_once_drops_a_superseded_session_without_resending() {
        let (client, calls) = supersede_client(401, SUPERSEDED, false).await;

        let err = client
            .dispatch_signed_at_most_once::<Value>("https://trusttasks.org/spec/test/echo/0.1", json!({}))
            .await
            .expect_err("surfaced");
        assert!(err.is_superseded(), "{err:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "not resent");

        let _: Value = client
            .dispatch_signed_at_most_once("https://trusttasks.org/spec/test/echo/0.1", json!({}))
            .await
            .expect("the next call signs in again");
    }

    #[tokio::test]
    async fn concurrent_calls_on_a_cold_client_sign_in_once() {
        let (base, auth_count) = spawn_mock_vta(3600).await;
        let client = Arc::new(test_client(&base, Arc::new(ControlKey::from_seed([4u8; 32]))));

        let calls: Vec<_> = (0..8)
            .map(|_| {
                let client = Arc::clone(&client);
                tokio::spawn(async move { client.access_token().await })
            })
            .collect();
        for call in calls {
            call.await
                .unwrap()
                .expect("a session token");
        }

        assert_eq!(auth_count.load(Ordering::SeqCst), 1, "one sign-in for every concurrent call");
    }

    #[tokio::test]
    async fn a_refused_call_is_never_retried_even_after_a_key_change() {
        let (client, calls) = supersede_client(403, r#"{"error":"forbidden"}"#, true).await;

        let err = client
            .dispatch::<Value>("https://trusttasks.org/spec/test/echo/0.1", json!({}))
            .await
            .expect_err("refused");

        assert!(matches!(err, VtaError::Http { status: 403, .. }), "{err:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn whoami_reports_the_effective_grant() {
        let (base, _) = spawn_mock_vta(3600).await;
        let client = test_client(&base, Arc::new(ControlKey::from_seed([4u8; 32])));

        let who = client
            .whoami()
            .await
            .expect("whoami");

        assert_eq!(who.roles, ["initiator"]);
        assert_eq!(who.scopes, ["ctx:gateway"]);
        assert!(
            who.capabilities
                .iter()
                .any(|c| c == "sign-jws"),
            "{:?}",
            who.capabilities
        );
    }

    #[tokio::test]
    async fn caches_a_live_token_without_reauthenticating() {
        let (base, auth_count) = spawn_mock_vta(3600).await;
        let key = Arc::new(ControlKey::from_seed([6u8; 32]));
        let client = test_client(&base, key);

        let first = client
            .access_token()
            .await
            .unwrap();
        let second = client
            .access_token()
            .await
            .unwrap();
        assert_eq!(first, second, "cached token reused");
        assert_eq!(auth_count.load(Ordering::SeqCst), 1, "no re-auth while the token is live");
    }

    #[tokio::test]
    async fn reauthenticates_once_the_token_has_expired() {
        // `expiresIn = 0` → the token is treated as already expired (minus the
        // skew), so every call re-runs the handshake.
        let (base, auth_count) = spawn_mock_vta(0).await;
        let key = Arc::new(ControlKey::from_seed([8u8; 32]));
        let client = test_client(&base, key);

        let _ = client
            .access_token()
            .await
            .unwrap();
        let _ = client
            .access_token()
            .await
            .unwrap();
        assert_eq!(auth_count.load(Ordering::SeqCst), 2, "expired token triggers re-auth");
    }

    /// A refused sign-in is the answer for a moment: calls right after it get
    /// the same refusal without signing in again, until the key changes or the
    /// moment passes.
    #[tokio::test]
    async fn a_refused_sign_in_is_not_repeated_for_a_moment() {
        let (base, attempts) = test_support::spawn_refusing_trust_agent().await;
        let mut client = test_client(&base, Arc::new(ControlKey::from_seed([3u8; 32])));
        for _ in 0..3 {
            let refused = client
                .access_token()
                .await
                .expect_err("refused");
            assert!(matches!(refused, VtaError::Http { status: 403, .. }), "{refused:?}");
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "one sign-in for three calls");

        client
            .replace_control_key(Arc::new(ControlKey::from_seed([4u8; 32])))
            .await;
        let _ = client.access_token().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "a new key signs in at once");

        client.refused_sign_in_ttl = Duration::ZERO;
        let _ = client.access_token().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3, "an old refusal is asked again");
    }

    #[tokio::test]
    async fn maps_http_error_without_leaking_body_into_display() {
        // No route for this path → 404; the error must be an Http variant whose
        // Display does not echo the VTA body.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, Router::new())
                .await
                .unwrap();
        });
        let key = Arc::new(ControlKey::from_seed([1u8; 32]));
        let client = test_client(&format!("http://{addr}"), key);
        let err = client
            .access_token()
            .await
            .expect_err("404 is an error");
        match err {
            VtaError::Http { status, .. } => assert_eq!(status, 404),
            other => panic!("expected Http error, got {other:?}"),
        }
        assert!(!format!("{err}").contains("payload"), "Display must not echo the body");
    }

    /// Live end-to-end against a real `vta-service`. Ignored by default (never
    /// runs in CI). Bring up the VTA, seed the printed control DID, then run:
    ///
    /// ```text
    /// VTA_LIVE_URL=http://localhost:3000 \
    /// VTA_LIVE_DID=did:webvh:<scid>:localhost%3A3000 \
    ///   cargo test --bin agent-trust-gateway \
    ///     vta::client::tests::live_authenticate_against_real_vta \
    ///     -- --ignored --nocapture
    /// ```
    ///
    /// Uses the fixed control-key seed `[42u8; 32]` so the printed `did:key` is
    /// stable across runs and can be seeded once with `vta import-did`.
    #[tokio::test]
    #[ignore = "requires a running vta-service; run manually (see doc comment)"]
    async fn live_authenticate_against_real_vta() {
        let key = Arc::new(ControlKey::from_seed([42u8; 32]));
        eprintln!("GATEWAY_CONTROL_DID={}", key.did());

        let url = std::env::var("VTA_LIVE_URL").unwrap_or_else(|_| "http://localhost:3000".to_string());
        let vta_did = std::env::var("VTA_LIVE_DID").expect("set VTA_LIVE_DID to the VTA did:webvh");

        let client = VtaRestClient::new(&url, &vta_did, key, Duration::from_secs(15), 8, None).expect("build client");
        let token = client
            .access_token()
            .await
            .expect("authenticate against the live VTA");
        eprintln!("LIVE_OK: received a session token of length {}", token.len());
        assert!(!token.is_empty());
    }

    /// Live check of how a trust agent refuses a control key it has no access
    /// entry for, which is how a revoked or never-enrolled gateway looks.
    #[tokio::test]
    #[ignore = "requires a running vta-service; run manually"]
    async fn live_an_unenrolled_key_is_refused() {
        let key = Arc::new(ControlKey::from_seed([7u8; 32]));
        let url = std::env::var("VTA_LIVE_URL").unwrap_or_else(|_| "http://127.0.0.1:8100".to_string());
        let vta_did = std::env::var("VTA_LIVE_DID").expect("set VTA_LIVE_DID to the VTA did:key");
        let client = VtaRestClient::new(&url, &vta_did, key, Duration::from_secs(15), 8, None).expect("build client");
        let err = client
            .authenticate()
            .await
            .expect_err("an unenrolled key must be refused");
        eprintln!("LIVE_REFUSED: {err:?}");
    }

    /// Live onboarding check: the real session token's grant scope parses, and the
    /// admin-seeded control key (`vta import-did --role admin`) is correctly
    /// detected as **over-privileged** (not least-privilege). Same manual setup
    /// as [`live_authenticate_against_real_vta`].
    #[tokio::test]
    #[ignore = "requires a running vta-service; run manually"]
    async fn live_grant_scope_is_parsed_from_the_real_token() {
        use crate::vta::onboarding::GrantScope;
        let key = Arc::new(ControlKey::from_seed([42u8; 32]));
        let url = std::env::var("VTA_LIVE_URL").unwrap_or_else(|_| "http://localhost:3000".to_string());
        let vta_did = std::env::var("VTA_LIVE_DID").expect("set VTA_LIVE_DID to the VTA did:webvh");

        let client = VtaRestClient::new(&url, &vta_did, key, Duration::from_secs(15), 8, None).expect("build client");
        let token = client
            .access_token()
            .await
            .expect("authenticate");
        let scope = GrantScope::from_session_token(&token).expect("real token carries role/contexts claims");
        eprintln!("LIVE_SCOPE: role={} contexts={:?}", scope.role, scope.contexts);
        assert!(scope.is_super_admin(), "the admin-seeded control key is detected as over-privileged");
        assert!(scope.assert_scoped().is_err(), "an admin grant is refused as least-privilege");
    }

    #[test]
    fn a_refused_ml_dsa_87_sign_in_says_ml_dsa_87_may_be_unsupported() {
        use crate::config::vta::ControlKeyAlgorithm;
        let refused = |status| VtaError::Http {
            status,
            body: r#"{"payload":{"code":"proofInvalid"}}"#.to_string(),
        };
        for status in [400, 401, 403, 422] {
            let err = refusal_of(ControlKeyAlgorithm::MlDsa87, refused(status));
            assert!(matches!(err, VtaError::MlDsa87SignInRefused { .. }), "{status}: {err:?}");
            let shown = err.to_string();
            assert!(shown.contains("ML-DSA-87") && shown.contains("may not support"), "{shown}");
            assert!(!shown.contains("proofInvalid"), "the body stays in logs: {shown}");
        }
        assert!(matches!(refusal_of(ControlKeyAlgorithm::Ed25519, refused(422)), VtaError::Http { status: 422, .. }));
        assert!(matches!(refusal_of(ControlKeyAlgorithm::MlDsa87, refused(503)), VtaError::Http { status: 503, .. }));
        assert!(matches!(refusal_of(ControlKeyAlgorithm::MlDsa87, refused(429)), VtaError::Http { status: 429, .. }));
    }
}
