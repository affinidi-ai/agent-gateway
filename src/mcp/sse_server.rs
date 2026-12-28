//! SSE Server transport for the gateway's built-in MCP proxy.
//!
//! When the gateway IS the MCP server (wrapping REST APIs via OpenAPI specs),
//! this module lets clients connect using:
//!
//! - **Legacy SSE (2024-11-05)**: `GET /sse` → `endpoint` event → POST to session URL
//! - **Streamable HTTP (2025-03-26)**: `POST /` with `Accept: text/event-stream`
//!
//! # Architecture
//!
//! ```text
//! Client                        Gateway (MCP proxy server)
//!   │                                    │
//!   │── GET /sse ──────────────────────► │ create session, return SSE stream
//!   │◄── event: endpoint ──────────────  │ send session POST URL
//!   │                                    │
//!   │── POST /mcp/messages?session_id=X ► │ process JSON-RPC, send response via SSE
//!   │◄── event: message ───────────────  │
//!   │                                    │
//!   │── POST / (Accept: text/event-stream) ► │ process JSON-RPC, return SSE response
//!   │◄── event: message ───────────────  │
//! ```

use axum::response::{
    Sse,
    sse::{Event as SseEvent, KeepAlive},
};
use futures::StreamExt;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::observability::loggable;

/// Channel buffer size for SSE event delivery.
const SSE_CHANNEL_BUFFER: usize = 64;

/// How long a response waits for room in a session's buffer. A client that
/// has not read for this long loses its session, and no other session waits
/// on it.
const SSE_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Default idle timeout for SSE sessions (5 minutes).
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;

/// Cleanup interval for the background reaper task.
const CLEANUP_INTERVAL_SECS: u64 = 60;

/// Hard cap on concurrent Legacy SSE sessions to bound memory. Beyond this
/// limit, `create_session` returns `None` and the caller responds 429.
const MAX_SESSIONS: usize = 10_000;

/// Who a Legacy SSE session belongs to: the surface or MCP proxy it was
/// opened on, and the caller that opened it when that caller authenticated.
/// Only a message from the same owner is delivered to the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionOwner {
    scope: String,
    caller: Option<String>,
}

impl SessionOwner {
    /// The owner of a session opened on `scope` by `caller`. A caller is known
    /// by its identity hash. A JWT that names no principal is known by its
    /// verification and whole claim set, since its principal reads `<none>`
    /// for every such caller; any other credential without a hash by its
    /// method and principal. A caller that gives none of these gets an owner
    /// no other caller matches.
    pub fn new(
        scope: impl Into<String>,
        caller: Option<&crate::source_auth::AuthenticatedIdentity>,
    ) -> Self {
        Self {
            scope: scope.into(),
            caller: caller.map(|identity| {
                identity
                    .principal_hash(None)
                    .unwrap_or_else(|| unhashed_caller(identity))
            }),
        }
    }

    fn admits(
        &self,
        poster: &SessionOwner,
    ) -> bool {
        self.scope == poster.scope && (self.caller.is_none() || self.caller == poster.caller)
    }
}

fn unhashed_caller(identity: &crate::source_auth::AuthenticatedIdentity) -> String {
    use sha2::{Digest, Sha256};

    let key = match identity {
        crate::source_auth::AuthenticatedIdentity::JwtBearer { claims, verification, .. } => {
            serde_json_canonicalizer::to_vec(&(
                &verification.key_source,
                &verification.audience_claim,
                &verification.audiences,
                claims,
            ))
            .ok()
            .map(|encoded| format!("jwt_claims:{}", hex::encode(Sha256::digest(encoded))))
        }
        _ => Some(identity.principal())
            .filter(|principal| !principal.is_empty())
            .map(|principal| format!("{}:{principal}", identity.method())),
    };
    key.unwrap_or_else(|| {
        warn!(method = %identity.method(), "Legacy SSE caller has no key; its session takes no messages");
        format!("unkeyed:{}", Uuid::new_v4().simple())
    })
}

/// An active SSE session with a sender channel for pushing events.
struct SseSession {
    /// Sender end — used by POST handlers to push responses to the SSE stream.
    tx: mpsc::Sender<Result<SseEvent, Infallible>>,
    owner: SessionOwner,
    /// When the session was created.
    #[allow(dead_code)]
    created_at: Instant,
    /// Last time a request was processed on this session.
    last_active: Instant,
}

/// Where a session id stands for a message from one owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStanding {
    /// No session has this id.
    Unknown,
    /// The session's client has gone; it is dropped at the next cleanup.
    Ended,
    /// A live session that takes messages from the owner.
    Owned,
    /// A live session that does not take messages from the owner.
    HeldByAnother,
}

/// Manages SSE sessions for the MCP proxy server.
///
/// Thread-safe and Clone-able — shared across handlers via axum Extension.
#[derive(Clone)]
pub struct SseSessionManager {
    sessions: Arc<RwLock<HashMap<String, SseSession>>>,
    idle_timeout: Duration,
    max_sessions: usize,
}

impl SseSessionManager {
    /// Create a new session manager and spawn the background cleanup task.
    pub fn new(idle_timeout_secs: Option<u64>) -> Self {
        let idle_timeout = Duration::from_secs(idle_timeout_secs.unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS));
        let manager = Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            idle_timeout,
            max_sessions: MAX_SESSIONS,
        };

        // Spawn background reaper
        let cleanup_sessions = manager.sessions.clone();
        let cleanup_timeout = manager.idle_timeout;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(CLEANUP_INTERVAL_SECS));
            loop {
                interval.tick().await;
                let mut sessions = cleanup_sessions.write().await;
                let before = sessions.len();
                sessions.retain(|id, session| {
                    let alive = session.last_active.elapsed() < cleanup_timeout && !session.tx.is_closed();
                    if !alive {
                        debug!(session_id = %loggable::secret(id), "Cleaning up idle/disconnected SSE session");
                    }
                    alive
                });
                let removed = before - sessions.len();
                if removed > 0 {
                    info!("Cleaned up {} idle SSE session(s), {} remaining", removed, sessions.len());
                }
            }
        });

        manager
    }

    /// Create a new SSE session.
    ///
    /// Returns `(session_id, receiver_stream)` — the receiver is used to build
    /// the axum SSE response; the session_id is communicated to the client via
    /// the `endpoint` event. Returns `None` when the session cap is reached
    /// even after dropping sessions whose client has disconnected.
    pub async fn create_session(
        &self,
        owner: SessionOwner,
    ) -> Option<(String, ReceiverStream<Result<SseEvent, Infallible>>)> {
        let mut sessions = self.sessions.write().await;
        if sessions.len() >= self.max_sessions {
            sessions.retain(|_, session| !session.tx.is_closed());
            if sessions.len() >= self.max_sessions {
                return None;
            }
        }
        let session_id = Uuid::new_v4()
            .to_string()
            .replace('-', "");
        let (tx, rx) = mpsc::channel(SSE_CHANNEL_BUFFER);
        let now = Instant::now();

        sessions.insert(
            session_id.clone(),
            SseSession {
                tx,
                owner,
                created_at: now,
                last_active: now,
            },
        );
        debug!(session_id = %loggable::secret(&session_id), "Created new SSE session");

        Some((session_id, ReceiverStream::new(rx)))
    }

    /// Send a JSON-RPC response to a session's SSE stream as a `message` event.
    ///
    /// The send waits for room in the session's buffer without holding the
    /// sessions lock, and for at most [`SSE_SEND_TIMEOUT`]; a client that has
    /// stopped reading by then loses its session. Returns `false` if the
    /// session doesn't exist, the client disconnected or it stopped reading.
    pub async fn send_response(
        &self,
        session_id: &str,
        json_body: &str,
    ) -> bool {
        let tx = {
            let mut sessions = self.sessions.write().await;
            let Some(session) = sessions.get_mut(session_id) else {
                return false;
            };
            session.last_active = Instant::now();
            session.tx.clone()
        };
        let event = SseEvent::default()
            .event("message")
            .data(json_body);
        match tokio::time::timeout(SSE_SEND_TIMEOUT, tx.send(Ok(event))).await {
            Ok(Ok(())) => return true,
            Ok(Err(_)) => {
                debug!(session_id = %loggable::secret(session_id), "Client disconnected, removing session");
            }
            Err(_) => {
                warn!(session_id = %loggable::secret(session_id), "SSE client stopped reading, closing its session");
            }
        }
        self.remove_channel(session_id, &tx)
            .await;
        false
    }

    /// Remove the session `session_id` while it still holds `tx`, so a session
    /// is removed only for its own failed send.
    async fn remove_channel(
        &self,
        session_id: &str,
        tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    ) {
        let mut sessions = self.sessions.write().await;
        if sessions
            .get(session_id)
            .is_some_and(|session| session.tx.same_channel(tx))
        {
            sessions.remove(session_id);
        }
    }

    /// Whether a session exists, is still alive and takes messages from
    /// `owner`: its own scope and caller, or any caller of its scope when it
    /// was opened without one. A session of another owner reads the same as
    /// one that does not exist.
    pub async fn session_owned_by(
        &self,
        session_id: &str,
        owner: &SessionOwner,
    ) -> bool {
        let sessions = self.sessions.read().await;
        sessions
            .get(session_id)
            .is_some_and(|s| !s.tx.is_closed() && s.owner.admits(owner))
    }

    /// Whether `session_id` names a session that does not take messages from
    /// `owner`, so no other record of the same id stands for `owner` either.
    pub async fn session_held_by_another(
        &self,
        session_id: &str,
        owner: &SessionOwner,
    ) -> bool {
        self.sessions
            .read()
            .await
            .get(session_id)
            .is_some_and(|s| !s.owner.admits(owner))
    }

    /// Where `session_id` stands for a message from `owner`.
    pub async fn standing(
        &self,
        session_id: &str,
        owner: &SessionOwner,
    ) -> SessionStanding {
        match self
            .sessions
            .read()
            .await
            .get(session_id)
        {
            None => SessionStanding::Unknown,
            Some(session) if session.tx.is_closed() => SessionStanding::Ended,
            Some(session) if session.owner.admits(owner) => SessionStanding::Owned,
            Some(_) => SessionStanding::HeldByAnother,
        }
    }

    /// Remove a session (called when the SSE stream closes).
    #[allow(dead_code)]
    pub async fn remove_session(
        &self,
        session_id: &str,
    ) {
        if self
            .sessions
            .write()
            .await
            .remove(session_id)
            .is_some()
        {
            debug!(session_id = %loggable::secret(session_id), "Removed SSE session");
        }
    }

    /// Return the number of active sessions (for diagnostics).
    #[allow(dead_code)]
    pub async fn session_count(&self) -> usize {
        self.sessions
            .read()
            .await
            .len()
    }
}

// ─── Handler helpers ─────────────────────────────────────────────────────────

/// Build the Legacy SSE response for `GET /sse`.
///
/// Creates a session, emits the `endpoint` event with the POST URL, then
/// keeps the stream open for response delivery.
///
/// `endpoint_base` is the base path the client should POST to, e.g.
/// `/mcp/eternal/dilemma`.  The function appends `/mcp/messages/?session_id=<id>`.
pub fn build_legacy_sse_response(
    session_id: String,
    rx_stream: ReceiverStream<Result<SseEvent, Infallible>>,
    endpoint_base: &str,
) -> axum::response::Response {
    let messages_path = format!("{}/mcp/messages/?session_id={}", endpoint_base.trim_end_matches('/'), session_id);

    // Prefix the stream with the endpoint event, then chain the session stream
    let endpoint_event: Result<SseEvent, Infallible> = Ok(SseEvent::default()
        .event("endpoint")
        .data(messages_path));
    let prefix = futures::stream::once(async move { endpoint_event });
    let combined = prefix.chain(rx_stream);

    let sse = Sse::new(combined).keep_alive(KeepAlive::default());
    axum::response::IntoResponse::into_response(sse)
}

/// Build a Streamable HTTP SSE response for a single JSON-RPC response.
///
/// This wraps a synchronous JSON-RPC response as a single SSE `message` event
/// followed by stream close.
pub fn build_streamable_http_response(json_body: &str) -> axum::response::Response {
    let event: Result<SseEvent, Infallible> = Ok(SseEvent::default()
        .event("message")
        .data(json_body));
    let stream = futures::stream::once(async move { event });
    let sse = Sse::new(stream);
    axum::response::IntoResponse::into_response(sse)
}

/// Wrap a JSON-RPC response body as a single SSE `message` event payload
/// suitable for use as the body of a Streamable-HTTP response.
///
/// The body must be a single line (no embedded `\n`); callers should re-encode
/// pretty-printed JSON to compact form first.
pub fn wrap_json_as_sse_event(json_body: &str) -> String {
    format!("event: message\ndata: {}\n\n", json_body)
}

/// Returns `true` if the Accept header indicates the client wants SSE.
pub fn client_wants_sse(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("text/event-stream"))
}

/// Whether a JSON answer goes to the client as one SSE `message` event: it takes
/// an event stream and not JSON. Every other client gets the JSON as it is.
pub fn answers_as_event_stream(headers: &axum::http::HeaderMap) -> bool {
    client_wants_sse(headers) && !client_accepts_json(headers)
}

/// Whether the client accepts a JSON answer. The most specific range that
/// covers JSON decides, across every `Accept` field: `application/json`, then
/// `application/*`, then `*/*`, and it accepts JSON when its quality is above
/// zero. A client that sent no `Accept` accepts anything.
pub fn client_accepts_json(headers: &axum::http::HeaderMap) -> bool {
    const RANGES: [&str; 3] = ["application/json", "application/*", "*/*"];
    let mut fields = headers
        .get_all(axum::http::header::ACCEPT)
        .iter()
        .peekable();
    if fields.peek().is_none() {
        return true;
    }
    let mut accepted: [Option<bool>; 3] = [None; 3];
    for range in fields
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
    {
        let mut parts = range.split(';');
        let essence = parts
            .next()
            .unwrap_or("")
            .trim();
        let Some(rank) = RANGES
            .iter()
            .position(|name| essence.eq_ignore_ascii_case(name))
        else {
            continue;
        };
        let refused = parts.any(|parameter| {
            parameter
                .split_once('=')
                .is_some_and(|(name, value)| {
                    name.trim()
                        .eq_ignore_ascii_case("q")
                        && !value
                            .trim()
                            .parse::<f32>()
                            .is_ok_and(|quality| quality > 0.0)
                })
        });
        accepted[rank] = Some(accepted[rank].unwrap_or(true) && !refused);
    }
    accepted
        .into_iter()
        .flatten()
        .next()
        .unwrap_or(false)
}

/// Extract `session_id` from query string like `?session_id=abc123`.
pub fn extract_session_id(query: Option<&str>) -> Option<String> {
    query.and_then(|q| {
        q.split('&').find_map(|pair| {
            let mut parts = pair.splitn(2, '=');
            match (parts.next(), parts.next()) {
                (Some("session_id"), Some(id)) if !id.is_empty() => Some(id.to_string()),
                _ => None,
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_session_id() {
        assert_eq!(extract_session_id(Some("session_id=abc123")), Some("abc123".to_string()));
        assert_eq!(extract_session_id(Some("foo=bar&session_id=xyz&baz=1")), Some("xyz".to_string()));
        assert_eq!(extract_session_id(Some("foo=bar")), None);
        assert_eq!(extract_session_id(Some("session_id=")), None);
        assert_eq!(extract_session_id(None), None);
    }

    #[test]
    fn test_client_wants_sse() {
        use axum::http::HeaderMap;

        let mut headers = HeaderMap::new();
        headers.insert(
            "accept",
            "text/event-stream"
                .parse()
                .unwrap(),
        );
        assert!(client_wants_sse(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(
            "accept",
            "text/event-stream, application/json"
                .parse()
                .unwrap(),
        );
        assert!(client_wants_sse(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(
            "accept",
            "application/json"
                .parse()
                .unwrap(),
        );
        assert!(!client_wants_sse(&headers));

        let headers = HeaderMap::new();
        assert!(!client_wants_sse(&headers));
    }

    #[test]
    fn a_client_accepts_json_when_some_accept_field_lists_it_with_a_non_zero_quality() {
        use axum::http::HeaderMap;

        let accepts = |fields: &[&str]| {
            let mut headers = HeaderMap::new();
            for field in fields {
                headers.append("accept", field.parse().unwrap());
            }
            client_accepts_json(&headers)
        };

        assert!(accepts(&[]));
        assert!(accepts(&["application/json, text/event-stream"]));
        assert!(accepts(&["text/event-stream, application/json"]));
        assert!(accepts(&["text/event-stream", "application/json"]));
        assert!(accepts(&["text/event-stream, Application/JSON;charset=utf-8"]));
        assert!(accepts(&["text/event-stream, application/json;q=0.5"]));
        assert!(accepts(&["text/event-stream, */*"]));
        assert!(accepts(&["text/event-stream, application/*"]));
        assert!(!accepts(&["text/event-stream"]));
        assert!(!accepts(&["text/event-stream, application/json;q=0"]));
        assert!(!accepts(&["text/event-stream, application/json; q=0.0"]));
        assert!(!accepts(&["text/event-stream, application/jsonl"]));
        assert!(!accepts(&["text/event-stream, text/*"]));
        assert!(!accepts(&["text/event-stream, application/json;q=0, */*;q=0.1"]));
        assert!(!accepts(&["text/event-stream, application/json;q=NaN"]));
        assert!(accepts(&["text/event-stream, application/*;q=0, application/json"]));
    }

    #[test]
    fn test_wrap_json_as_sse_event() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}}"#;
        let wrapped = wrap_json_as_sse_event(body);
        assert_eq!(
            wrapped,
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\"}}\n\n"
        );
        // SSE frame must end with double newline so clients can detect frame boundary.
        assert!(wrapped.ends_with("\n\n"));
        // The data: line must be a single line (no embedded newlines in the JSON body).
        let data_line_count = wrapped
            .matches("data: ")
            .count();
        assert_eq!(data_line_count, 1);
    }

    #[tokio::test]
    async fn create_session_refuses_beyond_the_cap_until_a_client_disconnects() {
        let manager = SseSessionManager {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            idle_timeout: Duration::from_secs(300),
            max_sessions: 2,
        };

        let (_, first) = manager
            .create_session(owner())
            .await
            .unwrap();
        let (_, _second) = manager
            .create_session(owner())
            .await
            .unwrap();
        assert!(
            manager
                .create_session(owner())
                .await
                .is_none()
        );
        assert_eq!(manager.session_count().await, 2);

        drop(first);
        let (third, _third_rx) = manager
            .create_session(owner())
            .await
            .unwrap();
        assert!(
            manager
                .session_owned_by(&third, &owner())
                .await
        );
        assert_eq!(manager.session_count().await, 2);
        assert!(
            manager
                .create_session(owner())
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_session_lifecycle() {
        let manager = SseSessionManager {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            idle_timeout: Duration::from_secs(300),
            max_sessions: MAX_SESSIONS,
        };

        // Create session
        let (session_id, _rx) = manager
            .create_session(owner())
            .await
            .unwrap();
        assert!(
            manager
                .session_owned_by(&session_id, &owner())
                .await
        );
        assert_eq!(manager.session_count().await, 1);

        // Send response
        let sent = manager
            .send_response(&session_id, r#"{"jsonrpc":"2.0","id":1,"result":{}}"#)
            .await;
        assert!(sent);

        // Remove session
        manager
            .remove_session(&session_id)
            .await;
        assert!(
            !manager
                .session_owned_by(&session_id, &owner())
                .await
        );
        assert_eq!(manager.session_count().await, 0);
    }

    #[tokio::test]
    async fn session_logs_hold_only_a_session_id_prefix() {
        let manager = SseSessionManager {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            idle_timeout: Duration::from_secs(300),
            max_sessions: MAX_SESSIONS,
        };
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let (session_id, receiver) = manager
            .create_session(owner())
            .await
            .unwrap();
        drop(receiver);
        let sent = manager
            .send_response(&session_id, "{}")
            .await;

        assert!(!sent);
        let text = logs.text();
        let prefix = format!("session_id={}...", &session_id[..8]);
        assert!(text.contains(&format!("Created new SSE session {prefix}")), "{text}");
        assert!(text.contains(&format!("Client disconnected, removing session {prefix}")), "{text}");
        assert!(!text.contains(&session_id), "a log holds the full session id: {text}");
    }

    fn owner() -> SessionOwner {
        SessionOwner::new("surface:alpha", None)
    }

    #[tokio::test]
    async fn a_session_belongs_only_to_the_scope_and_caller_that_opened_it() {
        let alice = crate::source_auth::AuthenticatedIdentity::DidAuth {
            did: "did:example:alice".to_string(),
        };
        let mallory = crate::source_auth::AuthenticatedIdentity::DidAuth {
            did: "did:example:mallory".to_string(),
        };
        let opened_by = SessionOwner::new("surface:alpha", Some(&alice));
        let manager = manager();
        let (session, _events) = manager
            .create_session(opened_by.clone())
            .await
            .unwrap();

        assert!(
            manager
                .session_owned_by(&session, &opened_by)
                .await
        );
        for other in [
            SessionOwner::new("surface:bravo", Some(&alice)),
            SessionOwner::new("surface:alpha", Some(&mallory)),
            SessionOwner::new("surface:alpha", None),
        ] {
            assert!(
                !manager
                    .session_owned_by(&session, &other)
                    .await,
                "{other:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_session_opened_without_a_caller_belongs_to_its_scope_alone() {
        let alice = crate::source_auth::AuthenticatedIdentity::DidAuth {
            did: "did:example:alice".to_string(),
        };
        let manager = manager();
        let (session, _events) = manager
            .create_session(SessionOwner::new("surface:alpha", None))
            .await
            .unwrap();

        for (poster, owned) in [
            (SessionOwner::new("surface:alpha", None), true),
            (SessionOwner::new("surface:alpha", Some(&alice)), true),
            (SessionOwner::new("surface:bravo", None), false),
            (SessionOwner::new("surface:bravo", Some(&alice)), false),
        ] {
            assert_eq!(
                manager
                    .session_owned_by(&session, &poster)
                    .await,
                owned,
                "{poster:?}"
            );
        }
    }

    #[test]
    fn callers_whose_tokens_name_no_principal_are_told_apart_by_their_claims() {
        let unnamed = |client: &str| crate::source_auth::AuthenticatedIdentity::JwtBearer {
            subject: "<none>".to_string(),
            principal_claim: "sub".to_string(),
            claims: serde_json::json!({"aud": "https://gateway.example", "client_id": client}),
            verification: crate::source_auth::JwtVerification::default(),
            strategy_id: None,
        };
        let owner = |client: &str| SessionOwner::new("surface:alpha", Some(&unnamed(client)));

        assert_eq!(owner("alice"), owner("alice"));
        assert_ne!(owner("alice"), owner("mallory"));
    }

    #[test]
    fn callers_that_name_no_principal_never_share_an_owner() {
        let nameless = || crate::source_auth::AuthenticatedIdentity::ApiKey {
            key_name: String::new(),
            provider_agent_id: None,
        };
        let first = SessionOwner::new("surface:alpha", Some(&nameless()));
        let second = SessionOwner::new("surface:alpha", Some(&nameless()));

        assert_ne!(first, second);
        assert!(!first.admits(&second));
    }

    fn manager() -> SseSessionManager {
        SseSessionManager {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            idle_timeout: Duration::from_secs(300),
            max_sessions: MAX_SESSIONS,
        }
    }

    /// A session whose client never reads, with its buffer full, and a send to
    /// it waiting for room.
    async fn stalled_session(
        manager: &SseSessionManager
    ) -> (String, ReceiverStream<Result<SseEvent, Infallible>>, tokio::task::JoinHandle<bool>) {
        let (stalled, receiver) = manager
            .create_session(owner())
            .await
            .unwrap();
        for _ in 0..SSE_CHANNEL_BUFFER {
            assert!(
                manager
                    .send_response(&stalled, "{}")
                    .await
            );
        }
        let waiting = tokio::spawn({
            let manager = manager.clone();
            let stalled = stalled.clone();
            async move {
                manager
                    .send_response(&stalled, "{}")
                    .await
            }
        });
        tokio::task::yield_now().await;
        (stalled, receiver, waiting)
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_reading_does_not_hold_up_other_sessions() {
        let manager = manager();
        let (other, mut other_events) = manager
            .create_session(owner())
            .await
            .unwrap();
        let (_stalled, _stalled_events, _waiting) = stalled_session(&manager).await;

        let delivered = tokio::time::timeout(Duration::from_millis(100), manager.send_response(&other, "{}")).await;
        let created = tokio::time::timeout(Duration::from_millis(100), manager.create_session(owner())).await;

        assert_eq!(delivered.ok(), Some(true), "the other session's response is delivered at once");
        assert!(
            other_events
                .next()
                .await
                .is_some()
        );
        assert!(created.is_ok_and(|session| session.is_some()), "a new session is still created at once");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_reading_loses_only_its_own_session_after_the_send_timeout() {
        let manager = manager();
        let (other, _other_events) = manager
            .create_session(owner())
            .await
            .unwrap();
        let (stalled, mut stalled_events, waiting) = stalled_session(&manager).await;

        tokio::time::advance(SSE_SEND_TIMEOUT + Duration::from_millis(1)).await;

        let waited = tokio::time::timeout(Duration::from_millis(100), waiting).await;
        assert!(waited.is_ok_and(|sent| !sent.unwrap()), "the send that found no room fails");
        assert!(
            !manager
                .session_owned_by(&stalled, &owner())
                .await
        );
        assert!(
            manager
                .session_owned_by(&other, &owner())
                .await
        );
        let mut buffered = 0;
        while stalled_events
            .next()
            .await
            .is_some()
        {
            buffered += 1;
        }
        assert_eq!(buffered, SSE_CHANNEL_BUFFER, "the stream ends after what it already held");
    }

    #[tokio::test]
    async fn a_session_receives_its_responses_in_order() {
        let manager = manager();
        let (session, events) = manager
            .create_session(owner())
            .await
            .unwrap();
        let response = build_legacy_sse_response(session.clone(), events, "/mcp/proxy");

        for id in 1..=3 {
            assert!(
                manager
                    .send_response(&session, &format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#))
                    .await
            );
        }
        manager
            .remove_session(&session)
            .await;
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();

        let ids: Vec<&str> = body
            .lines()
            .filter_map(|line| line.strip_prefix("data: {\"jsonrpc\":\"2.0\",\"id\":"))
            .collect();
        assert_eq!(ids, ["1,\"result\":{}}", "2,\"result\":{}}", "3,\"result\":{}}"], "{body}");
    }

    #[tokio::test]
    async fn test_send_to_nonexistent_session() {
        let manager = SseSessionManager {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            idle_timeout: Duration::from_secs(300),
            max_sessions: MAX_SESSIONS,
        };

        let sent = manager
            .send_response("nonexistent", "{}")
            .await;
        assert!(!sent);
    }
}
