//! The Legacy SSE fallback of the direct path posts a request to the session endpoint the
//! Target advertises. A request carrying a delegated credential in `_meta` goes there only when
//! that endpoint is under the Target base path; otherwise it is refused with `400
//! target_path_refused` and nothing is posted to it.

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde_json::{Value, json};

use crate::audit::request_events::{RejectionReason, RejectionStage};
use crate::delegation_vault::audit::{DelegationAuditAction, DelegationAuditEvent};

const CALLER_KEY: &str = "caller-key-value";
const DELEGATED_KEY: &str = "maps-delegated-key";

/// A Legacy SSE server whose `{path}/sse`, for any `path`, advertises `endpoint` as its
/// session endpoint. It refuses a plain POST with `404`, answers a session POST on its stream,
/// and records the path and body of every session POST.
pub(crate) struct LegacyServer {
    pub(crate) url: String,
    session_posts: Arc<Mutex<Vec<(String, Value)>>>,
    plain_posts: Arc<Mutex<Vec<Value>>>,
}

impl LegacyServer {
    /// The bodies of the plain POSTs it refused with `404`, which the fallback follows.
    pub(crate) fn refused_posts(&self) -> Vec<Value> {
        self.plain_posts
            .lock()
            .unwrap()
            .clone()
    }

    /// The `tools/call` requests posted to the session endpoint, with the path each went to.
    pub(crate) fn tool_calls(&self) -> Vec<(String, Value)> {
        self.session_posts
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, message)| message["method"] == "tools/call")
            .cloned()
            .collect()
    }

    /// How many messages, the session's own `initialize` among them, were posted to the
    /// session endpoint.
    pub(crate) fn session_post_count(&self) -> usize {
        self.session_posts
            .lock()
            .unwrap()
            .len()
    }
}

pub(crate) async fn legacy_server(endpoint: &'static str) -> LegacyServer {
    legacy_server_answering_sessions(endpoint, StatusCode::ACCEPTED).await
}

/// [`legacy_server`], answering every session POST with `session_status`.
pub(crate) async fn legacy_server_answering_sessions(
    endpoint: &'static str,
    session_status: StatusCode,
) -> LegacyServer {
    use futures::StreamExt;
    let (events, receiver) = tokio::sync::mpsc::unbounded_channel::<String>();
    let receiver = Arc::new(tokio::sync::Mutex::new(Some(receiver)));
    let session_posts = Arc::new(Mutex::new(Vec::new()));
    let recorded = session_posts.clone();
    let plain_posts = Arc::new(Mutex::new(Vec::new()));
    let refused = plain_posts.clone();
    let app = axum::Router::new().fallback(
        move |method: axum::http::Method, uri: axum::http::Uri, body: axum::body::Bytes| {
            let recorded = recorded.clone();
            let refused = refused.clone();
            let events = events.clone();
            let receiver = receiver.clone();
            async move {
                if method == axum::http::Method::GET && uri.path().ends_with("/sse") {
                    let Some(receiver) = receiver.lock().await.take() else {
                        return StatusCode::CONFLICT.into_response();
                    };
                    let first = futures::stream::once(async move { format!("event: endpoint\ndata: {endpoint}\n\n") });
                    let rest = tokio_stream::wrappers::UnboundedReceiverStream::new(receiver)
                        .map(|message| format!("event: message\ndata: {message}\n\n"));
                    let body = first
                        .chain(rest)
                        .map(Ok::<_, std::convert::Infallible>);
                    return ([("content-type", "text/event-stream")], axum::body::Body::from_stream(body))
                        .into_response();
                }
                if !uri
                    .path()
                    .ends_with("/messages")
                {
                    if method == axum::http::Method::POST {
                        refused
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&body).unwrap_or(Value::Null));
                    }
                    return StatusCode::NOT_FOUND.into_response();
                }
                let message: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                recorded
                    .lock()
                    .unwrap()
                    .push((uri.path().to_string(), message.clone()));
                if session_status.is_success() {
                    let _ = events
                        .send(json!({"jsonrpc": "2.0", "id": message["id"], "result": {"content": []}}).to_string());
                }
                session_status.into_response()
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    LegacyServer {
        url,
        session_posts,
        plain_posts,
    }
}

/// The Access Point of an MCP surface whose Target is `target`, authenticating its callers by
/// API key and injecting a delegated API key into `_meta.maps`.
async fn router(target: &str) -> (crate::state::MultiSurfaceProxyState, tempfile::TempDir) {
    use crate::credential_providers::storage::{CredentialProviderStorage, FileSystemCredentialProviderStore};
    let surface = serde_json::from_value(json!({
        "surface_id": "legacy-sse", "name": "Legacy SSE",
        "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp",
            "public": false,
            "caller_authentication": {"methods": [{"type": "api_key",
                "extraction": {"source": "http_header", "field": "X-API-Key"}, "secret_id": "caller-key"}]}},
        "target": {"endpoint": target},
        "outbound_credentials": [{"credential_provider_id": "maps", "inject_as": {"type": "meta", "field": "maps"}}]
    }))
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secrets = crate::secrets::FilesystemSecretsStore::new_async(
        directory
            .path()
            .join("secrets")
            .to_str()
            .unwrap(),
    )
    .await
    .unwrap();
    for (secret_id, value) in [("caller-key", CALLER_KEY), ("maps-key", DELEGATED_KEY)] {
        crate::secrets::SecretsStore::create(
            &secrets,
            crate::secrets::CreateSecretRequest {
                tenant_id: None,
                name: secret_id.into(),
                secret_id: secret_id.into(),
                description: None,
                value: value.into(),
                secret_type: "ApiKey".into(),
                tags: vec![],
            },
        )
        .await
        .unwrap();
    }
    let secrets: Arc<dyn crate::secrets::SecretsStore> = Arc::new(secrets);
    let providers = FileSystemCredentialProviderStore::new(
        directory
            .path()
            .join("providers"),
    )
    .await
    .unwrap();
    providers
        .create(
            serde_json::from_value(json!({
                "id": "maps", "name": "Maps", "provider_id": "maps",
                "provider_type": "api_key", "api_key_secret_ref": "maps-key",
                "created_at": "2026-10-30T00:00:00Z", "updated_at": "2026-10-30T00:00:00Z"
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let strategies = Arc::new(
        crate::jwt_bearer::storage::FileSystemJwtVerificationStrategyStore::new(
            directory
                .path()
                .join("strategies"),
        )
        .await
        .unwrap(),
    );
    let mut router = super::variant_routing_tests::router(surface);
    router.source_auth_middleware = Some(Arc::new(crate::source_auth::SourceAuthMiddleware::new(
        router
            .didauth_session_store
            .clone(),
        strategies,
        Arc::new(crate::jwt_bearer::JwksClient::new()),
        Some(secrets.clone()),
        Arc::new(dashmap::DashMap::new()),
        None,
        None,
    )));
    router.secrets_store = Some(secrets);
    router.credential_provider_store = Some(Arc::new(providers));
    router.delegation_vault_store = Some(Arc::new(
        crate::delegation_vault::storage::FileSystemDelegationVaultStore::new(directory.path().join("vault"))
            .await
            .unwrap(),
    ));
    (router, directory)
}

/// Sends a legacy MCP tool call with the caller's API key and returns the status, the body
/// and every audit record it wrote.
async fn call(router: crate::state::MultiSurfaceProxyState) -> (StatusCode, String, Vec<DelegationAuditEvent>) {
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", crate::mcp::MCP_LEGACY_VERSION)
        .header("x-api-key", CALLER_KEY)
        .body(axum::body::Body::from(
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup", "arguments": {}}})
                .to_string(),
        ))
        .unwrap();
    let (response, events) =
        crate::audit::producer::capture(Box::pin(super::multi_channel_proxy_handler_with_mcp_runtime(
            "127.0.0.1:12345"
                .parse()
                .unwrap(),
            router,
            request,
            crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
            None,
        )))
        .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned(), events)
}

/// The refusal is a JSON-RPC error that echoes the request id and names the reason.
fn assert_jsonrpc_path_refusal(body: &str) {
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["jsonrpc"], "2.0", "{body}");
    assert_eq!(body["id"], 1, "{body}");
    assert_eq!(body["error"]["data"]["reason"], "target_path_refused", "{body}");
}

fn path_refusals(events: &[DelegationAuditEvent]) -> Vec<(RejectionStage, Option<u16>)> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            DelegationAuditAction::RequestRejected {
                stage,
                reason: RejectionReason::TargetPathRefused,
                http_status,
                ..
            } => Some((*stage, *http_status)),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_endpoint_outside_the_target_base_path_gets_no_delegated_credential() {
    let server = legacy_server("/other-app/messages").await;
    let (router, _directory) = router(&format!("{}/base", server.url)).await;
    let (status, body, events) = call(router).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_jsonrpc_path_refusal(&body);
    assert_eq!(path_refusals(&events), vec![(RejectionStage::Forward, Some(400))]);
    assert_eq!(server.tool_calls(), Vec::new(), "the request is not posted to the advertised endpoint");
}

/// The advertised endpoint is checked before the session is initialized, so one that would
/// refuse the session's `initialize` still gets the path refusal, and nothing at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_endpoint_outside_the_base_path_is_refused_before_the_session_is_initialized() {
    let server = legacy_server_answering_sessions("/other-app/messages", StatusCode::NOT_FOUND).await;
    let (router, _directory) = router(&format!("{}/base", server.url)).await;
    let (status, body, events) = call(router).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_jsonrpc_path_refusal(&body);
    assert_eq!(path_refusals(&events), vec![(RejectionStage::Forward, Some(400))]);
    assert_eq!(server.session_post_count(), 0, "nothing, not even the initialize, is posted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_endpoint_under_the_target_base_path_gets_the_delegated_credential() {
    let server = legacy_server("/base/messages").await;
    let (router, _directory) = router(&format!("{}/base", server.url)).await;
    let (status, body, events) = call(router).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(path_refusals(&events), Vec::new());
    let calls = server.tool_calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].0, "/base/messages");
    assert_eq!(calls[0].1["params"]["_meta"]["maps"], DELEGATED_KEY, "{}", calls[0].1);
}

/// A Target that answers every plain POST with `status`, and counts the Legacy SSE streams
/// opened to it.
async fn target_answering(status: StatusCode) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let streams = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opened = streams.clone();
    let app = axum::Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri| {
        let opened = opened.clone();
        async move {
            if method == axum::http::Method::GET && uri.path().ends_with("/sse") {
                opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return StatusCode::NOT_FOUND.into_response();
            }
            status.into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, streams)
}

/// Sends `message` as a legacy MCP POST, with `headers`, to a public MCP Access Point whose
/// Target is `target`, and returns the status the caller gets.
async fn send_legacy(
    target: &str,
    message: Value,
    headers: &[(&str, &str)],
) -> StatusCode {
    let surface = serde_json::from_value(json!({
        "surface_id": "legacy-fallback", "name": "Legacy fallback",
        "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
        "target": {"endpoint": target}
    }))
    .unwrap();
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", crate::mcp::MCP_LEGACY_VERSION);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = super::multi_channel_proxy_handler_with_mcp_runtime(
        "127.0.0.1:12345"
            .parse()
            .unwrap(),
        super::variant_routing_tests::router(surface),
        request
            .body(axum::body::Body::from(message.to_string()))
            .unwrap(),
        crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
        None,
    )
    .await;
    response.status()
}

/// The Legacy SSE fallback is for a Legacy SSE server refusing a plain POST of a request. A
/// `404` to a request in a session means the session ended, a `400` is a Streamable HTTP
/// server refusing the message, and a notification or a client's answer expects no reply: each
/// reaches the caller as the Target sent it, and no Legacy SSE session is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_request_outside_a_session_refused_with_404_or_405_falls_back_to_legacy_sse() {
    let tool_call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup"}});
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let answer = json!({"jsonrpc": "2.0", "id": "server-1", "result": {}});
    for (case, status, message, session, falls_back) in [
        ("request outside a session, 404", StatusCode::NOT_FOUND, &tool_call, None, true),
        ("request outside a session, 405", StatusCode::METHOD_NOT_ALLOWED, &tool_call, None, true),
        ("request in a session, 404", StatusCode::NOT_FOUND, &tool_call, Some("ended-session"), false),
        ("request outside a session, 400", StatusCode::BAD_REQUEST, &tool_call, None, false),
        ("notification, 404", StatusCode::NOT_FOUND, &notification, None, false),
        ("client answer, 404", StatusCode::NOT_FOUND, &answer, None, false),
    ] {
        let (target, streams) = target_answering(status).await;
        let headers: Vec<(&str, &str)> = session
            .map(|id| ("mcp-session-id", id))
            .into_iter()
            .collect();
        let answered = send_legacy(&target, message.clone(), &headers).await;
        let opened = streams.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(opened > 0, falls_back, "{case}: {opened} Legacy SSE streams opened");
        if !falls_back {
            assert_eq!(answered, status, "{case}");
        }
    }
}
