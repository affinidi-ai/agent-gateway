//! How the Access Point serves and refuses a request by the surface variant it
//! selects.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use super::fabric_send_tests::run_on_large_stack;
use crate::audit::request_events::{RejectionReason, RejectionStage};
use crate::component_tests::helpers::MockServer;
use crate::config::agent_surface::AgentSurface;
use crate::delegation_vault::audit::{DelegationAuditAction, DelegationAuditEvent};

pub(super) fn surface(
    endpoint: &str,
    variants: Value,
    default_variant_id: Option<&str>,
) -> AgentSurface {
    serde_json::from_value(json!({
        "surface_id": "orders", "name": "Orders",
        "access_point": {"listen_address": "https://gateway.example", "route": "/a2a", "protocol": "a2a"},
        "target": {"endpoint": endpoint},
        "variants": variants,
        "default_variant_id": default_variant_id
    }))
    .unwrap()
}

/// `prod` and `beta` serve traffic, `off` is disabled.
pub(super) fn catalog() -> Value {
    json!([
        {"id": "v-prod", "alias": "prod", "name": "Prod"},
        {"id": "v-beta", "alias": "beta", "name": "Beta"},
        {"id": "v-off", "alias": "off", "name": "Off", "enabled": false}
    ])
}

pub(crate) fn router(surface: AgentSurface) -> crate::state::MultiSurfaceProxyState {
    let config = serde_json::from_value(json!({
        "tls": {"cert_path": "unused.pem", "key_path": "unused-key.pem"},
        "integration": {"variable_pattern": "\\$\\{([^}]+)\\}", "custom_variable_prefix": "_", "types": [], "categories": []},
        "extension_inspection": {"enabled": false}
    }))
    .unwrap();
    let network = serde_json::from_value(json!({
        "did": {"domain": "gateway.example"},
        "webauthn": {"rp_id": "gateway.example", "external_origin": "https://gateway.example"},
        "integration": {"types": [], "categories": []},
        "listeners": [{"id": "in", "name": "in", "bind_address": "127.0.0.1", "port": 8080,
            "protocol": "http", "external_urls": ["https://gateway.example"]}],
        "routes": {"identity": {"type": "identity_api", "prefix": "/api"}}
    }))
    .unwrap();
    let variant_engines = surface
        .variants
        .iter()
        .map(|variant| {
            (
                variant.id.clone(),
                crate::state::proxy::VariantEngines {
                    identity_rules_engine: None,
                    identity_selector: None,
                    protected_rules_engine: None,
                    protected_selector: None,
                    external_rules_engine: None,
                    external_selector: None,
                },
            )
        })
        .collect::<HashMap<_, _>>();
    crate::state::MultiSurfaceProxyState {
        config: Arc::new(config),
        network_config: Arc::new(network),
        client: reqwest::Client::new(),
        channels: Arc::new(tokio::sync::RwLock::new(vec![crate::state::SurfaceInfo {
            surface: Arc::new(surface),
            identity_rules_engine: None,
            identity_selector: None,
            protected_rules_engine: None,
            protected_selector: None,
            external_rules_engine: None,
            external_selector: None,
            task_id: "variant-routing".into(),
            variant_engines,
        }])),
        metrics_store: None,
        task_monitor: None,
        ws_state: None,
        listener_manager: Arc::new(tokio::sync::RwLock::new(None)),
        secrets_store: None,
        certificates_store: None,
        vc_issuer: None,
        policy_manager: None,
        gateway_policy_manager: None,
        didauth_session_store: Arc::new(crate::didauth::DidAuthSessionStore::new()),
        trust_registry_listener_manager: None,
        source_auth_middleware: None,
        #[cfg(feature = "didwebvh")]
        didwebvh_identity_store: None,
        #[cfg(feature = "didwebvh")]
        didwebvh_log_manager: None,
        credential_provider_store: None,
        delegation_vault_store: None,
        egress_allowlist: None,
        gateway_base_url: Some("https://gateway.example".into()),
        transit_token_issuer: None,
        mcp_proxy_store: None,
        a2a_proxy_store: None,
        resolved_surface_cache: Arc::new(crate::surfaces::ResolvedSurfaceCache::new()),
    }
}

/// [`router`] with an allow-all response policy on the surface, so a served
/// request writes a policy decision. Returns the directory holding the
/// policy, which the caller keeps alive.
pub(super) async fn router_with_decisions(
    mut surface: AgentSurface
) -> (crate::state::MultiSurfaceProxyState, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let policies = Arc::new(
        crate::policies::policy_definitions::FileSystemPolicyDefinitionStore::new(
            directory
                .path()
                .to_string_lossy()
                .into_owned(),
        )
        .await
        .unwrap(),
    );
    policies
        .save(
            serde_json::from_value(json!({
                "id": "allow-responses", "name": "Allow responses", "policy_type": "agent_surface",
                "policy": "package surface.policy\ndefault allow = true", "created_at": "2026-10-28T00:00:00Z"
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    surface.target.response_policy =
        serde_json::from_value(json!({"policy_definition_id": "allow-responses"})).unwrap();
    let manager = Arc::new(crate::policies::SurfacePolicyManager::new());
    manager.set_policy_definition_store(policies);
    manager
        .update_channel_policy(&surface)
        .await
        .unwrap();
    let mut router = router(surface);
    router.policy_manager = Some(manager);
    (router, directory)
}

/// The `surface_variant` of every record, and how many records there were.
pub(super) fn variants(events: &[DelegationAuditEvent]) -> std::collections::BTreeSet<Option<String>> {
    events
        .iter()
        .map(|event| event.surface_variant.clone())
        .collect()
}

fn decisions(events: &[DelegationAuditEvent]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event.event, DelegationAuditAction::PolicyDecision { .. }))
        .count()
}

/// Sends one A2A message through the Access Point and returns the status with
/// every audit record the request wrote.
pub(super) async fn send(
    router: crate::state::MultiSurfaceProxyState,
    path: &str,
) -> (axum::http::StatusCode, Vec<DelegationAuditEvent>) {
    send_method(router, axum::http::Method::POST, path).await
}

/// [`send`] with `method`; only a `POST` carries the A2A message body.
pub(super) async fn send_method(
    router: crate::state::MultiSurfaceProxyState,
    method: axum::http::Method,
    path: &str,
) -> (axum::http::StatusCode, Vec<DelegationAuditEvent>) {
    let body = if method == axum::http::Method::POST {
        axum::body::Body::from(
            json!({"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": {
                "role": "user", "messageId": "m-1", "parts": [{"kind": "text", "text": "hello"}]
            }}})
            .to_string(),
        )
    } else {
        axum::body::Body::empty()
    };
    let request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    dispatch(router, request).await
}

/// Sends `request` through the Access Point and returns the status with every
/// audit record the request wrote.
pub(super) async fn dispatch(
    router: crate::state::MultiSurfaceProxyState,
    request: axum::http::Request<axum::body::Body>,
) -> (axum::http::StatusCode, Vec<DelegationAuditEvent>) {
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
    (response.status(), events)
}

type Refusal = (RejectionStage, RejectionReason, Option<u16>, Option<String>);

pub(super) fn refusals(events: &[DelegationAuditEvent]) -> Vec<Refusal> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            DelegationAuditAction::RequestRejected {
                stage,
                reason,
                http_status,
                requested_variant,
                ..
            } => Some((*stage, *reason, *http_status, requested_variant.clone())),
            _ => None,
        })
        .collect()
}

fn refused(
    reason: RejectionReason,
    status: u16,
    requested_variant: Option<&str>,
) -> Vec<Refusal> {
    vec![(RejectionStage::Routing, reason, Some(status), requested_variant.map(str::to_string))]
}

#[tokio::test]
async fn a_variant_that_cannot_be_resolved_is_refused_with_one_status_per_reason() {
    let target =
        MockServer::start_with_response(json!({"jsonrpc": "2.0", "id": 1, "result": {"kind": "message"}}).to_string())
            .await;
    let endpoint = target.url();
    let cases = [
        (
            "unknown alias",
            surface(&endpoint, catalog(), Some("v-prod")),
            "/a2a$missing/rpc",
            refused(RejectionReason::UnknownVariant, 404, Some("missing")),
        ),
        (
            "alias on a surface with no variants",
            surface(&endpoint, json!([]), None),
            "/a2a$beta/rpc",
            refused(RejectionReason::UnknownVariant, 404, Some("beta")),
        ),
        (
            "disabled alias",
            surface(&endpoint, catalog(), Some("v-prod")),
            "/a2a$off/rpc",
            refused(RejectionReason::VariantDisabled, 404, None),
        ),
        (
            "disabled default with no alias",
            surface(&endpoint, catalog(), Some("v-off")),
            "/a2a/rpc",
            refused(RejectionReason::VariantDisabled, 404, None),
        ),
        (
            "misconfigured default with variants",
            surface(&endpoint, catalog(), Some("removed")),
            "/a2a/rpc",
            refused(RejectionReason::MisconfiguredDefault, 500, None),
        ),
        (
            "misconfigured default with no variants",
            surface(&endpoint, json!([]), Some("removed")),
            "/a2a/rpc",
            refused(RejectionReason::MisconfiguredDefault, 500, None),
        ),
    ];
    for (case, surface, path, expected) in cases {
        let (status, events) = send(router(surface), path).await;
        assert_eq!(Some(status.as_u16()), expected[0].2, "{case}: status");
        assert_eq!(refusals(&events), expected, "{case}: recorded refusal");
    }
    assert_eq!(
        target
            .request_count
            .load(Ordering::SeqCst),
        0,
        "no refused request reaches the Target"
    );
}

fn one(variant: &str) -> std::collections::BTreeSet<Option<String>> {
    std::collections::BTreeSet::from([Some(variant.to_string())])
}

/// The future `build` returns, built and kept on the heap. A served request
/// runs deep, so a test that drives one keeps its surfaces and helper futures
/// off its own frame, which stays on the stack for the whole request.
fn on_heap<F: std::future::Future>(build: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(build())
}

#[tokio::test]
async fn every_record_of_a_served_request_names_the_variant_that_served_it() {
    let target =
        MockServer::start_with_response(json!({"jsonrpc": "2.0", "id": 1, "result": {"kind": "message"}}).to_string())
            .await;
    let endpoint = target.url();
    for (case, catalog_json, default_variant_id, path, expected) in [
        ("named variant", catalog(), Some("v-prod"), "/a2a$beta/rpc", "beta"),
        ("default variant", catalog(), Some("v-prod"), "/a2a/rpc", "prod"),
        ("no variants", json!([]), None, "/a2a/rpc", "_base_"),
        ("variants but no default", catalog(), None, "/a2a/rpc", "_base_"),
    ] {
        let (router, _policies) =
            on_heap(|| router_with_decisions(surface(&endpoint, catalog_json, default_variant_id))).await;
        let (status, events) = on_heap(|| send(router, path)).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{case}: {events:?}");
        assert!(decisions(&events) > 0, "{case}: a decision is recorded");
        assert_eq!(variants(&events), one(expected), "{case}");
    }
}

#[tokio::test]
async fn a_request_served_from_the_last_good_snapshot_records_that_snapshots_variant() {
    let target =
        MockServer::start_with_response(json!({"jsonrpc": "2.0", "id": 1, "result": {"kind": "message"}}).to_string())
            .await;
    let endpoint = target.url();
    // The surface list already holds a default the snapshot cache never took,
    // as after a save whose snapshots failed to build.
    let (router, _policies) = on_heap(|| router_with_decisions(surface(&endpoint, catalog(), Some("v-prod")))).await;
    router
        .resolved_surface_cache
        .upsert(&surface(&endpoint, catalog(), Some("v-beta")))
        .unwrap();

    let (status, events) = on_heap(|| send(router, "/a2a/rpc")).await;

    assert_eq!(status, axum::http::StatusCode::OK, "{events:?}");
    assert_eq!(variants(&events), one("beta"), "the snapshot that served the request is beta's");
}

#[tokio::test]
async fn a_refusal_names_the_variant_it_refused_and_never_the_callers_text() {
    let endpoint = "http://127.0.0.1:9";
    let long = "a".repeat(40);
    let long_path = format!("/a2a${long}/rpc");
    let cases = [
        ("unknown alias", surface(endpoint, catalog(), None), "/a2a$typo/rpc", Some("_unknown_"), Some("typo")),
        (
            "alias outside the alias grammar",
            surface(endpoint, catalog(), None),
            "/a2a$Bad_Alias/rpc",
            Some("_unknown_"),
            Some("Bad_Alias"),
        ),
        ("long alias", surface(endpoint, catalog(), None), long_path.as_str(), Some("_unknown_"), Some(&long[..32])),
        ("disabled alias", surface(endpoint, catalog(), None), "/a2a$off/rpc", Some("off"), None),
        ("disabled default", surface(endpoint, catalog(), Some("v-off")), "/a2a/rpc", Some("off"), None),
        ("misconfigured default", surface(endpoint, catalog(), Some("removed")), "/a2a/rpc", None, None),
    ];
    for (case, surface, path, variant, requested) in cases {
        let (_, events) = send(router(surface), path).await;
        assert_eq!(events.len(), 1, "{case}: {events:?}");
        assert_eq!(
            events[0]
                .surface_variant
                .as_deref(),
            variant,
            "{case}"
        );
        assert_eq!(
            refusals(&events)[0]
                .3
                .as_deref(),
            requested,
            "{case}"
        );
    }
}

#[tokio::test]
async fn the_refusal_warning_names_the_requested_variant_cut_never_the_callers_full_alias() {
    let long = "a".repeat(40);
    let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

    send(router(surface("http://127.0.0.1:9", catalog(), None)), &format!("/a2a${long}/rpc")).await;

    let text = logs.text();
    let warnings: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("Surface variant cannot be resolved"))
        .collect();
    assert_eq!(warnings.len(), 1, "{text}");
    assert!(warnings[0].contains("WARN"), "{}", warnings[0]);
    assert!(
        warnings[0].contains("[CHANNEL:orders] Surface variant cannot be resolved"),
        "the dashboard's log filter keys on the channel prefix: {}",
        warnings[0]
    );
    assert!(warnings[0].contains("config_id=\"orders\""), "{}", warnings[0]);
    assert!(warnings[0].contains("UnknownVariant"), "{}", warnings[0]);
    assert!(warnings[0].contains(&long[..32]), "{}", warnings[0]);
    assert!(!warnings[0].contains(&long), "the caller's full alias is logged: {}", warnings[0]);
}

#[tokio::test]
async fn the_refusal_warning_names_a_disabled_variant_in_full() {
    let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

    send(router(surface("http://127.0.0.1:9", catalog(), Some("v-off"))), "/a2a/rpc").await;

    let text = logs.text();
    let warnings: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("Surface variant cannot be resolved"))
        .collect();
    assert_eq!(warnings.len(), 1, "{text}");
    assert!(warnings[0].contains("VariantDisabled"), "{}", warnings[0]);
    assert!(
        warnings[0].contains("disabled_variant=Some(\"off\")"),
        "a configured alias, logged in full: {}",
        warnings[0]
    );
}

#[tokio::test]
async fn an_access_point_request_exports_its_span_with_the_variant() {
    use crate::observability::http_trace::span_capture::{capture_spans, span_attr};
    use tower::ServiceExt;

    crate::observability::register_channel_prefix("/a2a".to_string(), "Orders".to_string());
    let target =
        MockServer::start_with_response(json!({"jsonrpc": "2.0", "id": 1, "result": {"kind": "message"}}).to_string())
            .await;
    let app = axum::Router::new()
        .fallback(super::multi_channel_proxy_handler)
        .with_state(router(surface(&target.url(), catalog(), Some("v-prod"))))
        .layer(axum::middleware::from_fn(crate::observability::http_trace::trace_http_request));
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri("/a2a$beta/rpc")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": {
                "role": "user", "messageId": "m-1", "parts": [{"kind": "text", "text": "hello"}]
            }}})
            .to_string(),
        ))
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 12345))));

    let (status, spans) = capture_spans(async {
        app.oneshot(request)
            .await
            .unwrap()
            .status()
    })
    .await;

    assert_eq!(status, axum::http::StatusCode::OK);
    let request_span = spans
        .iter()
        .find(|span| span_attr(span, "http.path").is_some())
        .expect("the request span was exported");
    assert_eq!(span_attr(request_span, "surface.variant").as_deref(), Some("beta"));
}

fn mcp_surface(default_variant_id: Option<&str>) -> AgentSurface {
    serde_json::from_value(json!({
        "surface_id": "tools", "name": "Tools",
        "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
        "target": {"endpoint": "http://127.0.0.1:9"},
        "variants": catalog(),
        "default_variant_id": default_variant_id
    }))
    .unwrap()
}

/// Sends a `tools/list` with the id `variant` to the MCP Access Point, with the
/// modern MCP headers or the legacy version header, and returns the status,
/// the content type, the body and every audit record the request wrote.
async fn send_mcp(
    surface: AgentSurface,
    path: &str,
    modern: bool,
) -> (axum::http::StatusCode, String, Value, Vec<DelegationAuditEvent>) {
    let body = json!({"jsonrpc": "2.0", "id": "variant", "method": "tools/list"}).to_string();
    send_mcp_request(surface, "POST", path, modern, body).await
}

async fn send_mcp_request(
    surface: AgentSurface,
    method: &str,
    path: &str,
    modern: bool,
    body: String,
) -> (axum::http::StatusCode, String, Value, Vec<DelegationAuditEvent>) {
    send_mcp_body(router(surface), method, path, modern, axum::body::Body::from(body)).await
}

async fn send_mcp_body(
    router: crate::state::MultiSurfaceProxyState,
    method: &str,
    path: &str,
    modern: bool,
    body: axum::body::Body,
) -> (axum::http::StatusCode, String, Value, Vec<DelegationAuditEvent>) {
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    request = if modern {
        request
            .header("mcp-protocol-version", crate::mcp::MCP_MODERN_VERSION)
            .header("mcp-method", "tools/list")
    } else {
        request.header("mcp-protocol-version", crate::mcp::MCP_LEGACY_VERSION)
    };
    let request = request.body(body).unwrap();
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
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = axum::body::to_bytes(response.into_body(), 16384)
        .await
        .unwrap();
    (status, content_type, serde_json::from_slice(&body).unwrap(), events)
}

fn mcp_refusals(events: &[DelegationAuditEvent]) -> Vec<(RejectionReason, Option<u16>, Option<i64>)> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            DelegationAuditAction::RequestRejected {
                reason,
                http_status,
                rpc_error_code,
                ..
            } => Some((*reason, *http_status, *rpc_error_code)),
            _ => None,
        })
        .collect()
}

fn mcp_refusal_cases() -> [(&'static str, AgentSurface, &'static str, RejectionReason, u16); 3] {
    [
        ("unknown alias", mcp_surface(Some("v-prod")), "/mcp$missing", RejectionReason::UnknownVariant, 404),
        ("disabled alias", mcp_surface(Some("v-prod")), "/mcp$off", RejectionReason::VariantDisabled, 404),
        ("misconfigured default", mcp_surface(Some("removed")), "/mcp", RejectionReason::MisconfiguredDefault, 500),
    ]
}

/// Asserts a modern MCP refusal: a JSON-RPC error with `-32603`, the given
/// `id` (the key absent when `None`), and exactly one routing record.
fn assert_json_rpc_refusal(
    case: &str,
    (answered, content_type, body, events): (axum::http::StatusCode, String, Value, Vec<DelegationAuditEvent>),
    reason: RejectionReason,
    status: u16,
    id: Option<&str>,
) {
    let code = i64::from(crate::mcp::error_codes::INTERNAL_ERROR);
    assert_eq!(answered.as_u16(), status, "{case}");
    assert_eq!(content_type, "application/json", "{case}");
    assert_eq!(body["jsonrpc"], "2.0", "{case}: {body}");
    assert_eq!(
        body.get("id")
            .and_then(Value::as_str),
        id,
        "{case}: {body}"
    );
    assert_eq!(body.get("id").is_some(), id.is_some(), "{case}: no null id: {body}");
    assert_eq!(body["error"]["code"], code, "{case}: {body}");
    assert!(body.get("result").is_none(), "{case}: {body}");
    assert_eq!(mcp_refusals(&events), vec![(reason, Some(status), Some(code))], "{case}: one record");
}

#[tokio::test]
async fn a_modern_mcp_variant_refusal_echoes_the_request_id() {
    for (case, surface, path, reason, status) in mcp_refusal_cases() {
        let answer = send_mcp(surface, path, true).await;

        assert_json_rpc_refusal(case, answer, reason, status, Some("variant"));
    }
}

#[tokio::test]
async fn a_modern_mcp_variant_refusal_without_a_readable_id_answers_without_one() {
    let bodies = [
        ("not JSON", "not json".to_string()),
        ("notification", json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string()),
    ];
    for (body_case, body) in bodies {
        for (case, surface, path, reason, status) in mcp_refusal_cases() {
            let answer = send_mcp_request(surface, "POST", path, true, body.clone()).await;

            assert_json_rpc_refusal(&format!("{body_case}, {case}"), answer, reason, status, None);
        }
    }
}

#[tokio::test]
async fn an_oversized_modern_mcp_body_is_refused_for_its_variant_without_an_id() {
    let mut surface = mcp_surface(Some("v-prod"));
    surface.mcp_http = Some(crate::config::McpHttpConfig {
        max_request_bytes: std::num::NonZeroUsize::new(64).unwrap(),
        ..Default::default()
    });
    let body =
        json!({"jsonrpc": "2.0", "id": "variant", "method": "tools/list", "params": {"padding": "x".repeat(128)}})
            .to_string();

    let answer = send_mcp_request(surface, "POST", "/mcp$missing", true, body).await;

    assert_json_rpc_refusal("oversized", answer, RejectionReason::UnknownVariant, 404, None);
}

#[tokio::test]
async fn a_modern_mcp_body_over_sixteen_kib_is_refused_for_its_variant_without_an_id() {
    let body = json!({"jsonrpc": "2.0", "id": "variant", "method": "tools/list",
        "params": {"padding": "x".repeat(20 * 1024)}})
    .to_string();

    let answer = send_mcp_request(mcp_surface(Some("v-prod")), "POST", "/mcp$missing", true, body).await;

    assert_json_rpc_refusal("20 KiB under the default limit", answer, RejectionReason::UnknownVariant, 404, None);
}

/// A body that sends the start of an envelope with an id, then nothing more.
/// `stalled` is told once the reader waits for the rest.
fn stalled_body(stalled: tokio::sync::oneshot::Sender<()>) -> axum::body::Body {
    let mut stalled = Some(stalled);
    let prefix = futures::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":"variant","#,
    ))]);
    let stall = futures::stream::poll_fn(move |_| {
        if let Some(stalled) = stalled.take() {
            stalled
                .send(())
                .expect("the test waits for the stall");
        }
        std::task::Poll::<Option<Result<bytes::Bytes, std::io::Error>>>::Pending
    });
    axum::body::Body::from_stream(futures::StreamExt::chain(prefix, stall))
}

#[tokio::test(start_paused = true)]
async fn a_modern_mcp_body_that_stalls_is_refused_at_the_id_read_deadline_without_an_id() {
    let (stalled, _waiting) = tokio::sync::oneshot::channel();
    let started = tokio::time::Instant::now();

    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        send_mcp_body(router(mcp_surface(Some("v-prod"))), "POST", "/mcp$missing", true, stalled_body(stalled)),
    )
    .await
    .expect("a stalled body is answered at the id-read deadline");

    assert_eq!(started.elapsed(), std::time::Duration::from_secs(2), "the id-read deadline");
    assert_json_rpc_refusal("stalled body", answer, RejectionReason::UnknownVariant, 404, None);
}

#[tokio::test(start_paused = true)]
async fn a_surface_update_does_not_wait_for_a_refusal_reading_its_body() {
    let router = router(mcp_surface(Some("v-prod")));
    let channels = Arc::clone(&router.channels);
    let (stalled, waiting) = tokio::sync::oneshot::channel();
    let refusal = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        send_mcp_body(router, "POST", "/mcp$missing", true, stalled_body(stalled)),
    );
    let update = async {
        waiting
            .await
            .expect("the refusal reads its body");
        let surfaces = tokio::time::timeout(std::time::Duration::from_millis(1), channels.write())
            .await
            .expect("a surface update waits for a refusal reading its body");
        drop(surfaces);
    };

    let (answer, ()) = tokio::join!(refusal, update);

    let answer = answer.expect("a stalled body is answered at the id-read deadline");
    assert_json_rpc_refusal("stalled body", answer, RejectionReason::UnknownVariant, 404, None);
}

#[tokio::test]
async fn a_modern_mcp_variant_refusal_of_any_method_echoes_the_id_its_body_carries() {
    let body = json!({"jsonrpc": "2.0", "id": "variant", "method": "tools/list"}).to_string();
    for (case, surface, path, reason, status) in mcp_refusal_cases() {
        let answer = send_mcp_request(surface, "DELETE", path, true, body.clone()).await;

        assert_json_rpc_refusal(&format!("DELETE, {case}"), answer, reason, status, Some("variant"));
    }
}

#[tokio::test]
async fn a_modern_mcp_get_variant_refusal_answers_without_an_id() {
    for (case, surface, path, reason, status) in mcp_refusal_cases() {
        let answer = send_mcp_request(surface, "GET", path, true, String::new()).await;

        assert_json_rpc_refusal(case, answer, reason, status, None);
    }
}

#[tokio::test]
async fn a_legacy_mcp_variant_refusal_keeps_its_plain_error() {
    for (case, surface, path, reason, status) in mcp_refusal_cases() {
        let (answered, _, body, events) = send_mcp(surface, path, false).await;

        assert_eq!(answered.as_u16(), status, "{case}");
        assert!(body.get("jsonrpc").is_none(), "{case}: {body}");
        assert_eq!(body["status"], status, "{case}: {body}");
        assert_eq!(mcp_refusals(&events), vec![(reason, Some(status), None)], "{case}: one record");
    }
}

/// A surface on a `fabric://gw2/orders` Target whose variant `beta` keeps that
/// Target and whose variant `pinned` overrides it with `fabric://gw2/orders$v`.
fn fabric_surface() -> AgentSurface {
    serde_json::from_value(json!({
        "surface_id": "orders", "name": "Orders",
        "access_point": {"listen_address": "https://gateway.example", "route": "/a2a", "protocol": "a2a"},
        "target": {"endpoint": "fabric://gw2/orders"},
        "variants": [
            {"id": "v-beta", "alias": "beta", "name": "Beta"},
            {"id": "v-pinned", "alias": "pinned", "name": "Pinned", "overrides": {
                "target": {"endpoint": "fabric://gw2/orders$v"}
            }}
        ]
    }))
    .unwrap()
}

#[test]
fn a_fabric_target_is_sent_only_the_alias_it_pins_never_the_callers() {
    let route = |endpoint: &str| super::fabric_send_route(&surface(endpoint, catalog(), None)).unwrap();
    let cases = [
        ("no pinned alias", "fabric://gw2/orders", "orders", None),
        ("a pinned alias", "fabric://gw2/orders$v", "orders", Some("v")),
    ];
    for (case, endpoint, channel_id, variant_alias) in cases {
        let sent = route(endpoint);

        assert_eq!(sent.gateway_id, "gw2", "{case}");
        assert_eq!(sent.channel_id, channel_id, "{case}: the ForwardRequest's channel_id");
        assert_eq!(sent.variant_alias.as_deref(), variant_alias, "{case}: the ForwardRequest's alias");
        assert_eq!(sent.stream_target, endpoint, "{case}: the stream's target");
    }
}

#[test]
fn a_variant_whose_fabric_target_pins_an_alias_sends_it() {
    let cases = [
        ("/a2a$beta: the Target pins nothing", "beta", None, "fabric://gw2/orders"),
        ("/a2a$pinned: the variant's Target pins v", "pinned", Some("v"), "fabric://gw2/orders$v"),
    ];
    for (case, alias, variant_alias, stream_target) in cases {
        let served = fabric_surface()
            .serve_variant(Some(alias))
            .unwrap()
            .surface;

        let sent = super::fabric_send_route(&served).unwrap();

        assert_eq!(sent.channel_id, "orders", "{case}");
        assert_eq!(sent.variant_alias.as_deref(), variant_alias, "{case}");
        assert_eq!(sent.stream_target, stream_target, "{case}");
    }
}

#[tokio::test]
async fn a_surface_with_variants_but_no_default_serves_an_alias_less_request_from_the_base() {
    let target =
        MockServer::start_with_response(json!({"jsonrpc": "2.0", "id": 1, "result": {"kind": "message"}}).to_string())
            .await;
    let (status, events) = send(router(surface(&target.url(), catalog(), None)), "/a2a/rpc").await;

    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(refusals(&events).is_empty(), "{events:?}");
    assert_eq!(
        target
            .request_count
            .load(Ordering::SeqCst),
        1
    );
}

/// A surface whose `prod` variant overrides the Target and whose `off` variant is
/// disabled.
fn base_route_surface(default_variant_id: Option<&str>) -> AgentSurface {
    serde_json::from_value(json!({
        "surface_id": "orders", "name": "Orders",
        "access_point": {"listen_address": "https://gateway.example", "route": "/a2a", "protocol": "a2a"},
        "target": {"endpoint": "http://127.0.0.1:9/base"},
        "variants": [
            {"id": "v-prod", "alias": "prod", "name": "Prod", "overrides": {
                "target": {"endpoint": "http://127.0.0.1:9/prod"}
            }},
            {"id": "v-off", "alias": "off", "name": "Off", "enabled": false}
        ],
        "default_variant_id": default_variant_id
    }))
    .unwrap()
}

#[tokio::test]
async fn the_base_route_state_serves_what_an_alias_less_request_is_served() {
    let cases = [
        ("no default: the base surface", None, None, "http://127.0.0.1:9/base"),
        ("default prod: the prod variant", Some("v-prod"), Some("v-prod"), "http://127.0.0.1:9/prod"),
    ];
    for (case, default_variant_id, variant_id, endpoint) in cases {
        let state = router(base_route_surface(default_variant_id))
            .base_proxy_state("orders")
            .await
            .unwrap();

        assert_eq!(state.surface.surface_id, "orders", "{case}");
        assert_eq!(state.surface.target.endpoint, endpoint, "{case}");
        assert_eq!(
            state
                .active_variant_id
                .as_deref(),
            variant_id,
            "{case}"
        );
        assert_eq!(state.active_variant_alias, None, "{case}");
        assert_eq!(state.task_id.as_deref(), Some("variant-routing"), "{case}");
        assert_eq!(
            state
                .gateway_base_url
                .as_deref(),
            Some("https://gateway.example"),
            "{case}"
        );
    }
}

#[tokio::test]
async fn there_is_no_base_route_state_where_an_alias_less_request_is_refused() {
    let mut missing_default = base_route_surface(None);
    missing_default.default_variant_id = Some("removed".into());
    let uncompiled = router(base_route_surface(Some("v-prod")));
    uncompiled
        .channels
        .write()
        .await[0]
        .variant_engines
        .clear();
    let cases = [
        ("an unknown surface", router(base_route_surface(None)), "unknown"),
        ("a disabled default variant", router(base_route_surface(Some("v-off"))), "orders"),
        ("a missing default variant", router(missing_default), "orders"),
        ("a default variant without compiled engines", uncompiled, "orders"),
    ];
    for (case, router, surface_id) in cases {
        assert!(
            router
                .base_proxy_state(surface_id)
                .await
                .is_none(),
            "{case}"
        );
    }
}

#[tokio::test]
async fn a_card_preview_reads_the_base_route_state_of_a_surface_running_on_this_replica() {
    let directory = tempfile::tempdir().unwrap();
    let running = router(base_route_surface(Some("v-prod")));
    let bootstrap: crate::config::BootstrapConfig = serde_json::from_value(json!({
        "tls": {"cert_path": "unused.pem", "key_path": "unused-key.pem"},
        "backup_encryption_key": "env://UNUSED_BACKUP_KEY"
    }))
    .unwrap();
    let manager = crate::proxy::SurfaceTaskManager::new(
        running.config.clone(),
        Arc::new(bootstrap),
        Arc::new(crate::storage::ConfigCache::new(directory.path())),
        None,
        None,
        None,
        Arc::new(crate::storage::SettingsStore::new(directory.path())),
        Arc::new(crate::didauth::DidAuthSessionStore::new()),
    );
    assert!(
        manager
            .card_preview_state("orders")
            .await
            .is_none(),
        "no listener runs the surface"
    );

    manager
        .port_listener_states
        .write()
        .await
        .insert(8080, Arc::new(running));

    let state = manager
        .card_preview_state("orders")
        .await
        .unwrap();
    assert_eq!(state.surface.target.endpoint, "http://127.0.0.1:9/prod");
    assert_eq!(
        state
            .active_variant_id
            .as_deref(),
        Some("v-prod")
    );
    assert!(
        manager
            .card_preview_state("unknown")
            .await
            .is_none()
    );
}

async fn legacy_sse_request(
    router: crate::state::MultiSurfaceProxyState,
    method: &str,
    path: &str,
    body: &str,
) -> axum::response::Response {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("mcp-protocol-version", crate::mcp::MCP_LEGACY_VERSION)
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    Box::pin(super::multi_channel_proxy_handler_with_mcp_runtime(
        "127.0.0.1:12345"
            .parse()
            .unwrap(),
        router,
        request,
        crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
        None,
    ))
    .await
}

/// Opens a Legacy SSE session on `path` and returns its stream, which keeps the
/// session open while held, and the message URL its endpoint event names.
async fn open_legacy_sse_session(
    router: crate::state::MultiSurfaceProxyState,
    path: &str,
) -> (axum::body::Body, String) {
    use http_body_util::BodyExt;

    let opened = legacy_sse_request(router, "GET", path, "").await;
    assert_eq!(opened.status(), axum::http::StatusCode::OK);
    let mut events = opened.into_body();
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), events.frame())
        .await
        .expect("the endpoint event arrives")
        .expect("the stream is open")
        .unwrap();
    let endpoint = String::from_utf8(
        frame
            .into_data()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let messages = endpoint
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .expect("the endpoint event names the message URL")
        .to_string();
    (events, messages)
}

#[test]
fn a_legacy_sse_session_opened_on_a_variant_takes_messages_only_on_that_variant() {
    run_on_large_stack(async {
        let mut surface = mcp_surface(Some("v-prod"));
        surface.target.endpoint = "fabric://not-connected/remote-surface".into();
        let router = router(surface);
        let (_events, messages) = open_legacy_sse_session(router.clone(), "/mcp$beta/sse").await;
        assert!(messages.starts_with("/mcp$beta/mcp/messages/?session_id="), "{messages}");
        let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).to_string();

        for other in [messages.replacen("/mcp$beta/", "/mcp/", 1), messages.replacen("/mcp$beta/", "/mcp$prod/", 1)] {
            let refused = legacy_sse_request(router.clone(), "POST", &other, &call).await;
            assert_eq!(refused.status(), axum::http::StatusCode::NOT_FOUND, "{other}");
        }
        let accepted = legacy_sse_request(router.clone(), "POST", &messages, &call).await;
        assert_eq!(accepted.status(), axum::http::StatusCode::ACCEPTED);
    });
}

#[test]
fn a_modern_request_on_a_legacy_sse_message_url_it_does_not_own_is_refused_as_unknown() {
    run_on_large_stack(async {
        let body = json!({"jsonrpc": "2.0", "id": "modern", "method": "tools/list", "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {}
        }}})
        .to_string();
        for endpoint in ["proxy://missing-proxy", "fabric://not-connected/remote-surface"] {
            let mut surface = mcp_surface(None);
            surface.target.endpoint = endpoint.into();
            let router = router(surface);

            for path in ["/mcp/mcp/messages/?session_id=unknown", "/mcp$beta/mcp/messages/?session_id=unknown"] {
                let (status, _, _, _) =
                    send_mcp_body(router.clone(), "POST", path, true, axum::body::Body::from(body.clone())).await;
                assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{endpoint} {path}");
            }
        }
    });
}

#[test]
fn a_legacy_sse_answer_on_a_proxy_target_that_cannot_be_delivered_is_answered_gone() {
    run_on_large_stack(async {
        let mut surface = mcp_surface(None);
        surface.target.endpoint = "proxy://missing-proxy".into();
        let router = router(surface);
        let (_events, messages) = open_legacy_sse_session(router.clone(), "/mcp/sse").await;
        let session_id = messages
            .rsplit("session_id=")
            .next()
            .unwrap()
            .to_string();
        for _ in 0..64 {
            assert!(
                super::CHANNEL_SSE_SESSION_MGR
                    .send_response(&session_id, "{}")
                    .await
            );
        }
        let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).to_string();

        let gone = legacy_sse_request(router.clone(), "POST", &messages, &call).await;

        assert_eq!(gone.status(), axum::http::StatusCode::GONE);
        let after = legacy_sse_request(router, "POST", &messages, &call).await;
        assert_eq!(after.status(), axum::http::StatusCode::NOT_FOUND, "the session is gone");
    });
}

#[test]
fn a_post_to_another_owners_legacy_sse_session_is_recorded_and_logged_while_an_unknown_one_is_not() {
    run_on_large_stack(async {
        let mut surface = mcp_surface(Some("v-prod"));
        surface.target.endpoint = "fabric://not-connected/remote-surface".into();
        let router = router(surface);
        let (_events, messages) = open_legacy_sse_session(router.clone(), "/mcp$beta/sse").await;
        let session_id = messages
            .rsplit("session_id=")
            .next()
            .unwrap()
            .to_string();
        let unknown = "0".repeat(32);
        let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).to_string();
        let post = |path: String| {
            axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .header("mcp-protocol-version", crate::mcp::MCP_LEGACY_VERSION)
                .body(axum::body::Body::from(call.clone()))
                .unwrap()
        };
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let (held, held_events) = dispatch(router.clone(), post(messages.replacen("/mcp$beta/", "/mcp/", 1))).await;
        let (missing, missing_events) =
            dispatch(router, post(format!("/mcp/mcp/messages/?session_id={unknown}"))).await;

        assert_eq!(held, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(
            refusals(&held_events),
            vec![(RejectionStage::Admission, RejectionReason::LegacySseSessionNotOwned, Some(404), None)]
        );
        assert_eq!(missing, axum::http::StatusCode::NOT_FOUND, "answered as the other owner's session is");
        assert_eq!(refusals(&missing_events), vec![], "an unknown or expired session is not recorded");
        let text = logs.text();
        let warnings: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("Legacy SSE session belongs to another"))
            .collect();
        assert_eq!(warnings.len(), 1, "{text}");
        assert!(warnings[0].contains("WARN"), "{}", warnings[0]);
        assert!(warnings[0].contains("[CHANNEL:tools]"), "{}", warnings[0]);
        assert!(warnings[0].contains(&crate::observability::loggable::secret(&session_id)), "{}", warnings[0]);
        assert!(!warnings[0].contains(&session_id), "the full session id is logged: {}", warnings[0]);
    });
}

#[test]
fn a_legacy_sse_session_opened_on_the_base_route_stops_taking_messages_once_the_default_variant_changes() {
    run_on_large_stack(async {
        let mut surface = mcp_surface(Some("v-prod"));
        surface.target.endpoint = "fabric://not-connected/remote-surface".into();
        let (_events, messages) = open_legacy_sse_session(router(surface.clone()), "/mcp/sse").await;
        let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).to_string();

        let before = legacy_sse_request(router(surface.clone()), "POST", &messages, &call).await;
        surface.default_variant_id = Some("v-beta".into());
        let after = legacy_sse_request(router(surface), "POST", &messages, &call).await;

        assert_eq!(before.status(), axum::http::StatusCode::ACCEPTED);
        assert_eq!(after.status(), axum::http::StatusCode::NOT_FOUND, "the session was opened under another default");
    });
}

#[test]
fn a_legacy_sse_session_opened_on_an_alias_stops_taking_messages_once_the_alias_names_another_variant() {
    run_on_large_stack(async {
        let mut surface = mcp_surface(Some("v-prod"));
        surface.target.endpoint = "fabric://not-connected/remote-surface".into();
        let (_events, messages) = open_legacy_sse_session(router(surface.clone()), "/mcp$beta/sse").await;
        let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).to_string();

        let before = legacy_sse_request(router(surface.clone()), "POST", &messages, &call).await;
        for variant in &mut surface.variants {
            variant.alias = match variant.alias.as_str() {
                "beta" => "prod".into(),
                "prod" => "beta".into(),
                other => other.into(),
            };
        }
        let after = legacy_sse_request(router(surface), "POST", &messages, &call).await;

        assert_eq!(before.status(), axum::http::StatusCode::ACCEPTED);
        assert_eq!(after.status(), axum::http::StatusCode::NOT_FOUND, "the alias now names another variant");
    });
}

#[test]
fn a_gateway_held_legacy_sse_session_id_is_refused_on_an_http_target_while_other_ids_pass_through() {
    run_on_large_stack(async {
        let target = crate::component_tests::helpers::RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
        let mut held = mcp_surface(None);
        held.target.endpoint = "fabric://not-connected/remote-surface".into();
        let (_events, messages) = open_legacy_sse_session(router(held), "/mcp/sse").await;
        let session_id = messages
            .rsplit("session_id=")
            .next()
            .unwrap()
            .to_string();
        let mut http = mcp_surface(None);
        http.surface_id = "http-tools".into();
        http.access_point.route = "/http".into();
        http.target.endpoint = target.url.clone();
        let post = |session_id: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/http/mcp/messages/?session_id={session_id}"))
                .header("content-type", "application/json")
                .header("mcp-protocol-version", crate::mcp::MCP_LEGACY_VERSION)
                .body(axum::body::Body::from(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).to_string()))
                .unwrap()
        };

        let (refused, refused_events) = dispatch(router(http.clone()), post(&session_id)).await;

        assert_eq!(refused, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(
            refusals(&refused_events),
            vec![(RejectionStage::Admission, RejectionReason::LegacySseSessionNotOwned, Some(404), None)]
        );
        assert!(target.received().is_empty(), "the gateway's session id reached the Target");

        let (passed, passed_events) = dispatch(router(http), post(&"0".repeat(32))).await;

        assert_ne!(passed, axum::http::StatusCode::NOT_FOUND, "an id the gateway does not hold is the Target's");
        assert_eq!(refusals(&passed_events), vec![]);
        assert_eq!(target.received().len(), 1, "the Target's own session message is passed through");
    });
}

#[test]
fn a_post_to_another_owners_ended_legacy_sse_session_is_refused_but_neither_recorded_nor_logged() {
    run_on_large_stack(async {
        let mut surface = mcp_surface(Some("v-prod"));
        surface.target.endpoint = "fabric://not-connected/remote-surface".into();
        let (events, messages) = open_legacy_sse_session(router(surface.clone()), "/mcp$beta/sse").await;
        let session_id = messages
            .rsplit("session_id=")
            .next()
            .unwrap()
            .to_string();
        drop(events);
        let target = crate::component_tests::helpers::RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
        let mut http = mcp_surface(None);
        http.surface_id = "http-tools".into();
        http.access_point.route = "/http".into();
        http.target.endpoint = target.url.clone();
        let post = |path: String| {
            axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .header("mcp-protocol-version", crate::mcp::MCP_LEGACY_VERSION)
                .body(axum::body::Body::from(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).to_string()))
                .unwrap()
        };
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let (base, base_events) = dispatch(router(surface), post(messages.replacen("/mcp$beta/", "/mcp/", 1))).await;
        let (other, other_events) =
            dispatch(router(http), post(format!("/http/mcp/messages/?session_id={session_id}"))).await;

        assert_eq!(base, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(other, axum::http::StatusCode::NOT_FOUND, "an ended surface session's id is still not passed on");
        assert!(target.received().is_empty(), "the ended session's id reached the Target");
        assert_eq!(refusals(&base_events), vec![], "an ended session is not recorded");
        assert_eq!(refusals(&other_events), vec![], "an ended session is not recorded");
        let text = logs.text();
        assert!(!text.contains("Legacy SSE session belongs to another"), "an ended session is logged: {text}");
    });
}
