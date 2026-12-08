//! How an Access Point answers a request its policies refuse on an MCP surface: a single
//! JSON-RPC request gets an MCP error under its id, as on Fabric receive.

use std::sync::Arc;

use serde_json::{Value, json};

use super::fabric_send_tests::run_on_large_stack;
use crate::config::agent_surface::AgentSurface;

const DENY_WITH_REASON: &str =
    "package surface.policy\ndefault allow = false\ndeny_reason := \"listing tools is not allowed\"";
const FAILS_TO_EVALUATE: &str = "package surface.policy\nallow := true if { true }\nallow := false if { true }";
const GATEWAY_DENY_WITH_REASON: &str =
    "package gateway.policy\ndefault allow = false\ndeny_reason := \"partner not admitted\"";

fn surface(
    protocol: &str,
    endpoint: &str,
) -> AgentSurface {
    serde_json::from_value(json!({
        "surface_id": "tools", "name": "Tools",
        "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": protocol},
        "target": {"endpoint": endpoint, "policy": {"policy_definition_id": "request-policy"}}
    }))
    .unwrap()
}

/// A router serving `surface`, whose request policy holds `rego`. Returns the directory
/// holding the policy, which the caller keeps alive.
async fn router_with_request_policy(
    surface: AgentSurface,
    rego: &str,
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
                "id": "request-policy", "name": "Request policy", "policy_type": "agent_surface",
                "policy": rego, "created_at": "2026-12-08T00:00:00Z"
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let manager = Arc::new(crate::policies::SurfacePolicyManager::new());
    manager.set_policy_definition_store(policies);
    manager
        .update_channel_policy(&surface)
        .await
        .unwrap();
    let mut router = super::variant_routing_tests::router(surface);
    router.policy_manager = Some(manager);
    (router, directory)
}

/// [`router_with_request_policy`] with an allow-all request policy and a gateway policy
/// holding `rego`.
async fn router_with_gateway_policy(rego: &str) -> (crate::state::MultiSurfaceProxyState, tempfile::TempDir) {
    use crate::gateways::types::{Gateway, GatewayOpaPolicyConfig, GatewayType};

    let (mut router, directory) = router_with_request_policy(
        surface("mcp", "http://127.0.0.1:9/mcp"),
        "package surface.policy\ndefault allow = true",
    )
    .await;
    let manager = crate::policies::GatewayPolicyManager::new();
    let mut gateway =
        Gateway::new("Self".into(), String::new(), "did:web:gateway.example".into(), GatewayType::SelfGateway);
    gateway.opa_policy_config = Some(GatewayOpaPolicyConfig {
        enabled: true,
        policy: rego.into(),
        ..Default::default()
    });
    manager
        .update_gateway_policy(&gateway)
        .await
        .unwrap();
    router.gateway_policy_manager = Some(Arc::new(manager));
    (router, directory)
}

fn tools_list() -> Value {
    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
}

fn tool_call() -> Value {
    json!({"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {"name": "get_news", "arguments": {}}})
}

async fn post(
    router: crate::state::MultiSurfaceProxyState,
    body: &Value,
) -> (axum::http::StatusCode, Value) {
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = Box::pin(super::multi_channel_proxy_handler_with_mcp_runtime(
        "127.0.0.1:12345"
            .parse()
            .unwrap(),
        router,
        request,
        crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
        None,
    ))
    .await;
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 65536)
        .await
        .unwrap();
    (parts.status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn mcp_error(
    id: Value,
    message: &str,
) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32001, "message": message}})
}

#[test]
fn a_method_the_surface_policy_refuses_gets_an_mcp_error_with_the_policys_reason() {
    run_on_large_stack(async {
        let (router, _policy) =
            router_with_request_policy(surface("mcp", "http://127.0.0.1:9/mcp"), DENY_WITH_REASON).await;

        let (status, body) = post(router, &tools_list()).await;

        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body, mcp_error(json!(2), "Agent trust policy denied the request: listing tools is not allowed"));
    });
}

#[test]
fn a_tool_call_the_surface_policy_refuses_gets_the_tool_policy_error_with_the_policys_reason() {
    run_on_large_stack(async {
        let (router, _policy) =
            router_with_request_policy(surface("mcp", "http://127.0.0.1:9/mcp"), DENY_WITH_REASON).await;

        let (status, body) = post(router, &tool_call()).await;

        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(
            body,
            mcp_error(json!("call-7"), "Tool 'get_news' is not allowed by policy: listing tools is not allowed")
        );
    });
}

#[test]
fn a_method_the_access_point_policy_refuses_gets_an_mcp_error_with_the_policys_reason() {
    run_on_large_stack(async {
        let surface: AgentSurface = serde_json::from_value(json!({
            "surface_id": "tools", "name": "Tools",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp",
                "inbound_policy": {"policy_definition_id": "request-policy"}},
            "target": {"endpoint": "http://127.0.0.1:9/mcp"}
        }))
        .unwrap();
        let (router, _policy) = router_with_request_policy(surface, DENY_WITH_REASON).await;

        let (status, body) = post(router, &tools_list()).await;

        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body, mcp_error(json!(2), "Agent trust policy denied the request: listing tools is not allowed"));
    });
}

#[test]
fn a_surface_whose_policy_is_not_loaded_sends_no_gateway_text() {
    run_on_large_stack(async {
        let router = super::variant_routing_tests::router(surface("mcp", "http://127.0.0.1:9/mcp"));

        let (status, body) = post(router, &tools_list()).await;

        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body, mcp_error(json!(2), "Agent trust policy denied the request"));
    });
}

#[test]
fn a_surface_policy_that_fails_to_evaluate_sends_no_gateway_text() {
    run_on_large_stack(async {
        for (request, expected_status, expected) in [
            (
                tools_list(),
                axum::http::StatusCode::FORBIDDEN,
                mcp_error(json!(2), "Agent trust policy denied the request"),
            ),
            (
                tool_call(),
                axum::http::StatusCode::OK,
                mcp_error(json!("call-7"), "Tool 'get_news' is not allowed by policy"),
            ),
        ] {
            let (router, _policy) =
                router_with_request_policy(surface("mcp", "http://127.0.0.1:9/mcp"), FAILS_TO_EVALUATE).await;

            let (status, body) = post(router, &request).await;

            assert_eq!(status, expected_status, "{body}");
            assert_eq!(body, expected);
        }
    });
}

#[test]
fn a_method_the_gateway_policy_refuses_gets_an_mcp_error_without_the_policys_reason() {
    run_on_large_stack(async {
        let (router, _policy) = router_with_gateway_policy(GATEWAY_DENY_WITH_REASON).await;

        let (status, body) = post(router, &tools_list()).await;

        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body, mcp_error(json!(2), "Request blocked by gateway policy"));
    });
}

#[test]
fn a_tool_call_the_gateway_policy_refuses_gets_the_tool_policy_error_without_the_policys_reason() {
    run_on_large_stack(async {
        let (router, _policy) = router_with_gateway_policy(GATEWAY_DENY_WITH_REASON).await;

        let (status, body) = post(router, &tool_call()).await;

        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body, mcp_error(json!("call-7"), "Tool 'get_news' is not allowed by policy"));
    });
}

#[test]
fn an_a2a_surface_keeps_the_plain_refusal() {
    run_on_large_stack(async {
        let (router, _policy) =
            router_with_request_policy(surface("a2a", "http://127.0.0.1:9/a2a"), DENY_WITH_REASON).await;

        let message = json!({"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": {
            "role": "user", "messageId": "m-1", "parts": [{"kind": "text", "text": "hello"}]
        }}});

        let (status, body) = post(router, &message).await;

        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body, json!({"error": "Forbidden", "message": "Agent trust policy denied the request"}));
    });
}
