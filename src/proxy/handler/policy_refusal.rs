//! How an Access Point answers a request its policies refuse: on an MCP surface a single
//! JSON-RPC request gets an MCP error under its id, as on Fabric receive, and a Legacy SSE
//! message gets that error on its session.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};

use super::{CHANNEL_SSE_SESSION_MGR, create_error_response, legacy_sse_refusal_message};
use crate::config::agent_surface::AgentSurface;

/// The answer to a request a policy refused on `surface`: on an MCP surface, the MCP error
/// [`crate::mcp::policy_refusal_answer`] gives a single JSON-RPC request, `message` followed by
/// `deny_reason`; otherwise `plain`.
fn policy_refusal(
    surface: &AgentSurface,
    body_bytes: &[u8],
    message: &str,
    deny_reason: Option<&str>,
    plain: impl FnOnce() -> Response,
) -> Response {
    if surface.channel_protocol() == crate::config::ChannelProtocol::Mcp
        && let Some(response) = crate::mcp::policy_refusal_response(body_bytes, message, deny_reason)
    {
        return response;
    }
    plain()
}

/// The answer to a request a gateway-level policy, the gateway caller rule or the appliance-wide
/// Agent Surface plane refused with `message`, which carries no reason.
pub(super) fn gateway_policy_refusal(
    surface: &AgentSurface,
    body_bytes: &[u8],
    message: &str,
) -> Response {
    policy_refusal(surface, body_bytes, message, None, || create_error_response(StatusCode::FORBIDDEN, message))
}

/// The answer to a request an Access Point or surface policy refused, followed on an MCP surface
/// by the policy's own `deny_reason`; a request that is not a single MCP JSON-RPC request gets
/// the plain `403` with `plain_message`.
pub(super) fn surface_policy_refusal(
    surface: &AgentSurface,
    body_bytes: &[u8],
    deny_reason: Option<&str>,
    plain_message: &str,
) -> Response {
    policy_refusal(surface, body_bytes, crate::policies::SURFACE_POLICY_REFUSAL, deny_reason, || {
        surface_policy_forbidden(plain_message)
    })
}

/// The plain `403` a surface policy refusal answers outside an MCP JSON-RPC request.
fn surface_policy_forbidden(message: &str) -> Response {
    (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": "Forbidden", "message": message}))).into_response()
}

/// The live Legacy SSE session a message POST is sent on, on an MCP surface whose Legacy SSE
/// sessions this gateway holds itself, as the surface's own Legacy SSE handling reads it: a
/// `fabric://` Target at any revision, a `proxy://` Target only for a request that is not
/// `modern_request` (`2026-07-28`).
async fn held_legacy_sse_session(
    surface: &AgentSurface,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    modern_request: bool,
) -> Option<String> {
    let endpoint = surface
        .target
        .endpoint
        .as_str();
    let holds_sessions = endpoint.starts_with("fabric://") || (endpoint.starts_with("proxy://") && !modern_request);
    if surface.channel_protocol() != crate::config::ChannelProtocol::Mcp
        || method != axum::http::Method::POST
        || !uri
            .path()
            .contains("/mcp/messages")
        || !holds_sessions
    {
        return None;
    }
    let session_id = crate::mcp::sse_server::extract_session_id(uri.query())?;
    CHANNEL_SSE_SESSION_MGR
        .session_exists(&session_id)
        .await
        .then_some(session_id)
}

/// A refusal of a Legacy SSE message POST, answered as the session answers every message: the
/// refusal goes on `session_id` (nothing for a JSON-RPC notification) and the POST gets `202`.
pub(super) async fn refuse_on_legacy_sse_session(
    session_id: &str,
    body_bytes: &[u8],
    refusal: Response,
) -> Response {
    let request: serde_json::Value = serde_json::from_slice(body_bytes).unwrap_or_default();
    if crate::mcp::json_rpc_request_id(body_bytes) != Some(None) {
        let status = refusal.status();
        let body = axum::body::to_bytes(refusal.into_body(), 1024 * 1024)
            .await
            .unwrap_or_default();
        let message =
            legacy_sse_refusal_message(status, &String::from_utf8_lossy(&body), &request, || "Forbidden".to_string());
        CHANNEL_SSE_SESSION_MGR
            .send_response(session_id, &message)
            .await;
    }
    StatusCode::ACCEPTED.into_response()
}

/// Whether a request is a Legacy SSE message POST the gateway passes to an `http(s)` Target that
/// holds the session itself, read as the forward path reads a Legacy SSE transport path.
fn targets_legacy_sse_message(
    surface: &AgentSurface,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    modern_request: bool,
) -> bool {
    let endpoint = surface
        .target
        .endpoint
        .as_str();
    surface.channel_protocol() == crate::config::ChannelProtocol::Mcp
        && method == axum::http::Method::POST
        && !modern_request
        && !endpoint.starts_with("proxy://")
        && !endpoint.starts_with("fabric://")
        && uri
            .path()
            .contains("/messages")
}

/// `refusal` as the answer to a request a gateway-level policy, the gateway caller rule or an
/// Access Point with no policy manager refused: on the request's Legacy SSE session when it is a
/// message POST on one this gateway holds; with `403` in place of a tool error's `200` when the
/// Target holds the session, since a Legacy SSE client reads only the stream and would not see
/// an accepted POST's body; otherwise as it is.
pub(super) async fn answer_policy_refusal(
    surface: &AgentSurface,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    modern_request: bool,
    body_bytes: &[u8],
    refusal: Response,
) -> Response {
    if let Some(session_id) = held_legacy_sse_session(surface, method, uri, modern_request).await {
        return refuse_on_legacy_sse_session(&session_id, body_bytes, refusal).await;
    }
    if targets_legacy_sse_message(surface, method, uri, modern_request) && refusal.status().is_success() {
        let (mut parts, body) = refusal.into_parts();
        parts.status = StatusCode::FORBIDDEN;
        return Response::from_parts(parts, body);
    }
    refusal
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use crate::config::agent_surface::AgentSurface;
    use crate::proxy::handler::fabric_send_tests::run_on_large_stack;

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
        let mut router = crate::proxy::handler::variant_routing_tests::router(surface);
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
        post_to(router, "/mcp", body).await
    }

    async fn post_to(
        router: crate::state::MultiSurfaceProxyState,
        path: &str,
        body: &Value,
    ) -> (axum::http::StatusCode, Value) {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let response = Box::pin(crate::proxy::handler::multi_channel_proxy_handler_with_mcp_runtime(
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
            assert_eq!(
                body,
                mcp_error(json!(2), "Agent trust policy denied the request: listing tools is not allowed")
            );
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
            assert_eq!(
                body,
                mcp_error(json!(2), "Agent trust policy denied the request: listing tools is not allowed")
            );
        });
    }

    #[test]
    fn a_surface_whose_policy_is_not_loaded_sends_no_gateway_text() {
        run_on_large_stack(async {
            let router = crate::proxy::handler::variant_routing_tests::router(surface("mcp", "http://127.0.0.1:9/mcp"));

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

    #[tokio::test]
    async fn a_message_post_is_on_a_held_session_as_the_surfaces_own_legacy_sse_handling_reads_it() {
        let (session_id, _stream) = super::CHANNEL_SSE_SESSION_MGR
            .create_session()
            .await
            .unwrap();
        let uri: axum::http::Uri = format!("/mcp/mcp/messages/?session_id={session_id}")
            .parse()
            .unwrap();
        let post = axum::http::Method::POST;
        let proxy = surface("mcp", "proxy://tools");
        let fabric = surface("mcp", "fabric://did:web:peer.example/tools");

        assert_eq!(super::held_legacy_sse_session(&proxy, &post, &uri, false).await, Some(session_id.clone()));
        assert_eq!(super::held_legacy_sse_session(&fabric, &post, &uri, true).await, Some(session_id.clone()));
        assert_eq!(super::held_legacy_sse_session(&proxy, &post, &uri, true).await, None);
        assert_eq!(super::held_legacy_sse_session(&proxy, &axum::http::Method::GET, &uri, false).await, None);
    }

    #[test]
    fn a_tool_call_refused_on_a_legacy_sse_session_the_target_holds_keeps_a_403() {
        run_on_large_stack(async {
            let (router, _policy) = router_with_gateway_policy(GATEWAY_DENY_WITH_REASON).await;

            let (status, body) = post_to(router, "/mcp/mcp/messages/?session_id=held-by-target", &tool_call()).await;

            assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body, mcp_error(json!("call-7"), "Tool 'get_news' is not allowed by policy"));
        });
    }

    #[test]
    fn a_direct_notification_is_acknowledged_before_the_surface_policy_runs() {
        run_on_large_stack(async {
            for notification in [
                json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "get_news", "arguments": {}}}),
                json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}),
            ] {
                let (router, _policy) =
                    router_with_request_policy(surface("mcp", "http://127.0.0.1:9/mcp"), DENY_WITH_REASON).await;

                let (status, body) = post(router, &notification).await;

                assert_eq!(status, axum::http::StatusCode::NO_CONTENT, "{notification}: {body}");
            }
        });
    }

    #[tokio::test]
    async fn a_refused_session_message_goes_on_the_session_unless_it_is_a_notification() {
        use crate::proxy::handler::fabric_send_tests::next_event;

        let (session_id, stream) = super::CHANNEL_SSE_SESSION_MGR
            .create_session()
            .await
            .unwrap();
        let mut events =
            crate::mcp::sse_server::build_legacy_sse_response(session_id.clone(), stream, "/mcp").into_body();
        assert_eq!(
            next_event(&mut events)
                .await
                .0,
            "endpoint"
        );
        let mcp = surface("mcp", "proxy://tools");
        let refuse = |body: &Value| {
            let bytes = body.to_string().into_bytes();
            let refusal = super::gateway_policy_refusal(&mcp, &bytes, crate::policies::GATEWAY_POLICY_REFUSAL);
            let session_id = session_id.clone();
            async move { super::refuse_on_legacy_sse_session(&session_id, &bytes, refusal).await }
        };

        let notification = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}});
        let tool_call_without_envelope = json!({"method": "tools/call", "params": {"name": "get_news"}});
        for body in [&notification, &tool_call_without_envelope, &tools_list()] {
            assert_eq!(refuse(body).await.status(), axum::http::StatusCode::ACCEPTED, "{body}");
        }

        let mut messages = Vec::new();
        for _ in 0..2 {
            let (name, data) = next_event(&mut events).await;
            assert_eq!(name, "message");
            messages.push(serde_json::from_str::<Value>(&data).unwrap());
        }
        assert_eq!(
            messages,
            [
                mcp_error(Value::Null, "Tool 'get_news' is not allowed by policy"),
                mcp_error(json!(2), "Request blocked by gateway policy")
            ]
        );
        super::CHANNEL_SSE_SESSION_MGR
            .remove_session(&session_id)
            .await;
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
}
