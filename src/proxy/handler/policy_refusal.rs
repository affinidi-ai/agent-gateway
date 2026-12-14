//! How an Access Point answers a request its policies refuse: on an MCP surface a single
//! JSON-RPC request gets an MCP error under its id, as on Fabric receive. A Legacy SSE message
//! POST on a session this gateway holds keeps the answer it had before, which that transport
//! carries in its own way.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};

use super::create_error_response;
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
/// Agent Surface plane refused with `message`, which carries no reason. A
/// [`legacy_sse_message`] keeps the plain `403`.
pub(super) fn gateway_policy_refusal(
    surface: &AgentSurface,
    body_bytes: &[u8],
    message: &str,
    legacy_sse_message: bool,
) -> Response {
    let plain = || create_error_response(StatusCode::FORBIDDEN, message);
    if legacy_sse_message {
        return plain();
    }
    policy_refusal(surface, body_bytes, message, None, plain)
}

/// The answer to a request an Access Point or surface policy refused, followed on an MCP surface
/// by the policy's own `deny_reason`; a request that is not a single MCP JSON-RPC request gets
/// the plain `403` with `plain_message`. A [`legacy_sse_message`] keeps the answer it had
/// before: the tool policy error for a `tools/call`, otherwise the plain `403`.
pub(super) fn surface_policy_refusal(
    surface: &AgentSurface,
    body_bytes: &[u8],
    deny_reason: Option<&str>,
    plain_message: &str,
    legacy_sse_message: bool,
) -> Response {
    if legacy_sse_message {
        if crate::mcp::is_tools_call_request(body_bytes) {
            return crate::mcp::build_tools_call_policy_denied_response(body_bytes, deny_reason);
        }
        return surface_policy_forbidden(plain_message);
    }
    policy_refusal(surface, body_bytes, crate::policies::SURFACE_POLICY_REFUSAL, deny_reason, || {
        surface_policy_forbidden(plain_message)
    })
}

/// [`surface_policy_refusal`] at a site where a [`legacy_sse_message`] always got the plain
/// `403`, a `tools/call` included.
pub(super) fn surface_policy_refusal_plain_on_legacy_sse(
    surface: &AgentSurface,
    body_bytes: &[u8],
    deny_reason: Option<&str>,
    legacy_sse_message: bool,
) -> Response {
    if legacy_sse_message {
        return surface_policy_forbidden(crate::policies::SURFACE_POLICY_REFUSAL);
    }
    surface_policy_refusal(surface, body_bytes, deny_reason, crate::policies::SURFACE_POLICY_REFUSAL, false)
}

/// The plain `403` a surface policy refusal answers outside an MCP JSON-RPC request.
fn surface_policy_forbidden(message: &str) -> Response {
    (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": "Forbidden", "message": message}))).into_response()
}

/// Whether a request is a message POST on a Legacy SSE session this gateway holds itself, routed
/// as the surface's own Legacy SSE handling routes it: on a `fabric://` Target at any revision,
/// on a `proxy://` Target only when it is not a `modern_request` (`2026-07-28`).
pub(super) fn legacy_sse_message(
    surface: &AgentSurface,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    modern_request: bool,
) -> bool {
    let endpoint = surface
        .target
        .endpoint
        .as_str();
    let holds_sessions = endpoint.starts_with("fabric://") || (endpoint.starts_with("proxy://") && !modern_request);
    surface.channel_protocol() == crate::config::ChannelProtocol::Mcp
        && method == axum::http::Method::POST
        && holds_sessions
        && uri
            .path()
            .contains("/mcp/messages")
        && crate::mcp::sse_server::extract_session_id(uri.query()).is_some()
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

    #[test]
    fn a_message_post_is_on_a_held_session_as_the_surfaces_own_legacy_sse_handling_reads_it() {
        let uri: axum::http::Uri = "/mcp/mcp/messages/?session_id=abc"
            .parse()
            .unwrap();
        let post = axum::http::Method::POST;
        let proxy = surface("mcp", "proxy://tools");
        let fabric = surface("mcp", "fabric://did:web:peer.example/tools");

        assert!(super::legacy_sse_message(&proxy, &post, &uri, false));
        assert!(super::legacy_sse_message(&fabric, &post, &uri, true));
        assert!(!super::legacy_sse_message(&proxy, &post, &uri, true));
        assert!(!super::legacy_sse_message(&proxy, &axum::http::Method::GET, &uri, false));
        assert!(!super::legacy_sse_message(&surface("mcp", "http://127.0.0.1:9/mcp"), &post, &uri, false));
        assert!(!super::legacy_sse_message(
            &proxy,
            &post,
            &"/mcp/mcp/messages/"
                .parse()
                .unwrap(),
            false
        ));
    }

    #[tokio::test]
    async fn a_legacy_sse_message_keeps_the_answers_it_had_before() {
        let mcp = surface("mcp", "proxy://tools");
        let call = tool_call()
            .to_string()
            .into_bytes();
        let list = tools_list()
            .to_string()
            .into_bytes();
        let plain = |message: &str| json!({"error": "Forbidden", "message": message});
        let answer = |response: axum::response::Response| async move {
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        };

        assert_eq!(
            answer(super::gateway_policy_refusal(&mcp, &call, crate::policies::GATEWAY_POLICY_REFUSAL, true)).await,
            answer(super::create_error_response(
                axum::http::StatusCode::FORBIDDEN,
                crate::policies::GATEWAY_POLICY_REFUSAL
            ))
            .await
        );
        assert_eq!(
            answer(super::surface_policy_refusal(
                &mcp,
                &call,
                Some("no news today"),
                crate::policies::SURFACE_POLICY_REFUSAL,
                true
            ))
            .await,
            (
                axum::http::StatusCode::OK,
                mcp_error(json!("call-7"), "Tool 'get_news' is not allowed by policy: no news today")
            )
        );
        assert_eq!(
            answer(super::surface_policy_refusal(&mcp, &list, None, crate::policies::SURFACE_POLICY_REFUSAL, true))
                .await,
            (axum::http::StatusCode::FORBIDDEN, plain("Agent trust policy denied the request"))
        );
        assert_eq!(
            answer(super::surface_policy_refusal_plain_on_legacy_sse(&mcp, &call, None, true)).await,
            (axum::http::StatusCode::FORBIDDEN, plain("Agent trust policy denied the request"))
        );
    }

    #[test]
    fn a_tool_call_refused_on_a_legacy_sse_session_the_target_holds_gets_the_tool_policy_error() {
        run_on_large_stack(async {
            let (router, _policy) = router_with_gateway_policy(GATEWAY_DENY_WITH_REASON).await;

            let (status, body) = post_to(router, "/mcp/mcp/messages/?session_id=held-by-target", &tool_call()).await;

            assert_eq!(status, axum::http::StatusCode::OK, "{body}");
            assert_eq!(body, mcp_error(json!("call-7"), "Tool 'get_news' is not allowed by policy"));
        });
    }

    #[test]
    fn a_direct_request_without_an_id_is_acknowledged_before_the_surface_policy_runs() {
        run_on_large_stack(async {
            let request =
                json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "get_news", "arguments": {}}});
            let (router, _policy) =
                router_with_request_policy(surface("mcp", "http://127.0.0.1:9/mcp"), DENY_WITH_REASON).await;

            let (status, body) = post(router, &request).await;

            assert_eq!(status, axum::http::StatusCode::NO_CONTENT, "{body}");
        });
    }

    #[test]
    fn a_direct_notification_meets_the_surface_policy_and_gets_its_reason() {
        // A `notifications/…` message is forwarded to the MCP server, so it meets the
        // surface policy as a forwarded request does.
        run_on_large_stack(async {
            let notification =
                json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}});
            let (router, _policy) =
                router_with_request_policy(surface("mcp", "http://127.0.0.1:9/mcp"), DENY_WITH_REASON).await;

            let (status, body) = post(router, &notification).await;

            assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
            assert_eq!(
                body,
                json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32001,
                        "message": "Agent trust policy denied the request: listing tools is not allowed",
                    },
                })
            );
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
}
