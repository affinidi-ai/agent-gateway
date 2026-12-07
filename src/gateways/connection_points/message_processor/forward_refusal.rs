//! Why GW2 refused a fabric `forward-request` before the Target answered it,
//! and the `forward-response` that tells the sending gateway.

use super::{MessageType, ProcessingResult, axum_response_to_forward_result};
use crate::proxy::upstream_body::UpstreamBodyError;

#[derive(Debug, thiserror::Error)]
pub(super) enum ForwardRefusal {
    #[error("sender is not a registered, active gateway")]
    UnregisteredSender,
    #[error("channel is not exposed to the sender")]
    ChannelNotExposed,
    #[error("appliance-wide gateway policy denied the request")]
    AppliancePolicyDenied,
    #[error("gateway policy denied the request")]
    GatewayPolicyDenied,
    #[error("gateway policy could not be evaluated")]
    GatewayPolicyError,
    #[error("surface policy denied the request")]
    SurfacePolicyDenied { reason: Option<String> },
    #[error("surface policy could not be evaluated")]
    SurfacePolicyError,
    #[error("the request's agent presentation names no receiver of its Connection Point")]
    PresentationRefused,
    #[error(transparent)]
    TargetBody(#[from] UpstreamBodyError),
}

impl ForwardRefusal {
    /// The `forward-response` for a request refused on `surface`. A policy
    /// refusal of a JSON-RPC request on an MCP surface is answered with an MCP
    /// error, so the sending gateway can relay it under the request's id.
    pub(super) async fn into_surface_forward_response(
        self,
        surface: &crate::config::agent_surface::AgentSurface,
        request_body: &[u8],
    ) -> ProcessingResult {
        if surface.channel_protocol() == crate::config::ChannelProtocol::Mcp
            && let Some(response_body) = self.mcp_policy_refusal(request_body)
        {
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body,
            };
        }
        self.into_forward_response()
            .await
    }

    /// The `forward-response` for the refused request: a `403`, or the bounded
    /// read status of a Target body that could not be read.
    pub(super) async fn into_forward_response(self) -> ProcessingResult {
        let response_body = match self {
            Self::UnregisteredSender => forbidden("Sender is not a registered gateway"),
            Self::ChannelNotExposed => forbidden("Channel is not exposed to sender"),
            Self::AppliancePolicyDenied => forbidden(APPLIANCE_POLICY_DENIED),
            Self::GatewayPolicyDenied | Self::GatewayPolicyError => forbidden(GATEWAY_POLICY_DENIED),
            Self::SurfacePolicyDenied { reason } => build_surface_policy_denied_forward_body(reason.as_deref()),
            Self::SurfacePolicyError => build_surface_policy_denied_forward_body(None),
            Self::PresentationRefused => {
                return axum_response_to_forward_result(crate::a2a::create_error_response(
                    axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED,
                ))
                .await;
            }
            Self::TargetBody(error) => {
                let (status, message) = error.status_and_message();
                return axum_response_to_forward_result(crate::a2a::create_error_response(status, message)).await;
            }
        };
        ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body,
        }
    }

    /// The MCP answer to a policy refusal of a single JSON-RPC request: the
    /// `tools/call` policy error for a tool call, otherwise a `403` carrying a
    /// `-32001` error under the request's id (no id for a notification). The
    /// surface policy's `deny_reason` follows the message; a gateway-level
    /// refusal and an evaluation error add none, as on direct requests.
    fn mcp_policy_refusal(
        &self,
        request_body: &[u8],
    ) -> Option<serde_json::Value> {
        let (prefix, reason) = match self {
            Self::AppliancePolicyDenied => (APPLIANCE_POLICY_DENIED, None),
            Self::GatewayPolicyDenied | Self::GatewayPolicyError => (GATEWAY_POLICY_DENIED, None),
            Self::SurfacePolicyDenied { reason } => (SURFACE_POLICY_DENIED, reason.as_deref()),
            Self::SurfacePolicyError => (SURFACE_POLICY_DENIED, None),
            Self::UnregisteredSender | Self::ChannelNotExposed | Self::PresentationRefused | Self::TargetBody(_) => {
                return None;
            }
        };
        let (status, envelope) = crate::mcp::policy_refusal_answer(request_body, prefix, reason)?;
        Some(mcp_error_forward_body(status, envelope))
    }
}

impl From<crate::proxy::handler::GatewayCallerRefusal> for ForwardRefusal {
    fn from(refusal: crate::proxy::handler::GatewayCallerRefusal) -> Self {
        match refusal {
            crate::proxy::handler::GatewayCallerRefusal::Appliance => Self::AppliancePolicyDenied,
            crate::proxy::handler::GatewayCallerRefusal::Gateway => Self::GatewayPolicyDenied,
        }
    }
}

/// The `forward-response` carrying the JSON-RPC `envelope` with `status`. An
/// error status also names the error's message, as the sending gateway reads it.
pub(super) fn mcp_error_forward_body(
    status: axum::http::StatusCode,
    envelope: serde_json::Value,
) -> serde_json::Value {
    let mut response = serde_json::json!({
        "status": status.as_u16(),
        "body": envelope.to_string(),
        "headers": { "content-type": "application/json" },
    });
    if status.is_client_error()
        && let Some(message) = envelope["error"]["message"].as_str()
    {
        response["error"] = serde_json::json!(message);
    }
    response
}

const APPLIANCE_POLICY_DENIED: &str = "Request blocked by appliance-wide policy";
const GATEWAY_POLICY_DENIED: &str = "Request blocked by gateway policy";
const SURFACE_POLICY_DENIED: &str = "Agent trust policy denied the request";

fn forbidden(message: &str) -> serde_json::Value {
    serde_json::json!({
        "status": 403,
        "body": serde_json::json!({ "error": "Forbidden", "message": message }).to_string(),
        "error": message,
    })
}

/// The `403` a surface policy refusal answers outside an MCP JSON-RPC request,
/// with the policy's `deny_reason` after the message.
fn build_surface_policy_denied_forward_body(deny_reason: Option<&str>) -> serde_json::Value {
    let message = crate::mcp::policy_refusal_message(SURFACE_POLICY_DENIED, deny_reason);
    let body = serde_json::json!({
        "error": "Forbidden",
        "message": message,
    });
    serde_json::json!({
        "status": 403,
        "body": body.to_string(),
        "headers": { "content-type": "application/json" },
        "error": message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn surface_policy_denied_body_is_403_with_the_reason() {
        let result = build_surface_policy_denied_forward_body(Some("missing scope"));

        assert_eq!(result["status"], 403);
        assert_eq!(result["headers"]["content-type"], "application/json");
        assert_eq!(result["error"], "Agent trust policy denied the request: missing scope");
        let inner: serde_json::Value = serde_json::from_str(
            result["body"]
                .as_str()
                .expect("body string"),
        )
        .expect("valid JSON body");
        assert_eq!(inner["error"], "Forbidden");
        assert_eq!(inner["message"], "Agent trust policy denied the request: missing scope");
    }

    #[test]
    fn surface_policy_denied_body_omits_empty_reason_suffix() {
        let result = build_surface_policy_denied_forward_body(None);

        assert_eq!(result["status"], 403);
        assert_eq!(result["error"], "Agent trust policy denied the request");
    }

    async fn forward_response(refusal: ForwardRefusal) -> serde_json::Value {
        match refusal
            .into_forward_response()
            .await
        {
            ProcessingResult::RequiresResponse { response_type, response_body } => {
                assert_eq!(response_type, MessageType::ForwardResponse.to_string());
                response_body
            }
            other => panic!("expected a forward-response, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sender_and_gateway_policy_refusals_answer_a_generic_403() {
        for (refusal, message) in [
            (ForwardRefusal::UnregisteredSender, "Sender is not a registered gateway"),
            (ForwardRefusal::ChannelNotExposed, "Channel is not exposed to sender"),
            (ForwardRefusal::AppliancePolicyDenied, "Request blocked by appliance-wide policy"),
            (ForwardRefusal::GatewayPolicyDenied, "Request blocked by gateway policy"),
            (ForwardRefusal::GatewayPolicyError, "Request blocked by gateway policy"),
        ] {
            assert_eq!(
                forward_response(refusal).await,
                json!({
                    "status": 403,
                    "body": format!(r#"{{"error":"Forbidden","message":"{message}"}}"#),
                    "error": message,
                })
            );
        }
    }

    #[tokio::test]
    async fn a_caller_rule_refusal_answers_as_a_gateway_deny_of_its_plane_does_on_direct_requests() {
        use crate::proxy::handler::GatewayCallerRefusal;
        for refusal in [GatewayCallerRefusal::Appliance, GatewayCallerRefusal::Gateway] {
            let message = refusal.message();
            let response = forward_response(ForwardRefusal::from(refusal)).await;
            assert_eq!(response["status"], 403);
            assert_eq!(response["error"], message);
        }
    }

    #[tokio::test]
    async fn a_refused_presentation_answers_422_without_naming_the_receiver() {
        let response = forward_response(ForwardRefusal::PresentationRefused).await;
        assert_eq!(response["status"], 422);
        let body = response["body"]
            .as_str()
            .unwrap();
        assert!(body.contains(crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED), "{body}");
        assert!(
            response
                .get("error")
                .is_none(),
            "{response}"
        );
    }

    #[tokio::test]
    async fn surface_policy_refusals_answer_a_403_with_the_reason() {
        for (refusal, message) in [
            (
                ForwardRefusal::SurfacePolicyDenied {
                    reason: Some("not trusted".into()),
                },
                "Agent trust policy denied the request: not trusted",
            ),
            (ForwardRefusal::SurfacePolicyDenied { reason: None }, "Agent trust policy denied the request"),
            (ForwardRefusal::SurfacePolicyError, "Agent trust policy denied the request"),
        ] {
            let response = forward_response(refusal).await;
            assert_eq!(response["status"], 403, "{message}");
            assert_eq!(response["error"], message);
            assert_eq!(body_of(&response), json!({"error": "Forbidden", "message": message}));
        }
    }

    #[tokio::test]
    async fn a_surface_policy_refusal_of_a_tool_call_outside_an_mcp_surface_is_a_403() {
        let tools_call = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read"}}"#;
        let response = surface_forward_response(
            ForwardRefusal::SurfacePolicyDenied {
                reason: Some("not trusted".into()),
            },
            "a2a",
            tools_call,
        )
        .await;
        assert_eq!(response["status"], 403);
        assert_eq!(response["error"], "Agent trust policy denied the request: not trusted");
    }

    fn surface(protocol: &str) -> crate::config::agent_surface::AgentSurface {
        serde_json::from_value(json!({
            "surface_id": "alpha", "name": "alpha",
            "access_point": {"listen_address": "https://gateway.example", "route": "/alpha", "protocol": protocol},
            "target": {"endpoint": "https://agent.example"}
        }))
        .unwrap()
    }

    async fn surface_forward_response(
        refusal: ForwardRefusal,
        protocol: &str,
        request_body: &[u8],
    ) -> serde_json::Value {
        match refusal
            .into_surface_forward_response(&surface(protocol), request_body)
            .await
        {
            ProcessingResult::RequiresResponse { response_type, response_body } => {
                assert_eq!(response_type, MessageType::ForwardResponse.to_string());
                response_body
            }
            other => panic!("expected a forward-response, got {other:?}"),
        }
    }

    fn body_of(response: &serde_json::Value) -> serde_json::Value {
        serde_json::from_str(
            response["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn policy_refusals_of_an_mcp_method_answer_an_mcp_error() {
        let tools_list = br#"{"jsonrpc":"2.0","id":"req-9","method":"tools/list"}"#;
        for (refusal, message) in [
            (ForwardRefusal::AppliancePolicyDenied, "Request blocked by appliance-wide policy"),
            (ForwardRefusal::GatewayPolicyDenied, "Request blocked by gateway policy"),
            (
                ForwardRefusal::SurfacePolicyDenied {
                    reason: Some("not a partner".into()),
                },
                "Agent trust policy denied the request: not a partner",
            ),
            (ForwardRefusal::GatewayPolicyError, "Request blocked by gateway policy"),
            (ForwardRefusal::SurfacePolicyError, "Agent trust policy denied the request"),
        ] {
            let response = surface_forward_response(refusal, "mcp", tools_list).await;
            assert_eq!(response["status"], 403, "{message}");
            assert_eq!(response["error"], message);
            assert_eq!(response["headers"]["content-type"], "application/json", "{message}");
            assert_eq!(
                body_of(&response),
                json!({"jsonrpc": "2.0", "id": "req-9", "error": {"code": -32001, "message": message}})
            );
        }
    }

    #[tokio::test]
    async fn a_gateway_policy_refusal_of_a_tool_call_answers_the_tool_policy_error() {
        let tools_call = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read"}}"#;
        let response = surface_forward_response(ForwardRefusal::GatewayPolicyDenied, "mcp", tools_call).await;
        assert_eq!(response["status"], 200);
        assert_eq!(
            body_of(&response),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "error": {"code": -32001, "message": "Tool 'read' is not allowed by policy"},
            })
        );
    }

    #[tokio::test]
    async fn a_refused_mcp_notification_answers_an_error_without_an_id() {
        let notification = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let response = surface_forward_response(ForwardRefusal::GatewayPolicyDenied, "mcp", notification).await;
        assert_eq!(response["status"], 403);
        let body = body_of(&response);
        assert!(body.get("id").is_none(), "{body}");
        assert_eq!(body["error"]["code"], -32001);
    }

    #[tokio::test]
    async fn refusals_outside_an_mcp_json_rpc_request_keep_their_answer() {
        let a2a = br#"{"jsonrpc":"2.0","id":1,"method":"message/send"}"#;
        let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#;
        for (case, refusal, protocol, request) in [
            ("an A2A request", ForwardRefusal::GatewayPolicyDenied, "a2a", &a2a[..]),
            ("an MCP batch", ForwardRefusal::GatewayPolicyDenied, "mcp", &batch[..]),
            ("a non-JSON MCP body", ForwardRefusal::GatewayPolicyDenied, "mcp", &b"not json"[..]),
            ("an unregistered sender on MCP", ForwardRefusal::UnregisteredSender, "mcp", &a2a[..]),
        ] {
            let expected = match &refusal {
                ForwardRefusal::UnregisteredSender => forbidden("Sender is not a registered gateway"),
                _ => forbidden("Request blocked by gateway policy"),
            };
            assert_eq!(surface_forward_response(refusal, protocol, request).await, expected, "{case}");
        }
    }

    #[tokio::test]
    async fn a_surface_policy_refusal_of_a_tool_call_on_an_a2a_surface_is_a_plain_refusal() {
        let tools_call = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read"}}"#;
        let refusal = ForwardRefusal::SurfacePolicyDenied {
            reason: Some("tool calls are not allowed".into()),
        };
        let response = surface_forward_response(refusal, "a2a", tools_call).await;
        assert_eq!(response, build_surface_policy_denied_forward_body(Some("tool calls are not allowed")));
        assert_eq!(response["status"], 403);
    }

    #[tokio::test]
    async fn target_body_refusals_answer_the_bounded_read_status() {
        for (error, status, message) in [
            (UpstreamBodyError::TooLarge(10), 502, "Upstream response too large"),
            (UpstreamBodyError::TimedOut, 504, "Upstream response timed out"),
        ] {
            let response = forward_response(ForwardRefusal::from(error)).await;
            assert_eq!(response["status"], status);
            let body: serde_json::Value = serde_json::from_str(
                response["body"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(body["detail"], message);
            assert_eq!(response["headers"]["content-type"], "application/problem+json");
        }
    }
}
