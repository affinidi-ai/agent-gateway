use crate::surface_context::{IdentityVerification, PolicyInput};

fn caller_rule_input(
    caller: Option<&str>,
    issuer: Option<&str>,
    verification: IdentityVerification,
) -> serde_json::Value {
    let mut input = PolicyInput::new("POST", "/alpha", Default::default(), "inbound", None, None, None, "alpha");
    input.extension_identity = super::fabric_caller_extension_identity(caller, verification);
    serde_json::to_value(crate::proxy::handler::gateway_caller_rule_input(input, issuer)).unwrap()
}

#[test]
fn a_caller_presented_by_a_connection_issuer_reaches_the_caller_rule_as_vp_with_its_issuer() {
    let input = caller_rule_input(Some("did:example:caller"), Some("did:example:gateway-1"), IdentityVerification::Vp);

    assert_eq!(input["extension_identity"]["did"], "did:example:caller");
    assert_eq!(input["extension_identity"]["verification"], "vp");
    assert_eq!(input["agent"]["did"], "did:example:caller");
    assert_eq!(input["agent"]["did_verified"], true);
    assert_eq!(input["agent"]["identity_issuer_did"], "did:example:gateway-1");
    assert!(
        input
            .get("trust_check_results")
            .is_none_or(serde_json::Value::is_null),
        "{input}"
    );
}

#[test]
fn a_caller_known_only_by_its_identity_hash_has_no_did() {
    let input = caller_rule_input(Some("3f2a"), None, IdentityVerification::Unverified);

    assert_eq!(input["extension_identity"]["identity_hash"], "3f2a");
    assert!(
        input["extension_identity"]
            .get("did")
            .is_none_or(serde_json::Value::is_null),
        "{input}"
    );
    assert_eq!(input["extension_identity"]["verified"], false);
}

fn surface(protocol: &str) -> crate::config::agent_surface::AgentSurface {
    serde_json::from_value(serde_json::json!({
        "surface_id": "alpha",
        "name": "alpha",
        "access_point": { "listen_address": "127.0.0.1:8080", "route": "/alpha", "protocol": protocol },
        "target": { "endpoint": "http://127.0.0.1:9/" }
    }))
    .unwrap()
}

#[test]
fn the_caller_rule_sees_the_a2a_message_of_a_request_to_an_a2a_surface() {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "message/send",
        "params": { "message": { "role": "user", "messageId": "m-1", "parts": [] } }
    })
    .to_string();

    let a2a = serde_json::to_value(super::fabric_receive_a2a_context(&surface("a2a"), body.as_bytes())).unwrap();

    assert_eq!(a2a["method"], "message/send");
    assert_eq!(a2a["message"]["messageId"], "m-1");
}

#[test]
fn a_request_to_an_mcp_surface_has_no_a2a_context() {
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string();

    assert!(super::fabric_receive_a2a_context(&surface("mcp"), body.as_bytes()).is_none());
}

#[test]
fn a_request_without_a_caller_has_no_caller_identity() {
    let input = caller_rule_input(None, None, IdentityVerification::Unverified);

    assert!(
        input
            .get("extension_identity")
            .is_none_or(serde_json::Value::is_null),
        "{input}"
    );
}
