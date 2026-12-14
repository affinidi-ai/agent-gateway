pub fn build_surface_request_path_policy(allowed_path: &str) -> String {
    let allowed_path_literal = serde_json::to_string(allowed_path).expect("allowed path should serialize");
    format!(
        r#"package surface.policy

default allow = false

allow if {{
    startswith(input.http.path, {allowed_path_literal} )
}}
"#
    )
}

pub fn build_surface_request_content_policy(allowed_content: &str) -> String {
    let allowed_content_literal = serde_json::to_string(allowed_content).expect("allowed content should serialize");
    format!(
        r#"package surface.policy

default allow = false

allow if {{
  input.a2a.message.parts[_].text == {allowed_content_literal}

}}
"#
    )
}

/// A surface policy that allows only one **exact** A2A JSON-RPC method name.
///
/// Used to prove the gateway exposes `input.a2a.method` to policy **exactly as the
/// caller sent it**: it does not canonicalise a v1.0 `SendMessage` into
/// the v0.3 `message/send`, nor the reverse. A policy written against one spelling
/// therefore matches only that era, which is the behaviour customers must be able to
/// reason about.
pub fn build_surface_a2a_method_policy(allowed_method: &str) -> String {
    let allowed_method_literal = serde_json::to_string(allowed_method).expect("allowed method should serialize");
    format!(
        r#"package surface.policy

default allow = false

allow if {{
    input.a2a.method == {allowed_method_literal}
}}
"#
    )
}

pub fn build_gateway_request_path_policy(allowed_path: &str) -> String {
    let allowed_path_literal = serde_json::to_string(allowed_path).expect("allowed path should serialize");
    format!(
        r#"package gateway.policy

default allow = false

allow if {{
    startswith(input.http.path, {allowed_path_literal} )
}}
"#
    )
}

/// A gateway policy that allows every request and whose caller rule refuses a caller
/// without a verified identity.
pub fn build_gateway_verified_caller_rule_policy() -> String {
    r#"package gateway.policy

default allow := true

caller_deny contains "caller identity not proven" if {
    not input.extension_identity.verified
}
"#
    .to_string()
}

/// A gateway policy that allows every request and whose caller rule refuses a request
/// whose path contains `fragment`.
pub fn build_gateway_path_caller_rule_policy(fragment: &str) -> String {
    let fragment_literal = serde_json::to_string(fragment).expect("a path fragment should serialize");
    format!(
        r#"package gateway.policy

default allow := true

caller_deny contains "path refused by the caller rule" if {{
    contains(input.http.path, {fragment_literal})
}}
"#
    )
}

/// A gateway policy that allows every request and whose caller rule compiles but fails to
/// evaluate for every input: `concat` of a value that is not an array.
pub fn build_gateway_failing_caller_rule_policy() -> String {
    r#"package gateway.policy

default allow := true

caller_deny contains msg if {
    msg := concat(", ", input.http.method)
}
"#
    .to_string()
}

/// A gateway policy that allows every request and whose caller rule admits only a caller
/// proven by an identity presentation from one of the connection's issuers (`vp`).
pub fn build_gateway_connection_presentation_caller_rule_policy() -> String {
    r#"package gateway.policy

default allow := true

caller_deny contains "caller not presented by a connection issuer" if {
    input.extension_identity.verification != "vp"
}

caller_deny contains "caller not presented by a connection issuer" if {
    not input.extension_identity
}
"#
    .to_string()
}

/// A gateway policy that allows every request and whose caller rule refuses a caller
/// whose identity credential was not issued by `issuer`.
pub fn build_gateway_issuer_caller_rule_policy(issuer: &str) -> String {
    let issuer_literal = serde_json::to_string(issuer).expect("an issuer DID should serialize");
    format!(
        r#"package gateway.policy

default allow := true

caller_deny contains "credential issuer not trusted" if {{
    input.agent.identity_issuer_did != {issuer_literal}
}}

caller_deny contains "credential issuer not trusted" if {{
    not input.agent.identity_issuer_did
}}
"#
    )
}

pub fn build_surface_response_content_type_policy(allowed_content_type: &str) -> String {
    let allowed_content_type_literal =
        serde_json::to_string(allowed_content_type).expect("allowed content type should serialize");
    format!(
        r#"package surface.policy

default allow = false

allow if {{
    input.response.content_type == {allowed_content_type_literal}
}}
"#
    )
}

pub fn build_mcp_tool_allow_policy(allowed_tool: &str) -> String {
    let allowed_tool_literal = serde_json::to_string(allowed_tool).expect("allowed tool should serialize");
    format!(
        r#"package surface.policy

default allow = false

allow if {{
    input.mcp.params.name == {allowed_tool_literal}
}}
"#
    )
}

pub fn build_mcp_tool_source_ip_policy(source_ip: &str) -> String {
    let source_ip_literal = serde_json::to_string(source_ip).expect("source address should serialize");
    format!(
        r#"package surface.policy

default allow = false

allow if {{
    input.request.source_ip == {source_ip_literal}
}}
"#
    )
}

pub fn build_mcp_tool_allow_all_policy() -> String {
    "package surface.policy\n\ndefault allow = true\n".to_string()
}

pub fn build_mcp_tool_deny_all_policy() -> String {
    "package surface.policy\n\ndefault allow = false\n".to_string()
}

pub fn build_gateway_deny_all_policy() -> String {
    "package gateway.policy\n\ndefault allow := false\n".to_string()
}

pub fn build_gateway_deny_all_with_reason_policy(reason: &str) -> String {
    format!("package gateway.policy\n\ndefault allow := false\n\ndeny_reason := {}\n", serde_json::json!(reason))
}

/// Gateway-level policy that denies callers whose source authentication failed.
/// A caller-attributable source-auth failure is non-blocking and surfaces to
/// policy as `input.source_auth.method == "failed"`; this policy is how an
/// operator opts into blocking such callers at the gateway ingress.
pub fn build_gateway_deny_unverified_source_auth_policy() -> String {
    "package gateway.policy\n\ndefault allow := false\n\nallow if {\n    input.source_auth.method != \"failed\"\n}\n"
        .to_string()
}

pub fn build_gateway_source_did_allow_policy(did: &str) -> String {
    let did_literal = serde_json::to_string(did).expect("DID should serialize");
    format!(
        r#"package gateway.policy

default allow := false

allow if {{
  input.gateway.source_id == {did_literal}
}}

deny_reason := sprintf("fabric source_id %v did not match expected %v", [input.gateway.source_id, {did_literal}])
"#
    )
}

/// A surface policy that admits a request only when the agent card of the
/// surface's Target names `agent_did`, which it reads into `input.agent.did`.
pub fn build_surface_require_agent_did_policy(agent_did: &str) -> String {
    let did_literal = serde_json::to_string(agent_did).expect("DID should serialize");
    format!(
        r#"package surface.policy

default allow := false

allow if input.agent.did == {did_literal}

deny_reason := "the agent card did not name the expected agent DID" if not allow
"#
    )
}

/// Surface policy that allows only requests whose verified identity binding
/// was issued by `issuer_did`. The receiving gateway sets
/// `input.identity_binding` only when the binding VP verified against the
/// sending gateway's issuer DID (or a trusted binding issuer), so a
/// presentation that is not attributed to the sender is denied here.
pub fn build_surface_identity_binding_issuer_policy(issuer_did: &str) -> String {
    let did_literal = serde_json::to_string(issuer_did).expect("DID should serialize");
    format!(
        r#"package surface.policy

default allow := false

allow if {{
  input.identity_binding.issuer_gateway == {did_literal}
}}

deny_reason := sprintf("caller identity was not issued by gateway %v", [{did_literal}]) if not allow
"#
    )
}

/// Transit Point policy that admits only a call whose transit token was issued
/// for a request the paired gateway with issuer DID `issuer_did` sent over
/// Fabric, the recipe `docs/POLICY.md` gives.
pub fn build_transit_point_partner_policy(issuer_did: &str) -> String {
    let did_literal = serde_json::to_string(issuer_did).expect("DID should serialize");
    format!(
        r#"package surface.policy

default allow := false

allow if {{
    input.transit.caller.verification == "fabric_peer"
    input.transit.caller.fabric.peer_issuer_did == {did_literal}
}}
"#
    )
}

/// Admits a request only when its target-leg Trust Checks ran and none
/// reported any of `error_codes`.
pub fn build_surface_deny_target_trust_check_errors_policy(error_codes: &[&str]) -> String {
    let codes_literal = serde_json::to_string(error_codes).expect("error codes should serialize");
    format!(
        r#"package surface.policy

default allow := false

denied_codes := {codes_literal}

allow if {{
    count(input.trust_check_results.target) > 0
    count([r | r := input.trust_check_results.target[_]; r.error.code == denied_codes[_]]) == 0
}}
"#
    )
}

pub fn build_transit_point_request_path_policy(allowed_path: &str) -> String {
    let allowed_path_literal = serde_json::to_string(allowed_path).expect("allowed path should serialize");

    format!(
        r#"package surface.policy

default allow = false

allow if {{
    startswith(input.http.path, {allowed_path_literal} )
}}
"#
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn request_path_policy_json_escapes_path_literal() {
        let policy = super::build_surface_request_path_policy("/alpha/\"quoted\"");

        assert!(policy.contains("package surface.policy"));
        assert!(policy.contains(r#"startswith(input.http.path, "/alpha/\"quoted\""#));
    }

    #[test]
    fn gateway_source_did_policy_json_escapes_did_literal() {
        let policy = super::build_gateway_source_did_allow_policy("did:example:abc\"def");

        assert!(policy.contains("package gateway.policy"));
        assert!(policy.contains(r#"input.gateway.source_id == "did:example:abc\"def""#));
    }
}
