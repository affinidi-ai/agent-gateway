//! Then steps — single-assertion verifiers over the forwarded request and the
//! caller-visible response.

use std::collections::BTreeSet;

use base64::Engine as _;
use cucumber::then;
use serde_json::Value;

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::assertions::{
    assert_content_type_starts_with, assert_json_bodies_equal, assert_json_field_matches, assert_json_rpc_error_code,
    assert_json_rpc_id_matches_request_body, assert_json_rpc_result_matches_response, assert_mcp_method,
    assert_mcp_response_preserves_field, assert_mcp_tool_catalog_includes, assert_mcp_unsupported_version_error,
    json_rpc_id_key,
};
use crate::bdd_support::collaborators::{
    assert_header_absent, assert_header_value, assert_json_request_body, assert_no_requests,
    assert_request_content_type_starts_with, assert_request_count, assert_requests_omit_value,
    assert_unique_json_rpc_request_ids,
};
use crate::bdd_support::config::modern_consent::PUBLIC_ORIGIN;
use crate::bdd_support::json_rpc::McpVersion;
use crate::bdd_support::mcp_consent::ConsentRequest;
use crate::bdd_support::oidc::OidcProvider;
use crate::world::{AgentTraffic, G2gWorld, TRAFFIC_TIMEOUT};

const FABRIC_GATEWAY_DID_META_KEY: &str = "x-affinidi-fabric-gateway-did";
const AGENT_IDENTITY_BINDING_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-binding/v1";
const AGENT_IDENTITY_CREDENTIAL_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-credential/v1";

#[then(expr = "MCP server {string} received MCP metadata key {string} only in {string}")]
async fn mcp_server_received_exact_metadata_location(
    world: &mut G2gWorld,
    server: String,
    key: String,
    location: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server, TargetActorKind::McpServer);
    let request = last_request_for(world, &server).await;
    crate::bdd_support::mcp_metadata::assert_key_only_at(&request.json_body(), &key, &location);
}

#[then(expr = "MCP server {string} received MCP _meta key {string} with value {string}")]
async fn mcp_server_received_metadata_value(
    world: &mut G2gWorld,
    server: String,
    key: String,
    expected: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server, TargetActorKind::McpServer);
    let request = last_request_for(world, &server).await;
    let body = request.json_body();
    let value = ["params._meta", "top-level"]
        .into_iter()
        .find_map(|location| {
            crate::bdd_support::mcp_metadata::metadata_at(&body, location).and_then(|metadata| metadata.get(&key))
        });
    assert_eq!(value.and_then(Value::as_str), Some(expected.as_str()), "MCP server '{server}' metadata key '{key}'");
}

#[then(
    regex = r#"^(managed agent|MCP server) "([^"]+)" received the forwarded (?:request|MCP request) with the original body$"#
)]
pub async fn actor_received_forwarded_body(
    world: &mut G2gWorld,
    actor_kind: String,
    target_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::from_gherkin_label(&actor_kind));
    let expected = world
        .sent_body
        .clone()
        .expect("a When must record the sent body before this Then");
    let last = last_request_for(world, &target_name).await;
    assert_eq!(last.json_body(), expected, "target collaborator received a different body than the caller sent");
}

#[then(
    regex = r#"^(managed agent|MCP server) "([^"]+)" received the forwarded (?:request|MCP request) with content type "([^"]+)"$"#
)]
pub async fn actor_received_content_type(
    world: &mut G2gWorld,
    actor_kind: String,
    target_name: String,
    expected_ct: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::from_gherkin_label(&actor_kind));
    let last = last_request_for(world, &target_name).await;
    assert_request_content_type_starts_with(
        &last,
        &expected_ct,
        &format!("forwarded request for target collaborator '{target_name}'"),
    );
}

#[then(expr = "MCP server {string} received the forwarded MCP request")]
pub async fn mcp_server_received_forwarded_request(
    world: &mut G2gWorld,
    target_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::McpServer);
    let request = last_request_for(world, &target_name).await;
    assert_json_request_body(&request, &format!("MCP server '{target_name}'"));
}

#[then(regex = r#"^MCP server "([^"]+)" received MCP method "([^"]+)"$"#)]
pub async fn mcp_server_received_method(
    world: &mut G2gWorld,
    target_name: String,
    expected_method: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::McpServer);
    let request = last_request_for(world, &target_name).await;
    assert_mcp_method(&request.json_body(), &expected_method, &format!("MCP server '{target_name}'"));
}

#[then(expr = "the MCP response id matches MCP server {string} forwarded request id")]
pub async fn mcp_response_id_matches_forwarded_request_id(
    world: &mut G2gWorld,
    target_name: String,
) {
    let request = last_request_for(world, &target_name).await;
    assert_json_rpc_id_matches_request_body(
        response_body(world),
        &request.json_body(),
        &format!("MCP server '{target_name}'"),
    );
}

#[then(expr = "MCP server {string} received the original MCP request body")]
pub async fn mcp_server_received_original_request_body(
    world: &mut G2gWorld,
    target_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::McpServer);
    let expected = world
        .sent_body
        .as_ref()
        .expect("a When must record the sent body before this Then");
    let request = last_request_for(world, &target_name).await;
    assert_eq!(
        &request.json_body(),
        expected,
        "MCP server '{target_name}' received a different body than the caller sent"
    );
}

#[then(regex = r#"^(managed agent|MCP server|REST API) "([^"]+)" was not called$"#)]
pub async fn actor_was_not_called(
    world: &mut G2gWorld,
    actor_kind: String,
    target_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::from_gherkin_label(&actor_kind));
    let (_, _, mock) = mock_for(world, &target_name);
    let requests = mock.requests().await;
    assert_no_requests(&requests, &format!("target collaborator '{target_name}'"));
}

async fn only_request_matching(
    world: &G2gWorld,
    target_name: &str,
    method: &str,
    path: &str,
) -> crate::bdd_support::mock_server::ReceivedRequest {
    let (_, _, mock) = mock_for(world, target_name);
    let requests = mock.requests().await;
    let mut matching: Vec<_> = requests
        .iter()
        .filter(|request| request.method == method && request.path_and_query == path)
        .cloned()
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "target collaborator '{target_name}' should receive exactly one {method} {path}, got {} of {} request(s): {:?}",
        matching.len(),
        requests.len(),
        requests
            .iter()
            .map(|request| format!("{} {}", request.method, request.path_and_query))
            .collect::<Vec<_>>()
    );
    matching.remove(0)
}

#[then(expr = "managed agent {string} received a {word} request at path {string}")]
pub async fn managed_agent_received_request_at_path(
    world: &mut G2gWorld,
    target_name: String,
    method: String,
    path: String,
) {
    only_request_matching(world, &target_name, &method, &path).await;
}

#[then(expr = "managed agent {string} did not receive a {word} request at path {string}")]
pub async fn managed_agent_did_not_receive_request_at_path(
    world: &mut G2gWorld,
    target_name: String,
    method: String,
    path: String,
) {
    let (_, _, mock) = mock_for(world, &target_name);
    let requests = mock.requests().await;
    assert!(
        !requests
            .iter()
            .any(|request| request.method == method && request.path_and_query == path),
        "target collaborator '{target_name}' must not receive {method} {path}, got {:?}",
        requests
            .iter()
            .map(|request| format!("{} {}", request.method, request.path_and_query))
            .collect::<Vec<_>>()
    );
}

#[then(
    expr = "the {word} request at path {string} to managed agent {string} carried header {string} with value {string}"
)]
pub async fn request_at_path_carried_header(
    world: &mut G2gWorld,
    method: String,
    path: String,
    target_name: String,
    header: String,
    expected_value: String,
) {
    let request = only_request_matching(world, &target_name, &method, &path).await;
    crate::bdd_support::collaborators::assert_single_header_value(
        &request,
        &header,
        &expected_value,
        &format!("{method} {path} to target collaborator '{target_name}'"),
    );
}

#[then(expr = "the {word} request at path {string} to managed agent {string} did not carry header {string}")]
pub async fn request_at_path_did_not_carry_header(
    world: &mut G2gWorld,
    method: String,
    path: String,
    target_name: String,
    header: String,
) {
    let request = only_request_matching(world, &target_name, &method, &path).await;
    assert_header_absent(&request.headers, &header, &format!("{method} {path} to target collaborator '{target_name}'"));
}

#[then(expr = "the {word} request at path {string} to managed agent {string} had an empty body")]
pub async fn request_at_path_had_empty_body(
    world: &mut G2gWorld,
    method: String,
    path: String,
    target_name: String,
) {
    let request = only_request_matching(world, &target_name, &method, &path).await;
    assert!(
        request.raw_body.is_empty(),
        "{method} {path} to target collaborator '{target_name}' must have an empty body, got '{}'",
        request.raw_body
    );
}

/// `host` and `content-length` are left out: the HTTP client sets them for the
/// connection and the body, whoever sends the request.
#[then(
    expr = "the {word} request at path {string} that gateway {int} sent to managed agent {string} carried only headers {string}"
)]
pub async fn request_at_path_from_gateway_carried_only_headers(
    world: &mut G2gWorld,
    method: String,
    path: String,
    gw_index: usize,
    target_name: String,
    expected: String,
) {
    let (target_gw, _) = world.target(&target_name);
    assert_eq!(
        target_gw, gw_index,
        "managed agent '{target_name}' is behind gateway {target_gw}, not gateway {gw_index}"
    );
    let request = only_request_matching(world, &target_name, &method, &path).await;
    let received: BTreeSet<&str> = request
        .header_values
        .keys()
        .map(String::as_str)
        .filter(|name| !matches!(*name, "host" | "content-length"))
        .collect();
    let expected: BTreeSet<&str> = expected
        .split(',')
        .map(str::trim)
        .collect();
    assert_eq!(received, expected, "headers of {method} {path} that gateway {gw_index} sent to '{target_name}'");
}

#[then(expr = "the {word} request at path {string} to managed agent {string} carried the caller's A2A message parts")]
pub async fn request_at_path_carried_callers_message_parts(
    world: &mut G2gWorld,
    method: String,
    path: String,
    target_name: String,
) {
    let request = only_request_matching(world, &target_name, &method, &path).await;
    let sent = world
        .sent_body
        .as_ref()
        .expect("a When must record the sent body before this Then");
    let parts = sent
        .pointer("/params/message/parts")
        .expect("the caller sent an A2A message");
    assert_eq!(
        request
            .json_body()
            .pointer("/params/message/parts"),
        Some(parts),
        "{method} {path} to managed agent '{target_name}' must carry the caller's message parts, got '{}'",
        request.raw_body
    );
}

#[then(regex = r#"^gateway (\d+) did not receive a fabric forward request$"#)]
pub async fn gateway_did_not_receive_fabric_forward_request(
    world: &mut G2gWorld,
    gateway_index: usize,
) {
    let baseline = world
        .fabric_forward_baseline
        .get(&gateway_index)
        .cloned()
        .expect("a When step must record the fabric forward baseline before this Then")
        .unwrap_or_else(|error| panic!("reading gateway {gateway_index}'s fabric forward baseline failed: {error}"));
    // Keep watching briefly so a forward that lands after the caller's
    // response is still caught.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
    loop {
        let actual = world
            .harness()
            .fabric_forward_request_count(gateway_index)
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        assert_eq!(
            actual, baseline,
            "gateway {gateway_index} received a fabric forward request after the caller action; caller_status={:?}; caller_body={:?}",
            world.response_status, world.response_body
        );
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[then(regex = r#"^MCP server "([^"]+)" received (\d+) forwarded MCP requests$"#)]
pub async fn mcp_server_received_forwarded_requests(
    world: &mut G2gWorld,
    target_name: String,
    expected_count: usize,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::McpServer);
    let (_, _, mock) = mock_for(world, &target_name);
    let requests = mock.requests().await;
    assert_request_count(&requests, expected_count, &format!("MCP server '{target_name}'"));

    assert_unique_json_rpc_request_ids(&requests, expected_count, &format!("MCP server '{target_name}'"));
}

#[then(regex = r#"^(managed agent|MCP server|REST API) "([^"]+)" received header "([^"]+)" with value "([^"]+)"$"#)]
pub async fn actor_received_header(
    world: &mut G2gWorld,
    actor_kind: String,
    target_name: String,
    header: String,
    expected_value: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::from_gherkin_label(&actor_kind));
    let last = last_request_for(world, &target_name).await;
    assert_header_value(
        &last.headers,
        &header,
        &expected_value,
        &format!("forwarded request for target collaborator '{target_name}'"),
    );
}

fn decode_json_or_jwt(value: &Value) -> Value {
    match value {
        Value::String(text) => {
            if let Ok(json) = serde_json::from_str::<Value>(text) {
                return json;
            }
            let parts: Vec<&str> = text.split('.').collect();
            if parts.len() == 3 {
                let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(parts[1])
                    .expect("JWT payload should be base64url encoded");
                serde_json::from_slice::<Value>(&payload).expect("JWT payload should be JSON")
            } else {
                panic!("string credential should be JWT or JSON: {text}")
            }
        }
        value => value.clone(),
    }
}

pub(crate) fn first_credential_subject_from_identity_proof(proof: &Value) -> Value {
    let vp = proof
        .get("verifiablePresentation")
        .unwrap_or_else(|| panic!("identity proof should contain verifiablePresentation, got: {proof}"));
    let decoded_vp = decode_json_or_jwt(vp);
    let presentation = decoded_vp
        .get("vp")
        .unwrap_or(&decoded_vp);
    let credentials = presentation
        .get("verifiableCredential")
        .or_else(|| presentation.get("verifiableCredentials"))
        .unwrap_or_else(|| panic!("identity VP should contain verifiableCredential, got: {decoded_vp}"));
    let credential = credentials
        .as_array()
        .and_then(|array| array.first())
        .unwrap_or(credentials);
    let decoded_credential = decode_json_or_jwt(credential);
    decoded_credential
        .get("credentialSubject")
        .cloned()
        .unwrap_or_else(|| panic!("identity credential should contain credentialSubject, got: {decoded_credential}"))
}

/// The DID that issued the first credential of an identity proof: the JWT
/// `iss`, else the credential's `issuer` (a string or an object with `id`).
fn first_credential_issuer_from_identity_proof(proof: &Value) -> String {
    let vp = proof
        .get("verifiablePresentation")
        .unwrap_or_else(|| panic!("identity proof should contain verifiablePresentation, got: {proof}"));
    let decoded_vp = decode_json_or_jwt(vp);
    let presentation = decoded_vp
        .get("vp")
        .unwrap_or(&decoded_vp);
    let credentials = presentation
        .get("verifiableCredential")
        .or_else(|| presentation.get("verifiableCredentials"))
        .unwrap_or_else(|| panic!("identity VP should contain verifiableCredential, got: {decoded_vp}"));
    let credential = credentials
        .as_array()
        .and_then(|array| array.first())
        .unwrap_or(credentials);
    let decoded_credential = decode_json_or_jwt(credential);
    let issuer = decoded_credential
        .get("iss")
        .or_else(|| {
            decoded_credential
                .pointer("/vc/issuer")
                .or_else(|| decoded_credential.get("issuer"))
        })
        .map(|issuer| {
            issuer
                .get("id")
                .unwrap_or(issuer)
        })
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("identity credential should name its issuer, got: {decoded_credential}"));
    issuer.to_string()
}

/// The audiences an identity presentation names in its proof's `domain`.
fn presentation_domains(presentation: &Value) -> Vec<String> {
    match decode_json_or_jwt(presentation).pointer("/proof/domain") {
        Some(Value::String(domain)) => vec![domain.clone()],
        Some(Value::Array(domains)) => domains
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Assert that `domains` names gateway `gw`: the DID another gateway of the
/// fabric holds for it and sends to.
fn assert_addressed_to_gateway(
    world: &G2gWorld,
    what: &str,
    domains: &[String],
    gw: usize,
) {
    let addresses: Vec<String> = (1..=world.topology.gateway_count)
        .filter(|index| *index != gw)
        .filter_map(|index| {
            world
                .harness()
                .remote_peer_did(index, gw)
                .map(str::to_string)
        })
        .collect();
    assert!(
        domains
            .iter()
            .any(|domain| addresses.contains(domain)),
        "{what} should be addressed to gateway {gw} (one of {addresses:?}), got domain {domains:?}"
    );
}

#[then(
    expr = "managed agent {string} received the forwarded request carrying an identity presentation addressed to gateway {int}"
)]
pub async fn managed_agent_received_forwarded_request_with_presentation_addressed_to_gateway(
    world: &mut G2gWorld,
    target_name: String,
    gw: usize,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::ManagedAgent);
    let messages = forwarded_messages_for(world, &target_name).await;
    let body = messages
        .last()
        .unwrap_or_else(|| panic!("managed agent '{target_name}' should receive a forwarded message, got none"))
        .json_body();
    let proof = crate::bdd_support::json_rpc::IdentityBindingProof::from_forwarded_a2a_body(&body)
        .unwrap_or_else(|| panic!("managed agent '{target_name}' should receive an identity proof, got body: {body}"));
    let presentation = proof
        .proof
        .get("verifiablePresentation")
        .unwrap_or_else(|| panic!("identity proof should contain verifiablePresentation, got: {}", proof.proof));
    assert_addressed_to_gateway(
        world,
        &format!("the identity presentation managed agent '{target_name}' received"),
        &presentation_domains(presentation),
        gw,
    );
}

#[then(expr = "managed agent {string} received {int} forwarded requests carrying different identity presentations")]
pub async fn managed_agent_received_requests_with_different_presentations(
    world: &mut G2gWorld,
    target_name: String,
    count: usize,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::ManagedAgent);
    let messages = forwarded_messages_for(world, &target_name).await;
    assert_eq!(
        messages.len(),
        count,
        "managed agent '{target_name}' should receive {count} forwarded messages, got {}",
        messages.len()
    );
    let presentations: std::collections::HashSet<String> = messages
        .iter()
        .map(|message| {
            let body = message.json_body();
            let proof = crate::bdd_support::json_rpc::IdentityBindingProof::from_forwarded_a2a_body(&body)
                .unwrap_or_else(|| {
                    panic!("managed agent '{target_name}' should receive an identity proof, got body: {body}")
                });
            proof.proof["verifiablePresentation"].to_string()
        })
        .collect();
    assert_eq!(
        presentations.len(),
        count,
        "managed agent '{target_name}' should receive a different identity presentation on each request, got {presentations:?}"
    );
}

#[then(expr = "managed agent {string} received the forwarded request carrying no identity presentation")]
pub async fn managed_agent_received_forwarded_request_with_no_identity_presentation(
    world: &mut G2gWorld,
    target_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::ManagedAgent);
    let messages = forwarded_messages_for(world, &target_name).await;
    assert_eq!(
        messages.len(),
        1,
        "managed agent '{target_name}' should receive exactly one forwarded message (discovery card fetches excluded), got {}; caller_status={:?}; caller_body={:?}",
        messages.len(),
        world.response_status,
        world.response_body
    );
    let body = messages[0].json_body();
    assert_eq!(
        crate::bdd_support::json_rpc::IdentityBindingProof::from_forwarded_a2a_body(&body),
        None,
        "managed agent '{target_name}' should receive no identity presentation, got body: {body}"
    );
    let text = body.to_string();
    for copied in world
        .obtained_identity_proofs
        .values()
    {
        let presentation = copied.proof["verifiablePresentation"].to_string();
        assert!(
            !text.contains(presentation.trim_matches('"')),
            "managed agent '{target_name}' should receive no identity presentation the caller copied, got body: {body}"
        );
    }
}

fn identity_field_value_from_subject<'a>(
    subject: &'a Value,
    field: &str,
) -> Option<&'a Value> {
    subject
        .get("identityFields")
        .and_then(|fields| fields.get(field))
        .or_else(|| {
            subject
                .get("workloadBinding")
                .and_then(|binding| binding.get("agentIdentity"))
                .and_then(|agent_identity| agent_identity.get(field))
        })
}

#[then(
    expr = "managed agent {string} received the forwarded request with a VP containing outbound managed-agent identity field {string} with value {string}"
)]
pub async fn managed_agent_received_forwarded_request_with_identity_field(
    world: &mut G2gWorld,
    target_name: String,
    field: String,
    expected_value: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::ManagedAgent);
    let last = last_request_for(world, &target_name).await;
    let body = last.json_body();
    let proof = body
        .pointer(&format!("/params/message/metadata/{}", AGENT_IDENTITY_BINDING_URI.replace('/', "~1")))
        .or_else(|| {
            body.pointer(&format!("/params/message/metadata/{}", AGENT_IDENTITY_CREDENTIAL_URI.replace('/', "~1")))
        })
        .unwrap_or_else(|| {
            panic!(
                "managed agent '{target_name}' should receive identity proof metadata '{}' or '{}', got body: {body}",
                AGENT_IDENTITY_BINDING_URI, AGENT_IDENTITY_CREDENTIAL_URI
            )
        });
    let subject = first_credential_subject_from_identity_proof(proof);
    let actual = identity_field_value_from_subject(&subject, &field).and_then(Value::as_str);
    assert_eq!(
        actual,
        Some(expected_value.as_str()),
        "managed agent '{target_name}' identity proof should contain field '{field}' with value '{expected_value}', got credentialSubject: {subject}"
    );
}

#[then(
    expr = "managed agent {string} received the forwarded request with a VP proving only the API key Transit Point {string} verified"
)]
async fn managed_agent_received_only_the_verified_api_key_identity(
    world: &mut G2gWorld,
    target_name: String,
    transit_point: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::ManagedAgent);
    let secret_id = world
        .topology
        .plans
        .values()
        .flat_map(|plan| &plan.surfaces)
        .flat_map(|surface| &surface.transit_points)
        .find(|point| point.alias == transit_point)
        .and_then(|point| point.source_auth.as_ref())
        .map(|crate::bdd_support::config::fabric_surface_fixture::SourceAuthSpec::ApiKey { secret_id, .. }| {
            secret_id.clone()
        })
        .unwrap_or_else(|| panic!("Transit Point '{transit_point}' must authenticate its callers with an API key"));
    let body = last_request_for(world, &target_name)
        .await
        .json_body();
    let proof = body
        .pointer(&format!("/params/message/metadata/{}", AGENT_IDENTITY_BINDING_URI.replace('/', "~1")))
        .or_else(|| {
            body.pointer(&format!("/params/message/metadata/{}", AGENT_IDENTITY_CREDENTIAL_URI.replace('/', "~1")))
        })
        .unwrap_or_else(|| panic!("managed agent '{target_name}' should receive an identity proof, got body: {body}"));
    let subject = first_credential_subject_from_identity_proof(proof);
    for (field, expected) in [("credential_type", "api_key"), ("api_key_id", secret_id.as_str())] {
        assert_eq!(
            identity_field_value_from_subject(&subject, field).and_then(Value::as_str),
            Some(expected),
            "managed agent '{target_name}' should receive the identity of the API key Transit Point '{transit_point}' verified, got credentialSubject: {subject}"
        );
    }
    let text = body.to_string();
    for copied in world
        .obtained_identity_proofs
        .values()
    {
        let presentation = copied.proof["verifiablePresentation"].to_string();
        assert!(
            !text.contains(presentation.trim_matches('"')),
            "managed agent '{target_name}' should receive no identity presentation the caller copied, got body: {body}"
        );
    }
}

#[then(expr = "the VP Audit Log of gateway {int} records a verified identity binding issued by gateway {int}")]
async fn vp_audit_log_of_gateway_records_verified_identity_binding(
    world: &mut G2gWorld,
    gateway: usize,
    issuer_gw: usize,
) {
    let expected_issuer = world
        .harness()
        .self_gateway_did(issuer_gw)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| {
            event["event"]["identity_binding_verified"]["issuer_gateway"] == expected_issuer.as_str()
        })
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record a verified identity binding issued by gateway {issuer_gw} ({expected_issuer}), got {events:?}"
    );
}

/// The record of the identity presentation a calling gateway received on a
/// Fabric answer.
fn is_presentation_received_on_answer(event: &Value) -> bool {
    event["event"] == "vp_injected" && event["detail"] == "response_path_fabric_received"
}

/// An identity binding the calling gateway recorded for a Fabric answer; its
/// own request-side bindings are not marked as received over Fabric.
fn is_identity_binding_for_answer(event: &Value) -> bool {
    event["via_fabric"] == true && is_identity_binding(event)
}

#[then(expr = "the VP Audit Log of gateway {int} records the identity presentation received on the answer")]
async fn vp_audit_log_records_presentation_received_on_answer(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(is_presentation_received_on_answer)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record the identity presentation received on the answer, got {events:?}"
    );
}

#[then(
    expr = "the VP Audit Log of gateway {int} records the identity presentation received on the answer addressed to gateway {int}"
)]
async fn vp_audit_log_records_presentation_received_on_answer_addressed_to_gateway(
    world: &mut G2gWorld,
    gateway: usize,
    addressed_gw: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(is_presentation_received_on_answer)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    let event = events
        .iter()
        .find(|event| is_presentation_received_on_answer(event))
        .filter(|_| found)
        .unwrap_or_else(|| {
            panic!(
                "expected gateway {gateway} to record the identity presentation received on the answer, got {events:?}"
            )
        });
    let presentation = event
        .get("vp_jwt")
        .unwrap_or_else(|| panic!("the received presentation record should carry the presentation, got {event}"));
    assert_addressed_to_gateway(
        world,
        &format!("the identity presentation gateway {gateway} received on the answer"),
        &presentation_domains(presentation),
        addressed_gw,
    );
}

#[then(expr = "the VP Audit Log of gateway {int} records no identity presentation received on the answer")]
async fn vp_audit_log_records_no_presentation_received_on_answer(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(is_presentation_received_on_answer)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        !found,
        "expected gateway {gateway} to record no identity presentation received on the answer, got {events:?}"
    );
}

/// The `vp_injected` record of a presentation a gateway received on a Fabric
/// request and verified.
fn is_presentation_received_on_request(event: &Value) -> bool {
    event["event"] == "vp_injected" && event["detail"] == "request_path_fabric_received"
}

/// Any identity binding record, verified or failed.
fn is_identity_binding(event: &Value) -> bool {
    event["event"]
        .get("identity_binding_verified")
        .is_some()
        || event["event"]
            .get("identity_binding_failed")
            .is_some()
}

#[then(expr = "the VP Audit Log of gateway {int} records the identity presentation received on the request")]
async fn vp_audit_log_records_presentation_received_on_request(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(is_presentation_received_on_request)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record the identity presentation received on the request, got {events:?}"
    );
}

#[then(expr = "the VP Audit Log of gateway {int} records no identity binding for the request")]
async fn vp_audit_log_records_no_identity_binding_for_request(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(is_identity_binding)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(!found, "expected gateway {gateway} to record no identity binding for the request, got {events:?}");
}

#[then(expr = "the VP Audit Log of gateway {int} records no identity binding for the answer")]
async fn vp_audit_log_records_no_identity_binding_for_answer(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(is_identity_binding_for_answer)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(!found, "expected gateway {gateway} to record no identity binding for the answer, got {events:?}");
}

#[then(expr = "the VP Audit Log of gateway {int} records the answer's identity under the trace id of the request")]
async fn vp_audit_log_records_answer_identity_under_request_trace_id(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let admin = &world
        .harness()
        .gw(gateway)
        .admin;
    let (found, events) = admin
        .wait_for_audit_event(|event| {
            event["via_fabric"] == true
                && event["event"]
                    .get("identity_binding_verified")
                    .is_some()
        })
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(found, "expected gateway {gateway} to record a verified identity binding for the answer, got {events:?}");
    let trace_of = |matches: &dyn Fn(&Value) -> bool| {
        events
            .iter()
            .find(|event| matches(event))
            .and_then(|event| event["trace_id"].as_str())
            .map(str::to_string)
    };
    let binding_trace = trace_of(&|event| is_identity_binding_for_answer(event))
        .unwrap_or_else(|| panic!("the answer's identity binding on gateway {gateway} has no trace id: {events:?}"));
    assert_eq!(
        trace_of(&is_presentation_received_on_answer).as_deref(),
        Some(binding_trace.as_str()),
        "the presentation received on the answer should carry the trace id of the answer's identity binding, got {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event["trace_id"] == binding_trace.as_str()
                && !is_identity_binding_for_answer(event)
                && !is_presentation_received_on_answer(event)
        }),
        "gateway {gateway} should have another record of the request under trace id {binding_trace}, got {events:?}"
    );
}

#[then(
    expr = "the VP Audit Log of gateway {int} records its policy decision on the Fabric request under the trace id the request carried"
)]
async fn vp_audit_log_records_fabric_policy_decision_under_request_trace_id(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let is_fabric_decision = |event: &Value| event["event"]["policy_decision"]["flow"] == "fabric";
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(is_fabric_decision)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(found, "expected gateway {gateway} to record a policy decision on the Fabric request, got {events:?}");
    let request_trace = events
        .iter()
        .find(|event| {
            event["via_fabric"] == true
                && (event["event"]
                    .get("identity_binding_failed")
                    .is_some()
                    || event["event"]
                        .get("identity_binding_verified")
                        .is_some())
        })
        .and_then(|event| event["trace_id"].as_str())
        .unwrap_or_else(|| panic!("gateway {gateway} should record the Fabric request's trace id: {events:?}"));
    let decision = events
        .iter()
        .find(|event| is_fabric_decision(event))
        .unwrap();
    assert_eq!(
        decision["trace_id"].as_str(),
        Some(request_trace),
        "the policy decision on the Fabric request should carry the trace id the request carried, got {decision}"
    );
}

fn is_fabric_response_decision(
    event: &Value,
    decision: &str,
) -> bool {
    let recorded = &event["event"]["policy_decision"];
    recorded["scope"] == "response"
        && recorded["flow"] == "fabric"
        && recorded["decision"] == decision
        && event["via_fabric"] == true
}

/// The VP Audit Log of `gateway` once it holds its response policy `decision`
/// on a Fabric request.
async fn audit_with_fabric_response_decision(
    world: &mut G2gWorld,
    gateway: usize,
    decision: &str,
) -> Vec<Value> {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| is_fabric_response_decision(event, decision))
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record a response policy {decision} on the Fabric request, got {events:?}"
    );
    events
}

#[then(regex = r#"^the VP Audit Log of gateway (\d+) records a response policy "(allow|deny)" on the Fabric request$"#)]
async fn vp_audit_log_records_fabric_response_decision(
    world: &mut G2gWorld,
    gateway: usize,
    decision: String,
) {
    audit_with_fabric_response_decision(world, gateway, &decision).await;
}

#[then(
    regex = r#"^the VP Audit Log of gateway (\d+) records a response policy "(allow|deny)" on the Fabric request under the trace id of its request policy decision$"#
)]
async fn vp_audit_log_records_fabric_response_decision_under_request_trace(
    world: &mut G2gWorld,
    gateway: usize,
    decision: String,
) {
    let events = audit_with_fabric_response_decision(world, gateway, &decision).await;
    let request_trace = events
        .iter()
        .find(|event| {
            let recorded = &event["event"]["policy_decision"];
            recorded["scope"] == "surface" && recorded["flow"] == "fabric"
        })
        .and_then(|event| event["trace_id"].as_str())
        .unwrap_or_else(|| panic!("gateway {gateway} should record its request policy decision: {events:?}"));
    let response = events
        .iter()
        .find(|event| is_fabric_response_decision(event, &decision))
        .unwrap();
    assert_eq!(
        response["trace_id"].as_str(),
        Some(request_trace),
        "the response policy decision should carry the trace id of the request policy decision, got {response}"
    );
}

#[then(regex = r#"^the VP Audit Log of gateway (\d+) records a response policy "(allow|deny)" on surface "([^"]+)"$"#)]
async fn vp_audit_log_records_response_decision_on_surface(
    world: &mut G2gWorld,
    gateway: usize,
    decision: String,
    surface_name: String,
) {
    let (_, surface_id) = world.surface(&surface_name);
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| {
            let recorded = &event["event"]["policy_decision"];
            recorded["scope"] == "response"
                && recorded["decision"] == decision.as_str()
                && event["surface_id"] == surface_id.as_str()
        })
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record a response policy {decision} on surface '{surface_id}', got {events:?}"
    );
}

/// The audit outcome for a failed identity binding, as the step names it, and
/// the text its `error_detail` must contain when the outcome alone does not
/// say which check refused it.
fn audited_identity_binding_failure(reason: &str) -> (&'static str, Option<&'static str>) {
    match reason {
        "no identity presentation was sent" => ("absent", None),
        "its identity presentation failed verification" => ("invalid", None),
        "its identity presentation is addressed to another Connection Point" => {
            ("invalid", Some("the presentation names another receiver"))
        }
        "its identity presentation names no receiver" => ("invalid", Some("the presentation names no receiver")),
        "its identity presentation would take more work to canonicalise than the gateway allows" => {
            ("invalid", Some("would take more work to canonicalise than the gateway allows"))
        }
        "its issuer is not trusted on that connection" => ("untrusted", None),
        other => panic!("no audited outcome for the identity binding failure '{other}'"),
    }
}

#[then(expr = "the VP Audit Log of gateway {int} records a failed identity binding because {string}")]
async fn vp_audit_log_of_gateway_records_failed_identity_binding(
    world: &mut G2gWorld,
    gateway: usize,
    reason: String,
) {
    let (outcome, detail) = audited_identity_binding_failure(&reason);
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| {
            let failed = &event["event"]["identity_binding_failed"];
            failed["outcome"] == outcome
                && detail.is_none_or(|detail| {
                    failed["error_detail"]
                        .as_str()
                        .is_some_and(|recorded| recorded.contains(detail))
                })
        })
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(found, "expected gateway {gateway} to record a failed identity binding because {reason}, got {events:?}");
}

/// A `target_auth_failed` record of a Fabric request to the surface: `refused`
/// when `target.auth.fallback` is `reject`, `forwarded without it` under `passthrough`.
#[then(
    regex = r#"^the VP Audit Log of gateway (\d+) records that the Target credential of surface "([^"]+)" was not sent on a Fabric request, which was (refused|forwarded without it)$"#
)]
async fn vp_audit_log_records_unsent_target_credential_over_fabric(
    world: &mut G2gWorld,
    gateway: usize,
    surface_name: String,
    outcome: String,
) {
    let (_, surface_id) = world.surface(&surface_name);
    let outcome = if outcome == "refused" {
        "rejected"
    } else {
        "passthrough"
    };
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| {
            let rejected = &event["event"]["request_rejected"];
            rejected["reason"] == "target_auth_failed"
                && rejected["target_auth"]["outcome"] == outcome
                && event["via_fabric"] == true
                && event["surface_id"] == surface_id.as_str()
        })
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record a {outcome} target_auth_failed Fabric request to surface '{surface_id}', got {events:?}"
    );
}

#[then(
    expr = "the VP Audit Log of gateway {int} records that a Fabric request to surface {string} was refused for a Target response that is not authenticated"
)]
async fn vp_audit_log_records_fabric_request_refused_for_unauthenticated_target_response(
    world: &mut G2gWorld,
    gateway: usize,
    surface_name: String,
) {
    let (_, surface_id) = world.surface(&surface_name);
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| {
            event["event"]["request_rejected"]["reason"] == "target_response_auth_failed"
                && event["via_fabric"] == true
                && event["surface_id"] == surface_id.as_str()
        })
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record a Fabric request to surface '{surface_id}' refused for an unauthenticated Target response, got {events:?}"
    );
}

#[then(
    expr = "the VP Audit Log of gateway {int} records that a Fabric request to surface {string} was refused with reason {string}"
)]
async fn vp_audit_log_records_fabric_request_refused_with_reason(
    world: &mut G2gWorld,
    gateway: usize,
    surface_name: String,
    reason: String,
) {
    let (_, surface_id) = world.surface(&surface_name);
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| {
            event["event"]["request_rejected"]["reason"] == reason.as_str()
                && event["via_fabric"] == true
                && event["surface_id"] == surface_id.as_str()
        })
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must be readable: {error:#}"));
    assert!(
        found,
        "expected gateway {gateway} to record a Fabric request to surface '{surface_id}' refused with reason {reason}, got {events:?}"
    );
}

#[then(expr = "gateway {int} issued no managed agent identity")]
async fn gateway_issued_no_managed_agent_identity(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let managed = world
        .harness()
        .gw(gateway)
        .admin
        .managed_agent_identities()
        .await
        .unwrap_or_else(|error| panic!("the Identities dashboard of gateway {gateway} must be readable: {error:#}"));
    assert!(managed.is_empty(), "expected gateway {gateway} to issue no Managed Agent identity, observed: {managed:?}");
}

#[then(expr = "gateway {int} issued a managed agent identity")]
async fn gateway_issued_a_managed_agent_identity(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let admin = &world
        .harness()
        .gw(gateway)
        .admin;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let managed = admin
            .managed_agent_identities()
            .await
            .unwrap_or_else(|error| {
                panic!("the Identities dashboard of gateway {gateway} must be readable: {error:#}")
            });
        if !managed.is_empty() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected gateway {gateway} to issue a Managed Agent identity, observed none"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[then(
    expr = "managed agent {string} received the forwarded request carrying an identity presentation issued by gateway {int}"
)]
pub async fn managed_agent_received_forwarded_request_with_identity_presentation_issued_by_gateway(
    world: &mut G2gWorld,
    target_name: String,
    issuer_gw: usize,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::ManagedAgent);
    let expected_issuer = world
        .self_gateway_did(issuer_gw)
        .to_string();
    let messages = forwarded_messages_for(world, &target_name).await;
    assert_eq!(
        messages.len(),
        1,
        "managed agent '{target_name}' should receive exactly one forwarded message (discovery card fetches excluded), got {}; caller_status={:?}; caller_body={:?}",
        messages.len(),
        world.response_status,
        world.response_body
    );
    let body = messages[0].json_body();
    let sent = world
        .sent_body
        .as_ref()
        .expect("a When must record the sent body before this Then");
    assert_eq!(
        body.pointer("/params/message/parts"),
        sent.pointer("/params/message/parts"),
        "managed agent '{target_name}' should receive the caller's message parts unchanged"
    );
    let proof = crate::bdd_support::json_rpc::IdentityBindingProof::from_forwarded_a2a_body(&body).unwrap_or_else(|| {
        panic!(
            "managed agent '{target_name}' should receive identity proof metadata '{AGENT_IDENTITY_BINDING_URI}' or '{AGENT_IDENTITY_CREDENTIAL_URI}', got body: {body}"
        )
    });
    let actual_issuer = first_credential_issuer_from_identity_proof(&proof.proof);
    assert_eq!(
        actual_issuer, expected_issuer,
        "managed agent '{target_name}' received an identity presentation issued by {actual_issuer}, expected gateway {issuer_gw}'s DID {expected_issuer}"
    );
}

#[then(regex = r#"^(managed agent|MCP server|REST API) "([^"]+)" did not receive header "([^"]+)"$"#)]
pub async fn actor_did_not_receive_header(
    world: &mut G2gWorld,
    actor_kind: String,
    target_name: String,
    header: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::from_gherkin_label(&actor_kind));
    let last = last_request_for(world, &target_name).await;
    assert_header_absent(&last.headers, &header, &format!("forwarded request for target collaborator '{target_name}'"));
}

#[then(expr = "the MCP response asks caller {string} for consent to OAuth provider {string} at gateway {int}")]
async fn mcp_response_asks_for_consent(
    world: &mut G2gWorld,
    caller: String,
    provider: String,
    gw_index: usize,
) {
    let response = response_body(world);
    let consent = ConsentRequest::from_response(response)
        .unwrap_or_else(|| panic!("caller '{caller}' was not asked for consent: {response}"));
    assert!(
        world
            .topology
            .plans
            .get(&gw_index)
            .is_some_and(|plan| plan.modern_consent.is_some()),
        "gateway {gw_index} does not serve consent on {PUBLIC_ORIGIN}"
    );
    assert_eq!(
        consent
            .url
            .origin()
            .ascii_serialization(),
        PUBLIC_ORIGIN,
        "consent URL {} is not on gateway {gw_index}",
        consent.url
    );
    assert_eq!(
        consent.url.path(),
        format!("/mcp-consent/connect/{provider}"),
        "consent URL {} does not connect OAuth provider '{provider}'",
        consent.url
    );
}

#[then(expr = "the MCP response does not ask caller {string} for consent")]
async fn mcp_response_does_not_ask_for_consent(
    world: &mut G2gWorld,
    caller: String,
) {
    let response = response_body(world);
    assert!(
        response
            .get("result")
            .is_some(),
        "caller '{caller}' did not receive an MCP result: {response}"
    );
    assert_ne!(response["result"]["resultType"], "input_required", "caller '{caller}' was asked for input: {response}");
}

#[then(expr = "the MCP response still requires input from caller {string}")]
async fn mcp_response_still_requires_input(
    world: &mut G2gWorld,
    caller: String,
) {
    let response = response_body(world);
    assert_eq!(
        response["result"]["resultType"], "input_required",
        "caller '{caller}' should still be asked for input: {response}"
    );
}

#[then(expr = "MCP server {string} received the delegated access token from OAuth provider {string} as a bearer token")]
async fn mcp_server_received_delegated_access_token(
    world: &mut G2gWorld,
    target_name: String,
    provider: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::McpServer);
    let access_token = oauth_provider(world, &provider).access_token();
    let request = last_request_for(world, &target_name).await;
    assert_header_value(
        &request.headers,
        "authorization",
        &format!("Bearer {access_token}"),
        &format!("MCP server '{target_name}'"),
    );
}

#[then(
    regex = r#"^MCP server "([^"]+)" did not receive the delegated (access|refresh) token from OAuth provider "([^"]+)"$"#
)]
async fn mcp_server_did_not_receive_delegated_token(
    world: &mut G2gWorld,
    target_name: String,
    kind: String,
    provider_name: String,
) {
    let provider = oauth_provider(world, &provider_name);
    let token = match kind.as_str() {
        "access" => provider.access_token(),
        "refresh" => provider.refresh_token(),
        other => unreachable!("the step regex admits only access or refresh tokens, got '{other}'"),
    };
    let (_, _, mock) = mock_for(world, &target_name);
    assert_requests_omit_value(
        &mock.requests().await,
        token,
        &format!("MCP server '{target_name}' ({kind} token from '{provider_name}')"),
    );
}

#[then(expr = "MCP server {string} did not receive the MCP access token of caller {string}")]
async fn mcp_server_did_not_receive_caller_access_token(
    world: &mut G2gWorld,
    target_name: String,
    caller: String,
) {
    let token = world.caller_access_token(&caller);
    let (_, _, mock) = mock_for(world, &target_name);
    assert_requests_omit_value(
        &mock.requests().await,
        token,
        &format!("MCP server '{target_name}' (MCP access token of caller '{caller}')"),
    );
}

#[then(regex = r#"^OAuth provider "([^"]+)" received (\d+) token requests?$"#)]
async fn oauth_provider_received_token_requests(
    world: &mut G2gWorld,
    provider_name: String,
    expected_count: u64,
) {
    let actual = oauth_provider(world, &provider_name).token_request_count();
    assert_eq!(
        actual, expected_count,
        "OAuth provider '{provider_name}' should receive {expected_count} token request(s), got {actual}"
    );
}

fn oauth_provider<'a>(
    world: &'a G2gWorld,
    name: &str,
) -> &'a OidcProvider {
    world
        .oauth_providers
        .get(name)
        .unwrap_or_else(|| panic!("unknown OAuth provider '{name}'"))
}

async fn last_request_for(
    world: &G2gWorld,
    target_name: &str,
) -> crate::bdd_support::mock_server::ReceivedRequest {
    let (_, _, mock) = mock_for(world, target_name);
    let requests = mock.requests().await;
    if requests.len() != 1 {
        panic!(
            "target collaborator '{target_name}' should receive exactly one request, got {}; caller_status={:?}; caller_body={:?}",
            requests.len(),
            world.response_status,
            world.response_body
        );
    }
    requests
        .into_iter()
        .next()
        .expect("target collaborator must have received a request")
}

fn mock_for<'a>(
    world: &'a G2gWorld,
    target_name: &str,
) -> (usize, String, &'a crate::bdd_support::mock_server::MockServer) {
    let (gw_index, surface_id) = world.target(target_name);
    let gw = world.harness().gw(gw_index);
    let mock = gw
        .mock(&surface_id)
        .unwrap_or_else(|| panic!("no target collaborator backing surface '{surface_id}' on gateway {gw_index}"));
    (gw_index, surface_id, mock)
}

fn is_discovery_request(request: &crate::bdd_support::mock_server::ReceivedRequest) -> bool {
    request
        .path_and_query
        .contains(".well-known/agent")
}

pub(crate) async fn forwarded_messages_for(
    world: &G2gWorld,
    target_name: &str,
) -> Vec<crate::bdd_support::mock_server::ReceivedRequest> {
    let (_, _, mock) = mock_for(world, target_name);
    mock.requests()
        .await
        .into_iter()
        .filter(|request| !is_discovery_request(request))
        .collect()
}

#[then(expr = "managed agent {string} received a transit token for the request gateway {int} sent")]
pub async fn managed_agent_received_a_transit_token_for_the_peers_request(
    world: &mut G2gWorld,
    agent_name: String,
    sending_gw: usize,
) {
    let token = crate::steps::when::transit_token_received_by(world, &agent_name).await;
    let payload = token
        .split('.')
        .nth(1)
        .unwrap_or_else(|| panic!("the transit token is not a JWT: {token}"));
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("the transit token payload is base64url"),
    )
    .expect("the transit token payload is JSON");
    let (receiving_gw, _) = world.target(&agent_name);
    let peer = world
        .harness()
        .remote_gateway_record(receiving_gw, sending_gw)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    assert_eq!(claims["fabric"]["peer_gateway_id"], peer.id, "{claims}");
    assert_eq!(claims["fabric"]["hops"], 1, "{claims}");
    assert!(
        claims
            .get("user_identity_hash")
            .is_none(),
        "a peer's request carries no principal: {claims}"
    );
    assert!(claims.get("sub").is_none(), "a peer's caller is never the token's subject: {claims}");
}

#[then(expr = "managed agent {string} received no transit token")]
pub async fn managed_agent_received_no_transit_token(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let token = crate::steps::when::last_transit_token_received_by(world, &agent_name).await;
    assert!(token.is_none(), "managed agent '{agent_name}' received a transit token: {token:?}");
}

#[then(expr = "managed agent {string} received the trace id managed agent {string} received")]
pub async fn managed_agent_received_the_same_trace_id(
    world: &mut G2gWorld,
    agent_name: String,
    other_agent: String,
) {
    let trace_id = |requests: Vec<crate::bdd_support::mock_server::ReceivedRequest>| {
        requests
            .last()
            .and_then(|request| {
                request
                    .headers
                    .get("x-gateway-trace-id")
                    .cloned()
            })
    };
    let received = trace_id(forwarded_messages_for(world, &agent_name).await);
    assert!(received.is_some(), "managed agent '{agent_name}' received no trace id");
    assert_eq!(received, trace_id(forwarded_messages_for(world, &other_agent).await));
}

/// The last request managed agent `agent_name` received.
async fn last_forwarded_message(
    world: &G2gWorld,
    agent_name: &str,
) -> crate::bdd_support::mock_server::ReceivedRequest {
    forwarded_messages_for(world, agent_name)
        .await
        .pop()
        .unwrap_or_else(|| panic!("managed agent '{agent_name}' received no request"))
}

/// Every value of `name` the request carried.
fn received_values<'a>(
    request: &'a crate::bdd_support::mock_server::ReceivedRequest,
    name: &str,
) -> Vec<&'a str> {
    request
        .header_values
        .get(name)
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect()
}

#[then(expr = "managed agent {string} received exactly one X-Gateway-Trace-Id")]
pub async fn managed_agent_received_exactly_one_gateway_trace_id(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let request = last_forwarded_message(world, &agent_name).await;
    let values = received_values(&request, "x-gateway-trace-id");
    assert_eq!(values.len(), 1, "managed agent '{agent_name}' received X-Gateway-Trace-Id {values:?}");
}

#[then(expr = "managed agent {string} received the trace id in its 32 hex form")]
pub async fn managed_agent_received_the_trace_id_in_its_32_hex_form(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let request = last_forwarded_message(world, &agent_name).await;
    assert_eq!(
        received_values(&request, "x-gateway-trace-id"),
        [crate::steps::when::CALLER_TRACE_ID],
        "managed agent '{agent_name}' received another X-Gateway-Trace-Id"
    );
}

#[then(expr = "managed agent {string} did not receive the caller's traceparent or tracestate")]
pub async fn managed_agent_did_not_receive_the_callers_traceparent_or_tracestate(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let request = last_forwarded_message(world, &agent_name).await;
    let traceparents = received_values(&request, "traceparent");
    assert!(
        !traceparents.contains(&crate::steps::when::CALLER_TRACEPARENT),
        "managed agent '{agent_name}' received the caller's traceparent: {traceparents:?}"
    );
    let tracestates = received_values(&request, "tracestate");
    assert!(
        tracestates
            .iter()
            .all(|tracestate| !tracestate.contains(crate::steps::when::CALLER_TRACESTATE)),
        "managed agent '{agent_name}' received the caller's tracestate: {tracestates:?}"
    );
}

#[then(expr = "managed agent {string} did not receive the caller's trace id")]
pub async fn managed_agent_did_not_receive_the_callers_trace_id(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let request = last_forwarded_message(world, &agent_name).await;
    let caller_trace = &crate::steps::when::CALLER_TRACE_ID[..12];
    let hyphenated = "0af76519-16cd";
    let carried: Vec<(&String, &String)> = request
        .header_values
        .iter()
        .flat_map(|(name, values)| {
            values
                .iter()
                .map(move |value| (name, value))
        })
        .filter(|(_, value)| value.contains(caller_trace) || value.contains(hyphenated))
        .collect();
    assert!(carried.is_empty(), "managed agent '{agent_name}' received the caller's trace id in {carried:?}");
    assert!(
        !request
            .raw_body
            .contains(caller_trace)
            && !request
                .raw_body
                .contains(hyphenated),
        "managed agent '{agent_name}' received the caller's trace id in its body: {}",
        request.raw_body
    );
}

#[then(expr = "the relay was refused with status {int} after {int} Transit Point calls crossed Fabric")]
pub async fn the_relay_was_refused_after_calls(
    world: &mut G2gWorld,
    status: u16,
    calls: usize,
) {
    assert_eq!(world.relayed_transit_point_calls, Some(calls), "body={:?}", world.response_body);
    assert_eq!(world.response_status, Some(status), "body={:?}", world.response_body);
}

#[then(expr = "the operator sees {int} more request(s), none failed, in the traffic of the agent of surface {string}")]
pub async fn operator_sees_more_requests_in_agent_traffic(
    world: &mut G2gWorld,
    more: u64,
    surface_name: String,
) {
    let baseline = *world
        .agent_traffic_baseline
        .get(&surface_name)
        .unwrap_or_else(|| panic!("the operator must read the traffic of the agent of surface '{surface_name}' first"));
    let deadline = tokio::time::Instant::now() + TRAFFIC_TIMEOUT;
    while world
        .agent_traffic_of_surface(&surface_name)
        .await
        .total_requests
        < baseline.total_requests + more
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let traffic = world
        .settled_agent_traffic_of_surface(&surface_name)
        .await;
    assert_eq!(
        traffic,
        AgentTraffic {
            total_requests: baseline.total_requests + more,
            failed: baseline.failed,
        },
        "traffic of the agent of surface '{surface_name}' before the caller's action: {baseline:?}; caller_status={:?}",
        world.response_status
    );
}

#[then(expr = "managed agent {string} served its agent card once")]
pub async fn managed_agent_served_its_agent_card_once(
    world: &mut G2gWorld,
    target_name: String,
) {
    let (_, _, mock) = mock_for(world, &target_name);
    let requests = mock.requests().await;
    assert_eq!(
        requests
            .iter()
            .filter(|request| is_discovery_request(request))
            .count(),
        1,
        "managed agent '{target_name}' should receive one agent card fetch: {requests:?}; caller_status={:?}; caller_body={:?}",
        world.response_status,
        world.response_body
    );
}

#[then(expr = "managed agent {string} received the forwarded message with no caller identity")]
pub async fn actor_received_the_forwarded_message_with_no_caller_identity(
    world: &mut G2gWorld,
    target_name: String,
) {
    use crate::bdd_support::json_rpc::{
        AGENT_IDENTITY_BINDING_EXTENSION_URI, AGENT_IDENTITY_CREDENTIAL_EXTENSION_URI, AGENT_IDENTITY_EXTENSION_URI,
    };
    let messages = forwarded_messages_for(world, &target_name).await;
    assert_eq!(messages.len(), 1, "managed agent '{target_name}' should receive one forwarded message: {messages:?}");
    let body = messages[0].json_body();
    for uri in
        [AGENT_IDENTITY_EXTENSION_URI, AGENT_IDENTITY_BINDING_EXTENSION_URI, AGENT_IDENTITY_CREDENTIAL_EXTENSION_URI]
    {
        let pointer = format!("/params/message/metadata/{}", uri.replace('/', "~1"));
        assert!(
            body.pointer(&pointer)
                .is_none(),
            "managed agent '{target_name}' should receive no caller identity proof '{uri}', got body: {body}"
        );
    }
}

#[then(expr = "managed agent {string} received one forwarded message")]
pub async fn actor_received_one_forwarded_message(
    world: &mut G2gWorld,
    target_name: String,
) {
    let messages = forwarded_messages_for(world, &target_name).await;
    assert_eq!(
        messages.len(),
        1,
        "target collaborator '{target_name}' should receive one forwarded message (discovery card fetches excluded): {messages:?}; caller_status={:?}; caller_body={:?}",
        world.response_status,
        world.response_body
    );
}

#[then(expr = "non-A2A managed agent {string} received text {string}")]
pub async fn non_a2a_managed_agent_received_text(
    world: &mut G2gWorld,
    agent_name: String,
    expected_text: String,
) {
    let (_, _, mock) = mock_for(world, &agent_name);
    let requests = mock.requests().await;
    crate::bdd_support::assertions::assert_direct_line_activity_text(&requests, &agent_name, &expected_text);
}

#[then(regex = r#"^managed agent "([^"]+)" did not receive a forwarded message$"#)]
pub async fn actor_did_not_receive_forwarded_message(
    world: &mut G2gWorld,
    target_name: String,
) {
    let messages = forwarded_messages_for(world, &target_name).await;
    assert!(
        messages.is_empty(),
        "target collaborator '{target_name}' should not receive any forwarded message (discovery card fetches excluded), got {}: {messages:?}; caller_status={:?}; caller_body={:?}",
        messages.len(),
        world.response_status,
        world.response_body
    );
}

/// A surface policy reads the Target's agent card before it decides, so a refused
/// request leaves that read on the server; only a forwarded MCP request counts.
#[then(regex = r#"^MCP server "([^"]+)" did not receive a forwarded MCP request$"#)]
pub async fn mcp_server_did_not_receive_forwarded_request(
    world: &mut G2gWorld,
    target_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::McpServer);
    let messages = forwarded_messages_for(world, &target_name).await;
    assert!(
        messages.is_empty(),
        "MCP server '{target_name}' should not receive a forwarded MCP request (agent card reads excluded), got {}: {messages:?}",
        messages.len()
    );
}

#[then(regex = r"^the ping from gateway (\d+) to gateway (\d+) succeeds$")]
pub async fn ping_succeeds(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    let success = world
        .ping_results
        .get(&(from_gw, to_gw))
        .copied()
        .unwrap_or_else(|| panic!("no ping recorded from gateway {from_gw} to gateway {to_gw}"));
    assert!(success, "ping from gateway {from_gw} to gateway {to_gw} did not succeed");
}

#[then(regex = r#"^gateway (\d+) waited for the mediator to admit its DIDs "([^"]+)"$"#)]
pub async fn gateway_waited_for_mediator_access(
    world: &mut G2gWorld,
    gw_index: usize,
    roles: String,
) {
    let expected: Vec<String> = roles
        .split(',')
        .map(|role| role.trim().to_string())
        .collect();
    let waited = world
        .harness()
        .mediator_access_pauses
        .get(&gw_index)
        .unwrap_or_else(|| panic!("gateway {gw_index} did not pause for mediator access"));
    assert_eq!(waited, &expected, "the DIDs gateway {gw_index} waited for");
}

/// How long a Remote record may take to gain an issuer DID after a restart:
/// the exchange runs in the background once the pairing listener registers.
const ISSUER_RECONCILIATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

#[then(regex = r"^gateway (\d+) has recorded gateway (\d+)'s gateway DID as the issuer DID of gateway (\d+)$")]
pub async fn gateway_recorded_peer_gateway_did_as_issuer_did(
    world: &mut G2gWorld,
    gw_index: usize,
    peer_gw: usize,
    record_of_gw: usize,
) {
    assert_eq!(peer_gw, record_of_gw, "the recorded issuer DID is compared with the same peer gateway's own DID");
    let expected = world
        .self_gateway_did(peer_gw)
        .to_string();
    let record = match world
        .remote_gateway_records
        .get(&gw_index)
    {
        // The operator's own read is the observation under test.
        Some(records) => {
            let remote_id = world
                .harness()
                .remote_id(gw_index, peer_gw)
                .unwrap_or_else(|| panic!("gateway {gw_index} holds no Remote record for gateway {peer_gw}"));
            records
                .iter()
                .find(|record| record.id == remote_id)
                .cloned()
                .unwrap_or_else(|| {
                    panic!("gateway {gw_index}'s Remote gateway records do not include gateway {peer_gw}: {records:?}")
                })
        }
        None => {
            world
                .wait_for_recorded_issuer_did(gw_index, peer_gw, ISSUER_RECONCILIATION_TIMEOUT)
                .await
        }
    };
    assert_eq!(
        record.issuer_did.as_deref(),
        Some(expected.as_str()),
        "gateway {gw_index} should record gateway {peer_gw}'s gateway DID {expected} as its issuer DID; observed record: {record:?}"
    );
}

#[then(regex = r"^the issuer DID reported by gateway (\d+) equals gateway (\d+)'s gateway DID$")]
pub async fn reported_issuer_did_equals_peer_gateway_did(
    world: &mut G2gWorld,
    reporting_gw: usize,
    peer_gw: usize,
) {
    assert_eq!(reporting_gw, peer_gw, "the reported issuer DID is compared with the reporting gateway's own DID");
    let (requested_gw, reported) = world
        .issuer_request_result
        .clone()
        .expect("a When must request an issuer DID before this Then");
    assert_eq!(
        requested_gw, reporting_gw,
        "the issuer DID was requested from gateway {requested_gw}, not {reporting_gw}"
    );
    let expected = world.self_gateway_did(peer_gw);
    assert_eq!(
        reported, expected,
        "gateway {reporting_gw} reported issuer DID {reported}, expected its gateway DID {expected}"
    );
}

#[then(expr = "the MCP response tool catalog includes a tool named {string}")]
pub async fn mcp_response_lists_tool(
    world: &mut G2gWorld,
    expected_name: String,
) {
    let body = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    let sent_body = world
        .sent_body
        .as_ref()
        .expect("a When must record the sent body before this Then");
    assert_json_rpc_id_matches_request_body(body, sent_body, "MCP tool catalog response");
    assert_mcp_tool_catalog_includes(body, &expected_name);
}

#[then(expr = "the MCP surface returns MCP server {string} tool catalog unchanged")]
pub async fn mcp_surface_returns_tool_catalog_unchanged(
    world: &mut G2gWorld,
    target_name: String,
) {
    let request = last_request_for(world, &target_name).await;
    let expected = expected_response_for_request(world, &target_name, &request);
    let tools = expected
        .pointer("/result/tools")
        .and_then(|tools| tools.as_array())
        .unwrap_or_else(|| panic!("MCP server '{target_name}' configured response should include result.tools"));
    assert!(
        tools.len() >= 2,
        "MCP server '{target_name}' tool catalog should include at least two tools, got {}",
        expected
    );
    assert_json_bodies_equal(
        response_body(world)
            .get("jsonrpc")
            .unwrap_or(&Value::Null),
        expected
            .get("jsonrpc")
            .unwrap_or(&Value::Null),
        &format!("MCP server '{target_name}' tool catalog JSON-RPC version"),
    );
    assert_json_bodies_equal(
        response_body(world)
            .get("id")
            .unwrap_or(&Value::Null),
        expected
            .get("id")
            .unwrap_or(&Value::Null),
        &format!("MCP server '{target_name}' tool catalog response id"),
    );
    assert_json_bodies_equal(
        response_body(world)
            .pointer("/result/tools")
            .unwrap_or(&Value::Null),
        expected
            .pointer("/result/tools")
            .unwrap_or(&Value::Null),
        &format!("MCP server '{target_name}' tool catalog tools"),
    );
}

#[then(expr = "MCP server {string} received forwarded MCP field {string} unchanged")]
pub async fn mcp_server_received_forwarded_field_unchanged(
    world: &mut G2gWorld,
    target_name: String,
    field: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&target_name, TargetActorKind::McpServer);
    let sent = world
        .sent_body
        .as_ref()
        .expect("a When must record the sent body before this Then");
    let request = last_request_for(world, &target_name).await;
    assert_json_field_matches(
        &request.json_body(),
        sent,
        &field,
        &format!("MCP server '{target_name}' forwarded MCP request"),
    );
}

#[then(expr = "the MCP conformance suite passes")]
pub async fn mcp_conformance_suite_passes(world: &mut G2gWorld) {
    let run = world
        .conformance_run
        .as_ref()
        .expect("a When must run the MCP conformance suite before this Then");
    if !run.passed {
        let lines = run
            .output
            .lines()
            .collect::<Vec<_>>();
        let tail = lines[lines.len().saturating_sub(60)..].join("\n");
        panic!("the MCP conformance suite failed:\n{tail}");
    }
}

#[then(expr = "the response status is {int}")]
pub async fn response_status_is(
    world: &mut G2gWorld,
    expected: u16,
) {
    let actual = world
        .response_status
        .expect("a When must record the response status before this Then");
    assert_eq!(
        actual, expected,
        "unexpected response status; body={:?}; content_type={:?}",
        world.response_body, world.response_content_type
    );
}

#[then(expr = "the response reason is {string}")]
pub async fn response_reason_is(
    world: &mut G2gWorld,
    expected: String,
) {
    let body = response_body(world);
    let reason = body
        .get("reason")
        .or_else(|| body.pointer("/error/data/reason"));
    assert_eq!(
        reason.and_then(Value::as_str),
        Some(expected.as_str()),
        "expected reason {expected:?} in the caller response, got {body}"
    );
}

#[then(expr = "the agent card points callers at gateway {int} surface {string}")]
pub async fn agent_card_points_callers_at_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    let (_gw, surface_id) = world.surface(&surface_name);
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let body = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    assert_eq!(
        body.get("url")
            .and_then(Value::as_str),
        Some(format!("http://localhost:{port}/{surface_id}").as_str()),
        "agent card should point at gateway {gw_index} surface '{surface_name}': {body}"
    );
}

#[then(regex = r#"^gateway (\d+) shows the gateway it accepted last as failed with "([^"]+)"$"#)]
pub async fn accepted_gateway_failed_with(
    world: &mut G2gWorld,
    gw_index: usize,
    description: String,
) {
    let gateway_id = world
        .accepted_gateway_id
        .clone()
        .expect("a When must accept an invitation before this Then");
    let gateway = world
        .harness()
        .gw(gw_index)
        .admin
        .wait_for_gateway_status(
            &gateway_id,
            crate::bdd_support::admin_client::GatewayStatus::Failed,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap_or_else(|error| panic!("gateway {gw_index} never marked {gateway_id} failed: {error:#}"));
    assert_eq!(gateway.description, description);
}

#[then(regex = r"^gateway (\d+) no longer lists the gateway it accepted last$")]
pub async fn accepted_gateway_is_no_longer_listed(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    let gateway_id = world
        .accepted_gateway_id
        .clone()
        .expect("a When must accept an invitation before this Then");
    let status = world
        .response_status
        .expect("a When must delete the gateway before this Then");
    assert!((200..300).contains(&status), "delete refused: {status} {:?}", world.response_body);
    let remaining = world
        .harness()
        .gw(gw_index)
        .admin
        .list_gateways()
        .await
        .expect("list gateways");
    assert!(
        remaining
            .iter()
            .all(|gateway| gateway.id != gateway_id),
        "gateway {gateway_id} is still listed"
    );
}

#[then(expr = "the response says {string}")]
pub async fn response_says(
    world: &mut G2gWorld,
    expected: String,
) {
    let text = response_as_received(world);
    assert!(text.contains(&expected), "response {text:?} does not contain {expected:?}");
}

#[then(expr = "the response does not say {string}")]
pub async fn response_does_not_say(
    world: &mut G2gWorld,
    unexpected: String,
) {
    let text = response_as_received(world);
    assert!(!text.contains(&unexpected), "response {text:?} contains {unexpected:?}");
}

/// The response body as the step that sent the request decoded it, followed by
/// the body text exactly as it arrived when that step kept it, so a line the
/// decoding drops, such as an event-stream comment, is still read.
fn response_as_received(world: &G2gWorld) -> String {
    let body = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    let decoded = match body {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    match world.response_text.as_deref() {
        Some(received) => format!("{decoded}\n{received}"),
        None => decoded,
    }
}

#[then(expr = "the A2A response result contains text from non-A2A managed agent {string}")]
pub async fn a2a_response_result_contains_text_from_non_a2a_managed_agent(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let (_, surface_id) = world.target(&agent_name);
    let reply = crate::harness::multi_gateway::direct_line_reply_text(&surface_id);
    crate::bdd_support::assertions::assert_a2a_result_text_from_non_a2a_managed_agent(
        response_body(world),
        &agent_name,
        &reply,
    );
}

#[then(expr = "the caller receives no result from MCP server {string}")]
pub async fn caller_receives_no_mcp_result(
    world: &mut G2gWorld,
    server: String,
) {
    let body = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    let text = match body {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    assert!(
        !text.contains("\"result\""),
        "the caller should receive no result from MCP server {server:?}, got {text:?}"
    );
}

/// The `detail` of the problem the caller was answered with, compared whole, so a
/// detail that only contains the text does not pass.
#[then(expr = "the response detail is {string}")]
pub async fn response_detail_is(
    world: &mut G2gWorld,
    expected: String,
) {
    let body = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    let problem = match body {
        Value::String(text) => serde_json::from_str(text).unwrap_or(Value::Null),
        other => other.clone(),
    };
    assert_eq!(problem["detail"].as_str(), Some(expected.as_str()), "response body {body}");
}

#[then(expr = "the agent card url points to gateway {int} surface {string}")]
pub async fn agent_card_url_points_to_gateway_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    let (surface_gw, surface_id) = world.surface(&surface_name);
    assert_eq!(surface_gw, gw_index, "surface '{surface_name}' is on gateway {surface_gw}");
    let route = world
        .surface_spec(gw_index, &surface_id)
        .route
        .clone();
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let card = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    assert_eq!(card["url"].as_str(), Some(format!("http://localhost:{port}{route}").as_str()), "card {card}");
}

#[then(expr = "the response to the caller carried header {string}")]
pub async fn response_to_caller_carried_header(
    world: &mut G2gWorld,
    header: String,
) {
    assert!(
        world
            .response_headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case(&header)),
        "the caller's response must carry header '{header}'; headers: {:?}",
        world.response_headers
    );
}

#[then(expr = "the response to the caller did not carry header {string}")]
pub async fn response_to_caller_did_not_carry_header(
    world: &mut G2gWorld,
    header: String,
) {
    assert_header_absent(&world.response_headers, &header, "the caller's response");
}

fn refused_by_target(event: &Value) -> bool {
    event["event"]["request_rejected"]["target_auth"]["outcome"] == "refused_by_target"
}

#[then(expr = "the VP Audit Log of gateway {int} records the Target credential as refused by the target")]
pub async fn vp_audit_log_records_target_credential_refused_by_target(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| {
            refused_by_target(event) && event["event"]["request_rejected"]["target_auth"]["upstream_status"] == 401
        })
        .await
        .unwrap_or_else(|error| panic!("read the VP Audit Log of gateway {gateway}: {error:#}"));
    assert!(found, "gateway {gateway} recorded no Target credential refused by the target: {events:?}");
}

#[then(expr = "the VP Audit Log of gateway {int} records no response policy decision")]
pub async fn vp_audit_log_records_no_response_policy_decision(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let (found, events) = world
        .harness()
        .gw(gateway)
        .admin
        .wait_for_audit_event(|event| event["event"]["policy_decision"]["scope"] == "response")
        .await
        .unwrap_or_else(|error| panic!("read the VP Audit Log of gateway {gateway}: {error:#}"));
    assert!(!found, "gateway {gateway} recorded a response policy decision: {events:?}");
}

#[then(expr = "the VP Audit Log of gateway {int} records no Target credential refused by the target")]
pub async fn vp_audit_log_records_no_target_credential_refused_by_target(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let events = world
        .harness()
        .gw(gateway)
        .admin
        .read_audit_events()
        .await
        .unwrap_or_else(|error| panic!("read the VP Audit Log of gateway {gateway}: {error:#}"));
    assert!(
        !events
            .iter()
            .any(refused_by_target),
        "gateway {gateway} recorded a Target credential refused by the target: {events:?}"
    );
}

#[then(regex = r"^all (\d+) responses have status (\d+)$")]
pub async fn all_concurrent_responses_have_status(
    world: &mut G2gWorld,
    expected_count: usize,
    expected_status: u16,
) {
    assert_eq!(
        world
            .concurrent_responses
            .len(),
        expected_count,
        "expected {expected_count} concurrent responses, got {}",
        world
            .concurrent_responses
            .len()
    );
    let mismatches: Vec<String> = world
        .concurrent_responses
        .iter()
        .filter(|response| response.status != expected_status)
        .map(|response| {
            format!(
                "request id {} returned status {} with content type {:?} and body {}",
                json_rpc_id_key(&response.request_id),
                response.status,
                response.content_type,
                response.body
            )
        })
        .collect();
    assert!(mismatches.is_empty(), "unexpected concurrent response status values: {}", mismatches.join("; "));
}

#[then(regex = r"^each MCP response matches the request that produced it$")]
pub async fn each_mcp_response_matches_request(world: &mut G2gWorld) {
    let expected_ids: BTreeSet<String> = world
        .concurrent_requests
        .iter()
        .map(|request| {
            json_rpc_id_key(
                request
                    .get("id")
                    .unwrap_or(&Value::Null),
            )
        })
        .collect();
    assert_eq!(
        expected_ids.len(),
        world
            .concurrent_requests
            .len(),
        "concurrent requests should have unique JSON-RPC ids"
    );

    let actual_ids: BTreeSet<String> = world
        .concurrent_responses
        .iter()
        .map(|response| {
            let actual_id = response
                .body
                .get("id")
                .unwrap_or(&Value::Null);
            assert_json_rpc_id_matches_request_body(
                &response.body,
                &serde_json::json!({ "id": response.request_id.clone() }),
                "concurrent MCP",
            );
            assert_eq!(
                response
                    .body
                    .get("result")
                    .and_then(|result| result.get("marker"))
                    .and_then(|marker| marker.as_str()),
                Some("g2g-echo"),
                "response for request id {} did not include the echo marker: {}",
                json_rpc_id_key(&response.request_id),
                response.body
            );
            json_rpc_id_key(actual_id)
        })
        .collect();

    assert_eq!(actual_ids, expected_ids, "response ids should exactly match request ids");
}

/// Waits for gateway `gw_index` to record the exchange of the caller's action on
/// `surface_name`, counted from the totals taken just before that action, then checks
/// whether its metrics count it as failed.
#[then(regex = r#"^the metrics of gateway (\d+) count (a|no) failed exchange on surface "([^"]+)"$"#)]
pub async fn surface_metrics_count_failures(
    world: &mut G2gWorld,
    gw_index: usize,
    quantity: String,
    surface_name: String,
) {
    let (_, surface_id) = world.surface(&surface_name);
    let before = world
        .surface_metrics_baseline
        .get(&(gw_index, surface_id.clone()))
        .copied()
        .unwrap_or_else(|| {
            panic!("gateway {gw_index} metrics of surface '{surface_name}' were not read before the caller's action")
        });
    let admin = world
        .harness()
        .gw(gw_index)
        .admin
        .clone();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let after = loop {
        let totals = admin
            .surface_metric_totals(&surface_id)
            .await
            .unwrap_or_else(|error| panic!("gateway {gw_index} metrics of surface '{surface_name}': {error:#}"));
        if totals.count > before.count || tokio::time::Instant::now() >= deadline {
            break totals;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert!(
        after.count > before.count,
        "gateway {gw_index} recorded no exchange on surface '{surface_name}' after the action ({before:?})"
    );
    let failed = after
        .failed
        .saturating_sub(before.failed);
    match quantity.as_str() {
        "a" => assert!(
            failed > 0,
            "gateway {gw_index} should count the exchange on surface '{surface_name}' as failed: {before:?} then {after:?}"
        ),
        _ => assert_eq!(
            failed, 0,
            "gateway {gw_index} should count no failed exchange on surface '{surface_name}': {before:?} then {after:?}"
        ),
    }
}

#[then(expr = "the response content type is {string}")]
pub async fn response_content_type_is(
    world: &mut G2gWorld,
    expected: String,
) {
    assert_content_type_starts_with(
        world
            .response_content_type
            .as_deref(),
        &expected,
    );
}

#[then(expr = "the MCP response preserves MCP server {string} field {string}")]
pub async fn mcp_response_preserves_target_field(
    world: &mut G2gWorld,
    target_name: String,
    field: String,
) {
    let request = last_request_for(world, &target_name).await;
    let expected = expected_response_for_request(world, &target_name, &request);
    assert_mcp_response_preserves_field(
        response_body(world),
        &expected,
        &field,
        &format!("MCP server '{target_name}'"),
    );
}

#[then(expr = "the MCP response id matches the request id")]
pub async fn mcp_response_id_matches_request(world: &mut G2gWorld) {
    let sent = world
        .sent_body
        .as_ref()
        .expect("a When must record the sent body before this Then");
    assert_json_rpc_id_matches_request_body(response_body(world), sent, "caller MCP request");
}

#[then(expr = "the MCP response is a JSON-RPC error with code {int}")]
pub async fn mcp_response_is_json_rpc_error(
    world: &mut G2gWorld,
    expected_code: i64,
) {
    assert_json_rpc_error_code(response_body(world), expected_code);
}

#[then(expr = "the MCP unsupported-version error requests {string} and supports only {string}")]
pub async fn mcp_unsupported_version_error_has_exact_versions(
    world: &mut G2gWorld,
    requested: String,
    supported: String,
) {
    let supported: Vec<McpVersion> = supported
        .split(", ")
        .map(McpVersion::from)
        .collect();
    assert_mcp_unsupported_version_error(response_body(world), &McpVersion::from(requested.as_str()), &supported);
}

#[then(expr = "the response arrives in under {int} seconds")]
pub async fn response_arrives_within(
    world: &mut G2gWorld,
    seconds: u64,
) {
    let elapsed = world
        .response_elapsed
        .expect("the caller sent no request through a surface");
    assert!(elapsed < std::time::Duration::from_secs(seconds), "the response took {elapsed:?}");
}

#[then(expr = "the A2A response result matches managed agent {string} response result")]
#[then(expr = "the MCP response result matches MCP server {string} response result")]
pub async fn response_result_matches_target(
    world: &mut G2gWorld,
    target_name: String,
) {
    let forwarded_request = last_request_for(world, &target_name).await;
    let actual = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    let expected = expected_response_for_target(world, &target_name);

    assert_json_rpc_id_matches_request_body(
        actual,
        &forwarded_request.json_body(),
        &format!("response for target '{target_name}'"),
    );
    assert_json_rpc_result_matches_response(actual, expected, &target_name);
}

#[then(expr = "each Legacy SSE reply answers its own request with MCP server {string} response result")]
pub async fn each_legacy_sse_reply_answers_its_request(
    world: &mut G2gWorld,
    target_name: String,
) {
    assert!(
        !world
            .legacy_sse_exchange
            .is_empty(),
        "a When must send requests over a Legacy SSE session before this Then"
    );
    let expected = expected_response_for_target(world, &target_name);
    for (request, reply) in &world.legacy_sse_exchange {
        let reply = reply
            .as_ref()
            .unwrap_or_else(|| panic!("no Legacy SSE reply answered request {request}"));
        assert_json_rpc_id_matches_request_body(reply, request, "Legacy SSE reply");
        assert_json_rpc_result_matches_response(reply, expected, &target_name);
    }
}

#[then(regex = r#"^the MCP response includes fabric gateway DID metadata for MCP server "([^"]+)"$"#)]
pub async fn response_includes_fabric_gateway_did_metadata_for_target(
    world: &mut G2gWorld,
    target_name: String,
) {
    let body = world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then");
    let metadata = body
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|value| value.as_object())
        .expect("response body must include an object result._meta field");
    let gateway_did_value = metadata
        .get(FABRIC_GATEWAY_DID_META_KEY)
        .expect("response result._meta must include fabric gateway DID metadata");
    // The DID may be a single string (GW2 only) or an array (GW1 appended)
    let gateway_did = gateway_did_value
        .as_str()
        .or_else(|| {
            gateway_did_value
                .as_array()
                .and_then(|arr| arr.last())
                .and_then(|v| v.as_str())
        })
        .expect("fabric gateway DID metadata must be a string or array of strings");
    let (gw_index, _) = world.target(&target_name);
    let expected_gateway_did = world.self_gateway_did(gw_index);

    assert_eq!(
        gateway_did, expected_gateway_did,
        "fabric gateway DID metadata should identify the responding gateway for target '{target_name}'"
    );
}

fn expected_response_for_target<'a>(
    world: &'a G2gWorld,
    target_name: &str,
) -> &'a serde_json::Value {
    let (gw_index, surface_id) = world.target(target_name);
    world
        .topology
        .plans
        .get(&gw_index)
        .unwrap_or_else(|| panic!("no gateway plan for gateway {gw_index}"))
        .mock_responses
        .get(&surface_id)
        .unwrap_or_else(|| {
            panic!("no mock response for target actor '{target_name}' on gateway {gw_index} surface '{surface_id}'")
        })
}

fn response_body(world: &G2gWorld) -> &Value {
    world
        .response_body
        .as_ref()
        .expect("a When must record the response body before this Then")
}

fn expected_response_for_request(
    world: &G2gWorld,
    target_name: &str,
    request: &crate::bdd_support::mock_server::ReceivedRequest,
) -> Value {
    let mut expected = expected_response_for_target(world, target_name).clone();
    let body = request.json_body();
    if let (Some(request_id), Some(expected_object)) = (body.get("id"), expected.as_object_mut())
        && expected_object.contains_key("id")
    {
        expected_object.insert("id".to_string(), request_id.clone());
    }
    expected
}

#[then(regex = r"^gateway (\d+) and gateway (\d+) see each other as Active$")]
pub async fn gateways_see_each_other_as_active(
    world: &mut G2gWorld,
    first: usize,
    second: usize,
) {
    for (viewer, peer) in [(first, second), (second, first)] {
        let remote = only_remote_gateway(world, viewer, peer).await;
        assert_eq!(
            remote.status,
            crate::bdd_support::admin_client::GatewayStatus::Active,
            "gateway {viewer}'s record of gateway {peer}"
        );
    }
}

#[then(regex = r#"^gateway (\d+) reaches gateway (\d+) through mediator "([^"]+)"$"#)]
pub async fn gateway_reaches_gateway_through_mediator(
    world: &mut G2gWorld,
    viewer: usize,
    peer: usize,
    mediator_alias: String,
) {
    let owner = world
        .topology
        .gateway_mediator_alias
        .iter()
        .find(|(_, alias)| **alias == mediator_alias)
        .map(|(gateway, _)| *gateway)
        .unwrap_or_else(|| panic!("no gateway uses mediator '{mediator_alias}'"));
    let expected = mediator_authority(
        world
            .harness()
            .mediator_of(owner),
    );
    let remote = only_remote_gateway(world, viewer, peer).await;
    let peer_did = remote
        .did
        .unwrap_or_else(|| panic!("gateway {viewer}'s record of gateway {peer} has no DID"));
    let service_uri = peer_did_service_uri(&peer_did);

    assert_eq!(
        endpoint_authority(&service_uri),
        expected,
        "gateway {peer}'s DID {peer_did} should name mediator '{mediator_alias}'"
    );
}

async fn only_remote_gateway(
    world: &G2gWorld,
    viewer: usize,
    peer: usize,
) -> crate::bdd_support::admin_client::GatewayRecord {
    let mut remotes = world
        .harness()
        .gw(viewer)
        .admin
        .remote_gateways()
        .await
        .expect("list remote gateways");
    assert_eq!(remotes.len(), 1, "gateway {viewer} should know only gateway {peer}");
    remotes.remove(0)
}

fn mediator_authority(mediator: &dyn crate::bdd_support::mediator::Mediator) -> (String, u16) {
    let uri = mediator
        .did_document()
        .and_then(|doc| {
            doc.get("service")?
                .as_array()
                .cloned()
        })
        .into_iter()
        .flatten()
        .find_map(|service| {
            let endpoints = service.get("serviceEndpoint")?;
            let candidates: Vec<Value> = match endpoints {
                Value::Array(entries) => entries.clone(),
                other => vec![other.clone()],
            };
            candidates
                .into_iter()
                .find_map(|endpoint| {
                    let uri = match &endpoint {
                        Value::String(uri) => uri.clone(),
                        other => other
                            .get("uri")?
                            .as_str()?
                            .to_string(),
                    };
                    uri.starts_with("http")
                        .then_some(uri)
                })
        })
        .unwrap_or_else(|| panic!("mediator {} has no HTTP endpoint in its DID document", mediator.did()));
    endpoint_authority(&uri)
}

fn endpoint_authority(uri: &str) -> (String, u16) {
    let url = url::Url::parse(uri).unwrap_or_else(|e| panic!("invalid endpoint {uri}: {e}"));
    (
        url.host_str()
            .expect("endpoint host")
            .to_ascii_lowercase(),
        url.port_or_known_default()
            .expect("endpoint port"),
    )
}

/// The `DIDCommMessaging` service URI encoded in a `did:peer:2` DID.
fn peer_did_service_uri(did: &str) -> String {
    let encoded = did
        .strip_prefix("did:peer:2.")
        .unwrap_or_else(|| panic!("{did} is not a did:peer:2 DID; run with FABRIC_BDD_DID_METHOD=peer"))
        .split('.')
        .find_map(|element| element.strip_prefix('S'))
        .unwrap_or_else(|| panic!("{did} has no service"));
    let service: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.trim_end_matches('='))
            .expect("decode did:peer service"),
    )
    .expect("parse did:peer service");
    let endpoint = service
        .get("s")
        .expect("did:peer service endpoint");
    match endpoint {
        Value::String(uri) => uri.clone(),
        other => other
            .get("uri")
            .and_then(Value::as_str)
            .expect("did:peer service uri")
            .to_string(),
    }
}

#[then("the Connection Point is served without its secret")]
pub async fn the_connection_point_is_served_without_its_secret(world: &mut G2gWorld) {
    let (id, secret) = world
        .connection_point_with_secret
        .clone()
        .expect("a step must have given the gateway a Connection Point");
    assert_eq!(
        world
            .connection_point_reads
            .len(),
        2,
        "the list and the single read were both made"
    );
    for read in &world.connection_point_reads {
        assert_eq!(read.status, 200, "{}", read.body);
        let body = read.body.to_string();
        assert!(body.contains(&id), "the response names the Connection Point: {body}");
        assert!(!body.contains("\"secret\""), "the response has a secret field: {body}");
        assert!(!body.contains(&secret), "the response carries the secret value: {body}");
    }
}
