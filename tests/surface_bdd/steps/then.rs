use std::collections::HashMap;

use base64::Engine as _;
use cucumber::then;

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::assertions::{
    assert_content_type_contains, assert_json_bodies_equal, assert_json_body_mentions, assert_json_field_absent,
    assert_json_field_matches, assert_json_rpc_error_code, assert_json_rpc_id_matches_request_body,
    assert_json_string_field_equals, assert_mcp_method, assert_mcp_response_preserves_field,
    assert_mcp_response_result_matches_body, assert_mcp_tool_catalog_excludes, assert_mcp_tool_catalog_includes,
    assert_mcp_unsupported_version_error, assert_response_status, assert_status_with_body, mcp_tool_catalog,
};
use crate::bdd_support::collaborators::{
    assert_called_exactly_once, assert_header_absent as assert_collaborator_header_absent,
    assert_header_value as assert_collaborator_header_value, assert_json_request_body,
    assert_request_content_type_starts_with,
};
use crate::bdd_support::json_rpc::McpVersion;

use crate::world::{ObservedTarget, SurfaceWorld, identity_schema_has_field};

const HEADER_METADATA_URI: &str = "https://fabric.affinidi.io/extensions/header-metadata/v1";

fn get_sent_body(world: &SurfaceWorld) -> &serde_json::Value {
    world
        .sent_body
        .as_ref()
        .expect("sent_body must be set")
}

pub(crate) fn get_observed_target_requests<'a>(
    target: &'a ObservedTarget,
    context: &str,
) -> &'a [crate::bdd_support::mock_server::ReceivedRequest] {
    target
        .observations
        .as_ref()
        .unwrap_or_else(|| panic!("{context}.observations must be set"))
        .requests
        .as_slice()
}

fn get_observed_target_request<'a>(
    target: &'a ObservedTarget,
    context: &str,
) -> &'a crate::bdd_support::mock_server::ReceivedRequest {
    assert_called_exactly_once(get_observed_target_requests(target, context), context)
}

pub(crate) fn get_observed_target_for_actor<'a>(
    world: &'a SurfaceWorld,
    actor_name: &str,
    expected_kind: TargetActorKind,
) -> &'a ObservedTarget {
    world
        .actors
        .expect_target_kind(actor_name, expected_kind);
    let collaborator_key = world
        .actors
        .target_collaborator_key(actor_name);
    world.collaborator_target(collaborator_key)
}

pub(crate) fn get_observed_request_for_actor<'a>(
    world: &'a SurfaceWorld,
    actor_name: &str,
    expected_kind: TargetActorKind,
) -> &'a crate::bdd_support::mock_server::ReceivedRequest {
    get_observed_target_request(
        get_observed_target_for_actor(world, actor_name, expected_kind),
        &format!("target actor '{}'", actor_name),
    )
}

fn assert_target_not_called(
    target: &ObservedTarget,
    context: &str,
) {
    let requests = get_observed_target_requests(target, context);
    assert!(
        requests.is_empty(),
        "{context} should not have been called, but received {} request(s): {requests:?}",
        requests.len()
    );
}

fn assert_target_only_discovery(
    target: &ObservedTarget,
    context: &str,
) {
    let requests = get_observed_target_requests(target, context);
    let business_requests: Vec<&crate::bdd_support::mock_server::ReceivedRequest> = requests
        .iter()
        .filter(|request| !is_agent_card_discovery(request))
        .collect();
    assert!(
        business_requests.is_empty(),
        "{context} should have received only the target Trust Check agent-card fetch, but also received {} business request(s): {business_requests:?}",
        business_requests.len()
    );
    assert!(
        requests
            .iter()
            .any(is_agent_card_discovery),
        "{context} should have received the target Trust Check agent-card fetch, but received no discovery request: {requests:?}"
    );
}

fn assert_target_no_discovery(
    target: &ObservedTarget,
    context: &str,
) {
    let discovery_requests: Vec<&crate::bdd_support::mock_server::ReceivedRequest> =
        get_observed_target_requests(target, context)
            .iter()
            .filter(|request| is_agent_card_discovery(request))
            .collect();
    assert!(
        discovery_requests.is_empty(),
        "{context} should have received no Trust Check agent-card fetch, but received {} discovery request(s): {discovery_requests:?}",
        discovery_requests.len()
    );
}

fn assert_target_received_one_forwarded_request(
    target: &ObservedTarget,
    context: &str,
) {
    let forwarded_requests: Vec<_> = get_observed_target_requests(target, context)
        .iter()
        .filter(|request| !is_agent_card_discovery(request))
        .cloned()
        .collect();
    assert_called_exactly_once(&forwarded_requests, context);
}

fn is_agent_card_discovery(request: &crate::bdd_support::mock_server::ReceivedRequest) -> bool {
    request
        .method
        .eq_ignore_ascii_case("GET")
        && (request
            .path_and_query
            .contains(".well-known/agent-card.json")
            || request
                .path_and_query
                .contains(".well-known/agent.json"))
}

fn assert_actor_not_called(
    world: &SurfaceWorld,
    actor_name: &str,
    expected_kind: TargetActorKind,
) {
    let target = get_observed_target_for_actor(world, actor_name, expected_kind);
    assert_target_not_called(target, actor_name);
}

fn assert_target_called_exactly_once(
    target: &ObservedTarget,
    context: &str,
) {
    assert_called_exactly_once(get_observed_target_requests(target, context), context);
}

fn get_caller_response(world: &SurfaceWorld) -> &crate::world::RecordedResponse {
    world
        .caller_response
        .as_ref()
        .expect("caller_response must be set")
}

pub(crate) fn get_admin_response(world: &SurfaceWorld) -> &crate::world::RecordedResponse {
    world
        .admin_response
        .as_ref()
        .expect("admin_response must be set")
}

fn get_surface_lookup_response(world: &SurfaceWorld) -> &crate::world::RecordedResponse {
    world
        .surface_lookup_response
        .as_ref()
        .expect("surface_lookup_response must be set")
}

fn get_tracked_surface_id<'a>(
    world: &'a SurfaceWorld,
    action: &str,
) -> &'a str {
    world
        .surface_under_test_id
        .as_deref()
        .or(world
            .created_surface_id
            .as_deref())
        .unwrap_or_else(|| panic!("surface id must be set before {}", action))
}

fn get_response_surface_id<'a>(
    body: &'a serde_json::Value,
    context: &str,
) -> &'a str {
    body.get("surface_id")
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("expected {} to include surface_id, got {}", context, body))
}

fn get_response_status_value(world: &SurfaceWorld) -> u16 {
    get_caller_response(world).status
}

fn get_response_headers_value(world: &SurfaceWorld) -> &HashMap<String, String> {
    &get_caller_response(world).headers
}

pub(crate) fn get_response_body_value(world: &SurfaceWorld) -> &serde_json::Value {
    &get_caller_response(world).body
}

#[then(expr = "MCP server {string} was not called")]
fn named_mcp_server_was_not_called(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    assert_actor_not_called(world, &actor_name, TargetActorKind::McpServer);
}

#[then(expr = "non-A2A managed agent {string} was not called")]
fn named_non_a2a_managed_agent_was_not_called(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    assert_actor_not_called(world, &agent_name, TargetActorKind::ManagedAgent);
}

#[then(expr = "non-A2A managed agent {string} received text {string}")]
fn named_non_a2a_managed_agent_received_text(
    world: &mut SurfaceWorld,
    agent_name: String,
    expected_text: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let requests = get_observed_target_requests(target, &agent_name);
    crate::bdd_support::assertions::assert_direct_line_activity_text(requests, &agent_name, &expected_text);
}

#[then(expr = "non-A2A managed agent {string} did not receive header {string}")]
fn named_non_a2a_managed_agent_did_not_receive_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let requests = get_observed_target_requests(target, &agent_name);
    assert!(!requests.is_empty(), "non-A2A managed agent '{agent_name}' received no request to inspect");
    for request in requests {
        assert_collaborator_header_absent(
            &request.headers,
            &header_name,
            &format!("non-A2A managed agent '{agent_name}'"),
        );
    }
}

#[then(expr = "the agent card describes A2A proxy {string}")]
fn agent_card_describes_a2a_proxy(
    world: &mut SurfaceWorld,
    proxy_name: String,
) {
    let response = get_caller_response(world);
    assert_eq!(
        response
            .body
            .get("name")
            .and_then(serde_json::Value::as_str),
        Some(proxy_name.as_str()),
        "agent card name should describe A2A proxy '{proxy_name}', got {}",
        response.body
    );
    assert!(
        response
            .body
            .get("description")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|description| description.contains(&proxy_name)),
        "agent card description should mention A2A proxy '{proxy_name}', got {}",
        response.body
    );
}

fn served_card_url(world: &mut SurfaceWorld) -> String {
    let response = get_caller_response(world);
    response
        .body
        .get("url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("agent card url must be present, got {}", response.body))
        .to_string()
}

#[then("the agent card points callers at the surface Access Point")]
fn agent_card_points_callers_at_the_access_point(world: &mut SurfaceWorld) {
    let url = served_card_url(world);
    let gateway_port = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .gateway_port;
    let route = world
        .surface_config
        .route
        .trim_end_matches('/');
    assert_eq!(
        url,
        format!("http://localhost:{gateway_port}{route}"),
        "agent card url should be the Access Point at route '{route}'"
    );
}

#[then(expr = "the agent card points callers at Transit Point {string}")]
fn agent_card_points_callers_at_transit_point(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    let url = served_card_url(world);
    let path = crate::steps::when::transit_point_path(world, &transit_point);
    let outbound_port = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .outbound_port;
    assert_eq!(
        url,
        format!("http://localhost:{outbound_port}{path}"),
        "agent card url should be Transit Point '{transit_point}'"
    );
}

#[then(expr = "the agent card url points to the surface Access Point")]
fn agent_card_url_points_to_surface_access_point(world: &mut SurfaceWorld) {
    let response = get_caller_response(world);
    let url = response
        .body
        .pointer("/supportedInterfaces/0/url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("agent card supportedInterfaces[0].url must be present, got {}", response.body));
    assert!(
        url.contains(&world.surface_config.route),
        "agent card url should include surface route '{}', got {url}",
        world.surface_config.route
    );
    assert!(url.ends_with("/rpc"), "agent card url should point to the A2A RPC endpoint, got {url}");
}

#[then(expr = "the A2A response result contains text from non-A2A managed agent {string}")]
fn a2a_response_result_contains_text_from_non_a2a_managed_agent(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    crate::bdd_support::assertions::assert_a2a_result_text_from_non_a2a_managed_agent(
        &get_caller_response(world).body,
        &agent_name,
        &agent_name,
    );
}

#[then(expr = "the A2A response id matches the request id")]
fn a2a_response_id_matches_request_id(world: &mut SurfaceWorld) {
    assert_json_rpc_id_matches_request_body(&get_caller_response(world).body, get_sent_body(world), "A2A proxy");
}

#[then(expr = "the A2A response is a JSON-RPC invalid params error")]
fn a2a_response_is_json_rpc_invalid_params_error(world: &mut SurfaceWorld) {
    assert_json_rpc_error_code(&get_caller_response(world).body, -32602);
}

#[then(expr = "the A2A response is a JSON-RPC method not found error")]
fn a2a_response_is_json_rpc_method_not_found_error(world: &mut SurfaceWorld) {
    assert_json_rpc_error_code(&get_caller_response(world).body, -32601);
}

#[then(expr = "the A2A response is a JSON-RPC Target timeout error")]
fn a2a_response_is_json_rpc_target_timeout_error(world: &mut SurfaceWorld) {
    let response = get_caller_response(world);
    assert_json_rpc_error_code(&response.body, -32021);
    assert_json_body_mentions(&response.body, "timed out", "A2A proxy timeout error");
}

#[then(expr = "the A2A response is a JSON-RPC error for a disabled A2A proxy")]
fn a2a_response_is_json_rpc_disabled_proxy_error(world: &mut SurfaceWorld) {
    let response = get_caller_response(world);
    assert_json_rpc_error_code(&response.body, -32020);
    assert_json_body_mentions(&response.body, "A2A proxy is disabled", "A2A proxy disabled error");
}

#[then("the A2A response is a JSON-RPC error for an A2A proxy outside the Direct Line service")]
fn a2a_response_is_json_rpc_off_service_proxy_error(world: &mut SurfaceWorld) {
    let response = get_caller_response(world);
    assert_json_rpc_error_code(&response.body, -32020);
    assert_json_body_mentions(
        &response.body,
        "A2A proxy target is not a Direct Line service host",
        "A2A proxy outside the Direct Line service error",
    );
}

#[then(expr = "managed agent {string} was not called")]
fn named_managed_agent_was_not_called(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    assert_actor_not_called(world, &actor_name, TargetActorKind::ManagedAgent);
}

#[then(expr = "external agent {string} was not called")]
fn named_external_agent_was_not_called(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    assert_actor_not_called(world, &actor_name, TargetActorKind::ExternalAgent);
}

#[then(expr = "external agent {string} received only the target Trust Check agent-card fetch")]
fn named_external_agent_received_only_discovery(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    let target = get_observed_target_for_actor(world, &actor_name, TargetActorKind::ExternalAgent);
    assert_target_only_discovery(target, &actor_name);
}

#[then(expr = "external agent {string} received no Trust Check agent-card fetch")]
fn named_external_agent_received_no_discovery(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    let target = get_observed_target_for_actor(world, &actor_name, TargetActorKind::ExternalAgent);
    assert_target_no_discovery(target, &actor_name);
}

#[then(expr = "external agent {string} received a forwarded request")]
fn named_external_agent_received_a_forwarded_request(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    let target = get_observed_target_for_actor(world, &actor_name, TargetActorKind::ExternalAgent);
    assert_target_received_one_forwarded_request(target, &format!("external agent '{actor_name}'"));
}

#[then(expr = "REST API {string} was not called")]
fn named_rest_api_was_not_called(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    assert_actor_not_called(world, &actor_name, TargetActorKind::RestApi);
}

#[then(expr = "REST API {string} received {string}")]
fn named_rest_api_received(
    world: &mut SurfaceWorld,
    actor_name: String,
    method_and_path: String,
) {
    let request = get_observed_request_for_actor(world, &actor_name, TargetActorKind::RestApi);
    let actual = format!("{} {}", request.method, request.path_and_query);
    assert_eq!(
        actual, method_and_path,
        "expected REST API '{}' to receive '{}', got '{}'",
        actor_name, method_and_path, actual
    );
}

#[then(expr = "REST API {string} received header {string} with value {string}")]
fn named_rest_api_received_header(
    world: &mut SurfaceWorld,
    actor_name: String,
    header_name: String,
    expected_value: String,
) {
    let request = get_observed_request_for_actor(world, &actor_name, TargetActorKind::RestApi);
    assert_collaborator_header_value(
        &request.headers,
        &header_name,
        &expected_value,
        &format!("REST API '{}'", actor_name),
    );
}

#[then(expr = "REST API {string} did not receive header {string}")]
fn named_rest_api_did_not_receive_header(
    world: &mut SurfaceWorld,
    actor_name: String,
    header_name: String,
) {
    let request = get_observed_request_for_actor(world, &actor_name, TargetActorKind::RestApi);
    assert_collaborator_header_absent(&request.headers, &header_name, &format!("REST API '{}'", actor_name));
}

#[then(expr = "managed agent {string} received a forwarded request")]
fn named_managed_agent_received_a_forwarded_request(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_target_called_exactly_once(target, &agent_name);
}

fn assert_actor_received_a2a_metadata_field(
    world: &SurfaceWorld,
    actor_name: &str,
    expected_kind: TargetActorKind,
    field: &str,
    expected_value: &str,
) {
    let request = get_observed_request_for_actor(world, actor_name, expected_kind);
    let body = request.json_body();
    let actual = body
        .pointer(&format!("/params/message/metadata/{}/{}", HEADER_METADATA_URI.replace('/', "~1"), field))
        .and_then(serde_json::Value::as_str);
    assert_eq!(
        actual,
        Some(expected_value),
        "{expected_kind:?} '{actor_name}' should receive A2A metadata field '{field}' with value '{expected_value}', got body {body}"
    );
}

#[then(expr = "managed agent {string} received A2A metadata field {string} with value {string}")]
fn named_managed_agent_received_a2a_metadata_field(
    world: &mut SurfaceWorld,
    agent_name: String,
    field: String,
    expected_value: String,
) {
    assert_actor_received_a2a_metadata_field(
        world,
        &agent_name,
        TargetActorKind::ManagedAgent,
        &field,
        &expected_value,
    );
}

#[then(expr = "external agent {string} received A2A metadata field {string} with value {string}")]
fn named_external_agent_received_a2a_metadata_field(
    world: &mut SurfaceWorld,
    agent_name: String,
    field: String,
    expected_value: String,
) {
    assert_actor_received_a2a_metadata_field(
        world,
        &agent_name,
        TargetActorKind::ExternalAgent,
        &field,
        &expected_value,
    );
}

#[then(expr = "managed agent {string} did not receive A2A metadata field {string}")]
fn named_managed_agent_did_not_receive_a2a_metadata_field(
    world: &mut SurfaceWorld,
    agent_name: String,
    field: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let body = request.json_body();
    let actual =
        body.pointer(&format!("/params/message/metadata/{}/{}", HEADER_METADATA_URI.replace('/', "~1"), field));
    assert!(
        actual.is_none(),
        "managed agent '{agent_name}' should not receive A2A metadata field '{field}', got body {body}"
    );
}

#[then(expr = "managed agent {string} received the forwarded request")]
fn named_managed_agent_received_forwarded_request(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let forwarded_requests: Vec<_> = get_observed_target_requests(target, &agent_name)
        .iter()
        .filter(|request| !is_agent_card_discovery(request))
        .cloned()
        .collect();
    let request = assert_called_exactly_once(&forwarded_requests, &format!("target actor '{}'", agent_name));

    let sent = get_sent_body(world);
    let forwarded = request.json_body();
    assert_eq!(
        sent, &forwarded,
        "managed agent '{}' body does not match sent body.\nSent: {}\nForwarded: {}",
        agent_name, sent, forwarded
    );
}

#[then(expr = "managed agent {string} received the forwarded path {string}")]
fn named_managed_agent_received_forwarded_path(
    world: &mut SurfaceWorld,
    agent_name: String,
    expected: String,
) {
    let actual = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent)
        .path_and_query
        .as_str();
    assert_eq!(
        actual, expected,
        "expected managed agent '{}' forwarded path/query '{}', got '{}'",
        agent_name, expected, actual
    );
}

#[then(expr = "managed agent {string} received the forwarded request with content type {string}")]
fn named_managed_agent_received_forwarded_content_type(
    world: &mut SurfaceWorld,
    agent_name: String,
    expected: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_request_content_type_starts_with(request, &expected, &format!("managed agent '{}'", agent_name));
}

#[then(expr = "managed agent {string} did not receive header {string}")]
fn named_managed_agent_did_not_receive_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_collaborator_header_absent(&request.headers, &header_name, &format!("managed agent '{}'", agent_name));
}

#[then(expr = "managed agent {string} received no header with value {string}")]
fn named_managed_agent_received_no_header_with_value(
    world: &mut SurfaceWorld,
    agent_name: String,
    value: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    for request in get_observed_target_requests(target, &agent_name) {
        assert!(
            !request
                .headers
                .values()
                .any(|received| received == &value),
            "managed agent '{agent_name}' received a header with value '{value}'; headers: {:?}",
            request.headers
        );
    }
}

/// The caller key the gateway derives for the caller whose token's `sub` is `subject` on the
/// surface under test: HKDF-SHA256 over the fixture's secret, with salt
/// `agent-gateway-caller-key-v2` and as info the surface id, the strategy's key source
/// (`jwks_uri:` and its JWKS URI), the audience claim, the sorted accepted audiences, `iss`,
/// `sub` and `subject`, each field after its 4-byte big-endian length and each audience after
/// its own; 32 bytes, base64url without padding.
fn expected_caller_key(
    world: &SurfaceWorld,
    subject: &str,
) -> String {
    fn length_prefixed(field: &[u8]) -> Vec<u8> {
        let mut prefixed = u32::try_from(field.len())
            .expect("a short field")
            .to_be_bytes()
            .to_vec();
        prefixed.extend_from_slice(field);
        prefixed
    }
    let secret = world
        .surface_config
        .caller_key
        .as_ref()
        .and_then(|caller_key| {
            caller_key
                .secret_value
                .as_deref()
        })
        .expect("the surface derives caller keys from a stored secret");
    let config = match &world
        .surface_config
        .source_auth
    {
        Some(crate::world::SurfaceSourceAuthConfig::JwtBearer(config)) => config,
        other => panic!("the surface must require JWT Bearer source authentication, got {other:?}"),
    };
    let mut audiences = config.audiences.clone();
    audiences.sort();
    audiences.dedup();
    let audiences: Vec<u8> = audiences
        .iter()
        .flat_map(|audience| length_prefixed(audience.as_bytes()))
        .collect();
    let surface_id = crate::steps::credential_save::surface_id(world);
    let key_source = format!("jwks_uri:{}", config.jwks_url);
    let audience_claim = config
        .audience_claim
        .as_deref()
        .unwrap_or("aud");
    let info: Vec<u8> = [
        surface_id.as_bytes(),
        key_source.as_bytes(),
        audience_claim.as_bytes(),
        &audiences,
        config.issuer.as_bytes(),
        b"sub",
        subject.as_bytes(),
    ]
    .into_iter()
    .flat_map(length_prefixed)
    .collect();
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"agent-gateway-caller-key-v2"), secret.as_bytes())
        .expand(&info, &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
}

#[then(expr = "managed agent {string} received the caller key of {string} in header {string} on every request")]
fn managed_agent_received_caller_key_on_every_request(
    world: &mut SurfaceWorld,
    agent_name: String,
    subject: String,
    header: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let forwarded: Vec<_> = get_observed_target_requests(target, &agent_name)
        .iter()
        .filter(|request| !is_agent_card_discovery(request))
        .collect();
    assert!(!forwarded.is_empty(), "managed agent '{agent_name}' received no request");
    let expected = expected_caller_key(world, &subject);
    for request in forwarded {
        assert_collaborator_header_value(
            &request.headers,
            &header,
            &expected,
            &format!("managed agent '{agent_name}'"),
        );
    }
}

#[then("the admin API response includes a surface id")]
fn admin_api_response_includes_surface_id(world: &mut SurfaceWorld) {
    let body = &get_admin_response(world).body;
    let surface_id = get_response_surface_id(body, "the admin API response");
    assert!(!surface_id.is_empty(), "expected admin API response to include a non-empty surface id, got {}", body);
}

#[then("the admin API response does not include a surface id")]
fn admin_api_response_does_not_include_surface_id(world: &mut SurfaceWorld) {
    let body = &get_admin_response(world).body;
    assert_json_field_absent(body, "surface_id", "admin API response");
}

#[then(expr = "the audit read response status is {int}")]
fn audit_read_response_status_is(
    world: &mut SurfaceWorld,
    expected: u16,
) {
    assert_response_status(Some(get_admin_response(world).status), expected);
}

#[then(expr = "permission {string} is granted")]
fn permission_is_granted(
    world: &mut SurfaceWorld,
    permission: String,
) {
    assert_permission(world, &permission, true);
}

#[then(expr = "permission {string} is denied")]
fn permission_is_denied(
    world: &mut SurfaceWorld,
    permission: String,
) {
    assert_permission(world, &permission, false);
}

fn assert_permission(
    world: &mut SurfaceWorld,
    permission: &str,
    expected: bool,
) {
    let body = &get_admin_response(world).body;
    let actual = body
        .get(permission)
        .and_then(|value| value.as_bool())
        .unwrap_or_else(|| panic!("permissions response should include boolean permission '{permission}', got {body}"));
    assert_eq!(actual, expected, "permission '{permission}' mismatch in {body}");
}

#[then("the VP Audit Log includes a policy decision")]
fn vp_audit_log_includes_policy_decision(world: &mut SurfaceWorld) {
    let events = audit_response_events(world, "VP Audit Log");
    assert!(
        events
            .iter()
            .any(|event| event
                .get("event")
                .and_then(|event| event.get("policy_decision"))
                .is_some()),
        "expected VP Audit Log policy decision, got {events:?}"
    );
}

#[then(expr = "the VP Audit Log includes the record with trace {string}")]
fn vp_audit_log_includes_the_record_with_trace(
    world: &mut SurfaceWorld,
    trace_id: String,
) {
    let events = audit_response_events(world, "VP Audit Log");
    assert!(
        events
            .iter()
            .any(|event| event["trace_id"] == serde_json::json!(trace_id)),
        "expected the VP Audit Log to include the record of trace '{trace_id}', got {events:?}"
    );
}

#[then("the audit read response says it did not reach the end of the history")]
fn audit_read_response_says_it_did_not_reach_the_end_of_the_history(world: &mut SurfaceWorld) {
    let body = &get_admin_response(world).body;
    assert_eq!(
        body["truncated"],
        serde_json::json!(true),
        "a read that could not reach the end of the history must say so, got {body}"
    );
}

#[then("the audit read response says it reached the end of the history")]
fn audit_read_response_says_it_reached_the_end_of_the_history(world: &mut SurfaceWorld) {
    let body = &get_admin_response(world).body;
    assert_eq!(body["truncated"], serde_json::json!(false), "the read reached the end of the history, got {body}");
}

#[then("the audit read response counts a record it could not read")]
fn audit_read_response_counts_a_record_it_could_not_read(world: &mut SurfaceWorld) {
    let body = &get_admin_response(world).body;
    let dropped = body["dropped_records"]
        .as_u64()
        .unwrap_or_else(|| panic!("the audit read response must count the records it could not read, got {body}"));
    assert!(dropped >= 1, "expected at least one record counted as unreadable, got {body}");
}

#[then("the VP Audit Log records that the request policy failed to evaluate")]
async fn vp_audit_log_records_request_policy_evaluation_failure(world: &mut SurfaceWorld) {
    expect_vp_audit_record(
        world,
        "a policy decision that could not be made because the policy failed to evaluate",
        |event| {
            let recorded = &event["event"]["policy_decision"];
            recorded["decision"] == "error" && recorded["deny_reason"] == "evaluation_error"
        },
    )
    .await;
}

/// The VP Audit Log once a record satisfies `matches`, or as last read when
/// none does within the wait. Whether one matched comes first.
async fn vp_audit_events_matching(
    world: &mut SurfaceWorld,
    matches: impl Fn(&serde_json::Value) -> bool,
) -> (bool, Vec<serde_json::Value>) {
    crate::steps::when::ensure_admin_session(world).await;
    world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .wait_for_audit_event(matches)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log must be readable: {error:#}"))
}

pub(crate) async fn expect_vp_audit_record(
    world: &mut SurfaceWorld,
    what: &str,
    matches: impl Fn(&serde_json::Value) -> bool,
) {
    let (found, events) = vp_audit_events_matching(world, matches).await;
    assert!(found, "expected {what}, got {events:?}");
}

/// The VP Audit Log once it holds the record of a marker request: a body that is no
/// JSON-RPC envelope, refused before the Target with `invalid_envelope`. Records reach
/// the log in the order they are made, so every record of an earlier request is in it.
pub(crate) async fn vp_audit_events_up_to_a_marker(world: &mut SurfaceWorld) -> Vec<serde_json::Value> {
    let port = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .gateway_port;
    let route = world
        .surface_config
        .route
        .clone();
    let marker = crate::bdd_support::caller::post_raw_path(port, &route, "{}", &[])
        .await
        .unwrap_or_else(|error| panic!("POST a body that is no JSON-RPC envelope: {error:#}"));
    assert_eq!(marker.status, 400, "the marker request must be refused before the Target");
    let (marked, events) =
        vp_audit_events_matching(world, |event| event["event"]["request_rejected"]["reason"] == "invalid_envelope")
            .await;
    assert!(marked, "expected the marker's invalid_envelope record, got {events:?}");
    events
}

fn is_response_decision(event: &serde_json::Value) -> bool {
    event["event"]["policy_decision"]["scope"] == "response"
}

#[then(regex = r#"^the VP Audit Log records a response policy "(allow|deny)"$"#)]
async fn vp_audit_log_records_response_decision(
    world: &mut SurfaceWorld,
    decision: String,
) {
    expect_vp_audit_record(world, &format!("a response policy {decision}"), |event| {
        is_response_decision(event) && event["event"]["policy_decision"]["decision"] == decision.as_str()
    })
    .await;
}

#[then("the VP Audit Log records no response policy decision")]
async fn vp_audit_log_records_no_response_decision(world: &mut SurfaceWorld) {
    let events = vp_audit_events_up_to_a_marker(world).await;
    let decisions: Vec<&serde_json::Value> = events
        .iter()
        .filter(|event| is_response_decision(event))
        .collect();
    assert!(decisions.is_empty(), "expected no response policy decision, got {decisions:?}");
}

/// The audit scheme of a source authentication method, as the step names it.
fn audited_auth_scheme(auth_type: &str) -> &'static str {
    match auth_type {
        "JWT Bearer" => "jwt",
        "API Key" | "API Key Provider" => "api_key",
        other => panic!("no audited authentication scheme for source authentication '{other}'"),
    }
}

/// The audit reason code for a source authentication failure, as the step names it.
fn audited_auth_failure_reason(failure: &str) -> &'static str {
    match failure {
        "a missing credential" => "missing_credential",
        "an invalid credential" => "invalid_credential",
        other => panic!("no audited reason for the source authentication failure '{other}'"),
    }
}

#[then(expr = "the VP Audit Log records a non-blocking {string} source authentication failure for {string}")]
async fn vp_audit_log_records_non_blocking_source_auth_failure(
    world: &mut SurfaceWorld,
    auth_type: String,
    failure: String,
) {
    let scheme = audited_auth_scheme(&auth_type);
    let reason = audited_auth_failure_reason(&failure);
    let what = format!("a non-blocking '{auth_type}' source authentication failure for {failure}");
    expect_vp_audit_record(world, &what, |event| {
        let recorded = &event["event"]["auth_failed"];
        recorded["scheme"] == scheme && recorded["reason"] == reason && recorded["blocking"] == false
    })
    .await;
}

#[then(expr = "the VP Audit Log records a blocking {string} source authentication failure for {string}")]
async fn vp_audit_log_records_blocking_source_auth_failure(
    world: &mut SurfaceWorld,
    auth_type: String,
    failure: String,
) {
    let scheme = audited_auth_scheme(&auth_type);
    let reason = audited_auth_failure_reason(&failure);
    let what = format!("a blocking '{auth_type}' source authentication failure for {failure}");
    expect_vp_audit_record(world, &what, |event| {
        let recorded = &event["event"]["auth_failed"];
        recorded["scheme"] == scheme && recorded["reason"] == reason && recorded["blocking"] == true
    })
    .await;
}

/// The audit reason code for a refused request, as the step names the refusal.
fn audited_refusal_reason(refusal: &str) -> &'static str {
    match refusal {
        "a disabled surface variant" => "variant_disabled",
        "an unsupported protocol version" => "version_unsupported",
        "a request that fails MCP admission" => "mcp_admission",
        "a malformed request" => "invalid_envelope",
        "a rejected request extension" => "extension_rejected",
        "a path outside the Target base path" => "target_path_refused",
        "an unidentified caller's body with keys that read differently" => "invalid_request_shape",
        "a Target response that is not authenticated" => "target_response_auth_failed",
        "a caller whose identity could not be resolved" => "caller_identity_unresolved",
        "a request whose identity presentation could not be signed" => "identity_presentation_unavailable",
        "a message on another caller's Legacy SSE session" => "legacy_sse_session_not_owned",
        other => panic!("no audited reason for the request refusal '{other}'"),
    }
}

#[then(expr = "the VP Audit Log records a request refusal for {string}")]
async fn vp_audit_log_records_request_refusal(
    world: &mut SurfaceWorld,
    refusal: String,
) {
    let reason = audited_refusal_reason(&refusal);
    let what = format!("a request refusal for {refusal}");
    expect_vp_audit_record(world, &what, |event| event["event"]["request_rejected"]["reason"] == reason).await;
}

#[then("the VP Audit Log records the surface rate limit refusal")]
async fn vp_audit_log_records_surface_rate_limit_refusal(world: &mut SurfaceWorld) {
    expect_vp_audit_record(world, "a surface rate limit refusal", |event| {
        event["event"]["rate_limited"]["scope"] == "surface"
    })
    .await;
}

#[then(
    expr = "the VP Audit Log records the per-caller rate limit refusal of caller {string} on Transit Point {string}"
)]
async fn vp_audit_log_records_per_caller_rate_limit_refusal(
    world: &mut SurfaceWorld,
    caller: String,
    transit_point: String,
) {
    let identity_hash = crate::steps::given::caller_identity_hash(&caller);
    let surface_id = world
        .surface_under_test_id
        .clone()
        .expect("the surface under test has an id");
    let what = format!("a per-caller rate limit refusal of caller '{caller}' on Transit Point '{transit_point}'");
    expect_vp_audit_record(world, &what, |event| {
        let refusal = &event["event"]["rate_limited"];
        refusal["scope"] == "transit_point_caller"
            && refusal["transit_point"] == transit_point.as_str()
            && event["user_identity_hash"] == identity_hash.as_str()
            && event["surface_id"] == surface_id.as_str()
    })
    .await;
}

#[then("the VP Audit Log's MCP tool policy decisions name the surface by its id")]
async fn vp_audit_log_mcp_tool_policy_decisions_name_surface_by_id(world: &mut SurfaceWorld) {
    let surface_name = world
        .surface_config
        .surface_name
        .clone()
        .unwrap_or_default();
    let surface_id = crate::steps::given::tracked_surface_id(world, &surface_name);
    let is_tool_decision = |event: &serde_json::Value| event["event"]["policy_decision"]["scope"] == "mcp_tool";
    let (_, events) = vp_audit_events_matching(world, is_tool_decision).await;
    let recorded: Vec<_> = events
        .iter()
        .filter(|event| is_tool_decision(event))
        .map(|event| event["event"]["policy_decision"]["surface_id"].clone())
        .collect();
    assert!(!recorded.is_empty(), "expected an MCP tool policy decision, got {events:?}");
    assert!(
        recorded
            .iter()
            .all(|id| id == surface_id.as_str()),
        "expected every MCP tool policy decision to carry surface id {surface_id}, got {recorded:?}"
    );
}

#[then(expr = "the Credential Delegation Audit Log includes caller email {string}")]
fn credential_delegation_audit_log_includes_caller_email(
    world: &mut SurfaceWorld,
    email: String,
) {
    assert_audit_response_contains_text(world, &email, "Credential Delegation Audit Log caller email");
}

#[then(expr = "the Credential Delegation Audit Log includes caller name {string}")]
fn credential_delegation_audit_log_includes_caller_name(
    world: &mut SurfaceWorld,
    name: String,
) {
    assert_audit_response_contains_text(world, &name, "Credential Delegation Audit Log caller name");
}

#[then(expr = "the Credential Delegation Audit Log includes a record of MCP tool {string}")]
fn credential_delegation_audit_log_includes_record_of_tool(
    world: &mut SurfaceWorld,
    tool: String,
) {
    let body = &get_admin_response(world).body;
    let recorded = body["events"]
        .as_array()
        .is_some_and(|events| {
            events
                .iter()
                .any(|event| event["mcp_tool_name"] == tool.as_str())
        });
    assert!(recorded, "the Credential Delegation Audit Log has no record of MCP tool {tool:?}: {body}");
}

#[then("the Credential Delegation Audit Log does not include OAuth access tokens")]
fn credential_delegation_audit_log_does_not_include_oauth_access_tokens(world: &mut SurfaceWorld) {
    assert_audit_response_does_not_contain_text(world, "bdd-delegated-access-token", "OAuth access token");
}

#[then("the Credential Delegation Audit Log does not include OAuth refresh tokens")]
fn credential_delegation_audit_log_does_not_include_oauth_refresh_tokens(world: &mut SurfaceWorld) {
    assert_audit_response_does_not_contain_text(world, "bdd-delegated-refresh-token", "OAuth refresh token");
}

#[then("the Credential Delegation Audit Log has no stored API-key secret values")]
fn credential_delegation_audit_log_has_no_stored_api_key_secret_values(world: &mut SurfaceWorld) {
    assert_audit_response_does_not_contain_text(world, "bdd-delegated-api-key", "API-key secret value");
}

#[then("the Credential Delegation Audit Log has no stored target-auth secret values")]
fn credential_delegation_audit_log_has_no_stored_target_auth_secret_values(world: &mut SurfaceWorld) {
    assert_audit_response_does_not_contain_text(world, "bdd-target-auth-secret-value", "target-auth secret value");
}

fn assert_audit_response_contains_text(
    world: &mut SurfaceWorld,
    expected: &str,
    context: &str,
) {
    let text = get_admin_response(world)
        .body
        .to_string();
    assert!(text.contains(expected), "expected {context} to include '{expected}', got {text}");
}

fn assert_audit_response_does_not_contain_text(
    world: &mut SurfaceWorld,
    unexpected: &str,
    context: &str,
) {
    let text = get_admin_response(world)
        .body
        .to_string();
    assert!(!text.contains(unexpected), "{context} leaked in audit response: {text}");
}

fn audit_response_events(
    world: &mut SurfaceWorld,
    context: &str,
) -> Vec<serde_json::Value> {
    get_admin_response(world)
        .body
        .get("events")
        .and_then(|events| events.as_array())
        .cloned()
        .unwrap_or_else(|| panic!("{context} response should include events, got {}", get_admin_response(world).body))
}

#[then(expr = "the admin API response status is {int}")]
fn admin_api_response_status_is(
    world: &mut SurfaceWorld,
    expected: u16,
) {
    let response = get_admin_response(world);
    assert_status_with_body(response.status, expected, &response.body, "admin API response");
}

#[then(expr = "the admin API response body contains {string}")]
fn admin_api_response_body_contains(
    world: &mut SurfaceWorld,
    text: String,
) {
    let body = &get_admin_response(world).body;
    let body = body
        .as_str()
        .map_or_else(|| body.to_string(), str::to_string);
    assert!(body.contains(&text), "the response body lacks {text:?}: {body}");
}

#[then(expr = "the surface lookup response status is {int}")]
fn surface_lookup_response_status_is(
    world: &mut SurfaceWorld,
    expected: u16,
) {
    assert_response_status(Some(get_surface_lookup_response(world).status), expected);
}

#[then(expr = "the admin API error response mentions {string}")]
fn admin_api_error_response_mentions(
    world: &mut SurfaceWorld,
    expected: String,
) {
    assert_json_body_mentions(&get_admin_response(world).body, &expected, "admin API error response");
}

/// The machine-readable `code` a refusal carries, which a client reads instead
/// of the message text.
#[then(expr = "the admin API error response carries the code {string}")]
fn admin_api_error_response_carries_the_code(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = &get_admin_response(world).body;
    let code = body
        .get("code")
        .and_then(|code| code.as_str())
        .unwrap_or_else(|| panic!("the refusal carries no code: {body}"));
    assert_eq!(code, expected, "refusal code in {body}");
}

fn assert_neutral_problem_response(
    world: &SurfaceWorld,
    expected: &serde_json::Value,
    context: &str,
) {
    assert_eq!(
        get_response_headers_value(world)
            .get("content-type")
            .map(String::as_str),
        Some("application/problem+json"),
        "{context} content type"
    );
    assert_json_bodies_equal(get_response_body_value(world), expected, context);
}

#[then(expr = "the response says only that no surface is served at {string}")]
fn response_says_only_no_surface_is_served_at(
    world: &mut SurfaceWorld,
    path: String,
) {
    let expected = serde_json::json!({
        "type": "about:blank",
        "title": "Not Found",
        "status": 404,
        "code": "no_route",
        "detail": format!(
            "No surface is served at {path}. Check the entry point URL, and that the surface is saved and enabled."
        )
    });
    assert_neutral_problem_response(world, &expected, "route miss refusal");
}

#[then("the response says only that JSON-RPC batches are not supported")]
fn response_says_only_batches_are_not_supported(world: &mut SurfaceWorld) {
    let expected = serde_json::json!({
        "type": "about:blank",
        "title": "Unprocessable Entity",
        "status": 422,
        "code": "batch_not_supported",
        "detail": "JSON-RPC batches are not supported"
    });
    assert_neutral_problem_response(world, &expected, "batch refusal");
}

#[then("the response says only that the Access Point is not available")]
fn response_says_only_access_point_not_available(world: &mut SurfaceWorld) {
    let expected = serde_json::json!({
        "type": "https://a2a-protocol.org/errors/proxy-error",
        "title": "Service Unavailable",
        "status": 503,
        "detail": "This Access Point is not available."
    });
    assert_json_bodies_equal(get_response_body_value(world), &expected, "not-ready Access Point refusal");
}

#[then("the response says only that the caller credential is missing or invalid")]
fn response_says_only_caller_credential_missing_or_invalid(world: &mut SurfaceWorld) {
    let expected = serde_json::json!({
        "type": "https://a2a-protocol.org/errors/proxy-error",
        "title": "Unauthorized",
        "status": 401,
        "detail": "Caller credential missing or invalid"
    });
    assert_json_bodies_equal(get_response_body_value(world), &expected, "caller credential refusal");
}

#[then("the MCP response says only that the caller credential is missing or invalid")]
fn mcp_response_says_only_caller_credential_missing_or_invalid(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    assert_eq!(body["jsonrpc"], "2.0", "MCP refusal must be a JSON-RPC 2.0 envelope: {body}");
    assert_eq!(
        body["error"]["message"], "Caller credential missing or invalid",
        "MCP caller credential refusal: {body}"
    );
}

#[then("the operator can still read the stored surface through the admin API")]
fn fetching_surface_by_id_returns_stored_configuration(world: &mut SurfaceWorld) {
    let lookup = get_surface_lookup_response(world);
    assert_status_with_body(lookup.status, 200, &lookup.body, "surface lookup");

    let fetched = &lookup.body;
    let stored = &get_admin_response(world).body;
    assert_json_bodies_equal(fetched, stored, "fetched surface should match the stored disabled configuration");
}

#[then("the stored surface keeps the existing surface id")]
fn stored_surface_keeps_existing_surface_id(world: &mut SurfaceWorld) {
    let body = &get_surface_lookup_response(world).body;
    let actual = get_response_surface_id(body, "the stored surface response");
    let expected = get_tracked_surface_id(world, "checking the stored surface response");
    assert_eq!(actual, expected, "expected stored surface to keep surface_id '{}', got {}", expected, body);
}

#[then(expr = "the stored surface shows the surface status {string}")]
fn stored_surface_shows_surface_status(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = &get_surface_lookup_response(world).body;
    assert_json_string_field_equals(body, "status", &expected, "stored surface");
}

#[then("the operator can no longer read the surface through the admin API")]
fn fetching_surface_by_id_returns_404(world: &mut SurfaceWorld) {
    let surface_id = get_tracked_surface_id(world, "checking the deleted surface lookup");

    let lookup = get_surface_lookup_response(world);
    assert_status_with_body(lookup.status, 404, &lookup.body, "deleted surface lookup");

    let body = &lookup.body;
    assert_json_string_field_equals(body, "error", "Not Found", "deleted surface lookup");
    assert_json_body_mentions(body, surface_id, "deleted surface lookup details");
}

#[then(expr = "the OAuth callback response status is {int}")]
fn oauth_callback_response_status_is(
    world: &mut SurfaceWorld,
    expected: u16,
) {
    assert_response_status(Some(get_response_status_value(world)), expected);
}

#[then(expr = "the response status is {int}")]
fn response_status_is(
    world: &mut SurfaceWorld,
    expected: u16,
) {
    assert_response_status(Some(get_response_status_value(world)), expected);
}

#[then(expr = "the caller Trust Check for trust registry {string} of type {string} reported result {string}")]
async fn caller_trust_check_reported_result(
    world: &mut SurfaceWorld,
    trust_registry_id: String,
    query_type: String,
    expected_result: String,
) {
    let count = scrape_trust_check_counter(world, &trust_registry_id, &query_type, &expected_result).await;
    assert!(
        count >= 1,
        "expected at least one agent_gateway_trust_check_total sample for \
         trust_registry_id={trust_registry_id:?}, query_type={query_type:?}, result={expected_result:?}; \
         got {count}"
    );
}

#[then(regex = r#"^the (target|managed-agent) Trust Check reported error code "([^"]+)"$"#)]
async fn trust_check_reported_error_code(
    world: &mut SurfaceWorld,
    leg: String,
    expected_code: String,
) {
    assert_trust_check_error_code(world, &leg.replace('-', "_"), &expected_code).await;
}

#[then(expr = "the target Trust Check reported error code {string} {int} times")]
async fn target_trust_check_reported_error_code_times(
    world: &mut SurfaceWorld,
    expected_code: String,
    expected_count: usize,
) {
    let reports_code = |event: &serde_json::Value| {
        extract_trust_check_error_codes(std::slice::from_ref(event), "target")
            .iter()
            .any(|(_, code)| code.as_deref() == Some(expected_code.as_str()))
    };
    let mut events = Vec::new();
    let mut reported = 0;
    for _ in 0..20 {
        let (found, read) = vp_audit_events_matching(world, reports_code).await;
        events = read;
        reported = events
            .iter()
            .filter(|event| reports_code(event))
            .count();
        if found && reported >= expected_count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        reported,
        expected_count,
        "target-leg Trust Check audit events with error code {expected_code:?}; observed {:?}",
        extract_trust_check_error_codes(&events, "target")
    );
}

#[then(expr = "the caller Trust Check reported error code {string}")]
async fn caller_trust_check_reported_error_code(
    world: &mut SurfaceWorld,
    expected_code: String,
) {
    assert_trust_check_error_code(world, "caller", &expected_code).await;
}

#[then("no Trust Check audit event is recorded")]
async fn no_trust_check_audit_event_is_recorded(world: &mut SurfaceWorld) {
    let is_trust_check = |event: &serde_json::Value| {
        event
            .get("event")
            .and_then(|action| action.get("trust_check"))
            .is_some()
    };
    let (found, events) = vp_audit_events_matching(world, is_trust_check).await;
    assert!(
        !found,
        "expected no Trust Check audit event; observed {:?}",
        events
            .iter()
            .filter(|event| is_trust_check(event))
            .collect::<Vec<_>>()
    );
}

#[then(expr = "the caller Trust Check reported error code {string} for authority {string}")]
async fn caller_trust_check_reported_error_code_for_authority(
    world: &mut SurfaceWorld,
    expected_code: String,
    authority: String,
) {
    let reports_code = |event: &serde_json::Value| {
        event
            .get("event")
            .and_then(|action| action.get("trust_check"))
            .is_some_and(|trust_check| {
                trust_check["leg"] == "caller"
                    && trust_check["authority_id"] == authority.as_str()
                    && trust_check["error_code"] == expected_code.as_str()
            })
    };
    let (found, events) = vp_audit_events_matching(world, reports_code).await;
    assert!(
        found,
        "expected a caller-leg Trust Check audit event for authority {authority:?} with error code \
         {expected_code:?}; observed {:?}",
        events
            .iter()
            .filter_map(|event| {
                event
                    .get("event")
                    .and_then(|action| action.get("trust_check"))
            })
            .collect::<Vec<_>>()
    );
}

async fn assert_trust_check_error_code(
    world: &mut SurfaceWorld,
    leg: &str,
    expected_code: &str,
) {
    let reports_code = |event: &serde_json::Value| {
        extract_trust_check_error_codes(std::slice::from_ref(event), leg)
            .iter()
            .any(|(_, code)| code.as_deref() == Some(expected_code))
    };
    let (found, events) = vp_audit_events_matching(world, reports_code).await;
    assert!(
        found,
        "expected a {leg}-leg Trust Check audit event with error code {expected_code:?}; observed {:?}",
        extract_trust_check_error_codes(&events, leg)
    );
}

fn extract_trust_check_error_codes(
    events: &[serde_json::Value],
    leg: &str,
) -> Vec<(bool, Option<String>)> {
    events
        .iter()
        .filter_map(|event| {
            event
                .get("event")
                .and_then(|action| action.get("trust_check"))
        })
        .filter(|trust_check| {
            trust_check
                .get("leg")
                .and_then(serde_json::Value::as_str)
                == Some(leg)
        })
        .map(|trust_check| {
            let ok = trust_check
                .get("ok")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let error_code = trust_check
                .get("error_code")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            (ok, error_code)
        })
        .collect()
}

async fn scrape_trust_check_counter(
    world: &SurfaceWorld,
    trust_registry_id: &str,
    query_type: &str,
    result: &str,
) -> u64 {
    sum_labeled_counter(
        &scrape_prometheus(world).await,
        "agent_gateway_trust_check_total",
        &[("trust_registry_id", trust_registry_id), ("query_type", query_type), ("result", result)],
    )
}

pub(crate) async fn scrape_prometheus(world: &SurfaceWorld) -> String {
    let infra = world
        .infra
        .as_ref()
        .expect("scenario infra must exist before scraping prometheus");
    let url = format!("http://127.0.0.1:{}/api/v1/metrics/prometheus", infra.gateway_port);
    let response = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .unwrap_or_else(|error| panic!("scrape prometheus at {url}: {error}"));
    let status = response.status();
    let body = response
        .text()
        .await
        .unwrap_or_else(|error| panic!("read prometheus body from {url}: {error}"));
    assert!(status.is_success(), "prometheus scrape at {url} returned {status}; body: {body}");
    body
}

pub(crate) fn sum_labeled_counter(
    exposition: &str,
    metric_name: &str,
    required_labels: &[(&str, &str)],
) -> u64 {
    let mut total = 0u64;
    for line in exposition.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line.strip_prefix(metric_name) else {
            continue;
        };
        let (label_block, after) = match rest.chars().next() {
            Some('{') => match rest[1..].split_once('}') {
                Some((labels, after)) => (labels, after),
                None => continue,
            },
            Some(c) if c.is_whitespace() => ("", rest),
            _ => continue,
        };
        if !required_labels
            .iter()
            .all(|(key, value)| label_block_contains(label_block, key, value))
        {
            continue;
        }
        if let Some(value) = after
            .split_whitespace()
            .next()
            .and_then(|token| token.parse::<f64>().ok())
        {
            total += value as u64;
        }
    }
    total
}

fn label_block_contains(
    label_block: &str,
    key: &str,
    value: &str,
) -> bool {
    let needle = format!("{key}=\"{value}\"");
    label_block
        .split(',')
        .any(|pair| pair.trim() == needle)
}

/// Assert the response is a JSON-RPC error carrying a specific numeric code.
///
/// Used for the A2A-specific codes, e.g. `-32009` `VersionNotSupportedError` when a
/// caller asks for a protocol version the gateway does not accept.
#[then(expr = "the response is a JSON-RPC error with code {int}")]
fn response_is_jsonrpc_error_with_code(
    world: &mut SurfaceWorld,
    expected_code: i64,
) {
    let body = get_response_body_value(world);
    let actual = body
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_i64());
    assert_eq!(actual, Some(expected_code), "expected JSON-RPC error code {expected_code}; body was {body}");
}

/// Assert the response's JSON-RPC error lists exactly the given comma-separated
/// supported versions, in order: the surface's accepted set.
#[then(expr = "the response error lists only the supported versions {string}")]
fn response_error_lists_only_supported_versions(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = get_response_body_value(world);
    let expected: Vec<&str> = expected
        .split(',')
        .map(str::trim)
        .collect();
    assert_eq!(
        body.pointer("/error/data/supported"),
        Some(&serde_json::json!(expected)),
        "unexpected supported versions in {body}"
    );
}

/// Assert the surface the admin API created stores the given comma-separated
/// accepted versions with the default `envelope` validation.
#[then(expr = "the created surface accepts A2A versions {string} with envelope validation")]
fn created_surface_accepts_a2a_versions(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = &get_admin_response(world).body;
    let expected: Vec<&str> = expected
        .split(',')
        .map(str::trim)
        .collect();
    assert_eq!(
        body.pointer("/access_point/a2a"),
        Some(&serde_json::json!({ "accepted_versions": expected, "validation": "envelope" })),
        "unexpected A2A settings in {body}"
    );
}

/// Assert the response's JSON-RPC error lists a supported protocol version, so a
/// rejected caller can renegotiate without guessing.
#[then(expr = "the response error lists supported version {string}")]
fn response_error_lists_supported_version(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = get_response_body_value(world);
    let supported = body
        .pointer("/error/data/supported")
        .and_then(|s| s.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(
        supported.contains(&expected),
        "expected supported versions to include {expected:?}; got {supported:?} (body {body})"
    );
}

/// Assert a value inside the served agent card, addressed by JSON pointer
/// (e.g. `/supportedInterfaces/0/protocolBinding`).
#[then(expr = "the agent card at {string} is {string}")]
fn agent_card_at_pointer_is(
    world: &mut SurfaceWorld,
    pointer: String,
    expected: String,
) {
    let card = get_response_body_value(world);
    let actual = card.pointer(&pointer);
    let actual_str = actual.and_then(|v| v.as_str());
    // Compare as a string when the value is a string, otherwise compare the
    // rendered JSON so booleans and numbers can be asserted too.
    let rendered = actual_str
        .map(str::to_string)
        .or_else(|| actual.map(|v| v.to_string()));
    assert_eq!(
        rendered.as_deref(),
        Some(expected.as_str()),
        "agent card at {pointer} expected {expected:?}; card was {card}"
    );
}

/// Assert a field is **absent** from the served agent card. A2A 1.0 removed or
/// relocated several v0.x fields, so proving they are gone matters as much as
/// proving the new ones are present.
#[then(expr = "the agent card at {string} is absent")]
fn agent_card_at_pointer_is_absent(
    world: &mut SurfaceWorld,
    pointer: String,
) {
    let card = get_response_body_value(world);
    assert!(
        card.pointer(&pointer)
            .is_none(),
        "expected agent card to have no value at {pointer}; card was {card}"
    );
}

#[then(expr = "the response content type is {string}")]
fn response_content_type(
    world: &mut SurfaceWorld,
    expected: String,
) {
    assert_content_type_contains(get_response_headers_value(world), &expected, "response");
}

fn assert_response_body_matches_expected(
    world: &SurfaceWorld,
    expected: &serde_json::Value,
    context: &str,
) {
    assert_json_bodies_equal(get_response_body_value(world), expected, context);
}

#[then(expr = "the response body matches managed agent {string} response")]
fn response_body_matches_managed_agent_response(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let expected = &get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent)
        .configured_response
        .body;
    assert_response_body_matches_expected(world, expected, &format!("managed agent '{}' response", agent_name));
}

#[then(expr = "the response body is error {string}")]
fn response_body_is_error(
    world: &mut SurfaceWorld,
    expected_error: String,
) {
    let body = get_response_body_value(world);

    let expected_body = match expected_error.as_str() {
        "request_denied_gateway_policy" => serde_json::json!({
            "type": "https://a2a-protocol.org/errors/proxy-error",
            "title": "Forbidden",
            "status": 403,
            "detail": "Request blocked by gateway policy"
        }),
        "request_policy_denied" => serde_json::json!({
            "error": "Forbidden",
            "message": "Agent trust policy denied the request"
        }),
        "response_policy_denied" => serde_json::json!({
            "error": "Response blocked",
            "code": "response_policy_denied",
        }),
        "transit_point_request_policy_denied" => serde_json::json!({
            "type": "https://a2a-protocol.org/errors/proxy-error",
            "title": "Forbidden",
            "status": 403,
            "detail": "Request blocked by surface policy"
        }),
        "transit_point_request_policy_denied_not_recognised" => serde_json::json!({
            "type": "https://a2a-protocol.org/errors/proxy-error",
            "title": "Forbidden",
            "status": 403,
            "detail": "Request blocked by surface policy: Calling agent is not recognised"
        }),
        "agent_card_target_auth_misconfigured" => serde_json::json!({
            "type": "https://a2a-protocol.org/errors/proxy-error",
            "title": "Internal Server Error",
            "status": 500,
            "detail": "Target authentication failed",
            "reason": "target_auth_misconfigured"
        }),
        "agent_card_target_auth_unavailable" => serde_json::json!({
            "type": "https://a2a-protocol.org/errors/proxy-error",
            "title": "Service Unavailable",
            "status": 503,
            "detail": "Target authentication failed",
            "reason": "target_auth_unavailable"
        }),
        "agent_card_upstream_redirected" => serde_json::json!({
            "type": "https://a2a-protocol.org/errors/proxy-error",
            "title": "Bad Gateway",
            "status": 502,
            "detail": "Upstream redirected"
        }),
        "agent_card_upstream_compressed" => serde_json::json!({
            "type": "https://a2a-protocol.org/errors/proxy-error",
            "title": "Bad Gateway",
            "status": 502,
            "detail": "Upstream response is compressed"
        }),
        other => panic!("unsupported expected response error: {}", other),
    };

    assert_json_bodies_equal(body, &expected_body, &format!("response error '{expected_error}'"));
}

#[then("the OAuth callback response shows an authorization failure page")]
fn oauth_callback_response_shows_authorization_failure_page(world: &mut SurfaceWorld) {
    assert_authorization_failure_page(world, "OAuth callback response");
}

#[then(expr = "the consent start response status is {int}")]
fn consent_start_response_status_is(
    world: &mut SurfaceWorld,
    expected: u16,
) {
    assert_response_status(Some(get_response_status_value(world)), expected);
}

#[then("the consent start response shows an authorization failure page")]
fn consent_start_response_shows_authorization_failure_page(world: &mut SurfaceWorld) {
    assert_authorization_failure_page(world, "consent start response");
}

#[then(expr = "the consent start response does not send the browser to OAuth provider {string}")]
fn consent_start_response_does_not_send_browser_to_provider(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let headers = get_response_headers_value(world);
    assert_eq!(
        headers.get("location"),
        None,
        "expected the consent start response not to send the browser to OAuth provider '{provider}'"
    );
    assert_eq!(headers.get("set-cookie"), None, "expected the consent start response to set no consent binding cookie");
}

fn assert_authorization_failure_page(
    world: &SurfaceWorld,
    what: &str,
) {
    assert_content_type_contains(get_response_headers_value(world), "text/html", what);
    let body = get_response_body_value(world)
        .get("text")
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| {
            panic!("expected the {what} body to be captured as HTML text, got {}", get_response_body_value(world))
        });
    assert!(
        body.contains("Authorization Failed"),
        "expected the {what} to show an authorization failure page, got {body}"
    );
}

fn get_did_document_service_uris(body: &serde_json::Value) -> Vec<String> {
    body.get("service")
        .and_then(|value| value.as_array())
        .map(|services| {
            services
                .iter()
                .flat_map(|service| {
                    service
                        .get("serviceEndpoint")
                        .and_then(|value| value.as_array())
                        .into_iter()
                        .flatten()
                        .filter_map(|endpoint| {
                            endpoint
                                .get("uri")
                                .and_then(|value| value.as_str())
                                .map(str::to_string)
                        })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[then(expr = "the DID document publishes the route {string}")]
fn did_document_publishes_route(
    world: &mut SurfaceWorld,
    route: String,
) {
    let body = get_response_body_value(world);
    let uris = get_did_document_service_uris(body);
    assert!(
        uris.iter()
            .any(|uri| uri.contains(&route)),
        "expected DID document to publish route '{}', got service URIs {:?}",
        route,
        uris
    );
}

#[then(expr = "the DID document does not publish the route {string}")]
fn did_document_does_not_publish_route(
    world: &mut SurfaceWorld,
    route: String,
) {
    let body = get_response_body_value(world);
    let uris = get_did_document_service_uris(body);
    assert!(
        uris.iter()
            .all(|uri| !uri.contains(&route)),
        "expected DID document not to publish route '{}', got service URIs {:?}",
        route,
        uris
    );
}

const AGENT_IDENTITY_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity/v1";
const AGENT_IDENTITY_CREDENTIAL_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-credential/v1";
const TRUST_REGISTRY_EXTENSION_URI: &str = "https://fabric.affinidi.io/extensions/trust-registry";

pub(crate) fn is_valid_vp(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => {
            let parts: Vec<&str> = s.split('.').collect();
            if parts.len() == 3
                && parts
                    .iter()
                    .all(|p| !p.is_empty())
            {
                return true;
            }
            if let Ok(obj) = serde_json::from_str::<serde_json::Value>(s) {
                return obj.is_object() && obj.get("proof").is_some() && obj.get("type").is_some();
            }
            false
        }
        serde_json::Value::Object(obj) => obj.contains_key("proof") && obj.contains_key("type"),
        _ => false,
    }
}

#[then("the response contains the credential extension")]
fn response_contains_credential(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let result = &body["result"];
    let extensions = result["extensions"]
        .as_array()
        .expect("extensions should be an array in response");
    let ext_strings: Vec<&str> = extensions
        .iter()
        .filter_map(|e| e.as_str())
        .collect();
    assert!(
        ext_strings.contains(&AGENT_IDENTITY_CREDENTIAL_URI),
        "response extensions should contain credential URI, got: {:?}",
        ext_strings
    );
    let metadata = result["metadata"]
        .as_object()
        .expect("metadata should be an object in response");
    assert!(metadata.contains_key(AGENT_IDENTITY_CREDENTIAL_URI), "response metadata should contain credential key");
}

#[then("the response does not contain the raw identity extension")]
fn response_does_not_contain_raw_identity(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let result = &body["result"];
    let extensions = result["extensions"]
        .as_array()
        .expect("extensions should be an array in response");
    let ext_strings: Vec<&str> = extensions
        .iter()
        .filter_map(|e| e.as_str())
        .collect();
    assert!(
        !ext_strings.contains(&AGENT_IDENTITY_URI),
        "response extensions should NOT contain raw identity URI, got: {:?}",
        ext_strings
    );
    let metadata = result["metadata"]
        .as_object()
        .expect("metadata should be an object");
    assert!(!metadata.contains_key(AGENT_IDENTITY_URI), "response metadata should NOT contain raw identity key");
}

#[then("the response contains a valid Verifiable Presentation")]
fn response_contains_valid_vp(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let result = &body["result"];
    let credential = &result["metadata"][AGENT_IDENTITY_CREDENTIAL_URI];
    let vp = &credential["verifiablePresentation"];
    assert!(is_valid_vp(vp), "verifiablePresentation should be a valid VP, got: {}", vp);
    let did = credential["did"]
        .as_str()
        .expect("credential should have did");
    assert!(did.starts_with("did:"), "did should start with 'did:', got: {}", did);
}

/// `error`, or the `StreamResponse` member a v1.0 stream event's result carries.
fn stream_event_kind(event: &serde_json::Value) -> String {
    if event.get("error").is_some() {
        return "error".to_string();
    }
    event["result"]
        .as_object()
        .and_then(|result| result.keys().next())
        .cloned()
        .unwrap_or_default()
}

fn last_stream_status(world: &SurfaceWorld) -> &serde_json::Value {
    world
        .a2a_stream_events
        .iter()
        .rev()
        .find_map(|event| event["result"].get("statusUpdate"))
        .map(|update| &update["status"])
        .unwrap_or_else(|| panic!("no status update in the stream: {:?}", world.a2a_stream_events))
}

#[then(expr = "the caller received the stream events {string}")]
fn caller_received_stream_events(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let kinds: Vec<String> = world
        .a2a_stream_events
        .iter()
        .map(stream_event_kind)
        .collect();
    let expected: Vec<&str> = expected
        .split(',')
        .map(str::trim)
        .collect();
    assert_eq!(kinds, expected, "stream events: {:?}", world.a2a_stream_events);
}

#[then(expr = "the final task status is {string}")]
fn final_task_status_is(
    world: &mut SurfaceWorld,
    expected: String,
) {
    assert_eq!(last_stream_status(world)["state"], expected.as_str());
}

#[then("the stream ended without an error event")]
fn stream_ended_without_error(world: &mut SurfaceWorld) {
    assert!(world.a2a_stream_ended, "the stream did not end cleanly");
    assert!(
        world
            .a2a_stream_events
            .iter()
            .all(|event| event.get("error").is_none()),
        "unexpected error event: {:?}",
        world.a2a_stream_events
    );
}

#[then(expr = "the stream ended with the error code {string}")]
fn stream_ended_with_error_code(
    world: &mut SurfaceWorld,
    expected: String,
) {
    assert!(world.a2a_stream_ended, "the stream did not end cleanly");
    let last = world
        .a2a_stream_events
        .last()
        .expect("the stream carried events");
    assert_eq!(last["id"], "bdd-stream", "the error event echoes the request id: {last}");
    assert_eq!(last["error"]["code"], -32603, "{last}");
    assert_eq!(last["error"]["data"]["code"], expected.as_str(), "{last}");
}

#[then(expr = "the last stream event is the managed agent's error {string}")]
fn last_stream_event_is_agent_error(
    world: &mut SurfaceWorld,
    expected: String,
) {
    assert!(world.a2a_stream_ended, "the stream did not end cleanly");
    let last = world
        .a2a_stream_events
        .last()
        .expect("the stream carried events");
    assert_eq!(last["error"]["message"], expected.as_str(), "{last}");
    assert!(
        last["error"]
            .get("data")
            .is_none(),
        "the gateway added nothing to the agent's error: {last}"
    );
}

#[then("the final stream status message carries the credential extension")]
fn final_stream_status_carries_credential(world: &mut SurfaceWorld) {
    let message = &last_stream_status(world)["message"];
    assert_eq!(message["extensions"], serde_json::json!([AGENT_IDENTITY_CREDENTIAL_URI]), "{message}");
    assert!(
        message["metadata"]
            .get(AGENT_IDENTITY_URI)
            .is_none(),
        "the raw identity is replaced: {message}"
    );
    let credential = &message["metadata"][AGENT_IDENTITY_CREDENTIAL_URI];
    assert!(is_valid_vp(&credential["verifiablePresentation"]), "{credential}");
    assert!(
        credential["did"]
            .as_str()
            .is_some_and(|did| did.starts_with("did:")),
        "{credential}"
    );
}

#[then("the agent card contains the credential extension")]
fn agent_card_contains_credential(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let extensions = body["capabilities"]["extensions"]
        .as_array()
        .expect("capabilities.extensions should be an array");
    let uris: Vec<&str> = extensions
        .iter()
        .filter_map(|ext| {
            ext.get("uri")
                .and_then(|u| u.as_str())
        })
        .collect();
    assert!(
        uris.contains(&AGENT_IDENTITY_CREDENTIAL_URI),
        "agent card extensions should contain credential URI, got: {:?}",
        uris
    );
}

#[then("the agent card does not contain the credential extension")]
fn agent_card_does_not_contain_credential(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let uris: Vec<&str> = body
        .pointer("/capabilities/extensions")
        .and_then(|extensions| extensions.as_array())
        .into_iter()
        .flatten()
        .filter_map(|ext| {
            ext.get("uri")
                .and_then(|u| u.as_str())
        })
        .collect();
    assert!(
        !uris.contains(&AGENT_IDENTITY_CREDENTIAL_URI),
        "agent card extensions should NOT contain credential URI, got: {:?}",
        uris
    );
}

#[then("the agent card does not contain the raw identity extension")]
fn agent_card_does_not_contain_raw(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let extensions = body["capabilities"]["extensions"]
        .as_array()
        .expect("capabilities.extensions should be an array");
    let uris: Vec<&str> = extensions
        .iter()
        .filter_map(|ext| {
            ext.get("uri")
                .and_then(|u| u.as_str())
        })
        .collect();
    assert!(
        !uris.contains(&AGENT_IDENTITY_URI),
        "agent card extensions should NOT contain raw identity URI, got: {:?}",
        uris
    );
}

#[then("the agent card contains a valid Verifiable Presentation")]
fn agent_card_contains_valid_vp(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let extensions = body["capabilities"]["extensions"]
        .as_array()
        .expect("capabilities.extensions should be an array");
    let credential_ext = extensions
        .iter()
        .find(|ext| {
            ext.get("uri")
                .and_then(|u| u.as_str())
                == Some(AGENT_IDENTITY_CREDENTIAL_URI)
        })
        .expect("credential extension should exist");
    let params = credential_ext
        .get("params")
        .expect("credential extension should have params");
    let vp = &params["verifiablePresentation"];
    assert!(is_valid_vp(vp), "verifiablePresentation should be a valid VP, got: {}", vp);
    let did = params["did"]
        .as_str()
        .expect("credential params should have did");
    assert!(did.starts_with("did:"), "did should start with 'did:', got: {}", did);
}

fn agent_card_extension_uris(body: &serde_json::Value) -> Vec<&str> {
    body["capabilities"]["extensions"]
        .as_array()
        .map(|exts| {
            exts.iter()
                .filter_map(|ext| {
                    ext.get("uri")
                        .and_then(|u| u.as_str())
                })
                .collect()
        })
        .unwrap_or_default()
}

#[then("the agent card does not contain the trust-registry extension")]
fn agent_card_does_not_contain_trust_registry_extension(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let uris = agent_card_extension_uris(body);
    assert!(
        !uris.contains(&TRUST_REGISTRY_EXTENSION_URI),
        "agent card extensions should NOT contain trust-registry URI, got: {:?}",
        uris
    );
}

#[then(expr = "the agent card carries the agentDNA field {string}")]
fn agent_card_carries_agent_dna(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = get_response_body_value(world);
    let actual = body
        .get("agentDNA")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent card should contain a string `agentDNA` field, got: {}", body));
    assert_eq!(actual, expected, "agentDNA mismatch: expected {:?}, got {:?}", expected, actual);
}

#[then("the agent card does not carry the agentDNA field")]
fn agent_card_does_not_carry_agent_dna(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    assert!(body.get("agentDNA").is_none(), "agent card should NOT contain an `agentDNA` field, got: {}", body);
}

#[then(expr = "the agent card carries the agentDid field {string}")]
fn agent_card_carries_agent_did(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = get_response_body_value(world);
    let actual = body
        .get("agentDid")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent card should contain a string `agentDid` field, got: {}", body));
    assert_eq!(actual, expected, "agentDid mismatch: expected {:?}, got {:?}", expected, actual);
}

#[then("the agent card does not carry the agentDid field")]
fn agent_card_does_not_carry_agent_did(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    assert!(body.get("agentDid").is_none(), "agent card should NOT contain an `agentDid` field, got: {}", body);
}

#[then(expr = "managed agent {string} received the agent card request")]
fn managed_agent_received_agent_card_request(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_eq!(
        request.method, "GET",
        "agent card request to managed agent '{}' must be a GET, got '{}'",
        agent_name, request.method
    );
}

#[then("both responses contain the same DID")]
fn both_responses_same_did(world: &mut SurfaceWorld) {
    assert_eq!(world.collected_dids.len(), 2, "expected 2 collected DIDs, got {}", world.collected_dids.len());
    assert_eq!(
        world.collected_dids[0], world.collected_dids[1],
        "DIDs should be identical. DID1={}, DID2={}",
        world.collected_dids[0], world.collected_dids[1]
    );
}

pub(crate) fn get_mcp_request_for_actor<'a>(
    world: &'a SurfaceWorld,
    server_name: &str,
) -> &'a crate::bdd_support::mock_server::ReceivedRequest {
    let target = get_observed_target_for_actor(world, server_name, TargetActorKind::McpServer);
    assert_target_called_exactly_once(target, &format!("MCP server '{}'", server_name));
    let request = get_observed_target_request(target, &format!("MCP server '{}'", server_name));
    assert_json_request_body(request, &format!("MCP server '{}'", server_name));
    request
}

fn assert_mcp_response_id_matches_request(
    request: &crate::bdd_support::mock_server::ReceivedRequest,
    response_body: &serde_json::Value,
    context: &str,
) {
    let body = request.json_body();
    assert_json_rpc_id_matches_request_body(response_body, &body, &format!("{context} forwarded"));
}

fn build_expected_mcp_server_response_body_for_request(
    target: &ObservedTarget,
    request: &crate::bdd_support::mock_server::ReceivedRequest,
) -> serde_json::Value {
    let mut expected = target
        .configured_response
        .body
        .clone();
    let body = request.json_body();
    if let (Some(request_id), Some(expected_object)) = (body.get("id"), expected.as_object_mut())
        && expected_object.contains_key("id")
    {
        expected_object.insert("id".to_string(), request_id.clone());
    }
    expected
}

fn assert_mcp_original_body(
    world: &SurfaceWorld,
    request: &crate::bdd_support::mock_server::ReceivedRequest,
    context: &str,
) {
    let sent = get_sent_body(world);
    let forwarded = request.json_body();
    assert_eq!(
        sent, &forwarded,
        "{} body does not match sent body.\nSent: {}\nForwarded: {}",
        context, sent, forwarded
    );
}

#[then(expr = "MCP server {string} received the forwarded MCP request")]
fn named_mcp_server_received_mcp_request(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    get_mcp_request_for_actor(world, &server_name);
}

#[then(expr = "MCP server {string} received MCP method {string}")]
fn named_mcp_server_received_mcp_method(
    world: &mut SurfaceWorld,
    server_name: String,
    expected: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let body = request.json_body();
    assert_mcp_method(&body, &expected, &format!("MCP server '{}'", server_name));
}

#[then(expr = "the MCP response id matches MCP server {string} forwarded request id")]
fn mcp_response_id_matches_named_mcp_server_forwarded_request_id(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_mcp_response_id_matches_request(
        request,
        get_response_body_value(world),
        &format!("MCP server '{}'", server_name),
    );
}

#[then(expr = "MCP server {string} received the original MCP request body")]
fn named_mcp_server_received_original_mcp_body(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_mcp_original_body(world, request, &format!("MCP server '{}'", server_name));
}

#[then(expr = "MCP server {string} received the forwarded MCP request with content type {string}")]
fn named_mcp_server_received_forwarded_mcp_content_type(
    world: &mut SurfaceWorld,
    server_name: String,
    expected: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_request_content_type_starts_with(request, &expected, &format!("MCP server '{}'", server_name));
}

#[then(expr = "MCP server {string} received delegated credential for OAuth provider {string}")]
fn named_mcp_server_received_oauth_delegated_credential(
    world: &mut SurfaceWorld,
    server_name: String,
    _provider: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_collaborator_header_value(
        &request.headers,
        "authorization",
        "Bearer bdd-delegated-access-token",
        &format!("MCP server '{}'", server_name),
    );
}

#[then(expr = "MCP server {string} received delegated credential for API-key provider {string}")]
fn named_mcp_server_received_api_key_delegated_credential(
    world: &mut SurfaceWorld,
    server_name: String,
    _provider: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_collaborator_header_value(
        &request.headers,
        "authorization",
        "Bearer bdd-delegated-api-key",
        &format!("MCP server '{}'", server_name),
    );
}

#[then(expr = "MCP server {string} did not receive delegated credential for OAuth provider {string}")]
fn named_mcp_server_did_not_receive_oauth_delegated_credential(
    world: &mut SurfaceWorld,
    server_name: String,
    _provider: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_collaborator_header_absent(&request.headers, "authorization", &format!("MCP server '{}'", server_name));
}

#[then(expr = "MCP server {string} received header {string} with delegated credential from OAuth provider {string}")]
fn named_mcp_server_received_delegated_credential_header(
    world: &mut SurfaceWorld,
    server_name: String,
    header_name: String,
    _provider: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_collaborator_header_value(
        &request.headers,
        &header_name,
        "Bearer bdd-delegated-access-token",
        &format!("MCP server '{}'", server_name),
    );
}

#[then(
    expr = "MCP server {string} received MCP _meta key {string} with delegated credential from OAuth provider {string}"
)]
fn named_mcp_server_received_meta_key_with_delegated_credential(
    world: &mut SurfaceWorld,
    server_name: String,
    key: String,
    _provider: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let body = request.json_body();
    let actual = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(&key))
        .and_then(|v| v.as_str());
    assert_eq!(
        actual,
        Some("bdd-delegated-access-token"),
        "MCP server '{}' expected params._meta.{} to contain delegated credential, got {:?} in body {}",
        server_name,
        key,
        actual,
        body
    );
}

#[then(expr = "MCP server {string} received header {string} with value {string}")]
fn named_mcp_server_received_header(
    world: &mut SurfaceWorld,
    server_name: String,
    header_name: String,
    expected_value: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_collaborator_header_value(
        &request.headers,
        &header_name,
        &expected_value,
        &format!("MCP server '{}'", server_name),
    );
}

#[then(expr = "MCP server {string} received header {string} with the Agent DID its identity proof names")]
fn named_mcp_server_received_header_with_the_proven_agent_did(
    world: &mut SurfaceWorld,
    server_name: String,
    header_name: String,
) {
    let context = format!("MCP server '{server_name}'");
    let request = get_mcp_request_for_actor(world, &server_name);
    let did = get_did_from_mcp_binding_request(request, &context);
    assert_collaborator_header_value(&request.headers, &header_name, &did, &context);
}

#[then(expr = "MCP server {string} received a valid presentation from the managed agent")]
fn named_mcp_server_received_a_valid_presentation_from_the_managed_agent(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let context = format!("MCP server '{server_name}'");
    let request = get_mcp_request_for_actor(world, &server_name);
    let body = request.json_body();
    let credential = body["params"]["_meta"]
        .get(AGENT_IDENTITY_CREDENTIAL_URI)
        .or_else(|| body["_meta"].get(AGENT_IDENTITY_CREDENTIAL_URI))
        .unwrap_or_else(|| panic!("{context} should receive an agent identity credential, got {body}"));
    let vp = &credential["verifiablePresentation"];
    assert!(is_valid_vp(vp), "{context} identity VP should be valid, got: {vp}");
    let did = get_holder_did_from_vp(vp);
    assert!(did.starts_with("did:"), "{context} presentation holder should be a DID, got {did}");
    assert_eq!(credential["did"], did, "{context}");
}

#[then(
    expr = "MCP server {string} received the forwarded request with a VP proving the Agent DID of the token's subject"
)]
fn named_mcp_server_received_a_binding_vp_for_the_token_subject(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let context = format!("MCP server '{server_name}'");
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_binding_vp_identifies(
        &get_mcp_binding_extension(request, &context),
        &context,
        &[("credential_type", "jwt_claim"), ("claim", "sub"), ("value", "test-user")],
    );
}

#[then(expr = "MCP server {string} received the discovery read without header {string}")]
fn named_mcp_server_received_the_discovery_read_without_header(
    world: &mut SurfaceWorld,
    server_name: String,
    header_name: String,
) {
    let context = format!("MCP server '{}'", server_name);
    let target = get_observed_target_for_actor(world, &server_name, TargetActorKind::McpServer);
    let request = get_observed_target_request(target, &context);
    assert_collaborator_header_absent(&request.headers, &header_name, &context);
}

#[then(expr = "MCP server {string} did not receive header {string}")]
fn named_mcp_server_did_not_receive_header(
    world: &mut SurfaceWorld,
    server_name: String,
    header_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_collaborator_header_absent(&request.headers, &header_name, &format!("MCP server '{}'", server_name));
}

#[then(expr = "MCP server {string} received MCP _meta key {string} with value {string}")]
fn named_mcp_server_received_meta_key(
    world: &mut SurfaceWorld,
    server_name: String,
    key: String,
    expected_value: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let body = request.json_body();
    let actual = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(&key))
        .and_then(|v| v.as_str())
        .or_else(|| {
            body.get("_meta")
                .and_then(|m| m.get(&key))
                .and_then(|v| v.as_str())
        });
    assert_eq!(
        actual,
        Some(expected_value.as_str()),
        "MCP server '{}' expected params._meta.{} = {:?}, got {:?} in body {}",
        server_name,
        key,
        expected_value,
        actual,
        body
    );
}

#[then(expr = "MCP server {string} received MCP metadata key {string} only in {string}")]
fn named_mcp_server_received_exact_metadata_location(
    world: &mut SurfaceWorld,
    server: String,
    key: String,
    location: String,
) {
    let request = get_mcp_request_for_actor(world, &server);
    crate::bdd_support::mcp_metadata::assert_key_only_at(&request.json_body(), &key, &location);
}

#[then(expr = "the MCP response contains metadata key {string} only in {string}")]
fn mcp_response_has_exact_metadata_location(
    world: &mut SurfaceWorld,
    key: String,
    location: String,
) {
    crate::bdd_support::mcp_metadata::assert_key_only_at(get_response_body_value(world), &key, &location);
}

#[then(expr = "the MCP response does not contain metadata key {string}")]
fn mcp_response_has_no_metadata_key(
    world: &mut SurfaceWorld,
    key: String,
) {
    crate::bdd_support::mcp_metadata::assert_key_absent(get_response_body_value(world), &key);
}

#[then(expr = "MCP server {string} did not receive MCP _meta key {string}")]
fn named_mcp_server_did_not_receive_meta_key(
    world: &mut SurfaceWorld,
    server_name: String,
    key: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let body = request.json_body();
    let value = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(&key))
        .or_else(|| {
            body.get("_meta")
                .and_then(|m| m.get(&key))
        });
    assert!(
        value.is_none(),
        "MCP server '{}' unexpectedly received params._meta.{} = {:?} in body {}",
        server_name,
        key,
        value,
        body
    );
}

#[then("the MCP surface proxied the MCP response to the caller")]
fn mcp_surface_proxied_response(world: &mut SurfaceWorld) {
    assert!(
        world
            .caller_response
            .is_some(),
        "no MCP response body received from gateway"
    );
    let body = get_response_body_value(world);
    assert!(body.is_object(), "MCP response should be a JSON object");
}

#[then(expr = "the MCP surface returns MCP server {string} tool catalog unchanged")]
fn mcp_surface_returns_tool_catalog_unchanged(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let target = get_observed_target_for_actor(world, &server_name, TargetActorKind::McpServer);
    let request = get_observed_target_request(target, &format!("MCP server '{}'", server_name));
    let expected = build_expected_mcp_server_response_body_for_request(target, request);
    let tools = expected
        .get("result")
        .and_then(|result| result.get("tools"))
        .and_then(|tools| tools.as_array())
        .unwrap_or_else(|| {
            panic!("MCP server '{}' configured response should include result.tools, got {}", server_name, expected)
        });
    assert!(
        tools.len() >= 2,
        "MCP server '{}' tool catalog should include at least two tools, got {}",
        server_name,
        expected
    );
    assert_response_body_matches_expected(world, &expected, &format!("MCP server '{}' tool catalog", server_name));
}

#[then(expr = "the response is a consent required error for OAuth provider {string}")]
fn response_is_consent_required_error(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let body = get_response_body_value(world);
    assert_eq!(
        body.get("status")
            .and_then(|v| v.as_u64()),
        Some(401),
        "expected consent-required status in body, got {body}"
    );
    assert_eq!(
        body.get("type")
            .and_then(|v| v.as_str()),
        Some("https://affinidi.com/atg/errors/consent-required"),
        "expected consent-required problem type, got {body}"
    );
    assert!(
        consent_entry(body, &provider).is_some(),
        "expected consent_required entry for provider '{provider}', got {body}"
    );
}

#[then(expr = "the consent required error for OAuth provider {string} gives the reason {string}")]
fn consent_required_error_gives_the_reason(
    world: &mut SurfaceWorld,
    provider: String,
    reason: String,
) {
    let body = get_response_body_value(world);
    let entry =
        consent_entry(body, &provider).unwrap_or_else(|| panic!("missing consent entry for '{provider}', got {body}"));
    assert_eq!(entry["reason"], serde_json::json!(reason), "{entry}");
}

#[then(expr = "the consent required error for OAuth provider {string} gives no reason")]
fn consent_required_error_gives_no_reason(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let body = get_response_body_value(world);
    let entry =
        consent_entry(body, &provider).unwrap_or_else(|| panic!("missing consent entry for '{provider}', got {body}"));
    assert!(entry.get("reason").is_none(), "{entry}");
}

#[then(expr = "the consent required error says a new consent to OAuth provider {string} may be used for {int} seconds")]
fn consent_required_error_says_how_long_a_new_consent_lasts(
    world: &mut SurfaceWorld,
    provider: String,
    seconds: u64,
) {
    let body = get_response_body_value(world);
    let entry =
        consent_entry(body, &provider).unwrap_or_else(|| panic!("missing consent entry for '{provider}', got {body}"));
    assert_eq!(entry["max_consent_age_secs"], serde_json::json!(seconds), "{entry}");
}

#[then(expr = "the delegation vault holds {int} delegated credential(s)")]
async fn delegation_vault_holds_delegated_credentials(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let held = crate::steps::when::list_delegation_vault(world).await;
    assert_eq!(held.len(), count, "{held:?}");
}

#[then("the delegation vault holds no delegated credential")]
async fn delegation_vault_holds_no_delegated_credential(world: &mut SurfaceWorld) {
    let held = crate::steps::when::list_delegation_vault(world).await;
    assert!(held.is_empty(), "expected an empty delegation vault, got {held:?}");
}

#[then(expr = "the delegated credential in the delegation vault ends its consent {int} seconds after it was given")]
async fn delegated_credential_ends_its_consent_after(
    world: &mut SurfaceWorld,
    seconds: i64,
) {
    let held = crate::steps::when::list_delegation_vault(world).await;
    assert_eq!(held.len(), 1, "expected one delegated credential, got {held:?}");
    let time = |field: &str| {
        chrono::DateTime::parse_from_rfc3339(
            held[0][field]
                .as_str()
                .unwrap_or_else(|| panic!("the delegated credential has no {field}: {}", held[0])),
        )
        .expect("a listed time is RFC 3339")
    };
    assert_eq!(
        time("consent_expires_at") - time("consent_granted_at"),
        chrono::Duration::seconds(seconds),
        "{}",
        held[0]
    );
}

#[then(expr = "OAuth provider {string} was not asked to refresh delegated credentials")]
fn oauth_provider_was_not_asked_to_refresh(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    let refreshes: Vec<_> = oauth_provider_requests(world)
        .into_iter()
        .filter(|request| {
            request
                .path_and_query
                .starts_with("/token")
                && url::form_urlencoded::parse(request.raw_body.as_bytes())
                    .any(|(name, value)| name == "grant_type" && value == "refresh_token")
        })
        .collect();
    assert!(refreshes.is_empty(), "expected no token refresh request, got {refreshes:?}");
}

#[then("the consent required error names neither the caller's identity hash nor the managed agent's DID")]
fn consent_required_error_names_no_caller_or_agent(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let mut fields: Vec<&str> = body
        .as_object()
        .unwrap_or_else(|| panic!("expected a consent-required problem body, got {body}"))
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["consent_required", "detail", "status", "title", "type"], "{body}");
}

#[then(expr = "the response includes an authorization URL for OAuth provider {string}")]
fn response_includes_authorization_url(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let body = get_response_body_value(world);
    let entry =
        consent_entry(body, &provider).unwrap_or_else(|| panic!("missing consent entry for '{provider}', got {body}"));
    let url = entry
        .get("authorization_url")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("consent entry for '{provider}' should include authorization_url, got {entry}"));
    let url = url::Url::parse(url).unwrap_or_else(|_| panic!("authorization_url should be a URL, got {url}"));
    let segment = world
        .surface_config
        .provider_record_id(&provider);
    assert_eq!(
        url.path(),
        format!("/v1/identity/oauth/callback/{segment}/start"),
        "authorization_url should point at the gateway's consent start page, got {url}"
    );
    assert!(
        url.query_pairs()
            .any(|(name, value)| name == "state" && !value.is_empty()),
        "the consent start page URL should carry a state, got {url}"
    );
}

#[then(expr = "the response includes delegated credential scopes {string}")]
fn response_includes_delegated_scopes(
    world: &mut SurfaceWorld,
    scopes: String,
) {
    let expected = scopes
        .split_whitespace()
        .collect::<Vec<_>>();
    let body = get_response_body_value(world);
    let actual = body
        .get("consent_required")
        .and_then(|entries| entries.as_array())
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.get("scopes"))
        .and_then(|scopes| scopes.as_array())
        .map(|scopes| {
            scopes
                .iter()
                .filter_map(|scope| scope.as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| panic!("consent_required entry should include scopes, got {body}"));
    assert_eq!(actual, expected, "unexpected delegated credential scopes in {body}");
}

#[then("the MCP response contains the credential extension")]
fn mcp_response_contains_credential(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let meta = body
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.as_object())
        .expect("MCP response should have result._meta object");
    assert!(
        meta.contains_key(AGENT_IDENTITY_CREDENTIAL_URI),
        "MCP response _meta should contain credential URI key, got keys: {:?}",
        meta.keys()
            .collect::<Vec<_>>()
    );
    let credential = &meta[AGENT_IDENTITY_CREDENTIAL_URI];
    let vp = &credential["verifiablePresentation"];
    assert!(is_valid_vp(vp), "verifiablePresentation should be a valid VP, got: {}", vp);
    let did = credential["did"]
        .as_str()
        .expect("credential should have did");
    assert!(did.starts_with("did:"), "did should start with 'did:', got: {}", did);
}

#[then("the MCP response does not contain the raw serverIdentity payload")]
fn mcp_response_no_raw_identity(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let meta = body
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.as_object())
        .expect("MCP response should have result._meta object");
    assert!(!meta.contains_key("serverIdentity"), "MCP response result._meta should not contain raw serverIdentity");
    assert!(!meta.contains_key("agentIdentity"), "MCP response result._meta should not contain raw agentIdentity");
}

#[then("the MCP response contains the raw serverIdentity payload")]
fn mcp_response_has_raw_identity(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let meta = body
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.as_object())
        .expect("MCP response should have result._meta object");
    assert!(
        meta.contains_key("serverIdentity"),
        "MCP response result._meta should still contain raw serverIdentity when strip_raw_meta is not enabled, got keys: {:?}",
        meta.keys()
            .collect::<Vec<_>>()
    );
}

pub(crate) fn get_mcp_binding_extension(
    request: &crate::bdd_support::mock_server::ReceivedRequest,
    context: &str,
) -> serde_json::Value {
    let body = request.json_body();
    let meta = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .or_else(|| body.get("_meta"))
        .and_then(|m| m.as_object())
        .unwrap_or_else(|| panic!("{} forwarded MCP request must have a _meta object, got: {}", context, body));
    meta.get("io.affinidi.fabric/agent-identity-binding")
        .or_else(|| meta.get(AGENT_IDENTITY_BINDING_URI))
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "{} forwarded request _meta should contain identity-binding URI '{}', got keys: {:?}",
                context,
                AGENT_IDENTITY_BINDING_URI,
                meta.keys()
                    .collect::<Vec<_>>()
            )
        })
}

fn decode_vp(vp: &serde_json::Value) -> serde_json::Value {
    match vp {
        serde_json::Value::String(text) => {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(text) {
                return json;
            }
            let parts: Vec<&str> = text.split('.').collect();
            if parts.len() == 3 {
                let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(parts[1])
                    .expect("JWT VP payload should be base64url encoded");
                serde_json::from_slice::<serde_json::Value>(&payload).expect("JWT VP payload should be JSON")
            } else {
                panic!("string VP should be JWT or JSON: {text}")
            }
        }
        value => value.clone(),
    }
}

// Generic VP-decoding helpers retained for the forthcoming per-Transit-Point
// workload-binding BDD coverage.
#[allow(dead_code)]
fn presentation_from_decoded_vp(decoded: &serde_json::Value) -> &serde_json::Value {
    decoded
        .get("vp")
        .unwrap_or(decoded)
}

#[allow(dead_code)]
fn first_vp_credential(presentation: &serde_json::Value) -> Option<&serde_json::Value> {
    let credentials = presentation
        .get("verifiableCredential")
        .or_else(|| presentation.get("verifiableCredentials"))?;
    if let Some(array) = credentials.as_array() {
        array.first()
    } else {
        Some(credentials)
    }
}

pub(crate) fn get_holder_did_from_vp(vp: &serde_json::Value) -> String {
    let decoded = decode_vp(vp);
    decoded
        .get("holder")
        .and_then(|holder| holder.as_str())
        .filter(|holder| holder.starts_with("did:"))
        .map(ToString::to_string)
        .unwrap_or_else(|| panic!("identity-binding VP should contain holder DID, got: {}", decoded))
}

pub(crate) fn get_did_from_mcp_binding_request(
    request: &crate::bdd_support::mock_server::ReceivedRequest,
    context: &str,
) -> String {
    let binding = get_mcp_binding_extension(request, context);
    let vp = &binding["verifiablePresentation"];
    assert!(is_valid_vp(vp), "{} identity-binding VP should be valid, got: {}", context, vp);
    get_holder_did_from_vp(vp)
}

fn assert_mcp_forwarded_field_matches_sent(
    sent: &serde_json::Value,
    forwarded: &serde_json::Value,
    field: &str,
    context: &str,
) {
    assert_json_field_matches(forwarded, sent, field, &format!("{context} forwarded MCP request"));
}

#[then(expr = "MCP server {string} received forwarded MCP field {string} unchanged")]
fn named_mcp_server_received_forwarded_mcp_field_unchanged(
    world: &mut SurfaceWorld,
    server_name: String,
    field: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_mcp_forwarded_field_matches_sent(
        get_sent_body(world),
        &request.json_body(),
        &field,
        &format!("MCP server '{}'", server_name),
    );
}

#[then(expr = "MCP server {string} received forwarded MCP metadata field {string} unchanged")]
fn named_mcp_server_received_forwarded_mcp_metadata_field_unchanged(
    world: &mut SurfaceWorld,
    server_name: String,
    field: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_mcp_forwarded_field_matches_sent(
        get_sent_body(world),
        &request.json_body(),
        &format!("params._meta.{}", field),
        &format!("MCP server '{}'", server_name),
    );
}

#[then(expr = "the MCP response preserves MCP server {string} field {string}")]
fn mcp_response_preserves_named_mcp_server_field(
    world: &mut SurfaceWorld,
    server_name: String,
    field: String,
) {
    let target = get_observed_target_for_actor(world, &server_name, TargetActorKind::McpServer);
    let request = get_observed_target_request(target, &format!("MCP server '{}'", server_name));
    let expected = build_expected_mcp_server_response_body_for_request(target, request);
    assert_mcp_response_preserves_field(
        get_response_body_value(world),
        &expected,
        &field,
        &format!("MCP server '{}'", server_name),
    );
}

#[then("the MCP response id matches the request id")]
fn mcp_response_id_matches_request(world: &mut SurfaceWorld) {
    let request_id = world
        .sent_body
        .as_ref()
        .and_then(|b| b.get("id"))
        .expect("sent MCP request must have 'id'")
        .clone();
    let response_id = get_response_body_value(world)
        .get("id")
        .expect("MCP response body must have 'id'");
    assert_eq!(
        response_id, &request_id,
        "MCP response id must correlate with the request id.\nRequest: {}\nResponse: {}",
        request_id, response_id
    );
}

#[then(expr = "the MCP response result matches MCP server {string} response result")]
fn mcp_response_result_matches_named_mcp_server(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let target = get_observed_target_for_actor(world, &server_name, TargetActorKind::McpServer);
    let request = get_observed_target_request(target, &format!("MCP server '{}'", server_name));
    let expected = build_expected_mcp_server_response_body_for_request(target, request);
    assert_mcp_response_result_matches_body(
        get_response_body_value(world),
        &expected,
        &format!("MCP server '{}'", server_name),
    );
}

#[then(expr = "the response says {string}")]
fn response_says(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let text = get_response_body_value(world).to_string();
    assert!(text.contains(&expected), "response {text:?} does not contain {expected:?}");
}

#[then(expr = "the response does not say {string}")]
fn response_does_not_say(
    world: &mut SurfaceWorld,
    unexpected: String,
) {
    let text = get_response_body_value(world).to_string();
    assert!(!text.contains(&unexpected), "response {text:?} contains {unexpected:?}");
}

#[then(expr = "the MCP response is a JSON-RPC error with code {int}")]
fn mcp_response_is_jsonrpc_error(
    world: &mut SurfaceWorld,
    expected_code: i64,
) {
    assert_json_rpc_error_code(get_response_body_value(world), expected_code);
}

#[then(expr = "the MCP unsupported-version error requests {string} and supports only {string}")]
fn mcp_unsupported_version_error_has_exact_versions(
    world: &mut SurfaceWorld,
    requested: String,
    supported: String,
) {
    let supported: Vec<McpVersion> = supported
        .split(", ")
        .map(McpVersion::from)
        .collect();
    assert_mcp_unsupported_version_error(
        get_response_body_value(world),
        &McpVersion::from(requested.as_str()),
        &supported,
    );
}

#[then(expr = "the MCP response tool catalog does not include a tool named {string}")]
fn mcp_response_tool_catalog_excludes(
    world: &mut SurfaceWorld,
    name: String,
) {
    assert_mcp_tool_catalog_excludes(get_response_body_value(world), &name);
}

#[then(expr = "the MCP response tool catalog includes a tool named {string}")]
fn mcp_response_tool_catalog_includes(
    world: &mut SurfaceWorld,
    name: String,
) {
    assert_mcp_tool_catalog_includes(get_response_body_value(world), &name);
}

#[then(expr = "the MCP response tool catalog's tool {string} advertises no output schema")]
fn mcp_response_tool_catalog_tool_has_no_output_schema(
    world: &mut SurfaceWorld,
    name: String,
) {
    let body = get_response_body_value(world);
    assert_mcp_tool_catalog_includes(body, &name);
    let tool = mcp_tool_catalog(body)
        .iter()
        .find(|tool| tool.get("name") == Some(&serde_json::json!(name)))
        .unwrap_or_else(|| panic!("tool '{name}' is in the catalog. Body: {body}"));
    assert_eq!(tool.get("outputSchema"), None, "tool '{name}' must advertise no output schema. Tool: {tool}");
}

pub(crate) fn get_a2a_binding_extension(
    request: &crate::bdd_support::mock_server::ReceivedRequest,
    context: &str,
) -> serde_json::Value {
    let body = request.json_body();
    body.pointer(&format!("/params/message/metadata/{}", AGENT_IDENTITY_BINDING_URI.replace('/', "~1")))
        .cloned()
        .or_else(|| {
            body.pointer(&format!("/params/message/metadata/{}", AGENT_IDENTITY_CREDENTIAL_URI.replace('/', "~1")))
                .cloned()
        })
        .unwrap_or_else(|| {
            panic!(
                "{} forwarded A2A request should contain identity proof metadata '{}' or '{}', got body: {}",
                context, AGENT_IDENTITY_BINDING_URI, AGENT_IDENTITY_CREDENTIAL_URI, body
            )
        })
}

pub(crate) fn get_did_from_a2a_binding_request(
    request: &crate::bdd_support::mock_server::ReceivedRequest,
    context: &str,
) -> String {
    let binding = get_a2a_binding_extension(request, context);
    let vp = &binding["verifiablePresentation"];
    assert!(is_valid_vp(vp), "{} identity-binding VP should be valid, got: {}", context, vp);
    get_holder_did_from_vp(vp)
}

pub(crate) fn decode_json_or_jwt(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(text) {
                return json;
            }
            let parts: Vec<&str> = text.split('.').collect();
            if parts.len() == 3 {
                let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(parts[1])
                    .expect("JWT payload should be base64url encoded");
                serde_json::from_slice::<serde_json::Value>(&payload).expect("JWT payload should be JSON")
            } else {
                panic!("string credential should be JWT or JSON: {text}")
            }
        }
        value => value.clone(),
    }
}

fn first_credential_from_vp(vp: &serde_json::Value) -> serde_json::Value {
    let decoded = decode_vp(vp);
    let presentation = presentation_from_decoded_vp(&decoded);
    let credential = first_vp_credential(presentation)
        .unwrap_or_else(|| panic!("identity-binding VP should contain a verifiableCredential, got: {decoded}"));
    decode_json_or_jwt(credential)
}

pub(crate) fn first_credential_subject_from_vp(vp: &serde_json::Value) -> serde_json::Value {
    let decoded_credential = first_credential_from_vp(vp);
    decoded_credential
        .get("credentialSubject")
        .cloned()
        .unwrap_or_else(|| {
            panic!("identity-binding credential should contain credentialSubject, got: {decoded_credential}")
        })
}

fn identity_field_value_from_subject<'a>(
    subject: &'a serde_json::Value,
    field: &str,
) -> Option<&'a serde_json::Value> {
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

fn assert_actor_received_a2a_binding_vp_identity_field(
    world: &SurfaceWorld,
    actor_name: &str,
    expected_kind: TargetActorKind,
    field: &str,
    expected_value: &str,
) {
    let request = get_observed_request_for_actor(world, actor_name, expected_kind);
    let context = format!("{expected_kind:?} '{actor_name}'");
    let binding = get_a2a_binding_extension(request, &context);
    let vp = &binding["verifiablePresentation"];
    assert!(is_valid_vp(vp), "{context} identity-binding VP should be valid, got: {vp}");
    let subject = first_credential_subject_from_vp(vp);
    let actual = identity_field_value_from_subject(&subject, field).and_then(serde_json::Value::as_str);
    assert_eq!(
        actual,
        Some(expected_value),
        "{context} identity-binding VP should contain outbound managed-agent identity field '{field}' with value '{expected_value}', got credentialSubject: {subject}"
    );
}

#[then(
    expr = "external agent {string} received the forwarded request with a VP containing outbound managed-agent identity field {string} with value {string}"
)]
fn named_external_agent_received_a2a_binding_vp_identity_field(
    world: &mut SurfaceWorld,
    agent_name: String,
    field: String,
    expected_value: String,
) {
    assert_actor_received_a2a_binding_vp_identity_field(
        world,
        &agent_name,
        TargetActorKind::ExternalAgent,
        &field,
        &expected_value,
    );
}

#[then(regex = r#"^external agent "([^"]+)" received a VP whose credential is an? "([^"]+)" under context "([^"]+)"$"#)]
fn named_external_agent_received_vp_credential_of_type_under_context(
    world: &mut SurfaceWorld,
    agent_name: String,
    expected_type: String,
    expected_context: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ExternalAgent);
    let context = format!("external agent '{agent_name}'");
    let binding = get_a2a_binding_extension(request, &context);
    let vp = &binding["verifiablePresentation"];
    assert!(is_valid_vp(vp), "{context} identity-binding VP should be valid, got: {vp}");
    let credential = first_credential_from_vp(vp);
    assert_eq!(
        credential["type"],
        serde_json::json!(["VerifiableCredential", expected_type]),
        "{context} expected a {expected_type} credential, got: {credential}"
    );
    assert_eq!(
        credential["@context"],
        serde_json::json!(["https://www.w3.org/ns/credentials/v2", expected_context]),
        "{context} expected the credential under context {expected_context}, got: {credential}"
    );
}

#[then(expr = "managed agent {string} received two forwarded requests with VPs proving different caller Agent DIDs")]
fn named_managed_agent_received_two_binding_vps_for_different_dids(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let observations = target
        .observations
        .as_ref()
        .unwrap_or_else(|| panic!("managed agent '{}' observations must be recorded", agent_name));
    assert_eq!(
        observations.requests.len(),
        2,
        "expected managed agent '{}' to receive exactly two forwarded requests, got {}",
        agent_name,
        observations.requests.len()
    );
    let first = get_did_from_a2a_binding_request(&observations.requests[0], "first managed agent request");
    let second = get_did_from_a2a_binding_request(&observations.requests[1], "second managed agent request");
    assert_ne!(first, second, "identity-binding VP holder DIDs should differ");
}

fn assert_managed_agent_vp_identifies(
    world: &SurfaceWorld,
    agent_name: &str,
    expected: &[(&str, &str)],
) {
    let request = get_observed_request_for_actor(world, agent_name, TargetActorKind::ManagedAgent);
    let context = format!("managed agent '{agent_name}'");
    assert_binding_vp_identifies(&get_a2a_binding_extension(request, &context), &context, expected);
}

pub(crate) fn assert_binding_vp_identifies(
    binding: &serde_json::Value,
    context: &str,
    expected: &[(&str, &str)],
) {
    let vp = &binding["verifiablePresentation"];
    assert!(is_valid_vp(vp), "{context} identity-binding VP should be valid, got: {vp}");
    let subject = first_credential_subject_from_vp(vp);
    for (field, value) in expected {
        assert_eq!(
            identity_field_value_from_subject(&subject, field).and_then(serde_json::Value::as_str),
            Some(*value),
            "{context} identity-binding VP should identify the caller by '{field}' = '{value}', got credentialSubject: {subject}"
        );
    }
}

#[then(
    expr = "managed agent {string} received the forwarded request with a VP proving the Agent DID of the token's subject"
)]
fn named_managed_agent_received_a_binding_vp_for_the_token_subject(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    assert_managed_agent_vp_identifies(
        world,
        &agent_name,
        &[("credential_type", "jwt_claim"), ("claim", "sub"), ("value", "test-user")],
    );
}

#[then(
    expr = "managed agent {string} received the forwarded request with a VP proving the Agent DID of the presented API key"
)]
fn named_managed_agent_received_a_binding_vp_for_the_presented_api_key(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let secret_id = world
        .surface_config
        .source_auth
        .iter()
        .chain(
            &world
                .surface_config
                .additional_source_auth,
        )
        .find_map(|auth| match auth {
            crate::world::SurfaceSourceAuthConfig::ApiKey(config) => Some(config.secret_id.clone()),
            _ => None,
        })
        .expect("an API Key source authentication method must be configured");
    assert_managed_agent_vp_identifies(
        world,
        &agent_name,
        &[("credential_type", "api_key"), ("secret_id", secret_id.as_str())],
    );
}

#[then(expr = "managed agent {string} received the forwarded request with no caller identity")]
fn named_managed_agent_received_no_caller_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let body = request.json_body();
    for uri in [AGENT_IDENTITY_URI, AGENT_IDENTITY_BINDING_URI, AGENT_IDENTITY_CREDENTIAL_URI] {
        let pointer = format!("/params/message/metadata/{}", uri.replace('/', "~1"));
        assert!(
            body.pointer(&pointer)
                .is_none(),
            "managed agent '{agent_name}' should receive no caller identity proof '{uri}', got body: {body}"
        );
    }
}

#[then(expr = "managed agent {string} received the forwarded request without the caller's own identity credential")]
fn named_managed_agent_received_no_caller_identity_credential(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let body = request.json_body();
    let pointer = format!("/params/message/metadata/{}", AGENT_IDENTITY_CREDENTIAL_URI.replace('/', "~1"));
    assert!(
        body.pointer(&pointer)
            .is_none(),
        "managed agent '{agent_name}' should receive no identity credential of the caller's own, got body: {body}"
    );
}

#[then(expr = "managed agent {string} received two forwarded requests with VPs proving the same caller Agent DID")]
fn named_managed_agent_received_two_binding_vps_for_same_did(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let target = get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let observations = target
        .observations
        .as_ref()
        .unwrap_or_else(|| panic!("managed agent '{}' observations must be recorded", agent_name));
    assert_eq!(
        observations.requests.len(),
        2,
        "expected managed agent '{}' to receive exactly two forwarded requests, got {}",
        agent_name,
        observations.requests.len()
    );
    let first = get_did_from_a2a_binding_request(&observations.requests[0], "first managed agent request");
    let second = get_did_from_a2a_binding_request(&observations.requests[1], "second managed agent request");
    assert_eq!(first, second, "identity-binding VP holder DIDs should match");
}

fn assert_actor_received_header(
    world: &SurfaceWorld,
    actor_name: &str,
    expected_kind: TargetActorKind,
    header_name: &str,
    expected_value: &str,
) {
    let request = get_observed_request_for_actor(world, actor_name, expected_kind);
    crate::bdd_support::collaborators::assert_single_header_value(
        request,
        header_name,
        expected_value,
        &format!("{expected_kind:?} '{}'", actor_name),
    );
}

fn assert_actor_did_not_receive_header(
    world: &SurfaceWorld,
    actor_name: &str,
    expected_kind: TargetActorKind,
    header_name: &str,
) {
    let request = get_observed_request_for_actor(world, actor_name, expected_kind);
    assert_collaborator_header_absent(&request.headers, header_name, &format!("{expected_kind:?} '{}'", actor_name));
}

#[then(expr = "managed agent {string} received header {string} with value {string}")]
fn named_managed_agent_received_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
    expected_value: String,
) {
    assert_actor_received_header(world, &agent_name, TargetActorKind::ManagedAgent, &header_name, &expected_value);
}

#[then(expr = "managed agent {string} received header {string} with the Agent DID its identity proof names")]
fn named_managed_agent_received_header_with_the_proven_agent_did(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let did = get_did_from_a2a_binding_request(request, &format!("managed agent '{agent_name}'"));
    assert_actor_received_header(world, &agent_name, TargetActorKind::ManagedAgent, &header_name, &did);
}

#[then(expr = "managed agent {string} received header {string} with the DID of the caller's presentation")]
fn named_managed_agent_received_header_with_the_presenting_callers_did(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
) {
    let did = world
        .presentation_signer
        .as_ref()
        .expect("the caller must have published its DID")
        .did()
        .to_string();
    assert_actor_received_header(world, &agent_name, TargetActorKind::ManagedAgent, &header_name, &did);
}

#[then(expr = "managed agent {string} received the caller's {string} header unchanged")]
fn named_managed_agent_received_callers_header_unchanged(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
) {
    let sent = world
        .sent_headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(&header_name))
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| panic!("the caller sent no '{header_name}' header"));
    assert_actor_received_header(world, &agent_name, TargetActorKind::ManagedAgent, &header_name, &sent);
}

#[then(expr = "external agent {string} received header {string} with value {string}")]
fn named_external_agent_received_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
    expected_value: String,
) {
    assert_actor_received_header(world, &agent_name, TargetActorKind::ExternalAgent, &header_name, &expected_value);
}

#[then(expr = "external agent {string} did not receive header {string}")]
fn named_external_agent_did_not_receive_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
) {
    assert_actor_did_not_receive_header(world, &agent_name, TargetActorKind::ExternalAgent, &header_name);
}

#[then("the protected resource metadata names the surface as the resource")]
fn protected_resource_metadata_names_the_surface(world: &mut SurfaceWorld) {
    let expected = format!(
        "{}{}",
        crate::bdd_support::config::single_surface_fixture::PROTECTED_RESOURCE_PUBLIC_ORIGIN,
        world.surface_config.route
    );
    assert_eq!(get_response_body_value(world)["resource"], serde_json::json!(expected));
    assert_eq!(get_response_body_value(world)["bearer_methods_supported"], serde_json::json!(["header"]));
}

#[then(expr = "the protected resource metadata names authorization server {string}")]
fn protected_resource_metadata_names_authorization_server(
    world: &mut SurfaceWorld,
    authorization_server: String,
) {
    assert_eq!(get_response_body_value(world)["authorization_servers"], serde_json::json!([authorization_server]));
}

#[then(expr = "the protected resource metadata lists scope {string}")]
fn protected_resource_metadata_lists_scope(
    world: &mut SurfaceWorld,
    scope: String,
) {
    assert_eq!(get_response_body_value(world)["scopes_supported"], serde_json::json!([scope]));
}

fn assert_discovery_challenge(
    world: &SurfaceWorld,
    error: &str,
) {
    let protected = world
        .surface_config
        .protected_resource
        .as_ref()
        .expect("the surface must publish protected resource metadata");
    let expected = format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource{}\"{error}, scope=\"{}\"",
        crate::bdd_support::config::single_surface_fixture::PROTECTED_RESOURCE_PUBLIC_ORIGIN,
        world.surface_config.route,
        protected.scopes.join(" ")
    );
    assert_collaborator_header_value(get_response_headers_value(world), "www-authenticate", &expected, "response");
}

#[then("the response challenges the caller to fetch a token from the surface's protected resource metadata")]
fn response_challenges_for_a_token(world: &mut SurfaceWorld) {
    assert_discovery_challenge(world, "");
}

#[then("the response challenges the caller for a new token because the token is invalid")]
fn response_challenges_for_a_new_token(world: &mut SurfaceWorld) {
    assert_discovery_challenge(world, ", error=\"invalid_token\"");
}

#[then(expr = "the response includes header {string} with value {string}")]
fn response_includes_header_with_value(
    world: &mut SurfaceWorld,
    header_name: String,
    expected_value: String,
) {
    assert_collaborator_header_value(get_response_headers_value(world), &header_name, &expected_value, "response");
}

#[then(expr = "the response carries no {string} header")]
fn response_carries_no_header(
    world: &mut SurfaceWorld,
    header_name: String,
) {
    let headers = get_response_headers_value(world);
    assert!(
        !headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case(&header_name)),
        "response must not carry '{}'; headers: {:?}",
        header_name,
        headers
    );
}

#[then(expr = "the created surface allows browser origins {string}")]
fn created_surface_allows_browser_origins(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let body = &get_admin_response(world).body;
    let expected: Vec<&str> = expected.split(", ").collect();
    assert_eq!(
        body.pointer("/browser_origins"),
        Some(&serde_json::json!(expected)),
        "unexpected browser origins in {body}"
    );
}

#[then(expr = "the response carries a non-empty {string} header")]
fn response_carries_non_empty_header(
    world: &mut SurfaceWorld,
    header_name: String,
) {
    let headers = get_response_headers_value(world);
    let key = header_name.to_lowercase();
    let value = headers
        .get(&key)
        .or_else(|| headers.get(&header_name))
        .unwrap_or_else(|| panic!("response missing header '{}'; headers: {:?}", header_name, headers));
    assert!(!value.is_empty(), "response header '{}' must be non-empty, got empty string", header_name);
}

#[then("the SSE stream emits an endpoint event with a session message URL")]
fn sse_stream_emits_endpoint_event(world: &mut SurfaceWorld) {
    let path = world
        .sse_endpoint_path
        .as_deref()
        .unwrap_or_else(|| panic!("sse_endpoint_path must be set; did the caller connect to the Legacy SSE endpoint?"));
    assert!(
        !path.is_empty() && path.starts_with('/'),
        "endpoint event must carry a non-empty URL path starting with '/'; got '{}'",
        path
    );
}

#[then("the Legacy SSE session received no message")]
async fn legacy_sse_session_received_no_message(world: &mut SurfaceWorld) {
    let message = world
        .legacy_sse_session
        .as_mut()
        .expect("a Legacy SSE session is open")
        .next_message(std::time::Duration::from_secs(1))
        .await
        .expect("the Legacy SSE session stays open");
    assert!(message.is_none(), "the Legacy SSE session received {message:?}");
}

#[then(expr = "the Legacy SSE session names a message URL under route {string}")]
fn legacy_sse_session_names_message_url_under_route(
    world: &mut SurfaceWorld,
    route: String,
) {
    let endpoint_path = &world
        .legacy_sse_session
        .as_ref()
        .expect("a Legacy SSE session is open")
        .endpoint_path;
    assert!(
        endpoint_path.starts_with(&format!("{route}/mcp/messages/?session_id=")),
        "the Legacy SSE session names {endpoint_path}"
    );
}

#[then("the Legacy SSE session received the answer")]
async fn legacy_sse_session_received_the_answer(world: &mut SurfaceWorld) {
    let sent_id = world
        .sent_body
        .as_ref()
        .and_then(|body| body.get("id"))
        .cloned();
    let message = world
        .legacy_sse_session
        .as_mut()
        .expect("a Legacy SSE session is open")
        .next_message(std::time::Duration::from_secs(10))
        .await
        .expect("the Legacy SSE session stays open")
        .expect("the Legacy SSE session received no answer");
    let reply: serde_json::Value = serde_json::from_str(&message).expect("the answer is JSON");
    assert_eq!(reply.get("id").cloned(), sent_id, "{reply}");
    assert!(reply.get("result").is_some(), "the answer carries a result: {reply}");
}

#[then("both calls receive a reply as an SSE message event")]
fn both_calls_receive_sse_message_reply(world: &mut SurfaceWorld) {
    let sent_id = world
        .sent_body
        .as_ref()
        .and_then(|b| b.get("id"))
        .cloned()
        .unwrap_or(serde_json::json!(1));

    assert_eq!(world.sse_responses.len(), 2, "expected 2 SSE message event replies, got {}", world.sse_responses.len());
    for (i, reply) in world
        .sse_responses
        .iter()
        .enumerate()
    {
        let reply_id = reply
            .get("id")
            .unwrap_or_else(|| {
                panic!(
                    "SSE message event reply {} missing 'id' field for request/response correlation; got: {}",
                    i, reply
                )
            });
        assert_eq!(
            reply_id, &sent_id,
            "SSE message event reply {} id mismatch: expected {:?}, got {:?}",
            i, sent_id, reply_id
        );
        assert!(
            reply.get("result").is_some(),
            "SSE message event reply {} must carry a 'result', not an error; got: {}",
            i,
            reply
        );
        assert!(
            reply.get("error").is_none(),
            "SSE message event reply {} must not carry an 'error'; got: {}",
            i,
            reply
        );
    }
}

#[then(expr = "REST API {string} received exactly {int} requests")]
fn named_rest_api_received_exactly_n_requests(
    world: &mut SurfaceWorld,
    actor_name: String,
    expected: usize,
) {
    let target = get_observed_target_for_actor(world, &actor_name, TargetActorKind::RestApi);
    let context = format!("REST API '{}'", actor_name);
    let requests = get_observed_target_requests(target, &context);
    assert_eq!(
        requests.len(),
        expected,
        "expected REST API '{}' to receive exactly {} request(s), got {}",
        actor_name,
        expected,
        requests.len()
    );
}

#[then("the response status is a gateway error")]
fn response_status_is_gateway_error(world: &mut SurfaceWorld) {
    let status = get_response_status_value(world);
    assert!(status == 502 || status == 503, "expected gateway error status (502 or 503), got {}", status);
}

#[then("the response says the Target's answer is compressed")]
fn response_says_the_targets_answer_is_compressed(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    assert!(
        body.to_string()
            .contains("Upstream response is compressed"),
        "expected the compressed-answer refusal, got: {}",
        body
    );
}

#[then("the response body is a gateway error message")]
fn response_body_is_gateway_error_message(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let raw_body = body
        .to_string()
        .to_lowercase();
    assert!(
        raw_body.contains("error") || raw_body.contains("unavailable") || raw_body.contains("upstream"),
        "expected gateway error body, got: {}",
        body
    );
}

#[then(expr = "the MCP response carries the proxy server info name {string}")]
fn mcp_response_carries_proxy_server_info_name(
    world: &mut SurfaceWorld,
    expected_name: String,
) {
    let body = get_response_body_value(world);
    let actual = body
        .get("result")
        .and_then(|result| result.get("serverInfo"))
        .and_then(|info| info.get("name"))
        .and_then(|name| name.as_str())
        .unwrap_or_else(|| panic!("MCP initialize response did not carry result.serverInfo.name. Body: {body}"));
    assert_eq!(
        actual, expected_name,
        "expected MCP serverInfo.name '{}', got '{}'. Body: {}",
        expected_name, actual, body
    );
}

#[then(expr = "the MCP tool result matches REST API {string} response")]
fn mcp_tool_result_matches_rest_api_response(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    let expected = &get_observed_target_for_actor(world, &actor_name, TargetActorKind::RestApi)
        .configured_response
        .body;
    assert_mcp_tool_result_carries_rest_api_body(get_response_body_value(world), expected, &actor_name);
}

/// The blob of the successful MCP tool result's one embedded resource, of
/// `mime_type`.
fn embedded_resource_blob(
    body: &serde_json::Value,
    mime_type: &str,
) -> String {
    assert_eq!(
        body.pointer("/result/isError"),
        Some(&serde_json::Value::Bool(false)),
        "expected a successful MCP tool result. Body: {body}"
    );
    assert_eq!(
        body.pointer("/result/content/0/type")
            .and_then(|value| value.as_str()),
        Some("resource"),
        "expected an embedded resource. Body: {body}"
    );
    assert_eq!(
        body.pointer("/result/content/0/resource/mimeType")
            .and_then(|value| value.as_str()),
        Some(mime_type),
        "Body: {body}"
    );
    body.pointer("/result/content/0/resource/blob")
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("an embedded resource carries a blob. Body: {body}"))
        .to_string()
}

#[then(expr = "the MCP tool result is REST API {string}'s file as an embedded {string} resource")]
fn mcp_tool_result_is_rest_api_file_as_embedded_resource(
    world: &mut SurfaceWorld,
    actor_name: String,
    mime_type: String,
) {
    let configured = &get_observed_target_for_actor(world, &actor_name, TargetActorKind::RestApi)
        .configured_response
        .body;
    let expected = configured
        .as_str()
        .unwrap_or_else(|| panic!("REST API '{actor_name}' must be configured with a file. Configured: {configured}"))
        .to_string();
    let body = get_response_body_value(world);
    assert_eq!(
        embedded_resource_blob(body, &mime_type),
        expected,
        "the file's bytes must arrive unchanged. Body: {body}"
    );
}

#[then(expr = "the MCP tool result is the file inside REST API {string}'s JSON as an embedded {string} resource")]
fn mcp_tool_result_is_file_inside_rest_api_json_as_embedded_resource(
    world: &mut SurfaceWorld,
    actor_name: String,
    mime_type: String,
) {
    let configured = &get_observed_target_for_actor(world, &actor_name, TargetActorKind::RestApi)
        .configured_response
        .body;
    let expected = configured
        .get("data")
        .and_then(|data| data.as_str())
        .map(|data| {
            base64::engine::general_purpose::URL_SAFE
                .decode(data)
                .expect("the configured file is base64url")
        })
        .unwrap_or_else(|| {
            panic!("REST API '{actor_name}' must be configured with a file in its JSON. Configured: {configured}")
        });
    let body = get_response_body_value(world);
    let blob = base64::engine::general_purpose::STANDARD
        .decode(embedded_resource_blob(body, &mime_type))
        .expect("an embedded resource's blob is base64");
    assert_eq!(blob, expected, "the file's bytes must arrive decoded. Body: {body}");
}

#[then(expr = "the MCP tool result is REST API {string}'s JSON, not the file another media type declares")]
fn mcp_tool_result_is_rest_api_json_not_another_media_types_file(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    let configured = &get_observed_target_for_actor(world, &actor_name, TargetActorKind::RestApi)
        .configured_response
        .body;
    let encoded = configured
        .get("data")
        .and_then(|data| data.as_str())
        .unwrap_or_else(|| {
            panic!("REST API '{actor_name}' must be configured with a file in its JSON. Configured: {configured}")
        })
        .to_string();
    let body = get_response_body_value(world);
    assert_eq!(
        body.pointer("/result/isError"),
        Some(&serde_json::Value::Bool(false)),
        "expected a successful MCP tool result. Body: {body}"
    );
    assert_eq!(
        body.pointer("/result/content/0/type")
            .and_then(|value| value.as_str()),
        Some("text"),
        "expected the answer's own JSON as text. Body: {body}"
    );
    let text = body
        .pointer("/result/content/0/text")
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("MCP tool response did not carry result.content[0].text. Body: {body}"));
    assert!(text.contains(&encoded), "the answer's JSON must arrive undecoded. Text: {text}");
}

#[then(expr = "the MCP tool result is an error saying {string}")]
fn mcp_tool_result_is_an_error_saying(
    world: &mut SurfaceWorld,
    text: String,
) {
    let body = get_response_body_value(world);
    assert_eq!(
        body.pointer("/result/isError"),
        Some(&serde_json::Value::Bool(true)),
        "expected an MCP tool result with isError true. Body: {body}"
    );
    assert_eq!(
        body.pointer("/result/content"),
        Some(&serde_json::json!([{"type": "text", "text": text}])),
        "Body: {body}"
    );
}

#[then(expr = "the MCP tool result without the Target credential matches REST API {string} response")]
fn mcp_tool_result_without_target_credential_matches_rest_api_response(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    let expected = &get_observed_target_for_actor(world, &actor_name, TargetActorKind::RestApi)
        .configured_response
        .body;
    let body = world
        .mcp_tool_response_without_target_credential
        .as_ref()
        .expect("the call without the Target credential must have been answered");
    assert_eq!(
        body.pointer("/result/isError"),
        Some(&serde_json::Value::Bool(false)),
        "expected a successful MCP tool result without the Target credential. Body: {body}"
    );
    assert_mcp_tool_result_carries_rest_api_body(body, expected, &actor_name);
}

fn assert_mcp_tool_result_carries_rest_api_body(
    body: &serde_json::Value,
    expected: &serde_json::Value,
    actor_name: &str,
) {
    let text = body
        .pointer("/result/content/0/text")
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("MCP tool response did not carry result.content[0].text. Body: {body}"));
    let parsed: serde_json::Value = serde_json::from_str(text)
        .unwrap_or_else(|err| panic!("MCP tool result.content[0].text is not JSON ({err}). Text: {text}"));
    let actual = parsed
        .get("body")
        .unwrap_or_else(|| panic!("rmcp-openapi wrapper missing 'body' field. Parsed: {parsed}"));
    assert_eq!(
        actual, expected,
        "MCP tool result body differs from REST API '{}' response.\nExpected: {}\nActual: {}",
        actor_name, expected, actual
    );
}

#[then(expr = "the MCP tool result is marked as an error")]
fn mcp_tool_result_is_marked_as_an_error(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    assert_eq!(
        body.pointer("/result/isError"),
        Some(&serde_json::Value::Bool(true)),
        "expected an MCP tool result with isError true. Body: {body}"
    );
}

#[then(expr = "REST API {string} answered the same MCP tool result with and without the Target credential")]
fn rest_api_answered_same_tool_result_with_and_without_target_credential(
    world: &mut SurfaceWorld,
    actor_name: String,
) {
    let header_name = &world
        .surface_config
        .target_auth
        .as_ref()
        .expect("the scenario must configure a Target credential")
        .header_name;
    let context = format!("REST API '{}'", actor_name);
    let requests = get_observed_target_requests(
        get_observed_target_for_actor(world, &actor_name, TargetActorKind::RestApi),
        &context,
    );
    let [without, with] = requests else {
        panic!("expected {context} to receive two requests, got {}: {requests:?}", requests.len());
    };
    assert_collaborator_header_absent(&without.headers, header_name, &format!("{context}, first request"));
    assert!(
        with.headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case(header_name)),
        "expected the second request to {context} to carry the Target credential header '{header_name}'"
    );
    assert_eq!(
        (&without.method, &without.path_and_query),
        (&with.method, &with.path_and_query),
        "both tool calls must reach the same {context} resource"
    );
    let without = world
        .mcp_tool_response_without_target_credential
        .as_ref()
        .expect("the call without the Target credential must have been answered");
    let with = get_response_body_value(world);
    assert!(
        without
            .get("result")
            .is_some(),
        "the call without the Target credential must answer a tool result. Body: {without}"
    );
    assert_eq!(
        without, with,
        "the MCP tool result differs with the Target credential.\nWithout: {without}\nWith: {with}"
    );
}

#[then(expr = "the MCP response carries a JSON-RPC error for an unknown tool")]
fn mcp_response_carries_unknown_tool_error(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let error = body
        .get("error")
        .unwrap_or_else(|| panic!("MCP response did not carry a JSON-RPC error. Body: {body}"));
    let code = error
        .get("code")
        .and_then(|c| c.as_i64())
        .unwrap_or_else(|| panic!("MCP error missing numeric code. Error: {error}"));
    assert_eq!(code, -32603, "expected JSON-RPC error code -32603, got {}. Body: {}", code, body);
    let message = error
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or_else(|| panic!("MCP error missing message. Error: {error}"));
    assert!(
        message.contains("not found"),
        "expected error message to mention the tool was not found, got '{}'. Body: {}",
        message,
        body
    );
}

#[then(expr = "managed agent {string} received exactly {int} request(s)")]
fn named_managed_agent_received_exactly_n_requests(
    world: &mut SurfaceWorld,
    agent_name: String,
    expected: usize,
) {
    assert_received_exactly(world, "managed agent", &agent_name, TargetActorKind::ManagedAgent, expected);
}

#[then(expr = "MCP server {string} received exactly {int} request(s)")]
fn named_mcp_server_received_exactly_n_requests(
    world: &mut SurfaceWorld,
    server_name: String,
    expected: usize,
) {
    assert_received_exactly(world, "MCP server", &server_name, TargetActorKind::McpServer, expected);
}

fn assert_received_exactly(
    world: &mut SurfaceWorld,
    role: &str,
    name: &str,
    kind: TargetActorKind,
    expected: usize,
) {
    let target = get_observed_target_for_actor(world, name, kind);
    let context = format!("{role} '{name}'");
    let actual = get_observed_target_requests(target, &context).len();
    assert_eq!(actual, expected, "expected {context} to receive exactly {expected} request(s), got {actual}");
}

#[then(expr = "managed agent {string} received the request body {}")]
fn named_managed_agent_received_request_body(
    world: &mut SurfaceWorld,
    agent_name: String,
    expected_json: String,
) {
    let expected: serde_json::Value = serde_json::from_str(&expected_json).expect("expected body must be valid JSON");
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let body = request.json_body();
    assert_eq!(body, expected, "expected managed agent '{}' to receive body {}, got {}", agent_name, expected, body);
}

#[then("the MCP response carries a JSON-RPC error for a disabled proxy")]
fn mcp_response_carries_disabled_proxy_error(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world);
    let error = body
        .get("error")
        .unwrap_or_else(|| panic!("MCP response did not carry a JSON-RPC error. Body: {body}"));
    let code = error
        .get("code")
        .and_then(|c| c.as_i64())
        .unwrap_or_else(|| panic!("MCP error missing numeric code. Error: {error}"));
    assert_eq!(code, -32603, "expected JSON-RPC error code -32603, got {}. Body: {}", code, body);
    let message = error
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or_else(|| panic!("MCP error missing message. Error: {error}"));
    assert!(
        message.contains("disabled"),
        "expected error message to mention the proxy is disabled, got '{}'. Body: {}",
        message,
        body
    );
}

const AGENT_IDENTITY_BINDING_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-binding/v1";

fn assert_identity_error_response(
    world: &mut SurfaceWorld,
    expected_slot: &str,
    expected_code: &str,
) {
    let response = get_caller_response(world);
    assert_response_status(Some(response.status), 422);
    assert_content_type_contains(&response.headers, "application/problem+json", "identity error response");
    let body = get_response_body_value(world);
    assert_eq!(body["status"], 422, "expected problem+json status 422, got {}. Body: {}", body["status"], body);
    assert_eq!(
        body["code"], expected_code,
        "expected problem+json code '{}', got '{}'. Body: {}",
        expected_code, body["code"], body
    );
    assert_eq!(
        body["slot"], expected_slot,
        "expected problem+json slot '{}', got '{}'. Body: {}",
        expected_slot, body["slot"], body
    );
}

/// Assert that the caller-visible response is an RFC 7807 problem+json identity
/// validation failure with the expected deterministic fields.
#[then(expr = "the response is a protected identity validation error")]
fn response_is_protected_identity_validation_error(world: &mut SurfaceWorld) {
    let response = get_caller_response(world);
    assert_response_status(Some(response.status), 422);
    let body = get_response_body_value(world);
    if body.get("code").is_some() {
        assert_identity_error_response(world, "protected_identity", "identity_validation_failed");
        return;
    }
    assert_json_body_mentions(body, "Identity schema validation failed", "protected identity validation error");
}

#[then(expr = "the response is a {string} identity validation error")]
#[then(expr = "the response is an {string} identity validation error")]
fn response_is_identity_validation_error(
    world: &mut SurfaceWorld,
    expected_slot: String,
) {
    assert_identity_error_response(world, &expected_slot, "identity_validation_failed");
}

#[then(expr = "the response is a {string} identity extension missing error")]
fn response_is_identity_extension_missing_error(
    world: &mut SurfaceWorld,
    expected_slot: String,
) {
    assert_identity_error_response(world, &expected_slot, "identity_extension_missing");
}

#[then(expr = "MCP server {string} received the forwarded MCP request with a VP proving the caller Agent DID")]
fn named_mcp_server_received_request_with_binding_vp(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let binding = get_mcp_binding_extension(request, &format!("MCP server '{}'", server_name));
    let vp = &binding["verifiablePresentation"];
    assert!(
        is_valid_vp(vp),
        "MCP server '{}' forwarded request identity-binding verifiablePresentation should be a valid VP, got: {}",
        server_name,
        vp
    );
}

#[then(expr = "MCP server {string} received the forwarded MCP request with a VP whose proof claims {string}")]
fn named_mcp_server_received_vp_claiming_purpose(
    world: &mut SurfaceWorld,
    server_name: String,
    purpose: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let binding = get_mcp_binding_extension(request, &format!("MCP server '{}'", server_name));
    let presentation = decode_vp(&binding["verifiablePresentation"]);
    assert_eq!(
        presentation["proof"]["proofPurpose"], purpose,
        "MCP server '{server_name}' forwarded VP should claim {purpose}, got: {presentation}"
    );
}

#[then(expr = "MCP server {string} received two forwarded MCP requests with VPs proving different caller Agent DIDs")]
fn named_mcp_server_received_two_binding_vps_for_different_dids(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let target = get_observed_target_for_actor(world, &server_name, TargetActorKind::McpServer);
    let observations = target
        .observations
        .as_ref()
        .unwrap_or_else(|| panic!("MCP server '{}' observations must be recorded", server_name));
    assert_eq!(
        observations.requests.len(),
        2,
        "expected MCP server '{}' to receive exactly two forwarded MCP requests, got {}",
        server_name,
        observations.requests.len()
    );
    let context = format!("MCP server '{}'", server_name);
    assert_json_request_body(&observations.requests[0], &context);
    assert_json_request_body(&observations.requests[1], &context);
    let first = get_did_from_mcp_binding_request(&observations.requests[0], "first MCP server request");
    let second = get_did_from_mcp_binding_request(&observations.requests[1], "second MCP server request");
    assert_ne!(first, second, "identity-binding VP holder DIDs should differ");
}

#[then(expr = "MCP server {string} received two forwarded MCP requests with VPs proving the same caller Agent DID")]
fn named_mcp_server_received_two_binding_vps_for_same_did(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let target = get_observed_target_for_actor(world, &server_name, TargetActorKind::McpServer);
    let observations = target
        .observations
        .as_ref()
        .unwrap_or_else(|| panic!("MCP server '{}' observations must be recorded", server_name));
    assert_eq!(
        observations.requests.len(),
        2,
        "expected MCP server '{}' to receive exactly two forwarded MCP requests, got {}",
        server_name,
        observations.requests.len()
    );
    let context = format!("MCP server '{}'", server_name);
    assert_json_request_body(&observations.requests[0], &context);
    assert_json_request_body(&observations.requests[1], &context);
    let first = get_did_from_mcp_binding_request(&observations.requests[0], "first MCP server request");
    let second = get_did_from_mcp_binding_request(&observations.requests[1], "second MCP server request");
    assert_eq!(first, second, "identity-binding VP holder DIDs should match");
}

#[then(expr = "MCP server {string} did not receive the raw inbound identity payload")]
fn named_mcp_server_did_not_receive_raw_inbound_identity(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let body = request.json_body();
    let meta = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .or_else(|| body.get("_meta"))
        .and_then(|m| m.as_object())
        .unwrap_or_else(|| {
            panic!("MCP server '{}' forwarded request must have a _meta object, got: {}", server_name, body)
        });
    assert!(
        !meta.contains_key("agentIdentity"),
        "MCP server '{}' forwarded request _meta should not contain raw agentIdentity, got: {}",
        server_name,
        body
    );
}

#[then(expr = "MCP server {string} received the raw inbound identity payload")]
fn named_mcp_server_received_raw_inbound_identity(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let body = request.json_body();
    let meta = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .or_else(|| body.get("_meta"))
        .and_then(|m| m.as_object())
        .unwrap_or_else(|| {
            panic!("MCP server '{}' forwarded request must have a _meta object, got: {}", server_name, body)
        });
    assert!(
        meta.contains_key("agentIdentity"),
        "MCP server '{}' forwarded request _meta should still contain raw agentIdentity when strip_raw_meta is not enabled, got: {}",
        server_name,
        body
    );
}

#[then(expr = "OAuth provider {string} received the authorization code exchange")]
fn oauth_provider_received_authorization_code_exchange(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    let requests = oauth_provider_requests(world);
    assert!(
        requests
            .iter()
            .any(|request| request
                .path_and_query
                .starts_with("/token")),
        "expected OAuth provider to receive token exchange request, got {requests:?}; callback response was {:?}",
        world.caller_response
    );
}

#[then(expr = "OAuth provider {string} was not asked to exchange an authorization code")]
fn oauth_provider_was_not_asked_to_exchange_code(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    let requests = oauth_provider_requests(world);
    assert!(requests.is_empty(), "expected no OAuth provider token exchange requests, got {requests:?}");
}

#[then(expr = "OAuth provider {string} received the refresh request")]
fn oauth_provider_received_refresh_request(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    let requests = oauth_provider_requests(world);
    let refresh_request = requests
        .iter()
        .find_map(|request| {
            if !request
                .path_and_query
                .starts_with("/token")
            {
                return None;
            }
            let params = url::form_urlencoded::parse(request.raw_body.as_bytes())
                .into_owned()
                .collect::<HashMap<String, String>>();
            (params
                .get("grant_type")
                .map(String::as_str)
                == Some("refresh_token"))
            .then_some((request, params))
        })
        .unwrap_or_else(|| panic!("expected OAuth provider to receive token refresh request, got {requests:?}"));
    let (request, params) = refresh_request;
    assert!(
        params
            .get("refresh_token")
            .is_some_and(|token| !token.is_empty()),
        "expected OAuth refresh request to include refresh_token, got body {:?}",
        request.raw_body
    );
    assert!(
        !params.contains_key("code"),
        "expected OAuth refresh request not to include authorization code, got body {:?}",
        request.raw_body
    );
}

fn latest_oauth_provider_token_request(world: &SurfaceWorld) -> crate::bdd_support::mock_server::ReceivedRequest {
    oauth_provider_requests(world)
        .into_iter()
        .rfind(|request| {
            request
                .path_and_query
                .starts_with("/token")
        })
        .expect("the OAuth provider received a token request")
}

#[then(
    expr = "OAuth provider {string}'s latest token request carries HTTP Basic credentials for client {string} and secret {string}"
)]
fn oauth_provider_token_request_carries_basic_credentials(
    world: &mut SurfaceWorld,
    _provider: String,
    client_id: String,
    secret: String,
) {
    let expected = crate::steps::provider_token::http_basic_client_credentials(&client_id, &secret);
    let request = latest_oauth_provider_token_request(world);
    assert!(
        request
            .headers
            .get("authorization")
            .is_some_and(|authorization| *authorization == expected),
        "the latest token request carried HTTP Basic credentials other than those of client {client_id}"
    );
}

#[then(expr = "OAuth provider {string}'s latest token request has no client ID or secret in its form body")]
fn oauth_provider_token_request_has_no_client_identity_in_its_form(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    let request = latest_oauth_provider_token_request(world);
    let form = url::form_urlencoded::parse(request.raw_body.as_bytes())
        .into_owned()
        .collect::<HashMap<String, String>>();
    for field in ["client_id", "client_secret"] {
        assert!(!form.contains_key(field), "the latest token request carries {field}");
    }
}

/// Delegation audit records name a provider by its record id, which is not
/// its `provider_id` slug when the gateway gave it an id of its own.
#[then(expr = "the delegation audit trail contains event {string} for OAuth provider {string}")]
async fn delegation_audit_trail_contains_event(
    world: &mut SurfaceWorld,
    event: String,
    provider: String,
) {
    let record_id = world
        .surface_config
        .provider_record_id(&provider);
    let (found, events) = eventually_delegation_audit_events(world, |events| {
        events.iter().any(|entry| {
            entry
                .get("event")
                .and_then(|value| value.as_str())
                == Some(event.as_str())
                && entry
                    .get("provider_id")
                    .and_then(|value| value.as_str())
                    == Some(record_id.as_str())
        })
    })
    .await;
    assert!(found, "expected delegation audit event '{event}' for provider '{provider}' ({record_id}), got {events:?}");
}

#[then(expr = "the gateway counts {int} active consent(s), of which the limit would end {int}")]
fn gateway_counts_active_and_ending_consents(
    world: &mut SurfaceWorld,
    active: u64,
    ending: u64,
) {
    assert_eq!(
        get_admin_response(world).body,
        serde_json::json!({"active_consents": active, "ending_consents": ending})
    );
}

/// The `consent_granted` record of a consent given under a time limit names
/// in `detail` the end the delegation vault lists for it, to the second.
#[then(expr = "the delegation audit trail records when the consent to OAuth provider {string} ends")]
async fn delegation_audit_trail_records_the_consent_end(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let held = crate::steps::when::list_delegation_vault(world).await;
    assert_eq!(held.len(), 1, "expected one delegated credential, got {held:?}");
    let end = chrono::DateTime::parse_from_rfc3339(
        held[0]["consent_expires_at"]
            .as_str()
            .unwrap_or_else(|| panic!("the delegated credential has no consent_expires_at: {}", held[0])),
    )
    .expect("a listed time is RFC 3339")
    .with_timezone(&chrono::Utc)
    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let detail = format!("consent_expires_at:{end}");
    let record_id = world
        .surface_config
        .provider_record_id(&provider);
    let (found, events) = eventually_delegation_audit_events(world, |events| {
        events.iter().any(|entry| {
            entry
                .get("event")
                .and_then(|value| value.as_str())
                == Some("consent_granted")
                && entry
                    .get("provider_id")
                    .and_then(|value| value.as_str())
                    == Some(record_id.as_str())
                && entry
                    .get("detail")
                    .and_then(|value| value.as_str())
                    == Some(detail.as_str())
        })
    })
    .await;
    assert!(
        found,
        "expected a consent_granted record with detail '{detail}' for provider '{provider}' ({record_id}), got {events:?}"
    );
}

#[then(expr = "the delegation audit trail has no event {string} for OAuth provider {string}")]
async fn delegation_audit_trail_has_no_event(
    world: &mut SurfaceWorld,
    event: String,
    provider: String,
) {
    let events = read_delegation_audit_events(world).await;
    let found = events.iter().find(|entry| {
        entry
            .get("event")
            .and_then(|value| value.as_str())
            == Some(event.as_str())
            && entry
                .get("provider_id")
                .and_then(|value| value.as_str())
                == Some(provider.as_str())
    });
    assert!(found.is_none(), "expected no delegation audit event '{event}' for provider '{provider}', got {found:?}");
}

#[then(expr = "the delegation audit trail records a refused consent for OAuth provider {string} with reason {string}")]
async fn delegation_audit_trail_records_refused_consent(
    world: &mut SurfaceWorld,
    provider: String,
    reason: String,
) {
    let (found, events) = eventually_delegation_audit_events(world, |events| {
        events.iter().any(|entry| {
            let failure = entry.pointer("/event/delegation_failed");
            failure
                .and_then(|failure| failure.get("reason"))
                .and_then(|value| value.as_str())
                == Some(reason.as_str())
                && failure
                    .and_then(|failure| failure.get("provider_id"))
                    .and_then(|value| value.as_str())
                    == Some(provider.as_str())
        })
    })
    .await;
    assert!(
        found,
        "expected a refused consent for provider '{provider}' with reason '{reason}' in the delegation audit trail, got {events:?}"
    );
}

/// Audit records reach the log shortly after the request that produced them,
/// so a check reads the log again until it holds what is expected, for up to
/// five seconds. Returns whether `expected` held and the events last read.
async fn eventually_delegation_audit_events(
    world: &mut SurfaceWorld,
    expected: impl Fn(&[serde_json::Value]) -> bool,
) -> (bool, Vec<serde_json::Value>) {
    let mut events = Vec::new();
    for _ in 0..50 {
        events = read_delegation_audit_events(world).await;
        if expected(&events) {
            return (true, events);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    (false, events)
}

/// The trail is read once it has settled, so a record written a moment after
/// the gateway answered is seen.
#[then(expr = "the delegation audit trail holds no record of event {string}")]
async fn delegation_audit_trail_holds_no_record_of_event(
    world: &mut SurfaceWorld,
    event: String,
) {
    let events = read_delegation_audit_events(world).await;
    assert!(!events.is_empty(), "the delegation audit trail is empty, so it shows nothing about {event:?}");
    let found: Vec<&serde_json::Value> = events
        .iter()
        .filter(|entry| entry["event"] == event.as_str())
        .collect();
    assert!(found.is_empty(), "expected no delegation audit record of event '{event}', got {found:?}");
}

/// A consent names its caller by identity hash, so two callers behind one
/// Agent DID are two hashes under one DID.
#[then(
    expr = "the delegation audit trail records a consent to OAuth provider {string} by two callers of one Agent DID"
)]
async fn delegation_audit_trail_records_consents_of_two_callers(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let record_id = world
        .surface_config
        .provider_record_id(&provider);
    let named = |events: &[serde_json::Value], field: &str| -> std::collections::BTreeSet<String> {
        events
            .iter()
            .filter(|entry| entry["event"] == "consent_granted" && entry["provider_id"] == record_id.as_str())
            .filter_map(|entry| entry[field].as_str())
            .map(str::to_string)
            .collect()
    };
    let (found, events) =
        eventually_delegation_audit_events(world, |events| named(events, "user_identity_hash").len() == 2).await;
    assert!(found, "expected a consent to provider '{provider}' ({record_id}) by two callers, got {events:?}");
    assert_one_agent_did(&named(&events, "agent_did"), &events);
}

/// The callers named by `records` act through one agent: `agents`, the Agent DIDs
/// the records name, is one DID.
pub(crate) fn assert_one_agent_did(
    agents: &std::collections::BTreeSet<String>,
    records: &impl std::fmt::Debug,
) {
    assert_eq!(agents.len(), 1, "the callers use one Agent DID: {records:?}");
    assert!(
        agents
            .iter()
            .all(|did| did.starts_with("did:")),
        "{agents:?}"
    );
}

#[then("the delegation audit trail does not expose delegated credential secrets")]
async fn delegation_audit_trail_does_not_expose_delegated_secrets(world: &mut SurfaceWorld) {
    let text = serde_json::to_string(&read_delegation_audit_events(world).await)
        .expect("delegation audit events should serialize");
    assert!(!text.contains("bdd-delegated-access-token"), "audit trail exposed delegated access token: {text}");
    assert!(!text.contains("bdd-delegated-refresh-token"), "audit trail exposed delegated refresh token: {text}");
    assert!(!text.contains("bdd-delegated-api-key"), "audit trail exposed delegated API key: {text}");
}

#[then("the MCP response does not expose delegated credential secrets")]
fn mcp_response_does_not_expose_delegated_secrets(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world).to_string();
    assert!(!body.contains("bdd-delegated-access-token"), "MCP response exposed delegated access token: {body}");
    assert!(!body.contains("bdd-delegated-refresh-token"), "MCP response exposed delegated refresh token: {body}");
    assert!(!body.contains("bdd-delegated-api-key"), "MCP response exposed delegated API key: {body}");
}

#[then(expr = "the delegation audit trail identifies caller {string}")]
async fn delegation_audit_trail_identifies_caller(
    world: &mut SurfaceWorld,
    caller: String,
) {
    let (found, events) = eventually_delegation_audit_events(world, |events| {
        events.iter().any(|event| {
            event
                .get("caller")
                .and_then(|caller| caller.get("sub"))
                .and_then(|sub| sub.as_str())
                == Some(caller.as_str())
        })
    })
    .await;
    assert!(found, "expected delegation audit trail to identify caller '{caller}', got {events:?}");
}

#[then("the delegation audit trail identifies the caller Agent DID")]
async fn delegation_audit_trail_identifies_caller_agent_did(world: &mut SurfaceWorld) {
    let (found, events) = eventually_delegation_audit_events(world, |events| {
        events
            .iter()
            .any(|event| event_contains_text(event, "did:"))
    })
    .await;
    assert!(found, "expected delegation audit trail to identify caller Agent DID, got {events:?}");
}

#[then(expr = "the delegation audit trail identifies MCP tool {string}")]
async fn delegation_audit_trail_identifies_mcp_tool(
    world: &mut SurfaceWorld,
    tool: String,
) {
    let (found, events) = eventually_delegation_audit_events(world, |events| {
        events.iter().any(|event| {
            event
                .get("mcp_tool_name")
                .and_then(|value| value.as_str())
                == Some(tool.as_str())
        })
    })
    .await;
    assert!(found, "expected delegation audit trail to identify MCP tool '{tool}', got {events:?}");
}

#[then(expr = "the VP received by MCP server {string} includes selected caller identity field {string}")]
fn mcp_server_received_vp_with_selected_caller_identity_field(
    world: &mut SurfaceWorld,
    server_name: String,
    field: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    let binding = get_mcp_binding_extension(request, &format!("MCP server '{}'", server_name));
    let material = expand_encoded_value(&binding).to_string();
    let leaf = field
        .rsplit('.')
        .next()
        .unwrap_or(&field);
    assert!(
        material.contains(leaf),
        "expected MCP request VP material to include selected identity field '{field}', got {material}"
    );
}

#[then(expr = "the MCP response does not ask caller {string} for consent")]
fn mcp_response_does_not_ask_for_consent(
    world: &mut SurfaceWorld,
    caller: String,
) {
    let body = get_response_body_value(world).to_string();
    assert!(!body.contains("consent_required"), "MCP response asked caller '{caller}' for consent: {body}");
}

#[then(expr = "MCP server {string} received the later MCP tool call")]
fn mcp_server_received_later_tool_call(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let target = get_observed_target_for_actor(world, &server_name, TargetActorKind::McpServer);
    let context = format!("MCP server '{}'", server_name);
    let request = get_observed_target_requests(target, &context)
        .last()
        .unwrap_or_else(|| panic!("{context} did not receive the later MCP tool call"));
    let body = request.json_body();
    assert_mcp_method(&body, "tools/call", &context);
}

fn oauth_provider_requests(world: &SurfaceWorld) -> Vec<crate::bdd_support::mock_server::ReceivedRequest> {
    world
        .collaborator_target(crate::bdd_support::actors::SECONDARY_COLLABORATOR_KEY)
        .observations
        .as_ref()
        .map(|observations| observations.requests.clone())
        .unwrap_or_default()
}

async fn read_delegation_audit_events(world: &mut SurfaceWorld) -> Vec<serde_json::Value> {
    crate::steps::when::read_delegation_audit_trail(world).await;
    get_admin_response(world)
        .body
        .get("events")
        .and_then(|events| events.as_array())
        .cloned()
        .unwrap_or_else(|| {
            panic!("admin delegation audit response should include events, got {}", get_admin_response(world).body)
        })
}

fn consent_entry<'a>(
    body: &'a serde_json::Value,
    provider: &str,
) -> Option<&'a serde_json::Value> {
    body.get("consent_required")
        .and_then(|entries| entries.as_array())
        .and_then(|entries| {
            entries.iter().find(|entry| {
                entry
                    .get("provider_name")
                    .and_then(|value| value.as_str())
                    == Some(provider)
            })
        })
}

#[then(expr = "the payload capture includes a derived identity schema")]
fn payload_capture_includes_derived_identity_schema(world: &mut SurfaceWorld) {
    world
        .derived_identity_schema
        .as_ref()
        .expect("derived identity schema must be captured");
}

#[then(expr = "the derived identity schema includes field {string}")]
fn derived_identity_schema_includes_field(
    world: &mut SurfaceWorld,
    field: String,
) {
    let schema = world
        .derived_identity_schema
        .as_ref()
        .expect("derived identity schema must be captured");
    assert!(
        identity_schema_has_field(schema, &field),
        "expected derived identity schema to include field {field}; schema: {schema}"
    );
}

fn event_contains_text(
    event: &serde_json::Value,
    needle: &str,
) -> bool {
    expanded_audit_event_material(event).contains(needle)
}

fn expanded_audit_event_material(event: &serde_json::Value) -> String {
    expand_encoded_value(event).to_string()
}

fn expand_encoded_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => decode_jwt_payload(text)
            .or_else(|| serde_json::from_str::<serde_json::Value>(text).ok())
            .map(|decoded| expand_encoded_value(&decoded))
            .unwrap_or_else(|| serde_json::Value::String(text.clone())),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(expand_encoded_value)
                .collect(),
        ),
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), expand_encoded_value(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn decode_jwt_payload(text: &str) -> Option<serde_json::Value> {
    let parts = text
        .split('.')
        .collect::<Vec<_>>();
    if parts.len() != 3 {
        return None;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .ok()?;
    serde_json::from_slice::<serde_json::Value>(&payload).ok()
}

#[then(expr = "agent {string} received the forwarded request")]
async fn agent_received_forwarded_request(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let requests = world
        .runtimes
        .targets
        .get(&agent_name)
        .expect("Target must be present")
        .requests()
        .await;

    let sent_body = get_sent_body(world).clone();

    assert!(
        requests
            .last()
            .expect("agent should have received at least one request")
            .json_body()
            == sent_body,
        "expected agent '{}' to receive at least one request, but it received none",
        agent_name
    );
}

#[then(expr = "the response body matches agent {string} response")]
async fn response_body_matches_agent_response(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let expected_response = world
        .actors
        .target(&agent_name)
        .expect("Target must be present")
        .fixture
        .as_ref()
        .expect("Fixture must be present")
        .response
        .body
        .clone();
    let received_response = get_response_body_value(world).clone();
    assert!(
        received_response == expected_response,
        "expected response body to match agent '{}' response.\nExpected: {}\nReceived: {}",
        agent_name,
        expected_response,
        received_response
    );
}

#[then(expr = "agent {string} was not called")]
async fn agent_x_was_not_called(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let requests = world
        .runtimes
        .targets
        .get(&agent_name)
        .expect("Target must be present")
        .requests()
        .await;
    assert!(
        requests.is_empty(),
        "expected agent '{}' not to be called, but it received {} calls",
        agent_name,
        requests.len()
    );
}

#[then(expr = "agent {string} is called by path {string}")]
async fn agent_x_is_called_by_path_y(
    world: &mut SurfaceWorld,
    agent_name: String,
    path: String,
) {
    let requests = world
        .runtimes
        .targets
        .get(&agent_name)
        .expect("Target must be present")
        .requests()
        .await;

    let last_request = requests
        .last()
        .expect("Agent must be called at least once");

    assert!(
        last_request.path_and_query == path,
        "expected agent '{}' to be called by path '{}', but it was called by '{}'",
        agent_name,
        path,
        last_request.path_and_query
    );
}

#[then("the agent card url points to the gateway listen address")]
fn agent_card_url_points_to_gateway(world: &mut SurfaceWorld) {
    let gateway_port = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .gateway_port;
    let body = get_response_body_value(world);
    let url = body
        .get("url")
        .and_then(|v| v.as_str())
        .expect("agent card must expose a top-level url field");
    let needle = format!("localhost:{}", gateway_port);
    assert!(
        url.contains(&needle),
        "agent card url should advertise the gateway listen address (contains '{}'), got '{}'",
        needle,
        url
    );
}

#[then(expr = "the agent card url does not contain managed agent {string} endpoint")]
fn agent_card_url_excludes_managed_agent_endpoint(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let managed_agent_url = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .mock
        .url();
    let managed_agent_host = managed_agent_url
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let body = get_response_body_value(world);
    let url = body
        .get("url")
        .and_then(|v| v.as_str())
        .expect("agent card must expose a top-level url field");
    assert!(
        !url.contains(managed_agent_host),
        "agent card url for managed agent '{}' must not leak Target host '{}', got '{}'",
        agent_name,
        managed_agent_host,
        url
    );
}

#[then(expr = "managed agent {string} received the agent card request at path {string}")]
fn managed_agent_received_agent_card_at_path(
    world: &mut SurfaceWorld,
    agent_name: String,
    expected_path: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_eq!(
        request.method, "GET",
        "agent card request to managed agent '{}' must be a GET, got '{}'",
        agent_name, request.method
    );
    assert_eq!(
        request.path_and_query, expected_path,
        "agent card request to managed agent '{}' must hit configured path '{}', got '{}'",
        agent_name, expected_path, request.path_and_query
    );
}

#[then(expr = "managed agent {string} received a {word} request at path {string}")]
fn managed_agent_received_method_request_at_path(
    world: &mut SurfaceWorld,
    agent_name: String,
    method: String,
    expected_path: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_eq!(
        request.method, method,
        "request to managed agent '{}' must be a {}, got '{}'",
        agent_name, method, request.method
    );
    assert_eq!(
        request.path_and_query, expected_path,
        "request to managed agent '{}' must hit path '{}', got '{}'",
        agent_name, expected_path, request.path_and_query
    );
}

#[then(expr = "managed agent {string} did not receive a {word} request at path {string}")]
fn managed_agent_did_not_receive_method_request_at_path(
    world: &mut SurfaceWorld,
    agent_name: String,
    method: String,
    path: String,
) {
    let requests = get_observed_target_requests(
        get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent),
        &format!("managed agent '{agent_name}'"),
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.method == method && request.path_and_query == path),
        "managed agent '{agent_name}' must not receive {method} {path}, got {:?}",
        requests
            .iter()
            .map(|request| format!("{} {}", request.method, request.path_and_query))
            .collect::<Vec<_>>()
    );
}

#[then(expr = "the agent card field {string} points to the gateway listen address")]
fn agent_card_field_points_to_gateway(
    world: &mut SurfaceWorld,
    field_name: String,
) {
    let gateway_port = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .gateway_port;
    let body = get_response_body_value(world);
    let actual = body
        .get(&field_name)
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent card must expose top-level string field '{}', got: {}", field_name, body));
    let needle = format!("localhost:{}", gateway_port);
    assert!(
        actual.contains(&needle),
        "agent card field '{}' should point to the gateway listen address (contains '{}'), got '{}'",
        field_name,
        needle,
        actual
    );
}

#[then("the agent card first endpoint url points to the gateway listen address")]
fn agent_card_first_endpoint_url_points_to_gateway(world: &mut SurfaceWorld) {
    let gateway_port = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .gateway_port;
    let body = get_response_body_value(world);
    let url = body
        .get("endpoints")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|first| first.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent card must expose endpoints[0].url, got: {}", body));
    let needle = format!("localhost:{}", gateway_port);
    assert!(
        url.contains(&needle),
        "agent card endpoints[0].url should point to the gateway listen address (contains '{}'), got '{}'",
        needle,
        url
    );
}

/// Assert the Target's host appears **nowhere** in the served agent card.
///
/// Stronger than the per-field assertions: it covers nested arrays such as
/// `supportedInterfaces[]` and `additionalInterfaces[]`, and it fails if a future
/// URL-bearing field is added that the rewriter does not yet know about. Any URL
/// left pointing at the upstream would let a caller dial it directly and bypass the
/// gateway's authentication, policy and identity injection.
#[then(expr = "the agent card does not contain managed agent {string} endpoint anywhere")]
fn agent_card_excludes_managed_agent_endpoint_anywhere(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let managed_agent_url = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .mock
        .url();
    let managed_agent_host = managed_agent_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_string();
    let body = get_response_body_value(world);
    let serialized = serde_json::to_string(body).expect("agent card must serialize");
    for leaked_host in [managed_agent_host.as_str(), PUBLISHED_MANAGED_AGENT_HOST] {
        assert!(
            !serialized.contains(leaked_host),
            "agent card for managed agent '{}' leaks Target host '{}' somewhere: {}",
            agent_name,
            leaked_host,
            serialized
        );
    }
}

#[then(expr = "the response does not contain managed agent {string} endpoint")]
fn response_excludes_managed_agent_endpoint(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    agent_card_excludes_managed_agent_endpoint_anywhere(world, agent_name);
}

/// Host the managed-agent card fixtures publish as their own endpoint.
const PUBLISHED_MANAGED_AGENT_HOST: &str = "managed-agent.local";

#[then(expr = "every interface url in the agent card points to the gateway listen address")]
fn agent_card_interface_urls_point_to_gateway(world: &mut SurfaceWorld) {
    let body = get_response_body_value(world).clone();
    assert_interface_urls_point_to_gateway(world, &body);
}

#[then(expr = "every interface url in the extended agent card points to the gateway listen address")]
fn extended_agent_card_interface_urls_point_to_gateway(world: &mut SurfaceWorld) {
    let card = get_response_body_value(world)["result"].clone();
    assert_interface_urls_point_to_gateway(world, &card);
}

#[then(expr = "the extended agent card lists its supported interfaces in the order {string}")]
fn extended_agent_card_interface_order(
    world: &mut SurfaceWorld,
    expected: String,
) {
    let card = &get_response_body_value(world)["result"];
    let bindings: Vec<&str> = card["supportedInterfaces"]
        .as_array()
        .unwrap_or_else(|| panic!("extended agent card must expose supportedInterfaces, got: {card}"))
        .iter()
        .filter_map(|interface| interface["protocolBinding"].as_str())
        .collect();
    let expected: Vec<&str> = expected
        .split(',')
        .map(str::trim)
        .collect();
    assert_eq!(bindings, expected, "interface order must be preserved, got: {card}");
}

fn assert_interface_urls_point_to_gateway(
    world: &SurfaceWorld,
    card: &serde_json::Value,
) {
    let gateway_base = format!(
        "http://localhost:{}/",
        world
            .infra
            .as_ref()
            .expect("scenario infra must be initialised before asserting on the agent card")
            .gateway_port
    );
    let mut checked = 0;
    for key in ["supportedInterfaces", "additionalInterfaces"] {
        for interface in card
            .get(key)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let url = interface
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("every {key} entry must carry a url, got: {interface}"));
            assert!(
                url.starts_with(&gateway_base),
                "{key} url should point to the gateway ('{gateway_base}...'), got '{url}' in {card}"
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "agent card must expose at least one interface url, got: {card}");
}

#[then(expr = "the agent card field {string} does not contain managed agent {string} endpoint")]
fn agent_card_field_excludes_managed_agent_endpoint(
    world: &mut SurfaceWorld,
    field_name: String,
    agent_name: String,
) {
    let managed_agent_url = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .mock
        .url();
    let managed_agent_host = managed_agent_url
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let body = get_response_body_value(world);
    let actual = body
        .get(&field_name)
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent card must expose top-level string field '{}', got: {}", field_name, body));
    assert!(
        !actual.contains(managed_agent_host),
        "agent card field '{}' for managed agent '{}' must not leak Target host '{}', got '{}'",
        field_name,
        agent_name,
        managed_agent_host,
        actual
    );
}

#[then(expr = "the agent card first endpoint url does not contain managed agent {string} endpoint")]
fn agent_card_first_endpoint_url_excludes_managed_agent_endpoint(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let managed_agent_url = world
        .infra
        .as_ref()
        .expect("scenario infra must be initialised before asserting on the agent card")
        .mock
        .url();
    let managed_agent_host = managed_agent_url
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let body = get_response_body_value(world);
    let url = body
        .get("endpoints")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|first| first.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent card must expose endpoints[0].url, got: {}", body));
    assert!(
        !url.contains(managed_agent_host),
        "agent card endpoints[0].url for managed agent '{}' must not leak Target host '{}', got '{}'",
        agent_name,
        managed_agent_host,
        url
    );
}

fn primary_mock_for<'a>(
    world: &'a SurfaceWorld,
    server_name: &str,
) -> &'a crate::bdd_support::mock_server::MockServer {
    assert_eq!(
        world
            .actors
            .target_collaborator_key(server_name),
        crate::bdd_support::actors::PRIMARY_COLLABORATOR_KEY,
        "MCP server '{server_name}' must be the primary target"
    );
    &world
        .infra
        .as_ref()
        .expect("scenario infrastructure")
        .mock
}

#[then(expr = "the response does not include header {string}")]
fn response_does_not_include_header(
    world: &mut SurfaceWorld,
    header_name: String,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response");
    assert!(
        !response
            .headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case(&header_name)),
        "response must not include '{header_name}': {:?}",
        response.headers
    );
}

#[then(expr = "the caller receives MCP progress before MCP server {string} completes the tool")]
fn caller_receives_progress_before_completion(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    primary_mock_for(world, &server_name);
    let progress = world
        .mcp_stream_progress
        .as_ref()
        .expect("the caller received no message while the tool was running");
    assert_eq!(progress["method"], "notifications/progress", "expected an MCP progress notification, got {progress}");
    let sent_token = world
        .sent_body
        .as_ref()
        .and_then(|body| body.pointer("/params/_meta/progressToken"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        progress["params"]["progressToken"], sent_token,
        "progress must carry the caller's progress token, got {progress}"
    );
    assert!(
        world.mcp_progress_before_completion,
        "MCP server '{server_name}' completed the tool before the caller received progress"
    );
}

#[then("the MCP response stream closes after the final response")]
fn mcp_response_stream_closes_after_final(world: &mut SurfaceWorld) {
    assert!(world.mcp_stream_closed_after_final, "the response stream must end after its final response");
}

#[then(expr = "MCP server {string} stops processing the cancelled tool call")]
async fn mcp_server_stops_processing_cancelled_call(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let mock = primary_mock_for(world, &server_name);
    for _ in 0..100 {
        if mock.stream_cancelled().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("MCP server '{server_name}' kept processing after the caller disconnected");
}

#[then("the MCP response stream is closed")]
fn mcp_response_stream_is_closed(world: &mut SurfaceWorld) {
    assert!(world.mcp_stream.is_none(), "the caller's MCP response stream is closed");
}

async fn target_token_requests(world: &SurfaceWorld) -> Vec<HashMap<String, String>> {
    world
        .infra
        .as_ref()
        .and_then(|infra| {
            infra
                .target_token_endpoint
                .as_ref()
        })
        .expect("the credential provider must serve a token endpoint")
        .requests()
        .await
        .iter()
        .map(|request| serde_urlencoded::from_str(&request.raw_body).expect("a token request is form encoded"))
        .collect()
}

/// The gateway's log with terminal colour codes removed.
pub(crate) fn gateway_log(world: &SurfaceWorld) -> String {
    let path = world
        .infra
        .as_ref()
        .expect("the gateway must be running")
        ._temp_dir
        .path()
        .join("gateway.log");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("the scenario must keep the gateway log first: {}: {error}", path.display()));
    let mut plain = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for skipped in chars.by_ref() {
                if skipped.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain
}

fn warning_lines_containing(
    world: &SurfaceWorld,
    text: &str,
) -> Vec<String> {
    log_lines_containing(world, "WARN", text)
}

fn log_lines_containing(
    world: &SurfaceWorld,
    level: &str,
    text: &str,
) -> Vec<String> {
    gateway_log(world)
        .lines()
        .filter(|line| line.contains(level) && line.contains(text))
        .map(str::to_string)
        .collect()
}

#[then(expr = "the gateway log has a warning containing {string}")]
fn gateway_log_has_warning(
    world: &mut SurfaceWorld,
    text: String,
) {
    assert!(
        !warning_lines_containing(world, &text).is_empty(),
        "the gateway log has no warning containing {text:?}:\n{}",
        gateway_log(world)
    );
}

#[then(expr = "the gateway log has no warning containing {string}")]
fn gateway_log_has_no_warning(
    world: &mut SurfaceWorld,
    text: String,
) {
    let lines = warning_lines_containing(world, &text);
    assert!(lines.is_empty(), "the gateway log has warnings containing {text:?}: {lines:?}");
}

#[then(expr = "the gateway log has an error containing {string}")]
fn gateway_log_has_error(
    world: &mut SurfaceWorld,
    text: String,
) {
    assert!(
        !log_lines_containing(world, "ERROR", &text).is_empty(),
        "the gateway log has no error containing {text:?}:\n{}",
        gateway_log(world)
    );
}

#[then(expr = "the gateway log has no error containing {string}")]
fn gateway_log_has_no_error(
    world: &mut SurfaceWorld,
    text: String,
) {
    let lines = log_lines_containing(world, "ERROR", &text);
    assert!(lines.is_empty(), "the gateway log has errors containing {text:?}: {lines:?}");
}

#[then(expr = "the startup report names the {word} {string} as breaking the rule {string} in {word} mode")]
fn startup_report_names_breach(
    world: &mut SurfaceWorld,
    subject: String,
    id: String,
    rule: String,
    mode: String,
) {
    let enforced = match mode.as_str() {
        "enforce" => true,
        "warn" => false,
        other => panic!("unknown credential rule mode {other:?}"),
    };
    let expected = format!("subject=\"{subject}\" id={id} ");
    let rule_and_mode = format!("rule=\"{rule}\" enforced={enforced}");
    let reports = warning_lines_containing(world, "Stored configuration breaks a credential policy rule");
    assert!(
        reports
            .iter()
            .any(|line| line.contains(&expected) && line.contains(&rule_and_mode)),
        "the startup report does not name the {subject} {id} for rule {rule} in {mode} mode: {reports:?}"
    );
}

#[then(expr = "the startup report does not name the {word} {string} as breaking the rule {string}")]
fn startup_report_does_not_name_breach(
    world: &mut SurfaceWorld,
    subject: String,
    id: String,
    rule: String,
) {
    let expected = format!("subject=\"{subject}\" id={id} ");
    let rule_field = format!("rule=\"{rule}\"");
    let reports = warning_lines_containing(world, "Stored configuration breaks a credential policy rule");
    assert!(
        !reports
            .iter()
            .any(|line| line.contains(&expected) && line.contains(&rule_field)),
        "the startup report names the {subject} {id} for rule {rule}: {reports:?}"
    );
}

#[then("the gateway log shows no credential provider secret or token")]
fn gateway_log_shows_no_provider_secret(world: &mut SurfaceWorld) {
    use crate::bdd_support::config::target_auth::{
        TARGET_AUTH_CLIENT_ID_VALUE, TARGET_AUTH_CLIENT_SECRET_VALUE, TARGET_AUTH_PROVIDER_TOKEN,
    };
    use base64::Engine;
    let log = gateway_log(world);
    let basic_credentials = base64::engine::general_purpose::STANDARD
        .encode(format!("{TARGET_AUTH_CLIENT_ID_VALUE}:{TARGET_AUTH_CLIENT_SECRET_VALUE}"));
    for secret in [TARGET_AUTH_PROVIDER_TOKEN, TARGET_AUTH_CLIENT_SECRET_VALUE, basic_credentials.as_str()] {
        assert!(!log.contains(secret), "the gateway log shows a credential provider secret or token");
    }
}

#[then(expr = "the credential provider received {int} token request(s)")]
async fn target_credential_provider_received_token_requests(
    world: &mut SurfaceWorld,
    expected: usize,
) {
    let observed = target_token_requests(world)
        .await
        .len();
    assert_eq!(observed, expected, "the credential provider received {observed} token requests, expected {expected}");
}

#[then(expr = "the credential provider received a client credentials grant from client {string} for scope {string}")]
async fn target_credential_provider_received_client_credentials_grant(
    world: &mut SurfaceWorld,
    client_id: String,
    scope: String,
) {
    let requests = target_token_requests(world).await;
    let grant = requests
        .first()
        .expect("the token endpoint received a grant");
    let field = |name: &str| {
        grant
            .get(name)
            .map(String::as_str)
    };
    assert_eq!(
        field("grant_type"),
        Some("client_credentials"),
        "the credential provider received grant_type {:?}, expected client_credentials",
        field("grant_type")
    );
    assert_eq!(
        field("client_id"),
        Some(client_id.as_str()),
        "the credential provider received client_id {:?}, expected {client_id}",
        field("client_id")
    );
    assert_eq!(
        field("scope"),
        Some(scope.as_str()),
        "the credential provider received scope {:?}, expected {scope}",
        field("scope")
    );
    assert!(
        !grant.contains_key("assertion"),
        "a client credentials grant carries no assertion, but the credential provider received one"
    );
}

#[then("the credential provider received a JWT Bearer grant signed with the provider key")]
async fn target_credential_provider_received_signed_jwt_bearer_grant(world: &mut SurfaceWorld) {
    use crate::bdd_support::config::target_auth::{
        TARGET_AUTH_JWT_ISSUER, TARGET_AUTH_PROVIDER_SCOPE, target_auth_signing_key,
    };

    let requests = target_token_requests(world).await;
    let grant = requests
        .first()
        .expect("the token endpoint received a grant");
    assert_eq!(grant["grant_type"], "urn:ietf:params:oauth:grant-type:jwt-bearer");
    let token_endpoint = world
        .surface_config
        .target_auth_provider
        .as_ref()
        .and_then(|provider| {
            provider
                .token_endpoint
                .clone()
        })
        .expect("the token endpoint was configured");
    let header = jsonwebtoken::decode_header(&grant["assertion"]).expect("the assertion is a JWT");
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), Some("bdd-target-key-id"));
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_audience(&[token_endpoint]);
    validation.set_issuer(&[TARGET_AUTH_JWT_ISSUER]);
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        &grant["assertion"],
        &jsonwebtoken::DecodingKey::from_rsa_pem(
            target_auth_signing_key()
                .public_pem
                .as_bytes(),
        )
        .unwrap(),
        &validation,
    )
    .expect("the grant is signed with the provider key")
    .claims;
    assert_eq!(claims["scope"], TARGET_AUTH_PROVIDER_SCOPE);
}
