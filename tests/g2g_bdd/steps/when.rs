//! When steps — caller actions against a surface. The first action boots the
//! topology (`G2gWorld::start`) before sending.

use cucumber::when;
use futures::future::join_all;
use reqwest::Client;
use serde_json::Value;
use tokio::time::{Duration, timeout};

use crate::bdd_support::admin_client::AdminApiClient;
use crate::bdd_support::caller::post_json;
use crate::bdd_support::gateway_process::G2G_TEST_AUTH_TOKEN;
use crate::bdd_support::http::{collect_headers, parse_json_or_sse_body};
use crate::bdd_support::json_rpc::{
    McpVersion, attach_agent_identity_payload, attach_identity_proof, build_a2a_request_body,
    build_mcp_agent_identity_payload, build_mcp_echo_request_bodies, build_mcp_initialize_body,
    build_mcp_initialized_notification_body, build_mcp_list_tools_body, build_mcp_request_without_method_body,
    build_mcp_tool_call_body, build_modern_mcp_list_tools_body, build_modern_mcp_tool_call_body,
    modern_mcp_request_headers,
};
use crate::bdd_support::mcp_consent::build_consent_capable_tool_call_body;
use crate::world::{ConcurrentResponse, ConformanceRun, G2gWorld};

const CONCURRENT_MCP_TIMEOUT: Duration = Duration::from_secs(90);

/// The managed agent calls its gateway's outbound listener. What it presents
/// follows from its state: the `agent-identity/v1` payload when its surface
/// derives the managed identity from the payload, and any identity proof it
/// obtained earlier in the scenario.
pub(crate) async fn send_a2a_request_through_transit_point(
    world: &mut G2gWorld,
    agent_name: &str,
    transit_point: &str,
    headers: Vec<(String, String)>,
) {
    world
        .topology
        .actors
        .expect_target_kind(agent_name, crate::bdd_support::actors::TargetActorKind::ManagedAgent);
    world.start().await;
    world
        .remember_fabric_baselines()
        .await;

    let (url, managed_identity) = transit_point_url(world, transit_point);
    let mut body = build_a2a_request_body();
    if managed_identity {
        attach_agent_identity_payload(&mut body);
    }
    if let Some(proof) = world
        .obtained_identity_proofs
        .get(agent_name)
    {
        attach_identity_proof(&mut body, proof);
    }
    send_through_transit_point(world, &url, body, &headers).await;
}

/// The URL of `transit_point` on its gateway's outbound listener, the route
/// the gateway derives for the point whatever its listen_path
/// (`/outbound<surface route>/<alias>`), and whether its surface takes the
/// managed identity from the payload.
fn transit_point_url(
    world: &G2gWorld,
    transit_point: &str,
) -> (String, bool) {
    let link = world.transit_point_link(transit_point);
    let gw_index = link.from_gw;
    let outbound_port = world
        .harness()
        .gw(gw_index)
        .outbound_port
        .unwrap_or_else(|| panic!("gateway {gw_index} has no outbound listener for Transit Point '{transit_point}'"));
    let surface = world.surface_spec(gw_index, &link.from_surface);
    let route = surface
        .route
        .trim_end_matches('/');
    (format!("http://127.0.0.1:{outbound_port}/outbound{route}/{transit_point}"), surface.managed_identity)
}

/// Send `body` to a Transit Point and keep what its caller saw.
async fn send_through_transit_point(
    world: &mut G2gWorld,
    url: &str,
    body: Value,
    headers: &[(String, String)],
) {
    world.sent_body = Some(body.clone());
    let response = post_json(&Client::new(), url, &body, headers)
        .await
        .expect("Transit Point request must succeed at the transport layer");
    world.response_status = Some(response.status);
    world.response_content_type = response.content_type;
    world.response_body = Some(response.body);
    world.response_text = Some(response.text);
}

#[when(
    regex = r#"^managed agent "([^"]+)" sends an A2A message/send request through Transit Point "([^"]+)" with header "([^"]+)" set to "([^"]+)"$"#
)]
pub async fn managed_agent_sends_a2a_request_through_transit_point_with_header(
    world: &mut G2gWorld,
    agent_name: String,
    transit_point: String,
    header: String,
    value: String,
) {
    send_a2a_request_through_transit_point(world, &agent_name, &transit_point, vec![(header, value)]).await;
}

#[when(
    regex = r#"^managed agent \"([^\"]+)\" sends an A2A message/send request through Transit Point \"([^\"]+)\" with header \"([^\"]+)\" set to \"([^\"]+)\" and header \"([^\"]+)\" set to \"([^\"]+)\"$"#
)]
pub async fn managed_agent_sends_a2a_request_through_transit_point_with_two_headers(
    world: &mut G2gWorld,
    agent_name: String,
    transit_point: String,
    first_header: String,
    first_value: String,
    second_header: String,
    second_value: String,
) {
    send_a2a_request_through_transit_point(
        world,
        &agent_name,
        &transit_point,
        vec![(first_header, first_value), (second_header, second_value)],
    )
    .await;
}

/// The MCP server behind an MCP surface calls a tool through its gateway's
/// outbound listener, presenting its `agentIdentity` payload in `_meta` when
/// its surface derives the managed identity from the payload.
#[when(
    expr = "MCP server {string} invokes MCP tool {string} through Transit Point {string} using protocol version {string}"
)]
async fn mcp_server_invokes_modern_mcp_tool_through_transit_point(
    world: &mut G2gWorld,
    server_name: String,
    tool: String,
    transit_point: String,
    protocol_version: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, crate::bdd_support::actors::TargetActorKind::McpServer);
    world.start().await;
    world
        .remember_fabric_baselines()
        .await;

    let (url, managed_identity) = transit_point_url(world, &transit_point);
    let protocol_version = McpVersion::from(protocol_version.as_str());
    let mut body = build_modern_mcp_tool_call_body(serde_json::json!("modern-mcp-tool-call"), &tool, &protocol_version);
    if managed_identity {
        body["params"]["_meta"]["agentIdentity"] = build_mcp_agent_identity_payload();
    }
    let mut headers = modern_mcp_request_headers(&protocol_version, "tools/call");
    headers.push(("Mcp-Name".to_string(), tool));
    send_through_transit_point(world, &url, body, &headers).await;
}

#[when(regex = r#"^managed agent "([^"]+)" sends an A2A message/send request through Transit Point "([^"]+)"$"#)]
pub async fn managed_agent_sends_a2a_request_through_transit_point(
    world: &mut G2gWorld,
    agent_name: String,
    transit_point: String,
) {
    send_a2a_request_through_transit_point(world, &agent_name, &transit_point, Vec::new()).await;
}

/// The transit token the gateway gave managed agent `agent_name` with the
/// last request it forwarded to it.
pub(crate) async fn transit_token_received_by(
    world: &G2gWorld,
    agent_name: &str,
) -> String {
    last_transit_token_received_by(world, agent_name)
        .await
        .unwrap_or_else(|| panic!("managed agent '{agent_name}' received no transit token"))
}

/// The transit token on the last request `agent_name` served, other than an
/// agent card fetch, its surface's configured card location included, if it
/// carried one.
pub(crate) async fn last_transit_token_received_by(
    world: &G2gWorld,
    agent_name: &str,
) -> Option<String> {
    let (gw_index, surface_id) = world.target(agent_name);
    let card_location = world
        .surface_spec(gw_index, &surface_id)
        .agent_card_path
        .clone();
    world
        .harness()
        .gw(gw_index)
        .mock(&surface_id)
        .unwrap_or_else(|| panic!("no managed agent backing surface '{surface_id}' on gateway {gw_index}"))
        .requests()
        .await
        .into_iter()
        .rev()
        .find(|request| {
            !request
                .path_and_query
                .contains(".well-known/agent")
                && card_location.as_deref()
                    != Some(
                        request
                            .path_and_query
                            .as_str(),
                    )
        })
        .and_then(|request| {
            request
                .headers
                .get("x-transit-token")
                .cloned()
        })
}

#[when(expr = "managed agent {string} calls Transit Point {string} with the transit token it received")]
pub async fn managed_agent_calls_transit_point_with_its_transit_token(
    world: &mut G2gWorld,
    agent_name: String,
    transit_point: String,
) {
    let token = transit_token_received_by(world, &agent_name).await;
    send_a2a_request_through_transit_point(
        world,
        &agent_name,
        &transit_point,
        vec![("x-transit-token".to_string(), token)],
    )
    .await;
}

#[when(
    expr = "managed agent {string} calls Transit Point {string} with the transit token managed agent {string} received"
)]
pub async fn managed_agent_calls_transit_point_with_another_agents_transit_token(
    world: &mut G2gWorld,
    agent_name: String,
    transit_point: String,
    token_holder: String,
) {
    let token = transit_token_received_by(world, &token_holder).await;
    send_a2a_request_through_transit_point(
        world,
        &agent_name,
        &transit_point,
        vec![("x-transit-token".to_string(), token)],
    )
    .await;
}

/// More Transit Point calls than any relay between two agents can make before
/// the hop limit stops it.
const MAX_RELAY_CALLS: usize = 20;

/// Each managed agent in turn calls its Transit Point to the other's gateway
/// with the transit token its last request carried, as two agents handing a
/// request back and forth would, until a call is refused.
#[when(
    expr = "managed agents {string} and {string} pass the request back and forth through Transit Points {string} and {string}"
)]
pub async fn managed_agents_pass_the_request_back_and_forth(
    world: &mut G2gWorld,
    first_agent: String,
    second_agent: String,
    first_transit_point: String,
    second_transit_point: String,
) {
    let turns = [(first_agent, first_transit_point), (second_agent, second_transit_point)];
    let mut forwarded = 0;
    for (agent_name, transit_point) in turns
        .iter()
        .cycle()
        .take(MAX_RELAY_CALLS)
    {
        let token = transit_token_received_by(world, agent_name).await;
        send_a2a_request_through_transit_point(
            world,
            agent_name,
            transit_point,
            vec![("x-transit-token".to_string(), token)],
        )
        .await;
        if world.response_status != Some(200) {
            break;
        }
        forwarded += 1;
    }
    world.relayed_transit_point_calls = Some(forwarded);
}

#[when(expr = "the caller sends a Fabric A2A request through gateway {int} surface {string}")]
pub async fn a2a_request_sent_to_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(world, gw_index, &surface_name, build_a2a_request_body(), &[]).await;
}

/// The trace the caller names in [`a2a_request_with_trace_headers`], in its
/// written form.
pub(crate) const CALLER_TRACE_ID: &str = "0af7651916cd43dd8448eb211c80319c";
/// The `traceparent` the caller sends, naming [`CALLER_TRACE_ID`].
pub(crate) const CALLER_TRACEPARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
/// The `tracestate` the caller sends.
pub(crate) const CALLER_TRACESTATE: &str = "rojo=00f067aa0ba902b7";

/// The name of the one surface `gw_index` serves.
pub(crate) fn only_surface_of(
    world: &G2gWorld,
    gw_index: usize,
) -> String {
    let names: Vec<&String> = world
        .topology
        .surface_names
        .iter()
        .filter(|(_, (gateway, _))| *gateway == gw_index)
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names.len(), 1, "gateway {gw_index} must serve exactly one surface, it serves {names:?}");
    names[0].clone()
}

/// An A2A message to the surface of gateway `gw_index`, naming the caller's
/// trace in a hyphenated `X-Gateway-Trace-Id` and a `traceparent` of the same
/// trace, with the caller's `tracestate`.
#[when(expr = "the caller sends a request to gateway {int} with X-Gateway-Trace-Id, traceparent and tracestate set")]
pub async fn a2a_request_with_trace_headers(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world.start().await;
    let surface_name = only_surface_of(world, gw_index);
    let headers = [
        ("x-gateway-trace-id".to_string(), "0af76519-16cd-43dd-8448-eb211c80319c".to_string()),
        ("traceparent".to_string(), CALLER_TRACEPARENT.to_string()),
        ("tracestate".to_string(), CALLER_TRACESTATE.to_string()),
    ];
    send_rpc(world, gw_index, &surface_name, build_a2a_request_body(), &headers).await;
}

/// An A2A message with an invalid API key, carrying an identity binding VP and
/// an identity credential of the caller's own making.
#[when(
    expr = "the caller sends a Fabric A2A request with an invalid API key and an identity proof of its own through gateway {int} surface {string}"
)]
pub async fn a2a_request_with_invalid_api_key_and_own_identity_proof(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    use crate::bdd_support::json_rpc::{
        AGENT_IDENTITY_BINDING_EXTENSION_URI, AGENT_IDENTITY_CREDENTIAL_EXTENSION_URI, AGENT_IDENTITY_EXTENSION_URI,
    };
    world.start().await;
    let mut body = build_a2a_request_body();
    body["params"]["message"]["extensions"] = serde_json::json!([
        AGENT_IDENTITY_EXTENSION_URI,
        AGENT_IDENTITY_BINDING_EXTENSION_URI,
        AGENT_IDENTITY_CREDENTIAL_EXTENSION_URI
    ]);
    body["params"]["message"]["metadata"] = serde_json::json!({
        AGENT_IDENTITY_EXTENSION_URI: {"did": "did:web:asserted.example"},
        AGENT_IDENTITY_BINDING_EXTENSION_URI: {"verifiablePresentation": "caller-made-presentation"},
        AGENT_IDENTITY_CREDENTIAL_EXTENSION_URI: {"did": "did:web:asserted.example", "verifiablePresentation": "caller-made-presentation"}
    });
    send_rpc(world, gw_index, &surface_name, body, &[("x-api-key".to_string(), "bdd-invalid-api-key".to_string())])
        .await;
}

#[when(expr = "the caller fetches the agent card from gateway {int} surface {string}")]
pub async fn agent_card_fetched_from_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    fetch_agent_card(world, gw_index, &surface_name, &[]).await;
}

#[when(
    expr = "the caller fetches the agent card from gateway {int} surface {string} with header {string} set to {string}"
)]
pub async fn agent_card_fetched_from_surface_with_header(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    header_name: String,
    header_value: String,
) {
    fetch_agent_card(world, gw_index, &surface_name, &[(&header_name, &header_value)]).await;
}

async fn fetch_agent_card(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: &str,
    headers: &[(&str, &str)],
) {
    world.start().await;
    let (_gw, surface_id) = world.surface(surface_name);
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let mut request = Client::new().get(format!("http://127.0.0.1:{port}/{surface_id}/.well-known/agent-card.json"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request
        .send()
        .await
        .expect("caller request must succeed at the transport layer");

    let status = response.status().as_u16();
    let content_type = collect_headers(response.headers())
        .get("content-type")
        .cloned();
    let raw = response
        .text()
        .await
        .unwrap_or_default();
    world.response_body = Some(parse_json_or_sse_body(&raw, content_type.as_deref()));
    world.response_text = Some(raw);
    world.response_status = Some(status);
    world.response_content_type = content_type;
}

#[when(expr = "the caller sends a {word} request to gateway {int} surface {string} path {string}")]
async fn method_request_sent_to_surface_path(
    world: &mut G2gWorld,
    method: String,
    gw_index: usize,
    surface_name: String,
    path: String,
) {
    send_method_request_to_surface_path(world, &method, gw_index, &surface_name, &path, Vec::new(), None).await;
}

#[when(
    expr = "the caller sends a {word} request with an A2A message body to gateway {int} surface {string} path {string}"
)]
async fn method_request_with_a2a_body_sent_to_surface_path(
    world: &mut G2gWorld,
    method: String,
    gw_index: usize,
    surface_name: String,
    path: String,
) {
    let body = build_a2a_request_body();
    send_method_request_to_surface_path(world, &method, gw_index, &surface_name, &path, Vec::new(), Some(body)).await;
}

#[when(expr = "the caller sends a {word} request to gateway {int} surface {string} path {string} with headers")]
async fn method_request_sent_to_surface_path_with_headers(
    world: &mut G2gWorld,
    method: String,
    gw_index: usize,
    surface_name: String,
    path: String,
    step: &cucumber::gherkin::Step,
) {
    let headers: Vec<(String, String)> = step
        .table
        .as_ref()
        .expect("step must have a table of headers")
        .rows
        .iter()
        .map(|row| match row.as_slice() {
            [name, value] => (name.clone(), value.clone()),
            other => panic!("header row must have a name and a value, got {other:?}"),
        })
        .collect();
    send_method_request_to_surface_path(world, &method, gw_index, &surface_name, &path, headers, None).await;
}

/// The path is sent as written, so a dot segment such as `%2e%2e` reaches the
/// gateway rather than being resolved by the HTTP client first.
#[when(
    expr = "the caller sends a POST request with an A2A message body to gateway {int} surface {string} raw path {string}"
)]
async fn a2a_request_sent_to_surface_raw_path(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    path: String,
) {
    world.start().await;
    let (_gw, surface_id) = world.surface(&surface_name);
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let body = build_a2a_request_body();
    let response =
        crate::bdd_support::caller::post_raw_path(port, &format!("/{surface_id}{path}"), &body.to_string(), &[])
            .await
            .expect("caller request must succeed at the transport layer");
    world.sent_body = Some(body);
    world.response_status = Some(response.status);
    world.response_content_type = response.content_type;
    world.response_headers = response.headers;
    world.response_body = Some(response.body);
}

async fn send_method_request_to_surface_path(
    world: &mut G2gWorld,
    method: &str,
    gw_index: usize,
    surface_name: &str,
    path: &str,
    headers: Vec<(String, String)>,
    body: Option<Value>,
) {
    world.start().await;
    let (_gw, surface_id) = world.surface(surface_name);
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let method = reqwest::Method::from_bytes(method.as_bytes()).expect("step method must be a valid HTTP method");
    let mut request = Client::new().request(method.clone(), format!("http://127.0.0.1:{port}/{surface_id}{path}"));
    for (name, value) in &headers {
        request = request.header(name.as_str(), value.as_str());
    }
    if let Some(body) = body.or_else(|| (method == reqwest::Method::POST).then(build_a2a_request_body)) {
        request = request.json(&body);
        world.sent_body = Some(body);
    }
    let response = request
        .send()
        .await
        .expect("caller request must succeed at the transport layer");

    let status = response.status().as_u16();
    let response_headers = collect_headers(response.headers());
    let content_type = response_headers
        .get("content-type")
        .cloned();
    world.response_headers = response_headers;
    let raw = response
        .text()
        .await
        .unwrap_or_default();
    world.response_body = Some(match parse_json_or_sse_body(&raw, content_type.as_deref()) {
        Value::Null if !raw.is_empty() => Value::String(raw.clone()),
        parsed => parsed,
    });
    world.response_text = Some(raw);
    world.response_status = Some(status);
    world.response_content_type = content_type;
}

/// Send a Fabric A2A request carrying a specific JSON-RPC method name.
///
/// Proves a v1.0 method survives the DIDComm hop between gateways unchanged: the
/// gateway forwards the method as-sent and never translates between protocol eras,
/// so whatever the caller wrote must arrive at the remote managed agent verbatim.
#[when(expr = "the caller sends Fabric A2A method {string} through gateway {int} surface {string}")]
pub async fn a2a_method_request_sent_to_surface(
    world: &mut G2gWorld,
    method: String,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    let mut body = build_a2a_request_body();
    body["method"] = serde_json::json!(method);
    send_rpc(world, gw_index, &surface_name, body, &[]).await;
}

#[when(regex = r#"^the caller asks gateway (\d+) MCP surface "([^"]+)" for available tools$"#)]
pub async fn mcp_list_tools_sent_to_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(world, gw_index, &surface_name, build_mcp_list_tools_body(), &[]).await;
}

/// The caller's own `Authorization` is for the gateway it calls, never for
/// the remote Target.
#[when(expr = "the caller asks gateway {int} MCP surface {string} for available tools with bearer token {string}")]
pub async fn mcp_list_tools_sent_with_caller_bearer(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    token: String,
) {
    world.start().await;
    let headers = [("authorization".to_string(), format!("Bearer {token}"))];
    send_rpc(world, gw_index, &surface_name, build_mcp_list_tools_body(), &headers).await;
}

#[when(expr = "the caller asks gateway {int} MCP surface {string} for available tools using protocol version {string}")]
pub async fn modern_mcp_list_tools_sent_to_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    protocol_version: String,
) {
    world.start().await;
    let protocol_version = McpVersion::from(protocol_version.as_str());
    let body = build_modern_mcp_list_tools_body(serde_json::json!("modern-mcp-tools-list"), &protocol_version, true);
    let headers = modern_mcp_request_headers(&protocol_version, "tools/list");
    send_rpc(world, gw_index, &surface_name, body, &headers).await;
}

/// The caller presents its MCP access token and accepts URL-mode
/// elicitation, as a client able to complete consent does.
pub(crate) async fn caller_invokes_modern_mcp_tool(
    world: &mut G2gWorld,
    caller: &str,
    tool: &str,
    gw_index: usize,
    surface_name: &str,
    protocol_version: &McpVersion,
) {
    world.start().await;
    let body = build_consent_capable_tool_call_body(serde_json::json!("modern-mcp-tool-call"), tool, protocol_version);
    send_caller_tool_call(world, caller, tool, gw_index, surface_name, body).await;
}

async fn send_caller_tool_call(
    world: &mut G2gWorld,
    caller: &str,
    tool: &str,
    gw_index: usize,
    surface_name: &str,
    body: Value,
) {
    let protocol_version = McpVersion::from(
        body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"]
            .as_str()
            .expect("setup failed: a modern MCP request declares its protocol version"),
    );
    let mut headers = modern_mcp_request_headers(&protocol_version, "tools/call");
    headers.push(("Mcp-Name".to_string(), tool.to_string()));
    headers.push(("authorization".to_string(), format!("Bearer {}", world.caller_access_token(caller))));
    send_rpc(world, gw_index, surface_name, body, &headers).await;
}

#[when(
    expr = "caller {string} invokes MCP tool {string} through gateway {int} surface {string} using protocol version {string}"
)]
async fn caller_invokes_modern_mcp_tool_through_surface(
    world: &mut G2gWorld,
    caller: String,
    tool: String,
    gw_index: usize,
    surface_name: String,
    protocol_version: String,
) {
    let protocol_version = McpVersion::from(protocol_version.as_str());
    caller_invokes_modern_mcp_tool(world, &caller, &tool, gw_index, &surface_name, &protocol_version).await;
}

#[when(
    expr = "caller {string} retries MCP tool {string} through gateway {int} surface {string} with the consent request state"
)]
async fn caller_retries_mcp_tool_with_consent_state(
    world: &mut G2gWorld,
    caller: String,
    tool: String,
    gw_index: usize,
    surface_name: String,
) {
    caller_retries_mcp_tool(world, &caller, &tool, gw_index, &surface_name).await;
}

pub(crate) async fn caller_retries_mcp_tool(
    world: &mut G2gWorld,
    caller: &str,
    tool: &str,
    gw_index: usize,
    surface_name: &str,
) {
    let (consent, original) = world
        .consent_request
        .clone()
        .expect("setup failed: caller was not asked for consent");
    assert_eq!(
        original["params"]["name"], tool,
        "setup failed: the caller was asked for consent on a different MCP tool"
    );
    let retry = consent.retry_body(&original);
    send_caller_tool_call(world, caller, tool, gw_index, surface_name, retry).await;
}

#[when(
    expr = "the caller asks gateway {int} MCP surface {string} for available tools with top-level metadata key {string} value {string}"
)]
async fn caller_sends_historical_metadata_over_fabric(
    world: &mut G2gWorld,
    gateway: usize,
    surface: String,
    key: String,
    value: String,
) {
    world.start().await;
    let mut body = build_mcp_list_tools_body();
    body["_meta"] = serde_json::json!({key: value});
    send_rpc(world, gateway, &surface, body, &[]).await;
}

#[when(expr = "the operator reads the Remote gateway records on both gateways")]
pub async fn operator_reads_remote_gateway_records_on_both_gateways(world: &mut G2gWorld) {
    world.start().await;
    let count = world
        .topology
        .gateway_count
        .max(1);
    assert_eq!(count, 2, "this step reads the records of a two-gateway fabric, got {count} gateways");
    for gw_index in 1..=count {
        let records = world
            .harness()
            .gw(gw_index)
            .admin
            .remote_gateways()
            .await
            .unwrap_or_else(|error| panic!("read Remote gateway records on gateway {gw_index}: {error:#}"));
        world
            .remote_gateway_records
            .insert(gw_index, records);
    }
}

#[when(expr = "gateway {int} requests the issuer DID of gateway {int}")]
pub async fn gateway_requests_issuer_did_of_peer(
    world: &mut G2gWorld,
    gw_index: usize,
    peer_gw: usize,
) {
    world.start().await;
    let harness = world.harness();
    let remote_id = harness
        .remote_id(gw_index, peer_gw)
        .unwrap_or_else(|| panic!("gateway {gw_index} holds no Remote record for gateway {peer_gw}"))
        .to_string();
    let response = harness
        .gw(gw_index)
        .admin
        .request_gateway_issuer(&remote_id)
        .await
        .unwrap_or_else(|error| panic!("gateway {gw_index} issuer request for gateway {peer_gw}: {error:#}"));
    assert_eq!(response.gateway_id, remote_id, "issuer response should name the requested Remote gateway record");
    world.issuer_request_result = Some((peer_gw, response.issuer_did));
}

#[when(expr = "gateway {int} restarts")]
pub async fn gateway_restarts(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world.start().await;
    world
        .harness_mut()
        .restart_gateway(gw_index)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
}

#[when(regex = r"^gateway (\d+) pings gateway (\d+)$")]
pub async fn gateway_pings_gateway(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    world.start().await;
    let success = world
        .harness()
        .ping(from_gw, to_gw)
        .await
        .expect("gateway ping request should complete");
    world
        .ping_results
        .insert((from_gw, to_gw), success);
}

pub(crate) async fn accept_pending_oob(
    world: &mut G2gWorld,
    gateway: usize,
    acceptor_mediator_id: Option<&str>,
) {
    let oob_url = world
        .pending_oob_url
        .clone()
        .expect("no pending OOB invitation published for this scenario");
    let did_method = world
        .harness()
        .mediator()
        .did_method()
        .to_string();
    let admin = world
        .harness()
        .gw(gateway)
        .admin
        .clone();
    let response = admin
        .connect_via_oob_recorded(
            &oob_url,
            "g2g-bdd-negative-secret",
            "negative-path acceptor view",
            "negative-path acceptor view",
            &did_method,
            acceptor_mediator_id,
        )
        .await
        .expect("connect-via-oob request should complete at the transport layer");
    world.accepted_gateway_id = response
        .body
        .pointer("/gateway/id")
        .and_then(Value::as_str)
        .map(str::to_string);
    world.response_status = Some(response.status);
    world.response_body = Some(response.body);
    world.response_text = None;
}

#[when(regex = r"^the gateways pair$")]
pub async fn the_gateways_pair(world: &mut G2gWorld) {
    world.start().await;
}

#[when(regex = r"^gateway (\d+) deletes the gateway it accepted last$")]
pub async fn gateway_deletes_the_gateway_it_accepted_last(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let gateway_id = world
        .accepted_gateway_id
        .clone()
        .expect("a step must accept an invitation before this one");
    let deleted = world
        .harness()
        .gw(gateway)
        .admin
        .delete_gateway_recorded(&gateway_id)
        .await
        .expect("delete request completes at the transport layer");
    world.response_status = Some(deleted.status);
    world.response_body = Some(deleted.body);
    world.response_text = None;
}

#[when(regex = r"^gateway (\d+) accepts the invitation again$")]
pub async fn gateway_accepts_the_invitation_again(
    world: &mut G2gWorld,
    gateway: usize,
) {
    accept_pending_oob(world, gateway, None).await;
    assert_eq!(
        world.response_status,
        Some(200),
        "the acceptor sends its connection-setup whatever the invitation's state: {:?}",
        world.response_body
    );
}

#[when(regex = r#"^gateway (\d+) accepts the invitation using mediator "([^"]+)"$"#)]
pub async fn gateway_accepts_invitation_using_mediator(
    world: &mut G2gWorld,
    gateway: usize,
    mediator_name: String,
) {
    let mediator_id = world
        .named_mediators
        .get(&mediator_name)
        .unwrap_or_else(|| panic!("mediator '{mediator_name}' not declared"))
        .clone();
    accept_pending_oob(world, gateway, Some(mediator_id.as_str())).await;
}

#[when(regex = r"^gateway (\d+) accepts the invitation using an unknown mediator id$")]
pub async fn gateway_accepts_invitation_using_unknown_mediator(
    world: &mut G2gWorld,
    gateway: usize,
) {
    let unknown_id = uuid::Uuid::new_v4().to_string();
    accept_pending_oob(world, gateway, Some(unknown_id.as_str())).await;
}

#[when(regex = r#"^the caller asks gateway (\d+) MCP surface "([^"]+)" for available tools with a valid API key$"#)]
pub async fn mcp_list_tools_sent_with_api_key(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    let api_key = "bdd-source-api-key".to_string();
    let header = "x-api-key".to_string();
    world.start().await;
    send_rpc(world, gw_index, &surface_name, build_mcp_list_tools_body(), &[(header, api_key)]).await;
}

#[when(regex = r#"^the caller asks gateway (\d+) MCP surface "([^"]+)" for available tools without an API key$"#)]
pub async fn mcp_list_tools_sent_without_credentials(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(world, gw_index, &surface_name, build_mcp_list_tools_body(), &[]).await;
}

/// MCP Streamable HTTP with the caller advertising `Accept: text/event-stream`.
#[when(
    regex = r#"^the caller asks gateway (\d+) MCP surface "([^"]+)" for available tools accepting an event stream$"#
)]
pub async fn mcp_list_tools_accepting_an_event_stream(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(
        world,
        gw_index,
        &surface_name,
        build_mcp_list_tools_body(),
        &[("accept".to_string(), "text/event-stream".to_string())],
    )
    .await;
}

/// Two `tools/list` calls, with distinct ids, over one session of the deprecated HTTP+SSE
/// transport (`GET {route}/sse`, then POSTs to the announced session URL).
#[when(
    expr = "the caller asks gateway {int} MCP surface {string} for available tools twice over one Legacy SSE session"
)]
pub async fn mcp_list_tools_twice_over_legacy_sse(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    // Distinct ids, as a real client sends, so the target sees two requests.
    let bodies = ["legacy-sse-1", "legacy-sse-2"].map(|id| {
        let mut body = build_mcp_list_tools_body();
        body["id"] = Value::from(id);
        body
    });
    send_over_one_legacy_sse_session(world, gw_index, &surface_name, bodies.to_vec()).await;
}

/// A notification, then a `tools/list` call, over one Legacy SSE session. The reply read
/// after the call is the first `message` event of the session.
#[when(
    expr = "the caller sends an MCP notification and then asks gateway {int} MCP surface {string} for available tools over one Legacy SSE session"
)]
pub async fn mcp_notification_then_list_tools_over_legacy_sse(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    let bodies = vec![build_mcp_initialized_notification_body(), build_mcp_list_tools_body()];
    send_over_one_legacy_sse_session(world, gw_index, &surface_name, bodies).await;
}

/// Sends `bodies` in order over one Legacy SSE session and records each with the SSE
/// `message` event reply it got, if any; a notification gets none.
async fn send_over_one_legacy_sse_session(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: &str,
    bodies: Vec<Value>,
) {
    world.start().await;
    world
        .remember_fabric_baselines()
        .await;
    let (_, surface_id) = world.surface(surface_name);
    let route = world
        .surface_spec(gw_index, &surface_id)
        .route
        .clone();
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    world.sent_body = bodies.last().cloned();
    let exchange =
        crate::bdd_support::sse_client::legacy_sse_session(&format!("http://127.0.0.1:{port}"), &route, &bodies)
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "the caller could not reach gateway {gw_index} surface {surface_name} over Legacy SSE: {error:#}"
                )
            });
    if let Some(error) = &exchange.stream_error {
        eprintln!("Legacy SSE stream on gateway {gw_index} surface {surface_name} ended early: {error:#}");
    }
    world.response_status = Some(exchange.status());
    world.response_content_type = exchange
        .stream_headers
        .get("content-type")
        .cloned();
    world.response_body = exchange
        .refused_post_body
        .clone()
        .or_else(|| {
            exchange
                .replies
                .last()
                .cloned()
        });
    world.response_text = None;
    let mut replies = exchange.replies.into_iter();
    world.legacy_sse_exchange = bodies
        .into_iter()
        .map(|request| {
            let reply = request
                .get("id")
                .and_then(|_| replies.next());
            (request, reply)
        })
        .collect();
}

#[when(regex = r#"^the caller sends an MCP initialize request to gateway (\d+) surface "([^"]+)"$"#)]
pub async fn mcp_initialize_sent_to_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(world, gw_index, &surface_name, build_mcp_initialize_body(serde_json::json!(4242)), &[]).await;
}

#[when(
    regex = r#"^the caller sends an MCP initialize request with content type "([^"]+)" to gateway (\d+) surface "([^"]+)"$"#
)]
pub async fn mcp_initialize_sent_with_content_type(
    world: &mut G2gWorld,
    content_type: String,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_raw_rpc_body(
        world,
        gw_index,
        &surface_name,
        Some(build_mcp_initialize_body(serde_json::json!(4242))),
        content_type,
    )
    .await;
}

#[when(
    regex = r#"^the caller invokes MCP tool "([^"]+)" with a result limit of (\d+) through gateway (\d+) surface "([^"]+)"$"#
)]
pub async fn mcp_tool_call_sent_to_surface_with_limit(
    world: &mut G2gWorld,
    tool_name: String,
    limit: i64,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(
        world,
        gw_index,
        &surface_name,
        build_mcp_tool_call_body(&tool_name, serde_json::json!({ "limit": limit })),
        &[],
    )
    .await;
}

#[when(regex = r#"^the caller invokes MCP tool "([^"]+)" through gateway (\d+) surface "([^"]+)"$"#)]
pub async fn mcp_tool_call_sent_to_surface(
    world: &mut G2gWorld,
    tool_name: String,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(world, gw_index, &surface_name, build_mcp_tool_call_body(&tool_name, serde_json::json!({})), &[]).await;
}

#[when(regex = r#"^the caller sends a malformed MCP request to gateway (\d+) surface "([^"]+)"$"#)]
pub async fn malformed_mcp_request_sent_to_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_raw_string(world, gw_index, &surface_name, "{\"jsonrpc\":", "application/json").await;
}

#[when(regex = r#"^the caller sends an MCP request without a method to gateway (\d+) surface "([^"]+)"$"#)]
pub async fn mcp_request_without_method_sent_to_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(
        world,
        gw_index,
        &surface_name,
        build_mcp_request_without_method_body(serde_json::json!("mcp-missing-method")),
        &[],
    )
    .await;
}

#[when(regex = r#"^the caller sends an MCP notification to gateway (\d+) surface "([^"]+)"$"#)]
pub async fn mcp_notification_sent_to_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    send_rpc(world, gw_index, &surface_name, build_mcp_initialized_notification_body(), &[]).await;
}

#[when(regex = r#"^the caller sends (\d+) concurrent MCP Echo calls to gateway (\d+) surface "([^"]+)"$"#)]
pub async fn concurrent_mcp_echo_calls_sent_to_surface(
    world: &mut G2gWorld,
    count: usize,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;

    let (_gw, surface_id) = world.surface(&surface_name);
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let url = format!("http://127.0.0.1:{port}/{surface_id}/rpc");
    let client = Client::new();
    let bodies = build_mcp_echo_request_bodies(count);

    world.concurrent_requests = bodies.clone();
    world
        .concurrent_responses
        .clear();
    world
        .remember_fabric_baselines()
        .await;

    let calls = bodies
        .into_iter()
        .map(|body| {
            let client = client.clone();
            let url = url.clone();
            async move { send_concurrent_rpc(client, url, body).await }
        });
    let responses = timeout(CONCURRENT_MCP_TIMEOUT, join_all(calls))
        .await
        .expect("concurrent MCP calls should complete before timeout");

    world.concurrent_responses = responses;
}

async fn send_concurrent_rpc(
    client: Client,
    url: String,
    body: Value,
) -> ConcurrentResponse {
    let request_id = body
        .get("id")
        .cloned()
        .expect("concurrent MCP request must include JSON-RPC id");
    let response = post_json(&client, &url, &body, &[])
        .await
        .expect("caller request must succeed at the transport layer");

    ConcurrentResponse {
        request_id,
        status: response.status,
        body: response.body,
        content_type: response.content_type,
    }
}

/// POST a JSON-RPC body to `{gw_port}{route}/rpc` with optional extra headers
/// and record the response. An SSE-framed body (`text/event-stream`) is decoded
/// to its inner JSON-RPC payload so the standard Then steps still apply.
pub(crate) async fn send_rpc(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: &str,
    body: serde_json::Value,
    extra_headers: &[(String, String)],
) {
    let (_gw, surface_id) = world.surface(surface_name);
    let retry_transient_timeout = world.expects_allow_only_denial(gw_index, &surface_id);
    world
        .remember_fabric_baselines()
        .await;
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let url = format!("http://127.0.0.1:{port}/{surface_id}/rpc");

    world.sent_body = Some(body.clone());

    let client = Client::new();
    let sent_at = tokio::time::Instant::now();
    let response = if retry_transient_timeout {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let response = post_json(&client, &url, &body, extra_headers)
                .await
                .expect("caller request must succeed at the transport layer");
            if response.status != 504 || tokio::time::Instant::now() >= deadline {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    } else {
        post_json(&client, &url, &body, extra_headers)
            .await
            .expect("caller request must succeed at the transport layer")
    };

    world.response_elapsed = Some(sent_at.elapsed());
    world.response_status = Some(response.status);
    world.response_headers = response.headers;
    world.response_content_type = response.content_type;
    world.response_body = Some(response.body);
    world.response_text = Some(response.text);
}

async fn send_raw_rpc_body(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: &str,
    body: Option<Value>,
    content_type: String,
) {
    let raw_body = body
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .expect("serialize raw JSON-RPC body")
        .unwrap_or_default();
    world.sent_body = body;
    send_raw_string(world, gw_index, surface_name, &raw_body, &content_type).await;
}

async fn send_raw_string(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: &str,
    raw_body: &str,
    content_type: &str,
) {
    let (_gw, surface_id) = world.surface(surface_name);
    world
        .remember_fabric_baselines()
        .await;
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    let url = format!("http://127.0.0.1:{port}/{surface_id}/rpc");

    let response = Client::new()
        .post(&url)
        .header("content-type", content_type)
        .body(raw_body.to_string())
        .send()
        .await
        .expect("caller request must succeed at the transport layer");

    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let content_type = headers
        .get("content-type")
        .cloned();
    let raw = response
        .text()
        .await
        .unwrap_or_default();
    let body = parse_json_or_sse_body(&raw, content_type.as_deref());

    world.response_status = Some(status);
    world.response_content_type = content_type;
    world.response_body = Some(body);
    world.response_text = Some(raw);
}

fn conformance_setting(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} must be set; run this feature through scripts/mcp-conformance/run.sh"))
}

/// Runs the MCP conformance suite against a surface. `run.sh` names the suite
/// CLI, the requirement set, the baseline, and where results and the log go.
#[when(expr = "the MCP conformance suite runs against gateway {int} surface {string}")]
pub async fn mcp_conformance_suite_runs_against_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    world.start().await;
    let (_, surface_id) = world.surface(&surface_name);
    let port = world
        .harness()
        .gw(gw_index)
        .port;
    // The exact route: the Access Point forwards a sub-path, and the
    // conformance upstream serves only its own path.
    let url = format!("http://127.0.0.1:{port}/{surface_id}");
    let output = tokio::process::Command::new(conformance_setting("MCP_CONFORMANCE_CLI"))
        .args([
            "server",
            "--url",
            &url,
            "--requirements",
            &conformance_setting("MCP_CONFORMANCE_REQUIREMENTS"),
            "--expected-failures",
            &conformance_setting("MCP_CONFORMANCE_EXPECTED_FAILURES"),
            "-o",
            &conformance_setting("MCP_CONFORMANCE_OUTPUT"),
        ])
        .output()
        .await
        .expect("start the MCP conformance suite");
    let mut log = String::from_utf8_lossy(&output.stdout).into_owned();
    log.push_str(&String::from_utf8_lossy(&output.stderr));
    std::fs::write(conformance_setting("MCP_CONFORMANCE_LOG"), &log).expect("write the MCP conformance suite log");
    world.conformance_run = Some(ConformanceRun {
        passed: output.status.success(),
        output: log,
    });
}

#[when(regex = r#"^an operator with the "([^"]+)" role reads the Connection Point of gateway (\d+)$"#)]
pub async fn operator_with_role_reads_the_connection_point(
    world: &mut G2gWorld,
    role: String,
    gateway: usize,
) {
    world.start().await;
    let (id, _) = world
        .connection_point_with_secret
        .clone()
        .expect("a step must have given the gateway a Connection Point");
    let operator = AdminApiClient::new(
        world
            .harness()
            .gw(gateway)
            .port,
        G2G_TEST_AUTH_TOKEN,
        "g2g-bdd-role-operator",
    );
    operator
        .bootstrap_test_session_with_role(&role)
        .await
        .unwrap_or_else(|error| panic!("the {role} operator must sign in: {error:#}"));
    let mut reads = Vec::new();
    for path in ["/v1/connection-points".to_string(), format!("/v1/connection-points/{id}")] {
        reads.push(
            operator
                .send_recorded_json::<Value>(reqwest::Method::GET, &path, None)
                .await
                .unwrap_or_else(|error| panic!("reading {path}: {error:#}")),
        );
    }
    world.connection_point_reads = reads;
}
