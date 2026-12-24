//! Given steps — declare the gateway/surface/fabric topology. Nothing boots
//! here; the topology is materialised lazily by the first action step (see
//! `G2gWorld::start`).

use cucumber::given;
use serde_json::Value;

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::admin_client::ExternalMediatorBlob;
use crate::bdd_support::config::fabric_surface_fixture::{
    A2aProxySpec, McpProxySpec, McpToolPolicySpec, ServiceCredentialSpec, SourceAuthSpec, SurfaceSpec, TargetAuthSpec,
    TransitPointHeaderMetadataMappingRowSpec, TransitPointSpec,
};
use crate::bdd_support::config::modern_consent::ModernConsentFixture;
use crate::bdd_support::config::single_surface_fixture::{
    ResponseAuthFixture, SurfaceTargetAuthProviderConfig, TargetAuthProviderGrant,
};
use crate::bdd_support::json_rpc::{
    IdentityBindingProof, McpVersion, build_mcp_echo_response_body, build_target_agent_card_naming_did,
    build_target_ok_response,
};
use crate::bdd_support::mcp_consent::{ConsentRequest, complete_consent, open_consent_callback_with_tampered_state};
use crate::bdd_support::oidc::{OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, OIDC_ISSUER, OidcProvider};
use crate::bdd_support::policies::{
    build_gateway_connection_presentation_caller_rule_policy, build_gateway_deny_all_policy,
    build_gateway_deny_unverified_source_auth_policy, build_gateway_verified_caller_rule_policy,
    build_mcp_tool_allow_policy, build_surface_deny_target_trust_check_errors_policy,
    build_surface_identity_binding_issuer_policy, build_surface_require_agent_did_policy,
    build_transit_point_partner_policy,
};
use crate::world::{FabricLink, G2gWorld, McpCaller, TransitPointLink, trust_issuer_on_connection};

fn set_target_response(
    world: &mut G2gWorld,
    target_name: &str,
    response: Value,
) {
    let (gw_index, surface_id) = world.target(target_name);
    world
        .topology
        .plan_mut(gw_index)
        .mock_responses
        .insert(surface_id, response);
}

/// Has the Target `target_name` answer with `response` once the fabric routes
/// are ready, for an answer the calling gateway refuses. Until then it answers
/// with `ready_answer`, an identity the calling gateway accepts, so the route
/// probe sees the route answer.
fn set_target_answer_after_ready(
    world: &mut G2gWorld,
    target_name: &str,
    ready_answer: Value,
    response: Value,
) {
    assert!(world.harness.is_none(), "an answer the calling gateway refuses is declared before the fabric starts");
    set_target_response(world, target_name, ready_answer);
    world
        .answers_after_ready
        .insert(target_name.to_string(), response);
}

#[given(expr = "MCP server {string} serves a modern MCP tool catalog")]
fn mcp_server_serves_modern_tool_catalog(
    world: &mut G2gWorld,
    server_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response(
        world,
        &server_name,
        crate::bdd_support::json_rpc::build_modern_mcp_tool_catalog_fixture(serde_json::json!("server-placeholder")),
    );
}

fn build_mcp_tool_catalog_response() -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": "server-placeholder",
        "result": {
            "tools": [
                {
                    "name": "get_news",
                    "description": "Returns current news for a topic.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "topic": {"type": "string"}
                        },
                        "required": ["topic"]
                    }
                },
                {
                    "name": "summarize",
                    "description": "Summarizes supplied text.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "text": {"type": "string"}
                        },
                        "required": ["text"]
                    }
                }
            ]
        }
    })
}

fn build_mcp_initialize_response() -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-03-26",
            "capabilities": {
                "tools": {},
                "resources": {},
                "prompts": {}
            },
            "serverInfo": {
                "name": "mock-mcp-server",
                "version": "1.2.3"
            }
        }
    })
}

fn build_mcp_tools_call_response() -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [
                { "type": "text", "text": "tool output" }
            ],
            "isError": false
        }
    })
}

#[given(expr = "gateway 1 and gateway 2 have just been paired")]
pub async fn gateways_have_just_been_paired(world: &mut G2gWorld) {
    a_fabric_with_n_gateways(world, 2).await;
}

#[given(regex = r"^a fabric with (\d+) gateways?$")]
pub async fn a_fabric_with_n_gateways(
    world: &mut G2gWorld,
    count: usize,
) {
    world.topology.gateway_count = world
        .topology
        .gateway_count
        .max(count);
}

#[given(regex = r"^a fabric with (\d+) gateways that pause for mediator access when they pair$")]
pub async fn a_fabric_pairing_through_mediator_access(
    world: &mut G2gWorld,
    count: usize,
) {
    a_fabric_with_n_gateways(world, count).await;
    world
        .topology
        .pause_for_mediator_access = true;
}

#[given(regex = r"^a fabric with (\d+) gateways that pause for mediator access and restart while paused$")]
pub async fn a_fabric_restarting_while_paused(
    world: &mut G2gWorld,
    count: usize,
) {
    a_fabric_pairing_through_mediator_access(world, count).await;
    world
        .topology
        .restart_while_paused = true;
}

/// The receiving gateway admits Fabric streams as one whose surfaces serve
/// only that MCP revision does; no product setting does this.
#[given(expr = "gateway {int} admits only MCP protocol version \"2024-11-05\" over Fabric")]
pub async fn gateway_admits_only_legacy_mcp_over_fabric(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .plan_mut(gw_index)
        .fabric_receive_only = Some(McpVersion::Legacy);
}

#[given(regex = r#"^gateway (\d+) uses mediator "([^"]+)"$"#)]
pub async fn gateway_uses_mediator(
    world: &mut G2gWorld,
    gw_index: usize,
    mediator_alias: String,
) {
    world.topology.gateway_count = world
        .topology
        .gateway_count
        .max(gw_index);
    world
        .topology
        .gateway_mediator_alias
        .insert(gw_index, mediator_alias);
}

#[given(expr = "gateway {int} surface {string} uses {string} MCP metadata output")]
async fn gateway_surface_uses_mcp_metadata_output(
    world: &mut G2gWorld,
    gateway: usize,
    surface_name: String,
    output: String,
) {
    let (_, surface_id) = world
        .topology
        .surface_names
        .get(&surface_name)
        .expect("surface actor")
        .clone();
    world.start().await;
    let admin = &world
        .harness()
        .gw(gateway)
        .admin;
    let mut surface = admin
        .get_surface(&surface_id)
        .await
        .expect("read surface");
    surface["mcp_legacy_metadata_output"] = serde_json::json!(output);
    admin
        .update_surface(&surface_id, &surface)
        .await
        .expect("configure MCP metadata output");
}

#[given(regex = r#"^gateway (\d+) has an (A2A|MCP) surface "([^"]+)" targeting (managed agent|MCP server) "([^"]+)"$"#)]
pub async fn gateway_has_surface_targeting_actor(
    world: &mut G2gWorld,
    gw_index: usize,
    protocol_label: String,
    surface_name: String,
    actor_kind: String,
    target_name: String,
) {
    let protocol = protocol_label.to_lowercase();
    let surface_id = surface_name.clone();
    let route = format!("/{surface_id}");
    world
        .topology
        .actors
        .register_target_with_key(&target_name, TargetActorKind::from_gherkin_label(&actor_kind), &surface_id);
    world
        .topology
        .actors
        .register_surface_with_target(&surface_name, &protocol, Some(&route), Some(&target_name));

    let plan = world
        .topology
        .plan_mut(gw_index);
    plan.surfaces
        .push(SurfaceSpec::new(&surface_id, &route, &protocol, "http://placeholder.invalid"));
    plan.mock_responses
        .insert(surface_id.clone(), build_target_ok_response());

    world
        .topology
        .surface_names
        .insert(surface_name, (gw_index, surface_id.clone()));
    world
        .topology
        .actors
        .bind_target_to_surface(&target_name, gw_index, &surface_id);
}

#[given(
    regex = r#"^gateway (\d+) has an MCP surface "([^"]+)" targeting MCP server "([^"]+)" with (\d+)-(\d+) ms response delay$"#
)]
pub async fn gateway_has_delayed_mcp_echo_server(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    target_name: String,
    min_delay_ms: u64,
    max_delay_ms: u64,
) {
    let surface_id = surface_name.clone();
    let route = format!("/{surface_id}");
    world
        .topology
        .actors
        .register_target_with_key(&target_name, TargetActorKind::McpServer, &surface_id);
    world
        .topology
        .actors
        .register_surface_with_target(&surface_name, "mcp", Some(&route), Some(&target_name));

    let plan = world
        .topology
        .plan_mut(gw_index);
    plan.surfaces
        .push(SurfaceSpec::new(&surface_id, &route, "mcp", "http://placeholder.invalid"));
    plan.mock_responses
        .insert(surface_id.clone(), build_mcp_echo_response_body());
    plan.mock_response_delays
        .insert(surface_id.clone(), (min_delay_ms, max_delay_ms));

    world
        .topology
        .surface_names
        .insert(surface_name, (gw_index, surface_id.clone()));
    world
        .topology
        .actors
        .bind_target_to_surface(&target_name, gw_index, &surface_id);
}

/// A Target that answers later than the gateway is willing to wait, whatever
/// that wait is configured to be. A literal delay cannot express this: the
/// fabric timeout is 5s against a mediator on loopback and 60s against a
/// deployed one, so a number chosen for one is wrong for the other.
#[given(
    regex = r#"^gateway (\d+) has an MCP surface "([^"]+)" targeting MCP server "([^"]+)" that answers after the fabric timeout$"#
)]
pub async fn gateway_has_mcp_server_slower_than_the_fabric_timeout(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    target_name: String,
) {
    let beyond_timeout_ms = crate::bdd_support::mediator::fabric_timeout_settings()
        .0
        .saturating_add(3_000);
    gateway_has_delayed_mcp_echo_server(
        world,
        gw_index,
        surface_name,
        target_name,
        beyond_timeout_ms,
        beyond_timeout_ms,
    )
    .await;
}

#[given(expr = "gateway {int} exposes MCP surface {string} backed by REST API {string} through an MCP proxy endpoint")]
pub async fn gateway_has_surface_backed_by_mcp_proxy(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    target_name: String,
) {
    let surface_id = surface_name.clone();
    let route = format!("/{surface_id}");
    let proxy_id = format!("{surface_id}-proxy");
    world
        .topology
        .actors
        .register_target_with_key(&target_name, TargetActorKind::RestApi, &surface_id);
    world
        .topology
        .actors
        .register_surface_with_target(&surface_name, "mcp", Some(&route), Some(&target_name));

    let plan = world
        .topology
        .plan_mut(gw_index);
    let mut spec = SurfaceSpec::new(&surface_id, &route, "mcp", &format!("proxy://{proxy_id}"));
    spec.mcp_proxy = Some(McpProxySpec::new(proxy_id, "http://placeholder.invalid"));
    plan.surfaces.push(spec);
    plan.mock_responses
        .insert(surface_id.clone(), build_target_ok_response());

    world
        .topology
        .surface_names
        .insert(surface_name, (gw_index, surface_id.clone()));
    world
        .topology
        .actors
        .bind_target_to_surface(&target_name, gw_index, &surface_id);
}

#[given(
    expr = "gateway {int} exposes A2A surface {string} backed by non-A2A managed agent {string} through an A2A proxy endpoint"
)]
pub async fn gateway_has_surface_backed_by_a2a_proxy(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
    agent_name: String,
) {
    let surface_id = surface_name.clone();
    let route = format!("/{surface_id}");
    let proxy_id = format!("{surface_id}-a2a-proxy");
    world
        .topology
        .actors
        .register_target_with_key(&agent_name, TargetActorKind::ManagedAgent, &surface_id);
    world
        .topology
        .actors
        .register_surface_with_target(&surface_name, "a2a", Some(&route), Some(&agent_name));

    let mut spec = SurfaceSpec::new(&surface_id, &route, "a2a", &format!("a2a-proxy://{proxy_id}"));
    spec.a2a_proxy = Some(A2aProxySpec::new(
        &proxy_id,
        &proxy_id,
        format!("{proxy_id}-direct-line-secret"),
        "http://placeholder.invalid",
    ));
    world
        .topology
        .plan_mut(gw_index)
        .surfaces
        .push(spec);

    world
        .topology
        .surface_names
        .insert(surface_name, (gw_index, surface_id.clone()));
    world
        .topology
        .actors
        .bind_target_to_surface(&agent_name, gw_index, &surface_id);
}

#[given(expr = "the MCP proxy of surface {string} offers the weather tools")]
pub fn mcp_proxy_offers_the_weather_tools(
    world: &mut G2gWorld,
    surface_name: String,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    let spec = world
        .topology
        .plan_mut(gw_index)
        .surfaces
        .iter_mut()
        .find(|spec| spec.surface_id == surface_id)
        .and_then(|spec| spec.mcp_proxy.as_mut())
        .unwrap_or_else(|| panic!("surface '{surface_id}' has no MCP proxy"));
    spec.openapi_spec = Some(crate::bdd_support::config::mcp_proxy::WEATHER_OPENAPI_SPEC.to_string());
}

/// The reference server the MCP conformance harness serves; `run.sh` passes
/// the shim in front of it as `MCP_CONFORMANCE_UPSTREAM_URL`. The surface has
/// no mock target.
#[given(expr = "gateway {int} has an MCP surface {string} targeting the MCP conformance reference server")]
pub async fn gateway_has_surface_targeting_conformance_reference_server(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    let upstream = std::env::var("MCP_CONFORMANCE_UPSTREAM_URL").expect(
        "MCP_CONFORMANCE_UPSTREAM_URL must name the upstream; run this feature through scripts/mcp-conformance/run.sh",
    );
    let surface_id = surface_name.clone();
    let route = format!("/{surface_id}");
    world
        .topology
        .actors
        .register_surface_with_target(&surface_name, "mcp", Some(&route), None);
    let mut surface = SurfaceSpec::new(&surface_id, &route, "mcp", &upstream);
    surface.external_target = true;
    world
        .topology
        .plan_mut(gw_index)
        .surfaces
        .push(surface);
    world
        .topology
        .surface_names
        .insert(surface_name, (gw_index, surface_id));
}

#[given(expr = "surface {string} accepts MCP Origins of gateway {int}")]
pub async fn surface_accepts_mcp_origins_of_gateway(
    world: &mut G2gWorld,
    surface_name: String,
    origin_gw: usize,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    world
        .topology
        .mcp_origin_grants
        .push((gw_index, surface_id, origin_gw));
}

fn surface_spec_mut<'a>(
    world: &'a mut G2gWorld,
    surface_name: &str,
) -> &'a mut SurfaceSpec {
    let (gw_index, surface_id) = world.surface(surface_name);
    world
        .topology
        .plan_mut(gw_index)
        .surfaces
        .iter_mut()
        .find(|surface| surface.surface_id == surface_id)
        .unwrap_or_else(|| panic!("surface '{surface_name}' not found in gateway {gw_index} plan"))
}

pub(crate) fn transit_point_spec_mut<'a>(
    world: &'a mut G2gWorld,
    transit_point: &str,
) -> &'a mut TransitPointSpec {
    for plan in world
        .topology
        .plans
        .values_mut()
    {
        for surface in &mut plan.surfaces {
            if let Some(tp) = surface
                .transit_points
                .iter_mut()
                .find(|tp| tp.alias == transit_point)
            {
                return tp;
            }
        }
    }
    panic!("Transit Point '{transit_point}' is not configured")
}

#[given(
    regex = r#"^surface "([^"]+)" has (A2A|MCP) Transit Point "([^"]+)" over Fabric to gateway (\d+) surface "([^"]+)"$"#
)]
pub async fn surface_has_transit_point_over_fabric(
    world: &mut G2gWorld,
    surface_name: String,
    protocol: String,
    transit_point: String,
    peer_gw: usize,
    peer_surface_name: String,
) {
    let (from_gw, from_surface_id) = world.surface(&surface_name);
    let (_peer_gw_resolved, peer_surface_id) = world.surface(&peer_surface_name);
    let surface = surface_spec_mut(world, &surface_name);
    surface
        .transit_points
        .push(TransitPointSpec::new(&transit_point, protocol.to_lowercase(), "fabric://pending/pending"));
    world
        .topology
        .transit_point_fabric_links
        .push(TransitPointLink {
            from_gw,
            from_surface: from_surface_id,
            transit_point,
            to_gw: peer_gw,
            to_surface: peer_surface_id,
        });
}

#[given(expr = "surface {string} has A2A Transit Point {string} to managed agent {string}")]
pub async fn surface_has_a2a_transit_point_to_managed_agent(
    world: &mut G2gWorld,
    surface_name: String,
    transit_point: String,
    agent_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let (from_gw, from_surface_id) = world.surface(&surface_name);
    let (agent_gw, agent_surface_id) = world.target(&agent_name);
    assert_eq!(
        agent_gw, from_gw,
        "managed agent '{agent_name}' must be behind gateway {from_gw}, the gateway of surface '{surface_name}'"
    );
    let target_endpoint = format!("{}{agent_surface_id}", crate::harness::multi_gateway::DIRECT_TRANSIT_TARGET_PREFIX);
    surface_spec_mut(world, &surface_name)
        .transit_points
        .push(TransitPointSpec::new(&transit_point, "a2a", target_endpoint));
    world
        .topology
        .transit_point_direct_links
        .push(TransitPointLink {
            from_gw,
            from_surface: from_surface_id,
            transit_point,
            to_gw: from_gw,
            to_surface: agent_surface_id,
        });
}

#[given(expr = "Transit Point {string} requires a transit token")]
pub async fn transit_point_requires_a_transit_token(
    world: &mut G2gWorld,
    transit_point: String,
) {
    transit_point_spec_mut(world, &transit_point).require_transit_token = true;
}

#[given(expr = "Transit Point {string} authenticates its callers with API key {string}")]
pub async fn transit_point_authenticates_callers_with_api_key(
    world: &mut G2gWorld,
    transit_point: String,
    valid_key: String,
) {
    let link = world
        .transit_point_link(&transit_point)
        .clone();
    transit_point_spec_mut(world, &transit_point).source_auth = Some(SourceAuthSpec::ApiKey {
        header_name: "x-api-key".to_string(),
        secret_id: format!("{}-{transit_point}-caller-key", link.from_surface),
        valid_key,
    });
}

#[given(expr = "Transit Point {string} takes the managed agent's identity from its caller's API key")]
pub async fn transit_point_takes_identity_from_caller_api_key(
    world: &mut G2gWorld,
    transit_point: String,
) {
    transit_point_spec_mut(world, &transit_point).identity_from_caller_api_key = true;
}

/// `error_codes` is a comma-separated list.
#[given(expr = "surface {string} denies a target Trust Check reporting any of error codes {string}")]
pub async fn surface_denies_target_trust_check_errors(
    world: &mut G2gWorld,
    surface_name: String,
    error_codes: String,
) {
    let codes = error_codes
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    surface_spec_mut(world, &surface_name).transit_policy_rego =
        Some(build_surface_deny_target_trust_check_errors_policy(&codes));
}

#[given(expr = "Transit Point {string} has a target-leg Trust Check")]
pub fn transit_point_has_a_target_trust_check(
    world: &mut G2gWorld,
    transit_point: String,
) {
    assert!(
        world.harness.is_none(),
        "the Trust Check of Transit Point '{transit_point}' is applied when the fabric starts, so it must come first"
    );
    world
        .topology
        .transit_point_trust_checks
        .push(transit_point);
}

/// How long a fresh pairing may take to record the peer's issuer DID.
const PAIRING_ISSUER_DID_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Starts the fabric, since the policy names the sending gateway's issuer DID
/// as the Transit Point's gateway recorded it at pairing.
#[given(expr = "Transit Point {string} admits only requests that gateway {int} sent")]
pub async fn transit_point_admits_only_requests_that_a_gateway_sent(
    world: &mut G2gWorld,
    transit_point: String,
    sender_gw: usize,
) {
    world.start().await;
    let link = world
        .transit_point_link(&transit_point)
        .clone();
    let issuer_did = world
        .wait_for_recorded_issuer_did(link.from_gw, sender_gw, PAIRING_ISSUER_DID_TIMEOUT)
        .await
        .issuer_did
        .unwrap_or_else(|| panic!("gateway {} recorded no issuer DID for gateway {sender_gw}", link.from_gw));
    let policy_definition_id = format!("{}-{transit_point}-partner-policy", link.from_surface);
    world
        .harness()
        .gw(link.from_gw)
        .admin
        .create_surface_policy_definition(
            &policy_definition_id,
            &format!("g2g BDD partner policy for Transit Point {transit_point}"),
            &build_transit_point_partner_policy(&issuer_did),
        )
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    world
        .harness()
        .set_transit_point_policy(link.from_gw, &link.from_surface, &transit_point, &policy_definition_id)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
}

/// Boots the topology and sends the caller's A2A request, which must be
/// answered `200`, so the managed agent that served it holds the transit token
/// its gateway issued for it. Comes after every step that declares topology.
#[given(expr = "the caller has sent a Fabric A2A request through gateway {int} surface {string}")]
pub async fn the_caller_has_sent_a_fabric_a2a_request(
    world: &mut G2gWorld,
    gw_index: usize,
    surface_name: String,
) {
    crate::steps::when::a2a_request_sent_to_surface(world, gw_index, surface_name).await;
    assert_eq!(world.response_status, Some(200), "the caller's request was not served: body={:?}", world.response_body);
}

/// Boots the topology and sends the managed agent's A2A request through the
/// Transit Point, which must be answered `200`. Comes after every step that
/// declares topology.
#[given(expr = "managed agent {string} has sent an A2A message\\/send request through Transit Point {string}")]
pub async fn managed_agent_has_sent_a2a_request_through_transit_point(
    world: &mut G2gWorld,
    agent_name: String,
    transit_point: String,
) {
    crate::steps::when::managed_agent_sends_a2a_request_through_transit_point(world, agent_name, transit_point).await;
    assert_eq!(
        world.response_status,
        Some(200),
        "the managed agent's request was not served: body={:?}",
        world.response_body
    );
}

#[given(expr = "transit point {string} maps managed-agent header {string} to A2A metadata field {string}")]
pub async fn transit_point_maps_managed_agent_header_to_a2a_metadata_field(
    world: &mut G2gWorld,
    transit_point: String,
    header: String,
    field: String,
) {
    let tp = transit_point_spec_mut(world, &transit_point);
    if let Some(existing) = tp
        .header_metadata_mapping
        .headers
        .iter_mut()
        .find(|row| {
            row.header
                .eq_ignore_ascii_case(&header)
        })
    {
        existing.field = field;
    } else {
        tp.header_metadata_mapping
            .headers
            .push(TransitPointHeaderMetadataMappingRowSpec { header, field });
    }
}

#[given(
    expr = "transit point {string} derives outbound managed-agent identity from mapped A2A metadata fields {string} and {string}"
)]
pub async fn transit_point_derives_outbound_managed_agent_identity_from_mapped_metadata(
    world: &mut G2gWorld,
    transit_point: String,
    first_field: String,
    second_field: String,
) {
    let tp = transit_point_spec_mut(world, &transit_point);
    tp.managed_identity_fields = Some(vec![first_field, second_field]);
}

#[given(
    regex = r#"^gateway (\d+) has an (A2A|MCP) surface "([^"]+)" forwarding over fabric to gateway (\d+) surface "([^"]+)"( that is not exposed to it)?$"#
)]
pub async fn gateway_has_fabric_surface(
    world: &mut G2gWorld,
    gw_index: usize,
    protocol_label: String,
    surface_name: String,
    peer_gw: usize,
    peer_surface_name: String,
    not_exposed: String,
) {
    let protocol = protocol_label.to_lowercase();
    let surface_id = surface_name.clone();
    let route = format!("/{surface_id}");

    let (_peer_gw_resolved, peer_surface_id) = world.surface(&peer_surface_name);
    world
        .topology
        .actors
        .register_surface_with_target(&surface_name, &protocol, Some(&route), None);

    let plan = world
        .topology
        .plan_mut(gw_index);
    plan.surfaces
        .push(SurfaceSpec::new(&surface_id, &route, &protocol, "fabric://pending/pending"));

    world
        .topology
        .fabric_links
        .push(FabricLink {
            from_gw: gw_index,
            from_surface: surface_id.clone(),
            to_gw: peer_gw,
            to_surface: peer_surface_id,
            exposed: not_exposed.is_empty(),
        });
    world
        .topology
        .surface_names
        .insert(surface_name, (gw_index, surface_id));
}

#[given(regex = r"^gateway (\d+) has a Gateway-level policy that rejects all fabric callers$")]
pub async fn gateway_rejects_all_fabric_callers(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .gateway_policies
        .insert(gw_index, build_gateway_deny_all_policy());
}

#[given(expr = "gateway {int} has a caller rule that refuses a caller without a verified identity")]
pub async fn gateway_caller_rule_refuses_unverified_callers(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .gateway_policies
        .insert(gw_index, build_gateway_verified_caller_rule_policy());
}

#[given(
    expr = "gateway {int} has a caller rule that admits only callers verified by a presentation from a connection issuer"
)]
pub async fn gateway_caller_rule_admits_only_connection_presentations(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .gateway_policies
        .insert(gw_index, build_gateway_connection_presentation_caller_rule_policy());
}

#[given(expr = "gateway {int} has a Gateway-level policy that rejects all fabric callers with reason {string}")]
pub async fn gateway_rejects_all_fabric_callers_with_reason(
    world: &mut G2gWorld,
    gw_index: usize,
    reason: String,
) {
    let reason = serde_json::to_string(&reason).expect("reason should serialize");
    world
        .topology
        .gateway_policies
        .insert(gw_index, format!("{}deny_reason := {reason}\n", build_gateway_deny_all_policy()));
}

#[given(regex = r"^gateway (\d+) has a Gateway-level policy that denies unverified callers$")]
pub async fn gateway_denies_unverified_callers(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .gateway_policies
        .insert(gw_index, build_gateway_deny_unverified_source_auth_policy());
}

#[given(regex = r"^gateway (\d+) has a Gateway-level policy that accepts fabric calls only from gateway (\d+)$")]
pub async fn gateway_accepts_only_from(
    world: &mut G2gWorld,
    gw_index: usize,
    allowed_from: usize,
) {
    world
        .topology
        .gateway_allow_only
        .insert(gw_index, allowed_from);
}

#[given(regex = r#"^surface "([^"]+)" requires "API Key" source authentication$"#)]
pub async fn surface_requires_api_key(
    world: &mut G2gWorld,
    surface_name: String,
) {
    let valid_key = "bdd-source-api-key".to_string();
    let header = "x-api-key".to_string();
    let (gw_index, surface_id) = world.surface(&surface_name);
    let secret_id = format!("{surface_id}-source-key");
    let plan = world
        .topology
        .plan_mut(gw_index);
    let surface = plan
        .surfaces
        .iter_mut()
        .find(|s| s.surface_id == surface_id)
        .unwrap_or_else(|| panic!("surface '{surface_id}' not declared on gateway {gw_index}"));
    surface.source_auth = Some(SourceAuthSpec::ApiKey {
        header_name: header,
        secret_id,
        valid_key,
    });
}

#[given(regex = r#"^surface "([^"]+)" requires "JWT Bearer" source authentication$"#)]
pub async fn surface_requires_jwt_bearer(
    world: &mut G2gWorld,
    surface_name: String,
) {
    let (_, surface_id) = world.surface(&surface_name);
    surface_spec_mut(world, &surface_name).caller_jwt_audience = Some(format!("https://{surface_id}.g2g-bdd.example"));
}

#[given(expr = "surface {string} is stored as a legacy surface")]
fn surface_is_stored_as_a_legacy_surface(
    world: &mut G2gWorld,
    surface_name: String,
) {
    surface_spec_mut(world, &surface_name).legacy_access_point = true;
}

#[given(expr = "surface {string} targets base path {string} on its Target")]
fn surface_targets_base_path(
    world: &mut G2gWorld,
    surface_name: String,
    base_path: String,
) {
    surface_spec_mut(world, &surface_name).target_base_path = Some(base_path);
}

#[given(expr = "surface {string} sends a service credential from API-key provider {string} as header {string}")]
fn surface_sends_service_credential(
    world: &mut G2gWorld,
    surface_name: String,
    provider_id: String,
    header_name: String,
) {
    surface_spec_mut(world, &surface_name).service_credential =
        Some(ServiceCredentialSpec { provider_id, header_name });
}

#[given(expr = "surface {string} fetches its agent card from path {string}")]
pub async fn surface_fetches_its_agent_card_from_path(
    world: &mut G2gWorld,
    surface_name: String,
    path: String,
) {
    surface_spec_mut(world, &surface_name).agent_card_path = Some(path);
}

/// Saves the surface through its gateway's admin API with
/// `access_point.public: false`, the state a surface created through the
/// admin API has: its Access Point refuses a caller whose credential is
/// missing or invalid.
#[given(expr = "the operator has closed the Access Point of surface {string}")]
async fn operator_has_closed_the_access_point(
    world: &mut G2gWorld,
    surface_name: String,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    world.start().await;
    let admin = &world
        .harness()
        .gw(gw_index)
        .admin;
    let mut surface = admin
        .get_surface(&surface_id)
        .await
        .expect("read surface");
    surface["access_point"]["public"] = serde_json::json!(false);
    admin
        .update_surface(&surface_id, &surface)
        .await
        .expect("close the Access Point");
}

/// Saves the one surface of the gateway through its admin API with
/// `access_point.terminate_trace_id: true`: it sends its managed agent a fresh
/// trace id in place of the one it continues.
#[given(expr = "the surface on gateway {int} terminates the trace id")]
async fn the_surface_on_gateway_terminates_the_trace_id(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    let surface_name = crate::steps::when::only_surface_of(world, gw_index);
    let (_, surface_id) = world.surface(&surface_name);
    world.start().await;
    let admin = &world
        .harness()
        .gw(gw_index)
        .admin;
    let mut surface = admin
        .get_surface(&surface_id)
        .await
        .expect("read surface");
    surface["access_point"]["terminate_trace_id"] = serde_json::json!(true);
    admin
        .update_surface(&surface_id, &surface)
        .await
        .expect("terminate the surface's trace id");
}

#[given(expr = "surface {string} derives the inbound identity from the API key the caller presents")]
fn surface_derives_the_inbound_identity_from_the_api_key(
    world: &mut G2gWorld,
    surface_name: String,
) {
    surface_spec_mut(world, &surface_name).inbound_identity_from_api_key = true;
}

/// Its Access Point hands a caller whose credential is missing or invalid to
/// policy instead of refusing it.
#[given(expr = "surface {string} is stored with a public Access Point")]
fn surface_is_stored_with_a_public_access_point(
    world: &mut G2gWorld,
    surface_name: String,
) {
    surface_spec_mut(world, &surface_name).access_point_public = Some(true);
}

#[given(
    regex = r#"^surface "([^"]+)" injects target authentication from secret "([^"]+)" with value "([^"]+)" as header "([^"]+)"$"#
)]
pub async fn surface_injects_target_credential(
    world: &mut G2gWorld,
    surface_name: String,
    secret_id: String,
    secret_value: String,
    header: String,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    let plan = world
        .topology
        .plan_mut(gw_index);
    let surface = plan
        .surfaces
        .iter_mut()
        .find(|s| s.surface_id == surface_id)
        .unwrap_or_else(|| panic!("surface '{surface_id}' not declared on gateway {gw_index}"));
    surface.target_auth = Some(TargetAuthSpec {
        secret_id,
        header_name: header,
        header_format: "{value}".to_string(),
        fallback: "reject".to_string(),
        secret_value: Some(secret_value),
    });
}

#[given(
    regex = r#"^surface "([^"]+)" is configured with missing target authentication secret "([^"]+)" for header "([^"]+)" and fallback (reject|passthrough)$"#
)]
pub async fn surface_injects_missing_target_credential(
    world: &mut G2gWorld,
    surface_name: String,
    secret_id: String,
    header: String,
    fallback: String,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    let plan = world
        .topology
        .plan_mut(gw_index);
    let surface = plan
        .surfaces
        .iter_mut()
        .find(|s| s.surface_id == surface_id)
        .unwrap_or_else(|| panic!("surface '{surface_id}' not declared on gateway {gw_index}"));
    surface.target_auth = Some(TargetAuthSpec {
        secret_id,
        header_name: header,
        header_format: "{value}".to_string(),
        fallback,
        secret_value: None,
    });
}

/// The surface's `target.response_auth` reads the managed agent's key from `header_name` and
/// accepts the keys of secret `secret_id`, which its gateway holds with `secret_value`.
#[given(
    expr = "surface {string} authenticates its Target's responses by the API key in secret {string} holding {string} in header {string}"
)]
pub async fn surface_authenticates_target_responses(
    world: &mut G2gWorld,
    surface_name: String,
    secret_id: String,
    secret_value: String,
    header_name: String,
) {
    surface_spec_mut(world, &surface_name).response_auth = Some(ResponseAuthFixture {
        secret_id,
        secret_value,
        header_name,
    });
}

#[given(expr = "surface {string} authenticates to its managed agent with a client credentials provider")]
pub async fn surface_authenticates_target_with_client_credentials(
    world: &mut G2gWorld,
    surface_name: String,
) {
    surface_spec_mut(world, &surface_name).target_auth_provider =
        Some(SurfaceTargetAuthProviderConfig::new(TargetAuthProviderGrant::ClientCredentials));
}

#[given(expr = "the credential provider of surface {string} is refusing token requests")]
pub async fn surface_credential_provider_refuses_tokens(
    world: &mut G2gWorld,
    surface_name: String,
) {
    surface_spec_mut(world, &surface_name)
        .target_auth_provider
        .as_mut()
        .expect("the surface must authenticate to its managed agent with a credential provider first")
        .token_status = 401;
}

#[given(expr = "managed agent {string} publishes an agent card with url {string}")]
pub async fn managed_agent_publishes_card_with_url(
    world: &mut G2gWorld,
    agent_name: String,
    url: String,
) {
    let card = serde_json::json!({ "name": agent_name, "url": url, "skills": [] });
    set_target_response(world, &agent_name, card);
}

#[given(expr = "MCP server {string} publishes a tool catalog")]
pub async fn mcp_server_publishes_tool_catalog(
    world: &mut G2gWorld,
    server_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response(world, &server_name, build_mcp_tool_catalog_response());
}

#[given(expr = "MCP server {string} refuses every request with status {int}")]
pub async fn mcp_server_refuses_every_request(
    world: &mut G2gWorld,
    server_name: String,
    status: u16,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    let (gw_index, surface_id) = world.target(&server_name);
    world
        .topology
        .plan_mut(gw_index)
        .mock_statuses
        .insert(surface_id, status);
}

#[given(expr = "MCP server {string} supports initialization")]
pub async fn mcp_server_supports_initialization(
    world: &mut G2gWorld,
    server_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response(world, &server_name, build_mcp_initialize_response());
}

#[given(expr = "MCP server {string} supports tool invocation")]
pub async fn mcp_server_supports_tool_invocation(
    world: &mut G2gWorld,
    server_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response(world, &server_name, build_mcp_tools_call_response());
}

#[given(regex = r#"^surface "([^"]+)" enforces an MCP tool policy allowing only tool "([^"]+)"$"#)]
pub async fn surface_enforces_mcp_tool_policy(
    world: &mut G2gWorld,
    surface_name: String,
    allowed_tool: String,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    let plan = world
        .topology
        .plan_mut(gw_index);
    let surface = plan
        .surfaces
        .iter_mut()
        .find(|s| s.surface_id == surface_id)
        .unwrap_or_else(|| panic!("surface '{surface_id}' not declared on gateway {gw_index}"));
    surface.mcp_tool_policy = Some(McpToolPolicySpec {
        policy_definition_id: format!("{surface_id}-mcp-tool-policy"),
        rego: build_mcp_tool_allow_policy(&allowed_tool),
        allowed_tool,
    });
}

#[given(expr = "gateway {int} has no issuer DID recorded for gateway {int}")]
pub async fn gateway_has_no_issuer_did_recorded_for_peer(
    world: &mut G2gWorld,
    gw_index: usize,
    peer_gw: usize,
) {
    world.start().await;
    let harness = world.harness();
    let remote_id = remote_record_id(world, gw_index, peer_gw);
    let updated = harness
        .gw(gw_index)
        .admin
        .forget_remote_gateway_issuer(&remote_id)
        .await
        .unwrap_or_else(|error| {
            panic!("forget the issuer DID on gateway {gw_index}'s record for gateway {peer_gw}: {error:#}")
        });
    assert_eq!(
        updated.issuer_did, None,
        "gateway {gw_index}'s record for gateway {peer_gw} should no longer carry an issuer DID"
    );
}

#[given(
    regex = r"^gateway (\d+) trusts gateway (\d+)'s gateway DID as an issuer of its connection with gateway (\d+)$"
)]
pub async fn gateway_trusts_issuer_on_connection(
    world: &mut G2gWorld,
    gw_index: usize,
    issuer_gw: usize,
    connection_gw: usize,
) {
    world.start().await;
    let issuer_did = world
        .harness()
        .self_gateway_did(issuer_gw)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    trust_issuer_on_connection(world.harness(), gw_index, &issuer_did, connection_gw).await;
}

#[given(
    expr = "gateway {int} trusts the issuer of the identity presentation of MCP server {string} on its connection with gateway {int}"
)]
pub async fn gateway_trusts_mcp_server_presentation_issuer_on_connection(
    world: &mut G2gWorld,
    gw_index: usize,
    server_name: String,
    connection_gw: usize,
) {
    trust_target_presentation_issuer_on_connection(world, gw_index, &server_name, connection_gw).await;
}

#[given(
    expr = "gateway {int} trusts the issuer of the identity presentation of managed agent {string} on its connection with gateway {int}"
)]
pub async fn gateway_trusts_managed_agent_presentation_issuer_on_connection(
    world: &mut G2gWorld,
    gw_index: usize,
    agent_name: String,
    connection_gw: usize,
) {
    trust_target_presentation_issuer_on_connection(world, gw_index, &agent_name, connection_gw).await;
}

/// Trusts the DID that signed the identity presentation the Target
/// `target_name` answers with on `gw_index`'s connection with `connection_gw`.
/// Before the gateways start, the trust is applied by
/// [`G2gWorld::start`] ahead of the fabric route probes.
async fn trust_target_presentation_issuer_on_connection(
    world: &mut G2gWorld,
    gw_index: usize,
    target_name: &str,
    connection_gw: usize,
) {
    let issuer_did = world
        .target_presentation_signers
        .get(target_name)
        .unwrap_or_else(|| panic!("Target '{target_name}' answers with no identity presentation"))
        .did()
        .to_string();
    match world.harness.as_ref() {
        Some(harness) => trust_issuer_on_connection(harness, gw_index, &issuer_did, connection_gw).await,
        None => world
            .topology
            .connection_trusted_issuers
            .push((gw_index, issuer_did, connection_gw)),
    }
}

/// The issuer DID a gateway holds for a peer can only come from a pairing or
/// an issuer exchange, never from the admin API, so the record is edited where
/// the gateway stores it while it is stopped.
#[given(expr = "gateway {int} has recorded {string} as the issuer DID of gateway {int}")]
pub async fn gateway_has_recorded_issuer_did_for_peer(
    world: &mut G2gWorld,
    gw_index: usize,
    issuer_did: String,
    peer_gw: usize,
) {
    world.start().await;
    let remote_id = remote_record_id(world, gw_index, peer_gw);
    world
        .harness_mut()
        .restart_gateway_after_storage_edit(gw_index, |base_dir| {
            record_remote_gateway_issuer_did(base_dir, &remote_id, &issuer_did)
        })
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    wait_until_gateway_reaches_peer(world, gw_index, peer_gw).await;
    let record = world
        .harness()
        .gw(gw_index)
        .admin
        .get_gateway(&remote_id)
        .await
        .unwrap_or_else(|error| panic!("read gateway {gw_index}'s record for gateway {peer_gw}: {error:#}"));
    assert_eq!(
        record.issuer_did.as_deref(),
        Some(issuer_did.as_str()),
        "gateway {gw_index}'s record for gateway {peer_gw} should carry the recorded issuer DID"
    );
}

/// A restarted gateway reconnects to its mediator before it reaches its peer
/// again; its answers may be refused, so a fabric ping is the readiness signal.
async fn wait_until_gateway_reaches_peer(
    world: &G2gWorld,
    gw_index: usize,
    peer_gw: usize,
) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        if world
            .harness()
            .ping(gw_index, peer_gw)
            .await
            .unwrap_or(false)
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "gateway {gw_index} did not reach gateway {peer_gw} within 60s of restarting"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Sets `issuer_did` on the stored Remote gateway record `remote_id`, found
/// as `{remote_id}.json` in a `gateways` directory under `base_dir`.
fn record_remote_gateway_issuer_did(
    base_dir: &std::path::Path,
    remote_id: &str,
    issuer_did: &str,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let path = find_stored_gateway_record(base_dir, &format!("{remote_id}.json"))
        .with_context(|| format!("search {} for the stored record {remote_id}.json", base_dir.display()))?
        .with_context(|| format!("no stored record {remote_id}.json under {}", base_dir.display()))?;
    let mut record: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    record["issuer_did"] = Value::String(issuer_did.to_string());
    std::fs::write(&path, serde_json::to_string_pretty(&record)?)?;
    Ok(())
}

fn find_stored_gateway_record(
    dir: &std::path::Path,
    file_name: &str,
) -> std::io::Result<Option<std::path::PathBuf>> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            if let Some(found) = find_stored_gateway_record(&path, file_name)? {
                return Ok(Some(found));
            }
        } else if path.file_name() == Some(std::ffi::OsStr::new(file_name))
            && path
                .parent()
                .and_then(|parent| parent.file_name())
                == Some(std::ffi::OsStr::new("gateways"))
        {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

#[given(expr = "managed agent {string} response contains the agent-identity extension")]
pub fn managed_agent_response_contains_agent_identity_extension(
    world: &mut G2gWorld,
    agent_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    set_target_response(world, &agent_name, managed_agent_identity_answer());
}

/// A managed agent's A2A answer carrying its `agent-identity/v1` payload and
/// no presentation.
fn managed_agent_identity_answer() -> Value {
    use crate::bdd_support::json_rpc::AGENT_IDENTITY_EXTENSION_URI as AGENT_IDENTITY_URI;
    serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "kind": "message",
                "messageId": "msg-001",
                "role": "agent",
                "parts": [{ "kind": "text", "text": "response" }],
                "extensions": [AGENT_IDENTITY_URI],
                "metadata": {
                    AGENT_IDENTITY_URI: {
                        "softwareInfo": { "name": "managed-agent", "version": "2.0" },
                        "cloudProvider": "local"
                    }
                }
            }
    })
}

/// The MCP server's tool result carries its `agent-identity/v1` payload in
/// `result.metadata`, where the answering gateway reads a Target's identity on
/// any answer.
#[given(expr = "MCP server {string} response contains the agent-identity extension")]
pub fn mcp_server_response_contains_agent_identity_extension(
    world: &mut G2gWorld,
    server_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response(world, &server_name, mcp_server_identity_answer());
}

/// An MCP server's tool result carrying its identity payload in `_meta`
/// `agentIdentity`, where a calling gateway with managed identity reads an MCP
/// answer's identity, and no presentation.
fn mcp_server_meta_identity_answer() -> Value {
    let mut response = build_mcp_tools_call_response();
    response["result"]["_meta"] = serde_json::json!({
        "agentIdentity": {
            "softwareInfo": { "name": "mcp-server", "version": "2.0" },
            "cloudProvider": "local"
        }
    });
    response
}

/// An MCP server's tool result carrying its `agent-identity/v1` payload and no
/// presentation.
fn mcp_server_identity_answer() -> Value {
    let mut response = build_mcp_tools_call_response();
    response["result"]["metadata"] = mcp_server_agent_identity_metadata();
    response
}

/// The modern counterpart of
/// [`mcp_server_response_contains_agent_identity_extension`]: a complete
/// `2026-07-28` tool result carrying the same `result.metadata` identity.
#[given(expr = "MCP server {string} answers modern tool calls with the agent-identity extension")]
pub fn mcp_server_answers_modern_tool_calls_with_agent_identity_extension(
    world: &mut G2gWorld,
    server_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    let mut response =
        crate::bdd_support::json_rpc::build_modern_mcp_tool_result_fixture(serde_json::json!("server-placeholder"));
    response["result"]["content"] = build_mcp_tools_call_response()["result"]["content"].clone();
    response["result"]["metadata"] = mcp_server_agent_identity_metadata();
    set_target_response(world, &server_name, response);
}

fn mcp_server_agent_identity_metadata() -> Value {
    use crate::bdd_support::json_rpc::AGENT_IDENTITY_EXTENSION_URI as AGENT_IDENTITY_URI;
    serde_json::json!({
        AGENT_IDENTITY_URI: {
            "softwareInfo": { "name": "mcp-server", "version": "2.0" },
            "cloudProvider": "local"
        }
    })
}

/// The canonical MCP `_meta` key of an agent identity credential.
const MCP_AGENT_IDENTITY_CREDENTIAL_KEY: &str = "io.affinidi.fabric/agent-identity-credential";

/// A Connection Point DID no gateway of the scenario holds.
const ANOTHER_CONNECTION_POINT_DID: &str = "did:example:another-connection-point";

/// The MCP server answers with a presentation of a credential it issued
/// itself, signed with a DID the harness publishes and addressed to
/// [`ANOTHER_CONNECTION_POINT_DID`]. No gateway signs it, so the surface in
/// front of the server must not have managed identity, which would replace it.
#[given(expr = "MCP server {string} response contains an identity presentation addressed to another Connection Point")]
pub async fn mcp_server_response_contains_presentation_addressed_elsewhere(
    world: &mut G2gWorld,
    server_name: String,
) {
    world
        .topology
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    let (signer, credential) = own_credential_addressed_to_another_connection_point().await;
    let mut response = build_mcp_tools_call_response();
    response["result"]["_meta"] = serde_json::json!({ MCP_AGENT_IDENTITY_CREDENTIAL_KEY: credential });
    set_target_answer_after_ready(world, &server_name, mcp_server_meta_identity_answer(), response);
    world
        .target_presentation_signers
        .insert(server_name, signer);
}

/// The A2A counterpart of
/// [`mcp_server_response_contains_presentation_addressed_elsewhere`]: the
/// managed agent's message carries the credential extension, where the calling
/// gateway reads an A2A answer's identity. The surface in front of the agent
/// must not have managed identity, which would replace it.
#[given(
    expr = "managed agent {string} response contains an identity presentation addressed to another Connection Point"
)]
pub async fn managed_agent_response_contains_presentation_addressed_elsewhere(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let (signer, credential) = own_credential_addressed_to_another_connection_point().await;
    set_managed_agent_credential_response(world, agent_name, signer, credential);
}

/// The managed agent answers with a presentation of a credential it issued
/// itself, carrying `count` blank nodes that cannot be told apart, added after
/// it was signed. The surface in front of the agent must not have managed
/// identity, which would replace it.
#[given(
    expr = "managed agent {string} response contains an identity presentation carrying {int} unsigned blank nodes that cannot be told apart"
)]
pub async fn managed_agent_response_contains_presentation_with_unsigned_blank_nodes(
    world: &mut G2gWorld,
    agent_name: String,
    count: usize,
) {
    let signer =
        crate::bdd_support::presentation_signer::PresentationSigner::publish(&["authentication", "assertionMethod"])
            .await;
    let mut presentation = signer
        .present_own_credential()
        .await;
    presentation["https://vocab.example/nodes"] =
        crate::bdd_support::presentation_signer::indistinguishable_blank_nodes(count);
    let credential = identity_credential_of(&signer, &presentation);
    set_managed_agent_credential_response(world, agent_name, signer, credential);
}

/// The managed agent answers with a presentation of a credential it issued
/// itself whose proof names no receiver. The surface in front of the agent
/// must not have managed identity, which would replace it.
#[given(expr = "managed agent {string} response contains an identity presentation that names no receiver")]
pub async fn managed_agent_response_contains_presentation_naming_no_receiver(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let signer =
        crate::bdd_support::presentation_signer::PresentationSigner::publish(&["authentication", "assertionMethod"])
            .await;
    let presentation = signer
        .present_own_credential()
        .await;
    let credential = identity_credential_of(&signer, &presentation);
    set_managed_agent_credential_response(world, agent_name, signer, credential);
}

/// The managed agent answers every request with the same presentation of a
/// credential it issued itself, addressed to the Connection Point DID `gw`
/// pairs with the answering gateway. Starts the fabric first, since that DID
/// exists only once the gateways pair, so it comes after every step that
/// declares topology. The surface in front of the agent must not have managed
/// identity, which would replace the presentation.
#[given(expr = "managed agent {string} response contains an identity presentation addressed to gateway {int}")]
pub async fn managed_agent_response_contains_presentation_addressed_to_gateway(
    world: &mut G2gWorld,
    agent_name: String,
    gw: usize,
) {
    world
        .topology
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    set_target_response(world, &agent_name, managed_agent_identity_answer());
    world.start().await;
    let (answering_gw, _) = world.target(&agent_name);
    let receiver = world
        .harness()
        .remote_peer_did(answering_gw, gw)
        .unwrap_or_else(|| panic!("gateway {answering_gw} holds no Connection Point DID for gateway {gw}"))
        .to_string();
    let signer =
        crate::bdd_support::presentation_signer::PresentationSigner::publish(&["authentication", "assertionMethod"])
            .await;
    let presentation = signer
        .present_own_credential_addressed_to(&receiver)
        .await;
    let credential = identity_credential_of(&signer, &presentation);
    started_mock(world, &agent_name)
        .await
        .set_response(managed_agent_credential_answer(credential))
        .await;
    world
        .target_presentation_signers
        .insert(agent_name, signer);
}

fn set_managed_agent_credential_response(
    world: &mut G2gWorld,
    agent_name: String,
    signer: crate::bdd_support::presentation_signer::PresentationSigner,
    credential: Value,
) {
    world
        .topology
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    set_target_answer_after_ready(
        world,
        &agent_name,
        managed_agent_identity_answer(),
        managed_agent_credential_answer(credential),
    );
    world
        .target_presentation_signers
        .insert(agent_name, signer);
}

/// A managed agent's A2A answer carrying `credential` in the identity
/// credential extension, where the calling gateway reads an answer's identity.
fn managed_agent_credential_answer(credential: Value) -> Value {
    use crate::bdd_support::json_rpc::AGENT_IDENTITY_CREDENTIAL_EXTENSION_URI as CREDENTIAL_URI;
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "kind": "message",
            "messageId": "msg-001",
            "role": "agent",
            "parts": [{ "kind": "text", "text": "agent output" }],
            "extensions": [CREDENTIAL_URI],
            "metadata": { CREDENTIAL_URI: credential }
        }
    })
}

/// A signer the harness publishes, and the identity credential (`did` and
/// `verifiablePresentation`) of a credential it issued itself, presented to
/// [`ANOTHER_CONNECTION_POINT_DID`].
async fn own_credential_addressed_to_another_connection_point()
-> (crate::bdd_support::presentation_signer::PresentationSigner, Value) {
    let signer =
        crate::bdd_support::presentation_signer::PresentationSigner::publish(&["authentication", "assertionMethod"])
            .await;
    let presentation = signer
        .present_own_credential_addressed_to(ANOTHER_CONNECTION_POINT_DID)
        .await;
    let credential = identity_credential_of(&signer, &presentation);
    (signer, credential)
}

/// The identity credential (`did` and `verifiablePresentation`) of `signer`
/// presenting `presentation`.
fn identity_credential_of(
    signer: &crate::bdd_support::presentation_signer::PresentationSigner,
    presentation: &Value,
) -> Value {
    serde_json::json!({
        "did": signer.did(),
        "verifiablePresentation": presentation.to_string(),
    })
}

fn remote_record_id(
    world: &G2gWorld,
    gw_index: usize,
    peer_gw: usize,
) -> String {
    world
        .harness()
        .remote_id(gw_index, peer_gw)
        .unwrap_or_else(|| panic!("gateway {gw_index} holds no Remote record for gateway {peer_gw}"))
        .to_string()
}

#[given(regex = r#"^managed agent "([^"]+)" compresses its replies with gzip (when asked|even when not asked)$"#)]
pub fn managed_agent_compresses_its_replies(
    world: &mut G2gWorld,
    agent_name: String,
    when: String,
) {
    let (gw_index, surface_id) = world.target(&agent_name);
    let stream = if when == "when asked" {
        crate::bdd_support::mock_server::MockStream::GzipWhenAsked
    } else {
        crate::bdd_support::mock_server::MockStream::Gzip
    };
    world
        .topology
        .plan_mut(gw_index)
        .mock_gzip
        .insert(surface_id, stream);
}

#[given(expr = "managed agent {string} answers with an event stream whose last event names a secret")]
pub fn managed_agent_answers_with_an_event_stream_naming_a_secret(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let (gw_index, surface_id) = world.target(&agent_name);
    let plan = world
        .topology
        .plan_mut(gw_index);
    plan.mock_responses.insert(
        surface_id.clone(),
        serde_json::json!([
            {"jsonrpc": "2.0", "result": {"kind": "status-update", "status": {"state": "working"}}},
            {"jsonrpc": "2.0", "result": {"kind": "message", "secret": "s3cr3t"}}
        ]),
    );
    plan.mock_gzip
        .insert(surface_id, crate::bdd_support::mock_server::MockStream::Events);
}

#[given(expr = "managed agent {string} answers with an event stream carrying the comment {string}")]
pub fn managed_agent_answers_with_an_event_stream_carrying_a_comment(
    world: &mut G2gWorld,
    agent_name: String,
    comment: String,
) {
    let (gw_index, surface_id) = world.target(&agent_name);
    let plan = world
        .topology
        .plan_mut(gw_index);
    plan.mock_responses.insert(
        surface_id.clone(),
        serde_json::json!([
            format!(": {comment}"),
            {"jsonrpc": "2.0", "result": {"kind": "message", "note": "delivered"}}
        ]),
    );
    plan.mock_gzip
        .insert(surface_id, crate::bdd_support::mock_server::MockStream::Events);
}

#[given(expr = "managed agent {string} answers naming a secret")]
pub fn managed_agent_answers_naming_a_secret(
    world: &mut G2gWorld,
    agent_name: String,
) {
    set_target_response(
        world,
        &agent_name,
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {"kind": "message", "secret": "s3cr3t"}}),
    );
}

#[given(expr = "managed agent {string} serves an agent card")]
pub fn managed_agent_serves_an_agent_card(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let (gw_index, surface_id) = world.target(&agent_name);
    world
        .topology
        .plan_mut(gw_index)
        .mock_responses
        .insert(
            surface_id,
            serde_json::json!({
                "protocolVersion": "0.3.0",
                "name": "g2g-target-agent",
                "description": "A managed agent behind a paired gateway",
                "url": "http://mock.local",
                "version": "1.0.0",
                "capabilities": {},
                "defaultInputModes": ["text/plain"],
                "defaultOutputModes": ["text/plain"],
                "skills": []
            }),
        );
}

#[given(expr = "surface {string} serves an agent card naming agent DID {string}")]
pub fn surface_serves_an_agent_card_naming_agent_did(
    world: &mut G2gWorld,
    surface_name: String,
    agent_did: String,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    world
        .topology
        .plan_mut(gw_index)
        .mock_responses
        .insert(surface_id, build_target_agent_card_naming_did(&agent_did));
}

/// Starts the fabric, since the policy is stored and attached through the admin API.
#[given(expr = "surface {string} has a policy that requires its Target's agent DID to be {string}")]
pub async fn surface_requires_its_targets_agent_did(
    world: &mut G2gWorld,
    surface_name: String,
    agent_did: String,
) {
    world.start().await;
    let (gw_index, surface_id) = world.surface(&surface_name);
    let policy_definition_id = format!("{surface_id}-agent-did-policy");
    let admin = &world
        .harness()
        .gw(gw_index)
        .admin;
    admin
        .create_surface_policy_definition(
            &policy_definition_id,
            &format!("g2g BDD agent DID policy for {surface_id}"),
            &build_surface_require_agent_did_policy(&agent_did),
        )
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    admin
        .patch_surface(
            &surface_id,
            &serde_json::json!({ "target": { "policy": { "policy_definition_id": policy_definition_id } } }),
        )
        .await
        .unwrap_or_else(|error| panic!("attach agent DID policy to surface '{surface_id}': {error:#}"));
}

#[given(expr = "surface {string} has a policy that requires the caller identity to be issued by gateway {int}")]
pub async fn surface_requires_caller_identity_issued_by_gateway(
    world: &mut G2gWorld,
    surface_name: String,
    issuer_gw: usize,
) {
    world.start().await;
    let (gw_index, surface_id) = world.surface(&surface_name);
    let issuer_did = world
        .harness()
        .self_gateway_did(issuer_gw)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    let policy_definition_id = format!("{surface_id}-identity-issuer-policy");
    let admin = &world
        .harness()
        .gw(gw_index)
        .admin;
    admin
        .create_surface_policy_definition(
            &policy_definition_id,
            &format!("g2g BDD identity issuer policy for {surface_id}"),
            &build_surface_identity_binding_issuer_policy(&issuer_did),
        )
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    // `target.policy` is the surface OPA gate the fabric receive path
    // evaluates; the access-point inbound policy only runs on direct callers.
    admin
        .patch_surface(
            &surface_id,
            &serde_json::json!({ "target": { "policy": { "policy_definition_id": policy_definition_id } } }),
        )
        .await
        .unwrap_or_else(|error| panic!("attach identity issuer policy to surface '{surface_id}': {error:#}"));
}

/// The check asks a trust registry the gateway stores but never connected, so
/// it gets no answer (`TRUST_REGISTRY_UNREACHABLE`).
#[given(
    regex = r#"^surface "([^"]+)" has a (caller|target)-leg Trust Check against a trust registry that is not connected$"#
)]
async fn surface_has_unanswered_trust_check(
    world: &mut G2gWorld,
    surface_name: String,
    leg: String,
) {
    world.start().await;
    let (gw_index, surface_id) = world.surface(&surface_name);
    let admin = &world
        .harness()
        .gw(gw_index)
        .admin;
    let registry_name = format!("{surface_id}-{leg}-registry");
    let created = admin
        .create_trust_registry(&registry_name, "Unconnected registry", "http://127.0.0.1:1/unreachable")
        .await;
    let registry_id = admin
        .list_trust_registries()
        .await
        .unwrap_or_else(|error| panic!("{error:#}"))
        .into_iter()
        .find(|registry| registry.name == registry_name)
        .unwrap_or_else(|| panic!("trust registry '{registry_name}' was not stored: {created:?}"))
        .id;
    let element = if leg == "caller" {
        "access_point"
    } else {
        "target"
    };
    admin
        .patch_surface(
            &surface_id,
            &serde_json::json!({
                "trust_check_split": true,
                element: { "trust_check_list": [{
                    "id": format!("{surface_id}-{leg}-recognition"),
                    "trust_registry_id": registry_id,
                    "query_type": "recognition",
                    "query": { "authority_id": "did:example:authority", "entity_id": "did:web:example.com:agent" }
                }] }
            }),
        )
        .await
        .unwrap_or_else(|error| panic!("add a {leg}-leg Trust Check to surface '{surface_id}': {error:#}"));
}

#[given(expr = "surface {string} has a request policy that denies all requests")]
async fn surface_has_deny_all_request_policy(
    world: &mut G2gWorld,
    surface_name: String,
) {
    attach_request_policy(world, &surface_name, "deny-all", "default allow := false").await;
}

#[given(expr = "surface {string} has a request policy that denies all requests with reason {string}")]
async fn surface_has_deny_all_request_policy_with_reason(
    world: &mut G2gWorld,
    surface_name: String,
    reason: String,
) {
    let reason = serde_json::to_string(&reason).expect("reason should serialize");
    let rule = format!("default allow := false\n\ndeny_reason := {reason}");
    attach_request_policy(world, &surface_name, "deny-all-with-reason", &rule).await;
}

#[given(expr = "surface {string} has a request policy that allows all requests")]
async fn surface_has_allow_all_request_policy(
    world: &mut G2gWorld,
    surface_name: String,
) {
    attach_request_policy(world, &surface_name, "allow-all", "default allow := true").await;
}

#[given(regex = r#"^surface "([^"]+)" has a response policy that (allows|denies) every response$"#)]
async fn surface_has_every_response_policy(
    world: &mut G2gWorld,
    surface_name: String,
    decision: String,
) {
    let (label, rule) = match decision.as_str() {
        "allows" => ("allow-every-response", "default allow := true"),
        _ => ("deny-every-response", "default allow := false"),
    };
    attach_surface_policy(world, &surface_name, "response_policy", label, rule).await;
}

#[given(regex = r#"^surface "([^"]+)" has a response policy that denies a tool list naming tool "([^"]+)"$"#)]
async fn surface_has_tool_list_response_policy(
    world: &mut G2gWorld,
    surface_name: String,
    tool: String,
) {
    let tool_literal = serde_json::to_string(&tool).expect("tool name should serialize");
    let rule = format!(
        "default allow := true\n\nallow := false if {{\n    input.response.body.result.tools[_].name == {tool_literal}\n}}"
    );
    attach_surface_policy(world, &surface_name, "response_policy", "deny-tool-list", &rule).await;
}

#[given(expr = "surface {string} has a response policy that denies an answer naming a secret")]
async fn surface_has_secret_response_policy(
    world: &mut G2gWorld,
    surface_name: String,
) {
    let rule = "default allow := true\n\nallow := false if {\n    input.response.body.result.secret\n}";
    attach_surface_policy(world, &surface_name, "response_policy", "deny-secret", rule).await;
}

#[given(regex = r#"^surface "([^"]+)" lists only MCP tool "([^"]+)"$"#)]
async fn surface_lists_only_mcp_tool(
    world: &mut G2gWorld,
    surface_name: String,
    tool: String,
) {
    world.start().await;
    let (gw_index, surface_id) = world.surface(&surface_name);
    world
        .harness()
        .gw(gw_index)
        .admin
        .patch_surface(
            &surface_id,
            &serde_json::json!({ "target": { "mcp_tool_gating": {
                "default_effect": "deny",
                "gates": [{
                    "id": "g2g-gate-allow",
                    "action": { "effect": "allow", "patterns": [format!("^{tool}$")] }
                }]
            } } }),
        )
        .await
        .unwrap_or_else(|error| panic!("set the MCP tool gating of surface '{surface_id}': {error:#}"));
}

async fn attach_request_policy(
    world: &mut G2gWorld,
    surface_name: &str,
    label: &str,
    rule: &str,
) {
    attach_surface_policy(world, surface_name, "policy", label, rule).await;
}

/// Creates a surface policy definition with `rule` and attaches it to the
/// Target's `slot` (`policy` or `response_policy`) of `surface_name`.
async fn attach_surface_policy(
    world: &mut G2gWorld,
    surface_name: &str,
    slot: &str,
    label: &str,
    rule: &str,
) {
    world.start().await;
    let (gw_index, surface_id) = world.surface(surface_name);
    let policy_definition_id = format!("{surface_id}-{label}-policy");
    let admin = &world
        .harness()
        .gw(gw_index)
        .admin;
    admin
        .create_surface_policy_definition(
            &policy_definition_id,
            &format!("g2g BDD {label} policy for {surface_id}"),
            &format!("package surface.policy\n\n{rule}\n"),
        )
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    admin
        .patch_surface(
            &surface_id,
            &serde_json::json!({ "target": { slot: { "policy_definition_id": policy_definition_id } } }),
        )
        .await
        .unwrap_or_else(|error| panic!("attach {label} policy to surface '{surface_id}': {error:#}"));
}

/// The admin API refuses to save a surface whose Target authentication secret is
/// missing, so on such a surface the policy is written into the gateway's
/// configuration before it boots; on any other it is attached once the Fabric
/// route is up.
#[given(
    expr = "surface {string} has a request policy that allows only requests whose Target agent card names DID {string}"
)]
async fn surface_has_card_did_request_policy(
    world: &mut G2gWorld,
    surface_name: String,
    did: String,
) {
    let rule = card_did_policy_rule(&did);
    let surface = surface_spec_mut(world, &surface_name);
    if surface
        .target_auth
        .as_ref()
        .is_some_and(|auth| auth.secret_value.is_none())
    {
        surface.target_policy_rego = Some(format!("package surface.policy\n\n{rule}\n"));
        assert!(
            world.harness.is_none(),
            "a policy on a surface whose Target secret is missing must be given before the fabric starts"
        );
    } else {
        attach_request_policy(world, &surface_name, "card-did", &rule).await;
    }
}

fn card_did_policy_rule(did: &str) -> String {
    format!("default allow := false\n\nallow if input.agent.did == {}", serde_json::json!(did))
}

/// The managed agent answers every request with its usual result plus an agent
/// card's identity extension, so a card read and a forwarded call get the same body.
#[given(expr = "managed agent {string} publishes an agent card naming DID {string}")]
pub async fn managed_agent_publishes_card_naming_did(
    world: &mut G2gWorld,
    agent_name: String,
    did: String,
) {
    let mut response = build_target_ok_response();
    response["capabilities"] = serde_json::json!({
        "extensions": [{
            "uri": "https://fabric.affinidi.io/extensions/agent-identity-credential/v1",
            "did": did,
        }],
    });
    set_target_response(world, &agent_name, response);
}

async fn started_mock<'a>(
    world: &'a mut G2gWorld,
    agent_name: &str,
) -> &'a crate::bdd_support::mock_server::MockServer {
    world.start().await;
    let (gw_index, surface_id) = world.target(agent_name);
    world
        .harness()
        .gw(gw_index)
        .mock(&surface_id)
        .unwrap_or_else(|| panic!("no managed agent backing surface '{surface_id}' on gateway {gw_index}"))
}

/// Starts the fabric first, so the route probe is answered as usual.
#[given(expr = "managed agent {string} answers with header {string} set to {string}")]
pub async fn managed_agent_answers_with_header(
    world: &mut G2gWorld,
    agent_name: String,
    header: String,
    value: String,
) {
    started_mock(world, &agent_name)
        .await
        .set_response_header(&header, &value)
        .await;
}

/// Starts the fabric first, so the route probe is answered as usual.
#[given(expr = "managed agent {string} refuses with status {int} saying {string}")]
pub async fn managed_agent_refuses_with_status(
    world: &mut G2gWorld,
    agent_name: String,
    status: u16,
    text: String,
) {
    let mock = started_mock(world, &agent_name).await;
    mock.set_response(serde_json::json!({ "error": text }))
        .await;
    mock.set_status(status).await;
}

#[given(expr = "the VP Audit Log of gateway {int} keeps every audit event")]
async fn vp_audit_log_of_gateway_keeps_every_audit_event(
    world: &mut G2gWorld,
    gateway: usize,
) {
    world.start().await;
    world
        .harness()
        .gw(gateway)
        .admin
        .enable_every_audit_event()
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log of gateway {gateway} must keep every audit event: {error:#}"));
}

#[given(expr = "the operator has read the traffic of the agent of surface {string}")]
async fn operator_has_read_agent_traffic_of_surface(
    world: &mut G2gWorld,
    surface_name: String,
) {
    world.start().await;
    let traffic = world
        .settled_agent_traffic_of_surface(&surface_name)
        .await;
    world
        .agent_traffic_baseline
        .insert(surface_name, traffic);
}

#[given(expr = "gateway {int} surface {string} takes its managed identity from the fixed DID {string}")]
pub fn surface_takes_managed_identity_from_fixed_did(
    world: &mut G2gWorld,
    _gw: usize,
    surface_name: String,
    did: String,
) {
    surface_spec_mut(world, &surface_name).fixed_managed_identity = Some(did);
}

#[given(expr = "gateway {int} surface {string} has managed identity enabled")]
pub async fn surface_has_managed_identity_enabled(
    world: &mut G2gWorld,
    _gw: usize,
    surface_name: String,
) {
    surface_spec_mut(world, &surface_name).managed_identity = true;
}

/// Only the issuing gateway can produce a presentation for `issued_for`, so the
/// harness obtains a genuine one by driving one request from that managed
/// agent through its Transit Point and reading the proof the peer target
/// received. The target's history is cleared so the scenario's own assertions
/// start clean.
#[given(
    expr = "managed agent {string} has obtained the identity presentation that gateway {int} issued for managed agent {string}"
)]
pub async fn managed_agent_has_obtained_identity_presentation(
    world: &mut G2gWorld,
    holder: String,
    issuer_gw: usize,
    issued_for: String,
) {
    world.start().await;
    let link = world
        .transit_point_of_managed_agent(&issued_for)
        .clone();
    assert_eq!(link.from_gw, issuer_gw, "managed agent '{issued_for}' is not behind gateway {issuer_gw}");

    crate::steps::when::send_a2a_request_through_transit_point(world, &issued_for, &link.transit_point, Vec::new())
        .await;

    let mock = world
        .harness()
        .gw(link.to_gw)
        .mock(&link.to_surface)
        .unwrap_or_else(|| {
            panic!("no target collaborator behind surface '{}' on gateway {}", link.to_surface, link.to_gw)
        });
    let requests = mock.requests().await;
    // Skip the target's agent-card fetch; only the forwarded message carries the proof.
    let forwarded = requests
        .iter()
        .rev()
        .find(|request| {
            !request
                .path_and_query
                .contains(".well-known/agent")
        })
        .unwrap_or_else(|| {
            panic!(
                "gateway {issuer_gw} should have forwarded managed agent '{issued_for}''s request; status={:?}; body={:?}",
                world.response_status, world.response_body
            )
        });
    let body = forwarded.json_body();
    let proof = IdentityBindingProof::from_forwarded_a2a_body(&body)
        .unwrap_or_else(|| panic!("forwarded request carries no identity proof, got body: {body}"));
    mock.clear_requests().await;

    world
        .obtained_identity_proofs
        .insert(holder, proof);
    world.sent_body = None;
    world.response_status = None;
    world.response_body = None;
    world.response_text = None;
}

/// The mediator is both disabled and unregistered (no gateway identity on it),
/// which the API refuses with one generic response.
#[given(regex = r#"^gateway (\d+) has an unavailable mediator "([^"]+)"$"#)]
pub async fn gateway_has_an_unavailable_mediator(
    world: &mut G2gWorld,
    gateway: usize,
    mediator_name: String,
) {
    world.start().await;
    let admin = world
        .harness()
        .gw(gateway)
        .admin
        .clone();
    let mediator = admin
        .create_mediator(
            &format!("bdd-unavailable-mediator-{mediator_name}"),
            "unavailable mediator for negative-path BDD coverage",
            &ExternalMediatorBlob {
                did: format!("did:key:z6MkBddDisabledMediator{}", uuid::Uuid::new_v4()),
                did_document: None,
            },
        )
        .await
        .expect("create mediator");
    admin
        .update_mediator_status(&mediator.id, "disabled")
        .await
        .expect("disable mediator");
    world
        .named_mediators
        .insert(mediator_name, mediator.id);
}

#[given(regex = r#"^gateway (\d+) has a Connection Point whose secret is "([^"]+)"$"#)]
pub async fn gateway_has_a_connection_point_with_a_secret(
    world: &mut G2gWorld,
    gateway: usize,
    secret: String,
) {
    world.start().await;
    let did_method = world
        .harness()
        .mediator()
        .did_method()
        .to_string();
    let node = world.harness().gw(gateway);
    let admin = node.admin.clone();
    let mediator_id = node.mediator_id.clone();
    let own_gateway = admin
        .find_self_gateway()
        .await
        .expect("locate the gateway's own record");
    let connection_point = admin
        .create_connection_point(
            &own_gateway.id,
            &mediator_id,
            &format!("g2g-bdd-secret-cp-gw{gateway}"),
            "a Connection Point whose invitation secret no read may return",
            &secret,
            &did_method,
        )
        .await
        .expect("create the Connection Point");
    world.connection_point_with_secret = Some((connection_point.id, secret));
}

#[given(regex = r"^gateway (\d+) has published an OOB invitation for gateway (\d+)$")]
pub async fn gateway_has_published_an_oob_invitation_for_gateway(
    world: &mut G2gWorld,
    inviter: usize,
    acceptor: usize,
) {
    world.start().await;
    let did_method = world
        .harness()
        .mediator()
        .did_method()
        .to_string();
    let inviter_node = world.harness().gw(inviter);
    let admin = inviter_node.admin.clone();
    let mediator_id = inviter_node
        .mediator_id
        .clone();
    let inviter_self = admin
        .find_self_gateway()
        .await
        .expect("locate inviter self gateway");
    let connection_point = admin
        .create_connection_point(
            &inviter_self.id,
            &mediator_id,
            &format!("g2g-bdd-negative-cp-gw{inviter}-to-gw{acceptor}"),
            &format!("gateway {inviter} negative-path invitation for gateway {acceptor}"),
            "g2g-bdd-negative-secret",
            &did_method,
        )
        .await
        .expect("create OOB invitation");
    world.pending_oob_url = Some(connection_point.oob_url);
}

#[given(regex = r"^gateway (\d+) has accepted the invitation and gateway (\d+) holds it for approval$")]
pub async fn gateway_has_accepted_the_invitation(
    world: &mut G2gWorld,
    acceptor: usize,
    inviter: usize,
) {
    let inviter_admin = world
        .harness()
        .gw(inviter)
        .admin
        .clone();
    let existing = inviter_admin
        .remote_gateway_ids()
        .await
        .expect("list the inviter's remote gateways");
    crate::steps::when::accept_pending_oob(world, acceptor, None).await;
    assert_eq!(world.response_status, Some(200), "first acceptance: {:?}", world.response_body);
    inviter_admin
        .wait_for_new_remote_gateway_status(
            &existing,
            crate::bdd_support::admin_client::GatewayStatus::AwaitingApproval,
            std::time::Duration::from_secs(60),
        )
        .await
        .expect("the inviter redeems the invitation and holds the acceptor for approval");
}

#[given(regex = r"^gateway (\d+) has deleted the gateway it accepted$")]
pub async fn gateway_has_deleted_the_gateway_it_accepted(
    world: &mut G2gWorld,
    acceptor: usize,
) {
    let gateway_id = world
        .accepted_gateway_id
        .take()
        .expect("a step must accept an invitation before this one");
    let deleted = world
        .harness()
        .gw(acceptor)
        .admin
        .delete_gateway_recorded(&gateway_id)
        .await
        .expect("delete request completes at the transport layer");
    assert!((200..300).contains(&deleted.status), "delete refused: {} {}", deleted.status, deleted.body);
}

#[given(regex = r"^gateway (\d+) has accepted the invitation again and been refused$")]
pub async fn gateway_has_been_refused_on_the_invitation_again(
    world: &mut G2gWorld,
    acceptor: usize,
) {
    super::when::gateway_accepts_the_invitation_again(world, acceptor).await;
    let gateway_id = world
        .accepted_gateway_id
        .clone()
        .expect("accepting the invitation again records the gateway");
    world
        .harness()
        .gw(acceptor)
        .admin
        .wait_for_gateway_status(
            &gateway_id,
            crate::bdd_support::admin_client::GatewayStatus::Failed,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap_or_else(|error| panic!("setup failed: gateway {acceptor} never marked {gateway_id} failed: {error:#}"));
}

#[given(expr = "the mediator has lost every account it held")]
pub async fn mediator_lost_every_account(world: &mut G2gWorld) {
    world.start().await;
    let harness = world.harness();
    let Some(mediator) = harness.managed_mediator() else {
        panic!(
            "this scenario flushes the mediator's store, which only a mediator the harness started can do; \
             it is tagged @managed-mediator and should not have been selected for a remote run"
        );
    };
    mediator
        .flush_store()
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
}

/// The OAuth provider is also the identity provider callers sign in with, so
/// the consent callback can prove the consenting user is the caller.
#[given(expr = "surface {string} requires delegated credentials from OAuth provider {string}")]
async fn surface_requires_delegated_credentials(
    world: &mut G2gWorld,
    surface_name: String,
    provider_name: String,
) {
    if !world
        .oauth_providers
        .contains_key(&provider_name)
    {
        let provider = OidcProvider::start().await;
        world
            .oauth_providers
            .insert(provider_name.clone(), provider);
    }
    let (gw_index, surface_id) = world.surface(&surface_name);
    let provider = &world.oauth_providers[&provider_name];
    let plan = world
        .topology
        .plan_mut(gw_index);
    if plan.modern_consent.is_some() {
        panic!(
            "setup failed: the harness supports one surface with delegated credentials per gateway, gateway {gw_index} already has one"
        );
    }
    let surface = plan
        .surfaces
        .iter_mut()
        .find(|surface| surface.surface_id == surface_id)
        .unwrap_or_else(|| panic!("surface '{surface_id}' not declared on gateway {gw_index}"));
    surface.delegated_credentials = Some(provider_name.clone());
    plan.modern_consent = Some(ModernConsentFixture {
        provider_id: provider_name,
        authorization_endpoint: provider.authorization_endpoint(),
        token_endpoint: provider.token_endpoint(),
        identity_issuer: OIDC_ISSUER.to_string(),
        identity_client_id: OIDC_CLIENT_ID.to_string(),
        identity_client_secret: OIDC_CLIENT_SECRET.to_string(),
        identity_jwk: provider.public_jwk(),
        route: surface.route.clone(),
    });
}

#[given(
    expr = "caller {string} holds an MCP access token from gateway {int} for an identity issued by OAuth provider {string}"
)]
async fn caller_holds_mcp_access_token(
    world: &mut G2gWorld,
    caller: String,
    gw_index: usize,
    provider: String,
) {
    world
        .topology
        .mcp_callers
        .push(McpCaller {
            name: caller,
            gw_index,
            provider,
        });
}

#[given(expr = "surface {string} sends delegated credentials over fabric")]
async fn surface_sends_delegated_credentials_over_fabric(
    world: &mut G2gWorld,
    surface_name: String,
) {
    let surface = world.surface(&surface_name);
    world
        .topology
        .fabric_delegated_credentials
        .push(surface);
}

#[given(
    expr = "caller {string} has been asked for consent on MCP tool {string} through gateway {int} surface {string}"
)]
async fn caller_has_been_asked_for_consent(
    world: &mut G2gWorld,
    caller: String,
    tool: String,
    gw_index: usize,
    surface_name: String,
) {
    crate::steps::when::caller_invokes_modern_mcp_tool(
        world,
        &caller,
        &tool,
        gw_index,
        &surface_name,
        &McpVersion::Modern,
    )
    .await;
    let response = world
        .response_body
        .take()
        .unwrap_or(Value::Null);
    let consent = ConsentRequest::from_response(&response).unwrap_or_else(|| {
        panic!(
            "setup failed: gateway {gw_index} did not ask caller '{caller}' for consent: {:?} {response}",
            world.response_status
        )
    });
    let original = world
        .sent_body
        .take()
        .expect("setup failed: the request that needs consent was not recorded");
    world.response_status = None;
    world.consent_request = Some((consent, original));
}

/// The consented retry activates the caller's stored delegated credentials.
#[given(
    expr = "caller {string} has completed MCP tool {string} through gateway {int} surface {string} with the consent request state"
)]
async fn caller_has_completed_consented_tool_call(
    world: &mut G2gWorld,
    caller: String,
    tool: String,
    gw_index: usize,
    surface_name: String,
) {
    crate::steps::when::caller_retries_mcp_tool(world, &caller, &tool, gw_index, &surface_name).await;
    let response = world
        .response_body
        .take()
        .unwrap_or(Value::Null);
    if world.response_status != Some(200) || ConsentRequest::from_response(&response).is_some() {
        panic!(
            "setup failed: caller '{caller}' did not complete MCP tool '{tool}' after consent: {:?} {response}",
            world.response_status
        );
    }
    world.response_status = None;
    world.sent_body = None;
    world
        .harness()
        .clear_mock_requests()
        .await;
}

#[given(expr = "surface {string} no longer sends delegated credentials over fabric")]
async fn surface_no_longer_sends_delegated_credentials_over_fabric(
    world: &mut G2gWorld,
    surface_name: String,
) {
    let (gw_index, surface_id) = world.surface(&surface_name);
    world.start().await;
    world
        .harness()
        .set_fabric_delegated_credentials(gw_index, &surface_id, false)
        .await
        .expect("opt the fabric route out of delegated credentials");
}

/// Seeds a consent callback the gateway has already refused: the caller signs
/// in at the provider, which redirects back with a valid code but an altered
/// `state`. The refusal is a precondition of the later retry, so a callback
/// that is not refused fails setup.
#[given(
    expr = "caller {string} has had a consent callback with a tampered state rejected for OAuth provider {string} at gateway {int}"
)]
async fn caller_has_had_tampered_consent_callback_rejected(
    world: &mut G2gWorld,
    caller: String,
    provider_name: String,
    gw_index: usize,
) {
    let (consent, _) = world
        .consent_request
        .as_ref()
        .expect("caller was asked for consent");
    let provider = world
        .oauth_providers
        .get(&provider_name)
        .unwrap_or_else(|| panic!("unknown OAuth provider '{provider_name}'"));
    provider
        .sign_in(&caller)
        .await;
    let status = open_consent_callback_with_tampered_state(
        world
            .harness()
            .gw(gw_index)
            .port,
        consent,
        provider,
    )
    .await
    .unwrap_or_else(|error| panic!("setup failed: caller '{caller}' could not reach the consent callback: {error:#}"));
    if !status.is_client_error() {
        panic!("setup failed: the consent callback with a tampered state was not rejected, got {status}");
    }
}

#[given(expr = "caller {string} has completed consent for OAuth provider {string} at gateway {int}")]
async fn caller_has_completed_consent(
    world: &mut G2gWorld,
    caller: String,
    provider_name: String,
    gw_index: usize,
) {
    let (consent, _) = world
        .consent_request
        .as_ref()
        .expect("caller was asked for consent");
    let provider = world
        .oauth_providers
        .get(&provider_name)
        .unwrap_or_else(|| panic!("unknown OAuth provider '{provider_name}'"));
    provider
        .sign_in(&caller)
        .await;
    complete_consent(
        world
            .harness()
            .gw(gw_index)
            .port,
        consent,
        provider,
    )
    .await
    .unwrap_or_else(|error| panic!("caller '{caller}' could not complete consent: {error:#}"));
}
