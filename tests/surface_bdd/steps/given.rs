use std::collections::HashMap;

use cucumber::given;

use crate::bdd_support::actors::{
    GatewayInstanceActor, PRIMARY_COLLABORATOR_KEY, PolicyActor, SECONDARY_COLLABORATOR_KEY, SurfaceActor, TargetActor,
    TargetActorKind, TransitPointActor,
};
use crate::bdd_support::admin_client::AdminApiClient;
use crate::bdd_support::config::config_tree::{GatewayBootstrapFixture, PolicyDefinitionFixture};
use crate::bdd_support::config::mcp_proxy::WEATHER_OPENAPI_SPEC;
use crate::bdd_support::config::reserve_free_port;
use crate::bdd_support::config::single_surface_fixture::{
    A2aProxyTargetFixture, DidWebVhIdentityFixture, McpProxyTargetFixture, McpToolPolicyFixture,
    McpWildcardToolPolicyFixture, ProtectedResourceFixture, SurfaceTargetAuthProviderConfig,
    TargetAuthClientAuthentication, TargetAuthProviderGrant, VariantInboundPolicyFixture, VariantTargetPolicyFixture,
};
use crate::bdd_support::config::source_auth::caller_authentication_method_json;
use crate::bdd_support::gateway_process::SURFACE_TEST_AUTH_TOKEN as TEST_AUTH_TOKEN;
use crate::bdd_support::mock_server::{MockAgentFixture, MockResponse, MockStream};
use crate::bdd_support::policies::{
    build_gateway_request_path_policy, build_mcp_tool_allow_all_policy, build_mcp_tool_allow_policy,
    build_mcp_tool_deny_all_policy, build_mcp_tool_source_ip_policy, build_surface_a2a_method_policy,
    build_surface_request_content_policy, build_surface_request_path_policy,
    build_surface_response_content_type_policy, build_transit_point_request_path_policy,
};
use crate::world::{
    ApiKeyProviderSourceAuthConfig, ApiKeySourceAuthConfig, CallerKeyFixture, CredentialProviderKind,
    DelegatedCredentialInjection, DidAuthSourceAuthConfig, JwtSourceAuthConfig, MIRROR_COLLABORATOR_KEY,
    RequestPolicyFixture, SurfaceCredentialDelegationConfig, SurfaceSourceAuthConfig, SurfaceTargetAuthConfig,
    SurfaceTransitPointConfig, SurfaceWorld, TransitPointHeaderMetadataMappingRow, TransitPointManagedIdentityConfig,
    mcp_identity_schema_with_field, select_identity_schema_field,
};
use tracing::log::Level;

use crate::bdd_support::config::agent_surface::{
    AccessPointFixture, AgentSurfaceFixture, TargetFixture, TransitPointFixture,
};

pub(crate) const AGENT_IDENTITY_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity/v1";
const AGENT_IDENTITY_CREDENTIAL_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-credential/v1";

fn set_primary_target_response(
    world: &mut SurfaceWorld,
    response: impl Into<MockResponse>,
) {
    world.set_primary_target_response(response);
}

fn set_target_response_for_actor(
    world: &mut SurfaceWorld,
    actor_name: &str,
    response: impl Into<MockResponse>,
) {
    let response = response.into();
    match world
        .actors
        .target_collaborator_key(actor_name)
    {
        PRIMARY_COLLABORATOR_KEY => world.set_primary_target_response(response),
        SECONDARY_COLLABORATOR_KEY => world.set_secondary_target_response(response),
        other => panic!("target actor '{}' is registered with unsupported collaborator '{}'", actor_name, other),
    }
}

fn get_admin_response_surface_id(world: &SurfaceWorld) -> String {
    let response = world
        .admin_response
        .as_ref()
        .expect("admin_response must be set before recording the surface under test");
    response
        .body
        .get("surface_id")
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("surface setup response must include surface_id, got {}", response.body))
        .to_string()
}

fn remember_surface_under_test_id(world: &mut SurfaceWorld) {
    world.surface_under_test_id = Some(get_admin_response_surface_id(world));
}

fn remember_named_surface_under_test_id(
    world: &mut SurfaceWorld,
    surface_name: &str,
) {
    let surface_id = get_admin_response_surface_id(world);
    world.surface_under_test_id = Some(surface_id.clone());
    world
        .actors
        .record_surface_id(surface_name, &surface_id);
}

pub(crate) fn tracked_surface_id(
    world: &SurfaceWorld,
    surface_name: &str,
) -> String {
    world
        .actors
        .surface(surface_name)
        .and_then(|surface| surface.surface_id.clone())
        .or_else(|| {
            world
                .surface_under_test_id
                .clone()
        })
        .or_else(|| {
            world
                .created_surface_id
                .clone()
        })
        .or_else(|| {
            world
                .actors
                .gateway_instances()
                .values()
                .filter_map(|gateway| gateway.fixture.as_ref())
                .any(|fixture| {
                    fixture
                        .agent_surfaces
                        .contains_key(surface_name)
                })
                .then(|| surface_name.to_string())
        })
        .unwrap_or_else(|| panic!("surface '{surface_name}' must have been created before this step"))
}

pub(crate) fn current_surface_body(
    world: &SurfaceWorld,
    action: &str,
) -> serde_json::Value {
    world
        .admin_response
        .as_ref()
        .unwrap_or_else(|| panic!("admin_response must contain current surface before {action}"))
        .body
        .clone()
}

pub(crate) async fn update_named_surface(
    world: &mut SurfaceWorld,
    surface_name: &str,
    payload: serde_json::Value,
    action: &str,
) {
    crate::steps::when::ensure_admin_session(world).await;
    let surface_id = tracked_surface_id(world, surface_name);
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("{action} through admin API: {error}"));
    world.admin_response = Some(response);
}

fn ensure_header_metadata_mapping(surface: &mut serde_json::Value) -> &mut serde_json::Value {
    if surface["access_point"]
        .get("header_metadata_mapping")
        .is_none()
        || surface["access_point"]["header_metadata_mapping"].is_null()
    {
        surface["access_point"]["header_metadata_mapping"] = serde_json::json!({
            "headers": [],
        });
    }
    &mut surface["access_point"]["header_metadata_mapping"]
}

#[given(expr = "the surface uses {string} MCP metadata output")]
async fn surface_uses_mcp_metadata_output(
    world: &mut SurfaceWorld,
    output: String,
) {
    crate::steps::when::ensure_admin_session(world).await;
    let name = world
        .surface_config
        .surface_name
        .as_deref()
        .expect("surface actor name");
    let surface_id = tracked_surface_id(world, name);
    let client = world
        .admin_client
        .as_ref()
        .expect("admin session");
    let path = format!("/v1/surfaces/{surface_id}");
    let mut surface: serde_json::Value = client
        .send_json::<(), _>(reqwest::Method::GET, &path, None)
        .await
        .expect("read surface");
    surface["mcp_legacy_metadata_output"] = serde_json::json!(output);
    let _: serde_json::Value = client
        .send_json(reqwest::Method::PUT, &path, Some(&surface))
        .await
        .expect("configure MCP metadata output");
}

#[given("the operator has updated the surface description without a metadata output preference")]
async fn older_client_updates_surface_description(world: &mut SurfaceWorld) {
    crate::steps::when::ensure_admin_session(world).await;
    let name = world
        .surface_config
        .surface_name
        .as_deref()
        .expect("surface actor name");
    let surface_id = tracked_surface_id(world, name);
    let client = world
        .admin_client
        .as_ref()
        .expect("admin session");
    let path = format!("/v1/surfaces/{surface_id}");
    let mut surface: serde_json::Value = client
        .send_json::<(), _>(reqwest::Method::GET, &path, None)
        .await
        .expect("read surface");
    surface
        .as_object_mut()
        .expect("surface object")
        .remove("mcp_legacy_metadata_output");
    surface["description"] = serde_json::json!("Updated by an older API client");
    let _: serde_json::Value = client
        .send_json(reqwest::Method::PUT, &path, Some(&surface))
        .await
        .expect("update surface description");
}

#[given(expr = "the operator can use the admin API and no surface is configured for route {string}")]
async fn admin_api_available_without_surface(
    world: &mut SurfaceWorld,
    route: String,
) {
    world.surface_config.protocol = "a2a".to_string();
    world
        .surface_config
        .transit_points
        .clear();
    crate::steps::when::configure_unseeded_route(world, &route);

    crate::steps::when::ensure_admin_session(world).await;
}

fn register_primary_managed_agent(
    world: &mut SurfaceWorld,
    agent_name: &str,
) {
    world
        .actors
        .register_primary_target_with_kind(agent_name, TargetActorKind::ManagedAgent);
    world.register_primary_collaborator(agent_name, TargetActorKind::ManagedAgent);
}

#[given(expr = "the surface has a request policy that allows callers in group {string}")]
fn surface_has_request_policy_allowing_callers_in_group(
    world: &mut SurfaceWorld,
    group: String,
) {
    let policy_id = format!("bdd-caller-context-policy-{}", uuid::Uuid::new_v4());
    let group_literal = serde_json::to_string(&group).expect("group should serialize");
    let rego = format!(
        r#"package surface.policy

default allow = false

allow if {{
    input.source_auth.method == "jwt_bearer"
    input.source_auth.claims.groups[_] == {group_literal}
}}
"#
    );
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new(policy_id, "BDD caller-context request policy", rego));
}

#[given("the surface has a request policy that fails to evaluate")]
fn surface_has_request_policy_that_fails_to_evaluate(world: &mut SurfaceWorld) {
    let policy_id = format!("bdd-failing-policy-{}", uuid::Uuid::new_v4());
    // Compiles, but the two rules give `allow` two values for every input,
    // which is an evaluation error rather than a decision.
    let rego = r#"package surface.policy

allow := true if {
    true
}

allow := false if {
    true
}
"#
    .to_string();
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new(policy_id, "BDD failing request policy", rego));
}

#[given(expr = "the surface has a policy denying callers whose source authentication failed")]
fn surface_has_policy_denying_unverified_callers(world: &mut SurfaceWorld) {
    let policy_id = format!("bdd-deny-unverified-source-auth-{}", uuid::Uuid::new_v4());
    // A caller-attributable source-auth failure (missing/invalid credential) is
    // non-blocking and surfaces to policy as `input.source_auth.method == "failed"`.
    // This policy is how an operator opts into blocking such callers.
    let rego = r#"package surface.policy

default allow = false

allow if {
    input.source_auth.method != "failed"
}
"#
    .to_string();
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new(policy_id, "BDD deny unverified source-auth policy", rego));
}

async fn add_bootstrapped_policy_to_surface(
    world: &mut SurfaceWorld,
    surface_name: String,
    policy_name: String,
    policy_fixture: PolicyDefinitionFixture,
    response_policy: bool,
) {
    let actors = world.actors_mut();
    let gateway_binding = actors
        .surface(&surface_name)
        .expect("Surface must be present")
        .gateway_binding
        .clone()
        .expect("binding must be present");

    let gateway_actor = actors
        .gateway_instance_mut(&gateway_binding)
        .expect("gateway must exist to set its policy");

    let gateway_fixture = gateway_actor
        .fixture
        .as_mut()
        .expect("gateway fixture must exist to set its policy");
    gateway_fixture
        .policies
        .insert(policy_name.clone(), policy_fixture);

    let surface_fixture = gateway_fixture
        .agent_surfaces
        .get_mut(&surface_name)
        .expect("agent surface must exist to set its policy");
    if response_policy {
        surface_fixture
            .target
            .response_policy = Some(policy_name.clone());
    } else {
        surface_fixture.target.policy = Some(policy_name.clone());
    }
}

#[given(
    expr = "A2A surface {string} has request policy {string} that allows inbound requests that contains {string} in body"
)]
async fn surface_has_request_policy_allowing_only_a2a_text(
    world: &mut SurfaceWorld,
    surface_name: String,
    policy_name: String,
    allowed_text: String,
) {
    let policy_text = build_surface_request_content_policy(&allowed_text);

    let policy_fixture = PolicyDefinitionFixture {
        id: policy_name.clone(),
        description: policy_name.clone(),
        rego: policy_text.clone(),
    };
    add_bootstrapped_policy_to_surface(world, surface_name, policy_name, policy_fixture, false).await;
}

/// Install a surface policy that allows only one exact A2A method name, so a
/// scenario can prove `input.a2a.method` reaches policy as the caller sent it.
#[given(expr = "A2A surface {string} has request policy {string} that allows only A2A method {string}")]
async fn surface_has_request_policy_allowing_only_a2a_method(
    world: &mut SurfaceWorld,
    surface_name: String,
    policy_name: String,
    allowed_method: String,
) {
    let policy_text = build_surface_a2a_method_policy(&allowed_method);

    let policy_fixture = PolicyDefinitionFixture {
        id: policy_name.clone(),
        description: policy_name.clone(),
        rego: policy_text.clone(),
    };
    add_bootstrapped_policy_to_surface(world, surface_name, policy_name, policy_fixture, false).await;
}

#[given(expr = "managed agent {string} is available as the surface target")]
fn managed_agent_available_as_target(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    register_primary_managed_agent(world, &agent_name);
    mock_agent_available_as_target(world);
}

fn mock_agent_available_as_target(world: &mut SurfaceWorld) {
    world.surface_config.protocol = "a2a".to_string();
    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": "ok"
    });
    set_primary_target_response(world, response);
}

async fn create_a2a_surface_for_route_targeting_mock(
    world: &mut SurfaceWorld,
    route: &str,
    surface_name: Option<&str>,
) {
    mock_agent_available_as_target(world);
    crate::steps::when::configure_unseeded_route(world, route);
    let mut payload = crate::steps::when::build_primary_target_surface_payload(world, route).await;
    if let Some(surface_name) = surface_name {
        payload["name"] = serde_json::json!(surface_name);
    }
    crate::steps::when::create_surface(world, payload).await;

    let response = world
        .admin_response
        .as_ref()
        .expect("admin_response must be set after surface setup");
    assert_eq!(
        response.status, 201,
        "surface setup should create the surface, got status {} body {}",
        response.status, response.body
    );
    if let Some(surface_name) = surface_name {
        remember_named_surface_under_test_id(world, surface_name);
    } else {
        remember_surface_under_test_id(world);
    }
}

#[given(expr = "A2A surface {string} exists for route {string} with managed agent {string} as its target")]
async fn named_surface_exists_for_route_targeting_mock(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
    agent_name: String,
) {
    register_primary_managed_agent(world, &agent_name);
    world
        .actors
        .register_surface_with_target(&surface_name, "a2a", Some(&route), Some(&agent_name));
    create_a2a_surface_for_route_targeting_mock(world, &route, Some(&surface_name)).await;
}

/// Creates A2A surfaces served on `/<surface name>`, each paired with its
/// managed agent. Every route is registered before the gateway starts, since
/// it serves only the routes it started with. The managed agents share the
/// primary mock target; the first one is the primary collaborator.
async fn create_named_a2a_surfaces_targeting_mock(
    world: &mut SurfaceWorld,
    surfaces: &[(&str, &str)],
) {
    let routes: Vec<String> = surfaces
        .iter()
        .map(|(surface_name, _)| format!("/{surface_name}"))
        .collect();
    let route_refs: Vec<&str> = routes
        .iter()
        .map(String::as_str)
        .collect();
    let (_, primary_agent) = surfaces[0];
    register_primary_managed_agent(world, primary_agent);
    mock_agent_available_as_target(world);
    crate::steps::when::configure_unseeded_routes(world, route_refs[0], &route_refs);
    for ((surface_name, agent_name), route) in surfaces.iter().zip(&routes) {
        if *agent_name != primary_agent {
            world
                .actors
                .register_target_with_key(agent_name, TargetActorKind::ManagedAgent, surface_name);
        }
        world
            .actors
            .register_surface_with_target(surface_name, "a2a", Some(route), Some(agent_name));
        let mut payload = crate::steps::when::build_primary_target_surface_payload(world, route).await;
        payload["name"] = serde_json::json!(surface_name);
        crate::steps::when::create_surface(world, payload).await;
        let response = world
            .admin_response
            .as_ref()
            .expect("admin_response must be set after surface setup");
        assert_eq!(
            response.status, 201,
            "surface setup should create surface {surface_name:?}, got status {} body {}",
            response.status, response.body
        );
        remember_named_surface_under_test_id(world, surface_name);
    }
}

#[given(expr = "A2A surfaces {string} and {string} exist with managed agent {string} as their target")]
async fn named_surfaces_exist_targeting_one_agent(
    world: &mut SurfaceWorld,
    first: String,
    second: String,
    agent_name: String,
) {
    create_named_a2a_surfaces_targeting_mock(world, &[(&first, &agent_name), (&second, &agent_name)]).await;
}

#[given(expr = "A2A surfaces {string} and {string} exist with managed agents {string} and {string} as their targets")]
async fn named_surfaces_exist_targeting_two_agents(
    world: &mut SurfaceWorld,
    first: String,
    second: String,
    first_agent: String,
    second_agent: String,
) {
    create_named_a2a_surfaces_targeting_mock(world, &[(&first, &first_agent), (&second, &second_agent)]).await;
}

#[given(expr = "surface {string} maps inbound header {string} to A2A metadata field {string}")]
async fn surface_maps_inbound_header_to_a2a_metadata(
    world: &mut SurfaceWorld,
    surface_name: String,
    header: String,
    field: String,
) {
    let mut surface = current_surface_body(world, "adding header metadata mapping");
    let mapping = ensure_header_metadata_mapping(&mut surface);
    let headers = mapping["headers"]
        .as_array_mut()
        .expect("header_metadata_mapping.headers must be an array");
    if let Some(existing) = headers
        .iter_mut()
        .find(|entry| {
            entry["header"]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(&header))
        })
    {
        existing["field"] = serde_json::json!(field);
    } else {
        headers.push(serde_json::json!({
            "header": header,
            "field": field,
        }));
    }
    update_named_surface(world, &surface_name, surface, "adding header metadata mapping").await;
}

#[given(expr = "surface {string} preserves mapped headers when forwarding")]
async fn surface_preserves_mapped_headers_when_forwarding(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    let mut surface = current_surface_body(world, "enabling mapped-header forwarding");
    let mapping = ensure_header_metadata_mapping(&mut surface);
    mapping["strip_mapped_headers"] = serde_json::json!(false);
    update_named_surface(world, &surface_name, surface, "enabling mapped-header forwarding").await;
}

#[given(
    expr = "surface {string} has request policy {string} that allows A2A metadata field {string} only when it equals {string}"
)]
async fn surface_has_request_policy_allowing_a2a_metadata_field(
    world: &mut SurfaceWorld,
    surface_name: String,
    policy_name: String,
    field: String,
    expected_value: String,
) {
    crate::steps::when::ensure_admin_session(world).await;
    let policy_id = format!("bdd-header-metadata-policy-{}", uuid::Uuid::new_v4());
    let field_literal = serde_json::to_string(&field).expect("field should serialize");
    let expected_literal = serde_json::to_string(&expected_value).expect("expected value should serialize");
    let rego = format!(
        r#"package surface.policy

 default allow := false

 allow if {{
     input.a2a.message.metadata["https://fabric.affinidi.io/extensions/header-metadata/v1"][{field_literal}] == {expected_literal}
 }}
 "#
    );
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .create_surface_policy_definition_recorded(&policy_id, &policy_name, &policy_name, &rego)
        .await
        .unwrap_or_else(|error| panic!("create surface policy definition through admin API: {error}"));
    assert_eq!(
        response.status, 201,
        "policy definition setup should create policy, got status {} body {}",
        response.status, response.body
    );

    let mut surface = current_surface_body(world, "attaching header metadata policy");
    surface["target"]["policy"] = serde_json::json!({
        "policy_definition_id": policy_id,
    });
    update_named_surface(world, &surface_name, surface, "attaching header metadata policy").await;
}

/// Adds a trust registry whose connection fails, so it stays stored but unconnected.
pub(crate) async fn create_unconnected_trust_registry(world: &mut SurfaceWorld) -> String {
    crate::steps::when::ensure_admin_session(world).await;
    let registry_name = format!("bdd-unreachable-registry-{}", uuid::Uuid::new_v4());
    let admin_client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    admin_client
        .send_recorded_json(
            reqwest::Method::POST,
            "/v1/trust-registries",
            Some(&serde_json::json!({
                "name": registry_name,
                "description": "Unreachable registry for template-resolution coverage",
                "oob_url": "http://127.0.0.1:1/unreachable",
                "did_method": "peer"
            })),
        )
        .await
        .expect("create unreachable Trust Registry through admin API");
    let registries: Vec<serde_json::Value> = admin_client
        .send_json::<(), _>(reqwest::Method::GET, "/v1/trust-registries", None)
        .await
        .expect("list Trust Registries through admin API");
    registries
        .iter()
        .find(|registry| registry["name"] == registry_name)
        .and_then(|registry| registry["id"].as_str())
        .expect("created unreachable Trust Registry must remain persisted")
        .to_string()
}

#[given(expr = "surface {string} has caller Trust Check that uses A2A metadata field {string}")]
async fn surface_has_caller_trust_check_using_a2a_metadata_field(
    world: &mut SurfaceWorld,
    surface_name: String,
    field: String,
) {
    attach_caller_trust_check_on_a2a_metadata_field(world, &surface_name, &field, "entity_id").await;
}

#[given(expr = "surface {string} has caller Trust Check whose authority is A2A metadata field {string}")]
async fn surface_has_caller_trust_check_with_authority_from_a2a_metadata_field(
    world: &mut SurfaceWorld,
    surface_name: String,
    field: String,
) {
    attach_caller_trust_check_on_a2a_metadata_field(world, &surface_name, &field, "authority_id").await;
}

/// Gives surface `surface_name` one caller Trust Check whose `query_field` is a template on
/// mapped A2A metadata field `field`, and a policy that denies only when a caller Trust Check
/// fails with TEMPLATE_RESOLUTION_FAILED.
async fn attach_caller_trust_check_on_a2a_metadata_field(
    world: &mut SurfaceWorld,
    surface_name: &str,
    field: &str,
    query_field: &str,
) {
    let trust_registry_id = create_unconnected_trust_registry(world).await;
    let policy_id = format!("bdd-header-metadata-trust-check-policy-{}", uuid::Uuid::new_v4());
    let rego = r#"package surface.policy

default allow := true

allow := false if {
    input.trust_check_results.caller[_].error.code == "TEMPLATE_RESOLUTION_FAILED"
}
"#;
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .create_surface_policy_definition_recorded(
            &policy_id,
            "Header metadata Trust Check template policy",
            "Denies when mapped-header Trust Check templates fail to resolve.",
            rego,
        )
        .await
        .unwrap_or_else(|error| panic!("create Trust Check policy definition through admin API: {error}"));
    assert_eq!(
        response.status, 201,
        "policy definition setup should create policy, got status {} body {}",
        response.status, response.body
    );

    let field_literal = serde_json::to_string(field).expect("field should serialize");
    let template = format!(
        "{{{{ input.a2a.message.metadata[\"https://fabric.affinidi.io/extensions/header-metadata/v1\"][{field_literal}] }}}}"
    );
    let mut query = serde_json::json!({
        "authority_id": "did:example:authority",
        "entity_id": "did:example:entity"
    });
    query[query_field] = serde_json::json!(template);
    let mut surface = current_surface_body(world, "attaching header metadata Trust Check");
    surface["access_point"]["trust_check_list"] = serde_json::json!([
        {
            "id": "caller-header-metadata-template",
            "trust_registry_id": trust_registry_id,
            "query_type": "recognition",
            "query": query
        }
    ]);
    surface["target"]["policy"] = serde_json::json!({
        "policy_definition_id": policy_id,
    });
    update_named_surface(world, surface_name, surface, "attaching header metadata Trust Check").await;
}

#[given(expr = "the caller has DID {string}")]
fn caller_has_did(
    world: &mut SurfaceWorld,
    caller_did: String,
) {
    world.caller_did = Some(caller_did);
}

/// Stores a trust registry the gateway cannot connect to and points the surface's
/// Trust Checks naming `name` at it, so they reach the gateway's connection code
/// and get no answer.
#[given(expr = "trust registry {string} is stored but cannot be reached")]
async fn trust_registry_is_stored_but_cannot_be_reached(
    world: &mut SurfaceWorld,
    name: String,
) {
    let trust_registry_id = create_unconnected_trust_registry(world).await;
    let surface_id = world
        .surface_under_test_id
        .clone()
        .unwrap_or_else(|| crate::bdd_support::config::single_surface_fixture::SEEDED_SURFACE_ID.to_string());
    let client = world
        .admin_client
        .as_ref()
        .expect("admin session");
    let path = format!("/v1/surfaces/{surface_id}");
    let mut surface: serde_json::Value = client
        .send_json::<(), _>(reqwest::Method::GET, &path, None)
        .await
        .expect("read surface");
    assert!(
        rename_trust_registry(&mut surface, &name, &trust_registry_id),
        "the surface has no Trust Check for trust registry {name:?}"
    );
    surface["trust_check_split"] = serde_json::json!(true);
    let _: serde_json::Value = client
        .send_json(reqwest::Method::PUT, &path, Some(&surface))
        .await
        .expect("point the surface's Trust Checks at the stored trust registry");
}

fn rename_trust_registry(
    value: &mut serde_json::Value,
    from: &str,
    to: &str,
) -> bool {
    match value {
        serde_json::Value::Object(fields) => {
            let mut renamed = false;
            for (key, field) in fields.iter_mut() {
                if key == "trust_registry_id" && field == from {
                    *field = serde_json::json!(to);
                    renamed = true;
                } else {
                    renamed |= rename_trust_registry(field, from, to);
                }
            }
            renamed
        }
        serde_json::Value::Array(items) => items
            .iter_mut()
            .fold(false, |renamed, item| rename_trust_registry(item, from, to) | renamed),
        _ => false,
    }
}

#[given(
    expr = "the surface has a caller-leg Trust Check for trust registry {string} of type {string} with entity template {string}"
)]
fn surface_has_caller_trust_check_with_entity_template(
    world: &mut SurfaceWorld,
    trust_registry_id: String,
    query_type: String,
    entity_template: String,
) {
    let element_id = format!("caller-{}-{}", query_type, uuid::Uuid::new_v4());
    let element = serde_json::json!({
        "id": element_id,
        "trust_registry_id": trust_registry_id,
        "query_type": query_type,
        "query": {
            "authority_id": "did:example:authority",
            "entity_id": entity_template,
        },
    });
    world
        .surface_config
        .caller_trust_check_list
        .push(element);
}

#[given(expr = "the caller-leg Trust Check lists authorities {string}")]
fn caller_trust_check_lists_authorities(
    world: &mut SurfaceWorld,
    authorities: String,
) {
    let element = world
        .surface_config
        .caller_trust_check_list
        .last_mut()
        .expect("the surface has a caller-leg Trust Check");
    let query = element["query"]
        .as_object_mut()
        .expect("the Trust Check has a query");
    query.remove("authority_id");
    query.insert("authority_ids".to_string(), serde_json::json!(authority_list(&authorities)));
}

pub(crate) fn authority_list(authorities: &str) -> Vec<String> {
    authorities
        .split(',')
        .map(|did| did.trim().to_string())
        .collect()
}

const DELETED_AUTHORITY_DID: &str = "did:web:deleted-authority.example";

#[given("the caller-leg Trust Check takes its authority from an Authority that no longer exists")]
fn caller_trust_check_uses_deleted_authority(world: &mut SurfaceWorld) {
    let element = world
        .surface_config
        .caller_trust_check_list
        .last_mut()
        .expect("the surface has a caller-leg Trust Check");
    element["query"]["authority_id"] = serde_json::json!(DELETED_AUTHORITY_DID);
    element["authority_source"] = serde_json::json!("authority");
}

#[given(expr = "the caller-leg Trust Check takes listed authority {string} from an Authority that no longer exists")]
fn caller_trust_check_lists_deleted_authority(
    world: &mut SurfaceWorld,
    did: String,
) {
    let element = world
        .surface_config
        .caller_trust_check_list
        .last_mut()
        .expect("the surface has a caller-leg Trust Check");
    assert!(
        element["query"]["authority_ids"]
            .as_array()
            .is_some_and(|listed| listed.contains(&serde_json::json!(did))),
        "the caller-leg Trust Check does not list {did}: {element}"
    );
    element["authority_sources"][did.as_str()] = serde_json::json!("authority");
}

#[given(
    expr = "the Trust Recorder for trust registry {string} takes its authority from an Authority that no longer exists"
)]
fn trust_recorder_uses_deleted_authority(
    world: &mut SurfaceWorld,
    trust_registry_id: String,
) {
    let entry = world
        .surface_config
        .trust_recorder_entries
        .iter_mut()
        .find(|entry| entry["trust_registry_id"] == trust_registry_id)
        .unwrap_or_else(|| panic!("the surface has no Trust Recorder for trust registry {trust_registry_id:?}"));
    entry["authority_did"] = serde_json::json!(DELETED_AUTHORITY_DID);
    entry["authority_source"] = serde_json::json!("authority");
}

const RECORDER_AUTHORITY_DID: &str = "did:web:example.com:authority";
const SURFACE_ISSUER_AUTHORITY_TEMPLATE: &str = "{{ surface.issuer_did }}";

pub(crate) fn trust_recorder_entry(
    trust_registry_id: &str,
    issuer_did: &str,
) -> serde_json::Value {
    serde_json::json!({
        "trust_registry_id": trust_registry_id,
        "issuer_did": issuer_did,
        "authority_did": RECORDER_AUTHORITY_DID,
        "include_owned_agent": true,
        "custom_resources": [],
    })
}

#[given(expr = "the surface has a Trust Recorder for trust registry {string} with issuer {string}")]
fn surface_has_trust_recorder(
    world: &mut SurfaceWorld,
    trust_registry_id: String,
    issuer_did: String,
) {
    world
        .surface_config
        .trust_recorder_entries
        .push(trust_recorder_entry(&trust_registry_id, &issuer_did));
}

#[given(expr = "the Trust Recorder for trust registry {string} takes the surface Issuer as its authority")]
fn trust_recorder_takes_surface_issuer_as_authority(
    world: &mut SurfaceWorld,
    trust_registry_id: String,
) {
    let entry = world
        .surface_config
        .trust_recorder_entries
        .iter_mut()
        .find(|entry| entry["trust_registry_id"] == trust_registry_id)
        .unwrap_or_else(|| panic!("the surface has no Trust Recorder for trust registry {trust_registry_id:?}"));
    entry["authority_did"] = serde_json::json!(SURFACE_ISSUER_AUTHORITY_TEMPLATE);
}

#[given(expr = "surface {string} later gets a Trust Recorder for an unconnected trust registry with issuer {string}")]
async fn surface_later_gets_trust_recorder_for_unconnected_registry(
    world: &mut SurfaceWorld,
    surface_name: String,
    issuer_did: String,
) {
    let trust_registry_id = create_unconnected_trust_registry(world).await;
    let surface_id = tracked_surface_id(world, &surface_name);
    world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .patch_surface(
            &surface_id,
            &serde_json::json!({
                "access_point": { "trust_recorder": { "entries": [trust_recorder_entry(&trust_registry_id, &issuer_did)] } }
            }),
        )
        .await
        .expect("adding a Trust Recorder through the admin API should succeed");
}

#[given("the surface has a policy that denies unless every caller Trust Check succeeded")]
fn surface_has_policy_denying_unless_caller_trust_checks_ok(world: &mut SurfaceWorld) {
    let policy_id = format!("bdd-trust-check-deny-on-caller-failure-{}", uuid::Uuid::new_v4());
    let rego = r#"package surface.policy

default allow := false

allow if {
    not input.trust_check_results
}

allow if {
    input.trust_check_results
    count([r | r := input.trust_check_results.caller[_]; r.ok == false]) == 0
}
"#;
    world
        .surface_config
        .request_policy = Some(PolicyDefinitionFixture::new(
        policy_id,
        "BDD surface policy: deny unless every caller Trust Check succeeded",
        rego,
    ));
}

#[given(
    expr = "the surface has a policy that denies unless every caller Trust Check succeeded, with deny reason {string}"
)]
fn surface_has_policy_denying_unless_caller_trust_checks_ok_with_reason(
    world: &mut SurfaceWorld,
    reason: String,
) {
    let policy_id = format!("bdd-trust-check-deny-with-reason-{}", uuid::Uuid::new_v4());
    let rego = format!(
        r#"package surface.policy

default allow := false

allow if {{
    count([r | r := input.trust_check_results.caller[_]; r.ok == false]) == 0
}}

deny_reason := {reason:?} if not allow
"#
    );
    world
        .surface_config
        .request_policy = Some(PolicyDefinitionFixture::new(
        policy_id,
        "BDD surface policy: deny with a reason unless every caller Trust Check succeeded",
        &rego,
    ));
}

#[given(
    "the surface has a policy that lets a request through when a caller Trust Check got no answer from its trust registry"
)]
fn surface_has_policy_allowing_unanswered_caller_trust_checks(world: &mut SurfaceWorld) {
    let policy_id = format!("bdd-trust-check-continue-on-error-{}", uuid::Uuid::new_v4());
    let rego = r#"package surface.policy

default allow := false

unanswered := {"TRUST_REGISTRY_UNREACHABLE", "QUERY_FAILED", "QUERY_TIMEOUT"}

passes(r) if r.ok

passes(r) if r.error.code in unanswered

allow if {
    every r in input.trust_check_results.caller {
        passes(r)
    }
}
"#;
    world
        .surface_config
        .request_policy = Some(PolicyDefinitionFixture::new(
        policy_id,
        "BDD surface policy: let a request through when its trust registry did not answer",
        rego,
    ));
}

#[given(expr = "surface {string} derives inbound identity from mapped A2A metadata fields {string} and {string}")]
async fn surface_derives_inbound_identity_from_mapped_a2a_metadata(
    world: &mut SurfaceWorld,
    surface_name: String,
    first_field: String,
    second_field: String,
) {
    let mut surface = current_surface_body(world, "configuring header metadata identity extraction");
    surface["identity_slots"]["inbound"] = serde_json::json!({
        "type": "payload_extraction",
        "extension_uri": "https://fabric.affinidi.io/extensions/header-metadata/v1",
        "meta_field": "agentIdentity",
        "fields": [first_field, second_field],
        "json_schema": {
            "type": "object",
            "properties": {
                first_field.clone(): { "type": "string", "x-identity": true },
                second_field.clone(): { "type": "string", "x-identity": true }
            },
            "required": [first_field.clone(), second_field.clone()]
        },
    });
    surface["target"]["identity_injection"] = serde_json::json!({
        "inject_vp": true,
    });
    update_named_surface(world, &surface_name, surface, "configuring header metadata identity extraction").await;
}

#[given(expr = "surface {string} requires {string} source authentication")]
async fn named_surface_requires_source_auth(
    world: &mut SurfaceWorld,
    surface_name: String,
    auth_type: String,
) {
    surface_requires_source_auth(world, auth_type);
    crate::steps::when::ensure_admin_session(world).await;
    let auth = world
        .surface_config
        .source_auth
        .as_ref()
        .expect("source auth config must be set");
    if let SurfaceSourceAuthConfig::ApiKey(cfg) = auth {
        let response = world
            .admin_client
            .as_ref()
            .expect("admin client must exist")
            .send_recorded_json(
                reqwest::Method::POST,
                "/api/v1/secrets/new",
                Some(&serde_json::json!({
                    "name": "BDD source API key",
                    "secret_id": cfg.secret_id,
                    "description": "BDD source authentication key",
                    "value": cfg.valid_key,
                    "secret_type": "ApiKey",
                    "tags": ["bdd"],
                })),
            )
            .await
            .unwrap_or_else(|error| panic!("create source auth secret through admin API: {error}"));
        assert!(
            response.status == 201 || response.status == 409,
            "source auth secret setup should create or reuse secret, got status {} body {}",
            response.status,
            response.body
        );
    }
    let mut surface = current_surface_body(world, "adding source authentication");
    surface["access_point"]["caller_authentication"] = serde_json::json!({
        "methods": [caller_authentication_method_json(auth)],
    });
    update_named_surface(world, &surface_name, surface, "adding source authentication").await;
}

#[given(expr = "A2A surface {string} is defined for route {string} with managed agent {string} as its target")]
fn named_surface_defined_for_route_targeting_agent(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
    agent_name: String,
) {
    register_primary_managed_agent(world, &agent_name);
    world
        .actors
        .register_surface_with_target(&surface_name, "a2a", Some(&route), Some(&agent_name));

    world.surface_config.protocol = "a2a".to_string();
    world.surface_config.route = route.clone();
    world
        .surface_config
        .surface_name = Some(surface_name.clone());
    world
        .surface_config
        .registered_routes = vec![route];
    world
        .surface_config
        .seed_surface = true;
    world
        .actors
        .record_surface_id(&surface_name, "bdd-surface");
    world.surface_under_test_id = Some("bdd-surface".to_string());
}

#[given(expr = "Transit Point {string} routes to MCP server {string}")]
fn transit_point_routes_to_mcp_server(
    world: &mut SurfaceWorld,
    transit_point: String,
    server_name: String,
) {
    add_transit_point(world, &transit_point, "mcp", &server_name, TargetActorKind::McpServer, None);
}

#[given(expr = "MCP server {string} behind Transit Point {string} is unreachable")]
fn mcp_server_behind_transit_point_is_unreachable(
    world: &mut SurfaceWorld,
    server_name: String,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point);
    world.mark_target_unreachable(&server_name);
}

#[given(expr = "Transit Point {string} routes to an MCP proxy endpoint backed by REST API {string}")]
fn transit_point_routes_to_mcp_proxy(
    world: &mut SurfaceWorld,
    transit_point: String,
    rest_api_name: String,
) {
    add_transit_point(world, &transit_point, "mcp", &rest_api_name, TargetActorKind::RestApi, None);
    transit_point_config_mut(world, &transit_point).mcp_proxy =
        Some(McpProxyTargetFixture::new(&rest_api_name).with_openapi_spec(WEATHER_OPENAPI_SPEC));
}

fn add_transit_point(
    world: &mut SurfaceWorld,
    alias: &str,
    protocol: &str,
    destination: &str,
    destination_kind: TargetActorKind,
    surface_binding: Option<String>,
) {
    let collaborator_key = if world
        .surface_config
        .transit_points
        .is_empty()
    {
        SECONDARY_COLLABORATOR_KEY.to_string()
    } else {
        format!("transit-point-{alias}")
    };
    world
        .actors
        .register_target_with_key(destination, destination_kind, &collaborator_key);
    world.register_collaborator(&collaborator_key, destination, destination_kind);
    world
        .surface_config
        .transit_points
        .push(SurfaceTransitPointConfig::new(alias, protocol));
    world
        .actors
        .put_transit_point(TransitPointActor {
            key: alias.to_string(),
            fixture: None,
            bootstrapped: false,
            surface_binding,
            target_binding: Some(destination.to_string()),
        });
}

#[given(expr = "Transit Point {string} requires a transit token")]
fn transit_point_requires_a_transit_token(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).require_transit_token = true;
}

#[given(expr = "Transit Point {string} does not require a transit token")]
fn transit_point_does_not_require_a_transit_token(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).require_transit_token = false;
}

/// The audience a Transit Point's JWT callers' tokens are issued for.
pub(crate) const TRANSIT_AUDIENCE: &str = "bdd-transit-audience";

#[given(expr = "Transit Point {string} authenticates its callers with JWT Bearer")]
fn transit_point_authenticates_its_callers_with_jwt_bearer(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).source_auth = Some(serde_json::json!({
        "type": "jwt_bearer",
        "jwt_verification_strategy_id": crate::steps::consent_confirmation::CALLERS_STRATEGY_ID,
        "audiences": [TRANSIT_AUDIENCE],
        "forward_header": false,
    }));
}

#[given(expr = "Transit Point {string} admits {int} request(s) per minute from each caller")]
fn transit_point_admits_requests_per_minute_from_each_caller(
    world: &mut SurfaceWorld,
    transit_point: String,
    requests: u32,
) {
    transit_point_config_mut(world, &transit_point).per_caller_rate_limit_per_minute = Some(requests);
}

#[given(expr = "caller {string} has reached the per-caller limit of Transit Point {string}")]
async fn caller_has_reached_the_per_caller_limit_of_transit_point(
    world: &mut SurfaceWorld,
    caller: String,
    transit_point: String,
) {
    let admitted = transit_point_config_mut(world, &transit_point)
        .per_caller_rate_limit_per_minute
        .unwrap_or_else(|| panic!("Transit Point '{transit_point}' must limit each caller before one can reach it"));
    let agent = world
        .actors
        .targets()
        .values()
        .find(|target| target.kind == TargetActorKind::ManagedAgent)
        .map(|target| target.key.clone())
        .expect("the surface must have a managed agent to call the Transit Point");
    for request in 1..=admitted {
        crate::steps::when::ask_for_tools_through_transit_point_with_its_token(world, &agent, &transit_point).await;
        let response = world
            .caller_response
            .as_ref()
            .expect("the admitted request has a response");
        assert!(
            (200..300).contains(&response.status),
            "expected admitted request {request} of {admitted} from caller '{caller}' to succeed, got status {} with body {}",
            response.status,
            response.body
        );
    }
}

#[given(expr = "the appliance lets transit tokens live up to {int} seconds")]
fn appliance_lets_transit_tokens_live_up_to(
    world: &mut SurfaceWorld,
    max_secs: u64,
) {
    world
        .surface_config
        .transit_token_max_lifetime_secs = Some(max_secs);
}

#[given(expr = "Transit Point {string} authenticates its callers with API key {string}")]
async fn transit_point_authenticates_its_callers_with_an_api_key(
    world: &mut SurfaceWorld,
    transit_point: String,
    api_key: String,
) {
    let secret_id = format!("bdd-transit-{transit_point}-caller-key");
    transit_point_config_mut(world, &transit_point).source_auth = Some(serde_json::json!({
        "type": "api_key",
        "extraction": { "source": "http_header", "field": "X-API-Key" },
        "secret_id": secret_id,
    }));
    crate::steps::when::ensure_admin_session(world).await;
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json(
            reqwest::Method::POST,
            "/api/v1/secrets/new",
            Some(&serde_json::json!({
                "name": "BDD Transit Point caller API key",
                "secret_id": secret_id,
                "description": "BDD Transit Point source authentication key",
                "value": api_key,
                "secret_type": "ApiKey",
                "tags": ["bdd"],
            })),
        )
        .await
        .unwrap_or_else(|error| panic!("create Transit Point caller key through admin API: {error}"));
    assert!(
        response.status == 201 || response.status == 409,
        "Transit Point caller key setup should create or reuse the secret, got status {} body {}",
        response.status,
        response.body
    );
}

#[given(expr = "Transit Point {string} is not open to callers it does not authenticate")]
fn transit_point_is_not_open_to_unauthenticated_callers(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).allow_unauthenticated_callers = false;
}

#[given(expr = "Transit Point {string} has a policy that allows only caller {string}")]
fn transit_point_has_a_policy_allowing_only_a_caller(
    world: &mut SurfaceWorld,
    transit_point: String,
    caller: String,
) {
    let rego = format!(
        r#"package surface.policy

default allow := false

allow if {{
    input.transit.caller.verified
    input.transit.caller.user_identity_hash == "{}"
}}
"#,
        caller_identity_hash(&caller)
    );
    transit_point_config_mut(world, &transit_point).policy = Some(PolicyDefinitionFixture::new(
        format!("bdd-transit-caller-{}", uuid::Uuid::new_v4()),
        "BDD Transit Point policy: allow only one caller",
        &rego,
    ));
}

#[given(expr = "the surface's transit tokens live {int} seconds")]
fn surface_transit_tokens_live(
    world: &mut SurfaceWorld,
    lifetime_secs: u64,
) {
    world
        .surface_config
        .transit_token_lifetime_secs = Some(lifetime_secs);
}

#[given(expr = "the operator has shortened the surface's transit token lifetime to {int} seconds")]
async fn operator_has_shortened_the_transit_token_lifetime(
    world: &mut SurfaceWorld,
    lifetime_secs: u64,
) {
    crate::steps::when::set_transit_token_lifetime(world, lifetime_secs).await;
    let response = world
        .admin_response
        .as_ref()
        .expect("the admin API must answer");
    assert_eq!(
        response.status, 200,
        "setting the transit token lifetime should succeed, got status {} body {}",
        response.status, response.body
    );
}

#[given("the surface sets source authentication for its Transit Points")]
fn surface_sets_source_authentication_for_its_transit_points(world: &mut SurfaceWorld) {
    world
        .surface_config
        .transit_source_auth = true;
}

#[given(expr = "Transit Point {string} injects delegated credentials from API-key provider {string}")]
fn transit_point_injects_api_key_delegated_credentials(
    world: &mut SurfaceWorld,
    transit_point: String,
    provider: String,
) {
    transit_point_config_mut(world, &transit_point).delegated_credentials = true;
    surface_requires_api_key_delegated_credentials(world, provider);
}

#[given(expr = "Transit Point {string} injects delegated credentials from OAuth provider {string}")]
fn transit_point_injects_oauth_delegated_credentials(
    world: &mut SurfaceWorld,
    transit_point: String,
    provider: String,
) {
    transit_point_config_mut(world, &transit_point).delegated_credentials = true;
    surface_requires_oauth_delegated_credentials(world, provider);
}

#[given(
    expr = "Transit Point {string} injects delegated credentials from credential provider {string}, which the gateway does not have"
)]
fn transit_point_injects_delegated_credentials_from_an_unknown_provider(
    world: &mut SurfaceWorld,
    transit_point: String,
    provider: String,
) {
    transit_point_config_mut(world, &transit_point).delegated_credentials = true;
    world
        .surface_config
        .credential_delegation = Some(SurfaceCredentialDelegationConfig {
        provider_id: provider,
        record_id: None,
        tenant_id: None,
        provider_kind: CredentialProviderKind::Unknown,
        required_tool: None,
        inject_as: DelegatedCredentialInjection::BearerHeader,
        scopes: Vec::new(),
    });
}

#[given(expr = "MCP server {string} answers with header {string} set to {string}")]
fn mcp_server_answers_with_header(
    world: &mut SurfaceWorld,
    server_name: String,
    header: String,
    value: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    let collaborator_key = world
        .actors
        .target_collaborator_key(&server_name);
    let mut response = world
        .collaborator_target(collaborator_key)
        .configured_response
        .clone();
    response
        .headers
        .insert(header, value);
    set_target_response_for_actor(world, &server_name, response);
}

#[given(expr = "managed agent {string} holds the transit token the Access Point gave it")]
async fn managed_agent_holds_the_access_points_transit_token(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    world.transit_token = Some(crate::steps::when::transit_token_from_the_access_point(world).await);
}

#[given(expr = "managed agent {string} holds a transit token the gateway issued for surface {string}")]
async fn managed_agent_holds_a_transit_token_for_another_surface(
    world: &mut SurfaceWorld,
    agent_name: String,
    surface_id: String,
) {
    managed_agent_holds_the_access_points_transit_token(world, agent_name).await;
    let token = world
        .transit_token
        .clone()
        .unwrap();
    world.transit_token = Some(crate::steps::when::reissued_transit_token(
        world,
        &token,
        serde_json::json!({ "surface_id": surface_id }),
    ));
}

#[given("the gateway's transit token key file has been replaced with a new key")]
fn transit_token_key_file_replaced(world: &mut SurfaceWorld) {
    let replacement = serde_json::json!({
        "kid": format!("replaced-{}", hex::encode(rand::random::<[u8; 8]>())),
        "key": hex::encode(rand::random::<[u8; 32]>()),
    });
    replace_transit_token_key_file(world, &replacement.to_string());
}

#[given("the gateway's transit token key file has been replaced with damaged content")]
fn transit_token_key_file_damaged(world: &mut SurfaceWorld) {
    replace_transit_token_key_file(world, "not a transit token key");
}

/// Replaces the gateway's transit token key file with `content`, staged as an owner-only file
/// beside it and renamed over it, as an operator replaces the key.
fn replace_transit_token_key_file(
    world: &SurfaceWorld,
    content: &str,
) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let vc_keys = world
        .infra
        .as_ref()
        .expect("scenario infra must exist")
        ._temp_dir
        .path()
        .join("_storage/vc_keys");
    let key_file = vc_keys.join("transit_token_key.json");
    let staged = vc_keys.join("transit_token_key.json.new");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .expect("stage the replacement transit token key");
    file.write_all(content.as_bytes())
        .expect("write the replacement transit token key");
    file.sync_all()
        .expect("flush the replacement transit token key");
    std::fs::rename(&staged, &key_file).expect("replace the transit token key file");
}

#[given(expr = "managed agent {string} holds its transit token signed again with the key on disk")]
fn managed_agent_holds_its_transit_token_signed_again(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let token = world
        .transit_token
        .clone()
        .expect("the managed agent must hold a transit token");
    world.transit_token = Some(crate::steps::when::reissued_transit_token(world, &token, serde_json::json!({})));
}

#[given(expr = "Transit Point {string} has refused managed agent {string}'s transit token")]
async fn transit_point_has_refused_the_transit_token(
    world: &mut SurfaceWorld,
    transit_point: String,
    agent_name: String,
) {
    crate::steps::when::ask_for_tools_through_transit_point_with_its_token(world, &agent_name, &transit_point).await;
    let status = world
        .caller_response
        .as_ref()
        .expect("the Transit Point must answer")
        .status;
    assert_eq!(status, 401, "Transit Point {transit_point:?} must refuse the transit token first");
}

#[given(expr = "managed agent {string} holds a transit token whose signature was altered")]
async fn managed_agent_holds_a_transit_token_with_an_altered_signature(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    managed_agent_holds_the_access_points_transit_token(world, agent_name).await;
    let token = world
        .transit_token
        .clone()
        .unwrap();
    let (signed, signature) = token
        .rsplit_once('.')
        .expect("a transit token is a JWT");
    let replacement = if signature.starts_with('A') {
        'B'
    } else {
        'A'
    };
    world.transit_token = Some(format!("{signed}.{replacement}{}", &signature[1..]));
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the Unix epoch")
        .as_secs()
}

#[given(expr = "managed agent {string} holds the transit token the Access Point gave it {int} seconds ago")]
async fn managed_agent_holds_the_access_points_transit_token_from_seconds_ago(
    world: &mut SurfaceWorld,
    agent_name: String,
    age_secs: u64,
) {
    managed_agent_holds_the_access_points_transit_token(world, agent_name).await;
    let token = world
        .transit_token
        .clone()
        .unwrap();
    let claims = crate::steps::when::transit_token_claims(&token);
    let lifetime_secs = claims["exp"]
        .as_u64()
        .expect("a transit token expires")
        - claims["iat"]
            .as_u64()
            .expect("a transit token has an issue time");
    let issued_at = unix_now() - age_secs;
    world.transit_token = Some(crate::steps::when::reissued_transit_token(
        world,
        &token,
        serde_json::json!({ "iat": issued_at, "exp": issued_at + lifetime_secs }),
    ));
}

#[given(expr = "managed agent {string} holds a transit token the gateway issued to live {int} seconds")]
async fn managed_agent_holds_a_transit_token_living(
    world: &mut SurfaceWorld,
    agent_name: String,
    lifetime_secs: u64,
) {
    managed_agent_holds_the_access_points_transit_token(world, agent_name).await;
    let token = world
        .transit_token
        .clone()
        .unwrap();
    let issued_at = unix_now();
    world.transit_token = Some(crate::steps::when::reissued_transit_token(
        world,
        &token,
        serde_json::json!({ "iat": issued_at, "exp": issued_at + lifetime_secs }),
    ));
}

/// The identity hash a transit token carries for `caller` in these scenarios.
pub(crate) fn caller_identity_hash(caller: &str) -> String {
    use sha2::Digest as _;

    format!("{:x}", sha2::Sha256::digest(caller.as_bytes()))
}

#[given(expr = "managed agent {string} holds a transit token naming caller {string}")]
async fn managed_agent_holds_a_transit_token_naming_a_caller(
    world: &mut SurfaceWorld,
    agent_name: String,
    caller: String,
) {
    managed_agent_holds_the_access_points_transit_token(world, agent_name).await;
    let token = world
        .transit_token
        .clone()
        .unwrap();
    world.transit_token = Some(crate::steps::when::reissued_transit_token(
        world,
        &token,
        serde_json::json!({
            "sub": format!("did:web:{caller}.example"),
            "user_identity_hash": caller_identity_hash(&caller),
        }),
    ));
}

#[given(regex = r#"^surface \"([^\"]+)\" has (A2A|HTTP) Transit Point \"([^\"]+)\" to external agent \"([^\"]+)\"$"#)]
fn surface_has_transit_point_of_protocol_to_external_agent(
    world: &mut SurfaceWorld,
    surface_name: String,
    protocol: String,
    transit_point: String,
    external_agent: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "surface '{surface_name}' must be defined before adding Transit Point '{transit_point}'"
    );
    add_transit_point(
        world,
        &transit_point,
        &protocol.to_ascii_lowercase(),
        &external_agent,
        TargetActorKind::ExternalAgent,
        Some(surface_name),
    );
}

#[given(expr = "the surface has a transit point {string} to external agent {string}")]
fn surface_has_transit_point_to_external_agent(
    world: &mut SurfaceWorld,
    transit_point: String,
    external_agent: String,
) {
    add_transit_point(world, &transit_point, "a2a", &external_agent, TargetActorKind::ExternalAgent, None);
}

#[given(expr = "external agent {string} is unreachable")]
fn external_agent_is_unreachable(
    world: &mut SurfaceWorld,
    external_agent: String,
) {
    world.mark_target_unreachable(&external_agent);
}

fn build_external_agent_card(
    did: &str,
    unverifiable_vp: bool,
) -> serde_json::Value {
    let mut extensions: Vec<serde_json::Value> = Vec::new();
    if unverifiable_vp {
        extensions.push(serde_json::json!({
            "uri": "https://fabric.affinidi.io/extensions/agent-identity-credential/v1",
            "params": {
                "did": did,
                "verifiablePresentation": "{}"
            }
        }));
    }
    serde_json::json!({
        "protocolVersion": "1.0",
        "id": did,
        "name": "external-agent",
        "capabilities": { "extensions": extensions }
    })
}

pub(crate) const AGENT_OWN_CARD_URL: &str = "http://agent.internal.example/a2a";

#[given(
    regex = r#"^(?:managed|external) agent \"([^\"]+)\" serves a gzip-compressed agent card (when asked|even when not asked)$"#
)]
fn agent_serves_a_gzip_compressed_agent_card(
    world: &mut SurfaceWorld,
    agent_name: String,
    when: String,
) {
    let mut response = MockResponse::json(serde_json::json!({
        "protocolVersion": "0.3.0",
        "name": "gzip-agent",
        "description": "An agent that compresses its replies",
        "url": AGENT_OWN_CARD_URL,
        "version": "1.0.0",
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": []
    }));
    response.stream = gzip_stream(&when);
    set_target_response_for_actor(world, &agent_name, response);
}

#[given(expr = "external agent {string} publishes an agent card without an agent-identity-credential")]
fn external_agent_publishes_card_without_identity_credential(
    world: &mut SurfaceWorld,
    external_agent: String,
) {
    let did = world
        .external_agent_card_did
        .clone()
        .unwrap_or_else(|| "did:web:example.com:target".to_string());
    let card = build_external_agent_card(&did, false);
    set_target_response_for_actor(world, &external_agent, MockResponse::json(card));
}

#[given(expr = "external agent {string} publishes an agent card with an unverifiable agent-identity-credential")]
fn external_agent_publishes_card_with_unverifiable_identity_credential(
    world: &mut SurfaceWorld,
    external_agent: String,
) {
    let did = world
        .external_agent_card_did
        .clone()
        .unwrap_or_else(|| "did:web:example.com:target".to_string());
    let card = build_external_agent_card(&did, true);
    set_target_response_for_actor(world, &external_agent, MockResponse::json(card));
}

#[given(expr = "transit point {string} has a target-leg Trust Check for trust registry {string} of type {string}")]
fn transit_point_has_target_trust_check(
    world: &mut SurfaceWorld,
    transit_point: String,
    trust_registry_id: String,
    query_type: String,
) {
    let element_id = format!("target-{}-{}", query_type, uuid::Uuid::new_v4());
    let element = serde_json::json!({
        "id": element_id,
        "trust_registry_id": trust_registry_id,
        "query_type": query_type,
        "query": {
            "authority_id": "did:example:authority",
            "entity_id": "did:example:target",
        },
    });
    transit_point_config_mut(world, &transit_point)
        .trust_check_list
        .push(element);
}

#[given(expr = "the target-leg Trust Check of transit point {string} lists authorities {string}")]
fn transit_point_trust_check_lists_authorities(
    world: &mut SurfaceWorld,
    transit_point: String,
    authorities: String,
) {
    let element = transit_point_config_mut(world, &transit_point)
        .trust_check_list
        .last_mut()
        .expect("the transit point has a target-leg Trust Check");
    let query = element["query"]
        .as_object_mut()
        .expect("the Trust Check has a query");
    query.remove("authority_id");
    query.insert("authority_ids".to_string(), serde_json::json!(authority_list(&authorities)));
}

#[given(
    regex = r#"^transit point "([^"]+)" has a policy that denies unless every (target|managed-agent) Trust Check succeeded$"#
)]
fn transit_point_has_policy_denying_unless_trust_checks_ok(
    world: &mut SurfaceWorld,
    transit_point: String,
    leg: String,
) {
    transit_point_policy_on_trust_checks(
        world,
        &transit_point,
        &leg,
        "deny_reason := \"Calling agent is not recognised\" if not allow",
    );
}

#[given(
    regex = r#"^transit point "([^"]+)" has a policy that denies unless every (target|managed-agent) Trust Check succeeded, with no deny reason$"#
)]
fn transit_point_has_policy_denying_unless_trust_checks_ok_without_reason(
    world: &mut SurfaceWorld,
    transit_point: String,
    leg: String,
) {
    transit_point_policy_on_trust_checks(world, &transit_point, &leg, "");
}

fn transit_point_policy_on_trust_checks(
    world: &mut SurfaceWorld,
    transit_point: &str,
    leg: &str,
    deny_reason_rule: &str,
) {
    let results = leg.replace('-', "_");
    let policy_id = format!("bdd-trust-check-deny-on-{leg}-failure-{}", uuid::Uuid::new_v4());
    let rego = format!(
        r#"package surface.policy

default allow := false

allow if {{
    count([r | r := input.trust_check_results.{results}[_]; r.ok == false]) == 0
}}

{deny_reason_rule}
"#
    );
    transit_point_config_mut(world, transit_point).policy = Some(PolicyDefinitionFixture::new(
        policy_id,
        format!("BDD Transit Point policy: deny unless every {leg} Trust Check succeeded"),
        &rego,
    ));
}

#[given(
    regex = r#"^transit point "([^"]+)" presents (the surface's|no) managed agent identity on its outbound calls$"#
)]
fn transit_point_presents_surface_identity(
    world: &mut SurfaceWorld,
    transit_point: String,
    presents: String,
) {
    let point = transit_point_config_mut(world, &transit_point);
    point.inject_vp = presents == "the surface's";
    point.managed_identity = None;
}

#[given(expr = "transit point {string} has a managed-agent Trust Check for trust registry {string}")]
fn transit_point_has_managed_agent_trust_check(
    world: &mut SurfaceWorld,
    transit_point: String,
    trust_registry_id: String,
) {
    let element = serde_json::json!({
        "id": format!("managed-agent-{}", uuid::Uuid::new_v4()),
        "trust_registry_id": trust_registry_id,
        "query_type": "recognition",
        "query": { "authority_id": "did:example:authority", "entity_id": "" },
        "subject": "managed_agent",
    });
    transit_point_config_mut(world, &transit_point)
        .trust_check_list
        .push(element);
}

#[given(expr = "transit point {string} has a Trust Recorder for trust registry {string}")]
fn transit_point_has_trust_recorder(
    world: &mut SurfaceWorld,
    transit_point: String,
    trust_registry_id: String,
) {
    transit_point_config_mut(world, &transit_point)
        .trust_recorder_entries
        .push(trust_recorder_entry(&trust_registry_id, "did:web:example.com:issuer"));
}

#[given(expr = "the surface has a policy that denies a target Trust Check reporting error code {string}")]
fn surface_has_policy_denying_target_trust_check_error_code(
    world: &mut SurfaceWorld,
    error_code: String,
) {
    let policy_id = format!("bdd-trust-check-target-deny-{}", uuid::Uuid::new_v4());
    let rego = format!(
        r#"package surface.policy

default allow := false

allow if {{
    count([r | r := input.trust_check_results.target[_]; r.error.code == "{error_code}"]) == 0
}}
"#
    );
    world
        .surface_config
        .transit_shared_policy = Some(PolicyDefinitionFixture::new(
        policy_id,
        "BDD surface policy: deny a target Trust Check reporting a specific error code",
        &rego,
    ));
}

pub(crate) fn transit_point_config_mut<'a>(
    world: &'a mut SurfaceWorld,
    transit_point: &str,
) -> &'a mut SurfaceTransitPointConfig {
    world
        .surface_config
        .transit_points
        .iter_mut()
        .find(|configured| configured.alias == transit_point)
        .unwrap_or_else(|| panic!("transit point '{transit_point}' must be configured before this step"))
}

#[given(expr = "transit point {string} maps managed-agent header {string} to A2A metadata field {string}")]
fn transit_point_maps_managed_agent_header_to_a2a_metadata_field(
    world: &mut SurfaceWorld,
    transit_point: String,
    header: String,
    field: String,
) {
    let configured = transit_point_config_mut(world, &transit_point);
    if let Some(existing) = configured
        .header_metadata_mapping
        .headers
        .iter_mut()
        .find(|entry| {
            entry
                .header
                .eq_ignore_ascii_case(&header)
        })
    {
        existing.field = field;
    } else {
        configured
            .header_metadata_mapping
            .headers
            .push(TransitPointHeaderMetadataMappingRow { header, field });
    }
}

#[given(regex = r#"^transit point \"([^\"]+)\" is configured to (strip|preserve) mapped headers before forwarding$"#)]
fn transit_point_configured_strip_or_preserve_mapped_headers(
    world: &mut SurfaceWorld,
    transit_point: String,
    mode: String,
) {
    let configured = transit_point_config_mut(world, &transit_point);
    configured
        .header_metadata_mapping
        .strip_mapped_headers = match mode.as_str() {
        "strip" => true,
        "preserve" => false,
        other => panic!("unsupported mapped-header forwarding mode '{other}'"),
    };
}

#[given(
    expr = "transit point {string} derives outbound managed-agent identity from mapped A2A metadata fields {string} and {string}"
)]
fn transit_point_derives_outbound_managed_agent_identity_from_mapped_metadata(
    world: &mut SurfaceWorld,
    transit_point: String,
    first_field: String,
    second_field: String,
) {
    let configured = transit_point_config_mut(world, &transit_point);
    configured.managed_identity = Some(TransitPointManagedIdentityConfig {
        fields: vec![first_field, second_field],
    });
}

#[given(expr = "the operator updates Transit Point {string} listen_path to {string}")]
async fn operator_updates_transit_point_listen_path(
    world: &mut SurfaceWorld,
    transit_point: String,
    new_path: String,
) {
    crate::steps::when::update_transit_point_listen_path(world, &transit_point, &new_path).await;
}

pub(crate) async fn install_replacement_mock(
    world: &mut SurfaceWorld,
    replacement_response: serde_json::Value,
) {
    crate::steps::when::ensure_gateway_running(world).await;

    let replacement_mock = crate::bdd_support::mock_server::MockServer::start(replacement_response.clone()).await;

    let infra = world
        .infra
        .as_mut()
        .expect("scenario infra must exist");
    infra.replacement_mock = Some(replacement_mock);

    world.set_secondary_target_response(replacement_response);
}

fn assert_surface_setup_created(
    world: &SurfaceWorld,
    context: &str,
) {
    let response = world
        .admin_response
        .as_ref()
        .expect("admin_response must be set after surface setup");
    assert_eq!(
        response.status, 201,
        "{} should create the surface, got status {} body {}",
        context, response.status, response.body
    );
}

#[given(expr = "the operator has created the surface for route {string}")]
async fn operator_has_created_the_surface(
    world: &mut SurfaceWorld,
    route: String,
) {
    create_new_surface(world, &route, false).await;
}

#[given(expr = "the operator has created the surface for route {string} as a public Access Point")]
async fn operator_has_created_the_surface_as_public(
    world: &mut SurfaceWorld,
    route: String,
) {
    create_new_surface(world, &route, true).await;
}

#[given(expr = "the operator has created the surface for route {string} without its source authentication")]
async fn operator_has_created_the_surface_without_its_source_authentication(
    world: &mut SurfaceWorld,
    route: String,
) {
    let mut payload = crate::steps::when::build_new_surface_payload(world, &route, false).await;
    payload["access_point"]
        .as_object_mut()
        .expect("surface payload must have an access_point object")
        .remove("caller_authentication");
    create_new_surface_from(world, payload).await;
}

async fn create_new_surface(
    world: &mut SurfaceWorld,
    route: &str,
    public: bool,
) {
    let payload = crate::steps::when::build_new_surface_payload(world, route, public).await;
    create_new_surface_from(world, payload).await;
}

async fn create_new_surface_from(
    world: &mut SurfaceWorld,
    payload: serde_json::Value,
) {
    crate::steps::when::create_surface(world, payload).await;

    assert_surface_setup_created(world, "new surface setup");
    match world
        .surface_config
        .surface_name
        .clone()
    {
        Some(surface_name) => remember_named_surface_under_test_id(world, &surface_name),
        None => remember_surface_under_test_id(world),
    }
}

#[given("the operator has marked the surface public")]
async fn operator_has_marked_the_surface_public(world: &mut SurfaceWorld) {
    crate::steps::when::mark_surface_public(world).await;
    assert_admin_setup_status(world, 200, "marking the surface public");
}

#[given("the operator has added its source authentication to the surface")]
async fn operator_has_added_its_source_authentication(world: &mut SurfaceWorld) {
    crate::steps::when::add_source_authentication(world).await;
    assert_admin_setup_status(world, 200, "adding source authentication to the surface");
}

#[given("the operator has removed source authentication from the surface")]
async fn operator_has_removed_source_authentication(world: &mut SurfaceWorld) {
    crate::steps::when::remove_source_authentication(world).await;
    assert_admin_setup_status(world, 200, "removing source authentication from a closed surface");
}

#[given(expr = "the operator has added a complete-mode variant {string} without source authentication to the surface")]
async fn operator_has_added_complete_variant_without_source_authentication(
    world: &mut SurfaceWorld,
    alias: String,
) {
    crate::steps::when::add_complete_variant_without_source_authentication(world, &alias).await;
    assert_admin_setup_status(world, 200, "adding a variant without source authentication");
}

fn assert_admin_setup_status(
    world: &SurfaceWorld,
    expected: u16,
    context: &str,
) {
    let response = world
        .admin_response
        .as_ref()
        .expect("admin_response must be set after surface setup");
    assert_eq!(
        response.status, expected,
        "{} should answer {}, got status {} body {}",
        context, expected, response.status, response.body
    );
}

#[given(expr = "the operator has attempted to create a surface for route {string} with invalid configuration")]
async fn operator_has_attempted_invalid_surface_create(
    world: &mut SurfaceWorld,
    route: String,
) {
    crate::steps::when::attempt_invalid_surface_create_for_route(world, &route).await;
}

pub(crate) fn assert_named_surface_targets_registered_managed_agent(
    world: &SurfaceWorld,
    surface_name: &str,
    agent_name: &str,
) {
    assert!(
        world
            .actors
            .surface_id(surface_name)
            .is_some(),
        "surface actor '{}' must have a recorded surface id before it can be updated",
        surface_name
    );
    world
        .actors
        .expect_target_kind(agent_name, TargetActorKind::ManagedAgent);
    let collaborator_key = world
        .actors
        .target_collaborator_key(agent_name);
    assert_eq!(
        collaborator_key, SECONDARY_COLLABORATOR_KEY,
        "managed agent '{}' is registered as collaborator '{}', but this step requires the alternate target collaborator",
        agent_name, collaborator_key
    );
}

#[given(expr = "the operator updates surface {string} to target managed agent {string}")]
async fn operator_updates_surface_to_target_managed_agent(
    world: &mut SurfaceWorld,
    surface_name: String,
    agent_name: String,
) {
    assert_named_surface_targets_registered_managed_agent(world, &surface_name, &agent_name);
    crate::steps::when::update_surface_to_alternate_target(world).await;
}

#[given("the operator has disabled the surface")]
async fn operator_has_disabled_the_surface(world: &mut SurfaceWorld) {
    crate::steps::when::disable_surface(world).await;
}

#[given("the operator has deleted the surface")]
async fn operator_has_deleted_the_surface(world: &mut SurfaceWorld) {
    crate::steps::when::delete_surface(world).await;
}

async fn create_surface_with_default_and_alternate_variants(
    world: &mut SurfaceWorld,
    route: &str,
    surface_name: Option<&str>,
    default_agent_name: Option<&str>,
    alternate_agent_name: Option<&str>,
) {
    let default_response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": "default-variant"
    });
    let alternate_response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": "alternate-variant"
    });

    if let Some(default_agent_name) = default_agent_name {
        world
            .actors
            .register_primary_target_with_kind(default_agent_name, TargetActorKind::ManagedAgent);
        world.register_primary_collaborator(default_agent_name, TargetActorKind::ManagedAgent);
    }
    if let Some(alternate_agent_name) = alternate_agent_name {
        world
            .actors
            .register_secondary_managed_agent(alternate_agent_name);
        world.register_secondary_collaborator(alternate_agent_name, TargetActorKind::ManagedAgent);
    }
    if let Some(surface_name) = surface_name {
        world
            .actors
            .register_surface_with_target(surface_name, "a2a", Some(route), default_agent_name);
    }

    world.surface_config.protocol = "a2a".to_string();
    crate::steps::when::configure_unseeded_route(world, route);
    set_primary_target_response(world, default_response);

    install_replacement_mock(world, alternate_response).await;

    let alternate_variant_target_url = crate::steps::when::get_alternate_target_url(world);

    let mut alternate_overrides = serde_json::json!({
        "target": {
            "endpoint": alternate_variant_target_url
        }
    });
    if let Some(auth) = &world
        .surface_config
        .alternate_variant_source_auth
    {
        alternate_overrides["access_point"] = serde_json::json!({
            "caller_authentication": {
                "methods": [caller_authentication_method_json(auth)],
            }
        });
    }
    if let Some(timeout_secs) = world
        .surface_config
        .alternate_variant_target_timeout_secs
    {
        alternate_overrides["target"]["networking"] = serde_json::json!({
            "timeout": { "request_secs": timeout_secs }
        });
    }
    if world
        .surface_config
        .alternate_variant_complete_mode
    {
        alternate_overrides["complete"] = serde_json::json!(true);
        if alternate_overrides
            .get("access_point")
            .is_none()
        {
            alternate_overrides["access_point"] = serde_json::json!({});
        }
    }
    if let Some(policy) = &world
        .surface_config
        .alternate_variant_inbound_policy
    {
        let ap = alternate_overrides
            .get_mut("access_point")
            .and_then(|v| v.as_object_mut());
        if let Some(ap) = ap {
            ap.insert(
                "inbound_policy".to_string(),
                serde_json::json!({ "policy_definition_id": policy.policy_definition_id }),
            );
        } else {
            alternate_overrides["access_point"] = serde_json::json!({
                "inbound_policy": { "policy_definition_id": policy.policy_definition_id },
            });
        }
    }
    if let Some(policy) = &world
        .surface_config
        .alternate_variant_target_policy
    {
        alternate_overrides["target"]["policy"] = serde_json::json!({
            "policy_definition_id": policy.policy_definition_id,
        });
    }

    let mut payload = crate::steps::when::build_primary_target_surface_payload(world, route).await;
    payload["name"] = serde_json::json!(surface_name.unwrap_or("bdd-variant-surface"));
    payload["description"] = serde_json::json!("BDD surface with default and alternate variants");
    if let Some(auth) = &world
        .surface_config
        .source_auth
    {
        payload["access_point"]["caller_authentication"] = serde_json::json!({
            "methods": [caller_authentication_method_json(auth)],
        });
    }
    if let Some(policy) = &world
        .surface_config
        .request_policy
    {
        payload["target"]["policy"] = serde_json::json!({
            "policy_definition_id": policy.id,
        });
    }
    payload["variants"] = serde_json::json!([
        {
            "id": "variant-default",
            "alias": "default",
            "name": "default",
            "enabled": true,
            "overrides": {}
        },
        {
            "id": "variant-alternate",
            "alias": "alternate",
            "name": "alternate",
            "enabled": true,
            "overrides": alternate_overrides
        }
    ]);
    payload["default_variant_id"] = serde_json::json!("variant-default");

    crate::steps::when::create_surface(world, payload).await;

    assert_surface_setup_created(world, "variant surface setup");
    if let Some(surface_name) = surface_name {
        remember_named_surface_under_test_id(world, surface_name);
    }
}

#[given(
    expr = "A2A surface {string} exists for route {string} with default managed agent {string} and alternate managed agent {string}"
)]
async fn named_surface_exists_for_route_with_default_and_alternate_variant(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
    default_agent_name: String,
    alternate_agent_name: String,
) {
    create_surface_with_default_and_alternate_variants(
        world,
        &route,
        Some(&surface_name),
        Some(&default_agent_name),
        Some(&alternate_agent_name),
    )
    .await;
}

#[given(
    expr = "MCP surface {string} exists for route {string} with default MCP server {string} and alternate MCP server {string}"
)]
async fn named_mcp_surface_exists_for_route_with_default_and_alternate_variant(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
    default_server_name: String,
    alternate_server_name: String,
) {
    create_mcp_surface_with_default_and_alternate_variants(
        world,
        &route,
        Some(&surface_name),
        Some(&default_server_name),
        Some(&alternate_server_name),
    )
    .await;
}

async fn create_mcp_surface_with_default_and_alternate_variants(
    world: &mut SurfaceWorld,
    route: &str,
    surface_name: Option<&str>,
    default_server_name: Option<&str>,
    alternate_server_name: Option<&str>,
) {
    let default_response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-tools-list-alpha",
        "result": {
            "tools": [
                {
                    "name": "default-tool",
                    "description": "Default variant MCP tool.",
                    "inputSchema": { "type": "object" }
                }
            ]
        }
    });
    let alternate_response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-tools-list-alpha",
        "result": {
            "tools": [
                {
                    "name": "alternate-tool",
                    "description": "Alternate variant MCP tool.",
                    "inputSchema": { "type": "object" }
                }
            ]
        }
    });

    if let Some(default_server_name) = default_server_name {
        world
            .actors
            .register_primary_target_with_kind(default_server_name, TargetActorKind::McpServer);
        world.register_primary_collaborator(default_server_name, TargetActorKind::McpServer);
    }
    if let Some(alternate_server_name) = alternate_server_name {
        world
            .actors
            .register_target_with_key(alternate_server_name, TargetActorKind::McpServer, SECONDARY_COLLABORATOR_KEY);
        world.register_secondary_collaborator(alternate_server_name, TargetActorKind::McpServer);
    }
    if let Some(surface_name) = surface_name {
        world
            .actors
            .register_surface_with_target(surface_name, "mcp", Some(route), default_server_name);
    }

    world.surface_config.protocol = "mcp".to_string();
    crate::steps::when::configure_unseeded_route(world, route);
    set_primary_target_response(world, default_response);

    install_replacement_mock(world, alternate_response).await;

    let alternate_variant_target_url = crate::steps::when::get_alternate_target_url(world);

    let mut alternate_overrides = serde_json::json!({
        "target": {
            "endpoint": alternate_variant_target_url
        }
    });
    if let Some(auth) = &world
        .surface_config
        .alternate_variant_source_auth
    {
        alternate_overrides["access_point"] = serde_json::json!({
            "caller_authentication": {
                "methods": [caller_authentication_method_json(auth)],
            }
        });
    }
    if let Some(timeout_secs) = world
        .surface_config
        .alternate_variant_target_timeout_secs
    {
        alternate_overrides["target"]["networking"] = serde_json::json!({
            "timeout": { "request_secs": timeout_secs }
        });
    }
    if let Some(policy) = &world
        .surface_config
        .alternate_variant_inbound_policy
    {
        let ap = alternate_overrides
            .get_mut("access_point")
            .and_then(|v| v.as_object_mut());
        if let Some(ap) = ap {
            ap.insert(
                "inbound_policy".to_string(),
                serde_json::json!({ "policy_definition_id": policy.policy_definition_id }),
            );
        } else {
            alternate_overrides["access_point"] = serde_json::json!({
                "inbound_policy": { "policy_definition_id": policy.policy_definition_id },
            });
        }
    }
    if let Some(policy) = &world
        .surface_config
        .alternate_variant_target_policy
    {
        alternate_overrides["target"]["policy"] = serde_json::json!({
            "policy_definition_id": policy.policy_definition_id,
        });
    }

    let mut payload = crate::steps::when::build_primary_target_surface_payload(world, route).await;
    payload["name"] = serde_json::json!(surface_name.unwrap_or("bdd-mcp-variant-surface"));
    payload["description"] = serde_json::json!("BDD MCP surface with default and alternate variants");
    payload["variants"] = serde_json::json!([
        {
            "id": "variant-default",
            "alias": "default",
            "name": "default",
            "enabled": true,
            "overrides": {}
        },
        {
            "id": "variant-alternate",
            "alias": "alternate",
            "name": "alternate",
            "enabled": true,
            "overrides": alternate_overrides
        }
    ]);
    payload["default_variant_id"] = serde_json::json!("variant-default");

    crate::steps::when::create_surface(world, payload).await;

    assert_surface_setup_created(world, "MCP variant surface setup");
    if let Some(surface_name) = surface_name {
        remember_named_surface_under_test_id(world, surface_name);
    }
}

async fn create_surface_with_disabled_dev_variant(
    world: &mut SurfaceWorld,
    route: &str,
    surface_name: Option<&str>,
    agent_name: Option<&str>,
) {
    if let Some(agent_name) = agent_name {
        register_primary_managed_agent(world, agent_name);
    }
    if let Some(surface_name) = surface_name {
        world
            .actors
            .register_surface_with_target(surface_name, "a2a", Some(route), agent_name);
    }

    let default_response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": "default-variant"
    });

    world.surface_config.protocol = "a2a".to_string();
    crate::steps::when::configure_unseeded_route(world, route);
    set_primary_target_response(world, default_response);

    let mut payload = crate::steps::when::build_primary_target_surface_payload(world, route).await;
    payload["name"] = serde_json::json!(surface_name.unwrap_or("bdd-disabled-variant-surface"));
    payload["description"] = serde_json::json!("BDD surface with a disabled dev variant");
    payload["variants"] = serde_json::json!([
        {
            "id": "variant-default",
            "alias": "default",
            "name": "default",
            "enabled": true,
            "overrides": {}
        },
        {
            "id": "variant-dev",
            "alias": "dev",
            "name": "dev",
            "enabled": false,
            "overrides": {}
        }
    ]);
    payload["default_variant_id"] = serde_json::json!("variant-default");

    crate::steps::when::create_surface(world, payload).await;

    assert_surface_setup_created(world, "disabled-variant surface setup");
    if let Some(surface_name) = surface_name {
        remember_named_surface_under_test_id(world, surface_name);
    }
}

#[given(expr = "A2A surface {string} exists for route {string} with managed agent {string} and a disabled dev variant")]
async fn named_surface_exists_for_route_with_disabled_dev_variant(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
    agent_name: String,
) {
    create_surface_with_disabled_dev_variant(world, &route, Some(&surface_name), Some(&agent_name)).await;
}

#[given(expr = "surfaces targeting managed agent {string} exist with different DID document publication settings")]
async fn surfaces_exist_for_did_document_publication_rules(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    managed_agent_available_as_target(world, agent_name);
    crate::steps::when::configure_unseeded_routes(world, "/published", &["/published", "/hidden", "/disabled"]);

    for (route, publish_to_did_document, status, name) in [
        ("/published", true, "active", "bdd-published-surface"),
        ("/hidden", false, "active", "bdd-hidden-surface"),
        ("/disabled", true, "disabled", "bdd-disabled-surface"),
    ] {
        let mut payload = crate::steps::when::build_primary_target_surface_payload(world, route).await;
        payload["name"] = serde_json::json!(name);
        payload["description"] = serde_json::json!(format!("BDD discovery surface for {}", route));
        payload["status"] = serde_json::json!(status);
        payload["access_point"]["publish_to_did_document"] = serde_json::json!(publish_to_did_document);

        crate::steps::when::create_surface(world, payload).await;

        assert_surface_setup_created(world, &format!("DID document surface setup for {}", route));
    }
}

async fn make_replacement_mock_agent_available(world: &mut SurfaceWorld) {
    assert!(
        world
            .created_surface_id
            .is_some(),
        "a surface must exist before configuring the alternate target"
    );

    let replacement_response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": "replacement-ok"
    });
    install_replacement_mock(world, replacement_response).await;
}

#[given(expr = "non-A2A managed agent {string} is available")]
fn named_non_a2a_managed_agent_is_available(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    register_primary_managed_agent(world, &agent_name);
}

#[given(expr = "A2A proxy {string} targets non-A2A managed agent {string}")]
fn a2a_proxy_targets_non_a2a_managed_agent(
    world: &mut SurfaceWorld,
    proxy_name: String,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    world
        .surface_config
        .a2a_proxy_target = Some(A2aProxyTargetFixture::new(
        proxy_name,
        "bdd-a2a-proxy-direct-line-secret",
        "bdd-direct-line-secret-value",
    ));
}

#[given(expr = "A2A surface {string} exists for route {string} targeting A2A proxy {string}")]
fn a2a_surface_exists_for_route_targeting_a2a_proxy(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
    proxy_name: String,
) {
    let proxy = world
        .surface_config
        .a2a_proxy_target
        .as_ref()
        .unwrap_or_else(|| panic!("A2A proxy '{proxy_name}' must be configured before the surface"));
    assert_eq!(proxy.proxy_id, proxy_name, "surface target proxy name must match configured A2A proxy");
    world.surface_config.protocol = "a2a".to_string();
    world.surface_config.route = route.clone();
    world
        .surface_config
        .surface_name = Some(surface_name.clone());
    if !world
        .surface_config
        .registered_routes
        .contains(&route)
    {
        world
            .surface_config
            .registered_routes
            .push(route);
    }
    world
        .actors
        .register_surface_with_target(&surface_name, "a2a", Some(&world.surface_config.route), None);
}

#[given(expr = "A2A proxy {string} was stored with a base URL outside the Direct Line service")]
fn a2a_proxy_was_stored_outside_the_direct_line_service(
    world: &mut SurfaceWorld,
    proxy_name: String,
) {
    let proxy = world
        .surface_config
        .a2a_proxy_target
        .as_ref()
        .unwrap_or_else(|| panic!("A2A proxy '{proxy_name}' must be configured first"));
    assert_eq!(proxy.proxy_id, proxy_name, "the proxy name must match the configured A2A proxy");
    // Its base URL is the loopback Target service, which is outside the Direct Line service once
    // the gateway's local dial switch is off.
    world
        .surface_config
        .a2a_proxy_without_local_dial = true;
}

#[given(expr = "A2A proxy {string} is disabled")]
fn a2a_proxy_is_disabled(
    world: &mut SurfaceWorld,
    proxy_name: String,
) {
    let proxy = world
        .surface_config
        .a2a_proxy_target
        .take()
        .unwrap_or_else(|| panic!("A2A proxy '{proxy_name}' must be configured before disabling it"));
    assert_eq!(proxy.proxy_id, proxy_name, "disabled proxy name must match configured A2A proxy");
    world
        .surface_config
        .a2a_proxy_target = Some(proxy.with_disabled());
}

#[given(regex = r#"^surface "([^"]+)" has a response policy that (allows|denies) every response$"#)]
fn surface_has_every_response_policy(
    world: &mut SurfaceWorld,
    surface_name: String,
    decision: String,
) {
    assert_eq!(
        world
            .surface_config
            .surface_name
            .as_deref(),
        Some(surface_name.as_str()),
        "the response policy must be set on the configured surface"
    );
    set_every_response_policy(world, &decision);
}

#[given(regex = r#"^the surface has a response policy that (allows|denies) every response$"#)]
fn the_surface_has_every_response_policy(
    world: &mut SurfaceWorld,
    decision: String,
) {
    set_every_response_policy(world, &decision);
}

fn set_every_response_policy(
    world: &mut SurfaceWorld,
    decision: &str,
) {
    let rego = match decision {
        "allows" => "package surface.policy\n\ndefault allow := true\n",
        _ => "package surface.policy\n\ndefault allow := false\n",
    };
    world
        .surface_config
        .response_policy = Some(RequestPolicyFixture::new(
        format!("bdd-{decision}-every-response"),
        "BDD response policy",
        rego.to_string(),
    ));
}

#[given(expr = "non-A2A managed agent {string} does not answer before the proxy timeout")]
fn non_a2a_managed_agent_does_not_answer_before_proxy_timeout(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let proxy = world
        .surface_config
        .a2a_proxy_target
        .take()
        .unwrap_or_else(|| panic!("A2A proxy for non-A2A managed agent '{agent_name}' must be configured"));
    world
        .surface_config
        .a2a_proxy_target = Some(proxy.without_reply());
}

#[given(expr = "managed agent {string} is available")]
async fn named_managed_agent_is_available(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .register_secondary_managed_agent(&agent_name);
    world.register_secondary_collaborator(&agent_name, TargetActorKind::ManagedAgent);
    make_replacement_mock_agent_available(world).await;
}

#[given(expr = "an A2A surface targeting managed agent {string}")]
fn a2a_surface_targeting_managed_agent(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    register_primary_managed_agent(world, &agent_name);
    world.surface_config.protocol = "a2a".to_string();
}

#[given(regex = r#"^managed agent "([^"]+)" compresses its replies with gzip (when asked|even when not asked)$"#)]
fn managed_agent_compresses_its_replies(
    world: &mut SurfaceWorld,
    agent_name: String,
    when: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let mut response = MockResponse::json(serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "kind": "message",
            "messageId": "msg-gzip",
            "role": "agent",
            "parts": [{"kind": "text", "text": "a compressed reply"}]
        }
    }));
    response.stream = gzip_stream(&when);
    set_target_response_for_actor(world, &agent_name, response);
}

#[given(expr = "managed agent {string} is failing with status {int}")]
fn managed_agent_is_failing_with_status(
    world: &mut SurfaceWorld,
    agent_name: String,
    status: u16,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let mut response = MockResponse::json(serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": {
            "code": -32000,
            "message": format!("mock agent status {}", status)
        }
    }));
    response.status = status;
    world.set_primary_target_response(response);
}

#[given(expr = "REST API {string} answers a weather report whose temperature is {string}")]
fn rest_api_answers_weather_report_with_temperature(
    world: &mut SurfaceWorld,
    rest_api_name: String,
    temperature: String,
) {
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    set_target_response_for_actor(
        world,
        &rest_api_name,
        serde_json::json!({"city": "Paris", "temperature": temperature, "conditions": "Sunny"}),
    );
}

#[given(expr = "REST API {string} answers a PDF document")]
fn rest_api_answers_pdf_document(
    world: &mut SurfaceWorld,
    rest_api_name: String,
) {
    const PDF: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    set_target_response_for_actor(
        world,
        &rest_api_name,
        MockResponse {
            status: 200,
            headers: HashMap::from([("content-type".to_string(), "application/pdf".to_string())]),
            body: serde_json::Value::String(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, PDF)),
            stream: MockStream::Bytes,
        },
    );
}

#[given(expr = "REST API {string} answers a PDF document inside its JSON")]
fn rest_api_answers_pdf_document_inside_json(
    world: &mut SurfaceWorld,
    rest_api_name: String,
) {
    const PDF: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    set_target_response_for_actor(
        world,
        &rest_api_name,
        MockResponse {
            status: 200,
            headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            body: serde_json::json!({
                "size": PDF.len(),
                "data": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE, PDF),
            }),
            stream: MockStream::None,
        },
    );
}

#[given(expr = "REST API {string} answers a PDF document inside its vendor JSON")]
fn rest_api_answers_pdf_document_inside_vendor_json(
    world: &mut SurfaceWorld,
    rest_api_name: String,
) {
    const PDF: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    set_target_response_for_actor(
        world,
        &rest_api_name,
        MockResponse {
            status: 200,
            headers: HashMap::from([("content-type".to_string(), "application/vnd.weather+json".to_string())]),
            body: serde_json::json!({
                "size": PDF.len(),
                "data": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE, PDF),
            }),
            stream: MockStream::None,
        },
    );
}

#[given(expr = "REST API {string} answers JSON without its file")]
fn rest_api_answers_json_without_its_file(
    world: &mut SurfaceWorld,
    rest_api_name: String,
) {
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    set_target_response_for_actor(
        world,
        &rest_api_name,
        MockResponse {
            status: 200,
            headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            body: serde_json::json!({"size": 0}),
            stream: MockStream::None,
        },
    );
}

#[given(expr = "REST API {string} answers a file of {int} bytes")]
fn rest_api_answers_file_of_size(
    world: &mut SurfaceWorld,
    rest_api_name: String,
    size: usize,
) {
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    set_target_response_for_actor(
        world,
        &rest_api_name,
        MockResponse {
            status: 200,
            headers: HashMap::from([("content-type".to_string(), "application/octet-stream".to_string())]),
            body: serde_json::Value::String(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                vec![0xffu8; size],
            )),
            stream: MockStream::Bytes,
        },
    );
}

#[given(expr = "the surface limits MCP responses to {int} bytes")]
fn surface_limits_mcp_responses(
    world: &mut SurfaceWorld,
    max_response_bytes: usize,
) {
    world
        .surface_config
        .mcp_http
        .get_or_insert_with(|| serde_json::json!({}))["max_response_bytes"] = serde_json::json!(max_response_bytes);
}

#[given(expr = "REST API {string} answers its weather as {string}")]
fn rest_api_answers_weather_as_content_type(
    world: &mut SurfaceWorld,
    rest_api_name: String,
    content_type: String,
) {
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    set_target_response_for_actor(
        world,
        &rest_api_name,
        MockResponse {
            status: 200,
            headers: HashMap::from([("content-type".to_string(), content_type)]),
            body: serde_json::json!({"city": "Paris", "temperature": 21, "conditions": "Sunny"}),
            stream: MockStream::None,
        },
    );
}

#[given(expr = "REST API {string} is failing with status {int}")]
fn rest_api_is_failing_with_status(
    world: &mut SurfaceWorld,
    rest_api_name: String,
    status: u16,
) {
    world
        .actors
        .expect_target_kind(&rest_api_name, TargetActorKind::RestApi);
    let mut response = MockResponse::json(serde_json::json!({ "error": format!("mock REST API status {status}") }));
    response.status = status;
    set_target_response_for_actor(world, &rest_api_name, response);
}

#[given(expr = "managed agent {string} responds with header {string} set to {string}")]
fn managed_agent_responds_with_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    header_name: String,
    header_value: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    world
        .surface_config
        .custom_response_headers
        .insert(header_name, header_value);
}

#[given(expr = "managed agent {string} is unreachable")]
fn managed_agent_is_unreachable(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    // Point the surface at a port that will never accept connections.
    // We use a fixed port in the discard range that no service binds on loopback.
    // config_writer uses override_target_url in place of the mock URL.
    world
        .surface_config
        .override_target_url = Some("http://127.0.0.1:1".to_string());
}

fn source_auth_fixture(auth_type: &str) -> SurfaceSourceAuthConfig {
    match auth_type {
        "JWT Bearer" => SurfaceSourceAuthConfig::JwtBearer(JwtSourceAuthConfig {
            jwks_url: String::new(),
            issuer: String::new(),
            audiences: Vec::new(),
            audience_claim: None,
            forward_header: false,
        }),
        "API Key" => SurfaceSourceAuthConfig::ApiKey(ApiKeySourceAuthConfig {
            header_name: "X-API-Key".to_string(),
            secret_id: "bdd-source-api-key".to_string(),
            valid_key: "bdd-valid-api-key".to_string(),
        }),
        "API Key Provider" => SurfaceSourceAuthConfig::ApiKeyProvider(ApiKeyProviderSourceAuthConfig {
            header_name: "X-API-Key".to_string(),
            agent_id: "bdd-agent".to_string(),
            key_id: "bdd-provider-key".to_string(),
            client_id: "bdd-client".to_string(),
            valid_key: "bdd-valid-api-key".to_string(),
        }),
        "DID Auth" => SurfaceSourceAuthConfig::DidAuth(DidAuthSourceAuthConfig {
            header_name: "X-DID-Session".to_string(),
        }),
        other => panic!("unsupported auth type: {}", other),
    }
}

#[given(expr = "the surface requires {string} source authentication")]
fn surface_requires_source_auth(
    world: &mut SurfaceWorld,
    auth_type: String,
) {
    world
        .surface_config
        .source_auth = Some(source_auth_fixture(&auth_type));
}

#[given(expr = "the surface requires {string} source authentication in header {string}")]
fn surface_requires_source_auth_in_header(
    world: &mut SurfaceWorld,
    auth_type: String,
    header: String,
) {
    let mut source_auth = source_auth_fixture(&auth_type);
    match &mut source_auth {
        SurfaceSourceAuthConfig::ApiKey(config) => config.header_name = header,
        SurfaceSourceAuthConfig::ApiKeyProvider(config) => config.header_name = header,
        _ => panic!("{auth_type} source authentication takes no API key header"),
    }
    world
        .surface_config
        .source_auth = Some(source_auth);
}

#[given("the surface is stored as a legacy surface")]
fn surface_is_stored_as_a_legacy_surface(world: &mut SurfaceWorld) {
    world
        .surface_config
        .legacy_access_point = true;
}

#[given("the surface is stored with a public Access Point")]
fn surface_is_stored_with_a_public_access_point(world: &mut SurfaceWorld) {
    world
        .surface_config
        .access_point_public = Some(true);
}

/// The value of the secret a caller key fixture stores: 32 bytes, the fewest a caller key
/// secret may hold.
pub(crate) const CALLER_KEY_SECRET_VALUE: &str = "bdd-caller-key-secret-0123456789";

fn derive_caller_keys(
    world: &mut SurfaceWorld,
    secret_id: String,
    secret_value: Option<&str>,
    header: Option<String>,
) {
    world
        .surface_config
        .caller_key = Some(CallerKeyFixture {
        secret_id,
        secret_value: secret_value.map(str::to_string),
        header,
    });
}

#[given(expr = "the surface derives caller keys from secret {string}")]
fn surface_derives_caller_keys(
    world: &mut SurfaceWorld,
    secret_id: String,
) {
    derive_caller_keys(world, secret_id, Some(CALLER_KEY_SECRET_VALUE), None);
}

#[given(expr = "the surface derives caller keys in header {string} from secret {string}")]
fn surface_derives_caller_keys_in_header(
    world: &mut SurfaceWorld,
    header: String,
    secret_id: String,
) {
    derive_caller_keys(world, secret_id, Some(CALLER_KEY_SECRET_VALUE), Some(header));
}

#[given(expr = "the surface derives caller keys from secret {string}, which is not stored")]
fn surface_derives_caller_keys_from_a_missing_secret(
    world: &mut SurfaceWorld,
    secret_id: String,
) {
    derive_caller_keys(world, secret_id, None, None);
}

#[given(expr = "the surface accepts {string} and {string} source authentication")]
fn surface_accepts_two_source_auth_methods(
    world: &mut SurfaceWorld,
    first: String,
    second: String,
) {
    world
        .surface_config
        .source_auth = Some(source_auth_fixture(&first));
    world
        .surface_config
        .additional_source_auth = vec![source_auth_fixture(&second)];
}

#[given(expr = "the alternate variant requires {string} source authentication")]
fn alternate_variant_requires_source_auth(
    world: &mut SurfaceWorld,
    auth_type: String,
) {
    match auth_type.as_str() {
        "API Key" => {
            world
                .surface_config
                .alternate_variant_source_auth = Some(SurfaceSourceAuthConfig::ApiKey(ApiKeySourceAuthConfig {
                header_name: "X-API-Key".to_string(),
                secret_id: "bdd-alternate-variant-api-key".to_string(),
                valid_key: "bdd-valid-alternate-api-key".to_string(),
            }));
        }
        other => panic!("unsupported alternate-variant auth type: {}", other),
    }
}

#[given(expr = "the alternate variant lowers the target request timeout to {int} second")]
fn alternate_variant_lowers_target_request_timeout(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    world
        .surface_config
        .alternate_variant_target_timeout_secs = Some(seconds);
}

#[given(expr = "managed agent {string} is slow to respond by {int} seconds")]
async fn managed_agent_is_slow_to_respond(
    world: &mut SurfaceWorld,
    agent_name: String,
    seconds: u64,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    set_target_response_delay(world, &agent_name, seconds).await;
}

#[given(expr = "MCP server {string} is slow to respond by {int} seconds")]
async fn mcp_server_is_slow_to_respond(
    world: &mut SurfaceWorld,
    server_name: String,
    seconds: u64,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response_delay(world, &server_name, seconds).await;
}

async fn set_target_response_delay(
    world: &mut SurfaceWorld,
    actor_name: &str,
    seconds: u64,
) {
    let delay_ms = seconds
        .checked_mul(1000)
        .expect("response delay overflow");
    world
        .mock_for_target(actor_name)
        .set_response_delay(delay_ms, delay_ms)
        .await;
}

#[given(expr = "the alternate variant is declared in complete mode")]
fn alternate_variant_is_declared_in_complete_mode(world: &mut SurfaceWorld) {
    world
        .surface_config
        .alternate_variant_complete_mode = true;
}

#[given(expr = "the alternate variant uses inbound policy {string}")]
fn alternate_variant_uses_inbound_policy(
    world: &mut SurfaceWorld,
    policy_name: String,
) {
    let fixture = match policy_name.as_str() {
        "deny-all" => VariantInboundPolicyFixture::deny_all(),
        "deny-unverified" => VariantInboundPolicyFixture::deny_unverified_source_auth(),
        other => panic!("unsupported alternate-variant inbound policy: {}", other),
    };
    world
        .surface_config
        .alternate_variant_inbound_policy = Some(fixture);
}

#[given(expr = "the alternate variant uses target policy {string}")]
fn alternate_variant_uses_target_policy(
    world: &mut SurfaceWorld,
    policy_label: String,
) {
    let fixture = match policy_label.as_str() {
        "deny-all" => VariantTargetPolicyFixture::deny_all(),
        other => panic!("unsupported alternate-variant target policy label: {}", other),
    };
    world
        .surface_config
        .alternate_variant_target_policy = Some(fixture);
}

#[given(expr = "the MCP surface enforces a tool policy allowing only tool {string}")]
fn mcp_surface_enforces_tool_policy(
    world: &mut SurfaceWorld,
    allowed_tool: String,
) {
    let rego = build_mcp_tool_allow_policy(&allowed_tool);
    world
        .surface_config
        .mcp_tool_policy = Some(McpToolPolicyFixture {
        allowed_tool,
        policy_definition_id: "bdd-mcp-tool-policy".to_string(),
        rego,
    });
}

#[given(expr = "the MCP surface enforces a wildcard default tool policy that allows all tools")]
fn mcp_surface_enforces_wildcard_allow_policy(world: &mut SurfaceWorld) {
    world
        .surface_config
        .mcp_wildcard_tool_policy = Some(McpWildcardToolPolicyFixture {
        policy_definition_id: "bdd-mcp-wildcard-allow-policy".to_string(),
        rego: build_mcp_tool_allow_all_policy(),
    });
}

#[given(
    "the MCP surface enforces a wildcard default tool policy that denies a call carrying an identity proof or trust-registry claim"
)]
fn mcp_surface_enforces_wildcard_policy_denying_caller_claims(world: &mut SurfaceWorld) {
    world
        .surface_config
        .mcp_wildcard_tool_policy = Some(McpWildcardToolPolicyFixture {
        policy_definition_id: "bdd-mcp-wildcard-no-caller-claims-policy".to_string(),
        rego: caller_claims_denying_policy("input.mcp.params._meta"),
    });
}

#[given(expr = "the MCP surface enforces a wildcard default tool policy that allows only source address {string}")]
fn mcp_surface_enforces_wildcard_source_ip_policy(
    world: &mut SurfaceWorld,
    source_ip: String,
) {
    world
        .surface_config
        .mcp_wildcard_tool_policy = Some(McpWildcardToolPolicyFixture {
        policy_definition_id: "bdd-mcp-wildcard-source-ip-policy".to_string(),
        rego: build_mcp_tool_source_ip_policy(&source_ip),
    });
}

#[given(expr = "the MCP surface enforces a wildcard default tool policy that denies all tools")]
fn mcp_surface_enforces_wildcard_deny_policy(world: &mut SurfaceWorld) {
    world
        .surface_config
        .mcp_wildcard_tool_policy = Some(McpWildcardToolPolicyFixture {
        policy_definition_id: "bdd-mcp-wildcard-deny-policy".to_string(),
        rego: build_mcp_tool_deny_all_policy(),
    });
}

#[given(expr = "the MCP surface enforces a tool policy allowing only tool {string} with a wildcard deny default")]
fn mcp_surface_enforces_tool_policy_with_wildcard_deny(
    world: &mut SurfaceWorld,
    allowed_tool: String,
) {
    let rego = build_mcp_tool_allow_policy(&allowed_tool);
    world
        .surface_config
        .mcp_tool_policy = Some(McpToolPolicyFixture {
        allowed_tool,
        policy_definition_id: "bdd-mcp-tool-policy".to_string(),
        rego,
    });
    world
        .surface_config
        .mcp_wildcard_tool_policy = Some(McpWildcardToolPolicyFixture {
        policy_definition_id: "bdd-mcp-wildcard-deny-policy".to_string(),
        rego: build_mcp_tool_deny_all_policy(),
    });
}

#[given(expr = "the MCP surface gates out tool {string}")]
fn mcp_surface_gates_out_tool(
    world: &mut SurfaceWorld,
    tool: String,
) {
    world
        .surface_config
        .mcp_tool_gating = Some(serde_json::json!({
        "gates": [{
            "id": "bdd-gate-deny",
            "action": { "effect": "deny", "patterns": [format!("^{tool}$")] }
        }]
    }));
}

#[given(expr = "the MCP surface gates out tool {string} when the caller's agent context is present")]
fn mcp_surface_gates_out_tool_when_agent_context_present(
    world: &mut SurfaceWorld,
    tool: String,
) {
    let rego = "package surface.policy\n\ndefault allow := false\n\nallow if {\n    input.agent\n}\n".to_string();
    let policy =
        RequestPolicyFixture::new("bdd-mcp-gate-agent-present", "BDD MCP tool gate condition on input.agent", rego);
    world
        .surface_config
        .mcp_tool_gating = Some(serde_json::json!({
        "gates": [{
            "id": "bdd-gate-deny-conditional",
            "condition_policy_definition_id": policy.id,
            "action": { "effect": "deny", "patterns": [format!("^{tool}$")] }
        }]
    }));
    world
        .surface_config
        .mcp_tool_gating_condition_policy = Some(policy);
}

#[given(expr = "the MCP surface gating allows only tool {string}")]
fn mcp_surface_gating_allows_only_tool(
    world: &mut SurfaceWorld,
    tool: String,
) {
    world
        .surface_config
        .mcp_tool_gating = Some(serde_json::json!({
        "default_effect": "deny",
        "gates": [{
            "id": "bdd-gate-allow",
            "action": { "effect": "allow", "patterns": [format!("^{tool}$")] }
        }]
    }));
}

#[given(expr = "the MCP surface has a request policy that denies all requests")]
fn mcp_surface_has_deny_all_request_policy(world: &mut SurfaceWorld) {
    let rego = "package surface.policy\n\ndefault allow := false\n".to_string();
    world
        .surface_config
        .request_policy =
        Some(RequestPolicyFixture::new("bdd-mcp-deny-all", "BDD deny-all surface policy for MCP proxy", rego));
}

#[given("the surface has a request policy that denies all requests")]
fn surface_has_deny_all_request_policy(world: &mut SurfaceWorld) {
    let rego = "package surface.policy\n\ndefault allow := false\n".to_string();
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new("bdd-deny-all", "BDD deny-all surface policy", rego));
}

#[given(expr = "the surface has a request policy that denies all requests with reason {string}")]
fn surface_has_deny_all_request_policy_with_reason(
    world: &mut SurfaceWorld,
    reason: String,
) {
    let rego =
        format!("package surface.policy\n\ndefault allow := false\n\ndeny_reason := {}\n", serde_json::json!(reason));
    world
        .surface_config
        .request_policy =
        Some(RequestPolicyFixture::new("bdd-deny-all-with-reason", "BDD deny-all surface policy with a reason", rego));
}

#[given("the surface has a request policy that allows all requests")]
fn surface_has_allow_all_request_policy(world: &mut SurfaceWorld) {
    let rego = "package surface.policy\n\ndefault allow := true\n".to_string();
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new("bdd-allow-all", "BDD allow-all surface policy", rego));
}

fn caller_claims_denying_policy(input_path: &str) -> String {
    format!(
        r#"package surface.policy

claims := {{
    "https://fabric.affinidi.io/extensions/agent-identity/v1",
    "https://fabric.affinidi.io/extensions/agent-identity-binding/v1",
    "https://fabric.affinidi.io/extensions/agent-identity-credential/v1",
    "https://fabric.affinidi.io/extensions/trust-registry",
    "io.affinidi.fabric/agent-identity",
    "io.affinidi.fabric/agent-identity-binding",
    "io.affinidi.fabric/agent-identity-credential",
    "io.affinidi.fabric/trust-registry",
    "agentIdentity",
    "didwebvhIdentity",
}}

present if {{
    some key
    {input_path}[key]
    claims[key]
}}

default allow := false

allow if not present

deny_reason := "policy input carries an identity proof or trust-registry claim of the caller" if present
"#
    )
}

#[given("the surface has a request policy that denies a message carrying an identity proof or trust-registry claim")]
fn surface_denies_message_with_caller_claims(world: &mut SurfaceWorld) {
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new(
        format!("bdd-no-caller-claims-{}", uuid::Uuid::new_v4()),
        "BDD policy denying caller claims in the message metadata",
        caller_claims_denying_policy("input.a2a.message.metadata"),
    ));
}

#[given(
    "the MCP surface has a request policy that denies a request carrying an identity proof or trust-registry claim"
)]
fn mcp_surface_denies_request_with_caller_claims(world: &mut SurfaceWorld) {
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new(
        format!("bdd-mcp-no-caller-claims-{}", uuid::Uuid::new_v4()),
        "BDD policy denying caller claims in the MCP params metadata",
        caller_claims_denying_policy("input.mcp.params._meta"),
    ));
}

#[given(expr = "the MCP surface has a request policy that allows all requests")]
fn mcp_surface_has_allow_all_request_policy(world: &mut SurfaceWorld) {
    let rego = "package surface.policy\n\ndefault allow := true\n".to_string();
    world
        .surface_config
        .request_policy =
        Some(RequestPolicyFixture::new("bdd-mcp-allow-all", "BDD allow-all surface policy for MCP proxy", rego));
}

#[given(expr = "the MCP proxy backing REST API {string} is disabled")]
fn mcp_proxy_backing_rest_api_is_disabled(
    world: &mut SurfaceWorld,
    _rest_api_name: String,
) {
    let target = world
        .surface_config
        .mcp_proxy_target
        .as_mut()
        .expect("background must register an MCP proxy target before it can be disabled");
    target.disabled = true;
}

fn configure_target_auth_secret(
    world: &mut SurfaceWorld,
    secret_id: String,
    secret_value: String,
    header_name: String,
) {
    world
        .surface_config
        .target_auth = Some(SurfaceTargetAuthConfig {
        secret_id,
        header_name,
        header_format: "{value}".to_string(),
        fallback: "reject".to_string(),
        secret_value: Some(secret_value),
    });
}

#[given(
    expr = "the gateway authenticates to the managed agent with secret {string} holding {string} in header {string}"
)]
fn surface_injects_target_auth_secret(
    world: &mut SurfaceWorld,
    secret_id: String,
    secret_value: String,
    header_name: String,
) {
    configure_target_auth_secret(world, secret_id, secret_value, header_name);
}

fn configure_missing_target_auth(
    world: &mut SurfaceWorld,
    secret_id: String,
    header_name: String,
    fallback: String,
) {
    world
        .surface_config
        .target_auth = Some(SurfaceTargetAuthConfig {
        secret_id,
        header_name,
        header_format: "{value}".to_string(),
        fallback,
        secret_value: None,
    });
}

#[given(
    expr = "the gateway authenticates to the managed agent with missing secret {string} in header {string}, falling back to {string}"
)]
fn surface_injects_missing_target_auth(
    world: &mut SurfaceWorld,
    secret_id: String,
    header_name: String,
    fallback: String,
) {
    configure_missing_target_auth(world, secret_id, header_name, fallback);
}

fn target_auth_provider(world: &mut SurfaceWorld) -> &mut SurfaceTargetAuthProviderConfig {
    world
        .surface_config
        .target_auth_provider
        .as_mut()
        .expect("the gateway must authenticate to the managed agent with a credential provider first")
}

#[given(expr = "the gateway authenticates to the managed agent with a client credentials provider")]
fn surface_authenticates_target_with_client_credentials(world: &mut SurfaceWorld) {
    world
        .surface_config
        .target_auth_provider = Some(SurfaceTargetAuthProviderConfig::new(TargetAuthProviderGrant::ClientCredentials));
}

#[given("the appliance stores an authorization code provider that no surface uses")]
fn appliance_stores_unused_authorization_code_provider(world: &mut SurfaceWorld) {
    let mut provider = SurfaceTargetAuthProviderConfig::new(TargetAuthProviderGrant::AuthorizationCode);
    provider.authenticates_surface_target = false;
    world
        .surface_config
        .target_auth_provider = Some(provider);
}

/// Serves a client credentials provider that the surface's own Target does not use, for a
/// Transit Point or a delegated credential binding to use instead.
fn serve_client_credentials_provider_off_the_surface_target(world: &mut SurfaceWorld) {
    let mut provider = SurfaceTargetAuthProviderConfig::new(TargetAuthProviderGrant::ClientCredentials);
    provider.authenticates_surface_target = false;
    world
        .surface_config
        .target_auth_provider = Some(provider);
}

#[given(
    expr = "the gateway authenticates to the destination of Transit Point {string} with a client credentials provider"
)]
fn transit_point_authenticates_target_with_client_credentials(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).target_auth_provider = true;
    serve_client_credentials_provider_off_the_surface_target(world);
}

#[given(expr = "the surface requires delegated credentials from a client credentials provider")]
fn surface_requires_client_credentials_delegated_credentials(world: &mut SurfaceWorld) {
    serve_client_credentials_provider_off_the_surface_target(world);
    world
        .surface_config
        .credential_delegation = Some(SurfaceCredentialDelegationConfig {
        provider_id: crate::bdd_support::config::target_auth::TARGET_AUTH_PROVIDER_ID.to_string(),
        record_id: None,
        tenant_id: None,
        provider_kind: CredentialProviderKind::ClientCredentials,
        required_tool: None,
        inject_as: DelegatedCredentialInjection::BearerHeader,
        scopes: Vec::new(),
    });
}

#[given(expr = "Transit Point {string} injects delegated credentials from a client credentials provider")]
fn transit_point_injects_client_credentials_delegated_credentials(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).delegated_credentials = true;
    surface_requires_client_credentials_delegated_credentials(world);
}

#[given(expr = "the gateway authenticates to the managed agent with a JWT Bearer provider")]
fn surface_authenticates_target_with_jwt_bearer(world: &mut SurfaceWorld) {
    world
        .surface_config
        .target_auth_provider = Some(SurfaceTargetAuthProviderConfig::new(TargetAuthProviderGrant::JwtBearer));
}

#[given(expr = "the gateway authenticates to the managed agent with a JWT Bearer provider stored without a subject")]
fn surface_authenticates_target_with_jwt_bearer_without_subject(world: &mut SurfaceWorld) {
    let mut provider = SurfaceTargetAuthProviderConfig::new(TargetAuthProviderGrant::JwtBearer);
    provider.jwt_subject = None;
    world
        .surface_config
        .target_auth_provider = Some(provider);
}

fn jwt_bearer_target_auth_provider(world: &mut SurfaceWorld) -> &mut SurfaceTargetAuthProviderConfig {
    let provider = target_auth_provider(world);
    assert_eq!(
        provider.grant,
        TargetAuthProviderGrant::JwtBearer,
        "only a JWT Bearer provider has a client authentication"
    );
    provider
}

#[given("the credential provider stores a client ID and a client secret but sets no client authentication")]
fn target_credential_provider_stores_unused_client_references(world: &mut SurfaceWorld) {
    jwt_bearer_target_auth_provider(world).stores_unused_client_references = true;
}

#[given("the credential provider stores no client secret")]
fn target_credential_provider_stores_no_client_secret(world: &mut SurfaceWorld) {
    let provider = target_auth_provider(world);
    assert_ne!(
        provider.grant,
        TargetAuthProviderGrant::JwtBearer,
        "this step applies only to a provider type that needs a client secret"
    );
    provider.omits_client_secret_reference = true;
}

#[given(expr = "the credential provider authenticates its client with {string}")]
fn target_credential_provider_authenticates_its_client(
    world: &mut SurfaceWorld,
    wording: String,
) {
    let provider = target_auth_provider(world);
    assert_ne!(
        provider.grant,
        TargetAuthProviderGrant::AuthorizationCode,
        "a JWT Bearer or client credentials provider sets the client authentication of its token requests"
    );
    provider.client_authentication = Some(TargetAuthClientAuthentication::from_wording(&wording));
}

#[given(expr = "OAuth provider {string} authenticates its client with {string}")]
fn oauth_provider_authenticates_its_client(
    world: &mut SurfaceWorld,
    provider: String,
    wording: String,
) {
    assert_eq!(
        delegation_config_mut(world).provider_id,
        provider,
        "the client authentication is set only on the surface's own OAuth provider"
    );
    world
        .surface_config
        .oauth_client_authentication = Some(TargetAuthClientAuthentication::from_wording(&wording));
}

#[given("the credential provider is refusing token requests")]
fn target_credential_provider_refuses_tokens(world: &mut SurfaceWorld) {
    target_auth_provider(world).token_status = 401;
}

#[given(expr = "the gateway's authentication to the managed agent falls back to {string}")]
fn target_auth_fallback(
    world: &mut SurfaceWorld,
    fallback: String,
) {
    if let Some(secret) = world
        .surface_config
        .target_auth
        .as_mut()
    {
        secret.fallback = fallback;
        return;
    }
    target_auth_provider(world).fallback = fallback;
}

#[given(expr = "the credential provider issues tokens that expire in {int} seconds")]
fn target_credential_provider_token_lifetime(
    world: &mut SurfaceWorld,
    expires_in: u64,
) {
    target_auth_provider(world).expires_in = expires_in;
}

#[given("the credential provider has a plain http token endpoint")]
fn target_credential_provider_has_http_token_endpoint(world: &mut SurfaceWorld) {
    target_auth_provider(world).insecure_token_endpoint = true;
}

#[given("the gateway's insecure token endpoints list names the credential provider's token endpoint")]
fn gateway_lists_target_credential_provider_token_endpoint(world: &mut SurfaceWorld) {
    target_auth_provider(world).token_endpoint_listed_as_insecure = true;
}

#[given("the gateway keeps its log of warnings")]
fn gateway_keeps_its_log_of_warnings(world: &mut SurfaceWorld) {
    world
        .surface_config
        .keeps_gateway_log = true;
}

#[given(expr = "the surface belongs to tenant {string}")]
fn surface_belongs_to_tenant(
    world: &mut SurfaceWorld,
    tenant_id: String,
) {
    world.surface_config.tenant_id = Some(tenant_id);
}

/// Warn is the default mode of every credential rule, so this states it rather than setting it.
#[given(expr = "the gateway only warns on the credential rule {string}")]
fn gateway_warns_on_credential_rule(
    world: &mut SurfaceWorld,
    rule: String,
) {
    assert!(
        !world
            .surface_config
            .enforced_credential_rules
            .contains(&rule),
        "the credential rule {rule:?} is already enforced"
    );
    assert!(world.infra.is_none(), "the credential rule must be set before the gateway starts");
}

#[given(expr = "the gateway enforces the credential rule {string}")]
fn gateway_enforces_credential_rule(
    world: &mut SurfaceWorld,
    rule: String,
) {
    assert!(
        matches!(
            rule.as_str(),
            "token_endpoint_https" | "tenant_credential_isolation" | "target_https" | "target_source_auth"
        ),
        "unknown credential rule {rule:?}"
    );
    assert!(
        world.infra.is_none(),
        "the credential rule must be set before the gateway starts, which reads it once at boot"
    );
    world
        .surface_config
        .enforced_credential_rules
        .push(rule);
}

/// Fetches the card once and checks it succeeded, then clears only managed agent "bravo"'s
/// recorded requests: a later header assertion is about the next fetch, while the token
/// endpoint's request count stays cumulative across both.
#[given("the caller has fetched the agent card")]
async fn caller_has_fetched_agent_card(world: &mut SurfaceWorld) {
    crate::steps::when::fetch_agent_card_with_headers(world, vec![]).await;
    assert_eq!(
        world
            .caller_response
            .as_ref()
            .map(|response| response.status),
        Some(200),
        "the first agent card fetch must succeed"
    );
    world
        .infra
        .as_ref()
        .expect("the gateway runs after the first agent card fetch")
        .mock
        .clear_requests()
        .await;
}

#[given("the surface has managed identity enabled")]
fn surface_has_managed_identity(world: &mut SurfaceWorld) {
    world
        .surface_config
        .managed_identity = true;
}

#[given("the surface has managed identity with strip raw metadata enabled")]
fn surface_has_managed_identity_strip_raw(world: &mut SurfaceWorld) {
    world
        .surface_config
        .managed_identity = true;
    world
        .surface_config
        .managed_identity_strip_raw = true;
}

#[given(expr = "the surface has a did:webvh managed identity with agentDNA {string}")]
fn surface_has_didwebvh_identity_with_agent_dna(
    world: &mut SurfaceWorld,
    agent_dna: String,
) {
    let identity = DidWebVhIdentityFixture::new("did:webvh:example.com:bdd-managed-agent").with_agent_dna(agent_dna);
    world
        .surface_config
        .didwebvh_identity = Some(identity);
}

#[given("the surface has an explicit inbound identity slot for MCP")]
fn surface_has_mcp_inbound_identity(world: &mut SurfaceWorld) {
    world
        .surface_config
        .mcp_inbound_identity = true;
}

#[given(expr = "the surface gives its managed agent the static DID {string}")]
fn surface_gives_managed_agent_static_did(
    world: &mut SurfaceWorld,
    did: String,
) {
    world
        .surface_config
        .protected_static_did = Some(did);
}

#[given("the surface has an explicit inbound identity slot for MCP with strip raw metadata enabled")]
fn surface_has_mcp_inbound_identity_strip_raw(world: &mut SurfaceWorld) {
    world
        .surface_config
        .mcp_inbound_identity = true;
    world
        .surface_config
        .mcp_inbound_identity_strip_raw = true;
}

#[given("the surface derives the inbound identity from a JWT claim")]
fn surface_derives_inbound_identity_from_jwt_claim(world: &mut SurfaceWorld) {
    world
        .surface_config
        .jwt_claim_inbound_identity = true;
}

#[given(expr = "the surface maps caller header {string} into the identity binding presentation")]
fn surface_maps_caller_header_into_the_identity_binding_presentation(
    world: &mut SurfaceWorld,
    header: String,
) {
    world
        .surface_config
        .identity_binding_header = Some(header);
}

#[given("the surface derives the inbound identity from the API key the caller presents")]
fn surface_derives_inbound_identity_from_presented_api_key(world: &mut SurfaceWorld) {
    world
        .surface_config
        .api_key_inbound_identity = true;
}

#[given(expr = "the surface injects custom metadata key {string} value {string} into {string}")]
fn surface_injects_custom_metadata(
    world: &mut SurfaceWorld,
    key: String,
    value: String,
    injection_target: String,
) {
    world
        .surface_config
        .custom_metadata = Some(crate::world::SurfaceCustomMetadataConfig { key, value, injection_target });
}

fn configure_mcp_surface_protocol(world: &mut SurfaceWorld) {
    world.surface_config.protocol = "mcp".to_string();
}

#[given(expr = "the {string} role is granted {string}")]
fn role_is_granted(
    world: &mut SurfaceWorld,
    role: String,
    feature: String,
) {
    world
        .surface_config
        .rbac_permissions
        .push((feature, role));
}

#[given("rbac.json is not valid JSON")]
fn rbac_json_is_not_valid_json(world: &mut SurfaceWorld) {
    world
        .surface_config
        .rbac_file_text = Some("{ not json".to_string());
    world
        .surface_config
        .keeps_gateway_log = true;
}

#[given("there is no rbac.json")]
fn there_is_no_rbac_json(world: &mut SurfaceWorld) {
    world
        .surface_config
        .keeps_gateway_log = true;
}

#[given(expr = "operator {string} has the {string} role")]
async fn operator_has_role(
    world: &mut SurfaceWorld,
    operator: String,
    role: String,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let gateway_port = world
        .infra
        .as_ref()
        .expect("scenario infra must exist")
        .gateway_port;
    let client = AdminApiClient::new(gateway_port, TEST_AUTH_TOKEN, &operator);
    client
        .bootstrap_test_session_with_role(&role)
        .await
        .expect("test-support auth login should succeed");
    world
        .operator_roles
        .insert(operator.clone(), role);
    world
        .operator_clients
        .insert(operator, client);
}

#[given("the VP Audit Log contains a policy decision")]
async fn vp_audit_log_contains_policy_decision(world: &mut SurfaceWorld) {
    named_mcp_surface_targeting_mock(world, "alpha".to_string(), "bravo".to_string());
    mcp_server_returns_tool_result(world, "bravo".to_string());
    surface_requires_source_auth(world, "JWT Bearer".to_string());
    mcp_surface_has_allow_all_request_policy(world);
    enable_every_audit_event(world).await;
    crate::steps::when::caller_invokes_mcp_tool_with_valid_token(
        world,
        "alice".to_string(),
        "schedule_meeting".to_string(),
    )
    .await;
    crate::steps::then::expect_vp_audit_record(world, "the setup request's policy decision", |event| {
        event["event"]
            .get("policy_decision")
            .is_some()
    })
    .await;
}

pub(crate) async fn enable_every_audit_event(world: &mut SurfaceWorld) {
    crate::steps::when::ensure_admin_session(world).await;
    world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .enable_every_audit_event()
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log must keep every audit event: {error:#}"));
}

/// A gateway that has not started yet keeps every audit event from its
/// stored settings; a running one is switched over through the Admin API.
#[given("the VP Audit Log keeps every audit event")]
async fn vp_audit_log_keeps_every_audit_event(world: &mut SurfaceWorld) {
    if crate::steps::when::gateway_is_running(world) {
        enable_every_audit_event(world).await;
    } else {
        world
            .surface_config
            .audit_log_keeps_every_event = true;
    }
}

/// `events` is a comma-separated list of audit event names.
#[given(expr = "the VP Audit Log keeps only audit events {string}")]
async fn vp_audit_log_keeps_only_audit_events(
    world: &mut SurfaceWorld,
    events: String,
) {
    let names: Vec<&str> = events
        .split(',')
        .map(str::trim)
        .collect();
    crate::steps::when::ensure_admin_session(world).await;
    world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .keep_only_audit_events(&names)
        .await
        .unwrap_or_else(|error| panic!("the VP Audit Log must keep only {names:?}: {error:#}"));
}

/// The live VP Audit Log of the running gateway: beside its logs when the
/// scenario configured a log directory, and under `_storage/audit` otherwise,
/// which the gateway resolves against the base folder it runs in. The rotated
/// files sit beside it as `delegation-audit.jsonl.<position>`, counting up
/// from `.1`.
fn vp_audit_log_path(world: &SurfaceWorld) -> std::path::PathBuf {
    let base = world
        .infra
        .as_ref()
        .expect("the gateway must be running before its VP Audit Log is reached")
        ._temp_dir
        .path();
    if world
        .surface_config
        .writes_log_directory
    {
        base.join("_storage/logs/delegation-audit.jsonl")
    } else {
        base.join("_storage/audit/delegation-audit.jsonl")
    }
}

fn rotated_vp_audit_log_path(
    world: &SurfaceWorld,
    position: usize,
) -> std::path::PathBuf {
    let live = vp_audit_log_path(world);
    live.with_file_name(format!("delegation-audit.jsonl.{position}"))
}

/// One credential injection as the VP Audit Log stores it: a single JSON line,
/// closed by its newline.
fn stored_credential_injection(trace_id: &str) -> String {
    format!(
        "{}\n",
        serde_json::json!({
            "timestamp": "2026-11-07T10:00:00Z",
            "event": "token_injected",
            "trace_id": trace_id,
            "provider_id": "calendar",
            "provider_name": "Calendar",
            "via_fabric": false,
        })
    )
}

fn write_rotated_vp_audit_log_file(
    world: &SurfaceWorld,
    position: usize,
    trace_id: &str,
) {
    let path = rotated_vp_audit_log_path(world, position);
    std::fs::write(&path, stored_credential_injection(trace_id))
        .unwrap_or_else(|error| panic!("rotated VP Audit Log file {} must be written: {error}", path.display()));
}

#[given(expr = "a rotated VP Audit Log file holds a credential injection with trace {string}")]
fn rotated_vp_audit_log_file_holds_a_credential_injection(
    world: &mut SurfaceWorld,
    trace_id: String,
) {
    write_rotated_vp_audit_log_file(world, 1, &trace_id);
}

/// Positions run consecutively while the history is whole, so leaving `.2` out
/// is what a crash during a rotation, or a file deleted beside the gateway,
/// leaves behind: the records it held are in no file a read can reach.
#[given("a rotated VP Audit Log file is missing from the middle of the history")]
fn rotated_vp_audit_log_file_is_missing_from_the_middle(world: &mut SurfaceWorld) {
    write_rotated_vp_audit_log_file(world, 1, "gap-oldest-trace");
    write_rotated_vp_audit_log_file(world, 3, "gap-newest-trace");
}

/// The half-written line an append interrupted by a crash or a power loss
/// leaves at the end of the live log.
#[given("the VP Audit Log holds a line that is not a record")]
fn vp_audit_log_holds_a_line_that_is_not_a_record(world: &mut SurfaceWorld) {
    use std::io::Write;

    let path = vp_audit_log_path(world);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap_or_else(|error| panic!("the VP Audit Log at {} must be open for appending: {error}", path.display()));
    file.write_all(b"{\"timestamp\":\"2026-11-07T10:00:00Z\",\"ev\n")
        .unwrap_or_else(|error| panic!("the half-written record must be appended: {error}"));
}

#[given(
    expr = "caller {string} with email {string} and name {string} has consented to and used a delegated credential"
)]
async fn caller_has_consented_to_and_used_a_delegated_credential(
    world: &mut SurfaceWorld,
    caller: String,
    email: String,
    name: String,
) {
    named_mcp_surface_targeting_mock(world, "alpha".to_string(), "bravo".to_string());
    mcp_server_returns_tool_result(world, "bravo".to_string());
    surface_requires_source_auth(world, "JWT Bearer".to_string());
    surface_has_mcp_inbound_identity(world);
    surface_requires_oauth_delegated_credentials(world, "calendar".to_string());
    world.caller_claims.insert(
        caller.clone(),
        serde_json::Map::from_iter([
            ("email".to_string(), serde_json::Value::String(email)),
            ("name".to_string(), serde_json::Value::String(name)),
        ]),
    );

    enable_every_audit_event(world).await;
    caller_has_started_oauth_consent(world, caller.clone(), "calendar".to_string()).await;
    oauth_provider_ready_to_exchange_code(world, "calendar".to_string()).await;
    caller_has_completed_oauth_consent(world, caller.clone(), "calendar".to_string()).await;
    caller_has_invoked_mcp_tool_with_valid_token_and_identity(world, caller, "schedule_meeting".to_string()).await;
    wait_for_audit_record_of_tool(world, "schedule_meeting").await;
}

#[given(expr = "an API-key delegated credential was injected for caller {string}")]
async fn api_key_delegated_credential_was_injected(
    world: &mut SurfaceWorld,
    caller: String,
) {
    named_mcp_surface_targeting_mock(world, "alpha".to_string(), "bravo".to_string());
    mcp_server_returns_tool_result(world, "bravo".to_string());
    surface_requires_source_auth(world, "JWT Bearer".to_string());
    surface_has_mcp_inbound_identity(world);
    surface_requires_api_key_delegated_credentials(world, "maps".to_string());
    configure_target_auth_secret(
        world,
        "bdd-target-auth-secret".to_string(),
        "bdd-target-auth-secret-value".to_string(),
        "x-target-api-key".to_string(),
    );

    enable_every_audit_event(world).await;
    caller_has_invoked_mcp_tool_with_valid_token_and_identity(world, caller, "lookup_place".to_string()).await;
    wait_for_audit_record_of_tool(world, "lookup_place").await;
}

/// Audit records reach the log shortly after the request that produced them,
/// so this reads the Credential Delegation Audit Log again until it holds a
/// record of a call to MCP tool `tool`, for up to five seconds.
async fn wait_for_audit_record_of_tool(
    world: &mut SurfaceWorld,
    tool: &str,
) {
    crate::steps::when::ensure_admin_session(world).await;
    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let mut last_body = None;
    for _ in 0..50 {
        let response = client
            .send_recorded_json::<serde_json::Value>(reqwest::Method::GET, "/v1/delegation-audit?page_size=100", None)
            .await
            .expect("audit setup read should return an HTTP response");
        let recorded = response.body["events"]
            .as_array()
            .is_some_and(|events| {
                events
                    .iter()
                    .any(|event| event["mcp_tool_name"] == tool)
            });
        if recorded {
            return;
        }
        last_body = Some(response.body);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the audit log holds no record of MCP tool {tool:?}; last response body: {last_body:?}");
}

#[given(expr = "MCP surface {string} targets MCP server {string}")]
fn named_mcp_surface_targeting_mock(
    world: &mut SurfaceWorld,
    surface_name: String,
    server_name: String,
) {
    world
        .actors
        .register_primary_target_with_kind(&server_name, TargetActorKind::McpServer);
    world.register_primary_collaborator(&server_name, TargetActorKind::McpServer);
    world
        .surface_config
        .surface_name = Some(surface_name.clone());
    let route = world
        .surface_config
        .route
        .clone();
    world
        .actors
        .register_surface_with_target(&surface_name, "mcp", Some(&route), Some(&server_name));
    world
        .actors
        .record_surface_id(&surface_name, "bdd-surface");
    configure_mcp_surface_protocol(world);
}

#[given(expr = "MCP server {string} is unreachable")]
fn mcp_server_is_unreachable(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    world
        .surface_config
        .override_target_url = Some("http://127.0.0.1:1".to_string());
}

#[given(expr = "REST API {string} exposes a Weather OpenAPI")]
fn rest_api_exposes_weather_openapi(
    world: &mut SurfaceWorld,
    rest_api_name: String,
) {
    world
        .actors
        .register_primary_target_with_kind(&rest_api_name, TargetActorKind::RestApi);
    world.register_primary_collaborator(&rest_api_name, TargetActorKind::RestApi);
    set_primary_target_response(world, serde_json::json!({"city": "Paris", "temperature": 20, "conditions": "Sunny"}));
}

#[given(
    expr = "MCP surface {string} exists for route {string} targeting an MCP proxy endpoint backed by REST API {string}"
)]
fn mcp_surface_targeting_mcp_proxy_backed_by_rest_api(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
    rest_api_name: String,
) {
    world
        .actors
        .register_primary_target_with_kind(&rest_api_name, TargetActorKind::RestApi);
    world.register_primary_collaborator(&rest_api_name, TargetActorKind::RestApi);
    world
        .surface_config
        .surface_name = Some(surface_name.clone());
    world.surface_config.route = route.clone();
    world
        .surface_config
        .registered_routes = vec![route.clone()];
    world
        .surface_config
        .mcp_proxy_target = Some(McpProxyTargetFixture::new(&rest_api_name).with_openapi_spec(WEATHER_OPENAPI_SPEC));
    world
        .actors
        .register_surface_with_target(&surface_name, "mcp", Some(&route), Some(&rest_api_name));
    world
        .actors
        .record_surface_id(&surface_name, "bdd-surface");
    configure_mcp_surface_protocol(world);
}

#[given(expr = "caller {string} has opened a Legacy SSE session")]
async fn caller_has_opened_a_legacy_sse_session(
    world: &mut SurfaceWorld,
    caller: String,
) {
    let route = world
        .surface_config
        .route
        .clone();
    crate::steps::when::open_legacy_sse_session_as(world, &caller, &route).await;
}

#[given(expr = "caller {string} has opened a Legacy SSE session on route {string}")]
async fn caller_has_opened_a_legacy_sse_session_on_route(
    world: &mut SurfaceWorld,
    caller: String,
    route: String,
) {
    crate::steps::when::open_legacy_sse_session_as(world, &caller, &route).await;
}

/// Creates a second MCP surface on `route` over the scenario's MCP proxy, with
/// its caller authentication. The route is registered before the gateway
/// starts, since it serves only the routes it started with.
#[given(expr = "MCP surface {string} also exists for route {string} over the same MCP proxy")]
async fn second_mcp_surface_over_the_same_mcp_proxy(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
) {
    let proxy_id = world
        .surface_config
        .mcp_proxy_target
        .as_ref()
        .expect("an MCP surface over an MCP proxy exists")
        .proxy_id
        .clone();
    world
        .surface_config
        .registered_routes
        .push(route.clone());
    world
        .actors
        .register_surface_with_target(&surface_name, "mcp", Some(&route), None);
    let mut payload = crate::steps::when::build_primary_target_surface_payload(world, &route).await;
    payload["name"] = serde_json::json!(surface_name);
    payload["target"]["endpoint"] = serde_json::json!(format!("proxy://{proxy_id}"));
    let access_point = payload["access_point"]
        .as_object_mut()
        .expect("surface payload must have an access_point object");
    access_point.remove("public");
    crate::steps::when::insert_caller_authentication(world, access_point);
    crate::steps::when::create_surface(world, payload).await;
    let response = world
        .admin_response
        .as_ref()
        .expect("admin_response must be set after surface setup");
    assert_eq!(
        response.status, 201,
        "surface setup should create surface {surface_name:?}, got status {} body {}",
        response.status, response.body
    );
    remember_named_surface_under_test_id(world, &surface_name);
}

#[given("a caller whose token names no principal has opened a Legacy SSE session")]
async fn caller_naming_no_principal_has_opened_a_legacy_sse_session(world: &mut SurfaceWorld) {
    let route = world
        .surface_config
        .route
        .clone();
    crate::steps::when::open_legacy_sse_session_naming_no_principal(world, &route).await;
}

#[given(expr = "the surface has a surface variant {string} that keeps every base setting")]
fn surface_has_inheriting_variant(
    world: &mut SurfaceWorld,
    alias: String,
) {
    world
        .surface_config
        .inheriting_variant_aliases
        .push(alias);
}

#[given(expr = "MCP server {string} publishes a tool catalog")]
fn mcp_server_publishes_tool_catalog(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response_for_actor(world, &server_name, mcp_tool_catalog_fixture());
}

#[given(expr = "MCP server {string} accepts messages without an answer")]
fn mcp_server_accepts_messages_without_an_answer(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response_for_actor(world, &server_name, MockResponse::accepted());
}

#[given(expr = "MCP server {string} compresses its tool catalog when asked")]
fn mcp_server_compresses_its_tool_catalog_when_asked(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    let mut response = MockResponse::json(mcp_tool_catalog_fixture());
    response.stream = MockStream::GzipWhenAsked;
    set_target_response_for_actor(world, &server_name, response);
}

#[given(expr = "MCP server {string} publishes its tool catalog as an event stream")]
fn mcp_server_publishes_its_tool_catalog_as_an_event_stream(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response_for_actor(
        world,
        &server_name,
        MockResponse::streamed(mcp_tool_catalog_fixture(), MockStream::Sse),
    );
}

fn mcp_tool_catalog_fixture() -> serde_json::Value {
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

fn set_mcp_server_identity_response(world: &mut SurfaceWorld) {
    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": "news results"}],
            "_meta": {
                "serverIdentity": {
                    "softwareInfo": { "name": "mcp-server", "version": "1.0" },
                    "cloudProvider": "local"
                }
            }
        }
    });
    set_primary_target_response(world, response);
}

fn set_mcp_schema_invalid_server_identity_response(world: &mut SurfaceWorld) {
    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": "news results"}],
            "_meta": {
                "serverIdentity": {
                    "softwareInfo": { "name": 42, "version": true },
                    "cloudProvider": 999
                }
            }
        }
    });
    set_primary_target_response(world, response);
}

#[given(expr = "MCP server {string} includes an agent-identity extension in responses")]
fn named_mcp_server_response_has_identity(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_mcp_server_identity_response(world);
}

#[given(expr = "MCP server {string} returns a schema-invalid serverIdentity payload")]
fn named_mcp_server_response_has_schema_invalid_identity(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_mcp_schema_invalid_server_identity_response(world);
}

#[given(
    expr = "A2A surface {string} has response policy {string} that allows inbound responses whose content-type is {string}"
)]
async fn surface_has_response_policy_allowing_content_type(
    world: &mut SurfaceWorld,
    surface_name: String,
    policy_name: String,
    allowed_content_type: String,
) {
    let policy_text = build_surface_response_content_type_policy(&allowed_content_type);

    let policy_fixture = PolicyDefinitionFixture {
        id: policy_name.clone(),
        description: policy_name.clone(),
        rego: policy_text.clone(),
    };

    add_bootstrapped_policy_to_surface(world, surface_name, policy_name, policy_fixture, true).await;
}

#[given(expr = "managed agent {string} response contains the agent-identity extension")]
async fn managed_agent_response_has_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "kind": "message",
            "messageId": "msg-001",
            "role": "agent",
            "parts": [{"kind": "text", "text": "response"}],
            "extensions": [AGENT_IDENTITY_URI],
            "metadata": {
                AGENT_IDENTITY_URI: {
                    "softwareInfo": { "name": "managed-agent", "version": "2.0" },
                    "cloudProvider": "local"
                }
            }
        }
    });
    set_managed_agent_message_response(world, response).await;
}

#[given(expr = "managed agent {string} responds without the agent-identity extension")]
async fn managed_agent_response_has_no_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "kind": "message",
            "messageId": "msg-001",
            "role": "agent",
            "parts": [{"kind": "text", "text": "response"}]
        }
    });
    set_managed_agent_message_response(world, response).await;
}

async fn set_managed_agent_message_response(
    world: &mut SurfaceWorld,
    response: serde_json::Value,
) {
    // Surfaces created through the admin API start the mock before this step.
    if let Some(infra) = world.infra.as_ref() {
        infra
            .mock
            .set_response(MockResponse::json(response.clone()))
            .await;
    }
    set_primary_target_response(world, response);
}

/// A v1.0 task event stream: submitted, working, an artifact, then completed
/// with `final_message` on its status when one is given.
fn streamed_task(final_message: Option<serde_json::Value>) -> MockResponse {
    let event = |result: serde_json::Value| serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result });
    let mut completed = serde_json::json!({ "state": "TASK_STATE_COMPLETED" });
    if let Some(message) = final_message {
        completed["message"] = message;
    }
    MockResponse::streamed(
        serde_json::json!([
            event(serde_json::json!({ "task": {
                "id": "bdd-task", "contextId": "bdd-context", "status": { "state": "TASK_STATE_SUBMITTED" }
            } })),
            event(serde_json::json!({ "statusUpdate": {
                "taskId": "bdd-task", "contextId": "bdd-context", "status": { "state": "TASK_STATE_WORKING" }
            } })),
            event(serde_json::json!({ "artifactUpdate": {
                "taskId": "bdd-task", "contextId": "bdd-context",
                "artifact": { "artifactId": "bdd-artifact", "parts": [{ "text": "draft" }] }
            } })),
            event(serde_json::json!({ "statusUpdate": {
                "taskId": "bdd-task", "contextId": "bdd-context", "status": completed
            } })),
        ]),
        MockStream::Events,
    )
}

#[given(expr = "managed agent {string} streams a task that completes")]
fn managed_agent_streams_a_task(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    set_primary_target_response(world, streamed_task(None));
}

#[given(expr = "managed agent {string} streams a task whose final status message claims its identity")]
fn managed_agent_streams_a_task_claiming_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let message = serde_json::json!({
        "messageId": "bdd-agent-message",
        "role": "ROLE_AGENT",
        "parts": [{ "text": "done" }],
        "extensions": [AGENT_IDENTITY_URI],
        "metadata": {
            AGENT_IDENTITY_URI: {
                "softwareInfo": { "name": "managed-agent", "version": "2.0" },
                "cloudProvider": "local"
            }
        }
    });
    set_primary_target_response(world, streamed_task(Some(message)));
}

#[given(
    expr = "managed agent {string} streams a task whose final status message declares its identity without the payload"
)]
fn managed_agent_streams_a_task_with_an_invalid_identity_claim(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let message = serde_json::json!({
        "messageId": "bdd-agent-message",
        "role": "ROLE_AGENT",
        "parts": [{ "text": "done" }],
        "extensions": [AGENT_IDENTITY_URI],
        "metadata": {}
    });
    set_primary_target_response(world, streamed_task(Some(message)));
}

#[given(expr = "managed agent {string} streams the error {string}")]
fn managed_agent_streams_an_error(
    world: &mut SurfaceWorld,
    agent_name: String,
    message: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let error = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32001, "message": message } });
    set_primary_target_response(world, MockResponse::streamed(serde_json::json!([error]), MockStream::Events));
}

#[given(expr = "managed agent {string} publishes the agent-identity extension on its agent card")]
fn managed_agent_publishes_agent_card_with_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let agent_card = serde_json::json!({
        "name": "test-agent",
        "url": "http://mock.local",
        "version": "1.0.0",
        "capabilities": {
            "extensions": [
                {
                    "uri": AGENT_IDENTITY_URI,
                    "params": {
                        "softwareInfo": { "name": "managed-agent", "version": "2.0" },
                        "cloudProvider": "local"
                    }
                }
            ]
        }
    });
    set_primary_target_response(world, agent_card);
}

#[given(expr = "managed agent {string} publishes an agent card without the agent-identity extension")]
fn managed_agent_publishes_agent_card_without_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let agent_card = serde_json::json!({
        "name": "test-agent",
        "url": "http://mock.local",
        "version": "1.0.0",
        "capabilities": {"streaming": false}
    });
    set_primary_target_response(world, agent_card);
}

#[given(
    expr = "managed agent {string} publishes an agent card whose identity credential names a different DID than its presentation"
)]
fn managed_agent_publishes_agent_card_with_mismatched_credential(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let presentation = serde_json::json!({
        "holder": "did:key:z6MkPresentationHolder",
        "verifiableCredential": {"credentialSubject": {"id": "did:key:z6MkPresentationHolder"}}
    });
    let agent_card = serde_json::json!({
        "name": "test-agent",
        "url": "http://mock.local",
        "version": "1.0.0",
        "capabilities": {
            "extensions": [{
                "uri": AGENT_IDENTITY_CREDENTIAL_URI,
                "params": {
                    "did": "did:key:z6MkClaimedAgent",
                    "verifiablePresentation": presentation.to_string()
                }
            }]
        }
    });
    set_primary_target_response(world, agent_card);
}

fn build_mcp_initialize_fixture(id: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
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

fn build_mcp_tools_call_fixture(id: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [
                { "type": "text", "text": "tool output" }
            ],
            "isError": false
        }
    })
}

#[given(expr = "MCP server {string} supports initialization")]
fn mcp_server_supports_initialization(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response_for_actor(world, &server_name, build_mcp_initialize_fixture(serde_json::json!(1)));
}

#[given(expr = "MCP server {string} streams its tool results as gzip-compressed events even when not asked")]
fn mcp_server_streams_gzip_compressed_tool_results(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    let event = build_mcp_tools_call_fixture(serde_json::json!(1));
    set_target_response_for_actor(world, &server_name, gzip_compressed_events(&event));
}

/// One SSE `message` event carrying `event`, gzip-compressed, labelled
/// `text/event-stream` with `Content-Encoding: gzip`.
fn gzip_compressed_events(event: &serde_json::Value) -> MockResponse {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(format!("event: message\ndata: {event}\n\n").as_bytes())
        .unwrap();
    let compressed = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, encoder.finish().unwrap());
    let mut response = MockResponse::streamed(serde_json::Value::String(compressed), MockStream::Bytes);
    response
        .headers
        .insert("content-encoding".to_string(), "gzip".to_string());
    response
}

#[given(regex = r#"^MCP server \"([^\"]+)\" compresses its tool results (when asked|even when not asked)$"#)]
fn mcp_server_compresses_its_tool_results(
    world: &mut SurfaceWorld,
    server_name: String,
    when: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    let mut response = MockResponse::json(build_mcp_tools_call_fixture(serde_json::json!(1)));
    response.stream = gzip_stream(&when);
    set_target_response_for_actor(world, &server_name, response);
}

#[given(expr = "managed agent {string} streams gzip-compressed events even when not asked")]
fn managed_agent_streams_gzip_compressed_events(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let event = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {
        "kind": "message", "messageId": "msg-gzip-stream", "role": "agent",
        "parts": [{"kind": "text", "text": "a compressed event"}]
    }});
    set_target_response_for_actor(world, &agent_name, gzip_compressed_events(&event));
}

/// The gzip mock for "when asked" (only when the request accepts gzip) or
/// "even when not asked" (always).
fn gzip_stream(when: &str) -> MockStream {
    if when == "when asked" {
        MockStream::GzipWhenAsked
    } else {
        MockStream::Gzip
    }
}

#[given(expr = "MCP server {string} supports tool invocation")]
#[given(expr = "MCP server {string} returns a tool result without serverIdentity")]
fn mcp_server_returns_tool_result(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .expect_target_kind(&server_name, TargetActorKind::McpServer);
    set_target_response_for_actor(world, &server_name, build_mcp_tools_call_fixture(serde_json::json!(1)));
}

#[given(expr = "the surface requires delegated credentials from OAuth provider {string}")]
pub(crate) fn surface_requires_oauth_delegated_credentials(
    world: &mut SurfaceWorld,
    provider: String,
) {
    world
        .surface_config
        .credential_delegation = Some(SurfaceCredentialDelegationConfig {
        provider_id: provider,
        record_id: None,
        tenant_id: None,
        provider_kind: CredentialProviderKind::OAuth2AuthorizationCode,
        required_tool: None,
        inject_as: DelegatedCredentialInjection::BearerHeader,
        scopes: vec!["calendar.read".to_string(), "calendar.write".to_string()],
    });
}

/// The provider keeps `provider` as its `provider_id` slug and name, and
/// takes a record id of its own, so its id and slug differ.
#[given(expr = "OAuth provider {string} belongs to tenant {string}")]
fn oauth_provider_belongs_to_tenant(
    world: &mut SurfaceWorld,
    provider: String,
    tenant: String,
) {
    let delegation = delegation_config_mut(world);
    assert_eq!(delegation.provider_id, provider, "the surface's delegated provider");
    delegation.record_id = Some(format!("{provider}-of-{tenant}"));
    delegation.tenant_id = Some(tenant);
}

#[given(expr = "the surface requires delegated credentials from OAuth provider {string} only for MCP tool {string}")]
fn surface_requires_oauth_delegated_credentials_for_tool(
    world: &mut SurfaceWorld,
    provider: String,
    tool: String,
) {
    surface_requires_oauth_delegated_credentials(world, provider);
    delegation_config_mut(world).required_tool = Some(tool);
}

#[given(expr = "the surface requires delegated credentials from API-key provider {string}")]
fn surface_requires_api_key_delegated_credentials(
    world: &mut SurfaceWorld,
    provider: String,
) {
    world
        .surface_config
        .credential_delegation = Some(SurfaceCredentialDelegationConfig {
        provider_id: provider.clone(),
        record_id: None,
        tenant_id: None,
        provider_kind: CredentialProviderKind::ApiKey {
            secret_id: format!("bdd-{provider}-api-key"),
            secret_value: "bdd-delegated-api-key".to_string(),
        },
        required_tool: None,
        inject_as: DelegatedCredentialInjection::BearerHeader,
        scopes: Vec::new(),
    });
}

#[given(
    expr = "the surface requires delegated credentials from credential provider {string}, which the gateway does not have"
)]
fn surface_requires_delegated_credentials_from_an_unknown_provider(
    world: &mut SurfaceWorld,
    provider: String,
) {
    world
        .surface_config
        .credential_delegation = Some(SurfaceCredentialDelegationConfig {
        provider_id: provider,
        record_id: None,
        tenant_id: None,
        provider_kind: CredentialProviderKind::Unknown,
        required_tool: None,
        inject_as: DelegatedCredentialInjection::BearerHeader,
        scopes: Vec::new(),
    });
}

#[given(expr = "the surface injects delegated credentials from OAuth provider {string} as header {string}")]
fn surface_injects_delegated_credentials_as_header(
    world: &mut SurfaceWorld,
    _provider: String,
    header: String,
) {
    delegation_config_mut(world).inject_as = DelegatedCredentialInjection::CustomHeader {
        name: header,
        format: "Bearer {value}".to_string(),
    };
}

#[given(expr = "the surface injects delegated credentials from OAuth provider {string} into MCP metadata key {string}")]
#[given(
    expr = "the surface injects delegated credentials from API-key provider {string} into MCP metadata key {string}"
)]
fn surface_injects_delegated_credentials_into_meta(
    world: &mut SurfaceWorld,
    _provider: String,
    field: String,
) {
    delegation_config_mut(world).inject_as = DelegatedCredentialInjection::Meta { field };
}

#[given(expr = "the surface mirrors every request to MCP server {string}")]
fn surface_mirrors_every_request_to_mcp_server(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    world
        .actors
        .register_target_with_key(&server_name, TargetActorKind::McpServer, MIRROR_COLLABORATOR_KEY);
    world.register_collaborator(MIRROR_COLLABORATOR_KEY, &server_name, TargetActorKind::McpServer);
}

#[given(expr = "the surface admits {int} request(s) per minute")]
fn surface_admits_requests_per_minute(
    world: &mut SurfaceWorld,
    requests: u32,
) {
    world
        .surface_config
        .rate_limit_per_minute = Some(requests);
}

#[given("the surface rate limit is reached")]
async fn surface_rate_limit_is_reached(world: &mut SurfaceWorld) {
    let admitted = world
        .surface_config
        .rate_limit_per_minute
        .expect("the surface rate limit must be configured before it can be reached");
    for request in 1..=admitted {
        crate::steps::when::send_request_and_record(world, vec![]).await;
        let response = world
            .caller_response
            .as_ref()
            .expect("the admitted request has a response");
        assert!(
            (200..300).contains(&response.status),
            "expected admitted request {request} of {admitted} to succeed, got status {} with body {}",
            response.status,
            response.body
        );
    }
}

#[given(
    expr = "the surface publishes protected resource metadata naming authorization server {string} and scope {string}"
)]
fn surface_publishes_protected_resource_metadata(
    world: &mut SurfaceWorld,
    authorization_server: String,
    scope: String,
) {
    world
        .surface_config
        .protected_resource = Some(ProtectedResourceFixture {
        authorization_server,
        scopes: vec![scope],
    });
}

#[given(expr = "the surface accepts JWT audience {string}")]
fn surface_accepts_jwt_audience(
    world: &mut SurfaceWorld,
    audience: String,
) {
    match world
        .surface_config
        .source_auth
        .as_mut()
        .expect("JWT source authentication must be configured before setting audiences")
    {
        SurfaceSourceAuthConfig::JwtBearer(config) => config.audiences = vec![audience],
        _ => panic!("JWT source authentication must be configured before setting audiences"),
    }
}

/// The JWT Bearer method checks the `client_id` a token was issued to, as for
/// an identity provider whose tokens carry no audience.
#[given(expr = "the surface accepts JWT Bearer tokens issued to client {string}")]
fn surface_accepts_jwt_bearer_tokens_issued_to_client(
    world: &mut SurfaceWorld,
    client: String,
) {
    match world
        .surface_config
        .source_auth
        .as_mut()
        .expect("JWT source authentication must be configured before naming its clients")
    {
        SurfaceSourceAuthConfig::JwtBearer(config) => {
            config.audiences = vec![client];
            config.audience_claim = Some("client_id".to_string());
        }
        _ => panic!("JWT source authentication must be configured before naming its clients"),
    }
}

#[given(expr = "the surface has an explicit inbound identity slot for MCP requiring selected identity field {string}")]
fn surface_has_inbound_identity_requiring_selected_field(
    world: &mut SurfaceWorld,
    field: String,
) {
    world
        .surface_config
        .mcp_inbound_identity = true;
    world
        .surface_config
        .required_mcp_identity_field = Some(field.clone());
    world
        .surface_config
        .constrained_mcp_identity_field = Some(field);
}

#[given(expr = "caller {string} has no delegated credentials for OAuth provider {string}")]
fn caller_has_no_delegated_credentials(
    _world: &mut SurfaceWorld,
    _caller: String,
    _provider: String,
) {
}

#[given(expr = "an operator has deactivated OAuth provider {string}")]
async fn operator_has_deactivated_oauth_provider(
    world: &mut SurfaceWorld,
    provider: String,
) {
    crate::steps::when::set_oauth_provider_active(world, &provider, false).await;
}

#[given(expr = "an operator has activated OAuth provider {string} again")]
async fn operator_has_activated_oauth_provider_again(
    world: &mut SurfaceWorld,
    provider: String,
) {
    crate::steps::when::set_oauth_provider_active(world, &provider, true).await;
}

#[given(expr = "OAuth provider {string} is ready to exchange an authorization code for delegated credentials")]
async fn oauth_provider_ready_to_exchange_code(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let oauth = world
        .infra
        .as_ref()
        .and_then(|infra| {
            infra
                .replacement_mock
                .as_ref()
        })
        .expect("OAuth provider mock must be running");
    oauth
        .set_response(MockResponse::json(serde_json::json!({
            "access_token": "bdd-delegated-access-token",
            "refresh_token": "bdd-delegated-refresh-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "calendar.read calendar.write"
        })))
        .await;
}

#[given(expr = "OAuth provider {string} records authorization response issuer {string}")]
fn oauth_provider_records_authorization_response_issuer(
    world: &mut SurfaceWorld,
    provider: String,
    issuer: String,
) {
    let delegated = world
        .surface_config
        .credential_delegation
        .as_ref()
        .map(|delegation| {
            delegation
                .provider_id
                .as_str()
        });
    assert_eq!(
        delegated,
        Some(provider.as_str()),
        "an authorization response issuer is recorded only on the surface's own OAuth provider"
    );
    world
        .surface_config
        .oauth_authorization_response_issuer = Some(issuer);
}

#[given(expr = "OAuth provider {string} has a callback path ending in the id the gateway gave it")]
fn oauth_provider_callback_path_ends_in_its_id(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let delegated = world
        .surface_config
        .credential_delegation
        .as_ref()
        .map(|delegation| {
            delegation
                .provider_id
                .as_str()
        });
    assert_eq!(
        delegated,
        Some(provider.as_str()),
        "only the surface's own OAuth provider is stored with a callback path ending in its id"
    );
    world
        .surface_config
        .oauth_callback_path_ends_in_record_id = true;
}

#[given(expr = "the gateway has OAuth provider {string}")]
fn gateway_has_oauth_provider(
    world: &mut SurfaceWorld,
    provider: String,
) {
    world
        .surface_config
        .additional_oauth_providers
        .push(provider);
}

#[given(expr = "caller {string} has confirmed the consent start page for provider {string}")]
async fn caller_has_confirmed_consent_start_page(
    world: &mut SurfaceWorld,
    _caller: String,
    provider: String,
) {
    let (state, _cookie) = crate::steps::when::confirm_consent_start_page(world, &provider).await;
    world.oauth_confirmed_state = Some(state);
}

#[given(expr = "caller {string} has been asked to complete OAuth consent for provider {string}")]
async fn caller_has_been_asked_to_complete_oauth_consent(
    world: &mut SurfaceWorld,
    caller: String,
    provider: String,
) {
    caller_has_started_oauth_consent(world, caller, provider).await;
}

#[given(expr = "caller {string} has completed OAuth consent for provider {string}")]
async fn caller_has_completed_oauth_consent(
    world: &mut SurfaceWorld,
    _caller: String,
    provider: String,
) {
    crate::steps::when::oauth_provider_redirects_back_with_valid_code(world, provider).await;
}

#[given(expr = "caller {string} has invoked MCP tool {string} with a valid token")]
async fn caller_has_invoked_mcp_tool_with_valid_token(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
) {
    crate::steps::when::caller_invokes_mcp_tool_with_valid_token(world, caller, tool_name).await;
}

#[given(expr = "caller {string} has invoked MCP tool {string} with a valid token and caller Agent identity {string}")]
async fn caller_has_invoked_mcp_tool_with_valid_token_and_agent_identity(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
    identity: String,
) {
    crate::steps::when::caller_invokes_mcp_tool_with_valid_token_and_identity_field(
        world,
        caller,
        tool_name,
        "softwareInfo.name".to_string(),
        identity,
    )
    .await;
}

#[given(expr = "caller {string} has invoked MCP tool {string} with a valid token and a valid inbound identity payload")]
async fn caller_has_invoked_mcp_tool_with_valid_token_and_identity(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
) {
    crate::steps::when::caller_invokes_mcp_tool_with_valid_token_and_identity(world, caller, tool_name).await;
}

#[given(expr = "caller {string} has started OAuth consent for provider {string}")]
async fn caller_has_started_oauth_consent(
    world: &mut SurfaceWorld,
    caller: String,
    _provider: String,
) {
    if world
        .surface_config
        .mcp_inbound_identity
    {
        crate::steps::when::caller_invokes_mcp_tool_with_valid_token_and_identity(
            world,
            caller,
            "schedule_meeting".to_string(),
        )
        .await;
    } else {
        crate::steps::when::caller_invokes_mcp_tool_with_valid_token(world, caller, "schedule_meeting".to_string())
            .await;
    }
}

#[given("the caller's delegated credentials have expired")]
fn caller_delegated_credentials_have_expired(world: &mut SurfaceWorld) {
    expire_delegation_tokens(world);
}

#[given(expr = "OAuth provider {string} limits a consent to {int} seconds")]
fn oauth_provider_limits_a_consent(
    world: &mut SurfaceWorld,
    provider: String,
    seconds: u64,
) {
    assert_eq!(
        delegation_config_mut(world).provider_id,
        provider,
        "a consent time limit is set only on the surface's own OAuth provider"
    );
    world
        .surface_config
        .oauth_max_consent_age_secs = Some(seconds);
}

/// `[credential_policy]` is read when the gateway starts, so a scenario sets
/// the gateway's own consent time limits before anything starts it.
#[given(expr = "the gateway limits a consent to {int} seconds by default")]
fn gateway_limits_a_consent_by_default(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    assert!(!crate::steps::when::gateway_is_running(world), "the gateway reads its consent limits when it starts");
    world
        .surface_config
        .default_max_consent_age_secs = Some(seconds);
}

#[given(expr = "the gateway lets no consent last longer than {int} seconds")]
fn gateway_lets_no_consent_last_longer(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    assert!(!crate::steps::when::gateway_is_running(world), "the gateway reads its consent limits when it starts");
    world
        .surface_config
        .max_consent_age_ceiling_secs = Some(seconds);
}

#[given(expr = "the operator has changed the consent time limit of OAuth provider {string} to {int} seconds")]
async fn operator_has_changed_the_providers_consent_limit(
    world: &mut SurfaceWorld,
    provider: String,
    seconds: u64,
) {
    crate::steps::when::change_provider_consent_limit(world, &provider, seconds).await;
}

/// An operator has set the limit of the surface's one binding, through the
/// admin API, after the surface was stored: a consent already given through
/// the binding keeps the end it was stored with.
#[given(expr = "the operator has limited a consent used through the surface's binding to {int} seconds")]
async fn operator_has_limited_the_surfaces_binding(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    let saved = crate::steps::when::limit_the_surfaces_binding(world, seconds).await;
    assert_eq!(saved.status, 200, "limiting the surface's binding: {}", saved.body);
}

/// An operator has limited the one stored consent to `seconds` after it was
/// given, through the admin API.
#[given(expr = "the operator has limited the caller's consent to {int} seconds")]
async fn operator_has_limited_the_callers_consent(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    crate::steps::when::limit_the_callers_consent(world, seconds).await;
    let response = world
        .admin_response
        .as_ref()
        .expect("limiting a consent records the admin API's answer");
    assert_eq!(response.status, 200, "limiting the caller's consent: {}", response.body);
}

#[given(expr = "the caller's consent was given {int} seconds ago")]
fn callers_consent_was_given_seconds_ago(
    world: &mut SurfaceWorld,
    seconds: i64,
) {
    move_the_callers_consent(world, chrono::Duration::seconds(-seconds));
}

/// A consent time ahead of the gateway's clock, as a node whose clock runs
/// ahead writes one.
#[given(expr = "the caller's consent is dated {int} seconds ahead of the gateway's clock")]
fn callers_consent_is_dated_ahead_of_the_clock(
    world: &mut SurfaceWorld,
    seconds: i64,
) {
    move_the_callers_consent(world, chrono::Duration::seconds(seconds));
}

/// The delegation vault is read when the gateway starts, so a scenario stores
/// the consent before anything starts it.
#[given(expr = "the delegation vault already holds a consent to OAuth provider {string} given {int} seconds ago")]
fn vault_already_holds_a_consent(
    world: &mut SurfaceWorld,
    provider: String,
    seconds: i64,
) {
    assert!(!crate::steps::when::gateway_is_running(world), "the consent is stored before the gateway starts");
    assert!(
        world
            .surface_config
            .credential_delegation
            .as_ref()
            .is_some_and(|delegation| delegation.provider_id == provider),
        "the surface must require delegated credentials from OAuth provider {provider:?} first"
    );
    world
        .surface_config
        .stored_consent_age_secs = Some(seconds);
}

/// Moves the consent of the delegated credential the gateway holds by `by`,
/// back in time when negative: the time it was given, and its end when it has
/// one. The vault is read from disk on every request, so the gateway sees the
/// moved consent without a restart.
fn move_the_callers_consent(
    world: &mut SurfaceWorld,
    by: chrono::Duration,
) {
    let vault_dir = world
        .infra
        .as_ref()
        .expect("the gateway must hold a delegated credential before its consent can age")
        ._temp_dir
        .path()
        .join("_storage/delegation_vault");
    let moved = |token: &serde_json::Value, field: &str| {
        token[field]
            .as_str()
            .map(|time| {
                let time = chrono::DateTime::parse_from_rfc3339(time).expect("a stored time is RFC 3339");
                serde_json::json!((time + by).to_rfc3339())
            })
    };
    let mut aged = 0;
    for entry in std::fs::read_dir(&vault_dir).expect("read the delegation vault directory") {
        let path = entry
            .expect("delegation vault entry")
            .path();
        if path
            .extension()
            .and_then(|extension| extension.to_str())
            != Some("json")
        {
            continue;
        }
        let mut token: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read a stored delegated credential"))
                .expect("a stored delegated credential is JSON");
        token["consent_granted_at"] = moved(&token, "consent_granted_at").expect("a stored consent time");
        if let Some(end) = moved(&token, "consent_expires_at") {
            token["consent_expires_at"] = end;
        }
        std::fs::write(&path, serde_json::to_string_pretty(&token).unwrap()).expect("write the moved consent");
        aged += 1;
    }
    assert_eq!(aged, 1, "the gateway must hold exactly one delegated credential");
}

#[given(expr = "OAuth provider {string} is ready to refresh delegated credentials")]
async fn oauth_provider_ready_to_refresh(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    oauth_provider_ready_to_exchange_code(world, _provider).await;
}

#[given(expr = "OAuth provider {string} rejects delegated credential refresh")]
async fn oauth_provider_rejects_refresh(
    world: &mut SurfaceWorld,
    _provider: String,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let oauth = world
        .infra
        .as_ref()
        .and_then(|infra| {
            infra
                .replacement_mock
                .as_ref()
        })
        .expect("OAuth provider mock must be running");
    oauth
        .set_response(MockResponse {
            status: 400,
            headers: std::collections::HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            body: serde_json::json!({"error": "invalid_grant"}),
            stream: crate::bdd_support::mock_server::MockStream::None,
        })
        .await;
}

#[given(expr = "caller {string} has completed an earlier MCP tool call using those delegated credentials")]
async fn caller_completed_earlier_tool_call(
    world: &mut SurfaceWorld,
    caller: String,
) {
    crate::steps::when::caller_invokes_mcp_tool_with_valid_token(world, caller, "schedule_meeting".to_string()).await;
}

#[given(expr = "the caller has invoked MCP tool {string} with inbound identity field {string} set to {string}")]
async fn caller_has_invoked_mcp_tool_with_inbound_identity_field(
    world: &mut SurfaceWorld,
    tool_name: String,
    field: String,
    value: String,
) {
    crate::steps::when::caller_invokes_mcp_tool_with_identity_field(world, tool_name, field, value).await;
}

#[given(expr = "the caller has invoked MCP tool {string} with a valid inbound identity payload")]
async fn caller_has_invoked_mcp_tool_with_valid_inbound_identity(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    crate::steps::when::invoke_mcp_tool_with_identity_region(world, &tool_name, "eu-west-1").await;
}

#[given(expr = "the operator has created an MCP onboarding endpoint")]
fn operator_has_created_mcp_onboarding_endpoint(world: &mut SurfaceWorld) {
    world.surface_config.protocol = "mcp".to_string();
}

#[given(expr = "the operator has captured an MCP identity schema with field {string}")]
fn operator_has_captured_mcp_identity_schema_with_field(
    world: &mut SurfaceWorld,
    field: String,
) {
    world.captured_mcp_identity_schema = Some(mcp_identity_schema_with_field(&field, false));
}

#[given(expr = "the operator selects identity field {string} in the captured schema")]
fn operator_selects_identity_field_in_captured_schema(
    world: &mut SurfaceWorld,
    field: String,
) {
    let schema = world
        .captured_mcp_identity_schema
        .as_mut()
        .expect("captured MCP identity schema must exist before selecting a field");
    select_identity_schema_field(schema, &field);
}

#[given(expr = "MCP surface {string} uses the selected captured schema for inbound identity")]
fn mcp_surface_uses_selected_captured_schema_for_inbound_identity(
    world: &mut SurfaceWorld,
    _surface: String,
) {
    let schema = world
        .captured_mcp_identity_schema
        .clone()
        .expect("captured MCP identity schema must exist before configuring inbound identity");
    world
        .surface_config
        .mcp_inbound_identity = true;
    world
        .surface_config
        .mcp_identity_payload_schema = Some(schema);
}

fn delegation_config_mut(world: &mut SurfaceWorld) -> &mut SurfaceCredentialDelegationConfig {
    world
        .surface_config
        .credential_delegation
        .as_mut()
        .expect("surface delegated credential requirement must be configured")
}

fn expire_delegation_tokens(world: &SurfaceWorld) {
    let storage_dir = world
        .infra
        .as_ref()
        .expect("gateway must be running")
        ._temp_dir
        .path()
        .join("_storage/delegation_vault");
    for entry in std::fs::read_dir(&storage_dir).expect("read delegation vault directory") {
        let path = entry
            .expect("delegation vault entry")
            .path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            != Some("json")
        {
            continue;
        }
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read delegation token fixture"))
                .expect("delegation token should be JSON");
        value["expires_at"] = serde_json::json!((chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339());
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).expect("write expired delegation token");
    }
}

#[given(expr = "gateway {string}")]
fn a_gateway(
    world: &mut SurfaceWorld,
    gateway_name: String,
) {
    let (inbound_port, reserved_inbound_port) = reserve_free_port(&format!("gateway-{gateway_name}-inbound"));
    world
        .runtimes
        .reserved_ports
        .insert(inbound_port, reserved_inbound_port);

    let gateway_fixture = GatewayBootstrapFixture {
        key: gateway_name.clone(),
        gateway_port: inbound_port,
        outbound_listener_port: None,
        root_dir: Some(
            world
                .temp_dir
                .path()
                .join(&gateway_name),
        ),
        log_level: if world.debug {
            Some(Level::Debug)
        } else {
            Some(Level::Info)
        },
        policy_opa_entry: None,
        policy_definition_id: None,
        terms_enabled: false,
        affinidi_terms_url: None,
        settings: None,
        identity_route_key: "api".to_string(),
        bootstrap_surfaces: vec![],
        agent_surfaces: HashMap::new(),
        secrets: HashMap::new(),
        policies: HashMap::new(),
        jwt_strategies: HashMap::new(),
        api_key_providers: HashMap::new(),
        credential_providers: HashMap::new(),
        mcp_proxies: HashMap::new(),
        a2a_proxies: HashMap::new(),
    };
    world
        .actors
        .put_gateway_instance(GatewayInstanceActor {
            key: gateway_name.clone(),
            index: 0,
            fixture: Some(gateway_fixture),
        });
}

#[given(expr = "gateway {string} with outbound listener")]
fn a_gateway_with_outbound_listener(
    world: &mut SurfaceWorld,
    gateway_name: String,
) {
    let (inbound_port, reserved_inbound_port) = reserve_free_port(&format!("gateway-{gateway_name}-inbound"));
    let (outbound_port, reserved_outbound_port) = reserve_free_port(&format!("gateway-{gateway_name}-outbound"));
    world
        .runtimes
        .reserved_ports
        .insert(inbound_port, reserved_inbound_port);
    world
        .runtimes
        .reserved_ports
        .insert(outbound_port, reserved_outbound_port);

    let gateway_fixture = GatewayBootstrapFixture {
        key: gateway_name.clone(),
        gateway_port: inbound_port,
        outbound_listener_port: Some(outbound_port),
        root_dir: Some(
            world
                .temp_dir
                .path()
                .join(&gateway_name),
        ),
        log_level: if world.debug {
            Some(Level::Debug)
        } else {
            Some(Level::Info)
        },
        policy_opa_entry: None,
        policy_definition_id: None,
        terms_enabled: false,
        affinidi_terms_url: None,
        settings: None,
        identity_route_key: "api".to_string(),
        bootstrap_surfaces: vec![],
        agent_surfaces: HashMap::new(),
        secrets: HashMap::new(),
        policies: HashMap::new(),
        jwt_strategies: HashMap::new(),
        api_key_providers: HashMap::new(),
        credential_providers: HashMap::new(),
        mcp_proxies: HashMap::new(),
        a2a_proxies: HashMap::new(),
    };
    world
        .actors
        .put_gateway_instance(GatewayInstanceActor {
            key: gateway_name.clone(),
            index: 0,
            fixture: Some(gateway_fixture),
        });
}

fn a_managed_agent(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let (port, reserved_port) = reserve_free_port(&format!("managed-agent-{agent_name}"));
    world
        .runtimes
        .reserved_ports
        .insert(port, reserved_port);

    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": "agent-ok",
        "agent_type": "managed",
        "agent_key": agent_name,
    });

    let mock_agent_spec = MockAgentFixture {
        key: agent_name.clone(),
        port,
        forwarding_address: None,
        log_path: world
            .temp_dir
            .path()
            .join(&agent_name),
        response: MockResponse::json(response.clone()),
        debug: world.debug,
    };

    world
        .actors
        .put_target(TargetActor {
            key: agent_name.clone(),
            kind: TargetActorKind::ManagedAgent,
            collaborator_key: agent_name.clone(),
            fixture: Some(mock_agent_spec),
        });
}

#[given(expr = "external agent {string}")]
fn an_external_agent(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let (port, reserved_port) = reserve_free_port(&format!("external-agent-{agent_name}"));
    world
        .runtimes
        .reserved_ports
        .insert(port, reserved_port);

    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": "agent-ok",
        "agent_type": "external",
        "agent_key": agent_name,
    });

    let mock_agent_spec = MockAgentFixture {
        key: agent_name.clone(),
        port,
        forwarding_address: None,
        log_path: world
            .temp_dir
            .path()
            .join(&agent_name),
        response: MockResponse::json(response.clone()),
        debug: world.debug,
    };

    world
        .actors
        .put_target(TargetActor {
            key: agent_name.clone(),
            kind: TargetActorKind::ExternalAgent,
            collaborator_key: agent_name.clone(),
            fixture: Some(mock_agent_spec),
        });
}

#[given(expr = "gateway {string} has surface {string} targeting A2A Server agent {string}")]
async fn gateway_has_bootstrapped_surface_targets_a2a_server_agent(
    world: &mut SurfaceWorld,
    gateway_name: String,
    surface_name: String,
    agent_name: String,
) {
    if world
        .actors
        .target_mut(&agent_name)
        .is_none()
    {
        a_managed_agent(world, agent_name.clone());
    }

    // Implementation for this step
    let gateway_port = world
        .actors
        .gateway_instance_mut(&gateway_name)
        .expect("gateway must be defined before configuring a surface")
        .fixture
        .as_ref()
        .expect("gateway fixture must exist before configuring a surface")
        .gateway_port;

    let agent = world
        .actors
        .target_mut(&agent_name)
        .expect("agent must be defined before configuring a surface");

    let agent_address = format!(
        "http://localhost:{}",
        agent
            .fixture
            .as_ref()
            .expect("agent fixture must exist")
            .port
    );

    let surface_fixture = AgentSurfaceFixture {
        surface_id: surface_name.clone(),
        name: surface_name.clone(),
        description: format!("BDD surface {} for gateway {}", surface_name, gateway_name),
        status: "active".to_string(),
        access_point: AccessPointFixture {
            listen_address: format!("http://localhost:{}", gateway_port),
            protocol: "a2a".to_string(),
            ..Default::default()
        },
        target: TargetFixture {
            endpoint: agent_address,
            ..Default::default()
        },
        ..Default::default()
    };

    world
        .actors
        .put_surface(SurfaceActor {
            key: surface_name.clone(),
            protocol: "a2a".to_string(),
            gateway_binding: Some(gateway_name.clone()),
            bootstrapped: true,
            target_name: Some(agent_name.clone()),
            ..Default::default()
        });

    world
        .actors
        .gateway_instance_mut(&gateway_name)
        .expect("gateway must be defined before configuring a surface")
        .fixture
        .as_mut()
        .expect("gateway fixture must exist before configuring a surface")
        .agent_surfaces
        .insert(surface_name.clone(), surface_fixture);
}

#[given(expr = "surface {string} uses path {string}")]
fn surface_uses_path(
    world: &mut SurfaceWorld,
    surface_name: String,
    path: String,
) {
    let surface_actor = world
        .actors
        .surface(&surface_name)
        .expect("Surface must be defined");
    let gateway_name = if surface_actor.bootstrapped {
        let gateway_name = surface_actor
            .gateway_binding
            .as_ref()
            .expect("bootstrapped surface must have a gateway binding");
        gateway_name.clone()
    } else {
        panic!("surface {} must be bootstrapped before configuring its path", surface_name);
    };
    let surface_fixture = world
        .actors
        .gateway_instance_mut(gateway_name.as_str())
        .expect("gateway must be defined")
        .fixture
        .as_mut()
        .expect("gateway fixture must exist before configuring a surface")
        .agent_surfaces
        .get_mut(&surface_name)
        .expect("Agent surface fixture must be present");

    surface_fixture
        .access_point
        .route = path.clone();

    // Implementation for this step
}

#[given(expr = "surface {string} has direct A2A transit point {string} to agent {string}")]
async fn surface_has_transit_point(
    world: &mut SurfaceWorld,
    surface_name: String,
    transit_point_alias: String,
    target_agent: String,
) {
    let gateway_key = world
        .actors
        .surface(&surface_name)
        .expect("surface must exist to create a transit point")
        .gateway_binding
        .as_ref()
        .expect("surface must have a gateway binding to create a transit point")
        .clone();

    let gateway_outbound_port = world
        .actors
        .gateway_instance(&gateway_key)
        .expect("Gateway must be present")
        .fixture
        .as_ref()
        .expect("gateway fixture must exist to create a transit point")
        .outbound_listener_port
        .expect("Outbound port must be present");

    let target_agent_port = world
        .actors
        .target(&target_agent)
        .expect("target agent must exist to create a transit point")
        .fixture
        .as_ref()
        .expect("target agent fixture must exist to create a transit point")
        .port;

    let transit_point = TransitPointFixture {
        key: transit_point_alias.clone(),
        name: transit_point_alias.clone(),
        listen_path: Some(format!("/transit/{}", target_agent.clone())),
        listen_address: Some(format!("http://localhost:{}", gateway_outbound_port)),
        target_endpoint: Some(format!("http://localhost:{}", target_agent_port)),
        ..Default::default()
    };

    world
        .actors
        .gateway_instance_mut(&gateway_key)
        .expect("gateway must exist to create a transit point")
        .fixture
        .as_mut()
        .expect("gateway fixture must exist to create a transit point")
        .agent_surfaces
        .get_mut(&surface_name)
        .expect("agent surface must exist to create a transit point")
        .transit_points
        .insert(transit_point_alias.clone(), transit_point);

    world
        .actors
        .put_transit_point(TransitPointActor {
            key: transit_point_alias.clone(),
            fixture: None,
            bootstrapped: true,
            surface_binding: Some(surface_name.clone()),
            target_binding: Some(target_agent.clone()),
        });
}

#[given(expr = "transit point {string} uses path {string}")]
fn transit_point_uses_path(
    world: &mut SurfaceWorld,
    transit_point_alias: String,
    path: String,
) {
    let surface_key = world
        .actors
        .transit_point(&transit_point_alias)
        .expect("Transit point must be present")
        .surface_binding
        .clone()
        .expect("Transit point must have a surface binding to set its path");

    let surface_actor = world
        .actors
        .surface(&surface_key)
        .expect("Surface must exist to set transit point path");
    let gateway_key = surface_actor
        .gateway_binding
        .clone()
        .expect("Surface must have a gateway binding to set transit point path");

    let surface_target_agent_key = surface_actor
        .target_name
        .clone()
        .expect("Surface must have a target agent to set transit point path");

    let gateway_fixture = world
        .actors
        .gateway_instance(&gateway_key)
        .expect("gateway must exist to set transit point path")
        .fixture
        .as_ref()
        .expect("gateway fixture must exist to set transit point path");

    let transit_point_fixture = gateway_fixture
        .agent_surfaces
        .get(&surface_key)
        .expect("agent surface must exist to set transit point path")
        .transit_points
        .get(&transit_point_alias)
        .expect("transit point must exist to set its path");

    let transit_point_listen_address = transit_point_fixture
        .listen_address
        .as_ref()
        .expect("transit point must have a listen address to set its path");

    let transit_point_listen_path = transit_point_fixture
        .listen_path
        .as_ref()
        .expect("transit point must have a listen path to set its path");

    world
        .actors
        .target_mut(&surface_target_agent_key)
        .expect("target agent must exist to set transit point path")
        .fixture
        .as_mut()
        .expect("target agent fixture must exist to set transit point path")
        .forwarding_address = Some(format!("{}{}{}", transit_point_listen_address, transit_point_listen_path, path));
}

#[given(expr = "transit point {string} has policy {string} that allows outbound requests only to {string}")]
fn transit_point_has_policy(
    world: &mut SurfaceWorld,
    tp_name: String,
    policy_name: String,
    allowed_path: String,
) {
    let policy_text = build_transit_point_request_path_policy(&allowed_path);

    let surface_key = world
        .actors
        .transit_point(&tp_name)
        .expect("Transit point must be present")
        .surface_binding
        .clone()
        .expect("Transit point must have a surface binding to set its path");

    let surface_actor = world
        .actors
        .surface(&surface_key)
        .expect("Surface must exist to set transit point path");
    let gateway_key = surface_actor
        .gateway_binding
        .clone()
        .expect("Surface must have a gateway binding to set transit point path");

    let gateway_fixture = world
        .actors
        .gateway_instance_mut(&gateway_key)
        .expect("gateway must exist to set transit point path")
        .fixture
        .as_mut()
        .expect("gateway fixture must exist to set transit point path");

    let transit_point_fixture = gateway_fixture
        .agent_surfaces
        .get_mut(&surface_key)
        .expect("agent surface must exist to set transit point path")
        .transit_points
        .get_mut(&tp_name)
        .expect("transit point must exist to set its path");

    transit_point_fixture.policy = Some(policy_name.clone());

    let policy_fixture = PolicyDefinitionFixture {
        id: policy_name.clone(),
        description: policy_name.clone(),
        rego: policy_text.clone(),
    };
    gateway_fixture
        .policies
        .insert(policy_name.clone(), policy_fixture);

    world
        .actors
        .put_policy(PolicyActor {
            key: policy_name.clone(),
            fixture: None,
            bootstrapped: true,
            gateway_binding: Some(gateway_key.clone()),
        });
}

#[given(expr = "gateway {string} has gateway-level policy that allows inbound requests only to {string}")]
fn gateway_has_policy_to_path(
    world: &mut SurfaceWorld,
    gateway_name: String,
    allowed_path: String,
) {
    let policy_text = build_gateway_request_path_policy(&allowed_path);

    let gateway_fixture = world
        .actors
        .gateway_instance_mut(&gateway_name)
        .expect("gateway must exist to set its policy")
        .fixture
        .as_mut()
        .expect("gateway fixture must exist to set its policy");

    gateway_fixture.policy_opa_entry = Some(policy_text.clone());
}

#[given(expr = "A2A surface {string} has request policy {string} that allows inbound requests only to {string}")]
async fn a2a_surface_has_request_policy(
    world: &mut SurfaceWorld,
    surface_name: String,
    policy_name: String,
    allowed_path: String,
) {
    let policy_text = build_surface_request_path_policy(&allowed_path);

    let policy_fixture = PolicyDefinitionFixture {
        id: policy_name.clone(),
        description: policy_name.clone(),
        rego: policy_text.clone(),
    };

    add_bootstrapped_policy_to_surface(world, surface_name, policy_name, policy_fixture, false).await;
}

#[given(expr = "the surface fetches its agent card from path {string}")]
fn surface_fetches_agent_card_from_path(
    world: &mut SurfaceWorld,
    path: String,
) {
    world
        .surface_config
        .agent_card_path = Some(path);
}

#[given(expr = "managed agent {string} redirects its agent card to managed agent {string}")]
async fn managed_agent_redirects_agent_card(
    world: &mut SurfaceWorld,
    agent_name: String,
    redirect_agent: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    world
        .actors
        .register_secondary_managed_agent(&redirect_agent);
    world.register_secondary_collaborator(&redirect_agent, TargetActorKind::ManagedAgent);
    install_replacement_mock(world, serde_json::json!({ "name": redirect_agent })).await;

    let location = format!(
        "{}/.well-known/agent-card.json",
        world
            .mock_for_target(&redirect_agent)
            .url()
    );
    let mut redirect = MockResponse::json(serde_json::json!({}));
    redirect.status = 302;
    redirect
        .headers
        .insert("location".to_string(), location);
    world
        .mock_for_target(&agent_name)
        .set_response(redirect)
        .await;
}

/// An upstream publishing an **A2A v1.0** card: no top-level `url`, transports in an
/// ordered `supportedInterfaces[]`, plus a v0.3 `additionalInterfaces[]` to prove
/// every interface array is rewritten. Any URL left pointing at the upstream would
/// let a caller dial it directly and bypass the gateway.
#[given(expr = "managed agent {string} publishes a v1.0 agent card with multiple interfaces")]
fn managed_agent_publishes_v1_card_with_interfaces(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    set_primary_target_response(world, v1_agent_card_with_interfaces());
}

fn v1_agent_card_with_interfaces() -> serde_json::Value {
    serde_json::json!({
        "protocolVersion": "1.0",
        "name": "test-agent",
        "version": "1.0.0",
        "provider": { "organization": "Upstream Org", "url": "https://upstream.example" },
        "capabilities": { "extensions": [] },
        "supportedInterfaces": [
            { "url": "http://managed-agent.local/a2a",  "protocolBinding": "JSONRPC", "protocolVersion": "1.0" },
            { "url": "http://managed-agent.local/grpc", "protocolBinding": "GRPC",    "protocolVersion": "1.0" }
        ],
        "additionalInterfaces": [
            { "url": "http://managed-agent.local/rest", "transport": "HTTP+JSON" }
        ]
    })
}

/// The same v1.0 card, returned as the JSON-RPC result of the extended-card method.
#[given(expr = "managed agent {string} publishes a v1.0 extended agent card with multiple interfaces")]
fn managed_agent_publishes_v1_extended_card(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let response = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": v1_agent_card_with_interfaces() });
    set_primary_target_response(world, response);
}

/// A reply to the extended-card method whose `result` is not a card: a bare
/// backend URL the gateway cannot rewrite.
#[given(expr = "managed agent {string} publishes a non-card extended-card result")]
fn managed_agent_answers_extended_card_with_non_card(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let response = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": "http://managed-agent.local/a2a" });
    set_primary_target_response(world, response);
}

/// An upstream still publishing a **v0.3** card, used to prove the gateway keeps
/// serving it at the upstream's own version rather than forcing 1.0 onto it.
#[given(expr = "managed agent {string} publishes a v0.3 agent card")]
fn managed_agent_publishes_v0_3_card(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let agent_card = serde_json::json!({
        "protocolVersion": "0.3",
        "name": "legacy-agent",
        "version": "1.0.0",
        "url": "http://managed-agent.local/a2a",
        "preferredTransport": "JSONRPC",
        "capabilities": { "extensions": [] }
    });
    set_primary_target_response(world, agent_card);
}

#[given(expr = "managed agent {string} publishes an agent card with extra URL fields")]
fn managed_agent_publishes_card_with_extra_urls(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    let agent_card = serde_json::json!({
        "name": "test-agent",
        "url": "http://managed-agent.local",
        "endpoint": "http://managed-agent.local/a2a",
        "endpoints": [
            { "kind": "a2a", "url": "http://managed-agent.local/a2a" }
        ],
        "version": "1.0.0",
        "capabilities": { "extensions": [] }
    });
    set_primary_target_response(world, agent_card);
}

#[given(expr = "the surface accepts MCP Origin {string}")]
fn surface_accepts_mcp_origin(
    world: &mut SurfaceWorld,
    origin: String,
) {
    let mcp_http = world
        .surface_config
        .mcp_http
        .get_or_insert_with(|| serde_json::json!({}));
    let origins = mcp_http["allowed_origins"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut origins = origins;
    origins.push(serde_json::json!(origin));
    mcp_http["allowed_origins"] = serde_json::Value::Array(origins);
}

#[given(expr = "the gateway's network CORS list allows origin {string}")]
fn network_cors_allows_origin(
    world: &mut SurfaceWorld,
    origin: String,
) {
    world
        .surface_config
        .network_cors
        .push(origin);
}

#[given(expr = "the surface allows browser origin {string}")]
fn surface_allows_browser_origin(
    world: &mut SurfaceWorld,
    origin: String,
) {
    world
        .surface_config
        .browser_origins
        .push(origin);
}

fn set_modern_tool_response(
    world: &mut SurfaceWorld,
    server_name: &str,
    stream: crate::bdd_support::mock_server::MockStream,
) {
    world
        .actors
        .expect_target_kind(server_name, TargetActorKind::McpServer);
    set_target_response_for_actor(
        world,
        server_name,
        MockResponse::streamed(
            crate::bdd_support::json_rpc::build_modern_mcp_tool_result_fixture(serde_json::json!(1)),
            stream,
        ),
    );
}

#[given(expr = "MCP server {string} supports modern tool invocation with {string} responses")]
fn mcp_server_supports_modern_tool_invocation(
    world: &mut SurfaceWorld,
    server_name: String,
    content_type: String,
) {
    let stream = match content_type.as_str() {
        "application/json" => crate::bdd_support::mock_server::MockStream::None,
        "text/event-stream" => crate::bdd_support::mock_server::MockStream::Sse,
        other => panic!("unsupported MCP response content type '{other}'"),
    };
    set_modern_tool_response(world, &server_name, stream);
}

#[given(expr = "MCP server {string} reports progress while MCP tool {string} is still running")]
fn mcp_server_reports_progress_while_running(
    world: &mut SurfaceWorld,
    server_name: String,
    _tool_name: String,
) {
    set_modern_tool_response(world, &server_name, crate::bdd_support::mock_server::MockStream::ProgressThenRelease);
}

#[given(expr = "MCP server {string} keeps MCP tool {string} running without progress messages")]
fn mcp_server_keeps_tool_running_quietly(
    world: &mut SurfaceWorld,
    server_name: String,
    _tool_name: String,
) {
    set_modern_tool_response(world, &server_name, crate::bdd_support::mock_server::MockStream::Quiet);
}

#[given(expr = "the caller has an open modern MCP response stream for tool {string}")]
async fn caller_has_open_modern_mcp_stream(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    crate::steps::when::send_modern_mcp_tool_call(
        world,
        &tool_name,
        &crate::bdd_support::json_rpc::McpVersion::Modern,
        Vec::new(),
    )
    .await;
    let opened = world
        .caller_response
        .as_ref()
        .is_some_and(|response| response.status == 200)
        && world.mcp_stream.is_some();
    if !opened {
        panic!("setup failed: the caller could not open a modern MCP response stream: {:?}", world.caller_response);
    }
    let mock = &world
        .infra
        .as_ref()
        .expect("scenario infrastructure")
        .mock;
    for _ in 0..50 {
        if mock.request_count().await > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("setup failed: the MCP server never received the tool call");
}

fn surface_a2a_settings(world: &mut SurfaceWorld) -> &mut serde_json::Value {
    world
        .surface_config
        .a2a_settings
        .get_or_insert_with(|| serde_json::json!({ "accepted_versions": ["0.3", "1.0"], "validation": "envelope" }))
}

#[given(expr = "the surface accepts A2A versions {string}")]
fn surface_accepts_a2a_versions(
    world: &mut SurfaceWorld,
    versions: String,
) {
    let versions: Vec<&str> = versions
        .split(',')
        .map(str::trim)
        .collect();
    surface_a2a_settings(world)["accepted_versions"] = serde_json::json!(versions);
}

#[given(expr = "the surface's A2A validation is {string}")]
fn surface_a2a_validation_is(
    world: &mut SurfaceWorld,
    validation: String,
) {
    surface_a2a_settings(world)["validation"] = serde_json::json!(validation);
}
