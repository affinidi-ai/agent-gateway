use cucumber::{given, then, when};
use serde_json::Value;

use crate::bdd_support::admin_client::recorded_response;
use crate::bdd_support::caller::post_json;
use crate::bdd_support::json_rpc::{attach_agent_identity_payload, build_a2a_message_send_body};
use crate::steps::given::tracked_surface_id;
use crate::steps::management_routes::{self, Caller};
use crate::steps::when::{ensure_admin_session, ensure_gateway_running, send_a2a_body_through_transit_point};
use crate::world::SurfaceWorld;

const DASHBOARD_STATS_PATH: &str = "/v1/dashboard/stats";
const RECORDER_STATUS_ATTEMPTS: usize = 50;
const RECORDER_STATUS_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);

#[given("the caller has sent a request to the surface")]
async fn caller_has_sent_request_to_surface(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let infra = world
        .infra
        .as_ref()
        .expect("scenario infra must exist");
    let url = format!("http://127.0.0.1:{}{}/foo", infra.gateway_port, world.surface_config.route);
    let response = post_json(&reqwest::Client::new(), &url, &build_a2a_message_send_body("hello"), &[])
        .await
        .expect("caller request should reach the gateway");
    assert_eq!(
        response.status, 200,
        "expected the caller request to succeed before reading identities, got {}: {}",
        response.status, response.body
    );
}

const API_KEY_HEADER: &str = "x-api-key";

fn api_key_value(api_key_id: &str) -> String {
    format!("bdd-{api_key_id}-value")
}

/// Stores the API key as a secret under `api_key_id`, so a surface can both
/// authenticate it and derive an identity from it.
async fn ensure_api_key_secret(
    world: &mut SurfaceWorld,
    api_key_id: &str,
) {
    ensure_admin_session(world).await;
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json(
            reqwest::Method::POST,
            "/api/v1/secrets/new",
            Some(&serde_json::json!({
                "name": format!("BDD API key {api_key_id}"),
                "secret_id": api_key_id,
                "description": "BDD API key shared by a managed agent and its calls",
                "value": api_key_value(api_key_id),
                "secret_type": "ApiKey",
                "tags": ["bdd"],
            })),
        )
        .await
        .unwrap_or_else(|error| panic!("create API key secret through admin API: {error}"));
    let already_exists = response.status == 400
        && response
            .body
            .to_string()
            .contains("already exists");
    assert!(
        response.status == 201 || already_exists,
        "API key secret setup should create or reuse the secret, got status {} body {}",
        response.status,
        response.body
    );
}

/// Reads surface `surface_name`, applies `edit`, and saves it through the admin API.
async fn edit_named_surface(
    world: &mut SurfaceWorld,
    surface_name: &str,
    action: &str,
    edit: impl FnOnce(&mut Value),
) {
    ensure_admin_session(world).await;
    let surface_id = tracked_surface_id(world, surface_name);
    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let mut surface: Value = client
        .send_json::<(), _>(reqwest::Method::GET, &format!("/v1/surfaces/{surface_id}"), None)
        .await
        .unwrap_or_else(|error| panic!("read surface {surface_name:?} before {action}: {error}"));
    edit(&mut surface);
    let response = client
        .update_surface_recorded(&surface_id, &surface)
        .await
        .unwrap_or_else(|error| panic!("{action} through admin API: {error}"));
    assert_eq!(response.status, 200, "{action} should succeed, got: {}", response.body);
}

#[given(expr = "surfaces {string} and {string} have managed identity enabled")]
async fn surfaces_have_managed_identity(
    world: &mut SurfaceWorld,
    first: String,
    second: String,
) {
    let injection = crate::bdd_support::config::managed_identity::target_identity_injection_json(
        &crate::bdd_support::config::managed_identity::default_identity_payload_schema(),
    );
    for surface_name in [first, second] {
        edit_named_surface(world, &surface_name, "enabling managed identity", |surface| {
            surface["target"]["identity_injection"] = injection.clone();
        })
        .await;
    }
}

#[given(expr = "surface {string} takes its managed identity from API key {string}")]
async fn surface_takes_managed_identity_from_api_key(
    world: &mut SurfaceWorld,
    surface_name: String,
    api_key_id: String,
) {
    ensure_api_key_secret(world, &api_key_id).await;
    edit_named_surface(world, &surface_name, "deriving managed identity from an API key", |surface| {
        surface["identity_slots"]["protected"] = serde_json::json!({
            "type": "from_api_key",
            "api_key_id": api_key_id,
        });
    })
    .await;
}

fn surface_under_test_name(world: &SurfaceWorld) -> String {
    world
        .surface_config
        .surface_name
        .clone()
        .expect("the surface must have been named before this step")
}

/// Reads the surface under test, applies `edit` to its Transit Point `alias`, and saves it
/// through the admin API.
async fn edit_transit_point(
    world: &mut SurfaceWorld,
    alias: &str,
    action: &str,
    edit: impl FnOnce(&mut Value),
) {
    let surface_name = surface_under_test_name(world);
    edit_named_surface(world, &surface_name, action, |surface| {
        let point = surface["transit"]["points"]
            .as_array_mut()
            .and_then(|points| {
                points
                    .iter_mut()
                    .find(|point| point["alias"] == alias)
            })
            .unwrap_or_else(|| panic!("the surface should have Transit Point {alias:?}"));
        edit(point);
    })
    .await;
}

#[given(expr = "Transit Point {string} has a managed identity of its own")]
async fn transit_point_has_own_managed_identity(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    let managed_identity = serde_json::json!({
        "type": "payload_extraction",
        "meta_field": "agentIdentity",
        "fields": ["agentIdentity.softwareInfo.name", "agentIdentity.softwareInfo.version", "agentIdentity.cloudProvider"],
        "json_schema": crate::bdd_support::config::managed_identity::default_identity_payload_schema(),
    });
    edit_transit_point(world, &transit_point, "giving the Transit Point a managed identity of its own", |point| {
        point["managed_identity"] = managed_identity;
    })
    .await;
}

#[given(expr = "Transit Point {string} takes the managed agent's identity from MCP metadata field {string}")]
async fn transit_point_takes_identity_from_mcp_metadata(
    world: &mut SurfaceWorld,
    transit_point: String,
    meta_field: String,
) {
    let managed_identity = serde_json::json!({
        "type": "payload_extraction",
        "meta_field": meta_field,
        "fields": [format!("{meta_field}.softwareInfo.name"), format!("{meta_field}.softwareInfo.version"), format!("{meta_field}.cloudProvider")],
        "json_schema": {
            "type": "object",
            "properties": { meta_field.as_str(): crate::bdd_support::config::managed_identity::default_identity_payload_schema() },
            "required": [meta_field.as_str()],
        },
    });
    edit_transit_point(world, &transit_point, "taking the Transit Point's identity from MCP metadata", |point| {
        point["managed_identity"] = managed_identity;
    })
    .await;
}

#[given(
    expr = "Transit Point {string} takes the fixed identity named {string} version {string} from its transit token"
)]
async fn transit_point_takes_fixed_identity_from_transit_token(
    world: &mut SurfaceWorld,
    transit_point: String,
    name: String,
    version: String,
) {
    edit_transit_point(
        world,
        &transit_point,
        "binding a fixed identity to the Transit Point's transit token",
        |point| {
            point["managed_identity"] =
                serde_json::json!({ "type": "from_transit_token", "fields": { "name": name, "version": version } });
            point["identity_injection"]["inject_vp"] = Value::Bool(true);
            point["require_transit_token"] = Value::Bool(true);
        },
    )
    .await;
}

#[given(expr = "Transit Point {string} presents the managed agent's identity to its destination")]
async fn transit_point_presents_managed_agent_identity(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    edit_transit_point(world, &transit_point, "turning on VP injection on the Transit Point", |point| {
        point["identity_injection"]["inject_vp"] = Value::Bool(true);
    })
    .await;
}

#[given(
    expr = "managed agent {string} has sent a request with the agent-identity extension through Transit Point {string}"
)]
async fn managed_agent_has_sent_identity_request_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let mut body = build_a2a_message_send_body("hello");
    attach_agent_identity_payload(&mut body);
    send_a2a_body_through_transit_point(world, &agent_name, &transit_point, Vec::new(), body).await;
    let response = world
        .caller_response
        .as_ref()
        .expect("the Transit Point response must have been recorded");
    assert_eq!(
        response.status, 200,
        "expected the request through Transit Point {transit_point:?} to succeed, got {}: {}",
        response.status, response.body
    );
}

fn self_signed_client_certificate_pem(common_name: &str) -> String {
    let key_pair = rcgen::KeyPair::generate().expect("generate a client key pair");
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params
        .self_signed(&key_pair)
        .expect("self-sign the client certificate")
        .pem()
}

async fn send_admin_request(
    world: &mut SurfaceWorld,
    method: reqwest::Method,
    path: &str,
    body: &Value,
    action: &str,
) -> Value {
    ensure_admin_session(world).await;
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json(method, path, Some(body))
        .await
        .unwrap_or_else(|error| panic!("{action} through admin API: {error}"));
    assert!(
        (200..300).contains(&response.status),
        "{action} should succeed, got status {} body {}",
        response.status,
        response.body
    );
    response.body
}

#[given(expr = "the surface takes its protected identity from client certificate {string}")]
async fn surface_takes_protected_identity_from_client_certificate(
    world: &mut SurfaceWorld,
    certificate_name: String,
) {
    let stored = send_admin_request(
        world,
        reqwest::Method::POST,
        "/api/v1/certificates",
        &serde_json::json!({
            "name": certificate_name,
            "kind": "client_leaf",
            "certificate_pem": self_signed_client_certificate_pem(&certificate_name),
            "active": true,
        }),
        "storing the client certificate",
    )
    .await;
    let certificate_id = stored["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the stored certificate should have an id, got {stored}"))
        .to_string();
    world
        .client_certificates
        .insert(certificate_name, certificate_id.clone());
    let surface_name = surface_under_test_name(world);
    edit_named_surface(world, &surface_name, "taking the protected identity from a client certificate", |surface| {
        surface["identity_slots"]["protected"] = serde_json::json!({
            "type": "from_mtls",
            "certificate_id": certificate_id,
        });
    })
    .await;
}

#[given(expr = "client certificate {string} has been renewed")]
async fn client_certificate_has_been_renewed(
    world: &mut SurfaceWorld,
    certificate_name: String,
) {
    let certificate_id = world
        .client_certificates
        .get(&certificate_name)
        .cloned()
        .unwrap_or_else(|| panic!("client certificate {certificate_name:?} must have been stored before this step"));
    send_admin_request(
        world,
        reqwest::Method::PUT,
        &format!("/api/v1/certificates/{certificate_id}"),
        &serde_json::json!({ "certificate_pem": self_signed_client_certificate_pem(&certificate_name) }),
        "renewing the client certificate",
    )
    .await;
}

#[given(expr = "the value of API key {string} has been changed")]
async fn api_key_value_has_been_changed(
    world: &mut SurfaceWorld,
    api_key_id: String,
) {
    ensure_admin_session(world).await;
    let secrets: Value = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_json::<(), _>(reqwest::Method::GET, "/api/v1/secrets", None)
        .await
        .unwrap_or_else(|error| panic!("list secrets through admin API: {error}"));
    let id = secrets
        .as_array()
        .and_then(|secrets| {
            secrets
                .iter()
                .find(|secret| secret["secret_id"] == api_key_id.as_str())
        })
        .and_then(|secret| secret["id"].as_str())
        .unwrap_or_else(|| panic!("API key secret {api_key_id:?} must have been stored, secrets: {secrets}"))
        .to_string();
    send_admin_request(
        world,
        reqwest::Method::PUT,
        &format!("/api/v1/secrets/{id}"),
        &serde_json::json!({ "value": format!("{}-changed", api_key_value(&api_key_id)), "update_value": true }),
        "changing the API key value",
    )
    .await;
}

#[given(expr = "surface {string} identifies its callers by API key {string}")]
async fn surface_identifies_callers_by_api_key(
    world: &mut SurfaceWorld,
    surface_name: String,
    api_key_id: String,
) {
    ensure_api_key_secret(world, &api_key_id).await;
    edit_named_surface(world, &surface_name, "identifying callers by API key", |surface| {
        surface["access_point"]["caller_authentication"] = serde_json::json!({
            "methods": [crate::bdd_support::config::source_auth::api_key_source_auth_method_json(
                API_KEY_HEADER,
                &api_key_id,
            )],
        });
        surface["identity_slots"]["inbound"] = serde_json::json!({ "type": "from_api_key" });
    })
    .await;
}

async fn send_request_to_named_surface(
    world: &mut SurfaceWorld,
    surface_name: &str,
    headers: &[(String, String)],
) {
    ensure_gateway_running(world).await;
    let route = world
        .actors
        .surface(surface_name)
        .and_then(|surface| surface.route.clone())
        .unwrap_or_else(|| panic!("surface {surface_name:?} must have a route"));
    let gateway_port = world
        .infra
        .as_ref()
        .expect("scenario infra must exist")
        .gateway_port;
    let url = format!("http://127.0.0.1:{gateway_port}{route}/foo");
    let response = post_json(&reqwest::Client::new(), &url, &build_a2a_message_send_body("hello"), headers)
        .await
        .expect("request should reach the gateway");
    assert_eq!(
        response.status, 200,
        "expected the request to surface {surface_name:?} to succeed, got {}: {}",
        response.status, response.body
    );
}

#[given(expr = "the caller has sent a request to surface {string}")]
async fn caller_has_sent_request_to_named_surface(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    send_request_to_named_surface(world, &surface_name, &[]).await;
}

#[given(expr = "managed agent {string} has called surface {string}")]
async fn managed_agent_has_called_surface(
    world: &mut SurfaceWorld,
    _agent_name: String,
    surface_name: String,
) {
    send_request_to_named_surface(world, &surface_name, &[]).await;
}

#[given(expr = "managed agent {string} has called surface {string} with API key {string}")]
async fn managed_agent_has_called_surface_with_api_key(
    world: &mut SurfaceWorld,
    _agent_name: String,
    surface_name: String,
    api_key_id: String,
) {
    let headers = [(API_KEY_HEADER.to_string(), api_key_value(&api_key_id))];
    send_request_to_named_surface(world, &surface_name, &headers).await;
}

#[when("the operator reads the Identities dashboard")]
async fn operator_reads_identities_dashboard(world: &mut SurfaceWorld) {
    ensure_admin_session(world).await;
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json::<Value>(reqwest::Method::GET, DASHBOARD_STATS_PATH, None)
        .await
        .expect("dashboard stats read should return an HTTP response");
    world.admin_response = Some(response);
}

fn dashboard_identities(world: &SurfaceWorld) -> &[Value] {
    world
        .admin_response
        .as_ref()
        .expect("the Identities dashboard must have been read")
        .body
        .get("identities")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("dashboard stats should list identities, got: {:?}", world.admin_response))
}

fn identities_with_origin<'a>(
    world: &'a SurfaceWorld,
    origin: &str,
) -> Vec<&'a Value> {
    dashboard_identities(world)
        .iter()
        .filter(|identity| identity.get("origin") == Some(&Value::String(origin.to_string())))
        .collect()
}

fn single_identity_with_origin<'a>(
    world: &'a SurfaceWorld,
    origin: &str,
) -> &'a Value {
    let matching = identities_with_origin(world, origin);
    assert_eq!(
        matching.len(),
        1,
        "expected exactly one {origin} identity, observed identities: {:?}",
        dashboard_identities(world)
    );
    matching[0]
}

const AGENT_ONBOARDING_PATH: &str = "/agents-api/v1/onboard";

fn agent_identity_fields() -> Value {
    serde_json::json!({ "identity_fields": { "agentIdentity.role": "shopper" } })
}

#[when("a caller without a dashboard session onboards an agent through the agent onboarding endpoint")]
async fn caller_without_session_onboards_an_agent(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let url = crate::steps::sign_in_browser::gateway_url(world, &format!("/api{AGENT_ONBOARDING_PATH}"));
    let response = reqwest::Client::new()
        .post(&url)
        .json(&agent_identity_fields())
        .send()
        .await
        .unwrap_or_else(|error| panic!("POST {url}: {error}"));
    world.caller_response = Some(
        recorded_response(response)
            .await
            .unwrap_or_else(|error| panic!("read the answer to POST {url}: {error}")),
    );
}

#[when(expr = "operator {string} onboards an agent through the agent onboarding endpoint")]
async fn operator_onboards_an_agent(
    world: &mut SurfaceWorld,
    operator: String,
) {
    let response = management_routes::send(
        world,
        Caller::Operator(&operator),
        reqwest::Method::POST,
        AGENT_ONBOARDING_PATH,
        Some(&agent_identity_fields()),
    )
    .await;
    world.admin_response = Some(response);
}

#[when("the personal access token onboards an agent through the agent onboarding endpoint")]
async fn personal_access_token_onboards_an_agent(world: &mut SurfaceWorld) {
    let response = management_routes::send(
        world,
        Caller::PersonalAccessToken,
        reqwest::Method::POST,
        AGENT_ONBOARDING_PATH,
        Some(&agent_identity_fields()),
    )
    .await;
    world.admin_response = Some(response);
}

#[then("the Identities dashboard lists the DID the agent onboarding endpoint returned")]
async fn dashboard_lists_onboarded_did(world: &mut SurfaceWorld) {
    let did = world
        .admin_response
        .as_ref()
        .expect("an agent must have been onboarded")
        .body["did"]
        .as_str()
        .expect("the agent onboarding endpoint should return the agent's DID")
        .to_owned();
    operator_reads_identities_dashboard(world).await;
    let listed: Vec<&str> = dashboard_identities(world)
        .iter()
        .filter_map(|identity| identity["did"].as_str())
        .collect();
    assert_eq!(listed, vec![did.as_str()], "the Identities dashboard should list the onboarded agent");
}

#[then("the Identities dashboard lists no identity")]
async fn dashboard_lists_no_identity(world: &mut SurfaceWorld) {
    operator_reads_identities_dashboard(world).await;
    assert_eq!(dashboard_identities(world), &[] as &[Value], "no identity should have been issued");
}

#[then(expr = "the Identities dashboard shows a Managed Agent identity named {string}")]
fn dashboard_shows_managed_identity_named(
    world: &mut SurfaceWorld,
    expected_name: String,
) {
    let identity = single_identity_with_origin(world, "managed");
    assert_eq!(
        identity.get("display_name"),
        Some(&Value::String(expected_name.clone())),
        "expected Managed Agent identity named {expected_name:?}, observed: {identity}"
    );
    assert_eq!(
        identity.get("display_name_source"),
        Some(&Value::String("surface_name".to_string())),
        "expected the Managed Agent name to come from its surface, observed: {identity}"
    );
    let managed_surfaces = identity
        .get("managed_surfaces")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(
        managed_surfaces, 1,
        "a named Managed Agent must be the managed agent of exactly one surface, observed: {identity}"
    );
}

#[then(expr = "the Managed Agent identity belongs to surface {string}")]
fn managed_identity_belongs_to_surface(
    world: &mut SurfaceWorld,
    expected_surface_name: String,
) {
    let identity = single_identity_with_origin(world, "managed");
    assert_eq!(
        identity.get("surface_name"),
        Some(&Value::String(expected_surface_name.clone())),
        "expected surface name {expected_surface_name:?}, observed: {identity}"
    );
    assert!(
        identity
            .get("surface_id")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.is_empty()),
        "Managed Agent identity should carry its surface id, observed: {identity}"
    );
}

#[then("the Identities dashboard shows one Managed Agent identity without a name")]
fn dashboard_shows_one_unnamed_managed_identity(world: &mut SurfaceWorld) {
    let identity = single_identity_with_origin(world, "managed");
    for absent in ["display_name", "surface_id", "surface_name"] {
        assert!(
            identity.get(absent).is_none(),
            "{absent} must be omitted for a Managed Agent shared by several surfaces, observed: {identity}"
        );
    }
}

#[then(expr = "the Managed Agent identity belongs to surfaces {string} and {string}")]
fn managed_identity_belongs_to_surfaces(
    world: &mut SurfaceWorld,
    first: String,
    second: String,
) {
    let identity = single_identity_with_origin(world, "managed");
    let mut observed: Vec<&str> = identity
        .get("managed_surfaces")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected managed surfaces, observed: {identity}"))
        .iter()
        .filter_map(|surface| {
            surface
                .get("surface_name")
                .and_then(Value::as_str)
        })
        .collect();
    observed.sort_unstable();
    let mut expected = [first.as_str(), second.as_str()];
    expected.sort_unstable();
    assert_eq!(observed, expected, "unexpected managed surfaces, observed: {identity}");
}

fn assert_managed_identity_slot(
    world: &SurfaceWorld,
    expected_slot: &Value,
) {
    let identity = single_identity_with_origin(world, "managed");
    assert_eq!(identity.get("slot"), Some(expected_slot), "unexpected Identity slot, observed: {identity}");
}

#[then(expr = "the Managed Agent identity is in the slot of Transit Point {string}")]
fn managed_identity_is_in_transit_point_slot(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    assert_managed_identity_slot(world, &serde_json::json!({ "kind": "transit_point", "alias": transit_point }));
}

#[then("the Managed Agent identity is in the protected slot")]
fn managed_identity_is_in_protected_slot(world: &mut SurfaceWorld) {
    assert_managed_identity_slot(world, &serde_json::json!({ "kind": "protected" }));
}

/// Each managed DID in the slot is a version, and so is each credential rotation it kept
/// its DID through, as the Identities page counts them.
#[then(expr = "the Managed Agent identity has {int} versions in the protected slot")]
fn managed_identity_has_versions_in_protected_slot(
    world: &mut SurfaceWorld,
    expected_versions: usize,
) {
    let protected = serde_json::json!({ "kind": "protected" });
    let in_slot: Vec<&Value> = identities_with_origin(world, "managed")
        .into_iter()
        .filter(|identity| identity.get("slot") == Some(&protected))
        .collect();
    let versions: usize = in_slot
        .iter()
        .map(|identity| {
            1 + identity
                .get("rotation_count")
                .and_then(Value::as_u64)
                .map_or(0, |count| usize::try_from(count).expect("rotation count fits usize"))
        })
        .sum();
    assert_eq!(
        versions,
        expected_versions,
        "unexpected identity versions in the protected slot, observed identities: {:?}",
        dashboard_identities(world)
    );
}

/// The Managed Agent identity's row, and the rotations its Version History loads.
async fn managed_identity_version_history(world: &SurfaceWorld) -> (Value, Vec<Value>) {
    let identity = single_identity_with_origin(world, "managed").clone();
    let identity_hash = identity["identity_hash"]
        .as_str()
        .unwrap_or_else(|| panic!("the Managed Agent identity should carry its hash, observed: {identity}"));
    let page: Value = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_json::<(), _>(reqwest::Method::GET, &format!("/v1/identities/by-hash/{identity_hash}/rotations"), None)
        .await
        .unwrap_or_else(|error| panic!("read the Version History through the admin API: {error}"));
    let rotations = page["rotations"]
        .as_array()
        .unwrap_or_else(|| panic!("the Version History should list rotations, got: {page}"))
        .clone();
    assert_eq!(page["total"], rotations.len(), "the Version History should fit one page, got: {page}");
    (identity, rotations)
}

#[then("the Version History of the Managed Agent identity shows the certificate fingerprint it replaced")]
async fn version_history_shows_replaced_certificate_fingerprint(world: &mut SurfaceWorld) {
    let (identity, rotations) = managed_identity_version_history(world).await;
    let [rotation] = rotations.as_slice() else {
        panic!("expected one credential rotation, got: {rotations:?}");
    };
    let replaced = rotation["previous"]["fingerprint_sha256"]
        .as_str()
        .unwrap_or_else(|| panic!("the rotation should name the fingerprint it replaced, got: {rotation}"));
    let current = identity["agent_identity"]["fingerprint_sha256"]
        .as_str()
        .unwrap_or_else(|| panic!("the identity should carry its certificate fingerprint, observed: {identity}"));
    assert_eq!(replaced.len(), 64, "the replaced fingerprint should be a SHA-256, got: {replaced}");
    assert_ne!(replaced, current, "the rotation should name the renewed certificate's earlier fingerprint");
    assert!(rotation["rotated_at"].is_string(), "the rotation should have a time, got: {rotation}");
}

#[then("the Version History of the Managed Agent identity shows a credential update without field changes")]
async fn version_history_shows_credential_update(world: &mut SurfaceWorld) {
    let (_, rotations) = managed_identity_version_history(world).await;
    let [rotation] = rotations.as_slice() else {
        panic!("expected one credential update, got: {rotations:?}");
    };
    assert!(
        rotation
            .get("previous")
            .is_none(),
        "an API key update replaces no identity fields, got: {rotation}"
    );
    assert!(rotation["rotated_at"].is_string(), "the update should have a time, got: {rotation}");
}

fn recorder_state_and_reason(status: &Value) -> (Option<&str>, Option<&str>) {
    (
        status
            .get("state")
            .and_then(Value::as_str),
        status
            .get("reason")
            .and_then(Value::as_str),
    )
}

async fn wait_for_managed_recorder_status(
    world: &mut SurfaceWorld,
    expected_state: &str,
    expected_reason: Option<&str>,
) {
    ensure_admin_session(world).await;
    let mut observed = Value::Null;
    for _ in 0..RECORDER_STATUS_ATTEMPTS {
        let response = world
            .admin_client
            .as_ref()
            .expect("admin client must exist")
            .send_recorded_json::<Value>(reqwest::Method::GET, DASHBOARD_STATS_PATH, None)
            .await
            .expect("dashboard stats read should return an HTTP response");
        world.admin_response = Some(response);
        observed = single_identity_with_origin(world, "managed")
            .get("trust_recorder")
            .cloned()
            .unwrap_or(Value::Null);
        let (state, reason) = recorder_state_and_reason(&observed);
        if state == Some(expected_state) && (expected_reason.is_none() || reason == expected_reason) {
            return;
        }
        tokio::time::sleep(RECORDER_STATUS_POLL_INTERVAL).await;
    }
    panic!("expected Trust Recorder status {expected_state:?} because {expected_reason:?}, last observed: {observed}");
}

#[given(expr = "within ten seconds the Managed Agent identity has shown Trust Recorder status {string}")]
async fn managed_identity_has_shown_recorder_status(
    world: &mut SurfaceWorld,
    expected_state: String,
) {
    wait_for_managed_recorder_status(world, &expected_state, None).await;
}

#[then(expr = "within ten seconds the Managed Agent identity shows Trust Recorder status {string} because {string}")]
async fn managed_identity_shows_recorder_status_because(
    world: &mut SurfaceWorld,
    expected_state: String,
    expected_reason: String,
) {
    wait_for_managed_recorder_status(world, &expected_state, Some(&expected_reason)).await;
}

#[then(expr = "the Managed Agent identity shows Trust Recorder status {string}")]
fn managed_identity_shows_recorder_status(
    world: &mut SurfaceWorld,
    expected_state: String,
) {
    let identity = single_identity_with_origin(world, "managed");
    let status = identity
        .get("trust_recorder")
        .unwrap_or_else(|| panic!("expected a Trust Recorder status, observed: {identity}"));
    assert_eq!(recorder_state_and_reason(status).0, Some(expected_state.as_str()), "observed: {identity}");
}

#[then("the Managed Agent identity shows no Trust Recorder status")]
fn managed_identity_shows_no_recorder_status(world: &mut SurfaceWorld) {
    let identity = single_identity_with_origin(world, "managed");
    assert!(
        identity
            .get("trust_recorder")
            .is_none(),
        "a surface without a Trust Recorder must not show a recorder status, observed: {identity}"
    );
}

#[then(expr = "within ten seconds the Trust Recorder status of surface {string} is {string}")]
async fn surface_recorder_status_is(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_state: String,
) {
    ensure_admin_session(world).await;
    let surface_id = tracked_surface_id(world, &surface_name);
    let path = format!("/v1/surfaces/{surface_id}/trust-recorder-status");
    let mut observed = Value::Null;
    for _ in 0..RECORDER_STATUS_ATTEMPTS {
        let response = world
            .admin_client
            .as_ref()
            .expect("admin client must exist")
            .send_recorded_json::<Value>(reqwest::Method::GET, &path, None)
            .await
            .expect("surface Trust Recorder status read should return an HTTP response");
        assert_eq!(response.status, 200, "unexpected response: {}", response.body);
        observed = response
            .body
            .get("status")
            .cloned()
            .unwrap_or(Value::Null);
        world.admin_response = Some(response);
        if recorder_state_and_reason(&observed).0 == Some(expected_state.as_str()) {
            return;
        }
        tokio::time::sleep(RECORDER_STATUS_POLL_INTERVAL).await;
    }
    panic!("expected surface {surface_name:?} Trust Recorder status {expected_state:?}, last observed: {observed}");
}
