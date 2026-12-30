//! Step bindings for Workload Authorization Grants at the MCP issuer
//! (`/api/oauth2/mcp/token`).

use cucumber::{given, then, when};
use serde_json::{Value, json};

use crate::bdd_support::config::single_surface_fixture::PROTECTED_RESOURCE_PUBLIC_ORIGIN;
use crate::bdd_support::config::single_surface_writer::mcp_issuer;
use crate::world::{RecordedResponse, SurfaceWorld};

const GRANT_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const WORKLOAD_GRANT_TYP: &str = "oauth-wag+jwt";
const WORKLOAD_GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";
const MCP_TOKEN_ENDPOINT: &str = "/api/oauth2/mcp/token";
const MCP_ISSUER_METADATA: &str = "/.well-known/oauth-authorization-server/api/oauth2/mcp";
const WORKLOAD_ISSUERS: &str = "/v1/sts/workload-issuers";
const GRANTS_FLAG: &str = "workload_authorization_grants";

/// Turns the grants feature flag on or off: at once on a running gateway, or as soon as the
/// admin session opens on one that has not started.
async fn turn_grants(
    world: &mut SurfaceWorld,
    turned_on: bool,
) {
    match world.admin_client.clone() {
        Some(admin) => admin
            .set_feature_flags(&[(GRANTS_FLAG, turned_on)])
            .await
            .expect("set the workload authorization grants feature flag"),
        None => world
            .pending_feature_flags
            .push((GRANTS_FLAG.to_string(), turned_on)),
    }
}

#[given("workload authorization grants are turned on")]
async fn grants_are_turned_on(world: &mut SurfaceWorld) {
    turn_grants(world, true).await;
}

#[given("workload authorization grants are turned off")]
async fn grants_are_turned_off(world: &mut SurfaceWorld) {
    turn_grants(world, false).await;
}

/// The issuer URL of the agent platform a scenario names.
fn platform_issuer(platform: &str) -> String {
    format!("https://{platform}.platform.example")
}

/// The resource the MCP Access Point serves under the gateway's public origin.
fn access_point_resource(world: &SurfaceWorld) -> String {
    format!("{PROTECTED_RESOURCE_PUBLIC_ORIGIN}{}", world.surface_config.route)
}

async fn register_workload_issuer(
    world: &mut SurfaceWorld,
    platform: &str,
    required_claim: Option<(&str, &str)>,
    scopes: &[&str],
    accept_untyped_grants: bool,
) {
    let body = workload_issuer_body(world, platform, required_claim, scopes, accept_untyped_grants);
    let response = send_as_administrator(world, reqwest::Method::POST, WORKLOAD_ISSUERS, Some(&body)).await;
    assert_eq!(response.status, 201, "workload issuer registration: {}", response.body);
}

async fn send_as_administrator(
    world: &mut SurfaceWorld,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> RecordedResponse {
    crate::steps::when::ensure_admin_session(world).await;
    let admin = world
        .admin_client
        .clone()
        .expect("admin client must exist");
    admin
        .send_recorded_json(method, path, body)
        .await
        .unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn workload_issuer_body(
    world: &SurfaceWorld,
    platform: &str,
    required_claim: Option<(&str, &str)>,
    scopes: &[&str],
    accept_untyped_grants: bool,
) -> Value {
    let mut body = json!({
        "name": format!("BDD platform {platform}"),
        "issuer": platform_issuer(platform),
        "jwks_source": { "type": "static", "jwks": [crate::bdd_support::jwt::public_jwk()] },
        "allowed_resources": [access_point_resource(world)],
        "allowed_scopes": scopes,
        "accept_untyped_grants": accept_untyped_grants,
    });
    if let Some((name, value)) = required_claim {
        body["required_claim"] = json!({ "name": name, "value": value });
    }
    body
}

fn hold_grant(
    world: &mut SurfaceWorld,
    agent: &str,
    platform: &str,
    extra: Option<(&str, &str)>,
    typ: &str,
) {
    hold_grant_issued_at(world, agent, platform, extra, typ, crate::bdd_support::jwt::now_secs());
}

fn hold_grant_issued_at(
    world: &mut SurfaceWorld,
    agent: &str,
    platform: &str,
    extra: Option<(&str, &str)>,
    typ: &str,
    issued_at: u64,
) {
    let now = crate::bdd_support::jwt::now_secs();
    let mut claims = json!({
        "iss": platform_issuer(platform),
        "sub": format!("{}/agent/{agent}", platform_issuer(platform)),
        "aud": [mcp_issuer()],
        "iat": issued_at,
        "nbf": now - 15,
        "exp": now + 45,
        "jti": uuid::Uuid::new_v4().to_string(),
        "nickname": agent,
    });
    if let Some((name, value)) = extra {
        claims[name] = json!(value);
    }
    let grant = crate::bdd_support::jwt::sign_typed_jwt(claims, typ);
    world
        .sts_assertions
        .insert(agent.to_string(), grant);
}

async fn present_grant(
    world: &mut SurfaceWorld,
    agent: &str,
    resource: &str,
    client_credentials: bool,
    scope: Option<&str>,
) -> RecordedResponse {
    // Opens the admin session too, which applies feature flags chosen before the gateway started.
    crate::steps::when::ensure_admin_session(world).await;
    let port = world
        .infra
        .as_ref()
        .expect("gateway infra must be running")
        .gateway_port;
    let grant = world
        .sts_assertions
        .get(agent)
        .cloned()
        .expect("the agent must hold a workload authorization grant");
    let mut form = vec![
        ("grant_type".to_string(), GRANT_JWT_BEARER.to_string()),
        ("assertion".to_string(), grant),
        ("resource".to_string(), resource.to_string()),
    ];
    if let Some(scope) = scope {
        form.push(("scope".to_string(), scope.to_string()));
    }
    let response = crate::bdd_support::caller::post_form(
        &reqwest::Client::new(),
        &format!("http://127.0.0.1:{port}{MCP_TOKEN_ENDPOINT}"),
        &form,
        client_credentials.then_some((agent, "a-client-secret")),
    )
    .await
    .unwrap_or_else(|error| panic!("token endpoint request: {error}"));
    if let Some(token) = response
        .body
        .get("access_token")
        .and_then(Value::as_str)
    {
        world
            .sts_issued_tokens
            .insert(agent.to_string(), token.to_string());
    }
    RecordedResponse {
        status: response.status,
        headers: response.headers,
        body: response.body,
    }
}

#[given(expr = "the MCP Access Point accepts tokens from the gateway's MCP issuer for scope {string}")]
fn access_point_accepts_mcp_issuer_tokens(
    world: &mut SurfaceWorld,
    scope: String,
) {
    let resource = access_point_resource(world);
    world
        .surface_config
        .mcp_issuer = true;
    world
        .surface_config
        .mcp_http
        .get_or_insert_with(|| json!({}))["authorization"] = json!({ "resource": resource, "scopes": [scope] });
}

#[given(expr = "the operator registers workload issuer {string} for the MCP Access Point with scope {string}")]
async fn operator_registers_workload_issuer(
    world: &mut SurfaceWorld,
    platform: String,
    scope: String,
) {
    register_workload_issuer(world, &platform, None, &[&scope], false).await;
}

#[given(expr = "the operator registers workload issuer {string} for agents whose {string} claim is {string}")]
async fn operator_registers_shared_workload_issuer(
    world: &mut SurfaceWorld,
    platform: String,
    claim: String,
    value: String,
) {
    register_workload_issuer(world, &platform, Some((&claim, &value)), &["read"], false).await;
}

#[given(
    expr = "the operator registers workload issuer {string} for agents whose {string} claim is {string}, accepting untyped grants"
)]
async fn operator_registers_shared_workload_issuer_accepting_untyped_grants(
    world: &mut SurfaceWorld,
    platform: String,
    claim: String,
    value: String,
) {
    register_workload_issuer(world, &platform, Some((&claim, &value)), &["read"], true).await;
}

#[given(expr = "the operator registers workload issuer {string} of tenant {string} for the MCP Access Point")]
async fn operator_registers_workload_issuer_of_tenant(
    world: &mut SurfaceWorld,
    platform: String,
    tenant: String,
) {
    let mut body = workload_issuer_body(world, &platform, None, &["read"], false);
    body["name"] = json!(format!("BDD platform {platform} of {tenant}"));
    body["tenant_id"] = json!(tenant);
    let response = send_as_administrator(world, reqwest::Method::POST, WORKLOAD_ISSUERS, Some(&body)).await;
    assert_eq!(response.status, 201, "registration of {tenant}: {}", response.body);
}

#[given(expr = "the operator has given the surface to tenant {string}")]
async fn operator_has_given_surface_to_tenant(
    world: &mut SurfaceWorld,
    tenant: String,
) {
    let surface = crate::steps::credential_save::stored_surface(world).await;
    let surface_id = surface["surface_id"]
        .as_str()
        .expect("the stored surface has an id");
    let path = format!("/v1/tenant-ownership/surfaces/{surface_id}");
    let response =
        send_as_administrator(world, reqwest::Method::PUT, &path, Some(&json!({ "tenant_id": tenant }))).await;
    assert_eq!(response.status, 200, "giving the surface to {tenant}: {}", response.body);
}

#[given(expr = "agent {string} of workload issuer {string} holds a workload authorization grant")]
fn agent_holds_grant(
    world: &mut SurfaceWorld,
    agent: String,
    platform: String,
) {
    hold_grant(world, &agent, &platform, None, WORKLOAD_GRANT_TYP);
}

#[given(
    expr = "agent {string} of workload issuer {string} holds a workload authorization grant with {string} set to {string}"
)]
fn agent_holds_grant_with_claim(
    world: &mut SurfaceWorld,
    agent: String,
    platform: String,
    claim: String,
    value: String,
) {
    hold_grant(world, &agent, &platform, Some((&claim, &value)), WORKLOAD_GRANT_TYP);
}

/// A grant typed `JWT`, as a platform that does not type its grants signs one.
#[given(expr = "agent {string} of workload issuer {string} holds an untyped grant with {string} set to {string}")]
fn agent_holds_untyped_grant_with_claim(
    world: &mut SurfaceWorld,
    agent: String,
    platform: String,
    claim: String,
    value: String,
) {
    hold_grant(world, &agent, &platform, Some((&claim, &value)), "JWT");
}

#[given(
    expr = "agent {string} of workload issuer {string} holds an untyped grant issued an hour ago with {string} set to {string}"
)]
fn agent_holds_old_untyped_grant_with_claim(
    world: &mut SurfaceWorld,
    agent: String,
    platform: String,
    claim: String,
    value: String,
) {
    let issued_at = crate::bdd_support::jwt::now_secs() - 3600;
    hold_grant_issued_at(world, &agent, &platform, Some((&claim, &value)), "JWT", issued_at);
}

#[given(expr = "the operator also registers workload issuer {string} for resource {string}")]
async fn operator_also_registers_workload_issuer_for_resource(
    world: &mut SurfaceWorld,
    platform: String,
    resource: String,
) {
    let mut body = workload_issuer_body(world, &platform, None, &["read"], false);
    body["name"] = json!(format!("BDD platform {platform}, second resource"));
    body["allowed_resources"] = json!([resource]);
    let response = send_as_administrator(world, reqwest::Method::POST, WORKLOAD_ISSUERS, Some(&body)).await;
    assert_eq!(response.status, 201, "second registration: {}", response.body);
}

#[given(expr = "agent {string} has presented its workload authorization grant for the MCP Access Point")]
async fn agent_has_presented_grant(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let resource = access_point_resource(world);
    let response = present_grant(world, &agent, &resource, false, None).await;
    assert_eq!(response.status, 200, "the first presentation of the grant: {}", response.body);
}

#[when(expr = "agent {string} presents its workload authorization grant for the MCP Access Point")]
async fn agent_presents_grant(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let resource = access_point_resource(world);
    world.caller_response = Some(present_grant(world, &agent, &resource, false, None).await);
}

#[when(expr = "agent {string} presents its workload authorization grant for resource {string}")]
async fn agent_presents_grant_for_resource(
    world: &mut SurfaceWorld,
    agent: String,
    resource: String,
) {
    world.caller_response = Some(present_grant(world, &agent, &resource, false, None).await);
}

#[when(expr = "agent {string} presents its workload authorization grant and authenticates with a secret")]
async fn agent_presents_grant_with_client_credentials(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let resource = access_point_resource(world);
    world.caller_response = Some(present_grant(world, &agent, &resource, true, None).await);
}

#[when(expr = "agent {string} asks the MCP Access Point for available tools with the token it was issued")]
async fn agent_lists_tools_with_issued_token(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let token = world
        .sts_issued_tokens
        .get(&agent)
        .cloned()
        .expect("the agent must have been issued a token");
    crate::steps::when::ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {token}"))],
    )
    .await;
}

#[when("a caller reads the MCP issuer's authorization server metadata")]
async fn client_reads_mcp_issuer_metadata(world: &mut SurfaceWorld) {
    // Opens the admin session too, which applies feature flags chosen before the gateway started.
    crate::steps::when::ensure_admin_session(world).await;
    let port = world
        .infra
        .as_ref()
        .expect("gateway infra must be running")
        .gateway_port;
    let response = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}{MCP_ISSUER_METADATA}"))
        .send()
        .await
        .expect("read the MCP issuer metadata");
    let status = response.status().as_u16();
    let body = response
        .json::<Value>()
        .await
        .unwrap_or(Value::Null);
    world.caller_response = Some(RecordedResponse {
        status,
        headers: Default::default(),
        body,
    });
}

#[then("the issued token is scoped to the MCP Access Point")]
fn issued_token_is_for_the_access_point(world: &mut SurfaceWorld) {
    let token = world
        .caller_response
        .as_ref()
        .and_then(|response| response.body["access_token"].as_str())
        .expect("a token was issued");
    let claims = crate::steps::sts::token_claims(token);
    assert_eq!(claims["aud"], access_point_resource(world), "{claims}");
    assert_eq!(claims["iss"], mcp_issuer(), "{claims}");
}

#[then("the metadata does not list the workload authorization grant profile")]
fn metadata_does_not_list_the_profile(world: &mut SurfaceWorld) {
    let body = &world
        .caller_response
        .as_ref()
        .expect("the metadata was read")
        .body;
    assert!(
        body.get("authorization_grant_profiles_supported")
            .is_none(),
        "{body}"
    );
    assert!(body["issuer"].is_string(), "the MCP issuer still answers: {body}");
}

#[then("the metadata lists the workload authorization grant profile")]
fn metadata_lists_the_profile(world: &mut SurfaceWorld) {
    let body = &world
        .caller_response
        .as_ref()
        .expect("the metadata was read")
        .body;
    assert_eq!(body["authorization_grant_profiles_supported"], json!([WORKLOAD_GRANT_PROFILE]), "{body}");
    assert!(
        body["grant_types_supported"]
            .as_array()
            .is_some_and(|grants| grants.contains(&json!(GRANT_JWT_BEARER))),
        "{body}"
    );
}

/// Saves the stored surface with its `mcp_http.authorization` changed by `edit`, as the Surface
/// Builder's PUT does, and checks the save succeeded.
async fn save_surface_resource_authorization(
    world: &mut SurfaceWorld,
    edit: impl FnOnce(&mut serde_json::Map<String, Value>),
) {
    crate::steps::when::ensure_admin_session(world).await;
    let mut surface = crate::steps::credential_save::stored_surface(world).await;
    let http = surface["mcp_http"]
        .as_object_mut()
        .expect("the stored surface protects its MCP Access Point");
    edit(http);
    crate::steps::credential_save::save_surface(world, &surface).await;
    let saved = world
        .admin_response
        .take()
        .expect("the admin API must answer");
    assert_eq!(saved.status, 200, "saving the surface: {}", saved.body);
}

#[given("the operator has saved the surface without its resource authorization")]
async fn operator_has_saved_surface_without_resource_authorization(world: &mut SurfaceWorld) {
    save_surface_resource_authorization(world, |http| {
        http.remove("authorization");
    })
    .await;
}

#[given("the operator has saved the surface with its resource authorization set to null")]
async fn operator_has_saved_surface_with_null_resource_authorization(world: &mut SurfaceWorld) {
    save_surface_resource_authorization(world, |http| {
        http.insert("authorization".to_string(), Value::Null);
    })
    .await;
}

#[when("a caller reads the MCP Access Point's protected resource metadata")]
async fn caller_reads_access_point_protected_resource_metadata(world: &mut SurfaceWorld) {
    crate::steps::when::ensure_admin_session(world).await;
    let port = world
        .infra
        .as_ref()
        .expect("gateway infra must be running")
        .gateway_port;
    let response = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/.well-known/oauth-protected-resource{}", world.surface_config.route))
        .send()
        .await
        .expect("read the protected resource metadata");
    let status = response.status().as_u16();
    let body = response
        .json::<Value>()
        .await
        .unwrap_or(Value::Null);
    world.caller_response = Some(RecordedResponse {
        status,
        headers: Default::default(),
        body,
    });
}

#[then("the metadata names the gateway's MCP issuer as the authorization server")]
fn metadata_names_the_mcp_issuer(world: &mut SurfaceWorld) {
    let body = &world
        .caller_response
        .as_ref()
        .expect("the metadata must have been read")
        .body;
    assert_eq!(body["resource"], json!(access_point_resource(world)), "{body}");
    assert_eq!(body["authorization_servers"], json!([mcp_issuer()]), "{body}");
}

fn surface_routing_settings(world: &SurfaceWorld) -> &Value {
    &world
        .admin_response
        .as_ref()
        .expect("the surface routing settings must have been read")
        .body
}

#[then("the surface routing settings name the gateway's MCP issuer")]
fn surface_routing_settings_name_the_mcp_issuer(world: &mut SurfaceWorld) {
    let body = surface_routing_settings(world);
    assert_eq!(body["mcp_issuer"], json!(mcp_issuer()), "surface routing settings: {body}");
}

#[then("the surface routing settings name no MCP issuer")]
fn surface_routing_settings_name_no_mcp_issuer(world: &mut SurfaceWorld) {
    let body = surface_routing_settings(world);
    assert!(
        body.get("mcp_issuer")
            .is_some_and(Value::is_null),
        "surface routing settings: {body}"
    );
}

#[then(
    expr = "MCP server {string} received the forwarded request with a VP proving the Agent DID of agent {string}'s token subject"
)]
fn mcp_server_received_a_vp_for_the_agents_token_subject(
    world: &mut SurfaceWorld,
    server_name: String,
    agent: String,
) {
    let token = world
        .sts_issued_tokens
        .get(&agent)
        .expect("the agent must have been issued a token");
    let subject = crate::steps::sts::token_claims(token)["sub"]
        .as_str()
        .expect("the issued token names a subject")
        .to_string();
    let context = format!("MCP server '{server_name}'");
    let request = crate::steps::then::get_mcp_request_for_actor(world, &server_name);
    crate::steps::then::assert_binding_vp_identifies(
        &crate::steps::then::get_mcp_binding_extension(request, &context),
        &context,
        &[("credential_type", "jwt_claim"), ("claim", "sub"), ("value", &subject)],
    );
}

#[given(
    expr = "the operator registers workload issuer {string} for the MCP Access Point with a token lifetime of {int} seconds"
)]
async fn operator_registers_workload_issuer_with_a_lifetime_cap(
    world: &mut SurfaceWorld,
    platform: String,
    seconds: u64,
) {
    let mut body = workload_issuer_body(world, &platform, None, &["read"], false);
    body["max_ttl_secs"] = json!(seconds);
    let response = send_as_administrator(world, reqwest::Method::POST, WORKLOAD_ISSUERS, Some(&body)).await;
    assert_eq!(response.status, 201, "workload issuer registration: {}", response.body);
}

#[when(expr = "the operator registers a second workload issuer for the grants of {string}")]
async fn operator_registers_an_overlapping_workload_issuer(
    world: &mut SurfaceWorld,
    platform: String,
) {
    let mut body = workload_issuer_body(world, &platform, None, &["read"], false);
    body["name"] = json!("BDD second registration");
    let response = send_as_administrator(world, reqwest::Method::POST, WORKLOAD_ISSUERS, Some(&body)).await;
    world.admin_response = Some(response);
}

#[when(expr = "operator {string} registers workload issuer {string}")]
async fn operator_with_a_role_registers_a_workload_issuer(
    world: &mut SurfaceWorld,
    operator: String,
    platform: String,
) {
    let body = workload_issuer_body(world, &platform, None, &["read"], false);
    let response = crate::steps::management_routes::send(
        world,
        crate::steps::management_routes::Caller::Operator(&operator),
        reqwest::Method::POST,
        WORKLOAD_ISSUERS,
        Some(&body),
    )
    .await;
    world.admin_response = Some(response);
}

#[given(expr = "the operator has deleted workload issuer {string}")]
async fn operator_has_deleted_workload_issuer(
    world: &mut SurfaceWorld,
    platform: String,
) {
    let listed = send_as_administrator(world, reqwest::Method::GET, WORKLOAD_ISSUERS, None).await;
    let issuer = platform_issuer(&platform);
    let id = listed
        .body
        .as_array()
        .and_then(|issuers| {
            issuers
                .iter()
                .find(|registered| registered["issuer"] == json!(issuer))
        })
        .and_then(|registered| registered["id"].as_str())
        .unwrap_or_else(|| panic!("workload issuer '{platform}' must be registered: {}", listed.body))
        .to_string();
    let deleted =
        send_as_administrator(world, reqwest::Method::DELETE, &format!("{WORKLOAD_ISSUERS}/{id}"), None).await;
    assert_eq!(deleted.status, 204, "deleting the workload issuer: {}", deleted.body);
}

#[when(expr = "agent {string} presents its workload authorization grant for scope {string}")]
async fn agent_presents_grant_for_scope(
    world: &mut SurfaceWorld,
    agent: String,
    scope: String,
) {
    let resource = access_point_resource(world);
    world.caller_response = Some(present_grant(world, &agent, &resource, false, Some(&scope)).await);
}

#[then(expr = "the issued token lasts {int} seconds")]
fn issued_token_lasts(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("a token was issued");
    assert_eq!(response.body["expires_in"], json!(seconds), "{}", response.body);
}

#[then("the issued token names a workload subject, which no user has")]
fn issued_token_names_a_workload_subject(world: &mut SurfaceWorld) {
    let token = world
        .caller_response
        .as_ref()
        .and_then(|response| response.body["access_token"].as_str())
        .expect("a token was issued");
    let claims = crate::steps::sts::token_claims(token);
    assert!(
        claims["sub"]
            .as_str()
            .is_some_and(|subject| subject.starts_with("urn:affinidi:mcp:workload:")),
        "{claims}"
    );
}
