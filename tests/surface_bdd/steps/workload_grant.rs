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
    crate::steps::when::ensure_admin_session(world).await;
    let admin = world
        .admin_client
        .clone()
        .expect("admin client must exist");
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
    let response = admin
        .send_recorded_json(reqwest::Method::POST, "/v1/sts/workload-issuers", Some(&body))
        .await
        .unwrap_or_else(|error| panic!("register workload issuer: {error}"));
    assert_eq!(response.status, 201, "workload issuer registration: {}", response.body);
}

fn hold_grant(
    world: &mut SurfaceWorld,
    agent: &str,
    platform: &str,
    extra: Option<(&str, &str)>,
    typ: &str,
) {
    let now = crate::bdd_support::jwt::now_secs();
    let mut claims = json!({
        "iss": platform_issuer(platform),
        "sub": format!("{}/agent/{agent}", platform_issuer(platform)),
        "aud": [mcp_issuer()],
        "iat": now,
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
) -> RecordedResponse {
    crate::steps::when::ensure_gateway_running(world).await;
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
    let form = vec![
        ("grant_type".to_string(), GRANT_JWT_BEARER.to_string()),
        ("assertion".to_string(), grant),
        ("resource".to_string(), resource.to_string()),
    ];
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

#[given(expr = "agent {string} has presented its workload authorization grant for the MCP Access Point")]
async fn agent_has_presented_grant(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let resource = access_point_resource(world);
    let response = present_grant(world, &agent, &resource, false).await;
    assert_eq!(response.status, 200, "the first presentation of the grant: {}", response.body);
}

#[when(expr = "agent {string} presents its workload authorization grant for the MCP Access Point")]
async fn agent_presents_grant(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let resource = access_point_resource(world);
    world.caller_response = Some(present_grant(world, &agent, &resource, false).await);
}

#[when(expr = "agent {string} presents its workload authorization grant for resource {string}")]
async fn agent_presents_grant_for_resource(
    world: &mut SurfaceWorld,
    agent: String,
    resource: String,
) {
    world.caller_response = Some(present_grant(world, &agent, &resource, false).await);
}

#[when(expr = "agent {string} presents its workload authorization grant and authenticates with a secret")]
async fn agent_presents_grant_with_client_credentials(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let resource = access_point_resource(world);
    world.caller_response = Some(present_grant(world, &agent, &resource, true).await);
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
    crate::steps::when::ensure_gateway_running(world).await;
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
    use base64::Engine as _;
    let token = world
        .caller_response
        .as_ref()
        .and_then(|response| response.body["access_token"].as_str())
        .expect("a token was issued")
        .to_string();
    let payload = token
        .split('.')
        .nth(1)
        .expect("a compact JWT");
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON claims");
    assert_eq!(claims["aud"], access_point_resource(world), "{claims}");
    assert_eq!(claims["iss"], mcp_issuer(), "{claims}");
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
