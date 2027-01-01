use cucumber::{then, when};
use reqwest::Method;
use serde_json::json;

use crate::steps::when::ensure_admin_session;
use crate::support::send;
use crate::world::SurfaceWorld;

const PROXY_ID: &str = "bdd-spec-limits";

#[when(expr = "the operator creates an MCP proxy whose OpenAPI spec holds {int} values")]
async fn creates_mcp_proxy_with_many_values(
    world: &mut SurfaceWorld,
    values: usize,
) {
    let spec = format!(
        "openapi: 3.0.0\ninfo: {{title: Limits, version: '1'}}\npaths: {{}}\nx-values: [{}]\n",
        vec!["0"; values].join(",")
    );
    let body = json!({
        "id": PROXY_ID,
        "name": "Spec limits",
        "description": "",
        "base_url": "https://203.0.113.10",
        "openapi_spec": spec,
        "channel_prefix": "/mcp",
        "endpoint_path": "/spec-limits",
    });
    ensure_admin_session(world).await;
    // The refusal is plain text, which `send` would drop.
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json_keeping_text(Method::POST, "/v1/mcp-proxies", Some(&body))
        .await
        .expect("the gateway answers the create");
    world.admin_response = Some(response);
}

#[then("the admin API response says the OpenAPI spec is too large or too complex")]
async fn response_names_the_limit(world: &mut SurfaceWorld) {
    let response = world
        .admin_response
        .as_ref()
        .expect("an admin API response was recorded");
    assert!(
        response
            .body
            .to_string()
            .contains("OpenAPI spec is too large or too complex"),
        "unexpected response: {}",
        response.body
    );
}

#[then("no MCP proxy is stored")]
async fn no_mcp_proxy_is_stored(world: &mut SurfaceWorld) {
    let response = send(world, Method::GET, &format!("/v1/mcp-proxies/{PROXY_ID}"), None).await;
    assert_eq!(response.status, 404, "the refused MCP proxy was stored: {}", response.body);
}
