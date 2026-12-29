use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::json;

use crate::bdd_support::custom_trust_agent::{CustomTrustAgent, custom_trust_agent_did};
use crate::steps::trust_agent_connection_key_rotation::{agent, body, connect_with};
use crate::support::send;
use crate::world::SurfaceWorld;

const NAME: &str = "Custom VTA";

#[given("the operator has connected a custom trust agent as a did:key and paired it")]
async fn connected_as_did_key_and_paired(world: &mut SurfaceWorld) {
    connect_with(world, "did_key", CustomTrustAgent::start().await, true).await;
}

#[when(expr = "the operator adds a custom trust agent connection that names control key algorithm {string}")]
async fn adds_connection_naming_an_algorithm(
    world: &mut SurfaceWorld,
    algorithm: String,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let agent = CustomTrustAgent::start().await;
    let body = json!({
        "name": NAME,
        "enabled": true,
        "transport": "https",
        "endpoint": agent.url,
        "vta_did": custom_trust_agent_did(),
        "default_context_id": "custom",
        "control_identity": "webvh",
        "control_key_algorithm": algorithm,
    });
    world.admin_response = Some(send(world, Method::POST, "/v1/vta/connections", Some(&body)).await);
}

#[then("the gateway has no trust agent connection named after the custom trust agent")]
async fn no_connection_named_after_the_custom_agent(world: &mut SurfaceWorld) {
    let listed = send(world, Method::GET, "/v1/vta/connections", None).await;
    assert_eq!(listed.status, 200, "{}", listed.body);
    assert!(
        !listed
            .body
            .as_array()
            .expect("a list")
            .iter()
            .any(|c| c["name"] == NAME),
        "{}",
        listed.body
    );
}

#[then("the custom connection is connected")]
async fn is_connected(world: &mut SurfaceWorld) {
    assert_eq!(body(world)["pairing"]["state"], "connected", "{}", body(world));
}

#[then(expr = "every Trust Task the trust agent received was signed with {string}")]
async fn every_task_signed_with(
    world: &mut SurfaceWorld,
    suite: String,
) {
    let suites = agent(world).proof_suites();
    assert!(suites.len() >= 2, "a sign-in and at least one signed Trust Task: {suites:?}");
    assert!(
        suites
            .iter()
            .all(|s| *s == suite),
        "{suites:?}"
    );
}
