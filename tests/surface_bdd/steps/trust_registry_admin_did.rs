use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::{Value, json};

use crate::steps::credential_save::send;
use crate::steps::given::create_unconnected_trust_registry;
use crate::world::SurfaceWorld;

const REGISTRY_NAME: &str = "bdd-admin-did-registry";
const REGISTRY_DID: &str = "did:web:registry.example";
const UNREACHABLE_MEDIATOR_DID: &str = "did:web:127.0.0.1%3A1";

fn admin_did_registry(fields: Value) -> Value {
    let mut body = json!({
        "name": REGISTRY_NAME,
        "description": "",
        "transport": "admin_did",
        "did_method": "peer",
    });
    for (key, value) in fields
        .as_object()
        .expect("registry fields are an object")
    {
        body[key] = value.clone();
    }
    body
}

async fn add_registry(
    world: &mut SurfaceWorld,
    body: Value,
) {
    let response = send(world, Method::POST, "/v1/trust-registries", Some(&body)).await;
    world.admin_response = Some(response);
}

async fn stored_admin_did_registry(world: &mut SurfaceWorld) -> Option<Value> {
    let response = send(world, Method::GET, "/v1/trust-registries", None).await;
    assert_eq!(response.status, 200, "listing trust registries: {}", response.body);
    response
        .body
        .as_array()
        .expect("the trust registry list is an array")
        .iter()
        .find(|registry| registry["name"] == REGISTRY_NAME)
        .cloned()
}

#[when(expr = "the operator adds an admin DID trust registry for registry {string} with no mediator")]
async fn adds_registry_without_mediator(
    world: &mut SurfaceWorld,
    registry_did: String,
) {
    add_registry(world, admin_did_registry(json!({"registry_did": registry_did}))).await;
}

#[when("the operator adds an admin DID trust registry that also gives an OOB invitation URL")]
async fn adds_registry_with_oob_url(world: &mut SurfaceWorld) {
    let body = admin_did_registry(json!({
        "registry_did": REGISTRY_DID,
        "mediator_did": "did:web:mediator.example",
        "oob_url": "https://registry.example/oob?_oobid=bdd",
    }));
    add_registry(world, body).await;
}

#[when("the operator adds an admin DID trust registry whose mediator cannot be reached")]
async fn adds_registry_with_unreachable_mediator(world: &mut SurfaceWorld) {
    let body = admin_did_registry(json!({
        "registry_did": REGISTRY_DID,
        "mediator_did": UNREACHABLE_MEDIATOR_DID,
    }));
    add_registry(world, body).await;
}

#[then("no admin DID trust registry is stored")]
async fn no_registry_is_stored(world: &mut SurfaceWorld) {
    let stored = stored_admin_did_registry(world).await;
    assert!(stored.is_none(), "a refused request stores nothing, found {stored:?}");
}

#[then("the admin DID trust registry is stored as failed without a gateway DID")]
async fn registry_is_stored_failed(world: &mut SurfaceWorld) {
    let stored = stored_admin_did_registry(world)
        .await
        .expect("the registry is stored");
    assert_eq!(stored["transport"], "admin_did", "{stored}");
    assert_eq!(stored["connection_status"], "failed", "{stored}");
    assert_eq!(stored["registry_did"], REGISTRY_DID, "{stored}");
    assert_eq!(stored["mediator_did"], UNREACHABLE_MEDIATOR_DID, "{stored}");
    assert!(
        stored
            .get("our_did")
            .is_none(),
        "no gateway DID is kept for a setup that failed: {stored}"
    );
}

#[given("a trust registry reached through its connection point")]
async fn connection_point_registry(world: &mut SurfaceWorld) {
    world.trust_registry_id = Some(create_unconnected_trust_registry(world).await);
}

#[when("the operator checks the trust registry's access")]
async fn checks_access(world: &mut SurfaceWorld) {
    let id = world
        .trust_registry_id
        .clone()
        .expect("a trust registry was added");
    let response = send(world, Method::POST, &format!("/v1/trust-registries/{id}/check-access"), None).await;
    world.admin_response = Some(response);
}
