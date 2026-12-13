use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::json;

use crate::support::send;
use crate::world::SurfaceWorld;

#[given(expr = "the operator has stored remote gateway {string}")]
async fn operator_has_stored_remote_gateway(
    world: &mut SurfaceWorld,
    name: String,
) {
    let body = json!({"name": name, "description": "", "did": format!("did:web:{name}.example.com")});
    let response = send(world, Method::POST, "/v1/gateways", Some(&body)).await;
    assert_eq!(response.status, 200, "storing remote gateway {name}: {}", response.body);
    let id = response.body["id"]
        .as_str()
        .expect("the stored gateway has an id")
        .to_string();
    world
        .remote_gateways
        .insert(name, id);
}

fn remote_gateway_id(
    world: &SurfaceWorld,
    name: &str,
) -> String {
    world
        .remote_gateways
        .get(name)
        .unwrap_or_else(|| panic!("remote gateway {name} was stored"))
        .clone()
}

async fn make_didcomm_post_quantum_safe(
    world: &mut SurfaceWorld,
    gateway_id: &str,
) {
    let path = format!("/v1/gateways/{gateway_id}/didcomm/ml-kem");
    let response = send(world, Method::POST, &path, None).await;
    world.admin_response = Some(response);
}

#[when(expr = "the operator makes the DIDComm of gateway {string} post-quantum safe")]
async fn operator_makes_gateway_didcomm_post_quantum_safe(
    world: &mut SurfaceWorld,
    name: String,
) {
    let id = remote_gateway_id(world, &name);
    make_didcomm_post_quantum_safe(world, &id).await;
}

#[when("the operator makes the DIDComm of the self gateway post-quantum safe")]
async fn operator_makes_self_gateway_didcomm_post_quantum_safe(world: &mut SurfaceWorld) {
    let id = world
        .self_gateway_id
        .clone()
        .expect("the operator has found the self gateway");
    make_didcomm_post_quantum_safe(world, &id).await;
}

#[then(expr = "gateway {string} is listed without a DIDComm key agreement posture")]
async fn gateway_is_listed_without_posture(
    world: &mut SurfaceWorld,
    name: String,
) {
    let id = remote_gateway_id(world, &name);
    let response = send(world, Method::GET, "/v1/gateways", None).await;
    assert_eq!(response.status, 200, "listing gateways: {}", response.body);
    let listed = response
        .body
        .as_array()
        .expect("the gateway list is an array")
        .iter()
        .find(|gateway| gateway["id"] == id.as_str())
        .unwrap_or_else(|| panic!("gateway {name} is listed in {}", response.body))
        .clone();
    assert!(
        listed
            .get("didcomm_key_agreement")
            .is_none_or(serde_json::Value::is_null),
        "a gateway without Connection Points has no posture: {listed}"
    );
}
