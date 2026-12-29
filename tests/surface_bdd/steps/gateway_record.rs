use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::Value;

use crate::steps::remote_gateway_seed::SeededRemoteGateway;
use crate::steps::when::ensure_admin_session;
use crate::support::send;
use crate::world::SurfaceWorld;

#[given(expr = "remote gateway {string} is connected through a {string} Connection Point")]
async fn remote_gateway_is_connected_through(
    world: &mut SurfaceWorld,
    name: String,
    did_method: String,
) {
    assert!(world.infra.is_none(), "a connected gateway is seeded before the gateway starts");
    let id = format!("bdd-{name}");
    world
        .seeded_remote_gateways
        .push(SeededRemoteGateway {
            id: id.clone(),
            name: name.clone(),
            did_method,
        });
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

#[when(expr = "the operator posts to the ML-KEM path of gateway {string}")]
async fn operator_posts_to_ml_kem_path(
    world: &mut SurfaceWorld,
    name: String,
) {
    ensure_admin_session(world).await;
    let path = format!("/v1/gateways/{}/didcomm/ml-kem", remote_gateway_id(world, &name));
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json_keeping_text::<Value>(Method::POST, &path, None)
        .await
        .unwrap_or_else(|error| panic!("{path} through admin API: {error}"));
    world.admin_response = Some(response);
}

#[when(expr = "the operator reads gateway {string}")]
async fn operator_reads_gateway(
    world: &mut SurfaceWorld,
    name: String,
) {
    let path = format!("/v1/gateways/{}", remote_gateway_id(world, &name));
    let response = send(world, Method::GET, &path, None).await;
    world.admin_response = Some(response);
}

#[then("the gateway's record has no DIDComm key agreement")]
async fn gateway_record_has_no_key_agreement(world: &mut SurfaceWorld) {
    let response = world
        .admin_response
        .as_ref()
        .expect("the operator has read a gateway");
    assert_eq!(response.status, 200, "reading the gateway: {}", response.body);
    assert!(
        response
            .body
            .get("didcomm_key_agreement")
            .is_none(),
        "{}",
        response.body
    );
}

#[then(expr = "gateway {string} is listed without a DIDComm key agreement")]
async fn gateway_is_listed_without_key_agreement(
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
        .unwrap_or_else(|| panic!("gateway {name} is listed in {}", response.body));
    assert!(
        listed
            .get("didcomm_key_agreement")
            .is_none(),
        "{listed}"
    );
}
