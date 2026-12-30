use cucumber::{given, then, when};
use reqwest::{Method, header};
use serde_json::{Value, json};

use crate::bdd_support::admin_client::recorded_response_keeping_text;
use crate::steps::remote_gateway_seed::SeededRemoteGateway;
use crate::steps::when::ensure_admin_session;
use crate::support::send;
use crate::world::SurfaceWorld;

const TENANT_HEADER: &str = "x-external-account";

#[given(expr = "remote gateway {string} is connected through a {string} Connection Point")]
async fn remote_gateway_is_connected_through(
    world: &mut SurfaceWorld,
    name: String,
    did_method: String,
) {
    seed_connected_gateway(world, name, did_method.clone(), did_method);
}

#[given(expr = "remote gateway {string} is connected through a {string} Connection Point stored as {string}")]
async fn remote_gateway_is_connected_through_stored_as(
    world: &mut SurfaceWorld,
    name: String,
    did_method: String,
    stored_did_method: String,
) {
    seed_connected_gateway(world, name, did_method, stored_did_method);
}

fn seed_connected_gateway(
    world: &mut SurfaceWorld,
    name: String,
    did_method: String,
    stored_did_method: String,
) {
    assert!(world.infra.is_none(), "a connected gateway is seeded before the gateway starts");
    let id = format!("bdd-{name}");
    world
        .seeded_remote_gateways
        .push(SeededRemoteGateway {
            id: id.clone(),
            name: name.clone(),
            did_method,
            stored_did_method,
        });
    world
        .remote_gateways
        .insert(name, id);
}

#[given(expr = "a personal access token of tenant {string} with scopes {string} on every gateway")]
async fn tenant_gateway_personal_access_token(
    world: &mut SurfaceWorld,
    tenant: String,
    scopes: String,
) {
    ensure_admin_session(world).await;
    let scopes: Vec<&str> = scopes
        .split(',')
        .map(str::trim)
        .collect();
    let request = json!({
        "name": "gateways token",
        "scopes": scopes,
        "resource_pattern": format!("TENANT:${{{TENANT_HEADER}}}:gateways:.*"),
        "required_headers": [{"name": TENANT_HEADER, "pattern": tenant}],
    });
    let mut headers = header::HeaderMap::new();
    headers.insert(TENANT_HEADER, header::HeaderValue::from_str(&tenant).expect("a tenant header"));
    let client = world
        .admin_client
        .as_ref()
        .expect("the operator session must exist")
        .personal_access_token_client(&request, headers)
        .await;
    world.personal_access_token_client = Some(client);
}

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

/// Its refusals are plain text, so the body is kept as a JSON string.
async fn make_didcomm_post_quantum_safe(
    world: &mut SurfaceWorld,
    gateway_id: &str,
) {
    ensure_admin_session(world).await;
    let path = format!("/v1/gateways/{gateway_id}/didcomm/ml-kem");
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json_keeping_text::<Value>(Method::POST, &path, None)
        .await
        .unwrap_or_else(|error| panic!("{path} through admin API: {error}"));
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

#[when(expr = "the personal access token makes the DIDComm of gateway {string} post-quantum safe")]
async fn personal_access_token_makes_gateway_didcomm_post_quantum_safe(
    world: &mut SurfaceWorld,
    name: String,
) {
    let path = format!("/v1/gateways/{}/didcomm/ml-kem", remote_gateway_id(world, &name));
    let port = world
        .infra
        .as_ref()
        .expect("the gateway must be running")
        .gateway_port;
    let response = world
        .personal_access_token_client
        .as_ref()
        .expect("the operator holds a personal access token")
        .post(format!("http://127.0.0.1:{port}/api{path}"))
        .send()
        .await
        .unwrap_or_else(|error| panic!("{path} with the personal access token: {error}"));
    world.admin_response = Some(
        recorded_response_keeping_text(response)
            .await
            .unwrap_or_else(|error| panic!("reading the {path} response: {error}")),
    );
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

#[then(expr = "the gateway's DIDComm key agreement is {string}")]
async fn gateway_didcomm_key_agreement_is(
    world: &mut SurfaceWorld,
    posture: String,
) {
    let response = world
        .admin_response
        .as_ref()
        .expect("the operator has read a gateway");
    assert_eq!(response.status, 200, "reading the gateway: {}", response.body);
    assert_eq!(response.body["didcomm_key_agreement"], Value::String(posture), "{}", response.body);
}

#[when("the operator makes the DIDComm of the self gateway post-quantum safe")]
async fn operator_makes_self_gateway_didcomm_post_quantum_safe(world: &mut SurfaceWorld) {
    let id = world
        .self_gateway_id
        .clone()
        .expect("the operator has found the self gateway");
    make_didcomm_post_quantum_safe(world, &id).await;
}

async fn listed_gateway(
    world: &mut SurfaceWorld,
    name: &str,
) -> Value {
    let id = remote_gateway_id(world, name);
    let response = send(world, Method::GET, "/v1/gateways", None).await;
    assert_eq!(response.status, 200, "listing gateways: {}", response.body);
    response
        .body
        .as_array()
        .expect("the gateway list is an array")
        .iter()
        .find(|gateway| gateway["id"] == id.as_str())
        .unwrap_or_else(|| panic!("gateway {name} is listed in {}", response.body))
        .clone()
}

#[then(expr = "gateway {string} is listed without a DIDComm key agreement posture")]
async fn gateway_is_listed_without_posture(
    world: &mut SurfaceWorld,
    name: String,
) {
    let listed = listed_gateway(world, &name).await;
    assert!(
        listed
            .get("didcomm_key_agreement")
            .is_none_or(Value::is_null),
        "a gateway without Connection Points has no posture: {listed}"
    );
}

#[then(expr = "gateway {string} is listed with DIDComm key agreement {string}")]
async fn gateway_is_listed_with_posture(
    world: &mut SurfaceWorld,
    name: String,
    posture: String,
) {
    let listed = listed_gateway(world, &name).await;
    assert_eq!(listed["didcomm_key_agreement"], Value::String(posture), "{listed}");
}
