use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::{Value, json};

use crate::steps::credential_save::send;
use crate::world::SurfaceWorld;

async fn connection_points(world: &mut SurfaceWorld) -> Vec<Value> {
    let response = send(world, Method::GET, "/v1/connection-points", None).await;
    assert_eq!(response.status, 200, "listing connection points: {}", response.body);
    response
        .body
        .as_array()
        .expect("the connection point list is an array")
        .clone()
}

/// Stores a mediator whose DID document names `endpoint` as its HTTP endpoint.
/// Storing reads nothing from the mediator, so a hosted one needs no network.
#[given(expr = "mediator {string} is stored at {string}")]
async fn mediator_is_stored_at(
    world: &mut SurfaceWorld,
    name: String,
    endpoint: String,
) {
    let host = reqwest::Url::parse(&endpoint)
        .expect("the mediator endpoint is a URL")
        .host_str()
        .expect("the mediator endpoint has a host")
        .to_string();
    let did = format!("did:web:{host}");
    let body = json!({
        "name": name,
        "description": "",
        "did": did,
        "did_document": {
            "id": did,
            "service": [{
                "id": format!("{did}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{"uri": endpoint, "accept": ["didcomm/v2"]}],
            }],
        },
    });
    let response = send(world, Method::POST, "/v1/mediators", Some(&body)).await;
    assert_eq!(response.status, 200, "storing mediator {name}: {}", response.body);
    let id = response.body["id"]
        .as_str()
        .expect("the stored mediator has an id")
        .to_string();
    world
        .mediators
        .insert(name, id);
}

/// Waiting for mediator access stops after the DIDs are minted, before the first
/// mediator call, so a created Connection Point needs no live mediator.
#[when(
    expr = "the operator creates a Connection Point with DID method {string} through mediator {string} that waits for mediator access"
)]
async fn creates_connection_point(
    world: &mut SurfaceWorld,
    did_method: String,
    mediator: String,
) {
    let mediator_id = world
        .mediators
        .get(&mediator)
        .unwrap_or_else(|| panic!("mediator {mediator} was stored"))
        .clone();
    let gateways = send(world, Method::GET, "/v1/gateways", None).await;
    assert_eq!(gateways.status, 200, "listing gateways: {}", gateways.body);
    let gateway_id = gateways
        .body
        .as_array()
        .expect("the gateway list is an array")
        .iter()
        .find(|gateway| gateway["gateway_type"] == "self")
        .and_then(|gateway| gateway["id"].as_str())
        .expect("the gateway lists itself")
        .to_string();
    let body = json!({
        "gateway_id": gateway_id,
        "mediator_id": mediator_id,
        "name": "alpha",
        "description": "",
        "secret": "bdd-secret",
        "did_method": did_method,
        "await_mediator_access": true,
    });
    let response = send(world, Method::POST, "/v1/connection-points", Some(&body)).await;
    world.admin_response = Some(response);
}

#[then("no Connection Point is stored")]
async fn no_connection_point_is_stored(world: &mut SurfaceWorld) {
    let stored = connection_points(world).await;
    assert!(stored.is_empty(), "a refused request stores no Connection Point, found {stored:?}");
}

#[then(expr = "a Connection Point with DID method {string} is stored")]
async fn connection_point_with_did_method_is_stored(
    world: &mut SurfaceWorld,
    did_method: String,
) {
    let stored = connection_points(world).await;
    let methods: Vec<&Value> = stored
        .iter()
        .map(|point| &point["did_method"])
        .collect();
    assert_eq!(methods, vec![&Value::String(did_method)], "the stored Connection Points' DID methods");
}
