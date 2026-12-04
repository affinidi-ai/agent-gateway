use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::{Value, json};

use crate::bdd_support::oob_invitation::ServedInvitation;
use crate::support::send;
use crate::world::SurfaceWorld;

/// The feature flag that lets this gateway add payment gateways.
const AGENT_PAY_FLAG: &str = "agent_pay_delegation";

/// The id the gateway assigned mediator `name`.
fn mediator_id(
    world: &SurfaceWorld,
    name: &str,
) -> String {
    world
        .mediators
        .get(name)
        .unwrap_or_else(|| panic!("mediator {name} was stored"))
        .clone()
}

/// The remote gateways listed on `path`: every gateway but this one.
async fn remote_gateways(
    world: &mut SurfaceWorld,
    path: &str,
) -> Vec<Value> {
    let response = send(world, Method::GET, path, None).await;
    assert_eq!(response.status, 200, "listing {path}: {}", response.body);
    response
        .body
        .as_array()
        .unwrap_or_else(|| panic!("{path} lists an array: {}", response.body))
        .iter()
        .filter(|gateway| gateway["gateway_type"] != "self")
        .cloned()
        .collect()
}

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

/// Reads the self gateway's id from the gateway list, for the Connection Point
/// a later step creates on it.
#[given("the operator has found the self gateway")]
async fn operator_has_found_the_self_gateway(world: &mut SurfaceWorld) {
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
    world.self_gateway_id = Some(gateway_id);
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
    let mediator_id = mediator_id(world, &mediator);
    let gateway_id = world
        .self_gateway_id
        .clone()
        .expect("the operator has found the self gateway");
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

/// The invitation's mediator is on this machine, so only the acceptor mediator
/// decides whether a did:web can sign in. Served before the gateway starts, since
/// its egress allow-list must name the server.
#[given("another gateway has published an OOB invitation from a mediator on this machine")]
async fn another_gateway_has_published_an_invitation(world: &mut SurfaceWorld) {
    assert!(world.infra.is_none(), "the invitation is published before the gateway starts");
    world.served_invitation = Some(ServedInvitation::start().await);
}

#[given("adding payment gateways is turned on")]
async fn adding_payment_gateways_is_turned_on(world: &mut SurfaceWorld) {
    match &world.admin_client {
        Some(client) => client
            .set_feature_flags(&[(AGENT_PAY_FLAG, true)])
            .await
            .expect("turn on adding payment gateways"),
        None => world
            .pending_feature_flags
            .push((AGENT_PAY_FLAG.to_string(), true)),
    }
}

#[when(
    regex = r#"^the operator accepts the OOB invitation as a (peer|payment) gateway with DID method "([^"]+)" using mediator "([^"]+)"$"#
)]
async fn accepts_the_invitation(
    world: &mut SurfaceWorld,
    role: String,
    did_method: String,
    mediator: String,
) {
    let mediator_id = mediator_id(world, &mediator);
    let oob_url = world
        .served_invitation
        .as_ref()
        .expect("another gateway has published an OOB invitation")
        .url();
    let path = match role.as_str() {
        "payment" => "/v1/payment-gateways/connect-via-oob",
        _ => "/v1/gateways/connect-via-oob",
    };
    let body = json!({
        "oob_url": oob_url,
        "secret": "bdd-secret",
        "name": "bravo",
        "description": "",
        "did_method": did_method,
        "acceptor_mediator_id": mediator_id,
    });
    let response = send(world, Method::POST, path, Some(&body)).await;
    world.admin_response = Some(response);
}

#[then("no remote gateway is stored")]
async fn no_remote_gateway_is_stored(world: &mut SurfaceWorld) {
    for path in ["/v1/gateways", "/v1/payment-gateways"] {
        let stored = remote_gateways(world, path).await;
        assert!(stored.is_empty(), "a refused acceptance stores no remote gateway, found on {path}: {stored:?}");
    }
}

/// Sent with `operator`'s own session, so only the permissions of their role count.
#[when(expr = "operator {string} reads the DID methods a new payment gateway can use")]
async fn operator_reads_the_payment_gateway_did_methods(
    world: &mut SurfaceWorld,
    operator: String,
) {
    let path = "/v1/payment-gateways/did-methods";
    let response = world
        .operator_clients
        .get(&operator)
        .unwrap_or_else(|| panic!("operator '{operator}' must have a role before calling {path}"))
        .send_recorded_json(Method::GET, path, None::<&Value>)
        .await
        .unwrap_or_else(|error| panic!("{path} as operator '{operator}': {error}"));
    world.admin_response = Some(response);
}

#[when("the operator reads the DID methods a new Connection Point can use")]
async fn reads_the_did_methods(world: &mut SurfaceWorld) {
    let response = send(world, Method::GET, "/v1/connection-points/did-methods", None).await;
    world.admin_response = Some(response);
}

/// The gateway under test serves its DIDs on `localhost:<its port>`.
#[then("the DID domain on localhost is reported as local and on this machine only")]
fn did_domain_is_reported_as_loopback(world: &mut SurfaceWorld) {
    let body = &world
        .admin_response
        .as_ref()
        .expect("the DID methods were read")
        .body;
    let did_host = body["did_host"]
        .as_str()
        .unwrap_or_else(|| panic!("the DID methods name the DID domain: {body}"));
    assert!(did_host == "localhost" || did_host.starts_with("localhost:"), "the DID domain is on localhost in {body}");
    assert_eq!(body["did_host_is_local"], Value::Bool(true), "the DID domain is local in {body}");
    assert_eq!(body["did_host_is_loopback"], Value::Bool(true), "the DID domain is loopback in {body}");
}

#[then("did:web is reported as unresolvable on it")]
fn did_web_is_reported_unresolvable(world: &mut SurfaceWorld) {
    let body = &world
        .admin_response
        .as_ref()
        .expect("the DID methods were read")
        .body;
    assert_eq!(body["did_web_unresolvable"], Value::Bool(true), "did:web is unresolvable in {body}");
}

#[then(expr = "the recommended DID method is {string}")]
fn recommended_did_method_is(
    world: &mut SurfaceWorld,
    did_method: String,
) {
    let body = &world
        .admin_response
        .as_ref()
        .expect("the DID methods were read")
        .body;
    assert_eq!(body["recommended"], Value::String(did_method), "the recommended DID method in {body}");
}

#[when("the operator lists the mediators")]
async fn lists_the_mediators(world: &mut SurfaceWorld) {
    let response = send(world, Method::GET, "/v1/mediators", None).await;
    world.admin_response = Some(response);
}

#[then(regex = r#"^mediator "([^"]+)" is listed as (local|hosted)$"#)]
fn mediator_is_listed_as(
    world: &mut SurfaceWorld,
    name: String,
    locality: String,
) {
    let id = mediator_id(world, &name);
    let body = &world
        .admin_response
        .as_ref()
        .expect("the mediators were listed")
        .body;
    let listed = body
        .as_array()
        .unwrap_or_else(|| panic!("the mediator list is an array: {body}"))
        .iter()
        .find(|mediator| mediator["id"] == id.as_str())
        .unwrap_or_else(|| panic!("mediator {name} is listed in {body}"));
    assert_eq!(
        listed["endpoint_is_local"],
        Value::Bool(locality == "local"),
        "endpoint_is_local of mediator {name}: {listed}"
    );
}
