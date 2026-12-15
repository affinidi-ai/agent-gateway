use std::path::Path;

use cucumber::{given, then, when};
use reqwest::{Method, header};
use serde_json::{Value, json};

use crate::bdd_support::admin_client::recorded_response_keeping_text;
use crate::steps::when::ensure_admin_session;
use crate::support::send;
use crate::world::SurfaceWorld;

const TENANT_HEADER: &str = "x-external-account";

/// A remote gateway with one disabled Connection Point, so no listener dials a mediator.
#[derive(Debug, Clone)]
pub struct SeededRemoteGateway {
    id: String,
    name: String,
    did_method: String,
}

/// Writes each seeded gateway and its Connection Point as plaintext records under `storage`,
/// which the gateway encrypts when it loads them.
pub fn seed_remote_gateways(
    storage: &Path,
    seeded: &[SeededRemoteGateway],
) {
    for gateway in seeded {
        let now = "2026-01-01T00:00:00Z";
        let record = json!({
            "id": gateway.id,
            "name": gateway.name,
            "description": "",
            "did": format!("did:web:{}.example.com", gateway.name),
            "gateway_type": "remote",
            "status": "active",
            "created_at": now,
            "updated_at": now,
        });
        let connection_point_id = format!("{}-cp", gateway.id);
        let connection_point_did = match gateway.did_method.as_str() {
            "peer" => "did:peer:2.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc".to_string(),
            method => format!("did:{method}:{}.example.com", gateway.name),
        };
        let connection_point = json!({
            "id": connection_point_id,
            "gateway_id": gateway.id,
            "mediator_id": "bdd-mediator",
            "connection_point_did": connection_point_did,
            "name": gateway.name,
            "description": "",
            "oob_id": "bdd-oob",
            "oob_url": "https://mediator.example.com/oob",
            "oob_message": {},
            "use_count": 0,
            "expires_at": null,
            "created_at": now,
            "last_used_at": null,
            "cp_type": "oobacceptor",
            "enabled": false,
            "did_method": gateway.did_method,
        });
        for (dir, id, value) in
            [("gateways", &gateway.id, &record), ("connection_points", &connection_point_id, &connection_point)]
        {
            let dir = storage.join(dir);
            std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("creating {}: {error}", dir.display()));
            std::fs::write(dir.join(format!("{id}.json")), value.to_string())
                .unwrap_or_else(|error| panic!("seeding {id}: {error}"));
        }
        if gateway.did_method == "web" {
            let key_folder = storage
                .join("connection_points")
                .join(&connection_point_id);
            std::fs::create_dir_all(&key_folder)
                .unwrap_or_else(|error| panic!("creating {}: {error}", key_folder.display()));
            std::fs::write(key_folder.join("did.json"), classical_did_document(&connection_point_did).to_string())
                .unwrap_or_else(|error| panic!("seeding the DID document of {connection_point_id}: {error}"));
        }
    }
}

fn classical_did_document(did: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#key-2"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
        }],
        "keyAgreement": [format!("{did}#key-2")],
    })
}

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

#[then(expr = "the admin API response body contains {string}")]
async fn admin_api_response_body_contains(
    world: &mut SurfaceWorld,
    text: String,
) {
    let body = &world
        .admin_response
        .as_ref()
        .expect("a request was sent")
        .body;
    let body = body
        .as_str()
        .map_or_else(|| body.to_string(), str::to_string);
    assert!(body.contains(&text), "the response body lacks {text:?}: {body}");
}
