use cucumber::{given, then};
use reqwest::Method;
use serde_json::Value;

use crate::steps::when::gateway_is_running;
use crate::support::send;
use crate::world::SurfaceWorld;

/// Multicodec `mlkem-1024-pub` (0x120d) and `mlkem-768-pub` (0x120c) as varints.
const ML_KEM_1024_MULTICODEC: [u8; 2] = [0x8d, 0x24];
const ML_KEM_768_MULTICODEC: [u8; 2] = [0x8c, 0x24];
const PQ_HYBRID_PROFILE: &str = "didcomm/v2;env=pq-hybrid";

/// The latest document of the one stored Connection Point's DID log, as the gateway serves it.
async fn connection_point_did_document(world: &mut SurfaceWorld) -> Value {
    let listed = send(world, Method::GET, "/v1/connection-points", None).await;
    assert_eq!(listed.status, 200, "listing connection points: {}", listed.body);
    let points = listed
        .body
        .as_array()
        .expect("the connection point list is an array");
    assert_eq!(points.len(), 1, "one Connection Point is stored: {}", listed.body);
    let id = points[0]["id"]
        .as_str()
        .expect("the Connection Point has an id");
    let port = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .gateway_port;
    let response = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/connection-points/{id}/did.jsonl"))
        .send()
        .await
        .expect("fetch the Connection Point DID log");
    let status = response.status();
    let log = response
        .text()
        .await
        .expect("read the Connection Point DID log");
    assert_eq!(status, 200, "the Connection Point DID log must be served: {log}");
    let latest: Value = serde_json::from_str(
        log.lines()
            .rfind(|line| !line.trim().is_empty())
            .unwrap_or_else(|| panic!("the Connection Point DID log has a version: {log}")),
    )
    .expect("a DID log version is JSON");
    latest["state"].clone()
}

/// The ML-KEM parameter set of each key listed under `keyAgreement`, `None` for a classical key.
fn key_agreement_parameter_sets(document: &Value) -> Vec<Option<&'static str>> {
    let methods = document["verificationMethod"]
        .as_array()
        .unwrap_or_else(|| panic!("the DID document lists verification methods: {document}"));
    document["keyAgreement"]
        .as_array()
        .unwrap_or_else(|| panic!("the DID document lists keyAgreement: {document}"))
        .iter()
        .map(|id| {
            let method = methods
                .iter()
                .find(|method| &method["id"] == id)
                .unwrap_or_else(|| panic!("keyAgreement {id} is a verification method of {document}"));
            let bytes = method["publicKeyMultibase"]
                .as_str()
                .and_then(|key| multibase::decode(key).ok())
                .map(|(_, bytes)| bytes)
                .unwrap_or_default();
            if bytes.starts_with(&ML_KEM_1024_MULTICODEC) {
                Some("ML-KEM-1024")
            } else if bytes.starts_with(&ML_KEM_768_MULTICODEC) {
                Some("ML-KEM-768")
            } else {
                None
            }
        })
        .collect()
}

fn didcomm_accept(document: &Value) -> Vec<String> {
    document["service"][0]["serviceEndpoint"][0]["accept"]
        .as_array()
        .unwrap_or_else(|| panic!("the DIDComm service lists what it accepts: {document}"))
        .iter()
        .filter_map(|profile| profile.as_str())
        .map(str::to_string)
        .collect()
}

#[given(expr = "the gateway's DIDComm key agreement is {string}")]
fn gateway_key_agreement_is(
    world: &mut SurfaceWorld,
    algorithm: String,
) {
    assert!(!gateway_is_running(world), "the gateway reads did.key_agreement_algorithm when it starts");
    world
        .surface_config
        .key_agreement_algorithm = Some(match algorithm.as_str() {
        "mlkem1024" => "mlkem1024",
        "mlkem768" => "mlkem768",
        "x25519" => "x25519",
        other => panic!("no key agreement algorithm {other:?}"),
    });
}

#[then(
    "the Connection Point DID lists its classical keys, then an ML-KEM-1024 and an ML-KEM-768 key under keyAgreement"
)]
async fn connection_point_lists_ml_kem_keys(world: &mut SurfaceWorld) {
    let document = connection_point_did_document(world).await;
    let sets = key_agreement_parameter_sets(&document);
    let classical = sets
        .iter()
        .take_while(|set| set.is_none())
        .count();
    assert!(classical > 0, "the keyAgreement keys of {document}");
    assert_eq!(sets[classical..], [Some("ML-KEM-1024"), Some("ML-KEM-768")], "the keyAgreement keys of {document}");
}

#[then("the Connection Point DID lists its classical keys, then only an ML-KEM-768 key under keyAgreement")]
async fn connection_point_lists_only_ml_kem_768(world: &mut SurfaceWorld) {
    let document = connection_point_did_document(world).await;
    let sets = key_agreement_parameter_sets(&document);
    let classical = sets
        .iter()
        .take_while(|set| set.is_none())
        .count();
    assert!(classical > 0, "the keyAgreement keys of {document}");
    assert_eq!(sets[classical..], [Some("ML-KEM-768")], "the keyAgreement keys of {document}");
}

#[then("the Connection Point DID lists only classical keys under keyAgreement")]
async fn connection_point_lists_only_classical_keys(world: &mut SurfaceWorld) {
    let document = connection_point_did_document(world).await;
    let sets = key_agreement_parameter_sets(&document);
    assert!(
        !sets.is_empty()
            && sets
                .iter()
                .all(Option::is_none),
        "the keyAgreement keys of {document}"
    );
}

#[then("the Connection Point DIDComm service accepts the post-quantum hybrid envelope first")]
async fn connection_point_accepts_hybrid_first(world: &mut SurfaceWorld) {
    let document = connection_point_did_document(world).await;
    assert_eq!(
        didcomm_accept(&document)
            .first()
            .map(String::as_str),
        Some(PQ_HYBRID_PROFILE),
        "the DIDComm service of {document}"
    );
}

#[then("the Connection Point DIDComm service does not accept the post-quantum hybrid envelope")]
async fn connection_point_does_not_accept_hybrid(world: &mut SurfaceWorld) {
    let document = connection_point_did_document(world).await;
    assert!(
        !didcomm_accept(&document)
            .iter()
            .any(|profile| profile == PQ_HYBRID_PROFILE),
        "the DIDComm service of {document}"
    );
}
