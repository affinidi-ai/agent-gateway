use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::{Value, json};

use crate::bdd_support::custom_trust_agent::{AnswerSigner, CustomTrustAgent, custom_trust_agent_did};
use crate::support::send;
use crate::world::SurfaceWorld;

const NAME: &str = "Custom VTA";
pub(crate) const DID_KEY: &str = "Custom VTA control DID";

pub(crate) fn connection_id(world: &SurfaceWorld) -> String {
    world
        .trust_agent_connections
        .get(NAME)
        .cloned()
        .expect("a custom trust agent connection was made")
}

async fn connect(
    world: &mut SurfaceWorld,
    control_identity: &str,
) {
    connect_with(world, control_identity, CustomTrustAgent::start().await, control_identity != "did_key").await;
}

/// Add a custom trust agent connection; with `verify`, also grant its control
/// DID on the agent, pair and verify it, and require the verification to pass.
pub(crate) async fn connect_with(
    world: &mut SurfaceWorld,
    control_identity: &str,
    agent: CustomTrustAgent,
    verify: bool,
) {
    connect_with_algorithm(world, control_identity, None, agent, verify).await;
}

/// [`connect_with`], asking for a control key of `algorithm` when named.
pub(crate) async fn connect_with_algorithm(
    world: &mut SurfaceWorld,
    control_identity: &str,
    algorithm: Option<&str>,
    agent: CustomTrustAgent,
    verify: bool,
) {
    let mut body = json!({
        "name": NAME,
        "enabled": true,
        "transport": "https",
        "endpoint": agent.url,
        "vta_did": custom_trust_agent_did(),
        "default_context_id": "custom",
        "control_identity": control_identity,
    });
    if let Some(algorithm) = algorithm {
        body["control_key_algorithm"] = json!(algorithm);
    }
    let created = send(world, Method::POST, "/v1/vta/connections", Some(&body)).await;
    assert_eq!(created.status, 201, "creating the connection: {}", created.body);
    let id = created.body["id"]
        .as_str()
        .expect("an id")
        .to_string();
    let control_did = created.body["control_did"]
        .as_str()
        .map(str::to_string);
    world
        .trust_agent_connections
        .insert(NAME.to_string(), id.clone());
    if control_identity == "did_key" && !verify {
        world.custom_trust_agent = Some(agent);
        return;
    }
    let control_did = match control_did {
        Some(did) => did,
        None if control_identity == "did_key" => {
            let paired = send(world, Method::POST, &format!("/v1/vta/connections/{id}/pair"), None).await;
            assert_eq!(paired.status, 200, "pairing: {}", paired.body);
            paired.body["control_did"]
                .as_str()
                .expect("the control DID to grant")
                .to_string()
        }
        None => panic!("the gateway published no did:webvh for the connection: {}", created.body),
    };
    let port = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .gateway_port;
    agent.read_dids_from(&format!("http://127.0.0.1:{port}"));
    agent.grant(&control_did);
    let paired = send(world, Method::POST, &format!("/v1/vta/connections/{id}/pair"), None).await;
    assert_eq!(paired.status, 200, "pairing: {}", paired.body);
    world
        .trust_agent_connections
        .insert(DID_KEY.to_string(), control_did.clone());
    if !verify {
        world.custom_trust_agent = Some(agent);
        return;
    }
    let verified = send(world, Method::POST, &format!("/v1/vta/connections/{id}/verify"), None).await;
    assert_eq!(verified.status, 200, "verifying: {}", verified.body);
    assert_eq!(verified.body["pairing"]["state"], "connected", "{}", verified.body);
    world.custom_trust_agent = Some(agent);
}

pub(crate) fn agent(world: &SurfaceWorld) -> &CustomTrustAgent {
    world
        .custom_trust_agent
        .as_ref()
        .expect("a custom trust agent")
}

#[given("the operator has connected a custom trust agent that reads the gateway's published DID")]
async fn connected_custom_agent(world: &mut SurfaceWorld) {
    connect(world, "webvh").await;
}

#[given("the operator has connected a custom trust agent with an ML-DSA-87 key that reads the gateway's published DID")]
async fn connected_custom_agent_with_ml_dsa_87(world: &mut SurfaceWorld) {
    connect_with_algorithm(world, "webvh", Some("mldsa87"), CustomTrustAgent::start().await, true).await;
}

#[given("the operator has connected a custom trust agent with an Ed25519 key that reads the gateway's published DID")]
async fn connected_custom_agent_with_ed25519(world: &mut SurfaceWorld) {
    connect_with_algorithm(world, "webvh", Some("ed25519"), CustomTrustAgent::start().await, true).await;
}

#[given("the custom trust agent refuses to move a grant")]
async fn custom_agent_refuses_swaps(world: &mut SurfaceWorld) {
    agent(world).refuse_swaps();
}

#[given("the custom trust agent does not take a new key")]
async fn custom_agent_does_not_take_a_new_key(world: &mut SurfaceWorld) {
    agent(world).only_accept("key-1");
}

#[given("the gateway rolls a refused rotation back after ten seconds")]
async fn rolls_back_after_ten_seconds(world: &mut SurfaceWorld) {
    world
        .surface_config
        .connection_key_switch_timeout_secs = Some(10);
}

#[given("the custom trust agent signs its answers as another DID")]
async fn custom_agent_signs_as_another_did(world: &mut SurfaceWorld) {
    agent(world).sign_answers_as(AnswerSigner::Impostor);
}

#[given("the custom trust agent stops signing its answers")]
async fn custom_agent_stops_signing(world: &mut SurfaceWorld) {
    agent(world).sign_answers_as(AnswerSigner::Nobody);
}

#[given("the custom trust agent answers every request with 503")]
async fn custom_agent_unavailable(world: &mut SurfaceWorld) {
    agent(world).become_unavailable();
}

#[given("the operator has rotated the custom connection's control key")]
async fn operator_has_rotated(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let response = send(world, Method::POST, &format!("/v1/vta/connections/{id}/control-key/rotate"), None).await;
    assert_eq!(response.status, 200, "{}", response.body);
}

#[given("the operator has rotated the custom connection's control key to ML-DSA-87")]
async fn operator_has_rotated_to_ml_dsa_87(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let response =
        send(world, Method::POST, &format!("/v1/vta/connections/{id}/control-key/rotate"), Some(&to_ml_dsa_87())).await;
    assert_eq!(response.status, 200, "{}", response.body);
}

fn to_ml_dsa_87() -> Value {
    json!({ "algorithm": "mldsa87" })
}

#[given(expr = "human user {string} lacks permission to manage keys on the custom connection")]
async fn human_user_lacks_permission(
    world: &mut SurfaceWorld,
    username: String,
) {
    crate::steps::terms::login(world, &username, "user").await;
}

#[when("the operator rotates the custom connection's control key")]
async fn operator_rotates(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let response = send(world, Method::POST, &format!("/v1/vta/connections/{id}/control-key/rotate"), None).await;
    world.admin_response = Some(response);
}

#[when("the operator rotates the custom connection's control key to ML-DSA-87")]
async fn operator_rotates_to_ml_dsa_87(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let response =
        send(world, Method::POST, &format!("/v1/vta/connections/{id}/control-key/rotate"), Some(&to_ml_dsa_87())).await;
    world.admin_response = Some(response);
}

#[when(expr = "human user {string} tries to rotate the custom connection's control key")]
async fn human_user_tries(
    world: &mut SurfaceWorld,
    username: String,
) {
    let id = connection_id(world);
    let client = crate::steps::terms::latest_client(world, &username);
    let response = client
        .send_recorded_json::<Value>(Method::POST, &format!("/v1/vta/connections/{id}/control-key/rotate"), None)
        .await
        .expect("the request completes");
    world.admin_response = Some(response);
}

#[when("the operator verifies the custom connection")]
async fn operator_verifies(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let response = send(world, Method::POST, &format!("/v1/vta/connections/{id}/verify"), None).await;
    world.admin_response = Some(response);
}

#[when("the operator renames the custom connection")]
async fn operator_renames(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let current = send(world, Method::GET, &format!("/v1/vta/connections/{id}"), None).await;
    assert_eq!(current.status, 200, "{}", current.body);
    let c = &current.body;
    let body = json!({
        "name": "Renamed custom VTA",
        "enabled": c["enabled"],
        "transport": c["transport"],
        "endpoint": c["endpoint"],
        "vta_did": c["vta_did"],
        "default_context_id": c["default_context_id"],
        "control_key_ref": c["control_key_ref"],
    });
    let response = send(world, Method::PUT, &format!("/v1/vta/connections/{id}"), Some(&body)).await;
    world.admin_response = Some(response);
}

async fn repoint(
    world: &mut SurfaceWorld,
    query: &str,
) {
    let id = connection_id(world);
    let body = json!({ "endpoint": "https://another-trust-agent.example.test" });
    let response = send(world, Method::PUT, &format!("/v1/vta/connections/{id}{query}"), Some(&body)).await;
    world.admin_response = Some(response);
}

#[when("the operator points the custom connection at another trust agent")]
async fn operator_repoints(world: &mut SurfaceWorld) {
    repoint(world, "").await;
}

#[when("the operator points the custom connection at another trust agent acknowledging what stops signing")]
async fn operator_repoints_acknowledged(world: &mut SurfaceWorld) {
    repoint(world, "?acknowledge_signing_users=true").await;
}

pub(crate) fn body(world: &SurfaceWorld) -> &Value {
    &world
        .admin_response
        .as_ref()
        .expect("a response")
        .body
}

#[then("the connection keeps the DID that was granted")]
async fn keeps_the_did(world: &mut SurfaceWorld) {
    let granted = world
        .trust_agent_connections
        .get(DID_KEY)
        .cloned()
        .expect("the granted DID");
    assert_eq!(body(world)["control_did"], granted, "{}", body(world));
}

#[then("the trust agent finds only the new key published for that DID")]
async fn only_the_new_key(world: &mut SurfaceWorld) {
    let did = world
        .trust_agent_connections
        .get(DID_KEY)
        .cloned()
        .expect("the granted DID");
    assert_eq!(
        agent(world)
            .published_fragments(&did)
            .await,
        vec!["key-2".to_string()]
    );
}

#[then("the trust agent finds only the original key published for that DID")]
async fn only_the_original_key(world: &mut SurfaceWorld) {
    let did = world
        .trust_agent_connections
        .get(DID_KEY)
        .cloned()
        .expect("the granted DID");
    assert_eq!(
        agent(world)
            .published_fragments(&did)
            .await,
        vec!["key-1".to_string()]
    );
}

#[then("the trust agent accepted the gateway signing in with the new key")]
async fn accepted_new_key(world: &mut SurfaceWorld) {
    assert_eq!(body(world)["pairing"]["state"], "connected", "{}", body(world));
    assert_eq!(
        agent(world)
            .last_signed_in_as()
            .as_deref(),
        Some("key-2")
    );
}

#[then("the trust agent saw the gateway sign in with the original key last")]
async fn original_key_last(world: &mut SurfaceWorld) {
    assert_eq!(
        agent(world)
            .last_signed_in_as()
            .as_deref(),
        Some("key-1")
    );
    assert!(
        agent(world)
            .refused_fragments()
            .contains(&"key-2".to_string()),
        "the new key was tried and refused"
    );
}

#[then("the connection still names the rotated key after the edit")]
async fn names_rotated_key(world: &mut SurfaceWorld) {
    assert_eq!(body(world)["name"], "Renamed custom VTA", "{}", body(world));
    assert_eq!(body(world)["control_key_state"]["verification_method"], "#key-2", "{}", body(world));
    assert_eq!(
        body(world)["control_key_ref"],
        "vta-control-key-".to_string() + &connection_id_of(body(world)) + "-key-2"
    );
}

fn connection_id_of(body: &Value) -> String {
    body["id"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[then("the custom connection shows when its control key was rotated and no rotation under way")]
async fn shows_rotation_time(world: &mut SurfaceWorld) {
    let list = body(world)
        .as_array()
        .expect("a list");
    let custom = list
        .iter()
        .find(|c| c["name"] == NAME)
        .expect("the custom connection");
    assert!(custom["control_key_state"]["rotated_at"].is_string(), "{custom}");
    assert_eq!(custom["control_key_state"]["verification_method"], "#key-2", "{custom}");
    assert!(
        custom["control_key_state"]
            .get("rotation")
            .is_none(),
        "{custom}"
    );
}

#[then(expr = "the custom connection names its control key's algorithm as {string}")]
async fn names_control_key_algorithm(
    world: &mut SurfaceWorld,
    algorithm: String,
) {
    let list = body(world)
        .as_array()
        .expect("a list");
    let custom = list
        .iter()
        .find(|c| c["name"] == NAME)
        .expect("the custom connection");
    assert_eq!(custom["control_key_state"]["control_key_algorithm"], algorithm.as_str(), "{custom}");
}

#[then("the custom connection is no longer connected and names the DID that answered")]
async fn not_connected_naming_the_signer(world: &mut SurfaceWorld) {
    let pairing = &body(world)["pairing"];
    assert_eq!(pairing["state"], "degraded", "{}", body(world));
    let error = pairing["last_error"]
        .as_str()
        .unwrap_or_default();
    assert!(error.contains(&CustomTrustAgent::impostor_did()), "{error}");
    assert_eq!(pairing["pinned_vta_did"], custom_trust_agent_did(), "the pin is kept");
}

#[then("the custom connection is no longer connected and keeps the trust agent DID it pinned")]
async fn not_connected_unsigned(world: &mut SurfaceWorld) {
    let pairing = &body(world)["pairing"];
    assert_eq!(pairing["state"], "degraded", "{}", body(world));
    assert_eq!(pairing["pinned_vta_did"], custom_trust_agent_did(), "the pin is kept");
}

#[then("the custom connection has to be paired again")]
async fn has_to_be_paired_again(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let connection = send(world, Method::GET, &format!("/v1/vta/connections/{id}"), None).await;
    assert_eq!(connection.status, 200, "{}", connection.body);
    assert_eq!(connection.body["endpoint"], "https://another-trust-agent.example.test", "{}", connection.body);
    assert_eq!(connection.body["pairing"]["state"], "draft", "{}", connection.body);
    let status = send(world, Method::GET, &format!("/v1/vta/connections/{id}/status"), None).await;
    assert_eq!(status.body["usable"], false, "{}", status.body);
}

#[then("the custom connection can still sign")]
async fn can_still_sign(world: &mut SurfaceWorld) {
    let id = connection_id(world);
    let status = send(world, Method::GET, &format!("/v1/vta/connections/{id}/status"), None).await;
    assert_eq!(status.status, 200, "{}", status.body);
    assert_eq!(status.body["usable"], true, "{}", status.body);
    let connection = send(world, Method::GET, &format!("/v1/vta/connections/{id}"), None).await;
    assert_eq!(connection.body["pairing"]["state"], "connected", "{}", connection.body);
    assert_eq!(connection.body["status"], "connected", "{}", connection.body);
}

fn is_ml_dsa_87(multibase: &str) -> bool {
    use affinidi_secrets_resolver::multicodec::{ML_DSA_87_PUB, MultiEncoded};
    multibase::decode(multibase)
        .ok()
        .and_then(|(_, bytes)| {
            MultiEncoded::new(&bytes)
                .ok()
                .map(|key| key.codec() == ML_DSA_87_PUB)
        })
        .unwrap_or(false)
}

#[then("the trust agent finds only an ML-DSA-87 key published for that DID")]
async fn only_an_ml_dsa_87_key(world: &mut SurfaceWorld) {
    let did = body(world)["control_did"]
        .as_str()
        .expect("the connection's DID")
        .to_string();
    let keys = agent(world)
        .published_keys(&did)
        .await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert!(is_ml_dsa_87(&keys[0].1), "{keys:?}");
}

#[then("the trust agent finds only a new Ed25519 key published for that DID")]
async fn only_a_new_ed25519_key(world: &mut SurfaceWorld) {
    let did = world
        .trust_agent_connections
        .get(DID_KEY)
        .cloned()
        .expect("the granted DID");
    let keys = agent(world)
        .published_keys(&did)
        .await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert_eq!(keys[0].0, "key-2", "{keys:?}");
    assert!(keys[0].1.starts_with("z6Mk"), "an Ed25519 key: {keys:?}");
}

#[then("the custom connection offers a rotation to ML-DSA-87")]
async fn offers_a_rotation_to_ml_dsa_87(world: &mut SurfaceWorld) {
    let custom = body(world)
        .as_array()
        .expect("a list")
        .iter()
        .find(|c| c["name"] == NAME)
        .cloned()
        .expect("the custom connection");
    assert_eq!(custom["control_key_state"]["pqc_rotation_available"], true, "{custom}");
}

#[then("the published DID commits to its next update key without revealing it")]
async fn commits_to_its_next_update_key(world: &mut SurfaceWorld) {
    let did = body(world)["control_did"]
        .as_str()
        .expect("the connection's DID")
        .to_string();
    let log = agent(world)
        .published_log(&did)
        .await;
    let entries: Vec<Value> = log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("an entry"))
        .collect();
    let mut committed: Vec<String> = vec![];
    for entry in &entries {
        let parameters = &entry["parameters"];
        if let Some(hashes) = parameters["nextKeyHashes"].as_array() {
            committed = hashes
                .iter()
                .filter_map(|h| h.as_str())
                .map(str::to_string)
                .collect();
        }
        if let Some(keys) = parameters["updateKeys"].as_array() {
            for key in keys
                .iter()
                .filter_map(|k| k.as_str())
            {
                assert!(!committed.contains(&key.to_string()), "a hash, not the key itself, is committed");
            }
        }
    }
    let last = &entries
        .last()
        .expect("a log entry")["parameters"];
    let next = last["nextKeyHashes"]
        .as_array()
        .expect("the last entry commits to the next update key");
    assert_eq!(next.len(), 1, "{last}");
    let update_keys = last["updateKeys"]
        .as_array()
        .expect("updateKeys");
    assert!(!update_keys.contains(&next[0]), "the next key is not revealed before it signs: {last}");
}

#[then("the published DID can be updated only by an Ed25519 key it does not authenticate with")]
async fn updated_only_by_a_separate_key(world: &mut SurfaceWorld) {
    let did = body(world)["control_did"]
        .as_str()
        .expect("the connection's DID")
        .to_string();
    let agent = agent(world);
    let log = agent
        .published_log(&did)
        .await;
    let last: Value = serde_json::from_str(
        log.lines()
            .rfind(|l| !l.trim().is_empty())
            .expect("a log entry"),
    )
    .expect("an entry");
    let update_keys: Vec<String> = last["parameters"]["updateKeys"]
        .as_array()
        .expect("updateKeys")
        .iter()
        .filter_map(|k| k.as_str())
        .map(str::to_string)
        .collect();
    let declared: Vec<String> = agent
        .published_keys(&did)
        .await
        .into_iter()
        .map(|(_, mb)| mb)
        .collect();
    assert_eq!(update_keys.len(), 1, "{update_keys:?}");
    assert!(update_keys[0].starts_with("z6Mk"), "an Ed25519 update key: {update_keys:?}");
    assert!(!declared.contains(&update_keys[0]), "the update key is not a control key: {declared:?}");
}

#[then(expr = "the gateway signed in with {string} last")]
async fn signed_in_with_last(
    world: &mut SurfaceWorld,
    suite: String,
) {
    let suites = agent(world).proof_suites();
    assert_eq!(suites.last(), Some(&suite), "{suites:?}");
}

#[then("the trust agent knows the connection by its new did:webvh")]
async fn knows_the_connection_by_its_webvh(world: &mut SurfaceWorld) {
    let did_key = world
        .trust_agent_connections
        .get(DID_KEY)
        .cloned()
        .expect("the granted did:key");
    let webvh = body(world)["control_did"]
        .as_str()
        .expect("the connection's DID")
        .to_string();
    assert!(webvh.starts_with("did:webvh:"), "{}", body(world));
    let agent = agent(world);
    assert_eq!(agent.swaps(), vec![(did_key.clone(), webvh.clone())]);
    assert!(agent.grants(&webvh));
    assert!(!agent.grants(&did_key));
}

#[then("the trust agent still knows the connection by its did:key")]
async fn still_knows_the_did_key(world: &mut SurfaceWorld) {
    let did_key = world
        .trust_agent_connections
        .get(DID_KEY)
        .cloned()
        .expect("the granted did:key");
    let id = connection_id(world);
    let connection = send(world, Method::GET, &format!("/v1/vta/connections/{id}"), None).await;
    assert!(connection.body["control_did"].is_null(), "{}", connection.body);
    let agent = agent(world);
    assert!(agent.swaps().is_empty());
    assert!(agent.grants(&did_key));
}
