use cucumber::{given, then, when};
use reqwest::Method;

use crate::bdd_support::config::single_surface_fixture::ControlKeyTrustAgentSetup;
use crate::bdd_support::trust_agent::{Behaviour, MockTrustAgent};
use crate::support::send;
use crate::world::SurfaceWorld;

async fn trust_agent(
    world: &mut SurfaceWorld,
    behaviour: Behaviour,
    control_did_method: &'static str,
) {
    let agent = MockTrustAgent::start(behaviour).await;
    world
        .surface_config
        .control_key_trust_agent = Some(ControlKeyTrustAgentSetup {
        base_url: agent.url.clone(),
        key_path: agent.control_key_path(),
        control_did_method,
    });
    world.trust_agent = Some(agent);
}

fn agent(world: &SurfaceWorld) -> &MockTrustAgent {
    world
        .trust_agent
        .as_ref()
        .expect("a trust agent")
}

#[given("a trust agent that knows the gateway by its control did:key")]
async fn trust_agent_that_knows_the_gateway(world: &mut SurfaceWorld) {
    trust_agent(world, Behaviour::Accepting, "did_key").await;
}

#[given("a trust agent that refuses to move the gateway's access entry")]
async fn trust_agent_that_refuses_the_swap(world: &mut SurfaceWorld) {
    trust_agent(world, Behaviour::RefusingSwap, "did_key").await;
}

#[given("a trust agent that knows the gateway by its published did:webvh")]
async fn trust_agent_that_knows_a_webvh_gateway(world: &mut SurfaceWorld) {
    trust_agent(world, Behaviour::Accepting, "did_webvh").await;
}

/// The control key file holds an ML-DSA-87 key, as an earlier release could mint one.
#[given("the gateway holds a stored ML-DSA-87 control key")]
async fn gateway_holds_a_stored_ml_dsa_87_control_key(world: &mut SurfaceWorld) {
    let path = agent(world).control_key_path();
    std::fs::write(path, format!("mldsa87:{}:{}", "11".repeat(32), "22".repeat(32))).expect("store the key");
}

#[given("the trust agent does not take a new key inside the gateway's did:webvh")]
async fn trust_agent_does_not_take_a_new_key(world: &mut SurfaceWorld) {
    agent(world).refuse_fragment("key-2");
}

#[given(expr = "the gateway is set to rotate its control key every {int} days")]
async fn gateway_rotates_every_days(
    world: &mut SurfaceWorld,
    days: u32,
) {
    world
        .surface_config
        .control_key_rotation_days = Some(days);
}

#[given(expr = "human user {string} lacks permission to manage keys")]
async fn human_user_lacks_key_management(
    world: &mut SurfaceWorld,
    username: String,
) {
    crate::steps::terms::login(world, &username, "user").await;
}

#[when("the operator reads the trust agent status")]
async fn operator_reads_trust_agent_status(world: &mut SurfaceWorld) {
    let response = send(world, Method::GET, "/v1/vta/status", None).await;
    world.admin_response = Some(response);
}

#[when("the operator lists the trust agent connections")]
async fn operator_lists_trust_agent_connections(world: &mut SurfaceWorld) {
    let response = send(world, Method::GET, "/v1/vta/connections", None).await;
    world.admin_response = Some(response);
}

#[when("the operator rotates the control key")]
async fn operator_rotates_the_control_key(world: &mut SurfaceWorld) {
    let response = send(world, Method::POST, "/v1/vta/control-key/rotate", None).await;
    world.admin_response = Some(response);
}

#[when(expr = "the operator rotates the control key to algorithm {string}")]
async fn operator_rotates_the_control_key_to_algorithm(
    world: &mut SurfaceWorld,
    algorithm: String,
) {
    let body = serde_json::json!({ "algorithm": algorithm });
    let response = send(world, Method::POST, "/v1/vta/control-key/rotate", Some(&body)).await;
    world.admin_response = Some(response);
}

#[given("the operator has rotated the control key")]
async fn operator_has_rotated_the_control_key(world: &mut SurfaceWorld) {
    let response = send(world, Method::POST, "/v1/vta/control-key/rotate", None).await;
    assert_eq!(response.status, 200, "{}", response.body);
}

#[when(expr = "human user {string} tries to rotate the control key")]
async fn human_user_tries_to_rotate(
    world: &mut SurfaceWorld,
    username: String,
) {
    let client = crate::steps::terms::latest_client(world, &username);
    let response = client
        .send_recorded_json::<serde_json::Value>(Method::POST, "/v1/vta/control-key/rotate", None)
        .await
        .expect("the rotation request completes");
    world.admin_response = Some(response);
}

fn status(world: &SurfaceWorld) -> &serde_json::Value {
    &world
        .admin_response
        .as_ref()
        .expect("the trust agent status was read")
        .body
}

fn rotation(world: &SurfaceWorld) -> &serde_json::Value {
    &world
        .admin_response
        .as_ref()
        .expect("a rotation was asked for")
        .body
}

#[then("the gateway signs through the trust agent")]
async fn gateway_signs_through_the_trust_agent(world: &mut SurfaceWorld) {
    let resolution = &status(world)["default_resolution"];
    assert_eq!(resolution["backend"], "vta", "{resolution}");
}

#[then(expr = "the trust agent was asked to create {int} signing key(s)")]
async fn trust_agent_was_asked_to_create_keys(
    world: &mut SurfaceWorld,
    count: usize,
) {
    assert_eq!(agent(world).signing_keys_created(), count);
}

#[then("the trust agent knows the gateway by the new did:key")]
async fn trust_agent_knows_the_new_did(world: &mut SurfaceWorld) {
    let body = rotation(world);
    let (previous, new) = (
        body["previous_control_did"]
            .as_str()
            .expect("previous DID"),
        body["control_did"]
            .as_str()
            .expect("new DID"),
    );
    assert_ne!(previous, new, "{body}");
    let agent = agent(world);
    assert_eq!(
        agent
            .gateway_entry()
            .as_deref(),
        Some(new)
    );
    assert_eq!(agent.swaps(), vec![(previous.to_string(), new.to_string())]);
}

#[then("the trust agent refused no sign-in from the gateway")]
async fn trust_agent_refused_no_sign_in(world: &mut SurfaceWorld) {
    assert_eq!(agent(world).refused_sign_ins(), 0, "the gateway signed in as a key that no longer holds the entry");
}

#[then("the status offers no rotation to post-quantum keys")]
async fn status_offers_no_post_quantum_rotation(world: &mut SurfaceWorld) {
    let control_key = &status(world)["control_key"];
    assert!(control_key.is_object(), "{}", status(world));
    assert!(
        control_key
            .get("pqc_rotation_available")
            .is_none(),
        "{}",
        status(world)
    );
}

#[then("the trust agent was asked to move nothing")]
async fn trust_agent_was_asked_to_move_nothing(world: &mut SurfaceWorld) {
    assert!(
        agent(world)
            .swaps()
            .is_empty(),
        "{:?}",
        agent(world).swaps()
    );
}

#[then("the status shows the control key was rotated just now")]
async fn status_shows_rotated_just_now(world: &mut SurfaceWorld) {
    let control_key = &status(world)["control_key"];
    let rotated = control_key["rotated_at"]
        .as_str()
        .unwrap_or_else(|| panic!("no rotation time in {}", status(world)));
    let rotated = chrono::DateTime::parse_from_rfc3339(rotated).expect("an RFC 3339 time");
    let age = chrono::Utc::now().signed_duration_since(rotated);
    assert!(age < chrono::Duration::minutes(1) && age > chrono::Duration::minutes(-1), "{age}");
}

#[then("the status names no control key algorithm")]
async fn status_names_no_control_key_algorithm(world: &mut SurfaceWorld) {
    let control_key = &status(world)["control_key"];
    assert!(control_key["control_did"].is_string(), "{control_key}");
    assert!(
        control_key
            .get("control_key_algorithm")
            .is_none(),
        "{control_key}"
    );
}

#[then(expr = "the next rotation is due in {int} days")]
async fn next_rotation_is_due_in_days(
    world: &mut SurfaceWorld,
    days: i64,
) {
    let control_key = &status(world)["control_key"];
    assert_eq!(control_key["rotation_days"], days, "{control_key}");
    let next = control_key["next_rotation_at"]
        .as_str()
        .unwrap_or_else(|| panic!("no next rotation in {control_key}"));
    let next = chrono::DateTime::parse_from_rfc3339(next).expect("an RFC 3339 time");
    let wait = next.signed_duration_since(chrono::Utc::now());
    assert!(wait > chrono::Duration::days(days - 1) && wait < chrono::Duration::days(days + 1), "{wait}");
}

#[then("the trust agent still knows the gateway by the did:key it was granted")]
async fn trust_agent_still_knows_the_first_did(world: &mut SurfaceWorld) {
    let response = send(world, Method::GET, "/v1/vta/status", None).await;
    let reported = response.body["control_key"]["control_did"]
        .as_str()
        .expect("a control DID")
        .to_string();
    let agent = agent(world);
    assert_eq!(
        agent
            .gateway_entry()
            .as_deref(),
        Some(reported.as_str())
    );
    assert!(agent.swaps().is_empty(), "nothing moved");
}

#[then("the rotation is told how long to wait")]
async fn rotation_is_told_to_wait(world: &mut SurfaceWorld) {
    let response = world
        .admin_response
        .as_ref()
        .expect("a rotation was asked for");
    assert_eq!(response.status, 429, "{}", response.body);
    let wait: u64 = response
        .headers
        .get("retry-after")
        .unwrap_or_else(|| panic!("no Retry-After in {:?}", response.headers))
        .parse()
        .expect("seconds");
    assert!((1..=600).contains(&wait), "{wait}");
}

/// The `(fragment, publicKeyMultibase)` of every key the gateway's published
/// `[vta]` auth DID declares for authentication now.
async fn published_keys(world: &SurfaceWorld) -> Vec<(String, String)> {
    let port = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .gateway_port;
    let log = reqwest::get(format!("http://127.0.0.1:{port}/vta-auth/did.jsonl"))
        .await
        .expect("the log is served")
        .text()
        .await
        .expect("a log");
    let last: serde_json::Value = serde_json::from_str(
        log.lines()
            .rfind(|l| !l.trim().is_empty())
            .expect("an entry"),
    )
    .expect("an entry");
    let authenticating: Vec<&str> = last["state"]["authentication"]
        .as_array()
        .expect("authentication")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    last["state"]["verificationMethod"]
        .as_array()
        .expect("verificationMethod")
        .iter()
        .filter(|m| {
            m["id"]
                .as_str()
                .is_some_and(|id| authenticating.contains(&id))
        })
        .map(|m| {
            (
                m["id"]
                    .as_str()
                    .and_then(|id| id.rsplit('#').next())
                    .unwrap_or_default()
                    .to_string(),
                m["publicKeyMultibase"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            )
        })
        .collect()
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

/// The `did.jsonl` under a `vta_auth` folder somewhere below `dir`.
fn published_log_path(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    for entry in std::fs::read_dir(dir)
        .ok()?
        .flatten()
    {
        let path = entry.path();
        if path.ends_with("vta_auth/did.jsonl") {
            return Some(path);
        }
        if path.is_dir()
            && let Some(found) = published_log_path(&path)
        {
            return Some(found);
        }
    }
    None
}

#[given("the gateway's published did:webvh log is nearly full")]
async fn published_log_is_nearly_full(world: &mut SurfaceWorld) {
    crate::steps::when::ensure_gateway_running(world).await;
    let base = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        ._temp_dir
        .path()
        .to_path_buf();
    let path = published_log_path(&base).expect("the gateway publishes a did:webvh log");
    let len = std::fs::metadata(&path)
        .expect("the log")
        .len() as usize;
    let mut log = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open the log");
    std::io::Write::write_all(
        &mut log,
        "\n".repeat(203_000usize.saturating_sub(len))
            .as_bytes(),
    )
    .expect("pad the log");
}

#[then("the gateway's did:webvh still declares only its first key")]
async fn declares_only_its_first_key(world: &mut SurfaceWorld) {
    let keys = published_keys(world).await;
    assert_eq!(
        keys.iter()
            .map(|(f, _)| f.as_str())
            .collect::<Vec<_>>(),
        ["key-1"]
    );
}

#[then("the rotation says the did:webvh log is nearly full")]
async fn rotation_says_log_nearly_full(world: &mut SurfaceWorld) {
    let body = rotation(world);
    assert!(
        body.to_string()
            .contains("log nearly full"),
        "{body}"
    );
}

#[then("the gateway keeps its did:webvh")]
async fn keeps_its_did_webvh(world: &mut SurfaceWorld) {
    let body = rotation(world);
    let did = body["control_did"]
        .as_str()
        .expect("the control DID");
    assert!(did.starts_with("did:webvh:"), "{body}");
    assert_eq!(body["previous_control_did"], did, "{body}");
    let agent = agent(world);
    assert_eq!(
        agent
            .gateway_entry()
            .as_deref(),
        Some(did)
    );
    assert!(agent.swaps().is_empty(), "the access entry did not move");
}

#[then("the gateway's did:webvh declares only a new Ed25519 key, which the trust agent took")]
async fn declares_only_a_new_ed25519_key(world: &mut SurfaceWorld) {
    let keys = published_keys(world).await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert_eq!(keys[0].0, "key-2", "{keys:?}");
    assert!(keys[0].1.starts_with("z6Mk"), "an Ed25519 multikey: {keys:?}");
    assert_eq!(
        agent(world)
            .signed_in_as()
            .last()
            .map(String::as_str),
        Some("key-2")
    );
}

#[then("the gateway's did:webvh still declares only its first key, and the trust agent took no other")]
async fn still_declares_only_its_first_key(world: &mut SurfaceWorld) {
    let keys = published_keys(world).await;
    assert_eq!(
        keys.iter()
            .map(|(f, _)| f.as_str())
            .collect::<Vec<_>>(),
        ["key-1"]
    );
    let status = send(world, Method::GET, "/v1/vta/status", None).await;
    let did = status.body["control_key"]["control_did"]
        .as_str()
        .unwrap_or_else(|| panic!("a control DID in {}", status.body))
        .to_string();
    let agent = agent(world);
    assert_eq!(
        agent
            .gateway_entry()
            .as_deref()
            .unwrap_or(did.as_str()),
        did
    );
    assert!(agent.refused_sign_ins() > 0, "the new key was tried");
    assert!(
        !agent
            .signed_in_as()
            .contains(&"key-2".to_string())
    );
}

#[then("the gateway signed in to the trust agent with its stored ML-DSA-87 key")]
async fn signed_in_with_its_stored_ml_dsa_87_key(world: &mut SurfaceWorld) {
    let keys = published_keys(world).await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert_eq!(keys[0].0, "key-1", "{keys:?}");
    assert!(is_ml_dsa_87(&keys[0].1), "{keys:?}");
    let agent = agent(world);
    assert!(
        agent
            .signed_in_as()
            .contains(&"key-1".to_string()),
        "signed in as {:?}, refused {}",
        agent.signed_in_as(),
        agent.refused_sign_ins()
    );
    assert_eq!(agent.refused_sign_ins(), 0);
}

#[then("the VP Audit Log records the control key rotation without a key algorithm")]
async fn audit_log_records_the_rotation_without_an_algorithm(world: &mut SurfaceWorld) {
    let rotated = crate::steps::trust_agent_security_records::security_record(
        world,
        "trust_agent_control_key_rotated",
        |rotated| rotated["outcome"] == "rotated",
    )
    .await;
    for field in ["previous_control_key_algorithm", "control_key_algorithm"] {
        assert!(rotated.get(field).is_none(), "{rotated}");
    }
}
