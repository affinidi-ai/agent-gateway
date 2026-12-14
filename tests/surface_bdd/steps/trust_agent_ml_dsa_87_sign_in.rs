use cucumber::{given, then};

use crate::bdd_support::custom_trust_agent::CustomTrustAgent;
use crate::steps::trust_agent_connection_key_rotation::{agent, body, connect_with, connect_with_algorithm};
use crate::world::SurfaceWorld;

#[given("the operator has connected a custom trust agent as a did:key and paired it")]
async fn connected_as_did_key_and_paired(world: &mut SurfaceWorld) {
    connect_with(world, "did_key", CustomTrustAgent::start().await, true).await;
}

#[given(
    "the operator has added, with an ML-DSA-87 key, a custom trust agent without ML-DSA-87 that reads the gateway's published DID"
)]
async fn added_agent_without_ml_dsa_87(world: &mut SurfaceWorld) {
    let agent = CustomTrustAgent::start().await;
    agent.without_ml_dsa_87();
    connect_with_algorithm(world, "webvh", Some("mldsa87"), agent, false).await;
}

#[then("the custom connection is connected")]
async fn is_connected(world: &mut SurfaceWorld) {
    assert_eq!(body(world)["pairing"]["state"], "connected", "{}", body(world));
}

#[then(expr = "every Trust Task the trust agent received was signed with {string}")]
async fn every_task_signed_with(
    world: &mut SurfaceWorld,
    suite: String,
) {
    let suites = agent(world).proof_suites();
    assert!(suites.len() >= 2, "a sign-in and at least one signed Trust Task: {suites:?}");
    assert!(
        suites
            .iter()
            .all(|s| *s == suite),
        "{suites:?}"
    );
}

#[then("the custom connection is not connected and says the trust agent may not support ML-DSA-87")]
async fn not_connected_naming_ml_dsa_87(world: &mut SurfaceWorld) {
    let pairing = &body(world)["pairing"];
    assert_ne!(pairing["state"], "connected", "{}", body(world));
    let error = pairing["last_error"]
        .as_str()
        .unwrap_or_default();
    assert!(error.contains("ML-DSA-87") && error.contains("may not support"), "{error}");
}

#[then("the trust agent received only ML-DSA-87 sign-ins from the gateway")]
async fn only_ml_dsa_87_sign_ins(world: &mut SurfaceWorld) {
    let suites = agent(world).proof_suites();
    assert!(!suites.is_empty(), "the gateway tried to sign in");
    assert!(
        suites
            .iter()
            .all(|s| s == "mldsa87-jcs-2024"),
        "no fallback to Ed25519: {suites:?}"
    );
}
