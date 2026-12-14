use cucumber::{given, then};
use serde_json::json;

use crate::bdd_support::signing_trust_agent::SigningTrustAgent;
use crate::steps::trust_agent_signing_results::{agent, connect_signing_trust_agent, forwarded_credential};
use crate::world::SurfaceWorld;

#[given(
    expr = "the operator has connected, with control_key_algorithm {string}, a trust agent whose context {string} signs as a did:webvh with an ML-DSA-87 key"
)]
async fn operator_has_connected_an_ml_dsa_87_context(
    world: &mut SurfaceWorld,
    algorithm: String,
    context_id: String,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let agent = SigningTrustAgent::start_with_ml_dsa_87_context(&context_id).await;
    let control = json!({ "control_identity": "webvh", "control_key_algorithm": algorithm });
    connect_signing_trust_agent(world, agent, control).await;
}

#[given("the trust agent signs that context's documents with a key other than the context's")]
async fn trust_agent_forges_ml_dsa_87_proofs(world: &mut SurfaceWorld) {
    agent(world).forge_ml_dsa_87_proofs();
}

#[then(expr = "the credential MCP server {string} received carries an {string} proof")]
async fn forwarded_credential_carries_a_proof_in(
    world: &mut SurfaceWorld,
    server_name: String,
    cryptosuite: String,
) {
    let credential = forwarded_credential(world, &server_name);
    assert_eq!(credential["proof"]["cryptosuite"], json!(cryptosuite), "{credential}");
}
