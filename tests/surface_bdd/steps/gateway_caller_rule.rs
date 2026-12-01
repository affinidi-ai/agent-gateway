use cucumber::{given, then};

use crate::bdd_support::policies::{
    build_gateway_failing_caller_rule_policy, build_gateway_issuer_caller_rule_policy,
    build_gateway_verified_caller_rule_policy,
};
use crate::steps::then::expect_vp_audit_record;
use crate::world::SurfaceWorld;

#[given("the gateway has a caller rule that refuses a caller without a verified identity")]
fn gateway_caller_rule_refuses_unverified_callers(world: &mut SurfaceWorld) {
    world
        .surface_config
        .gateway_policy = Some(build_gateway_verified_caller_rule_policy());
}

#[given("the gateway has a caller rule that fails to evaluate")]
fn gateway_caller_rule_fails_to_evaluate(world: &mut SurfaceWorld) {
    world
        .surface_config
        .gateway_policy = Some(build_gateway_failing_caller_rule_policy());
}

#[given(expr = "gateway {string} has a caller rule that refuses a caller without a verified identity")]
fn named_gateway_caller_rule_refuses_unverified_callers(
    world: &mut SurfaceWorld,
    gateway_name: String,
) {
    world
        .actors
        .gateway_instance_mut(&gateway_name)
        .expect("gateway must exist to set its policy")
        .fixture
        .as_mut()
        .expect("gateway fixture must exist to set its policy")
        .policy_opa_entry = Some(build_gateway_verified_caller_rule_policy());
}

#[given(expr = "the gateway has a caller rule that admits only credentials from issuer {string}")]
fn gateway_caller_rule_admits_only_issuer(
    world: &mut SurfaceWorld,
    issuer: String,
) {
    world
        .surface_config
        .gateway_policy = Some(build_gateway_issuer_caller_rule_policy(&issuer));
}

#[given("the gateway has a caller rule that admits only credentials the caller issued itself")]
fn gateway_caller_rule_admits_only_caller_issued(world: &mut SurfaceWorld) {
    let caller_did = world
        .presentation_signer
        .as_ref()
        .expect("the caller must have published its DID")
        .did()
        .to_string();
    gateway_caller_rule_admits_only_issuer(world, caller_did);
}

#[then(regex = r"^the VP Audit Log records a gateway policy (denial|allow) by the caller rule$")]
async fn vp_audit_log_records_caller_rule_decision(
    world: &mut SurfaceWorld,
    outcome: String,
) {
    let decision_value = if outcome == "denial" {
        "deny"
    } else {
        "allow"
    };
    let description = format!("a gateway policy {outcome} by the caller rule");
    expect_vp_audit_record(world, &description, |event| {
        let decision = &event["event"]["policy_decision"];
        decision["scope"] == "gateway" && decision["decision"] == decision_value && decision["stage"] == "caller"
    })
    .await;
}
