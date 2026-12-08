use cucumber::{given, then, when};
use serde_json::json;

use crate::bdd_support::policies::{
    build_gateway_deny_all_with_reason_policy, build_gateway_failing_caller_rule_policy,
    build_gateway_get_only_with_reason_policy, build_gateway_issuer_caller_rule_policy,
    build_gateway_path_caller_rule_policy, build_gateway_verified_caller_rule_policy,
};
use crate::steps::policy_changes::client;
use crate::steps::then::expect_vp_audit_record;
use crate::world::SurfaceWorld;

/// The stored gateway policy definition the operator tests with its caller rule.
const TESTED_CALLER_RULE_POLICY_ID: &str = "bdd-tested-caller-rule";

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

#[given(expr = "the gateway has a Gateway-level policy that rejects every request with reason {string}")]
fn gateway_policy_rejects_every_request(
    world: &mut SurfaceWorld,
    reason: String,
) {
    world
        .surface_config
        .gateway_policy = Some(build_gateway_deny_all_with_reason_policy(&reason));
}

#[given(
    expr = "the gateway has a Gateway-level policy that allows only GET requests and rejects the rest with reason {string}"
)]
fn gateway_policy_allows_only_get_requests(
    world: &mut SurfaceWorld,
    reason: String,
) {
    world
        .surface_config
        .gateway_policy = Some(build_gateway_get_only_with_reason_policy(&reason));
}

/// Set the gateway-level policy gateway `gateway_name` starts with.
fn set_named_gateway_policy(
    world: &mut SurfaceWorld,
    gateway_name: &str,
    rego: String,
) {
    world
        .actors
        .gateway_instance_mut(gateway_name)
        .expect("gateway must exist to set its policy")
        .fixture
        .as_mut()
        .expect("gateway fixture must exist to set its policy")
        .policy_opa_entry = Some(rego);
}

#[given(expr = "gateway {string} has a caller rule that refuses a caller without a verified identity")]
fn named_gateway_caller_rule_refuses_unverified_callers(
    world: &mut SurfaceWorld,
    gateway_name: String,
) {
    set_named_gateway_policy(world, &gateway_name, build_gateway_verified_caller_rule_policy());
}

#[given(expr = "gateway {string} has a caller rule that refuses a request whose path contains {string}")]
fn named_gateway_caller_rule_refuses_path(
    world: &mut SurfaceWorld,
    gateway_name: String,
    fragment: String,
) {
    set_named_gateway_policy(world, &gateway_name, build_gateway_path_caller_rule_policy(&fragment));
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

#[given(
    expr = "the operator has created gateway policy definition {string} whose caller rule refuses a caller without a verified identity"
)]
async fn operator_created_caller_rule_policy_definition(
    world: &mut SurfaceWorld,
    policy_name: String,
) {
    let admin = client(world, None).await;
    let created = admin
        .create_policy_definition_of_type_recorded(
            TESTED_CALLER_RULE_POLICY_ID,
            &policy_name,
            "Refuses a caller without a verified identity",
            "gateway",
            &build_gateway_verified_caller_rule_policy(),
        )
        .await
        .expect("create the gateway policy definition");
    assert!(created.status < 300, "creating the gateway policy definition: {}", created.body);
}

#[when("the operator tests the policy definition on a caller without a verified identity")]
async fn operator_tests_policy_definition_on_unverified_caller(world: &mut SurfaceWorld) {
    let admin = client(world, None).await;
    let input = json!({ "input": { "extension_identity": { "verified": false } } });
    let response = admin
        .send_recorded_json(
            reqwest::Method::POST,
            &format!("/v1/policy-definitions/{TESTED_CALLER_RULE_POLICY_ID}/simulate"),
            Some(&input),
        )
        .await
        .expect("test the gateway policy definition");
    world.admin_response = Some(response);
}

#[then(expr = "the test result shows the caller rule refusing with reason {string}")]
fn test_result_shows_caller_rule_refusing(
    world: &mut SurfaceWorld,
    reason: String,
) {
    let response = world
        .admin_response
        .as_ref()
        .expect("the operator must have tested the policy definition");
    assert_eq!(response.body["caller_rule"]["allow"], false, "{response:?}");
    assert_eq!(response.body["caller_rule"]["reason"], reason, "{response:?}");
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
