//! Rego policies the gateway refuses to compile, sent through the management API.

use cucumber::{given, when};
use reqwest::Method;
use serde_json::{Value, json};

use crate::steps::policy_changes::client;
use crate::world::SurfaceWorld;

const POLICY_ID: &str = "bdd-policy-limits";
const REFUSED_POLICY_ID: &str = "bdd-policy-limits-refused";
const HEADER: &str = "package surface.policy\n\ndefault allow := false\n";
const ORDINARY: &str = "allow if {\n    input.request.headers[\"x-a\"][0] == \"v\"\n    not input.flags.blocked\n}\n";

fn body_of(shape: &str) -> String {
    match shape {
        "an ordinary rule" => ORDINARY.to_string(),
        "larger than 128 KiB" => format!("# {}\n", "x".repeat(129 * 1024)),
        "nested 200 brackets deep" => format!("allow if {{ x := {}1{} }}\n", "(".repeat(200), ")".repeat(200)),
        "chaining 600 operators in one expression" => {
            format!("allow if {{ x := 1{}; x > 0 }}\n", " + 1".repeat(600))
        }
        "chaining 600 field accesses in one expression" => {
            format!("allow if {{ x := input{}; x != 7 }}\n", ".a".repeat(600))
        }
        other => panic!("unknown policy shape: {other}"),
    }
}

fn definition(
    id: &str,
    rego: &str,
) -> Value {
    json!({
        "id": id,
        "name": "BDD policy limits",
        "description": "A policy definition the gateway may refuse",
        "policy_type": "agent_surface",
        "policy": rego,
        "enabled": true,
        "created_at": chrono::Utc::now().to_rfc3339(),
    })
}

#[given(expr = "the operator has created a surface policy definition with {string}")]
async fn operator_has_created_a_policy(
    world: &mut SurfaceWorld,
    shape: String,
) {
    operator_creates_a_policy(world, shape).await;
    let response = world
        .admin_response
        .as_ref()
        .expect("the admin response");
    assert_eq!(response.status, 201, "creating the policy definition: {}", response.body);
}

#[when(expr = "the operator creates a surface policy definition with {string}")]
async fn operator_creates_a_policy(
    world: &mut SurfaceWorld,
    shape: String,
) {
    let admin = client(world, None).await;
    let rego = format!("{HEADER}{}", body_of(&shape));
    let response = admin
        .send_recorded_json(Method::POST, "/v1/policy-definitions", Some(&definition(POLICY_ID, &rego)))
        .await
        .expect("create the policy definition");
    world.admin_response = Some(response);
}

#[when(expr = "the operator tests a draft policy with {string}")]
async fn operator_tests_a_draft(
    world: &mut SurfaceWorld,
    shape: String,
) {
    let admin = client(world, None).await;
    let rego = format!("{HEADER}{}", body_of(&shape));
    let response = admin
        .send_recorded_json(
            Method::POST,
            &format!("/v1/policy-definitions/{POLICY_ID}/simulate"),
            Some(&json!({ "input": {}, "policy": rego, "policy_type": "agent_surface" })),
        )
        .await
        .expect("test the draft policy");
    world.admin_response = Some(response);
}

#[given(expr = "the operator has been refused a surface policy definition with {string}")]
async fn operator_has_been_refused_a_policy(
    world: &mut SurfaceWorld,
    shape: String,
) {
    let admin = client(world, None).await;
    let rego = format!("{HEADER}{}", body_of(&shape));
    let response = admin
        .send_recorded_json(Method::POST, "/v1/policy-definitions", Some(&definition(REFUSED_POLICY_ID, &rego)))
        .await
        .expect("create the policy definition");
    assert_eq!(response.status, 400, "the policy definition was not refused: {}", response.body);
    world.admin_response = Some(response);
}
