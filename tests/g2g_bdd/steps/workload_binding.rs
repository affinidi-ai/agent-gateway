//! Workload Binding caller claims carried across Fabric.

use std::collections::BTreeSet;

use cucumber::{given, then};
use serde_json::{Map, Value, json};

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::config::fabric_gateway_writer::CALLER_JWT_ISSUER;
use crate::bdd_support::json_rpc::{IdentityBindingProof, build_a2a_request_body};
use crate::bdd_support::jwt::nested_claim;
use crate::steps::given::transit_point_spec_mut;
use crate::steps::then::{first_credential_subject_from_identity_proof, forwarded_messages_for};
use crate::steps::when::send_rpc;
use crate::world::G2gWorld;

#[given(expr = "Transit Point {string} binds the caller claim {string}")]
fn transit_point_binds_the_caller_claim(
    world: &mut G2gWorld,
    transit_point: String,
    claim: String,
) {
    transit_point_spec_mut(world, &transit_point)
        .bound_caller_claims
        .push(claim);
}

/// Boots the topology and sends the caller's A2A request with a JWT that holds
/// `value` at the claim `path` beside claims no Transit Point binds; it must be
/// answered `200`, so the managed agent holds the transit token issued for it.
#[given(
    expr = "caller {string} whose token lists {string} in {string} has sent an A2A request through gateway {int} surface {string}"
)]
async fn caller_with_a_nested_claim_has_sent_an_a2a_request(
    world: &mut G2gWorld,
    caller: String,
    value: String,
    path: String,
    gw_index: usize,
    surface_name: String,
) {
    let (surface_gw, surface_id) = world.surface(&surface_name);
    assert_eq!(surface_gw, gw_index, "surface '{surface_name}' is on gateway {surface_gw}, not gateway {gw_index}");
    let audience = world
        .surface_spec(gw_index, &surface_id)
        .caller_jwt_audience
        .clone()
        .unwrap_or_else(|| panic!("surface '{surface_name}' does not authenticate callers by JWT"));
    let mut claims = json!({
        "iss": CALLER_JWT_ISSUER,
        "sub": caller,
        "aud": audience,
        "exp": crate::bdd_support::jwt::now_secs() + 300,
        "email": format!("{caller}@callers.g2g-bdd.example"),
    });
    let nested = nested_claim(&path, json!([value]));
    claims
        .as_object_mut()
        .expect("the claims are an object")
        .extend(
            nested
                .as_object()
                .expect("a claim path builds an object")
                .clone(),
        );
    let token = crate::bdd_support::jwt::sign_jwt(claims);

    world.start().await;
    let headers = [("authorization".to_string(), format!("Bearer {token}"))];
    send_rpc(world, gw_index, &surface_name, build_a2a_request_body(), &headers).await;
    assert_eq!(world.response_status, Some(200), "the caller's request was not served: body={:?}", world.response_body);
}

/// The caller claims the Workload Binding of the presentation on the last
/// message `agent_name` received binds.
async fn bound_caller_claims_received_by(
    world: &G2gWorld,
    agent_name: &str,
) -> Map<String, Value> {
    world
        .topology
        .actors
        .expect_target_kind(agent_name, TargetActorKind::ManagedAgent);
    let messages = forwarded_messages_for(world, agent_name).await;
    let body = messages
        .last()
        .unwrap_or_else(|| panic!("managed agent '{agent_name}' received no message"))
        .json_body();
    let proof = IdentityBindingProof::from_forwarded_a2a_body(&body)
        .unwrap_or_else(|| panic!("managed agent '{agent_name}' received no identity presentation, got body: {body}"));
    let subject = first_credential_subject_from_identity_proof(&proof.proof);
    subject
        .pointer("/workloadBinding/caller/fields")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(|| {
            panic!("the presentation managed agent '{agent_name}' received binds no caller claims, got: {subject}")
        })
}

#[then(expr = "managed agent {string} received a presentation binding the caller claim {string} listing {string}")]
async fn managed_agent_received_a_presentation_binding_the_caller_claim(
    world: &mut G2gWorld,
    agent_name: String,
    claim: String,
    value: String,
) {
    let fields = bound_caller_claims_received_by(world, &agent_name).await;
    assert_eq!(
        fields.get(&claim),
        Some(&json!([value])),
        "managed agent '{agent_name}' should receive caller claim '{claim}' listing only \"{value}\", got caller claims {fields:?}"
    );
}

#[then(expr = "managed agent {string} received a presentation binding no other caller claim")]
async fn managed_agent_received_a_presentation_binding_no_other_caller_claim(
    world: &mut G2gWorld,
    agent_name: String,
) {
    let bound: BTreeSet<String> = world
        .topology
        .plans
        .values()
        .flat_map(|plan| &plan.surfaces)
        .flat_map(|surface| &surface.transit_points)
        .flat_map(|point| {
            point
                .bound_caller_claims
                .clone()
        })
        .collect();
    let fields = bound_caller_claims_received_by(world, &agent_name).await;
    let unbound: Vec<&String> = fields
        .keys()
        .filter(|claim| !bound.contains(*claim))
        .collect();
    assert!(
        unbound.is_empty(),
        "managed agent '{agent_name}' should receive only the bound caller claims {bound:?}, also got {unbound:?}"
    );
}
