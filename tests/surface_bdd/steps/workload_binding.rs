use cucumber::{given, when};
use serde_json::{Value, json};

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::config::config_tree::PolicyDefinitionFixture;
use crate::bdd_support::jwt::nested_claim;
use crate::steps::given::transit_point_config_mut;
use crate::steps::when::{
    create_valid_jwt_for_subject_with_world_claims, ensure_admin_session, ensure_gateway_running,
    get_tracked_surface_id, record_admin_response, transit_token_from_the_access_point_with_headers,
};
use crate::world::SurfaceWorld;

#[given(expr = "Transit Point {string} binds the caller claim {string}")]
fn transit_point_binds_the_caller_claim(
    world: &mut SurfaceWorld,
    transit_point: String,
    claim: String,
) {
    transit_point_config_mut(world, &transit_point)
        .bound_caller_claims
        .push(claim);
}

#[given(
    expr = "Transit Point {string} has a policy that allows only callers whose caller claim {string} lists {string}"
)]
fn transit_point_has_a_policy_allowing_callers_whose_claim_lists(
    world: &mut SurfaceWorld,
    transit_point: String,
    claim: String,
    value: String,
) {
    let rego = format!(
        r#"package surface.policy

default allow := false

allow if {{
    input.transit.caller.verified
    {value} in input.transit.caller.fields[{claim}]
}}
"#,
        value = Value::String(value),
        claim = Value::String(claim),
    );
    transit_point_config_mut(world, &transit_point).policy = Some(PolicyDefinitionFixture::new(
        format!("bdd-transit-caller-claim-{}", uuid::Uuid::new_v4()),
        "BDD Transit Point policy: allow only callers whose caller claim lists a value",
        &rego,
    ));
}

#[given(
    expr = "managed agent {string} holds the transit token the Access Point issued for caller {string} whose token lists {string} in {string}"
)]
async fn managed_agent_holds_the_transit_token_for_a_caller_whose_token_lists(
    world: &mut SurfaceWorld,
    agent_name: String,
    caller: String,
    value: String,
    claim: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject_with_world_claims(world, &caller, nested_claim(&claim, json!([value])));
    world.transit_token = Some(
        transit_token_from_the_access_point_with_headers(
            world,
            vec![("authorization".to_string(), format!("Bearer {token}"))],
        )
        .await,
    );
}

#[when(expr = "the operator saves Transit Point {string} binding the caller claim {string}")]
async fn operator_saves_a_transit_point_binding_the_caller_claim(
    world: &mut SurfaceWorld,
    transit_point: String,
    claim: String,
) {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, "saving a Transit Point's Workload Binding");
    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let current = client
        .get_surface_recorded(&surface_id)
        .await
        .unwrap_or_else(|error| panic!("fetch surface before saving the Transit Point: {error}"));
    assert_eq!(
        current.status, 200,
        "fetch surface before saving the Transit Point should succeed, got status {} body {}",
        current.status, current.body
    );

    let mut payload = current.body;
    let point = payload["transit"]["points"]
        .as_array_mut()
        .and_then(|points| {
            points
                .iter_mut()
                .find(|point| point["alias"] == transit_point.as_str())
        })
        .unwrap_or_else(|| panic!("surface '{surface_id}' has no Transit Point '{transit_point}'"));
    point["workload_binding"] = json!({
        "enabled": true,
        "caller_source": "transit_token",
        "caller_context_fields": [claim],
    });
    let response = client
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("save the Transit Point through admin API: {error}"));

    record_admin_response(world, response);
}
