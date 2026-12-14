//! Copies of the surface under test, created through the admin API for another tenant or for the
//! appliance, that read the same identity fields from a caller's headers.

use cucumber::{given, when};

use crate::steps::given::current_surface_body;
use crate::steps::when::{
    build_a2a_message_send_body_with_parts, build_valid_api_key_source_auth_header, create_surface,
    send_json_request_to_path_and_record,
};
use crate::world::SurfaceWorld;

async fn create_copy(
    world: &mut SurfaceWorld,
    route: String,
    tenant: Option<String>,
) {
    let mut body = current_surface_body(world, "copying the surface");
    for server_field in ["surface_id", "created_at", "updated_at", "serving_status", "status_detail"] {
        body.as_object_mut()
            .expect("a surface body")
            .remove(server_field);
    }
    body["name"] = serde_json::json!(format!("copy of {route}"));
    body["access_point"]["route"] = serde_json::json!(route);
    body["tenant_id"] = serde_json::json!(tenant);
    create_surface(world, body).await;
    let response = world
        .admin_response
        .as_ref()
        .expect("the admin response of the copy");
    assert_eq!(response.status, 201, "creating the copy was refused: {}", response.body);
}

#[given(expr = "a copy of the surface on route {string} is owned by tenant {string}")]
async fn copy_is_owned_by_tenant(
    world: &mut SurfaceWorld,
    route: String,
    tenant: String,
) {
    create_copy(world, route, Some(tenant)).await;
}

#[given(expr = "a copy of the surface on route {string} is owned by the appliance")]
async fn copy_is_owned_by_the_appliance(
    world: &mut SurfaceWorld,
    route: String,
) {
    create_copy(world, route, None).await;
}

#[given(expr = "the caller has sent mapped identity headers to the copy on route {string}")]
#[when(expr = "the caller sends mapped identity headers to the copy on route {string}")]
async fn caller_sends_to_the_copy(
    world: &mut SurfaceWorld,
    route: String,
) {
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    let headers = vec![
        build_valid_api_key_source_auth_header(world),
        ("x-agent-id".to_string(), "agent-123".to_string()),
        ("x-tenant-id".to_string(), "tenant-456".to_string()),
        ("A2A-Version".to_string(), "1.0".to_string()),
    ];
    send_json_request_to_path_and_record(world, &format!("{route}/rpc"), body, headers).await;
}
