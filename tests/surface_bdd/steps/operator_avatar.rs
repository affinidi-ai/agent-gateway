use cucumber::{then, when};
use reqwest::Method;
use reqwest::multipart::{Form, Part};
use serde_json::Value;

use crate::bdd_support::admin_client::{AdminApiClient, recorded_response, recorded_response_keeping_text};
use crate::world::SurfaceWorld;

const PNG_IMAGE: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0";
const SVG_DOCUMENT: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"1\"/></svg>";

fn operator_client<'a>(
    world: &'a SurfaceWorld,
    operator: &str,
) -> &'a AdminApiClient {
    world
        .operator_clients
        .get(operator)
        .unwrap_or_else(|| panic!("operator '{operator}' must have a role before uploading an avatar"))
}

async fn upload_avatar(
    world: &mut SurfaceWorld,
    operator: &str,
    bytes: impl Into<std::borrow::Cow<'static, [u8]>>,
    sent_as: &str,
) {
    let port = world
        .infra
        .as_ref()
        .expect("the gateway must be running")
        .gateway_port;
    let token = operator_client(world, operator)
        .session_token()
        .unwrap_or_else(|| panic!("operator '{operator}' must be signed in"));
    let part = Part::bytes(bytes)
        .file_name("avatar")
        .mime_str(sent_as)
        .expect("the type an avatar is sent as is a media type");
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/api/v1/profile/avatar"))
        .bearer_auth(token)
        .multipart(Form::new().part("avatar", part))
        .send()
        .await
        .unwrap_or_else(|error| panic!("uploading an avatar as operator '{operator}': {error}"));
    world.admin_response = Some(
        recorded_response_keeping_text(response)
            .await
            .expect("reading the avatar upload answer"),
    );
}

async fn profile_of(
    world: &SurfaceWorld,
    operator: &str,
) -> Value {
    let profile = operator_client(world, operator)
        .send_recorded_json(Method::GET, "/v1/profile", None::<&Value>)
        .await
        .unwrap_or_else(|error| panic!("reading the profile of operator '{operator}': {error}"));
    assert_eq!(profile.status, 200, "the profile of operator '{operator}': {}", profile.body);
    profile.body
}

#[when(expr = "operator {string} uploads a PNG image as their avatar, sent as {string}")]
async fn operator_uploads_png_avatar(
    world: &mut SurfaceWorld,
    operator: String,
    sent_as: String,
) {
    upload_avatar(world, &operator, PNG_IMAGE, &sent_as).await;
}

#[when(expr = "operator {string} uploads an SVG document as their avatar, sent as {string}")]
async fn operator_uploads_svg_avatar(
    world: &mut SurfaceWorld,
    operator: String,
    sent_as: String,
) {
    upload_avatar(world, &operator, SVG_DOCUMENT, &sent_as).await;
}

#[when(expr = "operator {string} uploads a PNG image of {int} MiB as their avatar")]
async fn operator_uploads_large_png_avatar(
    world: &mut SurfaceWorld,
    operator: String,
    mib: usize,
) {
    let mut image = PNG_IMAGE.to_vec();
    image.resize(mib * 1024 * 1024, 0);
    upload_avatar(world, &operator, image, "image/png").await;
}

/// The headers the avatar of `operator` is served with, after a `200`, at the URL the dashboard
/// loads it from: `/<avatar_path>` at the gateway's root, not below the Admin API.
async fn served_avatar_headers(
    world: &mut SurfaceWorld,
    operator: &str,
) -> std::collections::HashMap<String, String> {
    let profile = profile_of(world, operator).await;
    let path = profile["avatar_path"]
        .as_str()
        .unwrap_or_else(|| panic!("operator '{operator}' must have an avatar: {profile}"));
    let port = world
        .infra
        .as_ref()
        .expect("the gateway must be running")
        .gateway_port;
    let response = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/{path}"))
        .send()
        .await
        .unwrap_or_else(|error| panic!("reading the avatar of operator '{operator}': {error}"));
    let served = recorded_response(response)
        .await
        .expect("reading the avatar");
    assert_eq!(served.status, 200, "the avatar at /{path}");
    served.headers
}

#[then(expr = "the avatar of operator {string} is served as {string}")]
async fn avatar_is_served_as(
    world: &mut SurfaceWorld,
    operator: String,
    content_type: String,
) {
    let headers = served_avatar_headers(world, &operator).await;
    assert_eq!(
        headers
            .get("content-type")
            .map(String::as_str),
        Some(content_type.as_str()),
        "{headers:?}"
    );
}

#[then(expr = "a browser may not take the avatar of operator {string} for another type or run it")]
async fn avatar_is_not_sniffed_or_run(
    world: &mut SurfaceWorld,
    operator: String,
) {
    let headers = served_avatar_headers(world, &operator).await;
    assert_eq!(
        headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff"),
        "{headers:?}"
    );
    let policy = headers
        .get("content-security-policy")
        .map(String::as_str)
        .unwrap_or_default();
    assert!(policy.contains("default-src 'none'") && policy.contains("sandbox"), "{headers:?}");
}

#[then(expr = "operator {string} has no avatar they uploaded")]
async fn operator_has_no_uploaded_avatar(
    world: &mut SurfaceWorld,
    operator: String,
) {
    let profile = profile_of(world, &operator).await;
    let user_id = profile["user_id"]
        .as_str()
        .expect("a profile names its user");
    let path = profile["avatar_path"]
        .as_str()
        .unwrap_or_default();
    assert!(!path.contains(user_id), "the refused upload must not become the avatar of operator '{operator}': {path}");
}
