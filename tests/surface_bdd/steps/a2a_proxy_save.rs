use cucumber::{given, then, when};
use reqwest::Method;
use serde_json::{Value, json};

use crate::steps::management_routes::{self, Caller};
use crate::support::send;
use crate::world::SurfaceWorld;

const A2A_PROXIES: &str = "/v1/a2a-proxies";

fn proxy_body(
    name: &str,
    secret_id: &str,
) -> Value {
    json!({"name": name, "backend": {"kind": "copilot_direct_line", "secret_id": secret_id}})
}

async fn stored_proxies(world: &mut SurfaceWorld) -> Vec<Value> {
    let response = send(world, Method::GET, A2A_PROXIES, None).await;
    assert_eq!(response.status, 200, "listing A2A proxies: {}", response.body);
    response
        .body
        .as_array()
        .expect("the A2A proxy list is an array")
        .clone()
}

async fn stored_proxy(
    world: &mut SurfaceWorld,
    name: &str,
) -> Value {
    stored_proxies(world)
        .await
        .into_iter()
        .find(|proxy| proxy["name"] == name)
        .unwrap_or_else(|| panic!("A2A proxy '{name}' must be stored"))
}

async fn save_proxy_as(
    world: &mut SurfaceWorld,
    operator: Option<&str>,
    name: &str,
    change: impl FnOnce(&Value) -> Value,
) {
    let proxy = stored_proxy(world, name).await;
    let path = format!(
        "{A2A_PROXIES}/{}",
        proxy["id"]
            .as_str()
            .expect("a stored A2A proxy has an id")
    );
    let body = change(&proxy);
    let response = match operator {
        Some(operator) => {
            management_routes::send(world, Caller::Operator(operator), Method::PUT, &path, Some(&body)).await
        }
        None => send(world, Method::PUT, &path, Some(&body)).await,
    };
    world.admin_response = Some(response);
}

fn pointed_at(
    proxy: &Value,
    base_url: &str,
) -> Value {
    let mut backend = proxy["backend"].clone();
    backend["base_url"] = json!(base_url);
    json!({ "backend": backend })
}

#[given(expr = "the operator has created an A2A proxy {string} that sends the secret {string}")]
async fn operator_has_created_proxy(
    world: &mut SurfaceWorld,
    name: String,
    secret_id: String,
) {
    let response = send(world, Method::POST, A2A_PROXIES, Some(&proxy_body(&name, &secret_id))).await;
    assert_eq!(response.status, 200, "creating A2A proxy '{name}': {}", response.body);
}

#[when(expr = "operator {string} creates an A2A proxy that sends the secret {string}")]
async fn operator_creates_proxy(
    world: &mut SurfaceWorld,
    operator: String,
    secret_id: String,
) {
    let body = proxy_body("worker", &secret_id);
    let response =
        management_routes::send(world, Caller::Operator(&operator), Method::POST, A2A_PROXIES, Some(&body)).await;
    world.admin_response = Some(response);
}

#[when(expr = "operator {string} changes the description of the A2A proxy {string} and keeps its secret and base URL")]
async fn operator_changes_proxy_description(
    world: &mut SurfaceWorld,
    operator: String,
    name: String,
) {
    save_proxy_as(
        world,
        Some(&operator),
        &name,
        |proxy| json!({ "description": "changed", "backend": proxy["backend"] }),
    )
    .await;
}

#[when(expr = "operator {string} points the A2A proxy {string} at {string}")]
async fn operator_points_proxy_at(
    world: &mut SurfaceWorld,
    operator: String,
    name: String,
    base_url: String,
) {
    save_proxy_as(world, Some(&operator), &name, |proxy| pointed_at(proxy, &base_url)).await;
}

#[when(expr = "the operator points the A2A proxy {string} at {string}")]
async fn the_operator_points_proxy_at(
    world: &mut SurfaceWorld,
    name: String,
    base_url: String,
) {
    save_proxy_as(world, None, &name, |proxy| pointed_at(proxy, &base_url)).await;
}

#[then("no A2A proxy is stored")]
async fn no_proxy_is_stored(world: &mut SurfaceWorld) {
    let proxies = stored_proxies(world).await;
    assert!(proxies.is_empty(), "no A2A proxy should be stored: {proxies:?}");
}

#[then(expr = "the A2A proxy {string} sends its secret to {string}")]
async fn proxy_sends_its_secret_to(
    world: &mut SurfaceWorld,
    name: String,
    base_url: String,
) {
    let proxy = stored_proxy(world, &name).await;
    assert_eq!(proxy["backend"]["base_url"], base_url, "{proxy}");
}

#[then(expr = "the A2A proxy {string} has the description {string}")]
async fn proxy_has_the_description(
    world: &mut SurfaceWorld,
    name: String,
    description: String,
) {
    let proxy = stored_proxy(world, &name).await;
    assert_eq!(proxy["description"], description, "{proxy}");
}
