//! The browser stand-in the SAML and OpenID Connect sign-in steps share: it reaches the gateway
//! under test, never follows a redirect, and records the gateway's answer for the steps that check
//! it.

use serde_json::Value;

use crate::bdd_support::admin_client::RecordedResponse;
use crate::world::SurfaceWorld;

/// The port of the gateway under test.
pub(crate) fn gateway_port(world: &SurfaceWorld) -> u16 {
    world
        .infra
        .as_ref()
        .expect("the gateway runs")
        .gateway_port
}

/// The gateway's address for `path`.
pub(crate) fn gateway_url(
    world: &SurfaceWorld,
    path: &str,
) -> String {
    format!("http://127.0.0.1:{}{path}", gateway_port(world))
}

/// A browser that leaves every redirect to the step that sent the request.
pub(crate) fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a browser stand-in")
}

/// Record the gateway's answer to a sign-in request, keeping where it sends the browser.
pub(crate) async fn record_sign_in_link_answer(
    world: &mut SurfaceWorld,
    response: reqwest::Response,
) {
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response
        .text()
        .await
        .expect("the answer");
    world.caller_response = Some(RecordedResponse {
        status,
        headers: location
            .map(|value| [("location".to_string(), value)].into())
            .unwrap_or_default(),
        body: Value::String(body),
    });
}
