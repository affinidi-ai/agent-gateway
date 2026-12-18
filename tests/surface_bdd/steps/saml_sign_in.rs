use cucumber::{given, then, when};
use serde_json::json;

use crate::steps::sign_in_browser::{browser, gateway_url, record_sign_in_link_answer};
use crate::steps::when::ensure_gateway_running;
use crate::world::SurfaceWorld;

/// The SAML sign-in address.
const SAML_LOGIN: &str = "/api/saml/login";

/// Where the identity provider of the scenario's `saml.json` signs people in.
const IDP_SSO_URL: &str = "https://idp.example.test/sso";

#[given(expr = "saml.json allows {int} sign-in start(s) a minute from each IP address")]
fn saml_json_limits_sign_in_starts(
    world: &mut SurfaceWorld,
    requests: u32,
) {
    world
        .surface_config
        .saml_settings
        .insert(
            "login_throttle".to_string(),
            json!({ "enabled": true, "per_ip": { "requests": requests, "window_secs": 60 } }),
        );
}

/// The SAML sign-in address, loaded as an image another site's page embeds.
async fn load_saml_login_as_an_image(world: &mut SurfaceWorld) -> reqwest::Response {
    ensure_gateway_running(world).await;
    browser()
        .get(gateway_url(world, SAML_LOGIN))
        .header("sec-fetch-dest", "image")
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .expect("the SAML sign-in address")
}

#[when("another site loads the SAML sign-in address as an image")]
async fn another_site_loads_saml_login_as_image(world: &mut SurfaceWorld) {
    let response = load_saml_login_as_an_image(world).await;
    record_sign_in_link_answer(world, response).await;
}

#[given(expr = "another site has loaded the SAML sign-in address as an image {int} times")]
async fn another_site_has_loaded_saml_login_as_image(
    world: &mut SurfaceWorld,
    times: u32,
) {
    for attempt in 1..=times {
        let response = load_saml_login_as_an_image(world).await;
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST, "load {attempt} is refused");
    }
}

/// Where the identity provider sends the browser with its SAML response.
const SAML_ACS: &str = "/api/saml/acs";

/// A SAML response posted to the gateway from a hidden frame another site's page embeds.
async fn post_saml_response_from_a_hidden_frame(world: &mut SurfaceWorld) -> reqwest::Response {
    ensure_gateway_running(world).await;
    browser()
        .post(gateway_url(world, SAML_ACS))
        .header("sec-fetch-dest", "iframe")
        .header("sec-fetch-site", "cross-site")
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("SAMLResponse=PHNhbWxwOlJlc3BvbnNlLz4%3D")
        .send()
        .await
        .expect("the SAML response address")
}

#[when("another site posts a SAML response to the gateway from a hidden frame")]
async fn another_site_posts_saml_response_from_hidden_frame(world: &mut SurfaceWorld) {
    let response = post_saml_response_from_a_hidden_frame(world).await;
    record_sign_in_link_answer(world, response).await;
}

#[given(expr = "another site has posted a SAML response to the gateway from a hidden frame {int} times")]
async fn another_site_has_posted_saml_responses_from_hidden_frame(
    world: &mut SurfaceWorld,
    times: u32,
) {
    for attempt in 1..=times {
        let response = post_saml_response_from_a_hidden_frame(world).await;
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST, "post {attempt} is refused");
    }
}

#[given("a SAML response the identity provider did not sign has been posted to the gateway")]
async fn unsigned_saml_response_has_been_posted(world: &mut SurfaceWorld) {
    crate::steps::sign_in_events::post_unsigned_saml_response(world).await;
    let status = world
        .caller_response
        .as_ref()
        .expect("the gateway answered")
        .status;
    assert_eq!(status, 401, "the unsigned response is refused within the budget");
}

#[when("the browser opens the SAML sign-in address")]
async fn browser_opens_saml_login(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let response = browser()
        .get(gateway_url(world, SAML_LOGIN))
        .header("sec-fetch-dest", "document")
        .send()
        .await
        .expect("the SAML sign-in address");
    record_sign_in_link_answer(world, response).await;
}

#[given("the browser has opened the SAML sign-in address and been sent to the identity provider")]
async fn browser_has_opened_saml_login(world: &mut SurfaceWorld) {
    browser_opens_saml_login(world).await;
    assert_sent_to_identity_provider(world);
}

/// The recorded answer sends the browser to the identity provider with an AuthnRequest.
fn assert_sent_to_identity_provider(world: &SurfaceWorld) {
    let answer = world
        .caller_response
        .as_ref()
        .expect("the gateway answered");
    let location = answer
        .headers
        .get("location")
        .unwrap_or_else(|| panic!("a redirect, got {} {}", answer.status, answer.body));
    assert_eq!(answer.status, 303, "{location}");
    assert!(location.starts_with(&format!("{IDP_SSO_URL}?SAMLRequest=")), "{location}");
}

#[then("the browser is not redirected")]
fn browser_is_not_redirected(world: &mut SurfaceWorld) {
    let answer = world
        .caller_response
        .as_ref()
        .expect("the gateway answered");
    assert!(
        !answer
            .headers
            .contains_key("location"),
        "{:?}",
        answer.headers
    );
}

/// The SAML assertion consumer endpoint, which takes the identity provider's answer.
const SAML_ACS: &str = "/api/saml/acs";

async fn post_to_the_saml_acs(
    world: &mut SurfaceWorld,
    form: String,
) {
    ensure_gateway_running(world).await;
    let response = browser()
        .post(gateway_url(world, SAML_ACS))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .expect("the SAML assertion consumer endpoint");
    record_sign_in_link_answer(world, response).await;
}

#[when("a SAML response larger than the gateway reads is posted to the sign-in endpoint")]
async fn oversize_saml_response_is_posted(world: &mut SurfaceWorld) {
    post_to_the_saml_acs(world, format!("SAMLResponse={}", "A".repeat(300 * 1024))).await;
}

#[when("a sign-in form larger than the gateway accepts is posted to the sign-in endpoint")]
async fn oversize_form_is_posted(world: &mut SurfaceWorld) {
    post_to_the_saml_acs(world, format!("SAMLResponse={}", "A".repeat(1_000_000))).await;
}

#[then("the browser is not given a session")]
fn browser_is_not_given_a_session(world: &mut SurfaceWorld) {
    let answer = world
        .caller_response
        .as_ref()
        .expect("the gateway answered");
    assert!(
        !answer
            .headers
            .contains_key("set-cookie"),
        "{:?}",
        answer.headers
    );
}
