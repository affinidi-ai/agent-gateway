use cucumber::{given, then, when};
use reqwest::Method;

use crate::bdd_support::admin_client::RecordedResponse;
use crate::bdd_support::config::single_surface_fixture::GatewayPrefixFixture;
use crate::bdd_support::config::single_surface_writer::{DASHBOARD_PAGE_MARKER, add_gateway_prefixes};
use crate::bdd_support::http::collect_headers;
use crate::steps::when::{ensure_admin_session, ensure_gateway_running};
use crate::world::SurfaceWorld;

#[given("the gateway serves its dashboard")]
fn gateway_serves_its_dashboard(world: &mut SurfaceWorld) {
    world
        .surface_config
        .serves_dashboard = true;
}

#[given(expr = "the gateway configuration offers the Surface Prefix {string}")]
fn gateway_configuration_offers_surface_prefix(
    world: &mut SurfaceWorld,
    prefix: String,
) {
    world
        .surface_config
        .gateway_prefixes
        .push(GatewayPrefixFixture::Channel(prefix));
}

#[given(expr = "the gateway configuration has an MCP proxy at {string}")]
fn gateway_configuration_has_mcp_proxy(
    world: &mut SurfaceWorld,
    prefix: String,
) {
    world
        .surface_config
        .gateway_prefixes
        .push(GatewayPrefixFixture::McpProxy(prefix));
}

#[given(expr = "the gateway configuration redirects {string} to {string}")]
fn gateway_configuration_redirects(
    world: &mut SurfaceWorld,
    prefix: String,
    target: String,
) {
    world
        .surface_config
        .gateway_prefixes
        .push(GatewayPrefixFixture::Redirect { prefix, target });
}

#[when(expr = "a browser opens {string}")]
async fn browser_opens(
    world: &mut SurfaceWorld,
    path: String,
) {
    ensure_gateway_running(world).await;
    let port = world
        .infra
        .as_ref()
        .expect("the gateway must be running")
        .gateway_port;
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build browser client")
        .get(format!("http://127.0.0.1:{port}{path}"))
        .send()
        .await
        .unwrap_or_else(|error| panic!("GET {path}: {error}"));
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let page = response
        .text()
        .await
        .unwrap_or_else(|error| panic!("read {path}: {error}"));
    world.caller_response = Some(RecordedResponse {
        status,
        headers,
        body: serde_json::Value::String(page),
    });
}

#[when(expr = "the operator adds a redirect from {string} to {string} and reloads the configuration")]
async fn operator_adds_redirect_and_reloads(
    world: &mut SurfaceWorld,
    prefix: String,
    target: String,
) {
    add_redirect_and_reload(world, prefix, target).await;
}

#[given(expr = "the operator has added a redirect from {string} to {string} and reloaded the configuration")]
async fn operator_has_added_redirect_and_reloaded(
    world: &mut SurfaceWorld,
    prefix: String,
    target: String,
) {
    add_redirect_and_reload(world, prefix, target).await;
}

async fn add_redirect_and_reload(
    world: &mut SurfaceWorld,
    prefix: String,
    target: String,
) {
    ensure_admin_session(world).await;
    let base_dir = world
        .infra
        .as_ref()
        .expect("the gateway must be running")
        ._temp_dir
        .path()
        .to_path_buf();
    add_gateway_prefixes(&base_dir, &[GatewayPrefixFixture::Redirect { prefix, target }]);
    let reload = world
        .admin_client
        .as_ref()
        .expect("the operator must be signed in")
        .send_recorded_json::<()>(Method::POST, "/v1/config/reload", None)
        .await
        .expect("reload the configuration");
    world.admin_response = Some(reload);
}

fn page_response(world: &SurfaceWorld) -> &RecordedResponse {
    world
        .caller_response
        .as_ref()
        .expect("a browser must have opened a page")
}

#[then("the dashboard page is served")]
fn dashboard_page_is_served(world: &mut SurfaceWorld) {
    let response = page_response(world);
    assert_eq!(response.status, 200, "{response:?}");
    assert!(
        response
            .body
            .as_str()
            .is_some_and(|page| page.contains(DASHBOARD_PAGE_MARKER)),
        "not the dashboard page: {response:?}"
    );
}

fn page_header<'a>(
    world: &'a SurfaceWorld,
    name: &str,
) -> &'a str {
    page_response(world)
        .headers
        .get(name)
        .map(String::as_str)
        .unwrap_or_default()
}

fn page_policy_directives(world: &SurfaceWorld) -> Vec<&str> {
    page_header(world, "content-security-policy")
        .split(';')
        .map(str::trim)
        .collect()
}

#[then("the page allows scripts, styles, fonts and connections only from the gateway")]
fn page_allows_only_the_gateway(world: &mut SurfaceWorld) {
    let directives = page_policy_directives(world);
    for directive in [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "font-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "frame-ancestors 'none'",
    ] {
        assert!(directives.contains(&directive), "{directive} in {directives:?}");
    }
}

#[then(expr = "the page reports what its Content-Security-Policy blocks to {string}")]
fn page_reports_violations_to(
    world: &mut SurfaceWorld,
    path: String,
) {
    let directives = page_policy_directives(world);
    let expected = format!("report-uri {path}");
    assert!(directives.contains(&expected.as_str()), "{expected} in {directives:?}");
}

#[then(expr = "the page's Cross-Origin-Opener-Policy is {string}")]
fn page_opener_policy_is(
    world: &mut SurfaceWorld,
    expected: String,
) {
    assert_eq!(page_header(world, "cross-origin-opener-policy"), expected);
}

/// A `report-uri` report of `blocked` under `directive` on a dashboard page, as a browser sends it.
async fn violation_report(
    world: &mut SurfaceWorld,
    blocked: &str,
    directive: &str,
) -> Vec<u8> {
    let port = running_gateway_port(world).await;
    serde_json::json!({"csp-report": {
        "document-uri": format!("http://127.0.0.1:{port}/settings/general"),
        "effective-directive": directive,
        "violated-directive": directive,
        "blocked-uri": blocked,
    }})
    .to_string()
    .into_bytes()
}

#[when(expr = "a browser reports that the Content-Security-Policy blocked {string} under {string}")]
async fn browser_reports_a_violation(
    world: &mut SurfaceWorld,
    blocked: String,
    directive: String,
) {
    let report = violation_report(world, &blocked, &directive).await;
    send_csp_report(world, "application/csp-report", report).await;
}

#[when(expr = "a browser reports {int} blocked scripts")]
async fn browser_reports_blocked_scripts(
    world: &mut SurfaceWorld,
    count: usize,
) {
    for script in 1..=count {
        let report = violation_report(world, &format!("https://cdn.example/{script}.js"), "script-src-elem").await;
        send_csp_report(world, "application/csp-report", report).await;
    }
}

/// A page on another site can send a body as `text/plain` or a form without the gateway's
/// consent, but not as `application/csp-report`.
#[when(expr = "a page on another site reports that the Content-Security-Policy blocked {string}, as {string}")]
async fn another_site_reports_a_violation(
    world: &mut SurfaceWorld,
    blocked: String,
    content_type: String,
) {
    let report = violation_report(world, &blocked, "script-src-elem").await;
    send_csp_report(world, &content_type, report).await;
}

#[when(expr = "a browser reports that the Content-Security-Policy blocked {string}, padded to {int} KiB")]
async fn browser_reports_a_padded_violation(
    world: &mut SurfaceWorld,
    blocked: String,
    kib: usize,
) {
    let mut report = violation_report(world, &blocked, "script-src-elem").await;
    report.resize(kib * 1024, b' ');
    send_csp_report(world, "application/csp-report", report).await;
}

async fn running_gateway_port(world: &mut SurfaceWorld) -> u16 {
    ensure_gateway_running(world).await;
    world
        .infra
        .as_ref()
        .expect("the gateway must be running")
        .gateway_port
}

/// POST `body` to the gateway's report path as a browser would, and record the answer.
async fn send_csp_report(
    world: &mut SurfaceWorld,
    content_type: &str,
    body: Vec<u8>,
) {
    let port = running_gateway_port(world).await;
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/api/v1/csp-reports"))
        .header("content-type", content_type)
        .body(body)
        .send()
        .await
        .unwrap_or_else(|error| panic!("POST /api/v1/csp-reports: {error}"));
    world.caller_response = Some(RecordedResponse {
        status: response.status().as_u16(),
        headers: collect_headers(response.headers()),
        body: serde_json::Value::Null,
    });
}

#[then(expr = "the report is answered with {int}")]
fn report_is_answered_with(
    world: &mut SurfaceWorld,
    status: u16,
) {
    assert_eq!(page_response(world).status, status);
}

#[then("the page says the Admin API path was not found")]
fn page_says_api_path_not_found(world: &mut SurfaceWorld) {
    let response = page_response(world);
    assert_eq!(
        response
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("application/json"),
        "{response:?}"
    );
    let body: serde_json::Value = response
        .body
        .as_str()
        .and_then(|page| serde_json::from_str(page).ok())
        .unwrap_or_else(|| panic!("not a JSON body: {response:?}"));
    assert_eq!(body, serde_json::json!({"error": "Not found"}));
}

#[then(expr = "the browser is redirected to {string}")]
fn browser_is_redirected(
    world: &mut SurfaceWorld,
    target: String,
) {
    let response = page_response(world);
    assert_eq!(response.status, 308, "{response:?}");
    assert_eq!(
        response
            .headers
            .get("location")
            .map(String::as_str),
        Some(target.as_str()),
        "{response:?}"
    );
}

#[then(expr = "the reload succeeds and reports {string}")]
fn reload_succeeds_and_reports(
    world: &mut SurfaceWorld,
    text: String,
) {
    let reload = world
        .admin_response
        .as_ref()
        .expect("the operator must have reloaded the configuration");
    assert_eq!(reload.status, 200, "{reload:?}");
    assert!(
        reload.body["warning"]
            .as_str()
            .is_some_and(|warning| warning.contains(&text)),
        "the reload reports no {text:?}: {reload:?}"
    );
}
