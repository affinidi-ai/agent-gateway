use cucumber::{given, when};
use serde_json::{Value, json};

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::config::config_tree::PolicyDefinitionFixture;
use crate::bdd_support::http::collect_headers;
use crate::bdd_support::mock_server::{MockResponse, MockStream};
use crate::bdd_support::sse_client::parse_sse_frame;
use crate::steps::given::{set_target_response_for_actor, transit_point_config_mut};
use crate::steps::when::{record_mock_observation, record_replacement_mock_observation, transit_point_url};
use crate::world::{RecordedResponse, SurfaceWorld};

fn external_agent_streams(
    world: &mut SurfaceWorld,
    agent_name: &str,
    events: Value,
) {
    world
        .actors
        .expect_target_kind(agent_name, TargetActorKind::ExternalAgent);
    set_target_response_for_actor(world, agent_name, MockResponse::streamed(events, MockStream::Events));
}

#[given(expr = "external agent {string} answers with an event stream whose last event names a secret")]
fn external_agent_answers_with_an_event_stream_naming_a_secret(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    external_agent_streams(
        world,
        &agent_name,
        json!([
            {"jsonrpc": "2.0", "result": {"kind": "status-update", "status": {"state": "working"}}},
            {"jsonrpc": "2.0", "result": {"kind": "message", "secret": "s3cr3t"}}
        ]),
    );
}

#[given(expr = "external agent {string} answers with an event stream carrying the comment {string}")]
fn external_agent_answers_with_an_event_stream_carrying_a_comment(
    world: &mut SurfaceWorld,
    agent_name: String,
    comment: String,
) {
    external_agent_streams(
        world,
        &agent_name,
        json!([
            format!(": {comment}"),
            {"jsonrpc": "2.0", "result": {"kind": "message", "note": "delivered"}}
        ]),
    );
}

#[given(expr = "external agent {string} answers with a PDF document")]
fn external_agent_answers_with_a_pdf_document(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    const PDF: &[u8] = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ExternalAgent);
    set_target_response_for_actor(
        world,
        &agent_name,
        MockResponse {
            status: 200,
            headers: std::collections::HashMap::from([("content-type".to_string(), "application/pdf".to_string())]),
            body: Value::String(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, PDF)),
            stream: MockStream::Bytes,
        },
    );
}

#[given(expr = "Transit Point {string} has a response policy that allows every response")]
fn transit_point_has_a_response_policy_allowing_every_response(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).response_policy = Some(PolicyDefinitionFixture::new(
        format!("bdd-transit-allow-every-response-{}", uuid::Uuid::new_v4()),
        "BDD Transit Point response policy: allow every response",
        "package surface.policy\n\ndefault allow := true\n",
    ));
}

#[given(expr = "Transit Point {string} has a response policy that denies an answer naming a secret")]
fn transit_point_has_a_response_policy_denying_a_secret(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    transit_point_config_mut(world, &transit_point).response_policy = Some(PolicyDefinitionFixture::new(
        format!("bdd-transit-deny-secret-{}", uuid::Uuid::new_v4()),
        "BDD Transit Point response policy: deny an answer naming a secret",
        "package surface.policy\n\ndefault allow := true\n\nallow := false if {\n    input.response.body.result.secret\n}\n",
    ));
}

/// The managed agent reads the Transit Point's answer as text: an event stream
/// is recorded as that text and as its events, a refusal as its JSON.
#[when(expr = "managed agent {string} sends a streaming message through Transit Point {string}")]
async fn managed_agent_sends_a_streaming_message_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let url = transit_point_url(world, &agent_name, &transit_point).await;
    let body = json!({
        "jsonrpc": "2.0",
        "id": "bdd-stream",
        "method": "message/stream",
        "params": { "message": {
            "kind": "message", "role": "user", "messageId": "bdd-message",
            "parts": [{ "kind": "text", "text": "hello" }]
        } }
    });
    world.sent_body = Some(body.clone());
    let response = reqwest::Client::new()
        .post(&url)
        .header("accept", "text/event-stream")
        .json(&body)
        .send()
        .await
        .expect("send a streaming message through the Transit Point");
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let raw = response
        .text()
        .await
        .expect("read the Transit Point's answer");
    world.a2a_stream_events = raw
        .split("\n\n")
        .map(parse_sse_frame)
        .filter_map(|(_, data)| serde_json::from_str(&data).ok())
        .collect();
    world.caller_response = Some(RecordedResponse {
        status,
        headers,
        body: serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
    });
    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}
