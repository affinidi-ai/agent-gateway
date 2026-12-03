//! The trace an Access Point continues or starts, and the trace of a Transit
//! Point request made for it: what the caller sends, what the targets
//! receive, and what the `request_forwarded` and `transit_request_forwarded`
//! records carry.

use cucumber::{then, when};
use serde_json::Value;

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::forwarded_requests::{
    generated_traceparent, sent_header, the_forwarded_record, the_transit_forwarded_record, trace_headers_of,
};
use crate::bdd_support::mock_server::ReceivedRequest;
use crate::steps::then::{gateway_log, get_mcp_request_for_actor, get_observed_request_for_actor};
use crate::steps::when::{ensure_admin_session, send_request_and_record};
use crate::world::SurfaceWorld;

const TRACEPARENT: &str = "traceparent";
const X_GATEWAY_TRACE_ID: &str = "X-Gateway-Trace-Id";

/// The written form of a trace id: 32 lowercase hex digits, no hyphens.
fn written_form(trace_id: &str) -> String {
    trace_id
        .replace('-', "")
        .to_ascii_lowercase()
}

/// The trace id a `traceparent` names, as it was written.
fn trace_id_of(traceparent: &str) -> &str {
    traceparent
        .get(3..35)
        .unwrap_or_else(|| panic!("a traceparent names a trace id: {traceparent}"))
}

/// The span a `traceparent` names.
fn span_id_of(traceparent: &str) -> &str {
    traceparent
        .get(36..52)
        .unwrap_or_else(|| panic!("a traceparent names a span: {traceparent}"))
}

/// The value of header `name` the scenario's request sent; the request must have sent it.
fn sent(
    world: &SurfaceWorld,
    name: &str,
) -> String {
    sent_header(&world.sent_headers, name)
        .unwrap_or_else(|| panic!("the scenario's request must carry {name}"))
        .to_string()
}

/// The one `request_forwarded` record of the scenario's request.
async fn forwarded_record(world: &mut SurfaceWorld) -> Value {
    ensure_admin_session(world).await;
    the_forwarded_record(
        world
            .admin_client
            .as_ref()
            .expect("admin client must exist"),
    )
    .await
}

/// The trace ids, in their written form, that the scenario's request named in
/// any trace header.
fn sent_trace_ids(world: &SurfaceWorld) -> Vec<String> {
    world
        .sent_headers
        .iter()
        .filter_map(|(name, value)| {
            if name.eq_ignore_ascii_case(TRACEPARENT) {
                Some(written_form(trace_id_of(value)))
            } else if name.eq_ignore_ascii_case(X_GATEWAY_TRACE_ID) {
                Some(written_form(value))
            } else {
                None
            }
        })
        .collect()
}

#[when("the caller sends a request to the surface with a hyphenated X-Gateway-Trace-Id")]
async fn request_with_hyphenated_x_gateway_trace_id(world: &mut SurfaceWorld) {
    let trace_id = uuid::Uuid::new_v4()
        .hyphenated()
        .to_string()
        .to_uppercase();
    send_request_and_record(world, vec![(X_GATEWAY_TRACE_ID.to_string(), trace_id)]).await;
}

#[when("the caller sends a request to the surface with an invalid traceparent")]
async fn request_with_invalid_traceparent(world: &mut SurfaceWorld) {
    // A traceparent is read only in lowercase; the leading "A" makes sure the
    // trace id holds a capital.
    let (name, valid) = generated_traceparent();
    let invalid = format!("00-A{}-{}-01", trace_id_of(&valid)[1..].to_uppercase(), span_id_of(&valid));
    send_request_and_record(world, vec![(name, invalid)]).await;
}

#[when("the caller sends a request to the surface with duplicate traceparent headers")]
async fn request_with_duplicate_traceparents(world: &mut SurfaceWorld) {
    send_request_and_record(world, vec![generated_traceparent(), generated_traceparent()]).await;
}

#[when("the caller sends a request to the surface with traceparent and X-Gateway-Trace-Id naming different traces")]
async fn request_with_disagreeing_trace_headers(world: &mut SurfaceWorld) {
    let x_gateway_trace_id = uuid::Uuid::new_v4()
        .simple()
        .to_string();
    send_request_and_record(world, vec![generated_traceparent(), (X_GATEWAY_TRACE_ID.to_string(), x_gateway_trace_id)])
        .await;
}

/// Asserts `request` carries exactly one `traceparent`, of the trace the
/// caller's `traceparent` named, under a span other than the caller's.
fn assert_continues_the_callers_trace(
    world: &SurfaceWorld,
    request: &ReceivedRequest,
    who: &str,
) {
    let caller = sent(world, TRACEPARENT);
    let [received] = request.values_of_header(TRACEPARENT) else {
        panic!("{who} expected exactly one traceparent, received {:?}", request.values_of_header(TRACEPARENT));
    };
    assert_eq!(
        trace_id_of(received),
        trace_id_of(&caller),
        "{who} received a traceparent of another trace: the caller sent {caller}, {who} received {received}"
    );
    assert_ne!(
        span_id_of(received),
        span_id_of(&caller),
        "{who} received the caller's own span, not the gateway's: the caller sent {caller}, {who} received {received}"
    );
}

#[then(expr = "MCP server {string} received a traceparent that continues the caller's trace")]
fn mcp_server_received_a_traceparent_continuing_the_callers_trace(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_continues_the_callers_trace(world, request, &format!("MCP server '{server_name}'"));
}

#[then(expr = "managed agent {string} received a traceparent that continues the caller's trace")]
fn managed_agent_received_a_traceparent_continuing_the_callers_trace(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_continues_the_callers_trace(world, request, &format!("managed agent '{agent_name}'"));
}

#[when("the caller sends a request to the surface with an unsampled traceparent set")]
async fn request_with_unsampled_traceparent(world: &mut SurfaceWorld) {
    let (name, sampled) = generated_traceparent();
    let unsampled = format!("{}-00", &sampled[..sampled.len() - 3]);
    send_request_and_record(world, vec![(name, unsampled)]).await;
}

/// Asserts `request` carries exactly one `traceparent`, whose flags are
/// `flags`.
fn assert_traceparent_flags(
    request: &ReceivedRequest,
    flags: &str,
    who: &str,
) {
    let [received] = request.values_of_header(TRACEPARENT) else {
        panic!("{who} expected exactly one traceparent, received {:?}", request.values_of_header(TRACEPARENT));
    };
    assert_eq!(received.get(53..55), Some(flags), "{who} received {received}");
}

#[then(expr = "MCP server {string} received a sampled traceparent")]
fn mcp_server_received_a_sampled_traceparent(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_traceparent_flags(request, "01", &format!("MCP server '{server_name}'"));
}

#[then(expr = "MCP server {string} received an unsampled traceparent")]
fn mcp_server_received_an_unsampled_traceparent(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let request = get_mcp_request_for_actor(world, &server_name);
    assert_traceparent_flags(request, "00", &format!("MCP server '{server_name}'"));
}

#[then(expr = "managed agent {string} received the caller's trace in X-Gateway-Trace-Id")]
fn managed_agent_received_the_callers_trace_in_x_gateway_trace_id(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let who = format!("managed agent '{agent_name}'");
    let callers_trace = trace_id_of(&sent(world, TRACEPARENT)).to_string();
    let request = get_observed_request_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    assert_eq!(
        request.values_of_header(X_GATEWAY_TRACE_ID),
        [callers_trace.as_str()],
        "{who} expected exactly one X-Gateway-Trace-Id, the caller's trace {callers_trace}"
    );
}

/// Asserts the `request_forwarded` record is under the trace the request's
/// `X-Gateway-Trace-Id` named, in its written form.
async fn assert_recorded_under_the_x_gateway_trace_id(world: &mut SurfaceWorld) {
    let named = sent(world, X_GATEWAY_TRACE_ID);
    let record = forwarded_record(world).await;
    assert_eq!(
        record["trace_id"],
        written_form(&named),
        "expected the record under the X-Gateway-Trace-Id trace {named} in its written form; record: {record}"
    );
}

#[then("the VP Audit Log records the forwarded request under the caller's trace in its written form")]
async fn vp_audit_log_records_the_forwarded_request_under_the_callers_trace_in_its_written_form(
    world: &mut SurfaceWorld
) {
    assert_recorded_under_the_x_gateway_trace_id(world).await;
}

#[then("the VP Audit Log records the forwarded request under the X-Gateway-Trace-Id trace")]
async fn vp_audit_log_records_the_forwarded_request_under_the_x_gateway_trace_id_trace(world: &mut SurfaceWorld) {
    assert_recorded_under_the_x_gateway_trace_id(world).await;
}

#[then("the VP Audit Log records the forwarded request under a newly minted trace")]
async fn vp_audit_log_records_the_forwarded_request_under_a_newly_minted_trace(world: &mut SurfaceWorld) {
    let sent_ids = sent_trace_ids(world);
    let record = forwarded_record(world).await;
    let trace_id = record["trace_id"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !sent_ids
            .iter()
            .any(|sent| sent == trace_id),
        "expected a newly minted trace, observed {trace_id}, a trace the caller sent ({sent_ids:?}); record: {record}"
    );
    assert_eq!(
        record["trace_source"], "minted",
        "expected trace source minted, observed {}; record: {record}",
        record["trace_source"]
    );
}

#[then("the VP Audit Log records the forwarded request with no parent span")]
async fn vp_audit_log_records_the_forwarded_request_with_no_parent_span(world: &mut SurfaceWorld) {
    let record = forwarded_record(world).await;
    assert!(
        record
            .get("parent_span_id")
            .is_none_or(Value::is_null),
        "expected no parent span, observed {}; record: {record}",
        record["parent_span_id"]
    );
}

#[then(expr = "the VP Audit Log records the forwarded request with trace source {string}")]
async fn vp_audit_log_records_the_forwarded_request_with_trace_source(
    world: &mut SurfaceWorld,
    trace_source: String,
) {
    let record = forwarded_record(world).await;
    assert_eq!(
        record["trace_source"],
        trace_source.as_str(),
        "expected trace source {trace_source}, observed {}; record: {record}",
        record["trace_source"]
    );
}

#[then(expr = "MCP server {string} received no trace header")]
fn mcp_server_received_no_trace_header(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let received = trace_headers_of(get_mcp_request_for_actor(world, &server_name));
    assert!(received.is_empty(), "MCP server '{server_name}' expected no trace header, received {received:?}");
}

/// The one `transit_request_forwarded` record of the scenario's Transit Point
/// request.
async fn transit_forwarded_record(world: &mut SurfaceWorld) -> Value {
    ensure_admin_session(world).await;
    the_transit_forwarded_record(
        world
            .admin_client
            .as_ref()
            .expect("admin client must exist"),
    )
    .await
}

/// Field `name` of `record`, which the record must carry.
fn recorded<'a>(
    record: &'a Value,
    name: &str,
) -> &'a str {
    record[name]
        .as_str()
        .unwrap_or_else(|| panic!("the record must carry {name}: {record}"))
}

/// Asserts the Transit Point's record is under the trace of the Access
/// Point's record.
fn assert_under_the_access_points_trace(
    transit: &Value,
    access_point: &Value,
) {
    let expected = recorded(access_point, "trace_id");
    assert_eq!(
        transit["trace_id"], expected,
        "expected the Transit Point request under the Access Point request's trace {expected}, observed {}; Transit Point record: {transit}",
        transit["trace_id"]
    );
}

#[then("the VP Audit Log ties the Transit Point request to the Access Point request")]
async fn vp_audit_log_ties_the_transit_point_request_to_the_access_point_request(world: &mut SurfaceWorld) {
    let access_point = forwarded_record(world).await;
    let transit = transit_forwarded_record(world).await;
    assert_under_the_access_points_trace(&transit, &access_point);
    let expected = recorded(&access_point, "span_id");
    assert_eq!(
        transit["parent_span_id"], expected,
        "expected the Transit Point request's parent span to be the Access Point request's span {expected}, observed {}; Transit Point record: {transit}",
        transit["parent_span_id"]
    );
}

#[then("the VP Audit Log records the Transit Point request under the trace of the Access Point request")]
async fn vp_audit_log_records_the_transit_point_request_under_the_trace_of_the_access_point_request(
    world: &mut SurfaceWorld
) {
    let access_point = forwarded_record(world).await;
    let transit = transit_forwarded_record(world).await;
    assert_under_the_access_points_trace(&transit, &access_point);
}

#[then(expr = "the VP Audit Log records the Transit Point request with trace source {string}")]
async fn vp_audit_log_records_the_transit_point_request_with_trace_source(
    world: &mut SurfaceWorld,
    trace_source: String,
) {
    let record = transit_forwarded_record(world).await;
    assert_eq!(
        record["trace_source"],
        trace_source.as_str(),
        "expected trace source {trace_source}, observed {}; record: {record}",
        record["trace_source"]
    );
}

#[then("the VP Audit Log records the Transit Point request with no parent span")]
async fn vp_audit_log_records_the_transit_point_request_with_no_parent_span(world: &mut SurfaceWorld) {
    let record = transit_forwarded_record(world).await;
    assert!(
        record
            .get("parent_span_id")
            .is_none_or(Value::is_null),
        "expected no parent span, observed {}; record: {record}",
        record["parent_span_id"]
    );
}

#[then("the gateway log does not contain the caller's invalid trace")]
fn gateway_log_does_not_contain_the_callers_invalid_trace(world: &mut SurfaceWorld) {
    let caller = sent(world, TRACEPARENT);
    let invalid = trace_id_of(&caller);
    let log = gateway_log(world);
    for form in [invalid.to_string(), invalid.to_ascii_lowercase()] {
        assert!(!log.contains(&form), "the gateway log contains the caller's invalid trace {form}");
    }
}

#[then("the gateway log warns that the trace headers named different traces")]
fn gateway_log_warns_that_the_trace_headers_named_different_traces(world: &mut SurfaceWorld) {
    let traceparent_trace = written_form(trace_id_of(&sent(world, TRACEPARENT)));
    let named_trace = written_form(&sent(world, X_GATEWAY_TRACE_ID));
    let log = gateway_log(world);
    assert!(
        log.lines().any(|line| {
            line.contains("WARN")
                && line.contains("name different traces")
                && line.contains(&traceparent_trace)
                && line.contains(&named_trace)
        }),
        "expected a warning that traceparent {traceparent_trace} and X-Gateway-Trace-Id {named_trace} name different traces:\n{log}"
    );
}
