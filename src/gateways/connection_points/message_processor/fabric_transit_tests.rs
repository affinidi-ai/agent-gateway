//! A request a Fabric peer sends reaches the managed agent with a transit token
//! this gateway issued for it, naming the peer and the Fabric crossings, never
//! with a token the peer sent; a request past the hop limit is refused before
//! anything is forwarded.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::{
    FabricDelegationRefusal, FabricReceiveCaller, ProcessingResult, fabric_caller_did_and_source,
    fabric_delegation_refusal, fabric_receive_transit_token, fabric_response_workload_binding,
    transit_token_unavailable_refusal,
};
use crate::audit::request_events::{RejectionReason, RejectionStage};
use crate::component_tests::helpers::RecordingTarget;
use crate::config::agent_surface::AgentSurface;
use crate::delegation_vault::audit::DelegationAuditAction;
use crate::gateways::GatewayStore;
use crate::gateways::connection_points::messages::{MessageMetadata, ReceivedMessage};
use crate::gateways::types::{ExposureMode, Gateway, GatewayStatus, GatewayType};
use crate::messages::MessageType;
use crate::proxy::caller_identity::IdentitySource;
use crate::proxy::transit_token::{FabricTransitClaims, TransitTokenClaims, TransitTokenIssuer, TransitTokenKey};
use crate::surface_context::IdentityVerification;
use crate::surfaces::{AgentSurfaceStore, FileSystemAgentSurfaceStore};

pub(super) const PEER_CONNECTION_POINT_DID: &str = "did:web:peer.example";
pub(super) const PEER_ISSUER_DID: &str = "did:web:partner.example";
pub(super) const SURFACE_ID: &str = "fabric-transit";
pub(super) const CALLER_KEY: &str = "peer-target-auth-key";
/// The trace id the peer names in [`forward_request`], in its written form.
pub(super) const PEER_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

/// Runs the calling test again in a child process, where the process-wide
/// stores this path reads are unset until the test sets them. Returns `true`
/// in the parent, which then has nothing more to do.
pub(super) async fn ran_in_child(variable: &str) -> bool {
    if std::env::var_os(variable).is_some() {
        return false;
    }
    let test_name = std::thread::current()
        .name()
        .unwrap()
        .to_string();
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test_name, "--nocapture"])
        .env(variable, "1")
        .env("RUST_MIN_STACK", "8388608")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
        "isolated {test_name} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

pub(super) fn test_issuer() -> TransitTokenIssuer {
    TransitTokenIssuer::new(TransitTokenKey::from_parts("fabric-test-kid", [9; 32]), "receiver.example".to_string())
}

fn network() -> crate::config::NetworkConfig {
    serde_json::from_value(json!({
        "did": {"domain": "receiver.example"},
        "webauthn": {"rp_id": "receiver.example", "external_origin": "https://receiver.example"},
        "integration": {"types": [], "categories": []},
        "listeners": [{"id": "in", "name": "in", "bind_address": "127.0.0.1", "port": 8080,
            "protocol": "http", "external_urls": ["https://receiver.example"]}],
        "routes": {"identity": {"type": "identity_api", "prefix": "/api"}}
    }))
    .unwrap()
}

fn peer() -> Gateway {
    let mut peer =
        Gateway::new("Partner".to_string(), String::new(), PEER_CONNECTION_POINT_DID.to_string(), GatewayType::Remote);
    peer.status = GatewayStatus::Active;
    peer.exposure_mode = Some(ExposureMode::All);
    peer.issuer_did = Some(PEER_ISSUER_DID.to_string());
    peer
}

/// A surface whose Target is `target` and whose Transit Points are `aliases`,
/// authenticating its callers with an API key header the peer's
/// `target_auth` sends.
pub(super) fn surface(
    protocol: &str,
    target: &str,
    aliases: &[&str],
) -> AgentSurface {
    let points: Vec<Value> = aliases
        .iter()
        .map(|alias| json!({ "alias": alias, "target_endpoint": format!("https://{alias}.example") }))
        .collect();
    let mut surface = json!({
        "surface_id": SURFACE_ID, "name": SURFACE_ID,
        "access_point": { "listen_address": "127.0.0.1:8080", "route": "/agent", "protocol": protocol,
            "caller_authentication": { "methods": [{ "type": "api_key", "secret_id": "peer-callers",
                "extraction": { "source": "http_header", "field": "x-api-key" } }] } },
        "target": { "endpoint": target }
    });
    if !points.is_empty() {
        surface["transit"] = json!({ "outbound_listen_address": "http://127.0.0.1:9111", "points": points });
    }
    serde_json::from_value(surface).unwrap()
}

/// The receiving gateway's stores under `root`, the peer paired, the caller
/// key the surface checks stored, and `surface` saved.
pub(super) async fn receiver(
    root: &std::path::Path,
    surface: &AgentSurface,
) -> (Gateway, tempfile::TempDir) {
    let strategies = Arc::new(
        crate::jwt_bearer::storage::FileSystemJwtVerificationStrategyStore::new(root.join("strategies"))
            .await
            .unwrap(),
    );
    receiver_with_strategies(root, surface, strategies).await
}

/// [`receiver`], whose source authentication reads JWT verification
/// strategies from `strategies`.
pub(super) async fn receiver_with_strategies(
    root: &std::path::Path,
    surface: &AgentSurface,
    strategies: Arc<crate::jwt_bearer::storage::FileSystemJwtVerificationStrategyStore>,
) -> (Gateway, tempfile::TempDir) {
    receiver_trusting(root, surface, strategies, Vec::new()).await
}

/// [`receiver_with_strategies`], whose connection to the peer also trusts
/// identity presentations from `trusted_issuers`.
pub(super) async fn receiver_trusting(
    root: &std::path::Path,
    surface: &AgentSurface,
    strategies: Arc<crate::jwt_bearer::storage::FileSystemJwtVerificationStrategyStore>,
    trusted_issuers: Vec<String>,
) -> (Gateway, tempfile::TempDir) {
    use crate::secrets::SecretsStore;
    let secrets = crate::secrets::FilesystemSecretsStore::new_async(
        root.join("secrets")
            .to_str()
            .unwrap(),
    )
    .await
    .unwrap();
    secrets
        .create(crate::secrets::CreateSecretRequest {
            tenant_id: None,
            name: "Peer callers".to_string(),
            secret_id: "peer-callers".to_string(),
            description: None,
            value: CALLER_KEY.to_string(),
            secret_type: "ApiKey".to_string(),
            tags: vec![],
        })
        .await
        .unwrap();
    super::init_source_auth_middleware(Arc::new(crate::source_auth::SourceAuthMiddleware::new(
        Arc::new(crate::didauth::DidAuthSessionStore::new()),
        strategies,
        Arc::new(crate::jwt_bearer::JwksClient::new()),
        Some(Arc::new(secrets)),
        Arc::new(dashmap::DashMap::new()),
        None,
        None,
    )))
    .await;
    super::init_mcp_auth_network(Arc::new(network()));
    crate::proxy::server::init_transit_token_issuer(Arc::new(test_issuer()));
    FileSystemAgentSurfaceStore::new(root.join("agent_surfaces"))
        .await
        .unwrap()
        .save(surface)
        .await
        .unwrap();
    let mut paired = peer();
    paired.trusted_issuer_dids = trusted_issuers;
    let issuer_dir = crate::gateways::test_helpers::install_listener_manager_with_peers(root, &[paired]).await;
    let peer = crate::gateways::FileSystemGatewayStore::new(root.join("gateways"), None)
        .await
        .unwrap()
        .get_by_did(PEER_CONNECTION_POINT_DID)
        .await
        .unwrap()
        .unwrap();
    (peer, issuer_dir)
}

pub(super) fn forward_request(
    root: &std::path::Path,
    headers: Value,
    body: Value,
) -> ReceivedMessage {
    ReceivedMessage::new(
        "cp-test".to_string(),
        "gw-test".to_string(),
        MessageType::ForwardRequest.to_string(),
        uuid::Uuid::new_v4().to_string(),
        None,
        Some(PEER_CONNECTION_POINT_DID.to_string()),
        vec!["did:web:receiver.example".to_string()],
        None,
        Some(crate::gateways::connection_points::envelope_replay::now_secs() + 60),
        json!({ "channel_id": SURFACE_ID, "method": "POST", "path": "/rpc", "headers": headers, "body": body,
            "trace_id": PEER_TRACE_ID }),
        MessageMetadata {
            encrypted: true,
            authenticated: true,
            from_key: None,
            extra: Value::Null,
        },
    )
    .with_context("agent_surface_storage_path", json!(root.join("agent_surfaces")))
    .with_context(
        crate::gateways::connection_points::message_processor::CONNECTION_POINT_DID_CONTEXT_KEY,
        json!("did:web:receiver.example"),
    )
}

/// The forward-response for `message`, dispatched as the listener dispatches a
/// forward-request.
pub(super) async fn forward_response(message: &ReceivedMessage) -> Value {
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        Box::pin(super::process_message_internal(message, &MessageType::ForwardRequest)),
    )
    .await
    .expect("Fabric receive timed out");
    match result {
        ProcessingResult::RequiresResponse { response_type, response_body } => {
            assert_eq!(response_type, MessageType::ForwardResponse.to_string());
            response_body
        }
        other => panic!("expected a ForwardResponse, got {other:?}"),
    }
}

pub(super) fn header_values<'headers>(
    headers: &'headers axum::http::HeaderMap,
    name: &str,
) -> Vec<&'headers str> {
    headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect()
}

fn a2a_body() -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "message/send",
        "params": { "message": { "role": "user", "messageId": "m-1", "parts": [{ "kind": "text", "text": "hi" }] } } })
}

/// A request a peer sends over Fabric writes no `request_forwarded` record,
/// which belongs to the Access Point that took the caller's request, and no
/// `transit_request_forwarded` record, which belongs to a Transit Point.
#[tokio::test]
async fn a_fabric_receive_is_not_recorded_as_forwarded() {
    if ran_in_child("ATG_FABRIC_RECEIVE_NOT_FORWARDED_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let (_peer, _issuer_dir) = receiver(root.path(), &surface("a2a", &target.url, &[])).await;

    let (response, events) = crate::audit::producer::capture(forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "x-api-key": CALLER_KEY }),
        a2a_body(),
    )))
    .await;

    assert_eq!(response["status"], 200, "{response}");
    assert_eq!(target.received().len(), 1, "the request reached the agent");
    assert!(
        events
            .iter()
            .all(|event| !matches!(event.event, DelegationAuditAction::RequestForwarded { .. })),
        "no request_forwarded record for a Fabric receive, got {events:?}"
    );
    assert!(
        events
            .iter()
            .all(|event| !matches!(event.event, DelegationAuditAction::TransitRequestForwarded { .. })),
        "no transit_request_forwarded record for a Fabric receive, got {events:?}"
    );
}

/// The agent behind a surface with Transit Points gets one transit token per
/// request a peer sends, whatever tokens the peer sent: valid for each of the
/// surface's Transit Points and no other, naming the peer's record and issuer
/// DID and the Fabric crossings the request made, continuing the request's
/// trace. The surface's API key names every key in its secret as one caller,
/// so the token carries no principal for it, and never a top-level
/// `user_identity_hash`. The hop count header never reaches the agent.
#[tokio::test]
async fn a_fabric_request_reaches_the_agent_with_one_transit_token_issued_for_it() {
    if ran_in_child("ATG_FABRIC_TRANSIT_TOKEN_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let (peer, _issuer_dir) = receiver(root.path(), &surface("a2a", &target.url, &["crm", "billing"])).await;
    let issuer = test_issuer();
    let auth_failures = |events: &[crate::delegation_vault::audit::DelegationAuditEvent]| {
        events
            .iter()
            .filter(|event| matches!(event.event, DelegationAuditAction::AuthFailed { .. }))
            .count()
    };
    let (response, events) = crate::audit::producer::capture(forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "x-api-key": "a-key-the-surface-refuses" }),
        a2a_body(),
    )))
    .await;
    assert_eq!(auth_failures(&events), 1, "the surface checks the peer's key");
    assert_eq!(response["status"], 401, "the surface refuses the unverified request: {response}");
    assert!(target.received().is_empty(), "a refused request never reaches the agent");
    for (case, hops_header, expected_hops) in [("an older peer", None, 1), ("three crossings", Some("3"), 3)] {
        let mut headers = json!({ "content-type": "application/json", "x-api-key": CALLER_KEY,
            "X-Transit-Token": "token-the-peer-sent", "x-transit-token": "another-token-the-peer-sent" });
        if let Some(hops) = hops_header {
            headers["X-Gateway-Fabric-Hops"] = json!(hops);
        }
        let (response, events) =
            crate::audit::producer::capture(forward_response(&forward_request(root.path(), headers, a2a_body()))).await;
        assert_eq!(response["status"], 200, "{case}: {response}");
        assert_eq!(auth_failures(&events), 0, "{case}: the surface's source_auth verified the peer's key");

        let received = target
            .received()
            .pop()
            .unwrap();
        let tokens = header_values(&received, "x-transit-token");
        assert_eq!(tokens.len(), 1, "{case}: {received:?}");
        assert!(
            received
                .get("x-gateway-fabric-hops")
                .is_none(),
            "{case}: {received:?}"
        );
        for alias in ["crm", "billing"] {
            issuer
                .validate_for_transit_point(tokens[0], SURFACE_ID, alias, 300)
                .unwrap_or_else(|error| panic!("{case}: {alias}: {error}"));
        }
        assert!(
            issuer
                .validate_for_transit_point(tokens[0], SURFACE_ID, "other", 300)
                .is_err()
        );
        let claims: TransitTokenClaims = issuer
            .validate(tokens[0], 300)
            .unwrap();
        assert_eq!(
            claims.fabric,
            Some(FabricTransitClaims {
                peer_gateway_id: peer.id.clone(),
                peer_issuer_did: Some(PEER_ISSUER_DID.to_string()),
                hops: expected_hops,
                caller_did: None,
                principal_hash: None,
            }),
            "{case}"
        );
        assert_eq!(claims.user_identity_hash, None, "{case}: never the principal an Access Point verified");
        assert_eq!(claims.sub, None, "{case}");
        assert_eq!(
            claims
                .identity_source
                .as_deref(),
            Some("fabric-asserted"),
            "{case}"
        );
        assert_eq!(claims.trace_id.as_deref(), Some(PEER_TRACE_ID), "{case}");
        assert_eq!(header_values(&received, "x-gateway-trace-id"), [PEER_TRACE_ID], "{case}");
        assert_eq!(claims.exp - claims.iat, 300, "{case}: the surface's lifetime");
    }

    // A payload pseudonym is not an identity: the token carries no `sub`.
    let mut body = a2a_body();
    body["params"]["message"]["extensions"] = json!([crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION]);
    body["params"]["message"]["metadata"] =
        json!({ crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION: { "agentId": "agent-7" } });
    let response = forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "x-api-key": CALLER_KEY }),
        body,
    ))
    .await;
    assert_eq!(response["status"], 200, "{response}");
    let received = target
        .received()
        .pop()
        .unwrap();
    let claims = issuer
        .validate(header_values(&received, "x-transit-token")[0], 300)
        .unwrap();
    assert_eq!(claims.sub, None);
    assert_eq!(
        claims
            .identity_source
            .as_deref(),
        Some("fabric-asserted")
    );
    assert_eq!(claims.user_identity_hash, None);
    assert_eq!(
        claims
            .fabric
            .and_then(|fabric| fabric.principal_hash),
        None,
        "a key the surface verified names no user, and the identity the payload names is never the principal"
    );
}

/// A Fabric receive continues the trace id the peer sent: the agent receives
/// it, and every record of the request carries it, for a request the surface
/// serves and for one it refuses.
#[tokio::test]
async fn a_fabric_receive_continues_the_trace_id_it_is_sent() {
    if ran_in_child("ATG_FABRIC_RECEIVE_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &surface("a2a", &target.url, &["crm"])).await;

    let mut recorded = 0;
    for (key, status) in [(CALLER_KEY, 200), ("a-key-the-surface-refuses", 401)] {
        let (response, events) = crate::audit::producer::capture(forward_response(&forward_request(
            root.path(),
            json!({ "content-type": "application/json", "x-api-key": key }),
            a2a_body(),
        )))
        .await;
        assert_eq!(response["status"], status, "{response}");
        for event in &events {
            assert_eq!(event.trace_id.as_deref(), Some(PEER_TRACE_ID), "{event:?}");
        }
        recorded += events.len();
    }
    assert!(recorded > 0, "the receive wrote no record");
    let received = target.received();
    assert_eq!(received.len(), 1, "only the served request reaches the agent");
    assert_eq!(header_values(&received[0], "x-gateway-trace-id"), [PEER_TRACE_ID]);
}

/// A request past the hop limit is refused with `508`, and one whose hop
/// count is not an integer from 1 to 255 with `400`, before the Target is
/// called; each refusal is audited.
#[tokio::test]
async fn a_fabric_request_past_the_hop_limit_or_with_a_malformed_count_is_refused() {
    if ran_in_child("ATG_FABRIC_HOP_LIMIT_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &surface("a2a", &target.url, &["crm"])).await;

    for (hops, status, reason, said) in [
        (json!("9"), 508, RejectionReason::FabricChainTooLong, "The request passed through too many gateways"),
        (json!("255"), 508, RejectionReason::FabricChainTooLong, "The request passed through too many gateways"),
        (json!("many"), 400, RejectionReason::FabricHopsInvalid, "Invalid X-Gateway-Fabric-Hops header"),
        (json!("0"), 400, RejectionReason::FabricHopsInvalid, "Invalid X-Gateway-Fabric-Hops header"),
        (json!(["2", "2"]), 400, RejectionReason::FabricHopsInvalid, "Invalid X-Gateway-Fabric-Hops header"),
    ] {
        let message = forward_request(
            root.path(),
            json!({ "content-type": "application/json", "x-api-key": CALLER_KEY, "x-gateway-fabric-hops": hops }),
            a2a_body(),
        );
        let (response, events) = crate::audit::producer::capture(forward_response(&message)).await;
        assert_eq!(response["status"], status, "{hops}: {response}");
        let body: Value = serde_json::from_str(
            response["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["message"], said, "{hops}");
        let rejected: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.event {
                DelegationAuditAction::RequestRejected { stage, reason, http_status, .. } => {
                    Some((*stage, *reason, *http_status))
                }
                _ => None,
            })
            .collect();
        assert_eq!(rejected, [(RejectionStage::Routing, reason, None)], "{hops}");
        assert!(
            events
                .iter()
                .all(|event| event.via_fabric && event.trace_id.as_deref() == Some(PEER_TRACE_ID)),
            "{hops}"
        );
        assert!(
            events
                .iter()
                .all(|event| event
                    .surface_variant
                    .is_none()),
            "{hops}: refused before a variant is resolved: {events:?}"
        );
    }
    assert!(target.received().is_empty(), "a refused request never reaches the Target");

    let response = forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "x-api-key": CALLER_KEY, "x-gateway-fabric-hops": "8" }),
        a2a_body(),
    ))
    .await;
    assert_eq!(response["status"], 200, "the eighth crossing is within the limit: {response}");
}

/// A Fabric request whose receiving Connection Point DID is unknown is refused
/// with `403` before the Target is called, since the recipient check on its
/// identity presentations cannot run without it.
#[tokio::test]
async fn a_fabric_request_with_no_known_receiving_connection_point_is_refused() {
    if ran_in_child("ATG_FABRIC_NO_RECEIVING_DID_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &surface("a2a", &target.url, &["crm"])).await;
    let headers = json!({ "content-type": "application/json", "x-api-key": CALLER_KEY });

    let mut unaddressed = forward_request(root.path(), headers.clone(), a2a_body());
    unaddressed
        .context
        .remove(crate::gateways::connection_points::message_processor::CONNECTION_POINT_DID_CONTEXT_KEY);
    let response = forward_response(&unaddressed).await;
    assert_eq!(response["status"], 403, "{response}");
    assert!(target.received().is_empty(), "a refused request never reaches the Target");

    let response = forward_response(&forward_request(root.path(), headers, a2a_body())).await;
    assert_eq!(response["status"], 200, "a request with a receiving Connection Point is served: {response}");
}

/// The agent of a surface without Transit Points gets no transit token, and
/// never the one the peer sent.
#[tokio::test]
async fn a_surface_without_transit_points_passes_its_agent_no_transit_token() {
    if ran_in_child("ATG_FABRIC_NO_TRANSIT_POINTS_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &surface("a2a", &target.url, &[])).await;

    let response = forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "x-api-key": CALLER_KEY, "X-Transit-Token": "token-the-peer-sent" }),
        a2a_body(),
    ))
    .await;
    assert_eq!(response["status"], 200, "{response}");
    let received = target.received();
    assert_eq!(received.len(), 1);
    assert!(
        received[0]
            .get("x-transit-token")
            .is_none(),
        "{:?}",
        received[0]
    );
}

/// A peer fetching the agent card makes no request of the agent's own, so the
/// agent gets no transit token with it, as with a card fetched directly, and
/// no delegated credential: a binding that applies to every request neither
/// refuses the card nor releases a grant for it.
#[tokio::test]
async fn an_agent_card_fetch_over_fabric_passes_the_agent_no_transit_token() {
    if ran_in_child("ATG_FABRIC_AGENT_CARD_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut delegating = surface("a2a", &target.url, &["crm"]);
    delegating.outbound_credentials =
        vec![serde_json::from_value(json!({ "credential_provider_id": "provider", "scopes": ["read"] })).unwrap()];
    let _receiver = receiver(root.path(), &delegating).await;

    let mut message = forward_request(
        root.path(),
        json!({ "x-api-key": CALLER_KEY, "X-Transit-Token": "token-the-peer-sent" }),
        Value::Null,
    );
    message.message_body["method"] = json!("GET");
    message.message_body["path"] = json!("/.well-known/agent-card.json");
    let response = forward_response(&message).await;
    assert_eq!(response["status"], 200, "{response}");
    let received = target.received();
    assert_eq!(received.len(), 1, "the card request reaches the agent");
    for header in ["x-transit-token", "authorization"] {
        assert!(
            received[0]
                .get(header)
                .is_none(),
            "{header}: {:?}",
            received[0]
        );
    }
}

/// A framed stream whose Open carries a hop count past the limit, or one that
/// is not a count, is refused as a buffered request is, before the agent is
/// called, and recorded with the stream's trace.
#[tokio::test]
async fn a_framed_stream_past_the_hop_limit_or_with_a_malformed_count_is_refused() {
    if ran_in_child("ATG_FABRIC_STREAM_HOP_LIMIT_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let surface = surface("mcp", &target.url, &["crm"]);
    let _receiver = receiver(root.path(), &surface).await;
    let body = json!({ "jsonrpc": "2.0", "id": "stream", "method": "tools/list", "params": { "_meta": {
        "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {}
    } } });

    for (hops, status, reason, said) in [
        ("9", 508, RejectionReason::FabricChainTooLong, "The request passed through too many gateways"),
        ("many", 400, RejectionReason::FabricHopsInvalid, "Invalid X-Gateway-Fabric-Hops header"),
    ] {
        let headers = json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
            "mcp-protocol-version": crate::mcp::MCP_MODERN_VERSION, "mcp-method": "tools/list",
            "x-api-key": CALLER_KEY, "x-gateway-fabric-hops": hops });
        let stream_headers = crate::proxy::fabric_stream::wire::headers_from_json(Some(&headers)).unwrap();
        let message = forward_request(root.path(), headers, Value::Null);
        let (result, events) = crate::audit::producer::capture(tokio::time::timeout(
            Duration::from_secs(10),
            crate::observability::policy_audit::REQUEST_TRACE_ID.scope(
                PEER_TRACE_ID.to_string(),
                Box::pin(super::process_forward_request_with_mcp_runtime(
                    &message,
                    Some(super::FabricStreamRequest {
                        headers: stream_headers,
                        body: serde_json::to_vec(&body)
                            .unwrap()
                            .into(),
                        surface: surface.clone(),
                        variant: crate::config::agent_surface_variants::ForwardedVariant {
                            id: None,
                            recorded: "_base_".into(),
                        },
                        capabilities: crate::proxy::fabric_stream::peer::StreamCapabilities::local(true, true),
                        scope: crate::observability::policy_audit::RequestScope::fresh(),
                    }),
                    crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
                    None,
                )),
            ),
        ))
        .await;
        let response = match result.expect("Fabric stream receive timed out") {
            ProcessingResult::RequiresResponse { response_body, .. } => response_body,
            other => panic!("{hops}: expected a refusal, got {other:?}"),
        };
        assert_eq!(response["status"], status, "{hops}: {response}");
        let refusal: Value = serde_json::from_str(
            response["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(refusal["message"], said, "{hops}");
        let rejected: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.event {
                DelegationAuditAction::RequestRejected { stage, reason, http_status, .. } => {
                    Some((*stage, *reason, *http_status, event.trace_id.clone(), event.surface_variant.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            rejected,
            [(RejectionStage::Routing, reason, None, Some(PEER_TRACE_ID.to_string()), None)],
            "{hops}: no HTTP status on Fabric, and no variant before one is resolved"
        );
    }
    assert!(target.received().is_empty(), "a refused stream never reaches the agent");
}

/// A `2026-07-28` MCP request crossing as a framed stream reaches the agent
/// with one transit token, the one this gateway issued, and the hop count the
/// stream's Open carried.
#[tokio::test]
async fn a_modern_mcp_stream_reaches_the_agent_with_one_transit_token() {
    if ran_in_child("ATG_FABRIC_STREAM_TRANSIT_TOKEN_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let surface = surface("mcp", &target.url, &["crm"]);
    let _receiver = receiver(root.path(), &surface).await;

    let headers = json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
        "mcp-protocol-version": crate::mcp::MCP_MODERN_VERSION, "mcp-method": "tools/list",
        "x-api-key": CALLER_KEY, "X-Transit-Token": "token-the-peer-sent", "x-gateway-fabric-hops": "2" });
    let mut stream_headers = crate::proxy::fabric_stream::wire::headers_from_json(Some(&headers)).unwrap();
    stream_headers.append("x-transit-token", axum::http::HeaderValue::from_static("another-token-the-peer-sent"));
    let body = json!({ "jsonrpc": "2.0", "id": "stream", "method": "tools/list", "params": { "_meta": {
        "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {}
    } } });
    let message = forward_request(root.path(), headers, Value::Null);
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        Box::pin(super::process_forward_request_with_mcp_runtime(
            &message,
            Some(super::FabricStreamRequest {
                headers: stream_headers,
                body: serde_json::to_vec(&body)
                    .unwrap()
                    .into(),
                surface,
                variant: crate::config::agent_surface_variants::ForwardedVariant {
                    id: None,
                    recorded: "_base_".into(),
                },
                capabilities: crate::proxy::fabric_stream::peer::StreamCapabilities::local(true, true),
                scope: crate::observability::policy_audit::RequestScope::fresh(),
            }),
            crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
            None,
        )),
    )
    .await
    .expect("Fabric stream receive timed out");
    let received = target.received();
    assert_eq!(received.len(), 1, "the request reaches the agent: {result:?}");
    let tokens = header_values(&received[0], "x-transit-token");
    assert_eq!(tokens.len(), 1, "{:?}", received[0]);
    let claims = test_issuer()
        .validate_for_transit_point(tokens[0], SURFACE_ID, "crm", 300)
        .unwrap();
    assert_eq!(
        claims
            .fabric
            .map(|fabric| fabric.hops),
        Some(2)
    );
    assert!(
        received[0]
            .get("x-gateway-fabric-hops")
            .is_none()
    );
}

/// A framed stream continues the trace the peer named, as a buffered forward
/// does: the agent's transit token and `X-Gateway-Trace-Id` carry it.
#[tokio::test]
async fn a_modern_mcp_stream_continues_the_trace_the_peer_named() {
    if ran_in_child("ATG_FABRIC_STREAM_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let surface = surface("mcp", &target.url, &["crm"]);
    let _receiver = receiver(root.path(), &surface).await;

    let headers = json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
        "mcp-protocol-version": crate::mcp::MCP_MODERN_VERSION, "mcp-method": "tools/list", "x-api-key": CALLER_KEY });
    let body = json!({ "jsonrpc": "2.0", "id": "stream", "method": "tools/list", "params": { "_meta": {
        "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {}
    } } });
    let message = forward_request(root.path(), headers.clone(), Value::Null);
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        Box::pin(super::process_stream_forward_request(
            &message,
            super::FabricStreamRequest {
                headers: crate::proxy::fabric_stream::wire::headers_from_json(Some(&headers)).unwrap(),
                body: serde_json::to_vec(&body)
                    .unwrap()
                    .into(),
                surface,
                variant: crate::config::agent_surface_variants::ForwardedVariant {
                    id: None,
                    recorded: "_base_".into(),
                },
                capabilities: crate::proxy::fabric_stream::peer::StreamCapabilities::local(true, true),
                scope: crate::observability::policy_audit::RequestScope::fresh(),
            },
            crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
            None,
        )),
    )
    .await
    .expect("Fabric stream receive timed out");
    let received = target.received();
    assert_eq!(received.len(), 1, "the request reaches the agent: {result:?}");
    let tokens = header_values(&received[0], "x-transit-token");
    let claims = test_issuer()
        .validate_for_transit_point(tokens[0], SURFACE_ID, "crm", 300)
        .unwrap();
    assert_eq!(claims.trace_id.as_deref(), Some(PEER_TRACE_ID));
    assert_eq!(header_values(&received[0], "x-gateway-trace-id"), [PEER_TRACE_ID]);
}

const REFUSED_KEY: &str = "a-key-the-surface-refuses";

/// A public surface on `target` with a Transit Point: a request whose key it
/// refuses is recorded and still reaches the agent with a transit token.
fn recording_surface(
    protocol: &str,
    target: &str,
) -> AgentSurface {
    let mut public = surface(protocol, target, &["crm"]);
    public.access_point.public = Some(true);
    public
}

/// A forward-request with a key the surface refuses, naming `trace_id`, or no
/// trace id at all.
fn naming_trace(
    root: &std::path::Path,
    trace_id: Option<&str>,
) -> ReceivedMessage {
    named_trace(
        forward_request(root, json!({ "content-type": "application/json", "x-api-key": REFUSED_KEY }), a2a_body()),
        trace_id,
    )
}

/// `message` naming `trace_id` in place of the trace id it named, or no trace
/// id at all.
pub(super) fn named_trace(
    mut message: ReceivedMessage,
    trace_id: Option<&str>,
) -> ReceivedMessage {
    match trace_id {
        Some(trace_id) => message.message_body["trace_id"] = json!(trace_id),
        None => {
            message
                .message_body
                .as_object_mut()
                .unwrap()
                .remove("trace_id");
        }
    }
    message
}

/// The trace ids on the records one receive wrote, and the text of those
/// records.
pub(super) struct RecordedTrace {
    pub(super) records: Vec<Option<String>>,
    pub(super) written: String,
}

impl RecordedTrace {
    pub(super) fn of(events: &[crate::delegation_vault::audit::DelegationAuditEvent]) -> Self {
        Self {
            records: events
                .iter()
                .map(|event| event.trace_id.clone())
                .collect(),
            written: format!("{events:?}"),
        }
    }

    /// Asserts that the receive wrote a record and that every record carries
    /// `expected`.
    pub(super) fn assert_carried(
        &self,
        expected: &str,
        case: &str,
    ) {
        assert!(!self.records.is_empty(), "{case}: the receive wrote no record");
        for record in &self.records {
            assert_eq!(record.as_deref(), Some(expected), "{case}: a record");
        }
    }

    /// Asserts that the receive started its own trace: one new trace id in the
    /// written form on every record, and no text of `sent` in any. Returns
    /// that trace id.
    pub(super) fn assert_fresh(
        &self,
        sent: Option<&str>,
        case: &str,
    ) -> String {
        let fresh = self
            .records
            .first()
            .cloned()
            .flatten()
            .unwrap_or_else(|| panic!("{case}: a record without a trace id: {:?}", self.records));
        assert!(
            crate::proxy::trace::TraceId::from_written(&fresh).is_ok(),
            "{case}: {fresh} is not a trace id in the written form"
        );
        self.assert_carried(&fresh, case);
        if let Some(sent) = sent {
            assert!(!self.written.contains(sent), "{case}: {}", self.written);
        }
        fresh
    }
}

/// The trace ids one receive carried: on each record it wrote, in the agent's
/// transit token and in the agent's `X-Gateway-Trace-Id`, and the text of the
/// request the agent received.
struct ReceivedTrace {
    recorded: RecordedTrace,
    token: Option<String>,
    header: Vec<String>,
    received: String,
}

impl ReceivedTrace {
    fn of(
        events: &[crate::delegation_vault::audit::DelegationAuditEvent],
        received: &axum::http::HeaderMap,
    ) -> Self {
        let claims = test_issuer()
            .validate(header_values(received, "x-transit-token")[0], 300)
            .unwrap();
        Self {
            recorded: RecordedTrace::of(events),
            token: claims.trace_id,
            header: header_values(received, "x-gateway-trace-id")
                .into_iter()
                .map(str::to_string)
                .collect(),
            received: format!("{received:?}"),
        }
    }

    /// Asserts that every record, the transit token and the header carry
    /// `expected`.
    fn assert_carried(
        &self,
        expected: &str,
        case: &str,
    ) {
        self.recorded
            .assert_carried(expected, case);
        assert_eq!(self.token.as_deref(), Some(expected), "{case}: the transit token");
        assert_eq!(self.header, [expected], "{case}: X-Gateway-Trace-Id");
    }

    /// Asserts that the receive started its own trace: one new trace id in the
    /// written form on every record, in the transit token and in the header,
    /// and no text of `sent` anywhere.
    fn assert_fresh(
        &self,
        sent: Option<&str>,
        case: &str,
    ) {
        let fresh = self
            .recorded
            .assert_fresh(sent, case);
        self.assert_carried(&fresh, case);
        if let Some(sent) = sent {
            assert!(!self.received.contains(sent), "{case}: {}", self.received);
        }
    }
}

/// The trace one buffered receive of `message` carried.
async fn buffered_trace(
    target: &RecordingTarget,
    message: &ReceivedMessage,
) -> ReceivedTrace {
    let (response, events) = crate::audit::producer::capture(forward_response(message)).await;
    assert_eq!(response["status"], 200, "{response}");
    let received = target
        .received()
        .pop()
        .expect("the request reached the agent");
    ReceivedTrace::of(&events, &received)
}

/// A Fabric receive continues a trace id the peer names in the hyphenated
/// form in its written form: 32 lowercase hexadecimal digits.
#[tokio::test]
async fn a_fabric_receive_continues_a_hyphenated_trace_id_in_its_written_form() {
    if ran_in_child("ATG_FABRIC_HYPHENATED_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &recording_surface("a2a", &target.url)).await;

    let sent = "4bf92f35-77b3-4da6-a3ce-929d0e0e4736";
    buffered_trace(&target, &naming_trace(root.path(), Some(sent)))
        .await
        .assert_carried(PEER_TRACE_ID, sent);
}

/// A Fabric receive continues a trace id the peer names in upper case, in
/// either accepted form, lower-cased.
#[tokio::test]
async fn a_fabric_receive_continues_an_upper_case_trace_id_lower_cased() {
    if ran_in_child("ATG_FABRIC_UPPER_CASE_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &recording_surface("a2a", &target.url)).await;

    for sent in ["4BF92F3577B34DA6A3CE929D0E0E4736", "4BF92F35-77B3-4DA6-A3CE-929D0E0E4736"] {
        buffered_trace(&target, &naming_trace(root.path(), Some(sent)))
            .await
            .assert_carried(PEER_TRACE_ID, sent);
    }
}

/// A trace id the peer names that is not valid, including one of all zeros,
/// is treated as absent: the receive starts its own trace, and the text the
/// peer sent reaches no record and not the agent.
#[tokio::test]
async fn a_fabric_receive_starts_its_own_trace_for_a_trace_id_that_is_not_valid() {
    if ran_in_child("ATG_FABRIC_INVALID_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &recording_surface("a2a", &target.url)).await;

    for sent in ["trace-from-the-peer", "00000000000000000000000000000000", "00000000-0000-0000-0000-000000000000"] {
        buffered_trace(&target, &naming_trace(root.path(), Some(sent)))
            .await
            .assert_fresh(Some(sent), sent);
    }
}

/// A Fabric message that names no trace id starts a trace of the receive's
/// own.
#[tokio::test]
async fn a_fabric_receive_starts_its_own_trace_when_the_peer_names_none() {
    if ran_in_child("ATG_FABRIC_MISSING_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &recording_surface("a2a", &target.url)).await;

    buffered_trace(&target, &naming_trace(root.path(), None))
        .await
        .assert_fresh(None, "no trace id named");
}

/// A Fabric receive's records carry the trace id the message names, never the
/// trace of the span the sending gateway exports, which the message carries
/// beside it.
#[tokio::test]
async fn a_fabric_receive_records_the_trace_the_message_names_not_the_senders_exported_span() {
    if ran_in_child("ATG_FABRIC_EXPORTED_SPAN_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &recording_surface("a2a", &target.url)).await;

    let mut message = naming_trace(root.path(), Some(PEER_TRACE_ID));
    message.message_body["otel_context"] =
        json!({ "trace_id": "0af7651916cd43dd8448eb211c80319c", "span_id": "b7ad6b7169203331", "trace_flags": 1 });
    buffered_trace(&target, &message)
        .await
        .assert_carried(PEER_TRACE_ID, "an exported span named beside the trace id");
}

/// A receive on a surface that terminates traces keeps the peer's trace on its
/// own records and sends its agent a fresh trace id in the written form.
#[tokio::test]
async fn a_terminating_fabric_receive_sends_a_fresh_written_form_trace_onward() {
    if ran_in_child("ATG_FABRIC_TERMINATED_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut terminating = recording_surface("a2a", &target.url);
    terminating
        .access_point
        .terminate_trace_id = true;
    let _receiver = receiver(root.path(), &terminating).await;

    let trace = buffered_trace(&target, &naming_trace(root.path(), Some(PEER_TRACE_ID))).await;
    assert!(
        !trace
            .recorded
            .records
            .is_empty(),
        "the receive wrote no record"
    );
    for record in &trace.recorded.records {
        assert_eq!(record.as_deref(), Some(PEER_TRACE_ID), "its own records keep the trace it continued");
    }
    let onward = trace
        .token
        .clone()
        .expect("the transit token carries the onward trace");
    assert!(
        crate::proxy::trace::TraceId::from_written(&onward).is_ok(),
        "{onward} is not a trace id in the written form"
    );
    assert_ne!(onward, PEER_TRACE_ID);
    assert_eq!(trace.header, [onward]);
}

/// The trace id the trace headers of [`planting_trace_headers`] name.
const PLANTED_TRACE_ID: &str = "0af7651916cd43dd8448eb211c80319c";

/// A forward-request with a key the surface refuses, so the receive records
/// it, whose headers carry trace headers of their own, upper cased as a
/// Fabric message carries them: `X-Gateway-Trace-Id` as `gateway_trace_id`,
/// and a `traceparent` and `tracestate` of [`PLANTED_TRACE_ID`].
fn planting_trace_headers(
    root: &std::path::Path,
    gateway_trace_id: &str,
) -> ReceivedMessage {
    forward_request(
        root,
        json!({ "content-type": "application/json", "x-api-key": REFUSED_KEY,
            "X-GATEWAY-TRACE-ID": gateway_trace_id,
            "TRACEPARENT": format!("00-{PLANTED_TRACE_ID}-b7ad6b7169203331-01"),
            "TRACESTATE": "rojo=00f067aa0ba902b7" }),
        a2a_body(),
    )
}

/// The `X-Gateway-Trace-Id` values the trace headers of a message plant: the
/// written form, the hyphenated form and one that is not valid.
const PLANTED_GATEWAY_TRACE_IDS: [&str; 3] =
    [PLANTED_TRACE_ID, "0af76519-16cd-43dd-8448-eb211c80319c", "planted-trace-id"];

/// Asserts that the agent received none of the planted trace headers: no
/// `traceparent`, no `tracestate`, and no text of the planted trace ids.
fn assert_no_planted_trace(
    trace: &ReceivedTrace,
    case: &str,
) {
    for planted in ["traceparent", "tracestate", "rojo=", "0af7651916cd", "0af76519-", "planted-trace-id"] {
        assert!(
            !trace
                .received
                .contains(planted),
            "{case}: the agent received {planted}: {}",
            trace.received
        );
    }
}

/// A receive passes its agent none of the trace headers the Fabric message
/// carries: the agent gets the receive's own `X-Gateway-Trace-Id` once, the
/// trace the message names, and no `traceparent` or `tracestate`.
#[tokio::test]
async fn a_fabric_receive_passes_its_agent_none_of_the_messages_trace_headers() {
    if ran_in_child("ATG_FABRIC_RECEIVE_TRACE_HEADERS_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &recording_surface("a2a", &target.url)).await;

    for planted in PLANTED_GATEWAY_TRACE_IDS {
        let trace = buffered_trace(&target, &planting_trace_headers(root.path(), planted)).await;
        trace.assert_carried(PEER_TRACE_ID, planted);
        assert_no_planted_trace(&trace, planted);
    }
}

/// A receive on a surface that terminates traces passes its agent none of the
/// trace headers the Fabric message carries: only its own fresh
/// `X-Gateway-Trace-Id`, once.
#[tokio::test]
async fn a_terminating_fabric_receive_passes_its_agent_none_of_the_messages_trace_headers() {
    if ran_in_child("ATG_FABRIC_TERMINATED_TRACE_HEADERS_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut terminating = recording_surface("a2a", &target.url);
    terminating
        .access_point
        .terminate_trace_id = true;
    let _receiver = receiver(root.path(), &terminating).await;

    for planted in PLANTED_GATEWAY_TRACE_IDS {
        let trace = buffered_trace(&target, &planting_trace_headers(root.path(), planted)).await;
        let onward = trace
            .token
            .clone()
            .expect("the transit token carries the onward trace");
        assert!(crate::proxy::trace::TraceId::from_written(&onward).is_ok(), "{planted}: {onward}");
        assert_ne!(onward, PEER_TRACE_ID, "{planted}");
        assert_eq!(trace.header, [onward], "{planted}: X-Gateway-Trace-Id");
        assert_no_planted_trace(&trace, planted);
    }
}

/// A framed stream's Open names its trace as a hyphenated UUID, and the
/// receive continues it in the written form on its records, in the agent's
/// transit token and in `X-Gateway-Trace-Id`.
#[tokio::test]
async fn a_modern_mcp_stream_continues_its_hyphenated_trace_in_the_written_form() {
    if ran_in_child("ATG_FABRIC_STREAM_WRITTEN_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let surface = recording_surface("mcp", &target.url);
    let _receiver = receiver(root.path(), &surface).await;

    let headers = json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
        "mcp-protocol-version": crate::mcp::MCP_MODERN_VERSION, "mcp-method": "tools/list", "x-api-key": REFUSED_KEY });
    let body = json!({ "jsonrpc": "2.0", "id": "stream", "method": "tools/list", "params": { "_meta": {
        "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {}
    } } });
    let mut message = forward_request(root.path(), headers.clone(), Value::Null);
    message.message_body["trace_id"] = json!(uuid::Uuid::parse_str(PEER_TRACE_ID).unwrap());
    assert_eq!(
        message.message_body["trace_id"], "4bf92f35-77b3-4da6-a3ce-929d0e0e4736",
        "as the stream's Open names it"
    );
    let (result, events) = crate::audit::producer::capture(tokio::time::timeout(
        Duration::from_secs(10),
        Box::pin(super::process_stream_forward_request(
            &message,
            super::FabricStreamRequest {
                headers: crate::proxy::fabric_stream::wire::headers_from_json(Some(&headers)).unwrap(),
                body: serde_json::to_vec(&body)
                    .unwrap()
                    .into(),
                surface,
                variant: crate::config::agent_surface_variants::ForwardedVariant {
                    id: None,
                    recorded: "_base_".into(),
                },
                capabilities: crate::proxy::fabric_stream::peer::StreamCapabilities::local(true, true),
                scope: crate::observability::policy_audit::RequestScope::fresh(),
            },
            crate::mcp::request_validation::MODERN_CAPABLE_POLICY,
            None,
        )),
    ))
    .await;
    let result = result.expect("Fabric stream receive timed out");
    let received = target.received();
    assert_eq!(received.len(), 1, "the request reaches the agent: {result:?}");
    ReceivedTrace::of(&events, &received[0]).assert_carried(PEER_TRACE_ID, "a framed stream");
}

/// A framed stream refused because the variant its Open names can't be
/// served records its trace in the written form, not as the hyphenated UUID
/// the Open carries.
#[tokio::test]
async fn a_framed_stream_refused_for_its_variant_records_its_trace_in_the_written_form() {
    if ran_in_child("ATG_FABRIC_STREAM_VARIANT_TRACE_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &surface("mcp", &target.url, &[])).await;
    let open = crate::proxy::fabric_stream::wire::OpenRequest {
        capability_nonce: uuid::Uuid::new_v4(),
        channel_id: SURFACE_ID.to_string(),
        variant_alias: Some("missing".to_string()),
        path: "/mcp".to_string(),
        headers: Default::default(),
        body_bytes: 0,
        response_window_bytes: 65_536,
        deadline_ms: 1,
        trace_id: uuid::Uuid::parse_str(PEER_TRACE_ID).unwrap(),
    };

    let (result, events) = crate::audit::producer::capture(super::resolve_stream_surface(
        &forward_request(root.path(), json!({}), Value::Null),
        &open,
        None,
    ))
    .await;
    assert_eq!(result.err().as_deref(), Some("Fabric stream variant is unavailable"));
    let recorded: Vec<_> = events
        .iter()
        .map(|event| event.trace_id.clone())
        .collect();
    assert_eq!(recorded, [Some(PEER_TRACE_ID.to_string())]);
}

fn caller(
    caller_identity: Option<&str>,
    verification: IdentityVerification,
) -> FabricReceiveCaller<'_> {
    FabricReceiveCaller {
        peer_gateway_id: "peer-record",
        peer_issuer_did: Some(PEER_ISSUER_DID),
        hops: 1,
        caller_identity,
        verification,
        verified_identity: None,
    }
}

/// The token's principal and caller context fields come only from the caller
/// the receiving surface verified, namespaced by the surface's tenant: a DID a
/// connection issuer's presentation carried is never one.
#[test]
fn a_fabric_tokens_principal_is_only_the_caller_the_receiving_surface_verified() {
    let issuer = test_issuer();
    let mut surface = surface("a2a", "https://agent.example", &["crm", "billing"]);
    surface.tenant_id = Some("tenant-a".to_string());
    let shared_key_surface = surface.clone();
    surface
        .access_point
        .caller_authentication = Some(
        serde_json::from_value(json!({ "methods": [{ "type": "jwt_bearer",
            "jwt_verification_strategy_id": "idp", "audiences": [JWT_AUDIENCE] }] }))
        .unwrap(),
    );
    let transit = surface
        .transit
        .as_mut()
        .unwrap();
    for (point, fields) in transit
        .points
        .iter_mut()
        .zip([json!(["email"]), json!(["name"])])
    {
        point.workload_binding = Some(
            serde_json::from_value(
                json!({ "enabled": true, "caller_source": "transit_token", "caller_context_fields": fields }),
            )
            .unwrap(),
        );
    }
    let claims = |caller: &FabricReceiveCaller<'_>| {
        let (token, _) = fabric_receive_transit_token(
            Some(&issuer),
            Some(30),
            &surface,
            "https://agent.example/rpc",
            false,
            caller,
            Some("trace"),
        )
        .unwrap()
        .unwrap();
        issuer
            .validate(&token, 300)
            .unwrap()
    };

    let presented = claims(&caller(Some("did:web:agent.example"), IdentityVerification::Vp));
    let presented_fabric = presented
        .fabric
        .clone()
        .unwrap();
    assert_eq!(
        presented_fabric
            .caller_did
            .as_deref(),
        Some("did:web:agent.example")
    );
    assert_eq!(presented_fabric.principal_hash, None, "a presentation names the caller, it does not verify it");
    assert!(
        presented
            .caller_context_fields
            .is_empty()
    );

    let alice = crate::source_auth::AuthenticatedIdentity::JwtBearer {
        strategy_id: None,
        principal_claim: "sub".to_string(),
        subject: "alice".to_string(),
        claims: json!({ "iss": "https://idp.example", "sub": "alice", "email": "alice@example.com",
            "name": "Alice", "phone": "+15550100" }),
        verification: Default::default(),
    };
    let mut verified = caller(Some("did:web:agent.example"), IdentityVerification::Vp);
    verified.verified_identity = Some(&alice);
    let verified = claims(&verified);
    assert_eq!(verified.user_identity_hash, None);
    assert_eq!(
        verified
            .fabric
            .and_then(|fabric| fabric.principal_hash),
        alice.principal_hash(Some("tenant-a"))
    );
    assert_ne!(alice.principal_hash(Some("tenant-a")), alice.principal_hash(None));
    assert_eq!(
        Value::Object(verified.caller_context_fields),
        json!({ "email": "alice@example.com", "name": "Alice" }),
        "the claims some Transit Point of the surface allowlists"
    );

    let key = crate::source_auth::AuthenticatedIdentity::ApiKey {
        key_name: "peer-callers".to_string(),
        provider_agent_id: None,
    };
    let mut keyed = caller(None, IdentityVerification::Unverified);
    keyed.verified_identity = Some(&key);
    let (token, _) = fabric_receive_transit_token(
        Some(&issuer),
        Some(30),
        &shared_key_surface,
        "https://agent.example/rpc",
        false,
        &keyed,
        Some("trace"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        issuer
            .validate(&token, 300)
            .unwrap()
            .fabric
            .and_then(|fabric| fabric.principal_hash),
        None,
        "an API key the surface verified names every key in its secret as one caller, so no principal"
    );
}

pub(super) const PER_USER_PROVIDER: &str = "per-user";
const SERVICE_PROVIDER: &str = "service";
const SERVICE_KEY: &str = "service-key-value";
pub(super) const JWT_AUDIENCE: &str = "https://receiver.example/agent";

/// A binding of the receiving surface's Target to `provider`. The key of
/// [`SERVICE_PROVIDER`] travels in `x-service-key`, a per-user grant as the
/// `Authorization` bearer.
pub(super) fn binding(provider: &str) -> crate::config::types::OutboundCredentialBinding {
    let mut binding = json!({ "credential_provider_id": provider, "scopes": ["read"] });
    if provider == SERVICE_PROVIDER {
        binding["inject_as"] = json!({ "type": "custom_header", "name": "x-service-key", "format": "{value}" });
    }
    serde_json::from_value(binding).unwrap()
}

/// The stores the receiving gateway resolves its Target's delegated
/// credentials from, under `root`: an authorization code provider
/// [`PER_USER_PROVIDER`], a grant of it for the Target at `target_url` to each
/// `(user identity hash, access token)` in `grants`, and an API key provider
/// [`SERVICE_PROVIDER`] whose key is [`SERVICE_KEY`].
async fn install_delegation_stores(
    root: &std::path::Path,
    target_url: &str,
    grants: &[(&str, &str)],
) {
    use crate::credential_providers::storage::{CredentialProviderStorage, FileSystemCredentialProviderStore};
    use crate::delegation_vault::storage::{DelegationVaultStorage, FileSystemDelegationVaultStore};
    use crate::secrets::SecretsStore;

    let providers = Arc::new(
        FileSystemCredentialProviderStore::new(root.join("providers"))
            .await
            .unwrap(),
    );
    for provider in [
        json!({ "id": PER_USER_PROVIDER, "name": "Per user", "provider_id": PER_USER_PROVIDER,
            "resource": "https://provider.example/api",
            "authorization_endpoint": "https://provider.example/authorize", "client_id_secret_ref": "client-id" }),
        json!({ "id": SERVICE_PROVIDER, "name": "Service", "provider_id": SERVICE_PROVIDER,
            "provider_type": "api_key", "api_key_secret_ref": "service-key" }),
    ] {
        let mut provider = provider;
        provider["created_at"] = json!("2026-09-01T00:00:00Z");
        provider["updated_at"] = json!("2026-09-01T00:00:00Z");
        providers
            .create(serde_json::from_value(provider).unwrap())
            .await
            .unwrap();
    }
    let vault = Arc::new(
        FileSystemDelegationVaultStore::new(root.join("vault"))
            .await
            .unwrap(),
    );
    for (index, (user_identity_hash, access_token)) in grants.iter().enumerate() {
        vault
            .store(
                serde_json::from_value(json!({
                    "id": format!("grant-{index}"), "agent_did": target_url, "user_identity_hash": user_identity_hash,
                    "credential_provider_id": PER_USER_PROVIDER, "provider_id": PER_USER_PROVIDER,
                    "access_token": access_token, "refresh_token": format!("{access_token}-refresh"),
                    "scopes": ["read"], "expires_at": chrono::Utc::now() + chrono::Duration::hours(1),
                    "consent_granted_at": "2026-09-01T00:00:00Z",
                    "created_at": "2026-09-01T00:00:00Z", "updated_at": "2026-09-01T00:00:00Z"
                }))
                .unwrap(),
            )
            .await
            .unwrap();
    }
    let secrets = crate::secrets::FilesystemSecretsStore::new_async(
        root.join("delegation-secrets")
            .to_str()
            .unwrap(),
    )
    .await
    .unwrap();
    for (secret_id, value) in [("client-id", "receiver-client"), ("service-key", SERVICE_KEY)] {
        secrets
            .create(crate::secrets::CreateSecretRequest {
                tenant_id: None,
                name: secret_id.to_string(),
                secret_id: secret_id.to_string(),
                description: None,
                value: value.to_string(),
                secret_type: "ApiKey".to_string(),
                tags: vec![],
            })
            .await
            .unwrap();
    }
    super::init_credential_provider_store(providers).await;
    super::init_delegation_vault_store(vault).await;
    super::init_secrets_store(Arc::new(secrets)).await;
    super::init_gateway_base_url("https://receiver.example".to_string()).await;
}

/// An A2A request whose agent identity extension names `metadata`.
pub(super) fn naming(metadata: Value) -> Value {
    let mut body = a2a_body();
    body["params"]["message"]["extensions"] = json!([crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION]);
    body["params"]["message"]["metadata"] = json!({ crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION: metadata });
    body
}

/// The forward-response for `message` with the reason its body names, and the
/// `request_rejected` records it wrote.
pub(super) async fn refused(message: &ReceivedMessage) -> (Value, Value, Vec<(RejectionStage, RejectionReason, bool)>) {
    let (response, events) = crate::audit::producer::capture(forward_response(message)).await;
    let body: Value = response["body"]
        .as_str()
        .and_then(|body| serde_json::from_str(body).ok())
        .unwrap_or(Value::Null);
    let rejected = events
        .iter()
        .filter_map(|event| match &event.event {
            DelegationAuditAction::RequestRejected { stage, reason, .. } => Some((*stage, *reason, event.via_fabric)),
            _ => None,
        })
        .collect();
    (response, body, rejected)
}

/// While the Target does not set `delegated_credentials_for_fabric_callers`,
/// a partner's request never reaches a per-user credential of the Target. A
/// request a per-user binding applies to is refused with `403` and a fixed
/// reason before the Target is called, and recorded as a `request_rejected`,
/// even when a grant is stored for the caller the surface verified or for the
/// one the peer names.
#[tokio::test]
async fn a_partner_request_gets_no_per_user_credential_on_fabric_receive() {
    if ran_in_child("ATG_FABRIC_RECEIVE_NOT_OPTED_IN_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut delegating = surface("a2a", &target.url, &[]);
    delegating.outbound_credentials = vec![binding(PER_USER_PROVIDER)];
    let _receiver = receiver(root.path(), &delegating).await;
    let partner = crate::source_auth::AuthenticatedIdentity::ApiKey {
        key_name: "peer-callers".to_string(),
        provider_agent_id: None,
    }
    .principal_hash(None)
    .unwrap();
    install_delegation_stores(
        root.path(),
        &target.url,
        &[(partner.as_str(), "partner-access"), ("did:web:alice.example", "alice-did-access")],
    )
    .await;

    for named in [json!({ "agentId": "alice" }), json!({ "agentId": "bob", "did": "did:web:alice.example" })] {
        let (response, body, rejected) = refused(&forward_request(
            root.path(),
            json!({ "content-type": "application/json", "x-api-key": CALLER_KEY }),
            naming(named.clone()),
        ))
        .await;
        assert_eq!(response["status"], 403, "{named}: {response}");
        assert_eq!(body["reason"], "delegation_not_enabled_for_partners", "{named}: {body}");
        assert_eq!(
            rejected,
            [(RejectionStage::Admission, RejectionReason::DelegationNotEnabledForPartners, true)],
            "{named}"
        );
    }
    assert!(target.received().is_empty(), "the Target is never called");
}

/// A service-level binding, such as an API key provider, keys no caller's
/// grant, so it reaches a partner's request without the opt-in, as long as the
/// receiving surface verified a caller of the request; without one the closed
/// Access Point refuses the request with `401` before the Target is called,
/// even when the peer names a caller in the identity extension.
#[tokio::test]
async fn a_service_level_credential_reaches_a_partner_request_without_the_opt_in() {
    if ran_in_child("ATG_FABRIC_RECEIVE_SERVICE_CREDENTIAL_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut delegating = surface("a2a", &target.url, &[]);
    delegating.outbound_credentials = vec![binding(SERVICE_PROVIDER)];
    let _receiver = receiver(root.path(), &delegating).await;
    install_delegation_stores(root.path(), &target.url, &[]).await;
    let send = |key: &str, body: Value| {
        forward_request(root.path(), json!({ "content-type": "application/json", "x-api-key": key }), body)
    };

    for (case, request) in
        [("no caller named", a2a_body()), ("peer names a caller", naming(json!({ "agentId": "alice" })))]
    {
        let before = target.received().len();
        let response = forward_response(&send(CALLER_KEY, request.clone())).await;
        assert_eq!(response["status"], 200, "{case}: {response}");
        let received = target.received();
        assert_eq!(received.len(), before + 1, "{case}: the Target is called once");
        assert_eq!(header_values(&received[before], "x-service-key"), [SERVICE_KEY], "{case}");

        let reached = received.len();
        let response = forward_response(&send("not-the-key", request)).await;
        assert_eq!(response["status"], 401, "{case}: {response}");
        assert_eq!(target.received().len(), reached, "{case}: the Target is not called");
    }
}

/// A partner request that is no card fetch but whose path resolves to the configured agent card
/// location outside the Target base path gets no delegated credential: it is refused with
/// `400 target_path_refused` and the Target is not called. The same request under the base path
/// still carries the service credential.
#[tokio::test]
async fn a_request_resolving_to_the_card_location_outside_the_base_path_gets_no_delegated_credential() {
    if ran_in_child("ATG_FABRIC_RECEIVE_CARD_LOCATION_DELEGATED_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut delegating = surface("a2a", &format!("{}/base", target.url), &[]);
    delegating
        .access_point
        .agent_card_path = Some("/card".to_string());
    delegating.outbound_credentials = vec![binding(SERVICE_PROVIDER)];
    let _receiver = receiver(root.path(), &delegating).await;
    install_delegation_stores(root.path(), &target.url, &[]).await;
    let send = |path: &str| {
        let mut message = forward_request(
            root.path(),
            json!({ "content-type": "application/json", "x-api-key": CALLER_KEY }),
            a2a_body(),
        );
        message.message_body["method"] = json!("GET");
        message.message_body["path"] = json!(path);
        message
    };

    let (response, events) = crate::audit::producer::capture(forward_response(&send("/%2e%2e/card"))).await;
    assert_eq!(response["status"], 400, "{response}");
    assert!(
        response
            .to_string()
            .contains("target_path_refused"),
        "{response}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(
                event.event,
                DelegationAuditAction::RequestRejected {
                    stage: RejectionStage::Forward,
                    reason: RejectionReason::TargetPathRefused,
                    ..
                }
            ))
            .count(),
        1,
        "{events:?}"
    );
    assert!(target.received().is_empty(), "the Target is not called");

    let response = forward_response(&send("/inside")).await;
    assert_eq!(response["status"], 200, "{response}");
    let received = target.received();
    assert_eq!(received.len(), 1);
    assert_eq!(header_values(&received[0], "x-service-key"), [SERVICE_KEY]);
}

/// A legacy MCP request carrying a service credential in `_meta` that falls back to Legacy SSE
/// is posted only to a session endpoint under the Target base path: one the Target advertises
/// outside it is refused with `400 target_path_refused` and gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_sse_session_endpoint_outside_the_target_base_path_gets_no_delegated_credential() {
    if ran_in_child("ATG_FABRIC_RECEIVE_LEGACY_SSE_BASE_CHILD").await {
        return;
    }
    let mut roots = Vec::new();
    for (endpoint, refused) in [("/other-app/messages", true), ("/base/messages", false)] {
        let server = crate::proxy::handler::legacy_sse_fallback_tests::legacy_server(endpoint).await;
        roots.push(tempfile::tempdir().unwrap());
        let root = roots.last().unwrap();
        let mut delegating = surface("mcp", &format!("{}/base", server.url), &[]);
        delegating.outbound_credentials = vec![
            serde_json::from_value(json!({ "credential_provider_id": SERVICE_PROVIDER,
                "inject_as": { "type": "meta", "field": "maps" } }))
            .unwrap(),
        ];
        let _receiver = receiver(root.path(), &delegating).await;
        install_delegation_stores(root.path(), &server.url, &[]).await;
        let message = forward_request(
            root.path(),
            json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
                "mcp-protocol-version": crate::mcp::MCP_LEGACY_VERSION, "x-api-key": CALLER_KEY }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "lookup", "arguments": {} } }),
        );
        let (response, events) = crate::audit::producer::capture(forward_response(&message)).await;
        let path_refusals: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.event {
                DelegationAuditAction::RequestRejected {
                    stage,
                    reason: RejectionReason::TargetPathRefused,
                    ..
                } => Some(*stage),
                _ => None,
            })
            .collect();
        let calls = server.tool_calls();
        if refused {
            assert_eq!(response["status"], 400, "{endpoint}: {response}");
            assert!(
                response
                    .to_string()
                    .contains("target_path_refused"),
                "{endpoint}: {response}"
            );
            assert_eq!(path_refusals, [RejectionStage::Forward], "{endpoint}");
            assert_eq!(calls, Vec::new(), "{endpoint}: the request is not posted to the advertised endpoint");
        } else {
            assert_eq!(response["status"], 200, "{endpoint}: {response}");
            assert_eq!(path_refusals, [], "{endpoint}");
            assert_eq!(calls.len(), 1, "{endpoint}: {calls:?}");
            assert_eq!(calls[0].1["params"]["_meta"]["maps"], SERVICE_KEY, "{endpoint}: {}", calls[0].1);
        }
    }
}

/// On a kept Legacy SSE session, a request the session accepted and never answered may have
/// run: the sending gateway gets `502`, and the request is posted once on the session and not
/// sent again on a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_whose_answer_a_kept_legacy_sse_session_lost_is_not_sent_again() {
    if ran_in_child("ATG_FABRIC_RECEIVE_LEGACY_SSE_LOST_ANSWER_CHILD").await {
        return;
    }
    let (target, lost) = crate::proxy::handler::legacy_sse_fallback_tests::legacy_server_losing_answers().await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &surface("mcp", &target, &[])).await;
    let headers = json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
        "mcp-protocol-version": crate::mcp::MCP_LEGACY_VERSION, "x-api-key": CALLER_KEY });
    let call = |name: &str| json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name } });

    let opened = forward_response(&forward_request(root.path(), headers.clone(), call("lookup"))).await;
    assert_eq!(opened["status"], 200, "a first call opens the Legacy SSE session: {opened}");
    let refused = forward_response(&forward_request(root.path(), headers, call("lose"))).await;

    assert_eq!(refused["status"], 502, "{refused}");
    assert_eq!(lost.load(std::sync::atomic::Ordering::SeqCst), 1, "the request was posted once");
}

/// With a Legacy SSE session already open, a request still tries the plain POST first, as on
/// the direct path, and goes through the session only after the `404`. A notification is
/// answered `202` and not posted on it, where a cancellation would name another caller's
/// request, and a request that carries an `Mcp-Session-Id` is not sent on it either: the MCP
/// server's `404` for an ended session reaches the sending gateway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_legacy_sse_session_takes_only_requests_outside_an_mcp_session() {
    if ran_in_child("ATG_FABRIC_RECEIVE_LEGACY_SSE_REQUESTS_ONLY_CHILD").await {
        return;
    }
    let server = crate::proxy::handler::legacy_sse_fallback_tests::legacy_server("/base/messages").await;
    let root = tempfile::tempdir().unwrap();
    let _receiver = receiver(root.path(), &surface("mcp", &format!("{}/base", server.url), &[])).await;
    let headers = json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
        "mcp-protocol-version": crate::mcp::MCP_LEGACY_VERSION, "x-api-key": CALLER_KEY });
    let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "lookup" } });

    let opened = forward_response(&forward_request(root.path(), headers.clone(), call.clone())).await;
    assert_eq!(opened["status"], 200, "a first call opens the Legacy SSE session: {opened}");
    let again = forward_response(&forward_request(root.path(), headers.clone(), call.clone())).await;
    assert_eq!(again["status"], 200, "{again}");
    assert_eq!(server.refused_posts().len(), 2, "the second call also tried the plain POST first");
    assert_eq!(server.tool_calls().len(), 2, "and then went through the kept session");
    let cancelled = forward_response(&forward_request(
        root.path(),
        headers.clone(),
        json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 1 } }),
    ))
    .await;
    let mut in_session = headers;
    in_session["mcp-session-id"] = json!("ended-session");
    let ended = forward_response(&forward_request(root.path(), in_session, call)).await;

    assert_eq!(cancelled["status"], 202, "{cancelled}");
    assert_eq!(ended["status"], 404, "{ended}");
    let methods = server.posted_methods();
    assert!(!methods.contains(&"notifications/cancelled".to_string()), "{methods:?}");
    assert_eq!(server.tool_calls().len(), 2, "only the two calls went through the session");
}

/// How a sending gateway names the `_meta` fields it put a delegated credential into, and the
/// `_meta` the request carries: a named field, the empty name, and lists the receiver cannot
/// read whole (too long, a non-string entry, not an array), which hold every `_meta` field.
fn sender_named_meta_cases() -> Vec<(&'static str, Value, Value)> {
    let many: Vec<String> = (0..300)
        .map(|index| format!("field-{index}"))
        .collect();
    vec![
        ("named field", json!(["calendar"]), json!({ "calendar": "sender-grant" })),
        ("empty name", json!([""]), json!({ "": "sender-grant" })),
        ("over the bound", json!(many), json!({ "field-299": "sender-grant" })),
        ("non-string entry", json!(["calendar", 7]), json!({ "maps": "sender-grant" })),
        ("not an array", json!("calendar"), json!({ "maps": "sender-grant" })),
    ]
}

/// A legacy MCP request whose sending gateway says it put a delegated credential into
/// `_meta` is posted only to a Legacy SSE session endpoint under the Target base path,
/// though the receiving surface has no binding of its own for that field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_sse_session_endpoint_outside_the_base_path_gets_no_credential_the_sender_delegated() {
    if ran_in_child("ATG_FABRIC_RECEIVE_LEGACY_SSE_SENDER_FIELDS_CHILD").await {
        return;
    }
    let mut roots = Vec::new();
    for (endpoint, refused) in [("/other-app/messages", true), ("/base/messages", false)] {
        for (case, named, meta) in sender_named_meta_cases() {
            let server = crate::proxy::handler::legacy_sse_fallback_tests::legacy_server(endpoint).await;
            roots.push(tempfile::tempdir().unwrap());
            let root = roots.last().unwrap();
            let _receiver = receiver(root.path(), &surface("mcp", &format!("{}/base", server.url), &[])).await;
            let mut message = forward_request(
                root.path(),
                json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
                    "mcp-protocol-version": crate::mcp::MCP_LEGACY_VERSION, "x-api-key": CALLER_KEY }),
                json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": "lookup", "arguments": {}, "_meta": meta.clone() } }),
            );
            message.message_body[crate::proxy::credential_delegation::DELEGATED_META_FIELDS] = named;
            let calls_before = server.tool_calls().len();
            let (response, events) = crate::audit::producer::capture(forward_response(&message)).await;
            let path_refusals = events
                .iter()
                .filter(|event| {
                    matches!(
                        event.event,
                        DelegationAuditAction::RequestRejected {
                            stage: RejectionStage::Forward,
                            reason: RejectionReason::TargetPathRefused,
                            ..
                        }
                    )
                })
                .count();
            let calls = server.tool_calls()[calls_before..].to_vec();
            if refused {
                assert_eq!(response["status"], 400, "{case} {endpoint}: {response}");
                assert!(
                    response
                        .to_string()
                        .contains("target_path_refused"),
                    "{case} {endpoint}: {response}"
                );
                assert_eq!(path_refusals, 1, "{case} {endpoint}");
                assert_eq!(calls, Vec::new(), "{case} {endpoint}: nothing is posted to the advertised endpoint");
            } else {
                assert_eq!(response["status"], 200, "{case} {endpoint}: {response}");
                assert_eq!(path_refusals, 0, "{case} {endpoint}");
                assert_eq!(calls.len(), 1, "{case} {endpoint}: {calls:?}");
                assert_eq!(calls[0].1["params"]["_meta"], meta, "{case} {endpoint}");
            }
        }
    }
}

/// A paid legacy MCP request carrying a credential the sender delegated, on a kept Legacy SSE
/// session whose endpoint is outside the Target base path, is refused without being posted on
/// the session (the Target refused its plain POST with `404`, so nothing ran):
/// the held payment is voided and the payment credential given back, and the caller's
/// presentation stays used, so a resend of it is refused before it is charged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paid_request_refused_on_a_kept_legacy_sse_session_outside_the_base_path_gives_its_payment_back_only() {
    if ran_in_child("ATG_FABRIC_RECEIVE_LEGACY_SSE_GIVE_BACK_CHILD").await {
        return;
    }
    let signed = crate::identity::test_helpers::signed_agent_presentation_bound_to("did:web:receiver.example").await;
    let server = crate::proxy::handler::legacy_sse_fallback_tests::legacy_server("/other-app/messages").await;
    let mut paid = surface("mcp", &format!("{}/base", server.url), &[]);
    paid.target.payment_policy = Some(
        serde_json::from_value(super::mcp_receive_tests::paid_tools_through("legacy-sse-give-back-gate")).unwrap(),
    );
    let root = tempfile::tempdir().unwrap();
    let strategies = Arc::new(
        crate::jwt_bearer::storage::FileSystemJwtVerificationStrategyStore::new(root.path().join("strategies"))
            .await
            .unwrap(),
    );
    let _receiver = receiver_trusting(root.path(), &paid, strategies, vec![signed.issuer_did.clone()]).await;
    super::init_vc_issuer(signed.issuer.clone(), None).await;
    let (gate, settlement) =
        super::mcp_receive_tests::holding_gate("legacy-sse-give-back-gate", std::time::Duration::ZERO);
    let headers = json!({ "content-type": "application/json", "accept": "application/json, text/event-stream",
        "mcp-protocol-version": crate::mcp::MCP_LEGACY_VERSION, "x-api-key": CALLER_KEY });

    let opened = forward_response(&forward_request(
        root.path(),
        headers.clone(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "lookup", "arguments": {} } }),
    ))
    .await;
    assert_eq!(opened["status"], 200, "a free call opens the Legacy SSE session: {opened}");
    let posted = server.tool_calls().len();

    let mut paid_headers = headers;
    paid_headers["PAYMENT-SIGNATURE"] = json!("legacy-sse-proof");
    let call = || {
        let mut message = forward_request(
            root.path(),
            paid_headers.clone(),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "paid_lookup", "arguments": {}, "_meta": {
                    "calendar": "sender-grant",
                    crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY: {
                        "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string()
                    }
                }
            } }),
        );
        message.message_body[crate::proxy::credential_delegation::DELEGATED_META_FIELDS] = json!(["calendar"]);
        message
    };

    let response = forward_response(&call()).await;
    assert_eq!(response["status"], 400, "{response}");
    assert!(
        response
            .to_string()
            .contains("target_path_refused"),
        "{response}"
    );
    assert_eq!(server.tool_calls().len(), posted, "nothing is posted to the session");
    assert_eq!(gate.calls(), 1);
    assert_eq!(
        settlement
            .actions_once(1)
            .await,
        vec![crate::payments_ledger::SettleAction::Void],
        "the held payment is voided"
    );
    assert!(
        crate::proxy::handler::agent_pay_gate::tests::payment_claim_free(&gate.last_key()),
        "the payment credential can pay for a retry"
    );

    let response = forward_response(&call()).await;
    assert_eq!(response["status"], 422, "the presentation stays used: {response}");
    assert_eq!(gate.calls(), 1, "the resend is refused before it is charged");
    assert_eq!(server.tool_calls().len(), posted, "nothing is posted to the session");
}

/// The traffic mirror of a legacy MCP proxy tool call received over Fabric gets none of the
/// `_meta` fields the sending gateway says it put a delegated credential into, though the
/// receiving surface has no binding for them; other `_meta` stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fabric_received_proxy_tool_call_mirror_gets_no_credential_the_sender_delegated() {
    use crate::mcp_proxies::filesystem::McpProxyStore;
    if ran_in_child("ATG_FABRIC_RECEIVE_PROXY_MIRROR_SENDER_FIELDS_CHILD").await {
        return;
    }
    async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }
    let backend = serve(axum::Router::new().fallback(|| async { axum::Json(json!({"ok": true})) })).await;
    let mirrored = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let log = mirrored.clone();
    let mirror = serve(axum::Router::new().fallback(move |body: axum::body::Bytes| {
        let log = log.clone();
        async move {
            log.lock()
                .unwrap()
                .push(serde_json::from_slice(&body).unwrap_or(Value::Null));
            axum::http::StatusCode::OK
        }
    }))
    .await;
    let root = tempfile::tempdir().unwrap();
    let proxies = Arc::new(
        crate::mcp_proxies::FileSystemMcpProxyStore::new(root.path().join("proxies"))
            .await
            .unwrap(),
    );
    let proxy = crate::mcp_proxies::types::McpProxy::new(
        "Items".into(),
        String::new(),
        backend,
        json!({"openapi": "3.0.0", "info": {"title": "Items", "version": "1.0"}, "paths": {
            "/items/{id}": {"get": {"operationId": "getItem",
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "OK"}}}}
        }})
        .to_string(),
        "/mcp".into(),
        "/items-mirrored".into(),
    );
    proxies
        .create(&proxy)
        .await
        .unwrap();
    super::init_mcp_proxy_store(proxies).await;
    let mut value = serde_json::to_value(surface("mcp", &format!("proxy://{}", proxy.id), &[])).unwrap();
    value["target"]["networking"] =
        json!({ "mirror": { "endpoint": format!("{mirror}/mirror"), "percentage": 100, "wait_for_response": true } });
    let _receiver = receiver(root.path(), &serde_json::from_value(value).unwrap()).await;
    for (case, named, mut meta) in sender_named_meta_cases() {
        meta["trace"] = json!("kept");
        let mut message = forward_request(
            root.path(),
            json!({ "content-type": "application/json", "x-api-key": CALLER_KEY }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "getItem",
                "arguments": { "id": "1" }, "_meta": meta } }),
        );
        message.message_body[crate::proxy::credential_delegation::DELEGATED_META_FIELDS] = named;
        let mirrored_before = mirrored.lock().unwrap().len();

        let response = forward_response(&message).await;
        assert_eq!(response["status"], 200, "{case}: {response}");
        let sent = mirrored.lock().unwrap()[mirrored_before..].to_vec();
        assert_eq!(sent.len(), 1, "{case}: {sent:?}");
        assert!(
            !sent[0]
                .to_string()
                .contains("sender-grant"),
            "{case}: {}",
            sent[0]
        );
        if matches!(case, "named field" | "empty name") {
            assert_eq!(sent[0]["params"]["_meta"], json!({ "trace": "kept" }), "{case}: {}", sent[0]);
        } else {
            assert_eq!(sent[0]["params"].get("_meta"), None, "{case}: the whole _meta is dropped: {}", sent[0]);
        }
    }
}

/// A public Access Point forwards a request whose peer key it refused, and the
/// transit token it issues for that request names the peer but no principal, so
/// an unverified caller never becomes a person the agent can act for.
#[tokio::test]
async fn a_public_surface_issues_a_fabric_token_without_a_principal_for_a_key_it_refused() {
    if ran_in_child("ATG_FABRIC_PUBLIC_REFUSED_KEY_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut public = surface("a2a", &target.url, &["crm"]);
    public.access_point.public = Some(true);
    let (peer, _issuer_dir) = receiver(root.path(), &public).await;

    let (response, events) = crate::audit::producer::capture(forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "x-api-key": "a-key-the-surface-refuses" }),
        a2a_body(),
    )))
    .await;
    let auth_failures = events
        .iter()
        .filter(|event| matches!(event.event, DelegationAuditAction::AuthFailed { blocking: false, .. }))
        .count();
    assert_eq!(auth_failures, 1, "the public surface checked the peer's key and refused it");
    assert_eq!(response["status"], 200, "a public surface forwards the unverified request: {response}");
    let forwarded = target
        .received()
        .pop()
        .expect("the agent received the request");
    let claims = test_issuer()
        .validate(header_values(&forwarded, "x-transit-token")[0], 300)
        .unwrap();
    assert_eq!(
        claims.fabric,
        Some(FabricTransitClaims {
            peer_gateway_id: peer.id.clone(),
            peer_issuer_did: Some(PEER_ISSUER_DID.to_string()),
            hops: 1,
            caller_did: None,
            principal_hash: None,
        }),
        "a key the surface refused verifies no caller, and the token still names the peer"
    );
    assert_eq!(claims.user_identity_hash, None);
    assert_eq!(claims.sub, None);
    assert_eq!(
        claims
            .identity_source
            .as_deref(),
        Some("fabric-asserted")
    );
}

/// A public Access Point hands a partner's request whose caller it did not
/// verify on, but a service-level binding still is not released to it: the
/// request is refused with `403` before the Target is called, even when the
/// peer names a caller in the identity extension.
#[tokio::test]
async fn a_public_surface_releases_no_service_credential_to_a_partner_whose_caller_it_did_not_verify() {
    if ran_in_child("ATG_FABRIC_RECEIVE_PUBLIC_SERVICE_CREDENTIAL_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut delegating = surface("a2a", &target.url, &[]);
    delegating.access_point.public = Some(true);
    delegating.outbound_credentials = vec![binding(SERVICE_PROVIDER)];
    let _receiver = receiver(root.path(), &delegating).await;
    install_delegation_stores(root.path(), &target.url, &[]).await;

    for (case, request) in
        [("no caller named", a2a_body()), ("peer names a caller", naming(json!({ "agentId": "alice" })))]
    {
        let (response, body, rejected) = refused(&forward_request(
            root.path(),
            json!({ "content-type": "application/json", "x-api-key": "not-the-key" }),
            request,
        ))
        .await;
        assert_eq!(response["status"], 403, "{case}: {response}");
        assert_eq!(body["reason"], "partner_caller_not_verified", "{case}: {body}");
        assert_eq!(rejected, [(RejectionStage::Admission, RejectionReason::ConsentIdentityRequired, true)], "{case}");
        assert!(target.received().is_empty(), "{case}: the Target is not called");
    }
}

/// Each receive-side refusal of delegated credentials answers `403`: an MCP
/// request with a JSON-RPC error carrying its id, `-32001` and the fixed
/// reason, any other request with a problem JSON naming the reason. Each is
/// recorded once as a `request_rejected` at the `admission` stage.
#[tokio::test]
async fn a_refused_partner_delegation_is_recorded_and_answers_mcp_with_a_json_rpc_error() {
    let surface = surface("mcp", "https://agent.example", &[]);
    let facts = crate::audit::request_events::RequestFacts {
        surface_id: &surface.surface_id,
        channel_name: &surface.name,
        trace_id: Some(PEER_TRACE_ID),
        via_fabric: true,
    };
    let request = serde_json::to_vec(
        &json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": "lookup" } }),
    )
    .unwrap();
    for (refusal, reason, recorded) in [
        (
            FabricDelegationRefusal::CallerNotVerified,
            "partner_caller_not_verified",
            RejectionReason::ConsentIdentityRequired,
        ),
        (
            FabricDelegationRefusal::NotEnabledForPartners,
            "delegation_not_enabled_for_partners",
            RejectionReason::DelegationNotEnabledForPartners,
        ),
        (
            FabricDelegationRefusal::ConsentNotAvailable,
            "consent_not_available_for_partners",
            RejectionReason::ConsentNotAvailableForPartners,
        ),
    ] {
        for mcp in [true, false] {
            let (result, events) =
                crate::audit::producer::capture(async { fabric_delegation_refusal(&facts, mcp, &request, refusal) })
                    .await;
            let ProcessingResult::RequiresResponse { response_body, .. } = result else {
                panic!("expected a refusal, got {result:?}");
            };
            assert_eq!(response_body["status"], 403);
            let body: Value = serde_json::from_str(
                response_body["body"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            if mcp {
                assert_eq!(body["id"], 7, "{body}");
                assert_eq!(body["error"]["code"], -32001, "{body}");
                assert_eq!(body["error"]["data"]["reason"], reason, "{body}");
            } else {
                assert_eq!(body["status"], 403, "{body}");
                assert_eq!(body["reason"], reason, "{body}");
            }
            let rejected: Vec<_> = events
                .iter()
                .filter_map(|event| match &event.event {
                    DelegationAuditAction::RequestRejected { stage, reason, .. } => {
                        Some((*stage, *reason, event.via_fabric, event.trace_id.clone()))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                rejected,
                [(RejectionStage::Admission, recorded, true, Some(PEER_TRACE_ID.to_string()))],
                "{reason} mcp={mcp}"
            );
        }
    }
}

/// A surface that verifies no caller of its own gives its agent a token with
/// no principal, whatever identity the peer's request names.
#[tokio::test]
async fn a_surface_that_verifies_no_caller_issues_a_fabric_token_without_a_principal() {
    if ran_in_child("ATG_FABRIC_UNVERIFIED_CALLER_CHILD").await {
        return;
    }
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let mut open = surface("a2a", &target.url, &["crm"]);
    open.access_point
        .caller_authentication = None;
    let _receiver = receiver(root.path(), &open).await;

    let mut body = a2a_body();
    body["params"]["message"]["extensions"] = json!([crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION]);
    body["params"]["message"]["metadata"] = json!({ crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION: {
        "agentId": "agent-7", "did": "did:web:asserted.example" } });
    let response = forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "x-api-key": CALLER_KEY }),
        body,
    ))
    .await;
    assert_eq!(response["status"], 200, "{response}");
    let received = target
        .received()
        .pop()
        .unwrap();
    let claims = test_issuer()
        .validate(header_values(&received, "x-transit-token")[0], 300)
        .unwrap();
    assert_eq!(claims.user_identity_hash, None);
    assert_eq!(
        claims
            .fabric
            .and_then(|fabric| fabric.principal_hash),
        None
    );
    assert!(
        claims
            .caller_context_fields
            .is_empty()
    );
}

/// A JWT the receiving surface verified on a Fabric request is the token's
/// principal, and the claims the surface's Transit Points allowlist ride with
/// it; claims no Transit Point allowlists stay behind.
#[tokio::test]
async fn a_jwt_the_receiving_surface_verified_is_the_fabric_tokens_principal_with_its_allowlisted_claims() {
    if ran_in_child("ATG_FABRIC_JWT_CALLER_CHILD").await {
        return;
    }
    use crate::component_tests::helpers::jwt::{JwksFixture, now_secs, sign_jwt};
    use crate::jwt_bearer::storage::JwtVerificationStrategyStorage;

    let fixture = JwksFixture::start().await;
    let target = RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let strategies = Arc::new(
        crate::jwt_bearer::storage::FileSystemJwtVerificationStrategyStore::new(root.path().join("strategies"))
            .await
            .unwrap(),
    );
    let strategy = strategies
        .create(
            serde_json::from_value(json!({
                "id": "partner-idp", "name": "Partner IdP", "expected_issuer": fixture.issuer,
                "jwks_source": {"type": "remote", "jwks_uri": format!("{}/.well-known/jwks.json", fixture.issuer)},
                "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let mut surface = surface("a2a", &target.url, &["crm"]);
    surface
        .access_point
        .caller_authentication = Some(
        serde_json::from_value(json!({ "methods": [{ "type": "jwt_bearer",
            "jwt_verification_strategy_id": strategy.id, "audiences": ["https://receiver.example/agent"] }] }))
        .unwrap(),
    );
    surface
        .transit
        .as_mut()
        .unwrap()
        .points[0]
        .workload_binding = Some(
        serde_json::from_value(
            json!({ "enabled": true, "caller_source": "transit_token", "caller_context_fields": ["email"] }),
        )
        .unwrap(),
    );
    let _receiver = receiver_with_strategies(root.path(), &surface, strategies).await;
    let claims = json!({ "iss": fixture.issuer, "sub": "user-123", "aud": "https://receiver.example/agent",
        "exp": now_secs() + 300, "email": "user-123@partner.example", "phone": "+15550100" });
    let jwt = sign_jwt(claims.clone(), &fixture.kid);

    let response = forward_response(&forward_request(
        root.path(),
        json!({ "content-type": "application/json", "authorization": format!("Bearer {jwt}") }),
        a2a_body(),
    ))
    .await;
    assert_eq!(response["status"], 200, "{response}");
    let received = target
        .received()
        .pop()
        .unwrap();
    let token = test_issuer()
        .validate(header_values(&received, "x-transit-token")[0], 300)
        .unwrap();
    let verified = crate::source_auth::AuthenticatedIdentity::JwtBearer {
        strategy_id: None,
        principal_claim: "sub".to_string(),
        subject: "user-123".to_string(),
        claims,
        verification: Default::default(),
    };
    assert_eq!(token.user_identity_hash, None);
    assert_eq!(
        token
            .fabric
            .and_then(|fabric| fabric.principal_hash),
        verified.principal_hash(None)
    );
    assert!(
        verified
            .principal_hash(None)
            .is_some()
    );
    assert_eq!(Value::Object(token.caller_context_fields), json!({ "email": "user-123@partner.example" }));
}

/// A token issued on Fabric receive carries a caller DID only when a
/// presentation from one of the peer's connection issuers carried it
/// (`fabric-presentation`): never one the peer only named, one this gateway
/// computed from fields the peer sent, or a payload pseudonym.
#[test]
fn a_fabric_token_carries_only_a_did_the_peers_presentation_proved() {
    for (identity, verification, expected) in [
        (
            Some("did:web:agent.example"),
            IdentityVerification::Vp,
            (Some("did:web:agent.example"), IdentitySource::FabricPresentation),
        ),
        (Some("did:web:agent.example"), IdentityVerification::Unverified, (None, IdentitySource::FabricAsserted)),
        (
            Some("did:web:this-gateway.example:computed:0f3a"),
            IdentityVerification::Unverified,
            (None, IdentitySource::FabricAsserted),
        ),
        (Some("did:web:agent.example"), IdentityVerification::VpUnanchored, (None, IdentitySource::FabricAsserted)),
        (Some("sha256:0f3a"), IdentityVerification::Vp, (None, IdentitySource::FabricAsserted)),
        (None, IdentityVerification::Unverified, (None, IdentitySource::FabricAsserted)),
    ] {
        assert_eq!(fabric_caller_did_and_source(identity, verification), expected, "{identity:?} {verification:?}");
    }
}

/// The presentation this gateway signs for its agent's response names the
/// caller as the user the agent acted for only when a presentation from one of
/// the connection's issuers proved the caller's DID, the same caller a transit
/// token carries: never a pseudonym, a DID this gateway computed from fields
/// the peer sent, or one the peer only named.
#[test]
fn a_fabric_response_presentation_names_only_a_caller_the_peers_presentation_proved() {
    let identity_fields = std::collections::HashMap::from([("model".to_string(), json!("gpt-4"))]);
    let proved = fabric_response_workload_binding(
        &identity_fields,
        Some("did:web:agent.example"),
        IdentityVerification::Vp,
        Some("trace-1".to_string()),
    );
    assert_eq!(
        proved,
        json!({
            "agentIdentity": { "model": "gpt-4" },
            "userIdentity": { "id": "did:web:agent.example" },
            "delegated": true,
            "traceId": "trace-1"
        })
    );
    for (identity, verification) in [
        ("did:web:victim.example", IdentityVerification::Unverified),
        ("did:web:this-gateway.example:computed:0f3a", IdentityVerification::Unverified),
        ("did:web:victim.example", IdentityVerification::VpUnanchored),
        ("sha256:0f3a", IdentityVerification::Vp),
        ("0f3a-victim-pseudonym", IdentityVerification::Unverified),
    ] {
        let binding = fabric_response_workload_binding(&identity_fields, Some(identity), verification, None);
        assert_eq!(binding, json!({ "agentIdentity": { "model": "gpt-4" } }), "{identity} {verification:?}");
    }
}

/// A token is issued only for a surface with Transit Points whose Target is
/// the agent itself, by HTTP or HTTPS, never for a Target the gateway runs;
/// one that should be issued without an issuer is an error, so the request is
/// refused.
#[test]
fn a_fabric_token_is_issued_only_for_an_agent_behind_an_http_target() {
    let issuer = test_issuer();
    let with_points = surface("a2a", "https://agent.example", &["crm"]);
    let issue = |issuer: Option<&TransitTokenIssuer>, surface: &AgentSurface, target_url: &str, card: bool| {
        fabric_receive_transit_token(
            issuer,
            Some(30),
            surface,
            target_url,
            card,
            &caller(None, IdentityVerification::Unverified),
            Some("trace"),
        )
    };
    let issued = |issuer: Option<&TransitTokenIssuer>, surface: &AgentSurface, target_url: &str| {
        issue(issuer, surface, target_url, false)
    };
    for target_url in ["https://agent.example/rpc", "http://agent.example/rpc", "HTTPS://agent.example/rpc"] {
        assert!(matches!(issued(Some(&issuer), &with_points, target_url), Ok(Some(_))), "{target_url}");
    }
    assert!(
        matches!(
            issue(Some(&issuer), &with_points, "https://agent.example/.well-known/agent-card.json", true),
            Ok(None)
        ),
        "an agent card fetch is no request of the agent's own"
    );
    for target_url in ["proxy://tools", "a2a-proxy://direct-line", "fabric://peer/surface"] {
        assert!(matches!(issued(Some(&issuer), &with_points, target_url), Ok(None)), "{target_url}");
    }
    assert_eq!(issued(None, &with_points, "https://agent.example/rpc"), Err(()));
    assert!(matches!(
        issued(Some(&issuer), &surface("a2a", "https://agent.example", &[]), "https://agent.example/rpc"),
        Ok(None)
    ));
}

/// The token names every Transit Point of the surface, as the Access Point's
/// token does, whether or not it requires the token, and none is issued for a
/// surface without Transit Points.
#[test]
fn a_fabric_token_names_every_transit_point_of_the_surface() {
    let issuer = test_issuer();
    let issue = |surface: &AgentSurface| {
        fabric_receive_transit_token(
            Some(&issuer),
            Some(300),
            surface,
            "https://agent.example/rpc",
            false,
            &caller(None, IdentityVerification::Unverified),
            Some("trace"),
        )
    };
    let mut mixed = surface("a2a", "https://agent.example", &["crm", "billing"]);
    mixed
        .transit
        .as_mut()
        .unwrap()
        .points[1]
        .require_transit_token = false;
    let (token, _) = issue(&mixed)
        .unwrap()
        .expect("a token for a surface with Transit Points");
    let claims = issuer
        .validate(&token, 300)
        .unwrap();
    assert_eq!(claims.allowed_transit_points, vec!["crm".to_string(), "billing".to_string()]);

    let without_points = surface("a2a", "https://agent.example", &[]);
    assert_eq!(issue(&without_points), Ok(None), "a surface without Transit Points gets no token");
}

/// A Fabric request whose managed agent should get a transit token that cannot
/// be issued is refused with `503`, never forwarded, and recorded once as a
/// `request_rejected` at the `forward` stage.
#[tokio::test]
async fn a_fabric_request_is_refused_when_its_transit_token_cannot_be_issued() {
    let surface = surface("a2a", "https://agent.example", &["crm"]);
    let (result, events) =
        crate::audit::producer::capture(async { transit_token_unavailable_refusal(&surface, Some(PEER_TRACE_ID)) })
            .await;
    let ProcessingResult::RequiresResponse { response_body, .. } = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert_eq!(response_body["status"], 503);
    let rejected: Vec<_> = events
        .iter()
        .filter_map(|event| match &event.event {
            DelegationAuditAction::RequestRejected { stage, reason, .. } => {
                Some((*stage, *reason, event.via_fabric, event.trace_id.clone()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        rejected,
        [(RejectionStage::Forward, RejectionReason::TransitTokenUnavailable, true, Some(PEER_TRACE_ID.to_string()))]
    );
}
