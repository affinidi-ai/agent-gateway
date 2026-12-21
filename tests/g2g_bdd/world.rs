//! Cucumber `World` for the surface-model G2G framework.
//!
//! Givens declare a *topology* (gateways, surfaces, fabric links, policies)
//! into [`TopologyBuilder`]; the first action step calls [`G2gWorld::start`]
//! which boots the gateways, federates the declared gateway pairs over the
//! scenario mediator, and wires the `fabric://` targets. This lazy-boot mirrors
//! `surface_bdd` (config accrues in Givens, the gateway starts in the When)
//! while supporting the multi-gateway fabric topology.

use std::collections::{BTreeSet, HashMap};

use cucumber::World;
use serde_json::Value;

use crate::bdd_support::actors::ActorRegistry;
use crate::bdd_support::admin_client::{AdminApiClient, GatewayRecord, RecordedResponse};
use crate::bdd_support::config::fabric_surface_fixture::{SourceAuthSpec, SurfaceSpec};
use crate::bdd_support::dashboard_socket::DashboardSocket;
use crate::bdd_support::gateway_process::G2G_TEST_AUTH_TOKEN;
use crate::bdd_support::inprocess_mediator::InProcessMediator;
use crate::bdd_support::json_rpc::{
    IdentityBindingProof, McpVersion, build_a2a_request_body, build_mcp_list_tools_body, build_mcp_tool_call_body,
    build_modern_mcp_list_tools_body, modern_mcp_request_headers,
};
use crate::bdd_support::mcp_consent::{ConsentRequest, exchange_identity_token};
use crate::bdd_support::oidc::OidcProvider;
use crate::bdd_support::policies::build_gateway_source_did_allow_policy;
use crate::bdd_support::presentation_signer::PresentationSigner;
use crate::harness::multi_gateway::{FabricRouteReadyProbe, GatewayPlan, HarnessMediator, MultiGatewayHarness};

const AGENTS_PATH: &str = "/v1/agents";
/// How long an agent's traffic must stay unchanged to count as settled.
pub const TRAFFIC_SETTLE: std::time::Duration = std::time::Duration::from_millis(500);
/// How long to wait for an agent's traffic to settle or to show a request.
pub const TRAFFIC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A fabric link: `from_gw`'s `from_surface` forwards to `to_gw`'s
/// `to_surface` over DIDComm once federation is complete.
#[derive(Debug, Clone)]
pub struct FabricLink {
    pub from_gw: usize,
    pub from_surface: String,
    pub to_gw: usize,
    pub to_surface: String,
    /// Whether `to_gw` exposes `to_surface` to `from_gw`.
    pub exposed: bool,
}

/// A Transit Point of `from_gw`'s `from_surface` and what it reaches: over
/// Fabric, `to_gw`'s `to_surface`; directly, the managed agent behind
/// `to_surface` on the same gateway. `to_gw == from_gw` means a direct,
/// same-gateway link.
#[derive(Debug, Clone)]
pub struct TransitPointLink {
    pub from_gw: usize,
    pub from_surface: String,
    pub transit_point: String,
    pub to_gw: usize,
    pub to_surface: String,
}

/// A caller holding an MCP access token from `gw_index` for its identity at
/// the identity provider `provider`.
#[derive(Debug, Clone)]
pub struct McpCaller {
    pub name: String,
    pub gw_index: usize,
    pub provider: String,
}

#[derive(Debug, Default)]
pub struct TopologyBuilder {
    pub gateway_count: usize,
    pub plans: HashMap<usize, GatewayPlan>,
    pub fabric_links: Vec<FabricLink>,
    pub transit_point_fabric_links: Vec<TransitPointLink>,
    /// Transit Points that reach a managed agent of their own gateway directly.
    pub transit_point_direct_links: Vec<TransitPointLink>,
    pub gateway_policies: HashMap<usize, String>,
    /// gw_index -> the own mediator alias declared by `gateway N uses
    /// mediator "M"`. Gateways with no entry share one default mediator;
    /// gateways naming distinct aliases each get their own independent
    /// `ScenarioDockerMediator`.
    pub gateway_mediator_alias: HashMap<usize, String>,
    /// gw_index -> the only peer gw_index it accepts fabric calls from. The
    /// rego is authored after federation (it needs the peer's DID), so this is
    /// kept separate from the static `gateway_policies`.
    pub gateway_allow_only: HashMap<usize, usize>,
    pub surface_names: HashMap<String, (usize, String)>,
    pub actors: ActorRegistry,
    /// `(gw_index, surface_id, origin_gw)`: the surface also accepts MCP
    /// requests carrying `origin_gw`'s origin. Applied after boot, when the
    /// gateway ports are known.
    pub mcp_origin_grants: Vec<(usize, String, usize)>,
    pub mcp_callers: Vec<McpCaller>,
    /// `(gw_index, surface_id)` whose `fabric://` Target receives delegated
    /// credentials. Applied once the fabric routes are ready.
    pub fabric_delegated_credentials: Vec<(usize, String)>,
    /// Transit Points given a target-leg Trust Check once the fabric routes are ready.
    pub transit_point_trust_checks: Vec<String>,
    /// `(gw_index, issuer_did, connection_gw)`: `gw_index` trusts `issuer_did`
    /// on its connection with `connection_gw`. Applied after federation and
    /// before the fabric route probes, whose answers may carry a presentation
    /// from that issuer.
    pub connection_trusted_issuers: Vec<(usize, String, usize)>,
    /// Gateways pair through the pause for mediator access.
    pub pause_for_mediator_access: bool,
    /// With the pause, each gateway restarts while it is paused.
    pub restart_while_paused: bool,
    /// Gateways pair through a mediator started inside the test process, and their
    /// Connection Points are `did:webvh` DIDs.
    pub in_process_mediator: bool,
}

impl TopologyBuilder {
    pub fn plan_mut(
        &mut self,
        gw_index: usize,
    ) -> &mut GatewayPlan {
        self.gateway_count = self
            .gateway_count
            .max(gw_index);
        self.plans
            .entry(gw_index)
            .or_default()
    }

    pub fn federation_pairs(
        &self,
        gateway_count: usize,
    ) -> Vec<(usize, usize)> {
        let mut pairs = BTreeSet::new();

        for link in &self.fabric_links {
            pairs.insert(normalize_pair(link.from_gw, link.to_gw));
        }
        for link in &self.transit_point_fabric_links {
            pairs.insert(normalize_pair(link.from_gw, link.to_gw));
        }

        for (gw_index, allowed_from) in &self.gateway_allow_only {
            pairs.insert(normalize_pair(*gw_index, *allowed_from));
        }

        if pairs.is_empty() {
            for inviter_index in 2..=gateway_count {
                for acceptor_index in 1..inviter_index {
                    pairs.insert((inviter_index, acceptor_index));
                }
            }
        }

        pairs.into_iter().collect()
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum FabricRouteProbeStage {
    BeforeBlockingPolicies,
    AfterPolicies,
}

pub(crate) fn fabric_route_probe(
    topology: &TopologyBuilder,
    link: &FabricLink,
    stage: FabricRouteProbeStage,
) -> Option<FabricRouteReadyProbe> {
    if !link.exposed {
        return None;
    }
    let expected_stage = fabric_route_probe_stage(topology, link)?;
    if expected_stage != stage {
        return None;
    }

    let source = surface_spec(topology, link.from_gw, &link.from_surface);
    let target = surface_spec(topology, link.to_gw, &link.to_surface);

    // The sending gateway strips only the credential headers its own surface
    // checks, so a receiving surface that authenticates callers gets its key
    // from the probe when the sender checks none.
    let mut extra_headers = source_auth_headers(source);
    if extra_headers.is_empty() {
        extra_headers = source_auth_headers(target);
    }
    let body = match source.protocol.as_str() {
        "a2a" => build_a2a_request_body(),
        // An MCP surface in front of a modern upstream is probed the way its
        // callers reach it, without a protocol session. The mock MCP servers
        // answer only legacy MCP, which every MCP surface also carries, so
        // their routes are probed with legacy MCP.
        "mcp" if target.external_target => {
            extra_headers.extend(modern_mcp_request_headers(&McpVersion::Modern, "tools/list"));
            build_modern_mcp_list_tools_body(Value::from("fabric-route-probe"), &McpVersion::Modern, true)
        }
        "mcp" => match target
            .mcp_tool_policy
            .as_ref()
        {
            Some(policy) => build_mcp_tool_call_body(&policy.allowed_tool, serde_json::json!({})),
            None => build_mcp_list_tools_body(),
        },
        _ => return None,
    };

    Some(FabricRouteReadyProbe {
        from_gw: link.from_gw,
        surface_id: link.from_surface.clone(),
        route: source.route.clone(),
        to_gw: link.to_gw,
        peer_surface_id: link.to_surface.clone(),
        body,
        extra_headers,
        // An external upstream serves only its own path and has no mock the
        // probe could watch.
        sub_path: if target.external_target {
            ""
        } else {
            "/rpc"
        },
        expect_target_call: expected_probe_status(topology, link) == 200
            && target.mcp_proxy.is_none()
            && !target.external_target,
        expected_status: expected_probe_status(topology, link),
    })
}

fn expected_probe_status(
    topology: &TopologyBuilder,
    link: &FabricLink,
) -> u16 {
    match topology
        .gateway_allow_only
        .get(&link.to_gw)
    {
        Some(allowed_from) if *allowed_from != link.from_gw => 403,
        _ => 200,
    }
}

/// Whether `surface` refuses every request because its Target credential cannot be obtained.
fn target_credential_unavailable(surface: &SurfaceSpec) -> bool {
    surface
        .target_auth
        .as_ref()
        .is_some_and(|target_auth| {
            target_auth
                .secret_value
                .is_none()
                && target_auth.fallback == "reject"
        })
        || surface
            .target_auth_provider
            .as_ref()
            .is_some_and(|provider| provider.token_status != 200 && provider.fallback == "reject")
}

fn fabric_route_probe_stage(
    topology: &TopologyBuilder,
    link: &FabricLink,
) -> Option<FabricRouteProbeStage> {
    let target = surface_spec(topology, link.to_gw, &link.to_surface);
    let sender = surface_spec(topology, link.from_gw, &link.from_surface);

    if target_credential_unavailable(target) || target_credential_unavailable(sender) {
        return None;
    }

    if route_refuses_by_design(topology, link, target) {
        return None;
    }

    if topology
        .gateway_policies
        .contains_key(&link.to_gw)
    {
        return Some(FabricRouteProbeStage::BeforeBlockingPolicies);
    }

    match topology
        .gateway_allow_only
        .get(&link.to_gw)
    {
        Some(allowed_from) if *allowed_from != link.from_gw => None,
        _ if topology
            .gateway_policies
            .contains_key(&link.from_gw) =>
        {
            Some(FabricRouteProbeStage::BeforeBlockingPolicies)
        }
        _ => Some(FabricRouteProbeStage::AfterPolicies),
    }
}

/// A route that never answers `200`, so no probe can show it ready: the target's mock
/// answers another status or later than the sending gateway waits, the sending surface's Target credential goes in the header the
/// receiving surface checks with a value it does not accept, or the receiving surface
/// authenticates its Target's responses, which the mock proves only once the scenario says so,
/// or the receiving surface sends a service credential, which needs a caller it verified.
fn route_refuses_by_design(
    topology: &TopologyBuilder,
    link: &FabricLink,
    target: &SurfaceSpec,
) -> bool {
    let plan = topology
        .plans
        .get(&link.to_gw);
    let mock_refuses = plan
        .and_then(|plan| {
            plan.mock_statuses
                .get(&link.to_surface)
        })
        .is_some_and(|status| *status != 200);
    let mock_answers_too_late = plan
        .and_then(|plan| {
            plan.mock_response_delays
                .get(&link.to_surface)
        })
        .is_some_and(|(min_delay_ms, _)| *min_delay_ms >= crate::bdd_support::mediator::fabric_timeout_settings().0);
    let source = surface_spec(topology, link.from_gw, &link.from_surface);
    let credential_refused = match (&source.target_auth, &target.source_auth) {
        (Some(target_auth), Some(SourceAuthSpec::ApiKey { header_name, valid_key, .. })) => {
            target_auth
                .header_name
                .eq_ignore_ascii_case(header_name)
                && target_auth
                    .secret_value
                    .as_deref()
                    != Some(valid_key.as_str())
        }
        _ => false,
    };
    mock_refuses
        || mock_answers_too_late
        || credential_refused
        || target.response_auth.is_some()
        || target
            .service_credential
            .is_some()
}

fn surface_spec<'a>(
    topology: &'a TopologyBuilder,
    gw_index: usize,
    surface_id: &str,
) -> &'a SurfaceSpec {
    topology
        .plans
        .get(&gw_index)
        .unwrap_or_else(|| panic!("no gateway plan for gateway {gw_index}"))
        .surfaces
        .iter()
        .find(|surface| surface.surface_id == surface_id)
        .unwrap_or_else(|| panic!("surface '{surface_id}' not declared on gateway {gw_index}"))
}

fn source_auth_headers(surface: &SurfaceSpec) -> Vec<(String, String)> {
    match &surface.source_auth {
        Some(SourceAuthSpec::ApiKey { header_name, valid_key, .. }) => {
            vec![(header_name.clone(), valid_key.clone())]
        }
        None => Vec::new(),
    }
}

fn normalize_pair(
    left: usize,
    right: usize,
) -> (usize, usize) {
    if left > right {
        (left, right)
    } else {
        (right, left)
    }
}

#[derive(Debug, World)]
#[world(init = Self::new)]
pub struct G2gWorld {
    pub topology: TopologyBuilder,
    pub harness: Option<MultiGatewayHarness>,
    /// Last body sent by the caller.
    pub sent_body: Option<Value>,
    pub response_status: Option<u16>,
    pub response_body: Option<Value>,
    /// The last surface response body as received, for steps that record it;
    /// `response_body` keeps only the first JSON event of an event stream.
    pub response_text: Option<String>,
    pub response_content_type: Option<String>,
    /// Headers of the last surface response, for steps that record them.
    pub response_headers: HashMap<String, String>,
    /// How long the caller waited for the last surface response.
    pub response_elapsed: Option<std::time::Duration>,
    pub concurrent_requests: Vec<Value>,
    pub concurrent_responses: Vec<ConcurrentResponse>,
    /// Fabric forward requests each gateway had received before the caller's
    /// action, keyed by gateway index; a failed read is kept for the Then that
    /// needs it, so scenarios that never check forwards are unaffected.
    pub fabric_forward_baseline: HashMap<usize, Result<usize, String>>,
    /// Each surface's metric totals before the caller's action, keyed by
    /// `(gw_index, surface_id)`; a surface whose metrics could not be read is left out.
    pub surface_metrics_baseline: HashMap<(usize, String), crate::bdd_support::admin_client::SurfaceMetricTotals>,
    /// Each gateway's Self gateway DID, read once the topology has started.
    pub self_gateway_dids: HashMap<usize, String>,
    /// Ping outcomes keyed by `(from_gw, to_gw)`.
    pub ping_results: HashMap<(usize, usize), bool>,
    /// Remote gateway records the operator read, keyed by the gateway they
    /// were read from.
    pub remote_gateway_records: HashMap<usize, Vec<GatewayRecord>>,
    /// Outcome of the last issuer request: `(peer gateway index, issuer DID)`.
    pub issuer_request_result: Option<(usize, String)>,
    /// Identity proofs a managed agent obtained from an earlier forwarded
    /// request, keyed by the managed agent that now presents them.
    pub obtained_identity_proofs: HashMap<String, IdentityBindingProof>,
    /// The DIDs that sign the identity presentations a Target answers with,
    /// keyed by the Target; each serves its DID log while the scenario runs.
    pub target_presentation_signers: HashMap<String, PresentationSigner>,
    /// Answers a Target gives only once the fabric routes are ready, keyed by
    /// the Target: the calling gateway refuses them, so the route probe would
    /// never see the route answer.
    pub answers_after_ready: HashMap<String, Value>,
    /// Outcome of the last MCP conformance suite run.
    pub conformance_run: Option<ConformanceRun>,
    /// Requests sent over one Legacy SSE session, each with the SSE reply
    /// that answered it, if one arrived.
    pub legacy_sse_exchange: Vec<(Value, Option<Value>)>,
    /// Mediator record ids created for negative-path mediator-selection
    /// scenarios, keyed by the Gherkin-facing mediator label (e.g. `"M1"`).
    pub named_mediators: HashMap<String, String>,
    /// OOB invitation URL published by a `... has published an OOB
    /// invitation for gateway ...` step, awaiting a manual accept attempt.
    pub pending_oob_url: Option<String>,
    /// The gateway the last accept attempt on `pending_oob_url` created, if it created one.
    pub accepted_gateway_id: Option<String>,
    /// The id and invitation secret of the Connection Point a `... has a Connection Point whose
    /// secret is ...` step created.
    pub connection_point_with_secret: Option<(String, String)>,
    /// What an operator read of that Connection Point's routes answered.
    pub connection_point_reads: Vec<RecordedResponse>,
    /// Identity providers that are also OAuth credential providers, by name.
    pub oauth_providers: HashMap<String, OidcProvider>,
    /// MCP access tokens callers obtained by token exchange, by caller.
    pub caller_access_tokens: HashMap<String, String>,
    /// The last consent request a gateway answered a caller with, and the
    /// request it answered.
    pub consent_request: Option<(ConsentRequest, Value)>,
    /// How many Transit Point calls of a relay between two managed agents
    /// were answered before one was refused.
    pub relayed_transit_point_calls: Option<usize>,
    /// The traffic of a surface's agent the operator read before the caller's action, by surface name.
    pub agent_traffic_baseline: HashMap<String, AgentTraffic>,
    /// The operator's open dashboard WebSocket on one gateway, by gateway index.
    pub dashboard_sockets: HashMap<usize, DashboardSocket>,
    /// The trust registry stand-in a gateway reaches through its connection point.
    pub trust_registry_stub: Option<crate::bdd_support::trust_registry_stub::TrustRegistryStub>,
    /// The id the gateway stored that trust registry under.
    pub trust_registry_id: Option<String>,
    /// How many messages from one sender for one recipient the scenario
    /// mediator holds, when a scenario lowers it before a trust registry connects.
    pub mediator_queued_messages_per_peer: Option<u32>,
}

/// The Access Point request counts `GET /v1/agents/{id}` reports for an agent.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct AgentTraffic {
    pub total_requests: u64,
    pub failed: u64,
}

#[derive(Debug, Clone)]
pub struct ConformanceRun {
    pub passed: bool,
    pub output: String,
}

#[derive(Debug, Clone)]
pub struct ConcurrentResponse {
    pub request_id: Value,
    pub status: u16,
    pub body: Value,
    pub content_type: Option<String>,
}

impl G2gWorld {
    fn new() -> Self {
        Self {
            topology: TopologyBuilder::default(),
            harness: None,
            sent_body: None,
            response_status: None,
            response_body: None,
            response_text: None,
            response_content_type: None,
            response_headers: HashMap::new(),
            response_elapsed: None,
            concurrent_requests: Vec::new(),
            concurrent_responses: Vec::new(),
            fabric_forward_baseline: HashMap::new(),
            surface_metrics_baseline: HashMap::new(),
            self_gateway_dids: HashMap::new(),
            ping_results: HashMap::new(),
            remote_gateway_records: HashMap::new(),
            issuer_request_result: None,
            obtained_identity_proofs: HashMap::new(),
            target_presentation_signers: HashMap::new(),
            answers_after_ready: HashMap::new(),
            conformance_run: None,
            legacy_sse_exchange: Vec::new(),
            named_mediators: HashMap::new(),
            pending_oob_url: None,
            accepted_gateway_id: None,
            connection_point_with_secret: None,
            connection_point_reads: Vec::new(),
            oauth_providers: HashMap::new(),
            caller_access_tokens: HashMap::new(),
            consent_request: None,
            relayed_transit_point_calls: None,
            agent_traffic_baseline: HashMap::new(),
            dashboard_sockets: HashMap::new(),
            trust_registry_stub: None,
            trust_registry_id: None,
            mediator_queued_messages_per_peer: None,
        }
    }

    /// Boot gateways, federate the needed pairs, and wire fabric links + policies.
    /// Idempotent: the first action step triggers it; later calls are no-ops.
    pub async fn start(&mut self) {
        if self.harness.is_some() {
            return;
        }

        let count = self
            .topology
            .gateway_count
            .max(1);
        let in_process = self
            .topology
            .in_process_mediator;
        let plans: Vec<GatewayPlan> = (1..=count)
            .map(|i| {
                let mut plan = self
                    .topology
                    .plans
                    .get(&i)
                    .cloned()
                    .unwrap_or_else(GatewayPlan::new);
                if in_process {
                    plan.didcomm
                        .get_or_insert_with(Default::default);
                }
                plan
            })
            .collect();
        let default_mediator = if in_process {
            Some(HarnessMediator::InProcess(
                InProcessMediator::start()
                    .await
                    .expect("start the in-process mediator"),
            ))
        } else {
            None
        };
        let mediator_aliases: Vec<Option<String>> = (1..=count)
            .map(|i| {
                self.topology
                    .gateway_mediator_alias
                    .get(&i)
                    .cloned()
            })
            .collect();

        let mut harness = MultiGatewayHarness::spawn(plans, mediator_aliases, default_mediator)
            .await
            .expect("spawn multi-gateway harness");
        let federation_pairs = self
            .topology
            .federation_pairs(count);
        harness.pause_for_mediator_access = self
            .topology
            .pause_for_mediator_access;
        harness.restart_while_paused = self
            .topology
            .restart_while_paused;
        harness
            .federate_pairs(&federation_pairs)
            .await
            .expect("federate declared gateway pairs");

        for (gw_index, issuer_did, connection_gw) in &self
            .topology
            .connection_trusted_issuers
        {
            trust_issuer_on_connection(&harness, *gw_index, issuer_did, *connection_gw).await;
        }

        for (gw_index, surface_id, origin_gw) in &self
            .topology
            .mcp_origin_grants
        {
            harness
                .accept_mcp_origins_of(*gw_index, surface_id, *origin_gw)
                .await
                .expect("allowlist the peer gateway's MCP origins");
        }

        for link in &self.topology.fabric_links {
            harness
                .point_surface_at_peer(link.from_gw, &link.from_surface, link.to_gw, &link.to_surface, link.exposed)
                .await
                .expect("wire fabric link");
        }
        for link in &self
            .topology
            .transit_point_fabric_links
        {
            harness
                .point_transit_point_at_peer(
                    link.from_gw,
                    &link.from_surface,
                    &link.transit_point,
                    link.to_gw,
                    &link.to_surface,
                )
                .await
                .expect("wire Transit Point fabric link");
        }

        self.exchange_caller_identity_tokens(&harness)
            .await;

        self.wait_for_fabric_routes(&harness, FabricRouteProbeStage::BeforeBlockingPolicies)
            .await;

        for (gw_index, rego) in &self.topology.gateway_policies {
            harness
                .set_gateway_policy(*gw_index, Some(rego))
                .await
                .expect("install gateway policy");
        }

        // Per-caller allow-only policies use the receiver-side canonical peer
        // DID, which only exists after federation.
        for (gw_index, allowed_from) in &self
            .topology
            .gateway_allow_only
        {
            let did = harness
                .remote_peer_did(*gw_index, *allowed_from)
                .expect("allowed gateway canonical DID must be discoverable");
            let rego = build_gateway_source_did_allow_policy(did);
            harness
                .set_gateway_policy(*gw_index, Some(&rego))
                .await
                .expect("install allow-only gateway policy");
        }

        self.wait_for_fabric_routes(&harness, FabricRouteProbeStage::AfterPolicies)
            .await;

        for (target_name, answer) in &self.answers_after_ready {
            let (gw_index, surface_id) = self.target(target_name);
            harness
                .gw(gw_index)
                .mock(&surface_id)
                .unwrap_or_else(|| panic!("no Target backing surface '{surface_id}' on gateway {gw_index}"))
                .set_response(answer.clone())
                .await;
        }

        for (gw_index, surface_id) in &self
            .topology
            .fabric_delegated_credentials
        {
            harness
                .set_fabric_delegated_credentials(*gw_index, surface_id, true)
                .await
                .expect("opt the fabric route into delegated credentials");
        }

        for transit_point in &self
            .topology
            .transit_point_trust_checks
        {
            add_target_trust_check(&harness, self.transit_point_link(transit_point), transit_point).await;
        }

        for gw_index in 1..=count {
            let did = harness
                .self_gateway_did(gw_index)
                .await
                .unwrap_or_else(|error| panic!("setup failed: {error:#}"));
            self.self_gateway_dids
                .insert(gw_index, did);
        }

        self.harness = Some(harness);
    }

    /// The Self gateway DID of gateway `gw_index`, recorded when the topology started.
    pub fn self_gateway_did(
        &self,
        gw_index: usize,
    ) -> &str {
        self.self_gateway_dids
            .get(&gw_index)
            .unwrap_or_else(|| {
                panic!("no Self gateway DID recorded for gateway {gw_index}; the topology must start first")
            })
    }

    async fn exchange_caller_identity_tokens(
        &mut self,
        harness: &MultiGatewayHarness,
    ) {
        for caller in &self.topology.mcp_callers {
            let route = self.consent_route(caller.gw_index);
            let identity_token = self
                .oauth_providers
                .get(&caller.provider)
                .unwrap_or_else(|| panic!("unknown identity provider '{}'", caller.provider))
                .identity_token(&caller.name);
            let token = exchange_identity_token(
                harness
                    .gw(caller.gw_index)
                    .port,
                &identity_token,
                &route,
            )
            .await
            .unwrap_or_else(|error| panic!("caller '{}' token exchange failed: {error:#}", caller.name));
            self.caller_access_tokens
                .insert(caller.name.clone(), token);
        }
    }

    /// The route of the one surface on `gw_index` whose callers present MCP
    /// access tokens.
    fn consent_route(
        &self,
        gw_index: usize,
    ) -> String {
        let mut surfaces = self
            .topology
            .plans
            .get(&gw_index)
            .into_iter()
            .flat_map(|plan| plan.surfaces.iter())
            .filter(|surface| {
                surface
                    .delegated_credentials
                    .is_some()
            });
        let surface = surfaces
            .next()
            .unwrap_or_else(|| panic!("gateway {gw_index} has no surface with delegated credentials"));
        assert!(surfaces.next().is_none(), "gateway {gw_index} has more than one surface with delegated credentials");
        surface.route.clone()
    }

    pub fn caller_access_token(
        &self,
        caller: &str,
    ) -> &str {
        self.caller_access_tokens
            .get(caller)
            .unwrap_or_else(|| panic!("caller '{caller}' holds no MCP access token"))
    }

    async fn wait_for_fabric_routes(
        &self,
        harness: &MultiGatewayHarness,
        stage: FabricRouteProbeStage,
    ) {
        for link in &self.topology.fabric_links {
            if let Some(mut probe) = fabric_route_probe(&self.topology, link, stage) {
                if self
                    .surface_spec(link.from_gw, &link.from_surface)
                    .delegated_credentials
                    .is_some()
                {
                    let token = self
                        .topology
                        .mcp_callers
                        .iter()
                        .find(|caller| caller.gw_index == link.from_gw)
                        .map(|caller| self.caller_access_token(&caller.name))
                        .unwrap_or_else(|| panic!("no caller holds an MCP access token for gateway {}", link.from_gw));
                    probe
                        .extra_headers
                        .push(("authorization".to_string(), format!("Bearer {token}")));
                }
                harness
                    .wait_for_fabric_route_ready(&probe)
                    .await
                    .unwrap_or_else(|error| panic!("fabric link was not ready before scenario action: {error:#}"));
            }
        }
    }

    /// Resolve a friendly surface name to `(gw_index, surface_id)`.
    pub fn surface(
        &self,
        name: &str,
    ) -> (usize, String) {
        self.topology
            .surface_names
            .get(name)
            .cloned()
            .unwrap_or_else(|| panic!("unknown surface '{name}'"))
    }

    /// Resolve a friendly target collaborator name to its backing `(gw_index, surface_id)`.
    pub fn target(
        &self,
        name: &str,
    ) -> (usize, String) {
        let binding = self
            .topology
            .actors
            .target_surface_binding(name);
        (binding.gateway_index, binding.surface_id.clone())
    }

    pub fn harness(&self) -> &MultiGatewayHarness {
        self.harness
            .as_ref()
            .expect("harness not started; an action step must call G2gWorld::start first")
    }

    pub fn harness_mut(&mut self) -> &mut MultiGatewayHarness {
        self.harness
            .as_mut()
            .expect("harness not started; an action step must call G2gWorld::start first")
    }

    /// Every Transit Point link, over Fabric or direct.
    fn transit_point_links(&self) -> impl Iterator<Item = &TransitPointLink> {
        self.topology
            .transit_point_fabric_links
            .iter()
            .chain(
                self.topology
                    .transit_point_direct_links
                    .iter(),
            )
    }

    /// The link declared for a Transit Point alias.
    pub fn transit_point_link(
        &self,
        transit_point: &str,
    ) -> &TransitPointLink {
        self.transit_point_links()
            .find(|link| link.transit_point == transit_point)
            .unwrap_or_else(|| panic!("Transit Point '{transit_point}' is not configured"))
    }

    /// The Transit Point a managed agent's surface calls out through.
    pub fn transit_point_of_managed_agent(
        &self,
        agent_name: &str,
    ) -> &TransitPointLink {
        let (gw_index, surface_id) = self.target(agent_name);
        self.transit_point_links()
            .find(|link| link.from_gw == gw_index && link.from_surface == surface_id)
            .unwrap_or_else(|| panic!("managed agent '{agent_name}' has no Transit Point"))
    }

    pub fn surface_spec(
        &self,
        gw_index: usize,
        surface_id: &str,
    ) -> &SurfaceSpec {
        surface_spec(&self.topology, gw_index, surface_id)
    }

    /// Poll gateway `from_gw`'s Remote record for gateway `to_gw` until its
    /// `issuer_did` is `Some` or `timeout` elapses; returns the last record
    /// read either way. Issuer reconciliation runs in the background after a
    /// listener registers, so a fresh record may be populated a moment later.
    pub async fn wait_for_recorded_issuer_did(
        &self,
        from_gw: usize,
        to_gw: usize,
        timeout: std::time::Duration,
    ) -> GatewayRecord {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let record = self
                .harness()
                .remote_gateway_record(from_gw, to_gw)
                .await
                .unwrap_or_else(|error| panic!("{error:#}"));
            if record.issuer_did.is_some() || tokio::time::Instant::now() >= deadline {
                return record;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }

    /// The traffic of the agent of surface `surface_name`, as its gateway's operator reads it
    /// through `GET /v1/agents` and `GET /v1/agents/{id}`.
    pub async fn agent_traffic_of_surface(
        &self,
        surface_name: &str,
    ) -> AgentTraffic {
        let (gw_index, surface_id) = self.surface(surface_name);
        let operator = AdminApiClient::new(
            self.harness()
                .gw(gw_index)
                .port,
            G2G_TEST_AUTH_TOKEN,
            "g2g-bdd-operator",
        );
        operator
            .bootstrap_test_session()
            .await
            .unwrap_or_else(|error| panic!("the operator of gateway {gw_index} must sign in: {error:#}"));
        let listed = operator
            .send_recorded_json::<Value>(reqwest::Method::GET, AGENTS_PATH, None)
            .await
            .unwrap_or_else(|error| panic!("listing the agents of gateway {gw_index}: {error:#}"));
        assert_eq!(listed.status, 200, "listing the agents of gateway {gw_index}: {}", listed.body);
        let agent_id = agent_of_surface(&listed.body, &surface_id).unwrap_or_else(|| {
            panic!("gateway {gw_index}'s agents list has no agent of surface '{surface_id}': {}", listed.body)
        });
        let read = operator
            .send_recorded_json::<Value>(reqwest::Method::GET, &format!("{AGENTS_PATH}/{agent_id}"), None)
            .await
            .unwrap_or_else(|error| panic!("reading agent {agent_id} of gateway {gw_index}: {error:#}"));
        assert_eq!(read.status, 200, "reading agent {agent_id} of gateway {gw_index}: {}", read.body);
        let count = |field: &str| {
            read.body["traffic"][field]
                .as_u64()
                .unwrap_or_else(|| panic!("agent {agent_id} has no traffic.{field}: {}", read.body))
        };
        AgentTraffic {
            total_requests: count("total_requests"),
            failed: count("failed"),
        }
    }

    /// The agent's traffic once two reads [`TRAFFIC_SETTLE`] apart agree, since metrics are
    /// recorded after the request that produced them.
    pub async fn settled_agent_traffic_of_surface(
        &self,
        surface_name: &str,
    ) -> AgentTraffic {
        let deadline = tokio::time::Instant::now() + TRAFFIC_TIMEOUT;
        let mut previous = self
            .agent_traffic_of_surface(surface_name)
            .await;
        loop {
            tokio::time::sleep(TRAFFIC_SETTLE).await;
            let current = self
                .agent_traffic_of_surface(surface_name)
                .await;
            if current == previous || tokio::time::Instant::now() >= deadline {
                return current;
            }
            previous = current;
        }
    }

    pub async fn remember_fabric_baselines(&mut self) {
        let Some(harness) = self.harness.as_ref() else {
            self.fabric_forward_baseline
                .clear();
            self.surface_metrics_baseline
                .clear();
            return;
        };
        let mut metrics = HashMap::new();
        for (gateway_index, surface_id) in self
            .topology
            .surface_names
            .values()
        {
            if let Ok(totals) = harness
                .gw(*gateway_index)
                .admin
                .surface_metric_totals(surface_id)
                .await
            {
                metrics.insert((*gateway_index, surface_id.clone()), totals);
            }
        }
        self.surface_metrics_baseline = metrics;
        let mut counts = HashMap::new();
        for gateway_index in 1..=self
            .topology
            .gateway_count
            .max(1)
        {
            let count = harness
                .fabric_forward_request_count(gateway_index)
                .await
                .map_err(|error| format!("{error:#}"));
            counts.insert(gateway_index, count);
        }
        self.fabric_forward_baseline = counts;
    }

    pub fn expects_allow_only_denial(
        &self,
        gw_index: usize,
        surface_id: &str,
    ) -> bool {
        self.topology
            .fabric_links
            .iter()
            .find(|link| link.from_gw == gw_index && link.from_surface == surface_id)
            .and_then(|link| {
                self.topology
                    .gateway_allow_only
                    .get(&link.to_gw)
                    .map(|allowed_from| *allowed_from != link.from_gw)
            })
            .unwrap_or(false)
    }
}

/// The id of the agent in an agents list whose surfaces include `surface_id`.
fn agent_of_surface<'a>(
    body: &'a Value,
    surface_id: &str,
) -> Option<&'a str> {
    body["agents"]
        .as_array()?
        .iter()
        .find(|agent| {
            agent["surfaces"]
                .as_array()
                .is_some_and(|surfaces| {
                    surfaces
                        .iter()
                        .any(|surface| surface["surface_id"] == surface_id)
                })
        })?["id"]
        .as_str()
}

/// Adds `issuer_did` to the issuers `gw_index` trusts on its connection with
/// `connection_gw`.
pub async fn trust_issuer_on_connection(
    harness: &MultiGatewayHarness,
    gw_index: usize,
    issuer_did: &str,
    connection_gw: usize,
) {
    let remote_id = harness
        .remote_id(gw_index, connection_gw)
        .unwrap_or_else(|| panic!("gateway {gw_index} holds no Remote record for gateway {connection_gw}"))
        .to_string();
    let updated = harness
        .gw(gw_index)
        .admin
        .add_trusted_issuer_did(&remote_id, issuer_did)
        .await
        .unwrap_or_else(|error| {
            panic!("trust {issuer_did} on gateway {gw_index}'s connection with gateway {connection_gw}: {error:#}")
        });
    assert!(
        updated
            .trusted_issuer_dids
            .iter()
            .any(|trusted| trusted == issuer_did),
        "gateway {gw_index}'s record for gateway {connection_gw} should list {issuer_did} as a trusted issuer, got {:?}",
        updated.trusted_issuer_dids
    );
}

/// Gives a Transit Point a target-leg Trust Check naming a trust registry stored
/// through the admin API. The registry never connects, so only the stages before
/// its query run. The partner's managed agent then forgets the requests it has
/// served, so a later agent card fetch is the Trust Check's own.
async fn add_target_trust_check(
    harness: &MultiGatewayHarness,
    link: &TransitPointLink,
    transit_point: &str,
) {
    let admin = &harness.gw(link.from_gw).admin;
    let registry_name = format!("{}-{transit_point}-registry", link.from_surface);
    let created = admin
        .create_trust_registry(&registry_name, "Unconnected registry", "http://127.0.0.1:1/unreachable")
        .await;
    let registry_id = admin
        .list_trust_registries()
        .await
        .unwrap_or_else(|error| panic!("{error:#}"))
        .into_iter()
        .find(|registry| registry.name == registry_name)
        .unwrap_or_else(|| panic!("trust registry '{registry_name}' was not stored: {created:?}"))
        .id;
    harness
        .update_transit_point(link.from_gw, &link.from_surface, transit_point, |surface, index| {
            surface["trust_check_split"] = serde_json::json!(true);
            surface["transit"]["points"][index]["trust_check_list"] = serde_json::json!([{
                "id": format!("{transit_point}-recognition"),
                "trust_registry_id": registry_id,
                "query_type": "recognition",
                "query": { "authority_id": "did:example:authority", "entity_id": "{{ target.did }}" }
            }]);
        })
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    harness
        .gw(link.to_gw)
        .mock(&link.to_surface)
        .unwrap_or_else(|| panic!("no managed agent backing surface '{}' on gateway {}", link.to_surface, link.to_gw))
        .clear_requests()
        .await;
}
