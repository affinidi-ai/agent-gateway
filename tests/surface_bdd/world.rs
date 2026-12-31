use std::collections::HashMap;

use crate::bdd_support::admin_client::AdminApiClient;
use cucumber::World;

pub use crate::bdd_support::admin_client::RecordedResponse;

use crate::bdd_support::actors::{
    ActorRegistry, PRIMARY_COLLABORATOR_KEY, RuntimeRegistry, SECONDARY_COLLABORATOR_KEY, TargetActorKind,
};
use crate::bdd_support::config::api_keys::UnreadableKeyFolders;
use crate::bdd_support::dashboard_socket::DashboardSocket;
use crate::bdd_support::gateway_process::GatewayProcess;
use crate::bdd_support::jwt::JwksServer;
use crate::bdd_support::mock_server::{MockResponse, MockServer, MockTls, ReceivedRequest, TestCertificateAuthority};
use crate::bdd_support::oidc::OidcProvider;
use crate::bdd_support::passkey::SoftPasskey;
use crate::bdd_support::presentation_signer::PresentationSigner;
use crate::bdd_support::redis_stream::RedisStreamStandIn;
use crate::bdd_support::temp::TempDirGuard;

/// A passkey sign-in the gateway issued a challenge for.
#[derive(Debug, Clone)]
pub struct StartedSignIn {
    pub username: String,
    pub challenge_id: String,
    pub request_options: serde_json::Value,
}

pub use crate::bdd_support::config::single_surface_fixture::{
    ApiKeyProviderSourceAuthConfig, ApiKeySourceAuthConfig, CallerKeyFixture, CredentialProviderKind,
    DelegatedCredentialInjection, DidAuthSourceAuthConfig, JwtSourceAuthConfig, RequestPolicyFixture,
    SurfaceConfigBuilder, SurfaceCredentialDelegationConfig, SurfaceCustomMetadataConfig, SurfaceSourceAuthConfig,
    SurfaceTargetAuthConfig, SurfaceTransitPointConfig, TransitPointHeaderMetadataMappingRow,
    TransitPointManagedIdentityConfig,
};

use tempfile::TempDir;

/// The collaborator key of the server a surface mirrors its requests to.
pub const MIRROR_COLLABORATOR_KEY: &str = "mirror";

#[derive(Debug, Clone, Default)]
pub struct TargetObservations {
    pub requests: Vec<ReceivedRequest>,
}

impl TargetObservations {
    pub(crate) fn from_requests(requests: Vec<ReceivedRequest>) -> Self {
        Self { requests }
    }
}

#[derive(Debug, Clone)]
pub struct ObservedTarget {
    pub configured_response: MockResponse,
    pub observations: Option<TargetObservations>,
    pub unreachable: bool,
}

impl ObservedTarget {
    pub(crate) fn with_response(response: impl Into<MockResponse>) -> Self {
        Self {
            configured_response: response.into(),
            observations: None,
            unreachable: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MockCollaborator {
    pub name: String,
    pub kind: Option<TargetActorKind>,
    pub target: ObservedTarget,
}

impl MockCollaborator {
    pub(crate) fn new(
        name: &str,
        kind: Option<TargetActorKind>,
        response: impl Into<MockResponse>,
    ) -> Self {
        Self {
            name: name.to_string(),
            kind,
            target: ObservedTarget::with_response(response),
        }
    }
}

pub fn get_default_temp_dir() -> TempDir {
    let mut builder = tempfile::Builder::default();
    //get prefix from env variable or use default
    let prefix = std::env::var("BDD_TEMP_DIR_PREFIX").unwrap_or_else(|_| "bdd-test-".to_string());
    builder.prefix(&prefix);

    let temp_dir_root = std::env::var("BDD_TEMP_DIR_ROOT");
    if let Ok(temp_dir_root) = temp_dir_root {
        std::fs::create_dir_all(&temp_dir_root).expect("Temporary directory root should be created");
        builder
            .tempdir_in(temp_dir_root)
            .expect("Temporary directory should be created in BDD_TEMP_DIR_ROOT")
    } else {
        builder
            .tempdir()
            .expect("Temporary directory should be created")
    }
}

#[derive(Debug, World)]
#[world(init = Self::new)]
pub struct SurfaceWorld {
    pub actors: ActorRegistry,
    pub collaborators: HashMap<String, MockCollaborator>,
    /// A second gateway process on the same storage, and the operator's session on it.
    pub other_node: Option<(GatewayProcess, AdminApiClient)>,
    pub infra: Option<ScenarioInfra>,
    pub surface_config: SurfaceConfigBuilder,
    pub sent_body: Option<serde_json::Value>,
    pub sent_headers: Vec<(String, String)>,
    pub caller_response: Option<RecordedResponse>,
    pub admin_client: Option<AdminApiClient>,
    pub created_surface_id: Option<String>,
    pub surface_under_test_id: Option<String>,
    /// Trust agent connection ids the gateway assigned, by the name a scenario gave them.
    pub trust_agent_connections: HashMap<String, String>,
    /// Issuer ids the gateway assigned, by the name a scenario gave them.
    pub issuers: HashMap<String, String>,
    /// The id the gateway assigned the trust registry a scenario added.
    pub trust_registry_id: Option<String>,
    /// Mediator ids the gateway assigned, by the name a scenario gave them.
    pub mediators: HashMap<String, String>,
    /// Remote gateways stored by name, with the id the gateway assigned each.
    pub remote_gateways: HashMap<String, String>,
    /// Remote gateways, each with one Connection Point, written to storage before the gateway
    /// starts.
    pub seeded_remote_gateways: Vec<crate::steps::remote_gateway_seed::SeededRemoteGateway>,
    /// The self gateway's id, once the operator has found it in the gateway list.
    pub self_gateway_id: Option<String>,
    /// Another gateway's OOB invitation, served from this machine; its origin joins
    /// the gateway's egress allow-list when the gateway starts.
    pub served_invitation: Option<crate::bdd_support::oob_invitation::ServedInvitation>,
    /// The mock trust agent a scenario about the control key rotation configures the gateway against.
    pub trust_agent: Option<crate::bdd_support::trust_agent::MockTrustAgent>,
    pub custom_trust_agent: Option<crate::bdd_support::custom_trust_agent::CustomTrustAgent>,
    pub signing_trust_agent: Option<crate::bdd_support::signing_trust_agent::SigningTrustAgent>,
    pub admin_response: Option<RecordedResponse>,
    /// The delegation audit trail as last read through the admin API.
    pub delegation_audit_trail: Option<RecordedResponse>,
    pub surface_lookup_response: Option<RecordedResponse>,
    pub collected_dids: Vec<String>,
    pub caller_claims: HashMap<String, serde_json::Map<String, serde_json::Value>>,
    pub sts_client_secrets: HashMap<String, String>,
    pub sts_assertions: HashMap<String, String>,
    pub sts_id_jags: HashMap<String, String>,
    pub sts_issued_tokens: HashMap<String, String>,
    pub gateway_issuer_did: Option<String>,
    pub operator_roles: HashMap<String, String>,
    pub operator_clients: HashMap<String, AdminApiClient>,
    /// Each operator's open dashboard WebSocket, by operator.
    pub dashboard_sockets: HashMap<String, DashboardSocket>,
    /// The answer each operator got to its last request to listen to policy input.
    pub dashboard_listen_answers: HashMap<String, serde_json::Value>,
    /// System feature flags a step set before the gateway started, set through the admin API
    /// once the admin session opens.
    pub pending_feature_flags: Vec<(String, bool)>,
    pub human_clients: HashMap<String, Vec<AdminApiClient>>,
    pub terms_enabled: bool,
    pub affinidi_cache_seeded: bool,
    pub gateway_did_without_assertion_multikey: bool,
    pub agent_did_seed: Option<crate::steps::agent_did::AgentDidSeed>,
    pub seeded_agent_did: Option<String>,
    pub agent_did_log: Option<String>,
    pub affinidi_well_available: bool,
    pub affinidi_terms_manifest: serde_json::Value,
    pub caller_did: Option<String>,
    /// The caller of a DID Auth surface: its key, challenge and session.
    pub did_auth_caller: Option<crate::steps::did_auth::DidAuthCaller>,
    pub external_agent_card_did: Option<String>,
    pub derived_identity_schema: Option<serde_json::Value>,
    pub captured_mcp_identity_schema: Option<serde_json::Value>,
    pub sse_endpoint_path: Option<String>,
    pub sse_responses: Vec<serde_json::Value>,
    /// A Legacy SSE session a caller opened and later steps read from.
    pub legacy_sse_session: Option<crate::bdd_support::sse_client::OpenLegacySseSession>,
    /// The bearer token the Legacy SSE session was opened with.
    pub legacy_sse_token: Option<String>,
    /// The JSON-RPC response to an MCP tool call sent without the Target credential, kept for
    /// comparison with the same call sent with it.
    pub mcp_tool_response_without_target_credential: Option<serde_json::Value>,
    /// Collaborators a step said are reached over plain http; the gateway start checks the
    /// URL it writes for each.
    pub plain_http_collaborators: Vec<String>,
    /// A modern MCP response read incrementally by later steps.
    pub mcp_stream: Option<reqwest::Response>,
    pub mcp_stream_buffer: String,
    /// The first message the caller read from a streamed modern MCP response.
    pub mcp_stream_progress: Option<serde_json::Value>,
    /// Whether that first message arrived while the MCP server was still running the tool.
    pub mcp_progress_before_completion: bool,
    pub mcp_stream_closed_after_final: bool,
    /// The events a caller read from an A2A event stream.
    pub a2a_stream_events: Vec<serde_json::Value>,
    /// Whether that A2A event stream ended cleanly.
    pub a2a_stream_ended: bool,
    /// The query of the last OAuth callback sent with a gateway-issued state.
    pub oauth_callback_query: Option<String>,
    /// The binding cookie the consent start POST set for that callback.
    pub oauth_binding_cookie: Option<String>,
    /// The state the vendor got after the caller confirmed the consent start page.
    pub oauth_confirmed_state: Option<String>,
    /// Where the identity provider sends the caller back to the gateway after they signed in.
    pub consent_confirmation_callback: Option<String>,
    /// The transit token the managed agent sends on its Transit Point calls.
    pub transit_token: Option<String>,
    /// The ids of the credential providers the operator created, by `provider_id` slug.
    pub credential_provider_ids: HashMap<String, String>,
    /// The id of the credential provider each tenant owns, by tenant.
    pub tenant_credential_provider_ids: HashMap<String, String>,
    /// The policy version each tenant's recorded policy decision ran, by tenant.
    pub tenant_policy_versions: HashMap<String, u32>,
    /// A surface the operator is about to save through the admin API.
    pub surface_draft: Option<serde_json::Value>,
    /// A client presenting the personal access token an operator minted in the scenario.
    pub personal_access_token_client: Option<reqwest::Client>,
    /// The id of the surface's agent, as the operator's agents list names it.
    pub surface_agent_id: Option<String>,
    /// API keys the scenario created, by scenario name: the owning surface id and the key id.
    pub api_keys: HashMap<String, (String, String)>,
    /// The Redis stream an integration delivers sign-in events to.
    pub sign_in_stream: Option<RedisStreamStandIn>,
    /// The OpenID provider dashboard users sign in at.
    pub dashboard_op: Option<crate::bdd_support::dashboard_op::DashboardOp>,
    /// The dashboard session each human user's OpenID Connect or SAML sign-in handed over, by
    /// username.
    pub dashboard_sessions: HashMap<String, String>,
    /// The caller that signs the presentations the scenario sends.
    pub presentation_signer: Option<PresentationSigner>,
    /// The presentation the Given step that sends one has the gateway accept, kept so it can be
    /// sent again.
    pub sent_presentation: Option<serde_json::Value>,
    /// The passkeys console users registered in the scenario, by username.
    pub passkeys: HashMap<String, SoftPasskey>,
    /// The passkey sign-in started last and not yet finished.
    pub started_sign_in: Option<StartedSignIn>,
    /// The `allowCredentials` of each passkey sign-in challenge the scenario started, in order.
    pub sign_in_challenge_credentials: Vec<Vec<serde_json::Value>>,
    /// A passkey the scenario registered for a username that already had an account.
    pub other_passkey: Option<SoftPasskey>,
    /// How long the last passkey registration finish took to be answered.
    pub registration_answer_time: Option<std::time::Duration>,
    /// How long the last request carrying a caller presentation took to be answered.
    pub presentation_answer_time: Option<std::time::Duration>,
    /// The event payload a sign-in step last found on the Redis stream.
    pub sign_in_event: Option<serde_json::Value>,
    /// The payload with Agent Watch's record content a sign-in step last found on the stream.
    pub sign_in_record: Option<serde_json::Value>,
    /// Client certificates the scenario stored through the admin API, by scenario name: the
    /// stored certificate id.
    pub client_certificates: HashMap<String, String>,
    /// Every certificate answer of the admin API in the scenario, with the method that got it.
    pub certificate_answers: Vec<(String, serde_json::Value)>,
    /// Certificates the scenario generated, with their keys, by scenario name.
    pub tls_certificates: HashMap<String, MockTls>,
    /// The certificate the managed agent serves https with, when it does.
    pub managed_agent_tls: Option<MockTls>,
    /// The A2A message metadata and extensions each managed agent's request through a Transit
    /// Point presented to its destination, by managed agent.
    pub presented_identity_extensions: HashMap<String, serde_json::Value>,
    /// The presented identity extension the next Transit Point request carries a copy of, sent
    /// by whoever calls.
    pub copied_identity_extension: Option<serde_json::Value>,
    /// The CA that issues the client certificates Transit Point callers present.
    pub client_certificate_ca: Option<TestCertificateAuthority>,
    /// The certificate the outbound listener serves https with, when it does.
    pub outbound_listener_tls: Option<MockTls>,
    pub temp_dir: TempDir,
    pub debug: bool,
    pub runtimes: RuntimeRegistry,
}

impl SurfaceWorld {
    pub(crate) fn new() -> Self {
        let default_response = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": "ok"});
        let is_debug = std::env::var("DEBUG")
            .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
            .unwrap_or(false);

        Self {
            actors: ActorRegistry::default(),
            collaborators: default_collaborators(default_response.clone()),
            other_node: None,
            infra: None,
            surface_config: SurfaceConfigBuilder::default(),
            sent_body: None,
            sent_headers: Vec::new(),
            caller_response: None,
            admin_client: None,
            created_surface_id: None,
            surface_under_test_id: None,
            trust_agent_connections: HashMap::new(),
            issuers: HashMap::new(),
            trust_registry_id: None,
            mediators: HashMap::new(),
            remote_gateways: HashMap::new(),
            seeded_remote_gateways: Vec::new(),
            self_gateway_id: None,
            served_invitation: None,
            trust_agent: None,
            custom_trust_agent: None,
            signing_trust_agent: None,
            admin_response: None,
            delegation_audit_trail: None,
            surface_lookup_response: None,
            collected_dids: Vec::new(),
            caller_claims: HashMap::new(),
            sts_client_secrets: HashMap::new(),
            sts_assertions: HashMap::new(),
            sts_id_jags: HashMap::new(),
            sts_issued_tokens: HashMap::new(),
            gateway_issuer_did: None,
            operator_roles: HashMap::new(),
            operator_clients: HashMap::new(),
            dashboard_sockets: HashMap::new(),
            dashboard_listen_answers: HashMap::new(),
            pending_feature_flags: Vec::new(),
            human_clients: HashMap::new(),
            terms_enabled: false,
            affinidi_cache_seeded: false,
            gateway_did_without_assertion_multikey: false,
            agent_did_seed: None,
            seeded_agent_did: None,
            agent_did_log: None,
            affinidi_well_available: true,
            affinidi_terms_manifest: serde_json::json!({
                "schema_version": 1,
                "publication_sequence": 1,
                "document_id": "affinidi-terms",
                "version_id": "affinidi:3.2",
                "version": "3.2",
                "title": "Affinidi Terms and Conditions",
                "url": "https://www.affinidi.com/files/Affinidi_Terms_and_Conditions.pdf",
                "requires_reconsent": true,
                "published_at": "2026-08-31T13:24:23Z"
            }),
            caller_did: None,
            did_auth_caller: None,
            external_agent_card_did: None,
            derived_identity_schema: None,
            captured_mcp_identity_schema: None,
            sse_endpoint_path: None,
            sse_responses: Vec::new(),
            legacy_sse_session: None,
            legacy_sse_token: None,
            mcp_tool_response_without_target_credential: None,
            plain_http_collaborators: Vec::new(),
            mcp_stream: None,
            mcp_stream_buffer: String::new(),
            mcp_stream_progress: None,
            mcp_progress_before_completion: false,
            mcp_stream_closed_after_final: false,
            a2a_stream_events: Vec::new(),
            a2a_stream_ended: false,
            oauth_callback_query: None,
            oauth_binding_cookie: None,
            oauth_confirmed_state: None,
            consent_confirmation_callback: None,
            transit_token: None,
            credential_provider_ids: HashMap::new(),
            tenant_credential_provider_ids: HashMap::new(),
            tenant_policy_versions: HashMap::new(),
            surface_draft: None,
            personal_access_token_client: None,
            surface_agent_id: None,
            api_keys: HashMap::new(),
            sign_in_stream: None,
            dashboard_op: None,
            dashboard_sessions: HashMap::new(),
            presentation_signer: None,
            sent_presentation: None,
            passkeys: HashMap::new(),
            started_sign_in: None,
            sign_in_challenge_credentials: Vec::new(),
            other_passkey: None,
            registration_answer_time: None,
            presentation_answer_time: None,
            sign_in_event: None,
            sign_in_record: None,
            client_certificates: HashMap::new(),
            certificate_answers: Vec::new(),
            tls_certificates: HashMap::new(),
            managed_agent_tls: None,
            presented_identity_extensions: HashMap::new(),
            copied_identity_extension: None,
            client_certificate_ca: None,
            outbound_listener_tls: None,
            temp_dir: get_default_temp_dir(),
            debug: is_debug,
            runtimes: RuntimeRegistry::default(),
        }
    }

    pub(crate) fn set_primary_target_response(
        &mut self,
        response: impl Into<MockResponse>,
    ) {
        let response = response.into();
        self.collaborator_mut(PRIMARY_COLLABORATOR_KEY)
            .target
            .configured_response = response;
    }

    pub(crate) fn set_secondary_target_response(
        &mut self,
        response: impl Into<MockResponse>,
    ) {
        let response = response.into();
        let (name, kind) = self
            .collaborators
            .get(SECONDARY_COLLABORATOR_KEY)
            .map(|collaborator| (collaborator.name.clone(), collaborator.kind))
            .unwrap_or_else(|| ("alternate target".to_string(), None));
        self.collaborators
            .insert(SECONDARY_COLLABORATOR_KEY.to_string(), MockCollaborator::new(&name, kind, response));
    }

    pub(crate) fn register_primary_collaborator(
        &mut self,
        name: &str,
        kind: TargetActorKind,
    ) {
        self.register_collaborator(PRIMARY_COLLABORATOR_KEY, name, kind);
    }

    pub(crate) fn register_secondary_collaborator(
        &mut self,
        name: &str,
        kind: TargetActorKind,
    ) {
        self.register_collaborator(SECONDARY_COLLABORATOR_KEY, name, kind);
    }

    pub(crate) fn collaborator_target(
        &self,
        key: &str,
    ) -> &ObservedTarget {
        &self.collaborator(key).target
    }

    pub(crate) fn mark_target_unreachable(
        &mut self,
        actor_name: &str,
    ) {
        let key = self
            .actors
            .target_collaborator_key(actor_name)
            .to_string();
        self.collaborator_mut(&key)
            .target
            .unreachable = true;
    }

    pub(crate) fn target_is_unreachable(
        &self,
        key: &str,
    ) -> bool {
        self.collaborators
            .get(key)
            .map(|collaborator| {
                collaborator
                    .target
                    .unreachable
            })
            .unwrap_or(false)
    }

    pub(crate) fn transit_point_collaborator_key(
        &self,
        alias: &str,
    ) -> &str {
        let destination = self
            .actors
            .transit_point(alias)
            .and_then(|transit_point| {
                transit_point
                    .target_binding
                    .as_deref()
            })
            .unwrap_or_else(|| panic!("Transit Point '{alias}' has no destination"));
        self.actors
            .target_collaborator_key(destination)
    }

    pub(crate) fn mock_for_target(
        &self,
        actor_name: &str,
    ) -> &MockServer {
        let collaborator_key = self
            .actors
            .target_collaborator_key(actor_name);
        let infra = self
            .infra
            .as_ref()
            .expect("scenario infra must exist before configuring a target mock");
        match collaborator_key {
            key if key == PRIMARY_COLLABORATOR_KEY => &infra.mock,
            key if key == SECONDARY_COLLABORATOR_KEY => infra
                .replacement_mock
                .as_ref()
                .expect("replacement mock must exist before configuring a secondary target"),
            other => infra
                .transit_point_mocks
                .get(other)
                .unwrap_or_else(|| {
                    panic!("no mock server registered for collaborator key '{}' (actor '{}')", other, actor_name)
                }),
        }
    }

    pub(crate) fn record_primary_observations(
        &mut self,
        observations: TargetObservations,
    ) {
        self.collaborator_mut(PRIMARY_COLLABORATOR_KEY)
            .target
            .observations = Some(observations);
    }

    pub(crate) fn record_observations(
        &mut self,
        key: &str,
        observations: TargetObservations,
    ) {
        self.collaborator_mut(key)
            .target
            .observations = Some(observations);
    }

    pub(crate) fn record_secondary_observations(
        &mut self,
        observations: Option<TargetObservations>,
    ) {
        if !self
            .collaborators
            .contains_key(SECONDARY_COLLABORATOR_KEY)
        {
            self.collaborators.insert(
                SECONDARY_COLLABORATOR_KEY.to_string(),
                MockCollaborator::new("secondary", None, serde_json::json!({"ok": true})),
            );
        }
        if let Some(collaborator) = self
            .collaborators
            .get_mut(SECONDARY_COLLABORATOR_KEY)
        {
            collaborator
                .target
                .observations = observations;
        }
    }

    pub(crate) fn register_collaborator(
        &mut self,
        key: &str,
        name: &str,
        kind: TargetActorKind,
    ) {
        let collaborator = self.collaborator_mut(key);
        collaborator.name = name.to_string();
        collaborator.kind = Some(kind);
    }

    pub(crate) fn collaborator(
        &self,
        key: &str,
    ) -> &MockCollaborator {
        self.collaborators
            .get(key)
            .unwrap_or_else(|| {
                panic!("unknown mock collaborator key '{}'; registered keys: {:?}", key, self.collaborator_keys())
            })
    }

    fn collaborator_mut(
        &mut self,
        key: &str,
    ) -> &mut MockCollaborator {
        if !self
            .collaborators
            .contains_key(key)
        {
            let response = self
                .collaborators
                .get(PRIMARY_COLLABORATOR_KEY)
                .expect("primary collaborator must exist")
                .target
                .configured_response
                .clone();
            self.collaborators
                .insert(key.to_string(), MockCollaborator::new(key, None, response));
        }
        self.collaborators
            .get_mut(key)
            .expect("mock collaborator should exist after insertion")
    }

    fn collaborator_keys(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self
            .collaborators
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    pub fn actors_mut(&mut self) -> &mut ActorRegistry {
        &mut self.actors
    }
}

pub(crate) fn mcp_identity_schema_with_field(
    field: &str,
    selected: bool,
) -> serde_json::Value {
    match field {
        "softwareInfo.name" => serde_json::json!({
            "type": "object",
            "properties": {
                "softwareInfo": {
                    "type": "object",
                    "properties": {
                        "name": {
                            "type": "string",
                            "x-identity": selected
                        }
                    }
                }
            }
        }),
        other => panic!("unsupported MCP identity schema field '{other}'"),
    }
}

pub(crate) fn select_identity_schema_field(
    schema: &mut serde_json::Value,
    field: &str,
) {
    match field {
        "softwareInfo.name" => {
            schema["properties"]["softwareInfo"]["properties"]["name"]["x-identity"] = serde_json::json!(true);
        }
        other => panic!("unsupported MCP identity schema field '{other}'"),
    }
}

pub(crate) fn identity_schema_has_field(
    schema: &serde_json::Value,
    field: &str,
) -> bool {
    match field {
        "softwareInfo.name" => schema
            .pointer("/properties/softwareInfo/properties/name")
            .is_some(),
        other => panic!("unsupported MCP identity schema field '{other}'"),
    }
}

fn default_collaborators(default_response: serde_json::Value) -> HashMap<String, MockCollaborator> {
    HashMap::from([(PRIMARY_COLLABORATOR_KEY.to_string(), MockCollaborator::new("target", None, default_response))])
}

pub struct ScenarioInfra {
    /// Dropped first, so the scenario's directory can be removed.
    pub _unreadable_key_folders: UnreadableKeyFolders,
    pub _temp_dir: TempDirGuard,
    pub gateway: GatewayProcess,
    pub mock: MockServer,
    pub replacement_mock: Option<MockServer>,
    /// The token endpoint of the Target's credential provider.
    pub target_token_endpoint: Option<MockServer>,
    /// Destinations of the second and later Transit Points, and the mirror server, by
    /// collaborator key.
    pub transit_point_mocks: HashMap<String, MockServer>,
    pub affinidi_well: Option<MockServer>,
    pub _jwks_server: Option<JwksServer>,
    /// The callers' identity provider, where a consent confirmation signs the person in.
    pub identity_provider: Option<OidcProvider>,
    pub gateway_port: u16,
    pub outbound_port: u16,
    /// How the gateway exited at startup, for a scenario whose gateway refuses to start.
    pub startup_exit: Option<std::process::ExitStatus>,
}

impl std::fmt::Debug for ScenarioInfra {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("ScenarioInfra")
            .field("gateway_port", &self.gateway_port)
            .field("outbound_port", &self.outbound_port)
            .finish()
    }
}

pub fn debug_line(
    world: &SurfaceWorld,
    message: &str,
) {
    if world.debug {
        eprintln!("[debug] {}", message);
    }
}
