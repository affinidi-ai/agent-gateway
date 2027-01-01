//! Message processing for different DIDComm message types

use hyper::Method;
use serde_json::Value;
use std::error::Error as StdError;
use std::ops::ControlFlow;
use std::sync::Arc;
use tokio::sync::OnceCell;
use tracing::{debug, error, info, instrument, warn};

use super::filesystem::ConnectionPointStore;
use super::messages::ReceivedMessage;
use crate::gateways::filesystem::GatewayStore;
use crate::messages::MessageType;
use crate::observability::loggable;
use crate::proxy::backend_identity::ProtectedAgentIdentity;
use crate::proxy::handler::TARGET_AUTH_FAILED;
use crate::proxy::protocol_router::join_endpoint_path;
use crate::surfaces::AgentSurfaceStore;
use crate::{channel_debug, channel_error, channel_info, channel_warn};

mod forward_refusal;
use forward_refusal::ForwardRefusal;
mod response_policy;
use response_policy::{
    FabricResponsePolicy, FabricResponseRequest, FabricToolsListGate, RefusedExchange, answers_with_public_agent_card,
};

/// Global metrics store for GW2 - set during initialization
static GLOBAL_METRICS_STORE: OnceCell<Arc<crate::metrics::MetricsStore>> = OnceCell::const_new();

/// Global WebSocket state for GW2 - set during initialization for payload capture broadcasting
static GLOBAL_WS_STATE: OnceCell<Arc<crate::server::WsState>> = OnceCell::const_new();

/// Global VC issuer for GW2 - separate identity space from GW1
static GLOBAL_VC_ISSUER: OnceCell<Arc<crate::identity::VCIssuer>> = OnceCell::const_new();

/// Global MCP proxy store for GW2 - for handling proxy:// backends
static GLOBAL_MCP_PROXY_STORE: OnceCell<Arc<crate::mcp_proxies::FileSystemMcpProxyStore>> = OnceCell::const_new();

/// Global A2A proxy store for GW2 - for handling a2a-proxy:// backends
static GLOBAL_A2A_PROXY_STORE: OnceCell<Arc<crate::a2a_proxies::FileSystemA2aProxyStore>> = OnceCell::const_new();

/// Global policy manager for GW2 - for handling rate limiting and policies
static GLOBAL_POLICY_MANAGER: OnceCell<Arc<crate::policies::SurfacePolicyManager>> = OnceCell::const_new();

/// Global task monitor for GW2 - for tracking bytes and throughput
static GLOBAL_TASK_MONITOR: OnceCell<Arc<crate::observability::TaskMonitor>> = OnceCell::const_new();

/// Global HTTP client for GW2 - for MCP proxy requests with policies
static GLOBAL_HTTP_CLIENT: OnceCell<reqwest::Client> = OnceCell::const_new();
static GLOBAL_FORWARD_TIMEOUT: OnceCell<std::time::Duration> = OnceCell::const_new();
/// Byte cap for a buffered Target response on a fabric forward (`a2a.max_body_size`).
static GLOBAL_MAX_RESPONSE_BYTES: OnceCell<usize> = OnceCell::const_new();

/// Global agent-surface store for GW2 — preferred over re-opening the
/// filesystem store on every fabric request. Provides O(1) surface lookup via
/// the underlying cached storage backend.
static GLOBAL_AGENT_SURFACE_STORE: OnceCell<Arc<dyn AgentSurfaceStore>> = OnceCell::const_new();

/// Global notification store for GW2 - for integration triggers
static GLOBAL_NOTIFICATION_STORE: OnceCell<Arc<crate::integrations::FileSystemNotificationStore>> =
    OnceCell::const_new();

/// Global transaction store for GW2 - for unified x402 lifecycle tracking
static GLOBAL_TRANSACTION_STORE: OnceCell<Arc<crate::x402::TransactionStore>> = OnceCell::const_new();

/// Global MPP transaction store for GW2 - for MPP payment audit trail
static GLOBAL_MPP_TRANSACTION_STORE: OnceCell<Arc<crate::mpp::MppTransactionStore>> = OnceCell::const_new();

/// Global trust registry listener manager for GW2 - for AAP-specific policy context building
static GLOBAL_TRUST_REGISTRY_LISTENER_MANAGER: OnceCell<Arc<crate::trust_registries::TrustRegistryListenerManager>> =
    OnceCell::const_new();

/// Global unified source authentication middleware for GW2.
static GLOBAL_SOURCE_AUTH_MIDDLEWARE: OnceCell<Arc<crate::source_auth::SourceAuthMiddleware>> = OnceCell::const_new();

static GLOBAL_MCP_AUTH_NETWORK: OnceCell<Arc<crate::config::NetworkConfig>> = OnceCell::const_new();

pub fn init_mcp_auth_network(network: Arc<crate::config::NetworkConfig>) {
    let _ = GLOBAL_MCP_AUTH_NETWORK.set(network);
}

/// Global gateway-level OPA policy manager for GW2 - for gateway-wide policy enforcement on fabric requests
static GLOBAL_GATEWAY_POLICY_MANAGER: OnceCell<Arc<crate::policies::GatewayPolicyManager>> = OnceCell::const_new();

/// Global appliance-wide (global) policy manager for GW2 - enforces the
/// appliance-wide gateway/surface policy sets on fabric requests.
static GLOBAL_APPLIANCE_POLICY_MANAGER: OnceCell<Arc<crate::policies::GlobalPolicyManager>> = OnceCell::const_new();

/// Global issuer store for GW2 - for trust registry validation lookups
static GLOBAL_ISSUER_STORE: OnceCell<Arc<dyn crate::issuers::IssuerStore>> = OnceCell::const_new();
static GLOBAL_AUTHORITY_STORE: OnceCell<Arc<dyn crate::authorities::AuthorityStore>> = OnceCell::const_new();

/// Global secrets store for GW2 - for target_auth and credential delegation secret resolution
static GLOBAL_SECRETS_STORE: OnceCell<Arc<dyn crate::secrets::SecretsStore>> = OnceCell::const_new();

/// Global credential provider store for GW2 - for outbound credential delegation
static GLOBAL_CREDENTIAL_PROVIDER_STORE: OnceCell<
    Arc<dyn crate::credential_providers::storage::CredentialProviderStorage>,
> = OnceCell::const_new();

/// Global delegation vault store for GW2 - for outbound credential delegation token lookup
static GLOBAL_DELEGATION_VAULT_STORE: OnceCell<Arc<dyn crate::delegation_vault::storage::DelegationVaultStorage>> =
    OnceCell::const_new();

/// Gateway base URL for GW2 — used to build OAuth authorization redirect URLs
static GLOBAL_GATEWAY_BASE_URL: OnceCell<String> = OnceCell::const_new();

/// Initialize the global metrics store for GW2
pub async fn init_metrics_store(metrics_store: Arc<crate::metrics::MetricsStore>) {
    let _ = GLOBAL_METRICS_STORE.set(metrics_store);
    info!("GW2: Global metrics store initialized");
}

/// Initialize the global WebSocket state for GW2
pub async fn init_ws_state(ws_state: Arc<crate::server::WsState>) {
    let _ = GLOBAL_WS_STATE.set(ws_state);
    info!("GW2: Global WebSocket state initialized for payload capture broadcasting");
}

/// Initialize the global VC issuer for GW2 (separate identity space)
pub async fn init_vc_issuer(
    vc_issuer: Arc<crate::identity::VCIssuer>,
    did_cache: Option<Arc<crate::gateways::did_cache::DIDCache>>,
) {
    // Set DID cache if available
    if let Some(cache) = did_cache {
        info!("GW2: Setting DID cache for VC issuer to enable cached DID resolution");
        vc_issuer
            .set_did_cache(cache)
            .await;
    } else {
        warn!("GW2: No DID cache provided - VP verification will use temporary resolver");
    }

    let _ = GLOBAL_VC_ISSUER.set(vc_issuer);
    info!("GW2: Global VC issuer initialized for agent identity tracking");
}

/// Get the global VC issuer, if initialized.
pub fn get_vc_issuer() -> Option<Arc<crate::identity::VCIssuer>> {
    GLOBAL_VC_ISSUER
        .get()
        .cloned()
}

/// Listener manager, used on the fabric-receive path to resolve the sending
/// peer's Remote gateway record and run the issuer exchange on demand.
static GLOBAL_LISTENER_MANAGER: OnceCell<Arc<super::ConnectionPointListenerManager>> = OnceCell::const_new();

/// Initialize the global listener manager for GW2
pub async fn init_listener_manager(listener_manager: Arc<super::ConnectionPointListenerManager>) {
    let _ = GLOBAL_LISTENER_MANAGER.set(listener_manager);
    info!("GW2: Global listener manager initialized for peer gateway resolution");
}

/// The listener manager, once the fabric is up.
pub fn get_listener_manager() -> Option<Arc<super::ConnectionPointListenerManager>> {
    GLOBAL_LISTENER_MANAGER
        .get()
        .cloned()
}

/// Initialize the global MCP proxy store for GW2
pub async fn init_mcp_proxy_store(mcp_proxy_store: Arc<crate::mcp_proxies::FileSystemMcpProxyStore>) {
    let _ = GLOBAL_MCP_PROXY_STORE.set(mcp_proxy_store);
    info!("GW2: Global MCP proxy store initialized");
}

/// The MCP proxy store, once initialized.
pub fn get_mcp_proxy_store() -> Option<Arc<crate::mcp_proxies::FileSystemMcpProxyStore>> {
    GLOBAL_MCP_PROXY_STORE
        .get()
        .cloned()
}

/// Initialize the global A2A proxy store for GW2
pub async fn init_a2a_proxy_store(a2a_proxy_store: Arc<crate::a2a_proxies::FileSystemA2aProxyStore>) {
    let _ = GLOBAL_A2A_PROXY_STORE.set(a2a_proxy_store);
    info!("GW2: Global A2A proxy store initialized");
}

/// Initialize the global policy manager for GW2
pub async fn init_policy_manager(policy_manager: Arc<crate::policies::SurfacePolicyManager>) {
    let _ = GLOBAL_POLICY_MANAGER.set(policy_manager);
    info!("GW2: Global policy manager initialized for rate limiting and policies");
}

/// Initialize the global task monitor for GW2
pub async fn init_task_monitor(task_monitor: Arc<crate::observability::TaskMonitor>) {
    let _ = GLOBAL_TASK_MONITOR.set(task_monitor);
    info!("GW2: Global task monitor initialized for bytes and throughput tracking");
}

/// Initialize the global notification store for GW2
pub async fn init_notification_store(notification_store: Arc<crate::integrations::FileSystemNotificationStore>) {
    let _ = GLOBAL_NOTIFICATION_STORE.set(notification_store);
    info!("GW2: Global notification store initialized for integration triggers");
}

/// The global notification store, once [`init_notification_store`] has run.
pub(crate) fn notification_store() -> Option<Arc<crate::integrations::FileSystemNotificationStore>> {
    GLOBAL_NOTIFICATION_STORE
        .get()
        .cloned()
}

/// Initialize the global HTTP client for GW2, the timeout a forward to an
/// HTTP(S) Target uses when its pinned client is built per request, and the
/// byte cap for the Target's buffered response.
pub async fn init_http_client(
    client: reqwest::Client,
    forward_timeout: std::time::Duration,
    max_response_bytes: usize,
) {
    let _ = GLOBAL_HTTP_CLIENT.set(client);
    let _ = GLOBAL_FORWARD_TIMEOUT.set(forward_timeout);
    let _ = GLOBAL_MAX_RESPONSE_BYTES.set(max_response_bytes);
    info!("GW2: Global HTTP client initialized for MCP proxy requests");
}

/// Initialize the global agent-surface store for GW2.
///
/// When set, fabric forward-request handlers use this in-process store
/// (with cached O(1) `get(config_id)`) instead of re-instantiating a
/// `FileSystemAgentSurfaceStore` and linear-scanning `list_all()` on every
/// inbound message.
pub async fn init_agent_surface_store(store: Arc<dyn AgentSurfaceStore>) {
    if GLOBAL_AGENT_SURFACE_STORE
        .set(store)
        .is_err()
    {
        warn!(
            "GW2: GLOBAL_AGENT_SURFACE_STORE already initialised — ignoring re-init. \
               Hot-reloaded surface config will not be visible to the fabric path until restart."
        );
    } else {
        info!("GW2: Global agent-surface store initialized for O(1) surface lookup");
    }
}

/// Get the global agent-surface store, if initialized.
pub fn get_agent_surface_store() -> Option<Arc<dyn AgentSurfaceStore>> {
    GLOBAL_AGENT_SURFACE_STORE
        .get()
        .cloned()
}

/// Initialize the global transaction store for GW2
pub async fn init_transaction_store(transaction_store: Arc<crate::x402::TransactionStore>) {
    let _ = GLOBAL_TRANSACTION_STORE.set(transaction_store);
    info!("GW2: Global transaction store initialized for unified x402 lifecycle tracking");
}

/// Get the global transaction store (for admin API access)
pub fn get_transaction_store() -> Option<Arc<crate::x402::TransactionStore>> {
    GLOBAL_TRANSACTION_STORE
        .get()
        .cloned()
}

/// Initialize the global MPP transaction store
pub async fn init_mpp_transaction_store(store: Arc<crate::mpp::MppTransactionStore>) {
    let _ = GLOBAL_MPP_TRANSACTION_STORE.set(store);
    info!("Global MPP transaction store initialized for payment audit trail");
}

/// Get the global MPP transaction store
pub fn get_mpp_transaction_store() -> Option<Arc<crate::mpp::MppTransactionStore>> {
    GLOBAL_MPP_TRANSACTION_STORE
        .get()
        .cloned()
}

/// Initialize the global trust registry listener manager for GW2 AAP-specific policy
pub async fn init_trust_registry_listener_manager(manager: Arc<crate::trust_registries::TrustRegistryListenerManager>) {
    let _ = GLOBAL_TRUST_REGISTRY_LISTENER_MANAGER.set(manager);
    info!("GW2: Global trust registry listener manager initialized for AAP-specific policy");
}

/// Get the global trust registry listener manager
pub fn get_trust_registry_listener_manager() -> Option<Arc<crate::trust_registries::TrustRegistryListenerManager>> {
    GLOBAL_TRUST_REGISTRY_LISTENER_MANAGER
        .get()
        .cloned()
}

/// Initialize the global unified source authentication middleware for GW2.
pub async fn init_source_auth_middleware(middleware: Arc<crate::source_auth::SourceAuthMiddleware>) {
    let _ = GLOBAL_SOURCE_AUTH_MIDDLEWARE.set(middleware);
    info!("GW2: Global source auth middleware initialized");
}

/// Get the global unified source authentication middleware.
pub fn get_source_auth_middleware() -> Option<Arc<crate::source_auth::SourceAuthMiddleware>> {
    GLOBAL_SOURCE_AUTH_MIDDLEWARE
        .get()
        .cloned()
}

async fn resolve_fabric_surface_auth_config(
    auth_config: &crate::source_auth::SourceAuthConfig,
    protected_resource: Option<&crate::protocols::protected_resource::ProtectedResourceConfig>,
    vc_issuer: Option<&crate::identity::VCIssuer>,
    surface_id: &str,
) -> crate::source_auth::errors::SourceAuthResult<crate::source_auth::SourceAuthConfig> {
    crate::source_auth::middleware::resolve_surface_audience(auth_config, protected_resource, vc_issuer, surface_id)
        .await
}

/// Initialize the global gateway-level OPA policy manager for GW2.
pub async fn init_gateway_policy_manager(manager: Arc<crate::policies::GatewayPolicyManager>) {
    let _ = GLOBAL_GATEWAY_POLICY_MANAGER.set(manager);
    info!("GW2: Global gateway policy manager initialized for gateway-level OPA enforcement");
}

/// Initialize the global appliance-wide policy manager for GW2.
pub async fn init_appliance_policy_manager(manager: Arc<crate::policies::GlobalPolicyManager>) {
    let _ = GLOBAL_APPLIANCE_POLICY_MANAGER.set(manager);
    info!("GW2: Global appliance-wide policy manager initialized");
}

/// Get the global appliance-wide policy manager, if initialized.
pub fn get_appliance_policy_manager() -> Option<Arc<crate::policies::GlobalPolicyManager>> {
    GLOBAL_APPLIANCE_POLICY_MANAGER
        .get()
        .cloned()
}

/// Initialize the global issuer store for GW2 trust registry validation lookups.
pub async fn init_issuer_store(store: Arc<dyn crate::issuers::IssuerStore>) {
    let _ = GLOBAL_ISSUER_STORE.set(store);
    info!("GW2: Global issuer store initialized for trust registry validation");
}

/// Get the global issuer store.
#[allow(dead_code)]
pub fn get_issuer_store() -> Option<Arc<dyn crate::issuers::IssuerStore>> {
    GLOBAL_ISSUER_STORE
        .get()
        .cloned()
}

/// Initialize the global authority store used to name Trust Recorder authorities.
pub fn init_authority_store(store: Arc<dyn crate::authorities::AuthorityStore>) {
    let _ = GLOBAL_AUTHORITY_STORE.set(store);
}

/// Get the global authority store.
pub fn get_authority_store() -> Option<Arc<dyn crate::authorities::AuthorityStore>> {
    GLOBAL_AUTHORITY_STORE
        .get()
        .cloned()
}

/// Initialize the global secrets store for GW2.
pub async fn init_secrets_store(store: Arc<dyn crate::secrets::SecretsStore>) {
    let _ = GLOBAL_SECRETS_STORE.set(store);
    info!("GW2: Global secrets store initialized for credential delegation");
}

#[cfg(test)]
tokio::task_local! {
    /// The secrets store [`get_secrets_store`] returns inside a test's scope, instead of the
    /// global one, which is set once per process.
    pub(crate) static TEST_SECRETS_STORE: Arc<dyn crate::secrets::SecretsStore>;
}

/// Get the global secrets store.
pub(crate) fn get_secrets_store() -> Option<Arc<dyn crate::secrets::SecretsStore>> {
    #[cfg(test)]
    if let Ok(store) = TEST_SECRETS_STORE.try_with(Arc::clone) {
        return Some(store);
    }
    GLOBAL_SECRETS_STORE
        .get()
        .cloned()
}

/// Initialize the global credential provider store for GW2.
pub async fn init_credential_provider_store(
    store: Arc<dyn crate::credential_providers::storage::CredentialProviderStorage>
) {
    let _ = GLOBAL_CREDENTIAL_PROVIDER_STORE.set(store);
    info!("GW2: Global credential provider store initialized");
}

/// Get the global credential provider store.
fn get_credential_provider_store() -> Option<Arc<dyn crate::credential_providers::storage::CredentialProviderStorage>> {
    GLOBAL_CREDENTIAL_PROVIDER_STORE
        .get()
        .cloned()
}

/// Initialize the global delegation vault store for GW2.
pub async fn init_delegation_vault_store(store: Arc<dyn crate::delegation_vault::storage::DelegationVaultStorage>) {
    let _ = GLOBAL_DELEGATION_VAULT_STORE.set(store);
    info!("GW2: Global delegation vault store initialized");
}

/// Get the global delegation vault store.
fn get_delegation_vault_store() -> Option<Arc<dyn crate::delegation_vault::storage::DelegationVaultStorage>> {
    GLOBAL_DELEGATION_VAULT_STORE
        .get()
        .cloned()
}

/// Initialize the gateway base URL for GW2 OAuth authorization URLs.
pub async fn init_gateway_base_url(url: String) {
    let _ = GLOBAL_GATEWAY_BASE_URL.set(url);
    info!("GW2: Gateway base URL initialized for credential delegation");
}

/// Get the gateway base URL.
fn get_gateway_base_url() -> Option<String> {
    GLOBAL_GATEWAY_BASE_URL
        .get()
        .cloned()
}

/// Ensure a channel task is registered in the TaskMonitor for bytes tracking.
/// Returns the `task_id` of the AP TaskInfo for this surface (existing or
/// newly created) so callers can route bytes/connection metrics to the
/// correct entry without having to guess the id scheme.
async fn ensure_task_registered(surface: &crate::config::agent_surface::AgentSurface) -> Option<String> {
    let task_monitor = GLOBAL_TASK_MONITOR.get()?;
    let config_id = surface.config_id();

    // Prefer matching an already-registered AP task by config_id so we
    // don't insert a second entry alongside the one created by the port
    // listener at startup (which uses a `task-<config_id>-<uuid>` id).
    if let Some(cid) = config_id
        && let Some(existing) = task_monitor
            .find_ap_task_id_by_config_id(cid)
            .await
    {
        return Some(existing);
    }

    let task_id = config_id
        .unwrap_or(&surface.name)
        .to_string();
    if task_monitor
        .get_task(&task_id)
        .await
        .is_none()
    {
        let listen_address = surface.listen_address();
        // Register the task
        let task_info = crate::observability::TaskInfo {
            task_id: task_id.to_string(),
            config_id: surface
                .config_id()
                .map(str::to_string),
            channel_name: surface.name.clone(),
            transit_point: None,
            listen_address: if listen_address.is_empty() {
                "fabric".to_string()
            } else {
                listen_address.to_string()
            },
            target_endpoint: surface
                .target_endpoint()
                .to_string(),
            started_at: chrono::Utc::now(),
            status: crate::observability::TaskStatus::Running,
            total_connections: 0,
            active_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
            last_activity: None,
            error_count: 0,
            recent_bytes_sent: 0,
            recent_bytes_received: 0,
            recent_window_start: chrono::Utc::now(),
        };

        task_monitor
            .register_task(task_info)
            .await;
        debug!("GW2: Registered task {} in TaskMonitor for bytes tracking", task_id);
    }
    Some(task_id)
}

/// Process a received DIDComm message based on its type
///
/// This is the legacy entry point. New code should use the dispatcher module.
#[allow(dead_code)]
pub async fn process_message(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Processing message type: {}", message.message_type);

    let message_type = MessageType::from_str(&message.message_type);
    process_message_internal(message, &message_type).await
}

/// Internal message processor that uses the MessageType enum
///
/// This is called by the dispatcher and provides type-safe routing
#[instrument(name = "didcomm.process_message", skip(message), fields(msg.type = %message.message_type, msg.id = %message.didcomm_message_id, msg.from = ?message.from_did))]
pub async fn process_message_internal(
    message: &ReceivedMessage,
    message_type: &MessageType,
) -> ProcessingResult {
    match message_type {
        // Trust ping protocol
        MessageType::TrustPing => process_trust_ping(message).await,
        MessageType::TrustPingResponse => {
            info!("Received trust-ping response from {:?}", message.from_did);
            ProcessingResult::ProcessedNoResponse
        }

        // Forward protocol - handle forwarded messages
        MessageType::Forward => process_forward(message).await,

        // Problem reports
        MessageType::ProblemReport => process_problem_report(message).await,

        // Basic message protocol
        MessageType::BasicMessage => process_basic_message(message).await,

        // Discover features protocol
        MessageType::DiscoverFeaturesQuery => process_discover_features(message).await,
        MessageType::DiscoverFeaturesDisclose => process_feature_disclosure(message).await,

        // Out of band invitations
        MessageType::OOBInvitation => process_oob_invitation(message).await,

        // Connection setup protocol (Affinidi custom)
        MessageType::ConnectionSetup => process_connection_setup(message).await,
        MessageType::ConnectionAccepted => process_connection_accepted(message).await,
        MessageType::ConnectionRejected => process_connection_rejected(message).await,

        // Gateway ping protocol (Affinidi custom)
        MessageType::GatewayPing => process_gateway_ping(message).await,
        MessageType::GatewayPong => process_gateway_pong(message).await,

        // Gateway issuer protocol (Affinidi custom)
        MessageType::GatewayIssuerRequest => process_gateway_issuer_request(message).await,
        MessageType::GatewayIssuerResponse => process_gateway_issuer_response(message).await,

        // Gateway channel query protocol (Affinidi custom)
        MessageType::GetSurfaces => process_get_surfaces(message).await,
        MessageType::GetSurfacesResponse => process_get_surfaces_response(message).await,
        MessageType::GetManifest => process_get_manifest(message),
        MessageType::GetManifestResponse => ProcessingResult::ProcessedNoResponse,
        MessageType::GatewayInfo => process_gateway_info(message),
        MessageType::GatewayInfoResponse => ProcessingResult::ProcessedNoResponse,
        MessageType::PaymentCaseStatus => process_payment_case_status(message),
        MessageType::PaymentCaseStatusResponse => ProcessingResult::ProcessedNoResponse,
        MessageType::PaymentSettle => process_payment_settlement(message, MessageType::PaymentSettleResponse),
        MessageType::PaymentSettlementStatus => {
            process_payment_settlement(message, MessageType::PaymentSettlementStatusResponse)
        }
        MessageType::PaymentSettleResponse | MessageType::PaymentSettlementStatusResponse => {
            ProcessingResult::ProcessedNoResponse
        }

        // Gateway request forwarding protocol (Affinidi custom)
        // Box::pin moves the large future (~2700 lines) to the heap to prevent
        // tokio worker thread stack overflow. Gathers the surface/gateway OPA
        // decisions on the fabric leg per request, like the direct path, into
        // the policy decision collector already active, or a new one.
        MessageType::ForwardRequest => {
            // Continue the upstream gateway's trace (from the message `trace_id`),
            // seeded into `REQUEST_TRACE_ID` so audit + the injected VP `traceId`
            // share it. Trace-id termination is applied at EGRESS (the onward
            // forward), not here, so this gateway's own VP/audit stay on the
            // incoming trace (past stays traceable).
            let collector = crate::observability::policy_audit::POLICY_DECISION_COLLECTOR
                .try_with(std::sync::Arc::clone)
                .unwrap_or_default();
            crate::observability::policy_audit::REQUEST_TRACE_ID
                .scope(
                    peer_trace_id(message),
                    crate::observability::policy_audit::POLICY_DECISION_COLLECTOR
                        .scope(collector, Box::pin(process_forward_request(message))),
                )
                .await
        }
        MessageType::ForwardResponse => process_forward_response(message).await,
        MessageType::ForwardStreamFrame | MessageType::ForwardStreamQuery | MessageType::ForwardStreamDisclose => {
            match crate::proxy::fabric_stream::global() {
                Ok(runtime) => {
                    runtime
                        .process(message, message_type)
                        .await
                }
                Err(reason) => ProcessingResult::Failed { reason },
            }
        }

        // x402 Facilitator protocol (Affinidi custom)
        MessageType::X402VerifyRequest => refuse_x402_verify_request(message),
        MessageType::X402VerifyResponse => ignore_x402_verify_response(message),
        MessageType::X402SettleRequest => refuse_x402_settle_request(message),
        MessageType::X402SettleResponse => ignore_x402_settle_response(message),
        MessageType::X402SettlementComplete => process_x402_settlement_complete(message).await,

        // Message pickup protocol
        MessageType::MessagePickupStatusRequest => process_status_request(message).await,
        MessageType::MessagePickupStatus => process_status_response(message).await,
        MessageType::MessagePickupDeliveryRequest => process_delivery_request(message).await,
        MessageType::MessagePickupDelivery => process_delivery_response(message).await,
        MessageType::MessagePickupMessagesReceived => process_messages_received(message).await,
        MessageType::MessagePickupLiveDeliveryChange => process_live_delivery_change(message).await,

        // Presentation protocols
        MessageType::PresentProofRequestPresentation => process_presentation_request(message).await,
        MessageType::PresentProofPresentation => process_presentation(message).await,

        // Issuance protocols
        MessageType::IssueCredentialOffer => process_credential_offer(message).await,
        MessageType::IssueCredentialRequest => process_credential_request(message).await,
        MessageType::IssueCredentialIssue => process_credential_issuance(message).await,

        // AccountManagement
        MessageType::AccountManagement => process_account_management(message).await,

        // Unknown message types - store but don't process
        MessageType::Unknown(type_str) => {
            info!("Received unknown message type: {}", type_str);
            ProcessingResult::Stored
        }
    }
}

/// Payload of a received connection-accepted (ACCEPTOR side). Boxed inside
/// `ProcessingResult` so the enum stays small enough to use as an error type.
#[derive(Debug, Clone)]
pub struct OobConnectionAccepted {
    pub inviter_temporary_did: String,
    pub inviter_secure_did: String,
    /// The inviter's issuer attestation, verified against `nonce` (the message thread id)
    pub issuer_attestation: Option<String>,
    pub nonce: Option<String>,
}

/// Payload of a received connection-setup (INVITER side). Boxed inside
/// `ProcessingResult` so the enum stays small enough to use as an error type.
#[derive(Debug, Clone)]
pub struct OobConnectionSetup {
    pub acceptor_temporary_did: String,
    pub acceptor_secure_did: String,
    pub invitation_id: String,
    pub secret: String,
    /// The acceptor's issuer attestation, verified against `nonce` (the message thread id)
    pub issuer_attestation: Option<String>,
    pub nonce: Option<String>,
}

/// Result of message processing
#[derive(Debug)]
pub enum ProcessingResult {
    /// Message was stored only
    Stored,
    /// Message was processed and requires a response
    RequiresResponse {
        response_type: String,
        response_body: Value,
    },
    StreamingResponse {
        response: axum::response::Response,
    },
    /// Message was processed successfully with no response needed
    ProcessedNoResponse,
    /// Message processing failed
    Failed {
        reason: String,
    },
    /// OOB connection-accepted received - needs gateway finalization
    OOBConnectionAccepted(Box<OobConnectionAccepted>),
    /// OOB connection-setup received - needs to send connection-accepted
    OOBConnectionSetup(Box<OobConnectionSetup>),
    /// OOB connection-setup on an invitation that can't be used - the acceptor is told so with
    /// `INVITATION_UNUSABLE_REASON`; `reason` is the detail kept for the log
    OOBInvitationUnusable {
        acceptor_temporary_did: String,
        reason: String,
    },
    /// OOB connection-rejected received - connection failed
    OOBConnectionRejected {
        reason: String,
    },
}

// Trust Ping Protocol
async fn process_trust_ping(message: &ReceivedMessage) -> ProcessingResult {
    info!("Processing trust-ping from {:?}", message.from_did);

    // Check if response_requested field is true
    let response_requested = message
        .message_body
        .get("response_requested")
        .and_then(|v| v.as_bool())
        .unwrap_or(true); // Default to true if not specified

    if response_requested {
        // Return ping-response (note: mediator stores and sends back to sender)
        info!("Trust-ping requests response - acknowledging");
        ProcessingResult::ProcessedNoResponse
    } else {
        info!("Trust-ping does not request response");
        ProcessingResult::ProcessedNoResponse
    }
}

// Forward Protocol
async fn process_forward(message: &ReceivedMessage) -> ProcessingResult {
    info!("Processing forwarded message from {:?}", message.from_did);

    // Extract the forwarded message
    if let Some(forwarded_msg) = message
        .message_body
        .get("next")
    {
        debug!(
            "Extracted forwarded message ({} bytes)",
            forwarded_msg
                .to_string()
                .len()
        );
        // In a real implementation, you would decrypt and process the forwarded message
        ProcessingResult::ProcessedNoResponse
    } else {
        ProcessingResult::Failed {
            reason: "Forward message missing 'next' field".to_string(),
        }
    }
}

// Problem Report
async fn process_problem_report(message: &ReceivedMessage) -> ProcessingResult {
    warn!("Received problem report {} from {:?}", message.didcomm_message_id, message.from_did);

    // Extract problem code and description
    let code = message
        .message_body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let comment = message
        .message_body
        .get("comment")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    info!("Problem code: {}, comment: {} bytes", code, comment.len());

    ProcessingResult::ProcessedNoResponse
}

// Basic Message
async fn process_basic_message(message: &ReceivedMessage) -> ProcessingResult {
    let content_length = message
        .message_body
        .get("content")
        .and_then(|v| v.as_str())
        .map_or(0, str::len);
    info!(
        "Processing basic message {} ({}) from {:?}: {} content bytes",
        message.didcomm_message_id, message.message_type, message.from_did, content_length
    );

    ProcessingResult::ProcessedNoResponse
}

// Discover Features
async fn process_discover_features(message: &ReceivedMessage) -> ProcessingResult {
    info!("Processing discover features query from {:?}", message.from_did);

    // Respond with supported protocols
    let response = serde_json::json!({
        "type": "https://didcomm.org/discover-features/2.0/disclose",
        "id": uuid::Uuid::new_v4().to_string(),
        "thid": message.didcomm_message_id,
        "body": {
            "disclosures": [
                {
                    "feature-type": "protocol",
                    "id": "https://didcomm.org/trust-ping/2.0"
                },
                {
                    "feature-type": "protocol",
                    "id": "https://didcomm.org/routing/2.0"
                },
                {
                    "feature-type": "protocol",
                    "id": "https://didcomm.org/messagepickup/3.0"
                },
                {
                    "feature-type": "protocol",
                    "id": "https://didcomm.org/present-proof/3.0"
                },
                {
                    "feature-type": "protocol",
                    "id": "https://didcomm.org/issue-credential/3.0"
                }
            ]
        }
    });

    ProcessingResult::RequiresResponse {
        response_type: "discover-features-disclose".to_string(),
        response_body: response,
    }
}

async fn process_feature_disclosure(message: &ReceivedMessage) -> ProcessingResult {
    info!("Received feature disclosure from {:?}", message.from_did);
    ProcessingResult::ProcessedNoResponse
}

// Out of Band Invitation
async fn process_oob_invitation(message: &ReceivedMessage) -> ProcessingResult {
    info!("Processing out-of-band invitation from {:?}", message.from_did);
    // Store the invitation for potential connection establishment
    ProcessingResult::ProcessedNoResponse
}

// Connection Setup Protocol (Affinidi custom)
async fn process_connection_setup(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Processing connection-setup (INVITER receiving request from ACCEPTOR)");

    // Extract the acceptor's secure DID from the message body
    let acceptor_secure_did = message
        .message_body
        .get("channel_did")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if acceptor_secure_did.is_none() {
        warn!("connection-setup missing 'channel_did' field");
        return ProcessingResult::Failed {
            reason: "Missing channel_did in connection-setup message".to_string(),
        };
    }

    let acceptor_secure_did = acceptor_secure_did.unwrap();

    // Extract the secret from the message body
    let secret = message
        .message_body
        .get("secret")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_default();

    // Get the acceptor's temporary DID (the sender of this message)
    let acceptor_temporary_did = match &message.from_did {
        Some(did) => did.clone(),
        None => {
            warn!("connection-setup missing 'from' DID");
            return ProcessingResult::Failed {
                reason: "Missing from DID in connection-setup message".to_string(),
            };
        }
    };

    let Some(inviter_temporary_did) = message.to_dids.first() else {
        warn!("connection-setup missing 'to' DID");
        return ProcessingResult::Failed {
            reason: "Missing to DID in connection-setup message".to_string(),
        };
    };

    let connection_point = match load_invited_connection_point(message).await {
        Ok(connection_point) => connection_point,
        Err(InvitationRefusal::Unusable(reason)) => {
            warn!("connection-setup on connection point {} refused: {}", message.connection_point_id, reason);
            return ProcessingResult::OOBInvitationUnusable { acceptor_temporary_did, reason };
        }
        Err(refusal) => {
            let reason = refusal.detail();
            warn!("connection-setup on connection point {} refused: {}", message.connection_point_id, reason);
            return ProcessingResult::Failed { reason };
        }
    };

    let Some(proof) = message
        .message_body
        .get("channel_did_proof")
        .and_then(|v| v.as_str())
    else {
        warn!("connection-setup from {} missing 'channel_did_proof' field", acceptor_temporary_did);
        return ProcessingResult::Failed {
            reason: "Missing channel_did_proof in connection-setup message".to_string(),
        };
    };
    let challenge = channel_did_proof_challenge(&acceptor_temporary_did, inviter_temporary_did, &acceptor_secure_did);
    if let Err(reason) = verify_channel_did_proof(&acceptor_secure_did, proof, &challenge).await {
        warn!(
            "connection-setup from {} refused: control of channel_did {} not proven: {}",
            acceptor_temporary_did, acceptor_secure_did, reason
        );
        return ProcessingResult::Failed {
            reason: format!("Invalid channel_did_proof: {}", reason),
        };
    }

    // Only a sender that proved control of its channel_did on a live
    // invitation may add to the seen set.
    if let Err(rejection) = super::envelope_replay::admit_pairing_message(message).await {
        return pairing_envelope_refusal(message, rejection);
    }

    info!("✓ Acceptor temporary DID: {}", acceptor_temporary_did);
    info!("✓ Acceptor secure DID: {} (control proven)", acceptor_secure_did);
    info!("✓ Invitation reference: {}", connection_point.oob_id);
    info!("✓ Secret received: [REDACTED]");

    // Return special result type to trigger connection-accepted response and gateway creation
    ProcessingResult::OOBConnectionSetup(Box::new(OobConnectionSetup {
        acceptor_temporary_did,
        acceptor_secure_did,
        invitation_id: connection_point.oob_id,
        secret,
        issuer_attestation: issuer_attestation_from_body(&message.message_body),
        nonce: message.didcomm_thid.clone(),
    }))
}

fn issuer_attestation_from_body(body: &Value) -> Option<String> {
    body.get("issuer_attestation")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Seconds a connection-setup `channel_did_proof` stays valid after signing.
const CHANNEL_DID_PROOF_TTL_SECONDS: i64 = 300;

/// The challenge an acceptor signs with the key behind its permanent
/// `channel_did`. Binding it to both temporary DIDs ties the proof to this
/// authenticated envelope, so it cannot be replayed by another sender or
/// against another inviter.
pub(crate) fn channel_did_proof_challenge(
    acceptor_temporary_did: &str,
    inviter_temporary_did: &str,
    channel_did: &str,
) -> String {
    format!("connection-setup:{acceptor_temporary_did}:{inviter_temporary_did}:{channel_did}")
}

/// Sign the connection-setup challenge as a compact JWS with the Ed25519 key of
/// the connection point identity that owns `channel_did`.
pub(crate) fn sign_channel_did_proof(
    secrets: &[affinidi_tdk_common::secrets_resolver::secrets::Secret],
    challenge: &str,
) -> Result<String, String> {
    use affinidi_tdk_common::secrets_resolver::secrets::KeyType;
    use base64::Engine;
    use ed25519_dalek::Signer;

    let secret = secrets
        .iter()
        .find(|secret| secret.get_key_type() == KeyType::Ed25519)
        .ok_or_else(|| "connection point identity has no Ed25519 key".to_string())?;
    let seed: [u8; 32] = secret
        .get_private_bytes()
        .try_into()
        .map_err(|_| "Ed25519 private key is not 32 bytes".to_string())?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);

    let now = chrono::Utc::now().timestamp();
    let header = serde_json::json!({ "alg": "EdDSA", "kid": secret.id });
    let payload = serde_json::json!({
        "challenge": challenge,
        "iat": now,
        "exp": now + CHANNEL_DID_PROOF_TTL_SECONDS,
    });
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let signing_input = format!(
        "{}.{}",
        b64(&serde_json::to_vec(&header).map_err(|e| e.to_string())?),
        b64(&serde_json::to_vec(&payload).map_err(|e| e.to_string())?)
    );
    let signature = signing_key.sign(signing_input.as_bytes());
    Ok(format!("{}.{}", signing_input, b64(&signature.to_bytes())))
}

fn channel_did_proof_config() -> crate::source_auth::models::DidAuthAuthConfig {
    crate::source_auth::models::DidAuthAuthConfig {
        extraction: crate::source_auth::models::CredentialExtraction::HttpHeader {
            field: "Authorization".to_string(),
        },
        allowed_dids: vec![],
        challenge_ttl_seconds: None,
        session_ttl_seconds: None,
        audience: None,
        allowed_algorithms: vec![],
    }
}

/// Verify that `proof` was signed over `challenge` by a verification method in
/// the resolved DID document of `channel_did`. The DIDComm envelope only
/// authenticates the acceptor's temporary DID; without this check the body
/// could name any DID and it would be recorded as the peer.
async fn verify_channel_did_proof(
    channel_did: &str,
    proof: &str,
    challenge: &str,
) -> Result<(), String> {
    crate::didauth::verify::verify_challenge_response(
        channel_did,
        proof,
        challenge,
        &channel_did_proof_config(),
        crate::gateways::did_cache::shared_resolver(),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// The connection point a connection-setup arrived on must still be a live,
/// unused invitation: a User connection point with a secret, enabled, not past
/// `expires_at`, never redeemed, and named by the setup's `pthid`. Listener
/// activation prunes expired invitations, but a listener that was already
/// running keeps accepting on its socket after the invitation expires.
async fn load_invited_connection_point(
    message: &ReceivedMessage
) -> Result<crate::gateways::connection_points::types::GatewayConnectionPoint, InvitationRefusal> {
    let unavailable = |reason: &str| InvitationRefusal::Unavailable(reason.to_string());
    let unusable = |reason: &str| InvitationRefusal::Unusable(reason.to_string());
    let storage_root =
        storage_root_from_context(message).ok_or_else(|| unavailable("storage path not found in message context"))?;
    let store =
        crate::gateways::connection_points::FileSystemConnectionPointStore::new(storage_root.join("connection_points"))
            .await
            .map_err(|e| InvitationRefusal::Unavailable(format!("failed to open connection point store: {}", e)))?;
    let connection_point = store
        .get(&message.connection_point_id)
        .await
        .map_err(|e| InvitationRefusal::Unavailable(format!("failed to load connection point: {}", e)))?
        .ok_or_else(|| unusable("connection point not found"))?;
    if connection_point.cp_type != crate::gateways::connection_points::types::ConnectionPointType::User {
        return Err(unavailable("connection point is not an invitation"));
    }
    if connection_point
        .secret
        .is_empty()
    {
        return Err(unavailable("invitation has no secret"));
    }
    if !connection_point.enabled {
        return Err(unusable("connection point is disabled"));
    }
    if connection_point
        .expires_at
        .is_some_and(|expires_at| expires_at < chrono::Utc::now())
    {
        return Err(unusable("invitation has expired"));
    }
    if connection_point.use_count > 0 {
        return Err(unusable("invitation has already been used"));
    }
    match (connection_point.invitation_message_id(), message.pthid.as_deref()) {
        (Some(invitation_id), Some(pthid)) if invitation_id == pthid => Ok(connection_point),
        _ => Err(unavailable("connection-setup does not reference this invitation")),
    }
}

/// What a refused acceptor is told when its invitation is missing, disabled, expired or already
/// used. It never says which, so it reveals nothing about the invitation.
pub(crate) const INVITATION_UNUSABLE_REASON: &str = "This invitation can't be used any more. Ask for a new one.";

/// What a refused acceptor is told when the connection secret is wrong.
pub(crate) const INVALID_SECRET_REASON: &str = "Invalid connection secret";

/// Why an invitation was not redeemed for a connection-setup.
#[derive(Debug, PartialEq)]
pub(crate) enum InvitationRefusal {
    InvalidSecret,
    /// The invitation is missing, disabled, expired or already used; the detail is for the log.
    Unusable(String),
    /// Anything else, such as a storage failure or a setup that is not for an invitation; the
    /// acceptor is not answered.
    Unavailable(String),
}

impl InvitationRefusal {
    /// The reason logged and returned for the refusal.
    pub(crate) fn detail(&self) -> String {
        match self {
            Self::InvalidSecret => INVALID_SECRET_REASON.to_string(),
            Self::Unusable(reason) | Self::Unavailable(reason) => reason.clone(),
        }
    }

    /// The reason sent to the acceptor in a `connection-rejected`, when it is told at all.
    pub(crate) fn rejection_reason(&self) -> Option<&'static str> {
        match self {
            Self::InvalidSecret => Some(INVALID_SECRET_REASON),
            Self::Unusable(_) => Some(INVITATION_UNUSABLE_REASON),
            Self::Unavailable(_) => None,
        }
    }
}

/// Redeem the invitation whose DID a connection-setup was addressed to, returning the redeemed record.
///
/// The record is read again here, so edits made since the setup arrived are kept, and only
/// `use_count` and `last_used_at` change. Single use relies on connection-setup being dispatched
/// inline (`dispatches_inline` in ws_listener.rs), so two setups on one listener cannot both pass
/// the `use_count` check before either writes.
pub(crate) async fn redeem_invitation<CS: ConnectionPointStore + ?Sized>(
    store: &CS,
    connection_point_did: &str,
    provided_secret: &str,
) -> Result<crate::gateways::connection_points::types::GatewayConnectionPoint, InvitationRefusal> {
    use subtle::ConstantTimeEq;

    let unavailable = |reason: &str| InvitationRefusal::Unavailable(reason.to_string());
    let unusable = |reason: &str| InvitationRefusal::Unusable(reason.to_string());
    let mut invitation = store
        .list_all()
        .await
        .map_err(|e| InvitationRefusal::Unavailable(format!("failed to list connection points: {}", e)))?
        .into_iter()
        .find(|cp| cp.connection_point_did == connection_point_did)
        .ok_or_else(|| unusable("connection point not found"))?;
    if invitation.cp_type != crate::gateways::connection_points::types::ConnectionPointType::User {
        return Err(unavailable("connection point is not an invitation"));
    }
    if !invitation.enabled {
        return Err(unusable("connection point is disabled"));
    }
    if invitation.use_count > 0 {
        return Err(unusable("invitation has already been used"));
    }
    let secret_matches: bool = invitation
        .secret
        .as_bytes()
        .ct_eq(provided_secret.as_bytes())
        .into();
    if invitation.secret.is_empty() || !secret_matches {
        return Err(InvitationRefusal::InvalidSecret);
    }
    invitation.use_count += 1;
    invitation.last_used_at = Some(chrono::Utc::now());
    let written = store
        .update_if_exists(&invitation)
        .await
        .map_err(|e| InvitationRefusal::Unavailable(format!("failed to mark invitation as used: {}", e)))?;
    if !written {
        return Err(unusable("connection point not found"));
    }
    Ok(invitation)
}

/// Return a redeemed invitation to unused after the connection-setup it was redeemed for failed
/// before any gateway record was kept, so the peer can retry with the same invitation.
pub(crate) async fn release_invitation<CS: ConnectionPointStore + ?Sized>(
    store: &CS,
    connection_point_id: &str,
) {
    let mut invitation = match store
        .get(connection_point_id)
        .await
    {
        Ok(Some(invitation)) if invitation.use_count > 0 => invitation,
        Ok(_) => return,
        Err(e) => {
            error!("Failed to load invitation {} to release it: {}", connection_point_id, e);
            return;
        }
    };
    invitation.use_count -= 1;
    if let Err(e) = store
        .update_if_exists(&invitation)
        .await
    {
        error!("Failed to release invitation {}: {}", connection_point_id, e);
    }
}

async fn process_connection_accepted(message: &ReceivedMessage) -> ProcessingResult {
    info!("🎉 Processing connection-accepted (ACCEPTOR receiving final confirmation from INVITER)");

    // Sender identity is cryptographically verified by the SDK's authcrypt-only
    // UnpackPolicy before the message reaches this handler, so the `from` field
    // here is trustworthy. The connection is still bound to the expected
    // counterparty by the their_temporary_did check in
    // finalize_oob_connection_as_acceptor.

    // Extract the inviter's secure DID from the message body
    let inviter_secure_did = message
        .message_body
        .get("channel_did")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if inviter_secure_did.is_none() {
        warn!("connection-accepted missing 'channel_did' field");
        return ProcessingResult::Failed {
            reason: "Missing channel_did in connection-accepted message".to_string(),
        };
    }

    let inviter_secure_did = inviter_secure_did.unwrap();

    // Get the inviter's temporary DID (the sender of this message)
    let inviter_temporary_did = match &message.from_did {
        Some(did) => did.clone(),
        None => {
            warn!("connection-accepted missing 'from' DID");
            return ProcessingResult::Failed {
                reason: "Missing from DID in connection-accepted message".to_string(),
            };
        }
    };

    if let Err(rejection) = super::envelope_replay::admit_pairing_message(message).await {
        return pairing_envelope_refusal(message, rejection);
    }

    info!("✓ Inviter temporary DID: {}", inviter_temporary_did);
    info!("✓ Inviter secure DID: {}", inviter_secure_did);

    // Return special result type to trigger gateway finalization
    ProcessingResult::OOBConnectionAccepted(Box::new(OobConnectionAccepted {
        inviter_temporary_did,
        inviter_secure_did,
        issuer_attestation: issuer_attestation_from_body(&message.message_body),
        nonce: message.didcomm_thid.clone(),
    }))
}

async fn process_connection_rejected(message: &ReceivedMessage) -> ProcessingResult {
    info!("❌ Processing connection-rejected (ACCEPTOR receiving rejection from INVITER)");

    // Extract the rejection reason from the message body
    let reason = message
        .message_body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown reason")
        .to_string();

    error!("Connection rejected by inviter: {}", reason);

    // Return special result type to trigger pending connection cleanup
    ProcessingResult::OOBConnectionRejected { reason }
}

// Message Pickup Protocol
async fn process_status_request(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Processing message pickup status request from {:?}", message.from_did);

    // In a real implementation, check how many messages are queued
    let response = serde_json::json!({
        "type": "https://didcomm.org/messagepickup/3.0/status",
        "id": uuid::Uuid::new_v4().to_string(),
        "thid": message.didcomm_message_id,
        "body": {
            "message_count": 0,
            "longest_waited_seconds": 0,
            "newest_received_time": null,
            "oldest_received_time": null,
            "total_bytes": 0
        }
    });

    ProcessingResult::RequiresResponse {
        response_type: "message-pickup-status".to_string(),
        response_body: response,
    }
}

async fn process_status_response(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Received message pickup status response");

    // Extract status information
    let message_count = message
        .message_body
        .get("message_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let live_delivery = message
        .message_body
        .get("live_delivery")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    debug!("Message pickup status: {} messages queued, live_delivery: {}", message_count, live_delivery);

    if let Some(recipient_did) = message
        .message_body
        .get("recipient_did")
        .and_then(|v| v.as_str())
    {
        debug!("Status for recipient DID: {}", recipient_did);
    }

    // This is a response from the mediator - no further action needed
    ProcessingResult::ProcessedNoResponse
}

async fn process_delivery_request(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Processing message pickup delivery request from {:?}", message.from_did);
    // Deliver any queued messages
    ProcessingResult::ProcessedNoResponse
}

async fn process_delivery_response(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Received message pickup delivery response");

    // Extract delivered messages from attachments
    if let Some(attachments) = message
        .message_body
        .get("attachments")
        .and_then(|v| v.as_array())
    {
        debug!("Received {} message(s) from mediator", attachments.len());
        // In a real implementation, unpack and process each attached message
    } else {
        debug!("No messages in delivery response");
    }

    ProcessingResult::ProcessedNoResponse
}

async fn process_messages_received(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Processing messages-received acknowledgment from {:?}", message.from_did);
    // Mark messages as delivered
    ProcessingResult::ProcessedNoResponse
}

async fn process_live_delivery_change(message: &ReceivedMessage) -> ProcessingResult {
    let live_delivery = message
        .message_body
        .get("live_delivery")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    debug!("Live delivery change request: {}", live_delivery);

    // Mediator will respond with a status message
    ProcessingResult::ProcessedNoResponse
}

// Presentation Protocol
async fn process_presentation_request(message: &ReceivedMessage) -> ProcessingResult {
    info!("Received presentation request from {:?}", message.from_did);
    // Store for user/agent to respond
    ProcessingResult::ProcessedNoResponse
}

async fn process_presentation(message: &ReceivedMessage) -> ProcessingResult {
    info!("Received presentation from {:?}", message.from_did);
    // Verify and process presentation
    ProcessingResult::ProcessedNoResponse
}

// Credential Issuance Protocol
async fn process_credential_offer(message: &ReceivedMessage) -> ProcessingResult {
    info!("Received credential offer from {:?}", message.from_did);
    // Store for user/agent to accept
    ProcessingResult::ProcessedNoResponse
}

async fn process_credential_request(message: &ReceivedMessage) -> ProcessingResult {
    info!("Received credential request from {:?}", message.from_did);
    // Process and issue credential
    ProcessingResult::ProcessedNoResponse
}

async fn process_credential_issuance(message: &ReceivedMessage) -> ProcessingResult {
    info!("Received credential issuance from {:?}", message.from_did);
    // Store received credential
    ProcessingResult::ProcessedNoResponse
}

// Account Management Protocol
async fn process_account_management(message: &ReceivedMessage) -> ProcessingResult {
    info!("Received account management message from {:?}", message.from_did);
    // no need to process it
    ProcessingResult::ProcessedNoResponse
}

// Gateway Ping Protocol (Affinidi custom)
async fn process_gateway_ping(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Received gateway-ping from {:?}", message.from_did);

    // Respond with gateway-pong using MessageType enum
    let response_body = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "original_timestamp": message.message_body.get("timestamp"),
    });

    info!("📤 Sending gateway-pong response");

    ProcessingResult::RequiresResponse {
        response_type: MessageType::GatewayPong.to_string(),
        response_body,
    }
}

async fn process_gateway_pong(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Received gateway-pong from {:?}", message.from_did);
    // Pong is handled by the live_stream_get waiting for it
    ProcessingResult::ProcessedNoResponse
}

// Gateway Issuer Protocol (Affinidi custom)

/// Message context key under which the listener records the Connection Point
/// DID a message was received on.
pub const CONNECTION_POINT_DID_CONTEXT_KEY: &str = "connection_point_did";

async fn process_gateway_issuer_request(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Received gateway-issuer-request from {:?}", message.from_did);
    let Some(vc_issuer) = GLOBAL_VC_ISSUER.get() else {
        return ProcessingResult::Failed {
            reason: "VC issuer not initialised".to_string(),
        };
    };
    build_gateway_issuer_response(vc_issuer, message).await
}

/// Answer an issuer request with an attestation of our gateway DID over the
/// Connection Point DID the request arrived on, bound to the requester's nonce.
async fn build_gateway_issuer_response(
    vc_issuer: &crate::identity::VCIssuer,
    message: &ReceivedMessage,
) -> ProcessingResult {
    let Some(nonce) = message
        .message_body
        .get("nonce")
        .and_then(|v| v.as_str())
        .filter(|nonce| !nonce.is_empty())
    else {
        return ProcessingResult::Failed {
            reason: "Missing nonce in gateway-issuer-request".to_string(),
        };
    };
    let Some(requester_did) = message.from_did.as_deref() else {
        return ProcessingResult::Failed {
            reason: "Missing from DID in gateway-issuer-request".to_string(),
        };
    };
    let Some(our_connection_point_did) = receiving_connection_point_did(message) else {
        return ProcessingResult::Failed {
            reason: "Receiving connection point DID unknown for gateway-issuer-request".to_string(),
        };
    };

    match crate::gateways::issuer_attestation::build_issuer_attestation(
        vc_issuer,
        our_connection_point_did,
        requester_did,
        nonce,
    )
    .await
    {
        Ok(issuer_attestation) => {
            info!("📤 Sending gateway-issuer-response for connection point {}", our_connection_point_did);
            ProcessingResult::RequiresResponse {
                response_type: MessageType::GatewayIssuerResponse.to_string(),
                response_body: serde_json::json!({ "issuer_attestation": issuer_attestation }),
            }
        }
        Err(e) => ProcessingResult::Failed {
            reason: format!("Failed to build issuer attestation: {e}"),
        },
    }
}

/// The Connection Point DID a message was received on, as the listener records
/// it in the message context. The envelope's own recipient list is never read
/// for it, so a message without the record is refused.
fn receiving_connection_point_did(message: &ReceivedMessage) -> Option<&str> {
    message
        .context
        .get(CONNECTION_POINT_DID_CONTEXT_KEY)
        .and_then(|v| v.as_str())
}

async fn process_gateway_issuer_response(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Received gateway-issuer-response from {:?}", message.from_did);
    if !crate::proxy::fabric_response_waiter::complete_forward_response_waiter(message) {
        warn!(
            "No pending issuer request for gateway-issuer-response thread {:?} from {:?}",
            message.didcomm_thid, message.from_did
        );
    }
    ProcessingResult::ProcessedNoResponse
}

// Gateway Channel Query Protocol (Affinidi custom)
async fn process_get_surfaces(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Received get-channels query from {:?}", message.from_did);

    // Enumerating this appliance's channels is only for peers it has registered
    // and approved, the same bar the forward path applies.
    let Some(peer) = active_sender_peer(message).await else {
        warn!("Refusing get-channels from unregistered sender {:?}", message.from_did);
        return ProcessingResult::RequiresResponse {
            response_type: MessageType::GetSurfacesResponse.to_string(),
            response_body: serde_json::json!({ "channels": [], "error": "Sender is not a registered gateway" }),
        };
    };

    // Load channels from the configured channel storage file
    let channels: Vec<serde_json::Value> = match load_channels_from_config(message).await {
        Ok(channel_list) => {
            info!("Found {} total channels", channel_list.len());

            let filtered_channels: Vec<serde_json::Value> = channel_list
                .iter()
                .filter(|ch| {
                    ch.status == crate::config::agent_surface::SurfaceStatus::Active
                        && fabric_peer_may_reach_surface(peer.tenant_id.as_deref(), ch.tenant_id.as_deref())
                        && ch
                            .config_id()
                            .is_some_and(|config_id| peer.exposes_surface(config_id))
                })
                .map(|ch| {
                    serde_json::json!({
                        "config_id": ch.config_id(),
                        "name": ch.name,
                        "description": ch.description,
                        "listen_address": ch.listen_address(),
                        "protocol": ch.channel_protocol().to_string(),
                    })
                })
                .collect();

            info!("Filtered to {} channels exposed to the sender", filtered_channels.len());
            filtered_channels
        }
        Err(e) => {
            warn!("Failed to load channels: {} - returning empty channel list", e);
            Vec::new()
        }
    };

    let response_body = serde_json::json!({
        "channels": channels,
        "count": channels.len(),
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });

    info!("📤 Sending get-channels-response with {} channels", channels.len());

    ProcessingResult::RequiresResponse {
        response_type: MessageType::GetSurfacesResponse.to_string(),
        response_body,
    }
}

/// Base storage directory of this appliance, derived from the agent-surface
/// storage path the listener attaches to every received message.
fn storage_root_from_context(message: &ReceivedMessage) -> Option<std::path::PathBuf> {
    let path = std::path::Path::new(
        message
            .context
            .get("agent_surface_storage_path")
            .and_then(|v| v.as_str())?,
    );
    Some(
        path.parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| path.to_path_buf()),
    )
}

/// Load channels from the configured storage location
async fn load_channels_from_config(
    message: &ReceivedMessage
) -> Result<Vec<crate::config::agent_surface::AgentSurface>, String> {
    // Prefer the in-process global store (cached) when initialised — avoids
    // re-reading every surface file from disk on each fabric request.
    if let Some(store) = GLOBAL_AGENT_SURFACE_STORE.get() {
        return store
            .list_all()
            .await
            .map_err(|e| format!("Failed to load surfaces from global store: {}", e));
    }

    // Get surface storage path from message context
    let storage_path = message
        .context
        .get("agent_surface_storage_path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Agent surface storage path not found in message context".to_string())?;

    info!("Loading surfaces from: {}", storage_path);

    let agent_surface_store = crate::surfaces::FileSystemAgentSurfaceStore::new(std::path::PathBuf::from(storage_path))
        .await
        .map_err(|e| format!("Failed to create agent surface store: {}", e))?;

    let channels = agent_surface_store
        .list_all()
        .await
        .map_err(|e| format!("Failed to load surfaces: {}", e))?;

    Ok(channels)
}

/// Resolve a single channel by `channel_id` in O(1) when the global channel
/// store is initialised, otherwise fall back to the legacy load-and-scan path.
async fn lookup_channel(
    message: &ReceivedMessage,
    channel_id: &str,
) -> Result<Option<crate::config::agent_surface::AgentSurface>, String> {
    if let Some(store) = GLOBAL_AGENT_SURFACE_STORE.get() {
        return store
            .get(channel_id)
            .await
            .map_err(|e| format!("Failed to look up surface {}: {}", channel_id, e));
    }
    let channels = load_channels_from_config(message).await?;
    Ok(channels
        .into_iter()
        .find(|ch| ch.config_id() == Some(channel_id)))
}

/// This gateway publishes no payment surfaces, so a `get-manifest` query is
/// always answered with a null manifest.
fn process_get_manifest(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Received get-manifest query from {:?}", message.from_did);
    ProcessingResult::RequiresResponse {
        response_type: MessageType::GetManifestResponse.to_string(),
        response_body: serde_json::json!({ "manifest": null }),
    }
}

/// This gateway is not a payment gateway, so a `gateway-info` query is always
/// answered with null info.
fn process_gateway_info(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Received gateway-info query from {:?}", message.from_did);
    ProcessingResult::RequiresResponse {
        response_type: MessageType::GatewayInfoResponse.to_string(),
        response_body: serde_json::json!({ "info": null }),
    }
}

/// This gateway holds no payment cases, so a `payment-case-status` query is
/// always answered with `case_not_found`.
fn process_payment_case_status(message: &ReceivedMessage) -> ProcessingResult {
    debug!("Received payment-case-status query from {:?}", message.from_did);
    ProcessingResult::RequiresResponse {
        response_type: MessageType::PaymentCaseStatusResponse.to_string(),
        response_body: serde_json::json!({ "error": "case_not_found" }),
    }
}

/// This gateway holds no payments, so a `payment-settle` or
/// `payment-settlement-status` request is always answered with `unknown`.
fn process_payment_settlement(
    message: &ReceivedMessage,
    response_type: MessageType,
) -> ProcessingResult {
    debug!("Received {} from {:?}", message.message_type, message.from_did);
    let mut response_body = serde_json::json!({ "status": "unknown" });
    if let Some(authorization_id) = message
        .message_body
        .get("authorization_id")
        .and_then(Value::as_str)
    {
        response_body["authorization_id"] = Value::String(crate::a2a::clip_for_log(authorization_id).to_string());
    }
    ProcessingResult::RequiresResponse {
        response_type: response_type.to_string(),
        response_body,
    }
}

async fn process_get_surfaces_response(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Received get-channels-response from {:?}", message.from_did);
    // Response is handled by whoever initiated the query
    ProcessingResult::ProcessedNoResponse
}

/// The issuers the paired gateway that sent a forward-request from `from_did`
/// may present identities from; see
/// [`ConnectionPointListenerManager::peer_issuers`]. Fails closed: a request
/// with no sender, or from an unknown Connection Point, is rejected.
async fn resolve_peer_issuers(from_did: Option<&str>) -> Result<crate::gateways::types::PeerIssuers, String> {
    let from_did = from_did.ok_or_else(|| "forward-request has no sender DID".to_string())?;
    let manager = GLOBAL_LISTENER_MANAGER
        .get()
        .ok_or_else(|| "listener manager not available".to_string())?;
    let gateway = manager
        .find_gateway_by_did(from_did)
        .await
        .ok_or_else(|| format!("unknown peer gateway {from_did}"))?;
    manager
        .peer_issuers(gateway, crate::gateways::issuer_exchange::ISSUER_REQUEST_TIMEOUT)
        .await
}

/// The claim bucket of the paired gateway whose Connection Point is
/// `from_did`, keyed by its Remote gateway record as its answers are; keyed by
/// `from_did` itself when no record is found for it, and the unauthenticated
/// bucket only when the message names no sender.
async fn peer_claim_bucket(
    manager: Option<&super::ConnectionPointListenerManager>,
    from_did: Option<&str>,
) -> crate::identity::ssi::vp_replay::ClaimBucket {
    let Some(from_did) = from_did else {
        return crate::identity::ssi::vp_replay::ClaimBucket::Unauthenticated;
    };
    let gateway = match manager {
        Some(manager) => {
            manager
                .find_gateway_by_did(from_did)
                .await
        }
        None => None,
    };
    crate::identity::ssi::vp_replay::ClaimBucket::of_peer(Some(
        gateway
            .as_ref()
            .map_or(from_did, |gateway| gateway.id.as_str()),
    ))
}

fn forbidden_forward_response(message: &str) -> Value {
    refused_forward_response(403, "Forbidden", message)
}

fn refused_forward_response(
    status: u16,
    error: &str,
    message: &str,
) -> Value {
    let body = serde_json::json!({ "error": error, "message": message });
    serde_json::json!({
        "status": status,
        "body": serde_json::to_string(&body).unwrap_or_else(|_| body.to_string()),
        "headers": { "content-type": "application/json" },
        "error": message,
    })
}

/// How a `forward-request` envelope that is expired, malformed in time or
/// already processed is answered. Admission runs after the sender is
/// authorized so only registered peers can populate the seen set.
///
/// A duplicate is dropped without a reply. The mediator re-delivers a message
/// that was not deleted after dispatch (a reconnect mid-dispatch, a first run
/// still in progress), and a `forward-response` threaded to the original id
/// would reach the sender before, or instead of, the real one; the sender's
/// waiter keeps only the first reply.
fn forward_request_envelope_refusal(
    message: &ReceivedMessage,
    rejection: super::envelope_replay::EnvelopeRejection,
) -> ProcessingResult {
    use super::envelope_replay::EnvelopeRejection;
    warn!(
        from = ?message.from_did,
        message_id = %message.didcomm_message_id,
        "Refusing fabric forward-request envelope: {rejection}"
    );
    let (status, error) = match rejection {
        EnvelopeRejection::Duplicate { .. } => return ProcessingResult::ProcessedNoResponse,
        EnvelopeRejection::Expired { .. } => (504, "Gateway Timeout"),
        EnvelopeRejection::Unrecorded => (503, "Service Unavailable"),
        _ => (403, "Forbidden"),
    };
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: refused_forward_response(status, error, &format!("Envelope refused: {rejection}")),
    }
}

/// How a `forward-request` that finds every dispatch slot busy is answered.
/// It runs the dispatched task's sender and envelope checks, in the same order
/// and with the same outcomes, but without remembering the envelope, so it
/// never makes the task's own admission see a replay. `None` means the request
/// would be admitted, so the listener sheds it with a retryable 503; a refused
/// request is answered, or dropped, exactly as the task would.
///
/// It runs on the listener's reader, so it looks the sender up in the
/// listener's long-lived `gateways` store, an in-memory read, rather than
/// loading the directory from disk. That copy can trail a write made through
/// another store instance; it only chooses how a shed request is refused and
/// never admits one, since the dispatched task repeats the authoritative
/// lookup.
pub(crate) async fn forward_request_refusal_before_dispatch(
    message: &ReceivedMessage,
    gateways: Option<&crate::gateways::FileSystemGatewayStore>,
) -> Option<ProcessingResult> {
    let channel_id = message
        .message_body
        .get("channel_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if channel_id.is_empty() {
        return Some(ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body: serde_json::json!({ "error": "Missing channel_id in forward-request", "status": 400 }),
        });
    }
    if let Err(refusal) = authorize_fabric_sender(message, channel_id, gateways).await {
        return Some(
            refusal
                .into_forward_response()
                .await,
        );
    }
    super::envelope_replay::check_forward_request(message)
        .err()
        .map(|rejection| forward_request_envelope_refusal(message, rejection))
}

/// How a pairing envelope that is expired or already processed fails.
/// `connection-setup` admits it after proving control of its `channel_did` on
/// a live invitation; `connection-accepted` admits it once its sender and
/// `channel_did` are present, before its issuer attestation is verified.
fn pairing_envelope_refusal(
    message: &ReceivedMessage,
    rejection: super::envelope_replay::EnvelopeRejection,
) -> ProcessingResult {
    warn!(
        from = ?message.from_did,
        message_id = %message.didcomm_message_id,
        message_type = %message.message_type,
        "Refusing pairing envelope: {rejection}"
    );
    ProcessingResult::Failed {
        reason: format!("Envelope refused: {rejection}"),
    }
}

/// An identity presentation is attributed to the sending gateway only when its
/// issuer is one of that connection's issuers: the peer's attested issuer DID
/// or an issuer DID the operator trusts for the connection.
fn issuer_matches_peer(
    issuer_did: Option<&str>,
    peer_issuers: &crate::gateways::types::PeerIssuers,
) -> bool {
    issuer_did.is_some_and(|issuer| peer_issuers.accepts(issuer))
}

fn require_peer_issuer(
    verified: crate::identity::VerifiedAgentPresentation,
    peer_issuers: &crate::gateways::types::PeerIssuers,
) -> anyhow::Result<crate::identity::VerifiedAgentPresentation> {
    if issuer_matches_peer(verified.issuer_did.as_deref(), peer_issuers) {
        Ok(verified)
    } else {
        // Name the remedy, not just the mismatch. The overwhelmingly common
        // cause is a peer that moved its issuer DID — to a trust agent, say —
        // after this connection recorded the old one. The attested issuer is
        // deliberately not settable through the API, so an operator who does
        // not know about re-attestation sees every request from that peer fail
        // with nothing pointing at the cure.
        anyhow::bail!(
            "identity presentation issuer {:?} is not an issuer of the sending connection \
             {peer_issuers}; if the peer has moved its issuer DID, re-attest the connection \
             (DELETE then POST /v1/gateways/{{id}}/issuer), or add the new issuer with \
             POST /v1/gateways/{{id}}/trusted-issuers",
            verified.issuer_did
        )
    }
}

/// An A2A presentation the caller identity stage verified, with the JWT it was
/// read from.
struct VerifiedIdentityPresentation {
    vp_jwt: String,
    verified: crate::identity::VerifiedAgentPresentation,
}

/// An A2A presentation the caller identity stage checked, so the surface
/// policy stage neither verifies nor counts that JWT again.
enum EarlierPresentation {
    Verified(VerifiedIdentityPresentation),
    /// Refused for its lifetime and already counted on `fabric_request`;
    /// `detail` is the binding error the surface policy stage reports for it.
    Refused {
        vp_jwt: String,
        detail: String,
    },
}

/// Counts `error`, the caller identity stage's refusal of `vp_jwt`, on
/// `fabric_request` when it failed for its lifetime, and hands that refusal on
/// in `earlier`.
fn count_identity_stage_refusal(
    vp_jwt: &str,
    error: &anyhow::Error,
    earlier: &mut Option<EarlierPresentation>,
) {
    let Some(reason) = crate::identity::ssi::vp_replay::VpRefusalReason::of(error) else { return };
    crate::identity::ssi::vp_replay::track_refusal(crate::identity::ssi::vp_replay::FLOW_FABRIC_REQUEST, reason);
    *earlier = Some(EarlierPresentation::Refused {
        vp_jwt: vp_jwt.to_string(),
        detail: format!("Identity binding VP verification failed: {}", error),
    });
}

/// Verifies `vp_jwt`, the request's identity binding presentation, as
/// [`crate::protocols::extensions::extract_identity_binding_vp`] does, reusing
/// `earlier` when the caller identity stage verified or refused that same JWT.
async fn verify_fabric_binding(
    vp_jwt: Option<&str>,
    earlier: Option<EarlierPresentation>,
    original_caller_body: &[u8],
    protocol: &crate::config::ChannelProtocol,
    config_id: &str,
    peer_issuers: &crate::gateways::types::PeerIssuers,
    receivers: &crate::identity::ExpectedReceivers,
) -> Result<Option<crate::surface_context::IdentityBindingContext>, crate::protocols::extensions::BindingVpError> {
    let Some(vp_jwt) = vp_jwt else { return Ok(None) };
    let flow = crate::identity::ssi::vp_replay::FLOW_FABRIC_REQUEST;
    match earlier {
        Some(EarlierPresentation::Refused { vp_jwt: refused, detail }) if refused == vp_jwt => {
            return Err(crate::protocols::extensions::BindingVpError { detail, refusal: None });
        }
        Some(EarlierPresentation::Verified(earlier)) if earlier.vp_jwt == vp_jwt => {
            if let Some(vc_issuer) = GLOBAL_VC_ISSUER.get() {
                return crate::protocols::extensions::identity_binding_from_verified(
                    earlier.verified,
                    None,
                    vc_issuer,
                    config_id,
                    Some(peer_issuers),
                    receivers,
                    flow,
                )
                .await;
            }
        }
        _ => {}
    }
    let binding_selector = GLOBAL_VC_ISSUER
        .get()
        .and_then(|vc| {
            crate::identity::IdentitySelector::new(&serde_json::json!({}), vc.clone())
                .ok()
                .map(Arc::new)
        });
    crate::protocols::extensions::extract_identity_binding_vp(
        original_caller_body,
        protocol,
        &binding_selector,
        config_id,
        Some(peer_issuers),
        receivers,
        flow,
    )
    .await
}

async fn extract_caller_identity_inbound(
    surface: &crate::config::agent_surface::AgentSurface,
    channel_id: &str,
    config_id: &str,
    body_bytes: &[u8],
    identity_ext_rules: Option<&crate::config::types::ExtensionRules>,
    mcp_binding: Option<&crate::surface_context::IdentityBindingContext>,
    peer_issuers: &crate::gateways::types::PeerIssuers,
    vc_issuer: Option<&Arc<crate::identity::VCIssuer>>,
    recipient_did: &str,
    presented: &mut crate::identity::ssi::vp_replay::Presented,
    earlier_presentation: &mut Option<EarlierPresentation>,
) -> Result<
    (Option<String>, Option<String>, crate::surface_context::IdentityVerification),
    crate::identity::VpDomainRefusal,
> {
    use crate::surface_context::IdentityVerification;
    if surface.channel_protocol() == crate::config::ChannelProtocol::Mcp {
        return Ok(mcp_binding
            .map(|binding| {
                let verification = if binding.verified {
                    IdentityVerification::Vp
                } else {
                    IdentityVerification::Unverified
                };
                (Some(binding.agent_did.clone()), Some(binding.gateway_did.clone()), verification)
            })
            .unwrap_or((None, None, IdentityVerification::Unverified)));
    }
    let mut caller_identity: Option<String> = None;
    // `Vp` only when the DID came from a presentation that verified and whose
    // issuer is a connection issuer; every other source below is unverified.
    let mut caller_identity_verification = IdentityVerification::Unverified;
    // Once a presented VP has failed, no weaker identity source is consulted.
    let mut presentation_rejected = false;
    let mut caller_issuer_did: Option<String> = None;

    channel_info!(
        config_id,
        "Checking for identity extraction - has_identity_ext_rules: {}, body_empty: {}",
        identity_ext_rules.is_some(),
        body_bytes.is_empty()
    );

    if body_bytes.is_empty() {
        channel_info!(config_id, "GW2: Body is empty, cannot extract identity");
        return Ok((None, None, IdentityVerification::Unverified));
    }

    let body_json = match serde_json::from_slice::<serde_json::Value>(body_bytes) {
        Ok(j) => j,
        Err(_) => {
            channel_info!(config_id, "GW2: Failed to parse body as JSON");
            return Ok((None, None, IdentityVerification::Unverified));
        }
    };
    info!("GW2: Successfully parsed body as JSON, checking for extensions");

    let message = body_json
        .get("params")
        .and_then(|p| p.get("message"))
        .or_else(|| body_json.get("message"));

    if let Some(msg) = message {
        if let Some(extensions) = msg
            .get("extensions")
            .and_then(|e| e.as_array())
        {
            channel_info!(config_id, "GW2: Found {} extension URIs in request", extensions.len());

            // Check if GW1 sent a VP credential (preferred method)
            let has_credential_ext = extensions
                .iter()
                .any(|ext| ext.as_str() == Some(crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION));

            if has_credential_ext {
                channel_debug!(config_id, "GW2: Found identity credential extension (VP) from GW1");

                if let Some(metadata) = msg.get("metadata")
                    && let Some(credential_ext) =
                        metadata.get(crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION)
                {
                    channel_debug!(config_id, "GW2: Found credential extension in metadata");

                    if let Some(vp_jwt) = credential_ext
                        .get("verifiablePresentation")
                        .and_then(|v| v.as_str())
                        && let Some(vc_issuer) = vc_issuer
                    {
                        match vc_issuer
                            .verify_agent_presentation_for(vp_jwt, recipient_did)
                            .await
                            .and_then(|verified| require_peer_issuer(verified, peer_issuers))
                        {
                            Ok(verified) => {
                                presented.add(&verified.presented);
                                let verified_did = verified.holder_did.clone();
                                let identity_fields = verified
                                    .identity_fields
                                    .clone();
                                caller_issuer_did = verified.issuer_did.clone();
                                caller_identity = Some(verified_did.clone());
                                caller_identity_verification = IdentityVerification::Vp;
                                channel_info!(config_id, "✓ GW2: VP verification succeeded for DID: {}", verified_did);
                                let identity_store = vc_issuer.get_identity_store();
                                if let Err(e) = identity_store
                                    .store_external_did(
                                        &verified_did,
                                        identity_fields,
                                        surface
                                            .config_id()
                                            .map(str::to_string),
                                        true,
                                    )
                                    .await
                                {
                                    channel_warn!(config_id, "GW2: Failed to store external DID reference: {}", e);
                                }
                                *earlier_presentation =
                                    Some(EarlierPresentation::Verified(VerifiedIdentityPresentation {
                                        vp_jwt: vp_jwt.to_string(),
                                        verified,
                                    }));
                            }
                            Err(e) => {
                                if let Some(refusal) = e.downcast_ref::<crate::identity::VpDomainRefusal>() {
                                    channel_warn!(config_id, "✗ GW2: VP refused: {:#} - the request is refused", e);
                                    return Err(*refusal);
                                }
                                count_identity_stage_refusal(vp_jwt, &e, earlier_presentation);
                                presentation_rejected = true;
                                channel_warn!(
                                    config_id,
                                    "✗ GW2: VP verification FAILED: {} - request carries no caller identity",
                                    crate::audit::request_events::capped_identity_binding_detail(&format!("{e:#}"))
                                );
                            }
                        }
                    }

                    if caller_identity.is_none()
                        && let Some(did) = credential_ext
                            .get("did")
                            .and_then(|d| d.as_str())
                    {
                        channel_warn!(
                            config_id,
                            "⚠ GW2: Ignoring DID claim from credential extension without a verified VP: {}",
                            crate::audit::request_events::capped_identity_binding_detail(did)
                        );
                        if let Some(vc_issuer) = vc_issuer {
                            let identity_store = vc_issuer.get_identity_store();
                            if let Err(e) = identity_store
                                .store_external_did(
                                    did,
                                    std::collections::HashMap::new(),
                                    surface
                                        .config_id()
                                        .map(str::to_string),
                                    false,
                                )
                                .await
                            {
                                channel_warn!(config_id, "GW2: Failed to store external DID reference: {}", e);
                            }
                        }
                    }
                }
            }

            // The direct-fabric (no transit point) send path injects the caller's
            // identity binding VP under agent-identity-binding/v1 rather than the
            // credential extension. Verify it the same way so the caller DID crosses
            // the fabric hop instead of being re-minted under this gateway's domain.
            if caller_identity.is_none() && !presentation_rejected {
                let has_binding_ext = extensions
                    .iter()
                    .any(|ext| ext.as_str() == Some(crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION));

                if has_binding_ext {
                    channel_info!(config_id, "GW2: Found identity binding VP extension from GW1");

                    if let Some(metadata) = msg.get("metadata")
                        && let Some(binding_ext) =
                            metadata.get(crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION)
                        && let Some(vp_jwt) = binding_ext
                            .get("verifiablePresentation")
                            .and_then(|v| v.as_str())
                        && let Some(vc_issuer) = vc_issuer
                    {
                        match vc_issuer
                            .verify_agent_presentation_for(vp_jwt, recipient_did)
                            .await
                            .and_then(|verified| require_peer_issuer(verified, peer_issuers))
                        {
                            Ok(verified) => {
                                presented.add(&verified.presented);
                                let verified_did = verified.holder_did.clone();
                                let identity_fields = verified
                                    .identity_fields
                                    .clone();
                                caller_issuer_did = verified.issuer_did.clone();
                                caller_identity = Some(verified_did.clone());
                                caller_identity_verification = IdentityVerification::Vp;
                                channel_info!(
                                    config_id,
                                    "✓ GW2: Binding VP verification succeeded for DID: {}",
                                    verified_did
                                );
                                let identity_store = vc_issuer.get_identity_store();
                                if let Err(e) = identity_store
                                    .store_external_did(
                                        &verified_did,
                                        identity_fields,
                                        surface
                                            .config_id()
                                            .map(str::to_string),
                                        true,
                                    )
                                    .await
                                {
                                    channel_warn!(config_id, "GW2: Failed to store external DID reference: {}", e);
                                }
                                *earlier_presentation =
                                    Some(EarlierPresentation::Verified(VerifiedIdentityPresentation {
                                        vp_jwt: vp_jwt.to_string(),
                                        verified,
                                    }));
                            }
                            Err(e) => {
                                if let Some(refusal) = e.downcast_ref::<crate::identity::VpDomainRefusal>() {
                                    channel_warn!(
                                        config_id,
                                        "✗ GW2: Binding VP refused: {:#} - the request is refused",
                                        e
                                    );
                                    return Err(*refusal);
                                }
                                count_identity_stage_refusal(vp_jwt, &e, earlier_presentation);
                                presentation_rejected = true;
                                channel_warn!(
                                    config_id,
                                    "✗ GW2: Binding VP verification FAILED: {} - request carries no caller identity",
                                    crate::audit::request_events::capped_identity_binding_detail(&format!("{e:#}"))
                                );
                            }
                        }
                    }
                }
            }

            // Without a presentation, fall back to the raw identity extension. A
            // presentation that failed verification blocks this: the request then
            // carries no caller identity at all.
            if caller_identity.is_none() && !presentation_rejected {
                let has_identity_ext = extensions
                    .iter()
                    .any(|ext| ext.as_str() == Some(crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION));

                if has_identity_ext {
                    channel_info!(config_id, "GW2: No VP found, checking raw identity extension");

                    if let Some(metadata) = msg.get("metadata") {
                        if let Some(identity_ext) = metadata.get(crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION) {
                            channel_info!(
                                config_id,
                                "GW2: Found identity extension in metadata ({} bytes)",
                                identity_ext.to_string().len()
                            );

                            if let Some(did) = identity_ext
                                .get("did")
                                .and_then(|d| d.as_str())
                            {
                                channel_warn!(
                                    config_id,
                                    "GW2: Ignoring caller-asserted did in raw identity extension: {}",
                                    did
                                );
                            }
                            let identity_selector =
                                if let (Some(ext_rules), Some(vc_issuer)) = (identity_ext_rules, vc_issuer) {
                                    if let Some(json_schema) = &ext_rules.json_schema {
                                        match crate::identity::IdentitySelector::new(json_schema, vc_issuer.clone()) {
                                            Ok(selector) if selector.has_identity_fields() => Some(Arc::new(selector)),
                                            _ => None,
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };

                            if let Some(ref selector) = identity_selector {
                                channel_info!(config_id, "GW2: Computing caller identity using IdentitySelector");
                                match selector
                                    .compute_identity(
                                        identity_ext,
                                        channel_id,
                                        surface
                                            .config_id()
                                            .map(str::to_string),
                                        surface.tenant_id.as_deref(),
                                        surface.issuer_id.clone(),
                                        crate::identity::filesystem::IdentityOrigin::ExternalCaller,
                                    )
                                    .await
                                {
                                    Ok(identity_result) => {
                                        caller_identity = Some(identity_result.did.clone());
                                        crate::observability::record_caller_did_on_current_span(&identity_result.did);
                                        channel_info!(
                                            config_id,
                                            "GW2: Caller identity computed: {} (is_new: {})",
                                            identity_result.did,
                                            identity_result.is_new
                                        );
                                        if identity_result.is_new
                                            && let Some(notif_store) = GLOBAL_NOTIFICATION_STORE.get()
                                        {
                                            let did_clone = identity_result.did.clone();
                                            let channel_id_clone = channel_id.to_string();
                                            let notif = (*notif_store).clone();
                                            crate::observability::spawn_traced_task(
                                                "integration.identity_appeared",
                                                async move {
                                                    crate::integrations::async_triggers::trigger_identity_appeared(
                                                        Some(notif.clone()),
                                                        &did_clone,
                                                        &channel_id_clone,
                                                    )
                                                    .await;
                                                },
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        channel_warn!(config_id, "GW2: Failed to compute caller identity: {}", e);
                                    }
                                }
                            }

                            if caller_identity.is_none() {
                                channel_info!(config_id, "GW2: No IdentitySelector available, using SHA256 fallback");
                                let identity_value = identity_ext
                                    .get("agentIdentity")
                                    .or_else(|| identity_ext.get("agentId"))
                                    .or_else(|| identity_ext.get("id"))
                                    .or_else(|| identity_ext.get("agent_id"));

                                let hash_input = if let Some(id_val) = identity_value {
                                    serde_json::to_string(id_val).unwrap_or_default()
                                } else {
                                    let mut without_did = identity_ext.clone();
                                    if let Some(fields) = without_did.as_object_mut() {
                                        fields.remove("did");
                                    }
                                    serde_json::to_string(&without_did).unwrap_or_default()
                                };

                                use sha2::{Digest, Sha256};
                                let mut hasher = Sha256::new();
                                hasher.update(hash_input.as_bytes());
                                let hash = hasher.finalize();
                                let hash_str = format!("sha256:{:x}", hash);
                                caller_identity = Some(hash_str.clone());
                                channel_info!(config_id, "GW2: Caller identity computed from SHA256: {}", hash_str);
                            }
                        } else {
                            channel_info!(config_id, "GW2: Raw identity extension declared but not found in metadata");
                        }
                    } else {
                        channel_info!(config_id, "GW2: No metadata found for raw identity extension");
                    }
                } else {
                    channel_info!(config_id, "GW2: No raw identity extension declared (VP or raw)");
                }
            }
        } else {
            channel_info!(config_id, "GW2: No extensions array found in message");
        }
    } else {
        channel_info!(config_id, "GW2: No message object found in body");

        if let Ok(Some(metadata)) = crate::mcp::meta::read_metadata(&body_json) {
            channel_info!(config_id, "GW2: Found _meta field, checking for identity credential (MCP format)");

            if let Some(credential_ext) = metadata.get(crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY) {
                channel_info!(config_id, "GW2: Found identity credential extension in _meta (MCP format)");

                if let Some(vp_jwt) = credential_ext
                    .get("verifiablePresentation")
                    .and_then(|v| v.as_str())
                    && let Some(vc_issuer) = vc_issuer
                {
                    match vc_issuer
                        .verify_agent_presentation_for(vp_jwt, recipient_did)
                        .await
                        .and_then(|verified| require_peer_issuer(verified, peer_issuers))
                    {
                        Ok(verified) => {
                            presented.add(&verified.presented);
                            let verified_did = verified.holder_did.clone();
                            let identity_fields = verified
                                .identity_fields
                                .clone();
                            caller_issuer_did = verified.issuer_did.clone();
                            caller_identity = Some(verified_did.clone());
                            caller_identity_verification = IdentityVerification::Vp;
                            channel_info!(
                                config_id,
                                "✓ GW2: VP verification succeeded for DID (from _meta): {}",
                                verified_did
                            );
                            let identity_store = vc_issuer.get_identity_store();
                            if let Err(e) = identity_store
                                .store_external_did(
                                    &verified_did,
                                    identity_fields,
                                    surface
                                        .config_id()
                                        .map(str::to_string),
                                    true,
                                )
                                .await
                            {
                                channel_warn!(config_id, "GW2: Failed to store external DID reference: {}", e);
                            }
                        }
                        Err(e) => {
                            if let Some(refusal) = e.downcast_ref::<crate::identity::VpDomainRefusal>() {
                                channel_warn!(
                                    config_id,
                                    "✗ GW2: VP refused (from _meta): {:#} - the request is refused",
                                    e
                                );
                                return Err(*refusal);
                            }
                            crate::identity::ssi::vp_replay::track_verify_refusal(
                                crate::identity::ssi::vp_replay::FLOW_FABRIC_REQUEST,
                                &e,
                            );
                            presentation_rejected = true;
                            channel_warn!(
                                config_id,
                                "✗ GW2: VP verification FAILED (from _meta): {} - request carries no caller identity",
                                crate::audit::request_events::capped_identity_binding_detail(&format!("{e:#}"))
                            );
                            if let Some(did) = credential_ext
                                .get("did")
                                .and_then(|d| d.as_str())
                            {
                                let identity_store = vc_issuer.get_identity_store();
                                if let Err(store_err) = identity_store
                                    .store_external_did(
                                        did,
                                        std::collections::HashMap::new(),
                                        surface
                                            .config_id()
                                            .map(str::to_string),
                                        false,
                                    )
                                    .await
                                {
                                    channel_warn!(config_id, "GW2: Failed to store unverified DID: {}", store_err);
                                }
                            }
                        }
                    }
                }
            } else {
                channel_info!(config_id, "GW2: No identity credential found in _meta field");
            }
        }
    }

    channel_info!(
        config_id,
        "Request inspection - caller_identity: {:?} ({:?}, presentation_rejected: {})",
        caller_identity,
        caller_identity_verification,
        presentation_rejected
    );
    Ok((caller_identity, caller_issuer_did, caller_identity_verification))
}

async fn evaluate_gateway_policy_for_fabric(
    global_policy: Option<&crate::policies::GlobalPolicyManager>,
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
    method: &str,
    path: &str,
    headers: Option<&serde_json::Map<String, Value>>,
    from_did: Option<String>,
    authenticated_identity: Option<&crate::source_auth::AuthenticatedIdentity>,
    source_auth_context: Option<&crate::surface_context::SourceAuthContext>,
    mcp_context: Option<&crate::surface_context::McpContext>,
    payment: Option<&crate::surface_context::PaymentContext>,
) -> Result<(), ForwardRefusal> {
    // Appliance-wide (global) gateway policy — enforced deny-overrides ahead of
    // the per-gateway policy, evaluated on every fabric request (public
    // discovery reads included, as on the direct path) regardless of the
    // gateway's own OPA configuration. Gateway OPA never sees caller-leg
    // trust check results (those run post-identity and feed only surface OPA).
    if let Some(global_pm) = global_policy
        && global_pm.has_global(crate::policies::global_policy::PLANE_GATEWAY)
    {
        let http_headers = crate::surface_context::filter_sensitive_json_headers(headers);
        let mut g_input = crate::surface_context::PolicyInput::new(
            method,
            path,
            http_headers,
            "inbound",
            from_did.clone(),
            None,
            surface
                .config_id()
                .map(str::to_string),
            &surface.name,
        );
        g_input.source_auth = source_auth_context.cloned();
        g_input.mcp = mcp_context.cloned();
        g_input.payment = payment.cloned();
        let g_input_value = serde_json::to_value(&g_input).unwrap_or_default();
        let gd = global_pm.evaluate_global(crate::policies::global_policy::PLANE_GATEWAY, &g_input_value);
        let self_gateway_id = GLOBAL_GATEWAY_POLICY_MANAGER
            .get()
            .and_then(|pm| pm.get_self_gateway_id());
        let global_policy_name = gd.policy_name.as_deref();
        crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
            scope: crate::observability::PolicyScope::Gateway,
            flow: crate::observability::PolicyFlow::Fabric,
            allow: gd.allow,
            reason: gd.reason.as_deref(),
            policy_id: Some(crate::policies::GATEWAY_POLICY_PACKAGE),
            policy_definition_id: gd.policy_id.as_deref(),
            policy_name: global_policy_name,
            surface_id: surface.config_id(),
            surface_name: Some(surface.name.as_str()),
            http_method: Some(method),
            path: Some(path),
            identity: authenticated_identity,
            gateway_did: self_gateway_id.as_deref(),
            policy_version: gd.version,
            policy_content_hash: gd.content_hash.as_deref(),
            ..Default::default()
        });
        if !gd.allow {
            info!(channel = config_id, "[GW-POLICY] GW2 fabric path: blocked by appliance-wide gateway policy");
            return Err(ForwardRefusal::AppliancePolicyDenied);
        }
    }

    // The per-gateway policy does not apply to public discovery reads.
    if crate::proxy::paths::is_public_request(method, path) {
        return Ok(());
    }

    if let Some(gw_pm) = GLOBAL_GATEWAY_POLICY_MANAGER.get()
        && let Some(self_gateway_id) = gw_pm.get_self_gateway_id()
        && gw_pm.is_enforced(&self_gateway_id)
    {
        info!(
            channel = config_id,
            path = path,
            self_gateway_id = %self_gateway_id,
            "[GW-POLICY] GW2 fabric path: evaluating gateway-level OPA policy"
        );

        let http_headers = crate::surface_context::filter_sensitive_json_headers(headers);
        let mut gw_input = crate::surface_context::PolicyInput::new(
            method,
            path,
            http_headers,
            "inbound",
            from_did,
            None,
            surface
                .config_id()
                .map(str::to_string),
            &surface.name,
        );
        gw_input.source_auth = source_auth_context.cloned();
        gw_input.mcp = mcp_context.cloned();
        gw_input.payment = payment.cloned();
        // Gateway OPA never sees caller-leg trust check results — the
        // caller-leg Trust Check stage runs post-identity in
        // `enrich_and_evaluate_surface_policies` and is observed only by
        // surface OPA.
        let gw_input_value = serde_json::to_value(&gw_input).unwrap_or_default();
        let (gw_policy_def_id, gw_policy_version, gw_policy_hash) = match gw_pm.policy_evidence(&self_gateway_id) {
            Some((id, v, h)) => (id, v, Some(h)),
            None => (None, None, None),
        };
        let gw_policy_name = gw_pm
            .resolve_policy_name(gw_policy_def_id.as_deref())
            .await;

        match gw_pm.evaluate_policy_decision(&self_gateway_id, gw_input_value) {
            Ok(decision) if decision.allow => {
                crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
                    scope: crate::observability::PolicyScope::Gateway,
                    flow: crate::observability::PolicyFlow::Fabric,
                    allow: true,
                    policy_id: Some(crate::policies::GATEWAY_POLICY_PACKAGE),
                    policy_definition_id: gw_policy_def_id.as_deref(),
                    policy_name: gw_policy_name.as_deref(),
                    surface_id: surface.config_id(),
                    surface_name: Some(surface.name.as_str()),
                    http_method: Some(method),
                    path: Some(path),
                    identity: authenticated_identity,
                    gateway_did: Some(&self_gateway_id),
                    policy_version: gw_policy_version,
                    policy_content_hash: gw_policy_hash.as_deref(),
                    ..Default::default()
                });
            }
            Ok(decision) => {
                crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
                    scope: crate::observability::PolicyScope::Gateway,
                    flow: crate::observability::PolicyFlow::Fabric,
                    allow: false,
                    reason: decision.reason.as_deref(),
                    policy_id: Some(crate::policies::GATEWAY_POLICY_PACKAGE),
                    policy_definition_id: gw_policy_def_id.as_deref(),
                    policy_name: gw_policy_name.as_deref(),
                    surface_id: surface.config_id(),
                    surface_name: Some(surface.name.as_str()),
                    http_method: Some(method),
                    path: Some(path),
                    identity: authenticated_identity,
                    gateway_did: Some(&self_gateway_id),
                    policy_version: gw_policy_version,
                    policy_content_hash: gw_policy_hash.as_deref(),
                    ..Default::default()
                });
                return Err(ForwardRefusal::GatewayPolicyDenied);
            }
            Err(e) => {
                info!(channel = config_id, "[GW-POLICY] GW2: gateway-level policy evaluation error (denying): {}", e);
                return Err(fabric_gateway_policy_error(crate::observability::PolicyDecisionEvent {
                    scope: crate::observability::PolicyScope::Gateway,
                    flow: crate::observability::PolicyFlow::Fabric,
                    policy_id: Some(crate::policies::GATEWAY_POLICY_PACKAGE),
                    policy_definition_id: gw_policy_def_id.as_deref(),
                    policy_name: gw_policy_name.as_deref(),
                    surface_id: surface.config_id(),
                    surface_name: Some(surface.name.as_str()),
                    http_method: Some(method),
                    path: Some(path),
                    identity: authenticated_identity,
                    gateway_did: Some(&self_gateway_id),
                    policy_version: gw_policy_version,
                    policy_content_hash: gw_policy_hash.as_deref(),
                    ..Default::default()
                }));
            }
        }
    } else {
        info!(
            channel = config_id,
            path = path,
            has_manager = GLOBAL_GATEWAY_POLICY_MANAGER
                .get()
                .is_some(),
            "[GW-POLICY] GW2 fabric path: no gateway-level OPA policy configured, allowing"
        );
    }

    Ok(())
}

/// The caller a Fabric receive request carries, as policy sees it: a DID-shaped caller
/// identity is its `did`, and every caller identity is its `identity_hash`.
fn fabric_caller_extension_identity(
    caller_identity: Option<&str>,
    verification: crate::surface_context::IdentityVerification,
) -> Option<crate::surface_context::ExtensionIdentityContext> {
    caller_identity.map(|id| crate::surface_context::ExtensionIdentityContext {
        verification,
        did: id
            .starts_with("did:")
            .then(|| id.to_string()),
        identity_hash: Some(id.to_string()),
    })
}

/// `input.a2a` of a Fabric receive request to an A2A or AP2 surface, as surface policy sees it.
fn fabric_receive_a2a_context(
    surface: &crate::config::agent_surface::AgentSurface,
    body_bytes: &[u8],
) -> Option<crate::surface_context::A2aContext> {
    if !matches!(surface.channel_protocol(), crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2)
    {
        return None;
    }
    serde_json::from_slice::<Value>(body_bytes)
        .ok()
        .map(|body| crate::surface_context::A2aContext::from_request_body(&body))
}

/// The caller of a Fabric receive request, as the gateway caller rule sees it.
struct FabricCaller<'a> {
    identity: Option<&'a str>,
    issuer_did: Option<&'a str>,
    verification: crate::surface_context::IdentityVerification,
}

/// Evaluate the gateway caller rule, appliance-wide then the gateway's own, on a Fabric
/// receive request once its caller is extracted. Public discovery reads skip it.
#[allow(clippy::too_many_arguments)]
async fn enforce_gateway_caller_rule_for_fabric(
    surface: &crate::config::agent_surface::AgentSurface,
    method: &str,
    path: &str,
    headers: Option<&serde_json::Map<String, Value>>,
    from_did: Option<String>,
    authenticated_identity: Option<&crate::source_auth::AuthenticatedIdentity>,
    source_auth_context: Option<&crate::surface_context::SourceAuthContext>,
    mcp_context: Option<&crate::surface_context::McpContext>,
    payment: Option<&crate::surface_context::PaymentContext>,
    body_bytes: &[u8],
    caller: FabricCaller<'_>,
) -> Result<(), ForwardRefusal> {
    let gateway_policy_manager = GLOBAL_GATEWAY_POLICY_MANAGER
        .get()
        .map(Arc::as_ref);
    if crate::proxy::paths::is_public_request(method, path)
        || !crate::proxy::handler::gateway_caller_rule_defined(gateway_policy_manager)
    {
        return Ok(());
    }
    let mut input = crate::surface_context::PolicyInput::new(
        method,
        path,
        crate::surface_context::filter_sensitive_json_headers(headers),
        "inbound",
        from_did,
        None,
        surface
            .config_id()
            .map(str::to_string),
        &surface.name,
    );
    input.source_auth = source_auth_context.cloned();
    input.mcp = mcp_context.cloned();
    input.a2a = fabric_receive_a2a_context(surface, body_bytes);
    input.payment = payment.cloned();
    input.extension_identity = fabric_caller_extension_identity(caller.identity, caller.verification);
    let input = crate::proxy::handler::gateway_caller_rule_input(input, caller.issuer_did);
    let caller_did = caller
        .identity
        .filter(|id| id.starts_with("did:"));
    let self_gateway_id = gateway_policy_manager.and_then(|pm| pm.get_self_gateway_id());
    crate::proxy::handler::enforce_gateway_caller_rule(
        gateway_policy_manager,
        &input,
        crate::observability::PolicyDecisionEvent {
            flow: crate::observability::PolicyFlow::Fabric,
            surface_id: surface.config_id(),
            surface_name: Some(surface.name.as_str()),
            http_method: Some(method),
            path: Some(path),
            identity: authenticated_identity,
            actor_did: caller_did,
            gateway_did: self_gateway_id.as_deref(),
            ..Default::default()
        },
    )
    .await
    .map_err(ForwardRefusal::from)
}

/// The surface-plane policies a Fabric request must pass, as on the direct path.
#[derive(Debug, PartialEq)]
struct FabricSurfacePolicies {
    /// The appliance-wide surface policy, enforced on every request whatever
    /// the surface's own OPA configuration and path.
    global: bool,
    /// The surface's own policy: `None` when it does not apply (OPA off, or a
    /// public discovery request), otherwise whether a compiled policy can run.
    surface: Option<Result<(), crate::observability::PolicyEvaluationError>>,
}

impl FabricSurfacePolicies {
    fn any(&self) -> bool {
        self.global || self.surface.is_some()
    }
}

fn fabric_surface_policies(
    surface_opa_enabled: bool,
    public_request: bool,
    has_global_surface_policy: bool,
    policy_manager: Option<&crate::policies::SurfacePolicyManager>,
    config_id: &str,
    variant_alias: Option<&str>,
) -> FabricSurfacePolicies {
    use crate::observability::PolicyEvaluationError;
    let surface = (surface_opa_enabled && !public_request).then(|| match policy_manager {
        None => Err(PolicyEvaluationError::NoPolicyManager),
        Some(pm) if pm.has_policy_for_variant(config_id, variant_alias) => Ok(()),
        Some(_) => Err(PolicyEvaluationError::PolicyNotCompiled),
    });
    FabricSurfacePolicies {
        global: has_global_surface_policy,
        surface,
    }
}

/// Injects custom metadata and trust registry extensions into the request body,
/// then evaluates surface-level OPA policies. Returns the (potentially modified)
/// body bytes on allow, or why the request was refused.
async fn enrich_and_evaluate_surface_policies(
    appliance_policy: Option<&crate::policies::GlobalPolicyManager>,
    surface_policy: Option<&crate::policies::SurfacePolicyManager>,
    surface: &crate::config::agent_surface::AgentSurface,
    channel_id: &str,
    config_id: &str,
    method: &str,
    path: &str,
    original_caller_body: &bytes::Bytes,
    headers: Option<&serde_json::Map<String, Value>>,
    from_did: Option<String>,
    payment_context: Option<crate::surface_context::PaymentContext>,
    caller_identity: Option<&String>,
    caller_identity_verification: crate::surface_context::IdentityVerification,
    caller_issuer_did: Option<&String>,
    authenticated_identity: Option<&crate::source_auth::AuthenticatedIdentity>,
    source_auth_context: Option<&crate::surface_context::SourceAuthContext>,
    variant_alias: Option<&str>,
    request_id: Option<&str>,
    mcp_binding: Option<&crate::surface_context::IdentityBindingContext>,
    peer_issuers: &crate::gateways::types::PeerIssuers,
    mcp_context: Option<&crate::surface_context::McpContext>,
    recipient_did: &str,
    presented: &mut crate::identity::ssi::vp_replay::Presented,
    earlier_presentation: Option<EarlierPresentation>,
    received_vp: &mut Option<crate::delegation_vault::audit::DelegationAuditEvent>,
) -> Result<bytes::Bytes, ForwardRefusal> {
    // Caller-leg Trust Check stage runs further down (post-identity);
    // gateway OPA on GW2 already ran in `evaluate_gateway_policy_for_fabric`
    // and never sees caller-leg results.
    let mut trust_check_results: Option<crate::trust_registry_verification::TrustCheckResultsContext> = None;

    // `original_caller_body` stays the caller's ORIGINAL body; GW2-side
    // mutation (custom metadata / trust-registry injection below) works on this
    // copy. The caller-leg agent context (esp. `provider_did`) is extracted from
    // the caller's trust-registry extension in `metadata`, which a later GW2
    // injection could overwrite — so the caller Trust Check seam parses the
    // pre-injection bytes. `Bytes::clone` is a cheap refcount bump. Mirrors the
    // direct-inbound path, which builds the caller agent context from the
    // pre-injection body.
    let mut body_bytes = original_caller_body.clone();

    // Inject custom metadata if enabled on THIS gateway (GW2)
    if let Some(custom_metadata) = surface.custom_metadata()
        && custom_metadata.enabled
        && method.to_uppercase() == "POST"
        && !body_bytes.is_empty()
    {
        channel_info!(config_id, "Attempting to inject custom metadata for channel {}", channel_id);
        match crate::a2a::inject_custom_metadata_extension(
            &body_bytes,
            custom_metadata,
            channel_id,
            &None,
            crate::protocols::MetadataRuntimeContext::for_surface(surface, request_id),
        )
        .await
        {
            Ok(modified_bytes) => {
                channel_info!(
                    config_id,
                    "GW2: Custom metadata extension injected (original: {} bytes, new: {} bytes)",
                    body_bytes.len(),
                    modified_bytes.len()
                );
                body_bytes = modified_bytes;
            }
            Err(e) => {
                channel_warn!(config_id, "GW2: Failed to inject custom metadata extension, using original body: {}", e);
            }
        }
    }

    let is_agent_card_request = crate::proxy::paths::is_public_request(method, path);

    // ── Trust Check stage (caller leg) ──────────────────────────────────────
    // GW2 fabric-receive counterpart of the direct-inbound caller seam in
    // `proxy::handler`. Runs after the caller's verified identity is in hand
    // (so `extension_identity` is populated) and before surface OPA reads
    // `trust_check_results`. Gateway OPA on GW2 already ran above and never
    // sees these results. Caller-only by construction. No-op when the
    // caller-leg list is empty.
    //
    // Skipped on discovery requests (`.well-known/agent-card.json` etc., per
    // `is_public_path`) — surface OPA bypasses the same requests. Discovery is
    // unauthenticated by design so the caller-leg check has no caller to
    // verify; running it would only emit a spurious `TEMPLATE_RESOLUTION_FAILED`
    // and burn a trust-registry round-trip whose result nobody reads.
    {
        let caller_elements = &surface
            .access_point
            .trust_check_list;
        if !caller_elements.is_empty()
            && !is_agent_card_request
            && let Some(manager) = get_trust_registry_listener_manager()
        {
            let client =
                crate::trust_registry_verification::TrqpListenerClient::new(manager, surface.tenant_id.as_deref());
            let http_headers = crate::surface_context::filter_sensitive_json_headers(headers);
            let mut probe_input = crate::surface_context::PolicyInput::new(
                method,
                path,
                http_headers,
                "inbound",
                from_did.clone(),
                None,
                surface
                    .config_id()
                    .map(str::to_string),
                &surface.name,
            );
            if let Some(ref mut ch) = probe_input.channel {
                ch.variant_alias = variant_alias.map(|s| s.to_string());
            }
            probe_input.extension_identity = caller_identity.map(|id| {
                let did = if id.starts_with("did:") {
                    Some(id.to_string())
                } else {
                    None
                };
                crate::surface_context::ExtensionIdentityContext {
                    verification: caller_identity_verification,
                    did,
                    identity_hash: Some(id.to_string()),
                }
            });
            probe_input.source_auth = source_auth_context.cloned();
            probe_input.payment = payment_context.clone();
            // Populate `input.mcp` for MCP surfaces so caller-leg Trust Check
            // templates referencing `{{ input.mcp.* }}` resolve on the fabric
            // path exactly as they do on the direct-inbound path.
            if surface.channel_protocol() == crate::config::ChannelProtocol::Mcp {
                probe_input.mcp = mcp_context
                    .cloned()
                    .or_else(|| crate::mcp::build_mcp_context(original_caller_body));
            }
            // Populate `input.agent` for caller-leg templates (esp.
            // `{{ input.agent.provider_did }}`). `provider_did`/`authority_did`
            // are extracted synchronously from the caller's trust-registry
            // extension — `tr_manager = None` skips the recognition queries the
            // template doesn't need, so this stays cheap. Without this the
            // fabric-receive path left `input.agent` empty and every
            // provider_did template failed with TEMPLATE_RESOLUTION_FAILED,
            // while the direct-inbound path worked (it sets `probe_input.agent`).
            let caller_body_json: Option<serde_json::Value> = serde_json::from_slice(original_caller_body).ok();
            probe_input.agent = Some(
                crate::policies::build_agent_context_for_protocol(
                    surface.channel_protocol(),
                    caller_body_json.as_ref(),
                    None,
                    None,
                    surface.tenant_id.as_deref(),
                    // Caller leg: skip the TR-extension / identity-credential
                    // cross-check so a payload carrying a TR extension without a
                    // matching identity credential still surfaces `provider_did`
                    // to the caller-leg Trust Check template (matches the
                    // direct-inbound caller seam in `proxy::handler`).
                    false,
                )
                .await,
            );

            if let Some(issuer) = caller_issuer_did
                && let Some(agent) = probe_input.agent.as_mut()
            {
                agent.identity_issuer_did = Some(issuer.clone());
            }
            probe_input.normalize_caller_did();
            trust_check_results = crate::trust_registry_verification::run_caller_trust_check(
                surface.surface_id.as_str(),
                caller_elements,
                &probe_input,
                &client,
            )
            .await;
        }
    }

    // ── Trust Check stage (target leg, A2A Proxy target) ───────────────────
    // Mirror the direct-inbound A2A Proxy seam: there is no upstream A2A
    // agent-card endpoint behind Direct Line, so synthesize the target card and
    // expose target-leg results to surface OPA before adapter dispatch.
    {
        let target_elements = &surface
            .target
            .trust_check_list;
        if !target_elements.is_empty()
            && surface
                .target
                .endpoint
                .starts_with("a2a-proxy://")
        {
            let card_json = crate::a2a_proxies::resolve_prepared_agent_card_for_endpoint(
                GLOBAL_A2A_PROXY_STORE
                    .get()
                    .cloned(),
                &surface.target.endpoint,
                surface,
                &surface.name,
                GLOBAL_VC_ISSUER.get(),
            )
            .await
            .ok()
            .flatten()
            .map(|prepared| prepared.card);

            if let (Some(card_json), Some(manager)) = (card_json, get_trust_registry_listener_manager()) {
                let body_json: Option<serde_json::Value> = serde_json::from_slice(&body_bytes).ok();
                let agent_ctx = crate::policies::build_agent_context(
                    body_json.as_ref(),
                    Some(&card_json),
                    Some(manager.as_ref()),
                    surface.tenant_id.as_deref(),
                    true,
                )
                .await;
                let http_headers = crate::surface_context::filter_sensitive_json_headers(headers);
                let mut probe_input = crate::surface_context::PolicyInput::new(
                    method,
                    path,
                    http_headers,
                    "inbound",
                    from_did.clone(),
                    None,
                    surface
                        .config_id()
                        .map(str::to_string),
                    &surface.name,
                );
                if let Some(ref mut ch) = probe_input.channel {
                    ch.variant_alias = variant_alias.map(|s| s.to_string());
                }
                probe_input.extension_identity = caller_identity.map(|id| {
                    let did = if id.starts_with("did:") {
                        Some(id.to_string())
                    } else {
                        None
                    };
                    crate::surface_context::ExtensionIdentityContext {
                        verification: caller_identity_verification,
                        did,
                        identity_hash: Some(id.to_string()),
                    }
                });
                probe_input.source_auth = source_auth_context.cloned();
                probe_input.payment = payment_context.clone();
                probe_input.agent = Some(agent_ctx);
                if matches!(
                    surface.channel_protocol(),
                    crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2
                ) && let Some(body) = body_json.as_ref()
                {
                    let a2a_method = body
                        .get("method")
                        .and_then(|m| m.as_str())
                        .map(|s| s.to_string());
                    let message = body
                        .get("params")
                        .and_then(|p| p.get("message"))
                        .or_else(|| body.get("message"))
                        .cloned();
                    probe_input.a2a = Some(crate::surface_context::A2aContext::new(a2a_method, message));
                }
                probe_input.normalize_caller_did();
                let probe_value = serde_json::to_value(&probe_input).unwrap_or_default();
                if let Some(target_results) = crate::trust_registry_verification::run_trust_check_stage(
                    surface.surface_id.as_str(),
                    crate::trust_registry_verification::TrustCheckLeg::Target,
                    target_elements,
                    &probe_value,
                    &crate::trust_registry_verification::TrqpListenerClient::new(manager, surface.tenant_id.as_deref()),
                )
                .await
                {
                    let mut merged = trust_check_results
                        .take()
                        .unwrap_or_default();
                    merged.target = target_results.target;
                    trust_check_results = Some(merged);
                }
            } else {
                let mut merged = trust_check_results
                    .take()
                    .unwrap_or_default();
                merged.target =
                    crate::trust_registry_verification::trust_check_element::expand_authorities(target_elements)
                        .iter()
                        .map(|elem| {
                            crate::trust_registry_verification::synthesize_failure(
                                elem,
                                crate::trust_registry_verification::AGENT_CARD_UNAVAILABLE,
                                "A2A proxy target agent card could not be synthesized".to_string(),
                            )
                        })
                        .collect();
                trust_check_results = Some(merged);
            }
        }
    }

    let policies = fabric_surface_policies(
        surface.opa_enabled(),
        is_agent_card_request,
        appliance_policy.is_some_and(|pm| pm.has_global(crate::policies::global_policy::PLANE_AGENT_SURFACE)),
        surface_policy,
        config_id,
        variant_alias,
    );
    channel_info!(config_id, "GW2: opa_enabled={} surface policies={:?}", surface.opa_enabled(), policies);
    // Extract + verify the inbound identity binding VP (from the upstream
    // gateway) on every request, with or without a policy, so a misaddressed
    // one is refused and its proofs are claimed, and so `input.identity_binding`
    // is available to surface OPA on the fabric-receive path, mirroring the
    // direct-inbound path in `proxy::handler`. Verification uses the global VC issuer via a
    // permissive selector (the schema is irrelevant to VP verification), and
    // a JWT the caller identity stage already verified, or refused and counted
    // for its lifetime, is not verified again.
    // The trust anchor for the binding issuer is the sending connection's
    // issuers (its attested issuer DID plus the issuers an operator trusts
    // for that connection). That connection is resolved from `from_did`,
    // which comes from the authcrypt envelope, so a peer cannot claim
    // another peer's DID. With no anchor the binding is surfaced to OPA as
    // unverified rather than trusted.
    // The binding VP lives in the caller's original (pre-injection) body.
    let identity_binding = if surface.channel_protocol() == crate::config::ChannelProtocol::Mcp {
        mcp_binding.cloned()
    } else {
        let received_vp_jwt = crate::protocols::extensions::extract_identity_binding_vp_jwt(
            original_caller_body,
            &surface.channel_protocol(),
        );
        let binding_result = verify_fabric_binding(
            received_vp_jwt.as_deref(),
            earlier_presentation,
            original_caller_body,
            &surface.channel_protocol(),
            config_id,
            peer_issuers,
            &crate::identity::ExpectedReceivers::dids([recipient_did]),
        )
        .await;
        let binding_trace_id = crate::observability::policy_audit::current_span_trace_id();
        let binding_facts = crate::audit::request_events::RequestFacts {
            surface_id: config_id,
            channel_name: &surface.name,
            trace_id: binding_trace_id.as_deref(),
            via_fabric: true,
        };
        // A presentation travels in the request body, so a bodiless GET or HEAD,
        // such as an agent-card fetch at whatever card location the sending
        // gateway asks for, and a DIDComm message record no identity binding.
        let bodiless_read = (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
            && original_caller_body.is_empty();
        let expects_presentation = matches!(
            surface.channel_protocol(),
            crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2
        ) && !is_agent_card_request
            && !bodiless_read;
        if expects_presentation {
            crate::observability::identity_binding_audit::audit_extraction(&binding_facts, None, &binding_result);
        }
        if let Err(crate::protocols::extensions::BindingVpError {
            refusal: Some(crate::identity::ssi::vp_replay::PresentationRefusal::Receiver(refusal)),
            ..
        }) = &binding_result
        {
            channel_warn!(config_id, "GW2: Identity binding VP refused: {}", refusal);
            crate::audit::request_events::request_rejected(
                &binding_facts,
                crate::audit::request_events::RejectionStage::Admission,
                crate::audit::request_events::RejectionReason::ExtensionRejected,
                axum::http::StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
                None,
            );
            return Err(ForwardRefusal::PresentationRefused);
        }
        // The received VP's `vp_injected` record, written once the request is
        // admitted, so a presentation already used leaves no record of it.
        if let Ok(Some(ref binding)) = binding_result
            && crate::delegation_vault::audit::identity_binding_vp_audit_enabled()
            && let Some(vp_jwt) = received_vp_jwt.as_deref()
        {
            *received_vp =
                Some(crate::delegation_vault::audit::vp_injected_event(crate::delegation_vault::audit::VpInjection {
                    agent_did: Some(binding.agent_did.as_str()),
                    user_hash: None,
                    surface_id: surface.config_id(),
                    channel_name: &surface.name,
                    target_endpoint: &surface.target.endpoint,
                    protocol: &format!("{:?}", surface.channel_protocol()).to_lowercase(),
                    mcp_tool_name: None,
                    vp_jwt,
                    trace_id: binding_trace_id.as_deref(),
                    detail: "request_path_fabric_received".to_string(),
                    caller: crate::delegation_vault::audit::binding_caller_context(binding),
                    via_fabric: true,
                }));
        }
        match binding_result {
            Ok(binding) => {
                if let Some(binding) = &binding {
                    presented.add(&binding.presented);
                }
                binding
            }
            Err(e) => {
                channel_warn!(
                    config_id,
                    "GW2: Identity binding VP present but invalid: {}",
                    crate::audit::request_events::capped_identity_binding_detail(&e.to_string())
                );
                None
            }
        }
    };
    if policies.any() {
        channel_info!(config_id, "GW2: Starting surface-level OPA policy evaluation");

        let body_json: Option<serde_json::Value> = serde_json::from_slice(&body_bytes).ok();
        channel_info!(config_id, "GW2: Body parsed for OPA: {}", body_json.is_some());
        let body_ref = body_json.as_ref();
        let tr_manager = get_trust_registry_listener_manager();
        channel_info!(config_id, "GW2: Trust registry listener manager available: {}", tr_manager.is_some());

        // Fetch agent card from the backend target endpoint,
        // respecting override_agent_card_location if configured. A2A Proxy
        // targets are internal adapter references, so synthesize the same card
        // used by discovery and target-leg Trust Check instead of trying to
        // fetch `a2a-proxy://...` over HTTP.
        let card_json: Option<serde_json::Value> = if surface
            .target_endpoint()
            .starts_with("a2a-proxy://")
        {
            crate::a2a_proxies::resolve_prepared_agent_card_for_endpoint(
                GLOBAL_A2A_PROXY_STORE
                    .get()
                    .cloned(),
                surface.target_endpoint(),
                surface,
                &surface.name,
                GLOBAL_VC_ISSUER.get(),
            )
            .await
            .ok()
            .flatten()
            .map(|prepared| prepared.card)
        } else {
            policy_agent_card(surface, config_id).await
        };
        channel_info!(config_id, "GW2: Agent card obtained: {}", card_json.is_some());
        let agent_ctx = crate::policies::build_agent_context(
            body_ref,
            card_json.as_ref(),
            tr_manager.as_deref(),
            surface.tenant_id.as_deref(),
            true,
        )
        .await;
        channel_info!(config_id, "GW2: Agent context built: trust_verification={:?}", agent_ctx.trust_verification);

        // Build HTTP headers map (filter sensitive headers)
        let http_headers = crate::surface_context::filter_sensitive_json_headers(headers);

        // Build extension identity from caller_identity (DID extracted from VP/credential extension)
        let ext_identity =
            fabric_caller_extension_identity(caller_identity.map(String::as_str), caller_identity_verification);

        let mut policy_input = crate::surface_context::PolicyInput::new(
            method,
            path,
            http_headers,
            "inbound",
            from_did.clone(),
            None,
            surface
                .config_id()
                .map(str::to_string),
            &surface.name,
        );
        if let Some(ref mut ch) = policy_input.channel {
            ch.variant_alias = variant_alias.map(|s| s.to_string());
        }
        policy_input.extension_identity = ext_identity;
        policy_input.source_auth = source_auth_context.cloned();
        policy_input.mcp = mcp_context.cloned();
        policy_input.agent = Some(agent_ctx);
        policy_input.payment = payment_context.clone();
        policy_input.identity_binding = identity_binding;
        policy_input.trust_check_results = trust_check_results.clone();
        if matches!(
            surface.channel_protocol(),
            crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2
        ) && let Some(body) = body_ref
        {
            let a2a_method = body
                .get("method")
                .and_then(|m| m.as_str())
                .map(|s| s.to_string());
            let message = body
                .get("params")
                .and_then(|p| p.get("message"))
                .or_else(|| body.get("message"))
                .cloned();
            policy_input.a2a = Some(crate::surface_context::A2aContext::new(a2a_method, message));
        }
        policy_input.normalize_caller_did();
        let input_value = serde_json::to_value(&policy_input).unwrap_or_default();
        channel_debug!(
            config_id,
            "GW2: surface OPA input built (identity_binding present={})",
            input_value
                .get("identity_binding")
                .is_some()
        );

        // Appliance-wide (global) surface policy — enforced deny-overrides ahead
        // of the per-surface policy, evaluated on every fabric request
        // regardless of the surface's own OPA configuration.
        if policies.global
            && let Some(global_pm) = appliance_policy
        {
            let gd = global_pm.evaluate_global(crate::policies::global_policy::PLANE_AGENT_SURFACE, &input_value);
            let global_policy_name = gd.policy_name.as_deref();
            crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
                scope: crate::observability::PolicyScope::Surface,
                flow: crate::observability::PolicyFlow::Fabric,
                allow: gd.allow,
                reason: gd.reason.as_deref(),
                policy_id: Some(crate::policies::SURFACE_POLICY_PACKAGE),
                policy_definition_id: gd.policy_id.as_deref(),
                policy_name: global_policy_name,
                surface_id: Some(config_id),
                surface_name: Some(surface.name.as_str()),
                http_method: Some(method),
                path: Some(path),
                identity: authenticated_identity,
                actor_did: caller_identity.map(String::as_str),
                policy_version: gd.version,
                policy_content_hash: gd.content_hash.as_deref(),
                ..Default::default()
            });
            if !gd.allow {
                channel_info!(config_id, "GW2: blocked by appliance-wide surface policy");
                return Err(ForwardRefusal::SurfacePolicyDenied { reason: None });
            }
        }

        // OPA is enabled for the surface but its policy cannot run: deny, as
        // the direct path does, rather than letting the request through.
        if let Some(Err(error)) = policies.surface {
            channel_warn!(config_id, "GW2: OPA is enabled but no compiled policy can run — denying request");
            return Err(fabric_surface_policy_error(
                error,
                crate::observability::PolicyDecisionEvent {
                    scope: crate::observability::PolicyScope::Surface,
                    flow: crate::observability::PolicyFlow::Fabric,
                    policy_id: Some(crate::policies::SURFACE_POLICY_PACKAGE),
                    policy_definition_id: surface.opa_policy_definition_id(),
                    surface_id: Some(config_id),
                    surface_name: Some(surface.name.as_str()),
                    http_method: Some(method),
                    path: Some(path),
                    identity: authenticated_identity,
                    actor_did: caller_identity.map(String::as_str),
                    ..Default::default()
                },
            ));
        }

        if policies.surface == Some(Ok(()))
            && let Some(policy_manager) = surface_policy
        {
            let channel_opa_def_id = surface.opa_policy_definition_id();
            let (channel_opa_name, channel_opa_version, channel_opa_hash) = policy_manager
                .resolve_policy_decision_evidence(channel_opa_def_id)
                .await;
            match policy_manager.evaluate_policy_decision_for_variant(config_id, variant_alias, input_value) {
                Ok(decision) if decision.allow => {
                    crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
                        scope: crate::observability::PolicyScope::Surface,
                        flow: crate::observability::PolicyFlow::Fabric,
                        allow: true,
                        policy_id: Some(crate::policies::SURFACE_POLICY_PACKAGE),
                        policy_definition_id: channel_opa_def_id,
                        policy_name: channel_opa_name.as_deref(),
                        surface_id: Some(config_id),
                        surface_name: Some(surface.name.as_str()),
                        http_method: Some(method),
                        path: Some(path),
                        identity: authenticated_identity,
                        actor_did: caller_identity.map(String::as_str),
                        policy_version: channel_opa_version,
                        policy_content_hash: channel_opa_hash.as_deref(),
                        ..Default::default()
                    });
                }
                Ok(decision) => {
                    crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
                        scope: crate::observability::PolicyScope::Surface,
                        flow: crate::observability::PolicyFlow::Fabric,
                        allow: false,
                        reason: decision.reason.as_deref(),
                        policy_id: Some(crate::policies::SURFACE_POLICY_PACKAGE),
                        policy_definition_id: channel_opa_def_id,
                        policy_name: channel_opa_name.as_deref(),
                        surface_id: Some(config_id),
                        surface_name: Some(surface.name.as_str()),
                        http_method: Some(method),
                        path: Some(path),
                        identity: authenticated_identity,
                        actor_did: caller_identity.map(String::as_str),
                        policy_version: channel_opa_version,
                        policy_content_hash: channel_opa_hash.as_deref(),
                        ..Default::default()
                    });
                    let reason = crate::trust_registry_verification::trust_check_element::unreachable_registry_reason(
                        decision
                            .authored_reason
                            .as_deref(),
                        trust_check_results.as_ref(),
                    )
                    .or(decision.authored_reason);
                    return Err(ForwardRefusal::SurfacePolicyDenied { reason });
                }
                Err(e) => {
                    channel_warn!(config_id, "GW2: Surface-level OPA policy evaluation error (denying request): {}", e);
                    return Err(fabric_surface_policy_error(
                        crate::observability::PolicyEvaluationError::EvaluationError,
                        crate::observability::PolicyDecisionEvent {
                            scope: crate::observability::PolicyScope::Surface,
                            flow: crate::observability::PolicyFlow::Fabric,
                            policy_id: Some(crate::policies::SURFACE_POLICY_PACKAGE),
                            policy_definition_id: channel_opa_def_id,
                            policy_name: channel_opa_name.as_deref(),
                            surface_id: Some(config_id),
                            surface_name: Some(surface.name.as_str()),
                            http_method: Some(method),
                            path: Some(path),
                            identity: authenticated_identity,
                            actor_did: caller_identity.map(String::as_str),
                            policy_version: channel_opa_version,
                            policy_content_hash: channel_opa_hash.as_deref(),
                            ..Default::default()
                        },
                    ));
                }
            }
        }
    }

    Ok(body_bytes)
}

/// Collect `(name, value)` header pairs into a JSON headers object, preserving
/// every value of a header repeated more than once (e.g. MPP's per-method
/// `WWW-Authenticate` challenge) as a JSON array instead of collapsing to the
/// last value — mirrors `proxy::fabric_forward::parse_fabric_response_headers`,
/// which already accepts either shape.
fn multi_value_headers_json<'a, I>(pairs: I) -> serde_json::Value
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for (k, v) in pairs {
        map.entry(k.to_string())
            .or_default()
            .push(v.to_string());
    }
    serde_json::Value::Object(
        map.into_iter()
            .map(|(k, mut vals)| {
                let value = if vals.len() == 1 {
                    serde_json::Value::String(vals.remove(0))
                } else {
                    serde_json::Value::Array(
                        vals.into_iter()
                            .map(serde_json::Value::String)
                            .collect(),
                    )
                };
                (k, value)
            })
            .collect(),
    )
}

/// Convert an axum [`Response`] into a [`ProcessingResult::RequiresResponse`]
/// with the standard `ForwardResponse` envelope (`status` / `headers` / `body`).
/// Buffer a legacy Target response for the ForwardResponse, bounded by size and
/// idle time like the direct path; the forward client's own timeout still caps
/// the whole exchange. An SSE response is reduced to its final JSON-RPC
/// response. A failed read is refused with `ForwardRefusal::TargetBody`, which
/// answers `502`/`504` rather than passing the Target's status on with an
/// empty body.
async fn read_forward_target_body(
    response: reqwest::Response,
    is_sse_response: bool,
    request: &[u8],
    limits: crate::proxy::upstream_body::UpstreamBodyLimits,
    config_id: &str,
) -> Result<String, crate::proxy::upstream_body::UpstreamBodyError> {
    let body_error = if crate::proxy::upstream_body::is_compressed(response.headers()) {
        crate::proxy::upstream_body::UpstreamBodyError::Compressed
    } else if is_sse_response {
        channel_info!(config_id, "GW2: Upstream responded with SSE — consuming stream for final response");
        match crate::mcp::sse_transport::consume_sse_response(response, request, limits).await {
            Ok(json_response) => return Ok(json_response),
            Err(crate::mcp::sse_transport::SseConsumeError::NoResponse) => {
                channel_warn!(config_id, "GW2: SSE response carried no JSON-RPC response");
                return Ok(String::new());
            }
            Err(crate::mcp::sse_transport::SseConsumeError::Body(error)) => error,
        }
    } else {
        match crate::proxy::upstream_body::read_bounded(response, limits).await {
            Ok(body) => return Ok(String::from_utf8_lossy(&body).into_owned()),
            Err(error) => error,
        }
    };
    channel_warn!(config_id, "GW2: Failed to read upstream response: {}", body_error);
    Err(body_error)
}

async fn axum_response_to_forward_result(response: axum::http::Response<axum::body::Body>) -> ProcessingResult {
    let (parts, body) = response.into_parts();
    let body_bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    let resp_headers = multi_value_headers_json(
        parts
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v_str| (k.as_str(), v_str))
            }),
    );
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: serde_json::json!({
            "status": parts.status.as_u16(),
            "body": body_str,
            "headers": resp_headers,
        }),
    }
}

/// The header of the one caller credential this gateway verified and refused: the method
/// read it from a header the request carries, and no other method's credential came with
/// it. `None` for a missing credential, ambiguous credentials, or one not read from a header.
fn refused_credential_header<'a>(
    method: &'a crate::source_auth::SourceAuthConfig,
    ambiguous: bool,
    headers: &axum::http::HeaderMap,
) -> Option<&'a str> {
    if ambiguous || !method.is_presented(headers, false) {
        return None;
    }
    method.credential_header_name()
}

/// The header of the bearer token a protected MCP surface verified and refused with `401`;
/// `None` when no token came or the refusal is not of the token itself.
fn refused_bearer_header(error: crate::protocols::protected_resource::ResourceTokenError) -> Option<&'static str> {
    (error == crate::protocols::protected_resource::ResourceTokenError::Invalid).then_some("authorization")
}

/// Marks this gateway's own refusal of a caller credential in the ForwardResponse envelope,
/// beside `status`, so the sending gateway learns which header held the refused credential.
/// The HTTP body is left as it is.
fn with_caller_refusal(
    result: ProcessingResult,
    credential_header: Option<&str>,
) -> ProcessingResult {
    match (result, credential_header) {
        (
            ProcessingResult::RequiresResponse {
                response_type,
                mut response_body,
            },
            Some(header),
        ) => {
            response_body[crate::proxy::fabric_forward::CALLER_REFUSAL_FIELD] =
                serde_json::json!({ "credential_header": header.to_ascii_lowercase() });
            ProcessingResult::RequiresResponse { response_type, response_body }
        }
        (result, _) => result,
    }
}

async fn process_modern_fabric_response<Process, ProcessFuture>(
    response: reqwest::Response,
    headers: axum::http::HeaderMap,
    request: crate::mcp::request_validation::ValidatedModernMessage,
    limits: crate::mcp::modern_sse::SseLimits,
    processing_headers: std::collections::HashMap<String, Vec<String>>,
    support: crate::mcp::modern::ForwardingSupport<'static>,
    continuation: Option<(
        Box<crate::proxy::credential_delegation::modern::PreparedDelegation>,
        Arc<crate::mcp::continuations::config::ContinuationRuntime>,
    )>,
    process: Process,
) -> Result<axum::response::Response, crate::mcp::modern_sse::SseReadError>
where
    Process: FnOnce(String, std::collections::HashMap<String, Vec<String>>) -> ProcessFuture + Send + 'static,
    ProcessFuture: std::future::Future<Output = ProcessingResult> + Send,
{
    use crate::mcp::modern_sse::{ProcessedResponse, SseReadError};
    let status = response.status();
    crate::mcp::modern_sse::forwarding_response_with_finalizer(
        response.bytes_stream(),
        status,
        &headers,
        request,
        limits,
        support,
        move |message| async move {
            let payload = serde_json::to_string(&message).map_err(|_| SseReadError::InvalidMessage)?;
            let ProcessingResult::RequiresResponse { response_type, response_body } =
                process(payload, processing_headers).await
            else {
                return Err(SseReadError::ResponseRejected);
            };
            let processed_status = response_body
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|code| u16::try_from(code).ok())
                .and_then(|code| axum::http::StatusCode::from_u16(code).ok());
            if response_type != MessageType::ForwardResponse.to_string() {
                return Err(SseReadError::ResponseRejected);
            }
            // A refusal of the result is the response policy's 403; the adapter
            // accepts it only as a JSON-RPC error, and any other changed status is rejected.
            let refused = match processed_status {
                Some(processed) if processed == status => None,
                Some(processed) if processed == axum::http::StatusCode::FORBIDDEN => Some(processed),
                _ => return Err(SseReadError::ResponseRejected),
            };
            let body = response_body
                .get("body")
                .and_then(Value::as_str)
                .ok_or(SseReadError::InvalidMessage)?;
            let headers = crate::proxy::fabric_stream::wire::headers_from_json(response_body.get("headers"))
                .map_err(|_| SseReadError::ResponseRejected)?;
            Ok(ProcessedResponse {
                message: serde_json::from_str(body).map_err(|_| SseReadError::InvalidMessage)?,
                headers: Some(headers),
                refused,
            })
        },
        move |message| async move {
            let Some((prepared, runtime)) = continuation else {
                return Ok(message);
            };
            let now =
                crate::proxy::credential_delegation::modern::now_secs().map_err(|_| SseReadError::ResponseRejected)?;
            prepared
                .finish(&runtime.service, message, runtime.config.ttl_secs, now)
                .await
                .map_err(|_| SseReadError::ResponseRejected)
        },
    )
    .await
}

fn fabric_mcp_headers(headers: Option<&serde_json::Map<String, Value>>) -> Result<axum::http::HeaderMap, String> {
    let mut result = axum::http::HeaderMap::new();
    let Some(headers) = headers else {
        return Ok(result);
    };

    for (name, value) in headers {
        let is_mcp_header = name.eq_ignore_ascii_case("mcp-protocol-version")
            || name.eq_ignore_ascii_case("mcp-method")
            || name.eq_ignore_ascii_case("mcp-name");
        let Ok(header_name) = axum::http::HeaderName::from_bytes(name.as_bytes()) else {
            if is_mcp_header {
                return Err(format!("MCP header name '{name}' is invalid"));
            }
            continue;
        };
        let Some(value) = value.as_str() else {
            if is_mcp_header {
                return Err(format!("MCP header '{name}' must have a string value"));
            }
            continue;
        };
        let Ok(header_value) = axum::http::HeaderValue::from_str(value) else {
            if is_mcp_header {
                return Err(format!("MCP header '{name}' contains invalid characters"));
            }
            continue;
        };
        result.append(header_name, header_value);
    }

    Ok(result)
}

/// The answer to a request a Legacy SSE session accepted and never answered:
/// `502`, and the request is not sent again, since it may have run.
fn legacy_sse_answer_lost() -> ProcessingResult {
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: serde_json::json!({
            "status": 502,
            "body": serde_json::json!({"error": crate::proxy::handler::LEGACY_SSE_ANSWER_LOST}).to_string(),
        }),
    }
}

fn fabric_legacy_session_evidence(
    headers: Option<&serde_json::Map<String, Value>>
) -> crate::mcp::request_validation::LegacySessionEvidence {
    if headers.is_some_and(|headers| {
        headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("mcp-session-id"))
    }) {
        crate::mcp::request_validation::LegacySessionEvidence::Unknown
    } else {
        crate::mcp::request_validation::LegacySessionEvidence::Absent
    }
}

/// A forward-request is honoured only when its authenticated sender is a
/// registered, active gateway on this appliance and the requested channel is
/// exposed to that gateway. The DIDComm signature proves possession of a key,
/// not that the key belongs to a federated peer.
/// The gateway the authenticated sender resolves to, when this appliance has
/// registered and approved it. `from_did` is authcrypt-bound, so a peer cannot
/// claim another peer's DID.
async fn active_sender_peer(message: &ReceivedMessage) -> Option<crate::gateways::types::Gateway> {
    let from_did = message.from_did.as_deref()?;
    match message_gateway_store(message).await {
        Ok(store) => store
            .get_active_by_did(from_did)
            .await
            .ok()
            .flatten(),
        Err(e) => {
            warn!("Refusing {} from {}: {}", message.message_type, from_did, e);
            None
        }
    }
}

/// The receiver an answer's presentation names: the forward request's
/// authenticated sender, which admission matched to a paired peer's
/// Connection Point DID.
fn fabric_answer_receiver(message: &ReceivedMessage) -> anyhow::Result<crate::identity::VpDomain> {
    message
        .from_did
        .as_deref()
        .and_then(crate::identity::VpDomain::did)
        .ok_or_else(|| anyhow::anyhow!("the forward request names no sender DID to receive the answer's presentation"))
}

/// The gateway store under the message's storage root.
async fn message_gateway_store(message: &ReceivedMessage) -> Result<crate::gateways::FileSystemGatewayStore, String> {
    let storage_root =
        storage_root_from_context(message).ok_or_else(|| "storage path not found in message context".to_string())?;
    crate::gateways::FileSystemGatewayStore::new(storage_root.join("gateways"), None)
        .await
        .map_err(|e| format!("gateway store unavailable: {e}"))
}

/// Whether a Fabric peer may reach a surface. A tenant-owned peer reaches only
/// its own tenant's and appliance-wide surfaces, whatever its exposure mode
/// says, so `all` never widens it to another tenant's. An appliance-wide peer
/// is unaffected.
pub(crate) fn fabric_peer_may_reach_surface(
    peer_tenant_id: Option<&str>,
    surface_tenant_id: Option<&str>,
) -> bool {
    peer_tenant_id.is_none() || crate::tenancy::can_reference(peer_tenant_id, surface_tenant_id)
}

/// `gateways` is a store to read instead of loading the directory from the
/// message's storage root; the authoritative check passes `None`. Returns the
/// sender's Remote gateway record.
async fn authorize_fabric_sender(
    message: &ReceivedMessage,
    channel_id: &str,
    gateways: Option<&crate::gateways::FileSystemGatewayStore>,
) -> Result<crate::gateways::types::Gateway, ForwardRefusal> {
    let Some(from_did) = message.from_did.as_deref() else {
        warn!("Refusing forward-request without a sender DID");
        return Err(ForwardRefusal::UnregisteredSender);
    };
    let lookup = if let Some(gateways) = gateways {
        gateways
            .get_by_did(from_did)
            .await
    } else {
        match message_gateway_store(message).await {
            Ok(store) => {
                store
                    .get_by_did(from_did)
                    .await
            }
            Err(e) => {
                warn!("Refusing forward-request from {}: {}", from_did, e);
                return Err(ForwardRefusal::UnregisteredSender);
            }
        }
    };
    match lookup {
        Ok(Some(gateway)) if gateway.is_active() => {
            if !gateway.exposes_surface(channel_id) {
                warn!(
                    "Refusing forward-request from gateway {} ({}): channel {} is not exposed to it",
                    gateway.id, from_did, channel_id
                );
                return Err(ForwardRefusal::ChannelNotExposed);
            }
            // A tenant-owned peer must not reach another tenant's surface, even
            // in `all` mode. A surface that
            // does not exist is reported later, by channel resolution.
            if gateway.tenant_id.is_some() {
                let reachable = match lookup_channel(message, channel_id).await {
                    Ok(surface) => surface.is_none_or(|surface| {
                        fabric_peer_may_reach_surface(gateway.tenant_id.as_deref(), surface.tenant_id.as_deref())
                    }),
                    Err(e) => {
                        warn!("Refusing forward-request from {}: surface lookup failed: {}", from_did, e);
                        false
                    }
                };
                if !reachable {
                    warn!(
                        "Refusing forward-request from gateway {} ({}): channel {} belongs to another tenant",
                        gateway.id, from_did, channel_id
                    );
                    return Err(ForwardRefusal::ChannelNotExposed);
                }
            }
            Ok(gateway)
        }
        Ok(Some(gateway)) => {
            warn!(
                "Refusing forward-request from gateway {} ({}): status is {:?}, not active",
                gateway.id, from_did, gateway.status
            );
            Err(ForwardRefusal::UnregisteredSender)
        }
        Ok(None) => {
            warn!("Refusing forward-request from unregistered sender {}", from_did);
            Err(ForwardRefusal::UnregisteredSender)
        }
        Err(e) => {
            warn!("Refusing forward-request from {}: gateway lookup failed: {}", from_did, e);
            Err(ForwardRefusal::UnregisteredSender)
        }
    }
}

/// The answer to a Fabric forward whose Target egress policy blocks, matching the
/// direct path's `403`.
/// The client a Fabric receive forward dials `target_url` with.
///
/// An HTTP(S) Target gets a client pinned to the address it resolved to, with
/// redirects off, as on the direct path, so DNS cannot rebind it between
/// vetting and connect, speaking TLS with `tls` when given: the surface's
/// Response authentication by mTLS. A cloud-metadata Target is refused. Other Targets
/// (`proxy://`) keep the pooled client, which never follows redirects either.
async fn forward_client_for(
    target_url: &str,
    timeout: std::time::Duration,
    tls: Option<Arc<rustls::ClientConfig>>,
) -> Result<reqwest::Client, ForwardClientError> {
    if !crate::config::agent_surface::endpoint_is_http_url(target_url) {
        return Ok(GLOBAL_HTTP_CLIENT
            .get()
            .cloned()
            .unwrap_or_else(reqwest::Client::new));
    }
    let candidate = target_url.to_string();
    match tokio::task::spawn_blocking(move || {
        crate::egress::pinned_forward_client_with_tls(&candidate, timeout, tls.as_deref())
    })
    .await
    {
        Ok(Ok((client, _target))) => Ok(client),
        Ok(Err(error)) => Err(ForwardClientError::Blocked(error.to_string())),
        Err(error) => Err(ForwardClientError::VettingFailed(error.to_string())),
    }
}

/// Why no pinned client could be built for a Fabric receive target.
#[derive(Debug)]
enum ForwardClientError {
    /// Egress policy refuses the target address.
    Blocked(String),
    /// The vetting task did not complete: a gateway fault, not a refusal.
    VettingFailed(String),
}

impl std::fmt::Display for ForwardClientError {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::Blocked(reason) => f.write_str(reason),
            Self::VettingFailed(reason) => write!(f, "egress validation failed: {reason}"),
        }
    }
}

/// `a2a.max_body_size`, the byte cap on what Fabric receive buffers from the
/// local Target.
fn fabric_max_response_bytes() -> usize {
    GLOBAL_MAX_RESPONSE_BYTES
        .get()
        .copied()
        .unwrap_or_else(|| crate::config::A2aConfig::default().max_body_size)
}

/// Bounds for a body buffered from the local Target on Fabric receive: the
/// surface's idle and request timeouts, defaulting to the forward timeout, and
/// `a2a.max_body_size`.
fn fabric_body_limits(
    surface: &crate::config::agent_surface::AgentSurface
) -> crate::proxy::upstream_body::UpstreamBodyLimits {
    crate::proxy::upstream_body::UpstreamBodyLimits::new(
        fabric_max_response_bytes(),
        surface.timeout(),
        GLOBAL_FORWARD_TIMEOUT
            .get()
            .map_or(30, std::time::Duration::as_secs),
    )
}

/// Whether a Target response header reaches the peer on the gateway's own agent
/// card fetch. The fetch carried the Target credential, so only headers that
/// describe the card pass; a session cookie or authentication answer stays here.
fn is_relayed_from_credentialed_card_fetch(name: &str) -> bool {
    ["content-type", "content-language", "cache-control", "etag", "last-modified", "vary"]
        .iter()
        .any(|relayed| name.eq_ignore_ascii_case(relayed))
}

/// The status and body that answer the peer when the Target does not answer the gateway's own
/// agent card fetch with a `2xx`, so nothing the Target said about the gateway's credential
/// reaches the peer. A redirect, which the gateway never follows and whose `Location` is not
/// relayed, answers `502` "Upstream redirected", as on the direct path; any other status is
/// relayed with the body "Upstream error: <status>".
fn credentialed_card_fetch_refusal(target_status: u16) -> (u16, String) {
    let (status, title, detail) = if (300..400).contains(&target_status) {
        (502, "Bad Gateway", crate::proxy::handler::UPSTREAM_REDIRECTED.to_string())
    } else {
        (target_status, "Upstream error", format!("Upstream error: {target_status}"))
    };
    let body = serde_json::json!({
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
    })
    .to_string();
    (status, body)
}

/// The local Target's agent card for the GW2 policy context: the configured card
/// location on the Target's origin, or `/.well-known/agent.json` under the Target
/// endpoint, fetched as the gateway itself with the surface's Target
/// authentication, resolved from the gateway's secrets store. A credential that
/// cannot be resolved yields no card, or under `fallback: passthrough` a card
/// read without it. The outcome is cached per surface and Target authentication
/// and Response authentication for the card cache's TTLs, so a request neither
/// fetches the card nor resolves the credential again, and a variant with its own
/// Target or Response authentication reads its own card. A Target that is not an `http(s)` URL, such as a `proxy://` MCP
/// proxy, has no card to read, so no credential is resolved for it.
async fn policy_agent_card(
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
) -> Option<serde_json::Value> {
    if !crate::config::agent_surface::endpoint_is_http_url(surface.target_endpoint()) {
        return None;
    }
    let card_url = match surface.agent_card_location_path() {
        Some(_) => crate::proxy::handler::agent_card::card_target_url(surface),
        None => format!(
            "{}/.well-known/agent.json",
            surface
                .target_endpoint()
                .trim_end_matches('/')
        ),
    };
    let target_settings =
        serde_json::to_string(&(&surface.target.auth, &surface.target.response_auth)).unwrap_or_default();
    if let Some(card) =
        crate::proxy::agent_card_cache::lookup_surface_card(&surface.surface_id, &card_url, &target_settings)
    {
        return card;
    }
    let card = read_policy_agent_card(surface, &card_url, config_id).await;
    crate::proxy::agent_card_cache::insert_surface_card(&surface.surface_id, &card_url, &target_settings, card.clone());
    card
}

async fn read_policy_agent_card(
    surface: &crate::config::agent_surface::AgentSurface,
    card_url: &str,
    config_id: &str,
) -> Option<serde_json::Value> {
    let credential = match surface.target_auth() {
        Some(target_auth) => {
            if !crate::proxy::paths::is_target_credential_destination(
                surface.target_endpoint(),
                "GET",
                card_url,
                surface.agent_card_location_path(),
            ) {
                channel_warn!(
                    config_id,
                    "GW2: No agent card for policy: {} is outside the Target, so it is not read with the Target credential",
                    loggable::url(card_url)
                );
                return None;
            }
            let secrets = get_secrets_store();
            let providers = get_credential_provider_store();
            let vault = get_delegation_vault_store();
            let context = crate::proxy::handler::TargetAuthContext::of_surface(
                surface,
                secrets.as_ref(),
                providers.as_ref(),
                vault.as_ref(),
            );
            match crate::proxy::handler::resolve_target_credential(
                target_auth,
                &context,
                &surface.name,
                crate::proxy::handler::CallerAssertion::GatewayOriginated,
            )
            .await
            {
                Ok(credential) => credential,
                Err(error) if target_auth.fallback == crate::config::TargetAuthFallback::Passthrough => {
                    channel_warn!(
                        config_id,
                        "GW2: Reading the agent card for policy without target authentication: {}",
                        error
                    );
                    None
                }
                Err(error) => {
                    channel_warn!(config_id, "GW2: No agent card for policy: target authentication failed: {}", error);
                    return None;
                }
            }
        }
        None => None,
    };
    channel_info!(config_id, "GW2: Fetching agent card from: {}", loggable::url(card_url));
    let timeout = GLOBAL_FORWARD_TIMEOUT
        .get()
        .copied()
        .unwrap_or(std::time::Duration::from_secs(30));
    fetch_agent_card(surface, card_url, credential.as_ref(), timeout, fabric_body_limits(surface), config_id).await
}

/// Fetch the local Target's agent card for the GW2 policy context, through the
/// same pinned, redirect-free client as the forward and within the buffered
/// response bounds, with `credential` as its only header. A provider token the
/// Target refuses as `invalid_token` is dropped, as on the forward, so the next
/// read asks the provider for a new one. The answer must pass `surface`'s
/// Response authentication. Any failure, including a blocked target, a redirect
/// or an answer that fails Response authentication, yields no card.
async fn fetch_agent_card(
    surface: &crate::config::agent_surface::AgentSurface,
    card_url: &str,
    credential: Option<&crate::proxy::handler::TargetCredential>,
    timeout: std::time::Duration,
    limits: crate::proxy::upstream_body::UpstreamBodyLimits,
    config_id: &str,
) -> Option<serde_json::Value> {
    let tls = match crate::proxy::response_auth::hop_tls(
        surface,
        card_url,
        crate::proxy::server::get_certificates_store().as_ref(),
    )
    .await
    {
        Ok(tls) => tls,
        Err(failure) => {
            channel_warn!(
                config_id,
                "GW2: No agent card for policy: the Target's Response authentication cannot be used ({})",
                failure.reason()
            );
            return None;
        }
    };
    let client = match forward_client_for(card_url, timeout, tls.map(|tls| tls.config)).await {
        Ok(client) => client,
        Err(error) => {
            channel_warn!(
                config_id,
                "GW2: Agent card target {} blocked by egress policy: {}",
                loggable::url(card_url),
                error
            );
            return None;
        }
    };
    let mut request = client.get(card_url);
    if let Some(crate::proxy::handler::TargetCredential {
        header: (header_name, header_value),
        ..
    }) = credential
    {
        request = request.header(header_name.as_str(), header_value.as_str());
    }
    let mut sent = request.send().await;
    if let Err(failure) =
        crate::proxy::response_auth::authenticate_sent(surface, &mut sent, get_secrets_store().as_ref()).await
    {
        channel_warn!(
            config_id,
            "GW2: No agent card for policy: the Target's answer failed Response authentication ({})",
            failure.reason()
        );
        return None;
    }
    let response = match sent {
        Ok(response) => response,
        Err(e) => {
            channel_warn!(
                config_id,
                "GW2: Agent card fetch request failed (url={}): {}",
                loggable::url(card_url),
                e.without_url()
            );
            return None;
        }
    };
    crate::proxy::handler::forget_refused_target_token(
        get_delegation_vault_store().as_deref(),
        credential.and_then(|credential| credential.issued.as_ref()),
        config_id,
        response.status().as_u16(),
        response.headers(),
    )
    .await;
    channel_info!(config_id, "GW2: Agent card fetch HTTP status: {}", response.status());
    if !response.status().is_success() {
        channel_warn!(config_id, "GW2: Agent card fetch returned non-success status: {}", response.status());
        return None;
    }
    let body = match crate::proxy::upstream_body::read_bounded(response, limits).await {
        Ok(body) => body,
        Err(e) => {
            channel_warn!(config_id, "GW2: Failed to read agent card: {}", e);
            return None;
        }
    };
    match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(card) => {
            channel_info!(
                config_id,
                "GW2: Agent card fetched successfully: name={:?} url={:?}",
                card.get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(loggable::untrusted),
                card.get("url")
                    .and_then(serde_json::Value::as_str)
                    .map(loggable::url)
            );
            Some(card)
        }
        Err(e) => {
            channel_warn!(config_id, "GW2: Failed to parse agent card JSON: {}", e);
            None
        }
    }
}

fn egress_blocked_forward_response() -> ProcessingResult {
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: refused_forward_response(403, "Forbidden", "Request blocked by egress policy"),
    }
}

/// Reads the Fabric hop count the peer sent, then removes it, and every
/// transit token the peer forwarded, from the request's headers: the buffered
/// map and a framed stream's headers alike, in any case. A framed stream's
/// count is read from its typed headers.
fn take_fabric_hops_and_peer_transit_tokens(
    headers: Option<&mut serde_json::Map<String, Value>>,
    stream_headers: Option<&mut axum::http::HeaderMap>,
) -> Result<u8, crate::proxy::fabric_hops::FabricHopsRefusal> {
    use crate::proxy::fabric_hops::{FABRIC_HOPS_HEADER, is_fabric_hops_header, received_fabric_hops};
    let hops = match (stream_headers.as_deref(), headers.as_deref()) {
        (Some(stream), _) => received_fabric_hops(
            stream
                .get_all(FABRIC_HOPS_HEADER)
                .iter()
                .map(|value| {
                    value
                        .to_str()
                        .unwrap_or_default()
                }),
        ),
        (None, Some(headers)) => received_fabric_hops(
            headers
                .iter()
                .filter(|(name, _)| is_fabric_hops_header(name))
                .flat_map(|(_, value)| match value {
                    Value::Array(values) => values
                        .iter()
                        .map(|value| {
                            value
                                .as_str()
                                .unwrap_or_default()
                        })
                        .collect(),
                    value => vec![
                        value
                            .as_str()
                            .unwrap_or_default(),
                    ],
                }),
        ),
        (None, None) => received_fabric_hops([]),
    };
    if let Some(headers) = headers {
        headers.retain(|name, _| !is_fabric_hops_header(name) && !name.eq_ignore_ascii_case("x-transit-token"));
    }
    if let Some(stream) = stream_headers {
        stream.remove(FABRIC_HOPS_HEADER);
        stream.remove("x-transit-token");
    }
    hops
}

/// The answer to a request whose Fabric hop count refuses it, recorded as a
/// `request_rejected` against the surface the peer addressed.
fn fabric_hops_refusal(
    channel_id: &str,
    trace_id: Option<&str>,
    refusal: crate::proxy::fabric_hops::FabricHopsRefusal,
) -> ProcessingResult {
    use crate::audit::request_events::{RejectionReason, RejectionStage, RequestFacts, request_rejected};
    use crate::proxy::fabric_hops::FabricHopsRefusal;
    let (status, error, message, reason) = match refusal {
        FabricHopsRefusal::Malformed => {
            (400, "Bad Request", "Invalid X-Gateway-Fabric-Hops header", RejectionReason::FabricHopsInvalid)
        }
        FabricHopsRefusal::TooMany => {
            (508, "Loop Detected", "The request passed through too many gateways", RejectionReason::FabricChainTooLong)
        }
    };
    warn!(channel_id = ?channel_id, status, "Refusing fabric forward-request: {message}");
    request_rejected(
        &RequestFacts {
            surface_id: channel_id,
            channel_name: channel_id,
            trace_id,
            via_fabric: true,
        },
        RejectionStage::Routing,
        reason,
        status,
        None,
    );
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: refused_forward_response(status, error, message),
    }
}

/// The answer to a Fabric request whose managed agent should get a transit
/// token that could not be issued: `503`, recorded as a `request_rejected`.
fn transit_token_unavailable_refusal(
    surface: &crate::config::agent_surface::AgentSurface,
    trace_id: Option<&str>,
) -> ProcessingResult {
    use crate::audit::request_events::{RejectionReason, RejectionStage, RequestFacts, request_rejected};
    request_rejected(
        &RequestFacts {
            surface_id: &surface.surface_id,
            channel_name: &surface.name,
            trace_id,
            via_fabric: true,
        },
        RejectionStage::Forward,
        RejectionReason::TransitTokenUnavailable,
        503,
        None,
    );
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: refused_forward_response(503, "Service Unavailable", "The request could not be forwarded"),
    }
}

/// Who sent a request over Fabric, for the transit token issued with it: the
/// peer the handshake verified, the caller the peer's request names, and the
/// caller the receiving surface's own `source_auth` or resource token verified
/// on the request.
pub(super) struct FabricReceiveCaller<'caller> {
    pub peer_gateway_id: &'caller str,
    pub peer_issuer_did: Option<&'caller str>,
    pub hops: u8,
    pub caller_identity: Option<&'caller str>,
    pub verification: crate::surface_context::IdentityVerification,
    pub verified_identity: Option<&'caller crate::source_auth::AuthenticatedIdentity>,
}

/// The caller DID and `identity_source` of a transit token issued on Fabric
/// receive: a DID only when a presentation from one of the peer's connection
/// issuers carried it (`fabric-presentation`). A payload pseudonym, a DID this
/// gateway computed from fields the peer sent, or any other DID the peer named
/// is not carried (`fabric-asserted`).
pub(super) fn fabric_caller_did_and_source(
    caller_identity: Option<&str>,
    verification: crate::surface_context::IdentityVerification,
) -> (Option<&str>, crate::proxy::caller_identity::IdentitySource) {
    use crate::proxy::caller_identity::IdentitySource;
    match caller_identity.filter(|identity| {
        identity.starts_with("did:") && verification == crate::surface_context::IdentityVerification::Vp
    }) {
        Some(did) => (Some(did), IdentitySource::FabricPresentation),
        None => (None, IdentitySource::FabricAsserted),
    }
}

/// The URL a Fabric request for `path` is forwarded to: `path` under the Target endpoint, or,
/// for an agent card request on a surface with an agent card location, that location on the
/// Target's origin.
fn fabric_target_url(
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
    path: &str,
    card_request: bool,
) -> String {
    if card_request
        && surface
            .agent_card_location_path()
            .is_some()
    {
        let url = crate::proxy::handler::agent_card::card_target_url(surface);
        channel_info!(config_id, "Agent card location override applied: {}", loggable::url(&url));
        url
    } else {
        join_endpoint_path(surface.target_endpoint(), path)
    }
}

/// The MCP proxy `proxy_id` a Fabric request's `proxy://` Target names, when a surface of
/// `tenant_id` may reference it ([`crate::proxy::credential_destination::owned_proxy`]).
async fn load_fabric_proxy(
    proxy_id: &str,
    tenant_id: Option<&str>,
) -> Result<crate::mcp_proxies::types::McpProxy, crate::proxy::credential_destination::ProxyLookupFailure> {
    crate::proxy::credential_destination::owned_proxy(
        GLOBAL_MCP_PROXY_STORE
            .get()
            .map(Arc::as_ref),
        proxy_id,
        tenant_id,
    )
    .await
}

/// The answer to a Fabric request whose MCP proxy Target cannot be loaded.
fn fabric_proxy_lookup_refusal(
    failure: crate::proxy::credential_destination::ProxyLookupFailure
) -> axum::response::Response {
    use crate::proxy::credential_destination::ProxyLookupFailure;
    match failure {
        ProxyLookupFailure::StoreUnavailable | ProxyLookupFailure::LoadFailed => crate::a2a::create_error_response(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "MCP proxy storage is unavailable",
        ),
        ProxyLookupFailure::NotFound => crate::protocols::no_mcp_proxy_response(),
    }
}

/// The answer to a Fabric request whose Legacy SSE session endpoint is outside the Target base
/// path: recorded as a `target_path_refused` refusal, nothing posted to it.
fn refuse_legacy_sse_outside_base(audit_facts: &crate::audit::request_events::RequestFacts<'_>) -> ProcessingResult {
    crate::proxy::credential_destination::refuse_outside_base(audit_facts, None, None);
    target_auth_failure_result(crate::proxy::handler::TargetAuthFailure::PathRefused)
}

/// Whether a delegated credential binding of the receiving surface's Target
/// applies to a Fabric request calling `tool`, so the request needs a caller
/// the surface verified to key it.
fn fabric_delegation_applies(
    bindings: &[crate::config::types::OutboundCredentialBinding],
    tool: Option<&str>,
) -> bool {
    bindings
        .iter()
        .any(|binding| binding.applies_to_tool(tool))
}

/// Whether a binding that applies to a Fabric request calling `tool` releases
/// a per-user grant (`oauth2_authorization_code`), rather than a service-level
/// credential that keys no caller. A binding whose provider cannot be read
/// counts as per-user, so a surface that keeps per-user grants from partners
/// refuses the request rather than look it up.
async fn fabric_per_user_binding_applies(
    bindings: &[crate::config::types::OutboundCredentialBinding],
    tool: Option<&str>,
    providers: Option<&Arc<dyn crate::credential_providers::storage::CredentialProviderStorage>>,
) -> bool {
    for binding in bindings
        .iter()
        .filter(|binding| binding.applies_to_tool(tool))
    {
        let Some(providers) = providers else {
            return true;
        };
        let service_level = providers
            .get(&binding.credential_provider_id)
            .await
            .ok()
            .flatten()
            .is_some_and(|provider| {
                !matches!(
                    provider.provider_type,
                    crate::credential_providers::CredentialProviderType::OAuth2AuthorizationCode
                )
            });
        if !service_level {
            return true;
        }
    }
    false
}

/// Why the receiving gateway refuses a Fabric request its Target's delegated
/// credentials apply to. Each has a fixed reason, the only part of it the
/// peer is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FabricDelegationRefusal {
    /// The receiving surface verified no caller to key a grant by.
    CallerNotVerified,
    /// A per-user binding applies, and the served view does not release its
    /// Target's per-user grants to partners: its Target does not set
    /// `delegated_credentials_for_fabric_callers` or is not an HTTP or HTTPS
    /// URL, or its caller authentication cannot tell a partner's users apart.
    NotEnabledForPartners,
    /// The caller has no grant yet, and consent is never started through a
    /// partner, who would see the authorization URL.
    ConsentNotAvailable,
}

impl FabricDelegationRefusal {
    fn reason(self) -> &'static str {
        match self {
            Self::CallerNotVerified => "partner_caller_not_verified",
            Self::NotEnabledForPartners => "delegation_not_enabled_for_partners",
            Self::ConsentNotAvailable => crate::proxy::credential_delegation::PARTNER_CONSENT_UNAVAILABLE_REASON,
        }
    }

    fn detail(self) -> &'static str {
        match self {
            Self::CallerNotVerified => "Delegated credentials need a caller this surface verified",
            Self::NotEnabledForPartners => "This surface does not release per-user delegated credentials to partners",
            Self::ConsentNotAvailable => crate::proxy::credential_delegation::PARTNER_CONSENT_UNAVAILABLE,
        }
    }

    fn recorded_as(self) -> crate::audit::request_events::RejectionReason {
        use crate::audit::request_events::RejectionReason;
        match self {
            Self::CallerNotVerified => RejectionReason::ConsentIdentityRequired,
            Self::NotEnabledForPartners => RejectionReason::DelegationNotEnabledForPartners,
            Self::ConsentNotAvailable => RejectionReason::ConsentNotAvailableForPartners,
        }
    }
}

/// The answer to a Fabric request whose Target's delegated credentials the
/// receiving gateway will not release: `403` with the refusal's fixed reason,
/// recorded as a `request_rejected` at the `admission` stage. An MCP request
/// gets a JSON-RPC error answering its id with `-32001`, any other a problem
/// JSON.
pub(super) fn fabric_delegation_refusal(
    facts: &crate::audit::request_events::RequestFacts<'_>,
    mcp: bool,
    request_body: &[u8],
    refusal: FabricDelegationRefusal,
) -> ProcessingResult {
    use crate::audit::request_events::{RejectionStage, request_rejected};
    const FORBIDDEN_RPC_CODE: i32 = -32001;
    request_rejected(
        facts,
        RejectionStage::Admission,
        refusal.recorded_as(),
        403,
        mcp.then_some(i64::from(FORBIDDEN_RPC_CODE)),
    );
    let (content_type, body) = if mcp {
        let id = serde_json::from_slice::<Value>(request_body)
            .ok()
            .and_then(|body| body.get("id").cloned())
            .unwrap_or(Value::Null);
        (
            "application/json",
            crate::mcp::errors::create_mcp_error_envelope(
                Some(id),
                FORBIDDEN_RPC_CODE,
                refusal.detail(),
                Some(serde_json::json!({ "reason": refusal.reason() })),
            ),
        )
    } else {
        (
            "application/problem+json",
            serde_json::json!({
                "type": "https://affinidi.com/atg/errors/delegated-credentials-refused",
                "title": "Delegated Credentials Refused",
                "status": 403,
                "detail": refusal.detail(),
                "reason": refusal.reason(),
            }),
        )
    };
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: serde_json::json!({
            "status": 403,
            "headers": { "content-type": content_type, "cache-control": "no-store" },
            "body": body.to_string(),
        }),
    }
}

/// The `workloadBinding` of the presentation this gateway signs for its
/// agent's response to a Fabric request: the agent's identity fields, the
/// trace that correlates it with the peer's request-leg presentation, and, as
/// `userIdentity` with `delegated`, the caller a transit token issued for the
/// request would carry: a DID a presentation from one of the connection's
/// issuers proved, never one the peer only named or this gateway computed.
pub(crate) fn fabric_response_workload_binding(
    identity_fields: &std::collections::HashMap<String, serde_json::Value>,
    caller_identity: Option<&str>,
    verification: crate::surface_context::IdentityVerification,
    trace_id: Option<String>,
) -> serde_json::Value {
    let mut binding = serde_json::Map::from_iter([("agentIdentity".to_string(), serde_json::json!(identity_fields))]);
    if let (Some(caller), _) = fabric_caller_did_and_source(caller_identity, verification) {
        binding.insert("userIdentity".to_string(), serde_json::json!({ "id": caller }));
        binding.insert("delegated".to_string(), serde_json::Value::Bool(true));
    }
    if let Some(trace_id) = trace_id {
        binding.insert("traceId".to_string(), serde_json::Value::String(trace_id));
    }
    serde_json::Value::Object(binding)
}

/// The transit token the managed agent behind `surface` gets with a request a
/// Fabric peer sent: when `target_url`, the Target, is the agent itself, by
/// HTTP or HTTPS, and the surface has a Transit Point. The token names every
/// Transit Point of the surface, as the Access Point's token does. A Target
/// the gateway runs has no agent to hold one, and an agent card fetch is no
/// request of the agent's own. `max_lifetime_secs` is the appliance's
/// `transit_token_max_lifetime_secs`. Its only principal,
/// `fabric.principal_hash`, and its caller context fields come from the caller
/// the surface verified itself (`verified_identity`), exactly as the Access
/// Point fills `user_identity_hash` and the fields; the caller the peer names
/// never contributes either. Returns the token and its `jti`, or `Err` when
/// the agent should get one and it cannot be issued, so the request is refused
/// rather than forwarded as one no peer sent.
pub(super) fn fabric_receive_transit_token(
    issuer: Option<&crate::proxy::transit_token::TransitTokenIssuer>,
    max_lifetime_secs: Option<u64>,
    surface: &crate::config::agent_surface::AgentSurface,
    target_url: &str,
    agent_card_request: bool,
    caller: &FabricReceiveCaller<'_>,
    trace_id: Option<&str>,
) -> Result<Option<(String, String)>, ()> {
    let agent_target = url::Url::parse(target_url).is_ok_and(|url| matches!(url.scheme(), "http" | "https"));
    let allowed_transit_points: Vec<String> = surface
        .transit_points()
        .iter()
        .map(|point| point.alias.clone())
        .collect();
    if allowed_transit_points.is_empty() || !agent_target || agent_card_request {
        return Ok(None);
    }
    let (Some(issuer), Some(max_lifetime_secs)) = (issuer, max_lifetime_secs) else {
        warn!(surface_id = %surface.surface_id, "Transit token issuance is unavailable; refusing the fabric request");
        return Err(());
    };
    let (caller_did, identity_source) = fabric_caller_did_and_source(caller.caller_identity, caller.verification);
    let identity_source = identity_source.to_string();
    let request = crate::proxy::transit_token::FabricTransitTokenRequest {
        surface_id: &surface.surface_id,
        identity_source: &identity_source,
        trace_id,
        allowed_transit_points,
        caller_context_fields: crate::proxy::handler::compute_transit_token_caller_context(
            surface,
            caller.verified_identity,
        ),
        fabric: crate::proxy::transit_token::FabricTransitClaims {
            peer_gateway_id: caller
                .peer_gateway_id
                .to_string(),
            peer_issuer_did: caller
                .peer_issuer_did
                .map(str::to_string),
            hops: caller.hops,
            caller_did: caller_did.map(str::to_string),
            principal_hash: crate::proxy::handler::source_auth_user_hash(caller.verified_identity, surface).filter(
                |_| {
                    surface
                        .fabric_caller_authentication_gap()
                        .is_none()
                },
            ),
        },
    };
    match issuer.issue_for_fabric_request(request, surface.issued_transit_token_lifetime_secs(max_lifetime_secs)) {
        Ok(issued) => Ok(Some(issued)),
        Err(error) => {
            warn!(surface_id = %surface.surface_id, error = %error, "Failed to issue a transit token for a fabric request; refusing it");
            Err(())
        }
    }
}

/// The `id` an Access Point refusal of a Fabric request answers: the JSON-RPC
/// request's on an MCP surface, else none.
fn refused_mcp_request_id(
    surface: &crate::config::agent_surface::AgentSurface,
    body_bytes: &[u8],
) -> Option<Value> {
    (surface.access_point.protocol == crate::config::agent_surface::SurfaceProtocol::Mcp)
        .then(|| crate::mcp::request_validation::request_id_from_bytes(body_bytes))
        .flatten()
}

pub(crate) async fn process_forward_request(message: &ReceivedMessage) -> ProcessingResult {
    process_forward_request_inner(message, None).await
}

pub(crate) struct FabricStreamRequest {
    pub headers: axum::http::HeaderMap,
    pub body: bytes::Bytes,
    pub surface: crate::config::agent_surface::AgentSurface,
    pub variant: crate::config::agent_surface_variants::ForwardedVariant,
    pub capabilities: crate::proxy::fabric_stream::peer::StreamCapabilities,
    /// The request the stream's Open was admitted as.
    pub scope: Arc<crate::observability::policy_audit::RequestScope>,
}

/// Resolves the surface a Fabric stream Open names, served by the variant its
/// target pins. The sending gateway's variant is not consulted: with no
/// alias, this surface's default variant, else its base, serves the stream.
/// A peer that may not reach the surface is refused before the alias is
/// resolved, so its Open records nothing on the surface's tenant.
pub(crate) async fn resolve_stream_surface(
    message: &ReceivedMessage,
    request: &crate::proxy::fabric_stream::wire::OpenRequest,
    peer_tenant_id: Option<&str>,
) -> Result<(crate::config::agent_surface::AgentSurface, crate::config::agent_surface_variants::ForwardedVariant), String>
{
    let surface = lookup_channel(message, &request.channel_id)
        .await?
        .ok_or("Fabric stream surface is unavailable")?;
    if !fabric_peer_may_reach_surface(peer_tenant_id, surface.tenant_id.as_deref()) {
        return Err("Fabric stream peer or route is unavailable".to_string());
    }
    let (variant, surface) = match surface.serve_variant(
        request
            .variant_alias
            .as_deref(),
    ) {
        Ok(served) => served.into_parts(),
        Err(error) => {
            crate::audit::request_events::refuse_routing(
                &crate::audit::request_events::RequestFacts {
                    surface_id: &surface.surface_id,
                    channel_name: &surface.name,
                    trace_id: Some(&fabric_receive_trace_id(Some(&request.trace_id.to_string()))),
                    via_fabric: true,
                },
                &error,
                None,
            )
            .warn(&surface);
            return Err("Fabric stream variant is unavailable".to_string());
        }
    };
    if surface.status != crate::config::agent_surface::SurfaceStatus::Active
        || surface.channel_protocol() != crate::config::ChannelProtocol::Mcp
    {
        return Err("Fabric stream requires an active MCP surface".to_string());
    }
    Ok((surface, variant))
}

pub(crate) async fn process_stream_forward_request(
    message: &ReceivedMessage,
    request: FabricStreamRequest,
    versions: crate::mcp::request_validation::McpVersionPolicy<'static>,
    continuations: Option<Arc<crate::mcp::continuations::config::ContinuationRuntime>>,
) -> ProcessingResult {
    crate::observability::policy_audit::REQUEST_TRACE_ID
        .scope(
            peer_trace_id(message),
            Box::pin(process_forward_request_with_mcp_runtime(message, Some(request), versions, continuations)),
        )
        .await
}

/// The trace a Fabric receive runs in, from the trace id the peer named in its
/// forward-request or framed stream Open.
fn peer_trace_id(message: &ReceivedMessage) -> String {
    fabric_receive_trace_id(
        message
            .message_body
            .get("trace_id")
            .and_then(Value::as_str),
    )
}

/// The trace id `named` in its written form, or a new trace id when the peer
/// named none or one that is not valid.
fn fabric_receive_trace_id(named: Option<&str>) -> String {
    let trace_id = match named.map(crate::proxy::trace::TraceId::parse) {
        Some(Ok(trace_id)) => trace_id,
        Some(Err(error)) => {
            debug!("The peer named a trace id on a Fabric receive that is not used ({error}); starting a new trace");
            crate::proxy::trace::TraceId::mint()
        }
        None => crate::proxy::trace::TraceId::mint(),
    };
    trace_id.as_str().to_string()
}

async fn process_forward_request_inner(
    message: &ReceivedMessage,
    stream_request: Option<FabricStreamRequest>,
) -> ProcessingResult {
    let continuations = crate::mcp::continuations::config::global().map(|runtime| Arc::new(runtime.clone()));
    // Modern MCP crosses Fabric only as framed streams.
    Box::pin(process_forward_request_with_mcp_runtime(
        message,
        stream_request,
        crate::mcp::request_validation::LEGACY_ONLY_POLICY,
        continuations,
    ))
    .await
}

/// Processes a forward-request, adding the receipt of the payment taken for it
/// to a successful response.
async fn process_forward_request_with_mcp_runtime(
    message: &ReceivedMessage,
    stream_request: Option<FabricStreamRequest>,
    mcp_versions: crate::mcp::request_validation::McpVersionPolicy<'static>,
    mcp_continuations: Option<Arc<crate::mcp::continuations::config::ContinuationRuntime>>,
) -> ProcessingResult {
    use crate::observability::policy_audit::{RequestScope, in_request, response_in_request};

    let scope = stream_request
        .as_ref()
        .map_or_else(RequestScope::fresh, |request| Arc::clone(&request.scope));
    let result = in_request(
        scope.clone(),
        Box::pin(process_forward_request_in_request_scope(message, stream_request, mcp_versions, mcp_continuations)),
    )
    .await;
    match result {
        ProcessingResult::StreamingResponse { response } => ProcessingResult::StreamingResponse {
            response: response_in_request(scope, response),
        },
        other => other,
    }
}

/// Charges the request, and adds the receipt of the payment taken for it to the
/// response.
async fn process_forward_request_in_request_scope(
    message: &ReceivedMessage,
    stream_request: Option<FabricStreamRequest>,
    mcp_versions: crate::mcp::request_validation::McpVersionPolicy<'static>,
    mcp_continuations: Option<Arc<crate::mcp::continuations::config::ContinuationRuntime>>,
) -> ProcessingResult {
    let mut gate_receipt = None;
    let result = Box::pin(process_charged_forward_request(
        message,
        stream_request,
        mcp_versions,
        mcp_continuations,
        &mut gate_receipt,
    ))
    .await;
    match gate_receipt {
        Some((receipt, protocol)) => attach_receipt_to_forward_result(&receipt, &protocol, result).await,
        None => result,
    }
}

/// Adds a payment receipt to a forward response of any status: the receipt
/// headers, and the JSON-RPC receipt in a JSON body that holds a result. A
/// request that was paid for and then failed still carries its receipt. Funds
/// held until delivery are captured or voided first, by what the Target
/// answered, and a voided payment carries no receipt.
async fn attach_receipt_to_forward_result(
    receipt: &crate::proxy::handler::agent_pay_gate::Receipt,
    protocol: &crate::config::ChannelProtocol,
    result: ProcessingResult,
) -> ProcessingResult {
    let result = match result {
        ProcessingResult::StreamingResponse { response } => {
            return ProcessingResult::StreamingResponse {
                response: receipt
                    .settle_response(protocol, response)
                    .await,
            };
        }
        other => other,
    };
    let delivered = match &result {
        ProcessingResult::RequiresResponse { response_body, .. } => {
            let status = response_body
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|status| u16::try_from(status).ok())
                .and_then(|status| axum::http::StatusCode::from_u16(status).ok())
                .unwrap_or(axum::http::StatusCode::BAD_GATEWAY);
            crate::proxy::handler::agent_pay_gate::delivered(
                protocol,
                status,
                response_body
                    .get("body")
                    .and_then(Value::as_str)
                    .map(str::as_bytes),
            )
        }
        _ => false,
    };
    let Some(receipt) = receipt
        .settled(delivered)
        .await
    else {
        return result;
    };
    let receipt = &receipt;
    match result {
        ProcessingResult::RequiresResponse {
            response_type,
            mut response_body,
        } => {
            if !response_body
                .get("headers")
                .is_some_and(Value::is_object)
            {
                response_body["headers"] = serde_json::json!({});
            }
            for (name, value) in receipt.headers() {
                if let Ok(value) = value.to_str() {
                    response_body["headers"][name.as_str()] = Value::String(value.to_string());
                }
            }
            if let Some(injected) = response_body
                .get("body")
                .and_then(Value::as_str)
                .and_then(|body| receipt.inject_into_json(protocol, body.as_bytes()))
                .and_then(|body| String::from_utf8(body).ok())
            {
                response_body["body"] = Value::String(injected);
            }
            ProcessingResult::RequiresResponse { response_type, response_body }
        }
        other => other,
    }
}

/// The x402 credential header this gateway is configured with.
fn fabric_signature_header(message: &ReceivedMessage) -> String {
    message
        .context
        .get("x402_headers")
        .and_then(|value| serde_json::from_value::<crate::config::types::X402Headers>(value.clone()).ok())
        .unwrap_or_default()
        .payment_signature
}

/// The headers of a forward-request that decode as header names and values. One
/// that does not is skipped, so a header the receiver cannot read never costs it
/// the rest.
fn lenient_headers(headers: Option<&serde_json::Map<String, Value>>) -> axum::http::HeaderMap {
    headers
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| {
            Some((
                axum::http::HeaderName::from_bytes(name.as_bytes()).ok()?,
                axum::http::HeaderValue::from_bytes(value.as_str()?.as_bytes()).ok()?,
            ))
        })
        .collect()
}

/// The request headers of a forward-request: those of the stream that carried
/// it, or the ones in its body that decode.
fn gate_request_headers(
    stream_request: Option<&FabricStreamRequest>,
    headers: Option<&serde_json::Map<String, Value>>,
) -> axum::http::HeaderMap {
    match stream_request {
        Some(request) => request.headers.clone(),
        None => lenient_headers(headers),
    }
}

/// The surface variant a forward-request resolved to: the alias of the enabled
/// variant it selected, or of the default one, and none when it selected no
/// variant, whatever alias the peer named. `streamed_alias` is the alias a
/// stream's open request named, which was checked against the surface when the
/// stream was accepted.
fn resolved_variant_alias(
    surface: &crate::config::agent_surface::AgentSurface,
    variant_id: Option<&str>,
    streamed_alias: Option<&str>,
) -> Option<String> {
    surface
        .variants
        .iter()
        .find(|variant| variant.enabled && variant_id == Some(variant.id.as_str()))
        .map(|variant| variant.alias.clone())
        .or_else(|| streamed_alias.map(str::to_string))
}

/// Counts and records a Fabric request refused with `422` because its agent
/// presentation names no receiver of the Connection Point it arrived on.
fn record_receiver_refusal(
    facts: &crate::audit::request_events::RequestFacts<'_>,
    refusal: crate::identity::VpDomainRefusal,
) {
    crate::identity::ssi::vp_replay::track_refusal(
        crate::identity::ssi::vp_replay::FLOW_FABRIC_REQUEST,
        refusal.into(),
    );
    crate::audit::request_events::request_rejected(
        facts,
        crate::audit::request_events::RejectionStage::Admission,
        crate::audit::request_events::RejectionReason::ExtensionRejected,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
        None,
    );
}

/// What a request received over the fabric needs to be charged, just before it is
/// dispatched.
#[derive(Clone, Copy)]
struct FabricPayment<'a> {
    message: &'a ReceivedMessage,
    surface: &'a crate::config::agent_surface::AgentSurface,
    intake: Option<&'a crate::proxy::handler::agent_pay_gate::Intake>,
    identity: Option<&'a crate::source_auth::AuthenticatedIdentity>,
    binding: Option<&'a crate::surface_context::IdentityBindingContext>,
    /// The proofs of every presentation the request was verified from.
    presented: &'a crate::identity::ssi::vp_replay::Presented,
    /// The `vp_injected` record of the identity binding presentation the
    /// request carried, written when the request is admitted.
    received_vp: Option<&'a crate::delegation_vault::audit::DelegationAuditEvent>,
    /// Whether the mediator redelivers the message when it goes unanswered,
    /// which a framed stream is not.
    redeliverable: bool,
    trace_id: Option<&'a str>,
    evidence: Option<&'a crate::mcp::continuations::protected::ContinuationPayment>,
    received_at: std::time::Instant,
    /// Resolves the sender's Remote gateway record for its claim bucket.
    listeners: Option<&'a super::ConnectionPointListenerManager>,
}

impl FabricPayment<'_> {
    /// Claims the request's presentation proofs once, just before it is
    /// charged, to be released if the message goes unanswered. `Err` is the
    /// recorded answer to a request not admitted.
    async fn admit(&self) -> Result<crate::identity::ssi::vp_replay::Admitted, Box<ProcessingResult>> {
        use crate::identity::ssi::vp_replay::{PresentationRefusal, VpRefusal};
        let bucket = peer_claim_bucket(
            self.listeners,
            self.message
                .from_did
                .as_deref(),
        )
        .await;
        match crate::identity::ssi::vp_replay::admit(
            crate::identity::ssi::vp_replay::FLOW_FABRIC_REQUEST,
            self.presented,
            &bucket,
        )
        .await
        {
            Ok(admitted) => {
                if self.redeliverable {
                    super::envelope_replay::hold_admission(self.message, &admitted);
                }
                if let Some(event) = self.received_vp {
                    crate::delegation_vault::audit::submit(event.clone());
                }
                Ok(admitted)
            }
            Err(refusal) => {
                let config_id = self
                    .surface
                    .config_id()
                    .unwrap_or("unknown");
                if refusal == VpRefusal::Duplicate {
                    channel_warn!(config_id, "✗ GW2: identity presentation refused: {}", PresentationRefusal::Replay);
                } else {
                    channel_warn!(config_id, "✗ GW2: identity presentation not admitted: {:?}", refusal);
                }
                let response = crate::proxy::handler::presentation_refusal_response(refusal, self.surface);
                crate::audit::request_events::request_rejected(
                    &crate::audit::request_events::RequestFacts {
                        surface_id: config_id,
                        channel_name: &self.surface.name,
                        trace_id: self.trace_id,
                        via_fabric: true,
                    },
                    crate::audit::request_events::RejectionStage::Admission,
                    crate::audit::request_events::RejectionReason::ExtensionRejected,
                    response.status().as_u16(),
                    None,
                );
                Err(Box::new(axum_response_to_forward_result(response).await))
            }
        }
    }

    /// Records that the request is being dispatched toward its Target: its
    /// payment claim and its admitted presentations are kept from here, so an
    /// aborted dispatch gives back neither and the mediator's redelivery cannot
    /// reach the Target with them again. A failure before the Target still
    /// gives both back through [`crate::proxy::handler::give_back`].
    async fn dispatched(
        &self,
        receipt: Option<&crate::proxy::handler::agent_pay_gate::Receipt>,
    ) {
        if let Some(receipt) = receipt {
            receipt.commit().await;
        }
        if self.redeliverable {
            super::envelope_replay::dispatched(self.message);
        }
    }

    /// Puts the admitted request through the agent-pay payment gate.
    /// `Continue(None)` when it is free and `Continue(Some(receipt))` when it
    /// was paid for, which [`crate::proxy::handler::give_back`] revokes with
    /// `admitted`. `Break(answer)` is what the caller is answered instead, already recorded
    /// in the connection metrics; a `402`, `429` or `503` releases `admitted`.
    async fn charge(
        &self,
        admitted: &crate::identity::ssi::vp_replay::Admitted,
    ) -> ControlFlow<
        crate::proxy::handler::agent_pay_gate::Answer,
        Option<crate::proxy::handler::agent_pay_gate::Receipt>,
    > {
        use crate::proxy::handler::agent_pay_gate;

        let Some(intake) = self.intake else {
            return ControlFlow::Continue(None);
        };
        let trace_id = self
            .trace_id
            .map(str::to_string)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let egress_trace_id = crate::proxy::trace::egress_trace_id(
            self.surface
                .access_point
                .terminate_trace_id,
            &trace_id,
        );
        let fabric = Arc::new(tokio::sync::RwLock::new(get_listener_manager()));
        match agent_pay_gate::charge(
            intake,
            agent_pay_gate::GateCall {
                surface: self.surface,
                caller: agent_pay_gate::Caller {
                    identity: self.identity,
                    verified_agent_did: self
                        .binding
                        .filter(|binding| binding.verified)
                        .map(|binding| binding.agent_did.as_str()),
                },
                trace_id: &trace_id,
                onward: crate::proxy::trace::PaymentTrace::Received(&egress_trace_id),
                deadline_ms: self
                    .message
                    .message_body
                    .get("deadline_ms")
                    .and_then(Value::as_u64),
                evidence: self.evidence,
                fabric: &fabric,
                via_fabric: true,
            },
        )
        .await
        {
            agent_pay_gate::GateOutcome::Free => ControlFlow::Continue(None),
            agent_pay_gate::GateOutcome::Paid(paid) => ControlFlow::Continue(Some(paid.receipt)),
            agent_pay_gate::GateOutcome::Answered(answer) => {
                answer.release_unpaid(admitted);
                crate::proxy::handler::record_payment_refusal_metric(
                    GLOBAL_METRICS_STORE
                        .get()
                        .cloned(),
                    self.surface,
                    self.message
                        .from_did
                        .as_deref()
                        .unwrap_or("unknown"),
                    self.received_at,
                    &trace_id,
                    answer.status(),
                );
                ControlFlow::Break(answer)
            }
        }
    }
}

/// The MCP HTTP policy a Fabric-received request to `surface` is admitted under. A framed
/// stream checks the caller's browser `Origin` against the surface's allowlist and its
/// `browser_origins`. A buffered `ForwardRequest` is not checked for it again: the sending
/// gateway already checked it against its own surface.
fn fabric_receive_http_policy(
    surface: &crate::config::agent_surface::AgentSurface,
    versions: crate::mcp::request_validation::McpVersionPolicy<'static>,
    framed: bool,
) -> Result<crate::mcp::modern_http::EndpointHttpPolicy, String> {
    let policy = crate::mcp::modern_http::EndpointHttpPolicy::framed_fabric_receive(
        surface,
        surface.mcp_http.as_ref(),
        versions,
    )?;
    Ok(if framed {
        policy
    } else {
        policy.without_origin_check()
    })
}

async fn process_charged_forward_request(
    message: &ReceivedMessage,
    mut stream_request: Option<FabricStreamRequest>,
    mcp_versions: crate::mcp::request_validation::McpVersionPolicy<'static>,
    mcp_continuations: Option<Arc<crate::mcp::continuations::config::ContinuationRuntime>>,
    gate_receipt: &mut Option<(crate::proxy::handler::agent_pay_gate::Receipt, crate::config::ChannelProtocol)>,
) -> ProcessingResult {
    use opentelemetry::trace::{SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState};
    use tracing::Instrument;

    let mut subscription_access =
        crate::mcp::subscriptions::SubscriptionLifetime::new(std::time::Duration::from_secs(86_400), None);
    // Extract channel_id early for span creation
    let channel_id = message
        .message_body
        .get("channel_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    // Count receipt of the fabric forward before any policy or forwarding, so the metric is the
    // authoritative observation point for "this gateway received a fabric forward request".
    crate::metrics::backends::prometheus::track_fabric_forward_received(channel_id);

    let request_trace_id = crate::observability::policy_audit::current_span_trace_id();
    let trace_id_field = request_trace_id
        .as_deref()
        .unwrap_or("");

    // Extract and parse OpenTelemetry parent context from GW1 BEFORE creating the span
    let parent_context = if let Some(otel_ctx) = message
        .message_body
        .get("otel_context")
    {
        info!("📊 GW2: Received otel_context from GW1: {:?}", otel_ctx);

        if let (Some(trace_id_str), Some(span_id_str), Some(trace_flags)) = (
            otel_ctx
                .get("trace_id")
                .and_then(|v| v.as_str()),
            otel_ctx
                .get("span_id")
                .and_then(|v| v.as_str()),
            otel_ctx
                .get("trace_flags")
                .and_then(|v| v.as_u64()),
        ) {
            info!(
                "📊 GW2: Parsing OTel context - trace_id: {}, span_id: {}, flags: {}",
                trace_id_str, span_id_str, trace_flags
            );

            if let (Ok(trace_id), Ok(span_id)) = (TraceId::from_hex(trace_id_str), SpanId::from_hex(span_id_str)) {
                let remote_context = SpanContext::new(
                    trace_id,
                    span_id,
                    TraceFlags::new(trace_flags as u8),
                    true,
                    TraceState::default(),
                );

                info!("📊 GW2: Created remote SpanContext for parent linkage");
                Some(opentelemetry::Context::current().with_remote_span_context(remote_context))
            } else {
                warn!("📊 GW2: Failed to parse trace_id or span_id from hex strings");
                None
            }
        } else {
            warn!("📊 GW2: otel_context missing required fields (trace_id, span_id, or trace_flags)");
            None
        }
    } else {
        info!("📊 GW2: No otel_context in message body");
        None
    };

    // Create span manually with parent context attached from the start
    let span = if let Some(ref parent_cx) = parent_context {
        use tracing_opentelemetry::OpenTelemetrySpanExt;
        info!("📊 GW2: Creating fabric.forward_request span with parent context");
        let span = tracing::info_span!(
            "fabric.forward_request",
            channel_id = channel_id,
            trace_id = trace_id_field,
            from_did = ?message.from_did,
            msg.id = %message.didcomm_message_id,
            otel.kind = "server",
            caller.auth_method = tracing::field::Empty,
            caller.principal = tracing::field::Empty,
            caller.did = tracing::field::Empty,
            surface.variant = tracing::field::Empty
        );
        let _ = span.set_parent(parent_cx.clone());

        // Log span details for debugging
        use opentelemetry::trace::TraceContextExt;
        let otel_context = span.context();
        let span_ref = otel_context.span();
        let span_ctx = span_ref.span_context();
        info!(
            "📊 GW2: Span created - trace_id: {}, span_id: {}, sampled: {}, service should be: agent-gateway-2",
            span_ctx.trace_id(),
            span_ctx.span_id(),
            span_ctx.is_sampled()
        );

        span
    } else {
        tracing::info_span!(
            "fabric.forward_request",
            channel_id = channel_id,
            trace_id = trace_id_field,
            from_did = ?message.from_did,
            msg.id = %message.didcomm_message_id,
            otel.kind = "server",
            caller.auth_method = tracing::field::Empty,
            caller.principal = tracing::field::Empty,
            caller.did = tracing::field::Empty,
            surface.variant = tracing::field::Empty
        )
    };

    // Execute the rest of the function within the span context
    async move {
        let received_at = std::time::Instant::now();
        info!("📥 Received forward-request from {:?}", message.from_did);

    if channel_id.is_empty() {
        warn!("Invalid forward-request: Missing channel_id");
        let error_body = serde_json::json!({
            "error": "Missing channel_id in forward-request",
            "status": 400,
        });
        return ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body: error_body,
        };
    }

    let sender = match authorize_fabric_sender(message, channel_id, None).await {
        Ok(sender) => sender,
        Err(refusal) => {
            return refusal
                .into_forward_response()
                .await;
        }
    };
    if let Err(rejection) = super::envelope_replay::admit_forward_request(message).await {
        return forward_request_envelope_refusal(message, rejection);
    }

    // Extract request details
    let method = message
        .message_body
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("GET");
    let path = message
        .message_body
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("/");
    let mut headers = message
        .message_body
        .get("headers")
        .and_then(|v| v.as_object())
        .cloned();
    let audit_trace_id = (!trace_id_field.is_empty()).then_some(trace_id_field);

    // The hop count and any transit token the peer sent never reach the agent;
    // this gateway issues the agent's token itself.
    let fabric_hops = match take_fabric_hops_and_peer_transit_tokens(
        headers.as_mut(),
        stream_request
            .as_mut()
            .map(|request| &mut request.headers),
    ) {
        Ok(hops) => hops,
        Err(refusal) => return fabric_hops_refusal(channel_id, audit_trace_id, refusal),
    };

    // Extract body from DIDComm message - it's stored as a JSON value, not a string
    let mut body_bytes = match stream_request.as_ref() {
        Some(request) => request.body.clone(),
        None => match message.message_body.get("body") {
        Some(serde_json::Value::String(s)) => {
            // Legacy: body stored as string
            bytes::Bytes::from(s.clone())
        }
        Some(val) if !val.is_null() => {
            // New: body stored as JSON value, serialize it back to bytes
            bytes::Bytes::from(serde_json::to_vec(val).unwrap_or_default())
        }
        _ => bytes::Bytes::new(),
        },
    };

    let logged_path = path
        .parse()
        .map_or_else(|_| loggable::REDACTED.to_string(), |uri| loggable::uri(&uri));
    info!(
        "📤 Forwarding {} {} to channel {} (headers: {}, body: {} bytes)",
        method,
        logged_path,
        channel_id,
        headers.as_ref().map(|h| h.len()).unwrap_or(0),
        body_bytes.len()
    );

    // Debug: Log all received headers to diagnose payment propagation
    if let Some(ref h) = headers {
        info!("  ↳ Received headers: {:?}", h.keys().collect::<Vec<_>>());
        if h.contains_key("PAYMENT-SIGNATURE") {
            info!("  ↳ PAYMENT-SIGNATURE present");
        } else {
            info!("  ↳ No PAYMENT-SIGNATURE header found");
        }
    }

    // Resolve the target channel from the cached store (no per-request disk reload).
    let resolved = match stream_request.as_ref() {
        Some(request) => Ok(Some(request.surface.clone())),
        None => lookup_channel(message, channel_id).await,
    };
    let surface = match resolved {
        Ok(Some(ch)) => ch,
        Ok(None) => {
            warn!("Channel {} not found", channel_id);
            crate::audit::request_events::request_rejected(
                &crate::audit::request_events::RequestFacts {
                    trace_id: (!trace_id_field.is_empty()).then_some(trace_id_field),
                    via_fabric: true,
                    ..crate::audit::request_events::RequestFacts::unroutable()
                },
                crate::audit::request_events::RejectionStage::Routing,
                crate::audit::request_events::RejectionReason::NoRoute,
                404,
                None,
            );
            let error_body = serde_json::json!({
                "error": format!("Channel {} not found", channel_id),
                "status": 404,
            });
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: error_body,
            };
        }
        Err(e) => {
            warn!("Failed to resolve channel {}: {}", channel_id, e);
            let error_body = serde_json::json!({
                "error": format!("Failed to resolve channel {}: {}", channel_id, e),
                "status": 500,
            });
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: error_body,
            };
        }
    };

    // The envelope sender is a paired Connection Point; identity presentations
    // may only come from that connection's issuers.
    let peer_issuers = match resolve_peer_issuers(message.from_did.as_deref()).await {
        Ok(issuers) => issuers,
        Err(reason) => {
            warn!("Rejecting forward-request from {:?}: {}", message.from_did, reason);
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: forbidden_forward_response(&reason),
            };
        }
    };
    // Identity presentations over Fabric must name the Connection Point they
    // arrived on, so without it the recipient check cannot run: refuse.
    let Some(receiving_did) = receiving_connection_point_did(message) else {
        warn!("Rejecting forward-request from {:?}: receiving Connection Point DID unknown", message.from_did);
        return ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body: forbidden_forward_response("Receiving Connection Point DID unknown"),
        };
    };

    // Extract config_id for channel-specific logging
    let config_id = surface.config_id().unwrap_or("unknown");

    // The alias the sender's `fabric://` Target pins, if any.
    let variant_alias = message
        .message_body
        .get("virtual_channel_alias")
        .or_else(|| message.message_body.get("active_variant_alias"))
        .and_then(|v| v.as_str());

    // This gateway's own variant serves the request: the alias the sender's
    // Target pins, else this surface's default variant, else its base. A
    // variant that can't be resolved is refused, never served by another.
    let selected = match stream_request.as_ref() {
        Some(request) => Ok((request.variant.clone(), surface.clone())),
        None => surface
            .serve_variant(variant_alias)
            .map(crate::config::agent_surface_variants::ServedVariant::into_parts),
    };
    let (active_variant_id, surface) = match selected {
        Ok((variant, resolved)) => {
            crate::observability::policy_audit::set_request_variant(&variant.recorded);
            (variant.id, resolved)
        }
        Err(error) => {
            let refusal = crate::audit::request_events::refuse_routing(
                &crate::audit::request_events::RequestFacts {
                    surface_id: &surface.surface_id,
                    channel_name: &surface.name,
                    trace_id: (!trace_id_field.is_empty()).then_some(trace_id_field),
                    via_fabric: true,
                },
                &error,
                None,
            );
            refusal.warn(&surface);
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: refused_forward_response(
                    refusal
                        .status()
                        .as_u16(),
                    refusal
                        .status()
                        .canonical_reason()
                        .unwrap_or("Error"),
                    refusal.message(),
                ),
            };
        }
    };
    let gate_variant = resolved_variant_alias(
        &surface,
        active_variant_id.as_deref(),
        stream_request.as_ref().and(variant_alias),
    );
    // The alias the surface is served for, whose resource a caller's token
    // must name. A named alias that can't be served was refused above, so it
    // is the one the sender named.
    let resolved_alias = variant_alias;

    // Check if channel is active
    if surface.status != crate::config::agent_surface::SurfaceStatus::Active {
        channel_warn!(
            config_id,
            "Channel {} is not active (status: {:?})",
            channel_id,
            surface.status
        );
        let error_body = serde_json::json!({
            "error": format!("Channel {} is not active", channel_id),
            "status": 503,
        });
        return ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body: error_body,
        };
    }

    if let Some(response) = crate::proxy::handler::surface_payment::legacy_payment_unavailable(&surface, true) {
        return axum_response_to_forward_result(response).await;
    }

    // ── Unified source authentication ──────────────────────────────────────────
    // Public paths (e.g. agent-card) bypass all authentication gates.
    // Caller-attributable failures are refused with 401 on every Access Point
    // that is not public, and on one that publishes protected resource metadata;
    // on a public one the outcome is handed to the policy layer via
    // `source_auth_context` below.
    // Server-side failures (setup/config resolution, internal errors) block with 500.
    // The caller connected to the sending gateway, so its address is not known here.
    let audit_facts = crate::audit::request_events::RequestFacts {
        surface_id: config_id,
        channel_name: &surface.name,
        trace_id: audit_trace_id,
        via_fabric: true,
    };

    // A closed Access Point without source authentication, or one deriving a
    // DID from an API key it may not use, is not ready: it refuses every
    // request before source authentication, policy and the Target, as the
    // direct path does.
    if let Some(reason) = crate::source_auth::errors::NotReadyReason::of(&surface).await {
        return axum_response_to_forward_result(crate::source_auth::errors::refuse_unavailable_access_point(
            &surface,
            &audit_facts,
            resolved_alias,
            refused_mcp_request_id(&surface, &body_bytes),
            reason,
        ))
        .await;
    }

    let token_refused = |error| crate::audit::request_events::resource_token_failed(&audit_facts, error, None);
    // The protected resource the route publishes binds the caller's token
    // audience here as on the direct path, and its challenge answers a token
    // that is missing or refused.
    let protected_resource = match GLOBAL_MCP_AUTH_NETWORK.get() {
        Some(network) => {
            crate::protocols::protected_resource::access_point_protected_resource(&surface, resolved_alias, network)
                .transpose()
        }
        None if surface.protected_resource().is_some() => Err("network configuration unavailable".to_string()),
        None => Ok(None),
    };
    let protected_resource = match protected_resource {
        Ok(protected_resource) => protected_resource,
        Err(e) => {
            channel_warn!(config_id, "GW2: Invalid MCP protected resource (reason={}) — blocking", e);
            crate::audit::request_events::auth_failed(
                &audit_facts,
                crate::audit::events::AuthScheme::Jwt,
                "setup_failed",
                true,
                None,
            );
            let error_body = serde_json::json!({
                "error": "Invalid MCP protected resource",
                "status": 503,
            });
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: error_body,
            };
        }
    };

    let mut source_auth_failure: Option<crate::surface_context::SourceAuthContext> = None;
    let mut resource_authorization = None;
    let authenticated_identity: Option<crate::source_auth::AuthenticatedIdentity> =
        if let Some(authorization) = surface.mcp_http.as_ref().and_then(|http| http.authorization.as_ref()) {
            use crate::protocols::protected_resource::ResourceTokenError;

            let authorization = match authorization.for_variant(variant_alias) {
                Ok(authorization) => authorization,
                Err(_) => {
                    token_refused(ResourceTokenError::Unavailable);
                    return axum_response_to_forward_result(authorization.challenge(ResourceTokenError::Unavailable)).await;
                }
            };
            let Some(network) = GLOBAL_MCP_AUTH_NETWORK.get() else {
                token_refused(ResourceTokenError::Unavailable);
                return axum_response_to_forward_result(authorization.challenge(ResourceTokenError::Unavailable)).await;
            };
            let Some((profile, issuer, middleware)) = network.sts.mcp_issuer.as_ref()
                .zip(GLOBAL_VC_ISSUER.get()).zip(get_source_auth_middleware())
                .map(|((profile, issuer), middleware)| (profile, issuer, middleware)) else {
                token_refused(ResourceTokenError::Unavailable);
                return axum_response_to_forward_result(authorization.challenge(ResourceTokenError::Unavailable)).await;
            };
            let origins = network.map_url_to_port(&surface.access_point.listen_address)
                .and_then(|port| network.get_listener_by_port(port))
                .map(|listener| listener.external_urls.clone()).unwrap_or_default();
            let expected_path = match variant_alias {
                Some(alias) => format!("{}${alias}", surface.access_point.route),
                None => surface.access_point.route.clone(),
            };
            if surface.access_point.protocol != crate::config::agent_surface::SurfaceProtocol::Mcp
                || surface.has_source_auth()
                || authorization.validate_endpoint(&origins, &expected_path).is_err()
                || profile.validate_network(network).is_err()
            {
                token_refused(ResourceTokenError::Unavailable);
                return axum_response_to_forward_result(authorization.challenge(ResourceTokenError::Unavailable)).await;
            }
            let auth_headers = match stream_request.as_ref().map(|request| Ok(request.headers.clone())).unwrap_or_else(|| {
                crate::proxy::fabric_stream::wire::headers_from_json(headers.clone().map(Value::Object).as_ref())
            }) {
                Ok(headers) => headers,
                Err(_) => {
                    token_refused(ResourceTokenError::Invalid);
                    return axum_response_to_forward_result(authorization.challenge(ResourceTokenError::Invalid)).await;
                }
            };
            let reach = middleware.token_reach(&surface.name, surface.tenant_id.as_deref());
            let identity = match authorization.authenticate(&auth_headers, profile, issuer, middleware.jwks_client(), reach).await {
                Ok(identity) => identity,
                Err(error) => {
                    token_refused(error);
                    let refusal = axum_response_to_forward_result(authorization.challenge(error)).await;
                    return with_caller_refusal(refusal, refused_bearer_header(error));
                }
            };
            if let Some(headers) = headers.as_mut() {
                headers.retain(|name, _| !name.eq_ignore_ascii_case("authorization"));
            }
            if let Some(stream) = stream_request.as_mut() {
                stream.headers.remove(axum::http::header::AUTHORIZATION);
            }
            resource_authorization = Some(authorization);
            Some(identity)
        } else if !crate::proxy::paths::is_public_request(method, path) {
            // The middleware reads the headers through the same extract_bearer path
            // as the direct handler.
            let axum_headers = gate_request_headers(stream_request.as_ref(), headers.as_ref());

            if let Some(selection) = surface.source_auth_for_request(&axum_headers, None) {
                let auth_config = selection.method;
                let sa_middleware = match crate::source_auth::middleware::require_installed(get_source_auth_middleware()) {
                    Ok(middleware) => middleware,
                    Err(e) => {
                        channel_warn!(config_id, "GW2: Source authentication unavailable (reason={}) — blocking", e);
                        let deny = crate::source_auth::errors::deny_response(&surface.access_point.protocol, auth_config, &e);
                        return axum_response_to_forward_result(deny).await;
                    }
                };
                let resolved_auth_config = match resolve_fabric_surface_auth_config(
                    auth_config,
                    protected_resource.as_ref(),
                    GLOBAL_VC_ISSUER.get().map(Arc::as_ref),
                    &surface.surface_id,
                )
                .await
                {
                    Ok(config) => config,
                    Err(e) => {
                        // Setup/config-resolution failure is a server-side
                        // problem, not a caller decision — keep blocking.
                        channel_warn!(config_id, "GW2: Source authentication setup failed (reason={}) — blocking", e);
                        crate::audit::request_events::auth_failed(
                            &audit_facts,
                            crate::audit::request_events::source_auth_scheme(auth_config),
                            "setup_failed",
                            true,
                            None,
                        );
                        let deny = crate::source_auth::errors::deny_response(
                            &surface.access_point.protocol,
                            auth_config,
                            &e,
                        );
                        return axum_response_to_forward_result(deny).await;
                    }
                };
                let view = crate::didauth::sessions::SessionView {
                    surface_id: &surface.surface_id,
                    variant_id: active_variant_id.as_deref(),
                    tenant_id: surface
                        .tenant_id
                        .as_deref(),
                };
                let verified = if selection.ambiguous {
                    Err(crate::source_auth::errors::SourceAuthError::AmbiguousCredentials)
                } else {
                    sa_middleware
                        .authenticate(&resolved_auth_config, &axum_headers, &surface.name, view, None)
                        .await
                };
                match verified {
                    Ok(identity) => Some(identity),
                    // Caller-attributable failure. An Access Point that is not
                    // public, or that publishes protected resource metadata,
                    // refuses it; a public one records the outcome for the
                    // policy layer and continues with no asserted caller
                    // identity.
                    Err(e) if e.is_caller_attributable() => {
                        // Beside protected resource metadata every failure is
                        // refused: a failed JWT with the discovery refusal, any
                        // other method plainly.
                        let challenged = protected_resource.is_some()
                            && matches!(auth_config, crate::source_auth::SourceAuthConfig::JwtBearer(_));
                        let refused = protected_resource.is_some() || surface.rejects_failed_caller_authentication();
                        channel_warn!(
                            config_id,
                            "GW2: Source authentication failed (reason={}) — {}",
                            e,
                            if refused { "refusing before policy" } else { "deferring to policy" }
                        );
                        crate::audit::request_events::auth_failed(
                            &audit_facts,
                            crate::audit::request_events::source_auth_scheme(&resolved_auth_config),
                            crate::audit::request_events::source_auth_reason(&e),
                            refused,
                            None,
                        );
                        let refused_header =
                            refused_credential_header(auth_config, selection.ambiguous, &axum_headers);
                        if challenged && let Some(protected_resource) = &protected_resource {
                            let refusal =
                                axum_response_to_forward_result(protected_resource.fabric_refusal(&e)).await;
                            return with_caller_refusal(refusal, refused_header);
                        }
                        if refused {
                            let refusal = crate::source_auth::errors::caller_refusal(
                                &surface.access_point.protocol,
                                &resolved_auth_config,
                                refused_mcp_request_id(&surface, &body_bytes),
                            );
                            return with_caller_refusal(axum_response_to_forward_result(refusal).await, refused_header);
                        }
                        source_auth_failure = Some(crate::surface_context::SourceAuthContext::Failed {
                            attempted_method: resolved_auth_config.method_tag().to_string(),
                            reason: e.to_string(),
                        });
                        None
                    }
                    // Server-side failure — keep blocking (500).
                    Err(e) => {
                        channel_warn!(config_id, "GW2: Source authentication error (reason={}) — blocking", e);
                        crate::audit::request_events::auth_failed(
                            &audit_facts,
                            crate::audit::request_events::source_auth_scheme(&resolved_auth_config),
                            crate::audit::request_events::source_auth_reason(&e),
                            true,
                            None,
                        );
                        let deny = crate::source_auth::errors::deny_response(
                            &surface.access_point.protocol,
                            &resolved_auth_config,
                            &e,
                        );
                        return axum_response_to_forward_result(deny).await;
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

    let source_auth_failed = source_auth_failure.is_some();

    // Merged source-auth context for policy inputs: the verified identity on
    // success, or a `Failed` marker on a non-blocking caller-attributable
    // failure. `None` when no source auth is configured.
    let source_auth_context: Option<crate::surface_context::SourceAuthContext> =
        authenticated_identity
            .as_ref()
            .map(crate::surface_context::SourceAuthContext::from)
            .or(source_auth_failure);

    // Stamp the authenticated caller's identity onto the current span so the
    // connection-point trace can be attributed to a caller. No-op unless
    // opted in via `traces.record_caller_identity`.
    if let Some(identity) = authenticated_identity.as_ref() {
        crate::observability::record_caller_identity_on_current_span(identity);
    }

    let mut mcp_verified_binding = None;
    let (mcp_metadata_context, mut mcp_classification) = if surface.channel_protocol() == crate::config::ChannelProtocol::Mcp {
        let http_policy = match fabric_receive_http_policy(&surface, mcp_versions, stream_request.is_some()) {
            Ok(policy) => policy,
            Err(error) => {
                channel_warn!(config_id, "Invalid MCP HTTP configuration: {}", error);
                return axum_response_to_forward_result(crate::a2a::create_error_response(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Invalid MCP HTTP configuration")).await;
            }
        };
        if stream_request.is_none() {
            for (name, value) in headers.iter().flat_map(|headers| headers.iter()) {
                if matches!(name.to_ascii_lowercase().as_str(), "accept" | "content-type")
                    && value.as_str().and_then(|value| axum::http::HeaderValue::from_str(value).ok()).is_none()
                {
                    let error = crate::mcp::modern_http::HttpAdmissionError {
                        status: axum::http::StatusCode::BAD_REQUEST,
                        message: "Malformed MCP HTTP header in Fabric request",
                    }
                    .into_validation_error(None);
                    crate::audit::request_events::mcp_request_rejected(&audit_facts, &error);
                    return axum_response_to_forward_result((*error).into_response()).await;
                }
            }
        }
        let mcp_headers = match stream_request.as_ref().map(|request| Ok(request.headers.clone())).unwrap_or_else(|| fabric_mcp_headers(headers.as_ref())) {
            Ok(headers) => headers,
            Err(message) => {
                let error = crate::mcp::request_validation::malformed_transport_header(&body_bytes, message);
                crate::audit::request_events::mcp_request_rejected(&audit_facts, &error);
                return axum_response_to_forward_result((*error).into_response()).await;
            }
        };
        let classification = if method.eq_ignore_ascii_case("POST") {
            match http_policy.admit_post(&mcp_headers, &body_bytes, fabric_legacy_session_evidence(headers.as_ref())) {
                Ok(classification) => Some(classification),
                Err(validation_error) => {
                    channel_warn!(config_id, "Rejecting fabric MCP request at protocol boundary: code={} message={}", validation_error.code, validation_error.message);
                    crate::audit::request_events::mcp_request_rejected(&audit_facts, &validation_error);
                    return axum_response_to_forward_result((*validation_error).into_response()).await;
                }
            }
        } else {
            if let Err(error) = http_policy.validate_headers(&mcp_headers) {
                let error = error.into_validation_error(None);
                crate::audit::request_events::mcp_request_rejected(&audit_facts, &error);
                return axum_response_to_forward_result((*error).into_response()).await;
            }
            // An unparseable method maps to an extension method, which is refused with 405.
            let http_method = axum::http::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
                .unwrap_or_else(|_| axum::http::Method::from_bytes(b"INVALID").expect("static method token"));
            if let Some(response) = http_policy.non_post_response(&http_method, &mcp_headers)
                .or_else(|| http_policy.non_post_body_response(&http_method, &body_bytes))
            {
                channel_warn!(config_id, "Rejecting fabric MCP {} request at admission", http_method);
                // A 400 is a malformed MCP-Protocol-Version header; a 405 has no JSON-RPC body.
                let http_status = response.status().as_u16();
                crate::audit::request_events::request_rejected(
                    &audit_facts,
                    crate::audit::request_events::RejectionStage::Admission,
                    crate::audit::request_events::RejectionReason::McpAdmission,
                    http_status,
                    (http_status == 400).then_some(i64::from(crate::mcp::error_codes::HEADER_MISMATCH)),
                );
                return axum_response_to_forward_result(response).await;
            }
            None
        };
        if let Some(classification) = classification {
        if let Some(refusal) = crate::mcp::tool_analyzer::single_object_refusal(&body_bytes) {
            channel_warn!(config_id, "Rejecting fabric MCP request body at admission: {}", refusal.reason());
            crate::audit::request_events::mcp_body_refused(
                &audit_facts,
                &refusal,
                matches!(classification, crate::mcp::request_validation::McpRequestClassification::Modern(_)),
            );
            return axum_response_to_forward_result(refusal.into_response_for(&classification, &body_bytes)).await;
        }
        let mcp_metadata_context = crate::mcp::meta::McpMetadataContext::from_classification(&classification, surface.mcp_legacy_metadata_output);
        if let Err(error) = surface.validate_mcp_metadata_base() {
            channel_warn!(config_id, "Invalid MCP metadata configuration: {}", error);
            return axum_response_to_forward_result(crate::a2a::create_error_response(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Invalid MCP metadata configuration")).await;
        }
        body_bytes = match crate::mcp::meta::normalize_bytes(&body_bytes, mcp_metadata_context) {
            Ok(body) => body,
            Err(error) => {
                crate::audit::request_events::request_rejected(
                    &audit_facts,
                    crate::audit::request_events::RejectionStage::Admission,
                    crate::audit::request_events::RejectionReason::McpAdmission,
                    400,
                    Some(i64::from(crate::mcp::error_codes::INVALID_PARAMS)),
                );
                return axum_response_to_forward_result(error.into_response(&body_bytes, axum::http::StatusCode::BAD_REQUEST)).await;
            }
        };
        body_bytes = http_policy.cap_legacy_initialize(body_bytes, &classification, config_id, None);
        mcp_verified_binding = match crate::protocols::extensions::verify_mcp_metadata_identity(
            &body_bytes, GLOBAL_VC_ISSUER.get(), &audit_facts, Some(&peer_issuers),
            &crate::identity::ExpectedReceivers::dids([receiving_did]),
            crate::identity::ssi::vp_replay::FLOW_FABRIC_REQUEST,
        ).await {
            Ok(binding) => binding,
            Err(error) => {
                channel_warn!(config_id, "Invalid MCP identity presentation: {}", error);
                crate::audit::request_events::request_rejected(
                    &audit_facts,
                    crate::audit::request_events::RejectionStage::Admission,
                    crate::audit::request_events::RejectionReason::ExtensionRejected,
                    422,
                    None,
                );
                return axum_response_to_forward_result(crate::a2a::create_error_response(axum::http::StatusCode::UNPROCESSABLE_ENTITY, "Invalid MCP identity presentation")).await;
            }
        };
        (mcp_metadata_context, Some(classification))
        } else {
            (crate::mcp::meta::McpMetadataContext::legacy(surface.mcp_legacy_metadata_output), None)
        }
    } else {
        (crate::mcp::meta::McpMetadataContext::legacy(surface.mcp_legacy_metadata_output), None)
    };
    // Gateway and surface policies see the same `input.mcp` as the direct path:
    // the validated modern context, else the legacy request context.
    let mcp_contexts = |classification: Option<&crate::mcp::request_validation::McpRequestClassification>, body: &[u8]| {
        let policy = if surface.channel_protocol() == crate::config::ChannelProtocol::Mcp {
            match classification {
                Some(classification) => crate::mcp::build_validated_mcp_context(body, classification),
                None => crate::mcp::build_mcp_context(body),
            }
        } else {
            None
        };
        (classification.and_then(crate::mcp::modern_mcp_context), policy)
    };
    let (mut modern_mcp_context, mut policy_mcp_context) = mcp_contexts(mcp_classification.as_ref(), &body_bytes);
    let mut modern_request = match mcp_classification.as_ref() {
        Some(crate::mcp::request_validation::McpRequestClassification::Modern(request)) => Some((**request).clone()),
        _ => None,
    };
    if let (Some(stream), Some(request)) = (stream_request.as_ref(), modern_request.as_ref())
        && !stream.capabilities.permits_mcp_method(&request.method)
    {
        let error = crate::mcp::request_validation::McpRequestValidationError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            id: request.id.clone(), code: crate::mcp::error_codes::INTERNAL_ERROR,
            message: "Fabric peer does not support this MCP message pattern".to_string(), data: None,
        };
        return axum_response_to_forward_result(error.into_response()).await;
    }
    if stream_request.is_some() && modern_request.is_none() {
        return axum_response_to_forward_result(crate::a2a::create_error_response(
            axum::http::StatusCode::BAD_REQUEST, "Fabric request streams require an admitted modern MCP request",
        )).await;
    }
    let mut subscription_lifetime = if let Some(request) = modern_request.as_ref().filter(|request| request.method == "subscriptions/listen") {
        let caller = crate::mcp::subscriptions::listen_caller(authenticated_identity.as_ref(), message.from_did.as_deref().unwrap_or_default());
        let Some(slot) = crate::mcp::subscriptions::ListenSlots::global().acquire(&crate::proxy::handler::listen_surface_key(&surface), &caller) else {
            return axum_response_to_forward_result(crate::mcp::subscriptions::listen_limit_error(request).into_response()).await;
        };
        subscription_access.hold(slot);
        subscription_access.record_owner(surface.surface_id.clone(), surface.tenant_id.as_deref());
        if let Some(vault) = get_delegation_vault_store()
            && subscription_access.watch_vault(vault).await.is_err()
        {
            return axum_response_to_forward_result(crate::mcp::request_validation::McpRequestValidationError {
                status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                id: request.id.clone(),
                code: crate::mcp::error_codes::INTERNAL_ERROR,
                message: "MCP subscription authorization unavailable".into(),
                data: None,
            }.into_response()).await;
        }
        subscription_access.restrict_lifetime(std::time::Duration::from_secs(surface.mcp_http.clone().unwrap_or_default().stream_max_lifetime_secs.get()));
        subscription_access.restrict_to_identity(authenticated_identity.as_ref());
        Some(subscription_access)
    } else {
        None
    };

    // Normalize configured transport headers into A2A metadata at the fabric
    // receiving Access Point before gateway/surface policy, identity, Trust
    // Check, and target forwarding evaluate the body.
    if method.eq_ignore_ascii_case("POST")
        && !body_bytes.is_empty()
        && matches!(
            surface.channel_protocol(),
            crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2
        )
        && let Some(mapping) = surface.access_point.header_metadata_mapping.as_ref()
    {
        let axum_headers = lenient_headers(headers.as_ref());
        let diagnostics = mapping.diagnostics(&axum_headers);
        let identity_extraction_reads_mapped_extension = matches!(
            surface.inbound_identity(),
            Some(crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg))
                if cfg.identity_extension_uri() == mapping.extension_uri.as_str()
        );
        match crate::a2a::inject_header_metadata_extension(&body_bytes, mapping, &axum_headers, &surface.name) {
            Ok((modified_body, mapped_count)) => {
                info!(
                    channel = %surface.name,
                    surface_id = %config_id,
                    extension_uri = %diagnostics.extension_uri,
                    mapped_count,
                    configured_fields = ?diagnostics.configured_fields,
                    mapped_fields = ?diagnostics.mapped_fields,
                    missing_headers = ?diagnostics.missing_headers,
                    strip_mapped_headers = diagnostics.strip_mapped_headers,
                    identity_extraction_reads_mapped_extension,
                    fabric_receive = true,
                    result = if mapped_count > 0 { "applied" } else { "skipped" },
                    "Header Metadata Mapping evaluated"
                );
                if mapped_count > 0 {
                    body_bytes = modified_body;
                }
            }
            Err(e) => {
                warn!(
                    channel = %surface.name,
                    surface_id = %config_id,
                    extension_uri = %diagnostics.extension_uri,
                    configured_fields = ?diagnostics.configured_fields,
                    mapped_fields = ?diagnostics.mapped_fields,
                    missing_headers = ?diagnostics.missing_headers,
                    strip_mapped_headers = diagnostics.strip_mapped_headers,
                    identity_extraction_reads_mapped_extension,
                    fabric_receive = true,
                    error = %e,
                    "Header Metadata Mapping failed"
                );
                return ProcessingResult::RequiresResponse {
                    response_type: MessageType::ForwardResponse.to_string(),
                    response_body: serde_json::json!({
                        "status": 400,
                        "error": "Header Metadata Mapping failed",
                    }),
                };
            }
        }
    }

    // On an `agent_pay` surface the request is read once here: whether it is
    // chargeable (`input.payment`, seen by gateway and surface policy alike), and
    // its payment credential, which is removed from the request whether or not it
    // is charged. Agent-pay is asked to take the payment only just before the
    // request is dispatched, after every refusal that does not depend on payment.
    let signature_header = fabric_signature_header(message);
    let payment = crate::proxy::handler::agent_pay_gate::Intake::read(
        &surface,
        crate::proxy::handler::agent_pay_gate::Inbound {
            method,
            path_and_query: path,
            variant: gate_variant.as_deref(),
            headers: &gate_request_headers(stream_request.as_ref(), headers.as_ref()),
            body: &body_bytes,
            mcp_context: policy_mcp_context.as_ref(),
            signature_header: &signature_header,
        },
    );
    let payment_input = payment
        .as_ref()
        .map(crate::proxy::handler::agent_pay_gate::Intake::policy_input);
    if let Some(payment) = &payment {
        if let Some(headers) = headers.as_mut() {
            payment.strip_json_headers(headers);
        }
        if let Some(stream) = stream_request.as_mut() {
            payment.strip_headers(&mut stream.headers);
        }
        body_bytes = payment.body().clone();
        if let Some(crate::mcp::request_validation::McpRequestClassification::Modern(message)) = mcp_classification.as_mut() {
            payment.strip_modern(message);
        }
        if let Some(message) = modern_request.as_mut() {
            payment.strip_modern(message);
        }
        (modern_mcp_context, policy_mcp_context) = mcp_contexts(mcp_classification.as_ref(), &body_bytes);
    }

    if let Err(refusal) = evaluate_gateway_policy_for_fabric(
        GLOBAL_APPLIANCE_POLICY_MANAGER
            .get()
            .map(Arc::as_ref),
        &surface,
        config_id,
        method,
        path,
        headers.as_ref(),
        message.from_did.clone(),
        authenticated_identity.as_ref(),
        source_auth_context.as_ref(),
        policy_mcp_context.as_ref(),
        payment_input.as_ref(),
    )
    .await
    {
        return refusal
            .into_surface_forward_response(&surface, &body_bytes)
            .await;
    }

    // A Target bound by external consent is never sent its grant for a caller
    // the peer gateway asserts, so such a request is refused before any
    // payment is asked for or settled, and so is a discovery read, which
    // would carry the peer's headers to the vendor.
    if let Some(refused) = crate::proxy::target_grant::refuse_over_fabric(&surface, &body_bytes, &audit_facts) {
        return axum_response_to_forward_result(refused).await;
    }

    let payment_context = payment_input;

    let managed_id = surface.managed_identity();
    // Prefer an explicit `extension_rules`; otherwise synthesise one from the
    // slot-level `json_schema`. A protected-identity slot authored in the
    // dashboard writes `json_schema` (not `extension_rules`), so without this
    // fallback GW2's fabric path sees `has_identity_ext_rules: false` and never
    // extracts the backend agent identity or injects its VP — even though the
    // main proxy path (`compile_identity_engines_from_managed_identity`)
    // already builds the selector from `json_schema`.
    let synthesized_ext_rules = managed_id.as_ref().and_then(|mi| match mi {
        crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) if cfg.extension_rules.is_none() => cfg
            .json_schema
            .as_ref()
            .map(|schema| crate::config::types::ExtensionRules {
                json_schema: Some(schema.clone()),
                rules: vec![],
                filter_rules: vec![],
                default_action: None,
            }),
        _ => None,
    });
    let identity_ext_rules = managed_id
        .as_ref()
        .and_then(|mi| match mi {
            crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) => cfg.extension_rules.as_ref(),
            _ => None,
        })
        .or(synthesized_ext_rules.as_ref());
    // The CALLER identity (CA → AP request leg) must be extracted with the
    // INBOUND slot schema (`identity_slots.inbound`, e.g. `agentIdentity`), NOT
    // the protected/managed slot (`managed_identity`, MA → AP response leg,
    // e.g. `serverIdentity`) built above for the backend-agent VP. Using the
    // managed slot here made the fabric-receive path validate the caller's
    // `agentIdentity` body against the protected slot's `serverIdentity` schema
    // and always fall back to SHA256. Mirror the same `json_schema` synthesis
    // fallback the dashboard relies on.
    let caller_managed = surface.inbound_identity();
    let caller_synthesized_ext_rules = caller_managed.and_then(|mi| match mi {
        crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) if cfg.extension_rules.is_none() => cfg
            .json_schema
            .as_ref()
            .map(|schema| crate::config::types::ExtensionRules {
                json_schema: Some(schema.clone()),
                rules: vec![],
                filter_rules: vec![],
                default_action: None,
            }),
        _ => None,
    });
    let caller_ext_rules = caller_managed
        .and_then(|mi| match mi {
            crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) => cfg.extension_rules.as_ref(),
            _ => None,
        })
        .or(caller_synthesized_ext_rules.as_ref());
    let mut presented = mcp_verified_binding
        .as_ref()
        .map(|binding| binding.presented.clone())
        .unwrap_or_default();
    let mut earlier_presentation = None;
    let (caller_identity, caller_issuer_did, caller_identity_verification) =
        match Box::pin(extract_caller_identity_inbound(
            &surface,
            channel_id,
            config_id,
            &body_bytes,
            caller_ext_rules,
            mcp_verified_binding.as_ref(),
            &peer_issuers,
            GLOBAL_VC_ISSUER.get(),
            receiving_did,
            &mut presented,
            &mut earlier_presentation,
        ))
        .await
        {
            Ok(identity) => identity,
            Err(refusal) => {
                record_receiver_refusal(&audit_facts, refusal);
                return ForwardRefusal::PresentationRefused
                    .into_forward_response()
                    .await;
            }
        };

    if let Err(refusal) = enforce_gateway_caller_rule_for_fabric(
        &surface,
        method,
        path,
        headers.as_ref(),
        message.from_did.clone(),
        authenticated_identity.as_ref(),
        source_auth_context.as_ref(),
        policy_mcp_context.as_ref(),
        payment_context.as_ref(),
        &body_bytes,
        FabricCaller {
            identity: caller_identity.as_deref(),
            issuer_did: caller_issuer_did.as_deref(),
            verification: caller_identity_verification,
        },
    )
    .await
    {
        return refusal
            .into_surface_forward_response(&surface, &body_bytes)
            .await;
    }

    if let Some(result) = evaluate_mcp_tool_policies_for_fabric(
        &surface,
        config_id,
        &body_bytes,
        headers.as_ref(),
        method,
        path,
        authenticated_identity.as_ref(),
        caller_identity.as_ref(),
        audit_trace_id,
        modern_mcp_context.as_ref(),
    )
    .await
    {
        return result;
    }

    let mut received_vp = None;
    let mut body_bytes = match Box::pin(enrich_and_evaluate_surface_policies(
        GLOBAL_APPLIANCE_POLICY_MANAGER
            .get()
            .map(Arc::as_ref),
        GLOBAL_POLICY_MANAGER
            .get()
            .map(Arc::as_ref),
        &surface,
        channel_id,
        config_id,
        method,
        path,
        &body_bytes,
        headers.as_ref(),
        message.from_did.clone(),
        payment_context.clone(),
        caller_identity.as_ref(),
        caller_identity_verification,
        caller_issuer_did.as_ref(),
        authenticated_identity.as_ref(),
        source_auth_context.as_ref(),
        variant_alias,
        audit_trace_id,
        mcp_verified_binding.as_ref(),
        &peer_issuers,
        policy_mcp_context.as_ref(),
        receiving_did,
        &mut presented,
        earlier_presentation,
        &mut received_vp,
    ))
    .await
    {
        Ok(bytes) => bytes,
        // Enrichment adds metadata only, so the caller's request carries the
        // JSON-RPC id and tool name a denial answers with.
        Err(refusal) => {
            return refusal
                .into_surface_forward_response(&surface, &body_bytes)
                .await;
        }
    };

    // MCP Tool Gating — G2G `tools/call` gate. Runs after the surface OPA gate
    // (which may be disabled), so a tool the firewall denies is uncallable over
    // the fabric leg exactly as on the direct path.
    if let Some(result) = evaluate_mcp_tool_gating_call_for_fabric(
        &surface,
        config_id,
        variant_alias,
        &body_bytes,
        headers.as_ref(),
        method,
        path,
        message.from_did.clone(),
        authenticated_identity.as_ref(),
        source_auth_context.as_ref(),
        caller_identity.as_ref(),
        audit_trace_id,
        modern_mcp_context.as_ref(),
    )
    .await
    {
        return result;
    }

    let is_agent_card_request = crate::proxy::paths::is_public_request(method, path);

    let fabric_payment = FabricPayment {
        message,
        surface: &surface,
        intake: payment.as_ref(),
        identity: authenticated_identity.as_ref(),
        binding: mcp_verified_binding.as_ref(),
        presented: &presented,
        received_vp: received_vp.as_ref(),
        redeliverable: stream_request.is_none(),
        trace_id: audit_trace_id,
        evidence: None,
        received_at,
        listeners: GLOBAL_LISTENER_MANAGER
            .get()
            .map(Arc::as_ref),
    };
    let credentialed_card_fetch =
        surface.target_auth().is_some() && crate::proxy::handler::is_fabric_card_fetch(&surface, method, path);
    let card_request = is_agent_card_request || credentialed_card_fetch;
    let sent_to_card_url = card_request && surface.agent_card_location_path().is_some();
    let target_url = fabric_target_url(&surface, config_id, path, card_request);
    let forwards_to_target_url = !surface.dispatches_to_a2a_proxy()
        && (!surface.target_endpoint().starts_with("proxy://") || modern_request.is_some());
    // A credential the sending gateway put into the request goes with it whatever path it
    // reads, a card read included, so only this surface's own bindings follow the card rule.
    let carries_delegated_credential = crate::proxy::credential_delegation::sender_named_delegated_credential(
        &message.message_body,
    ) || (!is_agent_card_request
        && !credentialed_card_fetch
        && surface.agent_keyed_binding_applies(crate::mcp::tool_analyzer::called_tool_name(&body_bytes).as_deref()));
    // An MCP proxy Target that cannot be loaded refuses a modern request here, before any
    // credential or grant is resolved for it.
    let modern_proxy = match (modern_request.as_ref(), surface.target_endpoint().strip_prefix("proxy://")) {
        (Some(_), Some(proxy_id)) => match load_fabric_proxy(proxy_id, surface.tenant_id.as_deref()).await {
            Ok(proxy) => Some(proxy),
            Err(failure) => return axum_response_to_forward_result(fabric_proxy_lookup_refusal(failure)).await,
        },
        _ => None,
    };
    let verdict = if forwards_to_target_url {
        let destination = match (modern_request.as_ref(), modern_proxy.as_ref()) {
            (Some(request), Some(proxy)) => crate::proxy::credential_destination::Destination::ProxyCall {
                proxy,
                call: crate::proxy::credential_destination::ProxyCall::Modern(request),
            },
            _ => crate::proxy::credential_destination::Destination::Url {
                endpoint: surface.target_endpoint(),
                method,
                url: &target_url,
                card_location: surface.agent_card_location_path(),
            },
        };
        // A Fabric stream does not say what its sender injected, so every request it carries is
        // held as carrying a delegated credential for this check.
        let unnamed_stream_credential = stream_request.is_some();
        crate::proxy::credential_destination::verdict(
            surface.target_auth().is_some(),
            carries_delegated_credential || unnamed_stream_credential,
            destination,
        )
        .await
    } else {
        crate::mcp_proxies::handlers::ToolCallDestination::InsideBase
    };
    match verdict {
        crate::mcp_proxies::handlers::ToolCallDestination::InsideBase => {}
        crate::mcp_proxies::handlers::ToolCallDestination::OutsideBase => {
            crate::proxy::credential_destination::refuse_outside_base(&audit_facts, None, surface.target_auth());
            return target_auth_failure_result(crate::proxy::handler::TargetAuthFailure::PathRefused);
        }
        crate::mcp_proxies::handlers::ToolCallDestination::CatalogUnavailable => {
            let response = match modern_request.as_ref() {
                Some(request) => crate::mcp_proxies::handlers::catalog_unavailable(request).into_response(),
                None => crate::a2a::create_error_response(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    "MCP tool catalog is unavailable",
                ),
            };
            return axum_response_to_forward_result(response).await;
        }
    }
    let mut modern_delegation = None;
    if let Some(request) = modern_request.as_ref()
        && surface.has_agent_keyed_outbound_credentials()
    {
        use crate::mcp::continuations::{ContinuationError, protected::ContinuationRoute};
        use crate::proxy::credential_delegation::modern::{ModernDelegationContext, ModernDelegationError, ModernDelegationResult};
        use axum::response::IntoResponse;
        let result = Box::pin(async {
            let runtime = mcp_continuations.as_deref().ok_or(ContinuationError::Unavailable)?;
            let network = GLOBAL_MCP_AUTH_NETWORK.get().ok_or(ContinuationError::Unavailable)?;
            let vault = get_delegation_vault_store().ok_or(ContinuationError::Unavailable)?;
            let providers = get_credential_provider_store().ok_or(ContinuationError::Unavailable)?;
            let strategies = get_source_auth_middleware().ok_or(ContinuationError::Unavailable)?.provider_store();
            let secrets = get_secrets_store();
            if variant_alias.is_some() && active_variant_id.is_none() {
                return Err(ModernDelegationError::from(ContinuationError::BindingMismatch));
            }
            let variant_id = active_variant_id.clone();
            ModernDelegationContext {
                service: &runtime.service,
                deployment: &runtime.config.deployment,
                ttl_secs: runtime.config.ttl_secs,
                surface: &surface,
                variant_id,
                route: ContinuationRoute::Fabric { peer_did: message.from_did.clone().ok_or(ContinuationError::BindingMismatch)? },
                authorization: resource_authorization.as_ref().ok_or(ContinuationError::BindingMismatch)?,
                identity: authenticated_identity.as_ref().ok_or(ContinuationError::BindingMismatch)?,
                // The agent half of the key is a caller DID only a connection
                // issuer's presentation proved, as a transit token carries one;
                // the user half is the resource-token caller this surface verified.
                agent_did: fabric_caller_did_and_source(caller_identity.as_deref(), caller_identity_verification)
                    .0
                    .ok_or(ContinuationError::BindingMismatch)?,
                profile: network.sts.mcp_issuer.as_ref().ok_or(ContinuationError::Unavailable)?,
                vault: vault.as_ref(), providers: providers.as_ref(), strategies: strategies.as_ref(),
                secrets: secrets.as_ref(), provider_egress: None,
                isolation: crate::config::credential_policy::credential_policy().tenant_credential_isolation,
            }.prepare_call(request, crate::proxy::credential_delegation::modern::now_secs()?,
                payment.as_ref().is_some_and(crate::proxy::handler::agent_pay_gate::Intake::is_unpaid),
                subscription_lifetime.as_mut(),
            ).await
        }).await;
        match result {
            Ok(ModernDelegationResult::InputRequired(response)) => {
                return axum_response_to_forward_result(
                    ([("cache-control", "no-store")], axum::Json(response)).into_response(),
                ).await;
            }
            Ok(ModernDelegationResult::Prepared(prepared)) => {
                body_bytes = match prepared.rewrite_body(&body_bytes) {
                    Ok(body) => body,
                    Err(error) => return axum_response_to_forward_result(ModernDelegationError::from(error).response(request)).await,
                };
                modern_request = Some(prepared.request.clone());
                modern_delegation = Some(prepared);
            }
            Err(ModernDelegationError::Unpaid) => {
                let payment = FabricPayment { evidence: None, ..fabric_payment };
                let admitted = match payment.admit().await {
                    Ok(admitted) => admitted,
                    Err(refusal) => return *refusal,
                };
                match payment.charge(&admitted).await {
                    ControlFlow::Break(answer) => return axum_response_to_forward_result(answer.into_response()).await,
                    ControlFlow::Continue(receipt) => {
                        admitted.release();
                        *gate_receipt = receipt.map(|receipt| (receipt, surface.channel_protocol()));
                    }
                }
                return axum_response_to_forward_result(ModernDelegationError::Unpaid.response(request)).await;
            }
            Err(error) => return axum_response_to_forward_result(error.response(request)).await,
        }
    }
    if let Some(response) = crate::proxy::handler::surface_payment::continuation_payment_refusal(
        &surface,
        modern_delegation.as_ref().and_then(|prepared| prepared.payment()),
    ) {
        return axum_response_to_forward_result(response).await;
    }

    // Derived variables used by the forwarding and response-processing code below.
    let surface_protocol = surface.channel_protocol();
    let mut outbound_creds = surface.target_outbound_credentials();
    if let Some(prepared) = modern_delegation.as_ref() {
        outbound_creds.retain(|binding| !prepared.handled_provider_ids.contains(&binding.credential_provider_id));
    }
    let active_variant_alias = variant_alias.map(|s| s.to_string());
    let resolved_surface = surface.clone();
    let response_policy = FabricResponsePolicy::for_request(
        &surface,
        FabricResponseRequest {
            config_id,
            trace_id: (!trace_id_field.is_empty()).then_some(trace_id_field),
            method,
            path,
            identity: authenticated_identity.as_ref(),
            caller_identity: caller_identity.as_deref(),
            verification: caller_identity_verification,
            request_body: &body_bytes,
        },
    );
    let tools_list_gate = FabricToolsListGate {
        surface: &surface,
        config_id,
        variant_alias,
        request_body: body_bytes.clone(),
        headers: headers.as_ref(),
        method,
        path,
        from_did: message.from_did.as_deref(),
        source_auth_context: source_auth_context.as_ref(),
        modern_mcp_context: modern_mcp_context.as_ref(),
        metadata: mcp_metadata_context,
    };
    let deadline_ms: Option<u64> = message
        .message_body
        .get("deadline_ms")
        .and_then(|v| v.as_u64());

    // Refuse an already-elapsed request before any dispatch branch. The proxy
    // branches below return before the per-request timeout is applied further
    // down, so without this an expired envelope replayed onto a proxy channel
    // would still reach the backend.
    if let Some(deadline) = deadline_ms {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if deadline <= now_ms {
            channel_warn!(config_id, "Caller deadline already elapsed on receive (now={now_ms}ms, deadline={deadline}ms) — 504");
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: serde_json::json!({
                    "status": 504,
                    "error": "Caller deadline elapsed before GW2 processed the request",
                }),
            };
        }
    }

    // Forward the request to the channel's target endpoint
    channel_info!(
        config_id,
        "🎯 Forwarding to channel target: {}",
        loggable::url(surface.target_endpoint())
    );

    if surface.dispatches_to_a2a_proxy() {
        let Some(proxy_id) = crate::a2a_proxies::A2aProxyTargetAdapter::proxy_id_from_endpoint(surface.target_endpoint())
        else {
            let response = crate::a2a_proxies::target_adapter::json_rpc_target_error(
                &body_bytes,
                crate::a2a_proxies::target_adapter::A2aProxyTargetError::InvalidEndpoint,
            );
            return axum_response_to_forward_result(response).await;
        };
        channel_info!(config_id, "🔌 Channel uses A2A proxy backend: {}", proxy_id);

        if is_agent_card_request {
            match crate::a2a_proxies::resolve_prepared_agent_card_for_endpoint(
                GLOBAL_A2A_PROXY_STORE
                    .get()
                    .cloned(),
                surface.target_endpoint(),
                &surface,
                &surface.name,
                GLOBAL_VC_ISSUER.get(),
            )
            .await
            {
                Ok(Some(prepared)) => {
                    let card = prepared.card;
                    // Trust Recorder — writes TrAdmin records to configured TRs
                    // on discovery (agent-card) fetches so a fresh surface
                    // populates its trust registry on the first
                    // `.well-known/agent-card.json` request instead of waiting
                    // for the first real message. Fire-and-forget; idempotent
                    // — duplicate records log at DEBUG (`apply_trust_recorder`).
                    if let Some(ProtectedAgentIdentity::Managed { did, .. }) = &prepared.identity {
                        crate::trust_registry_verification::spawn_trust_recorder(
                            &surface,
                            did,
                            get_trust_registry_listener_manager(),
                        );
                    }
                    return ProcessingResult::RequiresResponse {
                        response_type: MessageType::ForwardResponse.to_string(),
                        response_body: serde_json::json!({
                            "status": 200,
                            "headers": {
                                "content-type": "application/json",
                            },
                            "body": card.to_string(),
                        }),
                    };
                }
                Ok(None) => {}
                Err(err) => {
                    channel_warn!(config_id, "A2A proxy agent-card synthesis failed on fabric receive: {}", err);
                    let status = match err {
                        crate::a2a_proxies::A2aProxyTargetError::NotFound
                        | crate::a2a_proxies::A2aProxyTargetError::Disabled => 502,
                        crate::a2a_proxies::A2aProxyTargetError::StoreUnavailable
                        | crate::a2a_proxies::A2aProxyTargetError::InvalidEndpoint
                        | crate::a2a_proxies::A2aProxyTargetError::LoadFailed
                        | crate::a2a_proxies::A2aProxyTargetError::AgentCardPreparationFailed => 500,
                    };
                    return ProcessingResult::RequiresResponse {
                        response_type: MessageType::ForwardResponse.to_string(),
                        response_body: serde_json::json!({
                            "status": status,
                            "headers": {
                                "content-type": "application/problem+json",
                            },
                            "body": serde_json::json!({
                                "type": "https://a2a-protocol.org/errors/proxy-error",
                                "title": if status == 500 { "Internal Server Error" } else { "Bad Gateway" },
                                "status": status,
                                "detail": err.to_string(),
                            }).to_string(),
                        }),
                    };
                }
            }
        }

        return handle_a2a_proxy_forward(
            message,
            &surface,
            channel_id,
            proxy_id,
            body_bytes,
            caller_identity,
            a2a_proxy_receive_caller(&surface, method, path, source_auth_failed),
            fabric_payment,
            gate_receipt,
            response_policy.as_ref(),
        )
        .await;
    }

    // Check if this channel uses a proxy:// backend (MCP proxy)
    if surface.target_endpoint().starts_with("proxy://") && modern_request.is_none() {
        let proxy_id = &surface.target_endpoint()[8..];
        channel_info!(config_id, "🔌 Channel uses MCP proxy backend: {}", proxy_id);

        // Route through MCP proxy handler
        return handle_mcp_proxy_forward(
            message,
            &surface,
            channel_id,
            proxy_id,
            method,
            path,
            headers.clone(),
            body_bytes.clone(),
            caller_identity,
            source_auth_failed,
            audit_trace_id,
            fabric_payment,
            gate_receipt,
            response_policy.as_ref(),
            &tools_list_gate,
        )
        .await;
    }

    // A card fetch on a surface with Target authentication is the gateway's own
    // request, as on the direct path: a bodiless GET of the card path that keeps
    // only content-negotiation headers from the peer, and carries no caller's
    // delegated credential, caller key or transit token.
    if credentialed_card_fetch {
        body_bytes = Default::default();
        outbound_creds.clear();
        modern_delegation = None;
    }
    channel_info!(
        config_id,
        "🌐 Making HTTP request: {} {}{}",
        method.to_uppercase(),
        loggable::url(&target_url),
        if credentialed_card_fetch { " as the gateway's own agent card GET" } else { "" }
    );

    // Start timer for latency measurement
    let start_time = std::time::Instant::now();

    let timeout = GLOBAL_FORWARD_TIMEOUT
        .get()
        .copied()
        .unwrap_or(std::time::Duration::from_secs(30));
    let response_secrets = get_secrets_store();
    let target_tls = match crate::proxy::response_auth::hop_tls(
        &surface,
        &target_url,
        crate::proxy::server::get_certificates_store().as_ref(),
    )
    .await
    {
        Ok(target_tls) => target_tls,
        Err(failure) => {
            return axum_response_to_forward_result(crate::proxy::response_auth::refuse(
                failure,
                &audit_facts,
                &body_bytes,
            ))
            .await;
        }
    };
    let target_tls_stamp = target_tls
        .as_ref()
        .map(|tls| tls.stamp);
    let client = match forward_client_for(&target_url, timeout, target_tls.map(|tls| tls.config)).await {
        Ok(client) => client,
        Err(error) => {
            channel_warn!(
                config_id,
                "GW2: target {} blocked by egress policy: {}",
                loggable::url(&target_url),
                error
            );
            if let ForwardClientError::Blocked(_) = error {
                crate::audit::request_events::request_rejected(
                    &audit_facts,
                    crate::audit::request_events::RejectionStage::Forward,
                    crate::audit::request_events::RejectionReason::SsrfBlocked,
                    403,
                    None,
                );
            }
            return egress_blocked_forward_response();
        }
    };

    // Build the request
    let http_method = match method.to_uppercase().as_str() {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "DELETE" => reqwest::Method::DELETE,
        "PATCH" => reqwest::Method::PATCH,
        "HEAD" => reqwest::Method::HEAD,
        "OPTIONS" => reqwest::Method::OPTIONS,
        _ => reqwest::Method::GET,
    };

    let mut req = client.request(http_method.clone(), &target_url);

    // Track if content-type was set
    let mut has_content_type = false;

    let source_cred_headers = surface.source_credential_headers();
    let credential_headers = crate::proxy::handler::target_credential_header_names(&surface);
    let header_metadata_mapping = surface.access_point.header_metadata_mapping.as_ref();

    // Add headers if provided
    if let Some(ref headers_map) = headers {
        channel_info!(config_id, "  ↳ Adding {} headers", headers_map.len());
        for (key, value) in headers_map {
            if credentialed_card_fetch && !crate::proxy::handler::is_forwarded_on_credentialed_card_fetch(key) {
                continue;
            }
            let key_lower = key.to_lowercase();
            if key_lower == "content-type" {
                has_content_type = true;
            }
            // Skip content-length - it will be set automatically by reqwest based on actual body size
            if key_lower == "content-length" {
                channel_info!(
                    config_id,
                    "    Skipping content-length header (will be set automatically)"
                );
                continue;
            }
            // The Target's answer is carried back as text, so it is asked for
            // an uncompressed one below, whatever the sender accepts.
            if key_lower == "accept-encoding" {
                continue;
            }
            // Skip host - reqwest sets :authority from the URL in HTTP/2;
            // forwarding an explicit Host header causes PROTOCOL_ERROR resets
            // from strict HTTP/2 servers (e.g. Google Frontend).
            if key_lower == "host" {
                channel_info!(
                    config_id,
                    "    Skipping host header (will be derived from target URL)"
                );
                continue;
            }
            if let Some(owned) =
                gateway_owned_receive_header(key, &source_cred_headers, &credential_headers, header_metadata_mapping)
            {
                channel_info!(config_id, "    Skipping {} header: {}", owned, key);
                continue;
            }
            if modern_request.is_some() && matches!(key_lower.as_str(), "mcp-session-id" | "last-event-id") {
                continue;
            }
            let values = match stream_request.as_ref() {
                Some(request) => request.headers.get_all(key).iter().filter_map(|value| value.to_str().ok()).collect::<Vec<_>>(),
                None => value.as_str().into_iter().collect(),
            };
            channel_info!(config_id, "    Header: {}", key);
            for value_str in values {
                if axum::http::HeaderName::from_bytes(key.as_bytes()).is_err()
                    || axum::http::HeaderValue::from_str(value_str).is_err()
                {
                    channel_warn!(config_id, "    Skipping a header that cannot be encoded: {}", key);
                    continue;
                }
                req = req.header(key.as_str(), value_str);
            }
        }
    } else {
        channel_info!(config_id, "  ↳ No headers to add");
    }
    req = req.header(reqwest::header::ACCEPT_ENCODING, "identity");

    // Inject target authentication credentials (if configured on the channel)
    let mut target_token = None;
    if let Some(target_auth) = surface.target_auth() {
        // Build a secrets store from the storage path passed via message context
        let secrets_store: Option<Arc<dyn crate::secrets::SecretsStore>> = match message
            .context
            .get("secrets_storage_path")
            .and_then(|v| v.as_str())
        {
            Some(path) => match crate::secrets::FilesystemSecretsStore::new_async(path).await {
                Ok(store) => Some(Arc::new(store) as Arc<dyn crate::secrets::SecretsStore>),
                Err(e) => {
                    channel_warn!(config_id, "Failed to create secrets store for target auth: {}", e);
                    None
                }
            },
            None => {
                channel_warn!(config_id, "No secrets_storage_path in message context for target auth");
                None
            }
        };

        let caller = crate::proxy::handler::CallerAssertion::for_fabric_received_request(
            &surface,
            method,
            path,
            source_auth_failed,
        );
        let providers = get_credential_provider_store();
        let vault = get_delegation_vault_store();
        let mcp_proxy_base_url = match GLOBAL_MCP_PROXY_STORE.get() {
            Some(store) => store.target_base_url(surface.target_endpoint()).await,
            None => None,
        };
        let context = crate::proxy::handler::TargetAuthContext::of_surface(
            &surface,
            secrets_store.as_ref(),
            providers.as_ref(),
            vault.as_ref(),
        )
        .for_mcp_proxy(mcp_proxy_base_url.as_deref());
        match crate::proxy::handler::resolve_target_credential(target_auth, &context, &surface.name, caller)
        .await
        {
            Ok(Some(crate::proxy::handler::TargetCredential { header: (header_name, header_value), issued })) => {
                req = crate::proxy::handler::replace_request_header(req, &header_name, &header_value);
                channel_info!(config_id, "Injected target authentication header: {}", header_name);
                target_token = issued;
            }
            Ok(None) => {
                // CredentialLookup method not implemented, skip
            }
            Err(e) => {
                channel_error!(config_id, "Failed to resolve target authentication: {}", e);
                crate::proxy::handler::record_target_auth_failure(&audit_facts, None, target_auth, &e);
                match target_auth.fallback {
                    crate::config::TargetAuthFallback::Reject => {
                        return target_auth_failure_result(e.failure());
                    }
                    crate::config::TargetAuthFallback::Passthrough => {
                        channel_warn!(
                            config_id,
                            "Target auth failed but passthrough enabled, continuing without credentials"
                        );
                    }
                }
            }
        }
    }

    if !credentialed_card_fetch
        && let Some((header_name, header_value)) = crate::proxy::caller_key::caller_key_header(
            &surface,
            surface.target_endpoint(),
            authenticated_identity.as_ref(),
            get_secrets_store().as_ref(),
        )
        .await
    {
        req = crate::proxy::handler::replace_request_header(req, &header_name, &header_value);
    }

    // Inject custom metadata for MCP protocol
    if surface_protocol == crate::config::ChannelProtocol::Mcp
        && let Some(custom_metadata) = surface.custom_metadata()
        && custom_metadata.enabled
        && method.eq_ignore_ascii_case("POST")
        && !body_bytes.is_empty()
    {
        let injected = match crate::mcp::metadata::inject_custom_metadata_with_context(
            &body_bytes, custom_metadata, config_id, &get_secrets_store(),
            crate::protocols::MetadataRuntimeContext::for_surface(&surface, audit_trace_id),
            mcp_metadata_context, crate::mcp::meta::McpMetaTarget::Params,
        ).await {
            Ok(injected) => injected,
            Err(error) => {
                channel_warn!(config_id, "MCP metadata injection failed: {}", error);
                return axum_response_to_forward_result(crate::a2a::create_error_response(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "MCP metadata injection failed")).await;
            }
        };
        body_bytes = injected.body;
        for (name, value) in injected.extra_headers {
            req = req.header(name, value);
        }
    }

    // ── Credential delegation: inject delegated OAuth tokens or signal consent ──
    // A discovery read is no request of the agent's own, so, as on the direct
    // path and a Transit Point, no credential is released or refused for it.
    if !outbound_creds.is_empty() && !is_agent_card_request {
        let delegation_user_hash = authenticated_identity
            .as_ref()
            .and_then(|id| id.principal_hash(surface.tenant_id.as_deref()));
        let called_tool = crate::mcp::tool_analyzer::called_tool_name(&body_bytes);
        let refusal = if !fabric_delegation_applies(&outbound_creds, called_tool.as_deref()) {
            None
        } else if !surface.releases_target_grants_to_fabric_callers()
            && fabric_per_user_binding_applies(
                &outbound_creds,
                called_tool.as_deref(),
                get_credential_provider_store().as_ref(),
            )
            .await
        {
            Some(FabricDelegationRefusal::NotEnabledForPartners)
        } else if delegation_user_hash.is_none() {
            Some(FabricDelegationRefusal::CallerNotVerified)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            channel_warn!(
                config_id,
                "GW2: Refusing a Fabric request its Target's delegated credentials apply to (reason={})",
                refusal.reason()
            );
            return fabric_delegation_refusal(
                &audit_facts,
                surface_protocol == crate::config::ChannelProtocol::Mcp,
                &body_bytes,
                refusal,
            );
        }

        if let (
            Some(user_hash),
            Some(vault_store),
            Some(provider_store),
            Some(secrets_store),
            Some(base_url),
        ) = (
            &delegation_user_hash,
            get_delegation_vault_store(),
            get_credential_provider_store(),
            get_secrets_store(),
            get_gateway_base_url(),
        ) {
            channel_info!(
                config_id,
                "GW2: Resolving credential delegation for {} bindings (user_hash={})",
                outbound_creds.len(),
                &user_hash[..8.min(user_hash.len())]
            );

            let delegation_audit_ctx = crate::proxy::credential_delegation::DelegationAuditContext {
                caller: authenticated_identity
                    .as_ref()
                    .map(|identity| {
                        crate::delegation_vault::audit::fabric_receive_caller_context(
                            identity,
                            sender
                                .issuer_did
                                .as_deref(),
                            &sender.id,
                        )
                    }),
                channel_name: Some(surface.name.clone()),
                target_endpoint: Some(
                    surface
                        .target_endpoint()
                        .to_string(),
                ),
                protocol: Some(format!("{:?}", surface.channel_protocol()).to_lowercase()),
                mcp_tool_name: called_tool.clone(),
                agent_identity_did: None,
                vp_jwt: None,
                // No session, so a partner's request never drives an elicitation.
                mcp_session_id: None,
            };
            let delegation_results =
                crate::proxy::credential_delegation::resolve_delegation_credentials(
                    &outbound_creds,
                    user_hash,
                    surface.target_grant_agent_did(None),
                    config_id,
                    crate::tenancy::SurfaceTenancy::configured(
                        surface
                            .tenant_id
                            .as_deref(),
                    ),
                    // Admission refused batches and ambiguous keys above, so this is
                    // the tool the Target reads. The Target is this gateway's own, so a
                    // tool-scoped binding may apply here, unlike on a Transit Point.
                    crate::mcp::tool_analyzer::called_tool_name(&body_bytes).as_deref(),
                    &vault_store,
                    &provider_store,
                    &secrets_store,
                    &base_url,
                    true, // via_fabric = true (G2G path)
                    // Transit and Fabric consent is not confirmed.
                    crate::delegation_vault::consent_confirmation::ConsentCaller::TransitOrFabric,
                    Some(&delegation_audit_ctx),
                    // A Fabric request establishes no consent principal, so it never
                    // unlocks a modern consent record.
                    None,
                )
                .await;

            if delegation_results.iter().any(|resolution| matches!(
                &resolution.result,
                crate::proxy::credential_delegation::DelegationLookupResult::Unavailable
            )) {
                let (content_type, body) = crate::proxy::credential_delegation::delegation_unavailable_body(
                    surface.channel_protocol() == crate::config::ChannelProtocol::Mcp,
                    &body_bytes,
                );
                return ProcessingResult::RequiresResponse {
                    response_type: MessageType::ForwardResponse.to_string(),
                    response_body: serde_json::json!({
                        "status": 503,
                        "headers": {"content-type": content_type, "cache-control": "no-store"},
                        "body": body,
                    }),
                };
            }

            // Consent is never started through a partner: whoever completes the
            // authorization URL binds their account, and the partner would see it.
            if delegation_results.iter().any(|resolution| matches!(
                &resolution.result,
                crate::proxy::credential_delegation::DelegationLookupResult::ConsentRequired { .. }
            )) {
                let refusal = FabricDelegationRefusal::ConsentNotAvailable;
                channel_warn!(
                    config_id,
                    "GW2: Refusing a Fabric request whose delegated credentials need consent (reason={})",
                    refusal.reason()
                );
                return fabric_delegation_refusal(
                    &audit_facts,
                    surface_protocol == crate::config::ChannelProtocol::Mcp,
                    &body_bytes,
                    refusal,
                );
            }

            for resolution in &delegation_results {
                if let crate::proxy::credential_delegation::DelegationLookupResult::Inject(
                    injections,
                ) = &resolution.result
                {
                    for injection in injections {
                        match injection {
                            crate::proxy::credential_delegation::ResolvedCredentialInjection::McpMeta { field, value } => {
                                match crate::proxy::credential_delegation::inject_delegated_credential_into_mcp_meta(
                                    &body_bytes,
                                    field,
                                    value,
                                ) {
                                    Ok(modified) => {
                                        body_bytes = modified.into();
                                        channel_info!(
                                            config_id,
                                            "GW2: Injected delegated credential into MCP metadata: {}",
                                            field
                                        );
                                    }
                                    Err(error) => {
                                        channel_warn!(
                                            config_id,
                                            "GW2: Failed to inject delegated credential into MCP metadata {}: {}",
                                            field,
                                            error
                                        );
                                        return ProcessingResult::RequiresResponse {
                                            response_type: MessageType::ForwardResponse.to_string(),
                                            response_body: serde_json::json!({
                                                "status": 500,
                                                "headers": {
                                                    "content-type": "application/problem+json",
                                                },
                                                "body": serde_json::json!({
                                                    "type": "https://affinidi.com/atg/errors/credential-delegation-injection-failed",
                                                    "title": "Credential Delegation Injection Failed",
                                                    "status": 500,
                                                    "detail": "Failed to inject delegated credential into MCP metadata",
                                                }).to_string(),
                                            }),
                                        };
                                    }
                                }
                            }
                            crate::proxy::credential_delegation::ResolvedCredentialInjection::Header { name, value } => {
                                req = crate::proxy::handler::replace_request_header(req, name, value);
                                channel_info!(
                                    config_id,
                                    "GW2: Injected delegated credential header: {}",
                                    name
                                );
                            }
                        }
                    }
                }
            }
        } else {
            channel_warn!(
                config_id,
                "GW2: Credential delegation configured but stores or user identity not available — skipping"
            );
        }
    }

    if let Some(prepared) = modern_delegation.as_ref() {
        let injected = prepared.inject_body_credentials(&body_bytes)
            .and_then(|body| prepared.credential_headers().map(|headers| (body, headers)));
        match injected {
            Ok((body, headers)) => {
                body_bytes = body;
                req = req.headers(headers);
            }
            Err(error) => {
                let request = &prepared.request;
                return axum_response_to_forward_result(
                    crate::proxy::credential_delegation::modern::ModernDelegationError::from(error).response(request),
                ).await;
            }
        }
    }

    // Add body if provided and not empty
    let request_bytes = body_bytes.len() as u64;
    if !body_bytes.is_empty() {
        channel_info!(
            config_id,
            "  ↳ Adding request body: {} bytes",
            body_bytes.len()
        );
        // Ensure Content-Type is set BEFORE adding body
        if !has_content_type {
            req = req.header("Content-Type", "application/json");
        }

        // For MCP channels, advertise SSE support so upstream agents can stream
        if surface_protocol == crate::config::ChannelProtocol::Mcp && modern_request.is_none() {
            req = req.header("Accept", "text/event-stream, application/json");
        }

        req = req.body(body_bytes.clone());
    } else {
        channel_info!(config_id, "  ↳ No request body");
    }

    // Re-emit a trace id on the onward forward so a downstream hop (another gateway,
    // or an agent that re-transits back through a transit point) continues the
    // trace. Normally this is the request's own trace (`REQUEST_TRACE_ID`); when the
    // surface terminates traces we forward a FRESH id instead, so this gateway's own
    // VP/audit keep the incoming trace (past stays traceable) while the downstream
    // chain is isolated from it. The gateway's own agent card fetch carries none.
    let onward_trace_id = if credentialed_card_fetch {
        None
    } else if surface.access_point.terminate_trace_id {
        Some(
            crate::proxy::trace::TraceId::mint()
                .as_str()
                .to_string(),
        )
    } else {
        crate::observability::policy_audit::current_span_trace_id()
    };
    if let Some(tid) = onward_trace_id.as_deref() {
        req = req.header("X-Gateway-Trace-Id", tid);
    }

    // The managed agent's transit token for its own Transit Points, as the
    // Access Point issues one: the peer is the caller it names, the onward trace
    // is the one its Transit Point calls continue.
    match fabric_receive_transit_token(
        crate::proxy::server::get_transit_token_issuer().as_deref(),
        GLOBAL_MCP_AUTH_NETWORK
            .get()
            .map(|network| network.transit_token_max_lifetime_secs),
        &surface,
        &target_url,
        is_agent_card_request || credentialed_card_fetch,
        &FabricReceiveCaller {
            peer_gateway_id: &sender.id,
            peer_issuer_did: sender.issuer_did.as_deref(),
            hops: fabric_hops,
            caller_identity: caller_identity.as_deref(),
            verification: caller_identity_verification,
            verified_identity: authenticated_identity.as_ref(),
        },
        onward_trace_id.as_deref(),
    ) {
        Ok(Some((token, jti))) => {
            req = req.header("X-Transit-Token", token);
            info!(
                surface_id = ?surface.surface_id,
                peer_gateway_id = ?sender.id,
                hops = fabric_hops,
                jti = ?jti,
                "Issued a transit token for a fabric request"
            );
        }
        Ok(None) => {}
        Err(()) => return transit_token_unavailable_refusal(&surface, audit_trace_id),
    }

    // Send the request
    channel_debug!(config_id, "Sending request to {}", loggable::url(&target_url));

    let mut header_timeout = std::time::Duration::from_secs(surface.timeout().map(|timeout| timeout.request_secs).unwrap_or(30));
    if modern_request.is_some() {
        req = req.timeout(std::time::Duration::from_secs(surface.mcp_http.clone().unwrap_or_default().stream_max_lifetime_secs.get()));
    }

    // Apply the caller-deadline as a hard reqwest timeout so a hung upstream
    // cannot keep the dispatch task alive past the caller's wait window.
    if let Some(deadline) = deadline_ms {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        match deadline.checked_sub(now_ms) {
            Some(remaining) if remaining > 0 => {
                header_timeout = header_timeout.min(std::time::Duration::from_millis(remaining));
                req = req.timeout(std::time::Duration::from_millis(remaining));
            }
            _ => {
                channel_warn!(config_id, "Deadline already elapsed at reqwest dispatch (now={now_ms}ms, deadline={deadline}ms) — 504");
                return ProcessingResult::RequiresResponse {
                    response_type: MessageType::ForwardResponse.to_string(),
                    response_body: serde_json::json!({
                        "status": 504,
                        "error": "Caller deadline elapsed before GW2 dispatched the upstream request",
                    }),
                };
            }
        }
    }

    // The payment is taken last: every refusal that does not depend on it has
    // been made, and what follows is the dispatch itself.
    let payment = FabricPayment {
        evidence: modern_delegation
            .as_ref()
            .and_then(|prepared| prepared.payment()),
        ..fabric_payment
    };
    let admitted = match payment.admit().await {
        Ok(admitted) => admitted,
        Err(refusal) => return *refusal,
    };

    // A request that cannot be built for the MCP proxy Target loaded above is refused before
    // the payment is taken, and its presentations stay used.
    if modern_proxy.is_some() && req.try_clone().is_none_or(|request| request.build().is_err()) {
        return axum_response_to_forward_result(crate::a2a::create_error_response(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare modern MCP proxy request",
        )).await;
    }
    let charged = payment
        .charge(&admitted)
        .await;
    match charged {
        ControlFlow::Continue(Some(receipt)) => {
            *gate_receipt = Some((receipt.clone(), surface_protocol.clone()));
            if let Some(prepared) = modern_delegation.as_mut() {
                let recorded = crate::proxy::credential_delegation::modern::now_secs().and_then(|now| {
                    prepared.record_payment(
                        receipt.continuation_evidence(),
                        mcp_continuations.as_ref().map_or(300, |runtime| runtime.config.ttl_secs),
                        now,
                    )
                });
                if let Err(error) = recorded {
                    admitted.release();
                    return axum_response_to_forward_result(
                        crate::proxy::credential_delegation::modern::ModernDelegationError::from(error).response(&prepared.request),
                    )
                    .await;
                }
            }
        }
        ControlFlow::Continue(None) => {}
        ControlFlow::Break(answer) => return axum_response_to_forward_result(answer.into_response()).await,
    }
    fabric_payment
        .dispatched(gate_receipt.as_ref().map(|(receipt, _)| receipt))
        .await;

    // Every request tries the plain POST first, as on the direct path, so a
    // 400 or a 404 for an ended session reaches the caller; the Legacy SSE
    // fallback below reuses a kept session.
    let legacy_sse_check = crate::mcp::sse_transport::ResponseCheck {
        surface: &surface,
        secrets: response_secrets.as_ref(),
        stamp: target_tls_stamp,
    };
    let sender_meta_fields = crate::proxy::credential_delegation::sender_delegated_meta_fields(&message.message_body);
    let legacy_sse_credential_base =
        crate::proxy::credential_delegation::carries_delegated_meta_field(&surface, &body_bytes, &sender_meta_fields)
            .then_some(surface.target_endpoint());
    let in_legacy_session = fabric_legacy_session_evidence(headers.as_ref())
        != crate::mcp::request_validation::LegacySessionEvidence::Absent;

    let mut response = if let Some(request) = modern_request.as_ref()
        && let Some(proxy) = modern_proxy.as_ref()
    {
        let prepared = match req.build() {
            Ok(prepared) => prepared,
            Err(_) => {
                if let Some((receipt, _)) = gate_receipt.as_ref() {
                    receipt.revoke();
                }
                return axum_response_to_forward_result(crate::a2a::create_error_response(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare modern MCP proxy request",
                )).await;
            }
        };
        let vault = get_delegation_vault_store();
        let sent_token =
            crate::proxy::handler::SentServiceToken::of(vault.as_deref(), target_token.as_ref(), &surface.surface_id);
        let progress = crate::mcp_proxies::handlers::TransitCallProgress::default();
        let execute = crate::mcp_proxies::handlers::handle_modern_surface_http_request(
            proxy, &surface, request, prepared, &client,
            crate::mcp::request_validation::runtime_policy_for(
                crate::mcp::request_validation::McpPathKind::FabricReceive,
            ),
            sent_token.as_ref(),
            Some(&progress),
        );
        let executed = tokio::time::timeout(header_timeout, Box::pin(execute)).await;
        if !matches!(executed, Ok(Ok(_))) {
            crate::proxy::handler::revoke_unsent(&progress, gate_receipt.as_ref().map(|(receipt, _)| receipt));
        }
        let result = match executed {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => return axum_response_to_forward_result((*error).into_response()).await,
            Err(_) => return axum_response_to_forward_result(crate::a2a::create_error_response(
                axum::http::StatusCode::GATEWAY_TIMEOUT, "Modern MCP proxy execution timed out",
            )).await,
        };
        let (parts, body) = result.into_parts();
        let response = axum::http::Response::from_parts(parts, reqwest::Body::wrap_stream(body.into_data_stream()));
        Ok(reqwest::Response::from(response))
    } else if modern_request.is_some() {
        match tokio::time::timeout(header_timeout, req.send()).await {
            Ok(response) => response,
            Err(_) => return axum_response_to_forward_result(crate::a2a::create_error_response(
                axum::http::StatusCode::GATEWAY_TIMEOUT, "Modern MCP upstream response headers timed out",
            )).await,
        }
    } else { req.send().await };
    if let Err(failure) =
        crate::proxy::response_auth::authenticate_sent(&surface, &mut response, response_secrets.as_ref()).await
    {
        return axum_response_to_forward_result(crate::proxy::response_auth::refuse(failure, &audit_facts, &body_bytes))
            .await;
    }
    if let Ok(response) = response.as_ref() {
        crate::proxy::handler::forget_refused_target_token(
            get_delegation_vault_store().as_deref(),
            target_token.as_ref(),
            &surface.surface_id,
            response.status().as_u16(),
            response.headers(),
        )
        .await;
    }
    match response {
        Ok(response) => {
            // Start response timer (measures response processing time)
            let response_start = std::time::Instant::now();
            let status = response.status().as_u16();
            let card_fetch_refusal =
                (credentialed_card_fetch && !(200..300).contains(&status)).then(|| credentialed_card_fetch_refusal(status));
            if let Some((answered, _)) = &card_fetch_refusal
                && *answered != status
            {
                channel_warn!(
                    config_id,
                    "GW2: The Target redirected the gateway's own agent card fetch (status {}); answering {}",
                    status,
                    answered
                );
            }
            let status = card_fetch_refusal
                .as_ref()
                .map_or(status, |(answered, _)| *answered);

            // MCP Legacy SSE fallback: an upstream that refuses a plain POST of a
            // request with 404/405 outside an MCP session likely only supports the
            // Legacy SSE transport. Retry by connecting via GET /sse, obtaining a
            // session endpoint, and posting the request to that endpoint. A
            // notification or answer refused that way is taken with 202 instead.
            let legacy_sse_eligible =
                surface_protocol == crate::config::ChannelProtocol::Mcp && modern_request.is_none();
            if legacy_sse_eligible
                && crate::mcp::sse_transport::acknowledges_for_legacy_sse(
                    status,
                    &body_bytes,
                    in_legacy_session,
                )
            {
                return ProcessingResult::RequiresResponse {
                    response_type: MessageType::ForwardResponse.to_string(),
                    response_body: serde_json::json!({
                        "status": 202,
                        "body": "",
                    }),
                };
            }
            if legacy_sse_eligible
                && crate::mcp::sse_transport::falls_back_to_legacy_sse(status, &body_bytes, in_legacy_session)
            {
                channel_info!(
                    config_id,
                    "GW2: Upstream returned {} for plain POST — trying Legacy SSE transport",
                    status
                );

                // Drop the failed response, try persistent Legacy SSE session
                drop(response);

                match crate::mcp::sse_transport::send_via_persistent_sse(
                    &client,
                    &target_url,
                    &body_bytes,
                    channel_id,
                    fabric_max_response_bytes(),
                    Some(legacy_sse_check),
                    legacy_sse_credential_base,
                )
                .await
                {
                    Ok(json_response) if !json_response.is_empty() => {
                        channel_info!(config_id, "GW2: Persistent SSE session succeeded");
                        let mut json_response = tools_list_gate.apply(json_response);
                        if let Some(policy) = response_policy.as_ref()
                            && let Some(refusal) =
                                policy.refusal_of_buffered(200, &mut json_response, Some("application/json")).await
                        {
                            return refusal;
                        }
                        let response_time_ms = response_start.elapsed().as_millis() as u64;
                        let response_bytes = json_response.len() as u64;

                        return ProcessingResult::RequiresResponse {
                            response_type: MessageType::ForwardResponse.to_string(),
                            response_body: serde_json::json!({
                                "status": 200,
                                "body": json_response,
                                "headers": {
                                    "content-type": "application/json"
                                },
                                "metrics": {
                                    "request_bytes": request_bytes,
                                    "response_bytes": response_bytes,
                                    "latency_ms": response_time_ms,
                                }
                            }),
                        };
                    }
                    Ok(_) => {
                        // Only a request reaches the session; an empty answer is no answer to give.
                        channel_info!(config_id, "GW2: Persistent SSE session succeeded with no response");
                        return ProcessingResult::RequiresResponse {
                            response_type: MessageType::ForwardResponse.to_string(),
                            response_body: serde_json::json!({
                                "status": 202,
                                "body": "",
                            }),
                        };
                    }
                    Err(crate::mcp::sse_transport::LegacySseError::OutsideTargetBase) => {
                        // The Target refused the plain POST with 404 or 405 and the
                        // session endpoint was refused before posting: nothing ran.
                        if let Some((receipt, _)) = gate_receipt.as_ref() {
                            receipt.revoke();
                        }
                        return refuse_legacy_sse_outside_base(&audit_facts);
                    }
                    Err(crate::mcp::sse_transport::LegacySseError::Unauthenticated(failure)) => {
                        return axum_response_to_forward_result(crate::proxy::response_auth::refuse(
                            failure,
                            &audit_facts,
                            &body_bytes,
                        ))
                        .await;
                    }
                    Err(crate::mcp::sse_transport::LegacySseError::AnswerLost(reason)) => {
                        channel_warn!(config_id, "GW2: Persistent SSE session lost the answer: {}", reason);
                        return legacy_sse_answer_lost();
                    }
                    Err(crate::mcp::sse_transport::LegacySseError::Compressed) => {
                        channel_warn!(config_id, "GW2: Legacy SSE session stream is compressed although none was accepted");
                        // The Target refused the plain POST with 404 or 405 and the
                        // session could not be read, so nothing was posted to it.
                        if let Some((receipt, _)) = gate_receipt.as_ref() {
                            receipt.revoke();
                        }
                        return ForwardRefusal::from(crate::proxy::upstream_body::UpstreamBodyError::Compressed)
                            .into_forward_response()
                            .await;
                    }
                    Err(e) => {
                        channel_warn!(config_id, "GW2: Persistent SSE session also failed: {}", e);
                        // Fall through — the original error will be returned below
                        // Reconstruct a minimal error response since we dropped the original
                        return ProcessingResult::RequiresResponse {
                            response_type: MessageType::ForwardResponse.to_string(),
                            response_body: serde_json::json!({
                                "status": status,
                                "body": format!("{{\"error\":\"Upstream returned {} and Legacy SSE fallback failed: {}\"}}", status, e),
                            }),
                        };
                    }
                }
            }

            // Check if upstream responded with SSE (MCP Streamable HTTP)
            let is_sse_response = surface_protocol == crate::config::ChannelProtocol::Mcp
                && response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(crate::mcp::sse_transport::is_sse_content_type)
                    .unwrap_or(false);
                    let modern_limits = crate::mcp::modern_sse::SseLimits::from(&surface.mcp_http.clone().unwrap_or_default());
                    let modern_headers = response.headers().clone();

            // Filter out hop-by-hop headers and content-length that should not be forwarded
            // content-length will be set automatically by the HTTP layer based on actual body.
            // Every value of a header repeated more than once (e.g. MPP's per-method
            // `WWW-Authenticate`) is preserved rather than collapsed to the last one.
            let mut response_headers: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
            for (k, v) in modern_headers.iter()
            {
                let key_lower = k.as_str().to_lowercase();

                // Skip hop-by-hop headers and content-length
                if matches!(
                    key_lower.as_str(),
                    "transfer-encoding"
                        | "connection"
                        | "keep-alive"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "te"
                        | "trailers"
                        | "upgrade"
                        | "content-length" // Skip content-length - will be set by HTTP layer
                ) || (credentialed_card_fetch && !is_relayed_from_credentialed_card_fetch(&key_lower))
                {
                    continue;
                }
                if let Ok(v_str) = v.to_str() {
                    response_headers
                        .entry(k.as_str().to_string())
                        .or_default()
                        .push(v_str.to_string());
                }
            }

            // If the upstream returned SSE we have already consumed the stream
            // into a plain JSON payload below. Forwarding the original
            // `content-type: text/event-stream` (or the upstream's
            // `content-encoding`) would mis-frame the response on the GW1
            // side, so override the content-type and drop any encoding header.
            if is_sse_response {
                response_headers.remove("content-type");
                response_headers.remove("Content-Type");
                response_headers.remove("content-encoding");
                response_headers.remove("Content-Encoding");
                response_headers.insert("content-type".to_string(), vec!["application/json".to_string()]);
            }

            let (modern_response, response_body) = if modern_request.is_some() {
                (Some(response), String::new())
            } else {
                match read_forward_target_body(response, is_sse_response, &body_bytes, fabric_body_limits(&surface), config_id).await {
                    Ok(body) => match card_fetch_refusal {
                        Some((_, refusal)) => {
                            response_headers.retain(|name, _| !name.eq_ignore_ascii_case("content-type"));
                            response_headers.insert("content-type".to_string(), vec!["application/problem+json".to_string()]);
                            (None, refusal)
                        }
                        None => (None, body),
                    },
                    Err(error) => return ForwardRefusal::from(error).into_forward_response().await,
                }
            };
            let channel_id_owned = channel_id.to_string();
            let config_id_owned = config_id.to_string();
            let method_owned = method.to_string();
            let path_owned = path.to_string();
            let audit_trace_owned = audit_trace_id.map(str::to_string);
            let identity_rules_owned = identity_ext_rules.cloned();
            let discovery_support = crate::mcp::modern::ForwardingSupport::for_endpoint(
                false,
                crate::mcp::request_validation::McpPathKind::FabricReceive,
            )
            .restrict_to_fabric_peer(stream_request.as_ref().map(|request| &request.capabilities));
            let framed_response = stream_request.is_some();
            let is_modern_response = modern_request.is_some();
            let modern_completion = if is_modern_response {
                let tracked_task_id = ensure_task_registered(&resolved_surface).await;
                let monitor = GLOBAL_TASK_MONITOR.get().cloned();
                if let (Some(monitor), Some(task_id)) = (&monitor, &tracked_task_id) {
                    monitor.increment_connections(task_id).await;
                }
                let mut guard = crate::server::ConnectionGuard::new(monitor.clone(), tracked_task_id.clone());
                let metrics = GLOBAL_METRICS_STORE.get().cloned();
                let metric_surface = config_id.to_string();
                let metric_source = message.from_did.clone().unwrap_or_else(|| "unknown".to_string());
                let metric_target = target_url.clone();
                let metric_identity = caller_identity.clone();
                let metric_trace = audit_trace_id.map(str::to_string).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                Some(move |outcome: crate::mcp::modern_sse::ResponseOutcome| {
                    let latency = start_time.elapsed().as_millis() as u64;
                    crate::observability::policy_audit::spawn_in_request(async move {
                        guard.decrement().await;
                        if let (Some(monitor), Some(task_id)) = (monitor, tracked_task_id) {
                            monitor.record_bytes(&task_id, request_bytes, outcome.bytes).await;
                            if !outcome.completed || outcome.failed { monitor.increment_errors(&task_id).await; }
                        }
                        if let Some(metrics) = metrics {
                            let result = if outcome.completed && !outcome.failed && (200..300).contains(&status) {
                                crate::metrics::ConnectionStatus::Success
                            } else { crate::metrics::ConnectionStatus::Failed };
                            metrics.record_connection_with_bytes_and_ucp(
                                metric_surface.clone(), metric_source.clone(), metric_target.clone(), result,
                                Some(latency), metric_identity.clone(), crate::metrics::ConnectionDirection::Request,
                                metric_trace.clone(), request_bytes, 0, None, None, None, latency,
                            ).await;
                            metrics.record_connection_with_bytes(
                                metric_surface, metric_target, metric_source, result, Some(latency), metric_identity,
                                crate::metrics::ConnectionDirection::Response, metric_trace, 0, outcome.bytes, None, None,
                                latency,
                            ).await;
                        }
                    });
                })
            } else { None };
            let message = message.clone();
            // A modern response is streamed: its final message carries the receipt
            // here. Any other response is given it whole, with its headers, by the
            // caller of this function.
            let stream_receipt = gate_receipt.clone().filter(|_| is_modern_response);
            let process_response = async move |mut response_body: String, mut response_headers: std::collections::HashMap<String, Vec<String>>| {
            let channel_id = channel_id_owned.as_str();
            let config_id = config_id_owned.as_str();
            let method = method_owned.as_str();
            let path = path_owned.as_str();
            let audit_trace_id = audit_trace_owned.as_deref();
            let identity_ext_rules = identity_rules_owned.as_ref();
            let mut body_modified = false;
            if surface_protocol == crate::config::ChannelProtocol::Mcp {
                response_body = match crate::mcp::meta::normalize_text(&response_body, mcp_metadata_context) {
                    Ok(body) => body,
                    Err(error) => return axum_response_to_forward_result(error.into_response(response_body.as_bytes(), axum::http::StatusCode::BAD_GATEWAY)).await,
                };
            }
            // MCP Tool Gating — G2G `tools/list` filter. Hides denied tools
            // from the list GW1 receives (parity with the direct-path filter),
            // before the response policy sees the list, as on the direct path.
            // `response_body` is already de-SSE'd above, so this covers MCP
            // targets that answer over SSE too.
            if let Some(filtered) = filter_mcp_tools_list_for_fabric(
                &resolved_surface,
                config_id,
                active_variant_alias.as_deref(),
                &body_bytes,
                &response_body,
                headers.as_ref(),
                method,
                path,
                message.from_did.clone(),
                source_auth_context.as_ref(),
                modern_mcp_context.as_ref(),
                mcp_metadata_context,
            ) {
                response_body = filtered;
            }

            // GW2: Inject trust registry extension into agent card responses for fabric requests
            if (is_agent_card_request || credentialed_card_fetch) && status == 200 && !response_body.is_empty() {
                info!(
                    config_id,
                    "GW2: Agent card response detected, checking for trust registry injection"
                );

                if let Ok(mut agent_card) = serde_json::from_str::<serde_json::Value>(&response_body) {
                    // Resolve protected agent identity from agent card (Step 12 for GW2)
                    let card_bytes = response_body.as_bytes();
                    // Compile the identity engines from `identity_slots.protected` so
                    // the agent-card identity extraction has a real selector — mirroring
                    // what `proxy/handler.rs` does on the direct AP path. Historically
                    // this was hard-coded to `None` (predates the `identity_slots`
                    // refactor), which forced every fabric-served card to inject
                    // without `agent_did`, and downstream target-leg Trust Check
                    // templates like `{{ input.agent.did }}` couldn't resolve.
                    let gw2_compiled_engines = GLOBAL_VC_ISSUER.get().and_then(|issuer| {
                        crate::proxy::compile_identity_engines_from_surface(&resolved_surface, Some(issuer))
                            .map_err(|e| {
                                channel_warn!(
                                    config_id,
                                    "GW2: Failed to compile identity engines for agent-card identity resolution: {} — falling back to Anonymous",
                                    e
                                );
                                e
                            })
                            .ok()
                    });
                    let gw2_identity_selector = gw2_compiled_engines
                        .as_ref()
                        .and_then(|c| c.protected_selector.as_ref());
                    let gw2_identity_rules = gw2_compiled_engines
                        .as_ref()
                        .and_then(|c| c.protected_rules_engine.as_ref());
                    let surface = &resolved_surface;
                    let resolved_identity = match crate::proxy::backend_identity::resolve_protected_agent_identity(
                        card_bytes,
                        surface,
                        gw2_identity_selector,
                        gw2_identity_rules,
                        channel_id,
                        crate::proxy::backend_identity::IdentityResponseKind::PublicAgentCard,
                        None, // agent-card response has no inbound caller token
                    )
                    .await
                    {
                        Ok(identity) => identity,
                        Err(e) => {
                            channel_warn!(
                                config_id,
                                "GW2: Protected agent identity resolution failed for agent card: {}",
                                e
                            );
                            ProtectedAgentIdentity::Anonymous
                        }
                    };

                    // Track whether any injection mutated the card so a single
                    // re-serialization at the end captures every change — even
                    // when trust-registry injection is disabled but the identity
                    // credential was injected.
                    let mut card_changed = false;

                    // GW2: inject the signed identity credential (agent-identity/v1
                    // → agent-identity-credential/v1 + VP + params.did), mirroring
                    // the direct inbound path (`proxy/handler.rs`). Without this the
                    // fabric-served card carried only the trust-registry extension,
                    // so a consuming gateway's `build_agent_context` saw the TR
                    // `agent_did` with no identity credential DID to cross-validate
                    // against. Skipped for an Anonymous identity; an injection error
                    // is logged and does not fail the fabric exchange.
                    if !matches!(resolved_identity, ProtectedAgentIdentity::Anonymous)
                        && let Some(vc_issuer) = GLOBAL_VC_ISSUER.get()
                    {
                        card_changed |=
                            crate::a2a::inject_credential_into_agent_card(
                                &mut agent_card,
                                &resolved_identity,
                                vc_issuer,
                                channel_id,
                                &crate::vta::key_directory::KeyScope::serving(&resolved_surface, active_variant_id.as_deref()),
                            )
                                .await
                                .inspect_err(|e| {
                                    channel_warn!(config_id, "GW2: Failed to inject identity credential into agent card: {}", e)
                                })
                                .is_ok();
                    }

                    // Single re-serialization: fold whichever injections ran
                    // back into the response body exactly once.
                    if card_changed
                        && let Ok(new_body) = serde_json::to_string(&agent_card)
                    {
                        response_body = new_body;
                        body_modified = true;
                    }

                    // Trust Recorder — writes TrAdmin records to configured
                    // TRs on discovery (agent-card) fetches so a fresh
                    // surface populates its trust registry on the first
                    // `.well-known/agent-card.json` request instead of
                    // waiting for the first real message. Fire-and-forget;
                    // idempotent — duplicate records log at DEBUG
                    // (`apply_trust_recorder`).
                    if let ProtectedAgentIdentity::Managed { did, .. } = &resolved_identity {
                        crate::trust_registry_verification::spawn_trust_recorder(
                            &resolved_surface,
                            did,
                            get_trust_registry_listener_manager(),
                        );
                    }
                } else {
                    channel_warn!(
                        config_id,
                        "GW2: Failed to parse agent card response as JSON"
                    );
                }
            }

            // Inject response custom metadata if enabled (separate from request metadata)
            if !response_body.is_empty()
                && let Some(response_custom_metadata) = surface.response_custom_metadata()
                && response_custom_metadata.enabled
            {
                match surface_protocol {
                    crate::config::ChannelProtocol::A2a
                    | crate::config::ChannelProtocol::Ap2
                    | crate::config::ChannelProtocol::DIDComm => {
                        // For A2A/AP2 protocol, inject into message.metadata
                        channel_info!(config_id, "GW2: Injecting response custom metadata (A2A)");
                        match crate::a2a::inject_custom_metadata_extension(
                            &bytes::Bytes::from(response_body.clone()),
                            response_custom_metadata,
                            channel_id,
                            &None,
                            crate::protocols::MetadataRuntimeContext::for_surface(&surface, audit_trace_id),
                        )
                        .await
                        {
                            Ok(modified_body) => {
                                response_body = String::from_utf8_lossy(&modified_body).to_string();
                                body_modified = true;
                                channel_info!(
                                    config_id,
                                    "GW2: Response custom metadata extension injected (A2A)"
                                );
                            }
                            Err(e) => {
                                channel_warn!(
                                    config_id,
                                    "GW2: Failed to inject response custom metadata extension: {}",
                                    e
                                );
                            }
                        }
                    }
                    crate::config::ChannelProtocol::Mcp => {
                        let injected = match crate::mcp::metadata::inject_custom_metadata_with_context(
                            &bytes::Bytes::from(response_body.clone()), response_custom_metadata, config_id, &get_secrets_store(),
                            crate::protocols::MetadataRuntimeContext::for_surface(&surface, audit_trace_id),
                            mcp_metadata_context, crate::mcp::meta::McpMetaTarget::Result,
                        ).await {
                            Ok(injected) => injected,
                            Err(error) => {
                                channel_warn!(config_id, "MCP response metadata injection failed: {}", error);
                                return axum_response_to_forward_result(crate::a2a::create_error_response(axum::http::StatusCode::BAD_GATEWAY, "MCP response metadata injection failed")).await;
                            }
                        };
                        response_body = String::from_utf8_lossy(&injected.body).into_owned();
                        body_modified = true;
                        for (name, value) in injected.extra_headers {
                            response_headers.insert(name.to_string(), vec![value.to_str().unwrap_or_default().to_string()]);
                        }
                    }
                }
            }

            // The surface's response policy sees the answer as the caller will, after the
            // response custom metadata, as on the direct path; the payment receipt the
            // gateway adds comes after it.
            let content_type = response_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .and_then(|(_, values)| values.first())
                .map(String::as_str);
            if !answers_with_public_agent_card(
                method,
                path,
                crate::proxy::handler::is_fabric_card_fetch(&resolved_surface, method, path),
                sent_to_card_url,
            ) && let Some(policy) = response_policy.as_ref()
                && let Some(refusal) = policy.refusal_of_buffered(status, &mut response_body, content_type).await
            {
                if !is_modern_response {
                    let request_payload = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| {
                        serde_json::json!({"_raw_body": String::from_utf8_lossy(&body_bytes), "method": method.to_uppercase()})
                    });
                    let surface_id = surface.config_id().unwrap_or(channel_id);
                    RefusedExchange {
                        surface_id,
                        capture_channel: channel_id,
                        source: message.from_did.as_deref().unwrap_or("unknown"),
                        destination: &target_url,
                        caller_identity: caller_identity.as_deref(),
                        request: &request_payload,
                        request_bytes,
                        latency_ms: start_time.elapsed().as_millis() as u64,
                    }
                    .record(&policy.denied_body())
                    .await;
                }
                return refusal;
            }
            if let Some((receipt, protocol)) = stream_receipt.as_ref()
                && let Some(injected) = receipt
                    .inject_into_json(protocol, response_body.as_bytes())
                    .and_then(|body| String::from_utf8(body).ok())
            {
                response_body = injected;
                body_modified = true;
            }

            // Inject responding gateway DID for fabric-to-fabric connections
            // This allows tracking gateway-to-gateway communication in metrics
            // Use the actual gateway DID (not connection point DID) to avoid information leakage
            if !response_body.is_empty() {
                // Get the local gateway DID from the global VC issuer (if available)
                let local_gateway_did = if let Some(vc_issuer) = GLOBAL_VC_ISSUER.get() {
                    vc_issuer.get_issuer_did().await.ok()
                } else {
                    None
                };

                if let Some(gateway_did) = local_gateway_did
                    && let Ok(mut json_body) =
                        serde_json::from_str::<serde_json::Value>(&response_body)
                    && (surface_protocol != crate::config::ChannelProtocol::Mcp || crate::mcp::meta::permits_result_enrichment(&json_body))
                    && let Some(obj) = json_body.as_object_mut()
                {
                    let gateway_did_field = "x-affinidi-fabric-gateway-did";

                    match surface_protocol {
                        crate::config::ChannelProtocol::Mcp => {
                            // For MCP, inject into result._meta field
                            if let Some(result) = obj.get_mut("result").and_then(|r| r.as_object_mut()) {
                                let meta = result.entry("_meta").or_insert(serde_json::json!({}));
                                if let Some(meta_obj) = meta.as_object_mut() {
                                    meta_obj.insert(
                                        gateway_did_field.to_string(),
                                        serde_json::json!(gateway_did),
                                    );
                                    channel_debug!(
                                        config_id,
                                        "GW2: Injected responding gateway DID into result._meta.{}: {}",
                                        gateway_did_field,
                                        gateway_did
                                    );
                                }
                            }
                        }
                        crate::config::ChannelProtocol::A2a
                        | crate::config::ChannelProtocol::Ap2
                        | crate::config::ChannelProtocol::DIDComm => {
                            // For A2A/AP2, inject into result.history[0].metadata if it exists
                            // Otherwise inject into top-level metadata
                            if let Some(result) = obj.get_mut("result") {
                                if let Some(history) =
                                    result.get_mut("history").and_then(|h| h.as_array_mut())
                                    && let Some(first_msg) = history.first_mut()
                                    && let Some(msg_obj) = first_msg.as_object_mut()
                                {
                                    let metadata =
                                        msg_obj.entry("metadata").or_insert(serde_json::json!({}));
                                    if let Some(metadata_obj) = metadata.as_object_mut() {
                                        let did_array = metadata_obj
                                            .entry(gateway_did_field.to_string())
                                            .or_insert_with(|| serde_json::json!([]));

                                        if let Some(arr) = did_array.as_array_mut() {
                                            arr.push(serde_json::json!(gateway_did));
                                            channel_debug!(
                                                config_id,
                                                "GW2: Appended responding gateway DID to result.history[0].metadata.{} array: {}",
                                                gateway_did_field,
                                                gateway_did
                                            );
                                        } else {
                                            // If it exists but is not an array, convert it to array
                                            let existing_value = did_array.clone();
                                            *did_array =
                                                serde_json::json!([existing_value, gateway_did]);
                                            channel_debug!(
                                                config_id,
                                                "GW2: Converted result.history[0].metadata.{} to array and appended DID: {}",
                                                gateway_did_field,
                                                gateway_did
                                            );
                                        }
                                    }
                                }
                            } else if let Some(message) =
                                obj.get_mut("message").and_then(|m| m.as_object_mut())
                            {
                                // Fallback: inject into message.metadata
                                let metadata =
                                    message.entry("metadata").or_insert(serde_json::json!({}));
                                if let Some(metadata_obj) = metadata.as_object_mut() {
                                    metadata_obj.insert(
                                        gateway_did_field.to_string(),
                                        serde_json::json!(gateway_did),
                                    );
                                    channel_debug!(
                                        config_id,
                                        "GW2: Injected responding gateway DID into message.metadata.{}: {}",
                                        gateway_did_field,
                                        gateway_did
                                    );
                                }
                            }
                        }
                    }

                    // Update response_body with modified JSON
                    if let Ok(new_body) = serde_json::to_string(&json_body) {
                        response_body = new_body;
                        body_modified = true;
                        channel_info!(
                            config_id,
                            "GW2: Responding gateway DID injected into fabric response"
                        );
                    }
                }
            }

            // Update Content-Length header if body was modified
            // This prevents hyper panics due to Content-Length mismatch
            // NOTE: We don't actually need to set this header in response_headers
            // because when we return the response through DIDComm, the HTTP layer
            // will set Content-Length automatically based on the actual JSON payload size.
            // Including it here causes mismatches when the response is serialized to JSON.
            if body_modified {
                channel_debug!(
                    config_id,
                    "GW2: Body was modified (new length: {} bytes), Content-Length will be set automatically by HTTP layer",
                    response_body.len()
                );
            }

            channel_info!(config_id, "✅ Forward completed with status {}", status);

            // Broadcast payload capture if enabled
            if let Some(ws_state) = GLOBAL_WS_STATE.get()
                && let Some(metrics_store) = GLOBAL_METRICS_STORE.get()
            {
                let config_id = surface
                    .config_id()
                    .map(str::to_string)
                    .unwrap_or_else(|| channel_id.to_string());

                // Prepare request payload as JSON
                let request_payload: serde_json::Value = if !body_bytes.is_empty() {
                    // Try to parse as JSON, otherwise create synthetic JSON
                    serde_json::from_slice(&body_bytes).unwrap_or_else(|_| {
                        serde_json::json!({
                            "_raw_body": String::from_utf8_lossy(&body_bytes).to_string(),
                            "method": method.to_uppercase()
                        })
                    })
                } else {
                    // Create synthetic JSON for empty bodies like handler.rs does
                    serde_json::json!({
                        "method": method.to_uppercase(),
                        "_no_body": true
                    })
                };

                // Response payload as JSON
                let response_payload: Option<serde_json::Value> = if !response_body.is_empty() {
                    serde_json::from_str(&response_body).ok()
                } else {
                    Some(serde_json::json!({
                        "status": status,
                        "_no_body": true
                    }))
                };

                // Determine validation status based on HTTP status code
                let validation_status = if (200..300).contains(&status) {
                    "success"
                } else if (400..500).contains(&status) {
                    "client_error"
                } else if status >= 500 {
                    "server_error"
                } else {
                    "unknown"
                };

                // Broadcast the payload capture
                crate::observability::payload_capture::broadcast_payload_capture_async(
                    &Some(ws_state.clone()),
                    &Some(metrics_store.clone()),
                    channel_id,
                    &config_id,
                    &request_payload,
                    response_payload,
                    validation_status,
                    None, // validation_error
                )
                .await;

                channel_info!(config_id, "📡 Broadcast payload capture for fabric flow");
            }

            // GW2: Extract agent identity from response extensions (before metrics recording)
            let mut agent_identity: Option<String> = None;
            channel_info!(
                config_id,
                "GW2: Checking for agent identity extraction - has_identity_ext_rules: {}, response_empty: {}",
                identity_ext_rules.is_some(),
                response_body.is_empty()
            );

            if !response_body.is_empty() {
                // Try to extract agent identity from response
                if let Ok(response_json) = serde_json::from_str::<serde_json::Value>(&response_body)
                {
                    channel_info!(config_id, "GW2: Successfully parsed response as JSON");

                    // Build identity selector from managed_identity.extension_rules
                    let identity_selector = match (identity_ext_rules, GLOBAL_VC_ISSUER.get()) {
                        (None, _) => {
                            channel_info!(
                                config_id,
                                "GW2: Identity selector unavailable - no managed_identity.extension_rules on channel"
                            );
                            None
                        }
                        (_, None) => {
                            channel_info!(
                                config_id,
                                "GW2: Identity selector unavailable - GLOBAL_VC_ISSUER not initialized"
                            );
                            None
                        }
                        (Some(ext_rules), Some(vc_issuer)) => {
                            match &ext_rules.json_schema {
                                None => {
                                    channel_info!(
                                        config_id,
                                        "GW2: Identity selector unavailable - managed_identity.extension_rules has no json_schema"
                                    );
                                    None
                                }
                                Some(json_schema) => {
                                    match crate::identity::IdentitySelector::new(
                                        json_schema,
                                        vc_issuer.clone(),
                                    ) {
                                        Ok(selector) if selector.has_identity_fields() => {
                                            channel_info!(
                                                config_id,
                                                "GW2: Identity selector built from managed_identity.extension_rules"
                                            );
                                            Some(Arc::new(selector))
                                        }
                                        Ok(_) => {
                                            channel_info!(
                                                config_id,
                                                "GW2: Identity selector unavailable - schema has no x-identity fields"
                                            );
                                            None
                                        }
                                        Err(e) => {
                                            channel_info!(
                                                config_id,
                                                "GW2: Identity selector unavailable - schema compilation failed: {}",
                                                e
                                            );
                                            None
                                        }
                                    }
                                }
                            }
                        }
                    };

                    match crate::proxy::backend_identity::extract_a2a_identity_from_message(&response_json) {
                        Ok(identity_ext) => {
                            let identity_ext = &identity_ext;
                            channel_info!(
                                config_id,
                                "GW2: Found identity extension in response metadata ({} bytes)",
                                identity_ext.to_string().len()
                            );

                            // Check if agent already sent a DID
                            if let Some(did) =
                                identity_ext.get("did").and_then(|d| d.as_str())
                            {
                                let may_assert = match (
                                    surface.tenant_id.as_deref(),
                                    surface.config_id(),
                                    GLOBAL_VC_ISSUER.get(),
                                ) {
                                    (None, Some(surface_id), Some(issuer)) => {
                                        issuer
                                            .appliance_surface_may_assert_did(did, surface_id)
                                            .await
                                    }
                                    (None, _, _) => true,
                                    (Some(tenant_id), Some(surface_id), Some(issuer)) => {
                                        issuer
                                            .tenant_surface_may_assert_did(did, tenant_id, surface_id)
                                            .await
                                    }
                                    _ => false,
                                };
                                if may_assert {
                                    agent_identity = Some(did.to_string());
                                    channel_info!(
                                        config_id,
                                        "GW2: Agent identity from DID: {}",
                                        did
                                    );
                                } else {
                                    channel_warn!(
                                        config_id,
                                        "GW2: Ignoring an asserted agent DID this tenant surface does not use as its managed agent"
                                    );
                                }
                            } else {
                                // Agent sent raw payload - compute identity using IdentitySelector
                                if let Some(ref selector) = identity_selector {
                                    channel_info!(
                                        config_id,
                                        "GW2: Computing agent identity using IdentitySelector"
                                    );
                                    match selector
                                        .compute_identity(
                                            identity_ext,
                                            channel_id,
                                            surface.config_id().map(str::to_string),
                                            surface.tenant_id.as_deref(),
                                            surface.issuer_id.clone(),
                                            crate::identity::filesystem::IdentityOrigin::Managed,
                                        )
                                        .await
                                    {
                                        Ok(identity_result) => {
                                            agent_identity =
                                                Some(identity_result.did.clone());
                                            crate::observability::record_caller_did_on_current_span(
                                                &identity_result.did,
                                            );
                                            channel_info!(
                                                config_id,
                                                "GW2: Agent identity computed: {} (is_new: {})",
                                                identity_result.did,
                                                identity_result.is_new
                                            );

                                            // Trigger identity.appeared if this is a new identity appearing on the channel
                                            if identity_result.is_new
                                                && let Some(notif_store) =
                                                    GLOBAL_NOTIFICATION_STORE.get()
                                            {
                                                let did_clone =
                                                    identity_result.did.clone();
                                                let channel_id_clone =
                                                    channel_id.to_string();
                                                let notif = (*notif_store).clone();
                                                tokio::spawn(async move {
                                                    crate::integrations::async_triggers::trigger_identity_appeared(
                                                            Some(notif.clone()),
                                                            &did_clone,
                                                            &channel_id_clone,
                                                        ).await;
                                                });
                                            }
                                        }
                                        Err(e) => {
                                            channel_warn!(
                                                config_id,
                                                "GW2: Failed to compute agent identity: {}",
                                                e
                                            );
                                        }
                                    }
                                }

                                // Fallback: If no identity selector or computation failed, use SHA256
                                if agent_identity.is_none() {
                                    channel_info!(
                                        config_id,
                                        "GW2: No IdentitySelector available for response, using SHA256 fallback"
                                    );
                                    let identity_value = identity_ext
                                        .get("agentIdentity")
                                        .or_else(|| identity_ext.get("agentId"))
                                        .or_else(|| identity_ext.get("id"))
                                        .or_else(|| identity_ext.get("agent_id"));

                                    let hash_input =
                                        if let Some(id_val) = identity_value {
                                            serde_json::to_string(id_val)
                                                .unwrap_or_default()
                                        } else {
                                            serde_json::to_string(identity_ext)
                                                .unwrap_or_default()
                                        };

                                    use sha2::{Digest, Sha256};
                                    let mut hasher = Sha256::new();
                                    hasher.update(hash_input.as_bytes());
                                    let hash = hasher.finalize();
                                    let hash_str = format!("sha256:{:x}", hash);
                                    agent_identity = Some(hash_str.clone());
                                    channel_info!(
                                        config_id,
                                        "GW2: Agent identity computed from SHA256: {}",
                                        hash_str
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            channel_info!(config_id, "GW2: No agent identity in response: {}", e);
                        }
                    }
                } else {
                    channel_info!(config_id, "GW2: Failed to parse response as JSON");
                }

                channel_info!(
                    config_id,
                    "GW2: Response inspection - agent_identity: {:?}",
                    agent_identity
                );
            } else {
                channel_info!(
                    config_id,
                    "GW2: Response body is empty, cannot extract agent identity"
                );
            }

            // GW2: Record request and response metrics (after extracting agent identity)
            let request_latency_ms = start_time.elapsed().as_millis() as u64;
            let response_latency_ms = response_start.elapsed().as_millis() as u64;
            let response_bytes = response_body.len() as u64;

            // Detect UCP operation for fabric-forwarded requests (same two-pass logic as handler.rs)
            let method_result = Method::from_bytes(method.as_bytes());
            let ucp_operation = match method_result {
                Ok(ref m) => crate::proxy::handler::extract_ucp_operation(path, m),
                Err(_) => None,
            }
            .inspect(|op| channel_info!(config_id, "🛒 GW2: UCP operation detected in method: {}", op))
            .or_else(|| crate::proxy::handler::extract_ucp_operation_from_body(&body_bytes, config_id))
            .inspect(|op| channel_info!(config_id, "🛒 GW2: UCP operation detected in body: {}", op))
            // Fallback: if the request had no UCP data, inspect the upstream response body.
            // This handles the common A2A pattern where the client sends a plain text message/send
            // and the upstream returns UCP-structured data (e.g. a2a.ucp.checkout, a2a.product_results).
            .or_else(|| crate::proxy::handler::extract_ucp_operation_from_body(response_body.as_bytes(), config_id))
            .inspect(|op| channel_info!(config_id, "🛒 GW2: UCP operation detected in response: {}", op))
            .inspect(|op| channel_info!(config_id, "🛒 GW2 UCP operation detected: {}", op))
            .or_else(|| {
                channel_info!(config_id, "🛒 GW2: No UCP operation detected in request or response");
                None
            });

            if !is_modern_response && let Some(metrics_store) = GLOBAL_METRICS_STORE.get() {
                let request_status = if (200..300).contains(&status) {
                    crate::metrics::ConnectionStatus::Success
                } else if (400..500).contains(&status) {
                    crate::metrics::ConnectionStatus::Failed
                } else {
                    crate::metrics::ConnectionStatus::GatewayFault
                };

                // Record request metrics (GW1 -> GW2 -> target)
                let source = message.from_did.as_deref().unwrap_or("unknown").to_string();
                let dest = target_url.clone();

                metrics_store
                    .record_connection_with_bytes_and_ucp(
                        surface
                            .config_id()
                            .map(str::to_string)
                            .unwrap_or_else(|| channel_id.to_string()),
                        source.clone(),
                        dest.clone(),
                        request_status,
                        Some(request_latency_ms),
                        caller_identity.clone(),
                        crate::metrics::ConnectionDirection::Request,
                        uuid::Uuid::new_v4().to_string(),
                        request_bytes,
                        0, // No bytes received in request direction
                        ucp_operation.clone(),
                        None,
                        None,
                        request_latency_ms,
                    )
                    .await;

                channel_info!(
                    config_id,
                    "Recorded request metrics - status: {:?}, latency: {}ms, bytes: {}, caller: {:?}",
                    request_status,
                    request_latency_ms,
                    request_bytes,
                    caller_identity
                );

                // Record response metrics (target -> GW2 -> GW1)
                let response_status = request_status; // Use same status for both directions

                metrics_store
                    .record_connection_with_bytes(
                        surface
                            .config_id()
                            .map(str::to_string)
                            .unwrap_or_else(|| channel_id.to_string()),
                        dest,
                        source,
                        response_status,
                        Some(response_latency_ms),
                        agent_identity.clone(),
                        crate::metrics::ConnectionDirection::Response,
                        uuid::Uuid::new_v4().to_string(),
                        0, // No bytes sent in response direction
                        response_bytes,
                        None,
                        None,
                        response_latency_ms,
                    )
                    .await;

                channel_info!(
                    config_id,
                    "Recorded response metrics - status: {:?}, latency: {}ms, bytes: {}, agent: {:?}",
                    response_status,
                    response_latency_ms,
                    response_bytes,
                    agent_identity
                );

                // Ensure task is registered before tracking bytes
                let tracked_task_id = ensure_task_registered(&resolved_surface).await;

                // Track connection and bytes in TaskMonitor
                if let (Some(task_monitor), Some(task_id)) = (GLOBAL_TASK_MONITOR.get(), tracked_task_id.as_deref()) {
                    task_monitor.increment_connections(task_id).await;
                    task_monitor
                        .record_bytes(task_id, request_bytes, response_bytes)
                        .await;
                    task_monitor.decrement_active_connections(task_id).await;
                }
            }

            // GW2: Inject backend agent VP into response if identity was extracted
            // This mirrors the inbound VP injection pattern from handler.rs:2074-2132
            info!("GW2: VP injection check - agent_identity: {:?}", agent_identity);
            if let Some(ref agent_did) = agent_identity {
                info!(
                    "GW2: VP injection check - agent_did.starts_with('did:'): {}, has_identity_ext_rules: {}",
                    agent_did.starts_with("did:"),
                    identity_ext_rules.is_some()
                );
                let is_a2a_surface = matches!(
                    resolved_surface.channel_protocol(),
                    crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2
                );
                let is_card_response = is_agent_card_request
                    || credentialed_card_fetch
                    || (is_a2a_surface
                        && (crate::a2a::url_rewriter::extended_agent_card_request_id(&body_bytes).is_some()
                            || crate::proxy::paths::is_rest_extended_agent_card_request(
                                method,
                                &resolved_surface.target.endpoint,
                                path,
                            )));
                if agent_did.starts_with("did:") && identity_ext_rules.is_some() && !is_card_response {
                    info!("GW2: Backend agent DID found, injecting VP into response for DID: {}", agent_did);

                    // Get the VC issuer
                    if let Some(vc_issuer) = GLOBAL_VC_ISSUER.get() {
                        // Retrieve identity record from store
                        match vc_issuer.get_identity_store().find_by_did(agent_did).await {
                            Ok(Some(identity_record)) => {
                                // Extract identity fields from the record
                                let identity_fields: std::collections::HashMap<String, serde_json::Value> =
                                    identity_record
                                        .identity_fields
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect();

                                // Convert response_body String to Bytes for injection
                                let response_bytes = bytes::Bytes::from(response_body.clone());

                                // Only produced when the primary target has an
                                // enabled Workload Binding element; otherwise the
                                // response VP keeps the flat `identityFields` shape.
                                let gw2_workload_binding = if resolved_surface
                                    .target_workload_binding()
                                    .is_some()
                                {
                                    Some(fabric_response_workload_binding(
                                        &identity_fields,
                                        caller_identity.as_deref(),
                                        caller_identity_verification,
                                        crate::observability::policy_audit::current_span_trace_id(),
                                    ))
                                } else {
                                    None
                                };

                                let key_scope = crate::vta::key_directory::KeyScope::serving(
                                    &resolved_surface,
                                    active_variant_id.as_deref(),
                                );
                                // Use protocol-specific injection (RESPONSE functions, not request functions!)
                                let inject_result = match fabric_answer_receiver(&message) {
                                    Err(refused) => Err(anyhow::anyhow!("{refused}")),
                                    Ok(receiver) if surface_protocol == crate::config::ChannelProtocol::Mcp => {
                                        let (gw2_meta_field, gw2_strip_raw) = resolved_surface
                                            .protected_identity()
                                            .and_then(|c| {
                                                if let crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) = c {
                                                    Some((cfg.meta_field.clone(), cfg.strip_raw_meta))
                                                } else {
                                                    None
                                                }
                                            })
                                            .unwrap_or_else(|| ("serverIdentity".to_string(), false));
                                        // For MCP, use MCP-specific response injection
                                        crate::mcp::inject_vp_into_mcp_response(
                                            &response_bytes,
                                            agent_did,
                                            &identity_fields,
                                            gw2_workload_binding.clone(),
                                            vc_issuer,
                                            channel_id,
                                            Vec::new(),
                                            &gw2_meta_field,
                                            gw2_strip_raw,
                                            mcp_metadata_context,
                                            Some(receiver.as_str()),
                                            &key_scope,
                                        )
                                        .await
                                    }
                                    Ok(receiver) => {
                                        // For A2A, use A2A-specific response injection
                                        crate::a2a::extensions::inject_vp_into_a2a_response(
                                            &response_bytes,
                                            agent_did,
                                            &identity_fields,
                                            gw2_workload_binding.clone(),
                                            vc_issuer,
                                            channel_id,
                                            Vec::new(),
                                            Some(receiver.as_str()),
                                            &key_scope,
                                        )
                                        .await
                                        .map(|injected| {
                                            injected.map_or_else(
                                                || (response_bytes.clone(), None),
                                                |(body, proof)| (body, Some(proof)),
                                            )
                                        })
                                    }
                                };

                                match inject_result {
                                    Ok((modified_bytes, vp_jwt)) => {
                                        // Replace response_body with VP-injected version
                                        response_body = String::from_utf8_lossy(&modified_bytes).to_string();
                                        if vp_jwt.is_some() {
                                            info!(
                                                "GW2: Successfully injected backend agent VP into response for DID: {}",
                                                agent_did
                                            );
                                        } else {
                                            debug!("GW2: No response location carries the agent identity, VP not injected");
                                        }

                                        // Record the injection in the delegation audit log so it
                                        // surfaces as a `vp_injected` event on the Audit page —
                                        // mirroring the GW1 injection sites in `proxy/handler.rs`.
                                        // Without this the GW2 backend-agent VP is injected but
                                        // never audited (the response leg of the fabric flow).
                                        if let Some(vp_jwt) = vp_jwt {
                                            // Same trace id as this request's policy decisions so
                                            // the Audit "This request" filter + correlation work.
                                            crate::delegation_vault::audit::emit("vp_injected", || {
                                                let trace_id = crate::observability::policy_audit::current_span_trace_id();
                                                crate::delegation_vault::audit::vp_injected_event(crate::delegation_vault::audit::VpInjection {
                                                    agent_did: Some(agent_did),
                                                    user_hash: None,
                                                    surface_id: resolved_surface.config_id(),
                                                    channel_name: &resolved_surface.name,
                                                    target_endpoint: &resolved_surface.target.endpoint,
                                                    protocol: &format!("{:?}", surface_protocol).to_lowercase(),
                                                    mcp_tool_name: None,
                                                    vp_jwt: &vp_jwt,
                                                    trace_id: trace_id.as_deref(),
                                                    detail: "response_path_fabric_backend_agent".to_string(),
                                                    caller: None,
                                                    via_fabric: true,
                                                })
                                            });
                                        }
                                    }
                                    Err(e) => {
                                        if surface_protocol == crate::config::ChannelProtocol::Mcp {
                                            channel_warn!(config_id, "MCP response identity injection failed: {}", e);
                                            return axum_response_to_forward_result(crate::a2a::create_error_response(axum::http::StatusCode::BAD_GATEWAY, "MCP response identity injection failed")).await;
                                        }
                                        warn!(
                                            "GW2: Failed to inject backend agent VP into response: {}, using original body",
                                            e
                                        );
                                        // Keep original response_body
                                    }
                                }
                            }
                            Ok(None) => {
                                warn!(
                                    "GW2: Identity record not found for backend agent DID: {}, skipping VP injection",
                                    agent_did
                                );
                            }
                            Err(e) => {
                                warn!(
                                    "GW2: Error retrieving identity record for DID {}: {}, skipping VP injection",
                                    agent_did, e
                                );
                            }
                        }
                    } else {
                        warn!("GW2: VC issuer not available, cannot inject backend agent VP");
                    }
                } else if !agent_did.starts_with("did:") {
                    debug!("GW2: Backend agent identity is not a DID (SHA256 hash), skipping VP injection");
                } else {
                    debug!("GW2: No managed_identity.extension_rules configured, skipping backend agent VP injection");
                }
            }

            // Trust Recorder — writes TrAdmin records to configured TRs on
            // the MA→AP response leg. Fire-and-forget; idempotent — duplicate
            // records log at DEBUG (`apply_trust_recorder`).
            if let Some(agent_did) = agent_identity.as_deref() {
                crate::trust_registry_verification::spawn_trust_recorder(
                    &resolved_surface,
                    agent_did,
                    get_trust_registry_listener_manager(),
                );
            }

            if surface_protocol == crate::config::ChannelProtocol::Mcp {
                response_body = match crate::mcp::meta::normalize_text(&response_body, mcp_metadata_context) {
                    Ok(body) => body,
                    Err(error) => return axum_response_to_forward_result(error.into_response(response_body.as_bytes(), axum::http::StatusCode::BAD_GATEWAY)).await,
                };
            }

            let response_json = serde_json::json!({
                "status": status,
                "headers": multi_value_headers_json(
                    response_headers
                        .iter()
                        .flat_map(|(k, vals)| vals.iter().map(move |v| (k.as_str(), v.as_str())))
                ),
                "body": response_body,
            });

            ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: response_json,
            }
            };
            if let (Some(response), Some(request), Some(complete)) = (modern_response, modern_request, modern_completion) {
                let continuation = modern_delegation.zip(
                    mcp_continuations,
                );
                let result = Box::pin(process_modern_fabric_response(
                    response, modern_headers, request, modern_limits, response_headers, discovery_support,
                    continuation,
                    move |payload, headers| Box::pin(async move { process_response(payload, headers).await }),
                )).await;
                return match result {
                    Ok(response) => {
                        let refused_by_policy = response.status().as_u16() != status;
                        let complete = move |outcome: crate::mcp::modern_sse::ResponseOutcome| {
                            complete(crate::mcp::modern_sse::ResponseOutcome {
                                failed: outcome.failed || refused_by_policy,
                                ..outcome
                            })
                        };
                        let response = match subscription_lifetime {
                            Some(lifetime) => lifetime.wrap(response),
                            None => response,
                        };
                        let response = if framed_response {
                            crate::proxy::fabric_stream::transport::observe_delivery(response, complete)
                        } else {
                            crate::mcp::modern_sse::observe_response(response, complete)
                        };
                        ProcessingResult::StreamingResponse { response }
                    }
                    Err(error) => {
                        complete(crate::mcp::modern_sse::ResponseOutcome { failed: true, ..Default::default() });
                        warn!(error = %error, "Invalid modern Fabric upstream response");
                        axum_response_to_forward_result(crate::a2a::create_error_response(axum::http::StatusCode::BAD_GATEWAY, "Invalid modern MCP upstream response")).await
                    }
                };
            }
            Box::pin(process_response(response_body, response_headers)).await
        }
        Err(e) => {
            if e.is_connect() {
                crate::proxy::handler::give_back(gate_receipt.as_ref().map(|(receipt, _)| receipt), &admitted);
            }
            let e = e.without_url();
            channel_error!(
                config_id,
                "❌ Forward failed: {} {} - {}",
                http_method,
                loggable::url(&target_url),
                e
            );

            // Provide detailed error information
            let mut error_details = vec![format!("Error: {}", e)];

            // Check error type and add specific details
            if e.is_timeout() {
                error_details.push("Type: Request timeout".to_string());
            } else if e.is_connect() {
                error_details.push("Type: Connection failed".to_string());
                error_details.push(
                    "Possible causes: Service not running, firewall blocking, wrong port"
                        .to_string(),
                );
            } else if e.is_request() {
                error_details.push("Type: Request build error".to_string());
            } else if e.is_body() {
                error_details.push("Type: Body error".to_string());
            } else if e.is_decode() {
                error_details.push("Type: Response decode error".to_string());
            }

            // Add source error if available
            if let Some(source) = e.source() {
                error_details.push(format!("Source: {}", source));
                // Walk the full error chain for deeper diagnostics
                let mut current: &dyn std::error::Error = source;
                while let Some(inner) = current.source() {
                    error_details.push(format!("  Caused by: {}", inner));
                    current = inner;
                }
            }
            // Full debug representation
            error_details.push(format!("Debug: {:?}", e));

            // Log all error details
            for detail in &error_details {
                channel_warn!(config_id, "  ↳ {}", detail);
            }

            // Provide more specific error messages based on error type
            let (error_msg, status_code) = if e.is_timeout() {
                ("Request timed out after 30 seconds", 504)
            } else if e.is_connect() {
                ("Failed to connect to the target endpoint", 502)
            } else {
                ("Failed to forward the request to the target endpoint", 502)
            };

            let error_body = serde_json::json!({
                "error": error_msg,
                "status": status_code,
                "method": http_method.as_str(),
            });
            ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: error_body,
            }
        }
    }
    }.instrument(span).await
}

async fn evaluate_mcp_tool_policies_for_fabric(
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
    body_bytes: &bytes::Bytes,
    headers: Option<&serde_json::Map<String, Value>>,
    method: &str,
    path: &str,
    authenticated_identity: Option<&crate::source_auth::AuthenticatedIdentity>,
    caller_identity: Option<&String>,
    trace_id: Option<&str>,
    modern_mcp_context: Option<&crate::surface_context::McpContext>,
) -> Option<ProcessingResult> {
    if surface.channel_protocol() != crate::config::ChannelProtocol::Mcp
        || modern_mcp_context.is_some_and(|context| context.method != "tools/call")
        || surface
            .target
            .mcp_tool_policies
            .is_empty()
    {
        return None;
    }

    // A notification other than a tool call is not the tool policy's to judge, as on
    // direct requests. A tool call sent as a notification cannot be checked against
    // its tool policy or answered under an id; refuse it the way a transport refuses
    // a notification.
    let is_notification = crate::mcp::json_rpc_request_id(body_bytes) == Some(None);
    if is_notification && !crate::mcp::is_tools_call_request(body_bytes) {
        return None;
    }
    if is_notification {
        return Some(ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body: forward_refusal::mcp_error_forward_body(
                axum::http::StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": crate::mcp::error_codes::INVALID_REQUEST,
                        "message": "Invalid MCP tools/call request: a tool call needs an id",
                    },
                }),
            ),
        });
    }

    let tool_request = match crate::mcp::McpToolRequest::from_json_rpc(body_bytes) {
        Ok(request) => request,
        Err(error) => {
            channel_warn!(config_id, "GW2: Failed to parse MCP request for tool policy: {}", error);
            return Some(mcp_forward_error_response(
                None,
                crate::mcp::error_codes::INVALID_REQUEST,
                "Invalid MCP request",
            ));
        }
    };

    let requested_tool_name = tool_request.tool_name();
    if tool_request.method == "tools/call" && requested_tool_name.is_none() {
        return Some(mcp_forward_error_response(
            Some(tool_request.id.clone()),
            crate::mcp::error_codes::INVALID_REQUEST,
            "Invalid MCP tools/call request: missing params.name",
        ));
    }

    if tool_request.method != "tools/call" {
        return None;
    }

    let error_event = || crate::observability::PolicyDecisionEvent {
        scope: crate::observability::PolicyScope::McpTool,
        flow: crate::observability::PolicyFlow::Fabric,
        surface_id: Some(config_id),
        surface_name: Some(surface.name.as_str()),
        http_method: Some(method),
        path: Some(path),
        identity: authenticated_identity,
        actor_did: caller_identity.map(String::as_str),
        trace_id,
        ..Default::default()
    };

    let Some(policy_manager) = GLOBAL_POLICY_MANAGER.get() else {
        channel_error!(config_id, "GW2: MCP tool policies configured but policy manager is not initialized");
        return Some(fabric_mcp_tool_policy_error(
            Some(tool_request.id.clone()),
            crate::observability::PolicyEvaluationError::NoPolicyManager,
            error_event(),
        ));
    };

    let Some(store) = policy_manager.policy_definition_store() else {
        channel_error!(config_id, "GW2: MCP tool policies configured but no policy definition store is available");
        return Some(fabric_mcp_tool_policy_error(
            Some(tool_request.id.clone()),
            crate::observability::PolicyEvaluationError::NoPolicyManager,
            error_event(),
        ));
    };

    // Rebuild the caller's (unverified) JWT claims from the forwarded
    // Authorization header so target-surface tool policies evaluate `input.jwt`
    // exactly like the direct path. GW1 forwards request headers uppercased, so
    // match the header name case-insensitively.
    let jwt_claims = headers.and_then(|h| {
        h.iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .and_then(|(_, value)| value.as_str())
            .and_then(crate::proxy::handler::decode_bearer_jwt_claims)
    });

    let context = crate::mcp::McpPolicyContext::new(
        tool_request.method.clone(),
        tool_request.params.clone(),
        jwt_claims,
        surface.name.clone(),
        surface
            .config_id()
            .map(str::to_string),
        "mcp".to_string(),
        "fabric".to_string(),
        method.to_string(),
        path.to_string(),
    )
    .with_modern_request(modern_mcp_context);

    let entries: Vec<_> = surface
        .target
        .mcp_tool_policies
        .iter()
        .filter(|entry| Some(entry.tool_name.as_str()) == requested_tool_name)
        .collect();

    if entries.is_empty() {
        crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
            scope: crate::observability::PolicyScope::McpTool,
            flow: crate::observability::PolicyFlow::Fabric,
            allow: false,
            reason: Some("Access denied: insufficient permissions for this tool"),
            surface_id: Some(config_id),
            surface_name: Some(surface.name.as_str()),
            http_method: Some(method),
            path: Some(path),
            identity: authenticated_identity,
            actor_did: caller_identity.map(String::as_str),
            trace_id,
            ..Default::default()
        });
        return Some(mcp_forward_error_response(
            Some(tool_request.id.clone()),
            -32000,
            "Access denied: insufficient permissions for this tool",
        ));
    }

    for entry in entries {
        let policy_id = &entry.policy_definition_id;
        let Some(definition) = store.get(policy_id).await else {
            channel_error!(config_id, "GW2: MCP tool policy references unknown policy definition: {}", policy_id);
            return Some(fabric_mcp_tool_policy_error(
                Some(tool_request.id.clone()),
                crate::observability::PolicyEvaluationError::PolicyNotCompiled,
                crate::observability::PolicyDecisionEvent {
                    policy_id: Some(policy_id.as_str()),
                    policy_definition_id: Some(policy_id.as_str()),
                    ..error_event()
                },
            ));
        };
        if !definition.enabled {
            continue;
        }
        let definition_event = || crate::observability::PolicyDecisionEvent {
            policy_id: Some(policy_id.as_str()),
            policy_definition_id: Some(policy_id.as_str()),
            policy_name: Some(definition.name.as_str()),
            policy_version: definition.version,
            policy_content_hash: definition
                .content_hash
                .as_deref(),
            ..error_event()
        };
        let engine = crate::policies::OpaEngine::new();
        if let Err(error) = engine.load_policy(policy_id, &definition.policy) {
            channel_error!(config_id, "GW2: Failed to load MCP tool policy {}: {}", policy_id, error);
            return Some(fabric_mcp_tool_policy_error(
                Some(tool_request.id.clone()),
                crate::observability::PolicyEvaluationError::PolicyNotCompiled,
                definition_event(),
            ));
        }
        let decision = match engine.evaluate_mcp_tool_policy(&context) {
            Ok(decision) => decision,
            Err(error) => {
                channel_error!(config_id, "GW2: Failed to evaluate MCP tool policy {}: {}", policy_id, error);
                return Some(fabric_mcp_tool_policy_error(
                    Some(tool_request.id.clone()),
                    crate::observability::PolicyEvaluationError::EvaluationError,
                    definition_event(),
                ));
            }
        };
        let (allow, reason) = if decision.allow {
            (true, None)
        } else {
            (false, decision.reason.as_deref())
        };
        crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
            scope: crate::observability::PolicyScope::McpTool,
            flow: crate::observability::PolicyFlow::Fabric,
            allow,
            reason,
            policy_id: Some(policy_id.as_str()),
            policy_definition_id: Some(policy_id.as_str()),
            policy_name: Some(definition.name.as_str()),
            policy_version: definition.version,
            policy_content_hash: definition
                .content_hash
                .as_deref(),
            surface_id: Some(config_id),
            surface_name: Some(surface.name.as_str()),
            http_method: Some(method),
            path: Some(path),
            identity: authenticated_identity,
            actor_did: caller_identity.map(String::as_str),
            trace_id,
            ..Default::default()
        });
        if !allow {
            return Some(mcp_forward_error_response(
                Some(tool_request.id.clone()),
                -32000,
                "Access denied: insufficient permissions for this tool",
            ));
        }
    }

    None
}

/// Build the gating `PolicyInput` for the G2G (`fabric://`) leg, mirroring the
/// direct-path inbound input so a gate condition decides identically here. The
/// caller supplies the request-scoped `mcp` context (`tools/call` with a tool
/// name, or `tools/list`).
fn build_fabric_gating_input(
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
    variant_alias: Option<&str>,
    headers: Option<&serde_json::Map<String, Value>>,
    method: &str,
    path: &str,
    from_did: Option<String>,
    source_auth_context: Option<&crate::surface_context::SourceAuthContext>,
    mcp: crate::surface_context::McpContext,
    modern_mcp_context: Option<&crate::surface_context::McpContext>,
) -> Value {
    let filtered_headers = headers
        .map(|h| {
            h.iter()
                .filter_map(|(k, v)| {
                    v.as_str()
                        .map(|s| (k.clone(), s.to_string()))
                })
                .collect::<std::collections::HashMap<String, String>>()
        })
        .unwrap_or_default();
    let mut policy_input = crate::surface_context::PolicyInput::new(
        method,
        path,
        filtered_headers,
        "inbound",
        from_did,
        None,
        Some(config_id.to_string()),
        &surface.name,
    );
    if let Some(ref mut ch) = policy_input.channel {
        ch.variant_alias = variant_alias.map(|s| s.to_string());
    }
    policy_input.source_auth = source_auth_context.cloned();
    policy_input.mcp = Some(
        modern_mcp_context
            .cloned()
            .unwrap_or(mcp),
    );
    policy_input.normalize_caller_did();
    serde_json::to_value(&policy_input).unwrap_or_default()
}

/// MCP Tool Gating — G2G (`fabric://`) `tools/call` enforcement. A tool the
/// firewall hides from `tools/list` must be uncallable when reached over the
/// fabric leg too (parity with the direct-path gate in `proxy::handler`).
/// Returns `Some(deny)` when the call is blocked; `None` to continue.
#[allow(clippy::too_many_arguments)]
async fn evaluate_mcp_tool_gating_call_for_fabric(
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
    variant_alias: Option<&str>,
    body_bytes: &bytes::Bytes,
    headers: Option<&serde_json::Map<String, Value>>,
    method: &str,
    path: &str,
    from_did: Option<String>,
    authenticated_identity: Option<&crate::source_auth::AuthenticatedIdentity>,
    source_auth_context: Option<&crate::surface_context::SourceAuthContext>,
    caller_identity: Option<&String>,
    trace_id: Option<&str>,
    modern_mcp_context: Option<&crate::surface_context::McpContext>,
) -> Option<ProcessingResult> {
    if surface.channel_protocol() != crate::config::ChannelProtocol::Mcp
        || !crate::mcp::is_tools_call_request(body_bytes)
    {
        return None;
    }
    let policy_manager = GLOBAL_POLICY_MANAGER.get()?;
    let gating = policy_manager
        .compiled_mcp_tool_gating(config_id, variant_alias)
        .filter(|g| !g.is_empty())?;
    // Fail closed: with gating installed, a `tools/call` whose tool name can't
    // be read can't be checked against the gates, so it must not reach the
    // Target ungated.
    let tool_request = crate::mcp::McpToolRequest::from_json_rpc(body_bytes).ok();
    let Some((tool_request, tool_name)) = tool_request.and_then(|request| {
        let name = request
            .tool_name()?
            .to_string();
        Some((request, name))
    }) else {
        crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
            scope: crate::observability::PolicyScope::McpTool,
            flow: crate::observability::PolicyFlow::Fabric,
            allow: false,
            reason: Some("tools/call without a readable tool name under MCP tool gating"),
            policy_id: Some("mcp_tool_gating"),
            surface_id: Some(config_id),
            surface_name: Some(surface.name.as_str()),
            http_method: Some(method),
            path: Some(path),
            identity: authenticated_identity,
            actor_did: caller_identity.map(String::as_str),
            trace_id,
            ..Default::default()
        });
        channel_warn!(config_id, "GW2: MCP tool gating blocked tools/call without a readable tool name");
        let id = serde_json::from_slice::<Value>(body_bytes)
            .ok()
            .and_then(|request| request.get("id").cloned());
        return Some(mcp_forward_error_response(id, -32001, "Tool is not available"));
    };

    let input_value = if gating.has_policy_conditions() {
        build_fabric_gating_input(
            surface,
            config_id,
            variant_alias,
            headers,
            method,
            path,
            from_did,
            source_auth_context,
            crate::surface_context::McpContext {
                method: tool_request.method.clone(),
                tool_name: Some(tool_name.clone()),
                resource_uri: None,
                prompt_name: None,
                params: tool_request.params.clone(),
                ..Default::default()
            },
            modern_mcp_context,
        )
    } else {
        Value::Null
    };

    let allowed = gating.is_tool_call_allowed(&tool_name, &input_value);
    crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
        scope: crate::observability::PolicyScope::McpTool,
        flow: crate::observability::PolicyFlow::Fabric,
        allow: allowed,
        reason: if allowed {
            None
        } else {
            Some("blocked by MCP tool gating")
        },
        policy_id: Some("mcp_tool_gating"),
        surface_id: Some(config_id),
        surface_name: Some(surface.name.as_str()),
        http_method: Some(method),
        path: Some(path),
        identity: authenticated_identity,
        actor_did: caller_identity.map(String::as_str),
        trace_id,
        ..Default::default()
    });
    if allowed {
        return None;
    }
    channel_warn!(config_id, "GW2: MCP tool gating blocked tools/call for tool '{}'", tool_name);
    Some(mcp_forward_error_response(Some(tool_request.id.clone()), -32001, "Tool is not available"))
}

/// MCP Tool Gating — G2G (`fabric://`) `tools/list` response filter. Hides
/// tools the firewall denies from the list GW1 receives, so a tool the managed
/// agent can't call is also one it can't see. `request_body` is the original
/// forwarded request (to confirm the method); `response_body` is the target's
/// JSON-RPC response, already de-SSE'd by the caller. Returns the rewritten
/// JSON string when it filtered anything, else `None`.
#[allow(clippy::too_many_arguments)]
fn filter_mcp_tools_list_for_fabric(
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
    variant_alias: Option<&str>,
    request_body: &bytes::Bytes,
    response_body: &str,
    headers: Option<&serde_json::Map<String, Value>>,
    method: &str,
    path: &str,
    from_did: Option<String>,
    source_auth_context: Option<&crate::surface_context::SourceAuthContext>,
    modern_mcp_context: Option<&crate::surface_context::McpContext>,
    context: crate::mcp::meta::McpMetadataContext,
) -> Option<String> {
    if surface.channel_protocol() != crate::config::ChannelProtocol::Mcp
        || !crate::mcp::is_tools_list_request(request_body)
    {
        return None;
    }
    let policy_manager = GLOBAL_POLICY_MANAGER.get()?;
    let gating = policy_manager
        .compiled_mcp_tool_gating(config_id, variant_alias)
        .filter(|g| !g.is_empty())?;
    let mut json: Value = match serde_json::from_str(response_body) {
        Ok(v) => v,
        // Un-inspectable tools/list response: fail closed once gating is
        // installed (return an empty tool list) instead of passing it through.
        Err(_) => {
            channel_warn!(
                config_id,
                "GW2: MCP tools/list response unparsable under gating; failing closed (empty tool list)"
            );
            return Some(crate::mcp::fail_closed_tools_list(request_body, context));
        }
    };
    let actor_did = from_did.clone();
    let input_value = if gating.has_policy_conditions() {
        build_fabric_gating_input(
            surface,
            config_id,
            variant_alias,
            headers,
            method,
            path,
            from_did,
            source_auth_context,
            crate::surface_context::McpContext {
                method: "tools/list".to_string(),
                tool_name: None,
                resource_uri: None,
                prompt_name: None,
                params: None,
                ..Default::default()
            },
            modern_mcp_context,
        )
    } else {
        Value::Null
    };
    let filtered = gating.filter_tools_list_value(&mut json, &input_value)?;
    // A caller-scoped gate makes the list authorization-dependent even when it
    // removes nothing, so the modern result must not stay publicly cacheable.
    let privatize = context.requires_private_result_cache();
    if !filtered.removed_any() && !privatize {
        return None;
    }
    if privatize {
        crate::mcp::meta::protect_enriched_result_cache(&mut json, context);
    }
    if filtered.removed_any() {
        channel_info!(
            config_id,
            "GW2: MCP tool gating filtered tools/list before={} after={}",
            filtered.listed.len(),
            filtered.kept.len()
        );
        crate::observability::policy_audit::record_tools_list_filtering(
            &filtered.listed,
            &filtered.kept,
            crate::observability::PolicyDecisionEvent {
                flow: crate::observability::PolicyFlow::Fabric,
                surface_id: Some(config_id),
                surface_name: Some(surface.name.as_str()),
                http_method: Some(method),
                path: Some(path),
                actor_did: actor_did.as_deref(),
                ..Default::default()
            },
        );
    }
    serde_json::to_string(&json).ok()
}

/// The gateway policy could not decide: record the `error` decision and
/// block. The engine's error text is logged by the caller, never sent back.
fn fabric_gateway_policy_error(event: crate::observability::PolicyDecisionEvent<'_>) -> ForwardRefusal {
    crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
        error: Some(crate::observability::PolicyEvaluationError::EvaluationError),
        ..event
    });
    ForwardRefusal::GatewayPolicyError
}

/// The surface policy could not run or decide: record the `error` decision
/// and send the generic denial. Any engine error text is logged by the caller.
fn fabric_surface_policy_error(
    error: crate::observability::PolicyEvaluationError,
    event: crate::observability::PolicyDecisionEvent<'_>,
) -> ForwardRefusal {
    crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
        error: Some(error),
        ..event
    });
    ForwardRefusal::SurfacePolicyError
}

/// An MCP tool policy could not run or decide: record the `error` decision
/// and answer the `tools/call` with a generic internal error.
fn fabric_mcp_tool_policy_error(
    id: Option<serde_json::Value>,
    error: crate::observability::PolicyEvaluationError,
    event: crate::observability::PolicyDecisionEvent<'_>,
) -> ProcessingResult {
    crate::observability::record_policy_decision(crate::observability::PolicyDecisionEvent {
        error: Some(error),
        ..event
    });
    mcp_forward_error_response(id, crate::mcp::error_codes::INTERNAL_ERROR, "Internal error: policy evaluation failed")
}

/// What a Fabric receive answers when the Target credential cannot be sent: the failure's
/// status and `reason`, with the generic detail.
fn target_auth_failure_result(failure: crate::proxy::handler::TargetAuthFailure) -> ProcessingResult {
    let status = failure.status();
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: serde_json::json!({
            "status": status.as_u16(),
            "headers": {
                "content-type": "application/problem+json",
            },
            "body": serde_json::json!({
                "type": "about:blank",
                "title": status.canonical_reason().unwrap_or("Error"),
                "status": status.as_u16(),
                "detail": TARGET_AUTH_FAILED,
                "reason": failure.reason(),
            }).to_string(),
            "error": TARGET_AUTH_FAILED,
        }),
    }
}

fn mcp_forward_error_response(
    id: Option<serde_json::Value>,
    code: i32,
    message: &str,
) -> ProcessingResult {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    });
    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: serde_json::json!({
            "status": 200,
            "headers": {
                "content-type": "application/json",
            },
            "body": body.to_string(),
        }),
    }
}

/// The caller an A2A proxy Target's backend credential is sent for on a Fabric-received request,
/// held to `target_source_auth` as on the direct path.
fn a2a_proxy_receive_caller(
    surface: &crate::config::agent_surface::AgentSurface,
    method: &str,
    path: &str,
    source_auth_failed: bool,
) -> crate::proxy::handler::CallerAssertion {
    crate::proxy::handler::a2a_proxy_target_caller(
        surface,
        crate::proxy::handler::CallerAssertion::for_forwarded_request(method, path, source_auth_failed),
    )
}

/// Why a Fabric-received header is not forwarded to the Target: the gateway consumed it for
/// source authentication, sets it itself (caller information, a trace header
/// ([`crate::proxy::trace::is_trace_header`]), or a Target or delegated credential header in
/// [`crate::proxy::handler::target_credential_header_names`]), or it is a mapped header the
/// Access Point strips.
fn gateway_owned_receive_header(
    key: &str,
    source_cred_headers: &[&str],
    credential_headers: &[&str],
    header_metadata_mapping: Option<&crate::config::header_metadata_mapping::HeaderMetadataMappingConfig>,
) -> Option<&'static str> {
    if key.eq_ignore_ascii_case("cookie") {
        Some("cookie")
    } else if source_cred_headers
        .iter()
        .any(|cred| crate::config::target_auth_rules::same_header_name(key, cred))
    {
        Some("source auth credential")
    } else if crate::proxy::caller_identity::CallerHeaders::is_caller_info_header(key) {
        Some("caller-info")
    } else if crate::proxy::trace::is_trace_header(key) {
        Some("trace")
    } else if crate::proxy::handler::is_credential_header(key, credential_headers) {
        Some("credential")
    } else if header_metadata_mapping.is_some_and(|mapping| {
        mapping.strip_mapped_headers
            && mapping
                .headers
                .iter()
                .any(|mapped| key.eq_ignore_ascii_case(mapped.header.trim()))
    }) {
        Some("mapped")
    } else {
        None
    }
}

async fn handle_a2a_proxy_forward(
    message: &ReceivedMessage,
    surface: &crate::config::agent_surface::AgentSurface,
    channel_id: &str,
    proxy_id: &str,
    body_bytes: bytes::Bytes,
    caller_identity: Option<String>,
    caller: crate::proxy::handler::CallerAssertion,
    payment: FabricPayment<'_>,
    gate_receipt: &mut Option<(crate::proxy::handler::agent_pay_gate::Receipt, crate::config::ChannelProtocol)>,
    response_policy: Option<&FabricResponsePolicy>,
) -> ProcessingResult {
    let config_id = surface
        .config_id()
        .unwrap_or("unknown");
    let request_bytes = body_bytes.len() as u64;
    let start_time = std::time::Instant::now();

    if let Some(policy_manager) = GLOBAL_POLICY_MANAGER.get()
        && let Some(config_id) = surface.config_id()
    {
        match policy_manager
            .check_rate_limit(config_id)
            .await
        {
            Ok(_) => channel_debug!(config_id, "Rate limit check passed for fabric A2A proxy request"),
            Err(e) => {
                channel_warn!(config_id, "Rate limit exceeded on fabric A2A proxy request: {}", e);
                let id = serde_json::from_slice::<serde_json::Value>(&body_bytes)
                    .ok()
                    .and_then(|body| body.get("id").cloned())
                    .unwrap_or(serde_json::Value::Null);
                let error_response = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32000,
                        "message": "Rate limit exceeded",
                        "data": { "retry_after": e.to_string() }
                    }
                });
                return ProcessingResult::RequiresResponse {
                    response_type: MessageType::ForwardResponse.to_string(),
                    response_body: serde_json::json!({
                        "status": 429,
                        "headers": {
                            "content-type": "application/json",
                            "retry-after": e.to_string(),
                        },
                        "body": error_response.to_string(),
                    }),
                };
            }
        }
    }

    let adapter = match crate::a2a_proxies::A2aProxyTargetAdapter::from_optional_store(
        GLOBAL_A2A_PROXY_STORE
            .get()
            .cloned(),
    ) {
        Ok(adapter) => adapter,
        Err(err) => {
            channel_warn!(config_id, "A2A proxy store unavailable on fabric receive: {}", err);
            let response = crate::a2a_proxies::target_adapter::json_rpc_target_error(&body_bytes, err);
            return axum_response_to_forward_result(response).await;
        }
    };

    // The payment is taken once the proxy is known to be there to serve the
    // request.
    let response = match adapter
        .load_active_proxy(proxy_id, &surface.name)
        .await
    {
        Err(err) => crate::a2a_proxies::target_adapter::json_rpc_target_error(&body_bytes, err),
        Ok(proxy) => {
            match crate::a2a_proxies::A2aProxyTargetAdapter::prepare_message_send(&proxy, &body_bytes, &surface.name) {
                Err(refusal) => *refusal,
                Ok(prepared) => {
                    let admitted = match payment.admit().await {
                        Ok(admitted) => admitted,
                        Err(refusal) => return *refusal,
                    };
                    match payment
                        .charge(&admitted)
                        .await
                    {
                        ControlFlow::Continue(receipt) => {
                            *gate_receipt = receipt.map(|receipt| (receipt, surface.channel_protocol()))
                        }
                        ControlFlow::Break(answer) => {
                            return axum_response_to_forward_result(answer.into_response()).await;
                        }
                    }
                    payment
                        .dispatched(
                            gate_receipt
                                .as_ref()
                                .map(|(receipt, _)| receipt),
                        )
                        .await;
                    let secrets_store = get_secrets_store();
                    crate::a2a_proxies::A2aProxyTargetAdapter::dispatch_message_send(
                        &proxy,
                        prepared,
                        secrets_store.as_ref(),
                        &surface.name,
                        caller,
                        crate::tenancy::SurfaceTenancy::configured(surface.tenant_id.as_deref()),
                        &admitted,
                    )
                    .await
                }
            }
        }
    };

    let request_body_bytes = body_bytes;
    let (parts, body) = response.into_parts();
    let dispatched_body = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(error) => {
            channel_warn!(config_id, "GW2: Could not read the A2A proxy's answer: {}", error);
            return axum_response_to_forward_result(crate::a2a::create_error_response(
                axum::http::StatusCode::BAD_GATEWAY,
                "The A2A proxy's answer could not be read",
            ))
            .await;
        }
    };
    let connection_status = crate::proxy::handler::a2a_proxy_connection_status(parts.status, &dispatched_body);
    let response = axum::response::Response::from_parts(parts, axum::body::Body::from(dispatched_body));
    let response = match response_policy {
        Some(policy) => {
            policy
                .a2a_proxy_answer(response)
                .await
        }
        None => response,
    };
    let (parts, body) = response.into_parts();
    let response_body_bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let response_body = String::from_utf8_lossy(&response_body_bytes).to_string();
    let response_bytes = response_body_bytes.len() as u64;
    let latency_ms = start_time
        .elapsed()
        .as_millis() as u64;
    let status = parts.status;
    let response_headers: std::collections::HashMap<String, String> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_string(), v.to_string()))
        })
        .collect();

    if let Some(metrics_store) = GLOBAL_METRICS_STORE.get() {
        let source = message
            .from_did
            .as_deref()
            .unwrap_or("unknown")
            .to_string();
        let dest = format!("a2a-proxy:{proxy_id}");
        let surface_id = surface
            .config_id()
            .map(str::to_string)
            .unwrap_or_else(|| channel_id.to_string());

        metrics_store
            .record_connection_with_bytes(
                surface_id.clone(),
                source.clone(),
                dest.clone(),
                connection_status,
                Some(latency_ms),
                caller_identity.clone(),
                crate::metrics::ConnectionDirection::Request,
                uuid::Uuid::new_v4().to_string(),
                request_bytes,
                0,
                None,
                None,
                latency_ms,
            )
            .await;
        metrics_store
            .record_connection_with_bytes(
                surface_id,
                dest,
                source,
                connection_status,
                Some(latency_ms),
                None,
                crate::metrics::ConnectionDirection::Response,
                uuid::Uuid::new_v4().to_string(),
                0,
                response_bytes,
                None,
                None,
                latency_ms,
            )
            .await;
    }

    if let Some(ws_state) = GLOBAL_WS_STATE.get()
        && let Some(metrics_store) = GLOBAL_METRICS_STORE.get()
    {
        let request_payload = serde_json::from_slice(&request_body_bytes).unwrap_or_else(|_| {
            serde_json::json!({
                "_raw_body": String::from_utf8_lossy(&request_body_bytes).to_string(),
            })
        });
        let response_payload = serde_json::from_str(&response_body).ok();
        let validation_status = if connection_status != crate::metrics::ConnectionStatus::Success {
            "a2a_proxy_error"
        } else if status.is_success() {
            "success"
        } else {
            "client_error"
        };
        crate::observability::payload_capture::broadcast_payload_capture_async(
            &Some(ws_state.clone()),
            &Some(metrics_store.clone()),
            channel_id,
            config_id,
            &request_payload,
            response_payload,
            validation_status,
            None,
        )
        .await;
    }

    ProcessingResult::RequiresResponse {
        response_type: MessageType::ForwardResponse.to_string(),
        response_body: serde_json::json!({
            "status": status.as_u16(),
            "headers": response_headers,
            "body": response_body,
            "metrics": {
                "request_bytes": request_bytes,
                "response_bytes": response_bytes,
                "latency_ms": latency_ms,
            }
        }),
    }
}

async fn process_forward_response(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Received forward-response from {:?}", message.from_did);
    if crate::proxy::fabric_response_waiter::complete_forward_response_waiter(message) {
        debug!(
            thid = ?message.didcomm_thid,
            "Completed pending fabric ForwardResponse waiter"
        );
    } else {
        // Either no waiter is pending for this thread, or one is pending for a
        // different gateway and the waiter refused this sender — that refusal is
        // logged at the waiter with both DIDs.
        warn!(
            thid = ?message.didcomm_thid,
            from = ?message.from_did,
            "Fabric ForwardResponse did not complete a pending waiter"
        );
    }
    ProcessingResult::ProcessedNoResponse
}

/// Resolve the backend agent identity from an MCP proxy response and delegate
/// to `spawn_trust_recorder`. Runs on the fabric MCP-proxy response leg, which
/// short-circuits before the generic recorder seam in
/// `process_forward_request`. Fire-and-forget; idempotent — duplicate records
/// log at DEBUG (`apply_trust_recorder`). No-op when the surface has no
/// recorder entries or the response carries no DID-shaped managed identity.
async fn spawn_mcp_proxy_trust_recorder(
    surface: &crate::config::agent_surface::AgentSurface,
    mcp_response: &serde_json::Value,
) {
    let Some(recorder_cfg) = surface.trust_recorder() else {
        return;
    };
    if recorder_cfg
        .entries
        .is_empty()
    {
        return;
    }

    let response_bytes_json = serde_json::to_vec(mcp_response).unwrap_or_default();
    if response_bytes_json.is_empty() {
        return;
    }

    let gw2_engines = GLOBAL_VC_ISSUER
        .get()
        .and_then(|issuer| crate::proxy::compile_identity_engines_from_surface(surface, Some(issuer)).ok());
    let selector = gw2_engines
        .as_ref()
        .and_then(|c| c.protected_selector.as_ref());
    let rules = gw2_engines
        .as_ref()
        .and_then(|c| {
            c.protected_rules_engine
                .as_ref()
        });

    let resolved = crate::proxy::backend_identity::resolve_protected_agent_identity(
        &response_bytes_json,
        surface,
        selector,
        rules,
        &surface.name,
        crate::proxy::backend_identity::IdentityResponseKind::Message,
        None,
    )
    .await
    .ok();

    if let Some(ProtectedAgentIdentity::Managed { did, .. }) = resolved {
        crate::trust_registry_verification::spawn_trust_recorder(surface, &did, get_trust_registry_listener_manager());
    }
}

/// Handle MCP proxy forwarding for fabric gateway requests. Its records carry
/// `trace_id`, the receive's trace.
#[instrument(name = "fabric.mcp_proxy_forward", skip(message, surface, body_bytes, payment, gate_receipt, response_policy, tools_list_gate), fields(channel_id, proxy_id, msg.id = %message.didcomm_message_id))]
async fn handle_mcp_proxy_forward(
    message: &ReceivedMessage,
    surface: &crate::config::agent_surface::AgentSurface,
    channel_id: &str,
    proxy_id: &str,
    method: &str,
    path: &str,
    _headers: Option<serde_json::Map<String, serde_json::Value>>,
    body_bytes: bytes::Bytes,
    caller_identity: Option<String>,
    source_auth_failed: bool,
    trace_id: Option<&str>,
    payment: FabricPayment<'_>,
    gate_receipt: &mut Option<(crate::proxy::handler::agent_pay_gate::Receipt, crate::config::ChannelProtocol)>,
    response_policy: Option<&FabricResponsePolicy>,
    tools_list_gate: &FabricToolsListGate<'_>,
) -> ProcessingResult {
    // Record fields in the span
    tracing::Span::current().record("channel_id", channel_id);
    tracing::Span::current().record("proxy_id", proxy_id);

    let config_id = surface
        .config_id()
        .unwrap_or("unknown");
    channel_info!(
        config_id,
        "🔌 Handling MCP proxy forward - proxy_id: {}, body: {} bytes",
        proxy_id,
        body_bytes.len()
    );

    // Track request bytes for metrics
    let request_bytes = body_bytes.len() as u64;

    // Start timer for latency measurement
    let start_time = std::time::Instant::now();

    // Check rate limit for this channel (same as direct access path)
    if let Some(policy_manager) = GLOBAL_POLICY_MANAGER.get()
        && let Some(config_id) = surface.config_id()
    {
        match policy_manager
            .check_rate_limit(config_id)
            .await
        {
            Ok(_) => {
                channel_debug!(config_id, "Rate limit check passed");
            }
            Err(e) => {
                channel_warn!(config_id, "Rate limit exceeded on fabric-forwarded request: {}", e);

                // Return JSON-RPC error for rate limiting with HTTP 429 status
                let error_response = serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32000,
                        "message": "Rate limit exceeded",
                        "data": {
                            "retry_after": e.to_string()
                        }
                    },
                    "id": null
                });

                // Serialize the JSON-RPC error as the response body
                let error_body = serde_json::json!({
                    "status": 429,  // HTTP 429 Too Many Requests
                    "headers": {
                        "Content-Type": "application/json",
                        "Retry-After": e.to_string()
                    },
                    "body": serde_json::to_string(&error_response).unwrap_or_else(|_| error_response.to_string())
                });

                return ProcessingResult::RequiresResponse {
                    response_type: MessageType::ForwardResponse.to_string(),
                    response_body: error_body,
                };
            }
        }
    }

    // Load MCP proxy configuration
    let proxy = match crate::proxy::credential_destination::owned_proxy(
        GLOBAL_MCP_PROXY_STORE
            .get()
            .map(Arc::as_ref),
        proxy_id,
        surface.tenant_id.as_deref(),
    )
    .await
    {
        Ok(proxy) => proxy,
        Err(failure) => {
            use crate::proxy::credential_destination::ProxyLookupFailure;
            channel_warn!(config_id, "MCP proxy {} could not be loaded: {:?}", proxy_id, failure);
            let (error, status) = match failure {
                ProxyLookupFailure::StoreUnavailable => ("MCP proxy store not initialized".to_string(), 500),
                ProxyLookupFailure::LoadFailed => ("Failed to load MCP proxy".to_string(), 500),
                ProxyLookupFailure::NotFound => (format!("MCP proxy not found: {proxy_id}"), 404),
            };
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: serde_json::json!({ "error": error, "status": status }),
            };
        }
    };

    // Check if proxy is active
    if proxy.status != crate::mcp_proxies::types::McpProxyStatus::Active {
        channel_warn!(config_id, "MCP proxy '{}' is disabled", proxy.name);
        let error_body = serde_json::json!({
            "error": format!("MCP proxy '{}' is disabled", proxy.name),
            "status": 503,
        });
        return ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body: error_body,
        };
    }

    // Parse MCP request from body
    let mcp_request = match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
        Ok(req) => req,
        Err(e) => {
            channel_warn!(config_id, "Failed to parse MCP request: {}", e);
            let error_body = serde_json::json!({
                "error": format!("Invalid MCP request: {}", e),
                "status": 400,
            });
            return ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: error_body,
            };
        }
    };

    channel_info!(config_id, "📨 Handling MCP request via proxy '{}' (ID: {})", proxy.name, proxy.id);

    // Get policy manager for circuit breaker support
    let policy_manager = GLOBAL_POLICY_MANAGER.get();

    let audit_facts = crate::audit::request_events::RequestFacts {
        surface_id: &surface.surface_id,
        channel_name: &surface.name,
        trace_id,
        via_fabric: true,
    };
    let destination = crate::proxy::credential_destination::verdict(
        surface
            .target_auth()
            .is_some(),
        false,
        crate::proxy::credential_destination::Destination::ProxyCall {
            proxy: &proxy,
            call: crate::proxy::credential_destination::ProxyCall::Legacy(&mcp_request),
        },
    )
    .await;
    if destination == crate::mcp_proxies::handlers::ToolCallDestination::OutsideBase {
        crate::proxy::credential_destination::refuse_outside_base(&audit_facts, None, surface.target_auth());
        return target_auth_failure_result(crate::proxy::handler::TargetAuthFailure::PathRefused);
    }
    // Resolve target auth header if configured on the channel; a proxy whose catalog cannot be
    // read is refused below, as the proxy refuses it, without resolving the credential.
    let vault = get_delegation_vault_store();
    let target_credential = if let Some(target_auth) = surface
        .target_auth()
        .filter(|_| destination != crate::mcp_proxies::handlers::ToolCallDestination::CatalogUnavailable)
    {
        let secrets_store: Option<Arc<dyn crate::secrets::SecretsStore>> = match message
            .context
            .get("secrets_storage_path")
            .and_then(|v| v.as_str())
        {
            Some(path) => match crate::secrets::FilesystemSecretsStore::new_async(path).await {
                Ok(store) => Some(Arc::new(store) as Arc<dyn crate::secrets::SecretsStore>),
                Err(e) => {
                    channel_warn!(config_id, "Failed to create secrets store for MCP proxy target auth: {}", e);
                    None
                }
            },
            None => {
                channel_warn!(config_id, "No secrets_storage_path in message context for MCP proxy target auth");
                None
            }
        };

        let providers = get_credential_provider_store();
        let context = crate::proxy::handler::TargetAuthContext::of_surface(
            surface,
            secrets_store.as_ref(),
            providers.as_ref(),
            vault.as_ref(),
        )
        .for_mcp_proxy(Some(&proxy.base_url));
        match crate::proxy::handler::resolve_target_credential(
            target_auth,
            &context,
            &surface.name,
            crate::proxy::handler::CallerAssertion::for_forwarded_request(method, path, source_auth_failed),
        )
        .await
        {
            Ok(credential) => credential,
            Err(e) => {
                channel_error!(config_id, "Failed to resolve target auth for MCP proxy: {}", e);
                crate::proxy::handler::record_target_auth_failure(&audit_facts, None, target_auth, &e);
                match target_auth.fallback {
                    crate::config::TargetAuthFallback::Reject => {
                        return target_auth_failure_result(e.failure());
                    }
                    crate::config::TargetAuthFallback::Passthrough => {
                        channel_warn!(
                            config_id,
                            "Target auth failed but passthrough enabled, continuing without credentials"
                        );
                        None
                    }
                }
            }
        }
    } else {
        None
    };

    let (target_auth_header, issued) =
        target_credential.map_or((None, None), |credential| (Some(credential.header), credential.issued));
    let sent_token =
        crate::proxy::handler::SentServiceToken::of(vault.as_deref(), issued.as_ref(), &surface.surface_id);
    // The proxy has to be able to serve the request before it is charged: its
    // spec and base URL, the method and the tool must be known.
    let prepared =
        crate::mcp_proxies::handlers::prepare_mcp_request(&proxy, mcp_request.clone(), target_auth_header, config_id)
            .await;

    // Every refusal that does not depend on payment has been made: the rate
    // limit, the proxy itself, its target authentication and an open circuit
    // breaker.
    let executed = match prepared {
        Ok(prepared) => {
            if let Some(breaker) = crate::mcp_proxies::handlers::surface_circuit_breaker(surface, policy_manager).await
                && let Some(retry_after) = breaker.refusing_for().await
            {
                channel_error!(
                    config_id,
                    "Circuit breaker is open for MCP proxy '{}', retry after {:?}",
                    proxy.name,
                    retry_after
                );
                Err(format!("Circuit breaker open, retry after {:?}", retry_after).into())
            } else {
                let admitted = match payment.admit().await {
                    Ok(admitted) => admitted,
                    Err(refusal) => return *refusal,
                };
                match payment
                    .charge(&admitted)
                    .await
                {
                    ControlFlow::Continue(receipt) => {
                        *gate_receipt = receipt.map(|receipt| (receipt, surface.channel_protocol()))
                    }
                    ControlFlow::Break(answer) => return axum_response_to_forward_result(answer.into_response()).await,
                }
                payment
                    .dispatched(
                        gate_receipt
                            .as_ref()
                            .map(|(receipt, _)| receipt),
                    )
                    .await;
                // Use execute_mcp_request to apply all surface policies
                // This ensures MCP channels have feature parity with A2A (timeout, retry, circuit breaker, mirroring)
                let progress = crate::mcp_proxies::handlers::TransitCallProgress::default();
                let executed = crate::mcp_proxies::handlers::execute_mcp_request(
                    &proxy,
                    prepared,
                    surface,
                    policy_manager,
                    &surface.name,
                    sent_token.as_ref(),
                    &crate::proxy::credential_delegation::sender_delegated_meta_fields(&message.message_body),
                    Some(&progress),
                    &admitted,
                )
                .await;
                let receipt = gate_receipt
                    .as_ref()
                    .map(|(receipt, _)| receipt);
                if let Err(error) = &executed {
                    crate::proxy::handler::settle_owned_refusal(
                        crate::mcp_proxies::handlers::is_circuit_open_error(error),
                        &progress,
                        receipt,
                        &admitted,
                    );
                }
                executed
            }
        }
        Err(error) => Err(error),
    };
    match executed {
        Ok(mcp_response) => {
            let mcp_response = tools_list_gate.apply_value(mcp_response);
            if let Some(policy) = response_policy
                && let Some(denied) =
                    crate::proxy::response_policy::mcp_proxy_refusal(&mcp_response, mcp_request.get("id"), |response| {
                        policy.check(response)
                    })
                    .await
            {
                RefusedExchange {
                    surface_id: surface
                        .config_id()
                        .unwrap_or(channel_id),
                    capture_channel: &surface.name,
                    source: message
                        .from_did
                        .as_deref()
                        .unwrap_or("unknown"),
                    destination: &format!("proxy://{proxy_id}"),
                    caller_identity: caller_identity.as_deref(),
                    request: &mcp_request,
                    request_bytes,
                    latency_ms: start_time
                        .elapsed()
                        .as_millis() as u64,
                }
                .record(&denied)
                .await;
                return ProcessingResult::RequiresResponse {
                    response_type: MessageType::ForwardResponse.to_string(),
                    response_body: serde_json::json!({
                        "status": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body": denied.to_string(),
                    }),
                };
            }

            // Broadcast payload capture for successful MCP proxy request
            if let (Some(ws_state), Some(metrics_store)) = (GLOBAL_WS_STATE.get(), GLOBAL_METRICS_STORE.get()) {
                let config_id = surface
                    .config_id()
                    .unwrap_or("unknown");
                crate::observability::payload_capture::broadcast_payload_capture_async(
                    &Some(ws_state.clone()),
                    &Some(metrics_store.clone()),
                    &surface.name,
                    config_id,
                    &mcp_request,
                    Some(mcp_response.clone()),
                    "success", // MCP protocol doesn't have A2A extension validation
                    None,
                )
                .await;
            }

            // Trust Recorder — writes TrAdmin records to configured TRs on the
            // fabric MCP-proxy response leg. This path short-circuits before the
            // generic recorder seam in `process_forward_request`, so run it here.
            // Fire-and-forget; never blocks the response.
            spawn_mcp_proxy_trust_recorder(surface, &mcp_response).await;

            // Record success metrics with latency
            let latency_ms = start_time
                .elapsed()
                .as_millis() as u64;

            // Convert MCP response to JSON string for metrics and ForwardResponse
            let response_body = match serde_json::to_string(&mcp_response) {
                Ok(json_str) => json_str,
                Err(e) => {
                    channel_warn!(config_id, "Failed to serialize MCP response: {}", e);
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-32603,\"message\":\"Failed to serialize response: {}\"}}}}",
                        e
                    )
                }
            };

            // Calculate response bytes from serialized response
            let response_bytes = response_body.len() as u64;

            if let Some(metrics_store) = GLOBAL_METRICS_STORE.get() {
                let source = message
                    .from_did
                    .as_deref()
                    .unwrap_or("unknown")
                    .to_string();
                let dest = format!("proxy://{}", proxy_id);

                // Record request metrics (GW1 -> GW2 -> MCP Proxy)
                metrics_store
                    .record_connection_with_bytes(
                        surface
                            .config_id()
                            .map(str::to_string)
                            .unwrap_or_else(|| channel_id.to_string()),
                        source.clone(),
                        dest.clone(),
                        crate::metrics::ConnectionStatus::Success,
                        Some(latency_ms),
                        caller_identity.clone(),
                        crate::metrics::ConnectionDirection::Request,
                        uuid::Uuid::new_v4().to_string(),
                        request_bytes,
                        0, // No bytes received in request direction
                        None,
                        None,
                        latency_ms,
                    )
                    .await;

                // Record response metrics (MCP Proxy -> GW2 -> GW1)
                metrics_store
                    .record_connection_with_bytes(
                        surface
                            .config_id()
                            .map(str::to_string)
                            .unwrap_or_else(|| channel_id.to_string()),
                        dest,
                        source,
                        crate::metrics::ConnectionStatus::Success,
                        Some(latency_ms),
                        None, // No agent identity for MCP responses
                        crate::metrics::ConnectionDirection::Response,
                        uuid::Uuid::new_v4().to_string(),
                        0, // No bytes sent in response direction
                        response_bytes,
                        None,
                        None,
                        latency_ms,
                    )
                    .await;

                // Ensure task is registered before tracking bytes
                let tracked_task_id = ensure_task_registered(surface).await;

                // Track connection and bytes in TaskMonitor
                if let (Some(task_monitor), Some(task_id)) = (GLOBAL_TASK_MONITOR.get(), tracked_task_id.as_deref()) {
                    task_monitor
                        .increment_connections(task_id)
                        .await;
                    task_monitor
                        .record_bytes(task_id, request_bytes, response_bytes)
                        .await;
                    task_monitor
                        .decrement_active_connections(task_id)
                        .await;
                }
            }

            let response_headers: std::collections::HashMap<String, String> =
                std::collections::HashMap::from([("Content-Type".to_string(), "application/json".to_string())]);

            channel_info!(config_id, "✓ MCP proxy request succeeded");

            let response_body_json = serde_json::json!({
                "status": 200,
                "headers": response_headers,
                "body": response_body,
            });

            ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: response_body_json,
            }
        }
        Err(crate::mcp_proxies::handlers::McpProxyCallError::OutsideTargetBase) => {
            crate::proxy::credential_destination::refuse_outside_base(&audit_facts, None, surface.target_auth());
            target_auth_failure_result(crate::proxy::handler::TargetAuthFailure::PathRefused)
        }
        Err(crate::mcp_proxies::handlers::McpProxyCallError::Failed(error_msg)) => {
            let config_id = surface
                .config_id()
                .unwrap_or("unknown");
            channel_warn!(config_id, "❌ MCP proxy request failed: {}", error_msg);

            // Broadcast payload capture for failed MCP proxy request
            if let (Some(ws_state), Some(metrics_store)) = (GLOBAL_WS_STATE.get(), GLOBAL_METRICS_STORE.get()) {
                crate::observability::payload_capture::broadcast_payload_capture_async(
                    &Some(ws_state.clone()),
                    &Some(metrics_store.clone()),
                    &surface.name,
                    config_id,
                    &mcp_request,
                    None,
                    "mcp_error", // Custom status for MCP errors
                    Some(format!("MCP Proxy Error: {}", error_msg)),
                )
                .await;
            }

            // Record failure metrics with latency
            let latency_ms = start_time
                .elapsed()
                .as_millis() as u64;
            if let Some(metrics_store) = GLOBAL_METRICS_STORE.get() {
                let source = message
                    .from_did
                    .as_deref()
                    .unwrap_or("unknown")
                    .to_string();
                let dest = format!("proxy://{}", proxy_id);

                // Error response bytes (approximate from error message)
                let error_response_bytes = error_msg.len() as u64 + 100; // JSON-RPC error wrapper overhead

                // Record request metrics (GW1 -> GW2 -> MCP Proxy)
                metrics_store
                    .record_connection_with_bytes(
                        surface
                            .config_id()
                            .map(str::to_string)
                            .unwrap_or_else(|| channel_id.to_string()),
                        source.clone(),
                        dest.clone(),
                        crate::metrics::ConnectionStatus::Failed,
                        Some(latency_ms),
                        caller_identity.clone(),
                        crate::metrics::ConnectionDirection::Request,
                        uuid::Uuid::new_v4().to_string(),
                        request_bytes,
                        0, // No bytes received in request direction
                        None,
                        None,
                        latency_ms,
                    )
                    .await;

                // Record response metrics (MCP Proxy -> GW2 -> GW1)
                metrics_store
                    .record_connection_with_bytes(
                        surface
                            .config_id()
                            .map(str::to_string)
                            .unwrap_or_else(|| channel_id.to_string()),
                        dest,
                        source,
                        crate::metrics::ConnectionStatus::Failed,
                        Some(latency_ms),
                        None, // No identity for failed requests
                        crate::metrics::ConnectionDirection::Response,
                        uuid::Uuid::new_v4().to_string(),
                        0, // No bytes sent in response direction
                        error_response_bytes,
                        None,
                        None,
                        latency_ms,
                    )
                    .await;

                // Ensure task is registered before tracking bytes
                let tracked_task_id = ensure_task_registered(surface).await;

                // Track connection and bytes in TaskMonitor
                if let (Some(task_monitor), Some(task_id)) = (GLOBAL_TASK_MONITOR.get(), tracked_task_id.as_deref()) {
                    task_monitor
                        .increment_connections(task_id)
                        .await;
                    task_monitor
                        .record_bytes(task_id, request_bytes, error_response_bytes)
                        .await;
                    task_monitor
                        .decrement_active_connections(task_id)
                        .await;
                }
            }

            // Create a proper MCP JSON-RPC error response
            let request_id = mcp_request
                .get("id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let mcp_error_response = serde_json::json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32603,
                    "message": error_msg
                }
            });

            let error_response_body = match serde_json::to_string(&mcp_error_response) {
                Ok(json_str) => json_str,
                Err(e) => {
                    channel_warn!(config_id, "Failed to serialize MCP error response: {}", e);
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32603,\"message\":\"{}\" }}}}",
                        request_id,
                        error_msg.replace('"', "\\\"")
                    )
                }
            };

            let response_headers: std::collections::HashMap<String, String> =
                std::collections::HashMap::from([("Content-Type".to_string(), "application/json".to_string())]);

            // Return as HTTP 200 with MCP error in body (JSON-RPC errors are application-level, not HTTP-level)
            let error_body = serde_json::json!({
                "status": 200,
                "headers": response_headers,
                "body": error_response_body,
            });

            ProcessingResult::RequiresResponse {
                response_type: MessageType::ForwardResponse.to_string(),
                response_body: error_body,
            }
        }
    }
}

/// Error a peer's x402 verify-request or settle-request is refused with: this gateway takes
/// payment only through agent-pay and is not an x402 facilitator.
const FACILITATOR_DISABLED: &str = "facilitator_disabled";

/// Refuse a peer's x402 verify-request without verifying the payment.
fn refuse_x402_verify_request(message: &ReceivedMessage) -> ProcessingResult {
    warn!(from = ?message.from_did, "Refusing x402 verify-request: this gateway is not an x402 facilitator");
    ProcessingResult::RequiresResponse {
        response_type: MessageType::X402VerifyResponse.to_string(),
        response_body: serde_json::json!({"valid": false, "error": FACILITATOR_DISABLED}),
    }
}

/// Refuse a peer's x402 settle-request without settling or recording it. A deferred-settlement
/// record (`action: "record"`) is fire-and-forget, so it gets no reply.
fn refuse_x402_settle_request(message: &ReceivedMessage) -> ProcessingResult {
    warn!(from = ?message.from_did, "Refusing x402 settle-request: this gateway is not an x402 facilitator");
    if message
        .message_body
        .get("action")
        .and_then(|v| v.as_str())
        == Some("record")
    {
        return ProcessingResult::ProcessedNoResponse;
    }
    ProcessingResult::RequiresResponse {
        response_type: MessageType::X402SettleResponse.to_string(),
        response_body: serde_json::json!({"settled": false, "error": FACILITATOR_DISABLED}),
    }
}

/// This gateway sends no x402 verify-request, so a verify-response answers
/// nothing it asked and is dropped without touching the transaction store.
fn ignore_x402_verify_response(message: &ReceivedMessage) -> ProcessingResult {
    debug!(from = ?message.from_did, "Ignoring x402 verify-response: this gateway sends no verify-request");
    ProcessingResult::ProcessedNoResponse
}

/// This gateway sends no x402 settle-request, so a settle-response answers
/// nothing it asked and is dropped without touching the transaction store.
fn ignore_x402_settle_response(message: &ReceivedMessage) -> ProcessingResult {
    debug!(from = ?message.from_did, "Ignoring x402 settle-response: this gateway sends no settle-request");
    ProcessingResult::ProcessedNoResponse
}

/// Process x402 settlement-complete message
/// Received when a remote gateway has completed settlement (GW2 → GW1 sync)
#[instrument(skip(message), fields(message_id = %message.id))]
async fn process_x402_settlement_complete(message: &ReceivedMessage) -> ProcessingResult {
    info!("📥 Processing x402 settlement-complete");

    let Some(txn_store) = get_transaction_store() else {
        warn!("Transaction store not available - cannot update settlement completion");
        return ProcessingResult::ProcessedNoResponse;
    };
    let gateways = match message_gateway_store(message).await {
        Ok(gateways) => gateways,
        Err(e) => {
            warn!("Ignoring settlement-complete: {}", e);
            return ProcessingResult::ProcessedNoResponse;
        }
    };
    if let Err(reason) = apply_settlement_complete(message, &txn_store, &gateways).await {
        warn!("Ignoring settlement-complete from {:?}: {}", message.from_did, reason);
    }

    ProcessingResult::ProcessedNoResponse
}

/// Complete the named transaction's settlement, but only when the message comes
/// from the active peer gateway recorded as that transaction's facilitator,
/// explicitly reports `completed`, and the settlement is still in progress.
async fn apply_settlement_complete(
    message: &ReceivedMessage,
    txn_store: &crate::x402::TransactionStore,
    gateways: &crate::gateways::FileSystemGatewayStore,
) -> Result<(), String> {
    let body = &message.message_body;
    let correlation_id = body
        .get("correlation_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&message.didcomm_message_id);
    if body
        .get("status")
        .and_then(|v| v.as_str())
        != Some("completed")
    {
        return Err(format!("transaction {correlation_id:?} is not reported as completed"));
    }
    let from_did = message
        .from_did
        .as_deref()
        .ok_or("the message has no sender DID")?;
    let transaction = txn_store
        .get(correlation_id)
        .await
        .ok_or_else(|| format!("no transaction {correlation_id:?}"))?;
    let facilitator = transaction
        .verification
        .facilitator_gateway_id
        .as_deref()
        .ok_or_else(|| format!("transaction {correlation_id:?} has no facilitator gateway"))?;
    let sender = gateways
        .get_by_did(from_did)
        .await
        .map_err(|e| format!("gateway lookup failed: {e}"))?;
    if !sender.is_some_and(|gateway| gateway.is_active() && gateway.id == facilitator) {
        return Err(format!("the sender is not the active facilitator gateway of transaction {correlation_id:?}"));
    }

    let tx_hash = body
        .get("tx_hash")
        .and_then(|v| v.as_str())
        .filter(|tx_hash| !tx_hash.is_empty())
        .map(str::to_string);
    txn_store
        .complete_settlement(correlation_id, tx_hash)
        .await?;
    info!("✅ Marked settlement as complete for: {}", correlation_id);
    Ok(())
}

#[cfg(test)]
mod credential_tenancy_tests;

#[cfg(test)]
mod mcp_receive_tests;

#[cfg(test)]
mod fabric_transit_tests;

#[cfg(test)]
mod fabric_card_fetch_tests;

#[cfg(test)]
mod fabric_caller_key_tests;

#[cfg(test)]
mod variant_routing_tests;

#[cfg(test)]
mod target_grant_tests;

#[cfg(test)]
mod fabric_partner_grant_tests;

#[cfg(test)]
mod settlement_complete_tests;

#[cfg(test)]
mod fabric_response_auth_tests;

#[cfg(test)]
mod fabric_caller_input_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateways::connection_points::messages::{MessageMetadata, ReceivedMessage};
    use axum::body::Body;
    use axum::http::{Response, StatusCode};

    fn api_key_method() -> crate::source_auth::SourceAuthConfig {
        serde_json::from_value(serde_json::json!({
            "type": "api_key", "secret_id": "caller-key",
            "extraction": {"source": "http_header", "field": "X-API-Key"}
        }))
        .unwrap()
    }

    fn presentation_message(message_id: &str) -> ReceivedMessage {
        ReceivedMessage::new(
            "cp-1".to_string(),
            "gw-1".to_string(),
            "https://didcomm.org/basicmessage/2.0/message".to_string(),
            message_id.to_string(),
            None,
            Some("did:peer:sender".to_string()),
            Vec::new(),
            None,
            None,
            serde_json::json!({}),
            MessageMetadata {
                encrypted: true,
                authenticated: true,
                from_key: None,
                extra: serde_json::json!({}),
            },
        )
    }

    fn presentation_surface(protocol: &str) -> crate::config::agent_surface::AgentSurface {
        serde_json::from_value(serde_json::json!({
            "name": "a-party",
            "access_point": { "listen_address": "http://localhost:8700", "route": "/agents/a", "protocol": protocol },
            "target": { "endpoint": "http://localhost:9000" }
        }))
        .expect("surface JSON")
    }

    fn payment_for<'a>(
        message: &'a ReceivedMessage,
        surface: &'a crate::config::agent_surface::AgentSurface,
        presented: &'a crate::identity::ssi::vp_replay::Presented,
        redeliverable: bool,
    ) -> FabricPayment<'a> {
        FabricPayment {
            message,
            surface,
            intake: None,
            identity: None,
            binding: None,
            presented,
            received_vp: None,
            redeliverable,
            trace_id: None,
            evidence: None,
            received_at: std::time::Instant::now(),
            listeners: None,
        }
    }

    /// The status, body text and `Retry-After` header the caller is answered
    /// when the request's presentations are not admitted.
    async fn refused_admission(payment: &FabricPayment<'_>) -> (u64, String, Option<String>) {
        let Err(refused) = payment.admit().await else {
            panic!("the presentation was admitted");
        };
        match *refused {
            ProcessingResult::RequiresResponse { response_body, .. } => (
                response_body["status"]
                    .as_u64()
                    .expect("a status"),
                response_body["body"]
                    .as_str()
                    .expect("a body")
                    .to_string(),
                response_body["headers"]["retry-after"]
                    .as_str()
                    .map(str::to_string),
            ),
            _ => panic!("expected an answer to the request"),
        }
    }

    fn received_vp_record() -> crate::delegation_vault::audit::DelegationAuditEvent {
        crate::delegation_vault::audit::vp_injected_event(crate::delegation_vault::audit::VpInjection {
            agent_did: Some("did:example:holder"),
            user_hash: None,
            surface_id: Some("a-party"),
            channel_name: "a-party",
            target_endpoint: "http://localhost:9000",
            protocol: "a2a",
            mcp_tool_name: None,
            vp_jwt: "received.presentation.jwt",
            trace_id: None,
            detail: "request_path_fabric_received".to_string(),
            caller: None,
            via_fabric: true,
        })
    }

    fn received_vp_records(events: &[crate::delegation_vault::audit::DelegationAuditEvent]) -> usize {
        events
            .iter()
            .filter(|event| {
                matches!(event.event, crate::delegation_vault::audit::DelegationAuditAction::VpInjected)
                    && event.detail.as_deref() == Some("request_path_fabric_received")
            })
            .count()
    }

    #[tokio::test]
    async fn a_fabric_binding_presentation_is_recorded_as_received_only_when_its_request_is_admitted() {
        let message = presentation_message(&format!("received-{}", uuid::Uuid::new_v4()));
        let surface = presentation_surface("a2a");
        let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
        let record = received_vp_record();
        let payment = FabricPayment {
            received_vp: Some(&record),
            ..payment_for(&message, &surface, &presented, false)
        };

        let (first, admitted) = crate::audit::producer::capture(payment.admit()).await;
        assert!(first.is_ok(), "the first use is admitted");
        assert_eq!(received_vp_records(&admitted), 1, "an admitted request records the presentation it received");

        let (replay, refused) = crate::audit::producer::capture(payment.admit()).await;
        assert!(replay.is_err(), "the replayed presentation is refused");
        assert_eq!(received_vp_records(&refused), 0, "a replayed presentation leaves no received record");
    }

    const MCP_PRESENTATION_REFUSED: &str = "Invalid MCP identity presentation";

    #[tokio::test]
    async fn a_fabric_request_whose_presentation_is_not_keyable_is_refused_with_a_422() {
        for (protocol, text) in
            [("a2a", crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED), ("mcp", MCP_PRESENTATION_REFUSED)]
        {
            let message = presentation_message("didcomm-1");
            let surface = presentation_surface(protocol);
            let presented = crate::identity::ssi::vp_replay::Presented::new("did:example:holder", vec![None]);

            let (status, body, retry_after) =
                refused_admission(&payment_for(&message, &surface, &presented, false)).await;

            assert_eq!(status, 422, "{protocol}");
            assert!(body.contains(text), "{protocol}: {body}");
            assert_eq!(retry_after, None, "{protocol}: a retry does not clear the refusal");
        }
    }

    #[tokio::test]
    async fn a_fabric_request_whose_presentation_was_already_used_is_refused_with_a_422() {
        for (protocol, text) in
            [("a2a", crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED), ("mcp", MCP_PRESENTATION_REFUSED)]
        {
            let message = presentation_message("didcomm-2");
            let surface = presentation_surface(protocol);
            let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
            let payment = payment_for(&message, &surface, &presented, false);

            let first = payment
                .admit()
                .await
                .expect("a first use is admitted");
            assert!(!first.is_empty(), "{protocol}: the admission holds the proof");
            let (status, body, retry_after) = refused_admission(&payment).await;

            assert_eq!(status, 422, "{protocol}");
            assert!(body.contains(text), "{protocol}: {body}");
            assert_eq!(retry_after, None, "{protocol}: a retry does not clear the refusal");
        }
    }

    #[tokio::test]
    async fn a_fabric_request_from_a_holder_over_its_limit_is_refused_with_a_429() {
        let _record = crate::identity::ssi::vp_replay::use_limits_on_this_thread(
            crate::identity::ssi::vp_replay::VpReplayLimits { total: 10, per_caller: 0 },
        );
        for protocol in ["a2a", "mcp"] {
            let message = presentation_message("didcomm-3");
            let surface = presentation_surface(protocol);
            let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");

            let (status, body, retry_after) =
                refused_admission(&payment_for(&message, &surface, &presented, false)).await;

            assert_eq!(status, 429, "{protocol}");
            assert!(body.contains("Too many agent presentations"), "{protocol}: {body}");
            assert_eq!(
                retry_after,
                Some(crate::identity::ssi::vp_replay::BUCKET_WINDOW_SECS.to_string()),
                "{protocol}: the caller's window"
            );
        }
    }

    #[tokio::test]
    async fn a_fabric_request_the_replay_record_cannot_take_is_refused_with_a_503() {
        for (reason, protocol) in [("full", "a2a"), ("full", "mcp"), ("closed", "a2a"), ("closed", "mcp")] {
            let _record = (reason == "full").then(|| {
                crate::identity::ssi::vp_replay::use_limits_on_this_thread(
                    crate::identity::ssi::vp_replay::VpReplayLimits { total: 0, per_caller: 10 },
                )
            });
            let _store = (reason == "closed").then(|| crate::storage::single_use::use_on_this_thread(None));
            let message = presentation_message("didcomm-4");
            let surface = presentation_surface(protocol);
            let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");

            let (status, body, retry_after) =
                refused_admission(&payment_for(&message, &surface, &presented, false)).await;

            assert_eq!(status, 503, "{reason} {protocol}");
            assert!(body.contains("Agent presentations cannot be recorded"), "{reason} {protocol}: {body}");
            let expected_retry_after = if reason == "full" {
                crate::identity::ssi::vp_replay::RECORD_SECS
            } else {
                crate::identity::ssi::vp_replay::UNAVAILABLE_RETRY_SECS
            };
            assert_eq!(retry_after, Some(expected_retry_after.to_string()), "{reason} {protocol}");
        }
    }

    #[tokio::test]
    async fn an_unanswered_fabric_request_is_admitted_again_on_redelivery_and_an_answered_one_is_refused() {
        use crate::gateways::connection_points::envelope_replay;
        let mut message = presentation_message(&format!("redelivered-{}", uuid::Uuid::new_v4()));
        envelope_replay::stamp_dispatch(&mut message);
        let surface = presentation_surface("a2a");
        let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
        let payment = payment_for(&message, &surface, &presented, true);

        payment
            .admit()
            .await
            .expect("the first delivery is admitted");
        envelope_replay::forget_unanswered(&message);
        payment
            .admit()
            .await
            .expect("the redelivery of an unanswered message with the same presentation is admitted");
        envelope_replay::answered(&message);
        let (status, body, _) = refused_admission(&payment).await;

        assert_eq!(status, 422);
        assert!(body.contains(crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED), "{body}");
    }

    #[tokio::test]
    async fn a_request_dispatched_toward_its_target_keeps_its_presentation_when_it_goes_unanswered() {
        use crate::gateways::connection_points::envelope_replay;
        let message = presentation_message(&format!("dispatched-{}", uuid::Uuid::new_v4()));
        let surface = presentation_surface("a2a");
        let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
        let payment = payment_for(&message, &surface, &presented, true);

        payment
            .admit()
            .await
            .expect("the first delivery is admitted");
        payment.dispatched(None).await;
        envelope_replay::forget_unanswered(&message);
        let (status, body, _) = refused_admission(&payment).await;

        assert_eq!(status, 422, "the redelivery of a dispatched request reuses its presentation");
        assert!(body.contains(crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED), "{body}");
    }

    #[tokio::test]
    async fn a_presentation_carried_by_a_second_fabric_request_with_another_message_id_is_refused_with_a_422() {
        for (protocol, text) in
            [("a2a", crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED), ("mcp", MCP_PRESENTATION_REFUSED)]
        {
            let first = presentation_message(&format!("first-{}", uuid::Uuid::new_v4()));
            let second = presentation_message(&format!("second-{}", uuid::Uuid::new_v4()));
            let surface = presentation_surface(protocol);
            let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");

            payment_for(&first, &surface, &presented, false)
                .admit()
                .await
                .expect("the first request is admitted");
            let (status, body, _) = refused_admission(&payment_for(&second, &surface, &presented, false)).await;

            assert_eq!(status, 422, "{protocol}");
            assert!(body.contains(text), "{protocol}: {body}");
        }
    }

    #[tokio::test]
    async fn a_second_fabric_request_with_another_message_id_and_another_presentation_is_admitted() {
        let first = presentation_message(&format!("first-{}", uuid::Uuid::new_v4()));
        let second = presentation_message(&format!("second-{}", uuid::Uuid::new_v4()));
        let surface = presentation_surface("a2a");
        let first_presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
        let second_presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");

        payment_for(&first, &surface, &first_presented, false)
            .admit()
            .await
            .expect("the first request is admitted");
        let admitted = payment_for(&second, &surface, &second_presented, false)
            .admit()
            .await
            .expect("a different presentation in a second request is admitted");

        assert!(!admitted.is_empty(), "the admission holds the proof");
    }

    #[tokio::test]
    async fn an_unstamped_dispatch_never_releases_a_held_admission() {
        use crate::gateways::connection_points::envelope_replay;
        let message = presentation_message(&format!("unstamped-{}", uuid::Uuid::new_v4()));
        let surface = presentation_surface("a2a");
        let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
        let payment = payment_for(&message, &surface, &presented, true);

        payment
            .admit()
            .await
            .expect("the first delivery is admitted");
        envelope_replay::forget_unanswered(&message);
        let (status, body, _) = refused_admission(&payment).await;

        assert_eq!(status, 422, "a dispatch that was never stamped cannot give another's presentation back");
        assert!(body.contains(crate::protocols::extensions::PRESENTATION_RECEIVER_REFUSED), "{body}");
    }

    #[tokio::test]
    async fn a_request_a_stream_carried_is_not_released_when_it_goes_unanswered() {
        use crate::gateways::connection_points::envelope_replay;
        let message = presentation_message(&format!("streamed-{}", uuid::Uuid::new_v4()));
        let surface = presentation_surface("a2a");
        let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
        let payment = payment_for(&message, &surface, &presented, false);

        payment
            .admit()
            .await
            .expect("the first delivery is admitted");
        envelope_replay::forget_unanswered(&message);
        let (status, _, _) = refused_admission(&payment).await;

        assert_eq!(status, 422, "a framed stream is never redelivered, so nothing holds its admission");
    }

    /// The agent-pay intake of an MCP tool call on `surface` carrying `headers`.
    fn tool_call_intake(
        surface: &crate::config::agent_surface::AgentSurface,
        headers: &axum::http::HeaderMap,
    ) -> crate::proxy::handler::agent_pay_gate::Intake {
        let body = bytes::Bytes::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "t", "arguments": {}}})
                .to_string(),
        );
        crate::proxy::handler::agent_pay_gate::Intake::read(
            surface,
            crate::proxy::handler::agent_pay_gate::Inbound {
                method: "POST",
                path_and_query: "/mcp",
                variant: None,
                headers,
                body: &body,
                mcp_context: None,
                signature_header: "PAYMENT-SIGNATURE",
            },
        )
        .expect("an agent_pay surface")
    }

    #[tokio::test]
    async fn a_fabric_charge_that_takes_no_money_gives_the_presentation_back() {
        use crate::proxy::handler::agent_pay_gate::{install_test_transport, tests::MockGate, tests::mcp_surface};
        install_test_transport(
            "fabric-refused-charge-gate",
            MockGate::answering(429, &[("retry-after", "9")], serde_json::json!({"error": "rate_limited"})),
        );
        let surface = mcp_surface("fabric-refused-charge-gate", serde_json::json!({"require_all": true}));
        let intake = tool_call_intake(&surface, &axum::http::HeaderMap::new());
        let message = presentation_message(&format!("refused-charge-{}", uuid::Uuid::new_v4()));
        let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
        let payment = FabricPayment {
            intake: Some(&intake),
            ..payment_for(&message, &surface, &presented, false)
        };

        let admitted = payment
            .admit()
            .await
            .expect("the first use is admitted");
        let ControlFlow::Break(answer) = payment
            .charge(&admitted)
            .await
        else {
            panic!("the gate's refusal is answered");
        };

        assert_eq!(answer.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert!(payment.admit().await.is_ok(), "a charge that took no money gives the presentation back");
    }

    #[tokio::test]
    async fn a_paid_fabric_request_gives_its_presentation_back_only_when_given_back() {
        use crate::proxy::handler::agent_pay_gate::{install_test_transport, tests::MockGate, tests::mcp_surface};
        install_test_transport(
            "fabric-paid-give-back-gate",
            MockGate::answering(200, &[("Payment-Receipt", "fabric-held-receipt")], serde_json::json!({})),
        );
        let surface = mcp_surface("fabric-paid-give-back-gate", serde_json::json!({"require_all": true}));
        for given_back in [true, false] {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                "payment-signature",
                axum::http::HeaderValue::from_str(&format!("proof-{}", uuid::Uuid::new_v4())).unwrap(),
            );
            let intake = tool_call_intake(&surface, &headers);
            let message = presentation_message(&format!("paid-{}", uuid::Uuid::new_v4()));
            let presented = crate::identity::ssi::vp_replay::fresh_presented("did:example:holder");
            let payment = FabricPayment {
                intake: Some(&intake),
                ..payment_for(&message, &surface, &presented, false)
            };
            let admitted = payment
                .admit()
                .await
                .expect("the first use is admitted");
            let ControlFlow::Continue(Some(receipt)) = payment
                .charge(&admitted)
                .await
            else {
                panic!("the request is paid for");
            };
            receipt.commit().await;

            if given_back {
                crate::proxy::handler::give_back(Some(&receipt), &admitted);
            }

            assert_eq!(
                payment.admit().await.is_ok(),
                given_back,
                "given back: {given_back}: only a request that never reached its Target gives its presentation back"
            );
        }
    }

    #[test]
    fn only_a_presented_unambiguous_header_credential_is_named_as_refused() {
        let method = api_key_method();
        let mut presented = axum::http::HeaderMap::new();
        presented.insert("x-api-key", axum::http::HeaderValue::from_static("wrong"));

        assert_eq!(refused_credential_header(&method, false, &presented), Some("X-API-Key"));
        assert_eq!(refused_credential_header(&method, true, &presented), None, "ambiguous credentials");
        assert_eq!(
            refused_credential_header(&method, false, &axum::http::HeaderMap::new()),
            None,
            "a missing credential"
        );
    }

    #[test]
    fn a_caller_refusal_is_marked_in_the_envelope_and_never_in_the_body() {
        let refusal = || ProcessingResult::RequiresResponse {
            response_type: MessageType::ForwardResponse.to_string(),
            response_body: serde_json::json!({"status": 401, "headers": {}, "body": "{\"detail\":\"refused\"}"}),
        };
        let ProcessingResult::RequiresResponse { response_body, .. } =
            with_caller_refusal(refusal(), Some("X-API-Key"))
        else {
            panic!("expected RequiresResponse");
        };
        assert_eq!(response_body["caller_refusal"], serde_json::json!({"credential_header": "x-api-key"}));
        assert_eq!(response_body["body"], "{\"detail\":\"refused\"}");

        let ProcessingResult::RequiresResponse { response_body, .. } = with_caller_refusal(refusal(), None) else {
            panic!("expected RequiresResponse");
        };
        assert!(
            response_body
                .get("caller_refusal")
                .is_none(),
            "{response_body}"
        );
    }

    #[test]
    fn only_a_refused_bearer_token_names_its_header_as_the_refused_credential() {
        use crate::protocols::protected_resource::ResourceTokenError;
        for (error, expected) in [
            (ResourceTokenError::Invalid, Some("authorization")),
            (ResourceTokenError::Missing, None),
            (ResourceTokenError::InsufficientScope, None),
            (ResourceTokenError::Unavailable, None),
        ] {
            assert_eq!(refused_bearer_header(error), expected, "{error:?}");
        }
    }

    #[test]
    fn a_gateway_info_query_is_answered_with_null_info() {
        let message = make_handshake_msg(MessageType::GatewayInfo.as_str(), None, serde_json::json!({}));
        match process_gateway_info(&message) {
            ProcessingResult::RequiresResponse { response_type, response_body } => {
                assert_eq!(response_type, MessageType::GatewayInfoResponse.to_string());
                assert_eq!(response_body, serde_json::json!({"info": null}));
            }
            other => panic!("expected RequiresResponse, got {other:?}"),
        }
    }

    #[test]
    fn a_manifest_query_is_answered_with_a_null_manifest() {
        let message =
            make_handshake_msg(MessageType::GetManifest.as_str(), None, serde_json::json!({"channel_id": "s1"}));
        match process_get_manifest(&message) {
            ProcessingResult::RequiresResponse { response_type, response_body } => {
                assert_eq!(response_type, MessageType::GetManifestResponse.to_string());
                assert_eq!(response_body, serde_json::json!({"manifest": null}));
            }
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[test]
    fn a_payment_case_status_query_is_answered_with_case_not_found() {
        let message =
            make_handshake_msg(MessageType::PaymentCaseStatus.as_str(), None, serde_json::json!({"case_id": "case-1"}));
        match process_payment_case_status(&message) {
            ProcessingResult::RequiresResponse { response_type, response_body } => {
                assert_eq!(response_type, MessageType::PaymentCaseStatusResponse.to_string());
                assert_eq!(response_body, serde_json::json!({"error": "case_not_found"}));
            }
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[test]
    fn a_payment_settlement_request_is_answered_with_unknown() {
        for (request, response) in [
            (MessageType::PaymentSettle, MessageType::PaymentSettleResponse),
            (MessageType::PaymentSettlementStatus, MessageType::PaymentSettlementStatusResponse),
        ] {
            let message = make_handshake_msg(request.as_str(), None, serde_json::json!({"authorization_id": "auth-1"}));
            match process_payment_settlement(&message, response.clone()) {
                ProcessingResult::RequiresResponse { response_type, response_body } => {
                    assert_eq!(response_type, response.to_string());
                    assert_eq!(response_body, serde_json::json!({"authorization_id": "auth-1", "status": "unknown"}));
                }
                other => panic!("expected a response, got {other:?}"),
            }
        }
    }

    /// Run `f` under a policy-decision collector and return what it recorded.
    async fn collect_policy_decisions<T>(
        f: impl FnOnce() -> T
    ) -> (T, Vec<crate::observability::policy_audit::PolicyDecisionSummary>) {
        use crate::observability::policy_audit::POLICY_DECISION_COLLECTOR;
        let collector = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let out = POLICY_DECISION_COLLECTOR
            .scope(collector.clone(), async { f() })
            .await;
        let decisions = collector
            .lock()
            .unwrap()
            .clone();
        (out, decisions)
    }

    fn forward_response_body(result: &ProcessingResult) -> String {
        match result {
            ProcessingResult::RequiresResponse { response_body, .. } => response_body.to_string(),
            _ => panic!("expected a forward response"),
        }
    }

    fn assert_error_decision(
        decisions: &[crate::observability::policy_audit::PolicyDecisionSummary],
        scope: &str,
        reason: &str,
    ) {
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].scope, scope);
        assert_eq!(decisions[0].decision, "error");
        assert_eq!(
            decisions[0]
                .deny_reason
                .as_deref(),
            Some(reason)
        );
    }

    #[tokio::test]
    async fn fabric_gateway_policy_error_records_error_and_blocks_generically() {
        let (result, decisions) = collect_policy_decisions(|| {
            fabric_gateway_policy_error(crate::observability::PolicyDecisionEvent {
                scope: crate::observability::PolicyScope::Gateway,
                ..Default::default()
            })
        })
        .await;
        assert_error_decision(&decisions, "gateway", "evaluation_error");
        assert!(matches!(result, ForwardRefusal::GatewayPolicyError), "{result:?}");
    }

    #[tokio::test]
    async fn fabric_surface_policy_error_records_error_without_engine_detail() {
        let (result, decisions) = collect_policy_decisions(|| {
            fabric_surface_policy_error(
                crate::observability::PolicyEvaluationError::EvaluationError,
                crate::observability::PolicyDecisionEvent {
                    scope: crate::observability::PolicyScope::Surface,
                    ..Default::default()
                },
            )
        })
        .await;
        assert_error_decision(&decisions, "surface", "evaluation_error");
        assert!(matches!(result, ForwardRefusal::SurfacePolicyError), "{result:?}");
        let response = forward_response_body(
            &result
                .into_forward_response()
                .await,
        );
        assert!(response.contains("Agent trust policy denied the request"));
        assert!(!response.contains("evaluation error"), "no engine detail for the caller: {response}");
    }

    #[tokio::test]
    async fn fabric_surface_policy_error_records_why_the_policy_could_not_run() {
        let (_, decisions) = collect_policy_decisions(|| {
            fabric_surface_policy_error(
                crate::observability::PolicyEvaluationError::PolicyNotCompiled,
                crate::observability::PolicyDecisionEvent {
                    scope: crate::observability::PolicyScope::Surface,
                    ..Default::default()
                },
            )
        })
        .await;
        assert_error_decision(&decisions, "surface", "policy_not_compiled");
    }

    fn manager_with_surface_policy(config_id: &str) -> crate::policies::SurfacePolicyManager {
        let manager = crate::policies::SurfacePolicyManager::new();
        manager
            .load_policy_text(config_id, "package surface.policy\n\ndefault allow := true\n")
            .unwrap();
        manager
    }

    #[test]
    fn appliance_surface_policy_applies_without_surface_opa() {
        let policies = fabric_surface_policies(false, false, true, None, "surf-1", None);
        assert_eq!(policies, FabricSurfacePolicies { global: true, surface: None });
        assert!(policies.any());
    }

    #[test]
    fn appliance_surface_policy_applies_to_public_requests() {
        let manager = manager_with_surface_policy("surf-1");
        let policies = fabric_surface_policies(true, true, true, Some(&manager), "surf-1", None);
        assert_eq!(policies, FabricSurfacePolicies { global: true, surface: None });
    }

    #[test]
    fn nothing_applies_without_surface_opa_or_appliance_policy() {
        assert!(!fabric_surface_policies(false, false, false, None, "surf-1", None).any());
    }

    #[test]
    fn surface_opa_without_policy_manager_cannot_run() {
        assert_eq!(
            fabric_surface_policies(true, false, false, None, "surf-1", None).surface,
            Some(Err(crate::observability::PolicyEvaluationError::NoPolicyManager))
        );
    }

    #[test]
    fn surface_opa_without_compiled_policy_cannot_run() {
        let manager = crate::policies::SurfacePolicyManager::new();
        assert_eq!(
            fabric_surface_policies(true, false, false, Some(&manager), "surf-1", None).surface,
            Some(Err(crate::observability::PolicyEvaluationError::PolicyNotCompiled))
        );
    }

    #[test]
    fn surface_opa_with_compiled_policy_runs() {
        let manager = manager_with_surface_policy("surf-1");
        assert_eq!(fabric_surface_policies(true, false, false, Some(&manager), "surf-1", None).surface, Some(Ok(())));
    }

    #[test]
    fn surface_opa_skips_public_requests() {
        assert_eq!(fabric_surface_policies(true, true, false, None, "surf-1", None).surface, None);
    }

    const GATED_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"message/send"}"#;

    fn gated_surface(surface_opa: bool) -> crate::config::agent_surface::AgentSurface {
        let mut target = serde_json::json!({"endpoint": "a2a-proxy://gated"});
        if surface_opa {
            target["policy"] = serde_json::json!({"policy_definition_id": "gated-policy"});
        }
        serde_json::from_value(serde_json::json!({
            "surface_id": "gated", "name": "gated",
            "access_point": {"listen_address": "https://gateway.example", "route": "/gated", "protocol": "a2a"},
            "target": target
        }))
        .unwrap()
    }

    async fn appliance_surface_policy(rego: &str) -> crate::policies::GlobalPolicyManager {
        use crate::policies::global_policy::tests::{gw_def, store_with};
        use crate::policies::global_policy::{GlobalAssignment, GlobalPolicyAssignments, PLANE_AGENT_SURFACE};
        let manager = crate::policies::GlobalPolicyManager::new();
        manager.set_policy_definition_store(
            store_with(vec![crate::policies::policy_definitions::PolicyDefinition {
                policy_type: crate::policies::policy_definitions::PolicyType::AgentSurface,
                ..gw_def("appliance-surface", rego)
            }])
            .await,
        );
        let mut assignments = GlobalPolicyAssignments::default();
        assignments
            .assignments
            .insert(
                PLANE_AGENT_SURFACE.to_string(),
                vec![GlobalAssignment {
                    policy_id: "appliance-surface".to_string(),
                    monitor_only: false,
                }],
            );
        manager
            .refresh(&assignments)
            .await;
        manager
    }

    /// Drive the Fabric surface-policy gate and return its result with the
    /// policy decisions it recorded.
    async fn gate_fabric_request(
        surface: &crate::config::agent_surface::AgentSurface,
        appliance_policy: Option<&crate::policies::GlobalPolicyManager>,
        surface_policy: Option<&crate::policies::SurfacePolicyManager>,
    ) -> (Result<bytes::Bytes, ProcessingResult>, Vec<crate::delegation_vault::audit::DelegationAuditAction>) {
        let peer_issuers = crate::gateways::types::PeerIssuers {
            attested: None,
            trusted: Vec::new(),
        };
        let (result, events) = crate::audit::producer::capture(Box::pin(enrich_and_evaluate_surface_policies(
            appliance_policy,
            surface_policy,
            surface,
            "gated",
            "gated",
            "POST",
            "/rpc",
            &bytes::Bytes::from_static(GATED_BODY),
            None,
            Some("did:web:peer.example".into()),
            None,
            None,
            crate::surface_context::IdentityVerification::Unverified,
            None,
            None,
            None,
            None,
            None,
            None,
            &peer_issuers,
            None,
            RECEIVING_CONNECTION_POINT_DID,
            &mut Default::default(),
            None,
            &mut None,
        )))
        .await;
        let decisions = events
            .into_iter()
            .map(|event| event.event)
            .filter(|event| {
                matches!(event, crate::delegation_vault::audit::DelegationAuditAction::PolicyDecision { .. })
            })
            .collect();
        let result = match result {
            Ok(bytes) => Ok(bytes),
            Err(refusal) => Err(refusal
                .into_forward_response()
                .await),
        };
        (result, decisions)
    }

    /// Runs the Fabric surface-policy stage on a request without a presentation,
    /// on a surface with no policy, and returns the identity bindings it recorded.
    async fn recorded_identity_bindings(
        surface: &crate::config::agent_surface::AgentSurface,
        method: &str,
        path: &str,
    ) -> Vec<crate::delegation_vault::audit::DelegationAuditAction> {
        let peer_issuers = crate::gateways::types::PeerIssuers {
            attested: None,
            trusted: Vec::new(),
        };
        let body: &'static [u8] = if method == "GET" || method == "HEAD" {
            b""
        } else {
            GATED_BODY
        };
        let (_, events) = crate::audit::producer::capture(Box::pin(enrich_and_evaluate_surface_policies(
            None,
            None,
            surface,
            "gated",
            "gated",
            method,
            path,
            &bytes::Bytes::from_static(body),
            None,
            Some("did:web:peer.example".into()),
            None,
            None,
            crate::surface_context::IdentityVerification::Unverified,
            None,
            None,
            None,
            None,
            None,
            None,
            &peer_issuers,
            None,
            RECEIVING_CONNECTION_POINT_DID,
            &mut Default::default(),
            None,
            &mut None,
        )))
        .await;
        events
            .into_iter()
            .map(|event| event.event)
            .filter(|event| {
                matches!(
                    event,
                    crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingVerified { .. }
                        | crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingFailed { .. }
                )
            })
            .collect()
    }

    fn surface_speaking(protocol: &str) -> crate::config::agent_surface::AgentSurface {
        serde_json::from_value(serde_json::json!({
            "surface_id": "gated", "name": "gated",
            "access_point": {"listen_address": "https://gateway.example", "route": "/gated", "protocol": protocol},
            "target": {"endpoint": "https://agent.example"}
        }))
        .unwrap()
    }

    fn assert_absent(recorded: &[crate::delegation_vault::audit::DelegationAuditAction]) {
        match recorded {
            [crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingFailed { outcome, .. }] => {
                assert_eq!(*outcome, crate::audit::events::IdentityBindingFailure::Absent);
            }
            other => panic!("expected one absent identity binding, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_a2a_request_without_a_presentation_received_over_fabric_is_recorded_as_absent() {
        assert_absent(&recorded_identity_bindings(&surface_speaking("a2a"), "POST", "/rpc").await);
    }

    #[tokio::test]
    async fn an_ap2_request_without_a_presentation_received_over_fabric_is_recorded_as_absent() {
        assert_absent(&recorded_identity_bindings(&surface_speaking("ap2"), "POST", "/rpc").await);
    }

    #[tokio::test]
    async fn an_agent_card_fetch_received_over_fabric_records_no_identity_binding() {
        let recorded =
            recorded_identity_bindings(&surface_speaking("a2a"), "GET", "/.well-known/agent-card.json").await;

        assert!(recorded.is_empty(), "{recorded:?}");
    }

    #[tokio::test]
    async fn an_agent_card_fetch_at_a_configured_card_location_received_over_fabric_records_no_identity_binding() {
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "gated", "name": "gated",
            "access_point": {
                "listen_address": "https://gateway.example", "route": "/gated", "protocol": "a2a",
                "agent_card_path": "/cards/alpha"
            },
            "target": {"endpoint": "https://agent.example"}
        }))
        .unwrap();
        for method in ["GET", "HEAD"] {
            let recorded = recorded_identity_bindings(&surface, method, "/cards/alpha").await;

            assert!(recorded.is_empty(), "{method}: {recorded:?}");
        }
    }

    #[tokio::test]
    async fn an_agent_card_fetch_at_a_card_location_set_only_by_the_sending_gateway_records_no_identity_binding() {
        for method in ["GET", "HEAD"] {
            let recorded = recorded_identity_bindings(&surface_speaking("a2a"), method, "/cards/alpha").await;

            assert!(recorded.is_empty(), "{method}: {recorded:?}");
        }
    }

    #[tokio::test]
    async fn a_didcomm_request_received_over_fabric_records_no_identity_binding() {
        let recorded = recorded_identity_bindings(&surface_speaking("didcomm"), "POST", "/rpc").await;

        assert!(recorded.is_empty(), "{recorded:?}");
    }

    /// Runs the Fabric surface-policy stage, which verifies the request's
    /// identity binding presentation, on an A2A request whose binding extension
    /// carries `presentation`, on a surface with no policy. Returns its result,
    /// with the `request_rejected` records it wrote, whether the binding was
    /// recorded as verified, the proofs the stage added for the claim, and the
    /// received presentation record it left for admission to write. `earlier`
    /// is what the caller identity stage verified.
    async fn gate_binding_presentation(
        presentation: &crate::identity::test_helpers::SignedAgentPresentation,
        earlier: Option<VerifiedIdentityPresentation>,
    ) -> (
        Result<bytes::Bytes, ForwardRefusal>,
        Vec<(crate::audit::request_events::RejectionStage, crate::audit::request_events::RejectionReason)>,
        bool,
        crate::identity::ssi::vp_replay::Presented,
        Option<crate::delegation_vault::audit::DelegationAuditEvent>,
    ) {
        init_vc_issuer(presentation.issuer.clone(), None).await;
        let body = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "message/send",
            "params": { "message": { "role": "user", "parts": [],
                "extensions": [BINDING_EXT],
                "metadata": { BINDING_EXT: { "verifiablePresentation": presentation.presentation.to_string() } } } }
        }))
        .unwrap();
        let peer_issuers = connection_of(&presentation.issuer_did);
        let mut presented = crate::identity::ssi::vp_replay::Presented::default();
        let mut received_vp = None;
        let (result, events) = crate::audit::producer::capture(Box::pin(enrich_and_evaluate_surface_policies(
            None,
            None,
            &gated_surface(false),
            "gated",
            "gated",
            "POST",
            "/rpc",
            &bytes::Bytes::from(body),
            None,
            Some("did:web:peer.example".into()),
            None,
            None,
            crate::surface_context::IdentityVerification::Unverified,
            None,
            None,
            None,
            None,
            None,
            None,
            &peer_issuers,
            None,
            RECEIVING_CONNECTION_POINT_DID,
            &mut presented,
            earlier.map(EarlierPresentation::Verified),
            &mut received_vp,
        )))
        .await;
        assert_eq!(received_vp_records(&events), 0, "the stage writes no received record before admission");
        let verified = events.iter().any(|event| {
            matches!(event.event, crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingVerified { .. })
        });
        let rejected = events
            .into_iter()
            .filter_map(|event| match event.event {
                crate::delegation_vault::audit::DelegationAuditAction::RequestRejected { stage, reason, .. } => {
                    Some((stage, reason))
                }
                _ => None,
            })
            .collect();
        (result, rejected, verified, presented, received_vp)
    }

    async fn refuse_every_misaddressed_binding_presentation() {
        use crate::audit::request_events::{RejectionReason, RejectionStage};
        for (domain, _) in misaddressed_domains() {
            let signed = presentation_naming(domain).await;
            let (result, rejected, _, _, received_vp) = gate_binding_presentation(&signed, None).await;
            assert!(received_vp.is_none(), "{domain:?}: a refused presentation is not recorded as received");

            let Err(refusal) = result else {
                panic!("{domain:?}: a misaddressed binding presentation must refuse the request");
            };
            assert!(matches!(refusal, ForwardRefusal::PresentationRefused), "{domain:?}: {refusal:?}");
            match refusal
                .into_forward_response()
                .await
            {
                ProcessingResult::RequiresResponse { response_body, .. } => {
                    assert_eq!(response_body["status"], 422, "{domain:?}");
                }
                other => panic!("expected a forward-response, got {other:?}"),
            }
            assert_eq!(rejected, vec![(RejectionStage::Admission, RejectionReason::ExtensionRejected)], "{domain:?}");
        }
    }

    #[tokio::test]
    async fn the_fabric_gate_refuses_a_misaddressed_binding_presentation_with_422() {
        refuse_every_misaddressed_binding_presentation().await;
    }

    #[tokio::test]
    async fn a_misaddressed_binding_presentation_is_counted_per_reason_on_fabric_request() {
        if super::fabric_transit_tests::ran_in_child("ATG_FABRIC_MISADDRESSED_BINDING_COUNT_CHILD").await {
            return;
        }
        let refused_count = |reason: &str| {
            crate::metrics::backends::prometheus::VP_PRESENTATION_REFUSED
                .with_label_values(&[crate::identity::ssi::vp_replay::FLOW_FABRIC_REQUEST, reason])
                .get()
        };
        let reasons = ["domain_missing", "domain_wrong", "domain_label"];
        let before = reasons.map(refused_count);

        refuse_every_misaddressed_binding_presentation().await;

        let after = reasons.map(refused_count);
        assert_eq!(
            [after[0] - before[0], after[1] - before[1], after[2] - before[2]],
            [1, 2, 2],
            "one missing, two foreign and two label domains are counted on fabric_request"
        );
    }

    #[tokio::test]
    async fn the_fabric_gate_admits_a_binding_presentation_addressed_to_the_receiving_connection_point() {
        use crate::identity::ssi::vp_replay::{ClaimBucket, FLOW_FABRIC_REQUEST, VpRefusal, VpReplayLimits, admit};

        let _record = crate::identity::ssi::vp_replay::use_limits_on_this_thread(VpReplayLimits::default());
        let signed = presentation_naming(Some(RECEIVING_CONNECTION_POINT_DID)).await;
        let (result, rejected, verified, presented, received_vp) = gate_binding_presentation(&signed, None).await;

        assert!(result.is_ok(), "{result:?}");
        assert!(rejected.is_empty(), "{rejected:?}");
        assert!(verified, "the binding verified and is recorded as such");
        assert_eq!(
            received_vp.and_then(|record| record.detail),
            Some("request_path_fabric_received".to_string()),
            "the received presentation is recorded once the request is admitted"
        );
        assert!(
            admit(FLOW_FABRIC_REQUEST, &presented, &ClaimBucket::Unauthenticated)
                .await
                .is_ok(),
            "the binding's proofs are handed to the claim on a surface with no policy"
        );
        assert_eq!(
            admit(FLOW_FABRIC_REQUEST, &presented, &ClaimBucket::Unauthenticated)
                .await
                .err(),
            Some(VpRefusal::Duplicate),
            "the binding's proofs were claimed"
        );
    }

    #[tokio::test]
    async fn the_fabric_gate_drops_a_binding_presentation_that_fails_for_another_reason() {
        let mut signed = presentation_naming(Some(RECEIVING_CONNECTION_POINT_DID)).await;
        signed.presentation["proof"]["proofValue"] =
            serde_json::json!("z11111111111111111111111111111111111111111111111111111111111111111111");
        let (result, rejected, verified, _, received_vp) = gate_binding_presentation(&signed, None).await;

        assert!(!verified, "no binding is recorded as verified");
        assert!(result.is_ok(), "the request goes on to policy without a binding: {result:?}");
        assert!(rejected.is_empty(), "{rejected:?}");
        assert!(received_vp.is_none(), "a presentation that failed is not recorded as received");
    }

    /// `signed`'s presentation as the caller identity stage verified it, read
    /// from `vp_jwt`.
    async fn verified_by_identity_stage(
        signed: &crate::identity::test_helpers::SignedAgentPresentation,
        vp_jwt: String,
    ) -> VerifiedIdentityPresentation {
        VerifiedIdentityPresentation {
            vp_jwt,
            verified: signed
                .issuer
                .verify_agent_presentation_for(
                    &signed
                        .presentation
                        .to_string(),
                    RECEIVING_CONNECTION_POINT_DID,
                )
                .await
                .expect("the presentation verifies"),
        }
    }

    #[tokio::test]
    async fn the_fabric_gate_does_not_verify_again_a_binding_presentation_the_identity_stage_verified() {
        let mut signed = presentation_naming(Some(RECEIVING_CONNECTION_POINT_DID)).await;
        let mut broken = signed.presentation.clone();
        broken["proof"]["proofValue"] =
            serde_json::json!("z11111111111111111111111111111111111111111111111111111111111111111111");
        let earlier = verified_by_identity_stage(&signed, broken.to_string()).await;
        signed.presentation = broken;

        let (result, rejected, verified, presented, _) = gate_binding_presentation(&signed, Some(earlier)).await;

        assert!(result.is_ok(), "{result:?}");
        assert!(rejected.is_empty(), "{rejected:?}");
        assert!(verified, "the stage took the identity stage's verification and checked no signature itself");
        assert_ne!(presented, Default::default(), "the binding's proofs are still handed to the claim");
    }

    #[tokio::test]
    async fn the_fabric_gate_verifies_a_binding_presentation_other_than_the_one_the_identity_stage_verified() {
        let mut signed = presentation_naming(Some(RECEIVING_CONNECTION_POINT_DID)).await;
        let earlier = verified_by_identity_stage(
            &signed,
            signed
                .presentation
                .to_string(),
        )
        .await;
        signed.presentation["proof"]["proofValue"] =
            serde_json::json!("z11111111111111111111111111111111111111111111111111111111111111111111");

        let (result, _, verified, _, received_vp) = gate_binding_presentation(&signed, Some(earlier)).await;

        assert!(result.is_ok(), "{result:?}");
        assert!(!verified, "the request's own presentation was verified, and failed");
        assert!(received_vp.is_none());
    }

    fn denied_status(result: &Result<bytes::Bytes, ProcessingResult>) -> serde_json::Value {
        match result {
            Err(ProcessingResult::RequiresResponse { response_body, .. }) => response_body["status"].clone(),
            other => panic!("expected a deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_fabric_gate_denies_a_surface_whose_opa_policy_is_not_compiled() {
        let surface_policy = crate::policies::SurfacePolicyManager::new();
        let (result, decisions) = gate_fabric_request(&gated_surface(true), None, Some(&surface_policy)).await;

        assert_eq!(denied_status(&result), 403);
        assert_eq!(decisions.len(), 1, "{decisions:?}");
        match &decisions[0] {
            crate::delegation_vault::audit::DelegationAuditAction::PolicyDecision {
                scope,
                flow,
                decision,
                deny_reason,
                surface_id,
                policy_definition_id,
                ..
            } => {
                assert_eq!(scope, "surface");
                assert_eq!(flow, "fabric");
                assert_eq!(decision, "error");
                assert_eq!(deny_reason.as_deref(), Some("policy_not_compiled"));
                assert_eq!(surface_id.as_deref(), Some("gated"));
                assert_eq!(policy_definition_id.as_deref(), Some("gated-policy"));
            }
            other => panic!("expected a policy decision, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_fabric_gate_applies_the_appliance_wide_policy_to_a_surface_without_opa() {
        let appliance_policy = appliance_surface_policy("package surface.policy\ndefault allow = false").await;
        let surface_policy = crate::policies::SurfacePolicyManager::new();
        let (result, decisions) =
            gate_fabric_request(&gated_surface(false), Some(&appliance_policy), Some(&surface_policy)).await;

        assert_eq!(denied_status(&result), 403);
        let Err(ProcessingResult::RequiresResponse { response_body, .. }) = &result else {
            panic!("expected a deny, got {result:?}");
        };
        assert_eq!(
            response_body["error"], "Agent trust policy denied the request",
            "the caller gets no appliance-wide policy text"
        );
        assert_eq!(decisions.len(), 1, "{decisions:?}");
        match &decisions[0] {
            crate::delegation_vault::audit::DelegationAuditAction::PolicyDecision {
                scope,
                flow,
                decision,
                deny_reason,
                surface_id,
                policy_definition_id,
                ..
            } => {
                assert_eq!(scope, "surface");
                assert_eq!(flow, "fabric");
                assert_eq!(decision, "deny");
                assert_eq!(deny_reason.as_deref(), Some("Blocked by appliance-wide policy"));
                assert_eq!(surface_id.as_deref(), Some("gated"));
                assert_eq!(policy_definition_id.as_deref(), Some("appliance-surface"));
            }
            other => panic!("expected a policy decision, got {other:?}"),
        }
    }

    fn surface_with_tool_policy() -> crate::config::agent_surface::AgentSurface {
        serde_json::from_value(serde_json::json!({
            "surface_id": "tooled", "name": "tooled",
            "access_point": {"listen_address": "https://gateway.example", "route": "/tooled", "protocol": "mcp"},
            "target": {
                "endpoint": "https://agent.example",
                "mcp_tool_policies": [{"tool_name": "read", "policy_definition_id": "read-policy"}]
            }
        }))
        .unwrap()
    }

    async fn tool_policy_answer(body: serde_json::Value) -> serde_json::Value {
        let body = bytes::Bytes::from(body.to_string());
        let result = evaluate_mcp_tool_policies_for_fabric(
            &surface_with_tool_policy(),
            "tooled",
            &body,
            None,
            "POST",
            "/tooled",
            None,
            None,
            None,
            None,
        )
        .await;
        match result {
            Some(ProcessingResult::RequiresResponse { response_body, .. }) => response_body,
            other => panic!("expected the tool policy gate to answer, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_fabric_tool_policy_gate_refuses_a_tool_call_notification_as_a_notification() {
        let response = tool_policy_answer(serde_json::json!({
            "jsonrpc": "2.0", "method": "tools/call", "params": {"name": "read"}
        }))
        .await;

        assert_eq!(response["status"], 400);
        let body: serde_json::Value = serde_json::from_str(
            response["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(body.get("id").is_none(), "a notification's answer carries no id: {body}");
        assert_eq!(body["error"]["code"], crate::mcp::error_codes::INVALID_REQUEST);
    }

    #[tokio::test]
    async fn the_fabric_tool_policy_gate_passes_a_notification_that_is_not_a_tool_call() {
        let body = bytes::Bytes::from(
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        );
        let result = evaluate_mcp_tool_policies_for_fabric(
            &surface_with_tool_policy(),
            "tooled",
            &body,
            None,
            "POST",
            "/tooled",
            None,
            None,
            None,
            None,
        )
        .await;

        assert!(result.is_none(), "the surface policy and the Target decide a notification: {result:?}");
    }

    #[tokio::test]
    async fn the_fabric_tool_policy_gate_answers_a_tool_call_without_a_name_under_its_id() {
        let response = tool_policy_answer(serde_json::json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {}
        }))
        .await;

        assert_eq!(response["status"], 200);
        let body: serde_json::Value = serde_json::from_str(
            response["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["id"], 9);
        assert_eq!(body["error"]["code"], crate::mcp::error_codes::INVALID_REQUEST);
    }

    #[tokio::test]
    async fn the_fabric_gate_allows_when_no_surface_policy_applies() {
        let appliance_policy = crate::policies::GlobalPolicyManager::new();
        let surface_policy = crate::policies::SurfacePolicyManager::new();
        let (result, decisions) =
            gate_fabric_request(&gated_surface(false), Some(&appliance_policy), Some(&surface_policy)).await;

        match result {
            Ok(body) => assert_eq!(body.as_ref(), GATED_BODY),
            Err(other) => panic!("expected the request to pass the gate, got {other:?}"),
        }
        assert!(decisions.is_empty(), "{decisions:?}");
    }

    #[tokio::test]
    async fn fabric_mcp_tool_policy_error_records_the_reason_it_could_not_decide() {
        let (result, decisions) = collect_policy_decisions(|| {
            fabric_mcp_tool_policy_error(
                Some(serde_json::json!(7)),
                crate::observability::PolicyEvaluationError::PolicyNotCompiled,
                crate::observability::PolicyDecisionEvent {
                    scope: crate::observability::PolicyScope::McpTool,
                    ..Default::default()
                },
            )
        })
        .await;
        assert_error_decision(&decisions, "mcp_tool", "policy_not_compiled");
        assert!(forward_response_body(&result).contains("Internal error: policy evaluation failed"));
    }

    #[test]
    fn fabric_mcp_headers_preserve_case_insensitive_duplicates() {
        let headers = serde_json::json!({
            "MCP-METHOD": "tools/list",
            "mcp-method": "tools/call"
        });
        let result = fabric_mcp_headers(headers.as_object()).unwrap();
        assert_eq!(
            result
                .get_all("mcp-method")
                .iter()
                .count(),
            2
        );
    }

    #[test]
    fn fabric_mcp_headers_reject_non_string_standard_value() {
        let headers = serde_json::json!({"MCP-PROTOCOL-VERSION": 20260728});
        let error = fabric_mcp_headers(headers.as_object()).unwrap_err();
        assert!(error.contains("must have a string value"));
    }

    #[test]
    fn fabric_mcp_headers_ignore_malformed_unrelated_values() {
        let headers = serde_json::json!({
            "MCP-METHOD": "tools/list",
            "x-unrelated": {"nested": true}
        });
        let result = fabric_mcp_headers(headers.as_object()).unwrap();
        assert_eq!(
            result
                .get("mcp-method")
                .unwrap(),
            "tools/list"
        );
        assert!(!result.contains_key("x-unrelated"));
    }

    #[test]
    fn lenient_headers_keep_non_ascii_values_and_skip_control_characters() {
        let headers = serde_json::json!({
            "x-api-key": "clé-secrète",
            "x-broken": "a\nb"
        });

        let result = lenient_headers(headers.as_object());

        assert_eq!(
            result
                .get("x-api-key")
                .map(axum::http::HeaderValue::as_bytes),
            Some("clé-secrète".as_bytes())
        );
        assert!(!result.contains_key("x-broken"));
    }

    #[test]
    fn fabric_session_headers_are_always_untrusted() {
        use crate::mcp::request_validation::LegacySessionEvidence;

        assert_eq!(fabric_legacy_session_evidence(None), LegacySessionEvidence::Absent);
        let headers = serde_json::json!({"MCP-SESSION-ID": "forwarded-session"});
        assert_eq!(fabric_legacy_session_evidence(headers.as_object()), LegacySessionEvidence::Unknown);
    }

    #[tokio::test]
    async fn fabric_mcp_headers_feed_legacy_only_version_rejection() {
        use crate::mcp::MCP_MODERN_VERSION;
        let headers = serde_json::json!({
            "MCP-PROTOCOL-VERSION": MCP_MODERN_VERSION,
            "MCP-METHOD": "tools/list"
        });
        let body = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "fabric-modern",
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_MODERN_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }))
        .unwrap();

        let headers = fabric_mcp_headers(headers.as_object()).unwrap();
        let error = crate::mcp::request_validation::validate_mcp_post(
            &headers,
            &body,
            crate::mcp::request_validation::LegacySessionEvidence::Absent,
            crate::mcp::request_validation::LEGACY_ONLY_POLICY,
        )
        .unwrap_err();

        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.code, crate::mcp::error_codes::UNSUPPORTED_PROTOCOL_VERSION);
        assert_eq!(error.id, Some(serde_json::json!("fabric-modern")));
        assert_eq!(
            error.data,
            Some(serde_json::json!({
                "requested": MCP_MODERN_VERSION,
                "supported": crate::mcp::request_validation::SESSION_VERSIONS
            }))
        );

        let result = axum_response_to_forward_result((*error).into_response()).await;
        let ProcessingResult::RequiresResponse { response_body, .. } = result else {
            panic!("expected ForwardResponse");
        };
        assert_eq!(response_body["status"], 400);
        assert_eq!(response_body["headers"]["content-type"], "application/json");
        let error_body: serde_json::Value = serde_json::from_str(
            response_body["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(error_body["id"], "fabric-modern");
        assert_eq!(error_body["error"]["code"], crate::mcp::error_codes::UNSUPPORTED_PROTOCOL_VERSION);
    }

    #[tokio::test]
    async fn fabric_request_resolves_surface_agent_did_audience_with_receiver_issuer() {
        let (vc_issuer, _temp_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        vc_issuer
            .get_identity_store()
            .create(crate::identity::test_helpers::test_surface_identity_record(
                "did:webvh:gw2-agent",
                "fabric-surface",
            ))
            .await
            .expect("store fabric surface identity");
        let config = crate::source_auth::SourceAuthConfig::JwtBearer(crate::jwt_bearer::models::JwtBearerAuthConfig {
            audiences: vec![crate::source_auth::middleware::SURFACE_AGENT_DID_AUDIENCE.to_string()],
            ..Default::default()
        });

        let resolved = resolve_fabric_surface_auth_config(&config, None, Some(&vc_issuer), "fabric-surface")
            .await
            .expect("resolve fabric surface audience");

        let crate::source_auth::SourceAuthConfig::JwtBearer(resolved) = resolved else {
            panic!("expected JWT bearer config");
        };
        assert_eq!(resolved.audiences, vec!["did:webvh:gw2-agent"]);
    }

    fn make_connection_accepted_msg(
        authenticated: bool,
        from_did: Option<&str>,
        channel_did: Option<&str>,
    ) -> ReceivedMessage {
        let body = match channel_did {
            Some(did) => serde_json::json!({ "channel_did": did }),
            None => serde_json::json!({}),
        };
        ReceivedMessage::new(
            "cp-test".to_string(),
            "gw-test".to_string(),
            "https://affinidi.com/atm/client-actions/connection-accepted".to_string(),
            uuid::Uuid::new_v4().to_string(),
            None,
            from_did.map(str::to_string),
            vec!["did:web:acceptor.example:us".to_string()],
            None,
            None,
            body,
            MessageMetadata {
                encrypted: true,
                authenticated,
                from_key: None,
                extra: serde_json::Value::Null,
            },
        )
    }

    fn make_handshake_msg(
        message_type: &str,
        thid: Option<&str>,
        body: serde_json::Value,
    ) -> ReceivedMessage {
        ReceivedMessage::new(
            "cp-test".to_string(),
            "gw-test".to_string(),
            message_type.to_string(),
            uuid::Uuid::new_v4().to_string(),
            thid.map(str::to_string),
            Some("did:web:peer.example:tmp".to_string()),
            vec!["did:web:us.example:tmp".to_string()],
            None,
            None,
            body,
            MessageMetadata {
                encrypted: true,
                authenticated: true,
                from_key: None,
                extra: serde_json::Value::Null,
            },
        )
    }

    #[tokio::test]
    async fn connection_setup_surfaces_issuer_attestation_and_thread_nonce() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point =
            store_invitation(temp.path(), Some(chrono::Utc::now() + chrono::Duration::hours(1))).await;
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let mut body = setup_body(&did, Some(&proof));
        body["issuer_attestation"] = serde_json::json!("header.payload.signature");
        let msg = make_connection_setup_msg_with_thid(temp.path(), &connection_point.id, body, Some("thid-setup"));

        let result = process_connection_setup(&msg).await;

        match result {
            ProcessingResult::OOBConnectionSetup(setup) => {
                assert_eq!(setup.acceptor_temporary_did, ACCEPTOR_TMP_DID);
                assert_eq!(setup.acceptor_secure_did, did);
                assert_eq!(setup.secret, "s3cret");
                assert_eq!(
                    setup
                        .issuer_attestation
                        .as_deref(),
                    Some("header.payload.signature")
                );
                assert_eq!(setup.nonce.as_deref(), Some("thid-setup"));
            }
            other => panic!("expected OOBConnectionSetup, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connection_setup_without_attestation_surfaces_none() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point =
            store_invitation(temp.path(), Some(chrono::Utc::now() + chrono::Duration::hours(1))).await;
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let msg = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, Some(&proof)));

        let result = process_connection_setup(&msg).await;

        match result {
            ProcessingResult::OOBConnectionSetup(setup) => {
                assert_eq!(setup.issuer_attestation, None);
                assert_eq!(setup.nonce, None);
            }
            other => panic!("expected OOBConnectionSetup, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connection_accepted_surfaces_issuer_attestation_and_thread_nonce() {
        let msg = make_handshake_msg(
            "https://affinidi.com/atm/client-actions/connection-accepted",
            Some("thid-accepted"),
            serde_json::json!({
                "channel_did": "did:web:peer.example:cp",
                "issuer_attestation": "header.payload.signature",
            }),
        );

        let result = process_connection_accepted(&msg).await;

        match result {
            ProcessingResult::OOBConnectionAccepted(accepted) => {
                assert_eq!(accepted.inviter_temporary_did, "did:web:peer.example:tmp");
                assert_eq!(accepted.inviter_secure_did, "did:web:peer.example:cp");
                assert_eq!(
                    accepted
                        .issuer_attestation
                        .as_deref(),
                    Some("header.payload.signature")
                );
                assert_eq!(accepted.nonce.as_deref(), Some("thid-accepted"));
            }
            other => panic!("expected OOBConnectionAccepted, got {other:?}"),
        }
    }

    const ISSUER_REQUEST_TYPE: &str = "https://affinidi.com/atm/client-actions/gateway-issuer-request";
    const ISSUER_RESPONSE_TYPE: &str = "https://affinidi.com/atm/client-actions/gateway-issuer-response";
    const OUR_CP_DID: &str = "did:web:us.example:connection-points:9999";
    const PEER_CP_DID: &str = "did:web:peer.example:connection-points:1111";

    fn issuer_request_msg(
        body: serde_json::Value,
        with_context: bool,
    ) -> ReceivedMessage {
        let mut msg = ReceivedMessage::new(
            "cp-test".to_string(),
            "gw-test".to_string(),
            ISSUER_REQUEST_TYPE.to_string(),
            "issuer-req-1".to_string(),
            None,
            Some(PEER_CP_DID.to_string()),
            vec![OUR_CP_DID.to_string()],
            None,
            None,
            body,
            MessageMetadata {
                encrypted: true,
                authenticated: true,
                from_key: None,
                extra: serde_json::Value::Null,
            },
        );
        if with_context {
            msg.context.insert(
                CONNECTION_POINT_DID_CONTEXT_KEY.to_string(),
                serde_json::Value::String(OUR_CP_DID.to_string()),
            );
        }
        msg
    }

    /// The document a peer would obtain by resolving the issuer DID. The test
    /// issuer's DID is `did:webvh`, whose resolved document carries that DID as
    /// `id`, while `get_did_document()` returns the `did:web` fallback copy.
    async fn resolved_issuer_document(issuer: &crate::identity::VCIssuer) -> serde_json::Value {
        let mut document = issuer
            .get_did_document()
            .await
            .expect("did document");
        document["id"] = serde_json::Value::String(
            issuer
                .get_issuer_did()
                .await
                .expect("issuer did"),
        );
        document
    }

    #[tokio::test]
    async fn issuer_request_without_nonce_is_rejected() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let msg = issuer_request_msg(serde_json::json!({}), true);

        let result = build_gateway_issuer_response(&issuer, &msg).await;

        match result {
            ProcessingResult::Failed { reason } => assert_eq!(reason, "Missing nonce in gateway-issuer-request"),
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn issuer_request_returns_attestation_for_own_connection_point() {
        use crate::gateways::issuer_attestation::{ExpectedAttestation, verify_issuer_attestation_with_document};
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let msg = issuer_request_msg(serde_json::json!({ "nonce": "nonce-42" }), true);

        let result = build_gateway_issuer_response(&issuer, &msg).await;

        let ProcessingResult::RequiresResponse { response_type, response_body } = result else {
            panic!("expected RequiresResponse, got {result:?}");
        };
        assert_eq!(response_type, ISSUER_RESPONSE_TYPE);
        let jwt = response_body["issuer_attestation"]
            .as_str()
            .expect("issuer_attestation string");
        let document = resolved_issuer_document(&issuer).await;
        let verified = verify_issuer_attestation_with_document(
            jwt,
            ExpectedAttestation {
                sub: OUR_CP_DID,
                aud: PEER_CP_DID,
                nonce: "nonce-42",
            },
            &document,
        );
        assert_eq!(
            verified,
            Ok(issuer
                .get_issuer_did()
                .await
                .unwrap())
        );
    }

    #[tokio::test]
    async fn issuer_request_without_the_receiving_connection_point_is_refused() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let msg = issuer_request_msg(serde_json::json!({ "nonce": "nonce-7" }), false);

        let result = build_gateway_issuer_response(&issuer, &msg).await;

        match result {
            ProcessingResult::Failed { reason } => {
                assert_eq!(reason, "Receiving connection point DID unknown for gateway-issuer-request")
            }
            other => panic!("the envelope recipient is not read as the connection point: {other:?}"),
        }
    }

    #[tokio::test]
    async fn issuer_response_is_processed_without_reply() {
        let msg = make_handshake_msg(ISSUER_RESPONSE_TYPE, Some("issuer-req-unwaited"), serde_json::json!({}));

        let result = process_gateway_issuer_response(&msg).await;

        assert!(matches!(result, ProcessingResult::ProcessedNoResponse), "{result:?}");
    }

    #[tokio::test]
    async fn issuer_response_completes_the_waiter_registered_for_its_thread() {
        let thid = uuid::Uuid::new_v4().to_string();
        let rx =
            crate::proxy::fabric_response_waiter::register_forward_response_waiter(&thid, "did:web:peer.example:tmp")
                .unwrap();
        let msg =
            make_handshake_msg(ISSUER_RESPONSE_TYPE, Some(&thid), serde_json::json!({ "issuer_attestation": "a.b.c" }));

        let result = process_gateway_issuer_response(&msg).await;
        let delivered = crate::proxy::fabric_response_waiter::wait_for_forward_response(
            &thid,
            rx,
            std::time::Duration::from_millis(50),
        )
        .await
        .expect("waiter completed");

        assert!(matches!(result, ProcessingResult::ProcessedNoResponse), "{result:?}");
        assert_eq!(delivered.message_body["issuer_attestation"], "a.b.c");
        assert_eq!(
            delivered
                .didcomm_thid
                .as_deref(),
            Some(thid.as_str())
        );
    }

    const PEER_ISSUER: &str = "did:web:peer.example";

    fn peer_issuers(trusted: &[&str]) -> crate::gateways::types::PeerIssuers {
        crate::gateways::types::PeerIssuers {
            attested: Some(PEER_ISSUER.to_string()),
            trusted: trusted
                .iter()
                .map(|did| did.to_string())
                .collect(),
        }
    }

    const CLAIMED_DID: &str = "did:web:victim.example";

    fn a2a_surface() -> crate::config::agent_surface::AgentSurface {
        serde_json::from_value(serde_json::json!({
            "surface_id": "surf-inbound-identity",
            "name": "inbound identity",
            "access_point": { "listen_address": "127.0.0.1:8080", "route": "/a2a", "protocol": "a2a" },
            "target": { "endpoint": "http://127.0.0.1:9/" }
        }))
        .unwrap()
    }

    use crate::surface_context::IdentityVerification;

    const CREDENTIAL_EXT: &str = crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION;
    const RAW_IDENTITY_EXT: &str = crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION;
    const RECEIVING_CONNECTION_POINT_DID: &str = "did:example:receiving-cp";

    type InboundIdentity = (Option<String>, Option<String>, IdentityVerification);

    async fn try_inbound_identity_for_body(
        body: &serde_json::Value,
        peer_issuers: &crate::gateways::types::PeerIssuers,
        vc_issuer: Option<&Arc<crate::identity::VCIssuer>>,
    ) -> Result<InboundIdentity, crate::identity::VpDomainRefusal> {
        extract_caller_identity_inbound(
            &a2a_surface(),
            "channel-1",
            "cfg-1",
            &serde_json::to_vec(body).unwrap(),
            None,
            None,
            peer_issuers,
            vc_issuer,
            RECEIVING_CONNECTION_POINT_DID,
            &mut Default::default(),
            &mut None,
        )
        .await
    }

    async fn try_inbound_caller_identity(
        extensions: &[&str],
        metadata: serde_json::Value,
        peer_issuers: &crate::gateways::types::PeerIssuers,
        vc_issuer: Option<&Arc<crate::identity::VCIssuer>>,
    ) -> Result<InboundIdentity, crate::identity::VpDomainRefusal> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "1",
            "method": "message/send",
            "params": { "message": { "role": "user", "parts": [], "extensions": extensions, "metadata": metadata } }
        });
        try_inbound_identity_for_body(&body, peer_issuers, vc_issuer).await
    }

    async fn inbound_caller_identity(
        extensions: &[&str],
        metadata: serde_json::Value,
        peer_issuers: &crate::gateways::types::PeerIssuers,
        vc_issuer: Option<&Arc<crate::identity::VCIssuer>>,
    ) -> InboundIdentity {
        try_inbound_caller_identity(extensions, metadata, peer_issuers, vc_issuer)
            .await
            .expect("the presentation is not refused for its receiver")
    }

    fn connection_of(issuer_did: &str) -> crate::gateways::types::PeerIssuers {
        crate::gateways::types::PeerIssuers {
            attested: Some(issuer_did.to_string()),
            trusted: Vec::new(),
        }
    }

    const BINDING_EXT: &str = crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION;

    async fn audit_record(
        issuer: &crate::identity::VCIssuer,
        did: &str,
    ) -> crate::identity::filesystem::AgentIdentityRecord {
        issuer
            .get_identity_store()
            .find_by_did(did)
            .await
            .unwrap()
            .expect("audit record for the DID")
    }

    #[tokio::test]
    async fn credential_extension_did_without_presentation_yields_no_caller_identity() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let issuer = Arc::new(issuer);
        let (identity, issuer_did, verification) = inbound_caller_identity(
            &[CREDENTIAL_EXT],
            serde_json::json!({ CREDENTIAL_EXT: { "did": CLAIMED_DID } }),
            &peer_issuers(&[]),
            Some(&issuer),
        )
        .await;
        assert_eq!(identity, None, "a bare did claim must not become the caller identity");
        assert_eq!(issuer_did, None);
        assert_eq!(verification, IdentityVerification::Unverified);
        assert!(
            !audit_record(&issuer, CLAIMED_DID)
                .await
                .verified,
            "the claimed DID is audited as unverified"
        );
    }

    #[tokio::test]
    async fn credential_extension_with_unverifiable_presentation_yields_no_caller_identity() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let issuer = Arc::new(issuer);
        let (identity, issuer_did, verification) = inbound_caller_identity(
            &[CREDENTIAL_EXT, RAW_IDENTITY_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "did": CLAIMED_DID, "verifiablePresentation": "not-a-jwt" },
                RAW_IDENTITY_EXT: { "agentId": "agent-7" },
            }),
            &peer_issuers(&[]),
            Some(&issuer),
        )
        .await;
        assert_eq!(identity, None, "a failed presentation yields no identity and no payload-derived fallback");
        assert_eq!(issuer_did, None);
        assert_eq!(verification, IdentityVerification::Unverified);
        assert!(
            !audit_record(&issuer, CLAIMED_DID)
                .await
                .verified,
            "the claimed DID is audited as unverified"
        );
    }

    #[tokio::test]
    async fn presentation_from_a_connection_issuer_is_attributed_as_verified() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to(RECEIVING_CONNECTION_POINT_DID).await;
        let connection = connection_of(&signed.issuer_did);
        let (identity, issuer_did, verification) = inbound_caller_identity(
            &[CREDENTIAL_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
            }),
            &connection,
            Some(&signed.issuer),
        )
        .await;
        assert_eq!(identity.as_deref(), Some(signed.holder_did.as_str()));
        assert_eq!(issuer_did.as_deref(), Some(signed.issuer_did.as_str()));
        assert_eq!(verification, IdentityVerification::Vp);
        assert!(
            audit_record(&signed.issuer, &signed.holder_did)
                .await
                .verified
        );
    }

    /// A signed presentation whose proof names `domain` (none when `None`).
    async fn presentation_naming(domain: Option<&str>) -> crate::identity::test_helpers::SignedAgentPresentation {
        match domain {
            Some(domain) => crate::identity::test_helpers::signed_agent_presentation_bound_to(domain).await,
            None => crate::identity::test_helpers::signed_agent_presentation().await,
        }
    }

    /// The domains a Fabric request's presentation may name that are not the
    /// receiving Connection Point, with the refusal each one earns.
    fn misaddressed_domains() -> [(Option<&'static str>, crate::identity::VpDomainRefusal); 5] {
        use crate::identity::VpDomainRefusal;
        [
            (None, VpDomainRefusal::Missing),
            (Some("did:example:another-cp"), VpDomainRefusal::Wrong),
            (Some("https://target.example"), VpDomainRefusal::Wrong),
            (Some("urn:agent-gateway:label:answer"), VpDomainRefusal::Label),
            (Some(crate::identity::vc_issuer::AUDIT_ONLY_VP_DOMAIN), VpDomainRefusal::Label),
        ]
    }

    #[tokio::test]
    async fn a_misaddressed_credential_extension_presentation_refuses_the_request() {
        for (domain, expected) in misaddressed_domains() {
            let signed = presentation_naming(domain).await;
            let refused = try_inbound_caller_identity(
                &[CREDENTIAL_EXT],
                serde_json::json!({
                    CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
                }),
                &connection_of(&signed.issuer_did),
                Some(&signed.issuer),
            )
            .await;
            assert_eq!(refused.err(), Some(expected), "{domain:?}");
        }
    }

    #[tokio::test]
    async fn a_misaddressed_binding_extension_presentation_refuses_the_request() {
        for (domain, expected) in misaddressed_domains() {
            let signed = presentation_naming(domain).await;
            let refused = try_inbound_caller_identity(
                &[BINDING_EXT],
                serde_json::json!({
                    BINDING_EXT: { "verifiablePresentation": signed.presentation.to_string() },
                }),
                &connection_of(&signed.issuer_did),
                Some(&signed.issuer),
            )
            .await;
            assert_eq!(refused.err(), Some(expected), "{domain:?}");
        }
    }

    #[tokio::test]
    async fn a_misaddressed_meta_presentation_refuses_the_request() {
        for (domain, expected) in misaddressed_domains() {
            let signed = presentation_naming(domain).await;
            let body = serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "_meta": { crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY: {
                    "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string(),
                } } }
            });
            let refused =
                try_inbound_identity_for_body(&body, &connection_of(&signed.issuer_did), Some(&signed.issuer)).await;
            assert_eq!(refused.err(), Some(expected), "{domain:?}");
        }
    }

    #[tokio::test]
    async fn a_presentation_addressed_to_the_receiving_connection_point_is_admitted_at_every_site() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to(RECEIVING_CONNECTION_POINT_DID).await;
        let connection = connection_of(&signed.issuer_did);
        let presentation = signed
            .presentation
            .to_string();
        let bodies = [
            serde_json::json!({ "params": { "message": { "extensions": [CREDENTIAL_EXT], "metadata": {
                CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": presentation },
            } } } }),
            serde_json::json!({ "params": { "message": { "extensions": [BINDING_EXT], "metadata": {
                BINDING_EXT: { "verifiablePresentation": presentation },
            } } } }),
            serde_json::json!({ "params": { "_meta": { crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY: {
                "did": signed.holder_did, "verifiablePresentation": presentation,
            } } } }),
        ];
        for body in bodies {
            let (identity, _, verification) = try_inbound_identity_for_body(&body, &connection, Some(&signed.issuer))
                .await
                .expect("a correctly addressed presentation is not refused");
            assert_eq!(identity.as_deref(), Some(signed.holder_did.as_str()), "{body}");
            assert_eq!(verification, IdentityVerification::Vp, "{body}");
        }
    }

    #[tokio::test]
    async fn a_misaddressed_presentation_from_an_untrusted_issuer_refuses_before_issuer_attribution() {
        let signed = crate::identity::test_helpers::signed_agent_presentation_bound_to("did:example:another-cp").await;
        let refused = try_inbound_caller_identity(
            &[CREDENTIAL_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
            }),
            &peer_issuers(&[]),
            Some(&signed.issuer),
        )
        .await;
        assert_eq!(refused.err(), Some(crate::identity::VpDomainRefusal::Wrong));
    }

    #[tokio::test]
    async fn a_relayed_presentation_naming_no_or_another_receiver_is_refused() {
        for (domain, expected) in misaddressed_domains() {
            let signed = presentation_naming(domain).await;
            let refused = try_inbound_caller_identity(
                &[CREDENTIAL_EXT],
                serde_json::json!({
                    CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
                }),
                &peer_issuers(&[signed.issuer_did.as_str()]),
                Some(&signed.issuer),
            )
            .await;
            assert_eq!(refused.err(), Some(expected), "{domain:?}");
        }
    }

    #[tokio::test]
    async fn a_relayed_presentation_addressed_to_the_receiving_connection_point_is_admitted() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to(RECEIVING_CONNECTION_POINT_DID).await;
        let (identity, issuer_did, verification) = inbound_caller_identity(
            &[CREDENTIAL_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
            }),
            &peer_issuers(&[signed.issuer_did.as_str()]),
            Some(&signed.issuer),
        )
        .await;
        assert_eq!(identity.as_deref(), Some(signed.holder_did.as_str()));
        assert_eq!(issuer_did.as_deref(), Some(signed.issuer_did.as_str()));
        assert_eq!(verification, IdentityVerification::Vp);
    }

    #[tokio::test]
    async fn a_binding_extension_that_fails_verification_for_another_reason_yields_no_identity() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to(RECEIVING_CONNECTION_POINT_DID).await;
        let mut tampered = signed.presentation.clone();
        tampered["proof"]["proofValue"] =
            serde_json::json!("z11111111111111111111111111111111111111111111111111111111111111111111");
        let (identity, issuer_did, verification) = inbound_caller_identity(
            &[BINDING_EXT],
            serde_json::json!({ BINDING_EXT: { "verifiablePresentation": tampered.to_string() } }),
            &connection_of(&signed.issuer_did),
            Some(&signed.issuer),
        )
        .await;
        assert_eq!(identity, None, "a bad signature drops the identity and the request goes to policy");
        assert_eq!(issuer_did, None);
        assert_eq!(verification, IdentityVerification::Unverified);
    }

    /// The JWT the caller identity stage hands the surface policy stage as
    /// already verified, for `body`.
    async fn presentation_handed_on(
        body: &serde_json::Value,
        signed: &crate::identity::test_helpers::SignedAgentPresentation,
    ) -> Option<String> {
        let mut handed_on = None;
        extract_caller_identity_inbound(
            &a2a_surface(),
            "channel-1",
            "cfg-1",
            &serde_json::to_vec(body).unwrap(),
            None,
            None,
            &connection_of(&signed.issuer_did),
            Some(&signed.issuer),
            RECEIVING_CONNECTION_POINT_DID,
            &mut Default::default(),
            &mut handed_on,
        )
        .await
        .expect("the presentation is not refused for its receiver");
        match handed_on {
            Some(EarlierPresentation::Verified(presentation)) => Some(presentation.vp_jwt),
            Some(EarlierPresentation::Refused { .. }) | None => None,
        }
    }

    #[tokio::test]
    async fn the_identity_stage_hands_on_the_presentation_it_verified_and_no_other() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to(RECEIVING_CONNECTION_POINT_DID).await;
        let presentation = signed
            .presentation
            .to_string();
        let mut tampered = signed.presentation.clone();
        tampered["proof"]["proofValue"] =
            serde_json::json!("z11111111111111111111111111111111111111111111111111111111111111111111");
        let message = |extension: &str, vp: &str| {
            serde_json::json!({ "params": { "message": { "extensions": [extension], "metadata": {
                extension: { "did": signed.holder_did, "verifiablePresentation": vp },
            } } } })
        };

        for extension in [CREDENTIAL_EXT, BINDING_EXT] {
            assert_eq!(
                presentation_handed_on(&message(extension, &presentation), &signed).await,
                Some(presentation.clone()),
                "{extension}: a verified presentation is handed on"
            );
            assert_eq!(
                presentation_handed_on(&message(extension, &tampered.to_string()), &signed).await,
                None,
                "{extension}: a presentation that failed is not"
            );
        }
    }

    #[tokio::test]
    async fn presentation_bound_to_the_receiving_connection_point_is_attributed_as_verified() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to(RECEIVING_CONNECTION_POINT_DID).await;
        let connection = crate::gateways::types::PeerIssuers {
            attested: Some(signed.issuer_did.clone()),
            trusted: Vec::new(),
        };
        let (identity, _, verification) = inbound_caller_identity(
            &[CREDENTIAL_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
            }),
            &connection,
            Some(&signed.issuer),
        )
        .await;
        assert_eq!(identity.as_deref(), Some(signed.holder_did.as_str()));
        assert_eq!(verification, IdentityVerification::Vp);
    }

    #[tokio::test]
    async fn presentation_bound_to_a_target_refuses_the_request() {
        let signed = crate::identity::test_helpers::signed_agent_presentation_bound_to("https://target.example").await;
        let refused = try_inbound_caller_identity(
            &[CREDENTIAL_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
            }),
            &connection_of(&signed.issuer_did),
            Some(&signed.issuer),
        )
        .await;
        assert_eq!(
            refused.err(),
            Some(crate::identity::VpDomainRefusal::Wrong),
            "a presentation minted for a Target must not identify a fabric caller"
        );
    }

    #[tokio::test]
    async fn presentation_from_a_foreign_issuer_yields_no_identity_and_no_fallback() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to(RECEIVING_CONNECTION_POINT_DID).await;
        let (identity, issuer_did, verification) = inbound_caller_identity(
            &[CREDENTIAL_EXT, RAW_IDENTITY_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() },
                RAW_IDENTITY_EXT: { "agentId": "agent-7" },
            }),
            &peer_issuers(&[]),
            Some(&signed.issuer),
        )
        .await;
        assert_eq!(identity, None, "an issuer outside the connection is neither attributed nor replaced by a fallback");
        assert_eq!(issuer_did, None);
        assert_eq!(verification, IdentityVerification::Unverified);
        assert!(
            !audit_record(&signed.issuer, &signed.holder_did)
                .await
                .verified
        );
    }

    #[tokio::test]
    async fn raw_identity_extension_did_is_ignored_and_identity_is_payload_derived() {
        use sha2::{Digest, Sha256};
        let (identity, issuer_did, verification) = inbound_caller_identity(
            &[RAW_IDENTITY_EXT],
            serde_json::json!({ RAW_IDENTITY_EXT: { "did": CLAIMED_DID, "agentId": "agent-7" } }),
            &peer_issuers(&[]),
            None,
        )
        .await;
        let expected =
            format!("sha256:{:x}", Sha256::digest(serde_json::to_string(&serde_json::json!("agent-7")).unwrap()));
        assert_eq!(identity.as_deref(), Some(expected.as_str()), "identity must be computed from the payload");
        assert_ne!(identity.as_deref(), Some(CLAIMED_DID));
        assert_eq!(issuer_did, None);
        assert_eq!(verification, IdentityVerification::Unverified);
    }

    #[tokio::test]
    async fn raw_identity_extension_did_does_not_influence_whole_object_identity() {
        let raw_identity = |did: &str| serde_json::json!({ RAW_IDENTITY_EXT: { "did": did, "name": "agent-7" } });
        let (claimed, _, claimed_verification) =
            inbound_caller_identity(&[RAW_IDENTITY_EXT], raw_identity(CLAIMED_DID), &peer_issuers(&[]), None).await;
        let (other, _, _) = inbound_caller_identity(
            &[RAW_IDENTITY_EXT],
            raw_identity("did:web:other.example"),
            &peer_issuers(&[]),
            None,
        )
        .await;
        let (without_did, _, _) = inbound_caller_identity(
            &[RAW_IDENTITY_EXT],
            serde_json::json!({ RAW_IDENTITY_EXT: { "name": "agent-7" } }),
            &peer_issuers(&[]),
            None,
        )
        .await;
        let (other_name, _, _) = inbound_caller_identity(
            &[RAW_IDENTITY_EXT],
            serde_json::json!({ RAW_IDENTITY_EXT: { "did": CLAIMED_DID, "name": "agent-8" } }),
            &peer_issuers(&[]),
            None,
        )
        .await;
        assert!(
            claimed
                .as_deref()
                .is_some_and(|id| id.starts_with("sha256:")),
            "{claimed:?}"
        );
        assert_eq!(claimed, other, "a different did must not yield a different identity");
        assert_eq!(claimed, without_did, "the did must not be part of the hashed payload");
        assert_ne!(claimed, other_name, "the remaining payload still determines the identity");
        assert_eq!(claimed_verification, IdentityVerification::Unverified);
    }

    #[test]
    fn identity_issued_by_the_sending_gateway_matches() {
        assert!(issuer_matches_peer(Some(PEER_ISSUER), &peer_issuers(&[])));
    }

    #[test]
    fn identity_without_issuer_does_not_match() {
        assert!(!issuer_matches_peer(None, &peer_issuers(&[])));
        assert!(!issuer_matches_peer(None, &peer_issuers(&["did:web:other.example"])));
    }

    #[test]
    fn identity_issued_by_another_gateway_does_not_match() {
        assert!(!issuer_matches_peer(Some("did:web:other.example"), &peer_issuers(&[])));
    }

    #[test]
    fn identity_issued_by_an_issuer_trusted_for_the_connection_matches() {
        let issuers = peer_issuers(&["did:web:other.example"]);

        assert!(issuer_matches_peer(Some("did:web:other.example"), &issuers));
        assert!(!issuer_matches_peer(Some("did:web:third.example"), &issuers));
    }

    #[test]
    fn operator_trusted_issuer_matches_without_an_attested_issuer() {
        let issuers = crate::gateways::types::PeerIssuers {
            attested: None,
            trusted: vec!["did:web:legacy.example".to_string()],
        };

        assert!(issuer_matches_peer(Some("did:web:legacy.example"), &issuers));
        assert!(!issuer_matches_peer(Some(PEER_ISSUER), &issuers));
    }

    #[tokio::test]
    async fn forward_request_without_sender_cannot_resolve_peer_issuers() {
        let err = resolve_peer_issuers(None)
            .await
            .unwrap_err();

        assert_eq!(err, "forward-request has no sender DID");
    }

    #[tokio::test]
    async fn peer_issuer_resolution_fails_closed_for_an_unknown_sender() {
        let err = resolve_peer_issuers(Some(PEER_CP_DID))
            .await
            .unwrap_err();

        // Other tests in this process may have installed a listener manager;
        // either way an unpaired sender must be rejected.
        assert!(
            err == "listener manager not available" || err == format!("unknown peer gateway {PEER_CP_DID}"),
            "{err}"
        );
    }

    /// A paired gateway's Fabric requests are counted under its Remote gateway
    /// record, as its answers are, and each flow has its own per-caller limit;
    /// a sender no record is found for is counted under its own DID, and only a
    /// message with no sender shares the unauthenticated bucket.
    #[tokio::test]
    async fn a_peers_requests_and_answers_count_against_their_own_presentation_limits() {
        use crate::gateways::GatewayStore;
        use crate::identity::ssi::vp_replay::{
            ClaimBucket, FLOW_FABRIC_ANSWER, FLOW_FABRIC_REQUEST, VpRefusal, VpReplayLimits, admit, fresh_presented,
            use_limits_on_this_thread,
        };

        let root = tempfile::tempdir().unwrap();
        let peer = crate::gateways::types::Gateway::new(
            "GW-B".into(),
            String::new(),
            PEER_CP_DID.into(),
            crate::gateways::types::GatewayType::Remote,
        );
        let store = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                root.path().join("gateways"),
                Some("did:web:gw-a.example".into()),
            )
            .await
            .unwrap(),
        );
        store
            .create(&peer)
            .await
            .unwrap();
        let (manager, _issuer_dir) = crate::gateways::test_helpers::test_listener_manager(root.path()).await;
        let manager = manager.with_gateway_store(store);
        let _store = crate::storage::single_use::use_on_this_thread(Some(
            crate::storage::single_use::SingleUseStore::in_memory(),
        ));
        let _record = use_limits_on_this_thread(VpReplayLimits { total: 100, per_caller: 2 });

        let requests = peer_claim_bucket(Some(&manager), Some(PEER_CP_DID)).await;
        let answers = ClaimBucket::of_peer(Some(&peer.id));

        assert_eq!(requests, answers);
        assert_eq!(
            peer_claim_bucket(Some(&manager), Some("did:example:unpaired")).await,
            ClaimBucket::Peer("did:example:unpaired".to_string())
        );
        assert_eq!(
            peer_claim_bucket(None, Some("did:example:unpaired")).await,
            ClaimBucket::Peer("did:example:unpaired".to_string())
        );
        assert_eq!(peer_claim_bucket(Some(&manager), None).await, ClaimBucket::Unauthenticated);
        assert!(
            admit(FLOW_FABRIC_REQUEST, &fresh_presented("did:key:a"), &requests)
                .await
                .is_ok()
        );
        assert!(
            admit(FLOW_FABRIC_ANSWER, &fresh_presented("did:key:b"), &answers)
                .await
                .is_ok()
        );
        assert!(
            admit(FLOW_FABRIC_REQUEST, &fresh_presented("did:key:c"), &requests)
                .await
                .is_ok()
        );
        assert_eq!(
            admit(FLOW_FABRIC_REQUEST, &fresh_presented("did:key:d"), &requests)
                .await
                .err(),
            Some(VpRefusal::CallerLimit),
            "the requests reached their own limit"
        );
        assert!(
            admit(FLOW_FABRIC_ANSWER, &fresh_presented("did:key:e"), &answers)
                .await
                .is_ok(),
            "the answers still have room under their own limit"
        );
    }

    /// A Fabric request admitted through the receive path is counted under the
    /// sending peer's Remote gateway record, apart from the count of that
    /// peer's answers.
    #[tokio::test]
    async fn a_fabric_request_admitted_from_a_paired_peer_does_not_use_its_answers_limit() {
        use crate::gateways::GatewayStore;
        use crate::identity::ssi::vp_replay::{
            ClaimBucket, FLOW_FABRIC_ANSWER, VpReplayLimits, admit, fresh_presented, use_limits_on_this_thread,
        };

        let root = tempfile::tempdir().unwrap();
        let peer = crate::gateways::types::Gateway::new(
            "GW-B".into(),
            String::new(),
            PEER_CP_DID.into(),
            crate::gateways::types::GatewayType::Remote,
        );
        let store = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                root.path().join("gateways"),
                Some("did:web:gw-a.example".into()),
            )
            .await
            .unwrap(),
        );
        store
            .create(&peer)
            .await
            .unwrap();
        let (manager, _issuer_dir) = crate::gateways::test_helpers::test_listener_manager(root.path()).await;
        let manager = manager.with_gateway_store(store);
        let _store = crate::storage::single_use::use_on_this_thread(Some(
            crate::storage::single_use::SingleUseStore::in_memory(),
        ));
        let _record = use_limits_on_this_thread(VpReplayLimits { total: 100, per_caller: 2 });
        assert_ne!(peer.id, PEER_CP_DID, "the record's id is not the Connection Point DID");
        let surface = presentation_surface("a2a");
        let mut message = presentation_message(&format!("paired-peer-{}", uuid::Uuid::new_v4()));
        message.from_did = Some(PEER_CP_DID.to_string());

        let first = fresh_presented("did:key:a");
        let admitted = FabricPayment {
            listeners: Some(&manager),
            ..payment_for(&message, &surface, &first, false)
        }
        .admit()
        .await;
        assert!(admitted.is_ok(), "the peer's first request is admitted");
        assert!(
            admit(FLOW_FABRIC_ANSWER, &fresh_presented("did:key:b"), &ClaimBucket::of_peer(Some(&peer.id)))
                .await
                .is_ok(),
            "the peer's answer is admitted"
        );

        let second = fresh_presented("did:key:c");
        let mut second_message = presentation_message(&format!("paired-peer-{}", uuid::Uuid::new_v4()));
        second_message.from_did = Some(PEER_CP_DID.to_string());
        let admitted = FabricPayment {
            listeners: Some(&manager),
            ..payment_for(&second_message, &surface, &second, false)
        }
        .admit()
        .await;
        assert!(admitted.is_ok(), "the peer's answer did not use the requests' limit");

        let third = fresh_presented("did:key:d");
        let (status, body, _) = refused_admission(&FabricPayment {
            listeners: Some(&manager),
            ..payment_for(&message, &surface, &third, false)
        })
        .await;

        assert_eq!(status, 429, "the peer's requests reached their own limit");
        assert!(body.contains("Too many agent presentations"), "{body}");
    }

    #[test]
    fn forbidden_forward_response_carries_status_error_and_json_body() {
        let response = forbidden_forward_response("unknown peer gateway did:web:x");

        assert_eq!(response["status"], 403);
        assert_eq!(response["error"], "unknown peer gateway did:web:x");
        assert_eq!(response["headers"]["content-type"], "application/json");
        let body: serde_json::Value = serde_json::from_str(
            response["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["error"], "Forbidden");
        assert_eq!(body["message"], "unknown peer gateway did:web:x");
    }

    // A valid connection-accepted must be accepted and surface the correct DIDs
    // from the message. (Sender authentication is now enforced by the SDK's
    // authcrypt-only UnpackPolicy before the handler runs, so the handler no
    // longer rejects on metadata.authenticated.)
    #[tokio::test]
    async fn authcrypt_connection_accepted_succeeds() {
        let msg = make_connection_accepted_msg(
            true,
            Some("did:web:inviter.example:tmp"),
            Some("did:web:inviter.example:secure"),
        );
        let result = process_connection_accepted(&msg).await;
        assert!(
            matches!(result, ProcessingResult::OOBConnectionAccepted(_)),
            "expected OOBConnectionAccepted for authcrypt message, got {:?}",
            result
        );
        if let ProcessingResult::OOBConnectionAccepted(accepted) = result {
            assert_eq!(accepted.inviter_temporary_did, "did:web:inviter.example:tmp");
            assert_eq!(accepted.inviter_secure_did, "did:web:inviter.example:secure");
        }
    }

    // Authcrypt message with no `from` DID must still fail.
    #[tokio::test]
    async fn authcrypt_connection_accepted_missing_from_fails() {
        let msg = make_connection_accepted_msg(true, None, Some("did:web:inviter.example:secure"));
        let result = process_connection_accepted(&msg).await;
        assert!(
            matches!(result, ProcessingResult::Failed { .. }),
            "expected Failed when from_did is absent, got {:?}",
            result
        );
    }

    // Authcrypt message with no `channel_did` body field must fail.
    #[tokio::test]
    async fn authcrypt_connection_accepted_missing_channel_did_fails() {
        let msg = make_connection_accepted_msg(true, Some("did:web:inviter.example:tmp"), None);
        let result = process_connection_accepted(&msg).await;
        assert!(
            matches!(result, ProcessingResult::Failed { .. }),
            "expected Failed when channel_did is absent, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn forward_result_preserves_status_code() {
        let response = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::from("{}"))
            .unwrap();

        let result = axum_response_to_forward_result(response).await;

        let ProcessingResult::RequiresResponse { response_type, response_body } = result else {
            panic!("expected RequiresResponse");
        };
        assert_eq!(response_type, MessageType::ForwardResponse.to_string());
        assert_eq!(response_body["status"], 401);
    }

    #[tokio::test]
    async fn forward_result_preserves_headers() {
        let response = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("www-authenticate", "Bearer realm=\"agent-gateway\"")
            .header("content-type", "application/problem+json")
            .body(Body::from("{}"))
            .unwrap();

        let result = axum_response_to_forward_result(response).await;

        let ProcessingResult::RequiresResponse { response_body, .. } = result else {
            panic!("expected RequiresResponse");
        };
        let headers = response_body["headers"]
            .as_object()
            .expect("headers should be an object");
        assert_eq!(
            headers["www-authenticate"]
                .as_str()
                .unwrap(),
            "Bearer realm=\"agent-gateway\""
        );
        assert_eq!(
            headers["content-type"]
                .as_str()
                .unwrap(),
            "application/problem+json"
        );
    }

    #[tokio::test]
    async fn forward_result_preserves_repeated_www_authenticate_values() {
        // Combined x402+MPP (or MPP with multiple payment methods) issues one
        // `WWW-Authenticate` challenge per method — none may be dropped.
        let response = Response::builder()
            .status(StatusCode::PAYMENT_REQUIRED)
            .header("www-authenticate", "Payment realm=\"tg\", method=\"tempo\"")
            .header("www-authenticate", "Payment realm=\"tg\", method=\"stripe\"")
            .body(Body::from("{}"))
            .unwrap();

        let result = axum_response_to_forward_result(response).await;

        let ProcessingResult::RequiresResponse { response_body, .. } = result else {
            panic!("expected RequiresResponse");
        };
        let headers = response_body["headers"]
            .as_object()
            .expect("headers should be an object");
        let values = headers["www-authenticate"]
            .as_array()
            .expect("repeated header should serialize as a JSON array")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 2);
        assert!(values.contains(&"Payment realm=\"tg\", method=\"tempo\""));
        assert!(values.contains(&"Payment realm=\"tg\", method=\"stripe\""));
    }

    #[tokio::test]
    async fn forward_result_preserves_body() {
        let body_json = serde_json::json!({
            "type": "about:blank",
            "title": "Unauthorized",
            "status": 401,
            "detail": "Missing credential: Missing bearer token",
        });
        let body_str = serde_json::to_string(&body_json).unwrap();

        let response = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("content-type", "application/problem+json")
            .body(Body::from(body_str.clone()))
            .unwrap();

        let result = axum_response_to_forward_result(response).await;

        let ProcessingResult::RequiresResponse { response_body, .. } = result else {
            panic!("expected RequiresResponse");
        };
        assert_eq!(
            response_body["body"]
                .as_str()
                .unwrap(),
            body_str
        );
    }

    #[tokio::test]
    async fn forward_result_envelope_has_no_error_field() {
        let response = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::from("{}"))
            .unwrap();

        let result = axum_response_to_forward_result(response).await;

        let ProcessingResult::RequiresResponse { response_body, .. } = result else {
            panic!("expected RequiresResponse");
        };
        assert!(
            response_body
                .get("error")
                .is_none(),
            "envelope must not contain an 'error' field so GW1 uses the transparent pass-through path"
        );
    }

    #[tokio::test]
    async fn forward_result_handles_empty_body() {
        let response = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Body::empty())
            .unwrap();

        let result = axum_response_to_forward_result(response).await;

        let ProcessingResult::RequiresResponse { response_body, .. } = result else {
            panic!("expected RequiresResponse");
        };
        assert_eq!(response_body["status"], 403);
        assert_eq!(
            response_body["body"]
                .as_str()
                .unwrap(),
            ""
        );
    }

    /// The forward-response a failed Target body read answers with.
    async fn forward_error_of(result: Result<String, crate::proxy::upstream_body::UpstreamBodyError>) -> (u64, String) {
        let error = match result {
            Ok(body) => panic!("expected a failed read, got {body:?}"),
            Err(error) => error,
        };
        match ForwardRefusal::from(error)
            .into_forward_response()
            .await
        {
            ProcessingResult::RequiresResponse { response_type, response_body } => {
                assert_eq!(response_type, MessageType::ForwardResponse.to_string());
                (
                    response_body["status"]
                        .as_u64()
                        .unwrap(),
                    response_body["body"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                )
            }
            other => panic!("expected an error ForwardResponse, got {other:?}"),
        }
    }

    const JSON_HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n";
    const SSE_HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";

    #[tokio::test]
    async fn forward_target_body_within_the_limit_is_returned() {
        use crate::proxy::upstream_body::tests::{PATIENT, chunk, limits, upstream};
        use std::time::Duration;
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
        let response =
            upstream(JSON_HEAD.to_string(), vec![(Duration::ZERO, chunk(body)), (Duration::ZERO, chunk(b""))]).await;

        let read =
            read_forward_target_body(response, false, b"", limits(body.len(), Some(PATIENT), PATIENT), "surface-1")
                .await
                .unwrap();

        assert_eq!(read.as_bytes(), body);
    }

    #[tokio::test]
    async fn forward_target_body_over_the_limit_answers_502() {
        use crate::proxy::upstream_body::tests::{PATIENT, chunk, limits, upstream};
        use std::time::Duration;
        let response = upstream(
            JSON_HEAD.to_string(),
            vec![(Duration::ZERO, chunk(&[b'x'; 64])), (Duration::ZERO, chunk(&[b'x'; 64]))],
        )
        .await;

        let result =
            read_forward_target_body(response, false, b"", limits(100, Some(PATIENT), PATIENT), "surface-1").await;

        let (status, body) = forward_error_of(result).await;
        assert_eq!(status, 502);
        assert!(body.contains("Upstream response too large"), "{body}");
    }

    #[tokio::test]
    async fn stalled_forward_target_body_answers_504() {
        use crate::proxy::upstream_body::tests::{PATIENT, chunk, limits, upstream};
        use std::time::Duration;
        let response = upstream(JSON_HEAD.to_string(), vec![(Duration::ZERO, chunk(br#"{"jsonrpc":"#))]).await;

        let result = read_forward_target_body(
            response,
            false,
            b"",
            limits(1024, Some(Duration::from_millis(200)), PATIENT),
            "surface-1",
        )
        .await;

        let (status, body) = forward_error_of(result).await;
        assert_eq!(status, 504);
        assert!(body.contains("Upstream response timed out"), "{body}");
    }

    /// The Target is asked for an uncompressed answer, which is carried back as
    /// text; one compressed all the same is refused rather than corrupted.
    #[tokio::test]
    async fn a_compressed_forward_target_body_answers_502() {
        use crate::proxy::upstream_body::tests::{PATIENT, chunk, limits, upstream};
        use std::time::Duration;
        for (head, is_sse) in [(JSON_HEAD, false), (SSE_HEAD, true)] {
            let head = head.replace("\r\n\r\n", "\r\ncontent-encoding: gzip\r\n\r\n");
            let response =
                upstream(head, vec![(Duration::ZERO, chunk(b"\x1f\x8b\x08")), (Duration::ZERO, chunk(b""))]).await;

            let result =
                read_forward_target_body(response, is_sse, b"", limits(1024, Some(PATIENT), PATIENT), "surface-1")
                    .await;

            let (status, body) = forward_error_of(result).await;
            assert_eq!(status, 502, "sse: {is_sse}");
            assert!(body.contains("Upstream response is compressed"), "sse: {is_sse}: {body}");
        }
    }

    #[tokio::test]
    async fn forward_target_sse_body_is_reduced_to_its_response_and_bounded() {
        use crate::proxy::upstream_body::tests::{PATIENT, chunk, limits, upstream};
        use std::time::Duration;
        let event = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        let response =
            upstream(SSE_HEAD.to_string(), vec![(Duration::ZERO, chunk(event)), (Duration::ZERO, chunk(b""))]).await;
        let read = read_forward_target_body(response, true, b"", limits(1024, Some(PATIENT), PATIENT), "surface-1")
            .await
            .unwrap();
        assert_eq!(read, r#"{"jsonrpc":"2.0","id":1,"result":{}}"#);

        let response = upstream(
            SSE_HEAD.to_string(),
            vec![(Duration::ZERO, chunk(event)), (Duration::ZERO, chunk(event)), (Duration::ZERO, chunk(b""))],
        )
        .await;
        let result =
            read_forward_target_body(response, true, b"", limits(event.len(), Some(PATIENT), PATIENT), "surface-1")
                .await;
        let (status, body) = forward_error_of(result).await;
        assert_eq!(status, 502);
        assert!(body.contains("Upstream response too large"), "{body}");
    }

    /// The GW2 agent-card hop uses the forward's pinned, redirect-free client
    /// and its body bounds: a redirect or an oversized card yields no card.
    #[tokio::test]
    async fn agent_card_fetch_is_bounded_and_does_not_follow_redirects() {
        use crate::proxy::upstream_body::tests::{PATIENT, limits};
        let app = axum::Router::new()
            .route("/card", axum::routing::get(|| async { r#"{"name":"card"}"# }))
            .route("/big", axum::routing::get(|| async { format!(r#"{{"name":"{}"}}"#, "x".repeat(4096)) }))
            .route(
                "/redirect",
                axum::routing::get(|| async {
                    (axum::http::StatusCode::FOUND, [(axum::http::header::LOCATION, "/card")])
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "surface-1", "name": "surface-1",
            "access_point": {"listen_address": "0.0.0.0:9000", "route": "/agent", "protocol": "a2a"},
            "target": {"endpoint": format!("http://{address}")}
        }))
        .unwrap();
        let fetch = |path: &str| {
            let url = format!("http://{address}{path}");
            let surface = &surface;
            async move {
                fetch_agent_card(surface, &url, None, PATIENT, limits(1024, Some(PATIENT), PATIENT), "surface-1").await
            }
        };

        assert_eq!(fetch("/card").await, Some(serde_json::json!({"name": "card"})));
        assert_eq!(fetch("/big").await, None, "an oversized card was read");
        assert_eq!(fetch("/redirect").await, None, "the redirect was followed");
    }

    #[tokio::test]
    async fn forward_result_uses_forward_response_type() {
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(Body::from("ok"))
            .unwrap();

        let result = axum_response_to_forward_result(response).await;

        let ProcessingResult::RequiresResponse { response_type, .. } = result else {
            panic!("expected RequiresResponse");
        };
        assert_eq!(response_type, "https://affinidi.com/atm/client-actions/forward-response");
    }

    const ACCEPTOR_TMP_DID: &str = "did:web:acceptor.example:tmp";
    const INVITER_TMP_DID: &str = "did:web:inviter.example:tmp";

    fn storage_context(storage_root: &std::path::Path) -> serde_json::Value {
        serde_json::json!(storage_root.join("agent_surfaces"))
    }

    fn authcrypt_metadata() -> MessageMetadata {
        MessageMetadata {
            encrypted: true,
            authenticated: true,
            from_key: None,
            extra: serde_json::Value::Null,
        }
    }

    fn make_forward_request_msg(
        storage_root: &std::path::Path,
        from_did: Option<&str>,
        channel_id: &str,
    ) -> ReceivedMessage {
        ReceivedMessage::new(
            "cp-test".to_string(),
            "gw-test".to_string(),
            MessageType::ForwardRequest.to_string(),
            uuid::Uuid::new_v4().to_string(),
            None,
            from_did.map(str::to_string),
            vec!["did:web:receiver.example".to_string()],
            None,
            Some(crate::gateways::connection_points::envelope_replay::now_secs() + 60),
            serde_json::json!({ "channel_id": channel_id, "method": "GET", "path": "/" }),
            authcrypt_metadata(),
        )
        .with_context("agent_surface_storage_path", storage_context(storage_root))
        .with_context(CONNECTION_POINT_DID_CONTEXT_KEY, serde_json::json!("did:web:receiver.example"))
    }

    /// The presentation in an answer over Fabric names the Connection Point
    /// DID that sent the request, and a request with no sender gets none.
    #[tokio::test]
    async fn the_fabric_answer_presentation_names_the_sender_of_the_request() {
        let temp = tempfile::tempdir().unwrap();
        let (issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let identity_fields =
            std::collections::HashMap::from([("agentIdentity".to_string(), serde_json::json!({"name": "backend"}))]);
        let agent_did = issuer
            .issue_or_get_credential(identity_fields.clone(), None, None, None)
            .await
            .unwrap()
            .did;
        let identity_uri = crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION;
        let answer = bytes::Bytes::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {"message": {
                "role": "agent", "parts": [], "extensions": [identity_uri], "metadata": {identity_uri: {"name": "backend"}}
            }}})
            .to_string(),
        );
        let request = make_forward_request_msg(temp.path(), Some("did:peer:2.sender-connection-point"), "ch");
        let receiver = fabric_answer_receiver(&request).unwrap();

        let (signed, _) = crate::a2a::extensions::inject_vp_into_a2a_response(
            &answer,
            &agent_did,
            &identity_fields,
            None,
            &std::sync::Arc::new(issuer),
            "ch",
            Vec::new(),
            Some(receiver.as_str()),
            &Default::default(),
        )
        .await
        .unwrap()
        .expect("the answer carries the identity extension");

        assert_eq!(
            crate::identity::test_helpers::presentation_domains(&serde_json::from_slice(&signed).unwrap()),
            vec![Some("did:peer:2.sender-connection-point".to_string())]
        );
        for sender in [None, Some(""), Some("not-a-did")] {
            assert!(
                fabric_answer_receiver(&make_forward_request_msg(temp.path(), sender, "ch")).is_err(),
                "{sender:?}"
            );
        }
    }

    #[tokio::test]
    async fn redelivered_forward_request_is_dropped_without_a_response() {
        let temp = tempfile::tempdir().unwrap();
        let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");

        use crate::gateways::connection_points::envelope_replay::{EnvelopeRejection, admit_forward_request};

        assert!(
            admit_forward_request(&msg)
                .await
                .is_ok()
        );
        let duplicate = admit_forward_request(&msg)
            .await
            .unwrap_err();
        assert!(matches!(duplicate, EnvelopeRejection::Duplicate { .. }), "{duplicate}");
        assert!(
            matches!(forward_request_envelope_refusal(&msg, duplicate), ProcessingResult::ProcessedNoResponse),
            "a duplicate must produce no ForwardResponse"
        );

        let mut expired = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");
        expired.expires_time = Some(crate::gateways::connection_points::envelope_replay::now_secs() - 1);
        let rejection = admit_forward_request(&expired)
            .await
            .unwrap_err();
        assert!(matches!(rejection, EnvelopeRejection::Expired { .. }), "{rejection}");
        match forward_request_envelope_refusal(&expired, rejection) {
            ProcessingResult::RequiresResponse { response_body, .. } => {
                assert_eq!(response_body["status"], 504, "{response_body}");
            }
            other => panic!("expected a 504 ForwardResponse, got {other:?}"),
        }
    }

    #[test]
    fn refused_pairing_envelope_fails_with_the_rejection() {
        use crate::gateways::connection_points::envelope_replay::EnvelopeRejection;

        let temp = tempfile::tempdir().unwrap();
        let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");
        let rejection = EnvelopeRejection::MissingExpiry;
        match pairing_envelope_refusal(&msg, rejection.clone()) {
            ProcessingResult::Failed { reason } => assert_eq!(reason, format!("Envelope refused: {rejection}")),
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    /// The appliance-wide policy also covers public discovery reads over Fabric,
    /// as on the direct path; only the per-gateway policy skips them.
    #[tokio::test]
    async fn the_appliance_wide_policy_covers_public_fabric_reads() {
        use crate::policies::global_policy::tests::{gw_def, store_with};
        use crate::policies::global_policy::{GlobalAssignment, GlobalPolicyAssignments, PLANE_GATEWAY};
        let manager = crate::policies::GlobalPolicyManager::new();
        manager.set_policy_definition_store(
            store_with(vec![gw_def("deny", "package gateway.policy\ndefault allow = false")]).await,
        );
        let mut assignments = GlobalPolicyAssignments::default();
        assignments
            .assignments
            .insert(
                PLANE_GATEWAY.to_string(),
                vec![GlobalAssignment {
                    policy_id: "deny".to_string(),
                    monitor_only: false,
                }],
            );
        manager
            .refresh(&assignments)
            .await;
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "card", "name": "card",
            "access_point": {"listen_address": "https://gateway.example", "route": "/card", "protocol": "a2a"},
            "target": {"endpoint": "https://agent.example"}
        }))
        .unwrap();
        for (method, path) in [("GET", "/.well-known/agent-card.json"), ("POST", "/rpc")] {
            let result = evaluate_gateway_policy_for_fabric(
                Some(&manager),
                &surface,
                "card",
                method,
                path,
                None,
                Some("did:web:peer.example".into()),
                None,
                None,
                None,
                None,
            )
            .await;
            assert!(
                matches!(result, Err(ForwardRefusal::AppliancePolicyDenied)),
                "{method} {path}: expected the appliance-wide deny, got {result:?}"
            );
        }
    }

    /// The appliance-wide gateway policy sees `input.payment` over Fabric, as it
    /// does on the direct path: whether the request is chargeable and at what rail.
    #[tokio::test]
    async fn the_appliance_wide_policy_sees_the_payment_of_a_fabric_request() {
        use crate::policies::global_policy::tests::{gw_def, store_with};
        use crate::policies::global_policy::{GlobalAssignment, GlobalPolicyAssignments, PLANE_GATEWAY};
        let manager = crate::policies::GlobalPolicyManager::new();
        manager.set_policy_definition_store(
            store_with(vec![gw_def(
                "paid-only",
                "package gateway.policy\ndefault allow = false\nallow if {\n  input.payment.required == true\n  input.payment.rail == \"x402\"\n}",
            )])
            .await,
        );
        let mut assignments = GlobalPolicyAssignments::default();
        assignments
            .assignments
            .insert(
                PLANE_GATEWAY.to_string(),
                vec![GlobalAssignment {
                    policy_id: "paid-only".to_string(),
                    monitor_only: false,
                }],
            );
        manager
            .refresh(&assignments)
            .await;
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "paid", "name": "paid",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
            "target": {"endpoint": "https://agent.example"}
        }))
        .unwrap();
        let payment = |required: bool, rail: Option<&str>| crate::surface_context::PaymentContext {
            required,
            rail: rail.map(str::to_string),
            ..Default::default()
        };
        for (case, input, allowed) in [
            ("chargeable on x402", Some(payment(true, Some("x402"))), true),
            ("chargeable on another rail", Some(payment(true, Some("mpp"))), false),
            ("not chargeable", Some(payment(false, Some("x402"))), false),
            ("no payment context", None, false),
        ] {
            let result = evaluate_gateway_policy_for_fabric(
                Some(&manager),
                &surface,
                "paid",
                "POST",
                "/mcp",
                None,
                Some("did:web:peer.example".into()),
                None,
                None,
                None,
                input.as_ref(),
            )
            .await;
            match (allowed, result) {
                (true, Ok(())) => {}
                (false, Err(ForwardRefusal::AppliancePolicyDenied)) => {}
                (_, other) => panic!("{case}: expected allowed={allowed}, got {other:?}"),
            }
        }
    }

    /// A Fabric receive forward refuses a cloud-metadata Target, and dials an
    /// HTTP Target through a pinned client that returns a redirect instead of
    /// following it.
    #[tokio::test]
    async fn fabric_receive_forwards_dial_a_pinned_target_and_refuse_metadata() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let timeout = std::time::Duration::from_secs(5);
        assert!(
            matches!(
                forward_client_for("http://169.254.169.254/latest/meta-data/", timeout, None).await,
                Err(ForwardClientError::Blocked(_))
            ),
            "a cloud-metadata Target is refused by egress policy, and recorded as a block"
        );

        let followed = Arc::new(AtomicUsize::new(0));
        let hits = followed.clone();
        let app = axum::Router::new()
            .route(
                "/start",
                axum::routing::get(|| async {
                    (axum::http::StatusCode::FOUND, [(axum::http::header::LOCATION, "/internal")])
                }),
            )
            .route(
                "/internal",
                axum::routing::get(move || {
                    hits.fetch_add(1, Ordering::SeqCst);
                    async { "internal" }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });

        let target = format!("http://{address}/start");
        let response = forward_client_for(&target, timeout, None)
            .await
            .expect("a loopback Target is allowed")
            .get(&target)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        assert_eq!(followed.load(Ordering::SeqCst), 0, "the redirect target was fetched");
    }

    /// A forward request that finds every dispatch slot busy is checked as the
    /// task checks it, without being remembered: only one the task would admit
    /// is shed with a 503.
    #[tokio::test]
    async fn saturation_sheds_only_forward_requests_the_task_would_admit() {
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::All,
            Vec::new(),
        )
        .await;
        // The listener's long-lived store.
        let gateways = crate::gateways::FileSystemGatewayStore::new(temp.path().join("gateways"), None)
            .await
            .unwrap();
        let refusal = |message: ReceivedMessage| {
            let gateways = &gateways;
            async move { forward_request_refusal_before_dispatch(&message, Some(gateways)).await }
        };
        let status_of = |refusal: Option<ProcessingResult>| match refusal {
            Some(ProcessingResult::RequiresResponse { response_body, .. }) => response_body["status"].clone(),
            other => panic!("expected a ForwardResponse, got {other:?}"),
        };

        // Admissible, so it is shed; the check does not remember it, so the
        // task still admits it afterwards.
        let fresh = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");
        assert!(
            refusal(fresh.clone())
                .await
                .is_none()
        );
        assert!(
            crate::gateways::connection_points::envelope_replay::admit_forward_request(&fresh)
                .await
                .is_ok()
        );
        // A redelivery of an admitted request gets no reply at all.
        assert!(matches!(refusal(fresh).await, Some(ProcessingResult::ProcessedNoResponse)));

        let mut expired = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");
        expired.expires_time = Some(crate::gateways::connection_points::envelope_replay::now_secs() - 1);
        assert_eq!(status_of(refusal(expired).await), 504);

        let stranger = make_forward_request_msg(temp.path(), Some("did:web:stranger.example"), "surface-1");
        assert_eq!(status_of(refusal(stranger).await), 403);

        let unrouted = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "");
        assert_eq!(status_of(refusal(unrouted).await), 400);
    }

    /// The reader answers a shed request from the listener's store in memory,
    /// never by loading the gateway directory from disk.
    #[tokio::test]
    async fn the_shed_check_reads_the_listeners_store_not_the_disk() {
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::All,
            Vec::new(),
        )
        .await;
        let gateways = crate::gateways::FileSystemGatewayStore::new(temp.path().join("gateways"), None)
            .await
            .unwrap();
        std::fs::remove_dir_all(temp.path().join("gateways")).unwrap();

        let message = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");
        assert!(
            forward_request_refusal_before_dispatch(&message, Some(&gateways))
                .await
                .is_none(),
            "the peer is found in memory"
        );
        // Loading from disk no longer finds the peer.
        match forward_request_refusal_before_dispatch(&message, None).await {
            Some(ProcessingResult::RequiresResponse { response_body, .. }) => assert_eq!(response_body["status"], 403),
            other => panic!("expected a 403 ForwardResponse, got {other:?}"),
        }
    }

    async fn register_gateway(
        storage_root: &std::path::Path,
        did: &str,
        status: crate::gateways::types::GatewayStatus,
        exposure_mode: crate::gateways::types::ExposureMode,
        exposed_channels: Vec<String>,
    ) {
        let store = crate::gateways::FileSystemGatewayStore::new(storage_root.join("gateways"), None)
            .await
            .unwrap();
        let mut gateway = crate::gateways::types::Gateway::new(
            "Peer".to_string(),
            String::new(),
            did.to_string(),
            crate::gateways::types::GatewayType::Remote,
        );
        gateway.status = status;
        gateway.exposure_mode = Some(exposure_mode);
        gateway.exposed_channels = exposed_channels;
        store
            .create(&gateway)
            .await
            .unwrap();
    }

    #[test]
    fn only_a_tenant_owned_peer_is_held_to_its_own_tenant() {
        for (peer, surface, reachable) in [
            (None, None, true),
            (None, Some("tenant-a"), true),
            (Some("tenant-a"), None, true),
            (Some("tenant-a"), Some("tenant-a"), true),
            (Some("tenant-a"), Some("tenant-b"), false),
        ] {
            assert_eq!(fabric_peer_may_reach_surface(peer, surface), reachable, "peer {peer:?}, surface {surface:?}");
        }
    }

    /// `all` mode never lets a tenant-owned peer reach or list another
    /// tenant's surface; an appliance-wide peer is unaffected.
    #[tokio::test]
    async fn a_tenant_peer_with_all_exposure_reaches_only_its_own_tenants_surfaces() {
        use crate::surfaces::AgentSurfaceStore;
        // Surface lookup prefers the process-global surface store, which other
        // tests in this binary can initialise; run in a child process where it
        // is unset, so the lookup reads this test's storage root.
        if std::env::var_os("ATG_FABRIC_TENANT_REACH_CHILD").is_none() {
            let test_name = std::thread::current()
                .name()
                .unwrap()
                .to_string();
            let output = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env("ATG_FABRIC_TENANT_REACH_CHILD", "1")
                .env("RUST_MIN_STACK", "8388608")
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert!(
                output.status.success(),
                "isolated tenant reach check failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let surfaces = crate::surfaces::FileSystemAgentSurfaceStore::new(
            temp.path()
                .join("agent_surfaces"),
        )
        .await
        .unwrap();
        for (id, tenant) in
            [("own-surface", Some("tenant-a")), ("other-surface", Some("tenant-b")), ("shared-surface", None)]
        {
            let mut surface = crate::component_tests::helpers::build_minimal_mcp_surface();
            surface.surface_id = id.to_string();
            surface.tenant_id = tenant.map(str::to_string);
            surfaces
                .save(&surface)
                .await
                .unwrap();
        }
        let gateways = crate::gateways::FileSystemGatewayStore::new(temp.path().join("gateways"), None)
            .await
            .unwrap();
        for (did, tenant) in
            [("did:web:tenant-peer.example", Some("tenant-a")), ("did:web:appliance-peer.example", None)]
        {
            let mut gateway = crate::gateways::types::Gateway::new(
                "Peer".to_string(),
                String::new(),
                did.to_string(),
                crate::gateways::types::GatewayType::Remote,
            );
            gateway.status = crate::gateways::types::GatewayStatus::Active;
            gateway.exposure_mode = Some(crate::gateways::types::ExposureMode::All);
            gateway.tenant_id = tenant.map(str::to_string);
            gateways
                .create(&gateway)
                .await
                .unwrap();
        }

        for (did, channel, admitted) in [
            ("did:web:tenant-peer.example", "own-surface", true),
            ("did:web:tenant-peer.example", "shared-surface", true),
            ("did:web:tenant-peer.example", "other-surface", false),
            ("did:web:appliance-peer.example", "other-surface", true),
        ] {
            let message = make_forward_request_msg(temp.path(), Some(did), channel);
            match authorize_fabric_sender(&message, channel, None).await {
                Ok(_) => assert!(admitted, "{did} reached {channel}"),
                Err(ForwardRefusal::ChannelNotExposed) => assert!(!admitted, "{did} was refused {channel}"),
                Err(other) => panic!("expected ChannelNotExposed, got {other:?}"),
            }
        }

        for (did, mode, exposed) in [
            (
                "did:web:listed-peer.example",
                crate::gateways::types::ExposureMode::List,
                vec!["shared-surface".to_string()],
            ),
            (
                "did:web:closed-peer.example",
                crate::gateways::types::ExposureMode::None,
                vec!["shared-surface".to_string()],
            ),
        ] {
            let mut gateway = crate::gateways::types::Gateway::new(
                "Peer".to_string(),
                String::new(),
                did.to_string(),
                crate::gateways::types::GatewayType::Remote,
            );
            gateway.exposure_mode = Some(mode);
            gateway.exposed_channels = exposed;
            gateways
                .create(&gateway)
                .await
                .unwrap();
        }

        let listed = async |did: &str| {
            let mut listing = make_forward_request_msg(temp.path(), Some(did), "");
            listing.message_type = MessageType::GetSurfaces.to_string();
            let ProcessingResult::RequiresResponse { response_body, .. } = process_get_surfaces(&listing).await else {
                panic!("expected a get-channels response");
            };
            let mut listed: Vec<String> = response_body["channels"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|channel| channel["config_id"].as_str())
                .map(str::to_string)
                .collect();
            listed.sort_unstable();
            listed
        };
        assert_eq!(listed("did:web:tenant-peer.example").await, ["own-surface", "shared-surface"]);
        assert_eq!(listed("did:web:listed-peer.example").await, ["shared-surface"]);
        assert!(
            listed("did:web:closed-peer.example")
                .await
                .is_empty()
        );
    }

    async fn forward_response(message: &ReceivedMessage) -> serde_json::Value {
        match Box::pin(process_forward_request(message)).await {
            ProcessingResult::RequiresResponse { response_type, response_body } => {
                assert_eq!(response_type, MessageType::ForwardResponse.to_string());
                response_body
            }
            other => panic!("expected ForwardResponse, got {other:?}"),
        }
    }

    /// The caller-info and DID identity headers and the caller's cookies a peer
    /// gateway sends, in any case, never reach the agent behind the receiving
    /// surface, and the agent is asked for an uncompressed answer whatever the
    /// peer accepts, as an older sending gateway forwards its caller's value;
    /// the peer's other headers reach the agent.
    #[tokio::test]
    async fn fabric_receive_drops_the_caller_info_headers_a_peer_sends() {
        use crate::surfaces::AgentSurfaceStore;
        // Surface lookup prefers the process-global surface store, which other
        // tests in this binary can initialise; run in a child process where it
        // is unset, so the lookup reads this test's storage root.
        if std::env::var_os("ATG_FABRIC_CALLER_HEADERS_CHILD").is_none() {
            let test_name = std::thread::current()
                .name()
                .unwrap()
                .to_string();
            let output = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env("ATG_FABRIC_CALLER_HEADERS_CHILD", "1")
                .env("RUST_MIN_STACK", "8388608")
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert!(
                output.status.success(),
                "isolated fabric caller-header check failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let target = crate::component_tests::helpers::RecordingTarget::start(axum::http::StatusCode::OK, &[]).await;
        let temp = tempfile::tempdir().unwrap();
        let surfaces = crate::surfaces::FileSystemAgentSurfaceStore::new(
            temp.path()
                .join("agent_surfaces"),
        )
        .await
        .unwrap();
        let mut surface = crate::component_tests::helpers::build_minimal_channel();
        surface.surface_id = "caller-headers".to_string();
        surface.target.endpoint = target.url.clone();
        surfaces
            .save(&surface)
            .await
            .unwrap();
        let mut peer = crate::gateways::types::Gateway::new(
            "Peer".to_string(),
            String::new(),
            "did:web:peer.example".to_string(),
            crate::gateways::types::GatewayType::Remote,
        );
        peer.status = crate::gateways::types::GatewayStatus::Active;
        peer.exposure_mode = Some(crate::gateways::types::ExposureMode::All);
        peer.issuer_did = Some("did:web:peer-gateway.example".to_string());
        let _issuer_dir =
            crate::gateways::test_helpers::install_listener_manager_with_peers(temp.path(), &[peer]).await;

        let mut message = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "caller-headers");
        message.message_body = serde_json::json!({
            "channel_id": "caller-headers", "method": "POST", "path": "/rpc",
            "headers": {
                "content-type": "application/json",
                "X-Caller-DID": "did:web:peer-sent.example",
                "x-caller-identity-source": "verified-presentation",
                "X-Caller-Dna-Uai": "uai:peer-sent",
                "x-gateway-did": "did:web:peer-sent-gateway.example",
                "X-DID-Identity": "did:web:peer-sent-surface.example",
                "X-Did-Signed-Identity": "{\"id\":\"did:web:peer-sent-surface.example\"}",
                "X-Caller-Key": "peer-sent",
                "x_caller_key": "peer-sent",
                "X-Caller-Key-Memory": "peer-sent",
                "Cookie": "__Host-session_token=peer-dashboard-session",
                "Accept-Encoding": "gzip, br",
                "x-peer-context": "kept"
            },
            "body": {"jsonrpc": "2.0", "method": "test", "id": 1}
        });
        let response = forward_response(&message).await;
        assert_eq!(response["status"], 200, "{response}");

        let received = target.received();
        assert_eq!(received.len(), 1, "{response}");
        for name in [
            "x-caller-did",
            "x-caller-identity-source",
            "x-caller-dna-uai",
            "x-gateway-did",
            "x-did-identity",
            "x-did-signed-identity",
            "x-caller-key",
            "x_caller_key",
            "x-caller-key-memory",
            "cookie",
        ] {
            assert!(
                received[0]
                    .get(name)
                    .is_none(),
                "{name} reached the agent: {:?}",
                received[0]
            );
        }
        assert_eq!(received[0]["x-peer-context"], "kept");
        assert_eq!(
            received[0]
                .get_all(axum::http::header::ACCEPT_ENCODING)
                .iter()
                .collect::<Vec<_>>(),
            ["identity"],
            "{:?}",
            received[0]
        );
    }

    #[tokio::test]
    async fn fabric_requests_each_carry_their_own_request_id() {
        // Surface lookup prefers the process-global surface store, which other
        // tests in this binary can initialise; run in a child process where it
        // is unset, so the missing surface is reported as not found.
        if std::env::var_os("ATG_FABRIC_REQUEST_ID_CHILD").is_none() {
            let test_name = std::thread::current()
                .name()
                .unwrap()
                .to_string();
            let output = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env("ATG_FABRIC_REQUEST_ID_CHILD", "1")
                .env("RUST_MIN_STACK", "8388608")
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert!(
                output.status.success(),
                "isolated fabric request id check failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::All,
            Vec::new(),
        )
        .await;

        let mut seen = Vec::new();
        for _ in 0..2 {
            let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "request-id-missing-surface");
            let (response, events) = crate::audit::producer::capture(forward_response(&msg)).await;
            assert_eq!(response["status"], 404, "{response}");
            assert!(!events.is_empty(), "the refused request is recorded");
            let ids: std::collections::HashSet<_> = events
                .iter()
                .map(|event| {
                    event
                        .request_id
                        .clone()
                        .expect("every record carries the request id")
                })
                .collect();
            assert_eq!(ids.len(), 1, "one request, one id");
            seen.extend(ids);
        }
        assert!(seen.iter().all(|id| {
            id.len() == 16
                && id
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        }));
        assert_ne!(seen[0], seen[1], "each request has its own id");
    }

    #[tokio::test]
    async fn forward_request_from_unregistered_sender_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let msg = make_forward_request_msg(temp.path(), Some("did:web:stranger.example"), "surface-1");

        let response = forward_response(&msg).await;

        assert_eq!(response["status"], 403);
        assert_eq!(response["error"], "Sender is not a registered gateway");
    }

    #[tokio::test]
    async fn forward_request_without_sender_did_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let msg = make_forward_request_msg(temp.path(), None, "surface-1");

        let response = forward_response(&msg).await;

        assert_eq!(response["status"], 403);
        assert_eq!(response["error"], "Sender is not a registered gateway");
    }

    #[tokio::test]
    async fn forward_request_from_gateway_awaiting_approval_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::AwaitingApproval,
            crate::gateways::types::ExposureMode::All,
            vec![],
        )
        .await;
        let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");

        let response = forward_response(&msg).await;

        assert_eq!(response["status"], 403);
        assert_eq!(response["error"], "Sender is not a registered gateway");
    }

    #[tokio::test]
    async fn forward_request_to_channel_not_exposed_to_sender_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::List,
            vec!["surface-2".to_string()],
        )
        .await;
        let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");

        let response = forward_response(&msg).await;

        assert_eq!(response["status"], 403);
        assert_eq!(response["error"], "Channel is not exposed to sender");
    }

    #[tokio::test]
    async fn forward_request_from_peer_exposed_nothing_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::None,
            vec!["surface-1".to_string()],
        )
        .await;
        let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");

        let response = forward_response(&msg).await;

        assert_eq!(response["status"], 403);
        assert_eq!(response["error"], "Channel is not exposed to sender");
    }

    #[tokio::test]
    async fn forward_request_to_listed_channel_passes_sender_check() {
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::List,
            vec!["surface-1".to_string()],
        )
        .await;
        let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");

        let response = forward_response(&msg).await;

        assert_ne!(response["status"], 403, "a listed surface must pass the sender check");
    }

    // The sender check passes and processing reaches channel resolution, which
    // is where an unknown channel is reported.
    #[tokio::test]
    async fn forward_request_from_active_gateway_passes_sender_check() {
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::All,
            vec![],
        )
        .await;
        let msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");

        let response = forward_response(&msg).await;

        // Past the sender gate. What happens next is channel resolution, which depends on
        // process-global surface-store state this test does not own, so assert only that the
        // sender was not refused.
        assert_ne!(response["status"], 403, "an Active registered peer must pass the sender check");
    }

    #[tokio::test]
    async fn forward_request_logs_payment_signature_presence_without_its_value() {
        const PAYMENT_SIGNATURE_MARKER: &str = "payment-signature-marker-9b2d";
        const QUERY_MARKER: &str = "query-marker-4e7a";
        let temp = tempfile::tempdir().unwrap();
        register_gateway(
            temp.path(),
            "did:web:peer.example",
            crate::gateways::types::GatewayStatus::Active,
            crate::gateways::types::ExposureMode::All,
            vec![],
        )
        .await;
        let mut msg = make_forward_request_msg(temp.path(), Some("did:web:peer.example"), "surface-1");
        msg.message_body["path"] = serde_json::json!(format!("/pay?token={QUERY_MARKER}"));
        msg.message_body["headers"] = serde_json::json!({ "PAYMENT-SIGNATURE": PAYMENT_SIGNATURE_MARKER });
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let response = forward_response(&msg).await;

        let text = logs.text();
        assert_ne!(response["status"], 403);
        assert!(text.contains("PAYMENT-SIGNATURE present"), "{text}");
        assert!(text.contains("Forwarding GET /pay?token=<redacted> to channel surface-1"), "{text}");
        assert!(!text.contains(PAYMENT_SIGNATURE_MARKER), "{text}");
        assert!(!text.contains(QUERY_MARKER), "{text}");
    }

    #[tokio::test]
    async fn basic_message_logs_type_id_and_length_without_content() {
        const CONTENT_MARKER: &str = "basic-message-content-marker-3f8c";
        let msg = make_handshake_msg(
            "https://didcomm.org/basicmessage/2.0/message",
            None,
            serde_json::json!({ "content": CONTENT_MARKER }),
        );
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let result = process_basic_message(&msg).await;

        let text = logs.text();
        assert!(matches!(result, ProcessingResult::ProcessedNoResponse));
        assert!(
            text.contains(&format!(
                "Processing basic message {} (https://didcomm.org/basicmessage/2.0/message) from Some(\"did:web:peer.example:tmp\"): {} content bytes",
                msg.didcomm_message_id,
                CONTENT_MARKER.len()
            )),
            "{text}"
        );
        assert!(!text.contains(CONTENT_MARKER), "{text}");
    }

    const INVITATION_MESSAGE_ID: &str = "invitation-msg-1";

    async fn store_invitation(
        storage_root: &std::path::Path,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> crate::gateways::connection_points::types::GatewayConnectionPoint {
        let connection_point = invitation(expires_at);
        save_connection_point(storage_root, &connection_point).await;
        connection_point
    }

    fn invitation(
        expires_at: Option<chrono::DateTime<chrono::Utc>>
    ) -> crate::gateways::connection_points::types::GatewayConnectionPoint {
        crate::gateways::connection_points::types::GatewayConnectionPoint::new(
            "gw-test".to_string(),
            "mediator-test".to_string(),
            INVITER_TMP_DID.to_string(),
            "Invitation".to_string(),
            String::new(),
            "oob-123".to_string(),
            "https://mediator.example/oob?_oobid=oob-123".to_string(),
            serde_json::json!({ "@id": INVITATION_MESSAGE_ID }),
            expires_at,
            crate::gateways::connection_points::ConnectionPointType::User,
            "s3cret".to_string(),
        )
    }

    async fn save_connection_point(
        storage_root: &std::path::Path,
        connection_point: &crate::gateways::connection_points::types::GatewayConnectionPoint,
    ) {
        let store = crate::gateways::connection_points::FileSystemConnectionPointStore::new(
            storage_root.join("connection_points"),
        )
        .await
        .unwrap();
        store
            .update(connection_point)
            .await
            .unwrap();
    }

    fn did_key_identity() -> (String, affinidi_tdk_common::secrets_resolver::secrets::Secret) {
        let mut key = affinidi_tdk_common::secrets_resolver::secrets::Secret::generate_ed25519(None, None);
        let multibase = key
            .get_public_keymultibase()
            .unwrap();
        let did = format!("did:key:{multibase}");
        key.id = format!("{did}#{multibase}");
        (did, key)
    }

    fn setup_body(
        channel_did: &str,
        proof: Option<&str>,
    ) -> serde_json::Value {
        let mut body = serde_json::json!({ "channel_did": channel_did, "secret": "s3cret" });
        if let Some(proof) = proof {
            body["channel_did_proof"] = serde_json::json!(proof);
        }
        body
    }

    fn make_connection_setup_msg(
        storage_root: &std::path::Path,
        connection_point_id: &str,
        body: serde_json::Value,
    ) -> ReceivedMessage {
        make_connection_setup_msg_with_thid(storage_root, connection_point_id, body, None)
    }

    fn make_connection_setup_msg_with_thid(
        storage_root: &std::path::Path,
        connection_point_id: &str,
        body: serde_json::Value,
        thid: Option<&str>,
    ) -> ReceivedMessage {
        let mut message = ReceivedMessage::new(
            connection_point_id.to_string(),
            "gw-test".to_string(),
            MessageType::ConnectionSetup.to_string(),
            uuid::Uuid::new_v4().to_string(),
            thid.map(str::to_string),
            Some(ACCEPTOR_TMP_DID.to_string()),
            vec![INVITER_TMP_DID.to_string()],
            None,
            None,
            body,
            authcrypt_metadata(),
        );
        message.pthid = Some(INVITATION_MESSAGE_ID.to_string());
        message.with_context("agent_surface_storage_path", storage_context(storage_root))
    }

    async fn init_resolver() {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .expect("shared DID resolver");
    }

    fn failure_reason(result: &ProcessingResult) -> &str {
        match result {
            ProcessingResult::Failed { reason } => reason,
            _ => panic!("expected Failed"),
        }
    }

    /// The logged detail of a setup refused on an unusable invitation, checking the acceptor
    /// it would tell is the setup's sender.
    fn unusable_reason(result: &ProcessingResult) -> &str {
        match result {
            ProcessingResult::OOBInvitationUnusable { acceptor_temporary_did, reason } => {
                assert_eq!(acceptor_temporary_did, ACCEPTOR_TMP_DID);
                reason
            }
            other => panic!("expected OOBInvitationUnusable, got {other:?}"),
        }
    }

    #[test]
    fn channel_did_proof_verifies_against_the_signing_key_document() {
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let doc = serde_json::json!({
            "id": did,
            "verificationMethod": [
                { "id": key.id, "type": "Multikey", "publicKeyMultibase": key.get_public_keymultibase().unwrap() }
            ]
        });

        let verified = crate::didauth::verify::verify_challenge_response_with_doc(
            &did,
            &proof,
            &challenge,
            &channel_did_proof_config(),
            &doc,
        )
        .unwrap();

        assert_eq!(verified.did, did);
        assert_eq!(verified.kid, key.id);
        assert_eq!(verified.alg, "EdDSA");
    }

    #[tokio::test]
    async fn connection_setup_without_channel_did_proof_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let (did, _) = did_key_identity();
        let msg = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, None));

        let result = process_connection_setup(&msg).await;

        assert!(failure_reason(&result).contains("channel_did_proof"), "{result:?}");
    }

    #[tokio::test]
    async fn connection_setup_envelope_is_processed_once() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let msg = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, Some(&proof)));

        let first = process_connection_setup(&msg).await;
        assert!(matches!(first, ProcessingResult::OOBConnectionSetup(_)), "{first:?}");

        let replayed = process_connection_setup(&msg).await;
        assert!(failure_reason(&replayed).contains("already processed"), "{replayed:?}");
    }

    // The seen set is populated only once the sender has proven control of its
    // channel_did, so a refused envelope does not block a later valid one and
    // an unauthenticated sender cannot fill the set.
    #[tokio::test]
    async fn connection_setup_refused_before_verification_is_not_remembered() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let (did, key) = did_key_identity();
        let unproven = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, None));
        let refused = process_connection_setup(&unproven).await;
        assert!(failure_reason(&refused).contains("channel_did_proof"), "{refused:?}");

        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let mut proven = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, Some(&proof)));
        proven.didcomm_message_id = unproven
            .didcomm_message_id
            .clone();

        let result = process_connection_setup(&proven).await;
        assert!(matches!(result, ProcessingResult::OOBConnectionSetup(_)), "{result:?}");
    }

    // An attacker names a victim DID and its real key id but can only sign with
    // their own key.
    #[tokio::test]
    async fn connection_setup_with_proof_from_another_key_is_refused() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let (victim_did, victim_key) = did_key_identity();
        let (_, mut attacker_key) = did_key_identity();
        attacker_key.id = victim_key.id.clone();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &victim_did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&attacker_key), &challenge).unwrap();
        let msg = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&victim_did, Some(&proof)));

        let result = process_connection_setup(&msg).await;

        assert!(failure_reason(&result).starts_with("Invalid channel_did_proof"), "{result:?}");
    }

    #[tokio::test]
    async fn connection_setup_with_proof_bound_to_another_sender_is_refused() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge("did:web:someone.else:tmp", INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let msg = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, Some(&proof)));

        let result = process_connection_setup(&msg).await;

        assert!(failure_reason(&result).starts_with("Invalid channel_did_proof"), "{result:?}");
    }

    #[tokio::test]
    async fn connection_setup_on_expired_invitation_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let connection_point =
            store_invitation(temp.path(), Some(chrono::Utc::now() - chrono::Duration::minutes(1))).await;
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let msg = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, Some(&proof)));

        let result = process_connection_setup(&msg).await;

        assert_eq!(unusable_reason(&result), "invitation has expired");
    }

    #[tokio::test]
    async fn connection_setup_on_unknown_connection_point_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        store_invitation(temp.path(), None).await;
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let msg = make_connection_setup_msg(temp.path(), "cp-missing", setup_body(&did, Some(&proof)));

        let result = process_connection_setup(&msg).await;

        assert_eq!(unusable_reason(&result), "connection point not found");
    }

    #[tokio::test]
    async fn connection_setup_with_valid_proof_succeeds() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point =
            store_invitation(temp.path(), Some(chrono::Utc::now() + chrono::Duration::hours(1))).await;
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        let msg = make_connection_setup_msg(temp.path(), &connection_point.id, setup_body(&did, Some(&proof)));

        let result = process_connection_setup(&msg).await;

        match result {
            ProcessingResult::OOBConnectionSetup(setup) => {
                assert_eq!(setup.acceptor_temporary_did, ACCEPTOR_TMP_DID);
                assert_eq!(setup.acceptor_secure_did, did);
                assert_eq!(setup.invitation_id, "oob-123");
                assert_eq!(setup.secret, "s3cret");
            }
            other => panic!("expected OOBConnectionSetup, got {other:?}"),
        }
    }

    async fn proven_setup_msg(
        storage_root: &std::path::Path,
        connection_point_id: &str,
    ) -> ReceivedMessage {
        let (did, key) = did_key_identity();
        let challenge = channel_did_proof_challenge(ACCEPTOR_TMP_DID, INVITER_TMP_DID, &did);
        let proof = sign_channel_did_proof(std::slice::from_ref(&key), &challenge).unwrap();
        make_connection_setup_msg(storage_root, connection_point_id, setup_body(&did, Some(&proof)))
    }

    async fn invitation_store(
        storage_root: &std::path::Path
    ) -> crate::gateways::connection_points::FileSystemConnectionPointStore {
        crate::gateways::connection_points::FileSystemConnectionPointStore::new(storage_root.join("connection_points"))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn redeeming_an_invitation_refuses_a_later_setup() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let store = invitation_store(temp.path()).await;

        let redeemed = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap();

        assert_eq!(redeemed.id, connection_point.id);
        assert_eq!(redeemed.use_count, 1);
        assert!(
            redeemed
                .last_used_at
                .is_some()
        );
        assert_eq!(
            store
                .get(&connection_point.id)
                .await
                .unwrap()
                .unwrap()
                .use_count,
            1
        );
        let later = process_connection_setup(&proven_setup_msg(temp.path(), &connection_point.id).await).await;
        assert_eq!(unusable_reason(&later), "invitation has already been used");
        assert_eq!(
            redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
                .await
                .unwrap_err(),
            InvitationRefusal::Unusable("invitation has already been used".to_string())
        );
    }

    #[tokio::test]
    async fn a_released_invitation_accepts_the_retried_setup() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let store = invitation_store(temp.path()).await;
        redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap();

        release_invitation(&store, &connection_point.id).await;

        assert_eq!(
            store
                .get(&connection_point.id)
                .await
                .unwrap()
                .unwrap()
                .use_count,
            0
        );
        let retry = process_connection_setup(&proven_setup_msg(temp.path(), &connection_point.id).await).await;
        assert!(matches!(retry, ProcessingResult::OOBConnectionSetup(_)), "retry was refused: {retry:?}");
        let redeemed = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap();
        assert_eq!(redeemed.use_count, 1);
    }

    #[tokio::test]
    async fn releasing_an_unused_invitation_leaves_it_unused() {
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let store = invitation_store(temp.path()).await;

        release_invitation(&store, &connection_point.id).await;
        release_invitation(&store, "missing-connection-point").await;

        assert_eq!(
            store
                .get(&connection_point.id)
                .await
                .unwrap()
                .unwrap()
                .use_count,
            0
        );
    }

    #[tokio::test]
    async fn redeeming_keeps_edits_made_after_the_setup_arrived() {
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = store_invitation(temp.path(), None).await;
        let store = invitation_store(temp.path()).await;
        connection_point.name = "Renamed".to_string();
        store
            .update(&connection_point)
            .await
            .unwrap();

        let redeemed = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap();

        assert_eq!(redeemed.name, "Renamed");
        assert_eq!(
            store
                .get(&connection_point.id)
                .await
                .unwrap()
                .unwrap()
                .name,
            "Renamed"
        );
    }

    #[tokio::test]
    async fn redeeming_with_a_wrong_secret_leaves_the_invitation_unused() {
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let store = invitation_store(temp.path()).await;

        let refused = redeem_invitation(&store, INVITER_TMP_DID, "wrong")
            .await
            .unwrap_err();

        assert_eq!(refused, InvitationRefusal::InvalidSecret);
        assert_eq!(
            store
                .get(&connection_point.id)
                .await
                .unwrap()
                .unwrap()
                .use_count,
            0
        );
    }

    #[tokio::test]
    async fn redeeming_an_invitation_without_a_secret_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = invitation(None);
        connection_point.secret = String::new();
        save_connection_point(temp.path(), &connection_point).await;
        let store = invitation_store(temp.path()).await;

        let refused = redeem_invitation(&store, INVITER_TMP_DID, "")
            .await
            .unwrap_err();

        assert_eq!(refused, InvitationRefusal::InvalidSecret);
    }

    #[tokio::test]
    async fn redeeming_an_invitation_disabled_or_deleted_after_the_setup_arrived_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = store_invitation(temp.path(), None).await;
        let store = invitation_store(temp.path()).await;
        connection_point.enabled = false;
        store
            .update(&connection_point)
            .await
            .unwrap();

        let disabled = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap_err();
        store
            .delete(&connection_point.id)
            .await
            .unwrap();
        let deleted = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap_err();

        assert_eq!(disabled, InvitationRefusal::Unusable("connection point is disabled".to_string()));
        assert_eq!(deleted, InvitationRefusal::Unusable("connection point not found".to_string()));
        assert!(
            store
                .get(&connection_point.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    struct DeletesAfterRead {
        inner: crate::gateways::connection_points::FileSystemConnectionPointStore,
    }

    #[async_trait::async_trait]
    impl ConnectionPointStore for DeletesAfterRead {
        async fn create(
            &self,
            cp: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        ) -> anyhow::Result<()> {
            self.inner.create(cp).await
        }

        async fn get(
            &self,
            id: &str,
        ) -> anyhow::Result<Option<crate::gateways::connection_points::types::GatewayConnectionPoint>> {
            let read = self.inner.get(id).await?;
            self.inner.delete(id).await?;
            Ok(read)
        }

        async fn list_all(
            &self
        ) -> anyhow::Result<Vec<crate::gateways::connection_points::types::GatewayConnectionPoint>> {
            let read = self.inner.list_all().await?;
            for cp in &read {
                self.inner
                    .delete(&cp.id)
                    .await?;
            }
            Ok(read)
        }

        async fn list_by_gateway(
            &self,
            gateway_id: &str,
        ) -> anyhow::Result<Vec<crate::gateways::connection_points::types::GatewayConnectionPoint>> {
            self.inner
                .list_by_gateway(gateway_id)
                .await
        }

        async fn update(
            &self,
            cp: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        ) -> anyhow::Result<()> {
            self.inner.update(cp).await
        }

        async fn update_if_exists(
            &self,
            cp: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        ) -> anyhow::Result<bool> {
            self.inner
                .update_if_exists(cp)
                .await
        }

        async fn delete(
            &self,
            id: &str,
        ) -> anyhow::Result<()> {
            self.inner.delete(id).await
        }
    }

    #[tokio::test]
    async fn redeeming_an_invitation_deleted_before_the_write_is_refused_and_not_recreated() {
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let store = DeletesAfterRead {
            inner: invitation_store(temp.path()).await,
        };

        let refused = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap_err();

        assert_eq!(refused, InvitationRefusal::Unusable("connection point not found".to_string()));
        assert!(
            store
                .inner
                .get(&connection_point.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .inner
                .list_all()
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn releasing_an_invitation_deleted_before_the_write_does_not_recreate_it() {
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let inner = invitation_store(temp.path()).await;
        redeem_invitation(&inner, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap();
        let store = DeletesAfterRead { inner };

        release_invitation(&store, &connection_point.id).await;

        assert!(
            store
                .inner
                .get(&connection_point.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .inner
                .list_all()
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn redeeming_a_system_connection_point_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = invitation(None);
        connection_point.cp_type = crate::gateways::connection_points::ConnectionPointType::OobResponder;
        save_connection_point(temp.path(), &connection_point).await;
        let store = invitation_store(temp.path()).await;

        let refused = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap_err();

        assert_eq!(refused, InvitationRefusal::Unavailable("connection point is not an invitation".to_string()));
    }

    #[tokio::test]
    async fn connection_setup_on_a_disabled_invitation_tells_the_acceptor() {
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = invitation(None);
        connection_point.enabled = false;
        save_connection_point(temp.path(), &connection_point).await;

        let result = process_connection_setup(&proven_setup_msg(temp.path(), &connection_point.id).await).await;

        assert_eq!(unusable_reason(&result), "connection point is disabled");
    }

    #[tokio::test]
    async fn redeeming_a_used_disabled_or_deleted_invitation_tells_the_acceptor_it_cant_be_used() {
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = store_invitation(temp.path(), None).await;
        let store = invitation_store(temp.path()).await;
        redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap();
        let used = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap_err();
        connection_point.enabled = false;
        store
            .update(&connection_point)
            .await
            .unwrap();
        let disabled = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap_err();
        store
            .delete(&connection_point.id)
            .await
            .unwrap();
        let deleted = redeem_invitation(&store, INVITER_TMP_DID, "s3cret")
            .await
            .unwrap_err();

        for refusal in [used, disabled, deleted] {
            assert_eq!(refusal.rejection_reason(), Some(INVITATION_UNUSABLE_REASON), "{refusal:?}");
        }
    }

    #[test]
    fn every_unusable_invitation_gets_the_same_rejection_reason() {
        for detail in [
            "invitation has already been used",
            "invitation has expired",
            "connection point is disabled",
            "connection point not found",
        ] {
            let refusal = InvitationRefusal::Unusable(detail.to_string());
            assert_eq!(refusal.rejection_reason(), Some("This invitation can't be used any more. Ask for a new one."));
            assert_eq!(refusal.detail(), detail);
        }
        assert_eq!(InvitationRefusal::InvalidSecret.rejection_reason(), Some("Invalid connection secret"));
        assert_eq!(InvitationRefusal::InvalidSecret.detail(), "Invalid connection secret");
    }

    #[test]
    fn a_refusal_that_is_not_about_the_invitation_is_not_answered() {
        for detail in ["connection point is not an invitation", "failed to list connection points: disk"] {
            let refusal = InvitationRefusal::Unavailable(detail.to_string());
            assert_eq!(refusal.rejection_reason(), None);
            assert_eq!(refusal.detail(), detail);
        }
    }

    const NOT_THIS_INVITATION: &str = "connection-setup does not reference this invitation";

    #[tokio::test]
    async fn connection_setup_naming_another_invitation_is_refused() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let mut msg = proven_setup_msg(temp.path(), &connection_point.id).await;
        msg.pthid = Some("another-invitation".to_string());

        let result = process_connection_setup(&msg).await;

        assert_eq!(failure_reason(&result), NOT_THIS_INVITATION);
    }

    #[tokio::test]
    async fn connection_setup_without_pthid_is_refused() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let connection_point = store_invitation(temp.path(), None).await;
        let mut msg = proven_setup_msg(temp.path(), &connection_point.id).await;
        msg.pthid = None;

        let result = process_connection_setup(&msg).await;

        assert_eq!(failure_reason(&result), NOT_THIS_INVITATION);
    }

    #[tokio::test]
    async fn connection_setup_on_invitation_without_recorded_id_is_refused() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = invitation(None);
        connection_point.oob_message = serde_json::json!({});
        save_connection_point(temp.path(), &connection_point).await;
        let msg = proven_setup_msg(temp.path(), &connection_point.id).await;

        let result = process_connection_setup(&msg).await;

        assert_eq!(failure_reason(&result), NOT_THIS_INVITATION);
    }

    #[tokio::test]
    async fn connection_setup_on_system_connection_point_is_refused() {
        init_resolver().await;
        for cp_type in [
            crate::gateways::connection_points::ConnectionPointType::OobResponder,
            crate::gateways::connection_points::ConnectionPointType::OobAcceptor,
            crate::gateways::connection_points::ConnectionPointType::System,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let mut connection_point = invitation(None);
            connection_point.cp_type = cp_type.clone();
            save_connection_point(temp.path(), &connection_point).await;
            let msg = proven_setup_msg(temp.path(), &connection_point.id).await;

            let result = process_connection_setup(&msg).await;

            assert_eq!(failure_reason(&result), "connection point is not an invitation", "{cp_type:?}");
        }
    }

    #[tokio::test]
    async fn connection_setup_on_invitation_without_secret_is_refused() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = invitation(None);
        connection_point.secret = String::new();
        save_connection_point(temp.path(), &connection_point).await;
        let msg = proven_setup_msg(temp.path(), &connection_point.id).await;

        let result = process_connection_setup(&msg).await;

        assert_eq!(failure_reason(&result), "invitation has no secret");
    }

    #[tokio::test]
    async fn connection_setup_on_used_invitation_is_refused() {
        init_resolver().await;
        let temp = tempfile::tempdir().unwrap();
        let mut connection_point = invitation(None);
        connection_point.use_count = 1;
        save_connection_point(temp.path(), &connection_point).await;
        let msg = proven_setup_msg(temp.path(), &connection_point.id).await;

        let result = process_connection_setup(&msg).await;

        assert_eq!(unusable_reason(&result), "invitation has already been used");
    }

    fn x402_requirement(pay_to: &str) -> crate::config::types::X402PaymentRequirement {
        crate::config::types::X402PaymentRequirement {
            scheme: "exact".to_string(),
            network: "eip155:1".to_string(),
            amount: "1000".to_string(),
            asset: "0x123".to_string(),
            recipient_id: String::new(),
            pay_to: pay_to.to_string(),
            max_timeout_seconds: 300,
            extra: None,
        }
    }

    fn x402_payment_signature(
        accepted: &crate::config::types::X402PaymentRequirement,
        nonce: &str,
    ) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(
            serde_json::to_vec(&serde_json::json!({
                "x402Version": 2,
                "accepted": accepted,
                "payload": {"signature": "0xsig", "nonce": nonce}
            }))
            .unwrap(),
        )
    }

    fn x402_requester_body(
        accepted: &crate::config::types::X402PaymentRequirement,
        nonce: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "verification_id": "verification-1",
            "payment_signature": x402_payment_signature(accepted, nonce),
            "payment_requirement": accepted,
            "network": accepted.network,
            "channel_id": "surface-1",
            "resource": "/resource/surface-1",
        })
    }

    fn response_body(result: ProcessingResult) -> (String, serde_json::Value) {
        match result {
            ProcessingResult::RequiresResponse { response_type, response_body } => (response_type, response_body),
            _ => panic!("expected a RequiresResponse result"),
        }
    }

    #[tokio::test]
    async fn a_peer_verify_request_is_refused_without_verifying() {
        let message = make_handshake_msg(
            MessageType::X402VerifyRequest.as_str(),
            None,
            x402_requester_body(&x402_requirement("0x456"), &uuid::Uuid::new_v4().to_string()),
        );

        let (response_type, body) =
            response_body(process_message_internal(&message, &MessageType::X402VerifyRequest).await);

        assert_eq!(response_type, MessageType::X402VerifyResponse.to_string());
        assert_eq!(body, serde_json::json!({"valid": false, "error": "facilitator_disabled"}));
    }

    #[tokio::test]
    async fn an_unsolicited_verify_response_is_dropped() {
        let message = make_handshake_msg(
            MessageType::X402VerifyResponse.as_str(),
            None,
            serde_json::json!({
                "valid": true,
                "payment": {"x402Version": 2, "accepted": x402_requirement("0x456"), "payload": {}},
                "channel_id": "surface-1",
            }),
        );

        let result = process_message_internal(&message, &MessageType::X402VerifyResponse).await;

        assert!(matches!(result, ProcessingResult::ProcessedNoResponse));
    }

    #[tokio::test]
    async fn a_peer_settle_request_is_refused_without_settling() {
        let message = make_handshake_msg(
            MessageType::X402SettleRequest.as_str(),
            None,
            serde_json::json!({
                "payment": {
                    "x402Version": 2,
                    "accepted": x402_requirement("0x456"),
                    "payload": {"signature": "0xsig", "nonce": "peer-settle"}
                },
                "channel_id": "surface-1",
            }),
        );

        let (response_type, body) =
            response_body(process_message_internal(&message, &MessageType::X402SettleRequest).await);

        assert_eq!(response_type, MessageType::X402SettleResponse.to_string());
        assert_eq!(body, serde_json::json!({"settled": false, "error": "facilitator_disabled"}));
    }

    #[tokio::test]
    async fn a_peer_settlement_record_is_dropped_without_a_reply() {
        let message = make_handshake_msg(
            MessageType::X402SettleRequest.as_str(),
            None,
            serde_json::json!({"action": "record", "correlation_id": "peer-record", "payment": {}}),
        );

        let result = process_message_internal(&message, &MessageType::X402SettleRequest).await;

        assert!(matches!(result, ProcessingResult::ProcessedNoResponse), "a peer settlement record got a reply");
    }

    #[tokio::test]
    async fn an_unsolicited_settle_response_is_dropped() {
        let message = make_handshake_msg(
            MessageType::X402SettleResponse.as_str(),
            Some("settle-unasked"),
            serde_json::json!({"settled": true, "transaction_id": "0xabc", "network": "eip155:1"}),
        );

        let result = process_message_internal(&message, &MessageType::X402SettleResponse).await;

        assert!(matches!(result, ProcessingResult::ProcessedNoResponse), "a settle response got a reply");
    }

    #[test]
    fn a_fabric_received_a2a_proxy_request_follows_target_source_auth() {
        use crate::config::credential_policy::{CredentialPolicyConfig, RuleMode, TEST_CREDENTIAL_POLICY};
        use crate::proxy::handler::CallerAssertion::{Authenticated, Unauthenticated};
        let unchecked: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "received-proxy", "name": "received-proxy",
            "access_point": {"listen_address": "https://gateway.example", "route": "/p", "protocol": "a2a"},
            "target": {"endpoint": "a2a-proxy://proxy-1"}
        }))
        .unwrap();
        let mut checked = unchecked.clone();
        checked
            .access_point
            .caller_authentication = Some(
            serde_json::from_value(serde_json::json!({"methods": [{"type": "api_key", "secret_id": "caller-key",
                "extraction": {"source": "http_header", "field": "X-Caller"}}]}))
            .unwrap(),
        );
        let callers_under = |mode: RuleMode, surface: &crate::config::agent_surface::AgentSurface| {
            let policy: &'static CredentialPolicyConfig = Box::leak(Box::new(CredentialPolicyConfig {
                target_source_auth: mode,
                ..CredentialPolicyConfig::default()
            }));
            TEST_CREDENTIAL_POLICY.sync_scope(policy, || {
                [false, true].map(|failed| a2a_proxy_receive_caller(surface, "POST", "/p", failed))
            })
        };
        assert_eq!(callers_under(RuleMode::Warn, &unchecked), [Authenticated, Unauthenticated]);
        assert_eq!(callers_under(RuleMode::Enforce, &unchecked), [Unauthenticated, Unauthenticated]);
        assert_eq!(callers_under(RuleMode::Enforce, &checked), [Authenticated, Unauthenticated]);
    }

    #[test]
    fn fabric_receive_drops_a_header_named_like_a_delegated_credential_header() {
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "name": "received",
            "access_point": {"listen_address": "https://gateway.example", "route": "/r", "protocol": "mcp",
                "header_metadata_mapping": {"headers": [{"header": "X-Tenant", "field": "tenant"}]}},
            "target": {"endpoint": "https://api.example.com"},
            "outbound_credentials": [{"credential_provider_id": "vendor",
                "inject_as": {"type": "custom_header", "name": "X-Vendor-Token", "format": "{value}"}}]
        }))
        .unwrap();
        let credential_headers = crate::proxy::handler::target_credential_header_names(&surface);
        let owned = |key: &str| {
            gateway_owned_receive_header(
                key,
                &["X-Caller-Key", "X-Second-Caller-Key"],
                &credential_headers,
                surface
                    .access_point
                    .header_metadata_mapping
                    .as_ref(),
            )
        };
        for key in ["X_Vendor_Token", "x-vendor-token", "X-VENDOR_TOKEN"] {
            assert_eq!(owned(key), Some("credential"), "{key}");
        }
        assert_eq!(owned("x-caller-key"), Some("source auth credential"));
        assert_eq!(owned("x-second-caller-key"), Some("source auth credential"));
        assert_eq!(owned("X_Caller_Key"), Some("source auth credential"));
        assert_eq!(owned("x-caller-did"), Some("caller-info"));
        assert_eq!(owned("x-tenant"), Some("mapped"));
        for key in [
            "TRACEPARENT",
            "tracestate",
            "X-GATEWAY-TRACE-ID",
            "X-Gateway-Trace-Id",
            "X_Gateway_Trace_Id",
            "x-gateway_trace-id",
        ] {
            assert_eq!(owned(key), Some("trace"), "{key}");
        }
        for key in ["X-Vendor-Tokens", "X-Partner-Context"] {
            assert_eq!(owned(key), None, "{key}");
        }
    }
}

#[cfg(test)]
mod channel_did_proof_tests {
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn base64url(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    #[tokio::test]
    async fn a_did_auth_answer_failure_does_not_refuse_a_connection_setup_proof() {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .unwrap();
        let signing_key = SigningKey::from_bytes(&[73u8; 32]);
        let mut multicodec_key = vec![0xed, 0x01];
        multicodec_key.extend_from_slice(
            &signing_key
                .verifying_key()
                .to_bytes(),
        );
        let key_fragment = format!("z{}", bs58::encode(multicodec_key).into_string());
        let did = format!("did:key:{key_fragment}");
        // Failed in both DID Auth answer pools.
        crate::didauth::verify::remember_failed_resolution(&did, &super::channel_did_proof_config());
        crate::didauth::verify::remember_failed_resolution(
            &did,
            &crate::source_auth::models::DidAuthAuthConfig {
                allowed_dids: vec![did.clone()],
                ..super::channel_did_proof_config()
            },
        );
        let header = serde_json::json!({ "alg": "EdDSA", "kid": format!("{did}#{key_fragment}") });
        let now = chrono::Utc::now().timestamp();
        let payload = serde_json::json!({ "challenge": "setup-challenge", "iat": now, "exp": now + 300 });
        let signing_input = format!(
            "{}.{}",
            base64url(&serde_json::to_vec(&header).unwrap()),
            base64url(&serde_json::to_vec(&payload).unwrap())
        );
        let proof = format!(
            "{signing_input}.{}",
            base64url(
                &signing_key
                    .sign(signing_input.as_bytes())
                    .to_bytes()
            )
        );

        let verified = super::verify_channel_did_proof(&did, &proof, "setup-challenge").await;

        assert!(verified.is_ok(), "{verified:?}");
    }
}
