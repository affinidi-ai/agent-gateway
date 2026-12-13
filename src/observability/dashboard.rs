use axum::{
    Extension, Json,
    extract::{Query, State},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;
use tracing::error;

use crate::auth_manager::middleware::{AuthGuardOk, RbacGuard, caller_allows};
use crate::auth_manager::pat::PatContext;
use crate::delegation_vault::read_scope::VaultReader;
use crate::identity::IdentityStore;
use crate::identity::display_name::{ManagedDisplayName, managed_surfaces_by_did, resolve_managed_display_name};
use crate::identity::filesystem::{CredentialRotation, IdentityOrigin, ManagedSlot};
use crate::identity::target_card_names::{CardLocation, TargetCardNameService};
use crate::integrations::filesystem::NotificationStore;
use crate::mcp_proxies::filesystem::McpProxyStore;
use crate::metrics::MetricsStore;
use crate::observability::caller_names::{CallerNameService, DisplayNameSource};
use crate::observability::identity_view::{
    CredentialPrincipal, PrincipalNames, credential_principal, naming_for, with_target_card_name,
};
use crate::trust_registry_verification::recorder_status::{
    RecorderState, RecorderStatus, TrustRecorderStatusStore, global_store,
};
use crate::{config::GatewayConfig, observability::system_metrics::SystemInfo};

// Store proxy start time
static PROXY_START_TIME: std::sync::OnceLock<SystemTime> = std::sync::OnceLock::new();

pub fn init_start_time() {
    PROXY_START_TIME.get_or_init(SystemTime::now);
}

type ChangedAt = std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, DateTime<Utc>>>>;

/// How long a surface delete or API key withdrawal is kept for dashboard deltas; a delta whose
/// `since` is older re-sends every identity ([`identities_changed_since`]).
const WITHDRAWN_MEMORY: chrono::TimeDelta = chrono::TimeDelta::hours(24);

/// Notes `id` as changed now in `changes`, forgetting what changed longer than
/// [`WITHDRAWN_MEMORY`] ago.
fn record_changed(
    changes: &ChangedAt,
    id: &str,
) {
    if let Ok(mut changes) = changes.lock() {
        let now = Utc::now();
        changes.retain(|_, at| now - *at < WITHDRAWN_MEMORY);
        changes.insert(id.to_string(), now);
    }
}

static DELETED_SURFACES: ChangedAt = std::sync::LazyLock::new(Default::default);

/// Notes that this node deleted `surface_id`, so the next dashboard delta re-sends the
/// identities linked to it.
pub(crate) fn record_surface_deleted(surface_id: &str) {
    record_changed(&DELETED_SURFACES, surface_id);
}

static WITHDRAWN_API_KEYS: ChangedAt = std::sync::LazyLock::new(Default::default);

/// Notes that this node revoked or deleted the API key `key_id`, so the next dashboard delta
/// re-sends the identities whose DID comes from it.
pub(crate) fn record_api_key_withdrawn(key_id: &str) {
    record_changed(&WITHDRAWN_API_KEYS, key_id);
}

fn api_keys_withdrawn_since(since: DateTime<Utc>) -> std::collections::HashSet<String> {
    WITHDRAWN_API_KEYS
        .lock()
        .map(|revoked| {
            revoked
                .iter()
                .filter(|(_, at)| **at > since)
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn surfaces_deleted_since(since: DateTime<Utc>) -> std::collections::HashSet<String> {
    DELETED_SURFACES
        .lock()
        .map(|deleted| {
            deleted
                .iter()
                .filter(|(_, at)| **at > since)
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Clone)]
pub struct DashboardState {
    pub config: Arc<GatewayConfig>,
    pub network_config: Arc<crate::config::NetworkConfig>,
    pub identity_store: Arc<dyn IdentityStore>,
    pub metrics_store: Arc<MetricsStore>,
    pub vc_issuer: Arc<crate::identity::VCIssuer>,
    pub ws_state: Arc<crate::server::WsState>,
    pub task_monitor: Option<Arc<crate::observability::TaskMonitor>>,
    pub channel_manager: Arc<crate::server::SurfaceTaskManager>,
    pub connection_point_listener_manager: Option<Arc<crate::gateways::ConnectionPointListenerManager>>,
    pub mcp_proxy_store: Option<Arc<crate::mcp_proxies::FileSystemMcpProxyStore>>,
    #[allow(dead_code)]
    pub mcp_server_manager: Option<Arc<crate::mcp_proxies::handlers::McpServerManager>>,
    pub notification_store: Option<Arc<crate::integrations::FileSystemNotificationStore>>,
    pub auth_state: Option<Arc<crate::auth::AuthState>>,
    #[allow(dead_code)]
    pub trust_registry_listener_manager: Option<Arc<crate::trust_registries::TrustRegistryListenerManager>>,
    pub system_metrics_store: Option<Arc<crate::observability::SystemMetricsStore>>,
    pub agent_surface_store: Option<Arc<crate::surfaces::FileSystemAgentSurfaceStore>>,
}

#[derive(Serialize, Deserialize)]
pub struct DashboardStats {
    pub total_identities: usize,
    pub identities: Vec<IdentityInfo>,
    pub channels: Vec<SurfaceInfo>,
    pub ports: PortInfo,
    pub metrics: MetricsData,
    pub proxy_info: ProxyInfo,
    pub tasks: Option<TasksInfo>,
    pub connection_point_tasks: Option<ConnectionPointTasksInfo>,
    pub mcp_proxy_tasks: Option<McpProxyTasksInfo>,
    pub unread_count: usize,
}

/// Delta/incremental update response - only returns what changed
#[derive(Serialize, Deserialize)]
pub struct DashboardDelta {
    /// Server timestamp of this response
    pub timestamp: i64,
    /// What changed since last request
    pub changes: DashboardChanges,
}

#[derive(Serialize, Deserialize, Default)]
pub struct DashboardChanges {
    /// Metrics updates (always included)
    pub metrics: Option<MetricsDelta>,
    /// Log updates (only if logs changed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<LogsDelta>,
    /// Channel updates (only if channels changed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channels: Option<ChannelsDelta>,
    /// Identity updates (only if identities changed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identities: Option<IdentitiesDelta>,
    /// Tasks updates (only if tasks changed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tasks: Option<TasksDelta>,
    /// Unread notification count
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread_count: Option<usize>,
}

impl DashboardChanges {
    /// Compute a lightweight fingerprint of the meaningful data in this delta,
    /// ignoring time-series bucket timestamps (which shift every cycle).
    /// Used to suppress duplicate WS broadcasts when nothing really changed.
    pub fn content_hash(&self) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();

        if let Some(m) = &self.metrics {
            for p in &m.new_time_series_points {
                // Hash only counts, not timestamp
                (p.count, p.rule_accepts, p.rule_denies, p.failed, p.gateway_faults).hash(&mut h);
            }
            m.new_latency_points
                .len()
                .hash(&mut h);
            for p in &m.new_latency_points {
                p.avg_latency_ms
                    .to_bits()
                    .hash(&mut h);
                p.sample_count.hash(&mut h);
            }
            m.total_connections
                .hash(&mut h);
            m.avg_latency
                .map(|v| v.to_bits())
                .hash(&mut h);
            m.channel_stats
                .len()
                .hash(&mut h);
        }

        self.logs
            .is_some()
            .hash(&mut h);
        if let Some(logs) = &self.logs {
            logs.new_entries
                .len()
                .hash(&mut h);
        }
        self.channels
            .is_some()
            .hash(&mut h);
        self.identities
            .is_some()
            .hash(&mut h);
        self.tasks
            .is_some()
            .hash(&mut h);
        self.unread_count.hash(&mut h);

        h.finish()
    }
}

#[derive(Serialize, Deserialize)]
pub struct MetricsDelta {
    /// New time series points since last request
    pub new_time_series_points: Vec<crate::metrics::TimeSeriesPoint>,
    /// New latency time series points since last request
    pub new_latency_points: Vec<crate::metrics::LatencyTimeSeriesPoint>,
    /// Bucket interval used (in seconds) - frontend should reset if this changes
    pub bucket_seconds: i64,
    /// Updated counter values (all connection types)
    pub total_connections: usize,
    pub avg_latency: Option<f64>,
    pub avg_request_latency: Option<f64>,
    pub avg_response_latency: Option<f64>,
    /// Updated channel stats (agent-to-agent)
    pub channel_stats: Vec<crate::metrics::SurfaceStats>,
    pub identity_channel_stats: Vec<crate::metrics::IdentityChannelStats>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct LogEntry {
    /// Unix timestamp in milliseconds when log was written
    pub timestamp: i64,
    /// Log message without timestamp/color codes
    pub message: String,
    /// Log level (INFO, WARN, ERROR, DEBUG, TRACE)
    pub level: String,
    /// Byte offset of this line in the log file (used for ordering)
    pub file_position: u64,
}

#[derive(Serialize, Deserialize)]
pub struct LogsDelta {
    /// New log entries since last sync
    pub new_entries: Vec<LogEntry>,
}

#[derive(Serialize, Deserialize)]
pub struct ChannelsDelta {
    pub added: Vec<SurfaceInfo>,
    pub updated: Vec<SurfaceInfo>,
    pub removed: Vec<String>, // config_ids
}

#[derive(Serialize, Deserialize)]
pub struct IdentitiesDelta {
    pub total_identities: usize,
    pub added: Vec<IdentityInfo>,
    pub updated: Vec<IdentityInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct TasksDelta {
    pub tasks: TasksInfo,
    pub connection_point_tasks: Option<ConnectionPointTasksInfo>,
    pub mcp_proxy_tasks: Option<McpProxyTasksInfo>,
}

/// Query parameters for incremental updates
#[derive(Deserialize)]
pub struct DashboardQuery {
    /// Unix timestamp of last request (for filtering new data)
    #[serde(default)]
    pub since: Option<i64>,
    /// Session token for user-specific data (e.g., notifications)
    #[serde(default)]
    pub session_token: Option<String>,
    /// Requested bucket interval in seconds (e.g., 30, 60, 300)
    #[serde(default)]
    pub bucket_seconds: Option<i64>,
    /// Filter to specific channel by config_id
    #[serde(default)]
    pub surface_id: Option<String>,
    /// Filter to specific gateway by ID
    #[serde(default)]
    pub gateway_id: Option<String>,
    /// Filter to specific identity by DID
    #[serde(default)]
    pub identity_did: Option<String>,
    /// Surface dashboard transit-point slice. Accepted values:
    ///   * unset / empty → aggregated (AP + every TP)
    ///   * `__ap__`      → Access Point only (`transit_point` is `None`)
    ///   * `<alias>`     → only the named Transit Point
    #[serde(default)]
    pub transit_point: Option<String>,
    /// Byte offset of the last log entry received by the client.
    /// When provided, the server returns only entries after this position.
    #[serde(default)]
    pub since_log_position: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct ProxyInfo {
    pub did: String,
    /// Dedicated DID used for trust registry DIDComm communications.
    /// This is a separate identity from the main gateway DID.
    /// Trust registry administrators should allow-list this DID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_registry_did: Option<String>,
    pub uptime_seconds: u64,
    pub uptime_formatted: String,
    pub extensions_enabled: bool,
    pub watched_extensions: Vec<String>,
    pub proxy_domain: String,
    pub log_entries: Vec<LogEntry>,
    pub did_document: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
pub struct MetricsData {
    pub total_connections: usize,
    pub avg_latency: Option<f64>,
    pub avg_request_latency: Option<f64>,
    pub avg_response_latency: Option<f64>,
    pub connections_window_minutes: u64,
    pub latency_window_minutes: u64,
    pub bucket_seconds: i64,
    pub time_series: Vec<crate::metrics::TimeSeriesPoint>,
    pub channel_stats: Vec<crate::metrics::SurfaceStats>,
    pub source_dest_stats: Vec<crate::metrics::SourceDestStats>,
    pub latency_stats: Vec<crate::metrics::LatencyStats>,
    pub latency_time_series: Vec<crate::metrics::LatencyTimeSeriesPoint>,
    pub identity_channel_stats: Vec<crate::metrics::IdentityChannelStats>,
}

#[derive(Serialize, Deserialize)]
pub struct IdentityInfo {
    pub did: String,
    pub created_at: String,
    pub identity_hash: String,
    pub agent_identity: serde_json::Value,
    pub usage_count: u64,
    pub last_used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_config_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_name: Option<String>,
    pub is_local: bool,
    pub verified: bool,
    #[serde(default)]
    pub channel_usage: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<IdentityOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name_source: Option<DisplayNameSource>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub display_name_verified: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub display_name_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    /// Every surface this identity is linked to was deleted.
    pub surface_deleted: bool,
    /// Every surface this identity is linked to was deleted, or the API key its DID comes from
    /// is revoked or deleted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_principal: Option<CredentialPrincipal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_surfaces: Vec<ManagedSurfaceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_recorder: Option<RecorderStatus>,
    /// For a DID managed on several surfaces, the surface whose Trust Recorder outcome
    /// `trust_recorder` shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_recorder_surface: Option<ManagedSurfaceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<ManagedSlot>,
    /// Number of credential rotations, listed by `GET /v1/identities/by-hash/{identity_hash}/rotations`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rotation_count: usize,
}

/// A live surface where a DID is the managed agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedSurfaceInfo {
    pub surface_id: String,
    pub surface_name: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Serialize, Deserialize)]
pub struct SurfaceInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_id: Option<String>,
    pub name: String,
    pub description: String,
    pub listen_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub target_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fabric_target_name: Option<String>,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_rules: Option<serde_json::Value>,
    pub rule_count: usize,
    pub accept_count: u64,
    pub deny_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_metadata: Option<crate::config::CustomMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_custom_metadata: Option<crate::config::CustomMetadata>,
    pub gateway_faults: usize,
    pub last_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_type: Option<crate::config::SurfaceType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<crate::config::ChannelProtocol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<crate::config::RateLimitConfig>,
    #[serde(default)]
    pub opa_enabled: bool,
    #[serde(default)]
    pub mcp_tool_policies: Vec<crate::config::McpToolPolicy>,
    #[serde(default)]
    pub mcp_tool_policies_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<crate::config::TimeoutConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry: Option<crate::config::RetryConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circuit_breaker: Option<crate::config::CircuitBreakerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mirror: Option<crate::config::MirrorConfig>,
    /// Whether this channel is published in the gateway's DID document
    #[serde(default)]
    pub publish_to_did_document: bool,
    /// x402 payment configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_policy: Option<crate::config::X402Config>,
    /// MPP payment configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mpp_policy: Option<crate::mpp::MppConfig>,
    /// agent-pay payment configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_pay_policy: Option<crate::config::agent_surface::AgentPayPolicy>,
    /// `unsupported_legacy` when the surface carries an enabled local x402 or
    /// MPP policy, which makes every request answer 503.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_status: Option<String>,
    /// Supported A2A extensions (e.g., UCP)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_extensions: Vec<String>,
    /// Primary A2A extension for this channel
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_extension: Option<String>,
    /// Number of unique agent identities that have been extracted in this channel
    #[serde(default)]
    pub identity_count: usize,
    /// Last activity timestamp for this channel
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_activity: Option<String>,
    /// Target authentication configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_auth: Option<crate::config::TargetAuthConfig>,
    /// Trust Recorder — writes records to configured trust registries on
    /// the MA→AP response leg. Mirrors `access_point.trust_recorder`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_recorder: Option<crate::config::types::TrustRecorderConfig>,
    /// Unified source authentication configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_auth: Option<crate::source_auth::SourceAuthConfig>,
    /// Managed identity configuration (payload-extraction based DID assignment)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_identity: Option<crate::source_auth::ManagedIdentityConfig>,
    /// Issuer ID — agents created through this channel are registered under this issuer
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_id: Option<String>,
    /// Outbound listen address
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_listen_address: Option<String>,
    /// Outbound credential bindings for delegation
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outbound_credentials: Vec<crate::config::OutboundCredentialBinding>,
}

#[derive(Serialize, Deserialize)]
pub struct PortInfo {
    pub proxy_channels: Vec<String>,
    pub identity_http: Option<u16>,
    pub identity_https: Option<u16>,
}

#[derive(Serialize, Deserialize)]
pub struct TasksInfo {
    pub summary: crate::observability::TaskStatsSummary,
    pub tasks: Vec<crate::observability::TaskInfo>,
    pub metrics: Vec<crate::observability::TaskMetrics>,
}

#[derive(Serialize, Deserialize)]
pub struct ConnectionPointTasksInfo {
    pub summary: ConnectionPointTasksSummary,
    pub tasks: Vec<ConnectionPointTaskInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct ConnectionPointTasksSummary {
    pub total_listeners: usize,
    pub connected: usize,
    pub reconnecting: usize,
    pub failed: usize,
    pub total_messages: u64,
    pub total_errors: u64,
}

#[derive(Serialize, Deserialize)]
pub struct ConnectionPointTaskInfo {
    pub id: String,
    pub name: String,
    pub task_type: String,
    pub gateway_did: String,
    pub mediator_did: String,
    pub status: String,
    pub started_at: String,
    pub last_activity: Option<String>,
    pub message_count: u64,
    pub error_count: u64,
    pub reconnect_attempts: u64,
}

#[derive(Serialize, Deserialize)]
pub struct McpProxyTasksInfo {
    pub summary: McpProxyTasksSummary,
    pub tasks: Vec<McpProxyTaskInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct McpProxyTasksSummary {
    pub total_proxies: usize,
    pub active: usize,
    pub disabled: usize,
}

#[derive(Serialize, Deserialize)]
pub struct McpProxyTaskInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub status: String,
    pub proxy_path: String,
    pub base_url: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Translate a raw `transit_point` query-string value into a
/// `TransitPointFilter`. The wire format is intentionally tiny so it is
/// easy to thread through `?transit_point=…` URLs:
///   * unset / empty       → `Aggregated`
///   * the literal `__ap__` → `AccessPoint` (Access Point only)
///   * any other value     → `TransitPoint(value)`
pub(crate) fn parse_tp_filter(raw: Option<&str>) -> crate::metrics::TransitPointFilter {
    use crate::metrics::TransitPointFilter;
    match raw.map(str::trim) {
        None | Some("") => TransitPointFilter::Aggregated,
        Some("__ap__") => TransitPointFilter::AccessPoint,
        Some(alias) => TransitPointFilter::TransitPoint(alias.to_string()),
    }
}

/// Apply a transit-point predicate to a list of `LogEntry`s in place.
///   * unset / empty       → keep everything
///   * `__ap__`            → drop entries containing `[TP:`
///   * `<alias>`           → keep only entries containing `[TP:<alias>]`
pub(crate) fn apply_tp_log_filter(
    entries: &mut Vec<LogEntry>,
    raw: Option<&str>,
) {
    match raw.map(str::trim) {
        None | Some("") => {}
        Some("__ap__") => {
            entries.retain(|e| !e.message.contains("[TP:"));
        }
        Some(alias) => {
            let needle = format!("[TP:{}]", alias);
            entries.retain(|e| e.message.contains(&needle));
        }
    }
}

/// Computes a full (unfiltered) dashboard delta for the WS broadcast.
/// Delegates to `compute_dashboard_delta` with no filters so all sections
/// (metrics, logs, channels, identities, tasks) are included; each
/// connection drops the log section unless its user holds `logs.view`.
async fn compute_broadcast_delta(
    state: &DashboardState,
    since_epoch: Option<i64>,
    since_log_position: Option<u64>,
) -> DashboardDelta {
    let query = DashboardQuery {
        since: since_epoch,
        session_token: None,
        bucket_seconds: Some(
            state
                .metrics_store
                .get_bucket_seconds(),
        ),
        surface_id: None,
        gateway_id: None,
        identity_did: None,
        transit_point: None,
        since_log_position,
    };
    match compute_dashboard_delta(state, &query, true).await {
        Ok(delta) => delta,
        Err(e) => {
            tracing::warn!("Failed to compute broadcast delta: {}", e);
            DashboardDelta {
                timestamp: Utc::now().timestamp(),
                changes: DashboardChanges::default(),
            }
        }
    }
}

/// Core logic for computing a dashboard delta. Used by the HTTP handler and
/// the periodic WebSocket broadcast task. The log file is read only when
/// `include_logs` is set.
pub async fn compute_dashboard_delta(
    state: &DashboardState,
    query: &DashboardQuery,
    include_logs: bool,
) -> Result<DashboardDelta, String> {
    let now = Utc::now();
    let since_timestamp = query
        .since
        .map(|ts| DateTime::from_timestamp(ts, 0).unwrap_or(now - chrono::Duration::hours(1)));

    let mut changes = DashboardChanges::default();

    // Determine bucket interval from query or use auto
    let bucket_seconds = query
        .bucket_seconds
        .unwrap_or(0);
    let actual_bucket_seconds = if bucket_seconds > 0 {
        bucket_seconds
    } else {
        // Auto mode: select bucket based on window
        let window_minutes = state
            .metrics_store
            .get_connections_window_minutes();
        if window_minutes < 10 {
            30 // 30 seconds
        } else if window_minutes < 60 {
            60 // 1 minute
        } else {
            300 // 5 minutes
        }
    };

    // Check if filters are active
    let has_filters = query.surface_id.is_some()
        || query.gateway_id.is_some()
        || query.identity_did.is_some()
        || query
            .transit_point
            .as_deref()
            .is_some_and(|s| !s.is_empty());

    let tp_filter = parse_tp_filter(query.transit_point.as_deref());

    // Get time series - use filtered version if filters are active, otherwise get all data
    let filtered_time_series = if has_filters {
        state
            .metrics_store
            .get_filtered_time_series(
                actual_bucket_seconds,
                query.surface_id.as_deref(),
                query.gateway_id.as_deref(),
                query.identity_did.as_deref(),
                &tp_filter,
            )
            .await
    } else {
        state
            .metrics_store
            .get_time_series_seconds(actual_bucket_seconds)
            .await
    };

    // Get latency time series - use filtered version if filters are active
    let filtered_latency_series = if has_filters {
        state
            .metrics_store
            .get_filtered_latency_time_series(
                actual_bucket_seconds,
                query.surface_id.as_deref(),
                query.gateway_id.as_deref(),
                query.identity_did.as_deref(),
                &tp_filter,
            )
            .await
    } else {
        state
            .metrics_store
            .get_latency_time_series(actual_bucket_seconds)
            .await
    };

    // Filter to only new/changed buckets if 'since' provided
    let new_time_series = if let Some(since) = since_timestamp {
        // Calculate what the last bucket timestamp would have been
        // Round 'since' down to bucket boundary to get last known bucket
        let since_epoch = since.timestamp();
        let last_bucket = (since_epoch / actual_bucket_seconds) * actual_bucket_seconds;

        // Only send buckets AFTER OR INCLUDING the last known bucket
        // (The last bucket may have gotten new data since the last sync)
        let filtered: Vec<_> = filtered_time_series
            .into_iter()
            .filter(|point| {
                DateTime::parse_from_rfc3339(&point.timestamp)
                    .map(|dt| dt.timestamp() >= last_bucket)
                    .unwrap_or(false)
            })
            .collect();

        // Fill in zero buckets from last_bucket to now if no data exists
        // This keeps the graph marching forward even with no traffic
        if !filtered.is_empty() {
            let first_new_bucket = DateTime::parse_from_rfc3339(&filtered[0].timestamp)
                .map(|dt| dt.timestamp())
                .unwrap_or(since_epoch);

            // Fill gaps between last_bucket and first new data
            let mut gap_buckets = Vec::new();
            let mut bucket_time = last_bucket + actual_bucket_seconds;
            while bucket_time < first_new_bucket {
                let bucket_dt = DateTime::from_timestamp(bucket_time, 0).unwrap_or_else(Utc::now);
                gap_buckets.push(crate::metrics::TimeSeriesPoint {
                    timestamp: bucket_dt.to_rfc3339(),
                    count: 0,
                    rule_accepts: 0,
                    rule_denies: 0,
                    failed: 0,
                    gateway_faults: 0,
                });
                bucket_time += actual_bucket_seconds;
            }

            // Prepend gap buckets
            gap_buckets.extend(filtered);
            gap_buckets
        } else {
            // No data at all, fill from last_bucket to now
            let mut zero_buckets = Vec::new();
            let now_epoch = now.timestamp();
            let mut bucket_time = last_bucket + actual_bucket_seconds;

            // Don't create too many buckets (cap at 100)
            let max_buckets = 100;
            let mut count = 0;

            while bucket_time <= now_epoch && count < max_buckets {
                let bucket_dt = DateTime::from_timestamp(bucket_time, 0).unwrap_or_else(Utc::now);
                zero_buckets.push(crate::metrics::TimeSeriesPoint {
                    timestamp: bucket_dt.to_rfc3339(),
                    count: 0,
                    rule_accepts: 0,
                    rule_denies: 0,
                    failed: 0,
                    gateway_faults: 0,
                });
                bucket_time += actual_bucket_seconds;
                count += 1;
            }

            zero_buckets
        }
    } else {
        // First sync: return all buckets
        filtered_time_series
    };

    let new_latency_points = if let Some(since) = since_timestamp {
        // Calculate what the last bucket timestamp would have been
        // Round 'since' down to bucket boundary to get last known bucket
        let since_epoch = since.timestamp();
        let last_bucket = (since_epoch / actual_bucket_seconds) * actual_bucket_seconds;

        // Only send buckets AFTER OR INCLUDING the last known bucket
        // (The last bucket may have gotten new data since the last sync)
        filtered_latency_series
            .into_iter()
            .filter(|point| {
                DateTime::parse_from_rfc3339(&point.timestamp)
                    .map(|dt| dt.timestamp() >= last_bucket)
                    .unwrap_or(false)
            })
            .collect()
    } else {
        filtered_latency_series
    };

    // When filters are active, only include filtered time series data
    // Aggregate stats (channel_stats, etc.) are unfiltered so only include them when no filters
    let has_filters = query.surface_id.is_some() || query.gateway_id.is_some() || query.identity_did.is_some();

    changes.metrics = Some(MetricsDelta {
        new_time_series_points: new_time_series,
        new_latency_points,
        bucket_seconds: actual_bucket_seconds,
        total_connections: if has_filters {
            0
        } else {
            state
                .metrics_store
                .get_total_connections()
                .await
        },
        avg_latency: if has_filters {
            None
        } else {
            state
                .metrics_store
                .get_average_latency()
                .await
        },
        avg_request_latency: if has_filters {
            None
        } else {
            state
                .metrics_store
                .get_average_request_latency()
                .await
        },
        avg_response_latency: if has_filters {
            None
        } else {
            state
                .metrics_store
                .get_average_response_latency()
                .await
        },
        channel_stats: if has_filters {
            Vec::new()
        } else {
            state
                .metrics_store
                .get_channel_stats()
                .await
        },
        identity_channel_stats: if let Some(ref channel_id) = query.surface_id {
            // Filter identity stats for this channel
            state
                .metrics_store
                .get_identity_channel_stats()
                .await
                .into_iter()
                .filter(|stat| &stat.channel_config_id == channel_id)
                .collect()
        } else {
            state
                .metrics_store
                .get_identity_channel_stats()
                .await
        },
    });

    changes.logs = delta_logs(
        state
            .config
            .logging
            .log_directory
            .clone(),
        query,
        include_logs,
    )
    .await;

    // Channels: Include only if any channel modified since 'since' timestamp
    let current_config = state
        .channel_manager
        .get_config()
        .await;
    let all_channels = build_channel_list(&current_config, &state.metrics_store).await;

    if let Some(since) = since_timestamp {
        // Filter channels modified since the given timestamp
        let modified_channels: Vec<SurfaceInfo> = all_channels
            .into_iter()
            .filter(|ch| {
                ch.last_activity
                    .as_ref()
                    .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                    .map(|dt| dt.with_timezone(&Utc) > since)
                    .unwrap_or(false)
            })
            .collect();

        if !modified_channels.is_empty() {
            changes.channels = Some(ChannelsDelta {
                added: vec![],
                updated: modified_channels,
                removed: vec![],
            });
        }
    } else {
        // First sync: return all channels
        changes.channels = Some(ChannelsDelta {
            added: all_channels,
            updated: vec![],
            removed: vec![],
        });
    }

    // Identities: Include only if any identity modified since 'since' timestamp
    let all_identities = build_identity_list(
        &state.identity_store,
        &current_config,
        &state.metrics_store,
        state
            .agent_surface_store
            .as_ref(),
    )
    .await
    .map_err(|(_status, msg)| msg)?;

    if let Some(since) = since_timestamp {
        let renamed: std::collections::HashSet<String> = CallerNameService::global()
            .changed_since(since)
            .into_iter()
            .collect();
        let renamed_surfaces: std::collections::HashSet<String> = TargetCardNameService::global()
            .changed_since(since)
            .into_iter()
            .collect();
        let recorder_changed = match global_store() {
            Some(recorder_status) => {
                recorder_status
                    .changed_dids_since(since)
                    .await
            }
            None => std::collections::HashSet::new(),
        };
        let modified_identities =
            identities_changed_since(all_identities, since, &renamed, &renamed_surfaces, &recorder_changed);

        if !modified_identities.is_empty() {
            changes.identities = Some(IdentitiesDelta {
                total_identities: modified_identities.len(),
                added: modified_identities,
                updated: vec![],
            });
        }
    } else {
        // First sync: return all identities
        changes.identities = Some(IdentitiesDelta {
            total_identities: all_identities.len(),
            added: all_identities,
            updated: vec![],
        });
    }

    // Tasks: Always include all tasks (not filtered by timestamp)
    // The frontend needs the complete task list to properly display all active tasks
    if let Some(task_monitor) = &state.task_monitor {
        let summary = task_monitor
            .get_summary()
            .await;
        let all_tasks = task_monitor
            .get_all_tasks()
            .await;
        let metrics = task_monitor
            .get_all_metrics()
            .await;

        // Get connection point listener information if available
        let connection_point_tasks = if let Some(listener_manager) = &state.connection_point_listener_manager {
            let listeners = listener_manager
                .get_active_listeners()
                .await;

            let mut total_messages = 0u64;
            let mut total_errors = 0u64;
            let mut connected = 0usize;
            let mut reconnecting = 0usize;
            let mut failed = 0usize;

            let mut tasks = Vec::new();

            for listener in listeners {
                let metrics = listener.metrics.read().await;

                total_messages += metrics.message_count;
                total_errors += metrics.error_count;

                match metrics.status {
                    crate::gateways::ConnectionStatus::Connected => connected += 1,
                    crate::gateways::ConnectionStatus::Reconnecting => reconnecting += 1,
                    crate::gateways::ConnectionStatus::Failed => failed += 1,
                }

                let status = match metrics.status {
                    crate::gateways::ConnectionStatus::Connected => "connected",
                    crate::gateways::ConnectionStatus::Reconnecting => "reconnecting",
                    crate::gateways::ConnectionStatus::Failed => "failed",
                };

                // Map connection point type to user-friendly task type
                let task_type = match &listener.cp_type {
                    crate::gateways::connection_points::ConnectionPointType::User => "User-Created",
                    crate::gateways::connection_points::ConnectionPointType::OobInviter => "OOB Inviter",
                    crate::gateways::connection_points::ConnectionPointType::OobResponder => "OOB Responder",
                    crate::gateways::connection_points::ConnectionPointType::OobAcceptor => "OOB Acceptor",
                    crate::gateways::connection_points::ConnectionPointType::System => "System",
                };

                tasks.push(ConnectionPointTaskInfo {
                    id: listener.id.clone(),
                    name: listener.name.clone(),
                    task_type: task_type.to_string(),
                    gateway_did: listener.gateway_did.clone(),
                    mediator_did: listener.mediator_did.clone(),
                    status: status.to_string(),
                    started_at: metrics
                        .started_at
                        .to_rfc3339(),
                    last_activity: metrics
                        .last_activity
                        .map(|dt| dt.to_rfc3339()),
                    message_count: metrics.message_count,
                    error_count: metrics.error_count,
                    reconnect_attempts: metrics.reconnect_attempts,
                });
            }

            Some(ConnectionPointTasksInfo {
                summary: ConnectionPointTasksSummary {
                    total_listeners: tasks.len(),
                    connected,
                    reconnecting,
                    failed,
                    total_messages,
                    total_errors,
                },
                tasks,
            })
        } else {
            None
        };

        // Get MCP proxy information if available
        let mcp_proxy_tasks = if let Some(proxy_store) = &state.mcp_proxy_store {
            match proxy_store.list_all().await {
                Ok(proxies) => {
                    let mut active = 0usize;
                    let mut disabled = 0usize;

                    let mut tasks = Vec::new();

                    for proxy in proxies {
                        match proxy.status {
                            crate::mcp_proxies::types::McpProxyStatus::Active => active += 1,
                            crate::mcp_proxies::types::McpProxyStatus::Disabled => disabled += 1,
                        }

                        let status = match proxy.status {
                            crate::mcp_proxies::types::McpProxyStatus::Active => "active",
                            crate::mcp_proxies::types::McpProxyStatus::Disabled => "disabled",
                        };

                        tasks.push(McpProxyTaskInfo {
                            id: proxy.id.clone(),
                            name: proxy.name.clone(),
                            description: proxy.description.clone(),
                            status: status.to_string(),
                            proxy_path: proxy.full_path(),
                            base_url: proxy.base_url.clone(),
                            created_at: proxy.created_at.to_rfc3339(),
                            updated_at: proxy.updated_at.to_rfc3339(),
                        });
                    }

                    Some(McpProxyTasksInfo {
                        summary: McpProxyTasksSummary {
                            total_proxies: tasks.len(),
                            active,
                            disabled,
                        },
                        tasks,
                    })
                }
                Err(e) => {
                    tracing::warn!("Failed to list MCP proxies for dashboard: {}", e);
                    None
                }
            }
        } else {
            None
        };

        // Always include task information (not filtered by timestamp)
        changes.tasks = Some(TasksDelta {
            tasks: TasksInfo {
                summary,
                tasks: all_tasks,
                metrics,
            },
            connection_point_tasks,
            mcp_proxy_tasks,
        });
    }

    // Unread notifications: Get count if session_token provided and auth_state/notification_store available
    if let (Some(session_token), Some(auth_state), Some(notif_store)) =
        (&query.session_token, &state.auth_state, &state.notification_store)
    {
        if let Some((_username, user_id)) = auth_state
            .session_manager
            .validate_session(session_token)
            .await
        {
            match notif_store
                .count_unread(&user_id)
                .await
            {
                Ok(count) => changes.unread_count = Some(count),
                Err(e) => {
                    error!("Failed to count unread notifications: {}", e);
                    changes.unread_count = Some(0);
                }
            }
        } else {
            changes.unread_count = Some(0);
        }
    }

    Ok(DashboardDelta {
        timestamp: now.timestamp(),
        changes,
    })
}

/// The log section of a dashboard delta: the entries after
/// `query.since_log_position`, or the newest entries when no position is
/// given, filtered by the query's surface and transit point. `None` when
/// `include_logs` is unset, without reading the log file, or when no entry
/// matches.
async fn delta_logs(
    log_dir: Option<String>,
    query: &DashboardQuery,
    include_logs: bool,
) -> Option<LogsDelta> {
    if !include_logs {
        return None;
    }

    // When filtering by channel, read more logs and filter them
    let log_read_limit = if query.surface_id.is_some() {
        2000
    } else {
        300
    };
    let mut entries = if let Some(since_pos) = query.since_log_position {
        // Position-based delta: read entries after the given byte offset
        tokio::task::spawn_blocking(move || read_log_entries_since(&log_dir, since_pos, log_read_limit))
            .await
            .ok()
            .flatten()?
    } else {
        // No position available: read the last N entries from the end of the file.
        // The frontend deduplicates by file_position so overlap is harmless.
        let all_lines = tokio::task::spawn_blocking(move || read_log_file(&log_dir, log_read_limit))
            .await
            .ok()?;
        all_lines
            .iter()
            .filter_map(|(offset, line)| {
                let mut entry = parse_log_entry(line)?;
                entry.file_position = *offset;
                Some(entry)
            })
            .collect()
    };
    if let Some(channel_id) = &query.surface_id {
        let channel_prefix = format!("[CHANNEL:{}]", channel_id);
        entries.retain(|entry| {
            entry
                .message
                .contains(&channel_prefix)
        });
        if entries.len() > 300 {
            entries = entries.split_off(entries.len() - 300);
        }
    }
    // Surface transit-point slice on top of channel filter.
    apply_tp_log_filter(&mut entries, query.transit_point.as_deref());

    (!entries.is_empty()).then_some(LogsDelta { new_entries: entries })
}

/// The newest log entries for the dashboard stats, filtered by the query's
/// surface and transit point and capped at 300. Empty when `include_logs` is
/// unset, without reading the log file.
async fn stats_log_entries(
    log_dir: Option<String>,
    query: &DashboardQuery,
    include_logs: bool,
) -> Vec<LogEntry> {
    if !include_logs {
        return Vec::new();
    }

    // When the request scopes to a channel (or surface TP slice), read more
    // lines so post-filter the user still sees a useful tail.
    let log_read_limit = if query.surface_id.is_some() {
        2000
    } else {
        300
    };
    let mut log_entries: Vec<LogEntry> = tokio::task::spawn_blocking(move || {
        let log_lines = read_log_file(&log_dir, log_read_limit);
        log_lines
            .iter()
            .filter_map(|(offset, line)| {
                let mut entry = parse_log_entry(line)?;
                entry.file_position = *offset;
                Some(entry)
            })
            .collect::<Vec<LogEntry>>()
    })
    .await
    .unwrap_or_else(|_| vec![]);
    if let Some(channel_id) = &query.surface_id {
        let channel_prefix = format!("[CHANNEL:{}]", channel_id);
        log_entries.retain(|entry| {
            entry
                .message
                .contains(&channel_prefix)
        });
    }
    apply_tp_log_filter(&mut log_entries, query.transit_point.as_deref());
    if log_entries.len() > 300 {
        log_entries = log_entries.split_off(log_entries.len() - 300);
    }
    log_entries
}

/// Whether the caller of a dashboard request may read log lines: it holds
/// `logs.view` and reads appliance-wide, since the log holds every tenant's
/// lines. A request without an RBAC guard or an authenticated user may not,
/// and neither may an access token scoped to a tenant, a resource pattern or
/// required headers.
async fn request_allows_logs(
    guard: &Option<Extension<RbacGuard>>,
    caller: &Option<Extension<AuthGuardOk>>,
    pat: &Option<Extension<PatContext>>,
    reader: &VaultReader,
) -> bool {
    reader.is_appliance_wide()
        && caller_allows(
            guard
                .as_ref()
                .map(|Extension(guard)| guard),
            caller
                .as_ref()
                .map(|Extension(AuthGuardOk(user_id))| user_id.as_str()),
            pat.as_ref()
                .map(|Extension(pat)| pat),
            &crate::rbac::Feature::LogsView,
        )
        .await
}

/// API endpoint to get incremental dashboard updates (delta/changes only).
/// Deprecated: deltas are now pushed via WebSocket. This endpoint remains
/// for backward compatibility. Log lines are left out unless the caller
/// holds `logs.view` and reads appliance-wide.
pub async fn get_dashboard_delta(
    State(state): State<DashboardState>,
    guard: Option<Extension<RbacGuard>>,
    caller: Option<Extension<AuthGuardOk>>,
    pat: Option<Extension<PatContext>>,
    reader: VaultReader,
    Query(query): Query<DashboardQuery>,
) -> Result<Json<DashboardDelta>, (axum::http::StatusCode, String)> {
    let include_logs = request_allows_logs(&guard, &caller, &pat, &reader).await;
    compute_dashboard_delta(&state, &query, include_logs)
        .await
        .map(Json)
        .map_err(|msg| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, msg))
}

/// Lightweight wrapper for pre-serializing the WS delta message without the
/// intermediate `serde_json::Value` heap allocation that `json!()` would create.
#[derive(Serialize)]
struct WsDeltaEnvelope<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    delta: &'a DashboardDelta,
}

/// Spawns a background task that periodically computes the global (unfiltered)
/// dashboard delta and broadcasts it to all connected WebSocket clients.
///
/// The broadcast now includes all delta sections (metrics, logs, channels,
/// identities, tasks) so clients no longer need to HTTP-poll `/delta`.
pub fn init_dashboard_delta_broadcast(
    dashboard_state: DashboardState,
    refresh_interval_secs: u64,
) {
    let ws_state = dashboard_state
        .ws_state
        .clone();
    tokio::spawn(async move {
        let interval = tokio::time::Duration::from_secs(refresh_interval_secs);
        // Track our own `since` timestamp for the delta window.
        // Initialised to "now" so the first broadcast is a small incremental
        // delta rather than a full dump of all history.
        let mut last_broadcast_epoch: Option<i64> = Some(chrono::Utc::now().timestamp());
        // Track the highest log file_position so the next broadcast
        // only includes entries written after this point.
        let mut last_log_position: Option<u64> = None;
        // Track previous broadcast payload to suppress duplicate sends.
        // We hash only the meaningful data (counts, values) — not timestamps
        // which shift every cycle.
        let mut prev_hash: u64 = 0;

        loop {
            tokio::time::sleep(interval).await;

            // Skip computation when nobody is listening.
            // Keep last_broadcast_epoch so we only send a small catch-up
            // delta when a client reconnects instead of a full dump.
            if ws_state.receiver_count() == 0 {
                continue;
            }

            let delta = compute_broadcast_delta(&dashboard_state, last_broadcast_epoch, last_log_position).await;
            last_broadcast_epoch = Some(delta.timestamp);

            // Skip broadcasting when nothing meaningful changed.
            let hash = delta.changes.content_hash();
            if hash == prev_hash {
                continue;
            }
            prev_hash = hash;

            // Advance the log cursor for the next broadcast.
            if let Some(ref logs) = delta.changes.logs
                && let Some(max_pos) = logs
                    .new_entries
                    .iter()
                    .map(|e| e.file_position)
                    .max()
            {
                last_log_position = Some(max_pos);
            }

            // Serialize directly to String via a thin wrapper struct.
            // This avoids the intermediate serde_json::Value heap tree
            // that json!() would allocate.
            let envelope = WsDeltaEnvelope {
                msg_type: "dashboard_delta",
                delta: &delta,
            };
            match serde_json::to_string(&envelope) {
                Ok(json_str) => {
                    // Drop `delta` before broadcasting so its memory
                    // is freed before the Arc<String> is cloned.
                    drop(delta);
                    ws_state.broadcast(crate::server::WsUpdate::DashboardDelta {
                        json: std::sync::Arc::new(json_str),
                    });
                }
                Err(e) => {
                    tracing::warn!("Failed to serialize dashboard delta: {}", e);
                }
            }
        }
    });
}

/// API endpoint to get dashboard statistics (full response - for compatibility).
/// `proxy_info.log_entries` is empty unless the caller holds `logs.view`.
pub async fn get_dashboard_stats(
    State(state): State<DashboardState>,
    guard: Option<Extension<RbacGuard>>,
    caller: Option<Extension<AuthGuardOk>>,
    pat: Option<Extension<PatContext>>,
    reader: VaultReader,
    Query(query): Query<DashboardQuery>,
) -> Result<Json<DashboardStats>, (axum::http::StatusCode, String)> {
    // Get all identities with full agent identity data
    let current_config = state
        .channel_manager
        .get_config()
        .await;
    let identities = build_identity_list(
        &state.identity_store,
        &current_config,
        &state.metrics_store,
        state
            .agent_surface_store
            .as_ref(),
    )
    .await
    .unwrap_or_else(|e| {
        error!("Failed to list identities: {}", e.1);
        vec![]
    });

    let total_identities = identities.len();

    // Get channel information from channel manager (fresh config)
    let channels: Vec<SurfaceInfo> = {
        let mut channel_infos = Vec::new();

        // Get channel stats to get gateway fault counts
        let channel_stats = state
            .metrics_store
            .get_channel_stats()
            .await;
        let channel_stats_map: std::collections::HashMap<String, &crate::metrics::SurfaceStats> = channel_stats
            .iter()
            .map(|s| (s.channel_config_id.clone(), s))
            .collect();

        // Get identity_channel_stats to count unique identities per channel
        let identity_channel_stats = state
            .metrics_store
            .get_identity_channel_stats()
            .await;

        // Count unique identities per channel (same logic as IdentitiesTab)
        // We need to track which identity records match each channel, not just count hash strings
        let mut identity_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

        for r in current_config
            .surfaces
            .iter()
            .filter(|s| s.status != crate::config::agent_surface::SurfaceStatus::Deleted)
        {
            let channel_config_id = r
                .config_id()
                .unwrap_or("unknown");

            // Get identity_hash values for this channel from stats
            let channel_identity_hashes: std::collections::HashSet<String> = identity_channel_stats
                .iter()
                .filter(|stat| stat.channel_config_id == channel_config_id)
                .map(|stat| stat.identity_hash.clone())
                .collect();

            // Count unique identities that match this channel
            // Match by: identity_hash in stats OR did in stats OR created by this channel
            let count = identities
                .iter()
                .filter(|identity| {
                    // Check if this identity's hash or DID appears in the channel's stats
                    channel_identity_hashes.contains(&identity.identity_hash) ||
                    channel_identity_hashes.contains(&identity.did) ||
                    // Also include identities created by this channel (even if no usage yet)
                    identity.channel_config_id.as_deref() == Some(channel_config_id)
                })
                .count();

            identity_counts.insert(channel_config_id.to_string(), count);
        }

        for r in current_config
            .surfaces
            .iter()
            .filter(|s| s.status != crate::config::agent_surface::SurfaceStatus::Deleted)
        {
            // Count total rules from managed_identity.extension_rules
            let r_managed_identity = r.managed_identity();
            let rule_count = r_managed_identity
                .as_ref()
                .and_then(|mi| match mi {
                    crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) => cfg.extension_rules.as_ref(),
                    _ => None,
                })
                .map_or(0, |rules| rules.rules.len());

            let channel_config_id = r
                .config_id()
                .unwrap_or("unknown");

            // Get rule metrics for this channel
            let (_rule_accept_count, deny_count) = match state
                .metrics_store
                .get_rule_metrics(channel_config_id)
                .await
            {
                Some(metrics) => (metrics.accept_count, metrics.deny_count),
                None => (0, 0),
            };

            // Get actual connection counts from channel stats
            let (accept_count, gateway_faults) = channel_stats_map
                .get(channel_config_id)
                .map(|stats| (stats.successful as u64, stats.gateway_faults))
                .unwrap_or((0, 0));

            // Get last connection status for this channel
            let last_status = state
                .metrics_store
                .get_last_status(channel_config_id)
                .await
                .map(|status| match status {
                    crate::metrics::ConnectionStatus::Success => "success".to_string(),
                    crate::metrics::ConnectionStatus::Failed => "failed".to_string(),
                    crate::metrics::ConnectionStatus::GatewayFault => "gateway_fault".to_string(),
                });

            // Serialize extension_rules from managed_identity for frontend
            let extension_rules = r_managed_identity
                .as_ref()
                .and_then(|mi| match mi {
                    crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) => cfg.extension_rules.as_ref(),
                    _ => None,
                })
                .map(|rules| serde_json::to_value(rules).unwrap_or(serde_json::json!({})));

            // Get latest payload for this channel
            let latest_payload = state
                .metrics_store
                .get_latest_channel_payload(channel_config_id)
                .await;

            // Get identity count for this channel (already computed above)
            let identity_count = identity_counts
                .get(channel_config_id)
                .copied()
                .unwrap_or(0);

            // Get last activity timestamp from channel stats
            let last_activity = channel_stats_map
                .get(channel_config_id)
                .and_then(|stats| stats.last_activity)
                .map(|dt| dt.to_rfc3339());

            channel_infos.push(SurfaceInfo {
                config_id: r
                    .config_id()
                    .map(|s| s.to_string()),
                name: r.name.clone(),
                description: r.description.clone(),
                listen_address: r.listen_address().to_string(),
                route: Some(r.route().to_string()),
                target_endpoint: r
                    .target_endpoint()
                    .to_string(),
                fabric_target_name: r
                    .target
                    .fabric_target_name
                    .clone(),
                enabled: r.status == crate::config::agent_surface::SurfaceStatus::Active,
                extension_rules,
                rule_count,
                accept_count,
                deny_count,
                custom_metadata: r.custom_metadata().cloned(),
                response_custom_metadata: r
                    .response_custom_metadata()
                    .cloned(),
                gateway_faults,
                last_status,
                latest_payload,
                channel_type: Some(r.channel_type()),
                protocol: Some(r.channel_protocol()),
                rate_limit: r
                    .access_point
                    .rate_limit
                    .clone(),
                opa_enabled: r.opa_enabled(),
                mcp_tool_policies: r.mcp_tool_policies_legacy(),
                mcp_tool_policies_enabled: r
                    .target
                    .mcp_tool_policies_enabled,
                timeout: r.timeout().cloned(),
                retry: r.retry().cloned(),
                circuit_breaker: r.circuit_breaker().cloned(),
                mirror: r.mirror().cloned(),
                publish_to_did_document: r
                    .access_point
                    .publish_to_did_document,
                payment_policy: r.x402_config().cloned(),
                mpp_policy: r.mpp_config().cloned(),
                agent_pay_policy: r.agent_pay_policy().cloned(),
                payment_status: r
                    .payment_policy_unsupported()
                    .then(|| "unsupported_legacy".to_string()),
                supported_extensions: r
                    .access_point
                    .supported_extensions
                    .clone(),
                primary_extension: r
                    .access_point
                    .primary_extension
                    .clone(),
                identity_count,
                last_activity,
                target_auth: r.target_auth().cloned(),
                trust_recorder: r.trust_recorder().cloned(),
                source_auth: r
                    .source_auth_methods()
                    .first()
                    .cloned(),
                managed_identity: r_managed_identity,
                issuer_id: r.issuer_id.clone(),
                outbound_listen_address: r
                    .transit
                    .as_ref()
                    .and_then(|t| {
                        t.outbound_listen_address
                            .clone()
                    }),
                outbound_credentials: r.outbound_credentials(),
            });
        }
        channel_infos
    };

    // Get port information
    let ports = PortInfo {
        proxy_channels: current_config
            .surfaces
            .iter()
            .filter(|s| {
                s.status != crate::config::agent_surface::SurfaceStatus::Deleted
                    && s.status != crate::config::agent_surface::SurfaceStatus::Disabled
            })
            .map(|s| s.listen_address().to_string())
            .collect(),
        identity_http: state
            .network_config
            .listeners
            .iter()
            .find(|l| l.protocol.to_lowercase() == "http")
            .map(|l| l.port),
        identity_https: state
            .network_config
            .listeners
            .iter()
            .find(|l| l.protocol.to_lowercase() == "https")
            .map(|l| l.port),
    };

    // Get metrics data
    // Determine bucket interval from query or use auto
    let bucket_seconds = query
        .bucket_seconds
        .unwrap_or_else(|| {
            // Auto mode: select bucket based on window
            let window_minutes = state
                .metrics_store
                .get_connections_window_minutes();
            if window_minutes < 10 {
                30 // 30 seconds
            } else if window_minutes < 60 {
                60 // 1 minute
            } else {
                300 // 5 minutes
            }
        });

    // Check if filters are active
    let has_filters = query.surface_id.is_some()
        || query.gateway_id.is_some()
        || query.identity_did.is_some()
        || query
            .transit_point
            .as_deref()
            .is_some_and(|s| !s.is_empty());

    let tp_filter = parse_tp_filter(query.transit_point.as_deref());

    // Get time series - use filtered version if filters are active, otherwise get all data
    let filtered_time_series = if has_filters {
        state
            .metrics_store
            .get_filtered_time_series(
                bucket_seconds,
                query.surface_id.as_deref(),
                query.gateway_id.as_deref(),
                query.identity_did.as_deref(),
                &tp_filter,
            )
            .await
    } else {
        state
            .metrics_store
            .get_time_series_seconds(bucket_seconds)
            .await
    };

    // Get latency time series - use filtered version if filters are active
    let filtered_latency_series = if has_filters {
        state
            .metrics_store
            .get_filtered_latency_time_series(
                bucket_seconds,
                query.surface_id.as_deref(),
                query.gateway_id.as_deref(),
                query.identity_did.as_deref(),
                &tp_filter,
            )
            .await
    } else {
        state
            .metrics_store
            .get_latency_time_series(bucket_seconds)
            .await
    };

    // When filters are active, don't include unfiltered aggregate stats

    let metrics = MetricsData {
        total_connections: if has_filters {
            0
        } else {
            state
                .metrics_store
                .get_total_connections()
                .await
        },
        avg_latency: if has_filters {
            None
        } else {
            state
                .metrics_store
                .get_average_latency()
                .await
        },
        avg_request_latency: if has_filters {
            None
        } else {
            state
                .metrics_store
                .get_average_request_latency()
                .await
        },
        avg_response_latency: if has_filters {
            None
        } else {
            state
                .metrics_store
                .get_average_response_latency()
                .await
        },
        connections_window_minutes: state
            .metrics_store
            .get_connections_window_minutes(),
        latency_window_minutes: state
            .metrics_store
            .get_latency_window_minutes(),
        bucket_seconds,
        time_series: filtered_time_series,
        channel_stats: if has_filters {
            Vec::new()
        } else {
            state
                .metrics_store
                .get_channel_stats()
                .await
        },
        source_dest_stats: if has_filters {
            Vec::new()
        } else {
            state
                .metrics_store
                .get_source_dest_stats()
                .await
        },
        latency_stats: if has_filters {
            Vec::new()
        } else {
            state
                .metrics_store
                .get_latency_stats()
                .await
        },
        latency_time_series: filtered_latency_series,
        identity_channel_stats: if let Some(ref channel_id) = query.surface_id {
            // Filter identity stats for this channel
            state
                .metrics_store
                .get_identity_channel_stats()
                .await
                .into_iter()
                .filter(|stat| &stat.channel_config_id == channel_id)
                .collect()
        } else {
            state
                .metrics_store
                .get_identity_channel_stats()
                .await
        },
    };

    // Calculate uptime
    let start_time = PROXY_START_TIME
        .get()
        .copied()
        .unwrap_or_else(SystemTime::now);
    let uptime_seconds = SystemTime::now()
        .duration_since(start_time)
        .unwrap_or_default()
        .as_secs();

    let uptime_formatted = format_uptime(uptime_seconds);

    // Get proxy DID from VC issuer
    let proxy_did = state
        .vc_issuer
        .get_issuer_did()
        .await
        .unwrap_or_else(|_| {
            format!(
                "did:web:{}",
                state
                    .network_config
                    .did
                    .domain
            )
        });

    // Get DID document from VC issuer
    let did_document = state
        .vc_issuer
        .get_did_document()
        .await
        .unwrap_or_else(|_| {
            serde_json::json!({
                "error": "Failed to load DID document"
            })
        });

    let log_entries = stats_log_entries(
        state
            .config
            .logging
            .log_directory
            .clone(),
        &query,
        request_allows_logs(&guard, &caller, &pat, &reader).await,
    )
    .await;

    // Trust registry DID is now per-registry, no single shared DID to display
    let trust_registry_did: Option<String> = None;

    // Get proxy info
    let proxy_info = ProxyInfo {
        did: proxy_did,
        trust_registry_did,
        uptime_seconds,
        uptime_formatted,
        extensions_enabled: state
            .config
            .extension_inspection
            .enabled,
        watched_extensions: state
            .config
            .extension_inspection
            .watch_extensions
            .clone(),
        proxy_domain: state
            .network_config
            .did
            .domain
            .clone(),
        log_entries,
        did_document,
    };

    // Get task information if task monitor is available
    let tasks = if let Some(task_monitor) = &state.task_monitor {
        let summary = task_monitor
            .get_summary()
            .await;
        let all_tasks = task_monitor
            .get_all_tasks()
            .await;
        let metrics = task_monitor
            .get_all_metrics()
            .await;

        tracing::debug!(
            "Dashboard API - Task metrics: {} tasks with metrics: {:?}",
            metrics.len(),
            metrics
                .iter()
                .map(|m| (m.task_id.clone(), m.throughput_bytes_per_sec))
                .collect::<Vec<_>>()
        );

        Some(TasksInfo {
            summary,
            tasks: all_tasks,
            metrics,
        })
    } else {
        tracing::warn!("Dashboard API - No task_monitor available");
        None
    };

    // Get connection point listener information if available
    let connection_point_tasks = if let Some(listener_manager) = &state.connection_point_listener_manager {
        let listeners = listener_manager
            .get_active_listeners()
            .await;

        let mut total_messages = 0u64;
        let mut total_errors = 0u64;
        let mut connected = 0usize;
        let mut reconnecting = 0usize;
        let mut failed = 0usize;

        let mut tasks = Vec::new();

        for listener in listeners {
            let metrics = listener.metrics.read().await;

            total_messages += metrics.message_count;
            total_errors += metrics.error_count;

            match metrics.status {
                crate::gateways::ConnectionStatus::Connected => connected += 1,
                crate::gateways::ConnectionStatus::Reconnecting => reconnecting += 1,
                crate::gateways::ConnectionStatus::Failed => failed += 1,
            }

            let status = match metrics.status {
                crate::gateways::ConnectionStatus::Connected => "connected",
                crate::gateways::ConnectionStatus::Reconnecting => "reconnecting",
                crate::gateways::ConnectionStatus::Failed => "failed",
            };

            // Map connection point type to user-friendly task type
            let task_type = match &listener.cp_type {
                crate::gateways::connection_points::ConnectionPointType::User => "User-Created",
                crate::gateways::connection_points::ConnectionPointType::OobInviter => "OOB Inviter",
                crate::gateways::connection_points::ConnectionPointType::OobResponder => "OOB Responder",
                crate::gateways::connection_points::ConnectionPointType::OobAcceptor => "OOB Acceptor",
                crate::gateways::connection_points::ConnectionPointType::System => "System",
            };

            tasks.push(ConnectionPointTaskInfo {
                id: listener.id.clone(),
                name: listener.name.clone(),
                task_type: task_type.to_string(),
                gateway_did: listener.gateway_did.clone(),
                mediator_did: listener.mediator_did.clone(),
                status: status.to_string(),
                started_at: metrics
                    .started_at
                    .to_rfc3339(),
                last_activity: metrics
                    .last_activity
                    .map(|dt| dt.to_rfc3339()),
                message_count: metrics.message_count,
                error_count: metrics.error_count,
                reconnect_attempts: metrics.reconnect_attempts,
            });
        }

        Some(ConnectionPointTasksInfo {
            summary: ConnectionPointTasksSummary {
                total_listeners: tasks.len(),
                connected,
                reconnecting,
                failed,
                total_messages,
                total_errors,
            },
            tasks,
        })
    } else {
        None
    };

    // Get MCP proxy information if available
    let mcp_proxy_tasks = if let Some(proxy_store) = &state.mcp_proxy_store {
        match proxy_store.list_all().await {
            Ok(proxies) => {
                let mut active = 0usize;
                let mut disabled = 0usize;

                let mut tasks = Vec::new();

                for proxy in proxies {
                    match proxy.status {
                        crate::mcp_proxies::types::McpProxyStatus::Active => active += 1,
                        crate::mcp_proxies::types::McpProxyStatus::Disabled => disabled += 1,
                    }

                    let status = match proxy.status {
                        crate::mcp_proxies::types::McpProxyStatus::Active => "active",
                        crate::mcp_proxies::types::McpProxyStatus::Disabled => "disabled",
                    };

                    tasks.push(McpProxyTaskInfo {
                        id: proxy.id.clone(),
                        name: proxy.name.clone(),
                        description: proxy.description.clone(),
                        status: status.to_string(),
                        proxy_path: proxy.full_path(),
                        base_url: proxy.base_url.clone(),
                        created_at: proxy.created_at.to_rfc3339(),
                        updated_at: proxy.updated_at.to_rfc3339(),
                    });
                }

                Some(McpProxyTasksInfo {
                    summary: McpProxyTasksSummary {
                        total_proxies: tasks.len(),
                        active,
                        disabled,
                    },
                    tasks,
                })
            }
            Err(e) => {
                tracing::warn!("Failed to list MCP proxies for dashboard: {}", e);
                None
            }
        }
    } else {
        None
    };

    // Get unread notification count if session_token provided and auth_state/notification_store available
    let unread_count = if let (Some(session_token), Some(auth_state), Some(notif_store)) =
        (&query.session_token, &state.auth_state, &state.notification_store)
    {
        if let Some((_username, user_id)) = auth_state
            .session_manager
            .validate_session(session_token)
            .await
        {
            notif_store
                .count_unread(&user_id)
                .await
                .unwrap_or(0)
        } else {
            0
        }
    } else {
        0
    };

    Ok(Json(DashboardStats {
        total_identities,
        identities,
        channels,
        ports,
        metrics,
        proxy_info,
        tasks,
        connection_point_tasks,
        mcp_proxy_tasks,
        unread_count,
    }))
}

fn format_uptime(seconds: u64) -> String {
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;

    if days > 0 {
        format!("{}d {}h {}m {}s", days, hours, minutes, secs)
    } else if hours > 0 {
        format!("{}h {}m {}s", hours, minutes, secs)
    } else if minutes > 0 {
        format!("{}m {}s", minutes, secs)
    } else {
        format!("{}s", secs)
    }
}

fn linked_surface_deleted(
    identity: &IdentityInfo,
    deleted_surfaces: &std::collections::HashSet<String>,
) -> bool {
    identity
        .channel_config_id
        .as_deref()
        .into_iter()
        .chain(
            identity
                .channel_usage
                .iter()
                .filter_map(|usage| usage["channel_config_id"].as_str()),
        )
        .any(|id| deleted_surfaces.contains(id))
}

/// Identities created, last used, whose caller or target Agent Card name changed, whose
/// Trust Recorder status changed, whose last linked surface this node deleted, or
/// revoked when this node revoked or deleted their API key, after `since`; every identity when
/// `since` is older than [`WITHDRAWN_MEMORY`], as the deletes and withdrawals before it are
/// forgotten.
/// Newly issued identities have `last_used_at = None` until the first usage
/// event, so falling back to `created_at` surfaces them on the very first
/// request that creates them.
pub(crate) fn identities_changed_since(
    identities: Vec<IdentityInfo>,
    since: DateTime<Utc>,
    renamed_dids: &std::collections::HashSet<String>,
    renamed_surfaces: &std::collections::HashSet<String>,
    recorder_changed_dids: &std::collections::HashSet<String>,
) -> Vec<IdentityInfo> {
    if Utc::now() - since >= WITHDRAWN_MEMORY {
        return identities;
    }
    let deleted_surfaces = &surfaces_deleted_since(since);
    let withdrawn_api_keys = &api_keys_withdrawn_since(since);
    identities
        .into_iter()
        .filter(|id| {
            let ts = id
                .last_used_at
                .as_deref()
                .unwrap_or(id.created_at.as_str());
            renamed_dids.contains(&id.did)
                || (id.trust_recorder.is_some() && recorder_changed_dids.contains(&id.did))
                || id
                    .surface_id
                    .as_ref()
                    .is_some_and(|surface_id| renamed_surfaces.contains(surface_id))
                || (id.surface_deleted && linked_surface_deleted(id, deleted_surfaces))
                || (id.revoked && api_key_id_of(id).is_some_and(|key_id| withdrawn_api_keys.contains(key_id)))
                || DateTime::parse_from_rfc3339(ts)
                    .ok()
                    .map(|dt| dt.with_timezone(&Utc) > since)
                    .unwrap_or(false)
        })
        .collect()
}

/// The API key an identity's DID comes from, as its credential principal names it.
fn api_key_id_of(identity: &IdentityInfo) -> Option<&str> {
    let field = |key: &str| {
        identity
            .agent_identity
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
    };
    field("certificate_id")
        .is_none()
        .then(|| field("api_key_id"))
        .flatten()
}

/// Marks revoked every identity whose every linked surface was deleted, or whose DID comes from
/// an API key that `keys` lists as revoked or whose `atgk_` key id no key has, as a deleted key
/// is. An API key marks none when `keys` is `None`.
fn mark_revoked_identities(
    identities: &mut [IdentityInfo],
    keys: Option<&crate::identity::handlers::surface_tenancy::KeyListing>,
) {
    for identity in identities {
        identity.revoked = identity.surface_deleted
            || keys.is_some_and(|keys| {
                api_key_id_of(identity).is_some_and(|key_id| {
                    keys.is_revoked(key_id)
                        || (key_id.starts_with(crate::api_keys::KEY_ID_PREFIX)
                            && keys.status_of(key_id) == crate::identity::handlers::surface_tenancy::KeyStatus::Absent)
                })
            });
    }
}

/// Every API key, read only when an identity's DID comes from an API key. `None` when the store
/// is not set or any key folder cannot be read, so a store outage never reads as a deleted key.
async fn identity_api_keys(
    identities: &[IdentityInfo]
) -> Option<crate::identity::handlers::surface_tenancy::KeyListing> {
    if !identities
        .iter()
        .any(|identity| api_key_id_of(identity).is_some())
    {
        return None;
    }
    let store = crate::identity::provider_key_gate::gate().api_key_store()?;
    match crate::identity::handlers::surface_tenancy::provider_key_listing_in(store.as_ref()).await {
        Ok(listing) if listing.is_complete() => Some(listing),
        Ok(listing) => {
            tracing::warn!(skipped = ?listing.skipped(), "Some API key folders could not be loaded for the identity list");
            None
        }
        Err(error) => {
            tracing::warn!("Failed to list API keys for the identity list: {error:?}");
            None
        }
    }
}

/// Whether an identity is linked to at least one surface and none of its linked surfaces
/// exists. None counts as deleted when the surfaces could not be listed, so a failed
/// listing never reads as a deletion.
fn every_linked_surface_deleted<'a>(
    surfaces_listed: bool,
    linked_surface_ids: impl Iterator<Item = &'a str>,
    surface_exists: impl Fn(&str) -> bool,
) -> bool {
    let mut linked = linked_surface_ids.peekable();
    surfaces_listed && linked.peek().is_some() && linked.all(|id| !surface_exists(id))
}

/// The live surface an identity most recently used, ties broken by surface id, shown in place of
/// a deleted primary surface.
fn live_usage_surface(
    usage: &[crate::identity::filesystem::ChannelUsage],
    surface_exists: impl Fn(&str) -> bool,
) -> Option<String> {
    usage
        .iter()
        .filter(|cu| surface_exists(&cu.channel_config_id))
        .max_by(|a, b| {
            a.last_used_at
                .cmp(&b.last_used_at)
                .then_with(|| {
                    b.channel_config_id
                        .cmp(&a.channel_config_id)
                })
        })
        .map(|cu| cu.channel_config_id.clone())
}

async fn build_identity_list(
    identity_store: &Arc<dyn IdentityStore>,
    current_config: &crate::config::GatewayConfig,
    metrics_store: &Arc<MetricsStore>,
    agent_surface_store: Option<&Arc<crate::surfaces::FileSystemAgentSurfaceStore>>,
) -> Result<Vec<IdentityInfo>, (axum::http::StatusCode, String)> {
    let recorder_status = global_store();
    build_identity_list_with(
        identity_store,
        &current_config.surfaces,
        metrics_store,
        agent_surface_store,
        CallerNameService::global(),
        TargetCardNameService::global(),
        recorder_status.as_deref(),
    )
    .await
}

pub(crate) async fn build_identity_list_with(
    identity_store: &Arc<dyn IdentityStore>,
    config_surfaces: &[crate::config::agent_surface::AgentSurface],
    metrics_store: &Arc<MetricsStore>,
    agent_surface_store: Option<&Arc<crate::surfaces::FileSystemAgentSurfaceStore>>,
    caller_names: &Arc<CallerNameService>,
    card_names: &Arc<TargetCardNameService>,
    recorder_status: Option<&TrustRecorderStatusStore>,
) -> Result<Vec<IdentityInfo>, (axum::http::StatusCode, String)> {
    let records = identity_store
        .list_all()
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load identities: {}", e)))?;

    // Includes both config surfaces and stored agent surfaces so identities
    // bound to a surface display the surface name instead of an empty cell.
    let (stored_surfaces, surfaces_listed) = match agent_surface_store {
        Some(store) => match crate::surfaces::AgentSurfaceStore::list_all(store.as_ref()).await {
            Ok(surfaces) => (surfaces, true),
            Err(e) => {
                tracing::warn!("Failed to list agent surfaces for the identity list: {}", e);
                (vec![], false)
            }
        },
        None => (vec![], true),
    };
    let mut surfaces_by_id: std::collections::HashMap<&str, &crate::config::agent_surface::AgentSurface> =
        config_surfaces
            .iter()
            .map(|s| (s.surface_id.as_str(), s))
            .collect();
    for s in &stored_surfaces {
        surfaces_by_id
            .entry(s.surface_id.as_str())
            .or_insert(s);
    }
    let managed_surfaces_by_did = managed_surfaces_by_did(&records, |id| {
        surfaces_by_id
            .get(id)
            .copied()
    });

    // Get metrics to compute actual usage counts and determine active channels
    let identity_stats = metrics_store
        .get_identity_channel_stats()
        .await;

    // Build map of identity_hash -> (total_usage, primary_channel_config_id)
    // Primary channel is the one with the most usage
    let mut identity_metrics: std::collections::HashMap<String, (usize, Option<String>)> =
        std::collections::HashMap::new();

    for stat in identity_stats {
        let entry = identity_metrics
            .entry(stat.identity_hash.clone())
            .or_insert((0, None));
        entry.0 += stat.total_count;

        // Set the channel with the most usage as primary
        if entry.1.is_none() {
            entry.1 = Some(stat.channel_config_id.clone());
        }
        // If we already have a primary channel, keep the one with higher usage
        // (This is simplified - we'd need to track per-channel counts for perfect accuracy,
        // but the first one encountered will generally be a good representative)
    }

    let no_surfaces = std::collections::BTreeSet::new();
    let mut identities: Vec<IdentityInfo> = records
        .into_iter()
        .map(|r| {
            // Determine channel: prefer the one from identity store (where created),
            // but if missing, use the primary channel from metrics (where it's being used)
            let (usage_count, metrics_channel_id) = identity_metrics
                .get(&r.identity_hash)
                .map(|(count, chan)| (*count as u64, chan.clone()))
                .unwrap_or((r.usage_count, None));

            let primary_channel_id = r
                .channel_config_id
                .clone()
                .or(metrics_channel_id);
            let surface_exists = |id: &str| surfaces_by_id.contains_key(id);
            let surface_deleted = every_linked_surface_deleted(
                surfaces_listed,
                primary_channel_id
                    .as_deref()
                    .into_iter()
                    .chain(
                        r.channel_usage
                            .iter()
                            .map(|cu| cu.channel_config_id.as_str()),
                    ),
                surface_exists,
            );
            let channel_config_id = match primary_channel_id {
                Some(id) if surfaces_listed && !surface_exists(&id) => {
                    live_usage_surface(&r.channel_usage, surface_exists).or(Some(id))
                }
                other => other,
            };
            let surface = channel_config_id
                .as_deref()
                .and_then(|id| {
                    surfaces_by_id
                        .get(id)
                        .copied()
                });
            let channel_name = surface.map(|s| s.name.clone());

            let origin = r.effective_origin();
            let is_managed = origin == Some(IdentityOrigin::Managed);
            let managed_ids = managed_surfaces_by_did
                .get(&r.did)
                .filter(|_| is_managed)
                .unwrap_or(&no_surfaces);
            let mut managed_surfaces: Vec<ManagedSurfaceInfo> = managed_ids
                .iter()
                .filter_map(|id| surfaces_by_id.get(id.as_str()))
                .map(|s| ManagedSurfaceInfo {
                    surface_id: s.surface_id.clone(),
                    surface_name: s.name.trim().to_string(),
                })
                .collect();
            managed_surfaces.sort_by(|a, b| {
                (a.surface_name.to_lowercase(), &a.surface_id).cmp(&(b.surface_name.to_lowercase(), &b.surface_id))
            });
            let managed_surface = match managed_surfaces.as_slice() {
                [only] => surfaces_by_id
                    .get(only.surface_id.as_str())
                    .copied(),
                _ => None,
            };
            let card_name = managed_surface.and_then(|s| {
                CardLocation::for_surface(s).and_then(|location| card_names.lookup_or_spawn_for(s, &location))
            });
            let managed_name: Option<ManagedDisplayName> = match managed_surface {
                Some(s) => Some(resolve_managed_display_name(s, managed_ids, card_name.as_deref())),
                None if managed_ids.len() > 1 => Some(ManagedDisplayName::Shared {
                    surface_ids: managed_ids
                        .iter()
                        .cloned()
                        .collect(),
                }),
                None => None,
            };
            let caller_lookup =
                (origin == Some(IdentityOrigin::ExternalCaller)).then(|| caller_names.lookup_or_spawn(&r.did));
            let naming = with_target_card_name(
                naming_for(origin, managed_name.as_ref(), caller_lookup.as_ref()),
                origin,
                card_name,
            );
            let surface_id = managed_surface
                .map(|s| s.surface_id.clone())
                .or_else(|| {
                    channel_config_id
                        .clone()
                        .filter(|_| is_managed && surface_deleted)
                });
            let surface_name = managed_surface
                .map(|s| s.name.trim().to_string())
                .filter(|name| !name.is_empty());
            let principal = if is_managed {
                credential_principal(&r.identity_fields)
            } else {
                None
            };

            IdentityInfo {
                did: r.did.clone(),
                created_at: r.created_at.to_rfc3339(),
                identity_hash: r.identity_hash.clone(),
                agent_identity: serde_json::to_value(&r.identity_fields).unwrap_or_default(),
                usage_count,
                last_used_at: r
                    .last_used_at
                    .map(|dt| dt.to_rfc3339()),
                channel_config_id,
                channel_name,
                is_local: r.is_local,
                verified: r.verified,
                channel_usage: r
                    .channel_usage
                    .iter()
                    .map(|cu| {
                        serde_json::json!({
                            "channel_config_id": cu.channel_config_id,
                            "usage_count": cu.usage_count,
                            "last_used_at": cu.last_used_at.to_rfc3339(),
                        })
                    })
                    .collect(),
                origin,
                display_name: naming.display_name,
                display_name_source: naming.display_name_source,
                display_name_verified: naming.display_name_verified,
                display_name_pending: naming.display_name_pending,
                surface_id,
                surface_name,
                surface_deleted,
                revoked: false,
                credential_principal: principal,
                managed_surfaces,
                trust_recorder: None,
                trust_recorder_surface: None,
                slot: r.slot.clone(),
                rotation_count: r.total_rotations(),
            }
        })
        .collect();

    let principal_names = PrincipalNames::load(
        identities
            .iter()
            .filter_map(|i| {
                i.credential_principal
                    .as_ref()
            }),
    )
    .await;
    for identity in &mut identities {
        identity.credential_principal = identity
            .credential_principal
            .take()
            .map(|p| principal_names.named(p));
    }
    let keys = identity_api_keys(&identities).await;
    mark_revoked_identities(&mut identities, keys.as_ref());
    if let Some(recorder_status) = recorder_status {
        for identity in &mut identities {
            let Some((status, surface)) = recorder_status_for(identity, &surfaces_by_id, recorder_status).await else {
                continue;
            };
            identity.trust_recorder = Some(status);
            identity.trust_recorder_surface = (identity
                .managed_surfaces
                .len()
                > 1)
            .then_some(surface);
        }
    }
    Ok(identities)
}

/// Managed identities on a surface with a Trust Recorder carry its last known outcome, or
/// `not_attempted` before the first one. On a surface whose only recorders are its Transit
/// Points', an identity carries an outcome only once one was stored for it, since those
/// recorders write only the DIDs their Transit Points call out under. A DID managed on several
/// such surfaces carries the worst of their outcomes, with the surface it came from. A caller
/// identity carries the outcome its surface's workload agent recorder stored for it, and none
/// before one is stored, since that recorder writes only the agents Workload Authorization
/// Grants bring, never an STS client's user. Every other identity carries none.
async fn recorder_status_for(
    identity: &IdentityInfo,
    surfaces_by_id: &std::collections::HashMap<&str, &crate::config::agent_surface::AgentSurface>,
    recorder_status: &TrustRecorderStatusStore,
) -> Option<(RecorderStatus, ManagedSurfaceInfo)> {
    if identity.origin == Some(IdentityOrigin::ExternalCaller) {
        return workload_agent_status(identity, surfaces_by_id, recorder_status).await;
    }
    if identity.origin != Some(IdentityOrigin::Managed) {
        return None;
    }
    let mut worst: Option<(RecorderStatus, ManagedSurfaceInfo)> = None;
    for managed in &identity.managed_surfaces {
        let Some(surface) = surfaces_by_id.get(managed.surface_id.as_str()) else {
            continue;
        };
        if !surface.has_trust_recorder_entries() {
            continue;
        }
        let stored = recorder_status
            .status_for(&surface.surface_id, &identity.did)
            .await;
        let surface_records_it = surface
            .trust_recorder()
            .is_some_and(|recorder| !recorder.entries.is_empty());
        let Some(status) = stored.or_else(|| surface_records_it.then(RecorderStatus::not_attempted)) else {
            continue;
        };
        if worst
            .as_ref()
            .is_none_or(|(w, _)| recorder_severity(status.state) > recorder_severity(w.state))
        {
            worst = Some((status, managed.clone()));
        }
    }
    worst
}

/// The outcome the workload agent recorder of the surface `identity` was minted for stored for
/// it, with that surface.
async fn workload_agent_status(
    identity: &IdentityInfo,
    surfaces_by_id: &std::collections::HashMap<&str, &crate::config::agent_surface::AgentSurface>,
    recorder_status: &TrustRecorderStatusStore,
) -> Option<(RecorderStatus, ManagedSurfaceInfo)> {
    let surface_id = identity
        .surface_id
        .as_deref()
        .or(identity
            .channel_config_id
            .as_deref())?;
    let surface = surfaces_by_id.get(surface_id)?;
    surface
        .access_point
        .workload_agent_recorder
        .as_ref()
        .filter(|recorder| !recorder.entries.is_empty())?;
    let status = recorder_status
        .status_for(&surface.surface_id, &identity.did)
        .await?;
    Some((
        status,
        ManagedSurfaceInfo {
            surface_id: surface.surface_id.clone(),
            surface_name: surface.name.clone(),
        },
    ))
}

fn recorder_severity(state: RecorderState) -> u8 {
    match state {
        RecorderState::Recorded => 0,
        RecorderState::NotAttempted => 1,
        RecorderState::Skipped => 2,
        RecorderState::Partial => 3,
        RecorderState::Failed => 4,
    }
}

/// Helper function to build channel list
async fn build_channel_list(
    current_config: &crate::config::GatewayConfig,
    metrics_store: &Arc<MetricsStore>,
) -> Vec<SurfaceInfo> {
    let channel_stats = metrics_store
        .get_channel_stats()
        .await;
    let channel_stats_map: std::collections::HashMap<String, &crate::metrics::SurfaceStats> = channel_stats
        .iter()
        .map(|s| (s.channel_config_id.clone(), s))
        .collect();

    let mut channel_infos = Vec::new();

    for r in current_config
        .surfaces
        .iter()
        .filter(|s| s.status != crate::config::agent_surface::SurfaceStatus::Deleted)
    {
        let r_managed_identity = r.managed_identity();
        let rule_count = r_managed_identity
            .as_ref()
            .and_then(|mi| match mi {
                crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) => cfg.extension_rules.as_ref(),
                _ => None,
            })
            .map_or(0, |rules| rules.rules.len());

        let channel_config_id = r
            .config_id()
            .unwrap_or("unknown");

        let (_rule_accept_count, deny_count) = match metrics_store
            .get_rule_metrics(channel_config_id)
            .await
        {
            Some(metrics) => (metrics.accept_count, metrics.deny_count),
            None => (0, 0),
        };

        let (accept_count, gateway_faults) = channel_stats_map
            .get(channel_config_id)
            .map(|stats| (stats.successful as u64, stats.gateway_faults))
            .unwrap_or((0, 0));

        let last_status = metrics_store
            .get_last_status(channel_config_id)
            .await
            .map(|status| match status {
                crate::metrics::ConnectionStatus::Success => "success".to_string(),
                crate::metrics::ConnectionStatus::Failed => "failed".to_string(),
                crate::metrics::ConnectionStatus::GatewayFault => "gateway_fault".to_string(),
            });

        let extension_rules = r_managed_identity
            .as_ref()
            .and_then(|mi| match mi {
                crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) => cfg.extension_rules.as_ref(),
                _ => None,
            })
            .map(|rules| serde_json::to_value(rules).unwrap_or(serde_json::json!({})));

        let latest_payload = metrics_store
            .get_latest_channel_payload(channel_config_id)
            .await;

        let last_activity = channel_stats_map
            .get(channel_config_id)
            .and_then(|stats| stats.last_activity)
            .map(|dt| dt.to_rfc3339());

        channel_infos.push(SurfaceInfo {
            config_id: r
                .config_id()
                .map(|s| s.to_string()),
            name: r.name.clone(),
            description: r.description.clone(),
            listen_address: r.listen_address().to_string(),
            route: Some(r.route().to_string()),
            target_endpoint: r
                .target_endpoint()
                .to_string(),
            fabric_target_name: r
                .target
                .fabric_target_name
                .clone(),
            enabled: r.status == crate::config::agent_surface::SurfaceStatus::Active,
            extension_rules,
            rule_count,
            accept_count,
            deny_count,
            custom_metadata: r.custom_metadata().cloned(),
            response_custom_metadata: r
                .response_custom_metadata()
                .cloned(),
            gateway_faults,
            last_status,
            latest_payload,
            channel_type: Some(r.channel_type()),
            protocol: Some(r.channel_protocol()),
            rate_limit: r
                .access_point
                .rate_limit
                .clone(),
            opa_enabled: r.opa_enabled(),
            mcp_tool_policies: r.mcp_tool_policies_legacy(),
            mcp_tool_policies_enabled: r
                .target
                .mcp_tool_policies_enabled,
            timeout: r.timeout().cloned(),
            retry: r.retry().cloned(),
            circuit_breaker: r.circuit_breaker().cloned(),
            mirror: r.mirror().cloned(),
            publish_to_did_document: r
                .access_point
                .publish_to_did_document,
            payment_policy: r.x402_config().cloned(),
            mpp_policy: r.mpp_config().cloned(),
            agent_pay_policy: r.agent_pay_policy().cloned(),
            payment_status: r
                .payment_policy_unsupported()
                .then(|| "unsupported_legacy".to_string()),
            supported_extensions: r
                .access_point
                .supported_extensions
                .clone(),
            primary_extension: r
                .access_point
                .primary_extension
                .clone(),
            identity_count: 0, // Not calculated in delta endpoint
            last_activity,
            target_auth: r.target_auth().cloned(),
            trust_recorder: r.trust_recorder().cloned(),
            source_auth: r
                .source_auth_methods()
                .first()
                .cloned(),
            managed_identity: r_managed_identity,
            issuer_id: r.issuer_id.clone(),
            outbound_listen_address: r
                .transit
                .as_ref()
                .and_then(|t| {
                    t.outbound_listen_address
                        .clone()
                }),
            outbound_credentials: r.outbound_credentials(),
        });
    }

    channel_infos
}

/// Size of each chunk read backwards while looking for the start of the log tail.
const LOG_TAIL_CHUNK_BYTES: u64 = 64 * 1024;

/// Most bytes a tail read goes back from the end of the log file.
const LOG_TAIL_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Find where the last `max_lines` lines of a log begin.
///
/// Scans backwards from `file_len` in chunks, counting newlines, and never
/// reads before `lower`. Returns the byte offset of the first of those lines,
/// or `None` when fewer than `max_lines` lines start after `lower`.
fn log_tail_line_start<R: std::io::Read + std::io::Seek>(
    file: &mut R,
    file_len: u64,
    lower: u64,
    max_lines: usize,
) -> std::io::Result<Option<u64>> {
    use std::io::SeekFrom;

    let mut buf = vec![0u8; LOG_TAIL_CHUNK_BYTES as usize];
    let mut line_starts = 0;
    let mut end = file_len;
    while end > lower && max_lines > 0 {
        let chunk_start = end
            .saturating_sub(LOG_TAIL_CHUNK_BYTES)
            .max(lower);
        let chunk = &mut buf[..(end - chunk_start) as usize];
        file.seek(SeekFrom::Start(chunk_start))?;
        file.read_exact(chunk)?;
        for (index, byte) in chunk.iter().enumerate().rev() {
            let line_start = chunk_start + index as u64 + 1;
            if *byte == b'\n' && line_start < file_len {
                line_starts += 1;
                if line_starts == max_lines {
                    return Ok(Some(line_start));
                }
            }
        }
        end = chunk_start;
    }
    Ok(None)
}

/// Read the lines of a log from `start` to the end, as (byte_offset, line) pairs.
///
/// With `skip_first_line`, the bytes up to the first newline are skipped, for a
/// `start` that may fall inside a line or names a line the caller already has.
fn read_log_lines_from<R: std::io::Read + std::io::Seek>(
    file: &mut R,
    start: u64,
    skip_first_line: bool,
) -> std::io::Result<Vec<(u64, String)>> {
    use std::io::{BufRead, SeekFrom};

    file.seek(SeekFrom::Start(start))?;
    let mut reader = std::io::BufReader::new(file);
    let mut offset = start;
    if skip_first_line {
        offset += reader.read_until(b'\n', &mut Vec::new())? as u64;
    }

    let mut lines = Vec::new();
    for content in reader
        .lines()
        .map_while(Result::ok)
    {
        let line_offset = offset;
        offset += content.len() as u64 + 1;
        lines.push((line_offset, content));
    }
    Ok(lines)
}

/// Read log entries after the given byte offset in the active log file.
///
/// Reads only the last `max_lines` lines written after the line at
/// `after_position`, found by scanning backwards from the end of the file, and
/// never more than `LOG_TAIL_MAX_BYTES`. A position far behind the end of a
/// large file therefore costs no more than a recent one. Only the **last**
/// (freshest) `max_lines` entries are returned so the UX always shows the end
/// of the file.
fn read_log_entries_since(
    log_directory: &Option<String>,
    after_position: u64,
    max_lines: usize,
) -> Option<Vec<LogEntry>> {
    use std::path::PathBuf;

    let log_dir = log_directory.as_ref()?;
    let log_path = PathBuf::from(log_dir).join("agent-gateway.log");

    if !log_path.exists() {
        return None;
    }

    let mut file = std::fs::File::open(&log_path).ok()?;
    let file_len = file
        .metadata()
        .map(|m| m.len())
        .unwrap_or(0);

    if after_position >= file_len {
        return None;
    }

    let lower = after_position.max(file_len.saturating_sub(LOG_TAIL_MAX_BYTES));
    // Below the byte cap, start one byte early so a line beginning exactly at
    // `lower` is kept; at `after_position`, skip the line the caller has.
    let fallback_start = if lower > after_position {
        lower - 1
    } else {
        lower
    };
    let lines = match log_tail_line_start(&mut file, file_len, lower, max_lines).ok()? {
        Some(start) => read_log_lines_from(&mut file, start, false),
        None => read_log_lines_from(&mut file, fallback_start, true),
    }
    .ok()?;

    let mut entries = Vec::new();
    for (line_offset, content) in lines {
        if let Some(mut entry) = parse_log_entry(&content) {
            entry.file_position = line_offset;
            entries.push(entry);
        }
    }

    // Keep only the last max_lines (freshest from end of file)
    if entries.len() > max_lines {
        entries = entries.split_off(entries.len() - max_lines);
    }

    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

/// Parse a log line into a structured LogEntry
/// Supports two formats:
/// 1. JSON: {"timestamp":"2024-01-07T10:30:45.123Z","level":"INFO","fields":{"message":"..."}}
/// 2. Plain text: "2024-01-07T10:30:45.123Z INFO message text" (with optional ANSI codes)
fn parse_log_entry(line: &str) -> Option<LogEntry> {
    // Try JSON format first (starts with '{')
    if line
        .trim_start()
        .starts_with('{')
    {
        return parse_json_log_entry(line);
    }

    // Fall back to plain text format
    parse_plain_text_log_entry(line)
}

/// Parse JSON-formatted log entry
fn parse_json_log_entry(line: &str) -> Option<LogEntry> {
    let json: serde_json::Value = serde_json::from_str(line).ok()?;

    let timestamp_str = json
        .get("timestamp")?
        .as_str()?;
    let timestamp = DateTime::parse_from_rfc3339(timestamp_str)
        .ok()?
        .timestamp_millis();

    let level = json
        .get("level")?
        .as_str()?
        .to_string();

    // Message can be in "fields.message" or directly in "message"
    let message = json
        .get("fields")
        .and_then(|f| f.get("message"))
        .and_then(|m| m.as_str())
        .or_else(|| {
            json.get("message")
                .and_then(|m| m.as_str())
        })
        .unwrap_or("")
        .to_string();

    Some(LogEntry {
        timestamp,
        level,
        message,
        file_position: 0,
    })
}

/// Parse plain text log entry with optional ANSI codes
fn parse_plain_text_log_entry(line: &str) -> Option<LogEntry> {
    // Find the first space - this separates timestamp from rest
    let first_space = line.find(' ')?;

    // Extract and clean timestamp (remove ANSI codes)
    let timestamp_part = &line[..first_space];
    let clean_timestamp = strip_ansi_codes(timestamp_part);

    // Parse timestamp
    let timestamp = DateTime::parse_from_rfc3339(&clean_timestamp)
        .ok()?
        .timestamp_millis();

    // Get the rest of the line after timestamp, ignoring level-column padding
    let rest = line[first_space + 1..].trim_start();

    // Find the next space to separate level from message
    let second_space = rest.find(' ')?;

    // Extract level (strip ANSI codes from level)
    let level_part = &rest[..second_space];
    let level = strip_ansi_codes(level_part);

    // Message is everything after level - KEEP ANSI CODES for colored output
    let message = rest[second_space + 1..].to_string();

    Some(LogEntry {
        timestamp,
        level,
        message,
        file_position: 0,
    })
}

/// Strip ANSI color codes from a string
fn strip_ansi_codes(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Skip until we find 'm'
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            result.push(ch);
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::parse_plain_text_log_entry;

    #[test]
    fn a_recorded_change_forgets_changes_older_than_the_memory() {
        static CHANGES: super::ChangedAt = std::sync::LazyLock::new(Default::default);
        let now = chrono::Utc::now();
        CHANGES
            .lock()
            .unwrap()
            .extend([
                ("stale".to_string(), now - super::WITHDRAWN_MEMORY - chrono::TimeDelta::minutes(1)),
                ("recent".to_string(), now - chrono::TimeDelta::hours(1)),
            ]);

        super::record_changed(&CHANGES, "new");

        let mut kept: Vec<_> = CHANGES
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        kept.sort();
        assert_eq!(kept, ["new", "recent"]);
    }

    mod identity_naming {
        use std::collections::{HashMap, HashSet};
        use std::sync::Arc;
        use std::time::Duration;

        use async_trait::async_trait;
        use chrono::Utc;
        use serde_json::{Value, json};

        use super::super::{
            IdentityInfo, ManagedSurfaceInfo, build_identity_list_with, identities_changed_since, recorder_severity,
        };
        use crate::config::agent_surface::AgentSurface;
        use crate::identity::IdentityStore;
        use crate::identity::filesystem::{AgentIdentityRecord, IdentityOrigin, ManagedSlot};
        use crate::identity::target_card_names::{NoTargetCards, TargetCardNameService};
        use crate::identity::test_helpers::{MockIdentityStore, test_surface_identity_record};
        use crate::metrics::MetricsStore;
        use crate::observability::caller_names::{CallerNameService, CallerNameSources};

        const CALLER_DID: &str = "did:web:acme.com:billing";

        struct FakeSources;

        #[async_trait]
        impl CallerNameSources for FakeSources {
            async fn resolve_did_document(
                &self,
                did: &str,
            ) -> Result<Value, String> {
                Ok(json!({ "id": did, "alsoKnownAs": ["acme.com/@billing"] }))
            }

            async fn verify_agent_name(
                &self,
                _name: &str,
            ) -> Result<String, String> {
                Ok(CALLER_DID.to_string())
            }

            async fn fetch_agent_card(
                &self,
                _url: &str,
            ) -> Result<Value, String> {
                Err("no card".to_string())
            }
        }

        fn surface(
            id: &str,
            name: &str,
        ) -> AgentSurface {
            crate::identity::test_helpers::test_surface_with_managed_identity(id, name)
        }

        fn managed(
            did: &str,
            surface_id: &str,
        ) -> AgentIdentityRecord {
            let mut record = test_surface_identity_record(did, surface_id);
            record.origin = Some(IdentityOrigin::Managed);
            record
        }

        fn caller(did: &str) -> AgentIdentityRecord {
            let mut record = test_surface_identity_record(did, "oxygen");
            record.origin = Some(IdentityOrigin::ExternalCaller);
            record.is_local = false;
            record
                .identity_fields
                .insert("certificate_id".to_string(), json!("NITROGEN"));
            record
        }

        async fn list(
            records: Vec<AgentIdentityRecord>,
            surfaces: &[AgentSurface],
            caller_names: &Arc<CallerNameService>,
        ) -> HashMap<String, IdentityInfo> {
            let store = MockIdentityStore::new();
            for record in records {
                store
                    .create(record)
                    .await
                    .unwrap();
            }
            let store: Arc<dyn IdentityStore> = Arc::new(store);
            build_identity_list_with(
                &store,
                surfaces,
                &Arc::new(MetricsStore::new(10)),
                None,
                caller_names,
                &Arc::new(TargetCardNameService::new(Arc::new(NoTargetCards))),
                None,
            )
            .await
            .unwrap()
            .into_iter()
            .map(|i| (i.did.clone(), i))
            .collect()
        }

        fn names() -> Arc<CallerNameService> {
            Arc::new(CallerNameService::new(Arc::new(FakeSources)))
        }

        async fn wait_for_caller_name(caller_names: &Arc<CallerNameService>) {
            for _ in 0..200 {
                if caller_names
                    .lookup_or_spawn(CALLER_DID)
                    .into_name()
                    .is_some()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("caller name never resolved");
        }

        #[tokio::test]
        async fn test_managed_row_carries_surface_name_origin_and_principal() {
            let mut record = managed("did:example:oxygen", "oxygen");
            record
                .identity_fields
                .insert("certificate_id".to_string(), json!("NITROGEN"));
            let rows = list(vec![record], &[surface("oxygen", "OXYGEN")], &names()).await;
            let row = serde_json::to_value(&rows["did:example:oxygen"]).unwrap();
            assert_eq!(row["origin"], json!("managed"));
            assert_eq!(row["display_name"], json!("OXYGEN"));
            assert_eq!(row["display_name_source"], json!("surface_name"));
            assert_eq!(row["surface_id"], json!("oxygen"));
            assert_eq!(row["surface_name"], json!("OXYGEN"));
            assert_eq!(row["credential_principal"], json!({ "kind": "certificate", "id": "NITROGEN" }));
            assert!(
                row.get("display_name_verified")
                    .is_none()
            );
            assert!(
                row.get("name_conflict")
                    .is_none()
            );
            assert!(
                row.get("surface_deleted")
                    .is_none()
            );
        }

        #[tokio::test]
        async fn test_an_identity_whose_every_surface_is_deleted_is_marked_surface_deleted_and_keeps_the_surface_id() {
            let rows = list(
                vec![managed("did:example:oxygen", "oxygen"), caller(CALLER_DID)],
                &[surface("nitrogen", "NITROGEN")],
                &names(),
            )
            .await;

            let managed_row = serde_json::to_value(&rows["did:example:oxygen"]).unwrap();
            assert_eq!(managed_row["surface_deleted"], json!(true));
            assert_eq!(managed_row["surface_id"], json!("oxygen"));
            assert_eq!(managed_row["channel_config_id"], json!("oxygen"));
            assert!(
                managed_row
                    .get("surface_name")
                    .is_none()
            );

            let caller_row = serde_json::to_value(&rows[CALLER_DID]).unwrap();
            assert_eq!(caller_row["surface_deleted"], json!(true));
            assert_eq!(caller_row["channel_config_id"], json!("oxygen"));
            assert!(
                caller_row
                    .get("surface_id")
                    .is_none()
            );
        }

        #[tokio::test]
        async fn test_an_identity_with_one_live_surface_left_is_not_marked_surface_deleted() {
            let mut record = managed("did:example:oxygen", "oxygen");
            record
                .channel_usage
                .push(crate::identity::filesystem::ChannelUsage {
                    channel_config_id: "nitrogen".to_string(),
                    usage_count: 1,
                    last_used_at: Utc::now(),
                    role: None,
                });
            let rows = list(vec![record], &[surface("nitrogen", "NITROGEN")], &names()).await;

            let row = &rows["did:example:oxygen"];
            assert!(!row.surface_deleted);
            assert_eq!(row.surface_id.as_deref(), Some("nitrogen"));
            assert_eq!(row.surface_name.as_deref(), Some("NITROGEN"));
            assert_eq!(
                row.channel_config_id
                    .as_deref(),
                Some("nitrogen")
            );
        }

        #[test]
        fn test_the_most_recently_used_live_surface_replaces_a_deleted_one() {
            use crate::identity::filesystem::ChannelUsage;
            let at = Utc::now();
            let usage = |id: &str, minutes_ago: i64| ChannelUsage {
                channel_config_id: id.to_string(),
                usage_count: 1,
                last_used_at: at - chrono::Duration::minutes(minutes_ago),
                role: None,
            };
            let usages = [usage("gone", 0), usage("older", 10), usage("newer", 5), usage("tie-b", 5)];
            let live = |id: &str| id != "gone";

            assert_eq!(super::super::live_usage_surface(&usages, live).as_deref(), Some("newer"));
            assert_eq!(super::super::live_usage_surface(&usages[..1], live), None);
        }

        #[tokio::test]
        async fn test_an_identity_without_a_surface_link_is_not_marked_surface_deleted() {
            let mut record = managed("did:example:oxygen", "oxygen");
            record.channel_config_id = None;
            record.channel_usage.clear();
            let rows = list(vec![record], &[], &names()).await;

            assert!(!rows["did:example:oxygen"].surface_deleted);
        }

        #[test]
        fn test_a_failed_surface_listing_marks_no_surface_deleted() {
            assert!(!super::super::every_linked_surface_deleted(false, ["oxygen"].into_iter(), |_| false));
            assert!(super::super::every_linked_surface_deleted(true, ["oxygen"].into_iter(), |_| false));
            assert!(!super::super::every_linked_surface_deleted(true, ["oxygen", "nitrogen"].into_iter(), |id| id
                == "nitrogen"));
            assert!(!super::super::every_linked_surface_deleted(true, std::iter::empty(), |_| false));
        }

        #[tokio::test]
        async fn test_the_delta_resends_identities_whose_surface_this_node_deleted() {
            let since = Utc::now();
            let mut old = managed("did:example:argon", "argon-deleted-in-delta");
            old.last_used_at = Some(since - chrono::Duration::hours(1));
            let rows = || async {
                list(vec![old.clone()], &[], &names())
                    .await
                    .into_values()
                    .collect::<Vec<_>>()
            };
            let none = HashSet::new();
            assert!(identities_changed_since(rows().await, since, &none, &none, &none).is_empty());

            super::super::record_surface_deleted("argon-deleted-in-delta");
            let delta = identities_changed_since(rows().await, since, &none, &none, &none);
            assert_eq!(delta.len(), 1);
            assert!(delta[0].surface_deleted);
        }

        #[tokio::test]
        async fn test_a_delta_older_than_the_withdrawal_memory_resends_every_identity() {
            let since = Utc::now() - super::super::WITHDRAWN_MEMORY - chrono::Duration::minutes(1);
            let mut unchanged = managed("did:example:neon", "neon-unchanged");
            unchanged.last_used_at = Some(since - chrono::Duration::hours(1));
            let rows = list(vec![unchanged], &[], &names())
                .await
                .into_values()
                .collect::<Vec<_>>();
            let none = HashSet::new();

            let delta = identities_changed_since(rows, since, &none, &none, &none);

            assert_eq!(
                delta
                    .iter()
                    .map(|identity| identity.did.as_str())
                    .collect::<Vec<_>>(),
                ["did:example:neon"]
            );
        }

        #[tokio::test]
        async fn test_an_identity_is_revoked_only_when_the_api_key_its_did_comes_from_is_revoked() {
            let keyed = |did: &str, fields: &[(&str, &str)]| {
                let mut record = managed(did, "oxygen");
                for (key, value) in fields {
                    record
                        .identity_fields
                        .insert(key.to_string(), json!(value));
                }
                record
            };
            let records = vec![
                keyed("did:example:revoked", &[("api_key_id", "atgk_revoked")]),
                keyed("did:example:deleted", &[("api_key_id", "atgk_deleted")]),
                keyed("did:example:active", &[("api_key_id", "atgk_active")]),
                keyed("did:example:secret", &[("api_key_id", "plain-secret")]),
                keyed("did:example:certificate", &[("certificate_id", "cert"), ("api_key_id", "atgk_revoked")]),
                keyed("did:example:plain", &[]),
                managed("did:example:surface-gone", "gone"),
            ];
            let listing =
                crate::identity::handlers::surface_tenancy::KeyListing::from(std::collections::HashMap::from([
                    ("atgk_revoked".to_string(), vec!["oxygen".to_string()]),
                    ("atgk_active".to_string(), vec!["oxygen".to_string()]),
                ]))
                .with(&["atgk_revoked"], &[]);
            let mut rows: Vec<_> = list(records, &[surface("oxygen", "OXYGEN")], &names())
                .await
                .into_values()
                .collect();

            super::super::mark_revoked_identities(&mut rows, Some(&listing));

            let mut revoked: Vec<&str> = rows
                .iter()
                .filter(|row| row.revoked)
                .map(|row| row.did.as_str())
                .collect();
            revoked.sort();
            assert_eq!(revoked, vec!["did:example:deleted", "did:example:revoked", "did:example:surface-gone"]);

            super::super::mark_revoked_identities(&mut rows, None);
            let still_revoked: Vec<&str> = rows
                .iter()
                .filter(|row| row.revoked)
                .map(|row| row.did.as_str())
                .collect();
            assert_eq!(still_revoked, vec!["did:example:surface-gone"], "an unreadable key store marks no key revoked");
            super::super::mark_revoked_identities(&mut rows, Some(&listing));
            let serialized = |did: &str| {
                serde_json::to_value(
                    rows.iter()
                        .find(|row| row.did == did)
                        .unwrap(),
                )
                .unwrap()
            };
            assert_eq!(serialized("did:example:revoked")["revoked"], json!(true));
            assert!(
                serialized("did:example:active")
                    .get("revoked")
                    .is_none()
            );
        }

        #[tokio::test]
        async fn test_the_delta_resends_identities_whose_api_key_this_node_revoked_or_deleted() {
            let since = Utc::now();
            let mut old = managed("did:example:neon", "neon");
            old.identity_fields
                .insert("api_key_id".to_string(), json!("atgk_revoked_in_delta"));
            old.last_used_at = Some(since - chrono::Duration::hours(1));
            let rows = || async {
                let mut rows: Vec<_> = list(vec![old.clone()], &[surface("neon", "NEON")], &names())
                    .await
                    .into_values()
                    .collect();
                let listing = crate::identity::handlers::surface_tenancy::KeyListing::from(
                    std::collections::HashMap::from([("atgk_revoked_in_delta".to_string(), vec!["neon".to_string()])]),
                )
                .with(&["atgk_revoked_in_delta"], &[]);
                super::super::mark_revoked_identities(&mut rows, Some(&listing));
                rows
            };
            let none = HashSet::new();
            assert!(identities_changed_since(rows().await, since, &none, &none, &none).is_empty());

            super::super::record_api_key_withdrawn("atgk_revoked_in_delta");
            let delta = identities_changed_since(rows().await, since, &none, &none, &none);
            assert_eq!(delta.len(), 1);
            assert!(delta[0].revoked);
        }

        fn surface_with_recorder(
            id: &str,
            name: &str,
        ) -> AgentSurface {
            let mut surface = surface(id, name);
            surface
                .access_point
                .trust_recorder = Some(crate::config::types::TrustRecorderConfig {
                entries: vec![crate::config::types::TrustRecorderEntry {
                    trust_registry_id: "tr-1".into(),
                    issuer_did: "did:example:issuer".into(),
                    authority_did: "did:example:authority".into(),
                    authority_source: None,
                    include_owned_agent: true,
                    custom_resources: vec![],
                }],
            });
            surface
        }

        async fn list_with_recorder(
            records: Vec<AgentIdentityRecord>,
            surfaces: &[AgentSurface],
            recorder_status: &crate::trust_registry_verification::recorder_status::TrustRecorderStatusStore,
        ) -> HashMap<String, IdentityInfo> {
            let store = MockIdentityStore::new();
            for record in records {
                store
                    .create(record)
                    .await
                    .unwrap();
            }
            let store: Arc<dyn IdentityStore> = Arc::new(store);
            build_identity_list_with(
                &store,
                surfaces,
                &Arc::new(MetricsStore::new(10)),
                None,
                &names(),
                &Arc::new(TargetCardNameService::new(Arc::new(NoTargetCards))),
                Some(recorder_status),
            )
            .await
            .unwrap()
            .into_iter()
            .map(|i| (i.did.clone(), i))
            .collect()
        }

        #[tokio::test]
        async fn test_managed_identity_on_a_recorder_surface_is_not_attempted_before_any_outcome() {
            use crate::trust_registry_verification::recorder_status::{RecorderState, TrustRecorderStatusStore};
            let status_store = TrustRecorderStatusStore::in_memory();
            let rows = list_with_recorder(
                vec![managed("did:example:oxygen", "oxygen")],
                &[surface_with_recorder("oxygen", "OXYGEN")],
                &status_store,
            )
            .await;

            let status = rows["did:example:oxygen"]
                .trust_recorder
                .as_ref()
                .expect("recorder status");
            assert_eq!(status.state, RecorderState::NotAttempted);
            let json = serde_json::to_value(&rows["did:example:oxygen"]).unwrap();
            assert_eq!(json["trust_recorder"]["state"], json!("not_attempted"));
            assert_eq!(json["trust_recorder"]["entries"], json!([]));
        }

        #[tokio::test]
        async fn test_managed_identity_carries_the_recorded_outcome_of_its_own_surface_only() {
            use crate::trust_registry_verification::recorder_status::{
                EntryStatus, RecorderState, TrustRecorderStatusStore,
            };
            let status_store = TrustRecorderStatusStore::in_memory();
            status_store
                .record(
                    "oxygen",
                    "did:example:oxygen",
                    vec![EntryStatus::from_counts("tr-1", 1, 1, 0, None)],
                    Utc::now(),
                    Utc::now(),
                )
                .await
                .unwrap();
            status_store
                .record(
                    "helium",
                    "did:example:helium",
                    vec![EntryStatus::from_counts("tr-1", 0, 0, 1, None)],
                    Utc::now(),
                    Utc::now(),
                )
                .await
                .unwrap();
            let rows = list_with_recorder(
                vec![managed("did:example:oxygen", "oxygen"), managed("did:example:helium", "helium")],
                &[surface_with_recorder("oxygen", "OXYGEN"), surface_with_recorder("helium", "HELIUM")],
                &status_store,
            )
            .await;

            let oxygen = rows["did:example:oxygen"]
                .trust_recorder
                .as_ref()
                .unwrap();
            assert_eq!(oxygen.state, RecorderState::Recorded);
            assert_eq!((oxygen.entries[0].created, oxygen.entries[0].already_existed), (1, 1));
            assert!(
                oxygen
                    .last_attempt_at
                    .is_some()
            );
            let helium = rows["did:example:helium"]
                .trust_recorder
                .as_ref()
                .unwrap();
            assert_eq!(helium.state, RecorderState::Failed);
            for did in ["did:example:oxygen", "did:example:helium"] {
                assert_eq!(rows[did].trust_recorder_surface, None, "a single-surface DID names no recorder surface");
            }
        }

        #[tokio::test]
        async fn test_shared_managed_did_carries_the_worst_outcome_of_its_recorder_surfaces() {
            use crate::trust_registry_verification::recorder_status::{
                EntryStatus, RecorderState, TrustRecorderStatusStore,
            };
            let status_store = TrustRecorderStatusStore::in_memory();
            for (surface_id, failed) in [("oxygen", 0), ("helium", 1)] {
                status_store
                    .record(
                        surface_id,
                        "did:example:shared",
                        vec![EntryStatus::from_counts("tr-1", 1 - failed, 0, failed, None)],
                        Utc::now(),
                        Utc::now(),
                    )
                    .await
                    .unwrap();
            }
            let mut record = managed("did:example:shared", "oxygen");
            record
                .channel_usage
                .push(usage("helium", IdentityOrigin::Managed));
            record
                .channel_usage
                .push(usage("argon", IdentityOrigin::Managed));
            let rows = list_with_recorder(
                vec![record],
                &[
                    surface_with_recorder("oxygen", "OXYGEN"),
                    surface_with_recorder("helium", "HELIUM"),
                    surface("argon", "ARGON"),
                ],
                &status_store,
            )
            .await;

            let row = &rows["did:example:shared"];
            assert_eq!(row.surface_id, None);
            assert_eq!(
                row.trust_recorder
                    .as_ref()
                    .map(|status| status.state),
                Some(RecorderState::Failed)
            );
            assert_eq!(
                row.trust_recorder_surface,
                Some(ManagedSurfaceInfo {
                    surface_id: "helium".to_string(),
                    surface_name: "HELIUM".to_string(),
                })
            );
        }

        #[test]
        fn test_recorder_severity_ranks_every_state() {
            use crate::trust_registry_verification::recorder_status::RecorderState;
            let ranked = [
                RecorderState::Recorded,
                RecorderState::NotAttempted,
                RecorderState::Skipped,
                RecorderState::Partial,
                RecorderState::Failed,
            ];

            for pair in ranked.windows(2) {
                assert!(
                    recorder_severity(pair[0]) < recorder_severity(pair[1]),
                    "{:?} must rank below {:?}",
                    pair[0],
                    pair[1]
                );
            }
        }

        #[tokio::test]
        async fn test_identities_without_a_recorder_or_not_managed_carry_no_recorder_status() {
            use crate::trust_registry_verification::recorder_status::TrustRecorderStatusStore;
            let status_store = TrustRecorderStatusStore::in_memory();
            let rows = list_with_recorder(
                vec![managed("did:example:plain", "plain"), caller(CALLER_DID)],
                &[surface("plain", "PLAIN"), surface_with_recorder("oxygen", "OXYGEN")],
                &status_store,
            )
            .await;

            for did in ["did:example:plain", CALLER_DID] {
                let json = serde_json::to_value(&rows[did]).unwrap();
                assert!(
                    json.get("trust_recorder")
                        .is_none(),
                    "{did} must not carry a recorder status: {json}"
                );
            }
        }

        #[tokio::test]
        async fn test_a_wag_agent_carries_the_outcome_its_surfaces_workload_agent_recorder_stored() {
            use crate::trust_registry_verification::recorder_status::{
                EntryStatus, RecorderState, TrustRecorderStatusStore,
            };
            let status_store = TrustRecorderStatusStore::in_memory();
            status_store
                .record(
                    "oxygen",
                    CALLER_DID,
                    vec![EntryStatus::from_counts("tr-1", 1, 0, 0, None)],
                    Utc::now(),
                    Utc::now(),
                )
                .await
                .unwrap();
            let mut recording = surface("oxygen", "OXYGEN");
            recording
                .access_point
                .workload_agent_recorder = surface_with_recorder("oxygen", "OXYGEN")
                .access_point
                .trust_recorder;
            let rows = list_with_recorder(
                vec![caller(CALLER_DID), caller("did:web:acme.com:other")],
                std::slice::from_ref(&recording),
                &status_store,
            )
            .await;

            assert_eq!(
                rows[CALLER_DID]
                    .trust_recorder
                    .as_ref()
                    .map(|status| status.state),
                Some(RecorderState::Recorded)
            );
            assert!(
                rows["did:web:acme.com:other"]
                    .trust_recorder
                    .is_none(),
                "a caller nothing was recorded for, such as an STS client's user, carries no status"
            );

            let rows =
                list_with_recorder(vec![caller(CALLER_DID)], &[surface("oxygen", "OXYGEN")], &status_store).await;
            assert!(
                rows[CALLER_DID]
                    .trust_recorder
                    .is_none(),
                "a surface that records no workload agents"
            );
        }

        #[tokio::test]
        async fn test_a_surface_with_an_empty_recorder_has_no_recorder_status() {
            use crate::trust_registry_verification::recorder_status::TrustRecorderStatusStore;
            let mut empty = surface_with_recorder("oxygen", "OXYGEN");
            empty
                .access_point
                .trust_recorder
                .as_mut()
                .unwrap()
                .entries
                .clear();
            let rows = list_with_recorder(
                vec![managed("did:example:oxygen", "oxygen")],
                &[empty],
                &TrustRecorderStatusStore::in_memory(),
            )
            .await;
            assert!(
                rows["did:example:oxygen"]
                    .trust_recorder
                    .is_none()
            );
        }

        #[tokio::test]
        async fn test_a_recorder_status_change_alone_puts_the_identity_in_the_delta() {
            use crate::trust_registry_verification::recorder_status::TrustRecorderStatusStore;
            let status_store = TrustRecorderStatusStore::in_memory();
            let rows = || async {
                let mut record = managed("did:example:oxygen", "oxygen");
                record.last_used_at = Some(Utc::now() - chrono::Duration::hours(1));
                list_with_recorder(vec![record], &[surface_with_recorder("oxygen", "OXYGEN")], &status_store)
                    .await
                    .into_values()
                    .collect::<Vec<IdentityInfo>>()
            };
            let since = Utc::now() - chrono::Duration::minutes(1);

            let unchanged =
                identities_changed_since(rows().await, since, &HashSet::new(), &HashSet::new(), &HashSet::new());
            assert!(unchanged.is_empty());

            let changed = HashSet::from(["did:example:oxygen".to_string()]);
            let delta = identities_changed_since(rows().await, since, &HashSet::new(), &HashSet::new(), &changed);
            assert_eq!(delta.len(), 1);
            assert_eq!(delta[0].did, "did:example:oxygen");
        }

        #[tokio::test]
        async fn test_a_recorder_change_for_an_identity_without_a_recorder_is_not_pushed() {
            let record = managed("did:example:plain", "plain");
            let mut rows: Vec<IdentityInfo> = list(vec![record], &[surface("plain", "PLAIN")], &names())
                .await
                .into_values()
                .collect();
            rows[0].last_used_at = Some((Utc::now() - chrono::Duration::hours(1)).to_rfc3339());
            let since = Utc::now() - chrono::Duration::minutes(1);

            let changed = HashSet::from(["did:example:plain".to_string()]);
            assert!(identities_changed_since(rows, since, &HashSet::new(), &HashSet::new(), &changed).is_empty());
        }

        fn usage(
            surface_id: &str,
            role: IdentityOrigin,
        ) -> crate::identity::filesystem::ChannelUsage {
            crate::identity::test_helpers::test_channel_usage(surface_id, Some(role))
        }

        #[tokio::test]
        async fn test_shared_managed_did_lists_its_managed_surfaces_and_has_no_name() {
            let mut record = managed("did:example:shared", "oxygen");
            record
                .channel_usage
                .push(usage("helium", IdentityOrigin::Managed));
            record
                .channel_usage
                .push(usage("argon", IdentityOrigin::ExternalCaller));
            let surfaces = [surface("oxygen", "OXYGEN"), surface("helium", "HELIUM"), surface("argon", "ARGON")];
            let rows = list(vec![record], &surfaces, &names()).await;
            let row = &rows["did:example:shared"];
            assert_eq!(row.display_name, None);
            assert_eq!(row.surface_id, None);
            assert_eq!(row.surface_name, None);
            let json = serde_json::to_value(row).unwrap();
            assert_eq!(
                json["managed_surfaces"],
                json!([
                    { "surface_id": "helium", "surface_name": "HELIUM" },
                    { "surface_id": "oxygen", "surface_name": "OXYGEN" }
                ])
            );
            assert!(
                json.get("name_conflict")
                    .is_none()
            );
        }

        #[tokio::test]
        async fn test_did_seen_as_caller_elsewhere_is_named_after_its_managed_surface() {
            let mut record = managed("did:example:oxygen", "oxygen");
            record
                .channel_usage
                .push(usage("argon", IdentityOrigin::ExternalCaller));
            record.channel_config_id = Some("argon".to_string());
            let rows = list(vec![record], &[surface("oxygen", "OXYGEN"), surface("argon", "ARGON")], &names()).await;
            let row = &rows["did:example:oxygen"];
            assert_eq!(row.display_name.as_deref(), Some("OXYGEN"));
            assert_eq!(row.surface_id.as_deref(), Some("oxygen"));
            assert_eq!(
                row.managed_surfaces,
                vec![crate::observability::dashboard::ManagedSurfaceInfo {
                    surface_id: "oxygen".to_string(),
                    surface_name: "OXYGEN".to_string()
                }]
            );
        }

        #[tokio::test]
        async fn test_did_whose_other_surface_was_deleted_is_named() {
            let mut record = managed("did:example:oxygen", "oxygen");
            record
                .channel_usage
                .push(usage("deleted", IdentityOrigin::Managed));
            let rows = list(vec![record], &[surface("oxygen", "OXYGEN")], &names()).await;
            assert_eq!(
                rows["did:example:oxygen"]
                    .display_name
                    .as_deref(),
                Some("OXYGEN")
            );
        }

        #[tokio::test]
        async fn test_external_row_uses_caller_name_and_never_surface_fields() {
            let caller_names = names();
            let rows = list(vec![caller(CALLER_DID)], &[surface("oxygen", "OXYGEN")], &caller_names).await;
            let first = serde_json::to_value(&rows[CALLER_DID]).unwrap();
            assert_eq!(first["origin"], json!("external_caller"));
            assert_eq!(first["display_name_pending"], json!(true));
            for absent in ["display_name", "surface_id", "surface_name", "credential_principal", "managed_surfaces"] {
                assert!(first.get(absent).is_none(), "{absent} must be omitted for a caller row: {first}");
            }

            wait_for_caller_name(&caller_names).await;
            let rows = list(vec![caller(CALLER_DID)], &[surface("oxygen", "OXYGEN")], &caller_names).await;
            let named = serde_json::to_value(&rows[CALLER_DID]).unwrap();
            assert_eq!(named["display_name"], json!("acme.com/@billing"));
            assert_eq!(named["display_name_source"], json!("agent_name"));
            assert_eq!(named["display_name_verified"], json!(true));
            assert!(
                named
                    .get("surface_name")
                    .is_none()
            );
            assert!(
                named
                    .get("display_name_pending")
                    .is_none()
            );
        }

        #[tokio::test]
        async fn test_unstamped_local_row_linked_to_a_surface_stays_unclassified() {
            let mut legacy = test_surface_identity_record("did:example:legacy", "oxygen");
            legacy.origin = None;
            let mut orphan = test_surface_identity_record("did:example:orphan", "deleted");
            orphan.origin = None;
            let rows = list(vec![legacy, orphan], &[surface("oxygen", "OXYGEN")], &names()).await;

            for did in ["did:example:legacy", "did:example:orphan"] {
                let row = &rows[did];
                assert_eq!(row.origin, None, "{did}");
                assert_eq!(row.display_name, None, "{did}");
                assert_eq!(row.display_name_source, None, "{did}");
                assert!(!row.display_name_pending, "{did}");
                assert_eq!(row.surface_id, None, "{did}");
            }
        }

        #[tokio::test]
        async fn test_managed_row_ignores_resolved_caller_name_for_same_did() {
            let caller_names = names();
            caller_names.lookup_or_spawn(CALLER_DID);
            wait_for_caller_name(&caller_names).await;
            let rows = list(vec![managed(CALLER_DID, "oxygen")], &[surface("oxygen", "OXYGEN")], &caller_names).await;
            assert_eq!(
                rows[CALLER_DID]
                    .display_name
                    .as_deref(),
                Some("OXYGEN")
            );
            assert!(!rows[CALLER_DID].display_name_verified);
        }

        #[tokio::test]
        async fn test_legacy_row_json_omits_new_fields() {
            let rows = list(
                vec![test_surface_identity_record("did:example:legacy", "neon")],
                &[surface("neon", "NEON")],
                &names(),
            )
            .await;
            let json = serde_json::to_value(&rows["did:example:legacy"]).unwrap();
            let keys: HashSet<&str> = json
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            let expected: HashSet<&str> = [
                "did",
                "created_at",
                "identity_hash",
                "agent_identity",
                "usage_count",
                "last_used_at",
                "channel_config_id",
                "channel_name",
                "is_local",
                "verified",
                "channel_usage",
            ]
            .into();
            assert_eq!(keys, expected);
        }

        #[tokio::test]
        async fn test_identity_rows_match_the_dashboard_fixtures() {
            const MANAGED_DID: &str = "did:webvh:zQmScid:gateway.example.com:surface:alpha";
            let fixed_time = |mut record: AgentIdentityRecord| {
                let time = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc);
                record.created_at = time;
                record.last_used_at = Some(time);
                for usage in &mut record.channel_usage {
                    usage.last_used_at = time;
                }
                record
            };
            let caller_names = names();
            caller_names.lookup_or_spawn(CALLER_DID);
            wait_for_caller_name(&caller_names).await;

            const ROTATED_DID: &str = "did:webvh:zQmCert:gateway.example.com:surface:beta";
            let mut payload = managed(MANAGED_DID, "alpha");
            payload.slot = Some(ManagedSlot::Protected);
            payload
                .identity_fields
                .insert("agentIdentity.llmInfo.model".to_string(), json!("gpt-4.1"));
            let mut rotated = managed(ROTATED_DID, "alpha");
            rotated.identity_hash = "rotated".to_string();
            rotated.slot = Some(ManagedSlot::Protected);
            rotated.identity_fields = HashMap::from([
                ("credential_type".to_string(), json!("mtls")),
                ("certificate_id".to_string(), json!("NITROGEN")),
                ("fingerprint_sha256".to_string(), json!("bb")),
            ]);
            rotated.rotation_count = 1;

            let rows = list(
                vec![fixed_time(payload), fixed_time(rotated), fixed_time(caller(CALLER_DID))],
                &[surface("alpha", "ALPHA"), surface("oxygen", "OXYGEN")],
                &caller_names,
            )
            .await;

            crate::identity::test_helpers::assert_web_fixture(
                "identity-row-managed.json",
                &serde_json::to_value(&rows[MANAGED_DID]).unwrap(),
            );
            crate::identity::test_helpers::assert_web_fixture(
                "identity-row-managed-rotated.json",
                &serde_json::to_value(&rows[ROTATED_DID]).unwrap(),
            );
            crate::identity::test_helpers::assert_web_fixture(
                "identity-row-external-caller.json",
                &serde_json::to_value(&rows[CALLER_DID]).unwrap(),
            );
        }

        #[test]
        fn test_identity_info_deserializes_payload_without_new_fields() {
            let info: IdentityInfo = serde_json::from_value(json!({
                "did": "did:example:a", "created_at": "2026-01-01T00:00:00Z", "identity_hash": "h",
                "agent_identity": {}, "usage_count": 0, "last_used_at": null, "is_local": true, "verified": false
            }))
            .unwrap();
            assert_eq!(info.origin, None);
            assert!(
                info.managed_surfaces
                    .is_empty()
            );
        }

        #[tokio::test]
        async fn test_delta_includes_did_whose_caller_name_changed() {
            let caller_names = names();
            let mut record = caller(CALLER_DID);
            record.last_used_at = Some(Utc::now() - chrono::Duration::hours(2));
            record.created_at = Utc::now() - chrono::Duration::hours(2);
            let since = Utc::now() - chrono::Duration::minutes(1);

            let rows: Vec<IdentityInfo> = list(vec![record.clone()], &[], &caller_names)
                .await
                .into_values()
                .collect();
            let renamed: HashSet<String> = caller_names
                .changed_since(since)
                .into_iter()
                .collect();
            assert!(identities_changed_since(rows, since, &renamed, &HashSet::new(), &HashSet::new()).is_empty());

            wait_for_caller_name(&caller_names).await;
            let rows: Vec<IdentityInfo> = list(vec![record], &[], &caller_names)
                .await
                .into_values()
                .collect();
            let renamed: HashSet<String> = caller_names
                .changed_since(since)
                .into_iter()
                .collect();
            let delta = identities_changed_since(rows, since, &renamed, &HashSet::new(), &HashSet::new());
            assert_eq!(delta.len(), 1);
            assert_eq!(
                delta[0]
                    .display_name
                    .as_deref(),
                Some("acme.com/@billing")
            );
        }
    }

    #[test]
    fn parses_padded_info_log_level() {
        let entry = parse_plain_text_log_entry("2026-09-17T12:34:56.123456Z  INFO gateway started")
            .expect("INFO log should parse");

        assert_eq!(entry.level, "INFO");
        assert_eq!(entry.message, "gateway started");
    }

    #[test]
    fn parses_padded_warn_log_level() {
        let entry = parse_plain_text_log_entry("2026-09-17T12:34:56.123456Z  WARN request denied")
            .expect("WARN log should parse");

        assert_eq!(entry.level, "WARN");
        assert_eq!(entry.message, "request denied");
    }

    #[test]
    fn parses_unpadded_error_log_level() {
        let entry = parse_plain_text_log_entry("2026-09-17T12:34:56.123456Z ERROR upstream unavailable")
            .expect("ERROR log should parse");

        assert_eq!(entry.level, "ERROR");
        assert_eq!(entry.message, "upstream unavailable");
    }

    #[test]
    fn parses_unpadded_debug_log_level() {
        let entry = parse_plain_text_log_entry("2026-09-17T12:34:56.123456Z DEBUG request details")
            .expect("DEBUG log should parse");

        assert_eq!(entry.level, "DEBUG");
        assert_eq!(entry.message, "request details");
    }

    mod identity_rotations {
        use super::super::{MAX_ROTATIONS_PAGE, RotationsPage, RotationsQuery, identity_rotations_page};
        use crate::identity::IdentityStore;
        use crate::identity::filesystem::CredentialRotation;
        use crate::identity::test_helpers::{MockIdentityStore, test_surface_identity_record};

        fn rotation(minute: i64) -> CredentialRotation {
            CredentialRotation {
                rotated_at: chrono::DateTime::from_timestamp(minute * 60, 0),
                previous: std::collections::HashMap::new(),
            }
        }

        fn history(len: i64) -> Vec<CredentialRotation> {
            (0..len)
                .map(rotation)
                .collect()
        }

        fn query(
            limit: Option<usize>,
            before: Option<usize>,
        ) -> RotationsQuery {
            RotationsQuery { limit, before }
        }

        #[test]
        fn returns_the_whole_history_oldest_first_by_default() {
            let page = RotationsPage::of(history(3), &query(None, None));

            assert_eq!(
                page,
                RotationsPage {
                    rotations: history(3),
                    total: 3,
                    start: 0
                }
            );
        }

        #[test]
        fn pages_back_from_the_newest_rotation() {
            let newest = RotationsPage::of(history(5), &query(Some(2), None));
            assert_eq!((newest.start, newest.total), (3, 5));
            assert_eq!(newest.rotations, vec![rotation(3), rotation(4)]);

            let older = RotationsPage::of(history(5), &query(Some(2), Some(newest.start)));
            assert_eq!(older.start, 1);
            assert_eq!(older.rotations, vec![rotation(1), rotation(2)]);

            let oldest = RotationsPage::of(history(5), &query(Some(2), Some(older.start)));
            assert_eq!(oldest.start, 0);
            assert_eq!(oldest.rotations, vec![rotation(0)]);
        }

        #[test]
        fn caps_the_limit_and_bounds_before() {
            let capped = RotationsPage::of(history(1001), &query(Some(5000), None));
            assert_eq!(capped.rotations.len(), MAX_ROTATIONS_PAGE);
            assert_eq!(capped.start, 1);

            let at_least_one = RotationsPage::of(history(3), &query(Some(0), None));
            assert_eq!(at_least_one.rotations, vec![rotation(2)]);

            let past_the_end = RotationsPage::of(history(3), &query(None, Some(99)));
            assert_eq!(past_the_end.rotations, history(3));

            let nothing_before_the_first = RotationsPage::of(history(3), &query(None, Some(0)));
            assert!(
                nothing_before_the_first
                    .rotations
                    .is_empty()
            );
        }

        #[tokio::test]
        async fn answers_the_rotations_of_a_known_identity() {
            let store = MockIdentityStore::new();
            let mut record = test_surface_identity_record("did:example:a", "alpha");
            record.rotations = history(2);
            store
                .create(record)
                .await
                .unwrap();

            let page = identity_rotations_page(&store, "did:example:a", &query(None, None))
                .await
                .unwrap();

            assert_eq!(page.rotations, history(2));
            assert_eq!(page.total, 2);
        }

        #[tokio::test]
        async fn answers_404_for_an_unknown_identity() {
            let store = MockIdentityStore::new();

            let error = identity_rotations_page(&store, "unknown", &query(None, None))
                .await
                .unwrap_err();

            assert_eq!(error, (axum::http::StatusCode::NOT_FOUND, "Identity not found".to_string()));
        }

        #[tokio::test]
        async fn answers_an_empty_page_for_an_identity_without_rotations() {
            let store = MockIdentityStore::new();
            store
                .create(test_surface_identity_record("did:example:b", "alpha"))
                .await
                .unwrap();

            let page = identity_rotations_page(&store, "did:example:b", &query(None, None))
                .await
                .unwrap();

            assert_eq!(
                page,
                RotationsPage {
                    rotations: vec![],
                    total: 0,
                    start: 0
                }
            );
        }
    }

    mod log_access {
        use std::io::Write;
        use std::sync::Arc;

        use axum::Extension;

        use super::super::{DashboardQuery, delta_logs, request_allows_logs, stats_log_entries};
        use crate::auth::storage::{PasskeyStorage, UserData};
        use crate::auth::types::{UserRole, UserStatus};
        use crate::auth_manager::middleware::{AuthGuardOk, RbacGuard};
        use crate::auth_manager::pat::PatContext;
        use crate::delegation_vault::test_support::{delegation, pattern, reader, tenant};

        async fn guard_with(
            role: UserRole,
            dir: &tempfile::TempDir,
        ) -> RbacGuard {
            let storage = PasskeyStorage::new(
                dir.path()
                    .join("users")
                    .to_string_lossy()
                    .into_owned(),
                dir.path()
                    .join("avatars")
                    .to_string_lossy()
                    .into_owned(),
            )
            .await
            .unwrap();
            let now = chrono::Utc::now();
            storage
                .save_user(&UserData {
                    user_id: "user-1".to_string(),
                    username: "user".to_string(),
                    passkeys: Vec::new(),
                    role,
                    status: UserStatus::Approved,
                    is_primary: false,
                    first_name: None,
                    last_name: None,
                    email: None,
                    department: None,
                    job_title: None,
                    avatar_path: None,
                    created_at: now,
                    updated_at: now,
                    last_logged_in: None,
                    saml_id: None,
                    oidc: None,
                    deleted_at: None,
                })
                .await
                .unwrap();
            let mut rbac = crate::rbac::RbacConfig::default();
            rbac.permissions
                .insert("logs.view".to_string(), "poweruser".to_string());
            RbacGuard::new(Arc::new(storage), Arc::new(rbac))
        }

        async fn allows_logs(
            guard: Option<&RbacGuard>,
            user_id: Option<&str>,
            scopes: Option<&[&str]>,
        ) -> bool {
            allows_logs_as(guard, user_id, scopes, &reader(None, None, None)).await
        }

        async fn allows_logs_as(
            guard: Option<&RbacGuard>,
            user_id: Option<&str>,
            scopes: Option<&[&str]>,
            reader: &crate::delegation_vault::read_scope::VaultReader,
        ) -> bool {
            request_allows_logs(
                &guard.map(|guard| Extension(guard.clone())),
                &user_id.map(|user_id| Extension(AuthGuardOk(user_id.to_string()))),
                &scopes.map(|scopes| {
                    Extension(PatContext(Some(
                        scopes
                            .iter()
                            .map(|scope| scope.to_string())
                            .collect(),
                    )))
                }),
                reader,
            )
            .await
        }

        fn log_dir_with_lines(lines: usize) -> (tempfile::TempDir, Option<String>) {
            let dir = tempfile::tempdir().expect("temp dir");
            let mut file = std::fs::File::create(
                dir.path()
                    .join("agent-gateway.log"),
            )
            .expect("log file");
            for i in 0..lines {
                writeln!(file, "2026-11-02T16:17:10.{i:06}Z  INFO secret line {i}").expect("log line");
            }
            let path = Some(
                dir.path()
                    .to_string_lossy()
                    .into_owned(),
            );
            (dir, path)
        }

        fn query(since_log_position: Option<u64>) -> DashboardQuery {
            serde_json::from_value(serde_json::json!({ "since_log_position": since_log_position })).unwrap()
        }

        #[tokio::test]
        async fn a_caller_whose_role_holds_logs_view_may_read_logs() {
            let dir = tempfile::tempdir().unwrap();
            let power_user = guard_with(UserRole::PowerUser, &dir).await;

            assert!(allows_logs(Some(&power_user), Some("user-1"), None).await);
        }

        #[tokio::test]
        async fn a_caller_whose_role_lacks_logs_view_may_not_read_logs() {
            let dir = tempfile::tempdir().unwrap();
            let user = guard_with(UserRole::User, &dir).await;

            assert!(!allows_logs(Some(&user), Some("user-1"), None).await);
        }

        #[tokio::test]
        async fn an_unknown_caller_or_missing_guard_may_not_read_logs() {
            let dir = tempfile::tempdir().unwrap();
            let admin = guard_with(UserRole::Administrator, &dir).await;

            assert!(!allows_logs(Some(&admin), Some("someone-else"), None).await);
            assert!(!allows_logs(Some(&admin), None, None).await);
            assert!(!allows_logs(None, Some("user-1"), None).await);
        }

        #[tokio::test]
        async fn an_access_token_reads_logs_only_when_its_scopes_name_logs_view() {
            let dir = tempfile::tempdir().unwrap();
            let admin = guard_with(UserRole::Administrator, &dir).await;

            assert!(!allows_logs(Some(&admin), Some("user-1"), Some(&["dashboard.view"])).await);
            assert!(allows_logs(Some(&admin), Some("user-1"), Some(&["dashboard.view", "logs.view"])).await);
        }

        /// The log holds every tenant's lines, so an access token scoped to a
        /// tenant, a resource pattern or required headers reads none of them,
        /// whatever its scopes say.
        #[tokio::test]
        async fn only_an_appliance_wide_caller_reads_logs() {
            let dir = tempfile::tempdir().unwrap();
            let admin = guard_with(UserRole::Administrator, &dir).await;
            let logs_view = Some(&["dashboard.view", "logs.view"][..]);

            for (caller, scoped) in [
                (
                    "a tenant's token",
                    reader(Some(tenant("tenant-a")), Some(pattern("tenant-a")), Some(delegation(true))),
                ),
                (
                    "a token scoped by a resource pattern",
                    reader(None, Some(pattern("tenant-a")), Some(delegation(true))),
                ),
                ("a token scoped by required headers alone", reader(None, None, Some(delegation(true)))),
            ] {
                assert!(!allows_logs_as(Some(&admin), Some("user-1"), logs_view, &scoped).await, "{caller}");
            }
            let unscoped = reader(None, None, Some(delegation(false)));
            assert!(allows_logs_as(Some(&admin), Some("user-1"), logs_view, &unscoped).await);
        }

        #[tokio::test]
        async fn a_delta_with_logs_allowed_carries_the_newest_entries() {
            let (_dir, log_dir) = log_dir_with_lines(5);

            for (since, expected) in [(None, 5), (Some(0), 4)] {
                let logs = delta_logs(log_dir.clone(), &query(since), true)
                    .await
                    .expect("log section");
                assert_eq!(logs.new_entries.len(), expected, "since {since:?}");
                assert_eq!(
                    logs.new_entries
                        .last()
                        .expect("newest entry")
                        .message,
                    "secret line 4"
                );
            }
        }

        #[tokio::test]
        async fn a_delta_without_logs_allowed_has_no_log_section() {
            let (_dir, log_dir) = log_dir_with_lines(5);

            for since in [None, Some(0)] {
                assert!(
                    delta_logs(log_dir.clone(), &query(since), false)
                        .await
                        .is_none(),
                    "since {since:?}"
                );
            }
        }

        #[tokio::test]
        async fn stats_carry_log_entries_only_when_logs_are_allowed() {
            let (_dir, log_dir) = log_dir_with_lines(5);

            let allowed = stats_log_entries(log_dir.clone(), &query(None), true).await;
            assert_eq!(allowed.len(), 5);
            assert_eq!(allowed[0].message, "secret line 0");

            assert!(
                stats_log_entries(log_dir, &query(None), false)
                    .await
                    .is_empty()
            );
        }
    }

    mod log_delta {
        use std::io::Write;

        use super::super::{LOG_TAIL_MAX_BYTES, LogEntry, read_log_entries_since, read_log_file};

        fn write_log(
            lines: usize,
            padding: &str,
        ) -> (tempfile::TempDir, u64) {
            let dir = tempfile::tempdir().expect("temp dir");
            let mut file = std::fs::File::create(
                dir.path()
                    .join("agent-gateway.log"),
            )
            .expect("log file");
            for i in 0..lines {
                writeln!(file, "2026-11-02T16:17:10.{i:06}Z  INFO line {i:08} {padding}").expect("log line");
            }
            let len = file
                .metadata()
                .expect("log metadata")
                .len();
            (dir, len)
        }

        fn log_dir(dir: &tempfile::TempDir) -> Option<String> {
            Some(
                dir.path()
                    .to_string_lossy()
                    .into_owned(),
            )
        }

        fn positions(entries: &[LogEntry]) -> Vec<u64> {
            entries
                .iter()
                .map(|entry| entry.file_position)
                .collect()
        }

        fn assert_line_start(
            bytes: &[u8],
            position: u64,
        ) {
            let position = position as usize;
            assert!(position == 0 || bytes[position - 1] == b'\n', "{position} is not a line start");
            assert!(bytes[position..].starts_with(b"2026-11-02T"), "{position} is not a log line");
        }

        #[test]
        fn a_stale_position_returns_the_last_max_lines_entries() {
            let (dir, _) = write_log(10_000, &"x".repeat(400));

            let entries = read_log_entries_since(&log_dir(&dir), 0, 10).expect("tail entries");

            assert_eq!(entries.len(), 10);
            assert!(
                entries[0]
                    .message
                    .starts_with("line 00009990 ")
            );
            assert!(
                entries[9]
                    .message
                    .starts_with("line 00009999 ")
            );
        }

        #[test]
        fn long_lines_still_return_the_last_max_lines_entries() {
            let (dir, _) = write_log(100, &"x".repeat(3_000));

            let entries = read_log_entries_since(&log_dir(&dir), 0, 10).expect("tail entries");

            assert_eq!(entries.len(), 10);
            assert!(
                entries[0]
                    .message
                    .starts_with("line 00000090 ")
            );
            assert!(
                entries[9]
                    .message
                    .starts_with("line 00000099 ")
            );
        }

        #[test]
        fn a_stale_position_never_reads_more_than_the_byte_cap() {
            let (dir, len) = write_log(12, &"x".repeat(1024 * 1024));

            let entries = read_log_entries_since(&log_dir(&dir), 0, 10).expect("tail entries");

            assert!(entries.len() < 10);
            assert!(
                entries
                    .iter()
                    .all(|entry| entry.file_position >= len - LOG_TAIL_MAX_BYTES)
            );
            assert!(
                entries
                    .last()
                    .expect("newest entry")
                    .message
                    .starts_with("line 00000011 ")
            );
        }

        #[test]
        fn a_line_starting_exactly_at_the_byte_cap_is_kept() {
            let line_bytes: u64 = 1024 * 1024;
            let (dir, len) = write_log(10, &"x".repeat(line_bytes as usize - 49));
            assert_eq!(len - LOG_TAIL_MAX_BYTES, 2 * line_bytes, "the cap must fall on a line start");

            let entries = read_log_entries_since(&log_dir(&dir), 0, 10).expect("tail entries");
            assert_eq!(entries.len(), 8);
            assert_eq!(entries[0].file_position, 2 * line_bytes);
            assert!(
                entries[0]
                    .message
                    .starts_with("line 00000002 ")
            );

            let lines = read_log_file(&log_dir(&dir), 10);
            assert_eq!(lines.len(), 8);
            assert_eq!(lines[0].0, 2 * line_bytes);
            assert!(
                lines[0]
                    .1
                    .contains("line 00000002 ")
            );
        }

        #[test]
        fn a_recent_position_returns_every_line_after_it_when_lines_are_long() {
            let (dir, _) = write_log(20, &"x".repeat(1_000));
            let all = read_log_entries_since(&log_dir(&dir), 0, 100).expect("all entries");

            let entries = read_log_entries_since(&log_dir(&dir), all[10].file_position, 10).expect("newer entries");

            assert_eq!(positions(&entries), positions(&all[11..]));
        }

        #[test]
        fn the_initial_tail_returns_max_lines_when_lines_are_long() {
            let (dir, _) = write_log(100, &"x".repeat(3_000));

            let lines = read_log_file(&log_dir(&dir), 10);

            assert_eq!(lines.len(), 10);
            assert!(
                lines[0]
                    .1
                    .contains("line 00000090 ")
            );
            assert!(
                lines[9]
                    .1
                    .contains("line 00000099 ")
            );
        }

        #[test]
        fn a_stale_position_returns_the_byte_offset_of_each_line() {
            let (dir, _) = write_log(1_000, &"…".repeat(150));
            let bytes = std::fs::read(
                dir.path()
                    .join("agent-gateway.log"),
            )
            .expect("log bytes");

            for max_lines in 1..=20 {
                let entries = read_log_entries_since(&log_dir(&dir), 0, max_lines).expect("tail entries");
                for position in positions(&entries) {
                    assert_line_start(&bytes, position);
                }
            }
        }

        #[test]
        fn the_initial_tail_returns_the_byte_offset_of_each_line() {
            let (dir, _) = write_log(1_000, &"…".repeat(150));
            let bytes = std::fs::read(
                dir.path()
                    .join("agent-gateway.log"),
            )
            .expect("log bytes");

            for max_lines in 1..=20 {
                for (position, _) in read_log_file(&log_dir(&dir), max_lines) {
                    assert_line_start(&bytes, position);
                }
            }
        }

        #[test]
        fn a_recent_position_returns_only_the_lines_after_it() {
            let (dir, _) = write_log(20, &"x".repeat(400));
            let all = read_log_entries_since(&log_dir(&dir), 0, 100).expect("all entries");

            let entries = read_log_entries_since(&log_dir(&dir), all[16].file_position, 100).expect("newer entries");

            assert_eq!(positions(&entries), positions(&all[17..]));
        }

        #[test]
        fn a_position_at_the_end_of_the_file_returns_nothing() {
            let (dir, len) = write_log(5, &"x".repeat(400));

            assert!(read_log_entries_since(&log_dir(&dir), len, 10).is_none());
        }
    }
}

/// Read the last N lines from the log file, returning (byte_offset, line) pairs.
fn read_log_file(
    log_directory: &Option<String>,
    max_lines: usize,
) -> Vec<(u64, String)> {
    use std::path::PathBuf;

    let log_dir = match log_directory {
        Some(dir) => dir,
        None => {
            return vec![(0, "Logging to stdout only - no log file configured".to_string())];
        }
    };

    let log_path = PathBuf::from(log_dir).join("agent-gateway.log");

    if !log_path.exists() {
        return vec![(0, format!("Log file not found: {:?}", log_path))];
    }

    match std::fs::File::open(&log_path) {
        Ok(mut file) => {
            let file_len = file
                .metadata()
                .map(|m| m.len())
                .unwrap_or(0);
            let lower = file_len.saturating_sub(LOG_TAIL_MAX_BYTES);
            let lines = log_tail_line_start(&mut file, file_len, lower, max_lines).and_then(|start| match start {
                Some(start) => read_log_lines_from(&mut file, start, false),
                None => read_log_lines_from(&mut file, lower.saturating_sub(1), lower > 0),
            });

            match lines {
                Ok(lines) => {
                    let start = lines
                        .len()
                        .saturating_sub(max_lines);
                    lines[start..].to_vec()
                }
                Err(e) => vec![(0, format!("Failed to read log file: {}", e))],
            }
        }
        Err(e) => {
            vec![(0, format!("Failed to read log file: {}", e))]
        }
    }
}

/// Channel-specific metrics data
#[derive(Serialize, Deserialize)]
pub struct ChannelMetricsData {
    pub channel_config_id: String,
    pub time_series: Vec<crate::metrics::TimeSeriesPoint>,
    pub latency_time_series: Vec<crate::metrics::LatencyTimeSeriesPoint>,
}

/// API endpoint to get channel-specific metrics by config_id
pub async fn get_surface_metrics(
    State(state): State<DashboardState>,
    axum::extract::Path(channel_config_id): axum::extract::Path<String>,
) -> Result<Json<ChannelMetricsData>, (axum::http::StatusCode, String)> {
    // Get time series data for this channel by config_id
    let time_series = state
        .metrics_store
        .get_time_series_by_channel(&channel_config_id)
        .await;
    let latency_time_series = state
        .metrics_store
        .get_latency_time_series_by_channel(&channel_config_id)
        .await;

    Ok(Json(ChannelMetricsData {
        channel_config_id,
        time_series,
        latency_time_series,
    }))
}

/// Most rotations one page of `GET /v1/identities/by-hash/{identity_hash}/rotations` returns.
pub const MAX_ROTATIONS_PAGE: usize = 1000;

#[derive(Debug, Deserialize)]
pub struct RotationsQuery {
    /// Rotations per page, at most [`MAX_ROTATIONS_PAGE`] (the default).
    pub limit: Option<usize>,
    /// Index into the history; the page ends before it. Defaults to the end of the history.
    pub before: Option<usize>,
}

/// A page of an identity's rotation history: `rotations` are the history's entries
/// `start..start + rotations.len()` of `total`, oldest first.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct RotationsPage {
    pub rotations: Vec<CredentialRotation>,
    pub total: usize,
    pub start: usize,
}

impl RotationsPage {
    fn of(
        mut rotations: Vec<CredentialRotation>,
        query: &RotationsQuery,
    ) -> Self {
        let total = rotations.len();
        let end = query
            .before
            .unwrap_or(total)
            .min(total);
        let limit = query
            .limit
            .unwrap_or(MAX_ROTATIONS_PAGE)
            .clamp(1, MAX_ROTATIONS_PAGE);
        let start = end.saturating_sub(limit);
        rotations.truncate(end);
        Self {
            rotations: rotations.split_off(start),
            total,
            start,
        }
    }
}

/// API endpoint to get a page of the credential rotations of the identity keyed by
/// `identity_hash`, newest page first.
pub async fn get_identity_rotations(
    State(state): State<DashboardState>,
    axum::extract::Path(identity_hash): axum::extract::Path<String>,
    Query(query): Query<RotationsQuery>,
) -> Result<Json<RotationsPage>, (axum::http::StatusCode, String)> {
    identity_rotations_page(state.identity_store.as_ref(), &identity_hash, &query)
        .await
        .map(Json)
}

async fn identity_rotations_page(
    identity_store: &dyn IdentityStore,
    identity_hash: &str,
    query: &RotationsQuery,
) -> Result<RotationsPage, (axum::http::StatusCode, String)> {
    match identity_store
        .rotations(identity_hash)
        .await
    {
        Ok(Some(rotations)) => Ok(RotationsPage::of(rotations, query)),
        Ok(None) => Err((axum::http::StatusCode::NOT_FOUND, "Identity not found".to_string())),
        Err(e) => {
            error!(error = %e, "Failed to read identity rotations");
            Err((axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Failed to read identity rotations".to_string()))
        }
    }
}

/// Hierarchical metrics response
#[derive(Serialize, Deserialize)]
#[allow(dead_code)]
pub struct HierarchicalMetricsData {
    pub connections: std::collections::HashMap<String, crate::metrics::SurfaceMetricsData>,
}

/// Flattened channel metrics data for frontend (without trace_id level)
#[derive(Serialize, Deserialize)]
pub struct FlattenedChannelMetricsData {
    pub sources: std::collections::HashMap<
        String,
        std::collections::HashMap<String, std::collections::HashMap<String, Vec<crate::metrics::ConnectionDataPoint>>>,
    >, // source -> identity -> destination -> datapoints (flattened from all trace_ids)
    pub rule_triggers: Vec<crate::metrics::RuleValidationDataPoint>,
}

/// Flattened hierarchical metrics response for frontend
#[derive(Serialize, Deserialize)]
pub struct FlattenedHierarchicalMetricsData {
    pub connections: std::collections::HashMap<String, FlattenedChannelMetricsData>,
}

/// API endpoint to get hierarchical metrics data
pub async fn get_hierarchical_metrics(
    State(state): State<DashboardState>
) -> Result<Json<FlattenedHierarchicalMetricsData>, (axum::http::StatusCode, String)> {
    let connections = state
        .metrics_store
        .get_hierarchical_connections()
        .await;

    // Flatten trace_id level for frontend compatibility
    let mut flattened_connections = std::collections::HashMap::new();

    for (channel_id, channel_data) in connections {
        let mut flattened_sources = std::collections::HashMap::new();

        for (source, identities) in channel_data.sources {
            let mut flattened_identities = std::collections::HashMap::new();

            for (identity, destinations) in identities {
                let mut flattened_destinations = std::collections::HashMap::new();

                for (destination, trace_ids) in destinations {
                    // Flatten all trace_ids into a single Vec
                    let mut all_datapoints = Vec::new();
                    for (_trace_id, datapoints) in trace_ids {
                        all_datapoints.extend(datapoints);
                    }
                    flattened_destinations.insert(destination, all_datapoints);
                }

                flattened_identities.insert(identity, flattened_destinations);
            }

            flattened_sources.insert(source, flattened_identities);
        }

        flattened_connections.insert(
            channel_id,
            FlattenedChannelMetricsData {
                sources: flattened_sources,
                rule_triggers: channel_data.rule_triggers,
            },
        );
    }

    Ok(Json(FlattenedHierarchicalMetricsData {
        connections: flattened_connections,
    }))
}

/// API endpoint to get UCP operation statistics for a channel
pub async fn get_ucp_operation_stats(
    State(state): State<DashboardState>,
    axum::extract::Path(channel_config_id): axum::extract::Path<String>,
) -> Result<Json<Vec<crate::metrics::types::UcpOperationStats>>, (axum::http::StatusCode, String)> {
    let stats = state
        .metrics_store
        .get_ucp_operation_stats(&channel_config_id)
        .await;
    Ok(Json(stats))
}

/// Query parameters for the system-metrics endpoint.
#[derive(Deserialize)]
pub struct SystemMetricsQuery {
    /// Optional time range string: "1h", "6h", "12h", "24h".
    /// Defaults to returning all available samples when omitted.
    #[serde(default)]
    pub time_range: Option<String>,
    /// Optional ISO-8601 timestamp.  When provided, only samples **after**
    /// this timestamp are returned (exclusive).  Takes precedence over
    /// `time_range` when both are supplied.
    #[serde(default)]
    pub since: Option<String>,
}

/// API endpoint to get system CPU/memory metrics history.
pub async fn get_system_metrics(
    State(state): State<DashboardState>,
    Query(query): Query<SystemMetricsQuery>,
) -> Result<Json<crate::observability::SystemMetricsResponse>, (axum::http::StatusCode, String)> {
    // `since` (ISO-8601 timestamp) takes precedence; fall back to `time_range`.
    let since = query
        .since
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .or_else(|| {
            query
                .time_range
                .as_deref()
                .and_then(|range| {
                    let duration = match range {
                        "10m" => Some(chrono::Duration::minutes(10)),
                        "1h" => Some(chrono::Duration::hours(1)),
                        "6h" => Some(chrono::Duration::hours(6)),
                        "12h" => Some(chrono::Duration::hours(12)),
                        "24h" => Some(chrono::Duration::hours(24)),
                        _ => None,
                    };
                    duration.map(|d| chrono::Utc::now() - d)
                })
        });

    match &state.system_metrics_store {
        Some(store) => Ok(Json(
            store
                .get_response_since(since)
                .await,
        )),
        None => Ok(Json(crate::observability::SystemMetricsResponse {
            system_info: SystemInfo {
                name: None,
                kernel_version: None,
                os_version: None,
                host_name: None,
                uptime_seconds: 0,
            },
            samples: vec![],
            current: None,
        })),
    }
}
