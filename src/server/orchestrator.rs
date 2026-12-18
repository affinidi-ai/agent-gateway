use anyhow::Context;
use axum::Router;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

use crate::auth::periodic_session_cleanup;
use crate::config::GatewayConfig;
use crate::gateways::connection_points::ConnectionPointStore;
use crate::gateways::filesystem::GatewayStore;
use crate::gateways::types::{GatewayRole, GatewayType};
use crate::mcp_proxies::filesystem::McpProxyStore;
use crate::mediators::filesystem::MediatorStore;
use crate::observability::{loggable, periodic_metrics_update};
use crate::surfaces::AgentSurfaceStore;
use crate::trust_registries::store::TrustRegistryStore;

// Re-export SurfaceTaskManager for backward compatibility
pub use crate::proxy::SurfaceTaskManager;

/// Initialise the unified [`crate::source_auth::SourceAuthMiddleware`].
///
/// Builds the middleware from the secrets store, API key validator, DID Auth session
/// store, and JWT strategy store.
///
/// Fails when the JWT verification strategy store cannot be opened, so the gateway
/// refuses to start rather than serving surfaces without source authentication.
async fn init_source_auth_middleware(
    secrets_storage_path: &str,
    secrets_store: Option<Arc<dyn crate::secrets::SecretsStore>>,
    secrets_cache: crate::a2a::auth::SecretsCache,
    api_key_validator: Option<Arc<dyn crate::api_keys::ApiKeyValidator>>,
    didauth_session_store: Arc<crate::didauth::DidAuthSessionStore>,
    cert_store: Option<Arc<dyn crate::certificates::CertificateStore>>,
    sts_token_origins: Option<Arc<dyn crate::sts::token_origin::StsTokenOrigins>>,
) -> anyhow::Result<Arc<crate::source_auth::SourceAuthMiddleware>> {
    let storage_path = PathBuf::from(secrets_storage_path)
        .parent()
        .map(|p| p.join("jwt_verification_strategies"))
        .unwrap_or_else(|| PathBuf::from("_storage/jwt_verification_strategies"));

    let store = crate::jwt_bearer::FileSystemJwtVerificationStrategyStore::new(storage_path.clone())
        .await
        .with_context(|| {
            format!(
                "Failed to initialise source authentication: JWT verification strategy store at {} is unavailable",
                storage_path.display()
            )
        })?;
    info!("Source auth: JWT verification strategy store initialised at {}", storage_path.display());
    let store_arc: Arc<dyn crate::jwt_bearer::JwtVerificationStrategyStorage> = Arc::new(store);
    {
        let s = store_arc.clone();
        crate::config::register_counter("credentials.jwt", move || {
            let s = s.clone();
            async move {
                s.list()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }
    let jwks_client = Arc::new(crate::jwt_bearer::JwksClient::new());
    let middleware = crate::source_auth::SourceAuthMiddleware::new(
        didauth_session_store,
        store_arc,
        jwks_client,
        secrets_store,
        secrets_cache,
        api_key_validator,
        cert_store,
    );
    Ok(Arc::new(match sts_token_origins {
        Some(origins) => middleware.with_sts_token_origins(origins),
        None => middleware,
    }))
}

/// Register live entity counters for appliance resource-limit enforcement.
///
/// Each counter reports the current number of entities for a leaf dimension so
/// [`crate::config::enforce_add`] can compare against the configured limit at
/// create time. Multi-store umbrellas (`secrets`, `credentials`, `connections`,
/// `proxies`) are summed from their registered leaves; single-store umbrellas
/// (`surfaces`, `policies`) register a direct total alongside their per-type
/// leaves. Counters for `credentials.jwt`, `secrets.apikeys`, and
/// `secrets.certificates` are registered at those stores' own construction sites.
#[allow(clippy::too_many_arguments)]
fn register_resource_limit_counters(
    secrets_store: &Arc<dyn crate::secrets::SecretsStore>,
    agent_surface_store: &Option<Arc<crate::surfaces::FileSystemAgentSurfaceStore>>,
    policy_definition_store: &Option<Arc<crate::policies::FileSystemPolicyDefinitionStore>>,
    gateway_store: &Option<Arc<crate::gateways::FileSystemGatewayStore>>,
    mediator_store: &Option<Arc<crate::mediators::FileSystemMediatorStore>>,
    connection_point_store: &Option<Arc<crate::gateways::FileSystemConnectionPointStore>>,
    trust_registry_store: &Option<Arc<crate::trust_registries::FileSystemTrustRegistryStore>>,
    credential_provider_store: &Option<Arc<crate::credential_providers::storage::FileSystemCredentialProviderStore>>,
    delegation_vault_store: &Option<Arc<crate::delegation_vault::storage::FileSystemDelegationVaultStore>>,
    mcp_proxy_store: &Option<Arc<crate::mcp_proxies::FileSystemMcpProxyStore>>,
    a2a_proxy_store: &Option<Arc<crate::a2a_proxies::FileSystemA2aProxyStore>>,
    definition_stores: &Arc<crate::integrations::definitions::DefinitionStores>,
) {
    use crate::config::register_counter;
    use crate::credential_providers::storage::CredentialProviderStorage as _;
    use crate::delegation_vault::storage::DelegationVaultStorage as _;

    // secrets.secret — the general secrets vault.
    {
        let s = secrets_store.clone();
        register_counter("secrets.secret", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }

    // surfaces (+ `agent` leaf). AgentSurfaces are monomorphic, so both the
    // umbrella and the leaf count every stored surface.
    if let Some(store) = agent_surface_store {
        let s = store.clone();
        register_counter("surfaces", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
        let s = store.clone();
        register_counter("surfaces.agent", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }

    // policies (+ per-type). A single store holds every policy type, so the
    // umbrella counts all definitions and the leaves filter by type.
    if let Some(store) = policy_definition_store {
        use crate::policies::policy_definitions::PolicyType;
        let s = store.clone();
        register_counter("policies", move || {
            let s = s.clone();
            async move { s.list().await.len() }
        });
        let s = store.clone();
        register_counter("policies.fabric", move || {
            let s = s.clone();
            async move {
                s.list()
                    .await
                    .into_iter()
                    .filter(|p| p.policy_type == PolicyType::Gateway)
                    .count()
            }
        });
        let s = store.clone();
        register_counter("policies.agent-surface", move || {
            let s = s.clone();
            async move {
                s.list()
                    .await
                    .into_iter()
                    .filter(|p| p.policy_type == PolicyType::AgentSurface)
                    .count()
            }
        });
    }

    // connections.gateways and connections.paymentgateways — the Local Gateway
    // is always excluded so each quota only tracks remote gateways of its role.
    if let Some(store) = gateway_store {
        for role in [GatewayRole::Peer, GatewayRole::Payment] {
            let s = store.clone();
            register_counter(role.limit_dimension(), move || {
                let s = s.clone();
                async move {
                    s.list_all()
                        .await
                        .map(|gateways| count_remote_gateways(gateways, role))
                        .unwrap_or(0)
                }
            });
        }
    }
    // connections.mediators
    if let Some(store) = mediator_store {
        let s = store.clone();
        register_counter("connections.mediators", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| {
                        v.iter()
                            .filter(|mediator| !mediator.provided)
                            .count()
                    })
                    .unwrap_or(0)
            }
        });
    }
    // connections.connectionpoints — only user-created connection points count
    // toward the quota; system records (OOB inviter/responder/acceptor, legacy
    // System) are side effects of gateway-to-gateway flows and must not consume
    // the user Connection Point capacity exposed via the API/UI.
    if let Some(store) = connection_point_store {
        let s = store.clone();
        register_counter("connections.connectionpoints", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(count_user_connection_points)
                    .unwrap_or(0)
            }
        });
    }
    // connections.trustregistries
    if let Some(store) = trust_registry_store {
        let s = store.clone();
        register_counter("connections.trustregistries", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }

    // credentials.providers
    if let Some(store) = credential_provider_store {
        let s = store.clone();
        register_counter("credentials.providers", move || {
            let s = s.clone();
            async move {
                s.list()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }
    // credentials.tokens — delegation-vault tokens (no direct create gate, but
    // counted so the `credentials` umbrella total is accurate).
    if let Some(store) = delegation_vault_store {
        let s = store.clone();
        register_counter("credentials.tokens", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }

    // proxies.mcp
    if let Some(store) = mcp_proxy_store {
        let s = store.clone();
        register_counter("proxies.mcp", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }
    // proxies.a2a
    if let Some(store) = a2a_proxy_store {
        use crate::a2a_proxies::A2aProxyStore as _;
        let s = store.clone();
        register_counter("proxies.a2a", move || {
            let s = s.clone();
            async move {
                s.list_all()
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        });
    }

    let s = definition_stores.clone();
    register_counter("integrations", move || {
        let s = s.clone();
        async move {
            s.integrations
                .list()
                .await
                .map(|v| v.len())
                .unwrap_or(0)
        }
    });
}

/// Turns `agent_pay_delegation` on, unless an operator set it either way, when
/// a payment gateway exists, so an upgrade never hides one that is taking
/// payments, or when `peer_awaits_payment_role`: a peer that `agent_pay`
/// policies name but the migration left a peer, which only the flag-gated
/// payment-role action can fix.
async fn enable_agent_pay_ui_in_use(
    store: &crate::gateways::FileSystemGatewayStore,
    settings: &crate::storage::settings_store::SettingsStore,
    peer_awaits_payment_role: bool,
) {
    use crate::gateways::GatewayStore;

    let has_payment_gateway = match store.list_all().await {
        Ok(gateways) => gateways
            .iter()
            .any(|gateway| gateway.is_payment_gateway()),
        Err(e) => {
            warn!("Failed to list gateways for the agent-pay flag: {}", e);
            return;
        }
    };
    if !has_payment_gateway && !peer_awaits_payment_role {
        return;
    }
    match settings
        .enable_flag_if_unset(crate::gateways::agent_pay_flag::FLAG_AGENT_PAY)
        .await
    {
        Ok(true) => info!("Turned on agent_pay_delegation: this appliance already takes payments through agent-pay"),
        Ok(false) => {}
        Err(e) => warn!("Failed to turn on agent_pay_delegation: {}", e),
    }
}

fn count_remote_gateways(
    gateways: Vec<crate::gateways::types::Gateway>,
    role: GatewayRole,
) -> usize {
    gateways
        .into_iter()
        .filter(|gateway| gateway.gateway_type == GatewayType::Remote && gateway.role == role)
        .count()
}

fn count_user_connection_points(
    connection_points: Vec<crate::gateways::connection_points::types::GatewayConnectionPoint>
) -> usize {
    use crate::gateways::connection_points::types::ConnectionPointType;
    connection_points
        .into_iter()
        .filter(|cp| cp.cp_type == ConnectionPointType::User)
        .count()
}

#[cfg(feature = "didwebvh")]
async fn sync_raw_did_log_if_missing(
    storage: &Arc<dyn crate::storage::DidLogStorage>,
    did: &str,
    raw_log: &str,
    success_message: &str,
    already_present_message: &str,
    append_error_prefix: &str,
    check_error_prefix: &str,
) {
    match storage
        .load_all_raw(did)
        .await
    {
        Ok(existing) if existing.is_empty() => {
            for line in raw_log.lines() {
                let line = line.trim();
                if !line.is_empty()
                    && let Err(e) = storage
                        .append_raw(did, line)
                        .await
                {
                    warn!("{}: {}", append_error_prefix, e);
                }
            }
            debug!("{}", success_message);
        }
        Ok(_) => debug!("{}", already_present_message),
        Err(e) => warn!("{}: {}", check_error_prefix, e),
    }
}

#[cfg(feature = "didwebvh")]
fn log_version_id(line: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|entry| {
            entry["versionId"]
                .as_str()
                .map(str::to_string)
        })
}

/// How the resolver index stands against a read of the gateway DID log, by version id.
#[cfg(feature = "didwebvh")]
#[derive(Debug, PartialEq)]
enum IndexComparison {
    /// Holds every version of the log, each once.
    Current,
    /// Holds every version of the log and more, as a stale read of shared storage leaves it.
    Ahead,
    /// Holds the first versions of the log only.
    Behind,
    /// Does not follow the log, or holds a version twice.
    Rebuild,
}

#[cfg(feature = "didwebvh")]
fn compare_index_with_log(
    indexed: &[String],
    lines: &[&str],
) -> IndexComparison {
    let indexed_ids: Vec<Option<String>> = indexed
        .iter()
        .map(|entry| log_version_id(entry))
        .collect();
    let matches_log = indexed_ids
        .iter()
        .zip(lines)
        .all(|(id, line)| id.is_some() && *id == log_version_id(line));
    let distinct_versions = indexed_ids
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len()
        == indexed_ids.len();
    if !matches_log || !distinct_versions {
        return IndexComparison::Rebuild;
    }
    match indexed
        .len()
        .cmp(&lines.len())
    {
        std::cmp::Ordering::Greater => IndexComparison::Ahead,
        std::cmp::Ordering::Equal => IndexComparison::Current,
        std::cmp::Ordering::Less => IndexComparison::Behind,
    }
}

/// The non-empty lines of the gateway DID log content.
#[cfg(feature = "didwebvh")]
fn log_lines(content: &str) -> Vec<&str> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

/// Whether the resolver index needs nothing from the gateway DID log: it holds every version,
/// or is ahead of a stale read of the log, which the sync also leaves as it is.
#[cfg(feature = "didwebvh")]
async fn gateway_did_index_is_current(
    storage: &Arc<dyn crate::storage::DidLogStorage>,
    gateway_did: &str,
    log_src: &std::path::Path,
) -> bool {
    let Ok(content) = tokio::fs::read_to_string(log_src).await else {
        return false;
    };
    let lines = log_lines(&content);
    let Ok(indexed) = storage
        .load_all_raw(gateway_did)
        .await
    else {
        return false;
    };
    !lines.is_empty()
        && matches!(compare_index_with_log(&indexed, &lines), IndexComparison::Current | IndexComparison::Ahead)
}

/// Whether the gateway DID document already lists the signing key and the resolver index holds
/// the whole gateway DID log, read without the gateway DID lock.
#[cfg(feature = "didwebvh")]
async fn gateway_did_is_current(
    issuer: &crate::identity::VCIssuer,
    storage: &Arc<dyn crate::storage::DidLogStorage>,
) -> bool {
    if !issuer
        .signing_key_is_listed()
        .await
    {
        return false;
    }
    let Ok(gateway_did) = issuer.get_issuer_did().await else {
        return false;
    };
    if !gateway_did.starts_with("did:webvh:") {
        return true;
    }
    let log_src = issuer
        .get_storage_path()
        .await
        .join("did.jsonl");
    gateway_did_index_is_current(storage, &gateway_did, &log_src).await
}

/// Brings the resolver index up to the gateway DID log, so `/v1/resolve` answers with the
/// latest gateway DID document: an index that lacks versions of the log, or is not the start of
/// it by version id, is replaced with the log by an atomic rename.
#[cfg(feature = "didwebvh")]
async fn sync_gateway_did_log(
    storage: &Arc<dyn crate::storage::DidLogStorage>,
    gateway_did: &str,
    log_src: &std::path::Path,
) {
    let content = match tokio::fs::read_to_string(log_src).await {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            warn!("Could not read gateway DID log for sync: {}", e);
            return;
        }
    };
    let lines = log_lines(&content);
    if lines.is_empty() {
        warn!("Gateway DID log is empty; leaving the gateway DID log storage unchanged");
        return;
    }
    let indexed = match storage
        .load_all_raw(gateway_did)
        .await
    {
        Ok(indexed) => indexed,
        Err(e) => {
            warn!("Could not check gateway DID log storage: {}", e);
            return;
        }
    };
    match compare_index_with_log(&indexed, &lines) {
        IndexComparison::Current => {
            debug!("Gateway DID already present in log storage");
            return;
        }
        IndexComparison::Ahead => {
            debug!("Gateway DID log storage is ahead of the gateway DID log read; leaving it as it is");
            return;
        }
        IndexComparison::Rebuild => {
            match storage
                .replace_raw(gateway_did, &lines)
                .await
            {
                Ok(()) => warn!("Gateway DID log storage did not match the gateway DID log; rebuilt it from the log"),
                Err(e) => {
                    warn!("Gateway DID log storage does not match the gateway DID log and could not be rebuilt: {}", e)
                }
            }
            return;
        }
        IndexComparison::Behind => {}
    }
    match storage
        .replace_raw(gateway_did, &lines)
        .await
    {
        Ok(()) => debug!("Gateway DID registered for resolution via /v1/resolve"),
        Err(e) => warn!("Failed to register gateway DID log entries: {}", e),
    }
}

/// Longest wait for the gateway DID lock before a repair is left to the next start or
/// promotion. A promoted node admits traffic first and repairs in the background.
#[cfg(feature = "didwebvh")]
const GATEWAY_DID_REPAIR_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// On the Active node, lists the gateway signing key under the relationships it belongs to in
/// the gateway DID document where it is missing, then brings the resolver
/// index up to the gateway DID log.
/// A Standby node shares both with the Active node, so it writes neither.
#[cfg(feature = "didwebvh")]
async fn repair_and_sync_gateway_did(
    issuer: &crate::identity::VCIssuer,
    storage: &Arc<dyn crate::storage::DidLogStorage>,
) {
    let resolver = crate::gateways::did_cache::try_shared_resolver().map(|resolver| resolver.as_ref());
    repair_sync_and_evict_gateway_did(issuer, storage, GATEWAY_DID_REPAIR_LOCK_TIMEOUT, resolver).await;
}

/// Repairs the gateway DID and syncs the resolver index, then removes the gateway DIDs from
/// `resolver`'s cache, unless the node is Standby or another node still holds the gateway DID
/// lock: that node may not have written the repair yet, and evicting now would cache the
/// pre-repair document again.
#[cfg(feature = "didwebvh")]
async fn repair_sync_and_evict_gateway_did(
    issuer: &crate::identity::VCIssuer,
    storage: &Arc<dyn crate::storage::DidLogStorage>,
    lock_timeout: std::time::Duration,
    resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
) {
    if repair_and_sync_gateway_did_within(issuer, storage, lock_timeout).await
        && let Some(resolver) = resolver
    {
        evict_gateway_did_from_resolver_cache(issuer, resolver).await;
    }
}

/// A gateway DID document that already lists the signing key, with an index that holds its
/// whole log, is left as it is without taking the lock. Anything else runs under the gateway
/// DID lock, so two nodes Active at once repair the gateway DID and sync the index one after
/// the other, and the second finds nothing left to do. A volume
/// without the lock syncs the index unlocked and leaves the repair, which appends to the DID log
/// only under the lock, to the next start or promotion; a lock held past `lock_timeout`
/// leaves both to the holder and to the next start or promotion. Returns whether this node is done
/// with the gateway DID, repaired or not, so its resolver cache may be refreshed: false on a
/// Standby node and while another node holds the lock.
#[cfg(feature = "didwebvh")]
async fn repair_and_sync_gateway_did_within(
    issuer: &crate::identity::VCIssuer,
    storage: &Arc<dyn crate::storage::DidLogStorage>,
    lock_timeout: std::time::Duration,
) -> bool {
    use crate::storage::file_lock::LockOutcome;

    if crate::server::mode::is_standby() {
        return false;
    }
    if gateway_did_is_current(issuer, storage).await {
        debug!("Gateway DID document and resolver index are up to date; nothing to repair");
        return true;
    }
    let lock = issuer
        .lock_gateway_did(lock_timeout)
        .await;
    if crate::server::mode::is_standby() {
        return false;
    }
    match &lock {
        LockOutcome::Acquired(held) => {
            if let Err(e) = issuer
                .authorize_signing_key_while(held, || !crate::server::mode::is_standby())
                .await
            {
                warn!("Could not list the gateway signing key in the gateway DID document: {e:#}");
            }
        }
        LockOutcome::Unavailable(e) => {
            warn!(
                "Gateway DID lock unavailable ({e:#}); the gateway DID repair waits for the next start or promotion, \
                 since its DID log is never updated without the lock"
            );
        }
        LockOutcome::TimedOut => {
            warn!(
                "Timed out waiting for the gateway DID lock; the gateway DID repair and its resolver index update run \
                 again on the next start or promotion"
            );
            return false;
        }
    }

    let gateway_did = match issuer.get_issuer_did().await {
        Ok(did) => did,
        Err(e) => {
            warn!("Could not read the gateway DID; the resolver index is left as it is: {e:#}");
            return true;
        }
    };
    if gateway_did.starts_with("did:webvh:") && !crate::server::mode::is_standby() {
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");
        sync_gateway_did_log(storage, &gateway_did, &log_src).await;
    }
    !crate::server::mode::is_standby()
}

/// Removes the gateway DIDs from `resolver`'s cache, so it resolves the gateway DID document as now
/// published, whichever node repaired it and whether or not this repair ran.
#[cfg(feature = "didwebvh")]
async fn evict_gateway_did_from_resolver_cache(
    issuer: &crate::identity::VCIssuer,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
) {
    for id in issuer.gateway_did_ids().await {
        if resolver
            .remove(&id)
            .await
            .is_some()
        {
            debug!("Removed {id} from the resolver cache after the gateway DID repair");
        }
    }
}

/// Lock file in the identity store folder that serializes the agent DID repair between
/// gateways sharing the folder.
#[cfg(feature = "didwebvh")]
const AGENT_DID_REPAIR_LOCK_FILE: &str = ".agent_did_repair.lock";

/// On the Active node, lists each agent DID's signing key under `assertionMethod` and
/// `authentication` where its DID log does not. A Standby node shares the identity store with the
/// Active node, so it writes nothing.
#[cfg(feature = "didwebvh")]
async fn repair_agent_dids(issuer: &crate::identity::VCIssuer) {
    repair_agent_dids_within(issuer, GATEWAY_DID_REPAIR_LOCK_TIMEOUT).await;
}

/// Repairs the agent DIDs under the agent DID repair lock, so two nodes Active at once repair
/// them one after the other and the second finds nothing left to do. Agent DIDs that all list
/// the key already are only read, without the lock. A volume without the lock runs the repair
/// unlocked; a lock held past `lock_timeout` leaves it to the holder and to the next start or
/// promotion.
#[cfg(feature = "didwebvh")]
async fn repair_agent_dids_within(
    issuer: &crate::identity::VCIssuer,
    lock_timeout: std::time::Duration,
) {
    use crate::storage::file_lock::LockOutcome;

    if crate::server::mode::is_standby() {
        return;
    }
    let Some(base_path) = issuer
        .get_identity_store()
        .base_path()
    else {
        return;
    };
    let checked = issuer
        .check_agent_dids()
        .await;
    if checked.unlisted == 0 {
        return;
    }
    let lock =
        crate::storage::file_lock::lock_exclusive(&base_path.join(AGENT_DID_REPAIR_LOCK_FILE), lock_timeout).await;
    if crate::server::mode::is_standby() {
        return;
    }
    match &lock {
        LockOutcome::Acquired(_) => {}
        LockOutcome::Unavailable(e) => {
            warn!("Agent DID repair lock unavailable ({e:#}); repairing the agent DIDs without it");
        }
        LockOutcome::TimedOut => {
            warn!(
                "Timed out waiting for the agent DID repair lock; the repair runs again on the next start or promotion"
            );
            return;
        }
    }
    issuer
        .repair_agent_dids_while(|| !crate::server::mode::is_standby())
        .await;
}

#[cfg(feature = "didwebvh")]
fn extract_did_from_raw_log(raw_log: &str) -> Option<String> {
    raw_log
        .lines()
        .find(|line| !line.trim().is_empty())
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .and_then(|value| {
            value["state"]["id"]
                .as_str()
                .map(str::to_string)
        })
}

#[cfg(feature = "didwebvh")]
async fn sync_issuer_did_logs(
    storage: &Arc<dyn crate::storage::DidLogStorage>,
    issuers_path: &std::path::Path,
) {
    if !issuers_path.exists() {
        return;
    }

    match tokio::fs::read_dir(issuers_path).await {
        Ok(mut dir) => {
            while let Ok(Some(entry)) = dir.next_entry().await {
                let jsonl_path = entry.path().join("did.jsonl");
                if !jsonl_path.exists() {
                    continue;
                }

                match tokio::fs::read_to_string(&jsonl_path).await {
                    Ok(content) => {
                        if let Some(did) = extract_did_from_raw_log(&content) {
                            sync_raw_did_log_if_missing(
                                storage,
                                &did,
                                &content,
                                &format!("Registered issuer DID for resolution: {}", did),
                                &format!("Issuer DID already present in log storage: {}", did),
                                "Failed to register issuer DID log entry",
                                "Could not check issuer DID log storage",
                            )
                            .await;
                        }
                    }
                    Err(e) => warn!("Could not read issuer DID log {:?}: {}", jsonl_path, e),
                }
            }
        }
        Err(e) => warn!("Could not scan issuers directory for DID sync: {}", e),
    }
}

/// Ids of surfaces changed by a remote write while the node is mid-activation, shared
/// between the surface-store subscriber and the activation drain. Each is applied from
/// storage once the activation re-derive completes, so the change is not dropped.
type PendingSurfaceEvents = Arc<tokio::sync::Mutex<Vec<String>>>;

fn spawn_x402_cleanup_worker(txn_store: Arc<crate::x402::TransactionStore>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(86400)); // 24 hours
        loop {
            interval.tick().await;

            // Load retention_days from config (default 7 days)
            let retention_days = if let Ok(x402_config) = crate::x402::config_cache::get_or_load_x402_config().await {
                x402_config
                    .transaction_storage
                    .as_ref()
                    .map(|ts| ts.retention_days)
                    .unwrap_or(7)
            } else {
                7
            };

            match txn_store
                .cleanup_old_transactions(retention_days)
                .await
            {
                Ok(count) => {
                    info!(
                        "Transaction cleanup completed: {} old transactions removed (retention: {} days)",
                        count, retention_days
                    );

                    // Trigger integration alerts for cleanup completion
                    crate::integrations::trigger_cleanup_completed(count, retention_days).await;
                }
                Err(e) => {
                    warn!("Transaction cleanup failed: {}", e);
                }
            }
        }
    });
    info!("✓ Transaction cleanup worker started (runs daily)");
}

/// Promote the activation identified by `generation` to health-ready and, under the
/// pending-buffer lock, drain and replay any surface events deferred during the
/// window. Holding the lock across the readiness flip closes the race where an event
/// enqueued by the subscriber immediately after the flip would otherwise be stranded
/// until the next activation.
async fn mark_ready_and_drain_surface_events(
    generation: u64,
    pending: &PendingSurfaceEvents,
    state: &crate::identity::IdentityApiState,
) {
    let drained: Vec<String> = {
        let mut buffer = pending.lock().await;
        crate::server::mode::mark_activation_ready(generation);
        buffer.drain(..).collect()
    };
    for id in drained {
        crate::identity::handlers::surfaces::apply_surface_from_storage(state, &id).await;
    }
}

/// Start the Axum-based proxy server
pub async fn run_axum_proxy(
    config: GatewayConfig,
    mut bootstrap_config: crate::config::BootstrapConfig,
) -> anyhow::Result<()> {
    // The longest transit token lifetime is read once, here: every later load
    // of gateway.json, a reload's included, keeps this value.
    let transit_token_max_lifetime_secs = bootstrap_config
        .pin_transit_token_max_lifetime()
        .context("Configuration validation failed")?;
    for adjustment in config.transit_token_lifetime_adjustments(transit_token_max_lifetime_secs) {
        warn!("{adjustment}");
    }
    for adjustment in config.did_auth_session_ttl_adjustments() {
        warn!("{adjustment}");
    }
    // Provider create, surface save and the connect API keep the external
    // consent settings they start with, so every later load of gateway.json
    // keeps them too.
    bootstrap_config
        .pin_external_consent_resource_origins()
        .context("Configuration validation failed")?;
    bootstrap_config
        .pin_external_consent_issuers()
        .context("Configuration validation failed")?;
    bootstrap_config
        .pin_external_consent_issuer_patterns()
        .context("Configuration validation failed")?;
    bootstrap_config
        .pin_didauth_throttle()
        .context("Configuration validation failed")?;
    let config = Arc::new(config);
    let bootstrap_config = Arc::new(bootstrap_config);

    // Capture the boot activation generation before spawning signal handlers, so a
    // promotion/step-down signal arriving during startup supersedes this window and
    // the end-of-startup readiness mark becomes a no-op for the now-stale generation.
    let boot_activation_generation = crate::server::mode::current_activation_generation();

    let mode_rx_for_task = crate::server::mode::subscribe_mode_changes();
    // Signals reach the whole process. The in-process gateways that component
    // tests boot would each add a listener that races the signal test's own and
    // can apply a stale SIGUSR2 after its SIGUSR1, so only the real binary listens.
    #[cfg(not(test))]
    crate::server::mode::spawn_signal_handlers();

    // Load metrics configuration early (needed for OpenTelemetry and CloudWatch)
    let metrics_config = Arc::new(
        crate::config::load_metrics_config(
            &bootstrap_config
                .config_files
                .metrics,
        )
        .unwrap_or_else(|e| {
            warn!(
                "Failed to load metrics config from {}: {}",
                bootstrap_config
                    .config_files
                    .metrics,
                e
            );
            warn!("Continuing with default (disabled) metrics configuration");
            crate::config::MetricsConfig {
                opentelemetry: crate::config::OpenTelemetryConfig {
                    enabled: false,
                    endpoint: "http://localhost:4317".to_string(),
                    protocol: crate::config::metrics_config::OtlpProtocol::default(),
                    auth: None,
                    service_name: env!("CARGO_PKG_NAME").to_string(),
                    environment: "development".to_string(),
                    traces: crate::config::metrics_config::TracesConfig {
                        enabled: false,
                        sample_rate: 1.0,
                        target_crates: vec!["agent_gateway".to_string()],
                        record_caller_identity: false,
                    },
                    metrics: crate::config::MetricsExportConfig {
                        enabled: false,
                        export_interval_seconds: 60,
                        batch_max_queue_size: None,
                        batch_scheduled_delay_ms: None,
                        batch_max_export_size: None,
                    },
                    logs: crate::config::metrics_config::LogsConfig {
                        enabled: false,
                        ..Default::default()
                    },
                },
                cloudwatch: crate::config::metrics_config::CloudWatchMetricConfig {
                    enabled: false,
                    region: Some("us-east-1".to_string()),
                    namespace: "AgentGateway".to_string(),
                    dimensions: None,
                },
                retention: crate::config::RetentionConfig::default(),
                advanced: crate::config::AdvancedConfig::default(),
            }
        }),
    );

    // Load RBAC configuration early
    let rbac_config = Arc::new(
        crate::config::load_rbac_config_or_default(
            &bootstrap_config
                .config_files
                .rbac,
        )
        .map_err(|e| anyhow::anyhow!("Failed to load RBAC config: {e:#}"))?,
    );

    // Tenancy hardening config: shared by PAT issue-time enforcement (the
    // access-tokens router) and auth-time enforcement (the session/PAT guard).
    let tenancy_config = Arc::new(
        bootstrap_config
            .tenancy
            .clone(),
    );

    // Load network configuration early - needed for DID domain and WebAuthn settings
    let network_config = bootstrap_config
        .load_network_config()
        .map_err(|e| anyhow::anyhow!("Failed to load network configuration: {}", e))?;

    info!("Loaded network configuration with {} listener(s)", network_config.listeners.len());
    crate::proxy::handler::agent_pay_gate::configure_breaker(&network_config.payment_gate);
    for listener in &network_config.listeners {
        info!(
            "  {} Listener '{}' on {}:{} with {} external URL(s)",
            listener.listener_type,
            listener.name,
            listener.bind_address,
            listener.port,
            listener.external_urls.len()
        );
    }
    crate::config::network::warn_about_unparsed_external_urls(&network_config.listeners);
    crate::config::network::warn_about_missing_inbound_external_urls(&network_config.listeners);

    network_config
        .sts
        .validate()
        .map_err(|e| anyhow::anyhow!("Configuration validation failed: {e}"))?;
    network_config
        .presentation_replay
        .validate()
        .map_err(|e| anyhow::anyhow!("Configuration validation failed: {e}"))?;
    network_config
        .presentation_replay_store
        .validate()
        .map_err(|e| anyhow::anyhow!("Configuration validation failed: {e}"))?;
    {
        let config = &network_config.single_use_store;
        config.check_shared_with(
            bootstrap_config
                .mcp
                .continuations
                .as_ref()
                .map(|continuations| &continuations.storage),
        )?;
        let presentation_table = match &network_config.presentation_replay_store {
            crate::identity::ssi::vp_replay::PresentationReplayStore::Dynamodb { table } => Some(table),
            crate::identity::ssi::vp_replay::PresentationReplayStore::SingleUse {} => None,
        };
        let dynamodb = if presentation_table.is_some()
            || matches!(config, crate::storage::single_use::SingleUseStoreConfig::Dynamodb { .. })
        {
            Some(
                crate::storage::dynamodb_generic_repository::build_dynamodb_client(
                    bootstrap_config
                        .aws_region
                        .as_deref(),
                    bootstrap_config
                        .aws_profile
                        .as_deref(),
                )
                .await?,
            )
        } else {
            None
        };
        let dir = crate::storage::single_use::journal_dir(&bootstrap_config.storage_paths);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        crate::storage::single_use::install(
            crate::storage::single_use::SingleUseStore::open(config, &dir, dynamodb.clone(), now).await?,
        )?;
        info!(path = ?dir, store = ?config, "✓ Single-use store opened");
        let presentation_store = match presentation_table {
            Some(table) => Some(
                crate::storage::single_use::SingleUseStore::open(
                    &crate::storage::single_use::SingleUseStoreConfig::Dynamodb { table: table.clone() },
                    &dir,
                    dynamodb,
                    now,
                )
                .await?,
            ),
            None => None,
        };
        crate::identity::ssi::vp_replay::install(network_config.presentation_replay, presentation_store);
    }

    // Initialize settings store and load settings from disk
    info!(
        "Initializing settings store with path: {}",
        bootstrap_config
            .storage_paths
            .settings
    );
    let settings_store = Arc::new(crate::storage::SettingsStore::new(
        &bootstrap_config
            .storage_paths
            .settings,
    ));
    settings_store.load().await?;

    // Store settings storage path globally for settings
    crate::storage::init_settings_storage_path(
        bootstrap_config
            .storage_paths
            .settings
            .clone(),
    );
    // Register the settings store globally so the audit vault can read categories.
    crate::storage::settings_store::set_global_settings_store(settings_store.clone());

    // Store gateways storage path globally for payment gateway logo resolution
    crate::storage::init_gateways_storage_path(
        bootstrap_config
            .storage_paths
            .gateways
            .clone(),
    );

    crate::storage::init_identity_hash_pepper_path(
        bootstrap_config
            .storage_paths
            .identity_hash_pepper
            .clone(),
    );

    crate::identity::credential_identity::initialize_pepper().await;

    crate::gateways::did_cache::init_did_host_policy(
        bootstrap_config
            .did_cache
            .allow_private_hosts,
    );
    if bootstrap_config
        .did_cache
        .allow_private_hosts
    {
        warn!(
            "[did_cache] allow_private_hosts is enabled: did:web / did:webvh resolution may contact private-network hosts"
        );
    }

    // Initialise the process-wide shared DID resolver client (one TLS context
    // + connection pool instead of 7 separate ones — saves ~200-400 MB RSS).
    crate::gateways::did_cache::init_shared_resolver().await?;

    // Get metrics retention minutes from settings (overrides config value if present)
    let metrics_retention_minutes = settings_store.get_metrics_retention_minutes();

    // Initialize WebSocket state for real-time updates (always enabled)
    let ws_state = {
        let state = Arc::new(crate::server::WsState::new(bootstrap_config.websocket_broadcast_buffer));

        // Initialize WebSocket log broadcasting so all log entries are sent via WebSocket
        crate::observability::init_websocket_log_broadcast(state.clone());
        info!("📡 WebSocket log broadcasting initialized");

        Some(state)
    };

    // Initialize task monitor (always enabled, before metrics_store)
    let task_monitor = Some(Arc::new(crate::observability::TaskMonitor::new(Some(settings_store.clone()))));

    // Initialize system metrics store (CPU/memory) with persistent storage
    let system_metrics_store = {
        let store = Arc::new(crate::observability::SystemMetricsStore::new(
            &bootstrap_config
                .storage_paths
                .system_metrics,
        ));
        if let Err(e) = store.load().await {
            warn!("Failed to load system metrics history: {}", e);
        }
        crate::observability::set_global_system_metrics_store(store.clone());
        Some(store)
    };

    // Initialize OpenTelemetry metrics provider if enabled
    let otel_meter_provider = if metrics_config
        .opentelemetry
        .enabled
        && metrics_config
            .opentelemetry
            .metrics
            .enabled
    {
        info!("Initializing OpenTelemetry metrics provider");
        let otel_config = crate::observability::OtelConfig::from(&metrics_config.opentelemetry);

        match crate::observability::init_metrics(&otel_config) {
            Ok(provider) => {
                info!("✅ OpenTelemetry metrics provider initialized");
                Some(Arc::new(provider))
            }
            Err(e) => {
                warn!("⚠️  Failed to initialize OpenTelemetry metrics: {}", e);
                None
            }
        }
    } else {
        None
    };

    // Initialize VC issuer early (needed for identity_selector and identity API)
    // Always created now that identity API features are always enabled
    info!("Initializing VC issuer for agent identity management");
    crate::identity::key_agreement::init(
        network_config
            .did
            .key_agreement_algorithm,
    );
    match crate::gateways::peer_envelope::PeerEnvelopeStore::new(
        std::path::Path::new(
            &bootstrap_config
                .storage_paths
                .gateways,
        )
        .join("peer_envelopes"),
        network_config
            .did
            .refuse_didcomm_downgrade,
    )
    .await
    {
        Ok(store) => crate::gateways::peer_envelope::init(Arc::new(
            store.with_peer_cache_seconds(crate::gateways::did_cache::peer_did_cache_secs(
                bootstrap_config
                    .did_cache
                    .ttl_seconds,
            )),
        )),
        Err(e)
            if network_config
                .did
                .refuse_didcomm_downgrade =>
        {
            return Err(e.context("did.refuse_didcomm_downgrade needs the peer envelope store"));
        }
        Err(e) => warn!("DIDComm downgrade detection is off: the peer envelope store did not open: {e:#}"),
    }
    let identity_store: Arc<dyn crate::identity::IdentityStore> = Arc::new(
        crate::identity::FilesystemIdentityStore::new_with_ws(
            &bootstrap_config
                .storage_paths
                .identities,
            ws_state.clone(),
        )
        .await?,
    );

    let vc_issuer = Some(Arc::new(
        crate::identity::VCIssuer::with_signing_algorithm(
            &bootstrap_config
                .storage_paths
                .vc_keys,
            &network_config.did.domain,
            identity_store,
            None,
            None,
            network_config
                .did
                .signing_key_algorithm,
        )
        .await?,
    ));
    if let Some(ref issuer) = vc_issuer {
        crate::identity::didcomm_signing::init(
            issuer
                .signing_algorithm()
                .await,
        );
        crate::payment_credentials::set_global_payment_vc_issuer(Arc::clone(issuer));
    }

    // Initialize metrics store (always enabled, after vc_issuer so we can get identity_store)
    let metrics_store = if let Some(ws) = &ws_state {
        let identity_store_opt = vc_issuer
            .as_ref()
            .map(|vc| vc.get_identity_store());
        let cloudwatch_config = if metrics_config
            .cloudwatch
            .enabled
        {
            // Clone the CloudWatch config and merge with top-level AWS settings
            let mut region = metrics_config
                .cloudwatch
                .region
                .clone();
            // Use region from cloudwatch config, or fall back to top-level aws_region
            if region
                .as_deref()
                .unwrap_or("")
                .is_empty()
            {
                region = bootstrap_config
                    .aws_region
                    .clone()
                    .or_else(|| Some("us-east-1".to_string()));
            }

            Some((
                crate::config::metrics_config::CloudWatchMetricConfig {
                    enabled: true,
                    namespace: metrics_config
                        .cloudwatch
                        .namespace
                        .clone(),
                    region,
                    dimensions: metrics_config
                        .cloudwatch
                        .dimensions
                        .clone(),
                },
                bootstrap_config
                    .aws_profile
                    .clone(),
            ))
        } else {
            None
        };
        Some(Arc::new(
            crate::metrics::MetricsStore::new_with_ws_and_retention(
                1000,
                ws.clone(),
                metrics_retention_minutes,
                bootstrap_config
                    .storage_paths
                    .metrics
                    .clone(),
                task_monitor.clone(),
                identity_store_opt,
                cloudwatch_config,
                otel_meter_provider.clone(),
                bootstrap_config.metrics_cache_ttl_seconds,
            )
            .await
            .with_settings_store(settings_store.clone()),
        ))
    } else {
        Some(Arc::new(crate::metrics::MetricsStore::new(1000).with_settings_store(settings_store.clone())))
    };

    // Initialize DID Auth session store for channels with filesystem persistence
    crate::source_auth::client_ip::warn_if_login_throttle_shares_one_limit(
        "didauth_throttle",
        &network_config.didauth_throttle,
        &network_config.client_ip,
    );
    let didauth_session_store = Arc::new(
        crate::didauth::DidAuthSessionStore::with_storage(std::path::PathBuf::from(
            bootstrap_config
                .storage_paths
                .sessions
                .clone(),
        ))
        .await
        .context("Failed to create DID Auth session store")?
        .with_throttle(&network_config.didauth_throttle),
    );
    info!("Initialized DID Auth session store with filesystem persistence");
    // Initialize GW2 metrics recording if metrics store is available
    if let Some(ref metrics) = metrics_store {
        crate::gateways::init_metrics_store(metrics.clone()).await;
        info!("✓ GW2 metrics store initialized for connection point message processing");
    }

    // Initialize GW2 task monitor if available for throughput tracking
    if let Some(ref monitor) = task_monitor {
        crate::gateways::init_task_monitor(monitor.clone()).await;
        info!("✓ GW2 task monitor initialized for bytes and throughput tracking");
    }

    // Initialize GW2 WebSocket state if available for payload capture broadcasting
    if let Some(ref ws) = ws_state {
        crate::gateways::init_ws_state(ws.clone()).await;
        info!("✓ GW2 WebSocket state initialized for payload capture broadcasting");
    }

    if config
        .facilitator_mode
        .facilitator_via_fabric
    {
        warn!("facilitator_mode.facilitator_via_fabric is ignored: peer x402 verify and settle requests are refused");
    }

    // Load the recorded x402 transactions, kept readable for the admin API and
    // completable by their facilitator gateway's settlement-complete message.
    if let Ok(x402_config) = crate::x402::config_cache::get_or_load_x402_config().await {
        let transaction_storage_path = x402_config
            .transaction_storage
            .as_ref()
            .map(|ts| std::path::PathBuf::from(&ts.filesystem_path))
            .unwrap_or_else(|| {
                std::path::PathBuf::from(
                    &bootstrap_config
                        .storage_paths
                        .x402_transactions,
                )
            });

        match crate::x402::TransactionStore::new(transaction_storage_path.clone()).await {
            Ok(store) => {
                let store_arc = Arc::new(store);

                crate::gateways::init_transaction_store(Arc::clone(&store_arc)).await;
                info!(path = ?transaction_storage_path, "✓ x402 transaction store initialized");
            }
            Err(e) => {
                error!(error = %e, "Failed to initialize x402 transaction store - recorded x402 transactions are unavailable");
            }
        }
    } else {
        warn!("Failed to load x402.json config - recorded x402 transactions are unavailable");
    }

    // Initialize MPP transaction store for payment audit trail
    {
        let mpp_storage_path = std::path::PathBuf::from(
            &bootstrap_config
                .storage_paths
                .mpp_transactions,
        );

        match crate::mpp::MppTransactionStore::new(mpp_storage_path.clone()).await {
            Ok(store) => {
                let store_arc = Arc::new(store);
                crate::gateways::init_mpp_transaction_store(Arc::clone(&store_arc)).await;
                info!(path = ?mpp_storage_path, "✓ MPP transaction store initialized");

                // Spawn cleanup worker (daily, 7-day retention)
                let mpp_store_clone = Arc::clone(&store_arc);
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(86400));
                    loop {
                        interval.tick().await;
                        match mpp_store_clone
                            .cleanup_old_transactions(7)
                            .await
                        {
                            Ok(count) => {
                                info!("MPP transaction cleanup: {} old transactions removed", count);
                            }
                            Err(e) => {
                                warn!("MPP transaction cleanup failed: {}", e);
                            }
                        }
                    }
                });
            }
            Err(e) => {
                warn!(error = %e, "Failed to initialize MPP transaction store - MPP audit trail disabled");
            }
        }
    }

    {
        let ledger_path = std::path::Path::new(
            &bootstrap_config
                .storage_paths
                .mpp_transactions,
        )
        .parent()
        .unwrap_or_else(|| std::path::Path::new("_storage"))
        .join("payments_ledger");
        let claims_path = ledger_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("_storage"))
            .join("payment_claims");
        match crate::proxy::handler::agent_pay_gate::open_claim_journal(&claims_path) {
            Ok(restored) => info!(path = ?claims_path, restored, "✓ Payment claim journal opened"),
            Err(e) => warn!(
                error = %e,
                "Failed to open the payment claim journal - a restart may forward a paid request again"
            ),
        }
        let ledger_config = &network_config.payment_ledger;
        for field in ledger_config.clamped_fields() {
            warn!(field, "payment_ledger.{field} in gateway.json is out of range and was clamped");
        }
        match crate::payments_ledger::DelegatedPaymentStore::with_max_bytes(
            ledger_path.clone(),
            ledger_config.max_bytes(),
        )
        .await
        {
            Ok(store) => {
                let store = Arc::new(store);
                crate::payments_ledger::init_global(Arc::clone(&store));
                crate::payments_ledger::spawn_background_workers(store, ledger_config.retention_days());
                info!(path = ?ledger_path, "✓ Delegated payment ledger initialized");
            }
            Err(e) => {
                warn!(error = %e, "Failed to initialize delegated payment ledger - payment ledger disabled");
            }
        }
    }

    // Initialize secrets store
    let secrets_backend = match bootstrap_config
        .secrets_backend
        .as_str()
    {
        "filesystem" => crate::secrets::SecretsBackend::Filesystem,
        "aws" => crate::secrets::SecretsBackend::Aws,
        _ => {
            warn!("Unknown secrets backend '{}', defaulting to filesystem", bootstrap_config.secrets_backend);
            crate::secrets::SecretsBackend::Filesystem
        }
    };
    let secrets_store = crate::secrets::create_secrets_store(
        secrets_backend,
        Some(
            bootstrap_config
                .storage_paths
                .secrets
                .clone(),
        ),
    )
    .await
    .context("Failed to initialize secrets store")?;
    info!("✓ Secrets store initialized with {} backend", bootstrap_config.secrets_backend);

    // Initialize GW2 VC issuer (separate identity space from GW1)
    // GW2 tracks two types of identities:
    // 1. Caller identity (from GW1 in request extensions)
    // 2. Agent identity (extracted from response extensions)
    // DID cache will be set later after connection point listener is initialized
    if let Some(ref issuer) = vc_issuer {
        crate::gateways::init_vc_issuer(issuer.clone(), None).await;
        info!("✓ GW2 VC issuer initialized for agent identity tracking (DID cache pending)");
    }

    // Load TLS configuration for main proxy
    let tls_config = crate::server::load_tls_config(&config.tls.cert_path, &config.tls.key_path)?;
    let tls_acceptor = TlsAcceptor::from(tls_config);

    // Create HTTP client for forwarding requests with robust error handling
    let client = crate::http_client::proxy_with_timeout(std::time::Duration::from_secs(config.a2a.timeout_seconds))?;

    // Initialize configuration cache using path from bootstrap config
    info!(
        "Initializing config cache with path: {}",
        bootstrap_config
            .storage_paths
            .config_cache
    );
    let config_cache = Arc::new(crate::storage::ConfigCache::new(
        &bootstrap_config
            .storage_paths
            .config_cache,
    ));

    // Save initial configuration to cache
    if let Err(e) = config_cache
        .save(&config, "initial")
        .await
    {
        warn!("Failed to save initial configuration to cache: {}", e);
    } else {
        info!("Initial configuration saved to cache");
    }

    // Create shared listener_manager slot that will be populated later
    // This allows channels to access the listener_manager once it's created
    let listener_manager_slot = Arc::new(tokio::sync::RwLock::new(None));

    // Create channel task manager with config cache, shared WebSocket state, and VC issuer
    let channel_manager = Arc::new(SurfaceTaskManager::new(
        config.clone(),
        bootstrap_config.clone(),
        config_cache.clone(),
        ws_state.clone(),
        vc_issuer.clone(),
        None, // We'll set this after listener_manager is created
        settings_store.clone(),
        didauth_session_store.clone(),
    ));

    // Group channels by port and spawn ONE listener task per port
    // Multiple channels can share the same port if they have different routes
    let mut task_ids_map = HashMap::new();

    // Get configured ports from network config
    let configured_ports = network_config.get_ports();
    info!("Server will bind to ports from network config: {:?}", configured_ports);

    // Helper function to map external listen_address to internal port using network config
    let map_address_to_port = |listen_addr: &str| -> Option<u16> { network_config.map_url_to_port(listen_addr) };
    let map_outbound_address_to_port =
        |listen_addr: &str| -> Option<u16> { network_config.map_url_to_port_for_type(listen_addr, Some("outbound")) };

    // Group active channels by the port they'll use.
    // Surfaces are kept as `AgentSurface` end-to-end so that `variants` and
    // `default_variant_id` survive into the runtime listener; the legacy
    // `ChannelMapping` shape is derived inside `build_port_router` only where
    // pre-variant fields are needed.
    let mut channels_by_port: HashMap<u16, Vec<crate::config::agent_surface::AgentSurface>> = HashMap::new();
    for surface in config.surfaces.iter() {
        // Skip disabled channels at startup
        if !surface.status.is_live() {
            info!("Skipping inactive surface '{}' ({:?}) at startup", surface.name, surface.status);
            continue;
        }

        // Map channel's listen_address to internal port
        if let Some(port) = map_address_to_port(surface.listen_address()) {
            // Only include channel if its mapped port is in the configured ports
            if configured_ports.contains(&port) {
                channels_by_port
                    .entry(port)
                    .or_default()
                    .push(surface.clone());
            } else {
                warn!(
                    "Channel '{}' maps to port {} which is not in configured ports {:?} - skipping",
                    surface.name, port, configured_ports
                );
            }
        } else {
            warn!(
                "Could not map channel '{}' listen_address '{}' to any internal port - skipping",
                surface.name,
                surface.listen_address()
            );
        }
    }

    let active_count = config
        .surfaces
        .iter()
        .filter(|s| s.status.is_live())
        .count();
    info!(
        "Initial startup: Mapped {} active channels across {} configured ports",
        active_count,
        channels_by_port.len()
    );

    // Store channels_by_port for later use - will spawn listeners AFTER Identity API router creation
    let channels_by_port_deferred = channels_by_port;

    // Outbound channel bucketing happens later, after the agent surface
    // store has been created, so that surface-derived outbound VCs are
    // included alongside legacy file-based channels.

    // Outbound bucketing happens later (after the agent surface store has
    // been created) so surface-derived outbound VCs are included alongside
    // legacy file-based channels — see `outbound_channels_by_port = { ... }`
    // below.

    // NOTE: Port listener spawning moved to after Identity API router creation (around line 650)
    // This allows us to pass the Identity API router to the port listeners

    // Channel handles and task IDs will be populated after port listeners are spawned

    // Keep track of identity API and monitoring tasks (these don't get reloaded)
    let mut tasks = Vec::new();

    // Start identity API server (always enabled)
    {
        // Use the same metrics store that the channels are using
        let identity_metrics_store = metrics_store
            .clone()
            .unwrap_or_else(|| Arc::new(crate::metrics::MetricsStore::new(1000)));

        // Use the WebSocket state we created earlier
        let ws_state = ws_state.unwrap();

        // Use the vc_issuer we created earlier (should always be present)
        let vc_issuer_for_api = vc_issuer
            .clone()
            .expect("VC issuer should be initialized");

        // Create onboarding session manager
        let onboarding_sessions = Arc::new(crate::identity::handlers::OnboardingSessionManager::new());

        // Initialize Policy Definition store early so the policy manager can resolve
        // opa_policy_definition_id references when compiling surface policies.
        // (This is later assigned to identity_state.policy_definition_store as well.)
        let early_policy_definition_store: Option<Arc<crate::policies::FileSystemPolicyDefinitionStore>> =
            match crate::policies::FileSystemPolicyDefinitionStore::new(
                bootstrap_config
                    .storage_paths
                    .policy_definitions
                    .clone(),
            )
            .await
            {
                Ok(store) => {
                    match store
                        .migrate_legacy_packages()
                        .await
                    {
                        Ok(0) => {}
                        Ok(n) => info!("Migrated {n} legacy channel.policy definition(s) to surface.policy"),
                        Err(e) => warn!("Failed to migrate legacy policy definitions: {}", e),
                    }
                    info!("Policy definition store initialized (early)");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    warn!("Failed to initialize policy definition store early: {}", e);
                    None
                }
            };

        // Create policy manager and initialize policies from channels
        let policy_manager = Arc::new(crate::policies::SurfacePolicyManager::new());
        if let Some(ref store) = early_policy_definition_store {
            policy_manager.set_policy_definition_store(store.clone());
            crate::audit::policy_changes::use_definitions(store.clone());
        }
        for surface in &config.surfaces {
            if surface.config_id().is_some()
                && let Err(e) = policy_manager
                    .update_channel_policy(surface)
                    .await
            {
                warn!("Failed to initialize policy for channel {}: {}", surface.name, e);
            }
        }

        // Initialize agent surface store
        let agent_surface_store = match crate::surfaces::FileSystemAgentSurfaceStore::new(std::path::PathBuf::from(
            &bootstrap_config
                .storage_paths
                .agent_surfaces,
        ))
        .await
        {
            Ok(store) => Some(Arc::new(store)),
            Err(e) => {
                error!("Failed to initialize agent surface store: {}", e);
                None
            }
        };

        // Initialize agent surface template store (builtin + user
        // templates). Builtins are seeded on first start by scanning
        // the directory configured via
        // `[config_files] agent_surface_templates_dir`, resolved
        // relative to the bootstrap config dir when not absolute.
        let surface_template_store = {
            let storage_dir = std::path::PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .agent_surface_templates,
            );
            let seed_dir = {
                let raw = std::path::Path::new(
                    &bootstrap_config
                        .config_files
                        .agent_surface_templates_dir,
                );
                if raw.is_absolute() {
                    Some(raw.to_path_buf())
                } else {
                    bootstrap_config
                        .config_dir
                        .as_ref()
                        .map(|d| d.join(raw))
                }
            };
            match crate::surface_templates::FileSystemSurfaceTemplateStore::new(storage_dir, seed_dir).await {
                Ok(store) => Some(Arc::new(store)),
                Err(e) => {
                    error!("Failed to initialize surface template store: {}", e);
                    None
                }
            }
        };

        // Surfaces are translated to ChannelMappings lazily and were not
        // visible during the earlier `update_channel_policy` loop over
        // `config.channels`. Compile their OPA engines now so an active
        // surface that references a `policy_definition_id` is enforceable
        // at startup (and does not produce the misleading "OPA enabled
        // but no policy is loaded" 403 on first request).
        // Phase C — resolved-surface cache. Pre-computes per-variant
        // `AgentSurface` snapshots for every active surface so the
        // request pipeline can look them up by `(surface_id, alias)`
        // without re-running `resolve_variant` per request. Kept in
        // sync by `apply_surface_change` on every surface CRUD path.
        let resolved_surface_cache = Arc::new(crate::surfaces::ResolvedSurfaceCache::new());
        if let Some(ref surface_store) = agent_surface_store {
            match surface_store.list_all().await {
                Ok(surfaces) => {
                    for surface in &surfaces {
                        if !surface.status.is_live() {
                            continue;
                        }
                        if let Err(e) = policy_manager
                            .update_channel_policy(surface)
                            .await
                        {
                            warn!("Failed to initialize policy for surface-derived channel {}: {}", surface.name, e);
                        }
                        if crate::proxy::handler::agent_pay_gate::held_payments_unpollable(surface) {
                            warn!(
                                surface = %surface.surface_id,
                                "Surface charges through agent-pay without source authentication: its callers cannot poll held payments"
                            );
                        }
                        if let Err(e) = resolved_surface_cache.upsert(surface) {
                            warn!(
                                surface = %surface.surface_id,
                                "Failed to seed resolved-surface cache: {e}"
                            );
                        }
                    }
                }
                Err(e) => warn!("Failed to list surfaces for policy initialization: {}", e),
            }
        }

        let api_keys_storage_path = std::path::PathBuf::from(
            &bootstrap_config
                .storage_paths
                .secrets,
        )
        .parent()
        .map(|p| p.join("api_keys"))
        .unwrap_or_else(|| std::path::PathBuf::from("_storage/api_keys"));
        let api_keys_storage_path_str = api_keys_storage_path
            .to_string_lossy()
            .to_string();
        let api_key_store = match crate::api_keys::FileSystemApiKeyStore::new(&api_keys_storage_path_str).await {
            Ok(store) => {
                info!("API Keys store initialized at {}", api_keys_storage_path_str);
                let store_arc = std::sync::Arc::new(store);
                {
                    use crate::api_keys::store::ApiKeyStore as _;
                    let s = store_arc.clone();
                    crate::config::register_counter("secrets.apikeys", move || {
                        let s = s.clone();
                        async move {
                            s.list_all()
                                .await
                                .map(|v| v.len())
                                .unwrap_or(0)
                        }
                    });
                }
                Some(store_arc)
            }
            Err(e) => {
                warn!("Failed to initialize API Keys store at {}: {}", api_keys_storage_path_str, e);
                None
            }
        };

        // Create identity API state
        let identity_state = crate::identity::IdentityApiState {
            vc_issuer: vc_issuer_for_api.clone(),
            config: Arc::clone(&config),
            network_config: Arc::new(network_config.clone()),
            ws_state: ws_state.clone(),
            settings_store: settings_store.clone(),
            user_settings_store: Arc::new(crate::storage::UserSettingsStore::new(
                &bootstrap_config
                    .storage_paths
                    .settings,
            )),
            metrics_store: identity_metrics_store.clone(),
            channel_manager: channel_manager.clone(),
            tls_acceptor: tls_acceptor.clone(),
            client: client.clone(),
            bootstrap_config: bootstrap_config.clone(),
            rbac_config: rbac_config.clone(),
            task_monitor: task_monitor.clone(),
            onboarding_sessions: onboarding_sessions.clone(),
            policy_manager: policy_manager.clone(),
            gateway_policy_manager: None,  // Will be set after gateway_store is initialized
            notification_store: None,      // Will be set after notification_store is initialized
            policy_definition_store: None, // Will be set after policy_definition_store is initialized
            global_policy_store: None,     // Will be set after global policy store is initialized
            global_policy_manager: None,   // Will be set after global policy manager is initialized
            agent_surface_store: agent_surface_store.clone(),
            gateway_store: None,
            connection_point_store: None,
            mediator_store: None,
            issuer_store: None,
            trust_registry_store: None,
            authority_store: None,
            mcp_proxy_store: None,
            a2a_proxy_store: None,
            secrets_store: None,
            certificate_store: None,
            jwt_verification_strategy_store: None,
            credential_provider_store: None,
            delegation_vault_store: None,
            sts_client_store: None,
            vta_connection_store: None,
            api_key_store: api_key_store
                .clone()
                .map(|store| store as Arc<dyn crate::api_keys::store::ApiKeyStore>),
            resolved_surface_cache: resolved_surface_cache.clone(),
            surface_reload_lock: Arc::new(tokio::sync::Mutex::new(())),
            surface_template_store: surface_template_store.clone(),
            event_hook: None,
            mediator_directory: None,

            // DID:webvh fields (will be initialized later if feature is enabled)
            #[cfg(feature = "didwebvh")]
            didwebvh_identity_store: None,
            #[cfg(feature = "didwebvh")]
            didwebvh_log_storage: None,
            #[cfg(feature = "didwebvh")]
            didwebvh_base_url: None,
        };

        let provider_key_gate = crate::identity::provider_key_gate::gate();
        provider_key_gate.set_sources(
            identity_state
                .api_key_store
                .clone(),
            agent_surface_store
                .clone()
                .map(|store| store as Arc<dyn crate::surfaces::AgentSurfaceStore>),
        );
        crate::identity::handlers::deleted_surface_api_keys::revoke_api_keys_of_deleted_surfaces(&identity_state).await;
        let mut provider_key_listing = None;
        if let Some(ref surface_store) = agent_surface_store {
            match surface_store.list_all().await {
                Ok(surfaces) => {
                    provider_key_listing = provider_key_gate
                        .admit_all(
                            surfaces
                                .iter()
                                .filter(|surface| surface.status.is_live()),
                        )
                        .await;
                }
                Err(e) => warn!("Failed to list surfaces for the provider key check: {}", e),
            }
        }

        // Once changes of channels are detected (FS updated by another node) -> propagate changes to this node
        let pending_surface_events: PendingSurfaceEvents = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        // A dedicated clone kept alive for the boot-time activation drain (see the
        // end-of-startup readiness mark), independent of the per-mode-task clone.
        let identity_state_for_boot_drain = identity_state.clone();
        if let Some(ref surface_store) = agent_surface_store {
            if let Some(mut surface_events) = surface_store.subscribe() {
                let identity_state_for_surface_events = identity_state.clone();
                let pending_for_surface_events = pending_surface_events.clone();
                tokio::spawn(async move {
                    loop {
                        match surface_events.recv().await {
                            Ok(
                                crate::storage::filesystem::StorageEvent::Upsert {
                                    id,
                                    source: crate::storage::filesystem::StorageEventSource::RemoteWrite,
                                    ..
                                }
                                | crate::storage::filesystem::StorageEvent::Delete {
                                    id,
                                    source: crate::storage::filesystem::StorageEventSource::RemoteWrite,
                                },
                            ) => {
                                // Defer remote surface changes that land mid-activation so
                                // they replay after the re-derive, instead of racing it and
                                // clobbering freshly re-derived state. The is_activating
                                // check + enqueue is done under the same lock the drain flips
                                // readiness under, so an event is never stranded.
                                let mut buffer = pending_for_surface_events
                                    .lock()
                                    .await;
                                if crate::server::mode::is_activating() {
                                    buffer.push(id);
                                } else {
                                    drop(buffer);
                                    crate::identity::handlers::surfaces::apply_surface_from_storage(
                                        &identity_state_for_surface_events,
                                        &id,
                                    )
                                    .await;
                                }
                            }
                            Ok(_) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!("Agent surface storage subscriber lagged; skipped {} event(s)", skipped);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                warn!("Agent surface storage subscriber closed");
                                break;
                            }
                        }
                    }
                });
                info!("Agent surface storage subscription initialized");
            } else {
                warn!("Agent surface store does not support subscriptions");
            }
        }

        let terms_manager = if network_config.terms {
            let terms_appliance_id = vc_issuer_for_api
                .get_issuer_did()
                .await
                .context("failed to resolve the stable appliance DID for Terms")?;
            Arc::new(
                crate::terms::TermsManager::open_remote(
                    terms_appliance_id,
                    PathBuf::from(
                        &bootstrap_config
                            .storage_paths
                            .terms,
                    ),
                    network_config
                        .affinidi_terms_url
                        .clone()
                        .context("affinidi_terms_url is required when Terms are enabled")?,
                )
                .await?,
            )
        } else {
            Arc::new(
                crate::terms::TermsManager::open(
                    false,
                    String::new(),
                    PathBuf::from(
                        &bootstrap_config
                            .storage_paths
                            .terms,
                    ),
                    None,
                )
                .await?,
            )
        };

        // Initialize authentication based on mode
        let mut auth_state_for_notif: Option<Arc<crate::auth::AuthState>> = None;

        // Use the auth_mode from config
        let auth_mode = bootstrap_config
            .auth_mode
            .clone();

        let (auth_state, saml_state, oidc_state) = match auth_mode {
            crate::auth::AuthMode::Passkey => {
                // Initialize passkey authentication
                match initialize_auth_state(&bootstrap_config, &network_config, terms_manager.clone()).await {
                    Ok(state) => {
                        info!("Passkey authentication enabled");
                        let state_arc = Arc::new(state);
                        auth_state_for_notif = Some(state_arc.clone());
                        (Some(state_arc), None, None)
                    }
                    Err(e) => {
                        return Err(anyhow::anyhow!("Failed to initialize passkey authentication: {:#}", e));
                    }
                }
            }
            crate::auth::AuthMode::Saml => {
                // Initialize SAML authentication
                let saml_config = crate::auth::SamlConfig::load_from_file(
                    &bootstrap_config
                        .config_files
                        .saml,
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "Failed to load SAML configuration from {}: {}",
                        bootstrap_config
                            .config_files
                            .saml,
                        e
                    )
                })?;

                for warning in saml_config.role_warnings() {
                    warn!("{}", warning);
                }

                let saml_login_throttle = saml_config.effective_login_throttle(&network_config.client_ip);
                crate::source_auth::client_ip::warn_if_login_throttle_shares_one_limit(
                    "login_throttle",
                    &saml_login_throttle,
                    &network_config.client_ip,
                );
                if !saml_login_throttle.enabled
                    && network_config
                        .client_ip
                        .trusted_proxies
                        .is_empty()
                {
                    warn!(
                        "SAML sign-in is not throttled per client: client_ip.trusted_proxies is empty, so the \
                         gateway cannot tell callers behind a load balancer apart. Set client_ip.trusted_proxies \
                         to turn the throttle on, or set login_throttle in saml.json"
                    );
                }
                match initialize_saml_state(
                    &bootstrap_config,
                    &saml_config,
                    &saml_login_throttle,
                    terms_manager.clone(),
                )
                .await
                {
                    Ok(state) => {
                        info!("SAML authentication enabled with IdP: {}", saml_config.idp_entity_id);
                        (None, Some(Arc::new(state)), None)
                    }
                    Err(e) => {
                        return Err(anyhow::anyhow!("Failed to initialize SAML authentication: {}", e));
                    }
                }
            }
            crate::auth::AuthMode::Oidc => {
                let oidc_config_path = &bootstrap_config
                    .config_files
                    .oidc;
                let oidc_config = crate::auth::oidc::OidcConfig::load_from_file(std::path::Path::new(oidc_config_path))
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("Failed to load OIDC configuration from {}: {}", oidc_config_path, e)
                    })?;
                crate::source_auth::client_ip::warn_if_login_throttle_shares_one_limit(
                    "oidc sign-in",
                    &crate::auth::oidc::throttle::request_budget(&oidc_config.login_throttle),
                    &network_config.client_ip,
                );
                let (storage, session_manager) = initialize_sso_user_stores(&bootstrap_config).await?;
                session_manager.accept_only_sign_ins_at(&oidc_config.issuer);
                let state = Arc::new(crate::auth::oidc::OidcState::new(
                    oidc_config,
                    storage,
                    session_manager,
                    terms_manager.clone(),
                ));
                info!("OIDC authentication enabled with issuer: {}", state.config.issuer);
                let checked = state.clone();
                tokio::spawn(async move { checked.check_provider().await });
                (None, None, Some(state))
            }
        };

        // Initialize gateway, mediator, and trust registry stores
        // Get the proxy DID from the VC issuer to use for the self gateway
        let proxy_did = vc_issuer_for_api
            .get_issuer_did()
            .await
            .ok();

        let gateway_store: Option<Arc<crate::gateways::FileSystemGatewayStore>> =
            match crate::gateways::FileSystemGatewayStore::new(
                PathBuf::from(
                    &bootstrap_config
                        .storage_paths
                        .gateways,
                ),
                proxy_did,
            )
            .await
            {
                Ok(store) => {
                    match store
                        .migrate_exposure_modes()
                        .await
                    {
                        Ok(0) => {}
                        Ok(n) => info!("Migrated the exposure mode of {n} remote gateway(s)"),
                        Err(e) => warn!("Failed to migrate remote gateway exposure modes: {}", e),
                    }
                    let surfaces = match agent_surface_store.as_ref() {
                        Some(surfaces) => match crate::surfaces::AgentSurfaceStore::list_all(surfaces.as_ref()).await {
                            Ok(surfaces) => surfaces,
                            Err(e) => {
                                warn!("Failed to list surfaces for the payment gateway migration: {}", e);
                                Vec::new()
                            }
                        },
                        None => Vec::new(),
                    };
                    let migration = match store
                        .migrate_payment_roles(&surfaces)
                        .await
                    {
                        Ok(migration) => {
                            if migration.migrated > 0 {
                                info!(
                                    "Migrated {} gateway(s) that take payments to payment gateways",
                                    migration.migrated
                                );
                            }
                            migration
                        }
                        Err(e) => {
                            warn!("Failed to migrate payment gateways: {}", e);
                            Default::default()
                        }
                    };
                    if let Some(settings) = crate::storage::settings_store::global_settings_store() {
                        enable_agent_pay_ui_in_use(&store, settings, migration.skipped > 0).await;
                    }
                    info!("Gateway store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize gateway store: {}", e);
                    None
                }
            };

        #[cfg(test)]
        let hook_settings = match crate::event_hook::test_settings::get(
            &bootstrap_config
                .storage_paths
                .gateways,
        ) {
            Some(settings) => settings,
            None => crate::event_hook::EventHookSettings::from_env().await,
        };
        #[cfg(not(test))]
        let hook_settings = crate::event_hook::EventHookSettings::from_env().await;
        let mediator_directory = crate::event_hook::MediatorDirectory::new(&hook_settings).await;
        let event_hook = crate::event_hook::EventHook::new(hook_settings);

        let mediator_store: Option<Arc<crate::mediators::FileSystemMediatorStore>> =
            match crate::mediators::FileSystemMediatorStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .mediators,
            ))
            .await
            {
                Ok(store) => {
                    info!("Mediator store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize mediator store: {}", e);
                    None
                }
            };

        let issuer_store: Option<Arc<crate::issuers::FileSystemIssuerStore>> =
            match crate::issuers::FileSystemIssuerStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .issuers,
            ))
            .await
            {
                Ok(store) => {
                    info!("Issuer store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize issuer store: {}", e);
                    None
                }
            };

        let authority_store: Option<Arc<crate::authorities::FileSystemAuthorityStore>> =
            match crate::authorities::FileSystemAuthorityStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .authorities,
            ))
            .await
            {
                Ok(store) => {
                    info!("Authority store initialized");
                    let store = Arc::new(store);
                    crate::gateways::connection_points::init_authority_store(store.clone());
                    Some(store)
                }
                Err(e) => {
                    error!("Failed to initialize authority store: {}", e);
                    None
                }
            };

        // Trust Recorder status store: a sibling of the identity dir under the
        // storage base, so backups of `_storage` include it.
        {
            let path = PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .identities,
            )
            .parent()
            .map(|p| p.join("trust_recorder_status"))
            .unwrap_or_else(|| PathBuf::from("_storage/trust_recorder_status"));
            match crate::trust_registry_verification::recorder_status::TrustRecorderStatusStore::open(path).await {
                Ok(store) => {
                    info!("Trust Recorder status store initialized");
                    crate::trust_registry_verification::recorder_status::init_global_store(Arc::new(store));
                }
                Err(e) => error!("Failed to initialize Trust Recorder status store: {}", e),
            }
        }

        // STS managed-connection store (RFC 8693 token exchange clients). Stored
        // as a sibling of the other entity dirs under the storage base.
        let sts_client_store: Option<Arc<dyn crate::sts::store::StsClientStorage>> = {
            let path = PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .authorities,
            )
            .parent()
            .map(|p| p.join("sts_clients"))
            .unwrap_or_else(|| PathBuf::from("_storage/sts_clients"));
            match crate::sts::store::FileSystemStsClientStore::new(path).await {
                Ok(store) => {
                    info!("STS client store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize STS client store: {}", e);
                    None
                }
            }
        };
        if let (Some(sts_clients), Some(authorities)) = (sts_client_store.as_deref(), authority_store.as_deref())
            && !crate::server::mode::is_standby()
        {
            match crate::trust_registry_verification::authority_source::AuthorityRegisters::load(
                authorities,
                issuer_store
                    .as_deref()
                    .map(|store| store as &dyn crate::issuers::IssuerStore),
            )
            .await
            {
                Ok(registers) => crate::sts::store::record_authority_sources(sts_clients, &registers).await,
                Err(e) => warn!("Failed to read the Authorities; STS client authority DIDs stay unclassified: {}", e),
            }
        }

        // VTA connection store (which Verifiable Trust Agent signs for this
        // appliance). A bootstrap `[vta]` block is migrated into it once, under
        // a fixed id, so the migration is idempotent across restarts.
        let vta_connection_store: Option<Arc<dyn crate::vta::connections::VtaConnectionStorage>> = {
            let path = PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .authorities,
            )
            .parent()
            .map(|p| p.join("vta_connections"))
            .unwrap_or_else(|| PathBuf::from("_storage/vta_connections"));
            match crate::vta::connections::FileSystemVtaConnectionStore::new(path).await {
                Ok(store) => {
                    let store: Arc<dyn crate::vta::connections::VtaConnectionStorage> = Arc::new(store);
                    // Migration failure must not stop the gateway: the
                    // bootstrap block still drives the connector directly, so
                    // the only loss is the record's visibility in the API.
                    match crate::vta::connections::migrate_bootstrap_connection(&bootstrap_config.vta, store.as_ref())
                        .await
                    {
                        Ok(Some(connection)) => {
                            info!(id = %connection.id, "VTA bootstrap connection recorded");
                        }
                        Ok(None) => {}
                        Err(e) => error!("Failed to migrate the [vta] block into a connection record: {}", e),
                    }
                    // Take every verified VTA address off the data plane before
                    // any listener accepts a request. Reserving at first *use*
                    // would be too late: a surface could be configured and
                    // exercised before the connection it shadows has signed.
                    crate::vta::isolation::sync_connection_reservations(store.as_ref()).await;
                    Some(store)
                }
                Err(e) => {
                    error!("Failed to initialize VTA connection store: {}", e);
                    None
                }
            }
        };

        // ── Credential Delegation stores ──────────────────────────────────
        let credential_provider_store: Option<
            Arc<crate::credential_providers::storage::FileSystemCredentialProviderStore>,
        > = match crate::credential_providers::storage::FileSystemCredentialProviderStore::new(PathBuf::from(
            &bootstrap_config
                .storage_paths
                .credential_providers,
        ))
        .await
        {
            Ok(store) => {
                info!(target: "credential_delegation", "Credential provider store initialized");
                Some(Arc::new(store))
            }
            Err(e) => {
                error!(target: "credential_delegation", "Failed to initialize credential provider store: {}", e);
                None
            }
        };

        let delegation_vault_store: Option<Arc<crate::delegation_vault::storage::FileSystemDelegationVaultStore>> =
            match crate::delegation_vault::storage::FileSystemDelegationVaultStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .delegation_vault,
            ))
            .await
            {
                Ok(store) => {
                    info!(target: "credential_delegation", "Delegation vault store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!(target: "credential_delegation", "Failed to initialize delegation vault store: {}", e);
                    None
                }
            };
        crate::egress::warn_when_vendor_clients_ignore_a_proxy(|name| std::env::var(name).ok());
        let invalid_resource_origins = crate::credential_providers::external::invalid_resource_origin_entries(
            &network_config.external_consent_resource_origins,
        );
        if !invalid_resource_origins.is_empty() {
            error!(
                target: "credential_delegation",
                entries = ?invalid_resource_origins,
                "external_consent_resource_origins in gateway.json names entries that are not plain https origins \
                 (each must be an exact origin, with no wildcard, path or userinfo); they permit nothing"
            );
        }
        if let Some(patterns) = &network_config.external_consent_issuer_patterns {
            let invalid = crate::credential_providers::external::invalid_issuer_pattern_entries(patterns);
            if !invalid.is_empty() {
                error!(
                    target: "credential_delegation",
                    entries = ?invalid,
                    "external_consent_issuer_patterns in gateway.json names entries that are not valid (each issuer \
                     an https issuer whose one tenant placeholder is a whole path segment or the leftmost label of a \
                     fixed host, each origin with no wildcard, path or userinfo); they permit nothing"
                );
            }
        }
        match (&network_config.external_consent_issuers, &network_config.external_consent_issuer_patterns) {
            (Some(issuers), _) => {
                let invalid = crate::credential_providers::external::invalid_issuer_entries(issuers);
                if !invalid.is_empty() {
                    error!(
                        target: "credential_delegation",
                        entries = ?invalid,
                        "external_consent_issuers in gateway.json names entries that are not plain https issuers or \
                         origins (each issuer exact, each origin with no wildcard, path or userinfo); they permit \
                         nothing"
                    );
                }
                info!(
                    target: "credential_delegation",
                    issuers = issuers.len(),
                    issuer_patterns = network_config
                        .external_consent_issuer_patterns
                        .as_ref()
                        .map_or(0, Vec::len),
                    "external_consent_issuers is set: external consent providers may name only the issuers it lists \
                     or external_consent_issuer_patterns matches"
                );
            }
            (None, Some(patterns)) => info!(
                target: "credential_delegation",
                issuer_patterns = patterns.len(),
                "external_consent_issuer_patterns is set: external consent providers may name only the issuers it \
                 matches"
            ),
            (None, None) => info!(
                target: "credential_delegation",
                "external_consent_issuers is not set: external consent providers may name any issuer whose metadata \
                 they match"
            ),
        }

        if let Some(config) = bootstrap_config
            .mcp
            .continuations
            .clone()
        {
            config.validate()?;
            let dynamodb = match &config.storage {
                crate::mcp::continuations::config::ContinuationStorageConfig::Dynamodb { .. } => Some(
                    crate::storage::dynamodb_generic_repository::build_dynamodb_client(
                        bootstrap_config
                            .aws_region
                            .as_deref(),
                        bootstrap_config
                            .aws_profile
                            .as_deref(),
                    )
                    .await?,
                ),
                crate::mcp::continuations::config::ContinuationStorageConfig::Embedded { .. } => None,
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            crate::mcp::continuations::config::ContinuationRuntime::load(config, secrets_store.as_ref(), dynamodb, now)
                .await?
                .install()?;
        }

        // Initialize global credential delegation stores for proxy pipeline access
        if let (Some(cp_store), Some(dv_store)) = (&credential_provider_store, &delegation_vault_store) {
            let base_url = network_config.https_base_url();
            crate::proxy::server::init_credential_delegation_stores(
                cp_store.clone(),
                dv_store.clone(),
                base_url.clone(),
            );

            // Initialize GW2 message processor globals for credential delegation
            crate::gateways::connection_points::message_processor::init_credential_provider_store(cp_store.clone())
                .await;
            crate::gateways::connection_points::message_processor::init_delegation_vault_store(dv_store.clone()).await;
            crate::gateways::connection_points::message_processor::init_secrets_store(secrets_store.clone()).await;
            crate::gateways::connection_points::message_processor::init_gateway_base_url(base_url).await;
        }

        // Initialize transit token issuer for the proxy pipeline. The gateway domain is the
        // issuer ID; the signing key is kept beside the gateway's own keys.
        {
            let vc_keys = PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .vc_keys,
            );
            let key = crate::proxy::transit_token::TransitTokenKey::load_or_create(&vc_keys)
                .await
                .context("Failed to load the transit token signing key")?;
            let issuer = crate::proxy::transit_token::TransitTokenIssuer::new(
                key,
                network_config
                    .did
                    .domain
                    .clone(),
            )
            .with_key_directory(vc_keys);
            crate::proxy::server::init_transit_token_issuer(Arc::new(issuer));
        }

        // The audit pipeline builds its sinks from the integrations, so their
        // stores are opened before the sinks are first built.
        let definition_stores = Arc::new(
            crate::integrations::definitions::DefinitionStores::open_configured(&bootstrap_config.storage_paths)
                .await
                .expect("Failed to initialize integration endpoint, event set and integration storage"),
        );
        crate::integrations::definitions::init_definition_stores(definition_stores.clone());
        // The previous version's integrations become endpoints, event sets and integrations
        // once, on the Active node; a Standby runs this when it is promoted.
        if !crate::server::mode::is_standby() {
            crate::integrations::migration::run::migrate_on_activation(
                &bootstrap_config.storage_paths,
                &definition_stores,
                Some(secrets_store.as_ref()),
            )
            .await;
        }
        // Only a node holding renamed live directories, from this sweep or an earlier one,
        // runs the job that deletes them after the retention.
        crate::integrations::migration::cleanup::start_cleanup_if_pending(&bootstrap_config.storage_paths).await;
        // Definitions that stopped passing their checks, such as after a restore, are reported
        // now rather than at their first delivery.
        if let Err(error) = crate::integrations::definitions::check::report_stored_definitions(
            &definition_stores,
            Some(secrets_store.as_ref()),
        )
        .await
        {
            warn!(error = %error, "Failed to check the stored integration definitions");
        }
        crate::audit::sources::rebuild_sinks().await;
        if let Some(txn_store) = crate::gateways::connection_points::message_processor::get_transaction_store() {
            spawn_x402_cleanup_worker(txn_store);
        }

        // Initialize delegation vault audit logger (started only on an Active node)
        crate::delegation_vault::audit::init_audit_logger(
            bootstrap_config
                .logging
                .log_directory
                .as_deref(),
            &bootstrap_config.audit,
        )
        .await;

        let trust_registry_store: Option<Arc<crate::trust_registries::FileSystemTrustRegistryStore>> =
            match crate::trust_registries::FileSystemTrustRegistryStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .trust_registries,
            ))
            .await
            {
                Ok(store) => {
                    info!("Trust registry store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize trust registry store: {}", e);
                    None
                }
            };

        // Initialize TrustRegistryListenerManager (per-registry connections via connection points)
        let trust_registries_storage_path = PathBuf::from(
            &bootstrap_config
                .storage_paths
                .trust_registries,
        );
        let trust_registry_listener_manager: Option<Arc<crate::trust_registries::TrustRegistryListenerManager>> = {
            let domain = network_config
                .did
                .domain
                .clone();
            Some(crate::trust_registries::TrustRegistryListenerManager::with_retry_policy(
                domain,
                trust_registries_storage_path.clone(),
                Some(secrets_store.clone()),
                bootstrap_config
                    .reconnect_policy
                    .to_policy(),
            ))
        };

        if crate::server::mode::is_standby()
            && let Some(ref listener_mgr) = trust_registry_listener_manager
        {
            listener_mgr.deactivate();
            info!("Standby mode: trust registry listeners deactivated until SIGUSR1");
        }

        let mcp_proxy_store: Option<Arc<crate::mcp_proxies::FileSystemMcpProxyStore>> =
            match crate::mcp_proxies::FileSystemMcpProxyStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .mcp_proxies,
            ))
            .await
            {
                Ok(store) => {
                    info!("MCP Proxy store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize MCP Proxy store: {}", e);
                    None
                }
            };

        let a2a_proxy_store: Option<Arc<crate::a2a_proxies::FileSystemA2aProxyStore>> =
            match crate::a2a_proxies::FileSystemA2aProxyStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .a2a_proxies,
            ))
            .await
            {
                Ok(store) => {
                    info!("A2A Proxy store initialized");
                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize A2A Proxy store: {}", e);
                    None
                }
            };

        // Policy definition store was already initialized early (above the policy manager).
        // Reuse the same instance to avoid opening the same path twice.
        let policy_definition_store = early_policy_definition_store.clone();

        // Initialize GW2 MCP proxy store if available for proxy:// backend routing
        if let Some(ref mcp_proxy_store_ref) = mcp_proxy_store {
            crate::gateways::init_mcp_proxy_store(mcp_proxy_store_ref.clone()).await;
            info!("✓ GW2 MCP proxy store initialized for proxy:// backend routing");
        }

        // Initialize GW2 A2A proxy store if available for a2a-proxy:// backend routing
        if let Some(ref a2a_proxy_store_ref) = a2a_proxy_store {
            crate::gateways::init_a2a_proxy_store(a2a_proxy_store_ref.clone()).await;
            info!("✓ GW2 A2A proxy store initialized for a2a-proxy:// backend routing");
        }

        // Initialize GW2 trust registry listener manager for agent trust OPA context building
        if let Some(ref listener_mgr) = trust_registry_listener_manager {
            crate::gateways::init_trust_registry_listener_manager(listener_mgr.clone()).await;
            info!("✓ GW2 trust registry listener manager initialized for agent trust OPA");
        }

        // Initialize GW2 issuer store for trust registry validation lookups
        if let Some(ref issuer_store) = issuer_store {
            crate::gateways::init_issuer_store(issuer_store.clone()).await;
            info!("✓ GW2 issuer store initialized for trust registry validation");
        }

        // Startup reconnection: re-establish connections for all Connected trust registries.
        // Deferred to a background task so the HTTP port servers can bind first —
        // the mediator needs to resolve our did:web (served by this gateway) during
        // WebSocket authentication, so the DID document endpoint must be live.
        if let (Some(listener_mgr), Some(tr_store)) = (&trust_registry_listener_manager, &trust_registry_store) {
            // Inject the store into the listener manager so it can reconnect on demand
            listener_mgr
                .set_store(tr_store.clone() as Arc<dyn TrustRegistryStore>)
                .await;
            // Attach the dashboard broadcaster so per-connection stream readers can
            // publish connection-status changes (set before any reader spawns).
            listener_mgr
                .set_ws_state((*ws_state).clone())
                .await;
            listener_mgr.set_event_hook(event_hook.clone(), mediator_directory.clone());

            let listener_mgr = listener_mgr.clone();
            let tr_store_for_boot = tr_store.clone();
            tokio::spawn(async move {
                if !listener_mgr.is_active() {
                    info!("Trust registry startup reconnection skipped: standby mode");
                    return;
                }

                // Wait for HTTP servers to bind and start serving DID documents.
                tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;

                // Reconcile the cache with disk before reconnecting, mirroring the promotion path.
                if let Err(e) = tr_store_for_boot
                    .refresh_from_disk()
                    .await
                {
                    warn!("Trust registry store refresh at startup failed: {e} — reconnecting from cached state");
                }

                if !listener_mgr.is_active() {
                    info!("Trust registry startup reconnection aborted: no longer active");
                    return;
                }

                let reconnected = listener_mgr
                    .reconnect_all_from_store()
                    .await;
                if reconnected > 0 {
                    info!(
                        "Trust registry: reconnected to {} registr{} at startup",
                        reconnected,
                        if reconnected == 1 {
                            "y"
                        } else {
                            "ies"
                        }
                    );
                }
            });
        }

        // Start trust registry background worker for live connection status updates
        let trust_registry_worker: Option<Arc<crate::trust_registries::TrustRegistryWorker>> =
            if let (Some(listener_mgr), Some(tr_store)) = (&trust_registry_listener_manager, &trust_registry_store) {
                let worker = Arc::new(crate::trust_registries::TrustRegistryWorker::new(listener_mgr.clone()));
                if listener_mgr.is_active() {
                    worker
                        .start_all(tr_store.clone(), (*ws_state).clone())
                        .await;
                    info!("Trust registry background worker started");
                } else {
                    info!("Trust registry background worker deferred until SIGUSR1");
                }
                Some(worker)
            } else {
                None
            };

        // Set trust registry deps on VCIssuer for agent DID auto-registration
        if let (Some(issuer), Some(issuer_store), Some(tr_mgr)) =
            (&vc_issuer, &issuer_store, &trust_registry_listener_manager)
        {
            issuer
                .set_trust_registry_deps(issuer_store.clone(), tr_mgr.clone())
                .await;
            info!("✓ VCIssuer trust registry deps set for agent DID auto-registration");
        }

        // Initialize GW2 policy manager for rate limiting and policies on fabric-forwarded requests
        crate::gateways::init_policy_manager(policy_manager.clone()).await;
        info!("✓ GW2 policy manager initialized for rate limiting and policy enforcement");

        // Initialize GW2 HTTP client for MCP proxy requests with policy support
        crate::gateways::init_http_client(
            client.clone(),
            std::time::Duration::from_secs(config.a2a.timeout_seconds),
            config.a2a.max_body_size,
        )
        .await;
        info!("✓ GW2 HTTP client initialized for MCP proxy requests with policy support");

        // Initialize GW2 agent-surface store so fabric forward-request handlers can
        // resolve surfaces via the in-process cached store (O(1) get) instead
        // of re-opening the filesystem store on every inbound message.
        if let Some(ref store) = agent_surface_store {
            let dyn_store: Arc<dyn crate::surfaces::AgentSurfaceStore> = store.clone();
            crate::gateways::init_agent_surface_store(dyn_store).await;
            info!("✓ GW2 agent-surface store initialized for O(1) surface lookup");
        }

        // Initialize MCP Server manager and load existing proxies
        let mcp_server_manager = Arc::new(crate::mcp_proxies::handlers::McpServerManager::new());

        if let Some(ref store) = mcp_proxy_store {
            match store.list_all().await {
                Ok(proxies) => {
                    let proxy_count = proxies.len();
                    for proxy in proxies {
                        if let Err(e) = mcp_server_manager
                            .create_server(&proxy)
                            .await
                        {
                            warn!("Failed to create MCP server for proxy '{}': {}", proxy.name, e);
                        }
                    }
                    info!("Loaded {} MCP Proxy server(s)", proxy_count);
                }
                Err(e) => {
                    error!("Failed to load MCP Proxies: {}", e);
                }
            }
        }

        let connection_point_store: Option<Arc<crate::gateways::FileSystemConnectionPointStore>> =
            match crate::gateways::FileSystemConnectionPointStore::new(PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .connection_points,
            ))
            .await
            {
                Ok(store) => {
                    info!("Connection point store initialized");

                    // Clean up orphaned connection point directories (those without metadata.json)
                    // These are leftover DID secret folders from failed/incomplete connection attempts
                    match store
                        .cleanup_orphaned_directories()
                        .await
                    {
                        Ok(count) => {
                            if count > 0 {
                                info!(
                                    "Cleaned up {} orphaned connection point director{}",
                                    count,
                                    if count == 1 {
                                        "y"
                                    } else {
                                        "ies"
                                    }
                                );
                            }
                        }
                        Err(e) => {
                            warn!("Failed to cleanup orphaned connection point directories: {}", e);
                            // Don't fail startup due to cleanup errors
                        }
                    }

                    Some(Arc::new(store))
                }
                Err(e) => {
                    error!("Failed to initialize connection point store: {}", e);
                    None
                }
            };

        // Writes through this node's stores end the Fabric streams they revoke
        // at once. Record changes this node did not write (another node's,
        // picked up by the shared-storage refresh or the refresh on promotion)
        // end them here, by checking every running stream against the records.
        if let Some(store) = gateway_store.clone()
            && let Some(events) = store.subscribe()
        {
            tokio::spawn(crate::proxy::fabric_stream::revoke_on_remote_changes(events, move || {
                let store = Arc::clone(&store);
                async move {
                    store
                        .revoke_streams_not_admitted()
                        .await
                }
            }));
        }
        if let Some(store) = connection_point_store.clone()
            && let Some(events) = store.subscribe()
        {
            tokio::spawn(crate::proxy::fabric_stream::revoke_on_remote_changes(events, move || {
                let store = Arc::clone(&store);
                async move {
                    store
                        .revoke_streams_not_admitted()
                        .await
                }
            }));
        }

        let notification_store: Option<Arc<crate::integrations::FileSystemNotificationStore>> = {
            let auth_storage_ref = auth_state
                .as_ref()
                .map(|state| state.storage.clone());
            match crate::integrations::FileSystemNotificationStore::new(
                PathBuf::from(
                    &bootstrap_config
                        .storage_paths
                        .notifications,
                ),
                PathBuf::from(
                    &bootstrap_config
                        .storage_paths
                        .notification_templates,
                ),
                auth_storage_ref,
            )
            .await
            {
                Ok(store) => {
                    info!("Notification store initialized");
                    let store_arc = Some(Arc::new(store));

                    // Set notification store in auth state
                    if let Some(auth) = &auth_state_for_notif {
                        let mut notif_store = auth
                            .notification_store
                            .write()
                            .await;
                        *notif_store = store_arc.clone();
                        info!("Notification store set in auth state");
                    }

                    store_arc
                }
                Err(e) => {
                    error!("Failed to initialize notification store: {}", e);
                    None
                }
            }
        };

        // Update identity_state with notification_store
        let mut identity_state = identity_state;
        identity_state.notification_store = notification_store.clone();
        identity_state.policy_definition_store = policy_definition_store.clone();
        identity_state.gateway_store = gateway_store.clone();
        identity_state.connection_point_store = connection_point_store.clone();
        identity_state.mediator_store = mediator_store.clone();
        identity_state.event_hook = event_hook.clone();
        identity_state.mediator_directory = mediator_directory.clone();
        if let (Some(hook), Some(store)) = (event_hook.as_ref(), connection_point_store.as_ref()) {
            store.set_event_hook(hook.clone());
        }
        identity_state.issuer_store = issuer_store.clone();
        identity_state.trust_registry_store = trust_registry_store.clone();
        identity_state.authority_store = authority_store.clone();
        identity_state.mcp_proxy_store = mcp_proxy_store.clone();
        identity_state.a2a_proxy_store = a2a_proxy_store.clone();
        identity_state.secrets_store = Some(secrets_store.clone());
        identity_state.credential_provider_store = credential_provider_store
            .clone()
            .map(|store| store as Arc<dyn crate::credential_providers::storage::CredentialProviderStorage>);
        identity_state.delegation_vault_store = delegation_vault_store
            .clone()
            .map(|store| store as Arc<dyn crate::delegation_vault::storage::DelegationVaultStorage>);
        identity_state.sts_client_store = sts_client_store.clone();
        identity_state.vta_connection_store = vta_connection_store.clone();

        // Initialize gateway-level OPA policy manager
        let gateway_policy_manager = Arc::new(crate::policies::GatewayPolicyManager::new());
        if let Some(ref store) = policy_definition_store {
            gateway_policy_manager.set_policy_definition_store(store.clone());
        }
        if let Some(ref gw_store) = gateway_store
            && let Ok(gateways) = gw_store.list_all().await
        {
            for gateway in &gateways {
                // Track the self-gateway ID
                if gateway.gateway_type == crate::gateways::types::GatewayType::SelfGateway {
                    gateway_policy_manager.set_self_gateway_id(gateway.id.clone());
                }
                if gateway
                    .opa_policy_config
                    .is_some()
                    && let Err(e) = gateway_policy_manager
                        .update_gateway_policy(gateway)
                        .await
                {
                    error!("Failed to initialize OPA policy for gateway {}: {}", gateway.id, e);

                    // OPA policy is critical for request authorization, fail startup if any gateway policies fail to load
                    std::process::exit(1);
                }
            }
        }
        identity_state.gateway_policy_manager = Some(gateway_policy_manager.clone());

        // Initialize GW2 gateway-level OPA policy manager for fabric-forwarded requests
        crate::gateways::init_gateway_policy_manager(gateway_policy_manager.clone()).await;

        // Initialize appliance-wide (global) policy manager. Enforced deny-overrides
        // ahead of each object's own policy on both the gateway and surface planes.
        match crate::policies::FileSystemGlobalPolicyStore::new(
            bootstrap_config
                .storage_paths
                .global_policies
                .clone(),
        )
        .await
        {
            Ok(store) => {
                let store = Arc::new(store);
                let global_policy_manager = Arc::new(crate::policies::GlobalPolicyManager::new());
                if let Some(ref def_store) = policy_definition_store {
                    global_policy_manager.set_policy_definition_store(def_store.clone());
                }
                global_policy_manager
                    .refresh(&store.get().await)
                    .await;
                identity_state.global_policy_store = Some(store);
                identity_state.global_policy_manager = Some(global_policy_manager.clone());
                crate::gateways::init_appliance_policy_manager(global_policy_manager).await;
            }
            Err(e) => {
                error!("Failed to initialize appliance-wide policy store: {}", e);
                std::process::exit(1);
            }
        }

        // Initialize DID:webvh support if feature is enabled
        #[cfg(feature = "didwebvh")]
        {
            use crate::identity::didwebvh::FileSystemDidWebVhIdentityStore;
            use crate::storage::{DidLogStorage, FileDidLogStorage};

            // Create DID:webvh identity store
            let didwebvh_identity_path = PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .identities,
            )
            .join("didwebvh");
            match FileSystemDidWebVhIdentityStore::new(&didwebvh_identity_path).await {
                Ok(store) => {
                    info!("✓ DID:webvh identity store initialized");
                    identity_state.didwebvh_identity_store =
                        Some(Arc::new(store) as Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>);
                }
                Err(e) => {
                    error!("Failed to initialize DID:webvh identity store: {}", e);
                }
            }

            // Create DID:webvh log storage
            let didwebvh_log_path = PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .identities,
            )
            .join("didwebvh_logs");
            let storage = Arc::new(FileDidLogStorage::new(&didwebvh_log_path)) as Arc<dyn DidLogStorage>;
            info!("✓ DID:webvh log storage initialized");

            // Register the gateway's own DID in log storage so /v1/resolve can find it.
            // The VCIssuer stores the gateway DID at {vc_keys}/did.jsonl, while the resolver
            // uses FileDidLogStorage keyed by DID. A Standby node repairs the document and
            // registers it when it is promoted. Both run under the gateway DID lock. The agent
            // DIDs are repaired in the background, under their own lock; until one is repaired
            // its presentations claim assertionMethod.
            if let Some(ref issuer) = vc_issuer {
                repair_and_sync_gateway_did(issuer, &storage).await;
                let issuer = Arc::clone(issuer);
                tokio::spawn(async move {
                    repair_agent_dids(&issuer).await;
                });
            }

            identity_state.didwebvh_log_storage = Some(storage.clone());

            // Startup sync: register existing issuer DIDs so /api/v1/resolve can find them.
            // Mirrors the gateway-DID sync above — reads raw JSONL from disk without re-parsing.
            if let Some(ref log_storage) = identity_state.didwebvh_log_storage {
                let issuer_storage_path = PathBuf::from(
                    &bootstrap_config
                        .storage_paths
                        .issuers,
                );
                sync_issuer_did_logs(log_storage, &issuer_storage_path).await;
            }

            // Set base URL from did.domain config (used for DID:webvh identifier domain).
            // Note: webauthn.external_origin is for FIDO2 browser origin validation only,
            // not for embedding in DID identifiers.
            let base_url = crate::identity::didwebvh::base_url_for_domain(&network_config.did.domain)
                .trim_end_matches('/')
                .to_string();
            if !network_config
                .did
                .domain
                .contains('.')
            {
                warn!(
                    "did.domain '{}' has no dots — non-compliant with did:webvh v1.0 ABNF (§3.3) \
                     which requires a fully qualified domain name. \
                     Local dev may work, but external DID resolution will fail.",
                    network_config.did.domain
                );
            }
            identity_state.didwebvh_base_url = Some(base_url.clone());
            info!("✓ DID:webvh base URL set to: {}", base_url);

            // Wire up DID:webvh stores to the trust registry listener manager
            if let Some(ref listener_mgr) = trust_registry_listener_manager {
                listener_mgr
                    .set_didwebvh_stores(
                        identity_state
                            .didwebvh_identity_store
                            .clone(),
                        identity_state
                            .didwebvh_log_storage
                            .clone(),
                    )
                    .await;
            }
        }

        // Initialize GW2 notification store if available for integration triggers
        if let Some(ref notif_store) = notification_store {
            crate::gateways::init_notification_store(notif_store.clone()).await;
            info!("✓ GW2 notification store initialized for integration triggers");
        }

        // Register appliance resource-limit counters now that every entity store
        // has been constructed. `credentials.jwt`, `secrets.apikeys`, and
        // `secrets.certificates` are registered at their own construction sites.
        register_resource_limit_counters(
            &secrets_store,
            &agent_surface_store,
            &policy_definition_store,
            &gateway_store,
            &mediator_store,
            &connection_point_store,
            &trust_registry_store,
            &credential_provider_store,
            &delegation_vault_store,
            &mcp_proxy_store,
            &a2a_proxy_store,
            &definition_stores,
        );

        // users — resolved from the passkey/SAML/OIDC auth storage (no dedicated
        // store, so it isn't covered by register_resource_limit_counters).
        if let Some(user_storage) = auth_state
            .as_ref()
            .map(|s| s.storage.clone())
            .or_else(|| {
                saml_state
                    .as_ref()
                    .map(|s| s.storage.clone())
            })
            .or_else(|| {
                oidc_state
                    .as_ref()
                    .map(|s| s.storage.clone())
            })
        {
            crate::config::register_counter("users", move || {
                let s = user_storage.clone();
                async move {
                    s.count_toward_user_limit()
                        .await
                        .unwrap_or(0)
                }
            });
        }

        // Initialize connection point listener manager
        info!("Initializing connection point listener manager");

        // Create message store
        let message_store_path = PathBuf::from(
            &bootstrap_config
                .storage_paths
                .messages,
        );
        let message_store = match crate::gateways::MessageStore::new(message_store_path).await {
            Ok(store) => {
                info!("✓ Message store initialized");
                Some(Arc::new(store))
            }
            Err(e) => {
                error!("Failed to initialize message store: {}", e);
                None
            }
        };

        // Create pending connection store for tracking OOB handshakes
        let pending_conn_storage_path = PathBuf::from(
            &bootstrap_config
                .storage_paths
                .connection_points,
        )
        .join("pending");
        let pending_connection_store =
            match crate::gateways::PendingConnectionStore::new(pending_conn_storage_path).await {
                Ok(store) => {
                    info!("✓ Pending connection store initialized");
                    Arc::new(store)
                }
                Err(e) => {
                    error!("Failed to initialize pending connection store: {}. Using in-memory fallback", e);
                    // Create empty store with temp path as fallback
                    let temp_path = PathBuf::from("_storage/temp/pending");
                    Arc::new(
                        crate::gateways::PendingConnectionStore::new(temp_path)
                            .await
                            .expect("Failed to create fallback pending connection store"),
                    )
                }
            };

        let listener_manager = if let (Some(msg_store), Some(cp_store)) = (&message_store, &connection_point_store) {
            // Configure DID cache from bootstrap config
            let did_cache_config = crate::gateways::did_cache::DIDCacheConfig {
                ttl_seconds: bootstrap_config
                    .did_cache
                    .ttl_seconds,
                max_entries: bootstrap_config
                    .did_cache
                    .max_entries,
                stale_threshold_percent: bootstrap_config
                    .did_cache
                    .stale_threshold_percent,
                storage_path: bootstrap_config
                    .did_cache
                    .storage_path
                    .clone(),
                local_domain: Some(
                    network_config
                        .did
                        .domain
                        .clone(),
                ),
                vc_keys_path: Some(
                    bootstrap_config
                        .storage_paths
                        .vc_keys
                        .clone(),
                ),
                connection_points_storage_path: Some(
                    bootstrap_config
                        .storage_paths
                        .connection_points
                        .clone(),
                ),
            };

            let mut manager = crate::gateways::ConnectionPointListenerManager::new(
                vc_issuer_for_api.clone(),
                msg_store.clone(),
                cp_store.clone(),
                did_cache_config,
            )
            .await?;

            info!(
                "✓ DID cache configured: TTL={}s, max_entries={}, stale_threshold={}%, storage={}, local_domain={}, vc_keys_path={}",
                bootstrap_config
                    .did_cache
                    .ttl_seconds,
                bootstrap_config
                    .did_cache
                    .max_entries,
                bootstrap_config
                    .did_cache
                    .stale_threshold_percent,
                bootstrap_config
                    .did_cache
                    .storage_path,
                network_config.did.domain,
                bootstrap_config
                    .storage_paths
                    .vc_keys
            );

            // Add optional stores for OOB connection handling
            if let Some(ref gw_store) = gateway_store {
                manager = manager.with_gateway_store(gw_store.clone());
            }
            manager = manager.with_pending_connection_store(pending_connection_store.clone());
            if let Some(ref med_store) = mediator_store {
                manager = manager.with_mediator_store(med_store.clone());
            }
            if let Some(ref notif_store) = notification_store {
                manager = manager.with_notification_store(notif_store.clone());
            }
            manager = manager.with_bootstrap_config(bootstrap_config.clone());
            manager = manager.with_network_config(Arc::new(network_config.clone()));
            if let Some(hook) = event_hook.as_ref() {
                manager = manager.with_event_hook(hook.clone());
            }

            if crate::server::mode::is_standby() {
                manager.deactivate();
                info!("Standby mode: connection point listeners deactivated until SIGUSR1");
            }

            // Use Arc::new_cyclic to create Arc with weak self-reference in one step
            // This avoids the need for Arc::try_unwrap
            let mut listener_start_rx_opt: Option<
                tokio::sync::mpsc::UnboundedReceiver<
                    crate::gateways::connection_points::ws_listener::ListenerStartCommand,
                >,
            > = None;

            let manager = Arc::new_cyclic(|weak_ref| {
                let (manager_with_channel, rx) = manager.with_self_ref_and_channel(weak_ref.clone());
                listener_start_rx_opt = Some(rx);
                manager_with_channel
            });

            let mut listener_start_rx =
                listener_start_rx_opt.ok_or_else(|| anyhow::anyhow!("Failed to initialize listener start channel"))?;

            // Start DID cache maintenance task
            manager.start_cache_maintenance_task();
            manager.start_account_watch_task();

            // Load cached DIDs from disk
            let did_cache = manager.get_did_cache();
            match did_cache
                .load_from_disk()
                .await
            {
                Ok(count) if count > 0 => {
                    info!(
                        "✓ Loaded {} cached DID documents from {}",
                        count,
                        bootstrap_config
                            .did_cache
                            .storage_path
                    );
                }
                Ok(_) => {
                    debug!("No cached DID documents found on disk");
                }
                Err(e) => {
                    warn!("Failed to load cached DIDs from disk: {}", e);
                }
            }

            // Pre-warm the cache with active gateway and connection point DIDs
            // This reduces CPU usage by avoiding on-demand DID resolution during message processing
            info!("Pre-warming DID cache with active gateway and connection point DIDs...");
            match did_cache
                .prewarm_cache(&gateway_store, &connection_point_store)
                .await
            {
                Ok(count) if count > 0 => {
                    info!("✓ Pre-warmed DID cache with {} entries - reduced latency for message encryption", count);
                }
                Ok(_) => {
                    debug!("No gateways or connection points to pre-warm");
                }
                Err(e) => {
                    warn!("Failed to pre-warm DID cache: {} (will resolve on-demand)", e);
                }
            }

            // Set DID cache on the VC issuer for VP verification caching
            if let Some(ref issuer) = vc_issuer {
                issuer
                    .set_did_cache(did_cache.clone())
                    .await;
                info!("✓ DID cache set on GW2 VC issuer - agent DIDs will be cached");
            }

            // Spawn background task to process listener start requests
            let manager_for_processor = manager.clone();
            let config_for_processor = bootstrap_config.clone();
            tokio::spawn(async move {
                info!("🎧 Listener start request processor started");
                while let Some(cmd) = listener_start_rx.recv().await {
                    info!("📨 Received listener start request for connection point {}", cmd.connection_point.id);
                    let result = manager_for_processor
                        .start_listener(
                            &cmd.connection_point,
                            cmd.mediator_did,
                            cmd.mediator_url,
                            config_for_processor.clone(),
                        )
                        .await;

                    // Notify the caller of completion (success or failure)
                    if let Some(completion_tx) = cmd.completion_tx {
                        let _ = completion_tx.send(
                            result
                                .clone()
                                .map_err(|e| e.to_string()),
                        );
                    }

                    match result {
                        Ok(crate::gateways::connection_points::ListenerStart::Connected) => {
                            info!("✅ Listener started successfully for connection point {}", cmd.connection_point.id);
                        }
                        Ok(crate::gateways::connection_points::ListenerStart::Pending) => {
                            warn!(
                                "Listener for connection point {} is still connecting to its mediator",
                                cmd.connection_point.id
                            );
                        }
                        Ok(crate::gateways::connection_points::ListenerStart::Paused) => {
                            info!(
                                "Listener for connection point {} not started: it waits for mediator access",
                                cmd.connection_point.id
                            );
                        }
                        Err(e) => {
                            error!(
                                "❌ Failed to start listener for connection point {}: {}",
                                cmd.connection_point.id, e
                            );
                        }
                    }
                }
                warn!("⚠️  Listener start request processor stopped");
            });

            // Auto-start listeners for all existing connection points
            // Spawn this in the background to avoid blocking HTTP server startup
            let cp_store_clone = cp_store.clone();
            let mediator_store_clone = mediator_store.clone();
            let manager_clone = manager.clone();
            let config_clone = bootstrap_config.clone();

            tokio::spawn(async move {
                info!("🚀 Auto-starting WebSocket listeners for existing connection points...");

                if !manager_clone.is_active() {
                    info!("Connection point auto-start skipped: standby mode");
                    return;
                }

                // Small delay to ensure HTTP server is fully started before attempting DID resolution
                tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

                if let Err(e) = cp_store_clone
                    .refresh_from_disk()
                    .await
                {
                    warn!("Connection point store refresh at startup failed: {e} — starting from cached state");
                }
                if !manager_clone.is_active() {
                    info!("Connection point auto-start aborted: no longer active");
                    return;
                }

                match cp_store_clone
                    .list_all()
                    .await
                {
                    Ok(connection_points) => {
                        if connection_points.is_empty() {
                            info!("📭 No existing connection points found - no listeners to start");
                        } else {
                            info!(
                                "📋 Found {} connection points, checking for expired temporary ones...",
                                connection_points.len()
                            );

                            // First pass: clean up expired temporary connection points
                            let now = chrono::Utc::now();
                            let mut expired_count = 0;
                            for cp in &connection_points {
                                // Check if this connection point has expired
                                // Expiry can be in two places:
                                // 1. cp.expires_at field (for inviter-side user-created CPs)
                                // 2. oob_message.expires_at (for acceptor-side temporary CPs)
                                let is_expired = if let Some(struct_expires_at) = cp.expires_at {
                                    struct_expires_at < now
                                } else if let Some(expires_at_value) = cp
                                    .oob_message
                                    .get("expires_at")
                                {
                                    if let Ok(json_expires_at) = serde_json::from_value::<chrono::DateTime<chrono::Utc>>(
                                        expires_at_value.clone(),
                                    ) {
                                        json_expires_at < now
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };

                                if is_expired {
                                    info!(
                                        "🧹 Cleaning up expired connection point: {} (type: {:?}, ID: {})",
                                        cp.name, cp.cp_type, cp.id
                                    );
                                    if let Err(e) = cp_store_clone
                                        .delete(&cp.id)
                                        .await
                                    {
                                        warn!("   Failed to delete expired connection point: {}", e);
                                    } else {
                                        expired_count += 1;
                                    }
                                }
                            }
                            if expired_count > 0 {
                                info!("✓ Cleaned up {} expired connection points", expired_count);
                            }

                            // Re-fetch connection points after cleanup
                            let connection_points = match cp_store_clone
                                .list_all()
                                .await
                            {
                                Ok(cps) => cps,
                                Err(e) => {
                                    error!("Failed to re-fetch connection points after cleanup: {}", e);
                                    return;
                                }
                            };

                            info!("📋 Starting listeners for {} connection points...", connection_points.len());

                            // Get mediator store for retrieving mediator URLs
                            if let Some(ref med_store) = mediator_store_clone {
                                let mut started = 0;
                                let mut failed = 0;

                                for cp in connection_points {
                                    info!(
                                        "🔌 Processing connection point: '{}' (ID: {}, Gateway: {})",
                                        cp.name, cp.id, cp.gateway_id
                                    );

                                    // Check if mediator_id is a DID (starts with "did:") or a UUID
                                    let (mediator_did, mediator_url) = if cp
                                        .mediator_id
                                        .starts_with("did:")
                                    {
                                        // mediator_id is actually a DID - extract URL from it directly
                                        info!("  ├─ Mediator stored as DID: {}", cp.mediator_id);
                                        match crate::gateways::connection_points::extract_mediator_url(&cp.mediator_id)
                                        {
                                            Ok(url) => {
                                                info!("  ├─ Extracted mediator URL: {}", url);
                                                (cp.mediator_id.clone(), url)
                                            }
                                            Err(e) => {
                                                error!(
                                                    "  └─ ❌ Failed to extract mediator URL from DID '{}': {}",
                                                    cp.mediator_id, e
                                                );
                                                failed += 1;
                                                continue;
                                            }
                                        }
                                    } else {
                                        // mediator_id is a UUID - look up in store
                                        match med_store
                                            .get(&cp.mediator_id)
                                            .await
                                        {
                                            Ok(Some(mediator)) => {
                                                info!("  ├─ Found mediator: {} ({})", mediator.name, mediator.did);
                                                match crate::gateways::connection_points::extract_mediator_url(
                                                    &mediator.did,
                                                ) {
                                                    Ok(url) => {
                                                        info!("  ├─ Mediator URL: {}", url);
                                                        (mediator.did.clone(), url)
                                                    }
                                                    Err(e) => {
                                                        error!(
                                                            "  └─ ❌ Failed to extract mediator URL from DID '{}': {}",
                                                            mediator.did, e
                                                        );
                                                        failed += 1;
                                                        continue;
                                                    }
                                                }
                                            }
                                            Ok(None) => {
                                                warn!("  └─ ⚠️  Mediator {} not found in store", cp.mediator_id);
                                                failed += 1;
                                                continue;
                                            }
                                            Err(e) => {
                                                error!("  └─ ❌ Failed to get mediator: {}", e);
                                                failed += 1;
                                                continue;
                                            }
                                        }
                                    };

                                    // The list was read once, and a pairing continued since then
                                    // may have deleted or changed this point; start from what is
                                    // stored now.
                                    let Some(cp) = listenable_point(cp_store_clone.as_ref(), &cp).await else {
                                        info!("  └─ Skipped: '{}' is gone or waits for mediator access", cp.name);
                                        continue;
                                    };
                                    info!("  └─ Starting listener...");
                                    if let Err(e) = manager_clone
                                        .start_listener(&cp, mediator_did, mediator_url, config_clone.clone())
                                        .await
                                    {
                                        error!("     ❌ Failed to start listener for '{}': {}", cp.name, e);
                                        failed += 1;
                                    } else if listenable_point(cp_store_clone.as_ref(), &cp)
                                        .await
                                        .is_none()
                                    {
                                        // Deleted while its listener started: stop it, so no
                                        // listener is left on a DID whose pairing is over.
                                        let _ = manager_clone
                                            .stop_listener(&cp.id)
                                            .await;
                                        info!("     Stopped the listener of '{}': it was deleted meanwhile", cp.name);
                                    } else {
                                        info!("     ✅ Listener started successfully for '{}'", cp.name);
                                        started += 1;
                                    }
                                }

                                info!("🏁 Listener startup complete: {} started, {} failed", started, failed);
                            } else {
                                warn!("⚠️  Cannot auto-start listeners: mediator store not available");
                            }
                        }
                    }
                    Err(e) => {
                        error!("❌ Failed to list connection points for auto-start: {}", e);
                    }
                }

                // Log final listener count and verify all Active remote gateways have listeners
                let active_listeners = manager_clone
                    .get_active_listeners()
                    .await;
                info!("📊 Total active listeners after startup: {}", active_listeners.len());
                for listener in &active_listeners {
                    info!(
                        "   - {} (Gateway: {}, CP: {})",
                        listener.name, listener.gateway_id, listener.connection_point_id
                    );
                }

                // Verify all Active remote gateways have listeners
                info!("🔍 Verifying all Active remote gateways have listeners...");
                // Get all connection points to find which gateways they belong to
                match cp_store_clone
                    .list_all()
                    .await
                {
                    Ok(all_cps) => {
                        // Group by gateway_id
                        let mut gateway_cps: std::collections::HashMap<String, Vec<_>> =
                            std::collections::HashMap::new();
                        for cp in all_cps {
                            gateway_cps
                                .entry(cp.gateway_id.clone())
                                .or_insert_with(Vec::new)
                                .push(cp);
                        }

                        info!("   Found {} gateways with connection points", gateway_cps.len());

                        for (gateway_id, cps) in gateway_cps {
                            let has_listener = active_listeners
                                .iter()
                                .any(|l| l.gateway_id == gateway_id);

                            if has_listener {
                                info!(
                                    "   ✅ Gateway {} has {} connection point(s) with active listener",
                                    gateway_id,
                                    cps.len()
                                );
                            } else {
                                warn!(
                                    "   ⚠️  Gateway {} has {} connection point(s) but NO active listener!",
                                    gateway_id,
                                    cps.len()
                                );
                                warn!(
                                    "      Connection points: {:?}",
                                    cps.iter()
                                        .map(|cp| &cp.name)
                                        .collect::<Vec<_>>()
                                );
                                warn!("      This gateway will not receive messages!");
                            }
                        }
                    }
                    Err(e) => {
                        error!("   Failed to list connection points for verification: {}", e);
                    }
                }

                // Startup activation pass complete: connection-point listeners are up.
                if !crate::server::mode::is_standby() {
                    info!("Connection-point listeners started; node is ready");
                }
            });

            // Clean up pending OOB gateways from previous sessions. An acceptance whose
            // temporary connection point is still unexpired keeps waiting for approval (its
            // listener is restarted with the other connection points); one without is removed.
            // A gateway paused for mediator access keeps its keys and state on disk and is
            // kept until its invitation expires.
            if let Some(ref gw_store) = gateway_store {
                let gw_store_clone = gw_store.clone();
                let pending_store_clone = pending_connection_store.clone();
                let paused_cp_store = cp_store.clone();
                let pending_expiry_hours = bootstrap_config
                    .oob_connection
                    .pending_expiry_hours;
                let started_at = chrono::Utc::now();

                tokio::spawn(async move {
                    info!("Checking for pending OOB gateways from previous sessions...");

                    // Small delay after startup
                    tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;

                    let now = chrono::Utc::now();
                    remove_lapsed_pauses(gw_store_clone.as_ref(), paused_cp_store.as_ref(), &pending_store_clone, now)
                        .await;
                    remove_abandoned_pending_gateways(
                        gw_store_clone.as_ref(),
                        paused_cp_store.as_ref(),
                        &pending_store_clone,
                        pending_expiry_hours,
                        started_at,
                        now,
                    )
                    .await;
                });
            }

            Some(manager)
        } else {
            error!("Cannot initialize listener manager without message store");
            None
        };

        // Update the listener_manager slot so running channels can access it
        if let Some(ref listener_mgr) = listener_manager {
            let mut slot = listener_manager_slot
                .write()
                .await;
            *slot = Some(listener_mgr.clone());
            crate::gateways::init_listener_manager(listener_mgr.clone()).await;
            info!("✓ Listener manager set in shared slot - fabric:// protocol now available for all channels");
        }

        // Update channel manager with listener_manager (for fabric:// protocol support in new channels)
        if let Some(ref listener_mgr) = listener_manager {
            channel_manager
                .set_listener_manager(listener_mgr.clone())
                .await;
        }

        // Clone trust_registry_listener_manager for dashboard (main reference moves into api_router below)
        let trust_registry_listener_manager_for_dashboard = trust_registry_listener_manager.clone();

        // Create dashboard state (after listener_manager is initialized)
        let dashboard_state = crate::observability::DashboardState {
            config: Arc::clone(&config),
            network_config: Arc::new(network_config.clone()),
            identity_store: vc_issuer_for_api.get_identity_store(),
            metrics_store: identity_metrics_store.clone(),
            vc_issuer: vc_issuer_for_api.clone(),
            ws_state: ws_state.clone(),
            task_monitor: task_monitor.clone(),
            channel_manager: channel_manager.clone(),
            connection_point_listener_manager: listener_manager.clone(),
            mcp_proxy_store: mcp_proxy_store.clone(),
            mcp_server_manager: Some(mcp_server_manager.clone()),
            notification_store: notification_store.clone(),
            auth_state: auth_state.clone(),
            trust_registry_listener_manager: trust_registry_listener_manager_for_dashboard,
            system_metrics_store: system_metrics_store.clone(),
            agent_surface_store: agent_surface_store.clone(),
        };

        // Start periodic delta broadcast: pushes unfiltered dashboard deltas
        // over WebSocket so clients no longer need to HTTP-poll /delta.
        crate::observability::init_dashboard_delta_broadcast(dashboard_state.clone(), 5);

        // Build the unified source authentication middleware
        // First create the api_key_validator since source_auth_middleware depends on it
        // Build the RBAC guard threaded through vault sub-routers that require
        // feature-level permissions. Durable audit evidence is not registered
        // when the guard is unavailable.
        let vault_rbac_guard: Option<crate::auth_manager::middleware::RbacGuard> = auth_state_for_notif
            .as_ref()
            .map(|auth| auth.storage.clone())
            .or_else(|| {
                saml_state
                    .as_ref()
                    .map(|saml| saml.storage.clone())
            })
            .or_else(|| {
                oidc_state
                    .as_ref()
                    .map(|oidc| oidc.storage.clone())
            })
            .map(|storage| crate::auth_manager::middleware::RbacGuard::new(storage, rbac_config.clone()));

        let (api_keys_router, api_key_validator) = match api_key_store {
            Some(store_arc) => {
                let router = agent_surface_store
                    .clone()
                    .map(|surface_store| {
                        let surface_store: Arc<dyn crate::surfaces::AgentSurfaceStore> = surface_store;
                        crate::api_keys::router::create_api_keys_router(
                            store_arc.clone(),
                            surface_store,
                            vault_rbac_guard.clone(),
                        )
                    });
                let validator: std::sync::Arc<dyn crate::api_keys::ApiKeyValidator> = store_arc;
                (router, Some(validator))
            }
            None => (None, None),
        };

        let access_tokens_storage_path = std::path::PathBuf::from(
            &bootstrap_config
                .storage_paths
                .secrets,
        )
        .parent()
        .map(|path| path.join("access_tokens"))
        .unwrap_or_else(|| std::path::PathBuf::from("_storage/access_tokens"));
        let (access_tokens_router, pat_authenticator) = match crate::access_tokens::FsAccessTokenStore::new(
            &access_tokens_storage_path,
        )
        .await
        {
            Ok(store) => {
                info!(path = %access_tokens_storage_path.display(), "Access-token store initialized");
                let store = Arc::new(store);
                let router = crate::access_tokens::router::create_access_tokens_router(
                    store.clone(),
                    rbac_config.clone(),
                    tenancy_config.clone(),
                    vault_rbac_guard.clone(),
                );
                let authenticator: Arc<dyn crate::auth_manager::pat::PatAuthenticator> = store;
                (Some(router), Some(authenticator))
            }
            Err(error) => {
                warn!(path = %access_tokens_storage_path.display(), %error, "Failed to initialize access-token store");
                (None, None)
            }
        };

        let secrets_cache_for_auth: crate::a2a::auth::SecretsCache = std::sync::Arc::new(dashmap::DashMap::new());

        // Create certificates store early so source auth middleware can resolve
        // mTLS trust material via certificate IDs.
        let certificates_store: Arc<dyn crate::certificates::CertificateStore> = Arc::new(
            crate::certificates::FilesystemCertificateStore::new(std::path::PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .certificates,
            ))
            .await
            .expect("Failed to create certificates store"),
        );
        {
            let s = certificates_store.clone();
            crate::config::register_counter("secrets.certificates", move || {
                let s = s.clone();
                async move {
                    s.list_all()
                        .await
                        .map(|v| v.len())
                        .unwrap_or(0)
                }
            });
        }

        let certificates_router = crate::certificates::router::create_certificates_router(
            certificates_store.clone(),
            vault_rbac_guard.clone(),
        );

        // Make the certificate store available to the proxy pipeline so
        // outbound/inbound handlers can resolve `ManagedIdentityConfig::FromMtls`
        // to a stable did:webvh per stored certificate.
        crate::proxy::server::init_certificates_store(certificates_store.clone());

        let source_auth_middleware = init_source_auth_middleware(
            &bootstrap_config
                .storage_paths
                .secrets,
            Some(secrets_store.clone()),
            secrets_cache_for_auth,
            api_key_validator.clone(),
            didauth_session_store.clone(),
            Some(certificates_store.clone()),
            Some(Arc::new(crate::sts::token_origin::GatewayStsTokenOrigins::new(
                vc_issuer_for_api.clone(),
                network_config
                    .sts
                    .mcp_issuer
                    .as_ref()
                    .map(|profile| profile.issuer.clone()),
                sts_client_store
                    .clone()
                    .map(|clients| clients as Arc<dyn crate::sts::store::StsClientStorage>),
            )) as Arc<dyn crate::sts::token_origin::StsTokenOrigins>),
        )
        .await?;
        identity_state.certificate_store = Some(certificates_store.clone());
        identity_state.jwt_verification_strategy_store = Some(source_auth_middleware.provider_store());
        crate::identity::handlers::report_credential_policy(&identity_state, provider_key_listing).await;

        // Register with the GW2 message processor (global singleton).
        crate::gateways::connection_points::message_processor::init_mcp_auth_network(Arc::new(network_config.clone()));
        crate::gateways::connection_points::message_processor::init_source_auth_middleware(
            source_auth_middleware.clone(),
        )
        .await;
        info!("Source auth middleware registered with GW2 message processor");

        // Resolve inbound client-cert mTLS material once (CA cert DERs) so the
        // listener can build a WebPkiClientVerifier. Shared across inbound
        // and outbound listeners.
        let direct_client_auth: Option<Arc<crate::server::DirectClientAuth>> =
            match crate::source_auth::peer_cert::load_inbound_client_auth(
                Some(&certificates_store),
                &config.tls.client_auth,
            )
            .await
            {
                Ok(Some(da)) => {
                    info!(
                        mode = ?da.mode,
                        ca_count = da.ca_certs.len(),
                        "Inbound mTLS direct client auth enabled"
                    );
                    Some(Arc::new(da))
                }
                Ok(None) => None,
                Err(e) => {
                    if config.tls.client_auth.direct == crate::config::types::DirectClientAuthMode::Required {
                        anyhow::bail!("Inbound mTLS mode is 'required' but client auth failed to initialise: {e}");
                    }
                    error!("Failed to initialise inbound direct client auth: {e}");
                    None
                }
            };

        // Captured for the mode-change task's promotion re-derive (both stores
        // are moved into routers below, so clone the handles the re-derive needs
        // while they are still owned here).
        let identity_state_for_mode = identity_state.clone();
        let gateway_store_for_mode = gateway_store.clone();
        let integration_migration_for_mode = (
            bootstrap_config
                .storage_paths
                .clone(),
            definition_stores.clone(),
            secrets_store.clone(),
        );
        let gateway_store_for_case_status = gateway_store.clone();
        if let Some(gateways) = gateway_store.clone() {
            crate::payments_ledger::settlement::init_client(Arc::new(
                crate::payments_ledger::settlement::FabricSettlement::new(gateways),
            ));
            if let Some(store) = crate::payments_ledger::global() {
                crate::payments_ledger::settlement::spawn_reconciler(store);
            }
        }

        let identity_state_for_manifests = identity_state.clone();
        tokio::spawn(async move {
            // The first run waits for the fabric listeners to connect: one at
            // startup cannot reach any payment gateway, so it would leave every
            // snapshot as it was until the next run.
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(15 * 60),
            );
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                if crate::server::mode::is_ready_to_serve() {
                    crate::identity::handlers::surfaces::refresh_payment_manifest_snapshots(
                        &identity_state_for_manifests,
                    )
                    .await;
                }
            }
        });

        let mcp_replay = if network_config
            .sts
            .mcp_issuer
            .is_some()
        {
            let client = match &network_config.sts.mcp_replay {
                crate::sts::replay::McpReplayConfig::Dynamodb { .. } => Some(
                    crate::storage::dynamodb_generic_repository::build_dynamodb_client(
                        bootstrap_config
                            .aws_region
                            .as_deref(),
                        bootstrap_config
                            .aws_profile
                            .as_deref(),
                    )
                    .await?,
                ),
                crate::sts::replay::McpReplayConfig::Embedded { .. } => None,
            };
            Some(Arc::new(crate::sts::replay::McpReplay::new(&network_config.sts.mcp_replay, client)?))
        } else {
            None
        };

        let api_router = crate::identity::create_identity_api_router(
            identity_state.clone(),
            dashboard_state,
            auth_state,
            saml_state.clone(),
            oidc_state.clone(),
            gateway_store,
            mediator_store,
            trust_registry_store.clone(),
            trust_registry_listener_manager.clone(),
            trust_registry_worker.clone(),
            mcp_proxy_store.clone(),
            a2a_proxy_store.clone(),
            mcp_server_manager.clone(),
            Some(secrets_store.clone()),
            connection_point_store,
            notification_store.clone(),
            listener_manager.clone(),
            message_store.clone(),
            pending_connection_store.clone(),
            // Re-use the same store that backs the middleware so hot-reloads are consistent.
            Some(source_auth_middleware.provider_store()),
            // Pass the JwksClient so the validate-jwks-uri endpoint can probe URIs.
            Some(source_auth_middleware.jwks_client()),
            issuer_store.clone(),
            authority_store.clone(),
            // Build the x402 admin router here so it sits inside the identity
            // router's global session-auth boundary. All /api/* data calls go
            // through the same protected pipeline — no special cases.
            {
                let txn_store = crate::gateways::connection_points::message_processor::get_transaction_store();
                if txn_store.is_some() {
                    let admin_state = crate::x402::AdminApiState { transaction_store: txn_store };
                    Some(crate::x402::create_admin_router(vault_rbac_guard.clone()).with_state(admin_state))
                } else {
                    None
                }
            },
            // Build the MPP admin API router the same way, so the dashboard's
            // unified Transactions page can read MPP payment records.
            {
                let mpp_txn_store = crate::gateways::connection_points::message_processor::get_mpp_transaction_store();
                if mpp_txn_store.is_some() {
                    let mpp_admin_state = crate::mpp::admin_api::MppAdminApiState {
                        transaction_store: mpp_txn_store,
                    };
                    Some(crate::mpp::admin_api::create_mpp_admin_router().with_state(mpp_admin_state))
                } else {
                    None
                }
            },
            crate::payments_ledger::create_payments_ledger_router(crate::payments_ledger::PaymentsLedgerApiState {
                store: crate::payments_ledger::global(),
                case_status: gateway_store_for_case_status.map(|gateways| {
                    let lookup = Arc::new(crate::payments_ledger::CaseStatusLookup::new(Arc::new(
                        crate::payments_ledger::FabricCaseStatus::new(gateways),
                    )));
                    crate::payments_ledger::init_case_status(lookup.clone());
                    lookup
                }),
            }),
            metrics_store.clone(),
            sts_client_store,
            mcp_replay,
            vta_connection_store,
            terms_manager.clone(),
            pat_authenticator.clone(),
        )
        .await;

        let reference_stores = crate::credential_providers::references::ReferenceStores {
            surfaces: identity_state
                .agent_surface_store
                .clone()
                .map(|store| store as Arc<dyn crate::surfaces::AgentSurfaceStore>),
            credential_providers: identity_state
                .credential_provider_store
                .clone(),
            a2a_proxies: identity_state
                .a2a_proxy_store
                .clone()
                .map(|store| store as Arc<dyn crate::a2a_proxies::A2aProxyStore>),
            sts_clients: identity_state
                .sts_client_store
                .clone(),
        };

        // Create secrets API router (secrets_cache is None here since it's created per-proxy instance)
        let secrets_router = crate::secrets::router::create_secrets_router(
            secrets_store.clone(),
            notification_store.clone(),
            None,
            Some(definition_stores.clone()),
            reference_stores.clone(),
            vault_rbac_guard.clone(),
        );

        // certificates_store and certificates_router were created earlier so the
        // source auth middleware could be initialised with access to them.

        // Create vault identity router (for generating DIDs for API keys and certificates)
        let vault_identity_router = if let Some(ref vc_issuer) = vc_issuer {
            crate::vault_identity::create_vault_identity_router(vc_issuer.clone(), vault_rbac_guard.clone())
        } else {
            Router::new() // Empty router if identity API is not enabled
        };

        // Create credential delegation routers (credential providers CRUD + delegation vault).
        // Management routes go inside the session-auth boundary; the OAuth callback
        // (browser redirect target) is the only piece that must remain public.
        let (credential_delegation_mgmt_router, credential_delegation_oauth_router) = if let (
            Some(cp_store),
            Some(dv_store),
        ) =
            (&credential_provider_store, &delegation_vault_store)
        {
            let base_url = network_config.https_base_url();

            let cp_router = crate::credential_providers::router::create_credential_providers_router(
                cp_store.clone(),
                secrets_store.clone(),
                network_config
                    .oauth_callback_route
                    .clone(),
                base_url.clone(),
                vault_rbac_guard.clone(),
                Some(source_auth_middleware.provider_store()),
                identity_state
                    .agent_surface_store
                    .clone()
                    .map(|store| store as Arc<dyn crate::surfaces::AgentSurfaceStore>),
                Some(dv_store.clone()),
                network_config
                    .external_consent_resource_origins
                    .clone(),
                crate::credential_providers::external::PermittedIssuers::of(&network_config),
                reference_stores.clone(),
                network_config
                    .sts
                    .mcp_issuer
                    .as_ref()
                    .map(|profile| profile.issuer.clone()),
            );

            let dv_state = crate::delegation_vault::handlers::DelegationVaultState {
                vault_store: dv_store.clone(),
                provider_store: cp_store.clone(),
                secrets_store: secrets_store.clone(),
                gateway_base_url: base_url,
                agent_surface_store: identity_state
                    .agent_surface_store
                    .clone()
                    .map(|s| s as Arc<dyn crate::surfaces::AgentSurfaceStore>),
                oauth_callback_route: network_config
                    .oauth_callback_route
                    .clone(),
                vc_signer: vc_issuer
                    .as_ref()
                    .map(|issuer| issuer.get_vc_signer()),
                vc_issuer: vc_issuer.clone(),
                vault_population_notifier: Some(
                    crate::delegation_vault::notifier::global_vault_population_notifier().clone(),
                ),
                egress_allowlist: crate::egress::bdd_egress_allowlist(),
                resource_origins: Arc::new(
                    network_config
                        .external_consent_resource_origins
                        .clone(),
                ),
                issuers: Arc::new(crate::credential_providers::external::PermittedIssuers::of(&network_config)),
                mcp_proxy_store: identity_state
                    .mcp_proxy_store
                    .clone(),
                identity_strategies: source_auth_middleware.provider_store(),
                verifier: Arc::new(crate::jwt_bearer::JwtBearerVerifier::new(source_auth_middleware.jwks_client())),
                provider_egress: crate::delegation_vault::oauth::TokenEgress::from_environment(),
                gateway_mcp_issuer: network_config
                    .sts
                    .mcp_issuer
                    .as_ref()
                    .map(|profile| profile.issuer.clone()),
                config_surfaces: Some(
                    channel_manager.clone() as Arc<dyn crate::delegation_vault::handlers::ConfigSurfaces>
                ),
            };
            if vault_rbac_guard.is_none() {
                warn!(target: "credential_delegation", "Credential delegation audit route not registered because RBAC guard is unavailable");
            }
            if let Some(surfaces) = dv_state
                .agent_surface_store
                .clone()
            {
                crate::delegation_vault::sweep::Sweeper {
                    vault: dv_store.clone(),
                    surfaces,
                    providers: cp_store.clone(),
                    secrets: Some(secrets_store.clone()),
                    exact_allowlist: crate::egress::bdd_egress_allowlist(),
                }
                .spawn();
            }
            let dv_mgmt_router = crate::delegation_vault::router::create_delegation_vault_router(
                dv_state.clone(),
                vault_rbac_guard.clone(),
            );
            let mut dv_oauth_router =
                crate::delegation_vault::router::create_delegation_vault_oauth_router(dv_state.clone());
            if let Some(runtime) = crate::mcp::continuations::config::global()
                && network_config
                    .sts
                    .mcp_issuer
                    .is_some()
            {
                dv_oauth_router = dv_oauth_router.merge(crate::delegation_vault::modern_consent::router(
                    crate::delegation_vault::modern_consent::ModernConsentState {
                        network: Arc::new(network_config.clone()),
                        identity_strategies: dv_state
                            .identity_strategies
                            .clone(),
                        verifier: dv_state.verifier.clone(),
                        continuations: runtime.service.clone(),
                        provider_egress: dv_state
                            .provider_egress
                            .clone(),
                        vault: dv_state,
                    },
                ));
            }

            info!(target: "credential_delegation", "Credential delegation routes registered");
            (
                Router::new()
                    .merge(cp_router)
                    .merge(dv_mgmt_router),
                dv_oauth_router,
            )
        } else {
            warn!(target: "credential_delegation", "Credential delegation disabled — store initialization failed");
            (Router::new(), Router::new())
        };

        // Combine secrets, API keys, certificates, and trust check into vault router
        // Apply session auth middleware to protect vault routes (secrets, apikeys, certificates)
        let session_mgr_for_vault = auth_state_for_notif
            .as_ref()
            .map(|auth| auth.session_manager.clone())
            .or_else(|| {
                saml_state
                    .as_ref()
                    .map(|saml| saml.session_manager.clone())
            })
            .or_else(|| {
                oidc_state
                    .as_ref()
                    .map(|oidc| oidc.session_manager.clone())
            });
        let user_storage_for_vault: Option<Arc<crate::auth::storage::PasskeyStorage>> = auth_state_for_notif
            .as_ref()
            .map(|auth| auth.storage.clone())
            .or_else(|| {
                saml_state
                    .as_ref()
                    .map(|saml| saml.storage.clone())
            })
            .or_else(|| {
                oidc_state
                    .as_ref()
                    .map(|oidc| oidc.storage.clone())
            });

        let vault_router = {
            let mut router = Router::new()
                .merge(secrets_router)
                .merge(certificates_router)
                .merge(vault_identity_router)
                .merge(credential_delegation_mgmt_router);

            if let Some(api_keys_r) = api_keys_router {
                router = router.merge(api_keys_r);
            }

            if let Some(access_tokens_router) = access_tokens_router {
                router = router.merge(access_tokens_router);
            }

            if let Some(sess_mgr) = session_mgr_for_vault {
                info!("Vault API router protected with session auth middleware");
                let guard_state = crate::auth_manager::middleware::AuthGuardState::new(
                    sess_mgr,
                    user_storage_for_vault.clone(),
                    terms_manager.clone(),
                )
                .with_pat_authenticator(pat_authenticator.clone())
                .with_trusted_tenant_header(
                    tenancy_config
                        .trusted_tenant_header
                        .clone()
                        .map(Arc::new),
                );
                router = router.layer(axum::middleware::from_fn_with_state(
                    guard_state,
                    crate::auth_manager::middleware::require_session_auth,
                ));
            }

            // Public routes merged AFTER the auth layer — these must remain unauthenticated.
            // - credential_delegation_oauth_router: OAuth provider redirects the user's
            //   browser here; there is no session at this point.
            router = router.merge(credential_delegation_oauth_router);

            router
        };

        // Create separate onboarding router
        let onboarding_router = crate::identity::create_onboarding_router(identity_state.clone());

        // Extract DID:webvh stores before identity_state is moved
        #[cfg(feature = "didwebvh")]
        let didwebvh_identity_store_shared = identity_state
            .didwebvh_identity_store
            .clone();
        #[cfg(feature = "didwebvh")]
        let didwebvh_log_storage_shared = identity_state
            .didwebvh_log_storage
            .clone();

        // Create separate DID router for did:web resolution at root level
        let did_router = crate::identity::create_did_router(identity_state, issuer_store, trust_registry_store.clone());

        // Store the identity API router to be merged into port listeners instead of starting separate servers
        let mut identity_http_router: Option<axum::Router> = None;
        let mut identity_https_router: Option<axum::Router> = None;
        let mut onboarding_http_router: Option<axum::Router> = None;
        let mut onboarding_https_router: Option<axum::Router> = None;
        let mut did_http_router: Option<axum::Router> = None;
        let mut did_https_router: Option<axum::Router> = None;
        let mut vault_http_router: Option<axum::Router> = None;
        let mut vault_https_router: Option<axum::Router> = None;

        // Determine which ports to merge the Identity API router into based on network_config listeners
        // Use the first inbound HTTP/HTTPS listeners from gateway.json
        let identity_api_http_port = network_config
            .listeners
            .iter()
            .find(|l| l.protocol.to_lowercase() == "http" && l.listener_type == "inbound")
            .map(|l| l.port);

        let identity_api_https_port = network_config
            .listeners
            .iter()
            .find(|l| l.protocol.to_lowercase() == "https" && l.listener_type == "inbound")
            .map(|l| l.port);

        if let Some(http_port) = identity_api_http_port {
            info!("Identity API HTTP router will be merged into port {} listener", http_port);
            identity_http_router = Some(api_router.clone());
            onboarding_http_router = Some(onboarding_router.clone());
            did_http_router = Some(did_router.clone());
            vault_http_router = Some(vault_router.clone());
        }

        if let Some(https_port) = identity_api_https_port {
            info!("Identity API HTTPS router will be merged into port {} listener", https_port);
            identity_https_router = Some(api_router.clone());
            onboarding_https_router = Some(onboarding_router.clone());
            did_https_router = Some(did_router.clone());
            vault_https_router = Some(vault_router.clone());
        }

        // Store routers in channel_manager for use during reload
        channel_manager
            .set_identity_routers(
                identity_http_router.clone(),
                identity_https_router.clone(),
                onboarding_http_router.clone(),
                onboarding_https_router.clone(),
                did_http_router.clone(),
                did_https_router.clone(),
                vault_http_router.clone(),
                vault_https_router.clone(),
            )
            .await;

        // Store services in channel_manager for use during reload
        channel_manager
            .set_services(
                mcp_proxy_store.clone(),
                a2a_proxy_store.clone(),
                Some(mcp_server_manager.clone()),
                Some(secrets_store.clone()),
                Some(policy_manager.clone()),
                Some(gateway_policy_manager.clone()),
            )
            .await;

        // Store notification store in channel_manager
        channel_manager
            .set_notification_store(notification_store.clone())
            .await;

        // Store unified source auth middleware in channel_manager
        channel_manager
            .set_source_auth_middleware(Some(source_auth_middleware.clone()))
            .await;

        channel_manager
            .set_direct_client_auth(direct_client_auth.clone())
            .await;

        channel_manager
            .set_resolved_surface_cache(resolved_surface_cache.clone())
            .await;

        // Store DID:webvh stores in channel_manager for use during channel startup
        #[cfg(feature = "didwebvh")]
        channel_manager
            .set_didwebvh_stores(didwebvh_identity_store_shared.clone(), didwebvh_log_storage_shared.clone())
            .await;

        // NOW serve port listeners with Identity API router
        let mut port_listener_states = HashMap::new();

        // Surfaces are translated to channels lazily inside the inbound
        // per-port loop below, but the *outbound* bucketing was computed
        // early from `config.channels` only — meaning a surface-derived
        // outbound VC never enters `outbound_channels_by_port` and the
        // outbound listener gets the empty-bucket placeholder. Re-bucket
        // here with surfaces folded in so outbound traffic actually
        // routes after a fresh start.
        let outbound_channels_by_port = {
            let outbound_ports = network_config.get_outbound_ports();
            let mut all_surfaces: Vec<crate::config::agent_surface::AgentSurface> = config.surfaces.clone();
            if let Some(ref surface_store) = agent_surface_store
                && let Ok(surfaces) = surface_store.list_all().await
            {
                let existing_surface_ids: std::collections::HashSet<String> = all_surfaces
                    .iter()
                    .map(|s| s.surface_id.clone())
                    .collect();
                for surface in surfaces {
                    if !surface.status.is_live() {
                        continue;
                    }
                    if existing_surface_ids.contains(&surface.surface_id) {
                        continue;
                    }
                    all_surfaces.push(surface);
                }
            }

            // Warn loudly about outbound transit points whose listen address
            // does not resolve to an outbound listener. Bucketing silently
            // drops them, leaving their routes unserved — but the gateway must
            // still start so the operator can reach the dashboard/API and fix
            // the misconfiguration. Logging here (not aborting) keeps the fix
            // path open.
            let unresolved = crate::config::find_unresolved_outbound_transit_points(
                &all_surfaces,
                &outbound_ports,
                map_outbound_address_to_port,
            );
            if !unresolved.is_empty() {
                let detail = unresolved
                    .iter()
                    .map(|p| {
                        format!(
                            "    - surface '{}' transit point '{}' (listen_address: {}): {}",
                            p.surface_name,
                            p.alias,
                            p.listen_address
                                .as_deref()
                                .unwrap_or("<none>"),
                            p.reason
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let banner = format!(
                    "\n\
                     ============================================================\n\
                     WARNING: Outbound transit point misconfiguration\n\
                     ============================================================\n\
                     One or more outbound transit points do not resolve to an\n\
                     outbound listener. Their routes will NOT be served until\n\
                     this is fixed. The gateway is continuing to start so the\n\
                     dashboard/API stays reachable for remediation.\n\n\
                     Unresolved transit points:\n{}\n\n\
                     Fix: add the transit point's listen address to the\n\
                     external_urls of an outbound listener (listener_type =\n\
                     \"outbound\") in your gateway.json. The same external URL\n\
                     may be declared on both an inbound and an outbound\n\
                     listener.\n\
                     ============================================================\n",
                    detail
                );
                error!("{}", banner);
                eprintln!("{}", banner);
            }

            for (surface, reason) in network_config.unservable_surfaces(&all_surfaces) {
                warn!(
                    surface = %loggable::untrusted(&surface.name),
                    surface_id = %loggable::untrusted(&surface.surface_id),
                    reason = %loggable::untrusted(&reason),
                    "This stored surface's Access Point route breaks the rules a save now checks: move it to a plain \
                     path under a surface prefix, or disable it. Fabric callers, who find the surface by id, are not \
                     affected"
                );
            }

            crate::config::group_outbound_vcs_by_port(&all_surfaces, &outbound_ports, map_outbound_address_to_port)
        };

        {
            let collisions =
                crate::proxy::paths::check_spa_route_collisions(network_config.dashboard_shadowing_prefixes());
            if !collisions.is_empty() {
                error!("{}", crate::proxy::paths::spa_collision_warning(&collisions));
            }
        }

        // Iterate over ALL configured ports, not just those with channels
        // This ensures routes from network.json are served even if no channels exist
        for port in configured_ports {
            let listener_info = network_config
                .listeners
                .iter()
                .find(|l| l.port == port);
            let is_outbound = listener_info
                .map(|l| l.listener_type.as_str() == "outbound")
                .unwrap_or(false);

            if is_outbound {
                // Start outbound listener for this port
                let outbound_channels = outbound_channels_by_port
                    .get(&port)
                    .cloned()
                    .unwrap_or_default();

                if outbound_channels.is_empty() {
                    // Bind anyway (no early `continue`): the listener still comes up
                    // and serves the `/alive` liveness route so ECS/ALB target-group
                    // health checks on this port pass even with zero outbound
                    // channels. `build_outbound_port_router` handles an empty channel
                    // list — it simply registers no proxy routes.
                    info!(
                        "Outbound listener on port {} has no enabled outbound channels — binding for /alive health checks only",
                        port
                    );
                }

                let bind_address = listener_info
                    .map(|l| l.bind_address.clone())
                    .unwrap_or_else(|| "127.0.0.1".to_string());
                let use_tls = listener_info
                    .map(|l| l.protocol.to_lowercase() == "https")
                    .unwrap_or(false);

                let config_clone = Arc::clone(&config);
                let network_config_clone = Arc::new(network_config.clone());
                let metrics_clone = metrics_store.clone();
                let secrets_store_clone = Some(secrets_store.clone());
                let policy_mgr_clone = Some(policy_manager.clone());
                let gateway_policy_mgr_clone = Some(gateway_policy_manager.clone());
                let trust_registry_clone =
                    crate::gateways::connection_points::message_processor::get_trust_registry_listener_manager();
                let vc_issuer_clone = vc_issuer.clone();
                let task_monitor_clone = task_monitor.clone();

                // Share the manager's outbound_channel_states map — do NOT build a fresh
                // one here. reload_single_channel looks up entries by config_id in THIS
                // map; a throwaway map would make every reload miss, so transit-point
                // updates would silently never apply.
                let outbound_states = channel_manager
                    .outbound_channel_states
                    .clone();
                let listener_mgr_slot_for_outbound = listener_manager_slot.clone();
                let outbound_source_auth_middleware = Some(source_auth_middleware.clone());

                info!("Starting outbound port listener on port {} for {} channel(s)", port, outbound_channels.len());

                let built = crate::proxy::server::build_outbound_port_router(
                    port,
                    outbound_channels,
                    config_clone.clone(),
                    network_config_clone,
                    metrics_clone,
                    secrets_store_clone,
                    policy_mgr_clone,
                    gateway_policy_mgr_clone,
                    trust_registry_clone,
                    vc_issuer_clone,
                    task_monitor_clone,
                    outbound_states,
                    listener_mgr_slot_for_outbound,
                    outbound_source_auth_middleware,
                )
                .await;
                let _ = channel_manager
                    .serve_outbound_port(port, &bind_address, built, use_tls, &config_clone)
                    .await;
                continue;
            }

            // Clone services for this port
            let settings_store_for_port = settings_store.clone();
            let notification_store_for_port = notification_store.clone();
            let didauth_session_store_clone = didauth_session_store.clone();
            #[cfg(feature = "didwebvh")]
            let didwebvh_identity_store_for_port = didwebvh_identity_store_shared.clone();
            #[cfg(feature = "didwebvh")]
            let didwebvh_log_storage_for_port = didwebvh_log_storage_shared.clone();

            // Get channels for this port (may be empty)
            let mut channels = channels_by_port_deferred
                .get(&port)
                .cloned()
                .unwrap_or_default();

            // Load Agent Surfaces and append any not already covered by
            // `config.channels` for this port. For "local" mode `config.channels`
            // is itself populated from `agent_surface_store.list_all()` (see
            // `main::load_surfaces`), so without dedup every surface would be
            // registered twice and the dashboard would show two AP task rows
            // per surface.
            if let Some(ref surface_store) = agent_surface_store
                && let Ok(surfaces) = surface_store.list_all().await
            {
                let existing_surface_ids: std::collections::HashSet<String> = channels
                    .iter()
                    .map(|s| s.surface_id.clone())
                    .collect();
                for surface in surfaces {
                    if !surface.status.is_live() {
                        continue;
                    }
                    if existing_surface_ids.contains(&surface.surface_id) {
                        continue;
                    }
                    if let Some(surface_port) = map_address_to_port(
                        &surface
                            .access_point
                            .listen_address,
                    ) && surface_port == port
                    {
                        info!(
                            "Adding agent surface '{}' (surface_id={}) to port {}",
                            surface.name, surface.surface_id, port
                        );
                        channels.push(surface);
                    }
                }
            }

            let tls_acceptor = tls_acceptor.clone();
            let client = client.clone();
            let config_clone = Arc::clone(&config);
            let bootstrap_config_clone = Arc::clone(&bootstrap_config);
            let metrics = metrics_store.clone();
            let task_mon = task_monitor.clone();
            let ws_state_clone = ws_state.clone();
            let vc_issuer_clone = vc_issuer.clone();
            let channels_clone = channels.clone();
            let listener_mgr_slot = listener_manager_slot.clone();
            let network_config_clone = Arc::new(network_config.clone());
            let mcp_proxy_store_clone = mcp_proxy_store.clone();
            let a2a_proxy_store_clone = a2a_proxy_store.clone();
            let mcp_server_manager_clone = Some(mcp_server_manager.clone());

            // Determine if this port should get the Identity API router
            let identity_router_for_port = if Some(port) == identity_api_http_port {
                identity_http_router.clone()
            } else if Some(port) == identity_api_https_port {
                identity_https_router.clone()
            } else {
                None
            };

            // Determine if this port should get the Onboarding router
            let onboarding_router_for_port = if Some(port) == identity_api_http_port {
                onboarding_http_router.clone()
            } else if Some(port) == identity_api_https_port {
                onboarding_https_router.clone()
            } else {
                None
            };

            // Determine if this port should get the DID router
            let did_router_for_port = if Some(port) == identity_api_http_port {
                did_http_router.clone()
            } else if Some(port) == identity_api_https_port {
                did_https_router.clone()
            } else {
                None
            };

            // Determine if this port should get the Secrets router
            let secrets_router_for_port = if Some(port) == identity_api_http_port {
                vault_http_router.clone()
            } else if Some(port) == identity_api_https_port {
                vault_https_router.clone()
            } else {
                None
            };

            // Clone secrets_store for this port
            let secrets_store_for_port = Some(secrets_store.clone());

            // Clone policy_manager for this port
            let policy_mgr_clone = Some(policy_manager.clone());

            // Clone gateway_policy_manager for this port
            let gateway_policy_mgr_clone = Some(gateway_policy_manager.clone());

            // Clone source_auth_middleware for this port
            let source_auth_middleware_for_port = Some(source_auth_middleware.clone());
            let resolved_surface_cache_for_port = resolved_surface_cache.clone();

            // Determine if this port should use TLS based on network config
            let use_tls = network_config
                .listeners
                .iter()
                .find(|l| l.port == port)
                .map(|l| l.protocol.to_lowercase() == "https")
                .unwrap_or(false);

            info!(
                "Port {} protocol: {}",
                port,
                if use_tls {
                    "HTTPS (TLS)"
                } else {
                    "HTTP (plain)"
                }
            );
            info!("Starting port listener on port {} for {} channel(s)", port, channels.len());
            for surface in &channels {
                info!(
                    "  -> Channel '{}' route: {} -> {}",
                    surface.name,
                    surface.access_point.route,
                    loggable::url(&surface.target.endpoint)
                );
            }

            let built = crate::proxy::server::build_port_router(
                port,
                channels_clone,
                tls_acceptor,
                client,
                config_clone.clone(),
                bootstrap_config_clone,
                metrics,
                task_mon.clone(),
                Some(ws_state_clone),
                vc_issuer_clone,
                listener_mgr_slot,
                identity_router_for_port,
                onboarding_router_for_port,
                did_router_for_port,
                secrets_router_for_port,
                secrets_store_for_port,
                network_config_clone,
                policy_mgr_clone,
                gateway_policy_mgr_clone,
                mcp_proxy_store_clone,
                a2a_proxy_store_clone,
                mcp_server_manager_clone,
                settings_store_for_port,
                notification_store_for_port,
                didauth_session_store_clone,
                source_auth_middleware_for_port,
                resolved_surface_cache_for_port,
                #[cfg(feature = "didwebvh")]
                didwebvh_identity_store_for_port,
                #[cfg(feature = "didwebvh")]
                didwebvh_log_storage_for_port,
            )
            .await;
            if let Ok(state) = channel_manager
                .serve_inbound_port(
                    port,
                    &channels,
                    built,
                    &network_config,
                    use_tls,
                    &config_clone,
                    task_mon.as_deref(),
                    &[],
                )
                .await
            {
                port_listener_states.insert(port, state);
                info!("Captured state for port {} listener", port);
            }

            for surface in &channels {
                let config_id = surface
                    .config_id()
                    .unwrap_or(surface.name.as_str())
                    .to_string();
                let channel_task_id = format!("task-{}-{}", config_id, uuid::Uuid::new_v4());
                task_ids_map.insert(config_id, channel_task_id);
            }
        }

        // Store port listener states in the manager
        {
            let mut states = channel_manager
                .port_listener_states
                .write()
                .await;
            *states = port_listener_states;
        }
        {
            let mut task_ids = channel_manager
                .task_ids
                .write()
                .await;
            *task_ids = task_ids_map;
        }

        {
            let mut mode_rx = mode_rx_for_task;
            let listener_manager_for_mode = listener_manager.clone();
            let tr_listener_for_mode = trust_registry_listener_manager.clone();
            let tr_worker_for_mode = trust_registry_worker.clone();
            let tr_store_for_mode = trust_registry_store.clone();
            let ws_state_for_mode = ws_state.clone();
            let pending_for_mode = pending_surface_events.clone();

            let mode_task = tokio::spawn(async move {
                loop {
                    match mode_rx.recv().await {
                        Ok(crate::server::mode::ModeChange {
                            mode: crate::server::mode::ServerMode::Active,
                            generation: activation_generation,
                        }) => {
                            // The readiness mark below is tied to this transition's
                            // generation, so it is ignored if a step-down + re-promote
                            // supersedes this window mid-flight.
                            // Re-derive config + policy planes from shared storage
                            // before reactivating listeners, so a promoted standby
                            // never accepts fabric traffic against stale surfaces,
                            // gateway/surface OPA, MCP gating, or global policy.
                            rederive_planes_on_activation(&identity_state_for_mode, &gateway_store_for_mode).await;

                            // A node that booted Standby migrates the previous version's
                            // integrations now; routes and sinks are already built, so they
                            // are refreshed before the audit pipeline takes over.
                            let (storage_paths, definition_stores, secrets_store) = &integration_migration_for_mode;
                            if crate::integrations::migration::run::migrate_on_activation(
                                storage_paths,
                                definition_stores,
                                Some(secrets_store.as_ref()),
                            )
                            .await
                            {
                                crate::integrations::delivery::dispatch::invalidate_routes().await;
                                crate::audit::sources::rebuild_sinks().await;
                                crate::integrations::migration::cleanup::start_cleanup_if_pending(storage_paths).await;
                            }

                            // Take over the audit journal before admitting traffic,
                            // continuing from what the previous Active node wrote.
                            crate::delegation_vault::audit::set_audit_pipeline_mode(
                                crate::server::mode::ServerMode::Active,
                            )
                            .await;

                            // Config + policy planes are now fresh: admit direct
                            // traffic (health → 200) without waiting on fabric
                            // listener reconnection below, and replay any surface
                            // events that were deferred during this window.
                            mark_ready_and_drain_surface_events(
                                activation_generation,
                                &pending_for_mode,
                                &identity_state_for_mode,
                            )
                            .await;

                            // A node that booted Standby lists the gateway signing key under
                            // assertionMethod and authentication in the gateway DID document,
                            // then in each agent DID, once it admits traffic; signing does not
                            // wait for the documents.
                            #[cfg(feature = "didwebvh")]
                            if let Some(storage) = identity_state_for_mode
                                .didwebvh_log_storage
                                .clone()
                            {
                                let issuer = Arc::clone(&identity_state_for_mode.vc_issuer);
                                tokio::spawn(async move {
                                    repair_and_sync_gateway_did(&issuer, &storage).await;
                                    repair_agent_dids(&issuer).await;
                                });
                            }

                            let g2g_fut = async {
                                if let Some(manager) = &listener_manager_for_mode {
                                    manager
                                        .activate_and_start_all_listeners()
                                        .await;
                                }
                            };
                            let tr_fut = async {
                                if let Some(tr) = &tr_listener_for_mode {
                                    tr.activate();
                                    if let Some(store) = &tr_store_for_mode
                                        && let Err(e) = store
                                            .refresh_from_disk()
                                            .await
                                    {
                                        warn!(
                                            "Trust registry store refresh on activation failed: {e} — reconnecting from cached state"
                                        );
                                    }
                                    if !tr.is_active() {
                                        info!("Trust registry activation aborted after refresh: no longer active");
                                        return;
                                    }
                                    let reconnected = tr
                                        .reconnect_all_from_store()
                                        .await;
                                    if reconnected > 0 {
                                        info!(
                                            "→ Active: reconnected {} trust registr{} after becoming active",
                                            reconnected,
                                            if reconnected == 1 {
                                                "y"
                                            } else {
                                                "ies"
                                            }
                                        );
                                    }
                                    if let (Some(worker), Some(store)) = (&tr_worker_for_mode, &tr_store_for_mode) {
                                        worker
                                            .start_all(store.clone(), (*ws_state_for_mode).clone())
                                            .await;
                                    }
                                }
                            };
                            tokio::join!(g2g_fut, tr_fut);
                        }
                        Ok(crate::server::mode::ModeChange {
                            mode: crate::server::mode::ServerMode::Standby,
                            ..
                        }) => {
                            let g2g_fut = async {
                                if let Some(manager) = &listener_manager_for_mode {
                                    manager
                                        .deactivate_and_stop_all_listeners()
                                        .await;
                                }
                            };
                            let tr_fut = async {
                                if let Some(tr) = &tr_listener_for_mode {
                                    tr.deactivate();
                                    let disconnected = tr.disconnect_all().await;
                                    if disconnected > 0 {
                                        info!(
                                            "→ Standby: disconnected {} trust registr{} after stepping down",
                                            disconnected,
                                            if disconnected == 1 {
                                                "y"
                                            } else {
                                                "ies"
                                            }
                                        );
                                    }
                                }
                            };
                            tokio::join!(g2g_fut, tr_fut);
                            crate::delegation_vault::audit::set_audit_pipeline_mode(
                                crate::server::mode::ServerMode::Standby,
                            )
                            .await;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!("mode change receiver lagged; skipped {} event(s)", n);
                        }
                    }
                }
            });
            tasks.push(mode_task);
        }

        // Startup initialization (including inline policy compilation) is complete: a
        // node that booted active is now ready to serve (health → 200). A node that
        // booted standby stays 503 — the compare-exchange only promotes an active node.
        // The mark is tied to the generation captured at startup entry, so a mode
        // signal that arrived mid-startup (bumping the generation) leaves this a no-op
        // and the signal-driven activation owns readiness instead. Any surface events
        // deferred during startup are replayed here.
        mark_ready_and_drain_surface_events(
            boot_activation_generation,
            &pending_surface_events,
            &identity_state_for_boot_drain,
        )
        .await;

        // Start periodic metrics update task to ensure UI refreshes even with no traffic
        let ws_state_for_metrics = ws_state.clone();
        let metrics_store_for_periodic = identity_metrics_store.clone();

        let periodic_metrics_task = tokio::spawn(async move {
            periodic_metrics_update(ws_state_for_metrics, metrics_store_for_periodic).await;
        });

        tasks.push(periodic_metrics_task);

        // Start system metrics (CPU/memory) collection task
        if let Some(ref store) = system_metrics_store {
            let store_for_system = store.clone();
            let system_metrics_task = tokio::spawn(async move {
                crate::observability::periodic_system_metrics_collection(
                    store_for_system,
                    crate::observability::SYSTEM_METRICS_INTERVAL_SECS,
                )
                .await;
            });
            tasks.push(system_metrics_task);
        }

        // Start periodic session cleanup task to remove expired sessions
        // This ensures sessions don't accumulate on disk even if the server runs for extended periods
        let didauth_sessions_for_cleanup = didauth_session_store.clone();
        let sso_sessions_for_cleanup = saml_state
            .as_ref()
            .map(|s| s.session_manager.clone())
            .or_else(|| {
                oidc_state
                    .as_ref()
                    .map(|s| s.session_manager.clone())
            });
        let session_cleanup_task = tokio::spawn(async move {
            periodic_session_cleanup(didauth_sessions_for_cleanup, sso_sessions_for_cleanup).await;
        });

        tasks.push(session_cleanup_task);
    }

    // Wait for all tasks
    for task in tasks {
        task.await?;
    }

    Ok(())
}

/// Re-derive the config + policy planes from shared storage when this node is
/// promoted to Active.
///
/// A standby shares one storage directory with the active writer but keeps its
/// own in-memory caches and pre-compiled managers. Reconnecting fabric/trust
/// listeners is not enough: request-time PEPs read from derived state (channel
/// runtime, surface + gateway OPA engines, MCP gating, appliance-wide policy)
/// that a periodic cache refresh never rebuilds. This reconciles each cached
/// store with disk, re-reads the transit token key, and then rebuilds every
/// derived plane, so a promoted node serves the active writer's latest state
/// on its first request — even when the periodic
/// `cache_refresh_interval_secs` loop is disabled. Best-effort: a
/// failure in one plane is logged and does not abort the others.
async fn rederive_planes_on_activation(
    identity_state: &crate::identity::IdentityApiState,
    gateway_store: &Option<Arc<crate::gateways::FileSystemGatewayStore>>,
) {
    let _ = crate::proxy::server::reload_transit_token_key_best_effort().await;
    // 1. Reconcile every cached store this promotion reads from with disk.
    if let Some(store) = identity_state
        .policy_definition_store
        .as_ref()
        && let Err(e) = store
            .refresh_from_disk()
            .await
    {
        warn!("Policy definition store refresh on activation failed: {e}");
    }
    if let Some(store) = identity_state
        .global_policy_store
        .as_ref()
        && let Err(e) = store
            .refresh_from_disk()
            .await
    {
        warn!("Global policy store refresh on activation failed: {e}");
    }
    if let Some(store) = identity_state
        .agent_surface_store
        .as_ref()
        && let Err(e) = store
            .refresh_from_disk()
            .await
    {
        warn!("Agent surface store refresh on activation failed: {e}");
    }
    if let Some(store) = gateway_store.as_ref()
        && let Err(e) = store
            .refresh_from_disk()
            .await
    {
        warn!("Gateway store refresh on activation failed: {e}");
    }
    if let Some(store) = identity_state
        .api_key_store
        .as_ref()
        && let Err(e) = store
            .refresh_from_disk()
            .await
    {
        warn!("API key store refresh on activation failed: {e}");
    }
    if let Some(store) = identity_state
        .vta_connection_store
        .as_ref()
        && let Err(e) = store
            .refresh_from_disk()
            .await
    {
        warn!("Trust agent connection store refresh on activation failed: {e}");
    }
    crate::vta::connection_key_rotation::resume_published().await;
    // Gateway signing is read from the dashboard settings on every signing
    // call, so the settings another node saved apply from the first request.
    if let Some(settings) = crate::storage::settings_store::global_settings_store()
        && let Err(e) = settings.load().await
    {
        warn!("Dashboard settings reload on activation failed: {e}");
    }
    crate::payments_ledger::reload_global().await;
    crate::identity::handlers::deleted_surface_api_keys::revoke_api_keys_of_deleted_surfaces(identity_state).await;

    // 2. Rebuild channels + surfaces from the refreshed surfaces on disk.
    let reloading = identity_state
        .surface_reload_lock
        .lock()
        .await;
    match crate::identity::handlers::config::perform_config_reload(identity_state).await {
        Ok((channels, surfaces, _, _)) => {
            info!("→ Active: reloaded {channels} channel(s) + {surfaces} surface(s) on activation");
        }
        Err(e) => warn!("Configuration reload on activation failed: {e}"),
    }

    // 3. Recompile surface-level policy state (OPA, MCP gating, rate limits,
    //    circuit breakers) + refresh the resolved-surface cache for every
    //    active surface.
    if let Some(store) = identity_state
        .agent_surface_store
        .as_ref()
    {
        match store.list_all().await {
            Ok(surfaces) => {
                for surface in &surfaces {
                    if !surface.status.is_live() {
                        continue;
                    }
                    if let Err(e) = identity_state
                        .policy_manager
                        .update_channel_policy(surface)
                        .await
                    {
                        warn!(surface = %surface.name, "Failed to recompile surface policy on activation: {e}");
                    }
                    if let Err(e) = identity_state
                        .resolved_surface_cache
                        .upsert(surface)
                    {
                        warn!(surface = %surface.surface_id, "Failed to refresh resolved-surface cache on activation: {e}");
                    }
                }
            }
            Err(e) => warn!("Failed to list surfaces for policy recompile on activation: {e}"),
        }
    }
    drop(reloading);

    // 4. Recompile gateway-level OPA from the refreshed gateway records.
    if let (Some(manager), Some(store)) = (
        identity_state
            .gateway_policy_manager
            .as_ref(),
        gateway_store.as_ref(),
    ) {
        match store.list_all().await {
            Ok(gateways) => {
                for gateway in &gateways {
                    if gateway.gateway_type == crate::gateways::types::GatewayType::SelfGateway {
                        manager.set_self_gateway_id(gateway.id.clone());
                    }
                    // Call unconditionally: a gateway whose OPA config was removed
                    // on disk (now `None`) must drop its stale engine + enforced
                    // membership, which `update_gateway_policy` self-handles. The
                    // previous `is_some()` guard skipped that cleanup, leaving a
                    // promoted node enforcing an obsolete engine.
                    if let Err(e) = manager
                        .update_gateway_policy(gateway)
                        .await
                    {
                        warn!("Failed to recompile OPA policy for gateway {} on activation: {e}", gateway.id);
                    }
                }
            }
            Err(e) => warn!("Failed to list gateways for OPA recompile on activation: {e}"),
        }
    }

    // 5. Recompile the appliance-wide (global) policy set from the refreshed store.
    if let (Some(manager), Some(store)) = (
        identity_state
            .global_policy_manager
            .as_ref(),
        identity_state
            .global_policy_store
            .as_ref(),
    ) {
        manager
            .refresh(&store.get().await)
            .await;
    }
}

/// Initialize passkey authentication state
async fn initialize_auth_state(
    bootstrap_config: &crate::config::BootstrapConfig,
    network_config: &crate::config::NetworkConfig,
    terms_manager: Arc<crate::terms::TermsManager>,
) -> anyhow::Result<crate::auth::AuthState> {
    // Determine RP ID and origin from config
    // rp_id must be just the hostname (no port) to satisfy WebAuthn spec
    let rp_id = network_config
        .webauthn
        .rp_id
        .clone();

    // Use external_origin from config (required for WebAuthn)
    let rp_origin_str = network_config
        .webauthn
        .external_origin
        .clone();

    let rp_origin =
        url::Url::parse(&rp_origin_str).with_context(|| format!("Failed to parse RP origin URL: {}", rp_origin_str))?;

    // Create auth state
    let storage_path = bootstrap_config
        .storage_paths
        .passkeys
        .clone();
    let avatars_path = bootstrap_config
        .storage_paths
        .avatars
        .clone();
    let session_timeout_minutes = bootstrap_config.session_timeout_minutes;
    let sessions_path = bootstrap_config
        .storage_paths
        .sessions
        .clone();
    let decoy_credentials = crate::auth::decoy_credential::DecoyCredentialKey::load_or_create(&PathBuf::from(
        &bootstrap_config
            .storage_paths
            .vc_keys,
    ))
    .await
    .context("Failed to load the login decoy credential key")?;
    let auth_state = crate::auth::AuthState::new(
        rp_id,
        rp_origin,
        storage_path,
        avatars_path,
        session_timeout_minutes,
        bootstrap_config.session_max_lifetime_minutes,
        sessions_path,
        terms_manager,
        decoy_credentials,
    )
    .await?;

    info!(
        "Initialized passkey authentication for origin: {} with rp_id: {}",
        rp_origin_str, network_config.webauthn.rp_id
    );

    Ok(auth_state)
}

/// The user store and the persisted session manager an SSO sign-in mode (SAML or OIDC) uses: the
/// same user store as passkeys, so users are managed the same way in every mode.
async fn initialize_sso_user_stores(
    bootstrap_config: &crate::config::BootstrapConfig
) -> anyhow::Result<(Arc<crate::auth::storage::PasskeyStorage>, Arc<crate::auth::SessionManager>)> {
    let storage = Arc::new(
        crate::auth::storage::PasskeyStorage::new(
            bootstrap_config
                .storage_paths
                .passkeys
                .clone(),
            bootstrap_config
                .storage_paths
                .avatars
                .clone(),
        )
        .await?,
    );
    let session_manager = Arc::new(
        crate::auth::SessionManager::with_storage(
            bootstrap_config.session_timeout_minutes,
            bootstrap_config.session_max_lifetime_minutes,
            std::path::PathBuf::from(
                &bootstrap_config
                    .storage_paths
                    .sessions,
            ),
        )
        .await
        .context("Failed to create the session manager")?,
    );
    Ok((storage, session_manager))
}

/// Initialize SAML authentication state
async fn initialize_saml_state(
    bootstrap_config: &crate::config::BootstrapConfig,
    saml_config: &crate::auth::SamlConfig,
    login_throttle: &crate::config::types::LoginThrottleConfig,
    terms_manager: Arc<crate::terms::TermsManager>,
) -> anyhow::Result<crate::auth::saml::SamlState> {
    use std::sync::Arc;

    // Create SAML service
    let saml_service = Arc::new(crate::auth::saml::SamlService::new(saml_config.clone())?);

    let avatars_path = bootstrap_config
        .storage_paths
        .avatars
        .clone();
    let (storage, session_manager) = initialize_sso_user_stores(bootstrap_config).await?;

    info!("Initialized SAML authentication with entity ID: {}", saml_config.sp_entity_id);

    Ok(crate::auth::saml::SamlState {
        saml_service,
        storage,
        session_manager,
        avatars_storage_path: avatars_path,
        terms_manager,
        login_throttle: Arc::new(crate::sts::throttle::TokenEndpointThrottle::per_client_ip(login_throttle)),
        acs_throttle: Arc::new(crate::sts::throttle::TokenEndpointThrottle::per_client_ip(login_throttle)),
    })
}

/// The stored record of a connection point the start-up pass listed, when its listener
/// should run: still stored and not waiting for mediator access. The pass lists the
/// points once, and a pairing that continues meanwhile can delete its temporary point
/// after that; a listener started from the list would then stay on that point's DID and
/// could be picked to send for the paired gateway. A point that cannot be read is
/// started as listed.
async fn listenable_point<P: ConnectionPointStore + ?Sized>(
    store: &P,
    listed: &crate::gateways::connection_points::types::GatewayConnectionPoint,
) -> Option<crate::gateways::connection_points::types::GatewayConnectionPoint> {
    match store.get(&listed.id).await {
        Ok(Some(point)) => (!point.awaiting_mediator_access).then_some(point),
        Ok(None) => None,
        Err(e) => {
            warn!("Could not re-read connection point '{}' before starting its listener: {}", listed.id, e);
            Some(listed.clone())
        }
    }
}

/// Removes the gateways paused for mediator access whose invitation has expired, with
/// their system connection points and pending pairing. User connection points are kept,
/// as a gateway delete keeps them. A gateway whose connection points cannot be read is kept.
async fn remove_lapsed_pauses<P: crate::gateways::connection_points::ConnectionPointStore + ?Sized>(
    gateway_store: &crate::gateways::FileSystemGatewayStore,
    cp_store: &P,
    pending_store: &crate::gateways::PendingConnectionStore,
    now: chrono::DateTime<chrono::Utc>,
) {
    use crate::gateways::GatewayStore;
    use crate::gateways::connection_points::ConnectionPointType;

    let gateways = match gateway_store.list_all().await {
        Ok(gateways) => gateways,
        Err(e) => {
            error!("Failed to list gateways for the expired-pause cleanup: {}", e);
            return;
        }
    };
    for gateway in gateways {
        if gateway.status != crate::gateways::types::GatewayStatus::AwaitingMediatorAccess {
            continue;
        }
        // A pause counts as lapsed only after a successful read shows it.
        let points = match cp_store
            .list_by_gateway_checked(&gateway.id)
            .await
        {
            Ok(points) => points,
            Err(e) => {
                warn!(
                    "Keeping gateway '{}' ({}) paused for mediator access: could not read its connection points: {}",
                    gateway.name, gateway.id, e
                );
                continue;
            }
        };
        let expires_at = points
            .iter()
            .find(|point| point.awaiting_mediator_access)
            .and_then(|point| point.recorded_expires_at());
        if !gateway.pause_has_lapsed(expires_at, now) {
            continue;
        }
        info!(
            "Removing gateway '{}' ({}): its invitation expired while it waited for mediator access",
            gateway.name, gateway.id
        );
        let ids: Vec<String> = points
            .iter()
            .filter(|point| point.cp_type != ConnectionPointType::User)
            .map(|point| point.id.clone())
            .collect();
        for id in &ids {
            if let Err(e) = cp_store.delete(id).await {
                warn!("Failed to delete connection point {} of an expired pause: {}", id, e);
            }
        }
        pending_store
            .remove_for_connection_points(&ids)
            .await;
        // The startup pass may have deleted the expired temporary point already; its
        // pending pairing is still found by the inviter's temporary DID.
        if let Some(pending) = pending_store
            .get_by_temporary_did(&gateway.did)
            .await
        {
            pending_store
                .remove(&pending.id)
                .await;
        }
        if let Err(e) = gateway_store
            .delete(&gateway.id)
            .await
        {
            error!("Failed to delete gateway '{}' of an expired pause: {}", gateway.id, e);
        }
    }
}

/// Removes the `pending` gateways an earlier run left whose acceptance can no longer
/// complete: its temporary connection point is gone or past its deadline. The deadline
/// is the one recovery uses: the recorded expiry, else the point's creation time plus
/// `pending_expiry_hours`. An acceptance still inside it keeps waiting for approval. A
/// gateway whose connection points cannot be read is kept.
async fn remove_abandoned_pending_gateways<P: crate::gateways::connection_points::ConnectionPointStore + ?Sized>(
    gateway_store: &crate::gateways::FileSystemGatewayStore,
    cp_store: &P,
    pending_store: &crate::gateways::PendingConnectionStore,
    pending_expiry_hours: u64,
    started_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) {
    use crate::gateways::GatewayStore;

    let gateways = match gateway_store.list_all().await {
        Ok(gateways) => gateways,
        Err(e) => {
            error!("Failed to list gateways for pending cleanup: {}", e);
            return;
        }
    };
    for gateway in gateways
        .into_iter()
        .filter(|gw| gw.is_left_pending_by_an_earlier_run(started_at))
    {
        let points = match cp_store
            .list_by_gateway_checked(&gateway.id)
            .await
        {
            Ok(points) => points,
            Err(e) => {
                warn!(
                    "Keeping pending gateway '{}' ({}): could not read its connection points: {}",
                    gateway.name, gateway.id, e
                );
                continue;
            }
        };
        let still_waiting = points
            .iter()
            .filter(|point| point.is_temporary_point_of(&gateway.id))
            .any(|point| {
                point
                    .pending_deadline(pending_expiry_hours)
                    .is_ok_and(|deadline| deadline > now)
            });
        if still_waiting {
            info!(
                "Pending gateway '{}' ({}) keeps waiting for approval until its invitation expires",
                gateway.name, gateway.id
            );
            continue;
        }
        warn!("Cleaning up pending gateway '{}' ({}): its handshake cannot complete", gateway.name, gateway.id);
        if let Err(e) = gateway_store
            .delete(&gateway.id)
            .await
        {
            error!("Failed to delete pending gateway '{}': {}", gateway.name, e);
            continue;
        }
        if let Some(pending_conn) = pending_store
            .get_by_temporary_did(&gateway.did)
            .await
        {
            pending_store
                .remove(&pending_conn.id)
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{count_remote_gateways, count_user_connection_points};
    use crate::gateways::connection_points::types::{ConnectionPointType, GatewayConnectionPoint};
    use crate::gateways::types::{Gateway, GatewayRole, GatewayType};

    fn cp(cp_type: ConnectionPointType) -> GatewayConnectionPoint {
        GatewayConnectionPoint::new(
            "gw-1".to_string(),
            "med-1".to_string(),
            "did:example:cp".to_string(),
            "cp".to_string(),
            "desc".to_string(),
            String::new(),
            String::new(),
            serde_json::json!({}),
            None,
            cp_type,
            String::new(),
        )
    }

    #[test]
    fn remote_gateway_count_excludes_local_gateway() {
        let mut payment = Gateway::new(
            "agent-pay".to_string(),
            "Payment gateway".to_string(),
            "did:web:pay.example".to_string(),
            GatewayType::Remote,
        );
        payment.role = GatewayRole::Payment;
        let gateways = vec![
            payment,
            Gateway::new(
                "This Gateway (Local)".to_string(),
                "Local gateway".to_string(),
                "did:web:local.example".to_string(),
                GatewayType::SelfGateway,
            ),
            Gateway::new(
                "Remote Gateway A".to_string(),
                "Remote gateway".to_string(),
                "did:web:remote-a.example".to_string(),
                GatewayType::Remote,
            ),
            Gateway::new(
                "Remote Gateway B".to_string(),
                "Remote gateway".to_string(),
                "did:web:remote-b.example".to_string(),
                GatewayType::Remote,
            ),
        ];

        assert_eq!(count_remote_gateways(gateways.clone(), GatewayRole::Peer), 2);
        assert_eq!(count_remote_gateways(gateways, GatewayRole::Payment), 1);
    }

    #[test]
    fn connection_point_count_only_includes_user_records() {
        let connection_points = vec![
            cp(ConnectionPointType::User),
            cp(ConnectionPointType::User),
            cp(ConnectionPointType::OobInviter),
            cp(ConnectionPointType::OobResponder),
            cp(ConnectionPointType::OobAcceptor),
            cp(ConnectionPointType::System),
        ];

        assert_eq!(count_user_connection_points(connection_points), 2);
    }

    #[test]
    fn connection_point_count_ignores_system_only_store() {
        let connection_points = vec![cp(ConnectionPointType::OobAcceptor), cp(ConnectionPointType::System)];

        assert_eq!(count_user_connection_points(connection_points), 0);
    }

    async fn init_source_auth_under(storage_root: &std::path::Path) -> anyhow::Result<()> {
        let secrets_path = storage_root.join("secrets");
        super::init_source_auth_middleware(
            secrets_path
                .to_str()
                .expect("utf-8 temp path"),
            None,
            std::sync::Arc::new(dashmap::DashMap::new()),
            None,
            std::sync::Arc::new(crate::didauth::DidAuthSessionStore::new()),
            None,
            None,
        )
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn source_auth_initialises_when_the_strategy_store_opens() {
        let storage_root = tempfile::tempdir().expect("temp dir");

        init_source_auth_under(storage_root.path())
            .await
            .expect("source auth should initialise");

        assert!(
            storage_root
                .path()
                .join("jwt_verification_strategies")
                .is_dir()
        );
    }

    #[tokio::test]
    async fn source_auth_initialisation_fails_when_the_strategy_store_cannot_open() {
        let storage_root = tempfile::tempdir().expect("temp dir");
        let strategies_path = storage_root
            .path()
            .join("jwt_verification_strategies");
        std::fs::write(&strategies_path, b"not a directory").expect("write blocking file");

        let error = match init_source_auth_under(storage_root.path()).await {
            Err(error) => error,
            Ok(()) => panic!("source auth must not initialise without its strategy store"),
        };

        assert!(
            error.to_string().contains(
                &strategies_path
                    .display()
                    .to_string()
            ),
            "error should name the storage path: {error:#}"
        );
    }

    #[tokio::test]
    async fn agent_pay_ui_is_turned_on_only_when_payments_need_it_and_no_operator_set_it() {
        use super::enable_agent_pay_ui_in_use;
        use crate::gateways::FileSystemGatewayStore;
        use crate::gateways::GatewayStore;
        use crate::gateways::agent_pay_flag::FLAG_AGENT_PAY;
        use crate::storage::settings_store::{DashboardSettings, SettingsStore};

        let gateways = |with_payment_gateway: bool| async move {
            let dir = tempfile::tempdir().unwrap();
            let store = FileSystemGatewayStore::new(dir.path().to_path_buf(), Some("did:web:self.example".into()))
                .await
                .unwrap();
            if with_payment_gateway {
                let mut payment = Gateway::new(
                    "agent-pay".to_string(),
                    String::new(),
                    "did:web:pay.example".to_string(),
                    GatewayType::Remote,
                );
                payment.role = GatewayRole::Payment;
                store
                    .create(&payment)
                    .await
                    .unwrap();
            }
            (dir, store)
        };
        let settings_dir = || tempfile::tempdir().unwrap();

        let (_g, store) = gateways(false).await;
        let dir = settings_dir();
        let settings = SettingsStore::new(dir.path());
        enable_agent_pay_ui_in_use(&store, &settings, true).await;
        assert!(settings.flag_enabled(FLAG_AGENT_PAY), "a skipped peer turns the flag on");

        let (_g, store) = gateways(true).await;
        let dir = settings_dir();
        let settings = SettingsStore::new(dir.path());
        enable_agent_pay_ui_in_use(&store, &settings, false).await;
        assert!(settings.flag_enabled(FLAG_AGENT_PAY), "a payment gateway turns the flag on");

        let (_g, store) = gateways(false).await;
        let dir = settings_dir();
        let settings = SettingsStore::new(dir.path());
        enable_agent_pay_ui_in_use(&store, &settings, false).await;
        assert!(!settings.flag_enabled(FLAG_AGENT_PAY));
        assert!(
            settings
                .enable_flag_if_unset(FLAG_AGENT_PAY)
                .await
                .unwrap(),
            "without a payment gateway or a skipped peer the flag stays unset"
        );

        let (_g, store) = gateways(true).await;
        let dir = settings_dir();
        let settings = SettingsStore::new(dir.path());
        settings
            .update(DashboardSettings {
                feature_flags: std::collections::HashMap::from([(FLAG_AGENT_PAY.to_string(), false)]),
                ..DashboardSettings::default()
            })
            .unwrap();
        enable_agent_pay_ui_in_use(&store, &settings, true).await;
        assert!(!settings.flag_enabled(FLAG_AGENT_PAY), "an operator's off is kept");
    }

    #[cfg(feature = "didwebvh")]
    fn index(dir: &std::path::Path) -> std::sync::Arc<dyn crate::storage::DidLogStorage> {
        std::sync::Arc::new(crate::storage::FileDidLogStorage::new(dir))
    }

    #[cfg(feature = "didwebvh")]
    async fn indexed_assertion_method(
        storage: &std::sync::Arc<dyn crate::storage::DidLogStorage>,
        did: &str,
    ) -> Vec<String> {
        let entries = storage
            .load_all(did)
            .await
            .unwrap();
        let latest = serde_json::to_value(
            entries
                .last()
                .expect("the index must hold the gateway DID"),
        )
        .unwrap();
        latest["state"]["assertionMethod"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| {
                id.as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    /// On the Active node a repaired gateway DID log reaches the resolver index, which already
    /// held the first version, so `/v1/resolve` answers with the repaired document.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn active_node_repairs_the_gateway_did_and_updates_the_resolver_index() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");
        super::sync_gateway_did_log(&storage, &did, &log_src).await;
        assert_eq!(indexed_assertion_method(&storage, &did).await, vec![format!("{did}#key-1")]);

        crate::server::mode::in_test_mode(
            crate::server::mode::ServerMode::Active,
            super::repair_and_sync_gateway_did(&issuer, &storage),
        )
        .await;

        assert_eq!(
            storage
                .load_all(&did)
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            indexed_assertion_method(&storage, &did).await,
            vec![format!("{did}#key-1"), format!("{did}#key-2")]
        );
    }

    /// Without the gateway DID lock, as on a volume without file locks, the repair appends
    /// nothing to the gateway DID log and stores no update key, and the index is still synced.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn without_the_gateway_did_lock_the_gateway_did_log_is_left_as_it_is() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let dir = issuer
            .get_storage_path()
            .await;
        std::fs::remove_file(dir.join(".gateway_did.lock")).unwrap();
        std::fs::create_dir(dir.join(".gateway_did.lock")).unwrap();
        let log_before = std::fs::read_to_string(dir.join("did.jsonl")).unwrap();
        let keys_before = crate::identity::didwebvh::update_keys::read_seeds(&dir)
            .await
            .unwrap()
            .len();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());

        crate::server::mode::in_test_mode(
            crate::server::mode::ServerMode::Active,
            super::repair_and_sync_gateway_did(&issuer, &storage),
        )
        .await;

        assert_eq!(std::fs::read_to_string(dir.join("did.jsonl")).unwrap(), log_before);
        assert_eq!(
            crate::identity::didwebvh::update_keys::read_seeds(&dir)
                .await
                .unwrap()
                .len(),
            keys_before
        );
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        assert_eq!(
            storage
                .load_all(&did)
                .await
                .unwrap()
                .len(),
            1,
            "the index is synced"
        );
    }

    #[cfg(feature = "didwebvh")]
    async fn resolver_caching_gateway_did(
        issuer: &crate::identity::VCIssuer
    ) -> (affinidi_did_resolver_cache_sdk::DIDCacheClient, Vec<String>) {
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let document: affinidi_did_common::Document = serde_json::from_str(
            &std::fs::read_to_string(
                issuer
                    .get_storage_path()
                    .await
                    .join("did.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let ids = issuer.gateway_did_ids().await;
        for id in &ids {
            resolver
                .get_cache()
                .insert(DIDCacheClient::hash_did(id), document.clone())
                .await;
        }
        (resolver, ids)
    }

    #[cfg(feature = "didwebvh")]
    async fn cached_ids(
        resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
        ids: &[String],
    ) -> Vec<String> {
        let mut cached = Vec::new();
        for id in ids {
            let hash = affinidi_did_resolver_cache_sdk::DIDCacheClient::hash_did(id);
            if resolver
                .get_cache()
                .get(&hash)
                .await
                .is_some()
            {
                cached.push(id.clone());
            }
        }
        cached
    }

    #[cfg(feature = "didwebvh")]
    async fn repair_with_cache(
        issuer: &crate::identity::VCIssuer,
        mode: crate::server::mode::ServerMode,
        lock_timeout: std::time::Duration,
    ) -> Vec<String> {
        let (resolver, ids) = resolver_caching_gateway_did(issuer).await;
        assert_eq!(cached_ids(&resolver, &ids).await, ids);
        let index_dir = tempfile::tempdir().unwrap();
        crate::server::mode::in_test_mode(
            mode,
            super::repair_sync_and_evict_gateway_did(issuer, &index(index_dir.path()), lock_timeout, Some(&resolver)),
        )
        .await;
        cached_ids(&resolver, &ids).await
    }

    /// A repair removes the gateway DID and its parallel did:web DID from the resolver cache, so
    /// the node verifies against the repaired document instead of the one it cached before.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn repair_evicts_the_gateway_did_from_the_resolver_cache() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        assert_eq!(
            issuer
                .gateway_did_ids()
                .await
                .len(),
            2,
            "a did:webvh gateway has a parallel did:web DID"
        );

        let cached =
            repair_with_cache(&issuer, crate::server::mode::ServerMode::Active, std::time::Duration::from_secs(5))
                .await;

        assert!(cached.is_empty(), "still cached: {cached:?}");
    }

    /// A node whose document another node already repaired still drops the copy it cached before.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn already_repaired_gateway_evicts_the_gateway_did_from_the_resolver_cache() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer().await;

        let cached =
            repair_with_cache(&issuer, crate::server::mode::ServerMode::Active, std::time::Duration::from_secs(5))
                .await;

        assert!(cached.is_empty(), "still cached: {cached:?}");
    }

    /// While another node holds the gateway DID lock it may not have written the repair yet, so
    /// the cached document stays rather than being resolved again before the repair lands.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn repair_waiting_for_the_lock_holder_keeps_the_resolver_cache() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let crate::storage::file_lock::LockOutcome::Acquired(_held) = issuer
            .lock_gateway_did(std::time::Duration::ZERO)
            .await
        else {
            panic!("the lock must be free");
        };

        let cached =
            repair_with_cache(&issuer, crate::server::mode::ServerMode::Active, std::time::Duration::from_millis(50))
                .await;

        assert_eq!(cached, issuer.gateway_did_ids().await);
    }

    /// A Standby node serves no traffic and repairs nothing, so it leaves its resolver cache alone.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn standby_node_leaves_its_resolver_cache_alone() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer().await;

        let cached =
            repair_with_cache(&issuer, crate::server::mode::ServerMode::Standby, std::time::Duration::from_secs(5))
                .await;

        assert_eq!(cached, issuer.gateway_did_ids().await);
    }

    /// A Standby node shares storage with the Active node, so it leaves the gateway DID log and
    /// the resolver index to the Active node and writes them only once promoted.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn standby_node_writes_neither_the_gateway_did_log_nor_the_resolver_index() {
        let (issuer, keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let log_before = std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());

        crate::server::mode::in_test_mode(
            crate::server::mode::ServerMode::Standby,
            super::repair_and_sync_gateway_did(&issuer, &storage),
        )
        .await;

        assert_eq!(std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap(), log_before);
        assert!(
            storage
                .load_all(&did)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// Two nodes that are both Active for a moment repair the gateway DID once between them:
    /// the log gains one version and the resolver index holds each version once.
    #[cfg(feature = "didwebvh")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_active_nodes_repair_the_gateway_did_once() {
        let (first, keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let second = crate::identity::VCIssuer::new(
            keys.path(),
            "example.com",
            std::sync::Arc::new(crate::identity::test_helpers::MockIdentityStore::new()),
            None,
            None,
        )
        .await
        .unwrap();
        let did = first
            .get_issuer_did()
            .await
            .unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());

        crate::server::mode::in_test_mode(crate::server::mode::ServerMode::Active, async {
            tokio::join!(
                super::repair_and_sync_gateway_did(&first, &storage),
                super::repair_and_sync_gateway_did(&second, &storage)
            )
        })
        .await;

        let log = std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 2, "the gateway DID log must gain exactly one version");
        assert_eq!(
            storage
                .load_all(&did)
                .await
                .unwrap()
                .len(),
            2,
            "the resolver index must hold each version once"
        );
    }

    /// A repair that cannot take the gateway DID lock in time is skipped with its resolver index
    /// update, which the lock holder makes, and both run again on the next start or promotion.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn repair_is_skipped_while_another_node_holds_the_gateway_did_lock() {
        let (issuer, keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let log_before = std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap();
        let crate::storage::file_lock::LockOutcome::Acquired(_held) = issuer
            .lock_gateway_did(std::time::Duration::ZERO)
            .await
        else {
            panic!("the lock must be free");
        };
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());

        crate::server::mode::in_test_mode(
            crate::server::mode::ServerMode::Active,
            super::repair_and_sync_gateway_did_within(&issuer, &storage, std::time::Duration::from_millis(50)),
        )
        .await;

        assert_eq!(std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap(), log_before);
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        assert!(
            storage
                .load_all(&did)
                .await
                .unwrap()
                .is_empty(),
            "the resolver index is left to the lock holder"
        );
    }

    #[cfg(feature = "didwebvh")]
    mod agent_dids {
        use std::sync::Arc;

        use crate::identity::IdentityStore;
        use crate::identity::didwebvh::signing_key_repair::log_entries;
        use crate::identity::didwebvh::signing_key_repair::test_support::seed_agent_identity;
        use crate::identity::filesystem::FilesystemIdentityStore;
        use crate::server::mode::ServerMode;

        struct Node {
            issuer: crate::identity::VCIssuer,
            _keys: tempfile::TempDir,
        }

        async fn node(store_dir: &std::path::Path) -> Node {
            let store = Arc::new(
                FilesystemIdentityStore::new(store_dir)
                    .await
                    .unwrap(),
            ) as Arc<dyn IdentityStore>;
            let (issuer, keys) = crate::identity::test_helpers::test_vc_issuer_with(store).await;
            Node { issuer, _keys: keys }
        }

        async fn log_lines(
            node: &Node,
            did: &str,
        ) -> usize {
            let log = crate::storage::did_artifacts::read_did_log_raw(
                &node
                    .issuer
                    .agent_did_log_dir(did)
                    .unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
            log_entries(&log).len()
        }

        async fn sweep(
            node: &Node,
            mode: ServerMode,
            lock_timeout: std::time::Duration,
        ) {
            crate::server::mode::in_test_mode(mode, super::super::repair_agent_dids_within(&node.issuer, lock_timeout))
                .await
        }

        async fn hold_the_lock(store_dir: &std::path::Path) -> std::fs::File {
            let crate::storage::file_lock::LockOutcome::Acquired(held) = crate::storage::file_lock::lock_exclusive(
                &store_dir.join(super::super::AGENT_DID_REPAIR_LOCK_FILE),
                std::time::Duration::ZERO,
            )
            .await
            else {
                panic!("the lock must be free");
            };
            held
        }

        /// An Active node repairs each agent DID.
        #[tokio::test]
        async fn active_node_repairs_the_agent_dids() {
            let store_dir = tempfile::tempdir().unwrap();
            let node = node(store_dir.path()).await;
            let (did, _) = seed_agent_identity(
                node.issuer
                    .get_identity_store()
                    .as_ref(),
                true,
            )
            .await;

            sweep(&node, ServerMode::Active, std::time::Duration::from_secs(5)).await;

            assert_eq!(log_lines(&node, &did).await, 2);
        }

        /// A Standby node shares the identity store with the Active node, so it writes nothing.
        #[tokio::test]
        async fn standby_node_leaves_the_agent_dids_alone() {
            let store_dir = tempfile::tempdir().unwrap();
            let node = node(store_dir.path()).await;
            let (did, _) = seed_agent_identity(
                node.issuer
                    .get_identity_store()
                    .as_ref(),
                true,
            )
            .await;

            sweep(&node, ServerMode::Standby, std::time::Duration::from_secs(5)).await;

            assert_eq!(log_lines(&node, &did).await, 1);
        }

        /// While another node holds the agent DID repair lock, the repair is left to it.
        #[tokio::test]
        async fn repair_is_skipped_while_another_node_holds_the_agent_did_lock() {
            let store_dir = tempfile::tempdir().unwrap();
            let node = node(store_dir.path()).await;
            let (did, _) = seed_agent_identity(
                node.issuer
                    .get_identity_store()
                    .as_ref(),
                true,
            )
            .await;
            let _held = hold_the_lock(store_dir.path()).await;

            sweep(&node, ServerMode::Active, std::time::Duration::from_millis(50)).await;

            assert_eq!(log_lines(&node, &did).await, 1);
        }

        /// A node whose agent DIDs all list the key already only reads them: it neither waits for
        /// the lock another node holds nor writes anything.
        #[tokio::test]
        async fn node_with_nothing_to_repair_does_not_wait_for_the_lock() {
            let store_dir = tempfile::tempdir().unwrap();
            let node = node(store_dir.path()).await;
            let (did, _) = seed_agent_identity(
                node.issuer
                    .get_identity_store()
                    .as_ref(),
                true,
            )
            .await;
            crate::server::mode::in_test_mode(
                ServerMode::Active,
                node.issuer
                    .repair_agent_dids_while(|| true),
            )
            .await;
            let _held = hold_the_lock(store_dir.path()).await;
            let started = std::time::Instant::now();

            sweep(&node, ServerMode::Active, std::time::Duration::from_secs(5)).await;

            assert!(started.elapsed() < std::time::Duration::from_secs(1), "waited {:?}", started.elapsed());
            assert_eq!(log_lines(&node, &did).await, 2);
        }

        /// Two nodes that are both Active for a moment repair each agent DID once between them,
        /// so its log keeps one entry per version and still verifies.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn two_active_nodes_repair_each_agent_did_once() {
            let store_dir = tempfile::tempdir().unwrap();
            let seeding = node(store_dir.path()).await;
            let mut dids = Vec::new();
            for _ in 0..3 {
                dids.push(
                    seed_agent_identity(
                        seeding
                            .issuer
                            .get_identity_store()
                            .as_ref(),
                        true,
                    )
                    .await
                    .0,
                );
            }
            let first = node(store_dir.path()).await;
            let second = node(store_dir.path()).await;
            for node in [&first, &second] {
                assert_eq!(
                    node.issuer
                        .check_agent_dids()
                        .await
                        .unlisted,
                    3,
                    "each node must see the DIDs to repair"
                );
            }

            crate::server::mode::in_test_mode(ServerMode::Active, async {
                tokio::join!(
                    super::super::repair_agent_dids_within(&first.issuer, std::time::Duration::from_secs(5)),
                    super::super::repair_agent_dids_within(&second.issuer, std::time::Duration::from_secs(5))
                )
            })
            .await;

            for did in &dids {
                assert_eq!(log_lines(&first, did).await, 2, "{did}");
            }
        }
    }

    /// A gateway whose DID document already lists the signing key, with an index that holds its
    /// whole log, neither waits for the gateway DID lock nor writes anything.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn repaired_gateway_with_a_current_index_does_not_wait_for_the_lock() {
        let (issuer, keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        crate::server::mode::in_test_mode(
            crate::server::mode::ServerMode::Active,
            super::repair_and_sync_gateway_did_within(&issuer, &storage, std::time::Duration::from_secs(5)),
        )
        .await;
        let log_before = std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap();
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let index_before = storage
            .load_all_raw(&did)
            .await
            .unwrap();
        assert_eq!(index_before.len(), 2);
        let crate::storage::file_lock::LockOutcome::Acquired(_held) = issuer
            .lock_gateway_did(std::time::Duration::ZERO)
            .await
        else {
            panic!("the lock must be free");
        };

        let started = std::time::Instant::now();
        crate::server::mode::in_test_mode(
            crate::server::mode::ServerMode::Active,
            super::repair_and_sync_gateway_did_within(&issuer, &storage, std::time::Duration::from_secs(5)),
        )
        .await;

        assert!(started.elapsed() < std::time::Duration::from_secs(2), "took {:?}", started.elapsed());
        assert_eq!(std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap(), log_before);
        assert_eq!(
            storage
                .load_all_raw(&did)
                .await
                .unwrap(),
            index_before
        );
    }

    #[cfg(feature = "didwebvh")]
    fn versions(ids: &[&str]) -> Vec<String> {
        ids.iter()
            .map(|id| serde_json::json!({ "versionId": id }).to_string())
            .collect()
    }

    #[cfg(feature = "didwebvh")]
    #[test]
    fn index_comparison_with_the_gateway_did_log() {
        use super::{IndexComparison, compare_index_with_log};

        let log = versions(&["1-a", "2-b"]);
        let lines: Vec<&str> = log
            .iter()
            .map(String::as_str)
            .collect();
        let cases = [
            (versions(&["1-a", "2-b"]), IndexComparison::Current),
            (versions(&["1-a", "2-b", "3-c"]), IndexComparison::Ahead),
            (versions(&["1-a"]), IndexComparison::Behind),
            (Vec::new(), IndexComparison::Behind),
            (versions(&["1-a", "2-b", "2-b"]), IndexComparison::Rebuild),
            (versions(&["1-a", "2-x"]), IndexComparison::Rebuild),
            (vec!["not json".to_string()], IndexComparison::Rebuild),
        ];
        for (indexed, expected) in cases {
            assert_eq!(compare_index_with_log(&indexed, &lines), expected, "index {indexed:?}");
        }
    }

    /// A repaired gateway whose index is ahead of its log read, as a stale read leaves it, does
    /// not wait for the lock either; one whose index holds a version twice does.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn index_ahead_counts_as_current_and_a_duplicated_version_does_not() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        assert!(
            issuer
                .authorize_signing_key()
                .await
                .unwrap()
        );
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");
        let log = std::fs::read_to_string(&log_src).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        let extra = serde_json::json!({ "versionId": "3-later" }).to_string();

        let ahead_dir = tempfile::tempdir().unwrap();
        let ahead = index(ahead_dir.path());
        for line in lines
            .iter()
            .copied()
            .chain([extra.as_str()])
        {
            ahead
                .append_raw(&did, line)
                .await
                .unwrap();
        }
        let duplicated_dir = tempfile::tempdir().unwrap();
        let duplicated = index(duplicated_dir.path());
        for line in lines
            .iter()
            .chain(lines.last())
        {
            duplicated
                .append_raw(&did, line)
                .await
                .unwrap();
        }

        assert!(super::gateway_did_is_current(&issuer, &ahead).await);
        assert!(!super::gateway_did_is_current(&issuer, &duplicated).await);
    }

    /// A node demoted to Standby while it waited for the gateway DID lock writes neither the
    /// gateway DID log nor the resolver index once it takes the lock.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn node_demoted_while_waiting_for_the_lock_writes_nothing() {
        let (issuer, keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let log_before = std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        let crate::storage::file_lock::LockOutcome::Acquired(held) = issuer
            .lock_gateway_did(std::time::Duration::ZERO)
            .await
        else {
            panic!("the lock must be free");
        };

        crate::server::mode::in_test_mode(crate::server::mode::ServerMode::Active, async {
            let demote = async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                crate::server::mode::set_server_mode(crate::server::mode::ServerMode::Standby);
                drop(held);
            };
            tokio::join!(
                super::repair_and_sync_gateway_did_within(&issuer, &storage, std::time::Duration::from_secs(5)),
                demote
            );
        })
        .await;

        assert_eq!(std::fs::read_to_string(keys.path().join("did.jsonl")).unwrap(), log_before);
        assert!(
            storage
                .load_all(&did)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// An index that holds a version twice, as two nodes writing it at once can leave it, is
    /// rebuilt from the gateway DID log.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn resolver_index_with_a_duplicated_version_is_rebuilt_from_the_gateway_did_log() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");
        let first = std::fs::read_to_string(&log_src).unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        for _ in 0..2 {
            storage
                .append_raw(&did, first.trim())
                .await
                .unwrap();
        }
        assert!(
            issuer
                .authorize_signing_key()
                .await
                .unwrap()
        );
        assert_eq!(
            std::fs::read_to_string(&log_src)
                .unwrap()
                .lines()
                .count(),
            2
        );

        super::sync_gateway_did_log(&storage, &did, &log_src).await;

        let log_lines: Vec<String> = std::fs::read_to_string(&log_src)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            storage
                .load_all_raw(&did)
                .await
                .unwrap(),
            log_lines
        );
        assert_eq!(
            indexed_assertion_method(&storage, &did).await,
            vec![format!("{did}#key-1"), format!("{did}#key-2")]
        );
    }

    /// An index that holds the latest version twice, as two nodes syncing it unlocked can leave
    /// it, is rebuilt from the gateway DID log rather than kept as ahead of it.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn resolver_index_with_the_latest_version_twice_is_rebuilt_from_the_gateway_did_log() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        assert!(
            issuer
                .authorize_signing_key()
                .await
                .unwrap()
        );
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");
        let log_lines: Vec<String> = std::fs::read_to_string(&log_src)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        for line in log_lines
            .iter()
            .chain(log_lines.last())
        {
            storage
                .append_raw(&did, line)
                .await
                .unwrap();
        }

        super::sync_gateway_did_log(&storage, &did, &log_src).await;

        assert_eq!(
            storage
                .load_all_raw(&did)
                .await
                .unwrap(),
            log_lines
        );
    }

    /// An index whose versions differ from the gateway DID log is rebuilt from the log rather
    /// than extended with versions that do not follow its own.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn resolver_index_that_differs_from_the_gateway_did_log_is_rebuilt_from_it() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let (other, _other_keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        assert!(
            issuer
                .authorize_signing_key()
                .await
                .unwrap()
        );
        let other_log = std::fs::read_to_string(
            other
                .get_storage_path()
                .await
                .join("did.jsonl"),
        )
        .unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        storage
            .append_raw(&did, other_log.trim())
            .await
            .unwrap();
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");

        super::sync_gateway_did_log(&storage, &did, &log_src).await;

        let log_lines: Vec<String> = std::fs::read_to_string(&log_src)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(log_lines.len(), 2);
        assert_eq!(
            storage
                .load_all_raw(&did)
                .await
                .unwrap(),
            log_lines
        );
    }

    /// A log read that lags the index, as a stale read on shared storage can while another node
    /// appends a version, leaves the index as it is rather than rolling it back.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn resolver_index_ahead_of_the_gateway_did_log_read_is_left_unchanged() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");
        let first = std::fs::read_to_string(&log_src).unwrap();
        assert!(
            issuer
                .authorize_signing_key()
                .await
                .unwrap()
        );
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        super::sync_gateway_did_log(&storage, &did, &log_src).await;
        let repaired = storage
            .load_all_raw(&did)
            .await
            .unwrap();
        assert_eq!(repaired.len(), 2);
        let stale_dir = tempfile::tempdir().unwrap();
        let stale_log = stale_dir
            .path()
            .join("did.jsonl");
        std::fs::write(&stale_log, &first).unwrap();

        super::sync_gateway_did_log(&storage, &did, &stale_log).await;

        assert_eq!(
            storage
                .load_all_raw(&did)
                .await
                .unwrap(),
            repaired
        );
        assert_eq!(
            indexed_assertion_method(&storage, &did).await,
            vec![format!("{did}#key-1"), format!("{did}#key-2")]
        );
    }

    /// An index that already matches the gateway DID log is left as it is.
    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn resolver_index_that_matches_the_gateway_did_log_is_left_unchanged() {
        let (issuer, _keys) = crate::identity::test_helpers::test_vc_issuer_without_assertion_multikey().await;
        let did = issuer
            .get_issuer_did()
            .await
            .unwrap();
        let log_src = issuer
            .get_storage_path()
            .await
            .join("did.jsonl");
        let index_dir = tempfile::tempdir().unwrap();
        let storage = index(index_dir.path());
        super::sync_gateway_did_log(&storage, &did, &log_src).await;
        let index_file = std::fs::read_dir(index_dir.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let before = std::fs::read_to_string(&index_file).unwrap();

        super::sync_gateway_did_log(&storage, &did, &log_src).await;

        assert_eq!(std::fs::read_to_string(&index_file).unwrap(), before);
        assert_eq!(
            std::fs::read_dir(index_dir.path())
                .unwrap()
                .count(),
            1
        );
    }
}

#[cfg(test)]
mod startup_sweep_tests {
    use super::{remove_abandoned_pending_gateways, remove_lapsed_pauses};
    use crate::gateways::connection_points::ConnectionPointStore;
    use crate::gateways::connection_points::types::{ConnectionPointType, GatewayConnectionPoint};
    use crate::gateways::types::{Gateway, GatewayStatus, GatewayType};
    use crate::gateways::{
        ConnectionRole, ConnectionState, FileSystemConnectionPointStore, FileSystemGatewayStore, GatewayStore,
        PendingConnectionStore, PendingOOBConnection,
    };
    use chrono::{DateTime, Duration, Utc};
    use tempfile::TempDir;

    struct Stores {
        _dir: TempDir,
        gateways: FileSystemGatewayStore,
        points: FileSystemConnectionPointStore,
        pending: PendingConnectionStore,
    }

    async fn stores() -> Stores {
        let dir = TempDir::new().unwrap();
        Stores {
            gateways: FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
            points: FileSystemConnectionPointStore::new(
                dir.path()
                    .join("connection_points"),
            )
            .await
            .unwrap(),
            pending: PendingConnectionStore::new(dir.path().join("pending"))
                .await
                .unwrap(),
            _dir: dir,
        }
    }

    fn gateway(
        id: &str,
        status: GatewayStatus,
        created_at: DateTime<Utc>,
    ) -> Gateway {
        let mut gateway = Gateway::new(
            id.to_string(),
            "Partner".to_string(),
            format!("did:peer:2.temporary-{id}"),
            GatewayType::Remote,
        );
        gateway.id = id.to_string();
        gateway.status = status;
        gateway.created_at = created_at;
        gateway
    }

    fn temporary_point(
        gateway_id: &str,
        expires_at: DateTime<Utc>,
        awaiting: bool,
    ) -> GatewayConnectionPoint {
        let mut point = GatewayConnectionPoint::new(
            gateway_id.to_string(),
            "med-1".to_string(),
            format!("did:peer:2.temporary-{gateway_id}"),
            "temporary".to_string(),
            String::new(),
            String::new(),
            String::new(),
            serde_json::json!({ "pending_gateway_id": gateway_id }),
            None,
            ConnectionPointType::System,
            String::new(),
        );
        point.id = format!("tmp-{gateway_id}");
        point.expires_at = Some(expires_at);
        point.awaiting_mediator_access = awaiting;
        point
    }

    fn pending_for(gateway: &Gateway) -> PendingOOBConnection {
        let now = Utc::now();
        PendingOOBConnection {
            id: format!("tmp-{}", gateway.id),
            invitation_id: "invitation".to_string(),
            our_temporary_did: gateway.did.clone(),
            our_secure_did: "did:peer:2.permanent".to_string(),
            their_temporary_did: "did:peer:2.inviter".to_string(),
            their_secure_did: None,
            their_issuer_did: None,
            mediator_did: "did:web:mediator.example".to_string(),
            connection_point_id: String::new(),
            role: ConnectionRole::Acceptor,
            state: ConnectionState::WaitingForResponse,
            created_at: now,
            expires_at: now + Duration::days(7),
            secure_cp_id: Some("permanent".to_string()),
            temporary_cp_id: Some(format!("tmp-{}", gateway.id)),
            mediator_record_id: None,
        }
    }

    async fn seed(
        stores: &Stores,
        gateway: &Gateway,
        point: &GatewayConnectionPoint,
    ) {
        stores
            .gateways
            .create(gateway)
            .await
            .unwrap();
        stores
            .points
            .create(point)
            .await
            .unwrap();
        stores
            .pending
            .store(pending_for(gateway))
            .await;
    }

    #[tokio::test]
    async fn the_lapsed_pause_sweep_keeps_an_unexpired_pause_and_removes_an_expired_one_with_its_state() {
        let stores = stores().await;
        let now = Utc::now();
        let waiting = gateway("waiting", GatewayStatus::AwaitingMediatorAccess, now - Duration::days(1));
        let lapsed = gateway("lapsed", GatewayStatus::AwaitingMediatorAccess, now - Duration::days(9));
        seed(&stores, &waiting, &temporary_point("waiting", now + Duration::days(2), true)).await;
        seed(&stores, &lapsed, &temporary_point("lapsed", now - Duration::hours(1), true)).await;

        remove_lapsed_pauses(&stores.gateways, &stores.points, &stores.pending, now).await;

        assert!(
            stores
                .gateways
                .get("waiting")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            stores
                .points
                .get("tmp-waiting")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            stores
                .pending
                .get("tmp-waiting")
                .await
                .is_some()
        );
        assert!(
            stores
                .gateways
                .get("lapsed")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            stores
                .points
                .get("tmp-lapsed")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            stores
                .pending
                .get("tmp-lapsed")
                .await
                .is_none()
        );
    }

    /// A connection point store whose reads of a gateway's points always fail.
    struct UnreadablePoints;

    #[async_trait::async_trait]
    impl ConnectionPointStore for UnreadablePoints {
        async fn create(
            &self,
            _: &GatewayConnectionPoint,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn get(
            &self,
            _: &str,
        ) -> anyhow::Result<Option<GatewayConnectionPoint>> {
            anyhow::bail!("disk read failed")
        }

        async fn list_all(&self) -> anyhow::Result<Vec<GatewayConnectionPoint>> {
            anyhow::bail!("disk read failed")
        }

        async fn list_by_gateway(
            &self,
            _: &str,
        ) -> anyhow::Result<Vec<GatewayConnectionPoint>> {
            anyhow::bail!("disk read failed")
        }

        async fn update(
            &self,
            _: &GatewayConnectionPoint,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn update_if_exists(
            &self,
            _: &GatewayConnectionPoint,
        ) -> anyhow::Result<bool> {
            Ok(false)
        }

        async fn delete(
            &self,
            _: &str,
        ) -> anyhow::Result<()> {
            panic!("nothing may be deleted when the points cannot be read")
        }
    }

    #[tokio::test]
    async fn both_sweeps_keep_their_gateways_when_the_connection_points_cannot_be_read() {
        let stores = stores().await;
        let now = Utc::now();
        let paused = gateway("paused", GatewayStatus::AwaitingMediatorAccess, now - Duration::days(9));
        let pending = gateway("pending", GatewayStatus::Pending, now - Duration::days(9));
        seed(&stores, &paused, &temporary_point("paused", now - Duration::hours(1), true)).await;
        seed(&stores, &pending, &temporary_point("pending", now - Duration::hours(1), false)).await;

        remove_lapsed_pauses(&stores.gateways, &UnreadablePoints, &stores.pending, now).await;
        remove_abandoned_pending_gateways(&stores.gateways, &UnreadablePoints, &stores.pending, 1, now, now).await;

        for id in ["paused", "pending"] {
            assert!(
                stores
                    .gateways
                    .get(id)
                    .await
                    .unwrap()
                    .is_some(),
                "{id} is kept"
            );
            assert!(
                stores
                    .pending
                    .get(&format!("tmp-{id}"))
                    .await
                    .is_some(),
                "{id}'s pairing is kept"
            );
        }
    }

    #[tokio::test]
    async fn a_pause_whose_temporary_point_cannot_be_read_is_kept() {
        let stores = stores().await;
        let now = Utc::now();
        let paused = gateway("paused", GatewayStatus::AwaitingMediatorAccess, now - Duration::days(9));
        stores
            .gateways
            .create(&paused)
            .await
            .unwrap();
        stores
            .pending
            .store(pending_for(&paused))
            .await;
        // Its temporary point is stored, but cannot be read (as one that cannot be decrypted).
        tokio::fs::write(
            stores
                ._dir
                .path()
                .join("connection_points")
                .join("tmp-paused.json"),
            b"not json",
        )
        .await
        .unwrap();

        remove_lapsed_pauses(&stores.gateways, &stores.points, &stores.pending, now).await;

        assert!(
            stores
                .gateways
                .get("paused")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            stores
                .pending
                .get("tmp-paused")
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn an_expired_pause_whose_temporary_point_is_gone_loses_its_pending_pairing_too() {
        let stores = stores().await;
        let now = Utc::now();
        let lapsed = gateway("lapsed", GatewayStatus::AwaitingMediatorAccess, now - Duration::days(9));
        stores
            .gateways
            .create(&lapsed)
            .await
            .unwrap();
        let mut pairing = pending_for(&lapsed);
        pairing.our_temporary_did = "did:peer:2.acceptor-temporary".to_string();
        pairing.their_temporary_did = lapsed.did.clone();
        stores
            .pending
            .store(pairing)
            .await;

        remove_lapsed_pauses(&stores.gateways, &stores.points, &stores.pending, now).await;

        assert!(
            stores
                .gateways
                .get("lapsed")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            stores
                .pending
                .get("tmp-lapsed")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_lapsed_pause_sweep_keeps_the_user_connection_points_of_the_gateway() {
        let stores = stores().await;
        let now = Utc::now();
        let lapsed = gateway("lapsed", GatewayStatus::AwaitingMediatorAccess, now - Duration::days(9));
        seed(&stores, &lapsed, &temporary_point("lapsed", now - Duration::hours(1), true)).await;
        let mut user_point = temporary_point("lapsed", now + Duration::days(30), false);
        user_point.id = "user-invitation".to_string();
        user_point.cp_type = ConnectionPointType::User;
        stores
            .points
            .create(&user_point)
            .await
            .unwrap();

        remove_lapsed_pauses(&stores.gateways, &stores.points, &stores.pending, now).await;

        assert!(
            stores
                .points
                .get("tmp-lapsed")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            stores
                .points
                .get("user-invitation")
                .await
                .unwrap()
                .is_some(),
            "a User point is kept"
        );
    }

    #[tokio::test]
    async fn a_pending_acceptance_that_recorded_no_expiry_waits_for_the_configured_lifetime() {
        let stores = stores().await;
        let started_at = Utc::now();
        let before = started_at - Duration::hours(1);
        let unrecorded = |gateway_id: &str, created_at: DateTime<Utc>| {
            let mut point = temporary_point(gateway_id, started_at, false);
            point.expires_at = None;
            point.created_at = created_at;
            point
        };
        let waiting = gateway("waiting", GatewayStatus::Pending, before);
        let lapsed = gateway("lapsed", GatewayStatus::Pending, before);
        seed(&stores, &waiting, &unrecorded("waiting", started_at - Duration::minutes(30))).await;
        seed(&stores, &lapsed, &unrecorded("lapsed", started_at - Duration::hours(2))).await;

        remove_abandoned_pending_gateways(&stores.gateways, &stores.points, &stores.pending, 1, started_at, started_at)
            .await;

        assert!(
            stores
                .gateways
                .get("waiting")
                .await
                .unwrap()
                .is_some(),
            "an acceptance created 30 minutes ago keeps waiting for its 1-hour lifetime"
        );
        assert!(
            stores
                .pending
                .get("tmp-waiting")
                .await
                .is_some()
        );
        assert!(
            stores
                .gateways
                .get("lapsed")
                .await
                .unwrap()
                .is_none(),
            "an acceptance older than its lifetime is removed"
        );
        assert!(
            stores
                .pending
                .get("tmp-lapsed")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn only_the_temporary_point_keeps_a_pending_acceptance_waiting() {
        let stores = stores().await;
        let started_at = Utc::now();
        let stuck = gateway("stuck", GatewayStatus::Pending, started_at - Duration::hours(1));
        let mut permanent = temporary_point("stuck", started_at, false);
        permanent.id = "permanent-stuck".to_string();
        permanent.expires_at = None;
        permanent.oob_message = serde_json::json!({});
        permanent.created_at = started_at - Duration::minutes(5);
        seed(&stores, &stuck, &permanent).await;

        remove_abandoned_pending_gateways(&stores.gateways, &stores.points, &stores.pending, 1, started_at, started_at)
            .await;

        assert!(
            stores
                .gateways
                .get("stuck")
                .await
                .unwrap()
                .is_none(),
            "a pending gateway whose temporary point is gone is removed, whatever its other points"
        );
    }

    #[tokio::test]
    async fn a_pending_acceptance_inside_its_invitation_lifetime_survives_a_restart() {
        let stores = stores().await;
        let started_at = Utc::now();
        let before = started_at - Duration::hours(3);
        let waiting = gateway("waiting", GatewayStatus::Pending, before);
        let abandoned = gateway("abandoned", GatewayStatus::Pending, before);
        seed(&stores, &waiting, &temporary_point("waiting", started_at + Duration::days(3), false)).await;
        seed(&stores, &abandoned, &temporary_point("abandoned", started_at - Duration::minutes(5), false)).await;

        remove_abandoned_pending_gateways(&stores.gateways, &stores.points, &stores.pending, 1, started_at, started_at)
            .await;

        assert!(
            stores
                .gateways
                .get("waiting")
                .await
                .unwrap()
                .is_some(),
            "an unexpired acceptance keeps waiting"
        );
        assert!(
            stores
                .pending
                .get("tmp-waiting")
                .await
                .is_some()
        );
        assert!(
            stores
                .gateways
                .get("abandoned")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            stores
                .pending
                .get("tmp-abandoned")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_startup_pass_starts_only_points_still_stored_and_not_paused() {
        let stores = stores().await;
        let listed = temporary_point("gw-listed", Utc::now() + Duration::days(1), false);
        stores
            .points
            .create(&listed)
            .await
            .unwrap();
        assert_eq!(
            super::listenable_point(&stores.points, &listed)
                .await
                .map(|point| point.id),
            Some(listed.id.clone())
        );

        let mut paused = listed.clone();
        paused.awaiting_mediator_access = true;
        stores
            .points
            .update(&paused)
            .await
            .unwrap();
        assert!(
            super::listenable_point(&stores.points, &listed)
                .await
                .is_none(),
            "a point paused since it was listed gets no listener"
        );

        stores
            .points
            .delete(&listed.id)
            .await
            .unwrap();
        assert!(
            super::listenable_point(&stores.points, &listed)
                .await
                .is_none(),
            "a point deleted since it was listed, such as a finished pairing's temporary point, gets no listener"
        );
    }

    #[tokio::test]
    async fn the_startup_pass_starts_a_point_it_cannot_re_read_as_listed() {
        let listed = temporary_point("gw-unreadable", Utc::now() + Duration::days(1), false);
        assert_eq!(
            super::listenable_point(&UnreadablePoints, &listed)
                .await
                .map(|point| point.id),
            Some(listed.id.clone())
        );
    }
}
