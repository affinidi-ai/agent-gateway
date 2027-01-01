use axum::{
    Extension, Json,
    extract::{Path, Query},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::{debug, error, info, warn};

use crate::mediators::handlers::mediator_allowed;
use crate::mediators::utils::fetch_mediator_did_from_url;
use crate::mediators::utils::{apply_inbound_acl, set_acl_to_allow_everything_and_more_retrying};
use crate::messages::MessageType;

use super::GatewayStore;
use super::connection_points::ConnectionPointStore;
use super::connection_points::ws_listener::{ConnectionPointListenerManager, ListenerInfo};
use super::role_scope::{GatewayRoleScope, scoped_role};
use super::surface_cache::GatewaySurfaceCache;
use super::types::{ExposureMode, Gateway, GatewayRole, GatewayStatus, GatewayType};
use crate::auth::storage::PasskeyStorage;
use crate::auth::types::UserRole;
use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::rbac::{Feature, RbacConfig};
use crate::surfaces::AgentSurfaceStore;
use crate::tenancy::{
    PatTenantContext, ResourceKind, can_access, can_mutate, can_reference, scope_allows_resource, tenant_for_create,
};

/// Request body for creating a gateway
#[derive(Debug, Deserialize)]
pub struct CreateGatewayRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub name: String,
    pub description: String,
    pub did: String,
}

fn tenant_context(context: &Option<Extension<PatTenantContext>>) -> Option<&PatTenantContext> {
    context
        .as_ref()
        .map(|Extension(context)| context)
}

fn resource_scope(scope: &Option<Extension<PatResourceScope>>) -> Option<&PatResourceScope> {
    scope
        .as_ref()
        .map(|Extension(scope)| scope)
}

pub(crate) fn gateway_allowed(
    gateway: &Gateway,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_access(gateway.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(resource_scope(scope), tenant_context(context), ResourceKind::Gateways, &gateway.id)
}

/// May this caller change or delete the gateway record? A tenant token may read
/// an appliance-wide gateway but change only its own tenant's, so it cannot, for
/// example, widen an appliance peer's exposure.
pub(crate) fn gateway_writable(
    gateway: &Gateway,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_mutate(gateway.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(resource_scope(scope), tenant_context(context), ResourceKind::Gateways, &gateway.id)
}

/// Request body for updating a gateway. The attested `issuer_did` is
/// established by the gateway and cannot be set here; operator-trusted issuers
/// have their own endpoints.
#[derive(Debug, Deserialize)]
pub struct UpdateGatewayRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub status: Option<GatewayStatus>,
}

/// Request body for trusting an issuer DID on a remote gateway connection.
#[derive(Debug, Deserialize)]
pub struct TrustedIssuerRequest {
    pub issuer_did: String,
}

/// Request body for updating a remote gateway's exposure. Without
/// `exposure_mode`, a non-empty list selects `list` and an empty one `none`.
#[derive(Debug, Deserialize)]
pub struct UpdateExposedChannelsRequest {
    #[serde(default)]
    pub exposure_mode: Option<ExposureMode>,
    #[serde(default)]
    pub exposed_channels: Vec<String>,
}

impl UpdateExposedChannelsRequest {
    fn mode(&self) -> ExposureMode {
        self.exposure_mode.unwrap_or(
            if self
                .exposed_channels
                .is_empty()
            {
                ExposureMode::None
            } else {
                ExposureMode::List
            },
        )
    }
}

fn authorize_gateway_delete(
    caller_role: &UserRole,
    gateway: &Gateway,
    rbac_config: &RbacConfig,
) -> Result<(), (StatusCode, String)> {
    if gateway.gateway_type == GatewayType::SelfGateway {
        return Err((StatusCode::FORBIDDEN, "Cannot delete self gateway".to_string()));
    }

    let feature = match gateway.role {
        GatewayRole::Peer => Feature::GatewaysDelete,
        GatewayRole::Payment => Feature::PaymentGatewaysDelete,
    };
    if !rbac_config.has_permission(caller_role, &feature) {
        return Err((StatusCode::FORBIDDEN, "Insufficient permissions".to_string()));
    }

    Ok(())
}

/// `409` while surfaces take payments through `gateway` or it holds unsettled payments, and `503`
/// for a payment gateway while the payments ledger is not available.
async fn refuse_removal_in_use(
    surface_store: Option<&Arc<crate::surfaces::FileSystemAgentSurfaceStore>>,
    gateway: &Gateway,
) -> Result<(), (StatusCode, String)> {
    match super::usage::gateway_usage(surface_store, &gateway.id)
        .await?
        .removal_refusal(gateway)
    {
        Some(refusal) => Err(refusal),
        None => Ok(()),
    }
}

/// Derive the effective status of a remote gateway from its connection points'
/// persisted runtime health (proposal section F — status precedence).
///
/// Precedence: explicit workflow / manual states (AwaitingMediatorAccess,
/// AwaitingApproval, Disabled, Pending) are preserved as-is; otherwise a live listener or a `Connected`
/// connection point means Active, any connection point with recorded-but-
/// unhealthy runtime means Failed, and no runtime information yet means Pending. A stored Failed
/// with no connection points (a pairing its inviter refused) has nothing to derive from and stays
/// Failed.
fn effective_remote_gateway_status(
    current: GatewayStatus,
    has_active_listener: bool,
    connection_points: &[crate::gateways::connection_points::types::GatewayConnectionPoint],
) -> GatewayStatus {
    // Preserve explicit workflow / manual states.
    if matches!(
        current,
        GatewayStatus::AwaitingMediatorAccess
            | GatewayStatus::AwaitingApproval
            | GatewayStatus::Disabled
            | GatewayStatus::Pending
    ) {
        return current;
    }

    if has_active_listener {
        return GatewayStatus::Active;
    }
    if current == GatewayStatus::Failed && connection_points.is_empty() {
        return GatewayStatus::Failed;
    }

    // No live listener (broken, or this Standby node holds none): fall
    // back to the persisted connection-point runtime health.
    let mut any_connected = false;
    let mut any_runtime = false;
    for cp in connection_points {
        if let Some(runtime) = &cp.runtime_status {
            any_runtime = true;
            if matches!(runtime.status, crate::gateways::ConnectionStatus::Connected) {
                any_connected = true;
                break;
            }
        }
    }

    if any_connected {
        GatewayStatus::Active
    } else if any_runtime {
        GatewayStatus::Failed
    } else {
        GatewayStatus::Pending
    }
}

/// Pick a representative runtime status for a gateway from its connection
/// points, so the list view can show *why* a gateway is failed even though the
/// underlying OOB/system connection points are hidden from the CP list. Prefers
/// a `Connected` connection point; otherwise the first unhealthy one.
fn representative_runtime_status(
    connection_points: &[crate::gateways::connection_points::types::GatewayConnectionPoint]
) -> Option<crate::comm::connection_health::ConnectionRuntimeStatus> {
    let mut fallback = None;
    for cp in connection_points {
        if let Some(runtime) = &cp.runtime_status {
            if matches!(runtime.status, crate::gateways::ConnectionStatus::Connected) {
                return Some(runtime.clone());
            }
            if fallback.is_none() {
                fallback = Some(runtime.clone());
            }
        }
    }
    fallback
}

/// The latest time any of a gateway's connection points heard from the peer,
/// from the listeners' `peer_last_seen` keyed by connection point id.
fn latest_peer_seen(
    connection_points: &[crate::gateways::connection_points::types::GatewayConnectionPoint],
    peer_last_seen: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    connection_points
        .iter()
        .filter_map(|cp| {
            peer_last_seen
                .get(&cp.id)
                .copied()
        })
        .max()
}

/// A gateway plus its derived connection health for the list view.
///
/// `runtime_status` is derived from the gateway's connection points (including
/// the hidden OOB/system ones) and is not persisted on the gateway record.
#[derive(Debug, Serialize)]
pub struct GatewayListItem {
    #[serde(flatten)]
    pub gateway: Gateway,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_status: Option<crate::comm::connection_health::ConnectionRuntimeStatus>,
    /// When a running listener of this gateway last heard from the peer
    /// gateway. Not persisted: `None` until it has since this process started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The DIDComm envelope the peer gateway last used, and any downgrade from post-quantum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_envelope: Option<crate::gateways::peer_envelope::PeerEnvelope>,
    /// Whether this gateway's DIDComm identities on the connection publish ML-KEM-1024.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub didcomm_key_agreement: Option<crate::gateways::connection_points::key_agreement_upgrade::KeyAgreementPosture>,
}

/// The key agreement posture of a remote gateway's connection points, when their keys folder is
/// known.
async fn didcomm_key_agreement_of(
    gateway: &Gateway,
    connection_points: &[crate::gateways::connection_points::types::GatewayConnectionPoint],
    bootstrap_config: &Option<Extension<Arc<crate::config::BootstrapConfig>>>,
) -> Option<crate::gateways::connection_points::key_agreement_upgrade::KeyAgreementPosture> {
    use crate::gateways::connection_points::key_agreement_upgrade::{gateway_posture, posture};

    if gateway.gateway_type == GatewayType::SelfGateway {
        return None;
    }
    let Extension(config) = bootstrap_config.as_ref()?;
    let storage_path = std::path::PathBuf::from(
        &config
            .storage_paths
            .connection_points,
    );
    let mut postures = Vec::with_capacity(connection_points.len());
    for point in connection_points {
        postures.push(posture(point, &storage_path).await);
    }
    gateway_posture(postures)
}

/// The envelope record of a remote gateway's peer: the most recently updated one of the peer
/// DIDs recorded on its connection points and on the gateway, toward each connection point's DID.
async fn peer_envelope_of(
    gateway: &Gateway,
    connection_points: &[crate::gateways::connection_points::types::GatewayConnectionPoint],
) -> Option<crate::gateways::peer_envelope::PeerEnvelope> {
    peer_envelope_in(crate::gateways::peer_envelope::global().as_deref()?, gateway, connection_points)
}

/// [`peer_envelope_of`] read from `store`.
fn peer_envelope_in(
    store: &crate::gateways::peer_envelope::PeerEnvelopeStore,
    gateway: &Gateway,
    connection_points: &[crate::gateways::connection_points::types::GatewayConnectionPoint],
) -> Option<crate::gateways::peer_envelope::PeerEnvelope> {
    if gateway.gateway_type == GatewayType::SelfGateway {
        return None;
    }
    let gateway_did = Some(gateway.did.as_str()).filter(|did| !did.is_empty());
    let mut latest: Option<crate::gateways::peer_envelope::PeerEnvelope> = None;
    for connection_point in connection_points {
        let peer_dids = crate::gateways::connection_points::ws_listener::recorded_peer_did(connection_point)
            .into_iter()
            .chain(gateway_did);
        for did in peer_dids {
            if let Some(record) = store.get(did, &connection_point.connection_point_did)
                && latest
                    .as_ref()
                    .is_none_or(|seen| record.updated_at > seen.updated_at)
            {
                latest = Some(record);
            }
        }
    }
    latest
}

/// List all gateways
pub async fn list_gateways<S: GatewayStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<crate::gateways::ConnectionPointListenerManager>>>,
    Extension(cp_store): Extension<Option<Arc<crate::gateways::FileSystemConnectionPointStore>>>,
    bootstrap_config: Option<Extension<Arc<crate::config::BootstrapConfig>>>,
    role_scope: Option<Extension<GatewayRoleScope>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<GatewayListItem>>, (StatusCode, String)> {
    let role = scoped_role(&role_scope);
    let mut gateways = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list gateways: {}", e)))?;
    gateways.retain(|gateway| gateway.role == role && gateway_allowed(gateway, &context, &scope));

    // Group connection points by gateway once (avoids a per-gateway scan).
    let cps_by_gateway: std::collections::HashMap<String, Vec<_>> = match cp_store.as_ref() {
        Some(store) => {
            let mut map: std::collections::HashMap<String, Vec<_>> = std::collections::HashMap::new();
            for cp in store
                .list_all()
                .await
                .unwrap_or_default()
            {
                map.entry(cp.gateway_id.clone())
                    .or_default()
                    .push(cp);
            }
            map
        }
        None => std::collections::HashMap::new(),
    };

    // Only derive status when the listener infrastructure is present (preserves
    // prior behavior when it is not). Runtime status is attached whenever
    // connection-point health is available.
    let active_listeners = match listener_manager.as_ref() {
        Some(manager) => Some(
            manager
                .get_active_listeners()
                .await,
        ),
        None => None,
    };
    let peer_last_seen = match listener_manager.as_ref() {
        Some(manager) => manager.peer_last_seen().await,
        None => std::collections::HashMap::new(),
    };

    let mut items: Vec<GatewayListItem> = gateways
        .into_iter()
        .map(|mut gateway| {
            if gateway.gateway_type == GatewayType::SelfGateway {
                return GatewayListItem {
                    gateway,
                    runtime_status: None,
                    peer_last_seen_at: None,
                    peer_envelope: None,
                    didcomm_key_agreement: None,
                };
            }

            let cps = cps_by_gateway
                .get(&gateway.id)
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let runtime_status = representative_runtime_status(cps);

            if let Some(listeners) = active_listeners.as_ref() {
                let has_listener = listeners
                    .iter()
                    .any(|listener| listener.gateway_id == gateway.id);
                gateway.status = effective_remote_gateway_status(gateway.status.clone(), has_listener, cps);
            }

            GatewayListItem {
                gateway,
                runtime_status,
                peer_last_seen_at: latest_peer_seen(cps, &peer_last_seen),
                peer_envelope: None,
                didcomm_key_agreement: None,
            }
        })
        .collect();
    for item in &mut items {
        let cps = cps_by_gateway
            .get(&item.gateway.id)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        item.peer_envelope = peer_envelope_of(&item.gateway, cps).await;
        item.didcomm_key_agreement = didcomm_key_agreement_of(&item.gateway, cps, &bootstrap_config).await;
    }

    Ok(Json(items))
}

/// Get a gateway by ID
pub async fn get_gateway<S: GatewayStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<crate::gateways::ConnectionPointListenerManager>>>,
    Extension(cp_store): Extension<Option<Arc<crate::gateways::FileSystemConnectionPointStore>>>,
    bootstrap_config: Option<Extension<Arc<crate::config::BootstrapConfig>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<GatewayListItem>, (StatusCode, String)> {
    let mut gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }

    crate::integrations::trigger_gateway_accessed(&gateway);

    // Derive runtime health from the gateway's connection points (including the
    // hidden OOB/system ones), mirroring the list endpoint.
    let mut runtime_status = None;
    let mut peer_envelope = None;
    let mut didcomm_key_agreement = None;
    if gateway.gateway_type != GatewayType::SelfGateway {
        let cps = match cp_store.as_ref() {
            Some(store) => store
                .list_by_gateway(&id)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        runtime_status = representative_runtime_status(&cps);
        if let Some(manager) = listener_manager.as_ref() {
            let has_listener = manager
                .get_active_listeners()
                .await
                .iter()
                .any(|listener| listener.gateway_id == gateway.id);
            gateway.status = effective_remote_gateway_status(gateway.status.clone(), has_listener, &cps);
        }
        peer_envelope = peer_envelope_of(&gateway, &cps).await;
        didcomm_key_agreement = didcomm_key_agreement_of(&gateway, &cps, &bootstrap_config).await;
    }

    Ok(Json(GatewayListItem {
        gateway,
        runtime_status,
        peer_last_seen_at: None,
        peer_envelope,
        didcomm_key_agreement,
    }))
}

/// Create a new gateway
pub async fn create_gateway<S: GatewayStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut req): Json<CreateGatewayRequest>,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    req.tenant_id = tenant_for_create(req.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| (StatusCode::FORBIDDEN, message.to_string()))?;
    crate::config::enforce_add("connections.gateways")
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e.message()))?;
    let mut gateway = Gateway::new(req.name, req.description, req.did, GatewayType::Remote);
    gateway.tenant_id = req.tenant_id;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".into()));
    }

    store
        .create(&gateway)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to store gateway: {}", e)))?;

    crate::integrations::trigger_gateway_created(&gateway);

    Ok(Json(gateway))
}

/// Update a gateway
pub async fn update_gateway<S: GatewayStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(surface_store): Extension<Option<Arc<crate::surfaces::FileSystemAgentSurfaceStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<UpdateGatewayRequest>,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    let mut gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    if !gateway_writable(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".into()));
    }

    // Clone old gateway state for integration trigger
    let old_gateway = gateway.clone();

    if let Some(name) = req.name {
        gateway.name = name;
    }
    if let Some(description) = req.description {
        gateway.description = description;
    }
    // DID cannot be changed after creation - ignore req.did
    if let Some(status) = req.status {
        // Only the pairing flow pauses or unpauses a gateway: the startup sweep removes a
        // paused one with no paused point, and Continue finishes a `pending` one with a
        // paused point without sending its connection-setup.
        let pausing = status == GatewayStatus::AwaitingMediatorAccess;
        if pausing != (gateway.status == GatewayStatus::AwaitingMediatorAccess) {
            return Err((
                StatusCode::BAD_REQUEST,
                "awaiting-mediator-access is set and cleared by the pairing flow only".to_string(),
            ));
        }
        if status == GatewayStatus::Disabled && gateway.status != GatewayStatus::Disabled {
            refuse_removal_in_use(surface_store.as_ref(), &gateway).await?;
        }
        gateway.status = status;
    }
    gateway.updated_at = chrono::Utc::now();

    store
        .update(&gateway)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update gateway: {}", e)))?;

    crate::integrations::trigger_gateway_updated(&old_gateway, &gateway);

    Ok(Json(gateway))
}

/// Update exposed channels for a gateway
pub async fn update_gateway_exposed_surfaces<S: GatewayStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(surface_store): Extension<Option<Arc<crate::surfaces::FileSystemAgentSurfaceStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<UpdateExposedChannelsRequest>,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    let mut gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    if !gateway_writable(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".into()));
    }
    if gateway.gateway_type != GatewayType::Remote {
        return Err((StatusCode::BAD_REQUEST, "Exposure applies only to remote gateways".to_string()));
    }
    let mode = req.mode();
    let exposed_channels = if mode == ExposureMode::List {
        req.exposed_channels
    } else {
        Vec::new()
    };

    if !exposed_channels.is_empty() {
        let surface_store = surface_store
            .as_ref()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Surface store not configured".to_string()))?;
        for surface_id in &exposed_channels {
            let surface = surface_store
                .get(surface_id)
                .await
                .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "Surface reference is not accessible".to_string()))?;
            if !can_reference(gateway.tenant_id.as_deref(), surface.tenant_id.as_deref())
                || !scope_allows_resource(
                    resource_scope(&scope),
                    tenant_context(&context),
                    ResourceKind::Surfaces,
                    &surface.surface_id,
                )
            {
                return Err((StatusCode::BAD_REQUEST, "Surface reference is not accessible".to_string()));
            }
        }
    }

    gateway.exposure_mode = Some(mode);
    gateway.exposed_channels = exposed_channels;
    gateway.updated_at = chrono::Utc::now();

    store
        .update(&gateway)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update gateway: {}", e)))?;

    Ok(Json(gateway))
}

/// Request body for updating a gateway's OPA policy
#[derive(Debug, Deserialize)]
pub struct UpdateGatewayPolicyRequest {
    pub opa_policy_config: Option<crate::gateways::types::GatewayOpaPolicyConfig>,
}

/// Response for gateway policy operations
#[derive(Debug, Serialize)]
pub struct GatewayPolicyResponse {
    pub opa_policy_config: Option<crate::gateways::types::GatewayOpaPolicyConfig>,
}

/// Get the OPA policy for a gateway
pub async fn get_gateway_policy<S: GatewayStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<GatewayPolicyResponse>, (StatusCode, String)> {
    let gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }

    Ok(Json(GatewayPolicyResponse {
        opa_policy_config: gateway.opa_policy_config,
    }))
}

/// A referenced definition the Rego guard refuses (stored before the guard existed) cannot be
/// assigned: the manager would drop it, and the gateway would deny every request.
fn refuse_over_limit_definition(
    definition: &crate::policies::policy_definitions::PolicyDefinition
) -> Result<(), (StatusCode, String)> {
    crate::policies::policy_definitions::check_rego_complexity(&definition.policy).map_err(|reason| {
        (
            StatusCode::BAD_REQUEST,
            format!("Policy {} is refused: {}; shorten or simplify it first", definition.id, reason),
        )
    })
}

/// Update the OPA policy for a gateway
pub async fn update_gateway_policy<S: GatewayStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_policy_manager): Extension<Option<Arc<crate::policies::GatewayPolicyManager>>>,
    Extension(policy_definition_store): Extension<Option<Arc<crate::policies::FileSystemPolicyDefinitionStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<UpdateGatewayPolicyRequest>,
) -> Result<Json<GatewayPolicyResponse>, (StatusCode, String)> {
    let mut gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    if !gateway_writable(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".into()));
    }

    // If a policy_definition_id is provided, resolve the latest policy text from the
    // definition store — the backend is the single source of truth, not the frontend.
    let mut resolved_config = req.opa_policy_config;
    if let Some(ref mut policy_config) = resolved_config
        && policy_config.enabled
        && let Some(ref def_id) = policy_config.policy_definition_id
        && !def_id.is_empty()
    {
        // Reference-only: the definition is the single source of truth. Verify it
        // exists and clear any inline copy so editing the definition later takes
        // effect on this gateway (via the recompile fan-out) without re-saving here.
        match &policy_definition_store {
            Some(def_store) => {
                let definition = def_store
                    .get(def_id)
                    .await
                    .ok_or_else(|| (StatusCode::BAD_REQUEST, "Policy definition is not accessible".to_string()))?;
                if !can_reference(
                    gateway.tenant_id.as_deref(),
                    definition
                        .tenant_id
                        .as_deref(),
                ) || !scope_allows_resource(
                    resource_scope(&scope),
                    tenant_context(&context),
                    ResourceKind::PolicyDefinitions,
                    &definition.id,
                ) {
                    return Err((StatusCode::BAD_REQUEST, "Policy definition is not accessible".to_string()));
                }
                refuse_over_limit_definition(&definition)?;
                policy_config.policy = String::new();
            }
            None => {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, "Policy definition store not configured".to_string()));
            }
        }
    }

    // Validate any additional deny-overrides members (reference-only): each must
    // resolve to an existing definition. Clear the inline copy when the set is
    // defined by reference so a later definition edit fans out to this gateway.
    if let Some(ref mut policy_config) = resolved_config
        && policy_config.enabled
        && !policy_config
            .policy_definition_ids
            .is_empty()
    {
        match &policy_definition_store {
            Some(def_store) => {
                for def_id in &policy_config.policy_definition_ids {
                    if def_id.is_empty() {
                        continue;
                    }
                    let definition = def_store
                        .get(def_id)
                        .await
                        .ok_or_else(|| (StatusCode::BAD_REQUEST, "Policy definition is not accessible".to_string()))?;
                    if !can_reference(
                        gateway.tenant_id.as_deref(),
                        definition
                            .tenant_id
                            .as_deref(),
                    ) || !scope_allows_resource(
                        resource_scope(&scope),
                        tenant_context(&context),
                        ResourceKind::PolicyDefinitions,
                        &definition.id,
                    ) {
                        return Err((StatusCode::BAD_REQUEST, "Policy definition is not accessible".to_string()));
                    }
                    refuse_over_limit_definition(&definition)?;
                }
                policy_config.policy = String::new();
            }
            None => {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, "Policy definition store not configured".to_string()));
            }
        }
    }

    // Validate the policy syntax if provided and non-empty
    if let Some(ref policy_config) = resolved_config
        && policy_config.enabled
        && !policy_config
            .policy
            .trim()
            .is_empty()
    {
        // Reject a Rego package that doesn't match the gateway scope. Otherwise
        // the fixed `data.gateway.policy.allow` query never resolves and every
        // request fails closed at runtime. Surface policies get this check when
        // their definition is saved; gateway inline policies are validated here.
        if let Err(e) = crate::policies::policy_definitions::validate_scope_text(
            &policy_config.policy,
            &crate::policies::policy_definitions::PolicyType::Gateway,
        ) {
            return Err((StatusCode::BAD_REQUEST, e));
        }

        let test_engine = crate::policies::OpaEngine::new();
        if let Err(e) = test_engine.load_policy("validation_test", &policy_config.policy) {
            return Err((StatusCode::BAD_REQUEST, format!("Invalid Rego policy: {}", e)));
        }
    }

    gateway.opa_policy_config = resolved_config;
    gateway.updated_at = chrono::Utc::now();

    store
        .update(&gateway)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update gateway: {}", e)))?;

    // Update the gateway policy manager with new policy
    if let Some(ref manager) = gateway_policy_manager
        && let Err(e) = manager
            .update_gateway_policy(&gateway)
            .await
    {
        warn!("Failed to update gateway policy engine: {}", e);
    }

    info!(gateway_id = %id, "Gateway OPA policy updated");

    Ok(Json(GatewayPolicyResponse {
        opa_policy_config: gateway.opa_policy_config,
    }))
}

/// Delete a gateway
pub async fn delete_gateway<S: GatewayStore, P: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(connection_point_store): Extension<std::sync::Arc<P>>,
    Extension(listener_manager): Extension<std::sync::Arc<ConnectionPointListenerManager>>,
    Extension(pending_store): Extension<Arc<crate::gateways::PendingConnectionStore>>,
    Extension(caller_user_id): Extension<String>,
    Extension(user_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    Extension(surface_store): Extension<Option<Arc<crate::surfaces::FileSystemAgentSurfaceStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Waits for a Continue of this gateway, so that Continue cannot store it again
    // after it is deleted.
    let _continuing = crate::gateways::mediator_access::lock(&id).await;
    let gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    if !gateway_writable(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".into()));
    }

    let caller = user_storage
        .load_user_by_id(&caller_user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load caller: {}", e)))?
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Caller not found".to_string()))?;

    authorize_gateway_delete(&caller.role, &gateway, &rbac_config)?;
    refuse_removal_in_use(surface_store.as_ref(), &gateway).await?;

    // Clone gateway for trigger before deletion
    let gateway_for_trigger = gateway.clone();

    // Stop all WebSocket listeners for connection points associated with this gateway
    // and delete system-created connection points (user-created ones are kept)
    let mut connection_point_ids = Vec::new();
    match connection_point_store
        .list_by_gateway(&id)
        .await
    {
        Ok(connection_points) => {
            for cp in connection_points {
                connection_point_ids.push(cp.id.clone());
                // Stop the listener
                if let Err(e) = listener_manager
                    .stop_listener(&cp.id)
                    .await
                {
                    warn!("Failed to stop listener for connection point {}: {}", cp.id, e);
                } else {
                    info!("Stopped listener for connection point {} (gateway {})", cp.id, id);
                }

                // Delete system-created connection points (they're tied to this gateway)
                // Keep user-created connection points (they may be reused)
                if cp.cp_type != crate::gateways::connection_points::ConnectionPointType::User {
                    if let Err(e) = connection_point_store
                        .delete(&cp.id)
                        .await
                    {
                        warn!("Failed to delete system connection point {}: {}", cp.id, e);
                    } else {
                        info!("Deleted system connection point {} for gateway {}", cp.id, id);
                    }
                }
            }
        }
        Err(e) => {
            warn!("Failed to list connection points for gateway {}: {}", id, e);
        }
    }

    store
        .delete(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to delete gateway: {}", e)))?;
    pending_store
        .remove_for_connection_points(&connection_point_ids)
        .await;

    info!("Deleted gateway {} and stopped all associated listeners", id);

    crate::integrations::trigger_gateway_deleted(&gateway_for_trigger);

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::storage::{PasskeyStorage, UserData};
    use crate::auth::types::{UserRole, UserStatus};
    use crate::gateways::types::GatewayCreationType;
    use tempfile::TempDir;

    #[test]
    fn a_definition_over_the_rego_limits_cannot_be_assigned_to_a_gateway() {
        use crate::policies::policy_definitions::{MAX_REGO_BYTES, PolicyDefinition};

        let definition = |rego: String| -> PolicyDefinition {
            serde_json::from_value(serde_json::json!({
                "id": "p1", "name": "p1", "description": "", "policy_type": "gateway",
                "policy": rego, "enabled": true, "created_at": ""
            }))
            .unwrap()
        };
        let oversize = definition(format!("package gateway.policy\n# {}", "x".repeat(MAX_REGO_BYTES)));
        let (status, message) = refuse_over_limit_definition(&oversize).unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(message.contains("p1") && message.contains("too large"), "{message}");
        assert!(
            refuse_over_limit_definition(&definition("package gateway.policy\ndefault allow := true".into())).is_ok()
        );
    }

    #[test]
    fn a_gateway_reports_the_latest_peer_contact_of_its_connection_points() {
        use crate::gateways::connection_points::types::{ConnectionPointType, GatewayConnectionPoint};

        let cp = |id: &str| {
            let mut c = GatewayConnectionPoint::new(
                "gw".to_string(),
                "med".to_string(),
                format!("did:example:{id}"),
                id.to_string(),
                String::new(),
                String::new(),
                String::new(),
                serde_json::json!({}),
                None,
                ConnectionPointType::OobResponder,
                String::new(),
            );
            c.id = id.to_string();
            c
        };
        let earlier = chrono::Utc::now() - chrono::Duration::minutes(5);
        let later = chrono::Utc::now();
        let seen = std::collections::HashMap::from([
            ("cp-a".to_string(), earlier),
            ("cp-b".to_string(), later),
            ("cp-other".to_string(), later + chrono::Duration::minutes(1)),
        ]);

        assert_eq!(latest_peer_seen(&[cp("cp-a"), cp("cp-b"), cp("cp-c")], &seen), Some(later));
        assert_eq!(latest_peer_seen(&[cp("cp-a")], &seen), Some(earlier));
        assert_eq!(latest_peer_seen(&[cp("cp-c")], &seen), None);
        assert_eq!(latest_peer_seen(&[], &seen), None);
    }

    #[test]
    fn effective_remote_gateway_status_derivation() {
        use crate::comm::connection_health::ConnectionRuntimeStatus;
        use crate::gateways::ConnectionStatus;
        use crate::gateways::connection_points::types::{ConnectionPointType, GatewayConnectionPoint};

        fn cp(runtime: Option<ConnectionStatus>) -> GatewayConnectionPoint {
            let mut c = GatewayConnectionPoint::new(
                "gw".to_string(),
                "med".to_string(),
                "did".to_string(),
                "name".to_string(),
                "desc".to_string(),
                "oob".to_string(),
                "url".to_string(),
                serde_json::json!({}),
                None,
                ConnectionPointType::User,
                String::new(),
            );
            c.runtime_status = runtime.map(|status| ConnectionRuntimeStatus {
                status,
                ..ConnectionRuntimeStatus::default()
            });
            c
        }

        // Explicit workflow / manual states are preserved regardless of runtime.
        assert_eq!(
            effective_remote_gateway_status(GatewayStatus::AwaitingApproval, false, &[]),
            GatewayStatus::AwaitingApproval
        );
        assert_eq!(effective_remote_gateway_status(GatewayStatus::Pending, false, &[]), GatewayStatus::Pending);
        assert_eq!(
            effective_remote_gateway_status(GatewayStatus::AwaitingMediatorAccess, false, &[]),
            GatewayStatus::AwaitingMediatorAccess
        );
        assert_eq!(effective_remote_gateway_status(GatewayStatus::Disabled, true, &[]), GatewayStatus::Disabled);

        // A live listener means Active.
        assert_eq!(effective_remote_gateway_status(GatewayStatus::Active, true, &[]), GatewayStatus::Active);

        // No listener: derive from connection-point runtime health.
        assert_eq!(
            effective_remote_gateway_status(GatewayStatus::Active, false, &[cp(Some(ConnectionStatus::Connected))]),
            GatewayStatus::Active
        );
        assert_eq!(
            effective_remote_gateway_status(GatewayStatus::Active, false, &[cp(Some(ConnectionStatus::Failed))]),
            GatewayStatus::Failed
        );
        assert_eq!(
            effective_remote_gateway_status(GatewayStatus::Active, false, &[cp(Some(ConnectionStatus::Reconnecting))]),
            GatewayStatus::Failed
        );
        // No runtime recorded yet -> Pending (still connecting / never attempted).
        assert_eq!(effective_remote_gateway_status(GatewayStatus::Active, false, &[cp(None)]), GatewayStatus::Pending);

        // A refused pairing keeps no connection point and stays Failed; one with a
        // connection point is derived as before.
        assert_eq!(effective_remote_gateway_status(GatewayStatus::Failed, false, &[]), GatewayStatus::Failed);
        assert_eq!(effective_remote_gateway_status(GatewayStatus::Active, false, &[]), GatewayStatus::Pending);
        assert_eq!(effective_remote_gateway_status(GatewayStatus::Failed, true, &[]), GatewayStatus::Active);
        assert_eq!(
            effective_remote_gateway_status(GatewayStatus::Failed, false, &[cp(Some(ConnectionStatus::Connected))]),
            GatewayStatus::Active
        );
    }

    #[test]
    fn surface_info_defaults_are_backward_compatible() {
        // A discovery response from a peer that predates connection-point tags
        // and the payment marker omits both fields.
        let legacy = serde_json::json!({
            "config_id": "cfg-1",
            "name": "Legacy",
            "description": "",
            "listen_address": "0.0.0.0:8080",
            "protocol": "a2a",
        });
        let info: SurfaceInfo = serde_json::from_value(legacy).expect("legacy surface info");
        assert!(info.tags.is_empty());
        assert_eq!(info.is_payment_surface, None);

        // A modern peer sends both fields.
        let modern = serde_json::json!({
            "config_id": "cfg-2",
            "name": "Pay",
            "description": "",
            "listen_address": "0.0.0.0:8080",
            "protocol": "a2a",
            "tags": ["payment"],
            "is_payment_surface": true,
        });
        let info: SurfaceInfo = serde_json::from_value(modern).expect("modern surface info");
        assert_eq!(info.tags, vec!["payment".to_string()]);
        assert_eq!(info.is_payment_surface, Some(true));
    }

    fn surface_info(value: serde_json::Value) -> SurfaceInfo {
        let mut base = serde_json::json!({
            "config_id": "cfg", "name": "S", "description": "", "listen_address": "0.0.0.0:8080", "protocol": "mcp"
        });
        if let (Some(base), Some(extra)) = (base.as_object_mut(), value.as_object()) {
            base.extend(extra.clone());
        }
        serde_json::from_value(base).expect("surface info")
    }

    #[test]
    fn a_published_manifest_marks_a_payment_target() {
        let info = surface_info(serde_json::json!({
            "payment_manifest": {"amount": {"amount": "0.01", "unit": "USDC"}, "payment_points": [{"id": "x402:base"}]}
        }));
        assert_eq!(
            info.payment_manifest
                .as_ref()
                .map(|m| m.amount.amount.as_str()),
            Some("0.01")
        );
        assert!(is_payment_target(&info));
    }

    #[test]
    fn payment_targets_follow_the_flag_the_manifest_or_the_tag() {
        assert!(is_payment_target(&surface_info(serde_json::json!({"is_payment_surface": true}))));
        assert!(is_payment_target(&surface_info(serde_json::json!({"tags": ["payment"]}))));
        assert!(!is_payment_target(&surface_info(serde_json::json!({}))));
        assert!(!is_payment_target(&surface_info(
            serde_json::json!({"is_payment_surface": false, "payment_manifest": null})
        )));
    }

    #[tokio::test]
    async fn payment_providers_are_the_active_payment_gateways_with_a_payment_surface() {
        fn peer(
            name: &str,
            creation_type: GatewayCreationType,
            status: GatewayStatus,
        ) -> Gateway {
            let mut gw = Gateway::new_with_creation_type(
                name.to_string(),
                String::new(),
                format!("did:web:{name}.example"),
                GatewayType::Remote,
                creation_type,
            );
            gw.status = status;
            gw.role = GatewayRole::Payment;
            gw
        }
        let user_peer = peer("user-peer", GatewayCreationType::User, GatewayStatus::Active);
        let accepted_peer = peer("accepted-peer", GatewayCreationType::System, GatewayStatus::Active);
        let pending_peer = peer("pending-peer", GatewayCreationType::User, GatewayStatus::Pending);
        let disabled_peer = peer("disabled-peer", GatewayCreationType::User, GatewayStatus::Disabled);
        let free_peer = peer("free-peer", GatewayCreationType::User, GatewayStatus::Active);
        let mut routing_peer = peer("routing-peer", GatewayCreationType::User, GatewayStatus::Active);
        routing_peer.role = GatewayRole::Peer;

        let (store, _dir) = gateway_store_with(&user_peer).await;
        let cache = Arc::new(GatewaySurfaceCache::new());
        let paid = surface_info(serde_json::json!({"is_payment_surface": true}));
        for gw in [&accepted_peer, &pending_peer, &disabled_peer, &free_peer, &routing_peer] {
            store
                .create(gw)
                .await
                .expect("create gateway");
        }
        for gw in [&user_peer, &accepted_peer, &pending_peer, &disabled_peer, &routing_peer] {
            cache
                .set(gw.id.clone(), vec![paid.clone()])
                .await;
        }
        cache
            .set(free_peer.id.clone(), vec![surface_info(serde_json::json!({}))])
            .await;

        let Json(providers) = list_payment_gateways(
            Extension(store),
            Extension(None),
            Extension(cache),
            Query(GetGatewaySurfacesQuery { force_refresh: false }),
            None,
            None,
        )
        .await
        .expect("payment providers");

        let mut names: Vec<&str> = providers
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, vec!["accepted-peer", "user-peer"]);
        assert!(
            providers
                .iter()
                .all(|p| p.payment_surfaces.len() == 1 && p.payment_surfaces[0].config_id == "cfg")
        );
    }

    #[test]
    fn a_payment_logo_is_served_as_an_inert_image_and_a_missing_one_is_not_found() {
        let response = payment_logo_response(Some(b"<svg/>".to_vec()));
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(headers["content-type"], "image/svg+xml");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["content-security-policy"], "default-src 'none'; style-src 'unsafe-inline'; sandbox");

        assert_eq!(payment_logo_response(None).status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_malformed_payment_logo_name_is_not_found() {
        let response = get_payment_logo(Path("../../etc/passwd".to_string())).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    async fn manifest_route(
        store: &Arc<crate::gateways::FileSystemGatewayStore>,
        gateway_id: &str,
        surface_id: &str,
        context: Option<Extension<PatTenantContext>>,
    ) -> Result<Json<PaymentManifestResponse>, (StatusCode, Json<serde_json::Value>)> {
        get_payment_manifest(
            Extension(store.clone()),
            Extension(None),
            Path((gateway_id.to_string(), surface_id.to_string())),
            Query(GetGatewaySurfacesQuery { force_refresh: true }),
            context,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn the_manifest_route_refuses_a_malformed_surface_id() {
        let gateway = remote_gateway();
        let (store, _dir) = gateway_store_with(&gateway).await;
        let (status, Json(body)) = manifest_route(&store, &gateway.id, "a b", None)
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, serde_json::json!({"error": "invalid_payment_surface_id"}));
    }

    #[tokio::test]
    async fn the_manifest_route_hides_unknown_and_out_of_scope_gateways() {
        let mut gateway = remote_gateway();
        gateway.tenant_id = Some("tenant-a".into());
        let (store, _dir) = gateway_store_with(&gateway).await;
        let (status, Json(body)) = manifest_route(&store, "missing", "pay-1", None)
            .await
            .unwrap_err();
        assert_eq!((status, body), (StatusCode::NOT_FOUND, serde_json::json!({"error": "gateway_not_found"})));

        let other_tenant = Some(Extension(PatTenantContext {
            token_id: "agat_test".into(),
            tenant_id: "tenant-b".into(),
        }));
        let (status, _) = manifest_route(&store, &gateway.id, "pay-1", other_tenant)
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    fn payable_manifest() -> super::super::payment_manifest::PaymentManifest {
        serde_json::from_value(serde_json::json!({
            "amount": {"amount": "0.01", "unit": "USDC"},
            "payment_points": [{"id": "x402:base", "protocol": "x402"}]
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_forced_refresh_inside_the_interval_serves_the_cached_manifest_and_says_so() {
        use super::super::payment_manifest::{ManifestFetchError, cache_manifest, install_test_answer};

        let gateway = remote_gateway();
        let (store, _dir) = gateway_store_with(&gateway).await;
        let manifest = payable_manifest();
        install_test_answer(&gateway.id, "pay-1", Ok(Some(manifest.clone())));
        let Json(first) = manifest_route(&store, &gateway.id, "pay-1", None)
            .await
            .unwrap();
        assert!(!first.refresh_throttled, "the first forced refresh asks the payment gateway");
        assert_eq!(first.manifest, manifest);

        install_test_answer(&gateway.id, "pay-1", Err(ManifestFetchError::Unavailable("down".into())));
        cache_manifest(&gateway.id, "pay-1", manifest.clone());
        let Json(second) = manifest_route(&store, &gateway.id, "pay-1", None)
            .await
            .unwrap();
        assert!(second.refresh_throttled, "a second one inside the interval is served from the cache");
        assert_eq!(second.manifest, manifest);
        assert_eq!(serde_json::to_value(&second).unwrap()["refresh_throttled"], true);
        assert!(
            serde_json::to_value(&first)
                .unwrap()
                .get("refresh_throttled")
                .is_none()
        );
    }

    #[test]
    fn manifest_requests_past_the_concurrency_cap_are_answered_busy() {
        let fetches = tokio::sync::Semaphore::new(2);
        let first = manifest_fetch_permit(&fetches).unwrap();
        let _second = manifest_fetch_permit(&fetches).unwrap();
        let (status, Json(body)) = manifest_fetch_permit(&fetches).unwrap_err();
        assert_eq!(
            (status, body),
            (StatusCode::TOO_MANY_REQUESTS, serde_json::json!({"error": "payment_manifest_busy"}))
        );
        drop(first);
        assert!(manifest_fetch_permit(&fetches).is_ok(), "a finished request frees its place");
    }

    #[tokio::test]
    async fn the_manifest_route_reports_an_unreachable_payment_gateway() {
        let gateway = remote_gateway();
        let (store, _dir) = gateway_store_with(&gateway).await;
        let (status, Json(body)) = manifest_route(&store, &gateway.id, "pay-1$pro", None)
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, serde_json::json!({"error": "payment_gateway_unavailable"}));
    }

    fn make_user_data(
        user_id: &str,
        role: UserRole,
    ) -> UserData {
        let now = chrono::Utc::now();
        UserData {
            user_id: user_id.to_string(),
            username: "alice".to_string(),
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
        }
    }

    async fn make_passkey_storage() -> (Arc<PasskeyStorage>, TempDir) {
        let tmp = TempDir::new().expect("tempdir");
        let storage_path = tmp
            .path()
            .join("passkeys")
            .to_string_lossy()
            .to_string();
        let avatars_path = tmp
            .path()
            .join("avatars")
            .to_string_lossy()
            .to_string();
        let storage = PasskeyStorage::new(storage_path, avatars_path)
            .await
            .expect("storage init");
        (Arc::new(storage), tmp)
    }

    fn remote_gateway() -> Gateway {
        Gateway::new_with_creation_type(
            "Remote Gateway".to_string(),
            "Remote gateway".to_string(),
            "did:web:remote.example".to_string(),
            GatewayType::Remote,
            GatewayCreationType::User,
        )
    }

    #[test]
    fn authorize_gateway_delete_requires_gateway_delete_permission() {
        let gateway = remote_gateway();
        let rbac_config = RbacConfig::default();

        assert!(authorize_gateway_delete(&UserRole::Administrator, &gateway, &rbac_config).is_ok());

        let err = authorize_gateway_delete(&UserRole::PowerUser, &gateway, &rbac_config)
            .expect_err("power user should not be allowed to delete gateways");
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        let err = authorize_gateway_delete(&UserRole::User, &gateway, &rbac_config)
            .expect_err("user role should not be allowed to delete gateways");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn authorize_gateway_delete_rejects_self_gateway() {
        let gateway = Gateway::new(
            "Local Gateway".to_string(),
            "Local gateway".to_string(),
            "did:web:local.example".to_string(),
            GatewayType::SelfGateway,
        );
        let rbac_config = RbacConfig::default();

        let err = authorize_gateway_delete(&UserRole::Administrator, &gateway, &rbac_config)
            .expect_err("self gateway must never be deletable");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_payment_gateway_is_deleted_under_the_payment_gateway_feature() {
        let mut payment = remote_gateway();
        payment.role = GatewayRole::Payment;
        let mut rbac_config = RbacConfig::default();
        rbac_config
            .permissions
            .insert("payment_gateways.delete".to_string(), "poweruser".to_string());

        assert!(authorize_gateway_delete(&UserRole::PowerUser, &payment, &rbac_config).is_ok());
        let err = authorize_gateway_delete(&UserRole::PowerUser, &remote_gateway(), &rbac_config)
            .expect_err("gateways.delete still guards a peer");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let err = authorize_gateway_delete(&UserRole::User, &payment, &rbac_config)
            .expect_err("a user may not delete a payment gateway");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    async fn surface_store_with(
        surfaces: &[serde_json::Value]
    ) -> (Arc<crate::surfaces::FileSystemAgentSurfaceStore>, TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            crate::surfaces::FileSystemAgentSurfaceStore::new(dir.path().to_path_buf())
                .await
                .expect("surface store"),
        );
        for surface in surfaces {
            store
                .save(&serde_json::from_value(surface.clone()).expect("surface"))
                .await
                .expect("save surface");
        }
        (store, dir)
    }

    fn paying_surface(payment_gateway_id: &str) -> serde_json::Value {
        serde_json::json!({
            "surface_id": "paid",
            "name": "paid",
            "access_point": {"listen_address": "0.0.0.0:8443", "route": "/paid", "protocol": "mcp"},
            "target": {
                "endpoint": "https://upstream.example/mcp",
                "payment_policy": {
                    "type": "agent_pay",
                    "payment_gateway_id": payment_gateway_id,
                    "payment_surface_id": "pay-1",
                },
            },
        })
    }

    #[tokio::test]
    async fn an_edit_cannot_pause_a_gateway_for_mediator_access() {
        let gateway = remote_gateway();
        let (store, _dir) = gateway_store_with(&gateway).await;

        let err = update_gateway(
            Extension(store.clone()),
            Extension(None),
            Path(gateway.id.clone()),
            None,
            None,
            Json(update_request(serde_json::json!({ "status": "awaiting-mediator-access" }))),
        )
        .await
        .expect_err("only the pairing flow pauses a gateway");

        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            store
                .get(&gateway.id)
                .await
                .unwrap()
                .unwrap()
                .status,
            GatewayStatus::Active
        );
    }

    #[tokio::test]
    async fn an_edit_cannot_unpause_a_gateway_paused_for_mediator_access() {
        let mut gateway = remote_gateway();
        gateway.status = GatewayStatus::AwaitingMediatorAccess;
        let (store, _dir) = gateway_store_with(&gateway).await;
        let call = |json: serde_json::Value| {
            update_gateway(
                Extension(store.clone()),
                Extension(None),
                Path(gateway.id.clone()),
                None,
                None,
                Json(update_request(json)),
            )
        };

        for status in ["pending", "active", "disabled"] {
            let err = call(serde_json::json!({ "status": status }))
                .await
                .expect_err("only the pairing flow unpauses a gateway");
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "{status}");
        }
        let Json(renamed) = call(serde_json::json!({ "name": "Renamed", "status": "awaiting-mediator-access" }))
            .await
            .expect("an edit that keeps the status is allowed");
        assert_eq!(renamed.name, "Renamed");
        assert_eq!(renamed.status, GatewayStatus::AwaitingMediatorAccess);
    }

    #[tokio::test]
    async fn a_gateway_that_takes_payments_cannot_be_disabled_but_can_be_renamed() {
        let mut payment = remote_gateway();
        payment.role = GatewayRole::Payment;
        let (store, _dir) = gateway_store_with(&payment).await;
        let (surfaces, _surfaces_dir) = surface_store_with(&[paying_surface(&payment.id)]).await;
        let call = |json: serde_json::Value| {
            update_gateway(
                Extension(store.clone()),
                Extension(Some(surfaces.clone())),
                Path(payment.id.clone()),
                None,
                None,
                Json(update_request(json)),
            )
        };

        let err = call(serde_json::json!({ "status": "disabled" }))
            .await
            .expect_err("in use");
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert!(err.1.contains("1 surface(s)"));
        assert_eq!(
            store
                .get(&payment.id)
                .await
                .unwrap()
                .unwrap()
                .status,
            GatewayStatus::Active
        );

        let Json(renamed) = call(serde_json::json!({ "name": "Payments" }))
            .await
            .expect("renaming is not removal");
        assert_eq!(renamed.name, "Payments");
    }

    #[tokio::test]
    async fn an_unused_gateway_can_be_disabled() {
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;
        let id = store
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.gateway_type == GatewayType::Remote)
            .unwrap()
            .id;
        let (surfaces, _surfaces_dir) = surface_store_with(&[paying_surface("another-gateway")]).await;
        let Json(disabled) = update_gateway(
            Extension(store),
            Extension(Some(surfaces)),
            Path(id),
            None,
            None,
            Json(update_request(serde_json::json!({ "status": "disabled" }))),
        )
        .await
        .expect("unused");
        assert_eq!(disabled.status, GatewayStatus::Disabled);
    }

    #[test]
    fn the_payment_route_refuses_to_pause_for_mediator_access() {
        let refused = pause_allowed_for(GatewayRole::Payment, true).expect_err("payment cannot pause");
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
        assert!(pause_allowed_for(GatewayRole::Payment, false).is_ok());
        assert!(pause_allowed_for(GatewayRole::Peer, true).is_ok());
    }

    #[tokio::test]
    async fn a_route_family_lists_only_gateways_of_its_role() {
        let mut payment = remote_gateway();
        payment.role = GatewayRole::Payment;
        let (store, _dir) = gateway_store_with(&payment).await;
        let names = |role: Option<GatewayRole>| {
            let store = store.clone();
            async move {
                let Json(items) = list_gateways(
                    Extension(store),
                    Extension(None),
                    Extension(None),
                    None,
                    role.map(|role| Extension(GatewayRoleScope(role))),
                    None,
                    None,
                )
                .await
                .expect("list");
                items
                    .into_iter()
                    .map(|item| item.gateway.role)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(names(Some(GatewayRole::Payment)).await, vec![GatewayRole::Payment]);
        let peers = names(None).await;
        assert!(!peers.is_empty());
        assert!(
            peers
                .iter()
                .all(|role| *role == GatewayRole::Peer)
        );
    }

    #[tokio::test]
    async fn a_peer_becomes_a_payment_gateway_that_reaches_no_local_surface() {
        let mut peer = remote_gateway();
        peer.exposure_mode = Some(ExposureMode::All);
        peer.exposed_channels = vec!["s1".to_string()];
        let (store, _dir) = gateway_store_with(&peer).await;
        let (surfaces, _surfaces_dir) = surface_store_with(&[paying_surface("elsewhere")]).await;

        let Json(converted) =
            set_payment_role(Extension(store.clone()), Extension(Some(surfaces)), Path(peer.id.clone()), None, None)
                .await
                .expect("converted");
        assert_eq!(converted.role, GatewayRole::Payment);
        assert_eq!(converted.exposure_mode, Some(ExposureMode::None));
        assert!(
            converted
                .exposed_channels
                .is_empty()
        );
        assert_eq!(
            store
                .get(&peer.id)
                .await
                .unwrap()
                .unwrap()
                .role,
            GatewayRole::Payment
        );
    }

    #[tokio::test]
    async fn a_peer_that_a_surface_routes_to_stays_a_peer() {
        let peer = remote_gateway();
        let (store, _dir) = gateway_store_with(&peer).await;
        let routed = serde_json::json!({
            "surface_id": "routed",
            "name": "routed",
            "access_point": {"listen_address": "0.0.0.0:8443", "route": "/r", "protocol": "mcp"},
            "target": {"endpoint": format!("fabric://{}/agent", peer.id)},
        });
        let (surfaces, _surfaces_dir) = surface_store_with(&[routed]).await;

        let err =
            set_payment_role(Extension(store.clone()), Extension(Some(surfaces)), Path(peer.id.clone()), None, None)
                .await
                .expect_err("routed to");
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert!(
            err.1
                .starts_with("1 surface(s) route to this gateway")
        );
        assert_eq!(
            store
                .get(&peer.id)
                .await
                .unwrap()
                .unwrap()
                .role,
            GatewayRole::Peer
        );
    }

    #[tokio::test]
    async fn the_self_gateway_never_becomes_a_payment_gateway() {
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;
        let self_id = store
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.gateway_type == GatewayType::SelfGateway)
            .unwrap()
            .id;
        let (surfaces, _surfaces_dir) = surface_store_with(&[]).await;
        let err = set_payment_role(Extension(store), Extension(Some(surfaces)), Path(self_id), None, None)
            .await
            .expect_err("self");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn gateway_info_is_only_asked_of_a_payment_gateway() {
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;
        let peer_id = store
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.gateway_type == GatewayType::Remote)
            .unwrap()
            .id;
        let err = get_gateway_info(Extension(store), Extension(None), Path(peer_id), None, None)
            .await
            .expect_err("peer");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn gateway_info_from_an_unreachable_payment_gateway_is_unavailable() {
        let mut payment = remote_gateway();
        payment.role = GatewayRole::Payment;
        let (store, _dir) = gateway_store_with(&payment).await;
        let err = get_gateway_info(Extension(store), Extension(None), Path(payment.id.clone()), None, None)
            .await
            .expect_err("no listener");
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn authorize_gateway_delete_rejects_file_backed_regular_user() {
        let (storage, _tmp) = make_passkey_storage().await;
        let caller = make_user_data("user-123", UserRole::User);
        storage
            .save_user(&caller)
            .await
            .expect("save user");

        let loaded_caller = storage
            .load_user_by_id("user-123")
            .await
            .expect("load caller")
            .expect("caller exists");

        let gateway = remote_gateway();
        let rbac_config = RbacConfig::default();

        let err = authorize_gateway_delete(&loaded_caller.role, &gateway, &rbac_config)
            .expect_err("file-backed normal user should not be able to delete gateways");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    async fn gateway_store_with(gateway: &Gateway) -> (Arc<crate::gateways::FileSystemGatewayStore>, TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                dir.path().to_path_buf(),
                Some("did:web:self.example".to_string()),
            )
            .await
            .expect("gateway store"),
        );
        store
            .create(gateway)
            .await
            .expect("create gateway");
        (store, dir)
    }

    #[tokio::test]
    async fn a_tenant_token_reads_but_cannot_change_an_appliance_gateway() {
        let mut appliance = remote_gateway();
        appliance.exposed_channels = vec!["shared".into()];
        let (store, _dir) = gateway_store_with(&appliance).await;
        let tenant = Some(Extension(PatTenantContext {
            token_id: "agat_test".into(),
            tenant_id: "tenant-a".into(),
        }));
        let update = |id: String, context: Option<Extension<PatTenantContext>>| {
            update_gateway_exposed_surfaces(
                Extension(store.clone()),
                Extension(None),
                Path(id),
                context,
                None,
                Json(UpdateExposedChannelsRequest {
                    exposure_mode: Some(ExposureMode::All),
                    exposed_channels: Vec::new(),
                }),
            )
        };

        assert!(gateway_allowed(&appliance, &tenant, &None), "a tenant may read an appliance gateway");
        let err = update(appliance.id.clone(), tenant.clone())
            .await
            .expect_err("a tenant cannot widen an appliance peer's exposure");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let kept = store
            .get(&appliance.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.exposed_channels, vec!["shared".to_string()]);

        let mut owned = remote_gateway();
        owned.id = "tenant-gateway".into();
        owned.did = "did:web:tenant-peer.example".into();
        owned.tenant_id = Some("tenant-a".into());
        store
            .create(&owned)
            .await
            .unwrap();
        assert!(
            update(owned.id.clone(), tenant.clone())
                .await
                .is_ok(),
            "a tenant manages its own gateway"
        );
        let other_tenant = Some(Extension(PatTenantContext {
            token_id: "agat_other".into(),
            tenant_id: "tenant-b".into(),
        }));
        let err = update(owned.id.clone(), other_tenant)
            .await
            .expect_err("another tenant's gateway is out of reach");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        assert!(
            update(appliance.id.clone(), None)
                .await
                .is_ok(),
            "an appliance-wide caller is unaffected"
        );
    }

    async fn update_exposure(
        store: &Arc<crate::gateways::FileSystemGatewayStore>,
        id: &str,
        body: serde_json::Value,
    ) -> Result<Json<Gateway>, (StatusCode, String)> {
        update_gateway_exposed_surfaces(
            Extension(store.clone()),
            Extension(None),
            Path(id.to_string()),
            None,
            None,
            Json(serde_json::from_value(body).expect("valid exposure request")),
        )
        .await
    }

    #[tokio::test]
    async fn exposure_update_stores_the_mode_and_clears_the_list_outside_list_mode() {
        let mut gateway = remote_gateway();
        gateway.exposure_mode = Some(ExposureMode::List);
        gateway.exposed_channels = vec!["alpha".into()];
        let (store, _dir) = gateway_store_with(&gateway).await;

        for (mode, expected) in [("all", ExposureMode::All), ("none", ExposureMode::None)] {
            let Json(updated) = update_exposure(
                &store,
                &gateway.id,
                serde_json::json!({ "exposure_mode": mode, "exposed_channels": ["alpha"] }),
            )
            .await
            .expect("update");
            assert_eq!(updated.exposure_mode, Some(expected));
            assert!(
                updated
                    .exposed_channels
                    .is_empty(),
                "{mode}"
            );
            let stored = store
                .get(&gateway.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.exposure_mode, Some(expected));
        }
    }

    #[tokio::test]
    async fn exposure_update_without_a_mode_never_means_all() {
        let gateway = remote_gateway();
        let (store, _dir) = gateway_store_with(&gateway).await;

        let Json(updated) = update_exposure(&store, &gateway.id, serde_json::json!({ "exposed_channels": [] }))
            .await
            .expect("update");

        assert_eq!(updated.exposure_mode, Some(ExposureMode::None));
        assert!(!updated.exposes_surface("alpha"));
    }

    #[tokio::test]
    async fn exposure_update_rejects_an_unknown_mode_and_the_self_gateway() {
        assert!(
            serde_json::from_value::<UpdateExposedChannelsRequest>(serde_json::json!({ "exposure_mode": "some" }))
                .is_err()
        );
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;
        let self_id = self_gateway_id(&store).await;

        let err = update_exposure(&store, &self_id, serde_json::json!({ "exposure_mode": "all" }))
            .await
            .expect_err("the self gateway has no exposure");

        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    async fn self_gateway_id(store: &crate::gateways::FileSystemGatewayStore) -> String {
        store
            .list_all()
            .await
            .expect("list gateways")
            .into_iter()
            .find(|g| g.gateway_type == GatewayType::SelfGateway)
            .expect("self gateway")
            .id
    }

    fn update_request(json: serde_json::Value) -> UpdateGatewayRequest {
        serde_json::from_value(json).expect("valid update request")
    }

    async fn update(
        store: &Arc<crate::gateways::FileSystemGatewayStore>,
        id: &str,
        req: UpdateGatewayRequest,
    ) -> Result<Gateway, (StatusCode, String)> {
        update_gateway(Extension(Arc::clone(store)), Extension(None), Path(id.to_string()), None, None, Json(req))
            .await
            .map(|Json(gateway)| gateway)
    }

    async fn trust(
        store: &Arc<crate::gateways::FileSystemGatewayStore>,
        id: &str,
        issuer_did: &str,
    ) -> Result<Gateway, (StatusCode, String)> {
        add_trusted_issuer(
            Extension(Arc::clone(store)),
            Path(id.to_string()),
            None,
            None,
            Json(TrustedIssuerRequest {
                issuer_did: issuer_did.to_string(),
            }),
        )
        .await
        .map(|Json(gateway)| gateway)
    }

    async fn untrust(
        store: &Arc<crate::gateways::FileSystemGatewayStore>,
        id: &str,
        issuer_did: &str,
    ) -> Result<Gateway, (StatusCode, String)> {
        remove_trusted_issuer(Extension(Arc::clone(store)), Path((id.to_string(), issuer_did.to_string())), None, None)
            .await
            .map(|Json(gateway)| gateway)
    }

    #[tokio::test]
    async fn update_ignores_an_issuer_did_field() {
        let mut remote = remote_gateway();
        remote.issuer_did = Some("did:web:peer.example".to_string());
        let (store, _dir) = gateway_store_with(&remote).await;

        let updated = update(
            &store,
            &remote.id,
            update_request(serde_json::json!({ "name": "renamed", "issuer_did": "did:web:attacker.example" })),
        )
        .await
        .expect("update succeeds");

        assert_eq!(updated.name, "renamed");
        assert_eq!(updated.issuer_did, Some("did:web:peer.example".to_string()));
    }

    #[tokio::test]
    async fn update_accepts_and_ignores_the_removed_require_addressed_presentations_setting() {
        let remote = remote_gateway();
        let (store, _dir) = gateway_store_with(&remote).await;

        let updated = update(
            &store,
            &remote.id,
            update_request(serde_json::json!({ "name": "renamed", "require_addressed_presentations": true })),
        )
        .await
        .expect("update succeeds");

        assert_eq!(updated.name, "renamed");
        let json = serde_json::to_value(&updated).unwrap();
        assert!(
            json.get("require_addressed_presentations")
                .is_none(),
            "{json}"
        );
    }

    #[tokio::test]
    async fn trusting_an_issuer_adds_it_to_the_connection() {
        let remote = remote_gateway();
        let (store, _dir) = gateway_store_with(&remote).await;

        let updated = trust(&store, &remote.id, "did:web:legacy.example")
            .await
            .expect("trust succeeds");

        assert_eq!(updated.trusted_issuer_dids, vec!["did:web:legacy.example".to_string()]);
        assert_eq!(updated.issuer_did, None, "trusting an issuer must not touch the attested issuer");
        let stored = store
            .get(&remote.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.trusted_issuer_dids, vec!["did:web:legacy.example".to_string()]);
    }

    #[tokio::test]
    async fn trusting_an_issuer_twice_keeps_one_entry() {
        let remote = remote_gateway();
        let (store, _dir) = gateway_store_with(&remote).await;

        trust(&store, &remote.id, "did:web:legacy.example")
            .await
            .expect("first trust succeeds");
        let updated = trust(&store, &remote.id, "did:web:legacy.example")
            .await
            .expect("second trust succeeds");

        assert_eq!(updated.trusted_issuer_dids, vec!["did:web:legacy.example".to_string()]);
    }

    #[tokio::test]
    async fn trusting_a_non_did_is_rejected() {
        let remote = remote_gateway();
        let (store, _dir) = gateway_store_with(&remote).await;

        let err = trust(&store, &remote.id, "https://legacy.example")
            .await
            .expect_err("non-DID must be rejected");

        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        let stored = store
            .get(&remote.id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored
                .trusted_issuer_dids
                .is_empty()
        );
    }

    #[tokio::test]
    async fn trusting_an_issuer_on_the_self_gateway_is_rejected() {
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;
        let self_id = self_gateway_id(&store).await;

        let err = trust(&store, &self_id, "did:web:legacy.example")
            .await
            .expect_err("self gateway has no connection to trust issuers on");

        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn untrusting_an_issuer_removes_only_that_entry() {
        let mut remote = remote_gateway();
        remote.trusted_issuer_dids = vec!["did:web:legacy.example".to_string(), "did:web:relay.example".to_string()];
        let (store, _dir) = gateway_store_with(&remote).await;

        let updated = untrust(&store, &remote.id, "did:web:legacy.example")
            .await
            .expect("untrust succeeds");

        assert_eq!(updated.trusted_issuer_dids, vec!["did:web:relay.example".to_string()]);
    }

    #[tokio::test]
    async fn untrusting_an_unknown_issuer_is_not_found() {
        let remote = remote_gateway();
        let (store, _dir) = gateway_store_with(&remote).await;

        let err = untrust(&store, &remote.id, "did:web:legacy.example")
            .await
            .expect_err("nothing to remove");

        assert_eq!(err.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn forgetting_the_attested_issuer_clears_it_and_its_source() {
        let mut remote = remote_gateway();
        remote.issuer_did = Some("did:web:peer.example".to_string());
        remote.issuer_did_source = Some(crate::gateways::types::IssuerDidSource::Handshake);
        remote.trusted_issuer_dids = vec!["did:web:legacy.example".to_string()];
        let (store, _dir) = gateway_store_with(&remote).await;

        let Json(updated) = forget_gateway_issuer(Extension(Arc::clone(&store)), Path(remote.id.clone()), None, None)
            .await
            .expect("forget succeeds");

        assert_eq!(updated.issuer_did, None);
        assert_eq!(updated.issuer_did_source, None);
        assert_eq!(
            updated.trusted_issuer_dids,
            vec!["did:web:legacy.example".to_string()],
            "forgetting the attested issuer must keep operator-trusted issuers"
        );
    }

    #[tokio::test]
    async fn forgetting_the_issuer_of_the_self_gateway_is_rejected() {
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;
        let self_id = self_gateway_id(&store).await;

        let err = forget_gateway_issuer(Extension(store), Path(self_id), None, None)
            .await
            .expect_err("self gateway has no attested issuer");

        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn issuer_request_without_listener_manager_is_unavailable() {
        let remote = remote_gateway();
        let (store, _dir) = gateway_store_with(&remote).await;

        let err = request_gateway_issuer(Extension(store), Extension(None), Path(remote.id.clone()), None, None)
            .await
            .expect_err("no listener manager");

        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn issuer_request_for_self_gateway_is_rejected() {
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;
        let self_id = self_gateway_id(&store).await;

        let err = request_gateway_issuer(Extension(store), Extension(None), Path(self_id), None, None)
            .await
            .expect_err("self gateway has no peer issuer");

        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn issuer_request_for_unknown_gateway_is_not_found() {
        let (store, _dir) = gateway_store_with(&remote_gateway()).await;

        let err = request_gateway_issuer(Extension(store), Extension(None), Path("missing".to_string()), None, None)
            .await
            .expect_err("unknown gateway");

        assert_eq!(err.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_failed_restart_after_a_missing_account_still_reports_the_ping_timeout() {
        let root = TempDir::new().unwrap();
        let (manager, _issuer_dir) = crate::gateways::test_helpers::test_listener_manager(root.path()).await;
        let listener = crate::gateways::test_helpers::test_listener("probed").await;
        manager
            .register_test_listener(listener.clone())
            .await;

        let response = restart_after_missing_account(uuid::Uuid::new_v4(), &manager, &listener).await;

        assert!(!response.success);
        assert_eq!(response.message, "Gateway ping timed out - no response received");
        assert_eq!(response.round_trip_ms, None);
    }

    fn acceptor_mediator(tenant: &str) -> crate::mediators::types::Mediator {
        let mut mediator = crate::mediators::types::Mediator::new(
            "Acceptor mediator".into(),
            String::new(),
            "did:example:acceptor-mediator".into(),
            None,
        );
        mediator.id = "mediator-a".into();
        mediator.tenant_id = Some(tenant.into());
        mediator.status = crate::mediators::types::MediatorStatus::Active;
        mediator.our_did = Some("did:example:our-identity".into());
        mediator.our_secrets = Some(serde_json::json!([]));
        mediator
    }

    struct UnfinishedAcceptance {
        _dir: tempfile::TempDir,
        pairings: Arc<crate::gateways::PendingConnectionStore>,
        points: Arc<crate::gateways::FileSystemConnectionPointStore>,
        gateways: Arc<crate::gateways::FileSystemGatewayStore>,
        keys: std::path::PathBuf,
        cleanup:
            AcceptanceCleanup<crate::gateways::FileSystemGatewayStore, crate::gateways::FileSystemConnectionPointStore>,
    }

    impl UnfinishedAcceptance {
        async fn start() -> Self {
            use crate::gateways::connection_points::ConnectionPointStore;
            let dir = tempfile::tempdir().unwrap();
            let pairings = Arc::new(
                crate::gateways::PendingConnectionStore::new(dir.path().join("pairings"))
                    .await
                    .unwrap(),
            );
            let points = Arc::new(
                crate::gateways::FileSystemConnectionPointStore::new(dir.path().join("points"))
                    .await
                    .unwrap(),
            );
            let gateways = Arc::new(
                crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                    .await
                    .unwrap(),
            );
            let temp_cp_uuid = uuid::Uuid::new_v4();
            let secure_cp_uuid = uuid::Uuid::new_v4();
            let temp_cp_id = temp_cp_uuid.to_string();
            let keys = dir.path().join("keys");
            for id in [temp_cp_uuid, secure_cp_uuid] {
                tokio::fs::create_dir_all(keys.join(id.to_string()))
                    .await
                    .unwrap();
            }

            let pairing: crate::gateways::PendingOOBConnection = serde_json::from_value(serde_json::json!({
                "id": temp_cp_id,
                "our_temporary_did": "did:web:us.example:tmp",
                "our_secure_did": "did:web:us.example:secure",
                "their_temporary_did": "did:web:them.example:tmp",
                "their_secure_did": null,
                "mediator_did": "did:web:mediator.example",
                "connection_point_id": "",
                "invitation_id": "inv-1",
                "role": "Acceptor",
                "state": "WaitingForResponse",
                "created_at": "2026-01-01T00:00:00Z",
                "expires_at": chrono::Utc::now() + chrono::Duration::hours(1),
                "temporary_cp_id": temp_cp_id,
            }))
            .unwrap();
            pairings.store(pairing).await;

            let mut gateway =
                Gateway::new("peer".into(), String::new(), "did:web:them.example:tmp".into(), GatewayType::Remote);
            gateway.status = GatewayStatus::Pending;
            gateways
                .create(&gateway)
                .await
                .unwrap();

            let mut temporary = crate::gateways::connection_points::types::GatewayConnectionPoint::new(
                gateway.id.clone(),
                "did:web:mediator.example".into(),
                "did:web:us.example:tmp".into(),
                "temporary".into(),
                String::new(),
                String::new(),
                String::new(),
                serde_json::json!({}),
                None,
                crate::gateways::connection_points::types::ConnectionPointType::System,
                String::new(),
            );
            temporary.id = temp_cp_id.clone();
            points
                .create(&temporary)
                .await
                .unwrap();

            let client =
                crate::comm::didcomm::client::DIDCommClient::new("did:example:acceptor".into(), Vec::new(), None, None)
                    .await
                    .unwrap();
            let cleanup = AcceptanceCleanup {
                pending_store: pairings.clone(),
                cp_store: points.clone(),
                store: gateways.clone(),
                atm: client.atm().clone(),
                keys_root: keys
                    .to_string_lossy()
                    .into_owned(),
                key_ids: [temp_cp_uuid, secure_cp_uuid],
                pending_id: temp_cp_id.clone(),
                temp_cp_id,
                pending_gateway_id: gateway.id.clone(),
                write_done: None,
            };
            Self {
                _dir: dir,
                pairings,
                points,
                gateways,
                keys,
                cleanup,
            }
        }

        fn cleanup_clone(
            &self
        ) -> AcceptanceCleanup<crate::gateways::FileSystemGatewayStore, crate::gateways::FileSystemConnectionPointStore>
        {
            let cleanup = &self.cleanup;
            AcceptanceCleanup {
                pending_store: cleanup.pending_store.clone(),
                cp_store: cleanup.cp_store.clone(),
                store: cleanup.store.clone(),
                atm: cleanup.atm.clone(),
                keys_root: cleanup.keys_root.clone(),
                key_ids: cleanup.key_ids,
                pending_id: cleanup.pending_id.clone(),
                temp_cp_id: cleanup.temp_cp_id.clone(),
                pending_gateway_id: cleanup
                    .pending_gateway_id
                    .clone(),
                write_done: None,
            }
        }

        async fn leftovers(&self) -> (bool, bool, bool, usize) {
            use crate::gateways::connection_points::ConnectionPointStore;
            let cleanup = &self.cleanup;
            let pairing = self
                .pairings
                .get_by_temporary_cp_id(&cleanup.temp_cp_id)
                .await
                .is_some();
            let point = self
                .points
                .get(&cleanup.temp_cp_id)
                .await
                .unwrap()
                .is_some();
            let gateway = self
                .gateways
                .get(&cleanup.pending_gateway_id)
                .await
                .unwrap()
                .is_some();
            let mut key_dirs = 0;
            let mut entries = tokio::fs::read_dir(&self.keys)
                .await
                .unwrap();
            while entries
                .next_entry()
                .await
                .unwrap()
                .is_some()
            {
                key_dirs += 1;
            }
            (pairing, point, gateway, key_dirs)
        }
    }

    #[tokio::test]
    async fn a_dropped_acceptance_removes_what_it_left_behind_on_its_own_task() {
        let acceptance = UnfinishedAcceptance::start().await;
        assert_eq!(acceptance.leftovers().await, (true, true, true, 2));

        let cancelled = tokio::spawn({
            let guard = AcceptanceGuard(Some(acceptance.cleanup_clone()));
            async move {
                let _guard = guard;
                std::future::pending::<()>().await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        cancelled.abort();
        for _ in 0..100 {
            if acceptance.leftovers().await == (false, false, false, 0) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(acceptance.leftovers().await, (false, false, false, 0));
    }

    #[tokio::test]
    async fn a_dropped_acceptance_cleans_up_only_after_its_outstanding_write_ends() {
        let acceptance = UnfinishedAcceptance::start().await;
        let mut guard = AcceptanceGuard(Some(acceptance.cleanup_clone()));
        let write_done = guard.write_barrier();
        drop(guard);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            acceptance.leftovers().await,
            (true, true, true, 2),
            "nothing is removed while the write is outstanding"
        );

        drop(write_done);
        for _ in 0..100 {
            if acceptance.leftovers().await == (false, false, false, 0) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(acceptance.leftovers().await, (false, false, false, 0));
    }

    #[tokio::test]
    async fn a_finished_acceptance_keeps_its_state() {
        let acceptance = UnfinishedAcceptance::start().await;
        AcceptanceGuard(Some(acceptance.cleanup_clone())).finished();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(acceptance.leftovers().await, (true, true, true, 2));
    }

    #[tokio::test]
    async fn a_rollback_finishes_when_the_request_running_it_is_cancelled() {
        let acceptance = UnfinishedAcceptance::start().await;
        let rolling_back = tokio::spawn({
            let guard = AcceptanceGuard(Some(acceptance.cleanup_clone()));
            async move { guard.undo().await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        rolling_back.abort();
        for _ in 0..100 {
            if acceptance.leftovers().await == (false, false, false, 0) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(acceptance.leftovers().await, (false, false, false, 0));
    }

    #[tokio::test]
    async fn an_undone_acceptance_is_removed_before_undo_returns() {
        let acceptance = UnfinishedAcceptance::start().await;
        AcceptanceGuard(Some(acceptance.cleanup_clone()))
            .undo()
            .await;
        assert_eq!(acceptance.leftovers().await, (false, false, false, 0));
    }

    #[tokio::test]
    async fn a_delete_that_starts_after_the_acceptor_check_waits_for_the_pairing_and_then_finds_it() {
        use crate::mediators::MediatorStore;
        let dir = tempfile::tempdir().unwrap();
        let mediators = crate::mediators::FileSystemMediatorStore::new(dir.path().join("mediators"))
            .await
            .unwrap();
        let points = Arc::new(
            crate::gateways::FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let pairings = Arc::new(
            crate::gateways::PendingConnectionStore::new(dir.path().join("pairings"))
                .await
                .unwrap(),
        );
        let mut provided = acceptor_mediator("unused");
        provided.tenant_id = None;
        provided.provided = true;
        provided.did = "did:web:provided-acceptor.example".into();
        mediators
            .create(&provided)
            .await
            .unwrap();

        let guard = lock_provided_acceptor_mediator(&mediators, &provided.id, None, &None, &None)
            .await
            .unwrap()
            .expect("a provided acceptor mediator is locked");
        let deleting = {
            let (provided, points, pairings) = (provided.clone(), points.clone(), pairings.clone());
            tokio::spawn(async move {
                let _guard = crate::mediators::handlers::lock_did(&provided.did).await;
                crate::mediators::handlers::reject_provided_delete(
                    &provided,
                    None,
                    Some(points.as_ref()),
                    Some(pairings.as_ref()),
                )
                .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!deleting.is_finished(), "the delete waits while the pairing is being persisted");

        let pairing: crate::gateways::PendingOOBConnection = serde_json::from_value(serde_json::json!({
            "id": "inv-1",
            "our_temporary_did": "did:web:us.example:tmp",
            "our_secure_did": "did:web:us.example:secure",
            "their_temporary_did": "did:web:them.example:tmp",
            "their_secure_did": null,
            "mediator_did": provided.did,
            "connection_point_id": "",
            "invitation_id": "inv-1",
            "role": "Acceptor",
            "state": "WaitingForResponse",
            "created_at": "2026-01-01T00:00:00Z",
            "expires_at": chrono::Utc::now() + chrono::Duration::hours(1),
            "mediator_record_id": provided.id,
        }))
        .unwrap();
        pairings.store(pairing).await;
        drop(guard);
        let refused = deleting
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT);
        assert!(
            refused
                .1
                .contains("pending pairing"),
            "{}",
            refused.1
        );
    }

    #[tokio::test]
    async fn the_keys_of_a_refused_pairing_request_are_removed_and_other_keys_stay() {
        let root = tempfile::tempdir().unwrap();
        let (temporary, secure, never_created) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        for id in [temporary.to_string(), secure.to_string(), "someone-elses".to_string()] {
            let directory = root.path().join(id);
            tokio::fs::create_dir_all(&directory)
                .await
                .unwrap();
            tokio::fs::write(directory.join("keys.json"), b"[]")
                .await
                .unwrap();
        }
        remove_generated_identities(root.path().to_str().unwrap(), &[temporary, secure, never_created]).await;
        assert!(
            !root
                .path()
                .join(temporary.to_string())
                .exists()
        );
        assert!(
            !root
                .path()
                .join(secure.to_string())
                .exists()
        );
        assert!(
            root.path()
                .join("someone-elses")
                .join("keys.json")
                .exists()
        );
    }

    #[tokio::test]
    async fn only_a_provided_acceptor_mediator_is_locked_and_a_vanished_one_is_refused() {
        use crate::mediators::MediatorStore;
        let dir = tempfile::tempdir().unwrap();
        let mediators = crate::mediators::FileSystemMediatorStore::new(dir.path().join("mediators"))
            .await
            .unwrap();
        let mut operator = acceptor_mediator("unused");
        operator.tenant_id = None;
        mediators
            .create(&operator)
            .await
            .unwrap();
        assert!(
            lock_provided_acceptor_mediator(&mediators, &operator.id, None, &None, &None)
                .await
                .unwrap()
                .is_none(),
            "an operator-added mediator needs no lock"
        );
        let missing = lock_provided_acceptor_mediator(&mediators, "gone", None, &None, &None)
            .await
            .err()
            .expect("a mediator that no longer exists is refused");
        assert_eq!(missing.0, StatusCode::BAD_REQUEST);
        assert_eq!(missing.1, "Mediator not found: gone");

        let mut stale = acceptor_mediator("unused");
        stale.id = "stale".into();
        stale.tenant_id = None;
        stale.provided = true;
        stale.status = crate::mediators::types::MediatorStatus::Disabled;
        mediators
            .create(&stale)
            .await
            .unwrap();
        let refused = lock_provided_acceptor_mediator(&mediators, "stale", None, &None, &None)
            .await
            .err()
            .expect("a provided record that is no longer usable is refused under the lock");
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
    }

    fn tenant_a_caller() -> (Option<Extension<PatTenantContext>>, Option<Extension<PatResourceScope>>) {
        let context = PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        };
        let scope = PatResourceScope(std::sync::Arc::new(
            regex::Regex::new(r"\ATENANT:tenant-a:mediators:mediator-a\z").unwrap(),
        ));
        (Some(Extension(context)), Some(Extension(scope)))
    }

    #[test]
    fn acceptor_mediator_in_scope_active_and_registered_is_accepted() {
        let (context, scope) = tenant_a_caller();
        let mediator = check_acceptor_mediator(
            "mediator-a",
            Some(acceptor_mediator("tenant-a")),
            Some("tenant-a"),
            &context,
            &scope,
        )
        .unwrap();
        assert_eq!(mediator.id, "mediator-a");
        assert_eq!(mediator.did, "did:example:acceptor-mediator");
    }

    #[test]
    fn acceptor_mediator_outside_caller_tenant_is_indistinguishable_from_unknown() {
        let (context, scope) = tenant_a_caller();
        let out_of_scope = check_acceptor_mediator(
            "mediator-a",
            Some(acceptor_mediator("tenant-b")),
            Some("tenant-a"),
            &context,
            &scope,
        )
        .unwrap_err();
        let unknown = check_acceptor_mediator("mediator-a", None, Some("tenant-a"), &context, &scope).unwrap_err();

        assert_eq!(out_of_scope, (StatusCode::BAD_REQUEST, "Mediator not found: mediator-a".to_string()));
        assert_eq!(out_of_scope, unknown);
    }

    #[test]
    fn acceptor_mediator_outside_token_resource_scope_is_rejected_as_unknown() {
        let (context, _) = tenant_a_caller();
        let other_resource_only = Some(Extension(PatResourceScope(std::sync::Arc::new(
            regex::Regex::new(r"\ATENANT:tenant-a:mediators:mediator-b\z").unwrap(),
        ))));

        let error = check_acceptor_mediator(
            "mediator-a",
            Some(acceptor_mediator("tenant-a")),
            Some("tenant-a"),
            &context,
            &other_resource_only,
        )
        .unwrap_err();

        assert_eq!(error, (StatusCode::BAD_REQUEST, "Mediator not found: mediator-a".to_string()));
    }

    #[test]
    fn acceptor_mediator_disabled_or_unregistered_gets_one_generic_message() {
        let (context, scope) = tenant_a_caller();
        let mut disabled = acceptor_mediator("tenant-a");
        disabled.status = crate::mediators::types::MediatorStatus::Disabled;
        let mut unregistered = acceptor_mediator("tenant-a");
        unregistered.our_did = None;
        unregistered.our_secrets = None;

        let expected = (StatusCode::BAD_REQUEST, "Selected mediator is unavailable".to_string());
        assert_eq!(
            check_acceptor_mediator("mediator-a", Some(disabled), Some("tenant-a"), &context, &scope).unwrap_err(),
            expected
        );
        assert_eq!(
            check_acceptor_mediator("mediator-a", Some(unregistered), Some("tenant-a"), &context, &scope).unwrap_err(),
            expected
        );
    }

    #[test]
    fn an_appliance_caller_cannot_home_a_tenant_gateway_on_another_tenants_mediator() {
        let error =
            check_acceptor_mediator("mediator-a", Some(acceptor_mediator("tenant-a")), Some("tenant-b"), &None, &None)
                .unwrap_err();

        assert_eq!(error, (StatusCode::BAD_REQUEST, "Mediator not found: mediator-a".to_string()));
    }

    #[test]
    fn a_global_gateway_cannot_use_a_tenant_mediator() {
        let error =
            check_acceptor_mediator("mediator-a", Some(acceptor_mediator("tenant-a")), None, &None, &None).unwrap_err();

        assert_eq!(error, (StatusCode::BAD_REQUEST, "Mediator not found: mediator-a".to_string()));
    }

    #[test]
    fn a_tenant_gateway_may_use_a_global_mediator() {
        let (context, _) = tenant_a_caller();
        let mut global = acceptor_mediator("tenant-a");
        global.tenant_id = None;

        let mediator = check_acceptor_mediator("mediator-a", Some(global), Some("tenant-a"), &context, &None).unwrap();

        assert_eq!(mediator.tenant_id, None);
    }

    fn paired_connection_point(
        id: &str,
        cp_type: crate::gateways::connection_points::types::ConnectionPointType,
        peer_key: &str,
        peer_did: &str,
    ) -> crate::gateways::connection_points::types::GatewayConnectionPoint {
        let mut point = crate::gateways::connection_points::types::GatewayConnectionPoint::new(
            "gw".to_string(),
            "med".to_string(),
            format!("did:web:{id}.envelope-tests.example"),
            id.to_string(),
            String::new(),
            String::new(),
            String::new(),
            serde_json::json!({ peer_key: peer_did }),
            None,
            cp_type,
            String::new(),
        );
        point.id = id.to_string();
        point
    }

    #[tokio::test]
    async fn a_remote_gateways_peer_envelope_is_the_latest_record_toward_its_connection_points() {
        use crate::gateways::connection_points::types::ConnectionPointType::{OobAcceptor, OobResponder};
        use crate::gateways::peer_envelope::PeerEnvelopeStore;

        let storage = tempfile::tempdir().unwrap();
        let store = PeerEnvelopeStore::new(storage.path().to_path_buf(), false)
            .await
            .unwrap();
        let responder = paired_connection_point(
            "cp-responder",
            OobResponder,
            "acceptor_secure_did",
            "did:web:acceptor.envelope-tests.example",
        );
        let acceptor = paired_connection_point(
            "cp-acceptor",
            OobAcceptor,
            "inviter_secure_did",
            "did:web:inviter.envelope-tests.example",
        );
        let points = [responder.clone(), acceptor.clone()];
        let mut remote = Gateway::new(
            "peer".into(),
            String::new(),
            "did:web:gateway.envelope-tests.example".into(),
            GatewayType::Remote,
        );
        let own = Gateway::new(
            "self".into(),
            String::new(),
            "did:web:self.envelope-tests.example".into(),
            GatewayType::SelfGateway,
        );
        let pause = || tokio::time::sleep(std::time::Duration::from_millis(10));
        let latest = |gateway: &Gateway| peer_envelope_in(&store, gateway, &points).map(|record| record.peer_did);

        assert_eq!(latest(&remote), None, "nothing recorded yet");

        store
            .observe("did:web:acceptor.envelope-tests.example", &responder.connection_point_did, true)
            .await
            .unwrap();
        assert_eq!(latest(&remote).as_deref(), Some("did:web:acceptor.envelope-tests.example"));

        pause().await;
        store
            .observe("did:web:inviter.envelope-tests.example", &acceptor.connection_point_did, true)
            .await
            .unwrap();
        assert_eq!(latest(&remote).as_deref(), Some("did:web:inviter.envelope-tests.example"), "the most recent");

        pause().await;
        store
            .observe("did:web:stranger.envelope-tests.example", &acceptor.connection_point_did, true)
            .await
            .unwrap();
        assert_eq!(
            latest(&remote).as_deref(),
            Some("did:web:inviter.envelope-tests.example"),
            "a DID that is neither a recorded peer nor the gateway's is not read"
        );

        pause().await;
        store
            .observe("did:web:gateway.envelope-tests.example", &responder.connection_point_did, true)
            .await
            .unwrap();
        assert_eq!(
            latest(&remote).as_deref(),
            Some("did:web:gateway.envelope-tests.example"),
            "the gateway's own DID counts"
        );

        remote.did = String::new();
        assert_eq!(
            latest(&remote).as_deref(),
            Some("did:web:inviter.envelope-tests.example"),
            "a gateway without a DID contributes none"
        );
        assert_eq!(latest(&own), None, "the self gateway has no peer");
    }
}

/// Request body for connecting to a gateway via OOB
#[derive(Debug, Deserialize)]
pub struct ConnectViaOOBRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub oob_url: String,
    pub secret: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub did_method: Option<crate::gateways::connection_points::types::ConnectionPointDidMethod>,
    /// Mediator (by id) to home the acceptor's permanent connection point on.
    /// Omitted, the acceptor uses the inviter's mediator.
    #[serde(default)]
    pub acceptor_mediator_id: Option<String>,
    /// Stop after minting the handshake and permanent DIDs, before the first
    /// mediator call, so the inviter's mediator can admit both. The handshake is
    /// sent by `POST /v1/gateways/{id}/continue`.
    #[serde(default)]
    pub await_mediator_access: bool,
}

/// An error answer of accepting a link: a status and text, or a DID method the
/// mediators can't resolve, answered as JSON.
#[derive(Debug)]
pub enum ConnectError {
    Status(StatusCode, String),
    DidMethodUnreachable(crate::gateways::connection_points::did_reach::DidMethodUnreachable),
}

impl From<(StatusCode, String)> for ConnectError {
    fn from((status, message): (StatusCode, String)) -> Self {
        Self::Status(status, message)
    }
}

impl From<crate::gateways::connection_points::did_reach::DidMethodUnreachable> for ConnectError {
    fn from(refusal: crate::gateways::connection_points::did_reach::DidMethodUnreachable) -> Self {
        Self::DidMethodUnreachable(refusal)
    }
}

impl axum::response::IntoResponse for ConnectError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Status(status, message) => (status, message).into_response(),
            Self::DidMethodUnreachable(refusal) => refusal.into_response(),
        }
    }
}

/// Looks up and validates the acceptor mediator, returning its DID and the
/// endpoint the permanent connection point advertises.
async fn resolve_acceptor_mediator<M: crate::mediators::MediatorStore>(
    mediator_store: &M,
    mediator_id: &str,
    gateway_tenant_id: Option<&str>,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> Result<(String, String), (StatusCode, String)> {
    let mediator = mediator_store
        .get(mediator_id)
        .await
        .map_err(|e| {
            error!(mediator_id, error = %e, "Failed to look up acceptor mediator");
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to look up mediator".to_string())
        })?;
    let mediator = check_acceptor_mediator(mediator_id, mediator, gateway_tenant_id, context, scope)?;
    let endpoint = crate::gateways::connection_points::handlers::resolve_mediator_endpoint(
        &mediator.did,
        mediator.did_document.as_ref(),
    )
    .map_err(|e| {
        warn!(mediator_id, error = %e, "Acceptor mediator endpoint could not be resolved");
        (StatusCode::BAD_REQUEST, ACCEPTOR_MEDIATOR_UNAVAILABLE.to_string())
    })?;
    Ok((mediator.did, endpoint))
}

const ACCEPTOR_MEDIATOR_UNAVAILABLE: &str = "Selected mediator is unavailable";

/// Validates the mediator named by `ConnectViaOOBRequest::acceptor_mediator_id`.
///
/// An unknown mediator, one outside the caller's tenant or resource scope, and
/// one the gateway's tenant may not reference (a tenant gateway may use its own
/// tenant's mediators or global ones, a global gateway only global ones) get the
/// same `400`, so a scoped caller cannot learn that the mediator exists. An
/// in-scope mediator that is not Active or not registered (`our_did` /
/// `our_secrets`) gets one generic message; the detail is logged server-side.
fn check_acceptor_mediator(
    mediator_id: &str,
    mediator: Option<crate::mediators::types::Mediator>,
    gateway_tenant_id: Option<&str>,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> Result<crate::mediators::types::Mediator, (StatusCode, String)> {
    let not_found = || (StatusCode::BAD_REQUEST, format!("Mediator not found: {}", mediator_id));
    let mediator = mediator.ok_or_else(not_found)?;
    if !mediator_allowed(&mediator, context, scope) || !can_reference(gateway_tenant_id, mediator.tenant_id.as_deref())
    {
        return Err(not_found());
    }
    if mediator.status != crate::mediators::types::MediatorStatus::Active
        || mediator.our_did.is_none()
        || mediator.our_secrets.is_none()
    {
        warn!(
            "Rejecting acceptor_mediator_id '{}': mediator '{}' unavailable (status={:?}, registered={})",
            mediator_id,
            mediator.name,
            mediator.status,
            mediator.our_did.is_some() && mediator.our_secrets.is_some()
        );
        return Err((StatusCode::BAD_REQUEST, ACCEPTOR_MEDIATOR_UNAVAILABLE.to_string()));
    }
    Ok(mediator)
}

/// For a provided acceptor mediator (one the directory created), takes the DID's
/// lock, the one deleting and creating on that record use, and checks under it
/// that the record still exists and is usable. The caller holds the guard until
/// the pairing that names the record is persisted, so a delete cannot slip in
/// between the first check and that write. Any other mediator needs no lock.
async fn lock_provided_acceptor_mediator<M: crate::mediators::MediatorStore>(
    mediator_store: &M,
    mediator_id: &str,
    gateway_tenant_id: Option<&str>,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> Result<Option<crate::mediators::handlers::DidGuard>, (StatusCode, String)> {
    let lookup_failed = |e: anyhow::Error| {
        error!(mediator_id, error = %e, "Failed to look up acceptor mediator");
        (StatusCode::INTERNAL_SERVER_ERROR, "Failed to look up mediator".to_string())
    };
    let selected = mediator_store
        .get(mediator_id)
        .await
        .map_err(lookup_failed)?
        .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("Mediator not found: {}", mediator_id)))?;
    if !selected.provided {
        return Ok(None);
    }
    let provided = selected;
    let guard = crate::mediators::handlers::lock_did(&provided.did).await;
    let current = mediator_store
        .get(mediator_id)
        .await
        .map_err(lookup_failed)?;
    check_acceptor_mediator(mediator_id, current, gateway_tenant_id, context, scope)?;
    Ok(Some(guard))
}

/// Removes the key directories this request generated for its identities. For
/// did:webvh the DID log and the identity record stay behind, as they do when a
/// connection point is deleted.
async fn remove_generated_identities(
    keys_root: &str,
    identity_ids: &[uuid::Uuid],
) {
    for id in identity_ids {
        let directory = std::path::Path::new(keys_root).join(id.to_string());
        if let Err(e) = tokio::fs::remove_dir_all(&directory).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            warn!("Could not remove the identity keys of a refused request: {e}");
        }
    }
}

/// What an acceptance that does not finish leaves behind, and how it is removed: the
/// pairing, the temporary connection point, the pending gateway, the DIDComm client and
/// the generated keys. It starts only after an outstanding write of the temporary point
/// has ended, so that write cannot store the point after the cleanup removed its gateway
/// and keys.
struct AcceptanceCleanup<S, P> {
    pending_store: Arc<crate::gateways::PendingConnectionStore>,
    cp_store: Arc<P>,
    store: Arc<S>,
    atm: Arc<affinidi_messaging_sdk::ATM>,
    keys_root: String,
    key_ids: [uuid::Uuid; 2],
    pending_id: String,
    temp_cp_id: String,
    pending_gateway_id: String,
    /// Resolves when the write handed to its own task ends, stored or not.
    write_done: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl<S: GatewayStore, P: ConnectionPointStore> AcceptanceCleanup<S, P> {
    async fn run(mut self) {
        if let Some(write_done) = self.write_done.take() {
            // Resolves with an error when the write's sender is dropped, which is the signal.
            let _ = write_done.await;
        }
        self.pending_store
            .remove(&self.pending_id)
            .await;
        if let Err(e) = self
            .cp_store
            .delete(&self.temp_cp_id)
            .await
        {
            warn!("Could not remove the temporary connection point of a failed attempt: {e}");
        }
        if let Ok(Some(orphan)) = self
            .store
            .get(&self.pending_gateway_id)
            .await
            && matches!(orphan.status, GatewayStatus::Pending | GatewayStatus::AwaitingMediatorAccess)
            && let Err(e) = self
                .store
                .delete(&orphan.id)
                .await
        {
            warn!("Could not remove the pending gateway of a failed attempt: {e}");
        }
        self.atm
            .graceful_shutdown()
            .await;
        remove_generated_identities(&self.keys_root, &self.key_ids).await;
    }
}

/// Runs the cleanup unless the acceptance finished. A request that is cancelled drops the
/// guard, which then runs the cleanup on its own task, so nothing depends on the client
/// staying connected.
struct AcceptanceGuard<S: GatewayStore + 'static, P: ConnectionPointStore + 'static>(Option<AcceptanceCleanup<S, P>>);

impl<S: GatewayStore + 'static, P: ConnectionPointStore + 'static> AcceptanceGuard<S, P> {
    async fn undo(mut self) {
        if let Some(cleanup) = self.0.take()
            && let Err(e) = tokio::spawn(cleanup.run()).await
        {
            warn!("Could not finish the cleanup of a failed attempt: {e}");
        }
    }

    fn finished(mut self) {
        self.0 = None;
    }

    /// For a write of the temporary point that runs on its own task: the cleanup waits
    /// until the returned sender is dropped, so the write must own it until it ends.
    fn write_barrier(&mut self) -> tokio::sync::oneshot::Sender<()> {
        let (done, wait) = tokio::sync::oneshot::channel();
        if let Some(cleanup) = self.0.as_mut() {
            cleanup.write_done = Some(wait);
        }
        done
    }
}

impl<S: GatewayStore + 'static, P: ConnectionPointStore + 'static> Drop for AcceptanceGuard<S, P> {
    fn drop(&mut self) {
        if let Some(cleanup) = self.0.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(cleanup.run());
        }
    }
}

/// Response for connecting to a gateway via OOB
#[derive(Debug, Serialize)]
pub struct ConnectViaOOBResponse {
    pub gateway: Gateway,
    /// Present while the gateway waits for the mediator to admit its DIDs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mediator_access: Option<crate::gateways::mediator_access::MediatorAccess>,
}

/// Refuses `did_method` when a mediator the acceptance's new DIDs sign in to can't
/// fetch them: the temporary DID signs in to the inviter's mediator, and the permanent
/// one to the acceptor mediator, which is the inviter's when none was chosen.
fn check_acceptance_reach(
    did_method: &crate::gateways::connection_points::types::ConnectionPointDidMethod,
    did_domain: &str,
    inviter_endpoint: &str,
    acceptor_endpoint: Option<&str>,
) -> Result<(), crate::gateways::connection_points::did_reach::DidMethodUnreachable> {
    crate::gateways::connection_points::did_reach::check_did_method_reach(
        did_method,
        did_domain,
        &[inviter_endpoint, acceptor_endpoint.unwrap_or(inviter_endpoint)],
    )
}

/// The base URL of the mediator that serves an OOB invitation URL.
fn invitation_mediator_endpoint(oob_url: &str) -> Result<String, (StatusCode, String)> {
    oob_url
        .split("/oob")
        .next()
        .map(str::to_string)
        .ok_or_else(|| {
            error!("❌ Invalid OOB URL format - missing /oob path");
            (StatusCode::BAD_REQUEST, "Invalid OOB URL format".to_string())
        })
}

/// The temporary connection point that receives the inviter's connection-accepted.
/// Its `oob_message` keeps what finalising the pairing needs.
struct TemporaryPoint<'a> {
    id: &'a str,
    gateway_id: &'a str,
    temporary_did: &'a str,
    inviter_temporary_did: &'a str,
    their_mediator_did: &'a str,
    expires_at: chrono::DateTime<chrono::Utc>,
    secure_cp_id: &'a str,
    secure_did: &'a str,
    secure_mediator_did: &'a str,
    secure_mediator_id: Option<&'a str>,
    did_method: &'a crate::gateways::connection_points::types::ConnectionPointDidMethod,
}

impl TemporaryPoint<'_> {
    fn record(&self) -> super::connection_points::types::GatewayConnectionPoint {
        let mut point = super::connection_points::types::GatewayConnectionPoint::new(
            self.gateway_id.to_string(),
            self.their_mediator_did
                .to_string(),
            self.temporary_did.to_string(),
            format!("Temporary listener for pending gateway {}", &self.gateway_id[..8.min(self.gateway_id.len())]),
            format!(
                "Awaiting connection-accepted from {}",
                &self.inviter_temporary_did[self
                    .inviter_temporary_did
                    .len()
                    .saturating_sub(12)..]
            ),
            String::new(),
            String::new(),
            serde_json::json!({
                "expires_at": self.expires_at,
                "pending_gateway_id": self.gateway_id,
                "secure_cp_id": self.secure_cp_id,
                "secure_did": self.secure_did,
                "secure_mediator_did": self.secure_mediator_did,
                "secure_mediator_id": self.secure_mediator_id,
            }),
            None,
            super::connection_points::types::ConnectionPointType::System,
            String::new(),
        );
        point.id = self.id.to_string();
        point.did_method = self.did_method.clone();
        point.mediator_did = Some(
            self.their_mediator_did
                .to_string(),
        );
        point
    }
}

/// What the connection-setup of an acceptance needs.
struct ConnectionSetup<'a> {
    temporary_did: &'a str,
    secure_did: &'a str,
    secure_secrets: &'a [affinidi_tdk_common::secrets_resolver::secrets::Secret],
    inviter_temporary_did: &'a str,
    invitation_id: &'a str,
    secret: &'a str,
    their_mediator_did: &'a str,
}

/// Sends the acceptor's connection-setup to the inviter from the temporary DID,
/// after opening the temporary DID's inbox so the inviter's connection-accepted
/// reaches it.
async fn send_connection_setup(
    didcomm_client: &mut crate::comm::didcomm::client::DIDCommClient,
    setup: &ConnectionSetup<'_>,
    vc_issuer: &crate::identity::VCIssuer,
    listener_manager: Option<&Arc<ConnectionPointListenerManager>>,
    mediator_directory: Option<&Arc<crate::event_hook::MediatorDirectory>>,
) -> Result<(), (StatusCode, String)> {
    // Step 8: Build connection-setup message
    info!("📝 Step 8: Building connection-setup message...");

    use affinidi_messaging_didcomm::Message as DIDCommMessage;
    use serde_json::json;

    use crate::gateways::connection_points::message_processor::{channel_did_proof_challenge, sign_channel_did_proof};

    // The thread id doubles as the attestation nonce so the inviter can bind
    // the attestation to this exact message.
    let connection_thid = uuid::Uuid::new_v4().to_string();
    let issuer_attestation = crate::gateways::issuer_attestation::build_issuer_attestation(
        vc_issuer,
        setup.secure_did,
        setup.inviter_temporary_did,
        &connection_thid,
    )
    .await
    .map_err(|e| {
        error!("❌ Failed to build issuer attestation: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to build issuer attestation: {}", e))
    })?;

    // Independent of the attestation above: the attestation binds this
    // appliance's identity VC to the channel, this proves control of the
    // key behind the channel_did the body claims.
    let channel_did_proof = sign_channel_did_proof(
        setup.secure_secrets,
        &channel_did_proof_challenge(setup.temporary_did, setup.inviter_temporary_did, setup.secure_did),
    )
    .map_err(|e| {
        error!("❌ Failed to sign channel_did proof: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to sign channel_did proof: {}", e))
    })?;

    let connection_message = DIDCommMessage::build(
        uuid::Uuid::new_v4().to_string(),
        MessageType::ConnectionSetup.to_string(),
        json!({
            "channel_did": setup.secure_did,
            "secret": setup.secret,
            "issuer_attestation": issuer_attestation,
            "channel_did_proof": channel_did_proof,
        }),
    )
    .from(
        setup
            .temporary_did
            .to_string(),
    )
    .to(setup
        .inviter_temporary_did
        .to_string())
    .thid(connection_thid)
    .pthid(
        setup
            .invitation_id
            .to_string(),
    )
    .finalize();

    info!("✓ Connection-setup message built:");
    info!("    Message ID: {}", connection_message.id);
    info!("    Type: {}", connection_message.typ);
    info!("    From: {}", setup.temporary_did);
    info!("    To: {}", setup.inviter_temporary_did);
    info!("    Body: channel_did={}", setup.secure_did);
    info!("    Body: secret=[REDACTED]");
    info!("");

    // Step 9: Pre-resolve and cache the inviter's DID document
    info!("🔍 Step 9: Pre-resolving inviter's DID document for encryption...");
    info!("  Target DID: {}", setup.inviter_temporary_did);

    let did_cache = listener_manager
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Listener manager not available".to_string()))?
        .get_did_cache();

    match did_cache
        .resolve_and_cache_for_atm(setup.inviter_temporary_did, didcomm_client.tdk_state())
        .await
    {
        Ok((_, was_cached)) => {
            if was_cached {
                info!("✓ Using cached DID document for {}", setup.inviter_temporary_did);
            } else {
                info!("✓ DID document resolved and cached for {}", setup.inviter_temporary_did);
            }
        }
        Err(e) => {
            error!("❌ Failed to resolve inviter's DID document: {}", e);
            return Err((StatusCode::SERVICE_UNAVAILABLE, format!("Cannot resolve inviter's DID document: {}", e)));
        }
    }
    info!("");

    // Step 10: Register profile and send message via DIDCommClient
    info!("📤 Step 10: Connecting to inviter's mediator and sending message...");
    info!("  Target mediator DID: {}", setup.their_mediator_did);
    info!("  Target recipient DID: {}", setup.inviter_temporary_did);

    didcomm_client
        .register_profile()
        .await
        .map_err(|e| {
            error!("❌ Failed to register profile with mediator: {}", e);
            (StatusCode::UNAUTHORIZED, format!("Failed to register profile: {}", e))
        })?;
    info!("  ✓ Profile registered with mediator");

    // Open ACL so the inviter's connection-accepted can reach us on mediators
    // with explicit-allow defaults (the temporary listener is System type and
    // ws_listener skips ACL setup for that type).
    match set_acl_to_allow_everything_and_more_retrying(
        didcomm_client.atm(),
        Arc::clone(didcomm_client.profile()),
        crate::gateways::connection_points::first_call_retry::policy_for_listed(
            mediator_directory,
            setup.their_mediator_did,
        )
        .await,
    )
    .await
    {
        Ok(()) => info!("  ✓ ACL set to allow-all for temporary DID"),
        // Not fatal: on a mediator whose default already admits the inviter
        // the handshake still works.
        Err(e) => warn!(
            "  ⚠️  Could not open the temporary DID's inbox on the mediator: {}. \
             The inviter's connection-accepted may be refused; continuing.",
            e
        ),
    }

    didcomm_client
        .pack_and_send_message(&connection_message, setup.inviter_temporary_did, setup.temporary_did)
        .await
        .map_err(|e| {
            error!("❌ Failed to send connection-setup: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to send connection-setup".to_string())
        })?;

    info!("✓ Connection-setup sent successfully to inviter's mediator");
    info!("");
    Ok(())
}

/// The temporary connection point of a gateway paused for mediator access.
async fn paused_temporary_point<P: ConnectionPointStore>(
    cp_store: &P,
    gateway_id: &str,
) -> Result<Option<super::connection_points::types::GatewayConnectionPoint>, (StatusCode, String)> {
    Ok(cp_store
        .list_by_gateway(gateway_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list connection points: {}", e)))?
        .into_iter()
        .find(|point| point.awaiting_mediator_access))
}

/// The DIDs a paused acceptance waits for: the handshake DID on the inviter's
/// mediator and the permanent DID on its own.
fn acceptance_access(
    temporary_point: &super::connection_points::types::GatewayConnectionPoint,
    mediator_name: String,
) -> crate::gateways::mediator_access::MediatorAccess {
    use crate::gateways::mediator_access::{AwaitedDid, DidRole, MediatorAccess};
    let mediator_did = temporary_point
        .mediator_did
        .clone()
        .unwrap_or_else(|| {
            temporary_point
                .mediator_id
                .clone()
        });
    let mut dids = vec![AwaitedDid {
        role: DidRole::Temporary,
        did: temporary_point
            .connection_point_did
            .clone(),
        mediator_did: mediator_did.clone(),
        mediator_name: String::new(),
    }];
    if let Some(reserved) = &temporary_point.reserved_permanent {
        dids.push(AwaitedDid {
            role: DidRole::Permanent,
            did: reserved.did.clone(),
            mediator_did: reserved.mediator_did.clone(),
            mediator_name: String::new(),
        });
    }
    MediatorAccess {
        mediator_did,
        mediator_name,
        dids,
        expires_at: temporary_point.recorded_expires_at(),
    }
}

async fn mediator_document_of<M: crate::mediators::MediatorStore>(
    mediator_store: &M,
    mediator_did: &str,
) -> Option<serde_json::Value> {
    mediator_store
        .list_all()
        .await
        .ok()?
        .into_iter()
        .find(|mediator| mediator.did == mediator_did)
        .and_then(|mediator| mediator.did_document)
}

/// Only a peer pairing can pause for mediator access; the payment route refuses it.
fn pause_allowed_for(
    role: GatewayRole,
    await_mediator_access: bool,
) -> Result<(), (StatusCode, String)> {
    if await_mediator_access && role == GatewayRole::Payment {
        return Err((StatusCode::BAD_REQUEST, "await_mediator_access is available for peer gateways only".to_string()));
    }
    Ok(())
}

/// Connect to a remote gateway using an OOB (Out-of-Band) invitation link
pub async fn connect_via_oob<
    S: GatewayStore + 'static,
    P: ConnectionPointStore + 'static,
    M: crate::mediators::MediatorStore,
>(
    Extension(store): Extension<Arc<S>>,
    Extension(cp_store): Extension<Arc<P>>,
    Extension(mediator_store): Extension<Arc<M>>,
    Extension(vc_issuer): Extension<Arc<crate::identity::VCIssuer>>,
    Extension(bootstrap_config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(network_config): Extension<Arc<crate::config::NetworkConfig>>,
    Extension(pending_store): Extension<Arc<crate::gateways::PendingConnectionStore>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Extension(mediator_directory): Extension<Option<Arc<crate::event_hook::MediatorDirectory>>>,
    #[cfg(feature = "didwebvh")] Extension(log_storage): Extension<
        Option<std::sync::Arc<dyn crate::storage::DidLogStorage>>,
    >,
    #[cfg(feature = "didwebvh")] Extension(identity_store): Extension<
        Option<std::sync::Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>,
    >,
    pat: Option<Extension<PatContext>>,
    role_scope: Option<Extension<GatewayRoleScope>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut req): Json<ConnectViaOOBRequest>,
) -> Result<Json<ConnectViaOOBResponse>, ConnectError> {
    let role = scoped_role(&role_scope);
    pause_allowed_for(role, req.await_mediator_access)?;
    req.tenant_id = tenant_for_create(req.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| (StatusCode::FORBIDDEN, message.to_string()))?;
    let pending_gateway_id = uuid::Uuid::new_v4().to_string();
    if !scope_allows_resource(
        resource_scope(&scope),
        tenant_context(&context),
        ResourceKind::Gateways,
        &pending_gateway_id,
    ) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".to_string()).into());
    }
    let acceptor_mediator = match req
        .acceptor_mediator_id
        .as_deref()
    {
        Some(mediator_id) => Some(
            resolve_acceptor_mediator(mediator_store.as_ref(), mediator_id, req.tenant_id.as_deref(), &context, &scope)
                .await?,
        ),
        None => None,
    };
    info!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    info!("🔗 Starting OOB connection flow (ACCEPTOR role)");
    info!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    info!("  OOB URL: {}", req.oob_url);
    info!("  Gateway Name: {}", req.name);
    info!("  Gateway Description: {}", req.description);
    info!("  IMPORTANT: The handshake always uses the inviter's mediator (from OOB URL)");
    info!("  The permanent connection uses the acceptor's own mediator when acceptor_mediator_id is set,");
    info!("  otherwise it falls back to the inviter's mediator (shared mediator mode)");
    info!("");

    // Enforce the appliance limit of this kind of gateway before starting the OOB handshake.
    crate::config::enforce_add(role.limit_dimension())
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e.message()))?;

    // Step 1: Retrieve OOB invitation (simple HTTP GET, no ATM needed)
    info!("📥 Step 1: Retrieving OOB invitation from URL...");
    info!("  Initializing TDK shared state for DID caching...");
    let tdk = Arc::new(
        affinidi_tdk_common::TDKSharedState::new(crate::gateways::did_cache::headless_tdk_config().map_err(|e| {
            error!("❌ Failed to build TDK config: {:?}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to build TDK config: {:?}", e))
        })?)
        .await
        .map_err(|e| {
            error!("❌ Failed to create TDK shared state: {:?}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create TDK shared state: {:?}", e))
        })?,
    );
    info!("  URL: {}", req.oob_url);
    let invitation_message = crate::comm::didcomm::client::DIDCommClient::retrieve_oob_invite(&req.oob_url)
        .await
        .map_err(|e| {
            error!("❌ Failed to retrieve OOB invitation: {:?}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to retrieve OOB invitation: {:?}", e))
        })?;

    info!("✓ OOB invitation retrieved successfully");
    let invitation_expires_at =
        crate::gateways::mediator_access::invitation_expiry(invitation_message.expires_time, chrono::Utc::now());
    info!("  Invitation ID: {}", invitation_message.id);
    info!("  Invitation from: {:?}", invitation_message.from);
    info!("  Invitation type: {}", invitation_message.typ);
    info!("");

    // Step 2: Extract inviter's temporary DID (used for handshake)
    info!("🔍 Step 2: Extracting inviter's temporary DID...");
    let inviter_temporary_did = invitation_message
        .from
        .ok_or_else(|| {
            error!("❌ Invitation missing 'from' field");
            (StatusCode::BAD_REQUEST, "Invitation missing 'from' field".to_string())
        })?;

    info!("✓ Inviter's temporary DID extracted: {}", inviter_temporary_did);
    info!("");

    // Check if already connected
    info!("🔍 Step 3: Checking for existing gateway connection...");
    if let Ok(Some(existing_gateway)) = store
        .get_by_did(&inviter_temporary_did)
        .await
    {
        if !gateway_allowed(&existing_gateway, &context, &scope) {
            return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()).into());
        }
        if existing_gateway.role != role {
            return Err((
                StatusCode::CONFLICT,
                "This connection point is already connected as a gateway of another kind".to_string(),
            )
                .into());
        }
        info!("⚠️  Gateway already exists for DID {}", inviter_temporary_did);
        info!("  Gateway ID: {}", existing_gateway.id);
        info!("  Returning existing gateway instead of creating new connection");
        let mediator_access = match existing_gateway.status {
            GatewayStatus::AwaitingMediatorAccess => {
                match paused_temporary_point(cp_store.as_ref(), &existing_gateway.id).await? {
                    Some(point) => {
                        let name = crate::gateways::mediator_access::mediator_name(
                            mediator_store.as_ref(),
                            point
                                .mediator_did
                                .as_deref()
                                .unwrap_or_default(),
                        )
                        .await;
                        Some(
                            crate::gateways::mediator_access::name_each_mediator(
                                mediator_store.as_ref(),
                                acceptance_access(&point, name),
                            )
                            .await,
                        )
                    }
                    None => None,
                }
            }
            _ => None,
        };
        return Ok(Json(ConnectViaOOBResponse {
            gateway: existing_gateway,
            mediator_access,
        }));
    }
    info!("✓ No existing gateway found - proceeding with new connection");
    info!("");

    // Step 4: Extract inviter's mediator from OOB URL
    info!("🔍 Step 4: Extracting inviter's mediator endpoint from OOB URL...");
    let their_mediator_endpoint = invitation_mediator_endpoint(&req.oob_url)?;
    debug!("  Mediator endpoint: {}", their_mediator_endpoint);

    // Convert mediator endpoint to DID (replace / with : for did:web format)
    // https://fabric-mediator-1.example.com/mediator/v1 -> did:web:fabric-mediator-1.example.com:mediator:v1:.well-known
    let their_mediator_did = fetch_mediator_did_from_url(&their_mediator_endpoint)
        .await
        .map_err(|e| {
            error!("❌ Failed to fetch inviter's mediator DID from URL: {}", e);
            (StatusCode::BAD_REQUEST, format!("Failed to fetch inviter's mediator DID from URL: {}", e))
        })?;

    debug!("✓ Inviter's mediator DID: {}", their_mediator_did);

    let their_mediator_did_document = match mediator_store
        .list_all()
        .await
    {
        Ok(mediators) => mediators
            .into_iter()
            .find(|mediator| mediator.did == their_mediator_did)
            .and_then(|mediator| mediator.did_document),
        Err(e) => {
            warn!("Failed to list configured mediators while preloading inviter mediator DID document: {}", e);
            None
        }
    };

    if let Some(did_document) = their_mediator_did_document.clone() {
        crate::comm::didcomm::mediator::cache_did_document_in_tdk_state(&tdk, &their_mediator_did, did_document)
            .await
            .map_err(|e| {
                error!("❌ Failed to cache inviter mediator DID document: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to cache inviter mediator DID document: {}", e))
            })?;
        info!("✓ Inviter mediator DID document cached for ATM profile creation");
    } else {
        debug!(
            "No configured DID document found for inviter mediator {}; ATM will use live DID resolution",
            their_mediator_did
        );
    }

    info!("");

    let did_method = req
        .did_method
        .as_ref()
        .unwrap_or(&crate::gateways::connection_points::types::ConnectionPointDidMethod::Web);

    // Before any DID is minted: a mediator elsewhere can't fetch a did:web or did:webvh
    // document from a loopback DID domain.
    check_acceptance_reach(
        did_method,
        &network_config.did.domain,
        &their_mediator_endpoint,
        acceptor_mediator
            .as_ref()
            .map(|(_, endpoint)| endpoint.as_str()),
    )
    .inspect_err(|refusal| {
        warn!(
            did_method = refusal.did_method,
            did_host = %refusal.did_host,
            mediator_host = refusal.mediator_host.as_deref().unwrap_or("any"),
            "Refusing a gateway connection whose DIDs the mediator can't resolve"
        );
    })?;

    // Step 4.5: The permanent connection point is homed on the acceptor
    // mediator when one was selected, otherwise on the inviter's mediator. The
    // handshake (Steps 5, 9-11) always uses the inviter's mediator.
    info!("🔍 Step 4.5: Choosing the mediator for the permanent connection...");
    let (acceptor_mediator_did, acceptor_mediator_endpoint) = match acceptor_mediator {
        Some((did, endpoint)) => {
            debug!("  Using acceptor's own mediator: {} ({})", did, endpoint);
            (did, endpoint)
        }
        None => {
            info!("  No acceptor mediator selected - using the inviter's mediator (shared mediator mode)");
            (their_mediator_did.clone(), their_mediator_endpoint.clone())
        }
    };
    info!("");

    // Step 5: Create TWO DIDs for proper OOB flow
    info!("🔑 Step 5: Creating temporary DID for handshake...");
    info!("  DID #1: Temporary (ephemeral) - used only for initial handshake");

    let temp_cp_uuid = uuid::Uuid::new_v4();
    let temp_cp_id = temp_cp_uuid.to_string();
    info!("  Temporary CP ID: {}", temp_cp_id);
    info!("  Generating identity...");

    let (temporary_did, temp_secrets, _temp_doc) =
        crate::gateways::connection_points::handlers::generate_connection_point_identity(
            &temp_cp_id,
            &network_config.did.domain,
            std::path::Path::new(
                &bootstrap_config
                    .storage_paths
                    .connection_points,
            ),
            &their_mediator_endpoint,
            did_method,
            #[cfg(feature = "didwebvh")]
            log_storage.clone(),
            #[cfg(feature = "didwebvh")]
            identity_store.clone(),
        )
        .await
        .map_err(|e| {
            error!("❌ Failed to generate temporary DID: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to generate temporary DID: {}", e))
        })?;

    info!("✓ Temporary DID created: {}", temporary_did);
    info!("  Number of secrets: {}", temp_secrets.len());

    // Create DIDCommClient for the temporary DID (handles TDK, ATM, profiles internally)
    info!("  Creating DIDCommClient for temporary DID...");
    let mut didcomm_client = match crate::comm::didcomm::client::DIDCommClient::new_with_mediator_document(
        temporary_did.clone(),
        temp_secrets,
        Some(their_mediator_did.clone()),
        their_mediator_did_document,
        Some(format!("oob-acceptor-{}", temp_cp_id)),
    )
    .await
    {
        Ok(client) => client,
        Err(e) => {
            error!("❌ Failed to create DIDCommClient: {}", e);
            remove_generated_identities(
                &bootstrap_config
                    .storage_paths
                    .connection_points,
                &[temp_cp_uuid],
            )
            .await;
            return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create DIDCommClient: {}", e)).into());
        }
    };
    info!("✓ DIDCommClient created for temporary DID");
    info!("");

    // Step 6: Create secure DID #2 (permanent connection)
    info!("🔑 Step 6: Creating secure DID for permanent connection...");
    info!("  DID #2: Secure (permanent) - used for actual connection after handshake");
    debug!("  Homed on mediator: {}", acceptor_mediator_did);

    let secure_cp_uuid = uuid::Uuid::new_v4();
    let secure_cp_id = secure_cp_uuid.to_string();
    info!("  Secure CP ID: {}", secure_cp_id);
    info!("  Generating identity...");

    let secure_identity = crate::gateways::connection_points::handlers::generate_connection_point_identity(
        &secure_cp_id,
        &network_config.did.domain,
        std::path::Path::new(
            &bootstrap_config
                .storage_paths
                .connection_points,
        ),
        &acceptor_mediator_endpoint,
        did_method,
        #[cfg(feature = "didwebvh")]
        log_storage.clone(),
        #[cfg(feature = "didwebvh")]
        identity_store.clone(),
    )
    .await;
    let (secure_did, secure_secrets, _secure_doc) = match secure_identity {
        Ok(identity) => identity,
        Err(e) => {
            error!("❌ Failed to generate secure DID: {}", e);
            remove_generated_identities(
                &bootstrap_config
                    .storage_paths
                    .connection_points,
                &[temp_cp_uuid, secure_cp_uuid],
            )
            .await;
            return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to generate secure DID: {}", e)).into());
        }
    };

    info!("✓ Secure DID created: {}", secure_did);
    info!("");

    // Step 7: Store pending connection state (so we can complete handshake when connection-accepted arrives)
    info!("💾 Step 7: Storing pending connection state...");
    // Note: mediator_did is the mediator the permanent secure DID is homed on -
    // the acceptor's own mediator when acceptor_mediator_id was set (Step 4.5),
    // otherwise the inviter's mediator (shared-mediator fallback).
    // Keyed by this attempt's temporary connection point: acceptances of one invitation
    // must not share, overwrite or remove each other's pairing.
    let pending_connection = crate::gateways::PendingOOBConnection {
        id: temp_cp_id.clone(),
        invitation_id: invitation_message.id.clone(),
        our_temporary_did: temporary_did.clone(),
        our_secure_did: secure_did.clone(),
        their_temporary_did: inviter_temporary_did.clone(),
        their_secure_did: None, // Will be set when we receive connection-accepted
        their_issuer_did: None,
        mediator_did: acceptor_mediator_did.clone(), // Mediator the permanent secure DID is homed on
        connection_point_id: String::new(),          // No connection point needed for OOB
        role: crate::gateways::ConnectionRole::Acceptor,
        state: crate::gateways::ConnectionState::WaitingForResponse,
        created_at: chrono::Utc::now(),
        expires_at: invitation_expires_at,
        secure_cp_id: Some(secure_cp_id.clone()),
        temporary_cp_id: Some(temp_cp_id.clone()),
        mediator_record_id: req
            .acceptor_mediator_id
            .clone(),
    };

    info!("  Pending connection details:");
    info!("    ID: {}", pending_connection.id);
    info!("    Our temporary DID: {}", pending_connection.our_temporary_did);
    info!("    Our secure DID: {}", pending_connection.our_secure_did);
    info!("    Their temporary DID: {}", pending_connection.their_temporary_did);
    debug!("    Mediator DID: {}", pending_connection.mediator_did);
    info!("    Role: {:?}", pending_connection.role);
    info!("    State: {:?}", pending_connection.state);

    let mut cleanup = AcceptanceGuard(Some(AcceptanceCleanup {
        pending_store: pending_store.clone(),
        cp_store: cp_store.clone(),
        store: store.clone(),
        atm: didcomm_client.atm().clone(),
        keys_root: bootstrap_config
            .storage_paths
            .connection_points
            .clone(),
        key_ids: [temp_cp_uuid, secure_cp_uuid],
        pending_id: pending_connection.id.clone(),
        temp_cp_id: temp_cp_id.clone(),
        pending_gateway_id: pending_gateway_id.clone(),
        write_done: None,
    }));
    let acceptor_lock = match req
        .acceptor_mediator_id
        .as_deref()
    {
        Some(mediator_id) => {
            match lock_provided_acceptor_mediator(
                mediator_store.as_ref(),
                mediator_id,
                req.tenant_id.as_deref(),
                &context,
                &scope,
            )
            .await
            {
                Ok(lock) => lock,
                Err(refusal) => {
                    cleanup.undo().await;
                    return Err(refusal.into());
                }
            }
        }
        None => None,
    };
    let stored = match acceptor_lock {
        Some(guard) => {
            let pending_store = pending_store.clone();
            // Spawned so a cancelled request cannot release the lock while the write runs.
            // If the request is cancelled after the write, the pairing is not retired by
            // this handler; it stops holding the mediator record when it expires.
            tokio::spawn(async move {
                let _held_until_stored = guard;
                pending_store
                    .try_store(pending_connection)
                    .await
            })
            .await
            .map_err(|e| anyhow::anyhow!("the store task failed: {e}"))
            .and_then(|stored| stored)
        }
        None => {
            pending_store
                .try_store(pending_connection)
                .await
        }
    };
    if let Err(e) = stored {
        error!("Storing the pending connection failed: {e}");
        cleanup.undo().await;
        return Err((StatusCode::INTERNAL_SERVER_ERROR, "Failed to store the pending connection".to_string()).into());
    }
    info!("✓ Pending connection state stored");
    info!("");

    let temporary_point = TemporaryPoint {
        id: &temp_cp_id,
        gateway_id: &pending_gateway_id,
        temporary_did: &temporary_did,
        inviter_temporary_did: &inviter_temporary_did,
        their_mediator_did: &their_mediator_did,
        expires_at: invitation_expires_at,
        secure_cp_id: &secure_cp_id,
        secure_did: &secure_did,
        secure_mediator_did: &acceptor_mediator_did,
        secure_mediator_id: req
            .acceptor_mediator_id
            .as_deref(),
        did_method,
    };
    let temp_payload = crate::event_hook::ConnectionPointPayload::minted(
        &temp_cp_id,
        "Temporary listener for a pending gateway",
        "",
        &pending_gateway_id,
        "",
        &their_mediator_did,
        &temporary_did,
    );
    let event_hook = listener_manager
        .as_ref()
        .and_then(|manager| manager.event_hook().cloned());

    if req.await_mediator_access {
        let outcome: Result<Json<ConnectViaOOBResponse>, (StatusCode, String)> = async {
            let temp_announcement = crate::event_hook::CreationGuard::start(event_hook.clone(), temp_payload.clone());
            let mut point = temporary_point.record();
            point.awaiting_mediator_access = true;
            point.secret = req.secret.clone();
            point.oob_url = req.oob_url.clone();
            point.oob_message["invitation_id"] = serde_json::json!(invitation_message.id);
            point.oob_message["inviter_temporary_did"] = serde_json::json!(inviter_temporary_did);
            point.reserved_permanent = Some(super::connection_points::types::ReservedPermanent {
                cp_id: secure_cp_id.clone(),
                did: secure_did.clone(),
                mediator_id: req
                    .acceptor_mediator_id
                    .clone()
                    .unwrap_or_else(|| acceptor_mediator_did.clone()),
                mediator_did: acceptor_mediator_did.clone(),
                consumed: false,
            });

            let mut paused_gateway = Gateway::new(
                req.name.clone(),
                req.description.clone(),
                inviter_temporary_did.clone(),
                GatewayType::Remote,
            );
            paused_gateway.id = pending_gateway_id.clone();
            paused_gateway.tenant_id = req.tenant_id.clone();
            paused_gateway.status = GatewayStatus::AwaitingMediatorAccess;
            paused_gateway.role = role;
            store
                .create(&paused_gateway)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create gateway: {}", e)))?;

            // The reserved DID's announcement fails until the temporary point that
            // reserves it is stored.
            let reservation = point
                .reserved_permanent
                .as_ref()
                .map(|reserved| {
                    crate::event_hook::CreationGuard::start(
                        event_hook.clone(),
                        crate::event_hook::ConnectionPointPayload::reserved(&point, reserved),
                    )
                });
            let record = point.clone();
            let point_store = cp_store.clone();
            let write_done = cleanup.write_barrier();
            temp_announcement
                .complete(
                    async move {
                        let _write_done = write_done;
                        point_store
                            .create(&record)
                            .await
                    },
                    temp_payload,
                )
                .await
                .map_err(|e| {
                    (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create temporary connection point: {}", e))
                })?;
            // Handed over by the request: a request cancelled during the write reports the
            // reserved DID failed, and its cleanup removes the stored record after the write.
            if let Some(reservation) = reservation {
                reservation.hand_over();
            }

            info!("⏸  Gateway {} waits for the mediator to admit its DIDs", paused_gateway.id);
            let name =
                crate::gateways::mediator_access::mediator_name(mediator_store.as_ref(), &their_mediator_did).await;
            Ok(Json(ConnectViaOOBResponse {
                gateway: paused_gateway,
                mediator_access: Some(
                    crate::gateways::mediator_access::name_each_mediator(
                        mediator_store.as_ref(),
                        acceptance_access(&point, name),
                    )
                    .await,
                ),
            }))
        }
        .await;
        return match outcome {
            Ok(response) => {
                cleanup.finished();
                didcomm_client
                    .atm()
                    .graceful_shutdown()
                    .await;
                Ok(response)
            }
            Err(error) => {
                cleanup.undo().await;
                Err(error.into())
            }
        };
    }

    // From here on a refusal or failure retires the pairing, so a setup that never
    // got going cannot keep a provided mediator undeletable.
    let outcome: Result<Json<ConnectViaOOBResponse>, (StatusCode, String)> = async {
        let temp_announcement = crate::event_hook::CreationGuard::start(event_hook, temp_payload.clone());
        send_connection_setup(
            &mut didcomm_client,
            &ConnectionSetup {
                temporary_did: &temporary_did,
                secure_did: &secure_did,
                secure_secrets: &secure_secrets,
                inviter_temporary_did: &inviter_temporary_did,
                invitation_id: &invitation_message.id,
                secret: &req.secret,
                their_mediator_did: &their_mediator_did,
            },
            &vc_issuer,
            listener_manager.as_ref(),
            mediator_directory.as_ref(),
        )
        .await?;

        info!("⏳ Step 11: Creating pending gateway and temporary connection point listener...");
        info!("  The inviter will receive our connection-setup message");
        info!("  They will send connection-accepted back");

        // Create and store pending gateway FIRST (so we have the ID for the listener)
        let mut pending_gateway =
            Gateway::new(req.name.clone(), req.description.clone(), inviter_temporary_did.clone(), GatewayType::Remote);

        pending_gateway.id = pending_gateway_id.clone();
        pending_gateway.tenant_id = req.tenant_id;
        pending_gateway.status = GatewayStatus::Pending;
        pending_gateway.role = role;

        store
            .create(&pending_gateway)
            .await
            .map_err(|e| {
                error!("❌ Failed to create pending gateway: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create pending gateway: {}", e))
            })?;

        info!("  ✓ Pending gateway created with ID: {}", pending_gateway.id);

        let listener_mgr = listener_manager.ok_or_else(|| {
            error!("❌ Listener manager not available");
            (StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available - cannot start listener".to_string())
        })?;

        info!("  Creating temporary connection point for receiving connection-accepted...");
        info!("  Expiry: {}", invitation_expires_at.format("%Y-%m-%d %H:%M:%S UTC"));

        // temp_cp_id (UUID) was set in Step 5 and matches the directory where keys were saved
        let temp_connection_point = temporary_point.record();

        // Store the temporary connection point
        let record = temp_connection_point.clone();
        let point_store = cp_store.clone();
        let write_done = cleanup.write_barrier();
        temp_announcement
            .complete(
                async move {
                    let _write_done = write_done;
                    point_store
                        .create(&record)
                        .await
                },
                temp_payload,
            )
            .await
            .map_err(|e| {
                error!("❌ Failed to create temporary connection point: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create temporary connection point: {}", e))
            })?;

        info!("  ✓ Temporary connection point created: {}", temp_cp_id);

        // Start WebSocket listener for the temporary connection point
        info!("  Starting WebSocket listener (not polling!)...");
        listener_mgr
            .request_start_listener(temp_connection_point, their_mediator_did.clone(), their_mediator_endpoint.clone())
            .map_err(|e| {
                error!("❌ Failed to start temporary listener: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to start temporary listener: {}", e))
            })?;

        info!("  ✓ WebSocket listener started for temporary DID");
        info!("");

        // Step 12: Return with pending gateway
        info!("✅ OOB connection initiated successfully!");
        info!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
        info!("");

        Ok(Json(ConnectViaOOBResponse {
            gateway: pending_gateway,
            mediator_access: None,
        }))
    }
    .await;
    match &outcome {
        Ok(_) => cleanup.finished(),
        Err(_) => cleanup.undo().await,
    }
    outcome.map_err(ConnectError::from)
}

/// The DIDs a gateway paused for mediator access waits for, for the dashboard to
/// show again.
pub async fn get_gateway_mediator_access<
    S: GatewayStore,
    P: ConnectionPointStore,
    M: crate::mediators::MediatorStore,
>(
    Extension(store): Extension<Arc<S>>,
    Extension(cp_store): Extension<Arc<P>>,
    Extension(mediator_store): Extension<Arc<M>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<crate::gateways::mediator_access::MediatorAccess>, (StatusCode, String)> {
    let gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    let point = match gateway.status {
        GatewayStatus::AwaitingMediatorAccess => paused_temporary_point(cp_store.as_ref(), &id).await?,
        _ => None,
    }
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway is not waiting for mediator access".to_string()))?;
    let name = crate::gateways::mediator_access::mediator_name(
        mediator_store.as_ref(),
        point
            .mediator_did
            .as_deref()
            .unwrap_or_default(),
    )
    .await;
    Ok(Json(
        crate::gateways::mediator_access::name_each_mediator(mediator_store.as_ref(), acceptance_access(&point, name))
            .await,
    ))
}

/// Continues an acceptance paused for mediator access: once the inviter's
/// mediator admits the handshake DID and the permanent DID is admitted on its
/// mediator, sends the connection-setup and waits for the inviter's approval.
pub async fn continue_gateway<
    S: GatewayStore + 'static,
    P: ConnectionPointStore + 'static,
    M: crate::mediators::MediatorStore,
>(
    Extension(store): Extension<Arc<S>>,
    Extension(cp_store): Extension<Arc<P>>,
    Extension(mediator_store): Extension<Arc<M>>,
    Extension(vc_issuer): Extension<Arc<crate::identity::VCIssuer>>,
    Extension(bootstrap_config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(network_config): Extension<Arc<crate::config::NetworkConfig>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Extension(mediator_directory): Extension<Option<Arc<crate::event_hook::MediatorDirectory>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<ConnectViaOOBResponse>, crate::gateways::mediator_access::ContinueError> {
    use crate::gateways::connection_points::handlers::load_connection_point_secrets;
    use crate::gateways::mediator_access::{ContinueError, DidRole, require_admitted};

    let load = || async {
        let gateway = store
            .get(&id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
            .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
        if !gateway_allowed(&gateway, &context, &scope) {
            return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
        }
        if !gateway_writable(&gateway, &context, &scope) {
            return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".to_string()));
        }
        Ok(gateway)
    };
    load().await?;
    // Shared with the detached writes of `store_sent_continue`, so a cancelled request
    // keeps the lock until they finish and a delete cannot run between them.
    let continuing = Arc::new(crate::gateways::mediator_access::lock(&id).await);
    let gateway = load().await?;
    // A Continue that sent its connection-setup but could not store all of its result
    // leaves the gateway `pending` with its point still flagged. Finish it here, without
    // sending again: the inviter has already redeemed the invitation.
    if gateway.status == GatewayStatus::Pending
        && let Some(point) = paused_temporary_point(cp_store.as_ref(), &id).await?
    {
        let listener_manager = listener_manager.ok_or_else(|| {
            (StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available - cannot start listener".to_string())
        })?;
        let their_mediator_did = point
            .mediator_did
            .clone()
            .unwrap_or_else(|| point.mediator_id.clone());
        let their_mediator_endpoint = invitation_mediator_endpoint(&point.oob_url)?;
        let (gateway, point) =
            store_sent_continue(store.clone(), cp_store.clone(), gateway, point, continuing.clone()).await?;
        listener_manager
            .request_start_listener(point, their_mediator_did, their_mediator_endpoint)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to start temporary listener: {}", e)))?;
        info!("✓ Gateway {} finished a Continue whose result was not stored", id);
        return Ok(Json(ConnectViaOOBResponse { gateway, mediator_access: None }));
    }
    if gateway.status != GatewayStatus::AwaitingMediatorAccess {
        return Ok(Json(ConnectViaOOBResponse { gateway, mediator_access: None }));
    }
    let point = paused_temporary_point(cp_store.as_ref(), &id)
        .await?
        .ok_or_else(|| (StatusCode::CONFLICT, "The paused handshake of this gateway was not found".to_string()))?;
    if point
        .recorded_expires_at()
        .is_none_or(|expires_at| expires_at <= chrono::Utc::now())
    {
        return Err(ContinueError::Failed(
            StatusCode::GONE,
            "The invitation has expired; ask the inviting gateway for a new one".to_string(),
        ));
    }
    let reserved = point
        .reserved_permanent
        .clone()
        .ok_or_else(|| (StatusCode::CONFLICT, "The paused handshake has no permanent DID".to_string()))?;
    let field = |name: &str| {
        point
            .oob_message
            .get(name)
            .and_then(|value| value.as_str())
            .map(str::to_string)
            .ok_or_else(|| (StatusCode::CONFLICT, format!("The paused handshake has no {name}")))
    };
    let invitation_id = field("invitation_id")?;
    let inviter_temporary_did = field("inviter_temporary_did")?;
    let their_mediator_did = point
        .mediator_did
        .clone()
        .unwrap_or_else(|| point.mediator_id.clone());
    let their_mediator_endpoint = invitation_mediator_endpoint(&point.oob_url)?;
    let keys_root = std::path::PathBuf::from(
        &bootstrap_config
            .storage_paths
            .connection_points,
    );
    let load_keys = |key_id: String| {
        let keys_root = keys_root.clone();
        async move {
            load_connection_point_secrets(&key_id, &keys_root)
                .await
                .map_err(|e| {
                    ContinueError::Failed(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load keys: {e}"))
                })
        }
    };
    let temp_secrets = load_keys(point.id.clone()).await?;
    let secure_secrets = load_keys(reserved.cp_id.clone()).await?;

    let access = acceptance_access(&point, String::new());
    for awaited in &access.dids {
        let secrets = match awaited.role {
            DidRole::Permanent => secure_secrets.clone(),
            _ => temp_secrets.clone(),
        };
        let document = mediator_document_of(mediator_store.as_ref(), &awaited.mediator_did).await;
        require_admitted(awaited, secrets, document, &network_config.did.domain).await?;
    }
    info!("✓ The mediator admits the handshake and permanent DIDs of gateway {}", id);

    // Everything the pairing needs after the connection-setup is checked before it is
    // sent: sending spends the invitation on the inviter.
    let listener_manager = listener_manager.ok_or_else(|| {
        (StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available - cannot start listener".to_string())
    })?;

    let mut didcomm_client = crate::comm::didcomm::client::DIDCommClient::new_with_mediator_document(
        point
            .connection_point_did
            .clone(),
        temp_secrets,
        Some(their_mediator_did.clone()),
        mediator_document_of(mediator_store.as_ref(), &their_mediator_did).await,
        Some(format!("oob-acceptor-{}", point.id)),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create DIDCommClient: {}", e)))?;
    let sent = send_connection_setup(
        &mut didcomm_client,
        &ConnectionSetup {
            temporary_did: &point.connection_point_did,
            secure_did: &reserved.did,
            secure_secrets: &secure_secrets,
            inviter_temporary_did: &inviter_temporary_did,
            invitation_id: &invitation_id,
            secret: &point.secret,
            their_mediator_did: &their_mediator_did,
        },
        &vc_issuer,
        Some(&listener_manager),
        mediator_directory.as_ref(),
    )
    .await;
    didcomm_client
        .atm()
        .graceful_shutdown()
        .await;
    sent?;

    let (gateway, point) =
        store_sent_continue(store.clone(), cp_store.clone(), gateway, point, continuing.clone()).await?;

    listener_manager
        .request_start_listener(point, their_mediator_did, their_mediator_endpoint)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to start temporary listener: {}", e)))?;
    info!("✓ Gateway {} sent its connection-setup and waits for approval", id);

    Ok(Json(ConnectViaOOBResponse { gateway, mediator_access: None }))
}

/// Stores what a sent connection-setup means: the gateway `pending`, then its point no longer
/// paused. Both writes run on their own task, which holds the pairing's lock, so a cancelled
/// request cannot stop between them and a delete waits until both are done; a failure of the
/// second leaves the gateway `pending` with a flagged point, which the next Continue finishes.
async fn store_sent_continue<S: GatewayStore + 'static, P: ConnectionPointStore + 'static>(
    store: Arc<S>,
    cp_store: Arc<P>,
    mut gateway: Gateway,
    mut point: super::connection_points::types::GatewayConnectionPoint,
    continuing: Arc<crate::gateways::mediator_access::ContinueGuard>,
) -> Result<(Gateway, super::connection_points::types::GatewayConnectionPoint), (StatusCode, String)> {
    tokio::spawn(async move {
        let _continuing = continuing;
        if gateway.status != GatewayStatus::Pending {
            gateway.status = GatewayStatus::Pending;
            gateway.updated_at = chrono::Utc::now();
            store
                .update(&gateway)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update gateway: {}", e)))?;
        }
        point.awaiting_mediator_access = false;
        cp_store
            .update(&point)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update connection point: {}", e)))?;
        Ok((gateway, point))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to store the Continue: {}", e)))?
}

/// Response body for gateway ping
#[derive(Debug, Serialize)]
pub struct GatewayPingResponse {
    pub success: bool,
    pub message: String,
    pub round_trip_ms: Option<u64>,
}

/// Response body for a peer issuer DID request
#[derive(Debug, Serialize)]
pub struct GatewayIssuerResponse {
    pub gateway_id: String,
    pub issuer_did: String,
}

/// Return the verified issuer DID of a remote gateway, running the
/// gateway-issuer-request exchange over the pairing when it is not stored yet.
pub async fn request_gateway_issuer<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<GatewayIssuerResponse>, (StatusCode, String)> {
    use crate::gateways::issuer_exchange::PeerIssuerError;

    let gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    if !gateway_writable(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".to_string()));
    }
    if gateway.gateway_type != GatewayType::Remote {
        return Err((StatusCode::BAD_REQUEST, "Issuer DID can only be requested for remote gateways".to_string()));
    }
    let manager = listener_manager
        .as_ref()
        .ok_or_else(|| {
            (StatusCode::SERVICE_UNAVAILABLE, "Connection point listener manager not available".to_string())
        })?;

    let issuer_did = manager
        .ensure_peer_issuer_did(&id)
        .await
        .map_err(|e| {
            let status = match &e {
                PeerIssuerError::GatewayNotFound(_) => StatusCode::NOT_FOUND,
                PeerIssuerError::NoListener(_) => StatusCode::SERVICE_UNAVAILABLE,
                PeerIssuerError::Send(_) | PeerIssuerError::Timeout | PeerIssuerError::Pending(_) => {
                    StatusCode::GATEWAY_TIMEOUT
                }
                PeerIssuerError::UnexpectedResponder { .. }
                | PeerIssuerError::UnexpectedMessageType(_)
                | PeerIssuerError::Attestation(_) => StatusCode::BAD_GATEWAY,
                PeerIssuerError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, e.to_string())
        })?;

    Ok(Json(GatewayIssuerResponse { gateway_id: id, issuer_did }))
}

/// Response body for moving a gateway's DIDComm identities to ML-KEM key agreement
#[derive(Debug, Serialize)]
pub struct GatewayMlKemResponse {
    pub gateway_id: String,
    pub connection_points: Vec<crate::gateways::connection_points::key_agreement_upgrade::ConnectionPointUpgrade>,
    /// How long, in seconds, peers may keep encrypting to the earlier document from their DID
    /// resolver cache.
    pub peer_cache_seconds: i64,
}

/// Publishes ML-KEM-1024 and ML-KEM-768 key agreement keys in the `did:web` and `did:webvh`
/// documents of a gateway's connection points. `422` when none of them can carry them. When every
/// connection point tried failed, the status is `409` if all were busy and `500` otherwise, with
/// the same body.
pub async fn add_gateway_ml_kem_keys<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(cp_store): Extension<Option<Arc<crate::gateways::FileSystemConnectionPointStore>>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Extension(bootstrap_config): Extension<Arc<crate::config::BootstrapConfig>>,
    #[cfg(feature = "didwebvh")] Extension(log_storage): Extension<
        Option<std::sync::Arc<dyn crate::storage::DidLogStorage>>,
    >,
    Path(id): Path<String>,
    role_scope: Option<Extension<GatewayRoleScope>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<(StatusCode, Json<GatewayMlKemResponse>), (StatusCode, String)> {
    #[cfg(not(feature = "didwebvh"))]
    let log_storage: Option<std::sync::Arc<dyn crate::storage::DidLogStorage>> = None;

    let gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if gateway.role != scoped_role(&role_scope) || !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    if !gateway_writable(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".to_string()));
    }
    if gateway.gateway_type == GatewayType::SelfGateway {
        return Err((StatusCode::BAD_REQUEST, "ML-KEM keys apply to remote gateway connections only".to_string()));
    }
    if crate::server::mode::is_standby() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "A Standby node does not change DID documents".to_string()));
    }
    let cp_store = cp_store
        .as_ref()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "Connection point store not available".to_string()))?;
    let connection_points = cp_store
        .list_by_gateway(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list connection points: {}", e)))?;
    if connection_points.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "This gateway has no connection points, so no DIDComm identity to update".to_string(),
        ));
    }
    let storage_path = std::path::PathBuf::from(
        &bootstrap_config
            .storage_paths
            .connection_points,
    );

    let results = tokio::spawn(async move {
        let envelopes = crate::gateways::peer_envelope::global();
        crate::gateways::connection_points::key_agreement_upgrade::upgrade_connection_points(
            &connection_points,
            &storage_path,
            log_storage.as_ref(),
            listener_manager.as_deref(),
            envelopes.as_deref(),
        )
        .await
    })
    .await
    .map_err(|e| {
        tracing::error!("The ML-KEM update of gateway {id} stopped early: {e}");
        (StatusCode::INTERNAL_SERVER_ERROR, "The ML-KEM update stopped before it finished".to_string())
    })?
    .ok_or_else(|| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "ML-KEM is not yet supported for did:peer and did:key connection points, which this connection uses. Connecting with a did:webvh domain is the way to get it today.".to_string(),
        )
    })?;

    let status =
        crate::gateways::connection_points::key_agreement_upgrade::failure_status(&results).unwrap_or(StatusCode::OK);
    Ok((
        status,
        Json(GatewayMlKemResponse {
            gateway_id: id,
            connection_points: results,
            peer_cache_seconds: crate::gateways::did_cache::peer_did_cache_secs(
                bootstrap_config
                    .did_cache
                    .ttl_seconds,
            ),
        }),
    ))
}

/// Load a remote gateway the caller may manage, for the issuer endpoints.
async fn load_remote_gateway_for_issuers<S: GatewayStore>(
    store: &S,
    id: &str,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> Result<Gateway, (StatusCode, String)> {
    let gateway = store
        .get(id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, context, scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    if !gateway_writable(&gateway, context, scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".to_string()));
    }
    if gateway.gateway_type != GatewayType::Remote {
        return Err((StatusCode::BAD_REQUEST, "Issuer DIDs apply to remote gateway connections only".to_string()));
    }
    Ok(gateway)
}

async fn save_gateway<S: GatewayStore>(
    store: &S,
    mut gateway: Gateway,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    gateway.updated_at = chrono::Utc::now();
    store
        .update(&gateway)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update gateway: {}", e)))?;
    Ok(Json(gateway))
}

/// Trust an issuer DID for identity presentations arriving over this remote
/// gateway's connection, in addition to the peer's attested issuer.
pub async fn add_trusted_issuer<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<TrustedIssuerRequest>,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    let issuer_did = req
        .issuer_did
        .trim()
        .to_string();
    if !issuer_did.starts_with("did:") {
        return Err((StatusCode::BAD_REQUEST, format!("issuer_did must be a DID, got {issuer_did:?}")));
    }
    let mut gateway = load_remote_gateway_for_issuers(store.as_ref(), &id, &context, &scope).await?;
    if !gateway
        .trusted_issuer_dids
        .contains(&issuer_did)
    {
        gateway
            .trusted_issuer_dids
            .push(issuer_did);
    }
    save_gateway(store.as_ref(), gateway).await
}

/// Stop trusting an operator-added issuer DID on this connection.
pub async fn remove_trusted_issuer<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Path((id, issuer_did)): Path<(String, String)>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    let mut gateway = load_remote_gateway_for_issuers(store.as_ref(), &id, &context, &scope).await?;
    let before = gateway
        .trusted_issuer_dids
        .len();
    gateway
        .trusted_issuer_dids
        .retain(|trusted| trusted != &issuer_did);
    if gateway
        .trusted_issuer_dids
        .len()
        == before
    {
        return Err((StatusCode::NOT_FOUND, format!("{issuer_did} is not a trusted issuer of this gateway")));
    }
    save_gateway(store.as_ref(), gateway).await
}

/// Forget the peer's attested issuer DID. It is re-established from the next
/// issuer exchange (on the next fabric request or listener start); operator-
/// trusted issuers are kept.
pub async fn forget_gateway_issuer<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    let mut gateway = load_remote_gateway_for_issuers(store.as_ref(), &id, &context, &scope).await?;
    gateway.issuer_did = None;
    gateway.issuer_did_source = None;
    save_gateway(store.as_ref(), gateway).await
}

/// How long to wait for a gateway pong on the WebSocket before treating the
/// ping as timed out.
const PING_RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a pre-flight mediator status check may take before the connection
/// is treated as stale and reconnected.
const PREFLIGHT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// How long to wait for an in-place listener reconnect to complete.
const LISTENER_RECONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long to wait for a get-surfaces response from a remote gateway.
const SURFACES_RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Ensure a connection point's listener is live before sending on it. If a
/// pre-flight status check fails (e.g. the mediator flushed our account), the
/// listener is reconnected in place so the caller's very first send succeeds
/// instead of timing out. Mirrors the trust-registry `send_with_reconnect`
/// pattern (pre-flight → reconnect) using the connection-point listener manager.
async fn ensure_live_listener(
    manager: &ConnectionPointListenerManager,
    listener: ListenerInfo,
) -> Result<ListenerInfo, (StatusCode, String)> {
    if listener
        .client
        .preflight_check(PREFLIGHT_TIMEOUT)
        .await
        .is_ok()
    {
        return Ok(listener);
    }
    warn!("Connection point '{}' failed mediator pre-flight; reconnecting before send.", listener.name);
    manager
        .reconnect_listener(&listener.connection_point_id, LISTENER_RECONNECT_TIMEOUT)
        .await
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, format!("Failed to reconnect connection point: {}", e)))
}

fn ping_timed_out() -> Json<GatewayPingResponse> {
    Json(GatewayPingResponse {
        success: false,
        message: "Gateway ping timed out - no response received".to_string(),
        round_trip_ms: None,
    })
}

/// Restart the listener the account probe ran on, unless a concurrent caller
/// already replaced it, and report the ping as timed out whatever the restart
/// outcome.
async fn restart_after_missing_account(
    request_id: uuid::Uuid,
    manager: &ConnectionPointListenerManager,
    gateway_listener: &ListenerInfo,
) -> Json<GatewayPingResponse> {
    if let Err(restart_error) = manager
        .restart_listener_if_current(
            &gateway_listener.connection_point_id,
            &gateway_listener.instance_id,
            LISTENER_RECONNECT_TIMEOUT,
        )
        .await
    {
        warn!("[{request_id}] Connection point restart failed: {}", restart_error);
    }
    ping_timed_out()
}

/// Handle a gateway-ping timeout by probing our own mediator account and
/// acting on the repair it calls for: a closed receive-list is re-opened and
/// the ping retried once; a missing account restarts the Connection Point
/// listener so it re-authenticates and re-registers; anything else is
/// reported as a timeout.
async fn recover_ping_after_timeout(
    request_id: uuid::Uuid,
    manager: &ConnectionPointListenerManager,
    gateway_listener: &ListenerInfo,
    gateway: &Gateway,
) -> Result<Json<GatewayPingResponse>, (StatusCode, String)> {
    use super::connection_points::account_watch::{AccountRepair, account_repair, probe_own_account};
    use affinidi_messaging_didcomm::Message as DIDCommMessage;
    use serde_json::json;

    // A ping timeout is ambiguous: the remote gateway may simply be down or
    // slow, OR our own mediator account/receive-list may have been reset (e.g.
    // after a mediator store flush) so the pong was silently dropped.
    let account_probe = probe_own_account(&gateway_listener.client).await;

    match account_repair(&account_probe, &gateway_listener.inbound_acl) {
        AccountRepair::Nothing => {
            match &account_probe {
                Ok(Ok(_)) => {
                    debug!("[{request_id}] Own mediator receive-list is open; treating timeout as remote non-response.")
                }
                Ok(Err(e)) => warn!(
                    "[{request_id}] Mediator could not return our account after ping timeout ({}). Reporting timeout.",
                    e
                ),
                Err(_) => warn!(
                    "[{request_id}] Timed out reading our own mediator account after ping timeout. Reporting timeout."
                ),
            }
            return Ok(ping_timed_out());
        }
        AccountRepair::RestartListener => {
            warn!(
                "[{request_id}] Mediator no longer has our account after ping timeout; restarting the Connection Point to re-authenticate and re-register. Reporting timeout."
            );
            return Ok(restart_after_missing_account(request_id, manager, gateway_listener).await);
        }
        AccountRepair::ReopenReceiveList => {}
    }

    warn!("[{request_id}] Own mediator receive-list is not as intended; re-applying the ACL and retrying ping once.");
    if let Err(e) = apply_inbound_acl(
        gateway_listener.client.atm(),
        Arc::clone(
            gateway_listener
                .client
                .profile(),
        ),
        &gateway_listener.inbound_acl,
    )
    .await
    {
        error!("[{request_id}] Failed to re-open ACL after ping timeout: {}", e);
        return Ok(ping_timed_out());
    }

    // Retry the ping once now that our receive-list accepts inbound pongs.
    let retry_message = DIDCommMessage::build(
        uuid::Uuid::new_v4().to_string(),
        MessageType::GatewayPing.to_string(),
        json!({ "timestamp": chrono::Utc::now().to_rfc3339() }),
    )
    .from(
        gateway_listener
            .gateway_did
            .clone(),
    )
    .to(gateway.did.clone())
    .finalize();

    let retry_start = std::time::Instant::now();
    if let Err(e) = gateway_listener
        .client
        .pack_and_send_message(&retry_message, &gateway.did, &gateway_listener.gateway_did)
        .await
    {
        error!(gateway_id = %gateway.id, error = %e, "Failed to send retry ping message");
        return Err((StatusCode::INTERNAL_SERVER_ERROR, "Failed to send retry ping message".to_string()));
    }

    let retry_response = gateway_listener
        .client
        .atm()
        .message_pickup()
        .live_stream_get(
            gateway_listener
                .client
                .profile(),
            &retry_message.id,
            Some(PING_RESPONSE_TIMEOUT),
            true, // auto_delete
        )
        .await;
    let retry_response = gateway_listener
        .screen_reply(&gateway.did, retry_response)
        .await;

    let retry_elapsed = retry_start.elapsed();
    match retry_response {
        Ok(Some((pong, _metadata))) if pong.typ == MessageType::GatewayPong.as_str() => {
            info!("[{request_id}] ✓ Received pong after re-opening receive-list ({}ms)", retry_elapsed.as_millis());
            Ok(Json(GatewayPingResponse {
                success: true,
                message: "Gateway ping successful (after re-opening receive-list)".to_string(),
                round_trip_ms: Some(retry_elapsed.as_millis() as u64),
            }))
        }
        _ => {
            warn!("[{request_id}] ✗ Ping still failed after re-opening receive-list");
            Ok(Json(GatewayPingResponse {
                success: false,
                message: "Gateway ping timed out - no response received (after re-opening receive-list)".to_string(),
                round_trip_ms: None,
            }))
        }
    }
}

/// Send a ping message to a gateway to test connectivity
pub async fn ping_gateway<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<GatewayPingResponse>, (StatusCode, String)> {
    let request_id = uuid::Uuid::new_v4();
    info!("[{request_id}] Ping requested for gateway: {}", id);

    let total_start = std::time::Instant::now();

    // Get gateway
    let gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }

    info!("[{request_id}] Gateway found: {} (DID: {})", gateway.name, gateway.did);

    // Check if gateway is active
    if gateway.status != GatewayStatus::Active {
        warn!("[{request_id}] Gateway is not active (status: {:?})", gateway.status);
        return Ok(Json(GatewayPingResponse {
            success: false,
            message: format!("Gateway is not active (status: {:?})", gateway.status),
            round_trip_ms: None,
        }));
    }

    // Get listener manager
    let manager = listener_manager
        .as_ref()
        .ok_or_else(|| {
            (StatusCode::SERVICE_UNAVAILABLE, "Connection point listener manager not available".to_string())
        })?;

    // Get an active connection point listener for this gateway
    let listeners = manager
        .get_active_listeners()
        .await;
    info!("[{request_id}] Looking for gateway with ID: {}", id);

    let gateway_listener = listeners.iter()
        .find(|listener| listener.gateway_id == id)
        .cloned()
        .ok_or_else(|| {
            error!("[{request_id}] No active connection point listener found for gateway '{}'", id);
            error!("[{request_id}] This usually means:");
            error!("[{request_id}]   1. You accepted an OOB invitation but don't have your own connection point");
            error!("[{request_id}]   2. The remote gateway needs to accept YOUR OOB invitation for bidirectional communication");
            error!("[{request_id}]   3. You need to create a connection point to receive messages");
            (StatusCode::SERVICE_UNAVAILABLE, format!("No active connection point listener found for gateway. Gateway ping requires bidirectional communication. You have {} listeners total, but none matched gateway ID '{}'. Create an OOB invitation and have the remote gateway accept it to enable bidirectional messaging.", listeners.len(), id))
        })?;

    info!(
        "[{request_id}] Using connection point listener: {} (DID: {})",
        gateway_listener.name, gateway_listener.gateway_did
    );

    // Instant recovery: make sure our own connection to the mediator is live
    // before sending. If a pre-flight status check fails (e.g. the mediator
    // flushed our account) the connection point is reconnected in place so the
    // very first ping succeeds instead of timing out.
    let gateway_listener = ensure_live_listener(manager, gateway_listener).await?;

    let start = std::time::Instant::now();

    // Build ping message using MessageType enum
    use crate::messages::MessageType;
    use affinidi_messaging_didcomm::Message as DIDCommMessage;
    use serde_json::json;

    let ping_message = DIDCommMessage::build(
        uuid::Uuid::new_v4().to_string(),
        MessageType::GatewayPing.to_string(),
        json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
        }),
    )
    .from(
        gateway_listener
            .gateway_did
            .clone(),
    )
    .to(gateway.did.clone())
    .finalize();

    info!("[{request_id}] 🔵 Sending ping message (ID: {})...", ping_message.id);

    // Pre-resolve and cache the gateway DID
    if let Some(listener_mgr) = &listener_manager {
        let did_cache = listener_mgr.get_did_cache();
        let tdk_state = gateway_listener
            .client
            .atm()
            .get_tdk();

        match did_cache
            .resolve_and_cache_for_atm(&gateway.did, tdk_state)
            .await
        {
            Ok((_, was_cached)) => {
                if was_cached {
                    debug!("[{request_id}] Using cached DID document for gateway {}", gateway.did);
                } else {
                    debug!("[{request_id}] DID document resolved and cached for gateway {}", gateway.did);
                }
            }
            Err(e) => {
                warn!("[{request_id}] Failed to pre-resolve gateway DID: {}. Continuing anyway.", e);
            }
        }
    }

    // Pack and send the message
    gateway_listener
        .client
        .pack_and_send_message(&ping_message, &gateway.did, &gateway_listener.gateway_did)
        .await
        .map_err(|e| {
            error!("[{request_id}] Failed to send ping message to gateway {}: {}", gateway.id, e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to send ping message".to_string())
        })?;

    info!("[{request_id}] 🟢 Ping sent, waiting for pong via WebSocket...");

    // Wait for pong response via WebSocket.
    let response = gateway_listener
        .client
        .atm()
        .message_pickup()
        .live_stream_get(
            gateway_listener
                .client
                .profile(),
            &ping_message.id,
            Some(PING_RESPONSE_TIMEOUT),
            true, // auto_delete
        )
        .await;
    let response = gateway_listener
        .screen_reply(&gateway.did, response)
        .await;

    let elapsed = start.elapsed();
    let total_elapsed = total_start.elapsed();

    info!("[{request_id}] WebSocket wait completed after {}ms", elapsed.as_millis());
    info!("🏁 [{request_id}] Gateway ping operation COMPLETE - total time: {}ms", total_elapsed.as_millis());

    match response {
        Ok(Some((pong, _metadata))) => {
            info!("[{request_id}] ✓ Received pong response ({}ms)", elapsed.as_millis());

            // Verify it's a pong message using MessageType enum
            let is_pong = pong.typ == MessageType::GatewayPong.as_str();

            if is_pong {
                gateway_listener
                    .metrics
                    .write()
                    .await
                    .peer_last_seen = Some(chrono::Utc::now());
                Ok(Json(GatewayPingResponse {
                    success: true,
                    message: "Gateway ping successful".to_string(),
                    round_trip_ms: Some(elapsed.as_millis() as u64),
                }))
            } else {
                warn!("[{request_id}] Received unexpected message type: {}", pong.typ);
                Ok(Json(GatewayPingResponse {
                    success: false,
                    message: format!("Received unexpected message type: {}", pong.typ),
                    round_trip_ms: None,
                }))
            }
        }
        Ok(None) => {
            warn!("[{request_id}] ✗ Ping timed out after {}ms", elapsed.as_millis());
            recover_ping_after_timeout(request_id, manager, &gateway_listener, &gateway).await
        }
        Err(e) => {
            error!("[{request_id}] ✗ Ping failed: {:?}", e);
            Ok(Json(GatewayPingResponse {
                success: false,
                message: format!("Gateway ping failed: {:?}", e),
                round_trip_ms: None,
            }))
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct GetGatewaySurfacesQuery {
    #[serde(default)]
    pub force_refresh: bool,
}

/// Response for getting gateway channels
#[derive(Debug, Serialize)]
pub struct GetGatewaySurfacesResponse {
    pub success: bool,
    pub channels: Vec<SurfaceInfo>,
    pub message: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SurfaceInfo {
    pub config_id: String,
    pub name: String,
    pub description: String,
    pub listen_address: String,
    pub protocol: String,
    /// Tags of the connection point this surface is exposed through (e.g.
    /// `"payment"`). Populated by the peer gateway's discovery response;
    /// defaults to empty for peers that predate connection-point tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Whether the remote surface is itself a payment surface (has an x402 or
    /// MPP payment policy). This is the authoritative signal for the delegated
    /// payment picker — the connection-point `tags` cannot guarantee a given
    /// surface is payable. `None` when the peer gateway predates this field,
    /// which lets the picker fall back to showing every surface instead of
    /// hiding a legacy peer's surfaces behind the payment filter.
    #[serde(default)]
    pub is_payment_surface: Option<bool>,
    /// The surface's Payment Manifest, when the peer is an agent-pay gateway
    /// that publishes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_manifest: Option<super::payment_manifest::PaymentManifest>,
}

/// Outcome of a failed surface discovery. `status` / `message` reproduce the
/// HTTP response the per-gateway endpoint historically returned; `soft` marks
/// the timeout / unexpected-reply cases that endpoint served as
/// `200 { success: false }` rather than an error status. The aggregation
/// endpoint treats every failure as "skip this gateway".
struct DiscoveryFailure {
    status: StatusCode,
    message: String,
    soft: bool,
}

impl DiscoveryFailure {
    fn hard(
        status: StatusCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            message: message.into(),
            soft: false,
        }
    }

    fn soft(
        status: StatusCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            message: message.into(),
            soft: true,
        }
    }
}

/// Discover a remote gateway's exposed surfaces over the fabric, honouring the
/// 5-minute [`GatewaySurfaceCache`] unless `force_refresh`. Shared by the
/// per-gateway endpoint ([`get_gateway_surfaces`]) and the payment-provider
/// aggregation ([`list_payment_gateways`]) so the DIDComm discovery logic lives
/// in exactly one place.
async fn discover_gateway_surfaces<S: GatewayStore>(
    store: &Arc<S>,
    listener_manager: &Option<Arc<ConnectionPointListenerManager>>,
    cache: &Arc<GatewaySurfaceCache>,
    gateway_id: &str,
    force_refresh: bool,
) -> Result<Vec<SurfaceInfo>, DiscoveryFailure> {
    let request_id = uuid::Uuid::new_v4().to_string();
    debug!("🔍 [{request_id}] Discovering surfaces for gateway: {gateway_id} (force_refresh: {force_refresh})");

    // Check cache first (5 minute TTL) unless force_refresh is set.
    if !force_refresh
        && cache
            .is_fresh(gateway_id, 300)
            .await
        && let Some(cached) = cache.get(gateway_id).await
    {
        debug!("[{request_id}] ✓ Using cached surfaces ({} entries)", cached.channels.len());
        return Ok(cached.channels);
    }

    let gateway = store
        .get(gateway_id)
        .await
        .map_err(|e| DiscoveryFailure::hard(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {e}")))?
        .ok_or_else(|| DiscoveryFailure::hard(StatusCode::NOT_FOUND, "Gateway not found"))?;

    let response = query_gateway(
        listener_manager.as_deref(),
        &gateway,
        &request_id,
        MessageType::GetSurfaces,
        serde_json::json!({
            "request_id": request_id,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        }),
        SURFACES_RESPONSE_TIMEOUT,
    )
    .await;

    match response {
        Ok(Some(response_msg)) => {
            if response_msg.typ == MessageType::GetSurfacesResponse.as_str() {
                let channels: Vec<SurfaceInfo> = response_msg
                    .body
                    .get("channels")
                    .and_then(|arr| {
                        serde_json::from_value::<Vec<SurfaceInfo>>(arr.clone())
                            .map_err(|e| warn!("[{request_id}] Failed to parse channels from response: {e}"))
                            .ok()
                    })
                    .unwrap_or_default();
                cache
                    .set(gateway_id.to_string(), channels.clone())
                    .await;
                Ok(channels)
            } else {
                Err(DiscoveryFailure::soft(
                    StatusCode::BAD_GATEWAY,
                    format!("Received unexpected message type: {}", response_msg.typ),
                ))
            }
        }
        Ok(None) => {
            cache
                .set_error(gateway_id.to_string(), "Request timed out".to_string())
                .await;
            Err(DiscoveryFailure::soft(StatusCode::GATEWAY_TIMEOUT, "Request timed out - gateway did not respond"))
        }
        Err(failure) => {
            if failure.soft {
                cache
                    .set_error(gateway_id.to_string(), failure.message.clone())
                    .await;
            }
            Err(failure)
        }
    }
}

/// Send one gateway-query message to a connected Remote gateway and wait up to
/// `wait` for the reply. `Ok(None)` means the peer did not answer in time; a
/// failure to receive is a soft failure.
async fn query_gateway(
    listener_manager: Option<&ConnectionPointListenerManager>,
    gateway: &Gateway,
    request_id: &str,
    message_type: MessageType,
    body: serde_json::Value,
    wait: std::time::Duration,
) -> Result<Option<affinidi_messaging_didcomm::Message>, DiscoveryFailure> {
    use affinidi_messaging_didcomm::Message as DIDCommMessage;

    let listener_mgr = listener_manager
        .ok_or_else(|| DiscoveryFailure::hard(StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available"))?;

    let gateway_listener = listener_mgr
        .get_listener(&gateway.id)
        .await
        .ok_or_else(|| {
            debug!("[{request_id}] No active listener found for gateway {}", gateway.id);
            DiscoveryFailure::hard(
                StatusCode::SERVICE_UNAVAILABLE,
                "Gateway not connected - no active WebSocket listener",
            )
        })?;

    // Instant recovery: ensure our mediator connection is live before querying,
    // so a flushed account is re-registered on the first attempt rather than
    // timing out with "gateway did not respond".
    let gateway_listener = ensure_live_listener(listener_mgr, gateway_listener)
        .await
        .map_err(|(status, message)| DiscoveryFailure::hard(status, message))?;

    let message = DIDCommMessage::build(
        uuid::Uuid::new_v4().to_string(),
        message_type
            .as_str()
            .to_string(),
        body,
    )
    .from(
        gateway_listener
            .gateway_did
            .clone(),
    )
    .to(gateway.did.clone())
    .thid(uuid::Uuid::new_v4().to_string())
    .finalize();

    // Pre-resolve and cache the gateway DID (best-effort).
    let did_cache = listener_mgr.get_did_cache();
    let tdk_state = gateway_listener
        .client
        .atm()
        .get_tdk();
    if let Err(e) = did_cache
        .resolve_and_cache_for_atm(&gateway.did, tdk_state)
        .await
    {
        warn!("[{request_id}] Failed to pre-resolve gateway DID: {e}. Continuing anyway.");
    }

    gateway_listener
        .client
        .pack_and_send_message(&message, &gateway.did, &gateway_listener.gateway_did)
        .await
        .map_err(|e| {
            error!(gateway_id = %gateway.id, error = %e, "Failed to send {}", message_type);
            DiscoveryFailure::hard(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to send {}", message_type))
        })?;

    let reply = gateway_listener
        .client
        .atm()
        .message_pickup()
        .live_stream_get(
            gateway_listener
                .client
                .profile(),
            &message.id,
            // A zero wait blocks until the reply arrives.
            (!wait.is_zero()).then_some(wait),
            true, // auto_delete
        )
        .await;
    gateway_listener
        .screen_reply(&gateway.did, reply)
        .await
        .map(|response| response.map(|(message, _metadata)| message))
        .map_err(|e| DiscoveryFailure::soft(StatusCode::BAD_GATEWAY, format!("Request failed: {e:?}")))
}

/// Fetch the Payment Manifest of `surface_id` (optionally `<id>$<alias>`) from
/// a connected agent-pay gateway over the fabric, reusing a payable manifest
/// fetched in the last minute unless `force_refresh`. `Ok(None)` means the peer
/// has no payment surface by that id; that and a manifest with no payment
/// point are never reused.
pub async fn fetch_payment_manifest(
    listener_manager: Option<&ConnectionPointListenerManager>,
    gateway: &Gateway,
    surface_id: &str,
    force_refresh: bool,
) -> Result<Option<super::payment_manifest::PaymentManifest>, super::payment_manifest::ManifestFetchError> {
    use super::payment_manifest::{ManifestFetchError, cache_manifest, cached_manifest, parse_manifest_response};

    #[cfg(test)]
    if let Some(answer) = super::payment_manifest::test_answer(&gateway.id, surface_id) {
        return answer;
    }
    if !force_refresh && let Some(manifest) = cached_manifest(&gateway.id, surface_id) {
        return Ok(Some(manifest));
    }
    let request_id = uuid::Uuid::new_v4().to_string();
    let response = query_gateway(
        listener_manager,
        gateway,
        &request_id,
        MessageType::GetManifest,
        serde_json::json!({ "channel_id": surface_id }),
        SURFACES_RESPONSE_TIMEOUT,
    )
    .await
    .map_err(|failure| ManifestFetchError::Unavailable(failure.message))?
    .ok_or_else(|| ManifestFetchError::Unavailable("the payment gateway did not respond".to_string()))?;
    if response.typ != MessageType::GetManifestResponse.as_str() {
        return Err(ManifestFetchError::Rejected(format!("unexpected message type {}", response.typ)));
    }
    let manifest = parse_manifest_response(&response.body)?;
    if let Some(manifest) = manifest.as_ref() {
        super::payment_logos::store_manifest_logos(manifest, &response.body).await;
    }
    if let Some(payable) = manifest
        .as_ref()
        .filter(|manifest| manifest.is_payable())
    {
        cache_manifest(&gateway.id, surface_id, payable.clone());
    }
    Ok(manifest)
}

/// Ask a payment gateway for its `gateway-info` summary.
pub async fn fetch_gateway_info(
    listener_manager: Option<&ConnectionPointListenerManager>,
    gateway: &Gateway,
) -> Result<super::gateway_info::GatewayInfo, super::gateway_info::GatewayInfoError> {
    use super::gateway_info::{GatewayInfoError, parse_gateway_info_response};

    let request_id = uuid::Uuid::new_v4().to_string();
    let response = query_gateway(
        listener_manager,
        gateway,
        &request_id,
        MessageType::GatewayInfo,
        serde_json::json!({}),
        SURFACES_RESPONSE_TIMEOUT,
    )
    .await
    .map_err(|failure| GatewayInfoError::Unavailable(failure.message))?
    .ok_or_else(|| GatewayInfoError::Unavailable("the payment gateway did not respond".to_string()))?;
    if response.typ != MessageType::GatewayInfoResponse.as_str() {
        return Err(GatewayInfoError::Rejected(format!("unexpected message type {}", response.typ)));
    }
    parse_gateway_info_response(&response.body)
}

/// What a payment gateway says it offers: `503` when it cannot be reached and
/// `502` when it answers but is not a payment gateway.
pub async fn get_gateway_info<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<super::gateway_info::GatewayInfo>, (StatusCode, String)> {
    use super::gateway_info::GatewayInfoError;

    let gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {e}")))?
        .filter(|gateway| gateway.is_payment_gateway() && gateway_allowed(gateway, &context, &scope))
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    fetch_gateway_info(listener_manager.as_deref(), &gateway)
        .await
        .map(Json)
        .map_err(|error| {
            warn!(gateway_id = %gateway.id, "gateway-info failed: {error}");
            match error {
                GatewayInfoError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, error.to_string()),
                GatewayInfoError::Rejected(_) => (StatusCode::BAD_GATEWAY, error.to_string()),
            }
        })
}

/// Turns a connected peer into a payment gateway: it leaves `/v1/gateways`,
/// can no longer reach any local surface, and is managed under
/// `payment_gateways.*`. Refused with `409` while a surface routes to it.
pub async fn set_payment_role<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(surface_store): Extension<Option<Arc<crate::surfaces::FileSystemAgentSurfaceStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Gateway>, (StatusCode, String)> {
    let mut gateway = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {e}")))?
        .filter(|gateway| gateway_allowed(gateway, &context, &scope))
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_writable(&gateway, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".into()));
    }
    if gateway.gateway_type != GatewayType::Remote {
        return Err((StatusCode::BAD_REQUEST, "Only a remote gateway can be a payment gateway".to_string()));
    }
    let routes = super::usage::gateway_usage(surface_store.as_ref(), &gateway.id)
        .await?
        .fabric_surfaces;
    if routes > 0 {
        return Err((
            StatusCode::CONFLICT,
            format!("{routes} surface(s) route to this gateway over fabric://; point them elsewhere first"),
        ));
    }

    crate::config::enforce_leaf(GatewayRole::Payment.limit_dimension())
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e.message()))?;

    let old_gateway = gateway.clone();
    gateway.role = GatewayRole::Payment;
    gateway.exposure_mode = Some(ExposureMode::None);
    gateway
        .exposed_channels
        .clear();
    gateway.updated_at = chrono::Utc::now();
    store
        .update(&gateway)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update gateway: {e}")))?;
    crate::integrations::trigger_gateway_updated(&old_gateway, &gateway);
    Ok(Json(gateway))
}

/// Ask a connected agent-pay gateway for the review state of the held payment
/// `case_id`, waiting up to `wait`. `Ok(None)` means the peer does not know the
/// case.
pub async fn fetch_payment_case_status(
    listener_manager: Option<&ConnectionPointListenerManager>,
    gateway: &Gateway,
    case_id: &str,
    wait: std::time::Duration,
) -> Result<Option<super::payment_case::PaymentCaseState>, super::payment_case::CaseStatusError> {
    use super::payment_case::{CaseStatusError, parse_case_status_response};

    let request_id = uuid::Uuid::new_v4().to_string();
    let response = query_gateway(
        listener_manager,
        gateway,
        &request_id,
        MessageType::PaymentCaseStatus,
        serde_json::json!({ "case_id": case_id }),
        wait,
    )
    .await
    .map_err(|failure| CaseStatusError::Unavailable(failure.message))?
    .ok_or_else(|| CaseStatusError::Unavailable("the payment gateway did not respond".to_string()))?;
    if response.typ != MessageType::PaymentCaseStatusResponse.as_str() {
        return Err(CaseStatusError::Rejected(format!("unexpected message type {}", response.typ)));
    }
    parse_case_status_response(&response.body, case_id)
}

/// Sends a `payment-settle` or `payment-settlement-status` request to a
/// connected agent-pay gateway and returns the body of its answer, waiting up
/// to `wait`.
pub async fn query_payment_settlement(
    listener_manager: Option<&ConnectionPointListenerManager>,
    gateway: &Gateway,
    message_type: MessageType,
    expected: MessageType,
    body: serde_json::Value,
    wait: std::time::Duration,
) -> Result<serde_json::Value, super::payment_case::CaseStatusError> {
    use super::payment_case::CaseStatusError;

    let request_id = uuid::Uuid::new_v4().to_string();
    let response = query_gateway(listener_manager, gateway, &request_id, message_type, body, wait)
        .await
        .map_err(|failure| CaseStatusError::Unavailable(failure.message))?
        .ok_or_else(|| CaseStatusError::Unavailable("the payment gateway did not respond".to_string()))?;
    if response.typ != expected.as_str() {
        return Err(CaseStatusError::Rejected(format!("unexpected message type {}", response.typ)));
    }
    Ok(response.body)
}

/// Query available channels from a remote gateway.
pub async fn get_gateway_surfaces<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Extension(cache): Extension<Arc<GatewaySurfaceCache>>,
    Path(gateway_id): Path<String>,
    Query(query): Query<GetGatewaySurfacesQuery>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<GetGatewaySurfacesResponse>, (StatusCode, String)> {
    let gateway = store
        .get(&gateway_id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !gateway_allowed(&gateway, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    match discover_gateway_surfaces(&store, &listener_manager, &cache, &gateway_id, query.force_refresh).await {
        Ok(channels) => Ok(Json(GetGatewaySurfacesResponse {
            success: true,
            channels,
            message: None,
        })),
        // Timeout / unexpected reply were historically served as 200 {success:false}.
        Err(f) if f.soft => Ok(Json(GetGatewaySurfacesResponse {
            success: false,
            channels: Vec::new(),
            message: Some(f.message),
        })),
        Err(f) => Err((f.status, f.message)),
    }
}

/// Response of [`get_payment_manifest`].
#[derive(Debug, Serialize)]
pub struct PaymentManifestResponse {
    pub gateway_id: String,
    pub surface_id: String,
    pub manifest: super::payment_manifest::PaymentManifest,
    /// A forced refresh was asked for too soon after the last one, so this is
    /// the cached manifest.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub refresh_throttled: bool,
}

/// How many manifest requests may wait on payment gateways at once; a request
/// past it is answered with `429`, so the route cannot flood the fabric.
const CONCURRENT_MANIFEST_FETCHES: usize = 4;

static MANIFEST_FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(CONCURRENT_MANIFEST_FETCHES);

fn manifest_error(
    status: StatusCode,
    code: &str,
) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": code })))
}

fn manifest_fetch_permit(
    fetches: &tokio::sync::Semaphore
) -> Result<tokio::sync::SemaphorePermit<'_>, (StatusCode, Json<serde_json::Value>)> {
    fetches
        .try_acquire()
        .map_err(|_| manifest_error(StatusCode::TOO_MANY_REQUESTS, "payment_manifest_busy"))
}

/// `GET /v1/gateways/payment-logos/{sha256}`: a payment point's logo, stored
/// when its manifest was fetched (see [`super::payment_logos`]). Served as an
/// image the browser may not sniff, under a CSP that lets it run nothing even
/// when opened directly. A malformed name and a missing logo are both `404`.
pub async fn get_payment_logo(Path(sha256): Path<String>) -> axum::response::Response {
    payment_logo_response(super::payment_logos::read_logo(&sha256).await)
}

fn payment_logo_response(logo: Option<Vec<u8>>) -> axum::response::Response {
    use axum::http::header;
    use axum::response::IntoResponse;

    match logo {
        Some(bytes) => (
            [
                (header::CONTENT_TYPE, super::payment_logos::LOGO_MEDIA_TYPE),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; sandbox"),
                (header::CACHE_CONTROL, "private, max-age=86400, immutable"),
            ],
            bytes,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `GET /v1/payment-gateways/{id}/surfaces/{surface_id}/payment-manifest`: the Payment
/// Manifest a connected agent-pay gateway publishes for one of its payment
/// surfaces. `surface_id` may carry a `$alias`. A payable manifest is reused
/// for a minute; `?force_refresh=true` skips that cache, but a manifest is
/// forced at most once every ten seconds: inside that time the cached manifest
/// is served with `refresh_throttled`. At most four requests wait on payment
/// gateways at once, and the others are answered with `429
/// payment_manifest_busy`.
pub async fn get_payment_manifest<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Path((gateway_id, surface_id)): Path<(String, String)>,
    Query(query): Query<GetGatewaySurfacesQuery>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<PaymentManifestResponse>, (StatusCode, Json<serde_json::Value>)> {
    use super::payment_manifest::{
        ManifestFetchError, cached_manifest, forced_refresh_due, is_valid_payment_surface_id,
    };

    if !is_valid_payment_surface_id(&surface_id) {
        return Err(manifest_error(StatusCode::BAD_REQUEST, "invalid_payment_surface_id"));
    }
    let gateway = store
        .get(&gateway_id)
        .await
        .map_err(|error| {
            error!(gateway_id = %gateway_id, error = %error, "Failed to load gateway for payment manifest");
            manifest_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        })?
        .filter(|gateway| gateway_allowed(gateway, &context, &scope))
        .ok_or_else(|| manifest_error(StatusCode::NOT_FOUND, "gateway_not_found"))?;
    if gateway.gateway_type != GatewayType::Remote {
        return Err(manifest_error(StatusCode::NOT_FOUND, "gateway_not_found"));
    }
    let force_refresh = query.force_refresh && forced_refresh_due(&gateway.id, &surface_id, std::time::Instant::now());
    let refresh_throttled = query.force_refresh && !force_refresh;
    if refresh_throttled && let Some(manifest) = cached_manifest(&gateway.id, &surface_id) {
        return Ok(Json(PaymentManifestResponse {
            gateway_id,
            surface_id,
            manifest,
            refresh_throttled,
        }));
    }
    let _fetching = manifest_fetch_permit(&MANIFEST_FETCHES)?;
    match fetch_payment_manifest(listener_manager.as_deref(), &gateway, &surface_id, force_refresh).await {
        Ok(Some(manifest)) => Ok(Json(PaymentManifestResponse {
            gateway_id,
            surface_id,
            manifest,
            refresh_throttled,
        })),
        Ok(None) => Err(manifest_error(StatusCode::NOT_FOUND, "payment_manifest_not_found")),
        Err(ManifestFetchError::Rejected(reason)) => {
            warn!(gateway_id = %gateway_id, %reason, "Payment gateway refused the manifest request");
            Err(manifest_error(StatusCode::BAD_GATEWAY, "payment_manifest_rejected"))
        }
        Err(ManifestFetchError::Unavailable(reason)) => {
            warn!(gateway_id = %gateway_id, %reason, "Payment gateway unavailable for the manifest request");
            Err(manifest_error(StatusCode::SERVICE_UNAVAILABLE, "payment_gateway_unavailable"))
        }
    }
}

/// A connected remote gateway that exposes at least one payment surface,
/// together with those surfaces. Returned by [`list_payment_gateways`].
#[derive(Debug, Serialize)]
pub struct PaymentGatewayInfo {
    pub id: String,
    pub name: String,
    pub payment_surfaces: Vec<SurfaceInfo>,
}

/// A discovered surface is a payment delegation target when the remote marks it
/// as a payment surface (`is_payment_surface == true`) or publishes a Payment
/// Manifest for it, or exposes it through a connection point the operator
/// tagged `payment` (fallback for peers that predate both signals).
fn is_payment_target(surface: &SurfaceInfo) -> bool {
    surface.is_payment_surface == Some(true)
        || surface
            .payment_manifest
            .is_some()
        || surface
            .tags
            .iter()
            .any(|t| t == "payment")
}

/// List connected user-created remote gateways that expose at least one payment
/// surface, together with those surfaces. Server-side replacement for the
/// delegated payment picker's per-gateway discovery fan-out: the gateway does
/// the (cached, concurrent) discovery and filtering so the client makes a
/// single request. Unreachable gateways, and gateways exposing no payment
/// surface, are omitted. `force_refresh` asks every candidate again instead of
/// reusing its cached surfaces.
pub async fn list_payment_gateways<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Extension(cache): Extension<Arc<GatewaySurfaceCache>>,
    Query(query): Query<GetGatewaySurfacesQuery>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<PaymentGatewayInfo>>, (StatusCode, String)> {
    let gateways = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list gateways: {e}")))?;

    // Only an active payment gateway takes payments, whichever side opened the link.
    let candidates: Vec<Gateway> = gateways
        .into_iter()
        .filter(|g| g.is_active_remote_peer() && g.is_payment_gateway() && gateway_allowed(g, &context, &scope))
        .collect();

    // Discover each candidate concurrently, reusing the 5-minute cache unless
    // forced. A disconnected gateway fails fast (no active listener) and is skipped.
    let discovered = futures::future::join_all(
        candidates
            .into_iter()
            .map(|gw| {
                let store = store.clone();
                let listener_manager = listener_manager.clone();
                let cache = cache.clone();
                async move {
                    let surfaces =
                        discover_gateway_surfaces(&store, &listener_manager, &cache, &gw.id, query.force_refresh)
                            .await
                            .unwrap_or_default();
                    (gw, surfaces)
                }
            }),
    )
    .await;

    let providers: Vec<PaymentGatewayInfo> = discovered
        .into_iter()
        .filter_map(|(gw, surfaces)| {
            let payment_surfaces: Vec<SurfaceInfo> = surfaces
                .into_iter()
                .filter(is_payment_target)
                .collect();
            if payment_surfaces.is_empty() {
                None
            } else {
                Some(PaymentGatewayInfo {
                    id: gw.id,
                    name: gw.name,
                    payment_surfaces,
                })
            }
        })
        .collect();

    Ok(Json(providers))
}

/// Refresh channel cache for all connected gateways
/// This queries all gateways that have active WebSocket connections
pub async fn refresh_gateway_surfaces_cache<S: GatewayStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(listener_manager): Extension<Option<Arc<ConnectionPointListenerManager>>>,
    Extension(cache): Extension<Arc<GatewaySurfaceCache>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    const COOLDOWN_SECONDS: i64 = 5;

    // Check cooldown first - prevent refreshes within 5 seconds of last refresh
    if !cache
        .can_refresh(COOLDOWN_SECONDS)
        .await
    {
        debug!("⏱️ Gateway channel cache refresh in cooldown period ({}s), skipping", COOLDOWN_SECONDS);
        return Ok(Json(serde_json::json!({
            "success": true,
            "message": "Refresh in cooldown period",
            "refreshed": [],
            "skipped": [],
            "failed": []
        })));
    }

    // Try to acquire the refresh lock
    let acquired = cache.try_acquire_refresh_lock();
    debug!("🔐 Refresh lock acquisition attempt: acquired={}", acquired);

    if !acquired {
        debug!("⏭️ Gateway channel cache refresh already in progress, skipping");
        return Ok(Json(serde_json::json!({
            "success": true,
            "message": "Refresh already in progress",
            "refreshed": [],
            "skipped": [],
            "failed": []
        })));
    }

    // Ensure lock is released when function exits
    let cache_clone = cache.clone();
    let _guard = scopeguard::guard((), move |_| {
        debug!("🔓 Releasing refresh lock");
        tokio::spawn(async move {
            cache_clone
                .release_refresh_lock()
                .await;
        });
    });

    info!("🔄 Refreshing gateway channel cache for all connected gateways");

    let listener_mgr = listener_manager
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available".to_string()))?;

    // Get all gateways
    let gateways = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list gateways: {}", e)))?;

    let mut refreshed = Vec::new();
    let mut skipped = Vec::new();
    let mut failed = Vec::new();

    for gateway in gateways {
        if !gateway_allowed(&gateway, &context, &scope) {
            continue;
        }
        // Skip self-gateway
        if gateway.gateway_type == GatewayType::SelfGateway {
            skipped.push(gateway.id.clone());
            continue;
        }

        // Check if gateway has active listener (is connected)
        if listener_mgr
            .get_listener(&gateway.id)
            .await
            .is_none()
        {
            debug!("Skipping gateway {} - not connected", gateway.name);
            skipped.push(gateway.id.clone());
            continue;
        }

        // Query channels for this gateway
        debug!("Querying channels for gateway {}", gateway.name);

        // Call get_gateway_channels but force refresh by clearing cache first
        cache.clear(&gateway.id).await;

        // Make a recursive call to get_gateway_channels (it will query and cache)
        match get_gateway_surfaces(
            Extension(store.clone()),
            Extension(Some(listener_mgr.clone())),
            Extension(cache.clone()),
            Path(gateway.id.clone()),
            Query(GetGatewaySurfacesQuery { force_refresh: true }),
            context.clone(),
            scope.clone(),
        )
        .await
        {
            Ok(response) => {
                if response.0.success {
                    refreshed.push(gateway.id.clone());
                    debug!("✓ Refreshed {} channels for gateway {}", response.0.channels.len(), gateway.name);
                } else {
                    failed.push(gateway.id.clone());
                    debug!("✗ Failed to refresh channels for gateway {}: {:?}", gateway.name, response.0.message);
                }
            }
            Err(e) => {
                failed.push(gateway.id.clone());
                warn!("✗ Error refreshing channels for gateway {}: {:?}", gateway.name, e);
            }
        }
    }

    info!(
        "✓ Cache refresh complete: {} refreshed, {} skipped, {} failed",
        refreshed.len(),
        skipped.len(),
        failed.len()
    );

    Ok(Json(serde_json::json!({
        "success": true,
        "refreshed": refreshed,
        "skipped": skipped,
        "failed": failed,
    })))
}

/// Get gateway configuration (serves gateway.json)
pub async fn get_gateway_config(
    Extension(bootstrap_config): Extension<Arc<crate::config::BootstrapConfig>>
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Read gateway.json file from configured path
    let config_path = std::path::Path::new(
        &bootstrap_config
            .config_files
            .gateway,
    );

    let config_content = tokio::fs::read_to_string(config_path)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to read gateway config from {}: {}", config_path.display(), e),
            )
        })?;

    let config: serde_json::Value = serde_json::from_str(&config_content)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to parse gateway config: {}", e)))?;

    Ok(Json(config))
}

#[cfg(test)]
mod pause_tests {
    use super::*;
    use crate::gateways::connection_points::FileSystemConnectionPointStore;
    use crate::gateways::connection_points::types::{ConnectionPointDidMethod, ReservedPermanent};
    use crate::mediators::FileSystemMediatorStore;
    use tower::ServiceExt;

    const MEDIATOR_DID: &str = "did:web:paused-gateway.mediator-access.example";

    struct Paused {
        router: axum::Router,
        gateways: Arc<crate::gateways::FileSystemGatewayStore>,
        points: Arc<FileSystemConnectionPointStore>,
        temporary_did: String,
        permanent_did: String,
        _dir: tempfile::TempDir,
        _listener_dir: tempfile::TempDir,
    }

    async fn paused_acceptance() -> Paused {
        crate::gateways::connection_points::test_mediator::install(MEDIATOR_DID, Err("unused".to_string()));
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
        );
        let points = Arc::new(
            FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let mediators = Arc::new(
            FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        let (temporary_did, _, _) =
            crate::gateways::connection_points::handlers::generate_connection_point_identity_peer(
                "cp-temporary",
                &keys,
                "https://mediator.example",
            )
            .await
            .unwrap();
        let (permanent_did, _, _) =
            crate::gateways::connection_points::handlers::generate_connection_point_identity_peer(
                "cp-permanent",
                &keys,
                "https://mediator.example",
            )
            .await
            .unwrap();

        let mut gateway =
            Gateway::new("Partner".into(), String::new(), "did:peer:2.inviter".into(), GatewayType::Remote);
        gateway.id = "gw-paused".into();
        gateway.status = GatewayStatus::AwaitingMediatorAccess;
        gateways
            .create(&gateway)
            .await
            .unwrap();
        let mut point = TemporaryPoint {
            id: "cp-temporary",
            gateway_id: &gateway.id,
            temporary_did: &temporary_did,
            inviter_temporary_did: "did:peer:2.inviter",
            their_mediator_did: MEDIATOR_DID,
            expires_at: chrono::Utc::now() + chrono::Duration::days(3),
            secure_cp_id: "cp-permanent",
            secure_did: &permanent_did,
            secure_mediator_did: MEDIATOR_DID,
            secure_mediator_id: None,
            did_method: &ConnectionPointDidMethod::Peer,
        }
        .record();
        point.awaiting_mediator_access = true;
        point.secret = "s3cret".into();
        point.oob_url = "https://mediator.example/oob?_oobid=oob-1".into();
        point.oob_message["invitation_id"] = serde_json::json!("invitation-1");
        point.oob_message["inviter_temporary_did"] = serde_json::json!("did:peer:2.inviter");
        point.reserved_permanent = Some(ReservedPermanent {
            cp_id: "cp-permanent".into(),
            did: permanent_did.clone(),
            mediator_id: MEDIATOR_DID.into(),
            mediator_did: MEDIATOR_DID.into(),
            consumed: false,
        });
        points
            .create(&point)
            .await
            .unwrap();

        let (vc_issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let (listener_manager, listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let bootstrap: crate::config::BootstrapConfig = toml::from_str(&format!(
            "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n[storage_paths]\nconnection_points = {:?}\n",
            keys.to_string_lossy()
        ))
        .unwrap();
        let router = axum::Router::new()
            .route(
                "/v1/gateways/{id}/continue",
                axum::routing::post(
                    continue_gateway::<
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemConnectionPointStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .route(
                "/v1/gateways/{id}/mediator-access",
                axum::routing::get(
                    get_gateway_mediator_access::<
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemConnectionPointStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .route("/v1/gateways", axum::routing::get(list_gateways::<crate::gateways::FileSystemGatewayStore>))
            .route("/v1/gateways/{id}", axum::routing::get(get_gateway::<crate::gateways::FileSystemGatewayStore>))
            .layer(Extension(gateways.clone()))
            .layer(Extension(Some(points.clone())))
            .layer(Extension(points.clone()))
            .layer(Extension(mediators))
            .layer(Extension(Arc::new(vc_issuer)))
            .layer(Extension(Arc::new(bootstrap)))
            .layer(Extension(Arc::new(test_network_config())))
            .layer(Extension(Some(Arc::new(listener_manager))))
            .layer(Extension(None::<Arc<crate::event_hook::MediatorDirectory>>));
        Paused {
            router,
            gateways,
            points,
            temporary_did,
            permanent_did,
            _dir: dir,
            _listener_dir: listener_dir,
        }
    }

    async fn call(
        router: &axum::Router,
        method: &str,
        uri: &str,
    ) -> (StatusCode, serde_json::Value) {
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    #[tokio::test]
    async fn a_paused_gateway_shows_its_dids_again() {
        let paused = paused_acceptance().await;

        let (status, access) = call(&paused.router, "GET", "/v1/gateways/gw-paused/mediator-access").await;

        assert_eq!(status, StatusCode::OK, "{access}");
        assert_eq!(access["mediator_did"], MEDIATOR_DID);
        assert_eq!(access["dids"][0]["role"], "temporary");
        assert_eq!(access["dids"][0]["did"], paused.temporary_did.as_str());
        assert_eq!(access["dids"][1]["role"], "permanent");
        assert_eq!(access["dids"][1]["did"], paused.permanent_did.as_str());
        // Each DID names its own mediator (with federation they can differ); an unknown
        // mediator is named by its DID.
        assert_eq!(access["dids"][0]["mediator_name"], MEDIATOR_DID);
        assert_eq!(access["dids"][1]["mediator_name"], MEDIATOR_DID);
        assert!(access["expires_at"].is_string());
    }

    #[tokio::test]
    async fn a_paused_gateway_is_listed_and_read_as_awaiting_mediator_access() {
        let paused = paused_acceptance().await;

        let (status, list) = call(&paused.router, "GET", "/v1/gateways").await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let listed = list
            .as_array()
            .unwrap()
            .iter()
            .find(|gateway| gateway["id"] == "gw-paused")
            .expect("the paused gateway is listed");
        assert_eq!(listed["status"], "awaiting-mediator-access");

        let (status, gateway) = call(&paused.router, "GET", "/v1/gateways/gw-paused").await;
        assert_eq!(status, StatusCode::OK, "{gateway}");
        assert_eq!(gateway["status"], "awaiting-mediator-access");
    }

    #[tokio::test]
    async fn continue_names_the_refused_did_and_keeps_the_pause() {
        let paused = paused_acceptance().await;
        crate::gateways::connection_points::test_mediator::refuse(&paused.temporary_did);

        let (status, refused) = call(&paused.router, "POST", "/v1/gateways/gw-paused/continue").await;

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(refused["code"], "mediator_access_refused");
        assert_eq!(refused["role"], "temporary");
        assert_eq!(refused["did"], paused.temporary_did.as_str());
        assert_eq!(
            paused
                .gateways
                .get("gw-paused")
                .await
                .unwrap()
                .unwrap()
                .status,
            GatewayStatus::AwaitingMediatorAccess
        );
    }

    #[tokio::test]
    async fn continue_answers_502_and_keeps_the_pause_when_the_mediator_cannot_resolve_the_did() {
        let paused = paused_acceptance().await;
        crate::gateways::connection_points::test_mediator::unresolvable(&paused.temporary_did);

        let (status, failed) = call(&paused.router, "POST", "/v1/gateways/gw-paused/continue").await;

        assert_eq!(status, StatusCode::BAD_GATEWAY, "{failed}");
        assert_ne!(failed["code"], "mediator_access_refused", "adding the DID to the allow list can't help");
        assert_eq!(
            paused
                .gateways
                .get("gw-paused")
                .await
                .unwrap()
                .unwrap()
                .status,
            GatewayStatus::AwaitingMediatorAccess
        );
    }

    #[tokio::test]
    async fn continue_finishes_a_sent_continue_whose_point_was_not_stored_without_sending_again() {
        let paused = paused_acceptance().await;
        // The connection-setup went out and the gateway was stored `pending`, but the
        // point's flag was not cleared. The mediator now refuses everything, so a second
        // send or admission check would fail.
        let mut gateway = paused
            .gateways
            .get("gw-paused")
            .await
            .unwrap()
            .unwrap();
        gateway.status = GatewayStatus::Pending;
        paused
            .gateways
            .update(&gateway)
            .await
            .unwrap();
        crate::gateways::connection_points::test_mediator::refuse(&paused.temporary_did);

        let response = paused
            .router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/gateways/gw-paused/continue")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();

        // Neither refused (no admission check) nor sent again; the test listener manager
        // has no start channel, so starting the listener is the only step that fails.
        assert_ne!(status, StatusCode::CONFLICT, "{body}");
        assert!(status == StatusCode::OK || body.contains("Failed to start temporary listener"), "{status} {body}");
        assert_eq!(
            paused
                .gateways
                .get("gw-paused")
                .await
                .unwrap()
                .unwrap()
                .status,
            GatewayStatus::Pending
        );
        let point = paused
            .points
            .get("cp-temporary")
            .await
            .unwrap()
            .unwrap();
        assert!(!point.awaiting_mediator_access, "the point is no longer paused");
    }

    /// A point store whose `update` waits until the test lets it finish.
    struct HeldPointUpdate {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl ConnectionPointStore for HeldPointUpdate {
        async fn create(
            &self,
            _: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn get(
            &self,
            _: &str,
        ) -> anyhow::Result<Option<crate::gateways::connection_points::types::GatewayConnectionPoint>> {
            Ok(None)
        }

        async fn list_all(
            &self
        ) -> anyhow::Result<Vec<crate::gateways::connection_points::types::GatewayConnectionPoint>> {
            Ok(Vec::new())
        }

        async fn list_by_gateway(
            &self,
            _: &str,
        ) -> anyhow::Result<Vec<crate::gateways::connection_points::types::GatewayConnectionPoint>> {
            Ok(Vec::new())
        }

        async fn update(
            &self,
            _: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        ) -> anyhow::Result<()> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        }

        async fn update_if_exists(
            &self,
            _: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        ) -> anyhow::Result<bool> {
            Ok(false)
        }

        async fn delete(
            &self,
            _: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_cancelled_continue_keeps_its_lock_until_its_detached_writes_finish() {
        let dir = tempfile::tempdir().unwrap();
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
        );
        let mut gateway =
            Gateway::new("Partner".into(), String::new(), "did:peer:2.inviter".into(), GatewayType::Remote);
        gateway.id = "gw-cancelled-continue".into();
        gateway.status = GatewayStatus::Pending;
        gateways
            .create(&gateway)
            .await
            .unwrap();
        let point = TemporaryPoint {
            id: "cp-cancelled-continue",
            gateway_id: &gateway.id,
            temporary_did: "did:peer:2.temporary",
            inviter_temporary_did: "did:peer:2.inviter",
            their_mediator_did: MEDIATOR_DID,
            expires_at: chrono::Utc::now() + chrono::Duration::days(3),
            secure_cp_id: "cp-permanent",
            secure_did: "did:peer:2.permanent",
            secure_mediator_did: MEDIATOR_DID,
            secure_mediator_id: None,
            did_method: &ConnectionPointDidMethod::Peer,
        }
        .record();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let points = Arc::new(HeldPointUpdate {
            entered: entered.clone(),
            release: release.clone(),
        });

        let continuing = Arc::new(crate::gateways::mediator_access::lock(&gateway.id).await);
        let request = tokio::spawn(store_sent_continue(gateways, points, gateway.clone(), point, continuing));
        entered.notified().await;
        // The client goes away while the point's write is still running.
        request.abort();
        let _ = request.await;

        let delete = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            crate::gateways::mediator_access::lock(&gateway.id),
        )
        .await;
        assert!(delete.is_err(), "a delete must wait until the detached write is done");
        release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), crate::gateways::mediator_access::lock(&gateway.id))
            .await
            .expect("the lock is free once the write is done");
    }

    #[test]
    fn the_one_call_api_does_not_pause_unless_asked() {
        let parsed: ConnectViaOOBRequest = serde_json::from_value(serde_json::json!({
            "oob_url": "https://mediator.example/oob?_oobid=oob-1",
            "secret": "s3cret",
            "name": "Peer",
            "description": "",
        }))
        .unwrap();

        assert!(!parsed.await_mediator_access);
    }

    fn test_network_config() -> crate::config::NetworkConfig {
        network_config_on("test.local")
    }

    fn network_config_on(did_domain: &str) -> crate::config::NetworkConfig {
        serde_json::from_value(serde_json::json!({
            "did": { "domain": did_domain },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        }))
        .unwrap()
    }

    /// What accepting a link on a localhost gateway answered, and the stores it wrote to.
    struct LocalhostAcceptance {
        status: StatusCode,
        body: String,
        gateways: Arc<crate::gateways::FileSystemGatewayStore>,
        points: Arc<FileSystemConnectionPointStore>,
        pending: Arc<crate::gateways::PendingConnectionStore>,
        keys: std::path::PathBuf,
        _dir: tempfile::TempDir,
    }

    impl LocalhostAcceptance {
        fn json(&self) -> serde_json::Value {
            serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
        }

        /// Whether the reach check refused the acceptance.
        fn refused_for_reach(&self) -> bool {
            self.status == StatusCode::BAD_REQUEST && self.json()["code"] == "did_method_unreachable"
        }
    }

    /// Accepts the link served at `inviter_origin` on a gateway whose DID domain is
    /// `localhost:8451`, with `did_method`, homing the permanent connection on a stored
    /// mediator at `acceptor_endpoint`, or on the inviter's when `None`. With
    /// `inviter_mediator_stored`, the inviter's mediator is stored with its DID document,
    /// as a private did:web mediator the resolver refuses must be.
    async fn accept_link_on_localhost(
        inviter_origin: &str,
        acceptor_endpoint: Option<&str>,
        did_method: &str,
        inviter_mediator_stored: bool,
    ) -> LocalhostAcceptance {
        use crate::mediators::MediatorStore;

        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
        );
        let points = Arc::new(
            FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let mediators = Arc::new(
            FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        if inviter_mediator_stored {
            let did = format!(
                "did:web:{}",
                inviter_origin
                    .trim_start_matches("http://")
                    .replace(':', "%3A")
            );
            let inviter = crate::mediators::types::Mediator::new(
                "Inviter mediator".into(),
                String::new(),
                did.clone(),
                Some(serde_json::json!({
                    "id": did,
                    "service": [{
                        "id": format!("{did}#didcomm"),
                        "type": "DIDCommMessaging",
                        "serviceEndpoint": [{"uri": inviter_origin, "accept": ["didcomm/v2"]}],
                    }],
                })),
            );
            mediators
                .create(&inviter)
                .await
                .unwrap();
        }
        let mut acceptor_mediator_id = None;
        if let Some(endpoint) = acceptor_endpoint {
            let host = url::Url::parse(endpoint)
                .unwrap()
                .host_str()
                .unwrap()
                .to_string();
            let did = format!("did:web:{host}");
            let mut acceptor = crate::mediators::types::Mediator::new(
                "Acceptor mediator".into(),
                String::new(),
                did.clone(),
                Some(serde_json::json!({
                    "id": did,
                    "service": [{"serviceEndpoint": [{"uri": endpoint}]}],
                })),
            );
            acceptor.our_did = Some("did:peer:2.our-identity".into());
            acceptor.our_secrets = Some(serde_json::json!([]));
            mediators
                .create(&acceptor)
                .await
                .unwrap();
            acceptor_mediator_id = Some(acceptor.id);
        }
        let pending = Arc::new(
            crate::gateways::PendingConnectionStore::new(dir.path().join("pending"))
                .await
                .unwrap(),
        );
        let (vc_issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let bootstrap: crate::config::BootstrapConfig = toml::from_str(&format!(
            "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n[storage_paths]\nconnection_points = {:?}\n",
            keys.to_string_lossy()
        ))
        .unwrap();
        let router = axum::Router::new()
            .route(
                "/v1/gateways/connect-via-oob",
                axum::routing::post(
                    connect_via_oob::<
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemConnectionPointStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .layer(Extension(gateways.clone()))
            .layer(Extension(points.clone()))
            .layer(Extension(mediators))
            .layer(Extension(Arc::new(vc_issuer)))
            .layer(Extension(Arc::new(bootstrap)))
            .layer(Extension(Arc::new(network_config_on("localhost:8451"))))
            .layer(Extension(pending.clone()))
            .layer(Extension(None::<Arc<ConnectionPointListenerManager>>))
            .layer(Extension(None::<Arc<crate::event_hook::MediatorDirectory>>))
            .layer(Extension(None::<Arc<dyn crate::storage::DidLogStorage>>))
            .layer(Extension(None::<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>));
        let mut request = serde_json::json!({
            "oob_url": format!("{inviter_origin}/oob?_oobid=invitation-1"),
            "secret": "s3cret",
            "name": "Partner",
            "description": "",
            "did_method": did_method,
        });
        if let Some(id) = acceptor_mediator_id {
            request["acceptor_mediator_id"] = serde_json::Value::String(id);
        }
        let sent = router.oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/gateways/connect-via-oob")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request.to_string()))
                .unwrap(),
        );
        let response = sent.await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        LocalhostAcceptance {
            status,
            body,
            gateways,
            points,
            pending,
            keys,
            _dir: dir,
        }
    }

    /// Accepting a link on a gateway whose DID domain is localhost is refused before any
    /// DID is minted only when a mediator its new DIDs sign in to is hosted and the method
    /// is did:web. The inviter's invitation and mediator are served on loopback, which only
    /// the BDD egress allow-list admits, so the test runs in a process of its own with it
    /// set. The inviter's mediator, named by the link's origin, is therefore always local:
    /// a hosted inviter mediator with no acceptor mediator is covered by
    /// `the_acceptance_reach_check_covers_both_mediators`.
    #[test]
    fn accepting_a_link_on_a_localhost_gateway_is_refused_for_a_did_web_or_through_a_hosted_mediator() {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let inviter_origin = format!("http://{reserved}");
        if !crate::a2a::version::run_isolated_from_other_tests_with_env(
            &[("AG_TEST_MODE", "true"), ("AG_BDD_EGRESS_ALLOWLIST", inviter_origin.as_str())],
            &[],
        ) {
            return;
        }
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                // The child starts with the allow-list naming the port the parent reserved,
                // so the inviter's mediator listens there.
                let inviter_origin = std::env::var("AG_BDD_EGRESS_ALLOWLIST").unwrap();
                let inviter_addr: std::net::SocketAddr = inviter_origin
                    .trim_start_matches("http://")
                    .parse()
                    .unwrap();
                let invitation = affinidi_messaging_didcomm::Message::build(
                    "invitation-1".to_string(),
                    "https://didcomm.org/out-of-band/2.0/invitation".to_string(),
                    serde_json::json!({}),
                )
                .from("did:peer:2.inviter".to_string())
                .finalize();
                let inviter_mediator_did = format!(
                    "did:web:{}",
                    inviter_addr
                        .to_string()
                        .replace(':', "%3A")
                );
                let inviter = axum::Router::new()
                    .route("/oob", axum::routing::get(move || async move { axum::Json(invitation) }))
                    .route(
                        "/.well-known/did.json",
                        axum::routing::get(move || async move {
                            axum::Json(serde_json::json!({"id": inviter_mediator_did}))
                        }),
                    );
                let listener = tokio::net::TcpListener::bind(inviter_addr)
                    .await
                    .unwrap();
                tokio::spawn(async move { axum::serve(listener, inviter).await });

                let refused =
                    accept_link_on_localhost(&inviter_origin, Some("https://mediator.example.com"), "web", true).await;
                assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
                let body = refused.json();
                assert_eq!(body["code"], "did_method_unreachable");
                assert_eq!(body["did_host"], "localhost:8451");
                assert_eq!(body["mediator_host"], "mediator.example.com");
                assert!(
                    refused
                        .gateways
                        .list_all()
                        .await
                        .unwrap()
                        .iter()
                        .all(|gateway| gateway.gateway_type == GatewayType::SelfGateway),
                    "no remote gateway is stored"
                );
                assert!(
                    refused
                        .points
                        .list_all()
                        .await
                        .unwrap()
                        .is_empty(),
                    "no connection point is stored"
                );
                assert!(
                    refused
                        .pending
                        .list_all()
                        .await
                        .is_empty(),
                    "no pending pairing is stored"
                );
                assert_eq!(
                    std::fs::read_dir(&refused.keys).map_or(0, |entries| entries.count()),
                    0,
                    "no DID or key is written"
                );

                // A did:web on a `localhost` name is fetched over HTTPS from the HTTP
                // listener, so it is refused even with every mediator local.
                for acceptor_endpoint in [Some("http://localhost:7037"), None] {
                    let refused = accept_link_on_localhost(&inviter_origin, acceptor_endpoint, "web", true).await;
                    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
                    let body = refused.json();
                    assert_eq!(body["code"], "did_method_unreachable");
                    assert_eq!(body["mediator_host"], serde_json::Value::Null);
                }

                // Not refused by the reach check: each mints both DIDs and stops at step 9,
                // since the test runs no listener manager to send the connection-setup with.
                let mut accepted_cases =
                    vec![(Some("https://mediator.example.com"), "peer", "did:peer through a hosted mediator")];
                #[cfg(feature = "didwebvh")]
                accepted_cases.extend([
                    (Some("http://localhost:7037"), "webvh", "did:webvh with both mediators local"),
                    (None, "webvh", "did:webvh on the inviter's local mediator alone"),
                ]);
                for (acceptor_endpoint, did_method, case) in accepted_cases {
                    let accepted = accept_link_on_localhost(&inviter_origin, acceptor_endpoint, did_method, true).await;
                    assert!(
                        !accepted.refused_for_reach(),
                        "{case} is not refused by the reach check: {} {}",
                        accepted.status,
                        accepted.body
                    );
                    assert_eq!(
                        (accepted.status, accepted.body.as_str()),
                        (StatusCode::INTERNAL_SERVER_ERROR, "Listener manager not available"),
                        "{case} goes on past minting its DIDs"
                    );
                }

                // Without its stored document the inviter's loopback mediator can't be
                // resolved, so no client is built and the temporary DID's keys are removed.
                let unresolved =
                    accept_link_on_localhost(&inviter_origin, Some("https://mediator.example.com"), "peer", false)
                        .await;
                assert_eq!(unresolved.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", unresolved.body);
                assert!(
                    unresolved
                        .body
                        .starts_with("Failed to create DIDCommClient"),
                    "{}",
                    unresolved.body
                );
                assert_eq!(
                    std::fs::read_dir(&unresolved.keys).map_or(0, |entries| entries.count()),
                    0,
                    "no DID or key is left behind"
                );
            });
    }

    #[test]
    fn the_acceptance_reach_check_covers_both_mediators() {
        use crate::gateways::connection_points::types::ConnectionPointDidMethod::{Peer, Web};
        const LOCAL: &str = "http://127.0.0.1:7037";
        const HOSTED: &str = "https://mediator.example.com";

        for (inviter, acceptor, did_method, refused_at) in [
            (HOSTED, None, &Web, Some("mediator.example.com")),
            (LOCAL, Some(HOSTED), &Web, Some("mediator.example.com")),
            (HOSTED, Some(LOCAL), &Web, Some("mediator.example.com")),
            (LOCAL, Some(LOCAL), &Web, None),
            (LOCAL, None, &Web, None),
            (HOSTED, None, &Peer, None),
            (LOCAL, Some(HOSTED), &Peer, None),
        ] {
            // A loopback address: a did:web there is refused only for a hosted mediator.
            let outcome = check_acceptance_reach(did_method, "127.0.0.1:8451", inviter, acceptor);
            assert_eq!(
                outcome
                    .err()
                    .map(|refusal| refusal.mediator_host),
                refused_at.map(|host| Some(host.to_string())),
                "inviter {inviter}, acceptor {acceptor:?}, {did_method:?}"
            );
        }

        // On a `localhost` name a did:web is refused even with both mediators local.
        let refused = check_acceptance_reach(&Web, "localhost:8451", LOCAL, Some(LOCAL)).unwrap_err();
        assert_eq!(refused.mediator_host, None);
    }
}
