use axum::{
    Extension, Json,
    extract::Path,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

/// Timeout for the final preflight check confirming the reconnected WebSocket is usable.
const RECONNECT_READINESS_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

use super::TrustRegistryStore;
use super::communication::{
    KeptIdentity, MEDIATOR_REFUSED, REGISTRY_DID_REFUSED, RegistryAddress, SetupError, TrustRegistryError,
    TrustRegistryListenerManager,
};
use super::did_manager::DidMethod;
use super::store::RegistryChange;
use super::transport::{RegistrySetup, RegistryTransportKind};
use super::types::{
    TrustRegistry, TrustRegistryConnectionStatus, TrustRegistryListRecordsResponse, TrustRegistryStatus,
};
use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::tenancy::{
    PatTenantContext, ResourceKind, can_access, can_mutate, scope_allows_resource, tenant_for_create,
};

/// Request body for creating a trust registry
#[derive(Debug, Deserialize)]
pub struct CreateTrustRegistryRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub name: String,
    pub description: String,
    /// How the gateway reaches the registry (defaults to `connection_point`)
    #[serde(default)]
    pub transport: RegistryTransportKind,
    /// OOB invitation URL from the trust registry's connection point
    #[serde(default)]
    pub oob_url: Option<String>,
    /// The registry's DID, for the `admin_did` transport
    #[serde(default)]
    pub registry_did: Option<String>,
    /// The DID of the mediator the registry listens on, for the `admin_did` transport
    #[serde(default)]
    pub mediator_did: Option<String>,
    /// DID method for the per-registry identity (defaults to "web")
    pub did_method: Option<DidMethod>,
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

fn registry_allowed(
    registry: &TrustRegistry,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_access(registry.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(
            resource_scope(scope),
            tenant_context(context),
            ResourceKind::TrustRegistries,
            &registry.id,
        )
}

/// May this caller change or delete the trust registry? Requires [`can_mutate`]
/// ownership and a resource scope that matches the trust registry id.
fn registry_writable(
    registry: &TrustRegistry,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_mutate(registry.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(
            resource_scope(scope),
            tenant_context(context),
            ResourceKind::TrustRegistries,
            &registry.id,
        )
}

/// Request body for updating a trust registry
#[derive(Debug, Deserialize)]
pub struct UpdateTrustRegistryRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub status: Option<TrustRegistryStatus>,
    pub main_did: Option<String>,
}

/// List all trust registries
pub async fn list_trust_registries<S: TrustRegistryStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<TrustRegistry>>, (StatusCode, String)> {
    let mut trust_registries = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list trust registries: {}", e)))?;
    trust_registries.retain(|registry| registry_allowed(registry, &context, &scope));

    Ok(Json(trust_registries))
}

/// Get a trust registry by ID
pub async fn get_trust_registry<S: TrustRegistryStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<TrustRegistry>, (StatusCode, String)> {
    let trust_registry = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get trust registry: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;
    if !registry_allowed(&trust_registry, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Trust registry not found".to_string()));
    }

    Ok(Json(trust_registry))
}

/// Applies `change` to the record of `trust_registry_id` only while it still exists,
/// so a write racing a delete never brings the record back.
async fn modify_existing<S: TrustRegistryStore + ?Sized>(
    store: &S,
    trust_registry_id: &str,
    change: RegistryChange,
) -> Result<TrustRegistry, anyhow::Error> {
    store
        .modify(trust_registry_id, change)
        .await?
        .ok_or_else(|| anyhow::anyhow!("trust registry '{}' was deleted", trust_registry_id))
}

/// Applies `change` on its own task, so a cancelled request cannot report the DID it
/// announced as failed while the record is written, and reports it `created` as `saved`
/// once the record, which now names that DID, is stored.
async fn save_announced<S: TrustRegistryStore + 'static>(
    store: &Arc<S>,
    trust_registry_id: &str,
    change: RegistryChange,
    announcement: crate::event_hook::CreationGuard,
    saved: crate::event_hook::ConnectionPointPayload,
) -> Result<TrustRegistry, anyhow::Error> {
    let (store, id) = (store.clone(), trust_registry_id.to_string());
    tokio::spawn(async move {
        announcement
            .complete(async move { modify_existing(store.as_ref(), &id, change).await }, saved)
            .await
    })
    .await
    .map_err(|e| anyhow::anyhow!("the save task failed: {e}"))?
}

/// The status a new identity leaves the registry in, when it changes one. Through
/// a connection point the registry is Connecting until it approves the setup,
/// unless it has already answered it. As an admin DID it is AwaitingApproval
/// until an access check finds the DID listed.
fn status_after_setup(
    transport: RegistryTransportKind,
    status: &TrustRegistryConnectionStatus,
) -> Option<TrustRegistryConnectionStatus> {
    use TrustRegistryConnectionStatus::{AwaitingApproval, Connected, Connecting};
    match transport {
        RegistryTransportKind::ConnectionPoint => {
            (!matches!(status, AwaitingApproval | Connected)).then_some(Connecting)
        }
        RegistryTransportKind::AdminDid => (*status != Connected).then_some(AwaitingApproval),
    }
}

/// Splits a new connection into the change that records its identity on the
/// registry's current record and the announcement of its new DID.
fn record_connection(
    transport: RegistryTransportKind,
    connection_info: super::communication::RegistryConnectionInfo,
) -> (RegistryChange, crate::event_hook::CreationGuard) {
    let announcement = connection_info.announcement;
    let change: RegistryChange = Box::new(move |trust_registry| {
        trust_registry.our_did = Some(connection_info.our_did);
        trust_registry.registry_did = Some(
            connection_info
                .registry_did
                .clone(),
        );
        trust_registry.did = Some(connection_info.registry_did);
        if let Some(main_did) = connection_info.main_did {
            trust_registry.main_did = Some(main_did);
        }
        trust_registry.mediator_url = connection_info.mediator_url;
        trust_registry.mediator_did = Some(connection_info.mediator_did);
        if let Some(status) = status_after_setup(transport, &trust_registry.connection_status) {
            trust_registry.connection_status = status;
        }
        trust_registry.updated_at = chrono::Utc::now();
    });
    (change, announcement)
}

/// Why setting up a registry's connection and saving its identity failed.
enum SetupFailure {
    Connect(TrustRegistryError),
    Save(anyhow::Error),
}

/// Connect `trust_registry` under a new identity, as its transport sets it up.
async fn connect_new_identity(
    listener_mgr: &TrustRegistryListenerManager,
    trust_registry: &TrustRegistry,
    route: Option<super::communication::VettedRoute>,
) -> Result<super::communication::RegistryConnectionInfo, SetupError> {
    match trust_registry.transport {
        RegistryTransportKind::ConnectionPoint => Ok(listener_mgr
            .accept_oob_and_connect(&trust_registry.id, &trust_registry.oob_url, &trust_registry.did_method)
            .await?),
        RegistryTransportKind::AdminDid => {
            let (Some(registry_did), Some(mediator_did)) = (
                trust_registry
                    .registry_did
                    .as_deref(),
                trust_registry
                    .mediator_did
                    .as_deref(),
            ) else {
                return Err(TrustRegistryError::ConnectionError(format!(
                    "trust registry '{}' has no registry or mediator DID",
                    trust_registry.id
                ))
                .into());
            };
            listener_mgr
                .connect_admin_did_and_wait(
                    &trust_registry.id,
                    registry_did,
                    mediator_did,
                    &trust_registry.did_method,
                    route,
                )
                .await
        }
    }
}

/// Set up `trust_registry`'s connection under a new identity and save that
/// identity onto the registry's current record, keeping any change made to it
/// during the build. Runs on its own task, so a dropped request cannot install
/// the identity without saving it.
async fn set_up_and_save<S: TrustRegistryStore + 'static>(
    store: &Arc<S>,
    listener_mgr: &Arc<TrustRegistryListenerManager>,
    trust_registry: &TrustRegistry,
    route: Option<super::communication::VettedRoute>,
) -> Result<TrustRegistry, SetupFailure> {
    let (store, listener_mgr, registry) = (store.clone(), listener_mgr.clone(), trust_registry.clone());
    tokio::spawn(async move {
        let connection_info = match connect_new_identity(&listener_mgr, &registry, route).await {
            Ok(connection_info) => connection_info,
            Err(SetupError { error, kept }) => {
                if let Some(kept) = kept
                    && let Err(e) = save_kept_identity(&store, &registry, kept).await
                {
                    tracing::error!("Keeping the identity of trust registry '{}' did not save: {}", registry.id, e);
                }
                return Err(SetupFailure::Connect(error));
            }
        };
        let saved = save_connection(&store, &registry.id, registry.transport, connection_info).await;
        if saved.is_err() {
            listener_mgr
                .remove_connection(&registry.id)
                .await;
        }
        saved.map_err(SetupFailure::Save)
    })
    .await
    .map_err(|e| SetupFailure::Save(anyhow::anyhow!("the setup task failed: {e}")))?
}

/// Save a new connection's identity onto the current record of `trust_registry_id`.
async fn save_connection<S: TrustRegistryStore + 'static>(
    store: &Arc<S>,
    trust_registry_id: &str,
    transport: RegistryTransportKind,
    connection_info: super::communication::RegistryConnectionInfo,
) -> Result<TrustRegistry, anyhow::Error> {
    let saved = super::communication::trust_registry_payload(
        trust_registry_id,
        &connection_info.mediator_did,
        &connection_info.our_did,
    );
    let (change, announcement) = record_connection(transport, connection_info);
    save_announced(store, trust_registry_id, change, announcement, saved).await
}

/// Save the identity a failed admin DID setup kept onto the registry's record,
/// which stays Failed: its DID is shown so the mediator's administrator can
/// admit it, and a reconnect builds from it.
async fn save_kept_identity<S: TrustRegistryStore + 'static>(
    store: &Arc<S>,
    trust_registry: &TrustRegistry,
    kept: Box<KeptIdentity>,
) -> Result<TrustRegistry, anyhow::Error> {
    let KeptIdentity { our_did, announcement } = *kept;
    let mediator_did = trust_registry
        .mediator_did
        .clone()
        .unwrap_or_default();
    let saved = super::communication::trust_registry_payload(&trust_registry.id, &mediator_did, &our_did);
    let change: RegistryChange = Box::new(move |record| {
        record.our_did = Some(our_did);
        if record.did.is_none() {
            record.did = record.registry_did.clone();
        }
        record.connection_status = TrustRegistryConnectionStatus::Failed;
        record.updated_at = chrono::Utc::now();
    });
    save_announced(store, &trust_registry.id, change, announcement, saved).await
}

/// The response to a create whose connection could not be set up: 502 naming
/// the stored registry, so a retry reconnects it rather than adding another.
/// The registry is marked Failed, unless the node went to Standby during the
/// build, which leaves it to the Active node.
async fn refuse_failed_setup<S: TrustRegistryStore + ?Sized>(
    store: &S,
    listener_mgr: &TrustRegistryListenerManager,
    trust_registry_id: &str,
    error: super::communication::TrustRegistryError,
) -> (StatusCode, String) {
    if !listener_mgr.is_active() {
        tracing::warn!("Trust registry '{}' was not connected: the node went to Standby", trust_registry_id);
        return standby_refusal();
    }
    tracing::error!("Connection setup failed for trust registry '{}': {:?}", trust_registry_id, error);
    mark_setup_failed(store, trust_registry_id).await;
    (StatusCode::BAD_GATEWAY, "Trust registry connection failed".to_string())
}

/// Why a create was refused.
pub enum CreateRefusal {
    Plain(StatusCode, String),
    /// The connection failed after the registry was stored: the body is JSON
    /// naming that registry, so a client can reconnect or delete it.
    SetupFailed {
        status: StatusCode,
        error: String,
        trust_registry_id: String,
    },
}

impl IntoResponse for CreateRefusal {
    fn into_response(self) -> Response {
        match self {
            Self::Plain(status, message) => (status, message).into_response(),
            Self::SetupFailed {
                status,
                error,
                trust_registry_id,
            } => (status, Json(serde_json::json!({ "error": error, "trust_registry_id": trust_registry_id })))
                .into_response(),
        }
    }
}

/// The refusal of a create that failed after storing the registry: it names
/// that registry, unless a Standby node refused, which leaves it to the Active
/// node.
fn failed_setup_response(
    (status, error): (StatusCode, String),
    trust_registry_id: &str,
) -> CreateRefusal {
    if status == StatusCode::SERVICE_UNAVAILABLE {
        return CreateRefusal::Plain(status, error);
    }
    CreateRefusal::SetupFailed {
        status,
        error,
        trust_registry_id: trust_registry_id.to_string(),
    }
}

/// Mark a registry whose setup did not connect Failed, keeping any change made to
/// its record meanwhile, and return the record as written.
async fn mark_setup_failed<S: TrustRegistryStore + ?Sized>(
    store: &S,
    trust_registry_id: &str,
) -> Option<TrustRegistry> {
    let change: RegistryChange = Box::new(|trust_registry| {
        trust_registry.connection_status = TrustRegistryConnectionStatus::Failed;
        trust_registry.updated_at = chrono::Utc::now();
    });
    store
        .modify(trust_registry_id, change)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Marking trust registry '{}' Failed did not save: {}", trust_registry_id, e);
            None
        })
}

/// The status a successful reconnect stores, when it changes one: rebuilding the
/// transport says nothing about the registry's approval, so a Failed registry
/// waits for it, as Connecting through a connection point and as
/// AwaitingApproval as an admin DID.
fn status_after_reconnect(
    transport: RegistryTransportKind,
    status: &TrustRegistryConnectionStatus,
) -> Option<TrustRegistryConnectionStatus> {
    (*status == TrustRegistryConnectionStatus::Failed).then_some(match transport {
        RegistryTransportKind::ConnectionPoint => TrustRegistryConnectionStatus::Connecting,
        RegistryTransportKind::AdminDid => TrustRegistryConnectionStatus::AwaitingApproval,
    })
}

/// The response for a trust registry connection request on a Standby node.
fn standby_refusal() -> (StatusCode, String) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "This node is in Standby; connect trust registries on the Active node".to_string(),
    )
}

/// Create a new trust registry
pub async fn create_trust_registry<S: TrustRegistryStore + 'static>(
    Extension(store): Extension<std::sync::Arc<S>>,
    listener_manager: Option<Extension<Arc<TrustRegistryListenerManager>>>,
    worker: Option<Extension<Arc<super::TrustRegistryWorker>>>,
    Extension(notification_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    Extension(ws_state): Extension<Option<Arc<crate::server::websocket::WsState>>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut req): Json<CreateTrustRegistryRequest>,
) -> Result<Json<TrustRegistry>, CreateRefusal> {
    let refuse = CreateRefusal::Plain;
    req.tenant_id = tenant_for_create(req.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| refuse(StatusCode::FORBIDDEN, message.to_string()))?;
    let setup = RegistrySetup::from_request(req.transport, req.oob_url, req.registry_did, req.mediator_did)
        .map_err(|message| refuse(StatusCode::BAD_REQUEST, message))?;
    crate::config::enforce_add("connections.trustregistries")
        .await
        .map_err(|e| refuse(StatusCode::FORBIDDEN, e.message()))?;

    let did_method = req
        .did_method
        .unwrap_or_default();
    let mut trust_registry = TrustRegistry::from_setup(req.name, req.description, setup, did_method);
    trust_registry.tenant_id = req.tenant_id;
    if !registry_writable(&trust_registry, &context, &scope) {
        return Err(refuse(StatusCode::FORBIDDEN, "Trust registry is outside this token's permitted scope".into()));
    }
    if listener_manager
        .as_ref()
        .is_some_and(|Extension(manager)| !manager.is_active())
    {
        let (status, message) = standby_refusal();
        return Err(refuse(status, message));
    }
    let route = if trust_registry.transport == RegistryTransportKind::AdminDid
        && let (Some(registry_did), Some(mediator_did)) = (
            trust_registry
                .registry_did
                .as_deref(),
            trust_registry
                .mediator_did
                .as_deref(),
        ) {
        let mediator = super::communication::vet_mediator_did(mediator_did, None)
            .await
            .map_err(|_| refuse(StatusCode::BAD_REQUEST, format!("mediator_did: {MEDIATOR_REFUSED}")))?;
        let registry = super::communication::vet_registry_did(registry_did, mediator_did, None)
            .await
            .map_err(|_| refuse(StatusCode::BAD_REQUEST, format!("registry_did: {REGISTRY_DID_REFUSED}")))?;
        let route = super::communication::VettedRoute::new(mediator_did, mediator, registry_did, registry);
        trust_registry.vetted_did_versions = route.versions.clone();
        Some(route)
    } else {
        None
    };

    // Store the trust registry first
    store
        .create(&trust_registry)
        .await
        .map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to store trust registry: {}", e)))?;

    if let Some(Extension(listener_mgr)) = listener_manager {
        match set_up_and_save(&store, &listener_mgr, &trust_registry, route).await {
            Ok(saved) => {
                trust_registry = saved;

                // Start background listener for connection protocol messages
                if let (Some(Extension(w)), Some(ws)) = (&worker, &ws_state) {
                    w.start_listener(&trust_registry, store.clone(), (**ws).clone())
                        .await;
                }
            }
            Err(SetupFailure::Connect(e)) => {
                let refusal = refuse_failed_setup(store.as_ref(), &listener_mgr, &trust_registry.id, e).await;
                return Err(failed_setup_response(refusal, &trust_registry.id));
            }
            Err(SetupFailure::Save(e)) => {
                tracing::error!("Saving the connection of trust registry '{}' failed: {}", trust_registry.id, e);
                return Err(failed_setup_response(
                    (StatusCode::INTERNAL_SERVER_ERROR, "Failed to update trust registry".to_string()),
                    &trust_registry.id,
                ));
            }
        }
    } else {
        tracing::warn!(
            "Trust registry '{}' created without connection (listener manager not available)",
            trust_registry.name
        );
        if let Some(marked) = mark_setup_failed(store.as_ref(), &trust_registry.id).await {
            trust_registry = marked;
        }
    }

    // Trigger integration event
    if let Some(notif_store) = notification_store {
        let trigger_registry = build_trigger_registry(&trust_registry);
        tokio::spawn(async move {
            crate::integrations::trigger_trust_registry_created(&notif_store, &trigger_registry).await;
        });
    }

    Ok(Json(trust_registry))
}

/// Update a trust registry
pub async fn update_trust_registry<S: TrustRegistryStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(notification_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<UpdateTrustRegistryRequest>,
) -> Result<Json<TrustRegistry>, (StatusCode, String)> {
    let trust_registry = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get trust registry: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;
    if !registry_allowed(&trust_registry, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Trust registry not found".to_string()));
    }
    if !registry_writable(&trust_registry, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Trust registry is outside this token's permitted scope".into()));
    }

    // Capture old state
    let old_status = trust_registry.status.clone();
    let old_registry = build_trigger_registry(&trust_registry);

    let change: RegistryChange = Box::new(move |trust_registry| {
        if let Some(name) = req.name {
            trust_registry.name = name;
        }
        if let Some(description) = req.description {
            trust_registry.description = description;
        }
        if let Some(status) = req.status {
            trust_registry.status = status;
        }
        if let Some(main_did) = req.main_did {
            trust_registry.main_did = Some(main_did);
        }
        trust_registry.updated_at = chrono::Utc::now();
    });
    let trust_registry = store
        .modify(&id, change)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update trust registry: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;

    // Trigger integration events
    let new_registry = build_trigger_registry(&trust_registry);
    if let Some(store) = notification_store {
        crate::integrations::trigger_trust_registry_updated(&store, &old_registry, &new_registry).await;

        // Trigger status change event if status changed
        if old_status != trust_registry.status {
            crate::integrations::trigger_trust_registry_status_changed(&store, &old_registry, &new_registry).await;
        }
    }

    Ok(Json(trust_registry))
}

/// Delete a trust registry
pub async fn delete_trust_registry<S: TrustRegistryStore + 'static>(
    Extension(store): Extension<std::sync::Arc<S>>,
    listener_manager: Option<Extension<Arc<TrustRegistryListenerManager>>>,
    worker: Option<Extension<Arc<super::TrustRegistryWorker>>>,
    Extension(notification_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Get trust registry before deletion
    let trust_registry = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get trust registry: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;
    if !registry_allowed(&trust_registry, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Trust registry not found".to_string()));
    }
    if !registry_writable(&trust_registry, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Trust registry is outside this token's permitted scope".into()));
    }

    // Stop background worker listener
    if let Some(Extension(ref w)) = worker {
        w.stop_listener(&id).await;
    }

    let listener_mgr = listener_manager.map(|Extension(listener_mgr)| listener_mgr);
    let keys_path = std::path::PathBuf::from(
        &config
            .storage_paths
            .trust_registries,
    )
    .join(&id);
    // Runs on its own task, so a dropped request cannot leave the registry
    // refused as deleted while its record is still stored.
    tokio::spawn(async move {
        // Stop owning the registry: no build for it can install a client from here on
        if let Some(listener_mgr) = &listener_mgr {
            listener_mgr
                .delete_registry(&id)
                .await;
        }

        // A record that survives keeps its keys and can be built again
        if let Err(e) = store.delete(&id).await {
            if let Some(listener_mgr) = &listener_mgr {
                listener_mgr
                    .restore_registry(&id)
                    .await;
            }
            return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to delete trust registry: {}", e)));
        }

        // Clean up per-registry DID keys from disk
        if keys_path.exists()
            && let Err(e) = tokio::fs::remove_dir_all(&keys_path).await
        {
            tracing::warn!("Failed to clean up trust registry keys at {:?}: {}", keys_path, e);
        }

        if let Some(listener_mgr) = &listener_mgr {
            listener_mgr.announce_deleted(&trust_registry);
        }

        // Trigger integration event
        let trigger_registry = build_trigger_registry(&trust_registry);
        if let Some(store) = notification_store {
            crate::integrations::trigger_trust_registry_deleted(&store, &trigger_registry).await;
        }
        Ok(())
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("the delete task failed: {e}")))??;

    Ok(StatusCode::NO_CONTENT)
}

/// Helper to build a trigger registry struct from a TrustRegistry
fn build_trigger_registry(
    tr: &TrustRegistry
) -> crate::integrations::trust_registry_integration_triggers::TrustRegistry {
    let status_str = match tr.status {
        TrustRegistryStatus::Active => "Active".to_string(),
        TrustRegistryStatus::Disabled => "Disabled".to_string(),
    };
    crate::integrations::trust_registry_integration_triggers::TrustRegistry {
        id: tr.id.clone(),
        name: tr.name.clone(),
        description: tr.description.clone(),
        did: tr
            .did
            .clone()
            .unwrap_or_default(),
        status: status_str,
        created_at: tr.created_at.to_rfc3339(),
        updated_at: tr.updated_at.to_rfc3339(),
    }
}

fn trust_registry_artifact_dir(
    base: &std::path::Path,
    tr_id: &str,
) -> anyhow::Result<std::path::PathBuf> {
    crate::storage::validate_storage_id(tr_id)?;
    let tr_dir = base.join(tr_id);
    crate::storage::assert_within_storage_dir(base, &tr_dir)?;
    Ok(tr_dir)
}

/// Serve DID document for a trust registry's per-registry identity.
///
/// Reads the `did.json` from disk (same pattern as departments).
pub async fn serve_trust_registry_did_document<S: TrustRegistryStore>(
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(_store): Extension<Arc<S>>,
    Path(tr_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let base = std::path::Path::new(
        &config
            .storage_paths
            .trust_registries,
    );
    let tr_dir = match trust_registry_artifact_dir(base, &tr_id) {
        Ok(dir) => dir,
        Err(e) => {
            tracing::warn!(error = %e, trust_registry_id = %tr_id, "Rejected trust registry DID document request");
            return Err((StatusCode::BAD_REQUEST, "Invalid trust registry id".to_string()));
        }
    };

    let did_doc_content = match crate::storage::did_artifacts::read_did_document(&tr_dir).await {
        Ok(Some(content)) => content,
        Ok(None) => {
            return Err((StatusCode::NOT_FOUND, format!("DID document not found for trust registry: {}", tr_id)));
        }
        Err(e) => {
            tracing::warn!("Failed to read DID document for trust registry {}: {}", tr_id, e);
            return Err((StatusCode::NOT_FOUND, format!("DID document not found for trust registry: {}", tr_id)));
        }
    };

    let did_document: serde_json::Value = serde_json::from_str(&did_doc_content).map_err(|e| {
        tracing::error!("Failed to parse DID document for trust registry {}: {}", tr_id, e);
        (StatusCode::INTERNAL_SERVER_ERROR, "Invalid DID document".to_string())
    })?;

    Ok(Json(did_document))
}

/// Serve the verifiable DID log (`did.jsonl`) for a trust registry's did:webvh identity.
///
/// Returns 404 (RFC 9457 problem-details) when the log has not been created yet.
#[cfg(feature = "didwebvh")]
pub async fn serve_trust_registry_did_jsonl<S: TrustRegistryStore>(
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(_store): Extension<Arc<S>>,
    Path(tr_id): Path<String>,
) -> axum::response::Response {
    use axum::http::header;
    use axum::response::IntoResponse;

    let base = std::path::Path::new(
        &config
            .storage_paths
            .trust_registries,
    );
    let tr_dir = match trust_registry_artifact_dir(base, &tr_id) {
        Ok(dir) => dir,
        Err(e) => {
            tracing::warn!(error = %e, trust_registry_id = %tr_id, "Rejected trust registry DID log request");
            let problem = serde_json::json!({
                "type": "https://identity.foundation/didwebvh/v1.0/#problem-details",
                "title": "invalidDid",
                "status": 400,
                "detail": "Invalid trust registry id"
            });
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/problem+json")],
                problem.to_string(),
            )
                .into_response();
        }
    };

    match crate::storage::did_artifacts::read_did_log_raw(&tr_dir).await {
        Ok(Some(content)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/jsonl"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            content,
        )
            .into_response(),
        Ok(None) => {
            let problem = serde_json::json!({
                "type": "https://identity.foundation/didwebvh/v1.0/#problem-details",
                "title": "notFound",
                "status": 404,
                "detail": format!("DID log not found for trust registry: {}", tr_id)
            });
            (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "application/problem+json"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                problem.to_string(),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, trust_registry_id = %tr_id, "Failed to read trust registry did.jsonl");
            let problem = serde_json::json!({
                "type": "https://identity.foundation/didwebvh/v1.0/#problem-details",
                "title": "internalError",
                "status": 500,
                "detail": "Failed to read DID log"
            });
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "application/problem+json")],
                problem.to_string(),
            )
                .into_response()
        }
    }
}

/// Serve an empty `did-witness.json` for a trust registry's did:webvh identity.
///
/// The did:webvh specification requires this file to exist alongside `did.jsonl`.
/// Since trust registry identities don't use witnessing, we return an empty proofs array.
#[cfg(feature = "didwebvh")]
pub async fn serve_trust_registry_did_witness<S: TrustRegistryStore>(
    Extension(_config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(_store): Extension<Arc<S>>,
    Path(_tr_id): Path<String>,
) -> axum::response::Response {
    use axum::http::header;
    use axum::response::IntoResponse;

    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], "[]")
        .into_response()
}

/// Rebuild a trust registry's connection from its stored keys, so the registry
/// keeps its identity. A failure leaves the stored status unchanged; a success
/// moves a Failed registry to wait for the registry's approval (see
/// [`status_after_reconnect`]) and keeps any other status.
///
/// A registry whose setup never connected has no identity to keep, so it is
/// set up again instead, as when it was created.
pub async fn reconnect_trust_registry<S: TrustRegistryStore + 'static>(
    Extension(store): Extension<Arc<S>>,
    listener_manager: Option<Extension<Arc<TrustRegistryListenerManager>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<TrustRegistry>, (StatusCode, String)> {
    let tr = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get trust registry: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;
    if !registry_allowed(&tr, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Trust registry not found".to_string()));
    }
    if !registry_writable(&tr, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Trust registry is outside this token's permitted scope".to_string()));
    }

    let Extension(listener_mgr) = listener_manager
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available".to_string()))?;
    if !listener_mgr.is_active() {
        return Err(standby_refusal());
    }
    if tr.our_did.is_none() {
        return complete_setup(&store, &listener_mgr, &tr).await;
    }

    let connection = listener_mgr
        .reconnect(&id)
        .await
        .map_err(|e| {
            tracing::warn!("Reconnect failed for trust registry '{}': {}", id, e);
            (StatusCode::BAD_GATEWAY, "Reconnection failed".to_string())
        })?;

    // enable_websocket() may return before the WS is fully ready.
    super::communication::await_websocket_ready(&connection.client).await;
    if connection
        .client
        .preflight_check(RECONNECT_READINESS_CHECK_TIMEOUT)
        .await
        .is_err()
    {
        tracing::warn!("Reconnected transport not ready for trust registry '{}'", id);
        return Err((StatusCode::BAD_GATEWAY, "Reconnection failed: WebSocket not ready after retries".to_string()));
    }

    let current = store
        .modify(
            &id,
            Box::new(|trust_registry| {
                if let Some(status) =
                    status_after_reconnect(trust_registry.transport, &trust_registry.connection_status)
                {
                    trust_registry.connection_status = status;
                    trust_registry.failure_kind = None;
                    trust_registry.updated_at = chrono::Utc::now();
                }
            }),
        )
        .await
        .map_err(|e| {
            tracing::error!("Saving the reconnected status of trust registry '{}' failed: {}", id, e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to update trust registry".to_string())
        })?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;

    if current.awaits_confirmation() {
        let probing = listener_mgr.clone();
        tokio::spawn(async move {
            probing
                .confirm_reconnected(&id)
                .await
        });
    }

    Ok(Json(current))
}

/// Set up again a registry whose setup never connected and save its new
/// identity. A failure leaves the record unchanged, except that an admin DID
/// identity created before its mediator refused it is kept.
async fn complete_setup<S: TrustRegistryStore + 'static>(
    store: &Arc<S>,
    listener_mgr: &Arc<TrustRegistryListenerManager>,
    trust_registry: &TrustRegistry,
) -> Result<Json<TrustRegistry>, (StatusCode, String)> {
    set_up_and_save(store, listener_mgr, trust_registry, None)
        .await
        .map(Json)
        .map_err(|failure| match failure {
            SetupFailure::Connect(e) => {
                tracing::warn!("Setup retry failed for trust registry '{}': {}", trust_registry.id, e);
                (StatusCode::BAD_GATEWAY, "Reconnection failed".to_string())
            }
            SetupFailure::Save(e) => {
                tracing::error!("Saving the connection of trust registry '{}' failed: {}", trust_registry.id, e);
                (StatusCode::INTERNAL_SERVER_ERROR, "Failed to update trust registry".to_string())
            }
        })
}

/// The status an access check stores: Connected while the registry lists the
/// gateway's DID as an admin DID, AwaitingApproval while it does not.
fn status_after_access_check(listed: bool) -> TrustRegistryConnectionStatus {
    if listed {
        TrustRegistryConnectionStatus::Connected
    } else {
        TrustRegistryConnectionStatus::AwaitingApproval
    }
}

/// The answer to an access check that got no verdict: 409 when the registry's
/// connection is marked Failed or signs as another DID, so it must be
/// reconnected first; 502 naming the code when the registry or its mediator
/// refused the check for another reason; 504 when it did not answer; 502 when
/// it could not be reached. The refusal's own message is logged, never returned.
fn access_check_failure(error: &TrustRegistryError) -> (StatusCode, String) {
    match error {
        TrustRegistryError::NoConnection(_) | TrustRegistryError::NotFound(_) => {
            (StatusCode::CONFLICT, "The trust registry's connection must be reconnected first".to_string())
        }
        TrustRegistryError::ProblemReport(code, _) => {
            (StatusCode::BAD_GATEWAY, format!("The trust registry refused the access check ({})", printable_code(code)))
        }
        TrustRegistryError::MediatorRefusal(code, _) => (
            StatusCode::BAD_GATEWAY,
            format!("The trust registry's mediator refused the access check ({})", printable_code(code)),
        ),
        TrustRegistryError::Timeout(_) => {
            (StatusCode::GATEWAY_TIMEOUT, "The trust registry did not answer the access check".to_string())
        }
        _ => (StatusCode::BAD_GATEWAY, "The trust registry could not be reached for the access check".to_string()),
    }
}

/// A peer's refusal code as it may be shown to a user: up to 128 characters of
/// letters, digits and `:/._-`, otherwise `unknown`.
fn printable_code(code: &str) -> &str {
    Some(code)
        .filter(|code| {
            !code.is_empty()
                && code.len() <= 128
                && code
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ":/._-".contains(c))
        })
        .unwrap_or("unknown")
}

/// Ask a registry reached by admin DID whether it lists the gateway's DID, with
/// a one-record query under that DID over the registry's own connection, and
/// store the answer (see [`status_after_access_check`]). A check that gets no
/// verdict leaves the stored status unchanged (see [`access_check_failure`]).
pub async fn check_trust_registry_access<S: TrustRegistryStore + 'static>(
    Extension(store): Extension<Arc<S>>,
    listener_manager: Option<Extension<Arc<TrustRegistryListenerManager>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<TrustRegistry>, (StatusCode, String)> {
    let tr = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get trust registry: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;
    if !registry_allowed(&tr, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Trust registry not found".to_string()));
    }
    if !registry_writable(&tr, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Trust registry is outside this token's permitted scope".to_string()));
    }
    if tr.transport != RegistryTransportKind::AdminDid {
        return Err((
            StatusCode::CONFLICT,
            "Only a trust registry reached by admin DID is checked for access".to_string(),
        ));
    }

    let Extension(listener_mgr) = listener_manager
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available".to_string()))?;
    if !listener_mgr.is_active() {
        return Err(standby_refusal());
    }
    let Some(our_did) = tr.our_did.as_deref() else {
        return Err((StatusCode::CONFLICT, "Trust registry has no identity yet; reconnect it first".to_string()));
    };

    let listed = listener_mgr
        .check_admin_access(&id, our_did)
        .await
        .map_err(|e| {
            tracing::warn!(trust_registry_id = %id, error = ?e, "Trust registry access check got no verdict");
            access_check_failure(&e)
        })?;
    let status = status_after_access_check(listed);

    let current = store
        .modify(
            &id,
            Box::new(move |trust_registry| {
                if trust_registry.connection_status != status {
                    trust_registry.connection_status = status;
                    trust_registry.updated_at = chrono::Utc::now();
                }
            }),
        )
        .await
        .map_err(|e| {
            tracing::error!("Saving the access check of trust registry '{}' failed: {}", id, e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to update trust registry".to_string())
        })?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;

    Ok(Json(current))
}

pub async fn list_trust_registry_records<S: TrustRegistryStore>(
    Extension(store): Extension<Arc<S>>,
    listener_manager: Option<Extension<Arc<TrustRegistryListenerManager>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let tr = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get trust registry: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Trust registry not found".to_string()))?;
    if !registry_allowed(&tr, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Trust registry not found".to_string()));
    }

    if tr.connection_status != TrustRegistryConnectionStatus::Connected {
        return Err((StatusCode::CONFLICT, "Trust registry connection is not approved yet".to_string()));
    }

    let Extension(listener_mgr) = listener_manager
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "Listener manager not available".to_string()))?;

    let start = std::time::Instant::now();

    let response = listener_mgr
        .list_records(RegistryAddress::Stored(&id))
        .await
        .map_err(|e| {
            tracing::warn!(trust_registry_id = %id, error = ?e, "Listing trust registry records failed");
            (StatusCode::BAD_GATEWAY, "The trust registry's records could not be listed".to_string())
        })?;

    let response = TrustRegistryListRecordsResponse::from_list_records(response, start.elapsed().as_millis() as u64);

    serde_json::to_value(&response)
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Serialization error: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_manager::pat::PatResourceScope;
    use crate::tenancy::PatTenantContext;
    use regex::Regex;

    async fn refusal_parts(refusal: Response) -> (StatusCode, String) {
        let status = refusal.status();
        let body = axum::body::to_bytes(refusal.into_body(), usize::MAX)
            .await
            .expect("the refusal body reads");
        (status, String::from_utf8(body.to_vec()).expect("the refusal body is text"))
    }

    #[test]
    fn trust_registry_actions_require_tenant_and_scope_access() {
        let mut registry = TrustRegistry::new(
            "Registry".into(),
            String::new(),
            "https://example.com/oob".into(),
            DidMethod::default(),
        );
        registry.id = "registry-a".into();
        registry.tenant_id = Some("tenant-a".into());
        let context = PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        };
        let scope = PatResourceScope(Arc::new(Regex::new(r"\ATENANT:tenant-a:trust-registries:registry-a\z").unwrap()));

        assert!(registry_allowed(&registry, &Some(Extension(context.clone())), &Some(Extension(scope.clone()))));
        registry.tenant_id = Some("tenant-b".into());
        assert!(!registry_allowed(&registry, &Some(Extension(context)), &Some(Extension(scope))));
    }

    #[test]
    fn trust_registry_artifact_dir_rejects_traversal_and_stays_within_base() {
        let base = tempfile::tempdir().unwrap();
        for tr_id in ["../../etc", "../did.json", "..", ".", "", "/etc/passwd", "a/b", "./x"] {
            assert!(trust_registry_artifact_dir(base.path(), tr_id).is_err(), "{tr_id:?} must be rejected");
        }

        let tr_id = "123e4567-e89b-12d3-a456-426614174000";
        assert_eq!(trust_registry_artifact_dir(base.path(), tr_id).unwrap(), base.path().join(tr_id));

        let still_encoded = trust_registry_artifact_dir(base.path(), "..%2F..%2Fetc").unwrap();
        assert_eq!(still_encoded.parent(), Some(base.path()));
    }

    #[test]
    fn a_tenant_may_read_an_appliance_wide_trust_registry_but_not_change_it() {
        let tenant = Some(Extension(PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        }));
        let mut record = TrustRegistry::new(
            "Registry".into(),
            String::new(),
            "https://example.com/oob".into(),
            DidMethod::default(),
        );
        record.id = "registry-a".into();
        record.tenant_id = None;
        assert!(registry_allowed(&record, &tenant, &None));
        assert!(!registry_writable(&record, &tenant, &None));
        assert!(registry_writable(&record, &None, &None));

        record.tenant_id = Some("tenant-a".into());
        assert!(registry_writable(&record, &tenant, &None));

        record.tenant_id = Some("tenant-b".into());
        assert!(!registry_writable(&record, &tenant, &None));
    }

    async fn stored_registry(
        tenant_id: Option<&str>
    ) -> (Arc<super::super::FileSystemTrustRegistryStore>, TrustRegistry, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            super::super::FileSystemTrustRegistryStore::new(dir.path().to_path_buf())
                .await
                .unwrap(),
        );
        let mut registry = TrustRegistry::new(
            "Operator registry".into(),
            String::new(),
            "https://example.com/oob".into(),
            DidMethod::default(),
        );
        registry.tenant_id = tenant_id.map(str::to_string);
        store
            .create(&registry)
            .await
            .unwrap();
        (store, registry, dir)
    }

    async fn events_of_a_save(deleted_first: bool) -> (bool, Vec<(String, String)>) {
        let (store, registry, _dir) = stored_registry(None).await;
        if deleted_first {
            store
                .delete(&registry.id)
                .await
                .unwrap();
        }

        let (url, captured) = crate::event_hook::tests_support::serve(204, "").await;
        let hook = crate::event_hook::EventHook::new(crate::event_hook::EventHookSettings {
            hook_url: Some(url),
            ..crate::event_hook::EventHookSettings::default()
        })
        .unwrap();
        let payload = super::super::communication::trust_registry_payload(
            &registry.id,
            "did:web:mediator.example",
            "did:peer:2.new",
        );
        let announcement = crate::event_hook::CreationGuard::start(Some(hook), payload.clone());
        let change: RegistryChange = Box::new(|registry| {
            registry.our_did = Some("did:peer:2.new".into());
            registry.mediator_did = Some("did:web:mediator.example".into());
        });

        let saved = save_announced(&store, &registry.id, change, announcement, payload)
            .await
            .is_ok();

        for _ in 0..100 {
            if captured.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let mut events: Vec<(u64, String, String)> = captured
            .lock()
            .unwrap()
            .iter()
            .map(|call| {
                let body: serde_json::Value = serde_json::from_str(&call.body).unwrap();
                (
                    body["sequence"]
                        .as_u64()
                        .unwrap(),
                    body["event"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    body["connection_point"]["did"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                )
            })
            .collect();
        events.sort();
        (
            saved,
            events
                .into_iter()
                .map(|(_, event, did)| (event, did))
                .collect(),
        )
    }

    #[tokio::test]
    async fn a_saved_did_is_reported_created() {
        assert_eq!(
            events_of_a_save(false).await,
            (
                true,
                vec![
                    ("connection_point.creation_started".to_string(), "did:peer:2.new".to_string()),
                    ("connection_point.created".to_string(), "did:peer:2.new".to_string()),
                ]
            )
        );
    }

    #[tokio::test]
    async fn saving_a_deleted_registry_writes_nothing_and_reports_creation_failed() {
        assert_eq!(
            events_of_a_save(true).await,
            (
                false,
                vec![
                    ("connection_point.creation_started".to_string(), "did:peer:2.new".to_string()),
                    ("connection_point.creation_failed".to_string(), "did:peer:2.new".to_string()),
                ]
            )
        );
    }

    fn tenant_a() -> Option<Extension<PatTenantContext>> {
        Some(Extension(PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        }))
    }

    fn bootstrap(dir: &tempfile::TempDir) -> Arc<crate::config::BootstrapConfig> {
        Arc::new(
            toml::from_str(&format!(
                "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n[storage_paths]\ntrust_registries = \"{}\"\n",
                dir.path()
                    .join("keys")
                    .display()
            ))
            .unwrap(),
        )
    }

    async fn delete_as_tenant_a(
        store: &Arc<super::super::FileSystemTrustRegistryStore>,
        dir: &tempfile::TempDir,
        id: &str,
    ) -> StatusCode {
        match delete_trust_registry(
            Extension(store.clone()),
            None,
            None,
            Extension(None),
            Extension(bootstrap(dir)),
            Path(id.to_string()),
            tenant_a(),
            None,
        )
        .await
        {
            Ok(status) => status,
            Err((status, _)) => status,
        }
    }

    fn rename() -> Json<UpdateTrustRegistryRequest> {
        Json(UpdateTrustRegistryRequest {
            name: Some("Tenant registry".into()),
            description: None,
            status: None,
            main_did: None,
        })
    }

    #[tokio::test]
    async fn a_tenant_token_cannot_update_reconnect_or_delete_an_appliance_wide_registry() {
        let (store, registry, dir) = stored_registry(None).await;

        let Json(read) = get_trust_registry(Extension(store.clone()), Path(registry.id.clone()), tenant_a(), None)
            .await
            .unwrap();
        assert_eq!(read.name, "Operator registry");

        let update = update_trust_registry(
            Extension(store.clone()),
            Extension(None),
            Path(registry.id.clone()),
            tenant_a(),
            None,
            rename(),
        )
        .await;
        assert_eq!(
            update
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );

        let reconnect =
            reconnect_trust_registry(Extension(store.clone()), None, Path(registry.id.clone()), tenant_a(), None).await;
        assert_eq!(
            reconnect
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(delete_as_tenant_a(&store, &dir, &registry.id).await, StatusCode::FORBIDDEN);

        let after = store
            .get(&registry.id)
            .await
            .unwrap()
            .expect("appliance-wide registry must survive");
        assert_eq!(after.name, "Operator registry");
        assert_eq!(after.updated_at, registry.updated_at);
    }

    #[tokio::test]
    async fn another_tenants_registry_is_not_found_on_update_reconnect_or_delete() {
        let (store, registry, dir) = stored_registry(Some("tenant-b")).await;

        let update = update_trust_registry(
            Extension(store.clone()),
            Extension(None),
            Path(registry.id.clone()),
            tenant_a(),
            None,
            rename(),
        )
        .await;
        assert_eq!(
            update
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );

        let reconnect =
            reconnect_trust_registry(Extension(store.clone()), None, Path(registry.id.clone()), tenant_a(), None).await;
        assert_eq!(
            reconnect
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );
        assert_eq!(delete_as_tenant_a(&store, &dir, &registry.id).await, StatusCode::NOT_FOUND);

        let after = store
            .get(&registry.id)
            .await
            .unwrap()
            .expect("another tenant's registry must survive");
        assert_eq!(after.name, "Operator registry");
        assert_eq!(after.updated_at, registry.updated_at);
    }

    #[tokio::test]
    async fn a_tenant_token_can_update_and_delete_its_own_registry() {
        let (store, registry, dir) = stored_registry(Some("tenant-a")).await;

        let Json(updated) = update_trust_registry(
            Extension(store.clone()),
            Extension(None),
            Path(registry.id.clone()),
            tenant_a(),
            None,
            rename(),
        )
        .await
        .unwrap();
        assert_eq!(updated.name, "Tenant registry");
        assert_eq!(
            store
                .get(&registry.id)
                .await
                .unwrap()
                .map(|r| r.name),
            Some("Tenant registry".to_string())
        );
        assert_eq!(delete_as_tenant_a(&store, &dir, &registry.id).await, StatusCode::NO_CONTENT);
        assert!(
            store
                .get(&registry.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    fn standby_manager(dir: &tempfile::TempDir) -> Arc<TrustRegistryListenerManager> {
        let manager = TrustRegistryListenerManager::with_retry_policy(
            "example.com".into(),
            dir.path().join("keys"),
            None,
            crate::comm::connection_health::ReconnectPolicy::default(),
        );
        manager.deactivate();
        manager
    }

    #[tokio::test]
    async fn a_standby_node_refuses_to_create_a_registry_and_stores_nothing() {
        let (store, _registry, dir) = stored_registry(None).await;
        let before = store
            .list_all()
            .await
            .unwrap()
            .len();

        let result = create_trust_registry(
            Extension(store.clone()),
            Some(Extension(standby_manager(&dir))),
            None,
            Extension(None),
            Extension(None),
            None,
            None,
            None,
            Json(CreateTrustRegistryRequest {
                tenant_id: None,
                name: "New registry".into(),
                description: String::new(),
                transport: RegistryTransportKind::ConnectionPoint,
                oob_url: Some("https://example.com/oob".into()),
                registry_did: None,
                mediator_did: None,
                did_method: None,
            }),
        )
        .await;

        assert_eq!(
            result
                .err()
                .map(|refusal| refusal
                    .into_response()
                    .status()),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            store
                .list_all()
                .await
                .unwrap()
                .len(),
            before,
            "no record is stored"
        );
    }

    #[tokio::test]
    async fn a_standby_node_refuses_to_reconnect_and_writes_nothing() {
        let (store, mut registry, dir) = stored_registry(None).await;
        registry.connection_status = TrustRegistryConnectionStatus::Failed;
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );

        let result = reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(standby_manager(&dir))),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await;

        assert_eq!(
            result
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            store
                .get(&registry.id)
                .await
                .unwrap()
                .unwrap()
                .connection_status,
            TrustRegistryConnectionStatus::Failed
        );
    }

    #[tokio::test]
    async fn a_failed_reconnect_keeps_the_status_and_identity() {
        let (store, mut registry, dir) = stored_registry(None).await;
        registry.our_did = Some("did:example:gateway".into());
        registry.registry_did = Some(format!("did:example:registry-{}", registry.id));
        registry.mediator_did = Some("did:example:mediator".into());
        registry.connection_status = TrustRegistryConnectionStatus::Connected;
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );
        let manager = TrustRegistryListenerManager::with_retry_policy(
            "example.com".into(),
            dir.path().join("keys"),
            None,
            crate::comm::connection_health::ReconnectPolicy::default(),
        );
        manager
            .set_store(store.clone())
            .await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Fail("mediator unreachable".into())],
        );

        let result = reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await;

        let (status, message) = result.expect_err("the rebuild fails");
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(message, "Reconnection failed", "the cause is only logged");
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connected);
        assert_eq!(stored.our_did, registry.our_did);
        assert_eq!(stored.registry_did, registry.registry_did);
    }

    #[test]
    fn only_a_connecting_connection_point_the_registry_approved_awaits_confirmation() {
        use TrustRegistryConnectionStatus::*;
        let registry = |transport, status, approved| {
            let mut tr = TrustRegistry::new("r".into(), String::new(), String::new(), DidMethod::Peer);
            tr.transport = transport;
            tr.connection_status = status;
            tr.registry_approved = approved;
            tr
        };
        assert!(registry(RegistryTransportKind::ConnectionPoint, Connecting, true).awaits_confirmation());
        assert!(!registry(RegistryTransportKind::ConnectionPoint, Connecting, false).awaits_confirmation());
        for status in [Connected, AwaitingApproval, Failed] {
            assert!(!registry(RegistryTransportKind::ConnectionPoint, status, true).awaits_confirmation());
        }
        assert!(!registry(RegistryTransportKind::AdminDid, Connecting, true).awaits_confirmation());
    }

    #[test]
    fn a_successful_reconnect_moves_only_a_failed_registry_to_connecting() {
        for (before, after) in [
            (TrustRegistryConnectionStatus::Failed, Some(TrustRegistryConnectionStatus::Connecting)),
            (TrustRegistryConnectionStatus::Connected, None),
            (TrustRegistryConnectionStatus::AwaitingApproval, None),
            (TrustRegistryConnectionStatus::Connecting, None),
        ] {
            assert_eq!(
                status_after_reconnect(RegistryTransportKind::ConnectionPoint, &before),
                after,
                "for {before:?}"
            );
        }
    }

    #[test]
    fn a_successful_reconnect_moves_a_failed_admin_did_registry_to_awaiting_approval() {
        for (before, after) in [
            (TrustRegistryConnectionStatus::Failed, Some(TrustRegistryConnectionStatus::AwaitingApproval)),
            (TrustRegistryConnectionStatus::Connected, None),
            (TrustRegistryConnectionStatus::AwaitingApproval, None),
        ] {
            assert_eq!(status_after_reconnect(RegistryTransportKind::AdminDid, &before), after, "for {before:?}");
        }
    }

    #[test]
    fn a_new_identity_waits_for_the_registry_as_its_transport_says() {
        use TrustRegistryConnectionStatus::*;
        for (transport, before, after) in [
            (RegistryTransportKind::ConnectionPoint, Failed, Some(Connecting)),
            (RegistryTransportKind::ConnectionPoint, Connecting, Some(Connecting)),
            (RegistryTransportKind::ConnectionPoint, AwaitingApproval, None),
            (RegistryTransportKind::ConnectionPoint, Connected, None),
            (RegistryTransportKind::AdminDid, Failed, Some(AwaitingApproval)),
            (RegistryTransportKind::AdminDid, Connecting, Some(AwaitingApproval)),
            (RegistryTransportKind::AdminDid, AwaitingApproval, Some(AwaitingApproval)),
            (RegistryTransportKind::AdminDid, Connected, None),
        ] {
            assert_eq!(status_after_setup(transport, &before), after, "{transport:?} from {before:?}");
        }
    }

    #[test]
    fn an_access_check_connects_only_a_listed_admin_did() {
        assert_eq!(status_after_access_check(true), TrustRegistryConnectionStatus::Connected);
        assert_eq!(status_after_access_check(false), TrustRegistryConnectionStatus::AwaitingApproval);
    }

    fn admin_did_request(
        registry_did: Option<&str>,
        mediator_did: Option<&str>,
        oob_url: Option<&str>,
    ) -> Json<CreateTrustRegistryRequest> {
        Json(CreateTrustRegistryRequest {
            tenant_id: None,
            name: "Admin DID registry".into(),
            description: String::new(),
            transport: RegistryTransportKind::AdminDid,
            oob_url: oob_url.map(str::to_string),
            registry_did: registry_did.map(str::to_string),
            mediator_did: mediator_did.map(str::to_string),
            did_method: None,
        })
    }

    #[tokio::test]
    async fn an_admin_did_create_without_both_dids_is_refused_and_stores_nothing() {
        let (store, _registry, _dir) = stored_registry(None).await;
        let before = store
            .list_all()
            .await
            .unwrap()
            .len();

        for (request, reason) in [
            (
                admin_did_request(None, Some("did:web:mediator.example"), None),
                "registry_did is required for the admin_did transport",
            ),
            (
                admin_did_request(Some("did:web:registry.example"), None, None),
                "mediator_did is required for the admin_did transport",
            ),
            (
                admin_did_request(
                    Some("did:web:registry.example"),
                    Some("did:web:mediator.example"),
                    Some("https://example.com/oob"),
                ),
                "oob_url applies only to the connection_point transport",
            ),
            (
                admin_did_request(Some("not a did"), Some("did:web:mediator.example"), None),
                "registry_did must not contain whitespace or control characters",
            ),
        ] {
            let refusal = create_trust_registry(
                Extension(store.clone()),
                None,
                None,
                Extension(None),
                Extension(None),
                None,
                None,
                None,
                request,
            )
            .await
            .expect_err("the request is refused");
            let (status, message) = refusal_parts(refusal.into_response()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(message, reason);
        }
        assert_eq!(
            store
                .list_all()
                .await
                .unwrap()
                .len(),
            before,
            "no record is stored"
        );
    }

    async fn stored_admin_did_registry(
        status: TrustRegistryConnectionStatus,
        with_identity: bool,
    ) -> (
        Arc<super::super::FileSystemTrustRegistryStore>,
        TrustRegistry,
        Arc<TrustRegistryListenerManager>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            super::super::FileSystemTrustRegistryStore::new(dir.path().to_path_buf())
                .await
                .unwrap(),
        );
        let mut registry = TrustRegistry::from_setup(
            "Admin DID registry".into(),
            String::new(),
            RegistrySetup::AdminDid {
                registry_did: "did:example:registry-admin".into(),
                mediator_did: "did:example:mediator".into(),
            },
            DidMethod::Peer,
        );
        registry.connection_status = status;
        if with_identity {
            registry.our_did = Some(format!("did:example:gateway-{}", registry.id));
        }
        store
            .create(&registry)
            .await
            .unwrap();
        let manager = TrustRegistryListenerManager::with_retry_policy(
            "example.com".into(),
            dir.path().join("keys"),
            None,
            crate::comm::connection_health::ReconnectPolicy::default(),
        );
        manager
            .set_store(store.clone())
            .await;
        (store, registry, manager, dir)
    }

    #[tokio::test]
    async fn reconnect_sets_up_an_admin_did_registry_that_never_connected() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::Failed, false).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );

        let Json(reconnected) = reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await
        .expect("the setup completes");

        let expected_did = Some(format!("did:example:gateway-{}", registry.id));
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        for record in [&reconnected, &stored] {
            assert_eq!(record.connection_status, TrustRegistryConnectionStatus::AwaitingApproval);
            assert_eq!(record.transport, RegistryTransportKind::AdminDid);
            assert_eq!(record.our_did, expected_did);
            assert_eq!(record.registry_did.as_deref(), Some("did:example:registry-admin"));
            assert_eq!(record.mediator_did.as_deref(), Some("did:example:mediator"));
            assert_eq!(record.mediator_url, None, "an admin DID has no OOB invitation to take a mediator URL from");
            assert_eq!(record.oob_url, "");
        }
    }

    #[tokio::test]
    async fn a_setup_the_mediator_refuses_keeps_the_gateway_admin_did() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::Failed, false).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Fail("the mediator refused the DID".into())],
        );

        let (status, _) = reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await
        .expect_err("the mediator refused the new identity");

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(
            stored.our_did,
            Some(format!("did:example:gateway-{}", registry.id)),
            "the DID is kept for the mediator's administrator to admit"
        );
        assert_eq!(stored.registry_did.as_deref(), Some("did:example:registry-admin"));
    }

    #[tokio::test]
    async fn an_admin_did_create_whose_mediator_is_at_an_internal_address_is_refused_and_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            crate::trust_registries::FileSystemTrustRegistryStore::new(dir.path().join("records"))
                .await
                .unwrap(),
        );
        let mediator = crate::trust_registries::test_builds::peer_did_with_endpoint("http://169.254.169.254/latest");
        let refusal = create_trust_registry(
            Extension(store.clone()),
            None,
            None,
            Extension(None),
            Extension(None),
            None,
            None,
            None,
            admin_did_request(Some("did:web:registry.example"), Some(&mediator), None),
        )
        .await
        .expect_err("the mediator is refused");

        let (status, message) = refusal_parts(refusal.into_response()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(message, format!("mediator_did: {MEDIATOR_REFUSED}"));
        assert!(!message.contains("169.254"), "the refusal never names the address");
        assert!(
            store
                .list_all()
                .await
                .unwrap()
                .is_empty(),
            "nothing is stored"
        );
    }

    #[tokio::test]
    async fn a_failed_create_names_the_registry_it_stored() {
        let response =
            failed_setup_response((StatusCode::BAD_GATEWAY, "Trust registry connection failed".to_string()), "tr-1")
                .into_response();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
        assert_eq!(
            body,
            serde_json::json!({ "error": "Trust registry connection failed", "trust_registry_id": "tr-1" })
        );

        let unsaved = failed_setup_response(
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to update trust registry".to_string()),
            "tr-1",
        )
        .into_response();
        assert_eq!(unsaved.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(unsaved.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
        assert_eq!(body["trust_registry_id"], "tr-1", "a registry stored but not saved connected is named too");

        let standby = failed_setup_response(standby_refusal(), "tr-1");
        let (status, message) = refusal_parts(standby.into_response()).await;
        assert_eq!((status, message), standby_refusal(), "a Standby refusal leaves the registry to the Active node");
    }

    async fn check_access(
        store: &Arc<super::super::FileSystemTrustRegistryStore>,
        manager: Option<Arc<TrustRegistryListenerManager>>,
        id: &str,
        context: Option<Extension<PatTenantContext>>,
    ) -> Result<Json<TrustRegistry>, (StatusCode, String)> {
        check_trust_registry_access(
            Extension(store.clone()),
            manager.map(Extension),
            Path(id.to_string()),
            context,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn an_access_check_is_refused_for_a_connection_point_registry() {
        let (store, registry, manager, _dir) = never_connected_registry().await;

        let (status, message) = check_access(&store, Some(manager), &registry.id, None)
            .await
            .expect_err("a connection point registry is approved by the registry itself");

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(message, "Only a trust registry reached by admin DID is checked for access");
    }

    #[tokio::test]
    async fn an_access_check_needs_the_gateways_identity_first() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::Failed, false).await;

        let (status, message) = check_access(&store, Some(manager), &registry.id, None)
            .await
            .expect_err("there is no DID to check yet");

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(message, "Trust registry has no identity yet; reconnect it first");
    }

    #[tokio::test]
    async fn an_access_check_on_a_standby_node_is_refused_and_writes_nothing() {
        let (store, registry, _manager, dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::AwaitingApproval, true).await;

        let (status, _) = check_access(&store, Some(standby_manager(&dir)), &registry.id, None)
            .await
            .expect_err("the Active node checks access");

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::AwaitingApproval);
    }

    #[tokio::test]
    async fn another_tenants_registry_is_not_found_on_an_access_check() {
        let (store, mut registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::AwaitingApproval, true).await;
        registry.tenant_id = Some("tenant-b".into());
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );

        let (status, _) = check_access(&store, Some(manager), &registry.id, tenant_a())
            .await
            .expect_err("another tenant's registry is hidden");

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_access_check_without_an_answer_keeps_the_status() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::Connected, true).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Fail("mediator unreachable".into())],
        );

        let (status, message) = check_access(&store, Some(manager), &registry.id, None)
            .await
            .expect_err("an unreachable registry gives no answer");

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(message, "The trust registry could not be reached for the access check", "the cause is only logged");
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connected);
    }

    const RECORD_QUERY: &str = "https://trusttasks.org/spec/registry/record/query/0.3";
    const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

    fn query_reply(
        entities: &[&str],
        next_cursor: Option<&str>,
    ) -> (&'static str, serde_json::Value) {
        let records: Vec<_> = entities
            .iter()
            .map(|entity| {
                serde_json::json!({
                    "authorityId": "did:example:authority",
                    "entityId": entity,
                    "action": "is",
                    "resource": "agent",
                    "recognized": true,
                })
            })
            .collect();
        (
            super::super::transport::TRUST_TASK_ENVELOPE,
            serde_json::json!({
                "type": format!("{RECORD_QUERY}#response"),
                "payload": { "records": records, "nextCursor": next_cursor },
            }),
        )
    }

    #[tokio::test]
    async fn an_admin_did_create_is_stored_awaiting_approval_under_its_admin_did() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            super::super::FileSystemTrustRegistryStore::new(dir.path().join("records"))
                .await
                .unwrap(),
        );
        let manager = TrustRegistryListenerManager::with_retry_policy(
            "example.com".into(),
            dir.path().join("keys"),
            None,
            crate::comm::connection_health::ReconnectPolicy::default(),
        );
        manager
            .set_store(store.clone())
            .await;
        let mediator = crate::trust_registries::test_builds::peer_did_with_endpoint("https://1.2.3.4/");
        let registry_did = crate::trust_registries::test_builds::peer_did_with_endpoint(&mediator);
        crate::trust_registries::test_builds::install(
            &registry_did,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );

        let Json(created) = create_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            None,
            Extension(None),
            Extension(None),
            None,
            None,
            None,
            admin_did_request(Some(&registry_did), Some(&mediator), None),
        )
        .await
        .unwrap_or_else(|refusal| {
            panic!(
                "the registry is added: {:?}",
                refusal
                    .into_response()
                    .status()
            )
        });

        let stored = store
            .get(&created.id)
            .await
            .unwrap()
            .expect("the registry is stored");
        for record in [&created, &stored] {
            assert_eq!(record.connection_status, TrustRegistryConnectionStatus::AwaitingApproval);
            assert_eq!(record.transport, RegistryTransportKind::AdminDid);
            assert_eq!(record.our_did, Some(format!("did:example:gateway-{}", created.id)));
            assert_eq!(record.registry_did.as_deref(), Some(registry_did.as_str()));
            assert_eq!(record.mediator_did.as_deref(), Some(mediator.as_str()));
        }
    }

    #[tokio::test]
    async fn an_admin_did_create_whose_registry_is_reached_through_another_did_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            crate::trust_registries::FileSystemTrustRegistryStore::new(dir.path().join("records"))
                .await
                .unwrap(),
        );
        let mediator = crate::trust_registries::test_builds::peer_did_with_endpoint("https://1.2.3.4/");
        let registry_did = crate::trust_registries::test_builds::peer_did_with_endpoint("did:web:elsewhere.example");
        let refusal = create_trust_registry(
            Extension(store.clone()),
            None,
            None,
            Extension(None),
            Extension(None),
            None,
            None,
            None,
            admin_did_request(Some(&registry_did), Some(&mediator), None),
        )
        .await
        .expect_err("the registry DID is refused");

        let (status, message) = refusal_parts(refusal.into_response()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(message, format!("registry_did: {REGISTRY_DID_REFUSED}"));
        assert!(
            store
                .list_all()
                .await
                .unwrap()
                .is_empty(),
            "nothing is stored"
        );
    }

    async fn stored_connection_point_registry(
        status: TrustRegistryConnectionStatus,
        approved: bool,
    ) -> (
        Arc<super::super::FileSystemTrustRegistryStore>,
        TrustRegistry,
        Arc<TrustRegistryListenerManager>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            super::super::FileSystemTrustRegistryStore::new(dir.path().to_path_buf())
                .await
                .unwrap(),
        );
        let mut registry = TrustRegistry::new(
            "Connection point registry".into(),
            String::new(),
            "https://registry.example/oob".into(),
            DidMethod::Peer,
        );
        registry.our_did = Some(format!("did:example:gateway-{}", registry.id));
        registry.registry_did = Some("did:example:registry".into());
        registry.mediator_did = Some("did:example:mediator".into());
        registry.connection_status = status;
        registry.registry_approved = approved;
        store
            .create(&registry)
            .await
            .unwrap();
        let manager = TrustRegistryListenerManager::with_retry_policy(
            "example.com".into(),
            dir.path().join("keys"),
            None,
            crate::comm::connection_health::ReconnectPolicy::default(),
        );
        manager
            .set_store(store.clone())
            .await;
        (store, registry, manager, dir)
    }

    const LIST_RECORDS_RESPONSE: &str = "https://affinidi.com/didcomm/protocols/tr-admin/1.0/list-records/response";

    async fn probe_with_reply(
        status: TrustRegistryConnectionStatus,
        approved: bool,
        reply: (&'static str, serde_json::Value),
    ) -> TrustRegistryConnectionStatus {
        let (store, registry, manager, _dir) = stored_connection_point_registry(status, approved).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );
        crate::trust_registries::test_builds::script_replies(&registry.id, vec![reply]);

        manager
            .confirm_reconnected(&registry.id)
            .await;
        store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap()
            .connection_status
    }

    fn list_records_reply() -> (&'static str, serde_json::Value) {
        (LIST_RECORDS_RESPONSE, serde_json::json!({ "count": 0, "records": [], "capped": false }))
    }

    #[tokio::test]
    async fn a_probe_is_retried_until_the_registry_answers() {
        let (store, registry, manager, _dir) =
            stored_connection_point_registry(TrustRegistryConnectionStatus::Connecting, true).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );
        let refusal = (PROBLEM_REPORT, serde_json::json!({ "code": "e.p.limits.queue.peer", "comment": "busy" }));
        crate::trust_registries::test_builds::script_replies(&registry.id, vec![refusal, list_records_reply()]);

        manager
            .confirm_reconnected(&registry.id)
            .await;

        assert_eq!(crate::trust_registries::test_builds::sent(&registry.id).len(), 2, "answered on the second try");
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn a_probe_stops_after_three_unanswered_attempts() {
        let refusal = (PROBLEM_REPORT, serde_json::json!({ "code": "e.p.limits.queue.peer", "comment": "busy" }));
        let (store, registry, manager, _dir) =
            stored_connection_point_registry(TrustRegistryConnectionStatus::Connecting, true).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );
        crate::trust_registries::test_builds::script_replies(&registry.id, vec![refusal]);

        manager
            .confirm_reconnected(&registry.id)
            .await;

        assert_eq!(crate::trust_registries::test_builds::sent(&registry.id).len(), 3);
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connecting);
    }

    #[tokio::test]
    async fn no_probe_is_sent_for_a_registry_that_does_not_await_confirmation() {
        for (status, approved) in [
            (TrustRegistryConnectionStatus::Connecting, false),
            (TrustRegistryConnectionStatus::Failed, true),
            (TrustRegistryConnectionStatus::Connected, true),
        ] {
            let (_store, registry, manager, _dir) = stored_connection_point_registry(status, approved).await;
            crate::trust_registries::test_builds::script_replies(&registry.id, vec![list_records_reply()]);

            manager
                .confirm_reconnected(&registry.id)
                .await;

            assert!(crate::trust_registries::test_builds::sent(&registry.id).is_empty(), "nothing is sent");
        }
    }

    #[tokio::test]
    async fn a_probe_the_registry_answers_moves_an_approved_connecting_connection_point_to_connected() {
        let status = probe_with_reply(TrustRegistryConnectionStatus::Connecting, true, list_records_reply()).await;

        assert_eq!(status, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn a_probe_the_registry_answers_does_not_move_a_connection_point_it_never_approved() {
        let status = probe_with_reply(TrustRegistryConnectionStatus::Connecting, false, list_records_reply()).await;

        assert_eq!(status, TrustRegistryConnectionStatus::Connecting);
    }

    #[tokio::test]
    async fn a_probe_the_registry_refuses_keeps_an_approved_connecting_connection_point_connecting() {
        let refusal = (PROBLEM_REPORT, serde_json::json!({ "code": "e.p.rejected", "comment": "no" }));

        let status = probe_with_reply(TrustRegistryConnectionStatus::Connecting, true, refusal).await;

        assert_eq!(status, TrustRegistryConnectionStatus::Connecting);
    }

    #[tokio::test]
    async fn a_probe_answer_that_cannot_be_read_keeps_an_approved_connecting_connection_point_connecting() {
        let unreadable = (LIST_RECORDS_RESPONSE, serde_json::json!({ "records": "not a list" }));

        let status = probe_with_reply(TrustRegistryConnectionStatus::Connecting, true, unreadable).await;

        assert_eq!(status, TrustRegistryConnectionStatus::Connecting);
    }

    #[tokio::test]
    async fn an_access_check_the_registry_answers_moves_the_registry_to_connected() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::AwaitingApproval, true).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );
        crate::trust_registries::test_builds::script_replies(&registry.id, vec![query_reply(&[], None)]);

        let Json(checked) = check_access(&store, Some(manager), &registry.id, None)
            .await
            .expect("the registry answers");

        assert_eq!(checked.connection_status, TrustRegistryConnectionStatus::Connected);
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connected);
        let sent = crate::trust_registries::test_builds::sent(&registry.id);
        assert_eq!(sent.len(), 1, "one query is sent");
        let our_did = registry
            .our_did
            .clone()
            .unwrap();
        assert_eq!(sent[0].typ, super::super::transport::TRUST_TASK_ENVELOPE);
        assert_eq!(sent[0].body["type"], RECORD_QUERY);
        assert_eq!(sent[0].body["issuer"], our_did.as_str());
        assert_eq!(sent[0].body["payload"]["limit"], 1, "the check asks for one record");
        assert_eq!(
            sent[0].body["proof"]["verificationMethod"],
            format!("{our_did}#key-1"),
            "the query is signed as the gateway's admin DID"
        );
    }

    #[tokio::test]
    async fn an_access_check_refused_with_permission_denied_stays_awaiting_approval() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::AwaitingApproval, true).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );
        crate::trust_registries::test_builds::script_replies(
            &registry.id,
            vec![(PROBLEM_REPORT, serde_json::json!({ "code": "permissionDenied", "comment": "not an admin DID" }))],
        );

        let Json(checked) = check_access(&store, Some(manager), &registry.id, None)
            .await
            .expect("a refusal is a verdict");

        assert_eq!(checked.connection_status, TrustRegistryConnectionStatus::AwaitingApproval);
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::AwaitingApproval);
    }

    #[tokio::test]
    async fn a_listing_longer_than_one_read_is_reported_truncated() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::Connected, true).await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );
        let cursors: Vec<String> = (1..=21)
            .map(|page| format!("page-{page}"))
            .collect();
        let pages: Vec<_> = cursors
            .iter()
            .map(|cursor| query_reply(&[cursor.as_str()], Some(cursor.as_str())))
            .collect();
        crate::trust_registries::test_builds::script_replies(&registry.id, pages);

        let Json(listed) = list_trust_registry_records(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await
        .expect("the pages read");

        assert_eq!(listed["count"], 20);
        assert_eq!(listed["truncated"], true);
        assert_eq!(listed["records"][19]["entity_id"], "page-20");
        let sent = crate::trust_registries::test_builds::sent(&registry.id);
        assert_eq!(sent.len(), 20, "a listing reads at most 20 pages");
        assert_eq!(sent[19].body["payload"]["cursor"], "page-19", "each page follows the last one's cursor");
    }

    #[tokio::test]
    async fn an_access_check_of_a_failed_registry_asks_for_a_reconnect() {
        let (store, registry, manager, _dir) =
            stored_admin_did_registry(TrustRegistryConnectionStatus::Failed, true).await;

        let (status, message) = check_access(&store, Some(manager), &registry.id, None)
            .await
            .expect_err("a Failed registry is not asked");

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(message, "The trust registry's connection must be reconnected first");
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
    }

    #[test]
    fn an_access_check_without_a_verdict_says_why() {
        use crate::trust_registries::communication::TrustRegistryError as E;
        let cases = [
            (
                E::NoConnection("marked Failed".into()),
                StatusCode::CONFLICT,
                "The trust registry's connection must be reconnected first",
            ),
            (
                E::ProblemReport("proofInvalid".into(), "secret detail".into()),
                StatusCode::BAD_GATEWAY,
                "The trust registry refused the access check (proofInvalid)",
            ),
            (
                E::ProblemReport("bad code\n<script>".into(), String::new()),
                StatusCode::BAD_GATEWAY,
                "The trust registry refused the access check (unknown)",
            ),
            (
                E::MediatorRefusal("e.p.me.unauthorized".into(), "secret detail".into()),
                StatusCode::BAD_GATEWAY,
                "The trust registry's mediator refused the access check (e.p.me.unauthorized)",
            ),
            (
                E::Timeout("30s".into()),
                StatusCode::GATEWAY_TIMEOUT,
                "The trust registry did not answer the access check",
            ),
            (
                E::ConnectionError("refused".into()),
                StatusCode::BAD_GATEWAY,
                "The trust registry could not be reached for the access check",
            ),
        ];
        for (error, status, message) in cases {
            assert_eq!(access_check_failure(&error), (status, message.to_string()), "for {error:?}");
        }
    }

    #[tokio::test]
    async fn updating_a_deleted_registry_returns_not_found_and_writes_nothing() {
        let (store, registry, _dir) = stored_registry(None).await;
        store
            .delete(&registry.id)
            .await
            .unwrap();

        let result = update_trust_registry(
            Extension(store.clone()),
            Extension(None),
            Path(registry.id.clone()),
            None,
            None,
            rename(),
        )
        .await;

        assert_eq!(
            result
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );
        assert!(
            store
                .get(&registry.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    async fn never_connected_registry() -> (
        Arc<super::super::FileSystemTrustRegistryStore>,
        TrustRegistry,
        Arc<TrustRegistryListenerManager>,
        tempfile::TempDir,
    ) {
        let (store, mut registry, dir) = stored_registry(None).await;
        registry.connection_status = TrustRegistryConnectionStatus::Failed;
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );
        let manager = TrustRegistryListenerManager::with_retry_policy(
            "example.com".into(),
            dir.path().join("keys"),
            None,
            crate::comm::connection_health::ReconnectPolicy::default(),
        );
        manager
            .set_store(store.clone())
            .await;
        (store, registry, manager, dir)
    }

    /// A store whose deletes fail, so a delete leaves the record in place.
    struct UndeletableStore(Arc<super::super::FileSystemTrustRegistryStore>);

    #[async_trait::async_trait]
    impl TrustRegistryStore for UndeletableStore {
        async fn create(
            &self,
            trust_registry: &TrustRegistry,
        ) -> anyhow::Result<()> {
            self.0
                .create(trust_registry)
                .await
        }

        async fn get(
            &self,
            id: &str,
        ) -> anyhow::Result<Option<TrustRegistry>> {
            self.0.get(id).await
        }

        async fn get_by_did(
            &self,
            did: &str,
        ) -> anyhow::Result<Option<TrustRegistry>> {
            self.0.get_by_did(did).await
        }

        async fn list_all(&self) -> anyhow::Result<Vec<TrustRegistry>> {
            self.0.list_all().await
        }

        async fn delete(
            &self,
            _id: &str,
        ) -> anyhow::Result<()> {
            Err(anyhow::anyhow!("the disk is read-only"))
        }

        async fn modify(
            &self,
            id: &str,
            change: RegistryChange,
        ) -> anyhow::Result<Option<TrustRegistry>> {
            self.0
                .modify(id, change)
                .await
        }
    }

    #[tokio::test]
    async fn a_failed_delete_keeps_the_keys_and_the_registry_can_still_connect() {
        let (store, registry, manager, dir) = never_connected_registry().await;
        let keys = dir
            .path()
            .join("keys")
            .join(&registry.id);
        std::fs::create_dir_all(&keys).unwrap();

        let deleted = delete_trust_registry(
            Extension(Arc::new(UndeletableStore(store.clone()))),
            Some(Extension(manager.clone())),
            None,
            Extension(None),
            Extension(bootstrap(&dir)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await;

        assert_eq!(
            deleted
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::INTERNAL_SERVER_ERROR)
        );
        assert!(keys.exists(), "the surviving record keeps its keys");
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );
        let Json(reconnected) = reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await
        .expect("the registry is owned again");
        assert_eq!(reconnected.connection_status, TrustRegistryConnectionStatus::Connecting);
    }

    #[tokio::test]
    async fn reconnect_completes_the_setup_of_a_registry_that_never_connected() {
        let (store, registry, manager, _dir) = never_connected_registry().await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Connect],
        );

        let Json(reconnected) = reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await
        .expect("the setup completes");

        let expected_did = Some(format!("did:example:gateway-{}", registry.id));
        assert_eq!(reconnected.connection_status, TrustRegistryConnectionStatus::Connecting);
        assert_eq!(reconnected.our_did, expected_did);
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connecting);
        assert_eq!(stored.our_did, expected_did);
        assert_eq!(stored.mediator_url.as_deref(), Some("https://mediator.example"));
    }

    #[tokio::test]
    async fn the_setup_saves_its_identity_onto_the_record_as_edited_during_the_build() {
        let (store, registry, manager, _dir) = never_connected_registry().await;
        let gate = Arc::new(tokio::sync::Notify::new());
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Hold(gate.clone())],
        );
        let reconnect = tokio::spawn(reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        ));
        while crate::trust_registries::test_builds::calls(&registry.id) == 0 {
            tokio::task::yield_now().await;
        }

        let mut renamed = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        renamed.name = "Renamed during the build".into();
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &renamed)
                .await
                .unwrap()
        );
        gate.notify_one();
        let Json(saved) = reconnect
            .await
            .unwrap()
            .expect("the setup completes");

        assert_eq!(saved.name, "Renamed during the build");
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.name, "Renamed during the build");
        assert_eq!(stored.our_did, Some(format!("did:example:gateway-{}", registry.id)));
    }

    #[tokio::test]
    async fn a_dropped_setup_request_still_saves_the_identity() {
        let (store, registry, manager, _dir) = never_connected_registry().await;
        let gate = Arc::new(tokio::sync::Notify::new());
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Hold(gate.clone())],
        );
        let reconnect = tokio::spawn(reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        ));
        while crate::trust_registries::test_builds::calls(&registry.id) == 0 {
            tokio::task::yield_now().await;
        }

        reconnect.abort();
        gate.notify_one();

        let expected_did = Some(format!("did:example:gateway-{}", registry.id));
        let mut saved = false;
        for _ in 0..200 {
            if store
                .get(&registry.id)
                .await
                .unwrap()
                .unwrap()
                .our_did
                == expected_did
            {
                saved = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(saved, "the identity is saved although the request was dropped");
    }

    #[tokio::test]
    async fn a_failed_setup_retry_leaves_the_record_unchanged() {
        let (store, registry, manager, _dir) = never_connected_registry().await;
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Fail("registry unreachable".into())],
        );

        let (status, message) = reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            Path(registry.id.clone()),
            None,
            None,
        )
        .await
        .expect_err("the setup fails");

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(message, "Reconnection failed", "the cause is only logged");
        assert_eq!(crate::trust_registries::test_builds::calls(&registry.id), 1, "the OOB invitation was retried");
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.our_did, None);
    }

    #[tokio::test]
    async fn a_failed_setup_marks_the_registry_failed_and_keeps_edits_made_during_the_build() {
        let (store, mut registry, dir) = stored_registry(None).await;
        registry.name = "Renamed during the build".into();
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );
        let manager = TrustRegistryListenerManager::with_retry_policy(
            "example.com".into(),
            dir.path().join("keys"),
            None,
            crate::comm::connection_health::ReconnectPolicy::default(),
        );

        let (status, message) = refuse_failed_setup(
            store.as_ref(),
            &manager,
            &registry.id,
            super::super::communication::TrustRegistryError::ConnectionError("mediator unreachable".into()),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(message, "Trust registry connection failed");
        let stored = store
            .get(&registry.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.name, "Renamed during the build");
    }

    #[tokio::test]
    async fn a_setup_refused_because_the_node_went_to_standby_returns_503_and_writes_nothing() {
        let (store, registry, dir) = stored_registry(None).await;

        let (status, _) = refuse_failed_setup(
            store.as_ref(),
            &standby_manager(&dir),
            &registry.id,
            super::super::communication::TrustRegistryError::NoConnection("standby".into()),
        )
        .await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            store
                .get(&registry.id)
                .await
                .unwrap()
                .unwrap()
                .connection_status,
            registry.connection_status
        );
    }

    #[tokio::test]
    async fn a_delete_dropped_while_it_waits_for_a_build_still_deletes_the_registry() {
        let (store, registry, manager, dir) = never_connected_registry().await;
        let gate = Arc::new(tokio::sync::Notify::new());
        crate::trust_registries::test_builds::install(
            &registry.id,
            vec![crate::trust_registries::test_builds::Outcome::Hold(gate.clone())],
        );
        let reconnect = tokio::spawn(reconnect_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager.clone())),
            Path(registry.id.clone()),
            None,
            None,
        ));
        while crate::trust_registries::test_builds::calls(&registry.id) == 0 {
            tokio::task::yield_now().await;
        }
        let delete = tokio::spawn(delete_trust_registry(
            Extension(store.clone()),
            Some(Extension(manager)),
            None,
            Extension(None),
            Extension(bootstrap(&dir)),
            Path(registry.id.clone()),
            None,
            None,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        delete.abort();
        gate.notify_one();
        let _ = reconnect.await;

        let mut deleted = false;
        for _ in 0..200 {
            if store
                .get(&registry.id)
                .await
                .unwrap()
                .is_none()
            {
                deleted = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(deleted, "the delete completes although the request was dropped");
    }
}
