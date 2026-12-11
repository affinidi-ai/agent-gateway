use axum::{Extension, Json, extract::Path, http::StatusCode};
use serde::Deserialize;
use std::sync::Arc;
use tracing::{info, warn};

use super::IssuerStore;
use super::types::{Issuer, IssuerResponse};
use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::authorities::AuthorityStore;
use crate::tenancy::{
    PatTenantContext, ResourceKind, can_access, can_mutate, scope_allows_resource, tenant_for_create,
};
use crate::trust_registries::communication::{RegistryAddress, TrustRegistryError, TrustRegistryListenerManager};
use crate::trust_registries::types::TrAdminRecordRequest;

#[derive(Debug, Deserialize)]
pub struct CreateIssuerRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub name: String,

    /// Optional description for the issuer.
    #[serde(default)]
    pub description: Option<String>,

    /// Optional: Trust registry DID to register the issuer with.
    /// Must be provided together with `authority_did`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_registry_did: Option<String>,

    /// Optional: Authority DID (company DID) that asserts ownership of this issuer.
    /// Required if `trust_registry_did` is provided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_did: Option<String>,

    /// Optional: which backend signs for the surfaces this issuer owns. Absent follows the
    /// appliance default.
    #[serde(default)]
    pub signing: Option<crate::config::agent_surface::SurfaceSigningConfig>,
}

type VtaConnectionStoreExt = Option<Arc<dyn crate::vta::connections::VtaConnectionStorage>>;

/// An issuer's signing choice must be one it can sign tokens with, through a trust agent
/// connection the issuer's tenant may use.
pub(crate) async fn validate_issuer_signing(
    signing: &crate::config::agent_surface::SurfaceSigningConfig,
    tenant_id: Option<&str>,
    connections: Option<&dyn crate::vta::connections::VtaConnectionStorage>,
    vta: &crate::config::vta::VtaConfig,
) -> Result<(), (StatusCode, String)> {
    use crate::identity::handlers::signing_choice::{SigningChoiceError, SigningOwner, validate_signing_choice};

    validate_signing_choice(signing, SigningOwner::Resource(tenant_id), connections, vta)
        .await
        .map_err(|error| match error {
            SigningChoiceError::Invalid(message) => (StatusCode::BAD_REQUEST, format!("signing: {message}")),
            SigningChoiceError::Store(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
        })
}

/// A save that changes the issuer's signing choice also needs `key_management.edit`.
async fn require_signing_permission(
    issuer_id: Option<&str>,
    stored: Option<&crate::config::agent_surface::SurfaceSigningConfig>,
    saved: Option<&crate::config::agent_surface::SurfaceSigningConfig>,
    editor: &crate::identity::handlers::signing_choice::SigningEditor,
) -> Result<(), (StatusCode, String)> {
    if crate::identity::handlers::signing_choice::signing_changed(stored, saved)
        && !editor
            .may_change_signing()
            .await
    {
        crate::audit::trust_agent_changes::signing_change_refused(
            crate::audit::events::SigningOwnerKind::Issuer,
            issuer_id,
        );
        return Err((
            StatusCode::FORBIDDEN,
            crate::identity::handlers::signing_choice::SIGNING_CHANGE_FORBIDDEN.to_string(),
        ));
    }
    Ok(())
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

fn issuer_allowed(
    issuer: &Issuer,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_access(issuer.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(resource_scope(scope), tenant_context(context), ResourceKind::Issuers, &issuer.id)
}

/// May this caller change or delete the issuer? Requires [`can_mutate`]
/// ownership and a resource scope that matches the issuer id.
fn issuer_writable(
    issuer: &Issuer,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_mutate(issuer.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(resource_scope(scope), tenant_context(context), ResourceKind::Issuers, &issuer.id)
}

type AuthorityStoreExt = Option<Arc<dyn AuthorityStore>>;

/// Publish the issuer's and its authority's names to the issuer's trust registry
/// in the background. No-op for issuers without TR registration.
fn spawn_issuer_name_publish(
    tr_manager: &Option<Arc<TrustRegistryListenerManager>>,
    authority_store: &AuthorityStoreExt,
    issuer: &Issuer,
) {
    if issuer
        .trust_registry_did
        .is_none()
        || issuer.authority_did.is_none()
    {
        return;
    }
    if let Some(manager) = tr_manager {
        crate::trust_registries::reference_fields::spawn_issuer_publish(
            manager.clone(),
            authority_store.clone(),
            issuer.clone(),
        );
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateIssuerRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,

    /// Absent keeps the issuer's signing as it is; an empty block (`{}`) clears it, so the
    /// issuer follows the appliance default again.
    #[serde(default)]
    pub signing: Option<crate::config::agent_surface::SurfaceSigningConfig>,
}

/// List all issuers (secrets + did_document excluded)
pub async fn list_issuers<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<IssuerResponse>>, (StatusCode, String)> {
    let mut issuers = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let context = tenant_context(&context);
    let scope = resource_scope(&scope);
    issuers.retain(|issuer| {
        can_access(issuer.tenant_id.as_deref(), context)
            && scope_allows_resource(scope, context, ResourceKind::Issuers, &issuer.id)
    });
    Ok(Json(
        issuers
            .into_iter()
            .map(IssuerResponse::from)
            .collect(),
    ))
}

/// Create an issuer with auto-generated DID.
/// When the `didwebvh` feature is enabled a `did:webvh` identity is created
/// (with birth log, SCID, signed entry, and parallel did:web document).
/// Otherwise falls back to a plain `did:web` identity.
pub async fn create_issuer<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(vc_issuer): Extension<Arc<crate::identity::VCIssuer>>,
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(tr_manager): Extension<Option<Arc<TrustRegistryListenerManager>>>,
    Extension(authority_store): Extension<AuthorityStoreExt>,
    Extension(log_storage): Extension<Option<Arc<dyn crate::storage::DidLogStorage>>>,
    Extension(connections): Extension<VtaConnectionStoreExt>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    signing_editor: crate::identity::handlers::signing_choice::SigningEditor,
    Json(mut req): Json<CreateIssuerRequest>,
) -> Result<(StatusCode, Json<IssuerResponse>), (StatusCode, String)> {
    req.tenant_id = tenant_for_create(req.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| (StatusCode::FORBIDDEN, message.to_string()))?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Issuer name cannot be empty".to_string()));
    }
    let signing = req
        .signing
        .take()
        .filter(|signing| !signing.is_empty());
    require_signing_permission(None, None, signing.as_ref(), &signing_editor).await?;
    if let Some(signing) = &signing {
        validate_issuer_signing(signing, req.tenant_id.as_deref(), connections.as_deref(), &config.vta).await?;
    }

    // Validate: trust_registry_did and authority_did must both be present or both absent
    if req
        .trust_registry_did
        .is_some()
        != req.authority_did.is_some()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "trust_registry_did and authority_did must both be provided together".to_string(),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    if !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::Issuers, &id) {
        return Err((StatusCode::FORBIDDEN, "Issuer is outside this token's permitted scope".into()));
    }

    // Generate DID identity — did:webvh when feature is enabled, did:web fallback otherwise
    #[cfg(feature = "didwebvh")]
    let mut issuer = {
        let issuer_gateway_did = vc_issuer
            .get_issuer_did()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let domain = extract_domain_from_did(&issuer_gateway_did);
        let storage_path = std::path::Path::new(&config.storage_paths.issuers);

        let (did, key_pair, did_document) =
            generate_issuer_identity_webvh(&id, &domain, storage_path, log_storage.clone())
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        Issuer::new_webvh(id, name.clone(), did, key_pair, did_document)
    };

    #[cfg(not(feature = "didwebvh"))]
    let mut issuer = {
        let (did, secrets_json, did_document) = generate_issuer_did(&vc_issuer, &id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Issuer::new(id, name.clone(), did, secrets_json, did_document)
    };

    // Suppress unused-variable warnings when feature gates exclude one branch
    #[cfg(not(feature = "didwebvh"))]
    let _ = &config;
    issuer.description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    issuer.tenant_id = req.tenant_id;
    issuer.signing = signing;

    store
        .create(&issuer)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    info!("Issuer created: {} ({})", issuer.name, issuer.did);

    // Optionally register issuer in trust registry (non-fatal on failure)
    if let (Some(tr_did), Some(authority_did)) = (
        req.trust_registry_did
            .as_deref(),
        req.authority_did.as_deref(),
    ) {
        if let Some(ref manager) = tr_manager {
            let q3_resource = crate::trust_registries::q3_resource_config::q3_resource_name();
            let records = vec![
                TrAdminRecordRequest {
                    authority_id: authority_did.to_string(),
                    entity_id: issuer.did.clone(),
                    action: "is".to_string(),
                    resource: q3_resource.to_string(),
                    record_type: "recognition".to_string(),
                    authorized: true,
                    recognized: true,
                    context: None,
                },
                TrAdminRecordRequest {
                    authority_id: authority_did.to_string(),
                    entity_id: issuer.did.clone(),
                    action: "register".to_string(),
                    resource: "agents".to_string(),
                    record_type: "authorization".to_string(),
                    authorized: true,
                    recognized: true,
                    context: None,
                },
            ];

            match create_issuer_records(manager, tr_did, issuer.tenant_id.as_deref(), &records).await {
                Ok(_) => {
                    info!(
                        did = %issuer.did,
                        trust_registry_did = %tr_did,
                        authority_did = %authority_did,
                        "Issuer registered in trust registry"
                    );
                    issuer.trust_registry_did = Some(tr_did.to_string());
                    issuer.authority_did = Some(authority_did.to_string());
                    issuer.tr_registered = Some(true);
                    store
                        .update(&issuer)
                        .await
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                }
                Err(e) => {
                    warn!(
                        did = %issuer.did,
                        trust_registry_did = %tr_did,
                        error = %e,
                        "Failed to register issuer in trust registry (non-fatal)"
                    );
                    // Persist TR context so retry is possible later
                    issuer.trust_registry_did = Some(tr_did.to_string());
                    issuer.authority_did = Some(authority_did.to_string());
                    issuer.tr_registered = Some(false);
                    let _ = store.update(&issuer).await;
                }
            }
            spawn_issuer_name_publish(&tr_manager, &authority_store, &issuer);
        } else {
            warn!(
                did = %issuer.did,
                trust_registry_did = %tr_did,
                "Trust registry registration requested but listener manager not configured"
            );
        }
    }

    Ok((StatusCode::CREATED, Json(IssuerResponse::from(issuer))))
}

/// Get an issuer by ID (secrets + did_document excluded)
pub async fn get_issuer<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<IssuerResponse>, (StatusCode, String)> {
    let issuer = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "Issuer not found".to_string()))?;
    if !issuer_allowed(&issuer, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Issuer not found".to_string()));
    }
    Ok(Json(IssuerResponse::from(issuer)))
}

/// Update an issuer: its name, description and signing.
pub async fn update_issuer<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(tr_manager): Extension<Option<Arc<TrustRegistryListenerManager>>>,
    Extension(authority_store): Extension<AuthorityStoreExt>,
    Extension(connections): Extension<VtaConnectionStoreExt>,
    Extension(vta): Extension<Arc<crate::config::vta::VtaConfig>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    signing_editor: crate::identity::handlers::signing_choice::SigningEditor,
    Json(req): Json<UpdateIssuerRequest>,
) -> Result<Json<IssuerResponse>, (StatusCode, String)> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Issuer name cannot be empty".to_string()));
    }

    let _locked = super::lock_issuer(&id).await;
    let mut issuer = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "Issuer not found".to_string()))?;
    if !issuer_allowed(&issuer, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Issuer not found".to_string()));
    }
    if !issuer_writable(&issuer, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Issuer is outside this token's permitted scope".into()));
    }

    if let Some(signing) = req.signing {
        let signing = Some(signing).filter(|signing| !signing.is_empty());
        require_signing_permission(Some(&issuer.id), issuer.signing.as_ref(), signing.as_ref(), &signing_editor)
            .await?;
        if let Some(signing) = &signing {
            validate_issuer_signing(signing, issuer.tenant_id.as_deref(), connections.as_deref(), &vta).await?;
        }
        issuer.signing = signing;
    }

    issuer.name = name;
    if let Some(description) = req.description {
        issuer.description = Some(description)
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    issuer.updated_at = chrono::Utc::now();

    store
        .update(&issuer)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    info!("Issuer updated: {} ({})", issuer.name, issuer.id);
    spawn_issuer_name_publish(&tr_manager, &authority_store, &issuer);
    Ok(Json(IssuerResponse::from(issuer)))
}

/// Delete an issuer
pub async fn delete_issuer<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(tr_manager): Extension<Option<Arc<TrustRegistryListenerManager>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    signing_editor: crate::identity::handlers::signing_choice::SigningEditor,
) -> Result<StatusCode, (StatusCode, String)> {
    let issuer = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "Issuer not found".to_string()))?;
    if !issuer_allowed(&issuer, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Issuer not found".to_string()));
    }
    if !issuer_writable(&issuer, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Issuer is outside this token's permitted scope".into()));
    }
    // The surfaces that follow a signing issuer move to the gateway-wide
    // signer once it is gone, so deleting one is a signing change.
    require_signing_permission(Some(&issuer.id), issuer.signing.as_ref(), None, &signing_editor).await?;

    store
        .delete(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    info!("Issuer deleted: {} ({})", issuer.name, issuer.id);

    // Deregister from trust registry if it was registered there (non-fatal on failure)
    if let (Some(tr_did), Some(authority_did)) = (&issuer.trust_registry_did, &issuer.authority_did)
        && let Some(ref manager) = tr_manager
    {
        let q3_resource = crate::trust_registries::q3_resource_config::q3_resource_name();
        let records = vec![
            TrAdminRecordRequest {
                authority_id: authority_did.clone(),
                entity_id: issuer.did.clone(),
                action: "is".to_string(),
                resource: q3_resource.to_string(),
                record_type: "recognition".to_string(),
                authorized: true,
                recognized: true,
                context: None,
            },
            TrAdminRecordRequest {
                authority_id: authority_did.clone(),
                entity_id: issuer.did.clone(),
                action: "register".to_string(),
                resource: "agents".to_string(),
                record_type: "authorization".to_string(),
                authorized: true,
                recognized: true,
                context: None,
            },
        ];

        match delete_issuer_records(manager, tr_did, issuer.tenant_id.as_deref(), &records).await {
            Ok(_) => {
                info!(
                    did = %issuer.did,
                    trust_registry_did = %tr_did,
                    "Issuer deregistered from trust registry"
                );
            }
            Err(e) => {
                warn!(
                    did = %issuer.did,
                    trust_registry_did = %tr_did,
                    error = %e,
                    "Failed to deregister issuer from trust registry (non-fatal)"
                );
            }
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Serve the W3C DID document for an issuer (unauthenticated — did:web resolution)
pub async fn serve_issuer_did_document<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let issuer = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "Issuer not found".to_string()))?;
    Ok(Json(issuer.did_document))
}

/// Response for the issuer TR registration retry endpoint
#[derive(Debug, serde::Serialize)]
pub struct RetryIssuerTrRegistrationResponse {
    pub success: bool,
    pub message: String,
}

/// POST /v1/issuers/{id}/register-trust-registry
///
/// Retry trust registry registration for an issuer.
pub async fn retry_issuer_tr_registration<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(tr_manager): Extension<Option<Arc<TrustRegistryListenerManager>>>,
    Extension(authority_store): Extension<AuthorityStoreExt>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<RetryIssuerTrRegistrationResponse>, (StatusCode, String)> {
    info!(issuer_id = %id, "Issuer TR registration retry requested");

    let mut issuer = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "Issuer not found".to_string()))?;
    if !issuer_allowed(&issuer, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Issuer not found".to_string()));
    }
    if !issuer_writable(&issuer, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Issuer is outside this token's permitted scope".to_string()));
    }

    let tr_did = issuer
        .trust_registry_did
        .as_deref()
        .ok_or_else(|| {
            (StatusCode::BAD_REQUEST, "Issuer has no trust_registry_did — cannot register in TR".to_string())
        })?;

    let authority_did = issuer
        .authority_did
        .as_deref()
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "Issuer has no authority_did — cannot register in TR".to_string()))?;

    let manager = tr_manager
        .as_ref()
        .ok_or_else(|| {
            (StatusCode::SERVICE_UNAVAILABLE, "Trust registry listener manager not configured".to_string())
        })?;

    let q3_resource = crate::trust_registries::q3_resource_config::q3_resource_name();
    let records = vec![
        TrAdminRecordRequest {
            authority_id: authority_did.to_string(),
            entity_id: issuer.did.clone(),
            action: "is".to_string(),
            resource: q3_resource.to_string(),
            record_type: "recognition".to_string(),
            authorized: true,
            recognized: true,
            context: None,
        },
        TrAdminRecordRequest {
            authority_id: authority_did.to_string(),
            entity_id: issuer.did.clone(),
            action: "register".to_string(),
            resource: "agents".to_string(),
            record_type: "authorization".to_string(),
            authorized: true,
            recognized: true,
            context: None,
        },
    ];

    let registered = match create_issuer_records(manager, tr_did, issuer.tenant_id.as_deref(), &records).await {
        Ok(_) => {
            info!(
                issuer_id = %id,
                trust_registry_did = %tr_did,
                "Issuer TR registration retry succeeded"
            );
            true
        }
        Err(e) => {
            warn!(
                issuer_id = %id,
                trust_registry_did = %tr_did,
                error = %e,
                "Issuer TR registration retry failed"
            );
            false
        }
    };

    issuer.tr_registered = Some(registered);
    let _ = store.update(&issuer).await;
    spawn_issuer_name_publish(&tr_manager, &authority_store, &issuer);

    let (message, status_text) = if registered {
        ("Issuer successfully registered in trust registry".to_string(), "success")
    } else {
        ("TR registration failed — check gateway logs for details".to_string(), "failed")
    };

    info!(issuer_id = %id, status = status_text, "Issuer TR registration retry completed");

    Ok(Json(RetryIssuerTrRegistrationResponse { success: registered, message }))
}

// ─── Domain extraction ──────────────────────────────────────────────────────

/// Extract the domain segment from an issuer DID, decoding encoded localhost ports.
fn extract_domain_from_did(issuer_did: &str) -> String {
    crate::identity::utils::extract_domain_from_did(issuer_did)
}

// ─── did:webvh identity generation ──────────────────────────────────────────

/// Generate a `did:webvh` identity for an issuer.
///
/// Creates a birth log entry (`did.jsonl`), persists it to
/// `{storage_path}/{issuer_id}/did.jsonl`, and returns the canonical
/// `did:webvh:<SCID>:<domain>:issuers:<uuid>` DID, the Ed25519 signing
/// `KeyPair`, and the parallel `did:web` document for backward-compatible
/// resolution.
#[cfg(feature = "didwebvh")]
pub async fn generate_issuer_identity_webvh(
    issuer_id: &str,
    domain: &str,
    storage_path: &std::path::Path,
    log_storage: Option<Arc<dyn crate::storage::DidLogStorage>>,
) -> anyhow::Result<(String, crate::identity::didwebvh::types::KeyPair, serde_json::Value)> {
    use crate::identity::didwebvh::create::{create_webvh_did, strip_jwk_private_key};
    use crate::identity::didwebvh::types::KeyPair;
    use affinidi_tdk_common::secrets_resolver::secrets::{Secret, SecretMaterial};

    let issuer_keys_path = storage_path.join(issuer_id);
    tokio::fs::create_dir_all(&issuer_keys_path).await?;

    let safe_domain = domain.replace(':', "%3A");
    let placeholder_did = format!("did:webvh:{{SCID}}:{}:issuers:{}", safe_domain, issuer_id);

    // --- 1. Generate key material ---
    let mut ed25519_secret = Secret::generate_ed25519(None, None);
    let mut x25519_secret =
        Secret::generate_x25519(None, None).map_err(|e| anyhow::anyhow!("Failed to generate X25519 key: {:?}", e))?;
    let mut p256_secret =
        Secret::generate_p256(None, None).map_err(|e| anyhow::anyhow!("Failed to generate P-256 key: {:?}", e))?;

    ed25519_secret.id = format!("{}#key-1", placeholder_did);
    x25519_secret.id = format!("{}#key-2", placeholder_did);
    p256_secret.id = format!("{}#key-3", placeholder_did);

    // --- 2. Extract Ed25519 JWK for DID document and KeyPair storage ---
    let ed25519_private_jwk = match &ed25519_secret.secret_material {
        SecretMaterial::JWK(jwk) => {
            serde_json::to_value(jwk).map_err(|e| anyhow::anyhow!("Failed to serialize JWK: {}", e))?
        }
        _ => return Err(anyhow::anyhow!("Ed25519 secret is not a JWK")),
    };
    let ed25519_pub_jwk = strip_jwk_private_key(&ed25519_private_jwk);

    // --- 3. Build DID document JSON with {SCID} placeholder (no service — issuers are not agents) ---
    let did_document_json = serde_json::json!({
        "id": placeholder_did,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{}#key-1", placeholder_did),
            "type": "JsonWebKey2020",
            "controller": placeholder_did,
            "publicKeyJwk": ed25519_pub_jwk
        }],
        "authentication": [format!("{}#key-1", placeholder_did)],
        "assertionMethod": [format!("{}#key-1", placeholder_did)]
    });

    // --- 4. Create DID:webvh via shared helper ---
    let base_url = crate::identity::didwebvh::base_url_for_domain(domain);
    let result = create_webvh_did(&ed25519_private_jwk, did_document_json, &base_url).await?;

    let final_did = result.final_did;
    let log_entry_json = result.log_entry_json;
    let signed_entry = result.signed_entry;
    let scid = result.scid;

    // --- 5. Persist birth log to {issuer_id}/did.jsonl (raw JSON preserves signature) ---
    crate::storage::did_artifacts::write_did_log_raw(&issuer_keys_path, &log_entry_json).await?;

    if let Some(storage) = log_storage
        && let Err(e) = storage
            .append_raw(&final_did, &log_entry_json)
            .await
    {
        warn!("Failed to register issuer DID in log storage: {}", e);
    }

    // --- 6. Update secret IDs to reference the final DID ---
    ed25519_secret.id = format!("{}#key-1", final_did);
    x25519_secret.id = format!("{}#key-2", final_did);
    p256_secret.id = format!("{}#key-3", final_did);
    let secrets = [ed25519_secret, x25519_secret, p256_secret];

    for (i, secret) in secrets.iter().enumerate() {
        let secret_json = serde_json::to_string_pretty(secret)?;
        crate::encryption::secret_file::write_secret_file(
            &issuer_keys_path.join(format!("key_{}.json", i)),
            &secret_json,
        )
        .await?;
    }

    // --- 7. Generate parallel did:web document ---
    let state_json = serde_json::to_string(&signed_entry.state)?;
    let parallel_doc =
        crate::identity::didwebvh::generate_parallel_did_web(&serde_json::from_str(&state_json)?, &final_did, &scid);

    let did_doc_json = serde_json::to_string_pretty(&parallel_doc)?;
    crate::storage::did_artifacts::write_did_document(&issuer_keys_path, &did_doc_json).await?;

    info!("Generated issuer did:webvh: {}", final_did);

    let key_pair = KeyPair {
        public_key: ed25519_pub_jwk,
        private_key: ed25519_private_jwk,
        key_type: "Ed25519".to_string(),
    };

    Ok((final_did, key_pair, parallel_doc))
}

// ─── did:web fallback identity generation ───────────────────────────────────

/// Generate a `did:web` DID with keys for an issuer.
/// Used as fallback when the `didwebvh` feature is not enabled.
#[cfg(not(feature = "didwebvh"))]
async fn generate_issuer_did(
    vc_issuer: &crate::identity::VCIssuer,
    identity_id: &str,
) -> anyhow::Result<(String, serde_json::Value, serde_json::Value)> {
    use affinidi_tdk_common::secrets_resolver::secrets::Secret;
    use serde_json::json;

    let issuer_did = vc_issuer
        .get_issuer_did()
        .await?;

    let domain = extract_domain_from_did(&issuer_did);
    let safe_domain = domain.replace(':', "%3A");
    let did = format!("did:web:{}:issuers:{}", safe_domain, identity_id);

    info!("[Issuer DID] Generated DID: {}", did);

    let mut ed25519_secret = Secret::generate_ed25519(None, None);
    let mut x25519_secret = Secret::generate_x25519(None, None)?;
    let mut p256_secret = Secret::generate_p256(None, None)?;

    ed25519_secret.id = format!("{}#key-1", did);
    x25519_secret.id = format!("{}#key-2", did);
    p256_secret.id = format!("{}#key-3", did);

    let secrets = vec![ed25519_secret, x25519_secret, p256_secret];

    let mut public_jwks = Vec::new();
    for secret in &secrets {
        if let affinidi_tdk_common::secrets_resolver::secrets::SecretMaterial::JWK(jwk) = &secret.secret_material {
            let mut jwk_value = serde_json::to_value(jwk)?;
            if let Some(obj) = jwk_value.as_object_mut() {
                obj.remove("d");
            }
            public_jwks.push(jwk_value);
        } else {
            return Err(anyhow::anyhow!("Secret is not a JWK"));
        }
    }

    let did_document = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/jws-2020/v1"
        ],
        "id": did,
        "verificationMethod": public_jwks.iter().enumerate().map(|(i, jwk)| {
            json!({
                "id": format!("{}#key-{}", did, i + 1),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": jwk
            })
        }).collect::<Vec<_>>(),
        "authentication": [format!("{}#key-1", did)],
        "assertionMethod": [format!("{}#key-1", did)],
        "keyAgreement": [format!("{}#key-2", did)]
    });

    let secrets_json = serde_json::to_value(&secrets)?;

    Ok((did, secrets_json, did_document))
}

// ─── did:webvh DID log serving ──────────────────────────────────────────────

fn issuer_artifact_dir(
    base: &std::path::Path,
    id: &str,
) -> anyhow::Result<std::path::PathBuf> {
    crate::storage::validate_storage_id(id)?;
    let issuer_dir = base.join(id);
    crate::storage::assert_within_storage_dir(base, &issuer_dir)?;
    Ok(issuer_dir)
}

/// Handler for `GET /issuers/{id}/did.jsonl`.
///
/// Serves the issuer's verifiable DID log for did:webvh resolution.
/// Returns 404 (RFC 9457 problem-details) when the log has not been created yet.
pub async fn serve_issuer_did_jsonl<S: IssuerStore>(
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(_store): Extension<Arc<S>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    use axum::http::header;
    use axum::response::IntoResponse;

    let base = std::path::Path::new(&config.storage_paths.issuers);
    let issuer_dir = match issuer_artifact_dir(base, &id) {
        Ok(dir) => dir,
        Err(e) => {
            warn!(error = %e, issuer_id = %id, "Rejected issuer DID log request");
            let problem = serde_json::json!({
                "type": "https://identity.foundation/didwebvh/v1.0/#problem-details",
                "title": "invalidDid",
                "status": 400,
                "detail": "Invalid issuer id"
            });
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/problem+json")],
                problem.to_string(),
            )
                .into_response();
        }
    };

    match crate::storage::did_artifacts::read_did_log_raw(&issuer_dir).await {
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
                "detail": format!("DID log not found for issuer: {}", id)
            });
            (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "application/problem+json"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                problem.to_string(),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, issuer_id = %id, "Failed to read issuer did.jsonl");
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

// ─── Migration endpoint ─────────────────────────────────────────────────────

/// Response for the issuer did:webvh migration endpoint.
#[derive(Debug, serde::Serialize)]
pub struct MigrateIssuerWebvhResponse {
    pub migrated: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

/// POST /v1/admin/issuers/migrate-to-webvh
///
/// Migrates all issuers that still use `did:web` to `did:webvh`.
/// Each migrated issuer receives a new birth log, SCID, and signed entry.
/// The old `did:web` identifier is preserved via `alsoKnownAs` in the parallel
/// did:web document.
#[cfg(feature = "didwebvh")]
pub async fn migrate_issuers_to_webvh<S: IssuerStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(vc_issuer): Extension<Arc<crate::identity::VCIssuer>>,
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(log_storage): Extension<Option<Arc<dyn crate::storage::DidLogStorage>>>,
) -> Result<Json<MigrateIssuerWebvhResponse>, (StatusCode, String)> {
    let issuers = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let issuer_gateway_did = vc_issuer
        .get_issuer_did()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let domain = extract_domain_from_did(&issuer_gateway_did);
    let storage_path = std::path::Path::new(&config.storage_paths.issuers);

    let mut migrated = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();

    for mut issuer in issuers {
        // Only migrate issuers that still have a did:web DID
        if !issuer
            .did
            .starts_with("did:web:")
        {
            skipped += 1;
            continue;
        }

        match generate_issuer_identity_webvh(&issuer.id, &domain, storage_path, log_storage.clone()).await {
            Ok((new_did, key_pair, did_document)) => {
                info!(
                    issuer_id = %issuer.id,
                    old_did = %issuer.did,
                    new_did = %new_did,
                    "Migrating issuer to did:webvh"
                );
                issuer.did = new_did;
                issuer.key_pair = Some(key_pair);
                issuer.did_document = did_document;
                issuer.updated_at = chrono::Utc::now();

                if let Err(e) = store.update(&issuer).await {
                    errors.push(format!("{}: failed to persist: {}", issuer.id, e));
                } else {
                    migrated += 1;
                }
            }
            Err(e) => {
                errors.push(format!("{}: {}", issuer.id, e));
            }
        }
    }

    info!(migrated = migrated, skipped = skipped, errors = errors.len(), "Issuer did:webvh migration complete");

    Ok(Json(MigrateIssuerWebvhResponse { migrated, skipped, errors }))
}

/// The stored registry `tr_did` names for an issuer of `tenant_id`: the
/// tenant's own, else an appliance-wide one. Records are written over that
/// registry's own connection, never over another tenant's.
async fn issuer_registry(
    manager: &TrustRegistryListenerManager,
    tr_did: &str,
    tenant_id: Option<&str>,
) -> Result<String, TrustRegistryError> {
    manager
        .stored_registry_id_for(tr_did, tenant_id)
        .await?
        .ok_or_else(|| TrustRegistryError::NotFound(format!("no trust registry {tr_did} that this issuer may use")))
}

/// Write each of an issuer's records, in order. A record the registry already
/// holds counts as written, so a registration that stopped part way is
/// completed by the next attempt.
async fn create_issuer_records(
    manager: &TrustRegistryListenerManager,
    tr_did: &str,
    tenant_id: Option<&str>,
    records: &[TrAdminRecordRequest],
) -> Result<(), TrustRegistryError> {
    let registry = issuer_registry(manager, tr_did, tenant_id).await?;
    for record in records {
        match manager
            .create_record(RegistryAddress::Stored(&registry), record)
            .await
        {
            Ok(_) => {}
            Err(e) if e.is_conflict() => {
                info!(
                    trust_registry_did = %tr_did,
                    entity_id = %record.entity_id,
                    record_type = %record.record_type,
                    "The trust registry already holds this issuer record"
                );
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn delete_issuer_records(
    manager: &TrustRegistryListenerManager,
    tr_did: &str,
    tenant_id: Option<&str>,
    records: &[TrAdminRecordRequest],
) -> Result<(), TrustRegistryError> {
    let registry = issuer_registry(manager, tr_did, tenant_id).await?;
    manager
        .delete_records(RegistryAddress::Stored(&registry), records)
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_manager::pat::PatResourceScope;
    use crate::issuers::filesystem::FileSystemIssuerStore;
    use crate::tenancy::PatTenantContext;
    use regex::Regex;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn issuer_actions_require_tenant_and_scope_access() {
        let mut issuer = Issuer::new(
            "issuer-a".into(),
            "Issuer".into(),
            "did:example:issuer".into(),
            serde_json::json!([]),
            serde_json::json!({}),
        );
        issuer.tenant_id = Some("tenant-a".into());
        let context = PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        };
        let scope = PatResourceScope(Arc::new(Regex::new(r"\ATENANT:tenant-a:issuers:issuer-a\z").unwrap()));

        assert!(issuer_allowed(&issuer, &Some(Extension(context.clone())), &Some(Extension(scope.clone()))));
        issuer.tenant_id = Some("tenant-b".into());
        assert!(!issuer_allowed(&issuer, &Some(Extension(context)), &Some(Extension(scope))));
    }

    #[tokio::test]
    async fn an_issuers_records_never_go_to_another_tenants_registry() {
        use crate::trust_registries::TrustRegistryStore;
        use crate::trust_registries::test_builds;
        use crate::trust_registries::types::{TrustRegistry, TrustRegistryConnectionStatus};

        let dir = TempDir::new().unwrap();
        let store = Arc::new(
            crate::trust_registries::FileSystemTrustRegistryStore::new(dir.path().join("records"))
                .await
                .unwrap(),
        );
        let mut registry = TrustRegistry::from_setup(
            "Registry".into(),
            String::new(),
            crate::trust_registries::transport::RegistrySetup::AdminDid {
                registry_did: "did:example:issuer-tenant-registry".into(),
                mediator_did: "did:example:mediator".into(),
            },
            crate::trust_registries::did_manager::DidMethod::Peer,
        );
        registry.tenant_id = Some("tenant-b".into());
        registry.our_did = Some(format!("did:example:gateway-{}", registry.id));
        registry.connection_status = TrustRegistryConnectionStatus::Connected;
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
        test_builds::install(&registry.id, vec![test_builds::Outcome::Connect]);
        test_builds::script_replies(
            &registry.id,
            vec![(
                crate::trust_registries::transport::TRUST_TASK_ENVELOPE,
                serde_json::json!({
                    "type": "https://trusttasks.org/spec/registry/record/put/0.3#response",
                    "payload": { "ok": true },
                }),
            )],
        );
        let records = vec![TrAdminRecordRequest {
            authority_id: "did:example:authority".into(),
            entity_id: "did:example:issuer".into(),
            action: "is".into(),
            resource: "issuer".into(),
            record_type: "recognition".into(),
            authorized: true,
            recognized: true,
            context: None,
        }];

        let refused =
            create_issuer_records(&manager, "did:example:issuer-tenant-registry", Some("tenant-a"), &records).await;
        assert!(matches!(refused, Err(TrustRegistryError::NotFound(_))), "{refused:?}");
        assert!(test_builds::sent(&registry.id).is_empty(), "nothing is sent to another tenant's registry");

        create_issuer_records(&manager, "did:example:issuer-tenant-registry", Some("tenant-b"), &records)
            .await
            .expect("the issuer's own tenant's registry takes the record");
        let sent = test_builds::sent(&registry.id);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].body["type"], "https://trusttasks.org/spec/registry/record/put/0.3");
    }

    #[tokio::test]
    async fn a_registration_that_stopped_part_way_is_completed_by_the_next_attempt() {
        use crate::trust_registries::TrustRegistryStore;
        use crate::trust_registries::test_builds;
        use crate::trust_registries::transport::{PUT_ALREADY_EXISTS, RegistrySetup, TRUST_TASK_ENVELOPE};
        use crate::trust_registries::types::{TrustRegistry, TrustRegistryConnectionStatus};

        let dir = TempDir::new().unwrap();
        let store = Arc::new(
            crate::trust_registries::FileSystemTrustRegistryStore::new(dir.path().join("records"))
                .await
                .unwrap(),
        );
        let mut registry = TrustRegistry::from_setup(
            "Registry".into(),
            String::new(),
            RegistrySetup::AdminDid {
                registry_did: "did:example:partly-registered".into(),
                mediator_did: "did:example:mediator".into(),
            },
            crate::trust_registries::did_manager::DidMethod::Peer,
        );
        registry.our_did = Some(format!("did:example:gateway-{}", registry.id));
        registry.connection_status = TrustRegistryConnectionStatus::Connected;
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
        test_builds::install(&registry.id, vec![test_builds::Outcome::Connect]);
        test_builds::script_replies(
            &registry.id,
            vec![
                (
                    TRUST_TASK_ENVELOPE,
                    serde_json::json!({
                        "id": "urn:uuid:00000000-0000-4000-8000-000000000010",
                        "type": "https://trusttasks.org/spec/trust-task-error/0.6",
                        "payload": { "code": PUT_ALREADY_EXISTS, "message": "record exists", "retryable": false },
                    }),
                ),
                (
                    TRUST_TASK_ENVELOPE,
                    serde_json::json!({
                        "type": "https://trusttasks.org/spec/registry/record/put/0.3#response",
                        "payload": { "ok": true },
                    }),
                ),
            ],
        );
        let record = |action: &str, record_type: &str| TrAdminRecordRequest {
            authority_id: "did:example:authority".into(),
            entity_id: "did:example:issuer".into(),
            action: action.into(),
            resource: "issuer".into(),
            record_type: record_type.into(),
            authorized: true,
            recognized: true,
            context: None,
        };
        let records = vec![record("is", "recognition"), record("register", "authorization")];

        create_issuer_records(&manager, "did:example:partly-registered", None, &records)
            .await
            .expect("a record the registry already holds counts as written");

        let sent = test_builds::sent(&registry.id);
        assert_eq!(sent.len(), 2, "the record written last time is skipped, not the rest");
        assert_eq!(sent[1].body["payload"]["record"]["action"], "register");
    }

    #[tokio::test]
    async fn a_registration_refused_for_another_reason_stops_at_that_record() {
        use crate::trust_registries::TrustRegistryStore;
        use crate::trust_registries::test_builds;
        use crate::trust_registries::transport::{RegistrySetup, TRUST_TASK_ENVELOPE};
        use crate::trust_registries::types::{TrustRegistry, TrustRegistryConnectionStatus};

        let dir = TempDir::new().unwrap();
        let store = Arc::new(
            crate::trust_registries::FileSystemTrustRegistryStore::new(dir.path().join("records"))
                .await
                .unwrap(),
        );
        let mut registry = TrustRegistry::from_setup(
            "Registry".into(),
            String::new(),
            RegistrySetup::AdminDid {
                registry_did: "did:example:refusing-registry".into(),
                mediator_did: "did:example:mediator".into(),
            },
            crate::trust_registries::did_manager::DidMethod::Peer,
        );
        registry.our_did = Some(format!("did:example:gateway-{}", registry.id));
        registry.connection_status = TrustRegistryConnectionStatus::Connected;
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
        test_builds::install(&registry.id, vec![test_builds::Outcome::Connect]);
        test_builds::script_replies(
            &registry.id,
            vec![(
                TRUST_TASK_ENVELOPE,
                serde_json::json!({
                    "id": "urn:uuid:00000000-0000-4000-8000-000000000011",
                    "type": "https://trusttasks.org/spec/trust-task-error/0.6",
                    "payload": { "code": "permissionDenied", "message": "not an admin DID", "retryable": false },
                }),
            )],
        );
        let record = TrAdminRecordRequest {
            authority_id: "did:example:authority".into(),
            entity_id: "did:example:issuer".into(),
            action: "is".into(),
            resource: "issuer".into(),
            record_type: "recognition".into(),
            authorized: true,
            recognized: true,
            context: None,
        };

        let refused =
            create_issuer_records(&manager, "did:example:refusing-registry", None, &[record.clone(), record]).await;

        assert!(matches!(&refused, Err(e) if e.is_permission_denied()), "{refused:?}");
        assert_eq!(test_builds::sent(&registry.id).len(), 1, "nothing is written after a refusal");
    }

    async fn test_store() -> (FileSystemIssuerStore, TempDir) {
        let dir = TempDir::new().unwrap();
        let store = FileSystemIssuerStore::new(dir.path().to_path_buf())
            .await
            .unwrap();
        (store, dir)
    }

    #[tokio::test]
    async fn test_list_empty() {
        let (store, _dir) = test_store().await;
        let issuers = store
            .list_all()
            .await
            .unwrap();
        assert!(issuers.is_empty());
    }

    #[tokio::test]
    async fn test_create_and_get() {
        let (store, _dir) = test_store().await;
        let issuer = Issuer::new(
            "test-1".to_string(),
            "Engineering".to_string(),
            "did:web:example.com:issuers:test-1".to_string(),
            serde_json::json!([]),
            serde_json::json!({"id": "did:web:example.com:issuers:test-1"}),
        );
        store
            .create(&issuer)
            .await
            .unwrap();

        let fetched = store
            .get(&issuer.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.name, "Engineering");
        assert_eq!(fetched.did, "did:web:example.com:issuers:test-1");
    }

    #[tokio::test]
    async fn test_create_list_delete() {
        let (store, _dir) = test_store().await;
        let issuer = Issuer::new(
            "test-2".to_string(),
            "Marketing".to_string(),
            "did:web:example.com:issuers:test-2".to_string(),
            serde_json::json!([]),
            serde_json::json!({}),
        );
        store
            .create(&issuer)
            .await
            .unwrap();

        let all = store
            .list_all()
            .await
            .unwrap();
        assert_eq!(all.len(), 1);

        store
            .delete(&issuer.id)
            .await
            .unwrap();

        let all = store
            .list_all()
            .await
            .unwrap();
        assert!(all.is_empty());
    }

    #[tokio::test]
    async fn test_update() {
        let (store, _dir) = test_store().await;
        let mut issuer = Issuer::new(
            "test-3".to_string(),
            "Old Name".to_string(),
            "did:web:example.com:issuers:test-3".to_string(),
            serde_json::json!([]),
            serde_json::json!({}),
        );
        store
            .create(&issuer)
            .await
            .unwrap();

        let original_did = issuer.did.clone();
        let original_updated_at = issuer.updated_at;

        issuer.name = "New Name".to_string();
        issuer.updated_at = chrono::Utc::now();
        store
            .update(&issuer)
            .await
            .unwrap();

        let fetched = store
            .get(&issuer.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.name, "New Name");
        assert_eq!(fetched.did, original_did, "DID should not change on update");
        assert!(fetched.updated_at >= original_updated_at);
    }

    #[tokio::test]
    async fn test_get_nonexistent() {
        let (store, _dir) = test_store().await;
        let result = store
            .get("nonexistent-id")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_issuer_response_excludes_secrets() {
        let issuer = Issuer::new(
            "test-4".to_string(),
            "Test".to_string(),
            "did:web:test".to_string(),
            serde_json::json!(["private_key_data"]),
            serde_json::json!({"id": "did:web:test"}),
        );
        let response = IssuerResponse::from(issuer);
        let json = serde_json::to_value(&response).unwrap();
        assert!(json.get("secrets").is_none());
        assert!(
            json.get("did_document")
                .is_none()
        );
        assert!(json.get("did").is_some());
        assert!(json.get("name").is_some());
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn test_generate_issuer_identity_webvh() {
        let dir = TempDir::new().unwrap();
        let issuer_id = "test-issuer-webvh";
        let domain = "gateway.example.com";

        let (did, key_pair, did_document) = super::generate_issuer_identity_webvh(issuer_id, domain, dir.path(), None)
            .await
            .expect("generate_issuer_identity_webvh should succeed");

        // DID must be did:webvh format
        assert!(did.starts_with("did:webvh:"), "DID should start with did:webvh:, got: {}", did);
        assert!(did.contains(":issuers:"), "DID should contain :issuers: path segment, got: {}", did);
        assert!(did.ends_with(issuer_id), "DID should end with issuer id, got: {}", did);

        // Key pair must be Ed25519 with both public and private keys
        assert_eq!(key_pair.key_type, "Ed25519");
        assert!(
            key_pair
                .public_key
                .get("d")
                .is_none(),
            "Public key must not contain 'd' field"
        );
        assert!(
            key_pair
                .private_key
                .get("d")
                .is_some(),
            "Private key must contain 'd' field"
        );

        // Parallel did:web document must exist
        assert!(
            did_document
                .get("id")
                .is_some(),
            "DID document must have an id"
        );

        // Birth log must be persisted
        let log_path = dir
            .path()
            .join(issuer_id)
            .join("did.jsonl");
        assert!(log_path.exists(), "did.jsonl birth log must be written to disk");
        let log_content = tokio::fs::read_to_string(&log_path)
            .await
            .unwrap();
        assert!(!log_content.is_empty(), "did.jsonl must not be empty");

        // Parallel did.json must be persisted
        let doc_path = dir
            .path()
            .join(issuer_id)
            .join("did.json");
        assert!(doc_path.exists(), "did.json must be written to disk");

        // Key files must be persisted
        for i in 0..3 {
            let key_path = dir
                .path()
                .join(issuer_id)
                .join(format!("key_{}.json", i));
            assert!(key_path.exists(), "key_{}.json must be written to disk", i);
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn test_generate_issuer_identity_webvh_supports_localhost_port() {
        let dir = TempDir::new().unwrap();
        let issuer_id = "test-issuer-localhost-webvh";

        let (did, _, _) = super::generate_issuer_identity_webvh(issuer_id, "localhost:8443", dir.path(), None)
            .await
            .expect("generate_issuer_identity_webvh should accept localhost domains with ports");

        assert!(did.starts_with("did:webvh:"), "DID should start with did:webvh:, got: {}", did);
        assert!(did.contains(":localhost%3A8443:"), "DID should encode the localhost port, got: {}", did);
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn test_issuer_new_webvh() {
        let key_pair = crate::identity::didwebvh::types::KeyPair {
            public_key: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "test"}),
            private_key: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "test", "d": "secret"}),
            key_type: "Ed25519".to_string(),
        };

        let issuer = Issuer::new_webvh(
            "webvh-1".to_string(),
            "WebVH Issuer".to_string(),
            "did:webvh:zScid:example.com:issuers:webvh-1".to_string(),
            key_pair,
            serde_json::json!({"id": "did:web:example.com:issuers:webvh-1"}),
        );

        assert!(
            issuer
                .did
                .starts_with("did:webvh:")
        );
        assert!(issuer.key_pair.is_some());
        assert_eq!(issuer.secrets, serde_json::json!([]));
    }

    #[test]
    fn issuer_artifact_dir_rejects_traversal_and_stays_within_base() {
        let base = TempDir::new().unwrap();
        for id in ["../../etc", "../did.jsonl", "..", ".", "", "/etc/passwd", "a/b", "./x"] {
            assert!(issuer_artifact_dir(base.path(), id).is_err(), "{id:?} must be rejected");
        }

        let id = "123e4567-e89b-12d3-a456-426614174000";
        assert_eq!(issuer_artifact_dir(base.path(), id).unwrap(), base.path().join(id));

        let still_encoded = issuer_artifact_dir(base.path(), "..%2F..%2Fetc").unwrap();
        assert_eq!(still_encoded.parent(), Some(base.path()));
    }

    async fn stored_issuer(tenant_id: Option<&str>) -> (Arc<FileSystemIssuerStore>, Issuer, TempDir) {
        let (store, dir) = test_store().await;
        let mut issuer = Issuer::new(
            "issuer-a".into(),
            "Operator issuer".into(),
            "did:example:issuer".into(),
            serde_json::json!([]),
            serde_json::json!({}),
        );
        issuer.tenant_id = tenant_id.map(str::to_string);
        store
            .create(&issuer)
            .await
            .unwrap();
        (Arc::new(store), issuer, dir)
    }

    fn tenant_a() -> Option<Extension<PatTenantContext>> {
        Some(Extension(PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        }))
    }

    fn rename() -> Json<UpdateIssuerRequest> {
        Json(UpdateIssuerRequest {
            name: "Tenant issuer".into(),
            description: None,
            signing: None,
        })
    }

    #[tokio::test]
    async fn a_tenant_token_cannot_update_or_delete_an_appliance_wide_issuer() {
        let (store, issuer, _dir) = stored_issuer(None).await;

        let Json(read) = get_issuer(Extension(store.clone()), Path(issuer.id.clone()), tenant_a(), None)
            .await
            .unwrap();
        assert_eq!(read.name, "Operator issuer");

        let update = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(None),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            rename(),
        )
        .await;
        assert_eq!(
            update
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );

        let delete = delete_issuer(
            Extension(store.clone()),
            Extension(None),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
        )
        .await;
        assert_eq!(
            delete
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );

        let retry = retry_issuer_tr_registration(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
        )
        .await;
        assert_eq!(
            retry
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );

        let after = store
            .get(&issuer.id)
            .await
            .unwrap()
            .expect("appliance-wide issuer must survive");
        assert_eq!(after.name, "Operator issuer");
        assert_eq!(after.updated_at, issuer.updated_at);
    }

    #[tokio::test]
    async fn another_tenants_issuer_is_not_found_on_update_delete_or_retry() {
        let (store, issuer, _dir) = stored_issuer(Some("tenant-b")).await;

        let update = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(None),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            rename(),
        )
        .await;
        assert_eq!(
            update
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );

        let delete = delete_issuer(
            Extension(store.clone()),
            Extension(None),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
        )
        .await;
        assert_eq!(
            delete
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );

        let retry = retry_issuer_tr_registration(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
        )
        .await;
        assert_eq!(
            retry
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );

        let after = store
            .get(&issuer.id)
            .await
            .unwrap()
            .expect("another tenant's issuer must survive");
        assert_eq!(after.name, "Operator issuer");
        assert_eq!(after.updated_at, issuer.updated_at);
    }

    #[tokio::test]
    async fn a_tenant_token_can_update_and_delete_its_own_issuer() {
        let (store, issuer, _dir) = stored_issuer(Some("tenant-a")).await;

        let Json(updated) = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(None),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            rename(),
        )
        .await
        .unwrap();
        assert_eq!(updated.name, "Tenant issuer");

        let status = delete_issuer(
            Extension(store.clone()),
            Extension(None),
            Path(issuer.id.clone()),
            tenant_a(),
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(
            store
                .get(&issuer.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    fn agent_signing(connection: &str) -> crate::config::agent_surface::SurfaceSigningConfig {
        crate::config::agent_surface::SurfaceSigningConfig {
            backend: Some(crate::config::agent_surface::SigningBackendKind::Vta),
            connection_id: Some(connection.to_string()),
            context_id: Some("ctx-a".to_string()),
            key_id: Some("key-a".to_string()),
        }
    }

    async fn connection_store_with(connections: &[(&str, Option<&str>)]) -> (VtaConnectionStoreExt, TempDir) {
        let dir = TempDir::new().unwrap();
        let store = crate::vta::connections::FileSystemVtaConnectionStore::new(dir.path().to_path_buf())
            .await
            .unwrap();
        let now = chrono::Utc::now();
        for (id, tenant) in connections {
            crate::vta::connections::VtaConnectionStorage::create(
                &store,
                crate::vta::connections::VtaConnection {
                    id: id.to_string(),
                    tenant_id: tenant.map(str::to_string),
                    name: "Agent".to_string(),
                    description: None,
                    enabled: true,
                    transport: crate::vta::connections::VtaConnectionTransport::Https,
                    endpoint: "https://vta.example".to_string(),
                    vta_did: "did:webvh:vta.example".to_string(),
                    default_context_id: Some("ctx-a".to_string()),
                    control_key_ref: None,
                    control_did: None,
                    control_key_state: Default::default(),
                    status: crate::vta::connections::VtaConnectionStatus::Unpaired,
                    keys: Default::default(),
                    pairing: Default::default(),
                    created_at: now,
                    updated_at: now,
                    retired_at: None,
                },
            )
            .await
            .unwrap();
        }
        (Some(Arc::new(store) as Arc<dyn crate::vta::connections::VtaConnectionStorage>), dir)
    }

    fn with_signing(signing: crate::config::agent_surface::SurfaceSigningConfig) -> Json<UpdateIssuerRequest> {
        Json(UpdateIssuerRequest {
            name: "Operator issuer".into(),
            description: None,
            signing: Some(signing),
        })
    }

    /// The surfaces that follow a signing issuer would move to the gateway-wide
    /// signer, so deleting it needs `key_management.edit`; an issuer that signs
    /// nothing deletes as before.
    #[tokio::test]
    async fn deleting_a_signing_issuer_needs_key_management_edit() {
        let (store, mut issuer, _dir) = stored_issuer(None).await;
        issuer.signing = Some(agent_signing("agent-1"));
        store
            .update(&issuer)
            .await
            .unwrap();
        let power_user = || {
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::PowerUser,
            )
        };

        let refused = delete_issuer(
            Extension(store.clone()),
            Extension(None),
            Path(issuer.id.clone()),
            None,
            None,
            power_user().await,
        )
        .await;
        issuer.signing = None;
        store
            .update(&issuer)
            .await
            .unwrap();
        let deleted = delete_issuer(
            Extension(store.clone()),
            Extension(None),
            Path(issuer.id.clone()),
            None,
            None,
            power_user().await,
        )
        .await;

        assert_eq!(
            refused
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(deleted, Ok(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn an_issuer_takes_a_trust_agent_to_sign_for_its_surfaces_and_gives_it_back() {
        let (store, issuer, _dir) = stored_issuer(None).await;
        let (connections, _connections_dir) = connection_store_with(&[("agent-1", None)]).await;

        let Json(updated) = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(connections.clone()),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            None,
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            with_signing(agent_signing("agent-1")),
        )
        .await
        .unwrap();
        assert_eq!(
            updated
                .signing
                .as_ref()
                .and_then(|s| s.connection_id.as_deref()),
            Some("agent-1")
        );
        let Json(read) = get_issuer(Extension(store.clone()), Path(issuer.id.clone()), None, None)
            .await
            .unwrap();
        assert_eq!(read.signing, updated.signing, "the choice is stored, not just echoed");

        let Json(cleared) = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(connections),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            None,
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            with_signing(Default::default()),
        )
        .await
        .unwrap();
        assert_eq!(cleared.signing, None, "an empty block hands the issuer back to the appliance default");
    }

    async fn update_as(
        role: crate::auth::types::UserRole,
        store: &Arc<FileSystemIssuerStore>,
        connections: VtaConnectionStoreExt,
        issuer_id: &str,
        request: Json<UpdateIssuerRequest>,
    ) -> Result<Json<IssuerResponse>, (StatusCode, String)> {
        update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(connections),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer_id.to_string()),
            None,
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(role).await,
            request,
        )
        .await
    }

    #[tokio::test]
    async fn a_power_user_cannot_change_an_issuers_signing() {
        let (store, issuer, _dir) = stored_issuer(None).await;
        let (connections, _connections_dir) = connection_store_with(&[("agent-1", None)]).await;

        let (refused, records) = crate::audit::producer::capture(crate::audit::context::in_management_request(
            crate::audit::events::Actor::user("editor"),
            update_as(
                crate::auth::types::UserRole::PowerUser,
                &store,
                connections,
                &issuer.id,
                with_signing(agent_signing("agent-1")),
            ),
        ))
        .await;

        assert_eq!(
            refused
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(records.len(), 1, "{records:?}");
        let recorded = serde_json::to_value(&records[0].event).unwrap();
        assert_eq!(recorded["signing_change_refused"]["owner"], "issuer");
        assert_eq!(recorded["signing_change_refused"]["owner_id"], issuer.id.as_str());
        assert_eq!(recorded["signing_change_refused"]["actor"]["id"], "editor");
        let Json(read) = get_issuer(Extension(store), Path(issuer.id), None, None)
            .await
            .unwrap();
        assert_eq!(read.signing, None, "a refused write stores nothing");
    }

    #[tokio::test]
    async fn a_power_user_can_save_an_issuer_sending_its_signing_back_unchanged() {
        let (store, issuer, _dir) = stored_issuer(None).await;
        let (connections, _connections_dir) = connection_store_with(&[("agent-1", None)]).await;
        let _ = update_as(
            crate::auth::types::UserRole::Administrator,
            &store,
            connections.clone(),
            &issuer.id,
            with_signing(agent_signing("agent-1")),
        )
        .await
        .unwrap();

        let (renamed, records) = crate::audit::producer::capture(crate::audit::context::in_management_request(
            crate::audit::events::Actor::user("editor"),
            update_as(
                crate::auth::types::UserRole::PowerUser,
                &store,
                connections,
                &issuer.id,
                Json(UpdateIssuerRequest {
                    name: "Renamed".into(),
                    description: None,
                    signing: Some(agent_signing("agent-1")),
                }),
            ),
        ))
        .await;
        let Json(renamed) = renamed.unwrap();
        assert!(
            records.iter().all(
                |record| crate::delegation_vault::audit::action_category(&record.event) != "signing_change_refused"
            ),
            "{records:?}"
        );

        assert_eq!(renamed.name, "Renamed");
        assert_eq!(renamed.signing, Some(agent_signing("agent-1")));
    }

    #[tokio::test]
    async fn an_update_that_names_no_signing_leaves_the_issuers_signing_alone() {
        let (store, issuer, _dir) = stored_issuer(None).await;
        let (connections, _connections_dir) = connection_store_with(&[("agent-1", None)]).await;
        let _ = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(connections.clone()),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            None,
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            with_signing(agent_signing("agent-1")),
        )
        .await
        .unwrap();

        let Json(renamed) = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(connections),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            None,
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            Json(UpdateIssuerRequest {
                name: "Renamed".into(),
                description: None,
                signing: None,
            }),
        )
        .await
        .unwrap();

        assert_eq!(renamed.name, "Renamed");
        assert!(renamed.signing.is_some());
    }

    #[tokio::test]
    async fn a_signing_block_that_cannot_sign_a_token_is_refused() {
        let (store, issuer, _dir) = stored_issuer(None).await;
        let (connections, _connections_dir) = connection_store_with(&[]).await;
        let keyless = crate::config::agent_surface::SurfaceSigningConfig {
            backend: Some(crate::config::agent_surface::SigningBackendKind::Vta),
            connection_id: Some("vta-a".into()),
            context_id: Some("ctx-a".into()),
            key_id: None,
        };

        let refused = update_issuer(
            Extension(store.clone()),
            Extension(None),
            Extension(None),
            Extension(connections),
            Extension(Arc::new(crate::config::vta::VtaConfig::default())),
            Path(issuer.id.clone()),
            None,
            None,
            crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                crate::auth::types::UserRole::Administrator,
            )
            .await,
            with_signing(keyless),
        )
        .await;

        assert_eq!(
            refused
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::BAD_REQUEST)
        );
        let Json(read) = get_issuer(Extension(store), Path(issuer.id), None, None)
            .await
            .unwrap();
        assert_eq!(read.signing, None, "a refused write stores nothing");
    }

    #[tokio::test]
    async fn an_issuer_cannot_sign_through_another_tenants_trust_agent() {
        let (store, issuer, _dir) = stored_issuer(Some("tenant-a")).await;
        let (connections, _connections_dir) =
            connection_store_with(&[("theirs", Some("tenant-b")), ("ours", Some("tenant-a")), ("shared", None)]).await;
        let try_with = |id: &'static str| {
            let store = store.clone();
            let connections = connections.clone();
            let issuer_id = issuer.id.clone();
            async move {
                update_issuer(
                    Extension(store),
                    Extension(None),
                    Extension(None),
                    Extension(connections),
                    Extension(Arc::new(crate::config::vta::VtaConfig::default())),
                    Path(issuer_id),
                    tenant_a(),
                    None,
                    crate::identity::handlers::signing_choice::SigningEditor::signed_in_as(
                        crate::auth::types::UserRole::Administrator,
                    )
                    .await,
                    with_signing(agent_signing(id)),
                )
                .await
            }
        };

        let refused = try_with("theirs").await.err();
        assert_eq!(
            refused
                .as_ref()
                .map(|(status, _)| *status),
            Some(StatusCode::BAD_REQUEST)
        );
        assert!(
            refused
                .unwrap()
                .1
                .contains("does not reference a trust agent connection")
        );
        assert!(
            try_with("missing")
                .await
                .is_err(),
            "a connection that does not exist reads the same as another tenant's"
        );
        assert!(try_with("ours").await.is_ok());
        let shared = try_with("shared").await.err();
        assert_eq!(
            shared
                .as_ref()
                .map(|(status, _)| *status),
            Some(StatusCode::BAD_REQUEST),
            "a tenant cannot name a context of an appliance-wide connection"
        );
        assert!(
            shared
                .unwrap()
                .1
                .contains("creates that tenant's contexts itself")
        );
    }
}
