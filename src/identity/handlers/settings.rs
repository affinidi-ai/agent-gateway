use axum::{
    Extension, Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{error, info, warn};

use crate::auth::storage::PasskeyStorage;
use crate::identity::state::IdentityApiState;
use crate::rbac::{Feature, RbacConfig};
use crate::storage::settings_store::{DashboardSettings, SettingsResponse};

/// Application error type for settings handlers
#[derive(Debug)]
pub enum AppError {
    BadRequest(String),
    Forbidden(String),
    InternalError(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message, details) = match &self {
            AppError::BadRequest(msg) => {
                warn!("API Bad Request: {}", msg);
                (StatusCode::BAD_REQUEST, "Bad Request", Some(msg.clone()))
            }
            AppError::Forbidden(msg) => {
                warn!("API Forbidden: {}", msg);
                (StatusCode::FORBIDDEN, "Forbidden", Some(msg.clone()))
            }
            AppError::InternalError(msg) => {
                error!("API Internal Error: {}", msg);
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error", Some(msg.clone()))
            }
        };

        let body = Json(ErrorResponse {
            error: message.to_string(),
            details,
        });

        (status, body).into_response()
    }
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<String>,
}

/// Get current settings
pub async fn get_settings(State(state): State<IdentityApiState>) -> Result<Json<SettingsResponse>, AppError> {
    let mut settings = state.settings_store.get();

    settings
        .feature_flags
        .insert("terms".to_string(), state.network_config.terms);

    Ok(Json(settings.into()))
}

/// One selectable audit event, as the dashboard lists it.
#[derive(Debug, Serialize)]
pub struct AuditEventCatalogEntry {
    /// Name stored in `audit_events` and sent to the settings and integrations APIs.
    pub event: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub group: crate::audit::catalog::AuditEventGroup,
    pub group_label: &'static str,
}

/// The audit events a sink can select, in catalog order, grouped as the
/// dashboard shows them. The same names are valid for the VP Audit Log
/// (`audit_events` in settings) and for Governance Audit integrations.
pub async fn get_audit_event_catalog() -> Json<Vec<AuditEventCatalogEntry>> {
    Json(
        crate::audit::catalog::AUDIT_EVENTS
            .iter()
            .map(|spec| AuditEventCatalogEntry {
                event: spec.category,
                label: spec.name,
                description: spec.description,
                group: spec.group,
                group_label: spec.group.label(),
            })
            .collect(),
    )
}

/// Helper to check if the calling user has the required RBAC permission.
/// Returns `Ok(())` if the user is authorised, or an `AppError` otherwise.
async fn require_settings_edit(
    user_id: &str,
    storage: &PasskeyStorage,
    rbac_config: &RbacConfig,
) -> Result<(), AppError> {
    require_permission(user_id, storage, rbac_config, &Feature::SettingsEdit, None).await
}

/// Whether the calling user's role holds `feature` and, for a request made with an access token,
/// the token's scopes include it.
async fn require_permission(
    user_id: &str,
    storage: &PasskeyStorage,
    rbac_config: &RbacConfig,
    feature: &Feature,
    pat: Option<&crate::auth_manager::pat::PatContext>,
) -> Result<(), AppError> {
    let user = storage
        .load_user_by_id(user_id)
        .await
        .map_err(|e| AppError::InternalError(format!("Failed to load user for RBAC check: {}", e)))?
        .ok_or_else(|| AppError::BadRequest("User not found".to_string()))?;

    if !rbac_config.has_permission(&user.role, feature)
        || !crate::auth_manager::middleware::pat_scope_allows(pat, feature)
    {
        warn!(
            user_id = %user_id,
            feature = %feature.as_str(),
            "System settings modification rejected — insufficient permissions"
        );
        return Err(AppError::Forbidden("Insufficient permissions".to_string()));
    }
    Ok(())
}

/// Records a refused change of the gateway-wide signing choice.
fn signing_change_refused(error: &AppError) {
    if matches!(error, AppError::Forbidden(_)) {
        crate::audit::trust_agent_changes::signing_change_refused(
            crate::audit::events::SigningOwnerKind::GatewayDefault,
            None,
        );
    }
}

/// The gateway-wide signing choice is checked like a surface's or an issuer's, and may only
/// sign through a trust agent connection that belongs to the whole appliance.
async fn validate_default_signing(
    state: &IdentityApiState,
    signing: &crate::config::agent_surface::SurfaceSigningConfig,
) -> Result<(), AppError> {
    use super::signing_choice::{SigningChoiceError, SigningOwner, validate_signing_choice};

    validate_signing_choice(
        signing,
        SigningOwner::Appliance,
        state
            .vta_connection_store
            .as_deref(),
        &state.bootstrap_config.vta,
    )
    .await
    .map_err(|error| match error {
        SigningChoiceError::Invalid(message) => {
            AppError::BadRequest(format!("default_signing is not valid: {message}"))
        }
        SigningChoiceError::Store(message) => AppError::InternalError(message),
    })
}

/// Update settings request
#[derive(Debug, Deserialize)]
pub struct UpdateSettingsRequest {
    pub badge_threshold_minutes: Option<u64>,
    pub metrics_retention_minutes: Option<u64>,
    pub task_activity_window_seconds: Option<u64>,
    pub connections_window_minutes: Option<u64>,
    pub latency_window_minutes: Option<u64>,
    pub onboarding_channel_ttl_seconds: Option<u64>,
    pub refresh_interval_seconds: Option<u64>,
    pub log_timestamp_format: Option<String>,
    pub bucket_seconds: Option<u64>,
    pub feature_flags: Option<HashMap<String, bool>>,
    /// Appliance-wide signing backend. An **empty** object clears it, returning
    /// the appliance to whatever `[vta]` resolves, so the UI can offer "back to
    /// default" without a second endpoint. Omitting the field leaves it alone.
    pub default_signing: Option<crate::config::agent_surface::SurfaceSigningConfig>,
    pub prometheus_auth_enabled: Option<bool>,
    pub prometheus_auth_username: Option<String>,
    /// Plaintext password — hashed with bcrypt before storing.
    pub prometheus_auth_password: Option<String>,
    pub audit_enabled: Option<bool>,
    pub audit_events: Option<Vec<String>>,
    /// Id that fills `${APPLIANCE_ID}`; empty leaves the variable unfilled.
    pub appliance_id: Option<String>,
}

/// The fewest characters a Prometheus scrape password may have.
const MIN_PROMETHEUS_PASSWORD_CHARS: usize = 12;

/// Refuses an empty Prometheus scrape password, or one shorter than
/// [`MIN_PROMETHEUS_PASSWORD_CHARS`].
fn check_prometheus_password(password: &str) -> Result<(), AppError> {
    if password.is_empty() {
        return Err(AppError::BadRequest("Prometheus auth password cannot be empty".to_string()));
    }
    if password.chars().count() < MIN_PROMETHEUS_PASSWORD_CHARS {
        return Err(AppError::BadRequest(format!(
            "Prometheus auth password must be at least {MIN_PROMETHEUS_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

/// The settings that decide who can read metrics, what the audit records, or how surfaces sign,
/// that differ between `before` and `after`. A settings save logs their names with its actor.
fn security_setting_changes(
    before: &DashboardSettings,
    after: &DashboardSettings,
) -> Vec<&'static str> {
    [
        ("prometheus_auth_enabled", before.prometheus_auth_enabled != after.prometheus_auth_enabled),
        ("prometheus_auth_username", before.prometheus_auth_username != after.prometheus_auth_username),
        ("prometheus_auth_password", before.prometheus_auth_password_hash != after.prometheus_auth_password_hash),
        ("audit_enabled", before.audit_enabled != after.audit_enabled),
        ("audit_events", before.audit_events != after.audit_events),
        ("appliance_id", before.appliance_id != after.appliance_id),
        (
            "default_signing",
            super::signing_choice::signing_changed(
                before
                    .default_signing
                    .as_ref(),
                after.default_signing.as_ref(),
            ),
        ),
    ]
    .into_iter()
    .filter_map(|(name, changed)| changed.then_some(name))
    .collect()
}

/// Update settings
pub async fn update_settings(
    Extension(user_id): Extension<String>,
    Extension(passkey_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    State(state): State<IdentityApiState>,
    pat: Option<Extension<crate::auth_manager::pat::PatContext>>,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Json<SettingsResponse>, AppError> {
    // RBAC: require settings.edit permission
    require_settings_edit(&user_id, &passkey_storage, &rbac_config).await?;

    // Get current settings
    let mut settings = state.settings_store.get();
    let before = settings.clone();

    // Update provided fields
    if let Some(threshold) = req.badge_threshold_minutes {
        settings.badge_threshold_minutes = threshold;
    }
    if let Some(retention) = req.metrics_retention_minutes {
        settings.metrics_retention_minutes = retention;
    }
    if let Some(window) = req.task_activity_window_seconds {
        settings.task_activity_window_seconds = window;
    }
    if let Some(window) = req.connections_window_minutes {
        settings.connections_window_minutes = window;
    }
    if let Some(window) = req.latency_window_minutes {
        settings.latency_window_minutes = window;
    }
    if let Some(ttl) = req.onboarding_channel_ttl_seconds {
        settings.onboarding_channel_ttl_seconds = ttl;
    }
    if let Some(refresh) = req.refresh_interval_seconds {
        settings.refresh_interval_seconds = refresh;
    }
    if let Some(format) = req.log_timestamp_format {
        settings.log_timestamp_format = format;
    }
    if let Some(bucket) = req.bucket_seconds {
        settings.bucket_seconds = bucket;
    }
    if let Some(flags) = req.feature_flags {
        settings.feature_flags = flags;
    }
    if let Some(signing) = req.default_signing {
        // An empty block means "no appliance override", which is how the UI
        // returns to the `[vta]`-resolved default.
        let signing = (!signing.is_empty()).then_some(signing);
        if super::signing_choice::signing_changed(
            settings
                .default_signing
                .as_ref(),
            signing.as_ref(),
        ) {
            require_permission(
                &user_id,
                &passkey_storage,
                &rbac_config,
                &Feature::KeyManagementEdit,
                pat.as_ref()
                    .map(|Extension(pat)| pat),
            )
            .await
            .inspect_err(signing_change_refused)?;
        }
        if let Some(signing) = &signing {
            validate_default_signing(&state, signing).await?;
        }
        settings.default_signing = signing;
    }
    if let Some(enabled) = req.prometheus_auth_enabled {
        if enabled
            && settings
                .prometheus_auth_password_hash
                .is_empty()
            && req
                .prometheus_auth_password
                .is_none()
        {
            return Err(AppError::BadRequest(
                "Password is required when enabling Prometheus authentication for the first time".to_string(),
            ));
        }
        if enabled {
            if let Some(ref username) = req.prometheus_auth_username {
                if username.is_empty() {
                    return Err(AppError::BadRequest("Prometheus auth username cannot be empty".to_string()));
                }
            } else if settings
                .prometheus_auth_username
                .is_empty()
            {
                return Err(AppError::BadRequest(
                    "Username is required when enabling Prometheus authentication for the first time".to_string(),
                ));
            }
        }
        settings.prometheus_auth_enabled = enabled;
    }
    if let Some(username) = req.prometheus_auth_username {
        settings.prometheus_auth_username = username;
    }
    if let Some(password) = req.prometheus_auth_password {
        check_prometheus_password(&password)?;
        settings.prometheus_auth_password_hash = bcrypt::hash(&password, bcrypt::DEFAULT_COST)
            .map_err(|e| AppError::InternalError(format!("Failed to hash password: {e}")))?;
    }
    if let Some(v) = req.audit_enabled {
        settings.audit_enabled = v;
    }
    if let Some(v) = req.audit_events {
        settings.audit_events = v;
    }
    if let Some(appliance_id) = req.appliance_id {
        settings.appliance_id = appliance_id
            .trim()
            .to_string();
    }

    // Validate and update settings
    state
        .settings_store
        .update(settings.clone())
        .map_err(|e| AppError::BadRequest(e.to_string()))?;

    // Save to disk
    state
        .settings_store
        .save()
        .await
        .map_err(|e| AppError::InternalError(format!("Failed to save settings: {}", e)))?;
    crate::audit::sources::rebuild_sinks().await;

    info!(
        user_id = %user_id,
        security_changes = ?security_setting_changes(&before, &settings),
        "Settings updated: badge_threshold={} minutes, metrics_retention={} minutes, task_activity_window={} seconds, connections_window={} minutes, latency_window={} minutes, temp_channel_ttl={} seconds",
        settings.badge_threshold_minutes,
        settings.metrics_retention_minutes,
        settings.task_activity_window_seconds,
        settings.connections_window_minutes,
        settings.latency_window_minutes,
        settings.onboarding_channel_ttl_seconds
    );

    // Broadcast dashboard refresh to update UI with new window settings
    state
        .ws_state
        .broadcast(crate::server::WsUpdate::RefreshDashboard);

    Ok(Json(settings.into()))
}

/// Reset settings to defaults
pub async fn reset_settings(
    Extension(user_id): Extension<String>,
    Extension(passkey_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    State(state): State<IdentityApiState>,
    pat: Option<Extension<crate::auth_manager::pat::PatContext>>,
) -> Result<Json<SettingsResponse>, AppError> {
    // RBAC: require settings.edit permission
    require_settings_edit(&user_id, &passkey_storage, &rbac_config).await?;

    // Reset to default settings
    let before = state.settings_store.get();
    let default_settings = DashboardSettings::default();
    if super::signing_choice::signing_changed(
        state
            .settings_store
            .get()
            .default_signing
            .as_ref(),
        default_settings
            .default_signing
            .as_ref(),
    ) {
        require_permission(
            &user_id,
            &passkey_storage,
            &rbac_config,
            &Feature::KeyManagementEdit,
            pat.as_ref()
                .map(|Extension(pat)| pat),
        )
        .await
        .inspect_err(signing_change_refused)?;
    }

    // Update and save
    state
        .settings_store
        .update(default_settings.clone())
        .map_err(|e| AppError::BadRequest(e.to_string()))?;

    state
        .settings_store
        .save()
        .await
        .map_err(|e| AppError::InternalError(format!("Failed to save settings: {}", e)))?;
    crate::audit::sources::rebuild_sinks().await;

    info!(
        user_id = %user_id,
        security_changes = ?security_setting_changes(&before, &default_settings),
        "Settings reset to defaults"
    );

    Ok(Json(default_settings.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prometheus_password_needs_twelve_characters() {
        assert!(matches!(check_prometheus_password(""), Err(AppError::BadRequest(_))));
        assert!(matches!(
            check_prometheus_password("elevenchars"),
            Err(AppError::BadRequest(message)) if message.contains("at least 12 characters")
        ));
        assert!(check_prometheus_password("twelve-chars").is_ok());
        // Counted in characters, not bytes.
        assert!(check_prometheus_password("\u{fc}n\u{ef}c\u{f6}d\u{e9}-\u{fc}n\u{ef}c").is_ok());
        assert!(check_prometheus_password("\u{fc}n\u{ef}c\u{f6}d\u{e9}-\u{fc}n\u{ef}").is_err());
    }

    #[test]
    fn a_settings_save_names_the_security_settings_it_changes() {
        let before = DashboardSettings::default();
        let mut after = before.clone();
        after.badge_threshold_minutes += 1;
        assert!(security_setting_changes(&before, &after).is_empty());

        after.prometheus_auth_enabled = !before.prometheus_auth_enabled;
        after.prometheus_auth_password_hash = "changed".to_string();
        after.audit_enabled = !before.audit_enabled;
        after.audit_events = vec!["policy_decision".to_string()];
        assert_eq!(
            security_setting_changes(&before, &after),
            ["prometheus_auth_enabled", "prometheus_auth_password", "audit_enabled", "audit_events"]
        );
    }

    #[tokio::test]
    async fn the_audit_event_catalog_lists_every_event_with_its_group() {
        let Json(catalog) = get_audit_event_catalog().await;

        assert_eq!(catalog.len(), crate::audit::catalog::AUDIT_EVENTS.len());
        for (entry, spec) in catalog
            .iter()
            .zip(crate::audit::catalog::AUDIT_EVENTS)
        {
            assert_eq!(entry.event, spec.category);
            assert_eq!(entry.label, spec.name);
            assert_eq!(entry.description, spec.description);
            assert_eq!(entry.group, spec.group);
        }
        let policy = serde_json::to_value(&catalog[0]).unwrap();
        assert_eq!(policy["event"], "policy_decision");
        assert_eq!(policy["group"], "policies");
        assert_eq!(policy["group_label"], "Policies");
    }
}
