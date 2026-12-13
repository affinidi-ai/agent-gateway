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
use crate::storage::settings_store::{DashboardSettings, SettingsResponse, SettingsStore};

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

/// The most bytes a Prometheus scrape password may have. bcrypt reads 72 bytes, the password and a
/// closing zero byte, and would cut a longer password short without a word.
const MAX_PROMETHEUS_PASSWORD_BYTES: usize = 71;

/// Refuses an empty Prometheus scrape password, one shorter than
/// [`MIN_PROMETHEUS_PASSWORD_CHARS`], or one longer than [`MAX_PROMETHEUS_PASSWORD_BYTES`].
fn check_prometheus_password(password: &str) -> Result<(), AppError> {
    if password.is_empty() {
        return Err(AppError::BadRequest("Prometheus auth password cannot be empty".to_string()));
    }
    if password.chars().count() < MIN_PROMETHEUS_PASSWORD_CHARS {
        return Err(AppError::BadRequest(format!(
            "Prometheus auth password must be at least {MIN_PROMETHEUS_PASSWORD_CHARS} characters"
        )));
    }
    if password.len() > MAX_PROMETHEUS_PASSWORD_BYTES {
        return Err(AppError::BadRequest(format!(
            "Prometheus auth password must be at most {MAX_PROMETHEUS_PASSWORD_BYTES} bytes; a character outside ASCII takes 2 to 4"
        )));
    }
    Ok(())
}

/// The settings that decide who can read metrics, what the audit records, how surfaces sign, or
/// which gateway-enforced feature flags are on, that differ between `before` and `after`. A
/// settings save logs their names with its actor.
fn security_setting_changes(
    before: &DashboardSettings,
    after: &DashboardSettings,
) -> Vec<&'static str> {
    let flags = crate::storage::settings_store::SYSTEM_ONLY_FLAGS
        .iter()
        .copied()
        .filter(|flag| {
            before
                .feature_flags
                .get(*flag)
                != after.feature_flags.get(*flag)
        });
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
    .chain(flags)
    .collect()
}

/// Saves the settings a save or reset has just made live. A failed write leaves the change live
/// until a restart, so the actor and the security settings it changed are logged with the error.
async fn save_settings_change(
    store: &SettingsStore,
    user_id: &str,
    security_changes: &[&'static str],
) -> Result<(), AppError> {
    store
        .save()
        .await
        .map_err(|e| {
            warn!(
                user_id = %user_id,
                security_changes = ?security_changes,
                "Settings changed but not saved to disk; the change is live until restart: {e}"
            );
            AppError::InternalError(format!("Failed to save settings: {}", e))
        })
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
        settings.prometheus_auth_password_hash = bcrypt::non_truncating_hash(&password, bcrypt::DEFAULT_COST)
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

    // Validate and update settings; compare and answer with what the store kept.
    let stored = state
        .settings_store
        .update(settings)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    let security_changes = security_setting_changes(&before, &stored);

    save_settings_change(&state.settings_store, &user_id, &security_changes).await?;
    crate::audit::sources::rebuild_sinks().await;

    info!(
        user_id = %user_id,
        security_changes = ?security_changes,
        "Settings updated: badge_threshold={} minutes, metrics_retention={} minutes, task_activity_window={} seconds, connections_window={} minutes, latency_window={} minutes, temp_channel_ttl={} seconds",
        stored.badge_threshold_minutes,
        stored.metrics_retention_minutes,
        stored.task_activity_window_seconds,
        stored.connections_window_minutes,
        stored.latency_window_minutes,
        stored.onboarding_channel_ttl_seconds
    );

    // Broadcast dashboard refresh to update UI with new window settings
    state
        .ws_state
        .broadcast(crate::server::WsUpdate::RefreshDashboard);

    Ok(Json(stored.into()))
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
        before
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
    let stored = state
        .settings_store
        .update(default_settings)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    let security_changes = security_setting_changes(&before, &stored);

    save_settings_change(&state.settings_store, &user_id, &security_changes).await?;
    crate::audit::sources::rebuild_sinks().await;

    info!(
        user_id = %user_id,
        security_changes = ?security_changes,
        "Settings reset to defaults"
    );

    Ok(Json(stored.into()))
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
    fn a_prometheus_password_fits_in_what_bcrypt_reads() {
        assert!(check_prometheus_password(&"a".repeat(71)).is_ok());
        assert!(matches!(
            check_prometheus_password(&"a".repeat(72)),
            Err(AppError::BadRequest(message)) if message.contains("at most 71 bytes")
        ));
        // Counted in bytes: 36 two-byte characters are 72 bytes.
        assert!(check_prometheus_password(&"\u{fc}".repeat(35)).is_ok());
        assert!(check_prometheus_password(&"\u{fc}".repeat(36)).is_err());
        // The longest accepted password is hashed whole; one byte more would be cut short.
        assert!(bcrypt::non_truncating_hash("a".repeat(MAX_PROMETHEUS_PASSWORD_BYTES), 4).is_ok());
        assert!(matches!(
            bcrypt::non_truncating_hash("a".repeat(MAX_PROMETHEUS_PASSWORD_BYTES + 1), 4),
            Err(bcrypt::BcryptError::Truncation(_))
        ));
    }

    #[test]
    fn a_settings_save_names_the_security_settings_it_changes() {
        use crate::policies::input_capture::FLAG_POLICY_INPUT_CAPTURE;

        let before = DashboardSettings::default();
        let mut after = before.clone();
        after.badge_threshold_minutes += 1;
        after
            .feature_flags
            .insert("a_dashboard_only_flag".to_string(), true);
        assert!(security_setting_changes(&before, &after).is_empty());

        after.prometheus_auth_enabled = !before.prometheus_auth_enabled;
        after.prometheus_auth_username = "scraper".to_string();
        after.prometheus_auth_password_hash = "changed".to_string();
        after.audit_enabled = !before.audit_enabled;
        after.audit_events = vec!["policy_decision".to_string()];
        after.appliance_id = "appliance-7".to_string();
        after.default_signing = Some(crate::config::agent_surface::SurfaceSigningConfig {
            connection_id: Some("vta-1".to_string()),
            ..Default::default()
        });
        after
            .feature_flags
            .insert(FLAG_POLICY_INPUT_CAPTURE.to_string(), true);
        let every_change = [
            "prometheus_auth_enabled",
            "prometheus_auth_username",
            "prometheus_auth_password",
            "audit_enabled",
            "audit_events",
            "appliance_id",
            "default_signing",
            FLAG_POLICY_INPUT_CAPTURE,
        ];
        assert_eq!(security_setting_changes(&before, &after), every_change);
        // A reset compares the same way, from the stored settings to the defaults.
        assert_eq!(security_setting_changes(&after, &DashboardSettings::default()), every_change);
    }

    #[test]
    fn a_save_that_adds_only_a_logged_event_names_no_audit_change() {
        let directory = tempfile::TempDir::new().unwrap();
        let store = SettingsStore::new(directory.path());
        let before = store.get();
        let mut request = before.clone();
        request
            .audit_events
            .push(crate::audit::catalog::LOGGED_EVENTS[0].to_string());

        let stored = store.update(request).unwrap();

        assert_eq!(stored.audit_events, before.audit_events, "the store drops a logged-only event");
        assert!(security_setting_changes(&before, &stored).is_empty());
    }

    #[derive(Clone, Default)]
    struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logs {
        fn write(
            &mut self,
            buf: &[u8],
        ) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap()
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
        type Writer = Logs;

        fn make_writer(&'a self) -> Logs {
            self.clone()
        }
    }

    #[tokio::test]
    async fn a_settings_change_that_fails_to_save_names_its_actor() {
        let directory = tempfile::TempDir::new().unwrap();
        let not_a_directory = directory.path().join("file");
        std::fs::write(&not_a_directory, b"").unwrap();
        let store = SettingsStore::new(not_a_directory.join("settings"));
        let logs = Logs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish();
        let _logging = crate::component_tests::helpers::thread_subscriber::set_thread_default(subscriber);

        let saved = save_settings_change(&store, "user-7", &["prometheus_auth_password"]).await;

        assert!(matches!(saved, Err(AppError::InternalError(_))));
        let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let line = logged
            .lines()
            .find(|line| line.contains("not saved to disk"))
            .unwrap_or_else(|| panic!("the failed save is logged: {logged}"));
        assert!(line.contains("WARN"), "{line}");
        assert!(line.contains("user_id=user-7"), "{line}");
        assert!(line.contains("prometheus_auth_password"), "{line}");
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
