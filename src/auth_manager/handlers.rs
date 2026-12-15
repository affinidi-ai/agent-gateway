use axum::extract::Multipart;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json, extract::Path, http::StatusCode};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs;
use tokio::io::AsyncWriteExt;

use super::types::{DeleteUserResponse, UpdateProfileRequest, UpdateUserRequest, User};
use crate::auth::avatar;
use crate::auth::storage::{PasskeyStorage, UserData, UserDeleted};
use crate::auth::types::{UserRole, UserStatus};
use crate::metrics::MetricsStore;
use crate::rbac::{Feature, RbacConfig};

/// Authorize a user-update request from `caller` against `target`.
///
/// Pure function: no I/O. Enforces RBAC plus defense-in-depth guards that
/// hold even when the RBAC config is misconfigured.
///
/// `approved_admin_count` is the current number of users with role
/// `Administrator` and status `Approved`, including `target` if applicable.
/// It is only consulted when the request would downgrade an administrator.
fn authorize_user_update(
    caller: &UserData,
    target: &UserData,
    req: &UpdateUserRequest,
    rbac_config: &RbacConfig,
    approved_admin_count: usize,
) -> Result<(), (StatusCode, String)> {
    let role_change = req
        .role
        .as_ref()
        .filter(|r| *r != &target.role);
    let status_change = req
        .status
        .as_ref()
        .filter(|s| *s != &target.status);
    let profile_change = req.first_name.is_some()
        || req.last_name.is_some()
        || req.email.is_some()
        || req.department.is_some()
        || req.job_title.is_some();

    // 1. Caller must have users.edit for any mutation.
    if !rbac_config.has_permission(&caller.role, &Feature::UsersEdit) {
        return Err((StatusCode::FORBIDDEN, "Insufficient permissions".to_string()));
    }

    // 1b. Defense-in-depth: role/status changes always require Administrator,
    //     even if the RBAC config is loosened or misconfigured.
    if (role_change.is_some() || status_change.is_some()) && caller.role != UserRole::Administrator {
        return Err((StatusCode::FORBIDDEN, "Only administrators can change user role or status".to_string()));
    }

    // 2. Status changes (including approvals) require users.approve.
    if status_change.is_some() && !rbac_config.has_permission(&caller.role, &Feature::UsersApprove) {
        return Err((StatusCode::FORBIDDEN, "Insufficient permissions to change user status".to_string()));
    }

    let is_self = caller.user_id == target.user_id;

    // 3. No self-modification of role or status, regardless of role.
    //    Profile-only self edits are allowed (handler also exposes /v1/profile).
    if is_self && (role_change.is_some() || status_change.is_some()) {
        return Err((StatusCode::FORBIDDEN, "Cannot change own role or status".to_string()));
    }

    // 4. Only Administrators can grant the Administrator role.
    if let Some(new_role) = role_change
        && *new_role == UserRole::Administrator
        && caller.role != UserRole::Administrator
    {
        return Err((StatusCode::FORBIDDEN, "Only administrators can grant the administrator role".to_string()));
    }

    // 5. Last-admin guard: cannot downgrade the only remaining approved admin.
    if target.role == UserRole::Administrator
        && target.status == UserStatus::Approved
        && let Some(new_role) = role_change
        && *new_role != UserRole::Administrator
        && approved_admin_count <= 1
    {
        return Err((StatusCode::CONFLICT, "Cannot downgrade the only remaining approved administrator".to_string()));
    }

    // 6. Last-admin guard: cannot disable the only remaining approved admin.
    if target.role == UserRole::Administrator
        && target.status == UserStatus::Approved
        && let Some(new_status) = status_change
        && *new_status != UserStatus::Approved
        && approved_admin_count <= 1
    {
        return Err((StatusCode::CONFLICT, "Cannot disable the only remaining approved administrator".to_string()));
    }

    // 7. Profile-field edits on another user also require users.edit (already
    //    enforced by check 1). Self profile edits via this endpoint are allowed
    //    so the existing UI flow continues to work.
    let _ = profile_change;

    Ok(())
}

/// Authorize a user-deletion request from `caller` against `target`.
///
/// Pure function: no I/O. The existing target-side guards (primary admin,
/// administrator role) remain in the handler for clarity and message
/// specificity.
fn authorize_user_delete(
    caller: &UserData,
    target: &UserData,
    rbac_config: &RbacConfig,
) -> Result<(), (StatusCode, String)> {
    if !rbac_config.has_permission(&caller.role, &Feature::UsersDelete) {
        return Err((StatusCode::FORBIDDEN, "Insufficient permissions".to_string()));
    }
    if caller.user_id == target.user_id {
        return Err((StatusCode::FORBIDDEN, "Cannot delete own account".to_string()));
    }
    Ok(())
}

/// Decide whether existing sessions for a user must be force-revoked after
/// a successful update. Pure function: no I/O.
///
/// Triggers:
/// 1. Account becomes non-Approved (Disabled / New) — previously valid
///    tokens must stop working so the account is effectively locked out.
/// 2. Role changes — outstanding tokens must not retain the prior role's
///    privileges (or, in the rare grant case, must re-authenticate to pick
///    up the new role for any cached identity).
fn should_revoke_user_sessions(
    before: &UserData,
    after: &UserData,
) -> bool {
    let became_inactive = before.status == UserStatus::Approved && after.status != UserStatus::Approved;
    let role_changed = before.role != after.role;
    became_inactive || role_changed
}

/// List all users (requires users.view permission)
pub async fn list_users(
    Extension(user_id): Extension<String>,
    Extension(storage): Extension<std::sync::Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<std::sync::Arc<RbacConfig>>,
) -> Result<Json<Vec<User>>, (StatusCode, String)> {
    // Check permission
    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load user: {}", e)))?
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "User not found".to_string()))?;

    if !rbac_config.has_permission(&user_data.role, &Feature::UsersView) {
        return Err((StatusCode::FORBIDDEN, "Insufficient permissions".to_string()));
    }

    let user_ids = storage
        .list_users()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list users: {}", e)))?;

    let mut users = Vec::with_capacity(user_ids.len());
    for user_id in user_ids {
        if let Ok(Some(user_data)) = storage
            .load_user_by_id(&user_id)
            .await
        {
            users.push(User::from(user_data));
        }
    }

    // Sort by created_at descending (newest first)
    users.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
    });

    Ok(Json(users))
}

fn spawn_record_user_event(
    metrics_store: Arc<MetricsStore>,
    action: String,
    user_role: crate::auth::UserRole,
) {
    tokio::spawn(async move {
        let role = user_role.to_string();
        metrics_store
            .record_user_event(&action, &role)
            .await;
    });
}

/// Get a specific user
pub async fn get_user(
    Extension(metrics_store): Extension<Option<Arc<MetricsStore>>>,
    Extension(caller_user_id): Extension<String>,
    Extension(storage): Extension<std::sync::Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<std::sync::Arc<RbacConfig>>,
    Extension(notif_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    Path(user_id): Path<String>,
) -> Result<Json<User>, (StatusCode, String)> {
    // Allow self-read; otherwise require users.view (admin-only by default)
    if caller_user_id != user_id {
        let caller = storage
            .load_user_by_id(&caller_user_id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load caller: {}", e)))?
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Caller not found".to_string()))?;

        if !rbac_config.has_permission(&caller.role, &Feature::UsersView) {
            return Err((StatusCode::FORBIDDEN, "Insufficient permissions".to_string()));
        }
    }

    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?
        .clone();

    crate::integrations::trigger_user_accessed(&user_data);
    if notif_store.is_some()
        && let Some(metrics_store) = metrics_store
    {
        spawn_record_user_event(metrics_store, "accessed".to_string(), user_data.role.clone());
    }

    Ok(Json(User::from(user_data)))
}

/// What `PUT /v1/users/{user_id}` tells a caller who approved a deleted user without `restore`.
const USER_DELETED_MESSAGE: &str = "This user was deleted. Reload the page to restore them.";

/// Why `PUT /v1/users/{user_id}` refused.
#[derive(Debug)]
pub enum UpdateUserRefusal {
    /// A status with a plain-text message.
    Status(StatusCode, String),
    /// An approval of a deleted user's kept record without `restore`: `409` with the code
    /// `user_deleted`.
    UserDeleted,
}

impl From<(StatusCode, String)> for UpdateUserRefusal {
    fn from((status, message): (StatusCode, String)) -> Self {
        Self::Status(status, message)
    }
}

impl IntoResponse for UpdateUserRefusal {
    fn into_response(self) -> Response {
        match self {
            Self::Status(status, message) => (status, message).into_response(),
            Self::UserDeleted => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "user_deleted", "message": USER_DELETED_MESSAGE })),
            )
                .into_response(),
        }
    }
}

/// Update a user's role, status or profile. Approving a deleted user's kept record restores it
/// only when the request sets `restore`, and a restore first revokes the tokens still bound to
/// the user and ends their earlier sessions; without `restore` the approval is refused with `409`
/// (`user_deleted`) and nothing changes, also when the delete lands while this request runs.
pub async fn update_user(
    Extension(metrics_store): Extension<Option<Arc<MetricsStore>>>,
    Extension(caller_user_id): Extension<String>,
    Extension(storage): Extension<std::sync::Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<std::sync::Arc<RbacConfig>>,
    Extension(notification_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    Extension(session_manager): Extension<std::sync::Arc<crate::auth::session::SessionManager>>,
    Extension(pat_authenticator): Extension<Option<Arc<dyn crate::auth_manager::pat::PatAuthenticator>>>,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<User>, UpdateUserRefusal> {
    // Load caller for authorization decisions
    let caller = storage
        .load_user_by_id(&caller_user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load caller: {}", e)))?
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Caller not found".to_string()))?;

    // Load user before update to check if status is changing
    let user_before = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?;

    // Count approved administrators (only relevant when downgrading/disabling
    // the target admin). Cheap enough at user-management scale; storage is an
    // in-memory cache.
    let approved_admin_count = count_approved_administrators(&storage)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to count administrators: {}", e)))?;

    // RBAC + defense-in-depth checks (pure decision).
    if let Err(e) = authorize_user_update(&caller, &user_before, &req, &rbac_config, approved_admin_count) {
        tracing::warn!(
            target: "audit",
            event = "user.update_denied",
            caller_user_id = %caller_user_id,
            caller_username = %caller.username,
            caller_role = ?caller.role,
            target_user_id = %user_id,
            target_username = %user_before.username,
            requested_status = ?req.status,
            requested_role = ?req.role,
            reason = %e.1,
            "Authorization denied for user update attempt",
        );
        return Err(e.into());
    }

    // Prevent modifications to primary user
    if user_before.is_primary {
        // Check if trying to change role
        if let Some(new_role) = &req.role
            && new_role != &user_before.role
        {
            return Err((StatusCode::FORBIDDEN, "Cannot change role of primary administrator".to_string()).into());
        }
        // Check if trying to change status
        if let Some(new_status) = &req.status
            && new_status != &user_before.status
        {
            return Err((StatusCode::FORBIDDEN, "Cannot change status of primary administrator".to_string()).into());
        }
    }

    let restoring = req.restore
        && req.status == Some(UserStatus::Approved)
        && user_before
            .deleted_at
            .is_some();
    if restoring {
        revoke_access_tokens(pat_authenticator.as_deref(), &user_id).await?;
        session_manager
            .remove_sessions_for_user(&user_id)
            .await;
    }

    let restored = storage
        .update_user(&user_id, req.role.clone(), req.status.clone(), restoring, crate::config::global_limits())
        .await
        .map_err(|e| {
            if e.downcast_ref::<UserDeleted>()
                .is_some()
            {
                tracing::info!(
                    target: "audit",
                    event = "user.update_refused",
                    caller_user_id = %caller_user_id,
                    target_user_id = %user_id,
                    reason = "user_deleted",
                    "Refused to approve a deleted user without a restore"
                );
                return UpdateUserRefusal::UserDeleted;
            }
            match e.downcast_ref::<crate::config::LimitExceeded>() {
                Some(limit) => {
                    crate::config::log_limit_reached("users", limit);
                    UpdateUserRefusal::Status(StatusCode::FORBIDDEN, limit.message())
                }
                None => UpdateUserRefusal::Status(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to update user: {}", e),
                ),
            }
        })?;

    let stays_deleted = user_before
        .deleted_at
        .is_some()
        && !restored;
    if !stays_deleted
        && (req.first_name.is_some()
            || req.last_name.is_some()
            || req.email.is_some()
            || req.department.is_some()
            || req.job_title.is_some())
    {
        let written = storage
            .update_profile(
                &user_id,
                req.first_name.clone(),
                req.last_name.clone(),
                req.email.clone(),
                req.department.clone(),
                req.job_title.clone(),
                None, // avatar_path not updated here
            )
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update profile: {}", e)))?;
        if !written {
            return Err((StatusCode::NOT_FOUND, "User not found".to_string()).into());
        }
    }

    // Load updated user data
    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load updated user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?;

    // Revoke any active sessions when this update should force
    // re-authentication (status moved away from Approved or role changed).
    if should_revoke_user_sessions(&user_before, &user_data) {
        let revoked = session_manager
            .remove_sessions_for_user(&user_id)
            .await;
        tracing::info!(
            "Revoked {} active session(s) for user_id={} after update (status {:?}->{:?}, role {:?}->{:?})",
            revoked,
            user_id,
            user_before.status,
            user_data.status,
            user_before.role,
            user_data.role
        );
    }

    tracing::info!(
        target: "audit",
        event = "user.updated",
        approver_user_id = %caller_user_id,
        approver_username = %caller.username,
        approver_role = ?caller.role,
        target_user_id = %user_id,
        target_username = %user_data.username,
        status_before = ?user_before.status,
        status_after = ?user_data.status,
        role_before = ?user_before.role,
        role_after = ?user_data.role,
        "User record modified by {}",
        caller.username,
    );

    if !restored
        && user_before.status == crate::auth::UserStatus::New
        && user_data.status == crate::auth::UserStatus::Approved
        && user_data.role != crate::auth::UserRole::Administrator
    {
        tracing::info!("User approval detected - will send welcome notification to user_id: {}", user_id);
        if let Some(notif_store) = &notification_store {
            use crate::integrations::NotificationStore;
            match notif_store
                .send_user_welcome_notification(&user_data.user_id)
                .await
            {
                Ok(_) => tracing::info!("Sent welcome notification to newly approved user_id: {}", user_id),
                Err(e) => tracing::error!("Failed to send welcome notification to user_id {}: {}", user_id, e),
            }
            if let Some(metrics_store) = metrics_store.clone() {
                spawn_record_user_event(metrics_store, "approved".to_string(), user_data.role.clone());
            }
        } else {
            tracing::error!("Notification store not available - cannot send welcome notification");
        }
        crate::integrations::trigger_user_approved(&user_data);
    }
    if restored {
        crate::integrations::trigger_user_approved(&user_data);
    }

    crate::integrations::trigger_user_updated(&user_before, &user_data);
    if notification_store.is_some()
        && let Some(metrics_store) = metrics_store
    {
        spawn_record_user_event(metrics_store, "updated".to_string(), user_data.role.clone());
    }

    Ok(Json(User::from(user_data)))
}

/// Delete a user. Ends their sessions and revokes the access tokens they hold; a user who signs
/// in through an OpenID provider or SAML is kept as a disabled record (see
/// [`PasskeyStorage::delete_user`]), and the answer says which happened.
pub async fn delete_user(
    Extension(metrics_store): Extension<Option<Arc<MetricsStore>>>,
    Extension(caller_user_id): Extension<String>,
    Extension(storage): Extension<std::sync::Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<std::sync::Arc<RbacConfig>>,
    Extension(session_manager): Extension<std::sync::Arc<crate::auth::session::SessionManager>>,
    Extension(pat_authenticator): Extension<Option<Arc<dyn crate::auth_manager::pat::PatAuthenticator>>>,
    Path(user_id): Path<String>,
) -> Result<Json<DeleteUserResponse>, (StatusCode, String)> {
    // Load caller for authorization decisions
    let caller = storage
        .load_user_by_id(&caller_user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load caller: {}", e)))?
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Caller not found".to_string()))?;

    // Check if user exists
    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?;

    // RBAC + self-delete check (pure decision).
    authorize_user_delete(&caller, &user_data, &rbac_config)?;

    // Don't allow deleting primary user
    if user_data.is_primary {
        return Err((StatusCode::FORBIDDEN, "Cannot delete primary administrator".to_string()));
    }

    // Don't allow deleting administrators
    if user_data.role == crate::auth::UserRole::Administrator {
        return Err((StatusCode::FORBIDDEN, "Cannot delete administrator users".to_string()));
    }

    let revoked_tokens = revoke_access_tokens(pat_authenticator.as_deref(), &user_id).await?;

    let deleted = storage
        .delete_user(&user_data.user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to delete user: {}", e)))?;

    tracing::info!(
        target: "audit",
        event = "user.deleted",
        caller_user_id = %caller_user_id,
        target_user_id = %user_id,
        outcome = ?deleted.outcome,
        already_deleted = !deleted.changed,
        revoked_tokens,
        "User deleted"
    );

    if deleted.changed {
        crate::integrations::trigger_user_deleted(&user_data);
    }

    // Revoke any active sessions so the deleted account cannot continue
    // operating with previously issued bearer tokens.
    let revoked = session_manager
        .remove_sessions_for_user(&user_id)
        .await;
    if revoked > 0 {
        tracing::info!("Revoked {} active session(s) for deleted user_id={}", revoked, user_id);
    }
    if deleted.changed
        && let Some(metrics_store) = metrics_store
    {
        spawn_record_user_event(metrics_store, "deleted".to_string(), user_data.role.clone());
    }

    Ok(Json(DeleteUserResponse { outcome: deleted.outcome }))
}

/// Revoke the access tokens `user_id` holds through `authenticator`, when access tokens are on,
/// and return how many were revoked.
async fn revoke_access_tokens(
    authenticator: Option<&dyn crate::auth_manager::pat::PatAuthenticator>,
    user_id: &str,
) -> Result<usize, (StatusCode, String)> {
    let Some(authenticator) = authenticator else {
        return Ok(0);
    };
    authenticator
        .revoke_for_user(user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to revoke access tokens: {}", e)))
}

/// Get current user profile
pub async fn get_profile(
    Extension(storage): Extension<std::sync::Arc<PasskeyStorage>>,
    Extension(user_id): Extension<String>,
) -> Result<Json<User>, (StatusCode, String)> {
    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?;

    Ok(Json(User::from(user_data)))
}

/// Update current user profile
pub async fn update_profile(
    Extension(storage): Extension<std::sync::Arc<PasskeyStorage>>,
    Extension(user_id): Extension<String>,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<Json<User>, (StatusCode, String)> {
    let written = storage
        .update_profile(
            &user_id,
            req.first_name.clone(),
            req.last_name.clone(),
            req.email.clone(),
            req.department.clone(),
            req.job_title.clone(),
            None, // avatar_path handled separately via upload endpoint
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update profile: {}", e)))?;
    if !written {
        return Err((StatusCode::NOT_FOUND, "User not found".to_string()));
    }

    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load updated user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?;

    Ok(Json(User::from(user_data)))
}

/// The request body limit of the avatar upload route: the largest avatar and its multipart framing.
pub fn avatar_body_limit() -> axum::extract::DefaultBodyLimit {
    axum::extract::DefaultBodyLimit::max(avatar::MAX_AVATAR_UPLOAD_BYTES)
}

/// What an uploader is told when the upload's body could not be read. The parser's error goes to
/// the log.
const UNREADABLE_UPLOAD: &str = "Failed to read the upload";

/// The answer to an upload whose body could not be read: `413` with [`avatar::AVATAR_TOO_LARGE`]
/// when it is over the route's body limit, otherwise `400`, so a malformed or cut-off upload, such
/// as one whose client went away, is not answered as a server error.
fn refused_upload(error: axum::extract::multipart::MultipartError) -> (StatusCode, String) {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        (StatusCode::PAYLOAD_TOO_LARGE, avatar::AVATAR_TOO_LARGE.to_string())
    } else {
        tracing::info!(error = %error, "{UNREADABLE_UPLOAD}");
        (StatusCode::BAD_REQUEST, UNREADABLE_UPLOAD.to_string())
    }
}

/// Upload the caller's avatar. It is stored only when its bytes are an image an avatar may be, under
/// the extension of what it is, whatever type the upload claimed.
pub async fn upload_avatar(
    Extension(storage): Extension<std::sync::Arc<PasskeyStorage>>,
    Extension(user_id): Extension<String>,
    mut multipart: Multipart,
) -> Result<Json<User>, (StatusCode, String)> {
    // Get user data
    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?;

    let mut avatar_data: Option<Vec<u8>> = None;

    // Every part is read, those after the avatar too, so the body limit covers the whole request:
    // one over it is refused with 413 whichever part comes first. The first avatar part is kept.
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(refused_upload)?
    {
        if avatar_data.is_none() && field.name() == Some("avatar") {
            avatar_data = Some(
                field
                    .bytes()
                    .await
                    .map_err(refused_upload)?
                    .to_vec(),
            );
        }
    }

    let avatar_data = avatar_data.ok_or_else(|| (StatusCode::BAD_REQUEST, "No avatar file provided".to_string()))?;
    if avatar_data.len() > avatar::MAX_AVATAR_BYTES {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, avatar::AVATAR_TOO_LARGE.to_string()));
    }
    let file_extension = avatar::image_extension(&avatar_data)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, avatar::AVATAR_NOT_AN_IMAGE.to_string()))?;

    // Create avatars directory
    let avatars_dir = PathBuf::from(storage.avatars_path());
    fs::create_dir_all(&avatars_dir)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create avatars directory: {}", e)))?;

    // Save avatar file
    let filename = format!("{}.{}", user_data.user_id, file_extension);
    let avatar_path = avatars_dir.join(&filename);
    let mut file = fs::File::create(&avatar_path)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create avatar file: {}", e)))?;

    file.write_all(&avatar_data)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to write avatar file: {}", e)))?;

    let relative_avatar_path = format!("avatars/{}", filename);
    let linked = storage
        .set_avatar_if_approved(&user_id, relative_avatar_path.clone())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update profile with avatar: {}", e)))?;
    if !linked {
        storage
            .remove_uploaded_avatar(&user_id, &relative_avatar_path)
            .await;
        return Err((StatusCode::FORBIDDEN, "User not approved".to_string()));
    }

    let user_data = storage
        .load_user_by_id(&user_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load updated user: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "User not found".to_string()))?;

    Ok(Json(User::from(user_data)))
}

/// Count users with role `Administrator` and status `Approved`.
async fn count_approved_administrators(storage: &PasskeyStorage) -> anyhow::Result<usize> {
    let ids = storage.list_users().await?;
    let mut count = 0usize;
    for id in ids {
        if let Some(u) = storage
            .load_user_by_id(&id)
            .await?
            && u.role == UserRole::Administrator
            && u.status == UserStatus::Approved
        {
            count += 1;
        }
    }
    Ok(count)
}

/// The user management and avatar routes with the extensions their handlers read, as the gateway
/// mounts them, for a caller already signed in as `caller_user_id`, sending notifications to
/// `notifications`.
#[cfg(test)]
pub(crate) fn user_routes_for_tests(
    storage: Arc<PasskeyStorage>,
    sessions: Arc<crate::auth::session::SessionManager>,
    tokens: Option<Arc<dyn crate::auth_manager::pat::PatAuthenticator>>,
    notifications: Option<Arc<crate::integrations::FileSystemNotificationStore>>,
    caller_user_id: &str,
) -> axum::Router {
    axum::Router::new()
        .route("/v1/users/{user_id}", axum::routing::put(update_user).delete(delete_user))
        .route("/v1/profile", axum::routing::put(update_profile))
        .route("/v1/profile/avatar", axum::routing::post(upload_avatar).layer(avatar_body_limit()))
        .layer(Extension(tokens))
        .layer(Extension(sessions))
        .layer(Extension(storage))
        .layer(Extension(Arc::new(RbacConfig::default())))
        .layer(Extension(notifications))
        .layer(Extension(None::<Arc<MetricsStore>>))
        .layer(Extension(caller_user_id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_user(
        id: &str,
        role: UserRole,
        status: UserStatus,
        is_primary: bool,
    ) -> UserData {
        let now = chrono::Utc::now();
        UserData {
            user_id: id.to_string(),
            username: format!("user-{}", id),
            passkeys: Vec::new(),
            role,
            status,
            is_primary,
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

    fn req() -> UpdateUserRequest {
        UpdateUserRequest {
            role: None,
            status: None,
            first_name: None,
            last_name: None,
            email: None,
            department: None,
            job_title: None,
            restore: false,
        }
    }

    fn admin_only_rbac() -> RbacConfig {
        RbacConfig::default()
    }

    #[test]
    fn update_rejects_non_admin_caller() {
        let caller = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let target = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::User);
        let err = authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 2).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn update_rejects_poweruser_caller_by_default_rbac() {
        let caller = mk_user("p", UserRole::PowerUser, UserStatus::Approved, false);
        let target = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::User);
        let err = authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 2).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn update_rejects_self_role_change_even_for_admin() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = caller.clone();
        let mut r = req();
        r.role = Some(UserRole::User);
        let err = authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 2).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(err.1.contains("own role"));
    }

    #[test]
    fn update_rejects_self_status_change_even_for_admin() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = caller.clone();
        let mut r = req();
        r.status = Some(UserStatus::Disabled);
        let err = authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 2).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn update_allows_self_profile_edit() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = caller.clone();
        let mut r = req();
        r.first_name = Some("New".into());
        authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 2).unwrap();
    }

    #[test]
    fn update_only_admin_can_grant_admin_role() {
        let mut cfg = RbacConfig::default();
        cfg.permissions
            .insert("users.edit".into(), "poweruser".into());
        cfg.permissions
            .insert("users.approve".into(), "poweruser".into());
        let caller = mk_user("p", UserRole::PowerUser, UserStatus::Approved, false);
        let target = mk_user("t", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::Administrator);
        let err = authorize_user_update(&caller, &target, &r, &cfg, 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(
            err.1
                .to_lowercase()
                .contains("administrator")
        );
    }

    #[test]
    fn update_admin_can_grant_admin_role() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = mk_user("t", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::Administrator);
        authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 1).unwrap();
    }

    #[test]
    fn update_last_admin_cannot_be_downgraded() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = mk_user("b", UserRole::Administrator, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::User);
        let err = authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
    }

    #[test]
    fn update_last_admin_cannot_be_disabled() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = mk_user("b", UserRole::Administrator, UserStatus::Approved, false);
        let mut r = req();
        r.status = Some(UserStatus::Disabled);
        let err = authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
    }

    #[test]
    fn update_admin_downgrade_allowed_when_others_exist() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = mk_user("b", UserRole::Administrator, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::User);
        authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 2).unwrap();
    }

    #[test]
    fn update_status_change_requires_users_approve() {
        let mut cfg = RbacConfig::default();
        cfg.permissions
            .insert("users.edit".into(), "poweruser".into());
        let caller = mk_user("p", UserRole::PowerUser, UserStatus::Approved, false);
        let target = mk_user("t", UserRole::User, UserStatus::New, false);
        let mut r = req();
        r.status = Some(UserStatus::Approved);
        let err = authorize_user_update(&caller, &target, &r, &cfg, 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(
            err.1
                .to_lowercase()
                .contains("status")
        );
    }

    #[test]
    fn delete_rejects_non_admin_caller() {
        let caller = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let target = mk_user("t", UserRole::User, UserStatus::Approved, false);
        let err = authorize_user_delete(&caller, &target, &admin_only_rbac()).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn delete_rejects_self_delete() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = caller.clone();
        let err = authorize_user_delete(&caller, &target, &admin_only_rbac()).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(
            err.1
                .to_lowercase()
                .contains("own")
        );
    }

    #[test]
    fn delete_allows_admin_to_delete_user() {
        let caller = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = mk_user("u", UserRole::User, UserStatus::Approved, false);
        authorize_user_delete(&caller, &target, &admin_only_rbac()).unwrap();
    }

    #[test]
    fn revoke_when_status_flips_from_approved_to_disabled() {
        let before = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let mut after = before.clone();
        after.status = UserStatus::Disabled;
        assert!(should_revoke_user_sessions(&before, &after));
    }

    #[test]
    fn revoke_when_status_flips_from_approved_to_new() {
        let before = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let mut after = before.clone();
        after.status = UserStatus::New;
        assert!(should_revoke_user_sessions(&before, &after));
    }

    #[test]
    fn revoke_when_role_changes() {
        let before = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let mut after = before.clone();
        after.role = UserRole::PowerUser;
        assert!(should_revoke_user_sessions(&before, &after));
    }

    #[test]
    fn revoke_when_admin_demoted_to_user() {
        let before = mk_user("u", UserRole::Administrator, UserStatus::Approved, false);
        let mut after = before.clone();
        after.role = UserRole::User;
        assert!(should_revoke_user_sessions(&before, &after));
    }

    #[test]
    fn no_revoke_when_only_profile_changes() {
        let before = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let mut after = before.clone();
        after.first_name = Some("New".into());
        assert!(!should_revoke_user_sessions(&before, &after));
    }

    #[test]
    fn no_revoke_when_new_becomes_approved() {
        // Newly approved users could not previously authenticate — there
        // are no live sessions to revoke. Don't churn unnecessarily.
        let before = mk_user("u", UserRole::User, UserStatus::New, false);
        let mut after = before.clone();
        after.status = UserStatus::Approved;
        assert!(!should_revoke_user_sessions(&before, &after));
    }

    #[test]
    fn no_revoke_when_nothing_changes() {
        let before = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let after = before.clone();
        assert!(!should_revoke_user_sessions(&before, &after));
    }

    // ── Privilege-escalation regression guards ─────────────────────────

    #[test]
    fn user_cannot_self_escalate_to_admin() {
        let victim = mk_user("8206ce69", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::Administrator);

        let err = authorize_user_update(&victim, &victim, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn user_cannot_escalate_another_user() {
        let caller = mk_user("u1", UserRole::User, UserStatus::Approved, false);
        let target = mk_user("u2", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::Administrator);

        let err = authorize_user_update(&caller, &target, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn user_cannot_change_own_status() {
        let victim = mk_user("u", UserRole::User, UserStatus::New, false);
        let mut r = req();
        r.status = Some(UserStatus::Approved);

        let err = authorize_user_update(&victim, &victim, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn poweruser_cannot_change_role_even_with_loose_rbac() {
        let mut cfg = RbacConfig::default();
        cfg.permissions
            .insert("users.edit".into(), "poweruser".into());
        let caller = mk_user("p", UserRole::PowerUser, UserStatus::Approved, false);
        let target = mk_user("t", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::PowerUser);

        let err = authorize_user_update(&caller, &target, &r, &cfg, 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn empty_rbac_config_denies_role_change() {
        let cfg = RbacConfig {
            permissions: std::collections::HashMap::new(),
        };
        let caller = mk_user("u", UserRole::User, UserStatus::Approved, false);
        let target = mk_user("t", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::Administrator);

        let err = authorize_user_update(&caller, &target, &r, &cfg, 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn admin_can_still_promote_another_user() {
        let admin = mk_user("a", UserRole::Administrator, UserStatus::Approved, false);
        let target = mk_user("t", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.role = Some(UserRole::Administrator);

        authorize_user_update(&admin, &target, &r, &admin_only_rbac(), 1).unwrap();
    }

    // ── Non-admin cannot approve pending registrations ─────────────────

    #[test]
    fn user_cannot_approve_pending_registration() {
        let attacker = mk_user("victim3", UserRole::User, UserStatus::Approved, false);
        let pending = mk_user("victim4", UserRole::User, UserStatus::New, false);
        let mut r = req();
        r.status = Some(UserStatus::Approved);

        let err = authorize_user_update(&attacker, &pending, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn user_cannot_approve_even_with_loose_rbac() {
        let mut cfg = RbacConfig {
            permissions: std::collections::HashMap::new(),
        };
        cfg.permissions
            .insert("users.edit".into(), "user".into());
        cfg.permissions
            .insert("users.approve".into(), "user".into());

        let attacker = mk_user("victim3", UserRole::User, UserStatus::Approved, false);
        let pending = mk_user("victim4", UserRole::User, UserStatus::New, false);
        let mut r = req();
        r.status = Some(UserStatus::Approved);

        let err = authorize_user_update(&attacker, &pending, &r, &cfg, 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(
            err.1
                .contains("Only administrators")
        );
    }

    #[test]
    fn poweruser_cannot_approve_pending_registration() {
        let caller = mk_user("pu", UserRole::PowerUser, UserStatus::Approved, false);
        let pending = mk_user("new_user", UserRole::User, UserStatus::New, false);
        let mut r = req();
        r.status = Some(UserStatus::Approved);

        let err = authorize_user_update(&caller, &pending, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn admin_can_approve_pending_registration() {
        let admin = mk_user("admin1", UserRole::Administrator, UserStatus::Approved, false);
        let pending = mk_user("new_user", UserRole::User, UserStatus::New, false);
        let mut r = req();
        r.status = Some(UserStatus::Approved);

        authorize_user_update(&admin, &pending, &r, &admin_only_rbac(), 1).unwrap();
    }

    #[test]
    fn user_cannot_disable_another_user() {
        let attacker = mk_user("attacker", UserRole::User, UserStatus::Approved, false);
        let target = mk_user("target", UserRole::User, UserStatus::Approved, false);
        let mut r = req();
        r.status = Some(UserStatus::Disabled);

        let err = authorize_user_update(&attacker, &target, &r, &admin_only_rbac(), 1).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    mod routes {
        use super::super::user_routes_for_tests;
        use super::*;
        use crate::access_tokens::FsAccessTokenStore;
        use crate::access_tokens::store::hash_secret;
        use crate::auth::session::SessionManager;
        use crate::auth::storage::OidcIdentity;
        use crate::auth_manager::pat::{PatAuthenticator, PatPrincipal};
        use axum::body::Body;
        use axum::http::Request;
        use serde_json::Value;
        use tower::ServiceExt;

        struct Fixture {
            storage: Arc<PasskeyStorage>,
            sessions: Arc<SessionManager>,
            notifications: Arc<crate::integrations::FileSystemNotificationStore>,
            dir: tempfile::TempDir,
        }

        const ADMIN: &str = "admin-1";

        async fn fixture() -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let storage = Arc::new(
                PasskeyStorage::new(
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
                .unwrap(),
            );
            storage
                .save_user(&mk_user(ADMIN, UserRole::Administrator, UserStatus::Approved, true))
                .await
                .unwrap();
            let notifications = Arc::new(
                crate::integrations::FileSystemNotificationStore::new(
                    dir.path()
                        .join("notifications"),
                    dir.path()
                        .join("notification_templates"),
                    None,
                )
                .await
                .unwrap(),
            );
            Fixture {
                storage,
                sessions: Arc::new(SessionManager::new()),
                notifications,
                dir,
            }
        }

        impl Fixture {
            async fn member(
                &self,
                user_id: &str,
                status: UserStatus,
                signs_in_with_oidc: bool,
            ) -> UserData {
                let mut user = mk_user(user_id, UserRole::PowerUser, status, false);
                user.oidc = signs_in_with_oidc.then(|| OidcIdentity {
                    issuer: "https://idp.example.com".to_string(),
                    subject: format!("sub-{user_id}"),
                });
                self.storage
                    .save_user(&user)
                    .await
                    .unwrap();
                user
            }

            async fn send(
                &self,
                tokens: Option<Arc<dyn PatAuthenticator>>,
                caller: &str,
                request: Request<Body>,
            ) -> (StatusCode, Value) {
                let response = user_routes_for_tests(
                    self.storage.clone(),
                    self.sessions.clone(),
                    tokens,
                    Some(self.notifications.clone()),
                    caller,
                )
                .oneshot(request)
                .await
                .unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
            }

            async fn delete(
                &self,
                tokens: Option<Arc<dyn PatAuthenticator>>,
                user_id: &str,
            ) -> (StatusCode, Value) {
                let request = Request::builder()
                    .method("DELETE")
                    .uri(format!("/v1/users/{user_id}"))
                    .body(Body::empty())
                    .unwrap();
                self.send(tokens, ADMIN, request)
                    .await
            }

            async fn set_status(
                &self,
                tokens: Option<Arc<dyn PatAuthenticator>>,
                user_id: &str,
                status: &str,
            ) -> StatusCode {
                self.update(tokens, user_id, serde_json::json!({ "status": status }))
                    .await
                    .0
            }

            /// `PUT /v1/users/{user_id}` with `body`, from the administrator.
            async fn update(
                &self,
                tokens: Option<Arc<dyn PatAuthenticator>>,
                user_id: &str,
                body: Value,
            ) -> (StatusCode, Value) {
                let request = Request::builder()
                    .method("PUT")
                    .uri(format!("/v1/users/{user_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                self.send(tokens, ADMIN, request)
                    .await
            }

            async fn put_json(
                &self,
                caller: &str,
                uri: &str,
                body: Value,
            ) -> StatusCode {
                let request = Request::builder()
                    .method("PUT")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                self.send(None, caller, request)
                    .await
                    .0
            }

            async fn upload_avatar(
                &self,
                user_id: &str,
            ) -> StatusCode {
                self.upload_avatar_bytes(user_id, "image/png", &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
                    .await
            }

            /// Uploads `bytes` as the avatar of `user_id`, sent as `sent_as`.
            async fn upload_avatar_bytes(
                &self,
                user_id: &str,
                sent_as: &str,
                bytes: &[u8],
            ) -> StatusCode {
                let boundary = "avatar-boundary";
                let mut body = format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: {sent_as}\r\n\r\n"
                )
                .into_bytes();
                body.extend_from_slice(bytes);
                body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                let request = Request::builder()
                    .method("POST")
                    .uri("/v1/profile/avatar")
                    .header("content-type", format!("multipart/form-data; boundary={boundary}"))
                    .body(Body::from(body))
                    .unwrap();
                self.send(None, user_id, request)
                    .await
                    .0
            }

            /// Uploads a valid avatar part followed by a part of `padding` bytes, streamed in chunks
            /// that each arrive after the reader has had to wait, as data on a socket does, so the
            /// avatar part can be read before the rest of the body has arrived.
            async fn upload_avatar_then_padding(
                &self,
                user_id: &str,
                padding: usize,
            ) -> StatusCode {
                let boundary = "avatar-boundary";
                let mut chunks: Vec<Vec<u8>> = vec![
                    [
                        format!(
                            "--{boundary}\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n"
                        )
                        .as_bytes(),
                        b"\x89PNG\r\n\x1a\n",
                        format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"padding\"\r\n\r\n").as_bytes(),
                    ]
                    .concat(),
                ];
                let mut left = padding;
                while left > 0 {
                    let chunk = left.min(64 * 1024);
                    chunks.push(vec![b'a'; chunk]);
                    left -= chunk;
                }
                chunks.push(format!("\r\n--{boundary}--\r\n").into_bytes());
                let stream = futures::stream::unfold((chunks.into_iter(), true), |(mut chunks, first)| async move {
                    if !first {
                        tokio::task::yield_now().await;
                    }
                    chunks
                        .next()
                        .map(|chunk| (Ok::<_, std::io::Error>(chunk), (chunks, false)))
                });
                let request = Request::builder()
                    .method("POST")
                    .uri("/v1/profile/avatar")
                    .header("content-type", format!("multipart/form-data; boundary={boundary}"))
                    .body(Body::from_stream(stream))
                    .unwrap();
                self.send(None, user_id, request)
                    .await
                    .0
            }

            /// Sends an upload whose body stops with an error after `start`, as one does when its
            /// client goes away, or `start` then `padding` bytes and the closing boundary when
            /// `cut_off` is false. Answers the status and the response text.
            async fn upload_stream(
                &self,
                user_id: &str,
                padding: usize,
                cut_off: bool,
            ) -> (StatusCode, String) {
                let boundary = "avatar-boundary";
                let start = [
                    format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n"
                    )
                    .as_bytes(),
                    b"\x89PNG\r\n\x1a\n",
                ]
                .concat();
                let mut chunks: Vec<std::io::Result<Vec<u8>>> = vec![Ok(start)];
                if cut_off {
                    chunks.push(Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "connection reset")));
                } else {
                    chunks.push(Ok(vec![b'a'; padding]));
                    chunks.push(Ok(format!("\r\n--{boundary}--\r\n").into_bytes()));
                }
                let request = Request::builder()
                    .method("POST")
                    .uri("/v1/profile/avatar")
                    .header("content-type", format!("multipart/form-data; boundary={boundary}"))
                    .body(Body::from_stream(futures::stream::iter(chunks)))
                    .unwrap();
                let response = user_routes_for_tests(
                    self.storage.clone(),
                    self.sessions.clone(),
                    None,
                    Some(self.notifications.clone()),
                    user_id,
                )
                .oneshot(request)
                .await
                .unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }

            async fn stored(
                &self,
                user_id: &str,
            ) -> Option<UserData> {
                self.storage
                    .load_user_by_id(user_id)
                    .await
                    .unwrap()
            }

            /// The notifications `user_id` has been sent.
            async fn notifications_of(
                &self,
                user_id: &str,
            ) -> usize {
                use crate::integrations::NotificationStore;
                self.notifications
                    .list_for_user(user_id, true)
                    .await
                    .unwrap()
                    .len()
            }

            fn avatar_file(
                &self,
                user_id: &str,
            ) -> std::path::PathBuf {
                self.dir
                    .path()
                    .join("avatars")
                    .join(format!("{user_id}.png"))
            }
        }

        /// Records the users whose tokens were revoked, and fails the revocation when told to.
        struct RecordingTokens {
            revoked_for: std::sync::Mutex<Vec<String>>,
            fails: bool,
        }

        impl RecordingTokens {
            fn new(fails: bool) -> Arc<Self> {
                Arc::new(Self {
                    revoked_for: std::sync::Mutex::new(Vec::new()),
                    fails,
                })
            }

            fn revoked_for(&self) -> Vec<String> {
                self.revoked_for
                    .lock()
                    .unwrap()
                    .clone()
            }
        }

        #[async_trait::async_trait]
        impl PatAuthenticator for RecordingTokens {
            async fn authenticate(
                &self,
                _token: &str,
            ) -> Option<PatPrincipal> {
                None
            }

            async fn revoke_for_user(
                &self,
                user_id: &str,
            ) -> std::io::Result<usize> {
                if self.fails {
                    return Err(std::io::Error::other("token store unavailable"));
                }
                self.revoked_for
                    .lock()
                    .unwrap()
                    .push(user_id.to_string());
                Ok(1)
            }
        }

        #[tokio::test]
        async fn deleting_a_passkey_user_answers_removed_ends_their_sessions_and_removes_the_record() {
            let fixture = fixture().await;
            let member = fixture
                .member("member-1", UserStatus::Approved, false)
                .await;
            let session = fixture
                .sessions
                .create_session(member.username.clone(), member.user_id.clone())
                .await;

            let (status, body) = fixture
                .delete(None, "member-1")
                .await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, serde_json::json!({ "outcome": "removed" }));
            assert!(
                fixture
                    .stored("member-1")
                    .await
                    .is_none()
            );
            assert!(
                fixture
                    .sessions
                    .validate_session(&session)
                    .await
                    .is_none()
            );
        }

        #[tokio::test]
        async fn deleting_an_oidc_user_answers_disabled_and_again_for_a_repeat() {
            let fixture = fixture().await;
            fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;

            let (first, first_body) = fixture
                .delete(None, "oidc-1")
                .await;
            let (repeat, repeat_body) = fixture
                .delete(None, "oidc-1")
                .await;

            assert_eq!((first, first_body["outcome"].as_str()), (StatusCode::OK, Some("disabled")));
            assert_eq!((repeat, repeat_body["outcome"].as_str()), (StatusCode::OK, Some("disabled")));
            let kept = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            assert_eq!(kept.status, UserStatus::Disabled);
            assert!(kept.deleted_at.is_some());
        }

        #[tokio::test]
        async fn deleting_a_missing_user_answers_not_found_without_an_outcome() {
            let fixture = fixture().await;

            let (status, body) = fixture
                .delete(None, "ghost")
                .await;

            assert_eq!(status, StatusCode::NOT_FOUND);
            assert!(body.get("outcome").is_none());
        }

        #[tokio::test]
        async fn deleting_a_user_revokes_the_access_tokens_they_hold_and_no_others() {
            let fixture = fixture().await;
            fixture
                .member("member-1", UserStatus::Approved, true)
                .await;
            let tokens = Arc::new(
                FsAccessTokenStore::new(
                    fixture
                        .dir
                        .path()
                        .join("tokens"),
                )
                .await
                .unwrap(),
            );
            let mut secrets = Vec::new();
            for bound_to in ["member-1", ADMIN] {
                let (id, secret) = crate::access_tokens::generate_token();
                tokens
                    .create(crate::access_tokens::AccessToken {
                        id,
                        name: "service".to_string(),
                        description: String::new(),
                        token_hash: hash_secret(&secret),
                        user_id: bound_to.to_string(),
                        scopes: Vec::new(),
                        resource_pattern: None,
                        required_headers: Vec::new(),
                        created_by: ADMIN.to_string(),
                        parent_token_id: None,
                        delegation_depth: 0,
                        created_at: chrono::Utc::now(),
                        last_used_at: None,
                        expires_at: None,
                        revoked_at: None,
                        rotation_generation: 0,
                        rotated_at: None,
                        rotated_by: None,
                    })
                    .await
                    .unwrap();
                secrets.push(secret);
            }

            let (status, _) = fixture
                .delete(Some(tokens.clone()), "member-1")
                .await;

            assert_eq!(status, StatusCode::OK);
            assert!(
                tokens
                    .authenticate(&secrets[0])
                    .await
                    .is_none(),
                "the deleted user's token is revoked"
            );
            assert!(
                tokens
                    .authenticate(&secrets[1])
                    .await
                    .is_some(),
                "another user's token still works"
            );
        }

        #[tokio::test]
        async fn a_delete_whose_token_revocation_fails_answers_500_and_leaves_the_user_unchanged() {
            let fixture = fixture().await;
            fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;

            let (status, body) = fixture
                .delete(Some(RecordingTokens::new(true)), "oidc-1")
                .await;

            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert!(body.get("outcome").is_none());
            let stored = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            assert_eq!(stored.status, UserStatus::Approved);
            assert!(stored.deleted_at.is_none());
        }

        #[tokio::test]
        async fn restoring_a_kept_record_revokes_its_tokens_and_earlier_sessions() {
            let fixture = fixture().await;
            let member = fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;
            let earlier_session = fixture
                .sessions
                .create_session(member.username.clone(), member.user_id.clone())
                .await;
            fixture
                .storage
                .delete_user("oidc-1")
                .await
                .unwrap();
            let tokens = RecordingTokens::new(false);

            let (status, body) = fixture
                .update(Some(tokens.clone()), "oidc-1", serde_json::json!({ "status": "approved", "restore": true }))
                .await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(body["deleted"], false, "{body}");
            assert_eq!(tokens.revoked_for(), vec!["oidc-1".to_string()]);
            assert!(
                fixture
                    .sessions
                    .validate_session(&earlier_session)
                    .await
                    .is_none(),
                "a session from before the delete does not come back"
            );
            let approved = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            assert_eq!(approved.status, UserStatus::Approved);
            assert!(approved.deleted_at.is_none());
        }

        #[tokio::test]
        async fn approving_a_kept_record_without_a_restore_is_refused_as_deleted_and_changes_nothing() {
            let fixture = fixture().await;
            let member = fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;
            let earlier_session = fixture
                .sessions
                .create_session(member.username.clone(), member.user_id.clone())
                .await;
            fixture
                .storage
                .delete_user("oidc-1")
                .await
                .unwrap();
            let kept = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            let tokens = RecordingTokens::new(false);

            let (status, body) = fixture
                .update(
                    Some(tokens.clone()),
                    "oidc-1",
                    serde_json::json!({ "status": "approved", "role": "user", "first_name": "Ada" }),
                )
                .await;

            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(
                body,
                serde_json::json!({
                    "error": "user_deleted",
                    "message": "This user was deleted. Reload the page to restore them.",
                })
            );
            assert!(
                tokens
                    .revoked_for()
                    .is_empty(),
                "a refused approval revokes nothing"
            );
            let after = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            assert_eq!((after.status, after.role, after.first_name), (kept.status, kept.role, None));
            assert_eq!(after.deleted_at, kept.deleted_at);
            assert!(
                fixture
                    .sessions
                    .validate_session(&earlier_session)
                    .await
                    .is_some(),
                "a refused approval ends no session: only a restore does"
            );
        }

        #[tokio::test]
        async fn a_restore_of_a_user_who_was_not_deleted_approves_them_and_revokes_nothing() {
            let fixture = fixture().await;
            fixture
                .member("disabled-1", UserStatus::Disabled, true)
                .await;
            let tokens = RecordingTokens::new(false);

            let (status, body) = fixture
                .update(
                    Some(tokens.clone()),
                    "disabled-1",
                    serde_json::json!({ "status": "approved", "restore": true }),
                )
                .await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!((body["status"].as_str(), body["deleted"].as_bool()), (Some("approved"), Some(false)));
            assert!(
                tokens
                    .revoked_for()
                    .is_empty()
            );
        }

        /// The `user.approved` events raised for `user_id`.
        fn approvals_of(user_id: &str) -> usize {
            crate::integrations::delivery::dispatch::dispatched::with("USER_ID", user_id)
                .iter()
                .filter(|event| *event == "user.approved")
                .count()
        }

        #[tokio::test]
        async fn approving_a_user_awaiting_approval_sends_one_welcome_and_raises_approved_once() {
            let fixture = fixture().await;
            let user_id = format!("awaiting-{}", uuid::Uuid::new_v4());
            fixture
                .member(&user_id, UserStatus::New, false)
                .await;

            let status = fixture
                .set_status(None, &user_id, "approved")
                .await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                fixture
                    .notifications_of(&user_id)
                    .await,
                1,
                "the welcome notification"
            );
            assert_eq!(approvals_of(&user_id), 1);
        }

        #[tokio::test]
        async fn restoring_a_kept_record_set_to_new_sends_no_welcome_and_raises_approved_once() {
            let fixture = fixture().await;
            let user_id = format!("kept-new-{}", uuid::Uuid::new_v4());
            fixture
                .member(&user_id, UserStatus::Approved, true)
                .await;
            fixture
                .storage
                .delete_user(&user_id)
                .await
                .unwrap();
            assert_eq!(
                fixture
                    .set_status(None, &user_id, "new")
                    .await,
                StatusCode::OK
            );
            let kept = fixture
                .stored(&user_id)
                .await
                .unwrap();
            assert_eq!(kept.status, UserStatus::New);
            assert!(kept.deleted_at.is_some(), "setting the status alone leaves the record deleted");

            let (status, body) = fixture
                .update(None, &user_id, serde_json::json!({ "status": "approved", "restore": true }))
                .await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!((body["status"].as_str(), body["deleted"].as_bool()), (Some("approved"), Some(false)));
            assert_eq!(
                fixture
                    .notifications_of(&user_id)
                    .await,
                0,
                "a restore sends no welcome notification"
            );
            assert_eq!(approvals_of(&user_id), 1);
        }

        #[tokio::test]
        async fn approving_a_disabled_user_who_was_not_deleted_revokes_nothing() {
            let fixture = fixture().await;
            fixture
                .member("disabled-1", UserStatus::Disabled, true)
                .await;
            let tokens = RecordingTokens::new(false);

            let status = fixture
                .set_status(Some(tokens.clone()), "disabled-1", "approved")
                .await;

            assert_eq!(status, StatusCode::OK);
            assert!(
                tokens
                    .revoked_for()
                    .is_empty()
            );
        }

        #[tokio::test]
        async fn an_approved_user_can_update_their_profile() {
            let fixture = fixture().await;
            fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;

            let status = fixture
                .put_json("oidc-1", "/v1/profile", serde_json::json!({ "first_name": "Ada" }))
                .await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                fixture
                    .stored("oidc-1")
                    .await
                    .unwrap()
                    .first_name
                    .as_deref(),
                Some("Ada")
            );
        }

        #[tokio::test]
        async fn a_profile_update_from_a_deleted_user_is_refused_and_writes_nothing() {
            let fixture = fixture().await;
            fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;
            fixture
                .storage
                .delete_user("oidc-1")
                .await
                .unwrap();

            let status = fixture
                .put_json(
                    "oidc-1",
                    "/v1/profile",
                    serde_json::json!({ "first_name": "Ada", "email": "ada@example.com", "job_title": "Engineer" }),
                )
                .await;

            assert_eq!(status, StatusCode::NOT_FOUND);
            let kept = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            assert!(kept.deleted_at.is_some());
            assert_eq!((kept.first_name, kept.email, kept.job_title), (None, None, None));
        }

        #[tokio::test]
        async fn a_kept_record_takes_profile_fields_from_an_administrator_only_once_approved_again() {
            let fixture = fixture().await;
            fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;
            fixture
                .storage
                .delete_user("oidc-1")
                .await
                .unwrap();

            let still_deleted = fixture
                .put_json(
                    ADMIN,
                    "/v1/users/oidc-1",
                    serde_json::json!({ "role": "poweruser", "status": "disabled", "first_name": "Ada" }),
                )
                .await;
            let kept = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            let not_restored = fixture
                .put_json(ADMIN, "/v1/users/oidc-1", serde_json::json!({ "status": "approved", "first_name": "Ada" }))
                .await;
            let refused = fixture
                .stored("oidc-1")
                .await
                .unwrap();
            let approved = fixture
                .put_json(
                    ADMIN,
                    "/v1/users/oidc-1",
                    serde_json::json!({ "status": "approved", "restore": true, "first_name": "Ada" }),
                )
                .await;
            let back = fixture
                .stored("oidc-1")
                .await
                .unwrap();

            assert_eq!(not_restored, StatusCode::CONFLICT);
            assert_eq!(refused.first_name, None, "a refused approval writes no profile field");
            assert_eq!(still_deleted, StatusCode::OK);
            assert_eq!((kept.role, kept.first_name), (UserRole::PowerUser, None), "the role is set, no profile field");
            assert!(kept.deleted_at.is_some());
            assert_eq!(approved, StatusCode::OK);
            assert_eq!(back.first_name.as_deref(), Some("Ada"));
            assert!(back.deleted_at.is_none());
        }

        #[tokio::test]
        async fn an_approved_user_can_upload_an_avatar() {
            let fixture = fixture().await;
            fixture
                .member("member-1", UserStatus::Approved, false)
                .await;

            let status = fixture
                .upload_avatar("member-1")
                .await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                fixture
                    .stored("member-1")
                    .await
                    .unwrap()
                    .avatar_path
                    .as_deref(),
                Some("avatars/member-1.png")
            );
            assert!(
                fixture
                    .avatar_file("member-1")
                    .exists()
            );
        }

        /// The avatar files stored for `user_id`, by name.
        fn avatar_files_of(
            fixture: &Fixture,
            user_id: &str,
        ) -> Vec<String> {
            let Ok(entries) = std::fs::read_dir(
                fixture
                    .dir
                    .path()
                    .join("avatars"),
            ) else {
                return Vec::new();
            };
            let mut names: Vec<String> = entries
                .map(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|name| name.starts_with(&format!("{user_id}.")))
                .collect();
            names.sort();
            names
        }

        #[tokio::test]
        async fn an_avatar_is_stored_as_the_image_its_bytes_are_whatever_type_it_is_sent_as() {
            let fixture = fixture().await;
            fixture
                .member("member-1", UserStatus::Approved, false)
                .await;

            for (bytes, sent_as, stored) in [
                (&b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..], "text/html", "avatars/member-1.png"),
                (&b"\xff\xd8\xff\xe0\0\x10JFIF"[..], "image/png", "avatars/member-1.jpg"),
                (&b"GIF89a\x01\0\x01\0"[..], "image/svg+xml", "avatars/member-1.gif"),
                (&b"RIFF\x24\0\0\0WEBPVP8 "[..], "application/octet-stream", "avatars/member-1.webp"),
            ] {
                let status = fixture
                    .upload_avatar_bytes("member-1", sent_as, bytes)
                    .await;

                assert_eq!(status, StatusCode::OK, "{stored}");
                assert_eq!(
                    fixture
                        .stored("member-1")
                        .await
                        .unwrap()
                        .avatar_path
                        .as_deref(),
                    Some(stored)
                );
                assert_eq!(
                    std::fs::read(
                        fixture
                            .dir
                            .path()
                            .join(stored)
                    )
                    .unwrap(),
                    bytes
                );
            }
        }

        #[tokio::test]
        async fn an_avatar_that_is_not_a_png_jpeg_gif_or_webp_image_is_refused_and_not_stored() {
            let fixture = fixture().await;
            fixture
                .member("member-1", UserStatus::Approved, false)
                .await;

            for bytes in [
                &b"<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"1\"/></svg>"[..],
                &b"<!DOCTYPE html><html><body>x</body></html>"[..],
                &b"BM\x36\0\0\0\0\0\0\0"[..],
                &b""[..],
            ] {
                let status = fixture
                    .upload_avatar_bytes("member-1", "image/png", bytes)
                    .await;

                assert_eq!(status, StatusCode::BAD_REQUEST, "{bytes:?}");
            }
            assert!(
                fixture
                    .stored("member-1")
                    .await
                    .unwrap()
                    .avatar_path
                    .is_none()
            );
            assert!(avatar_files_of(&fixture, "member-1").is_empty());
        }

        #[tokio::test]
        async fn an_avatar_over_2_mib_is_refused_and_not_stored() {
            let fixture = fixture().await;
            fixture
                .member("member-1", UserStatus::Approved, false)
                .await;
            let mut image = b"\x89PNG\r\n\x1a\n".to_vec();
            image.resize(crate::auth::avatar::MAX_AVATAR_BYTES + 1, 0);

            let over_the_limit = fixture
                .upload_avatar_bytes("member-1", "image/png", &image)
                .await;
            image.resize(crate::auth::avatar::MAX_AVATAR_UPLOAD_BYTES, 0);
            let over_the_body_limit = fixture
                .upload_avatar_bytes("member-1", "image/png", &image)
                .await;
            image.truncate(crate::auth::avatar::MAX_AVATAR_BYTES);
            let at_the_limit = fixture
                .upload_avatar_bytes("member-1", "image/png", &image)
                .await;

            assert_eq!(over_the_limit, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(over_the_body_limit, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(at_the_limit, StatusCode::OK, "2 MiB is allowed");
            assert_eq!(avatar_files_of(&fixture, "member-1"), ["member-1.png"]);
        }

        #[tokio::test]
        async fn a_body_over_the_limit_is_refused_also_when_its_avatar_part_comes_first() {
            let fixture = fixture().await;
            fixture
                .member("member-1", UserStatus::Approved, false)
                .await;

            let over_the_body_limit = fixture
                .upload_avatar_then_padding("member-1", crate::auth::avatar::MAX_AVATAR_UPLOAD_BYTES)
                .await;
            let within_it = fixture
                .upload_avatar_then_padding("member-1", 1024)
                .await;

            assert_eq!(over_the_body_limit, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(within_it, StatusCode::OK, "a small part after the avatar is read and ignored");
            assert_eq!(avatar_files_of(&fixture, "member-1"), ["member-1.png"]);
        }

        #[tokio::test]
        async fn an_upload_the_client_cuts_off_is_a_bad_request_and_one_over_the_limit_says_why() {
            let fixture = fixture().await;
            fixture
                .member("member-1", UserStatus::Approved, false)
                .await;

            let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();
            let (cut_off, cut_off_message) = fixture
                .upload_stream("member-1", 0, true)
                .await;
            let (too_large, message) = fixture
                .upload_stream("member-1", crate::auth::avatar::MAX_AVATAR_UPLOAD_BYTES, false)
                .await;

            assert_eq!(cut_off, StatusCode::BAD_REQUEST, "the client's broken upload is not a server error");
            assert_eq!(cut_off_message, UNREADABLE_UPLOAD, "the uploader is not shown the parser's error");
            let text = logs.text();
            assert!(
                text.lines()
                    .any(|line| line.contains(UNREADABLE_UPLOAD) && line.contains("error=")),
                "the parser's error is logged: {text}"
            );
            assert_eq!(too_large, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(message, crate::auth::avatar::AVATAR_TOO_LARGE);
            assert!(avatar_files_of(&fixture, "member-1").is_empty(), "nothing is stored");
        }

        #[tokio::test]
        async fn an_avatar_uploaded_for_a_deleted_user_is_refused_and_its_file_removed() {
            let fixture = fixture().await;
            fixture
                .member("oidc-1", UserStatus::Approved, true)
                .await;
            fixture
                .storage
                .delete_user("oidc-1")
                .await
                .unwrap();

            let status = fixture
                .upload_avatar("oidc-1")
                .await;

            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(
                !fixture
                    .avatar_file("oidc-1")
                    .exists(),
                "the uploaded file does not stay"
            );
            assert!(
                fixture
                    .stored("oidc-1")
                    .await
                    .unwrap()
                    .avatar_path
                    .is_none()
            );
        }
    }
}
