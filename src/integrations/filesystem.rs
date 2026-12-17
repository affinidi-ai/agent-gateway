pub use super::NotificationStore;
use crate::storage::filesystem::{StorableEntity, StorageBackend, cached_storage};
use anyhow::Result;
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

use super::types::{Notification, WelcomeTemplate};
use crate::auth::storage::PasskeyStorage;

/// Implement StorableEntity for Notification to use generic filesystem storage
impl StorableEntity for Notification {
    fn id(&self) -> &str {
        &self.id
    }
}

// Default admin welcome template
const DEFAULT_ADMIN_WELCOME: &str = include_str!("admin_welcome.json");

// Default user welcome template
const DEFAULT_USER_WELCOME: &str = include_str!("user_welcome.json");

/// Filesystem-based implementation of NotificationStore
pub struct FileSystemNotificationStore {
    storage: Box<dyn StorageBackend<Notification>>,
    admin_welcome_path: PathBuf,
    user_welcome_path: PathBuf,
    users: Option<Arc<PasskeyStorage>>,
}

impl FileSystemNotificationStore {
    /// Create a new FileSystemNotificationStore
    pub async fn new(
        storage_dir: PathBuf,
        templates_dir: PathBuf,
        users: Option<Arc<PasskeyStorage>>,
    ) -> Result<Self> {
        // Create storage directory if it doesn't exist
        tokio::fs::create_dir_all(&storage_dir).await?;

        // Create templates directory if it doesn't exist
        tokio::fs::create_dir_all(&templates_dir).await?;

        let admin_welcome_path = templates_dir.join("admin_welcome.json");
        let user_welcome_path = templates_dir.join("user_welcome.json");

        // Initialize generic storage
        let storage = cached_storage(storage_dir, "notification").await?;

        let store = Self {
            storage,
            admin_welcome_path,
            user_welcome_path,
            users,
        };

        // Initialize default templates if they don't exist
        if !store
            .admin_welcome_path
            .exists()
        {
            tokio::fs::write(&store.admin_welcome_path, DEFAULT_ADMIN_WELCOME).await?;
        }
        if !store
            .user_welcome_path
            .exists()
        {
            tokio::fs::write(&store.user_welcome_path, DEFAULT_USER_WELCOME).await?;
        }

        Ok(store)
    }

    /// Sends a copy of `notification` to every approved administrator. Notifications are listed
    /// per user, so one addressed to no real user is never seen.
    pub async fn notify_administrators(
        &self,
        notification: &Notification,
    ) -> Result<()> {
        let Some(users) = &self.users else {
            anyhow::bail!("no user store to find the administrators in");
        };
        for user_id in users
            .approved_administrator_ids()
            .await?
        {
            let copy = Notification {
                id: uuid::Uuid::new_v4().to_string(),
                user_id,
                ..notification.clone()
            };
            self.storage
                .save(&copy)
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl NotificationStore for FileSystemNotificationStore {
    async fn create(
        &self,
        notification: &Notification,
    ) -> Result<()> {
        self.storage
            .save(notification)
            .await
    }

    async fn get(
        &self,
        user_id: &str,
        id: &str,
    ) -> Result<Option<Notification>> {
        if let Some(notification) = self.storage.get(id).await?
            && notification.user_id == user_id
        {
            return Ok(Some(notification));
        }
        Ok(None)
    }

    async fn list_for_user(
        &self,
        user_id: &str,
        include_deleted: bool,
    ) -> Result<Vec<Notification>> {
        let all_notifications = self
            .storage
            .list_all()
            .await?;

        info!("Storage contains {} notifications total", all_notifications.len());
        for notif in all_notifications.iter() {
            info!("  Notification {}: user_id={}, status={:?}", notif.id, notif.user_id, notif.status);
        }

        let mut notifications: Vec<Notification> = all_notifications
            .into_iter()
            .filter(|n| n.user_id == user_id)
            .collect();

        info!("Found {} notifications matching user_id: {}", notifications.len(), user_id);

        // Filter out deleted notifications if requested
        if !include_deleted {
            notifications.retain(|n| n.status != super::types::NotificationStatus::Deleted);
        }

        // Sort by created_at descending (newest first)
        notifications.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
        });

        Ok(notifications)
    }

    async fn delete(
        &self,
        user_id: &str,
        id: &str,
    ) -> Result<()> {
        if let Some(notification) = self.storage.get(id).await? {
            // Verify ownership
            if notification.user_id != user_id {
                return Err(anyhow::anyhow!("Unauthorized: notification belongs to different user"));
            }

            let mut notification = notification;
            // Soft delete - mark as deleted
            notification.status = super::types::NotificationStatus::Deleted;
            notification.updated_at = chrono::Utc::now();

            // Write to storage
            self.storage
                .save(&notification)
                .await?;
        }

        Ok(())
    }

    async fn update(
        &self,
        notification: &Notification,
    ) -> Result<()> {
        self.storage
            .save(notification)
            .await
    }

    async fn count_unread(
        &self,
        user_id: &str,
    ) -> Result<usize> {
        let all_notifications = self
            .storage
            .list_all()
            .await?;
        let count = all_notifications
            .iter()
            .filter(|n| n.user_id == user_id && n.status == super::types::NotificationStatus::New)
            .count();
        Ok(count)
    }

    async fn create_admin_welcome_notification(
        &self,
        user_id: &str,
    ) -> Result<()> {
        info!("Creating admin welcome notification for user_id: {}", user_id);

        // Load admin welcome template
        let content = tokio::fs::read_to_string(&self.admin_welcome_path)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read admin welcome template: {}", e))?;

        let template: WelcomeTemplate = serde_json::from_str(&content)?;

        info!("Admin welcome template loaded: title='{}', message length={}", template.title, template.message.len());

        let mut notification = Notification::new(
            crate::integrations::types::NotificationType::System,
            template.title,
            template.message,
            serde_json::json!({}),
        );
        notification.user_id = user_id.to_string();

        info!("Storing admin welcome notification with id: {}", notification.id);
        self.create(&notification)
            .await?;
        info!("Admin welcome notification stored successfully");
        Ok(())
    }

    async fn send_user_welcome_notification(
        &self,
        user_id: &str,
    ) -> Result<()> {
        info!("Creating user welcome notification for user_id: {}", user_id);

        // Load user welcome template
        let content = tokio::fs::read_to_string(&self.user_welcome_path)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read user welcome template: {}", e))?;

        let template: WelcomeTemplate = serde_json::from_str(&content)?;

        info!("User welcome template loaded: title='{}', message length={}", template.title, template.message.len());

        let mut notification = Notification::new(
            crate::integrations::types::NotificationType::System,
            template.title,
            template.message,
            serde_json::json!({}),
        );
        notification.user_id = user_id.to_string();

        info!("Storing user welcome notification with id: {}", notification.id);
        self.create(&notification)
            .await?;
        info!("User welcome notification stored successfully");
        Ok(())
    }

    async fn get_user_welcome_template(&self) -> Result<WelcomeTemplate> {
        let content = tokio::fs::read_to_string(&self.user_welcome_path).await?;
        let template: WelcomeTemplate = serde_json::from_str(&content)?;
        Ok(template)
    }

    async fn set_user_welcome_template(
        &self,
        template: &WelcomeTemplate,
    ) -> Result<()> {
        let content = serde_json::to_string_pretty(template)?;
        tokio::fs::write(&self.user_welcome_path, content).await?;
        Ok(())
    }

    async fn send_welcome_notification(
        &self,
        user_id: &str,
        title: &str,
        message: &str,
    ) -> Result<()> {
        let mut notification = Notification::new(
            crate::integrations::types::NotificationType::System,
            title.to_string(),
            message.to_string(),
            serde_json::json!({}),
        );
        notification.user_id = user_id.to_string();
        self.create(&notification)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::storage::UserData;
    use crate::auth::{UserRole, UserStatus};

    fn user(
        user_id: &str,
        role: UserRole,
        status: UserStatus,
    ) -> UserData {
        let now = chrono::Utc::now();
        UserData {
            user_id: user_id.to_string(),
            username: user_id.to_string(),
            passkeys: vec![],
            role,
            status,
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

    #[tokio::test]
    async fn an_administrator_alert_reaches_every_approved_administrator_and_no_one_else() {
        let dir = tempfile::tempdir().unwrap();
        let users = Arc::new(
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
        let mut deleted_admin = user("deleted-admin", UserRole::Administrator, UserStatus::Approved);
        deleted_admin.deleted_at = Some(chrono::Utc::now());
        for user in [
            user("admin-1", UserRole::Administrator, UserStatus::Approved),
            user("admin-2", UserRole::Administrator, UserStatus::Approved),
            user("pending-admin", UserRole::Administrator, UserStatus::New),
            deleted_admin,
            user("operator", UserRole::User, UserStatus::Approved),
        ] {
            users
                .save_user(&user)
                .await
                .unwrap();
        }
        let store = FileSystemNotificationStore::new(
            dir.path()
                .join("notifications"),
            dir.path().join("templates"),
            Some(users),
        )
        .await
        .unwrap();

        store
            .notify_administrators(&Notification::new(
                crate::integrations::types::NotificationType::System,
                "Alert".to_string(),
                "Something happened".to_string(),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        for (user_id, expected) in
            [("admin-1", 1), ("admin-2", 1), ("pending-admin", 0), ("deleted-admin", 0), ("operator", 0), ("admin", 0)]
        {
            let seen = store
                .list_for_user(user_id, false)
                .await
                .unwrap();
            assert_eq!(seen.len(), expected, "{user_id}");
        }
    }
}
