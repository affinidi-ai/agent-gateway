//! What a sign-in through an identity provider (SAML or OpenID Connect) did to the stored user,
//! and the user events and metrics it raises.

use std::sync::Arc;

use crate::auth::session_finalizer::{
    AuthenticatedPrincipal, FinalizedSession, SessionFinalizationError, SessionFinalizer,
};
use crate::auth::storage::UserData;
use crate::integrations::LoginMethod;
use crate::metrics::MetricsStore;

/// What a sign-in did to the stored user.
#[derive(Debug)]
pub enum SignInChange {
    Created,
    Updated { previous: Box<UserData> },
}

/// The signed-in user and what the sign-in changed.
#[derive(Debug)]
pub struct Provisioned {
    pub user: UserData,
    pub change: SignInChange,
}

impl Provisioned {
    /// Whether the sign-in changed an existing user's role.
    pub fn role_changed(&self) -> bool {
        matches!(&self.change, SignInChange::Updated { previous } if previous.role != self.user.role)
    }
}

/// The user event a sign-in raises for what it saved.
#[derive(Debug)]
pub enum UserChange<'a> {
    Created(&'a UserData),
    Updated { old: &'a UserData, new: &'a UserData },
}

/// The user event a sign-in raises once it has saved the user: `user.created` for a new user, or
/// `user.updated` when the sign-in changed what user events report. `None` when it changed
/// nothing they report.
pub fn user_change(provisioned: &Provisioned) -> Option<UserChange<'_>> {
    let user = &provisioned.user;
    match &provisioned.change {
        SignInChange::Created => Some(UserChange::Created(user)),
        SignInChange::Updated { previous } if changes_reported_state(previous, user) => Some(UserChange::Updated {
            old: previous.as_ref(),
            new: user,
        }),
        SignInChange::Updated { .. } => None,
    }
}

/// Whether the role, status or primary flag changed: the parts of a user that user events
/// report and that a sign-in can change.
fn changes_reported_state(
    old: &UserData,
    new: &UserData,
) -> bool {
    old.role != new.role || old.status != new.status || old.is_primary != new.is_primary
}

/// Finish a SAML or OIDC sign-in that has saved the user: raise its user change at once
/// ([`raise_user_change`]), open its session through `finalizer`, and raise `user.login` only
/// once the session is open. A sign-in whose session cannot be opened still reports the change,
/// which a retry would not see again, and never reports a login.
pub(crate) async fn finish_sign_in(
    provisioned: &Provisioned,
    principal: AuthenticatedPrincipal,
    finalizer: &dyn SessionFinalizer,
    method: LoginMethod,
    metric_store: Option<Arc<MetricsStore>>,
) -> Result<FinalizedSession, SessionFinalizationError> {
    raise_user_change(provisioned, metric_store.as_ref());
    let finalized = finalizer
        .finalize_session(principal)
        .await?;
    raise_login(&provisioned.user, method, metric_store);
    Ok(finalized)
}

/// Raise the user event of a sign-in that has saved the user ([`user_change`]), delivered in the
/// background, and count a created user in the metrics.
fn raise_user_change(
    provisioned: &Provisioned,
    metric_store: Option<&Arc<MetricsStore>>,
) {
    match user_change(provisioned) {
        Some(UserChange::Created(user)) => {
            crate::integrations::trigger_user_created(user);
            if let Some(metrics) = metric_store.cloned() {
                let user_role = user.role.to_string();
                tokio::spawn(async move {
                    metrics
                        .record_user_event("created", &user_role)
                        .await;
                });
            }
        }
        Some(UserChange::Updated { old, new }) => crate::integrations::trigger_user_updated(old, new),
        None => {}
    }
}

/// Raise `user.login` for a completed sign-in, delivered in the background, and count the
/// sign-in in the metrics.
fn raise_login(
    user: &UserData,
    method: LoginMethod,
    metric_store: Option<Arc<MetricsStore>>,
) {
    crate::integrations::trigger_user_login(user, method);
    if let Some(metrics) = metric_store {
        let user_role = user.role.to_string();
        tokio::spawn(async move {
            metrics
                .record_user_login(&user_role)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::types::{UserRole, UserStatus};

    fn user(role: UserRole) -> UserData {
        let now = chrono::Utc::now();
        UserData {
            user_id: "u-1".to_string(),
            username: "jane".to_string(),
            passkeys: Vec::new(),
            role,
            status: UserStatus::Approved,
            is_primary: false,
            first_name: Some("Jane".to_string()),
            last_name: None,
            email: Some("jane@example.test".to_string()),
            department: None,
            job_title: None,
            avatar_path: None,
            created_at: now,
            updated_at: now,
            last_logged_in: Some(now),
            saml_id: Some("saml-1".to_string()),
            oidc: None,
            deleted_at: None,
        }
    }

    #[test]
    fn a_created_user_raises_created() {
        let provisioned = Provisioned {
            user: user(UserRole::User),
            change: SignInChange::Created,
        };

        let change = user_change(&provisioned);

        assert!(matches!(change, Some(UserChange::Created(created)) if created.user_id == "u-1"));
        assert!(!provisioned.role_changed(), "a new user had no role to change");
    }

    #[test]
    fn a_role_change_raises_updated() {
        let previous = user(UserRole::User);
        let mut current = previous.clone();
        current.role = UserRole::PowerUser;
        let provisioned = Provisioned {
            user: current,
            change: SignInChange::Updated { previous: Box::new(previous) },
        };

        match user_change(&provisioned) {
            Some(UserChange::Updated { old, new }) => {
                assert_eq!(old.role, UserRole::User);
                assert_eq!(new.role, UserRole::PowerUser);
            }
            other => panic!("expected updated, got {other:?}"),
        }
        assert!(provisioned.role_changed());
    }

    /// A session finalizer that opens a session, or fails to.
    struct Finalizer {
        fails: bool,
    }

    #[async_trait::async_trait]
    impl SessionFinalizer for Finalizer {
        fn session_timeout_seconds(&self) -> u64 {
            0
        }

        async fn finalize_session(
            &self,
            _principal: AuthenticatedPrincipal,
        ) -> Result<FinalizedSession, SessionFinalizationError> {
            if self.fails {
                return Err(SessionFinalizationError::Http(axum::http::StatusCode::INTERNAL_SERVER_ERROR));
            }
            Ok(FinalizedSession {
                headers: axum::http::HeaderMap::new(),
                session_token: "session-token".to_string(),
                consent_required: false,
            })
        }
    }

    /// A sign-in of a user with a fresh id, that created the user or changed their role.
    fn signed_in(created: bool) -> Provisioned {
        let mut current = user(UserRole::PowerUser);
        current.user_id = uuid::Uuid::new_v4().to_string();
        let change = if created {
            SignInChange::Created
        } else {
            let mut previous = current.clone();
            previous.role = UserRole::User;
            SignInChange::Updated { previous: Box::new(previous) }
        };
        Provisioned { user: current, change }
    }

    /// Finish `provisioned` through a finalizer that `fails` or not, and return whether it opened
    /// a session and the user events it raised, in order.
    async fn finished(
        provisioned: &Provisioned,
        fails: bool,
    ) -> (bool, Vec<String>) {
        let user = &provisioned.user;
        let principal = AuthenticatedPrincipal::new(user.username.clone(), user.user_id.clone());
        let opened = finish_sign_in(provisioned, principal, &Finalizer { fails }, LoginMethod::Oidc, None)
            .await
            .is_ok();
        (opened, crate::integrations::delivery::dispatch::dispatched::with("USER_ID", &user.user_id))
    }

    #[tokio::test]
    async fn a_sign_in_whose_session_cannot_be_opened_raises_its_user_change_and_no_login() {
        for (created, change) in [(true, "user.created"), (false, "user.updated")] {
            let provisioned = signed_in(created);

            let (opened, events) = finished(&provisioned, true).await;

            assert!(!opened);
            assert_eq!(events, [change]);
        }
    }

    #[tokio::test]
    async fn a_sign_in_that_opens_its_session_raises_its_user_change_then_the_login() {
        for (created, change) in [(true, "user.created"), (false, "user.updated")] {
            let provisioned = signed_in(created);

            let (opened, events) = finished(&provisioned, false).await;

            assert!(opened);
            assert_eq!(events, [change, "user.login"]);
        }
    }

    #[test]
    fn a_sign_in_that_changes_only_profile_details_raises_no_user_change() {
        let previous = user(UserRole::User);
        let mut current = previous.clone();
        current.first_name = Some("Janet".to_string());
        current.updated_at = previous.updated_at + chrono::Duration::minutes(5);
        current.last_logged_in = Some(current.updated_at);
        let provisioned = Provisioned {
            user: current,
            change: SignInChange::Updated { previous: Box::new(previous) },
        };

        assert!(user_change(&provisioned).is_none());
        assert!(!provisioned.role_changed());
    }
}
