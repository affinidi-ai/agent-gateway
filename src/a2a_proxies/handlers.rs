use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::{Extension, Json, extract::Path, http::StatusCode};
use std::sync::Arc;

use super::A2aProxyStore;
use super::types::{A2aProxy, A2aProxyBackend, CreateA2aProxyRequest, UpdateA2aProxyRequest};
use crate::auth_manager::middleware::{AuthGuardOk, RbacGuard, caller_allows};
use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::config::credential_policy::RuleMode;
use crate::rbac::Feature;
use crate::secrets::SecretsStore;
use crate::tenancy::{
    PatTenantContext, ResourceKind, breaks_tenant_isolation, can_access, can_mutate, can_reference_with_rule,
    scope_allows_resource, tenant_for_create,
};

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

pub(crate) const SECRET_CHOICE_FORBIDDEN: &str =
    "choosing the secret an A2A proxy sends, or where it sends it, requires the secrets.view permission";

/// The management caller of an A2A proxy save, as the session and access-token middleware
/// describe it. A proxy sends its secret to its base URL on every request, so a save that
/// chooses the secret or the base URL asks this caller for `secrets.view` on top of
/// `a2a_proxies.edit`.
pub struct ProxyEditor {
    guard: Option<RbacGuard>,
    user_id: Option<String>,
    pat: Option<PatContext>,
    #[cfg(test)]
    _users: Option<Arc<tempfile::TempDir>>,
}

impl ProxyEditor {
    /// Refuses the save, with `403`, unless the caller may choose the secret a proxy sends and
    /// where it sends it. A request without an RBAC guard or an authenticated user may not.
    async fn require_secret_choice(
        &self,
        proxy_id: &str,
    ) -> Result<(), (StatusCode, String)> {
        if caller_allows(self.guard.as_ref(), self.user_id.as_deref(), self.pat.as_ref(), &Feature::SecretsView).await {
            return Ok(());
        }
        tracing::warn!(
            user_id = ?self.user_id,
            proxy_id = %proxy_id,
            "A2A proxy save refused: choosing its secret or base URL needs secrets.view"
        );
        Err((StatusCode::FORBIDDEN, SECRET_CHOICE_FORBIDDEN.to_string()))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ProxyEditor {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self {
            guard: parts
                .extensions
                .get::<RbacGuard>()
                .cloned(),
            user_id: parts
                .extensions
                .get::<AuthGuardOk>()
                .map(|AuthGuardOk(user_id)| user_id.clone()),
            pat: parts
                .extensions
                .get::<PatContext>()
                .cloned(),
            #[cfg(test)]
            _users: None,
        })
    }
}

/// Does `backend` send the secret `previous` named to the same base URL?
fn keeps_secret_destination(
    previous: &A2aProxyBackend,
    backend: &A2aProxyBackend,
) -> bool {
    match (previous, backend) {
        (A2aProxyBackend::CopilotDirectLine(previous), A2aProxyBackend::CopilotDirectLine(backend)) => {
            previous.secret_id == backend.secret_id && previous.base_url == backend.base_url
        }
    }
}

/// The backend secret must belong to the proxy's tenant. A tenant proxy that `previous`, the
/// stored backend, already sent an appliance-wide secret to the same base URL keeps it while
/// `tenant_credential_isolation` is `warn`.
async fn validate_backend_secret(
    secrets_store: Option<&Arc<dyn SecretsStore>>,
    tenant_id: Option<&str>,
    backend: &A2aProxyBackend,
    previous: Option<&A2aProxyBackend>,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> Result<(), (StatusCode, String)> {
    let secrets_store = secrets_store
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Secrets store is not configured".to_string()))?;
    let secret_id = match backend {
        A2aProxyBackend::CopilotDirectLine(config) => config.secret_id.as_str(),
    };
    let mode = if previous.is_some_and(|previous| keeps_secret_destination(previous, backend)) {
        crate::config::credential_policy::credential_policy().tenant_credential_isolation
    } else {
        RuleMode::Enforce
    };
    let secret = secrets_store
        .get_by_secret_id(secret_id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "A2A proxy secret is not accessible".to_string()))?;
    if !can_reference_with_rule(tenant_id, secret.tenant_id.as_deref(), mode)
        || !scope_allows_resource(
            resource_scope(scope),
            tenant_context(context),
            ResourceKind::Secrets,
            &secret.secret_id,
        )
    {
        return Err((StatusCode::BAD_REQUEST, "A2A proxy secret is not accessible".to_string()));
    }
    if breaks_tenant_isolation(tenant_id, secret.tenant_id.as_deref()) {
        tracing::warn!(
            tenant_id = ?tenant_id,
            secret_id = %secret.secret_id,
            "A2A proxy keeps an appliance-wide Direct Line secret; refused once tenant_credential_isolation is enforce"
        );
    }
    Ok(())
}

pub async fn list_a2a_proxies<S: A2aProxyStore>(
    Extension(store): Extension<Arc<S>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<A2aProxy>>, (StatusCode, String)> {
    let mut proxies = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let context = tenant_context(&context);
    let scope = resource_scope(&scope);
    proxies.retain(|proxy| {
        can_access(proxy.tenant_id.as_deref(), context)
            && scope_allows_resource(scope, context, ResourceKind::A2aProxies, &proxy.id)
    });
    Ok(Json(proxies))
}

pub async fn get_a2a_proxy<S: A2aProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<A2aProxy>, (StatusCode, String)> {
    let proxy = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "A2A Proxy not found".to_string()))?;
    if !can_access(proxy.tenant_id.as_deref(), tenant_context(&context))
        || !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::A2aProxies, &proxy.id)
    {
        return Err((StatusCode::NOT_FOUND, "A2A Proxy not found".to_string()));
    }
    Ok(Json(proxy))
}

pub async fn create_a2a_proxy<S: A2aProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(secrets_store): Extension<Option<Arc<dyn SecretsStore>>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    editor: ProxyEditor,
    Json(mut request): Json<CreateA2aProxyRequest>,
) -> Result<Json<A2aProxy>, (StatusCode, String)> {
    request.tenant_id = tenant_for_create(request.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| (StatusCode::FORBIDDEN, message.to_string()))?;
    crate::config::enforce_add("proxies.a2a")
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e.message()))?;
    let mut proxy = A2aProxy::new(request.name, request.description, request.backend, request.agent_card);
    proxy.tenant_id = request.tenant_id;
    if !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::A2aProxies, &proxy.id) {
        return Err((StatusCode::FORBIDDEN, "A2A Proxy is outside this token's permitted scope".into()));
    }
    editor
        .require_secret_choice(&proxy.id)
        .await?;
    proxy.agent_identity = request.agent_identity;
    let _bindings = crate::identity::handlers::surface_grants::hold_provider_bindings().await;
    validate_backend_secret(secrets_store.as_ref(), proxy.tenant_id.as_deref(), &proxy.backend, None, &context, &scope)
        .await?;
    proxy
        .validate()
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    store
        .create(&proxy)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::proxy::agent_card_cache::invalidate_all();

    Ok(Json(proxy))
}

/// Held by an A2A proxy update, a delete and a move of a proxy to another tenant, from the read of
/// the stored proxy to its write ([`hold_a2a_proxy_updates`]), so the `secrets.view` check compares
/// the request with the backend it replaces, a move checks the secret the proxy names when it
/// moves, and none writes back what another changed or deleted meanwhile.
static A2A_PROXY_UPDATES: std::sync::LazyLock<tokio::sync::Mutex<()>> = std::sync::LazyLock::new(Default::default);

/// [`A2A_PROXY_UPDATES`], held until this is dropped.
pub(crate) struct A2aProxyUpdates {
    _held: tokio::sync::MutexGuard<'static, ()>,
}

/// Hold [`A2A_PROXY_UPDATES`] until the guard is dropped.
pub(crate) async fn hold_a2a_proxy_updates() -> A2aProxyUpdates {
    A2aProxyUpdates {
        _held: A2A_PROXY_UPDATES.lock().await,
    }
}

pub async fn update_a2a_proxy<S: A2aProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(secrets_store): Extension<Option<Arc<dyn SecretsStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    editor: ProxyEditor,
    Json(request): Json<UpdateA2aProxyRequest>,
) -> Result<Json<A2aProxy>, (StatusCode, String)> {
    let _updating = hold_a2a_proxy_updates().await;
    let mut proxy = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "A2A Proxy not found".to_string()))?;
    if !can_access(proxy.tenant_id.as_deref(), tenant_context(&context))
        || !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::A2aProxies, &proxy.id)
    {
        return Err((StatusCode::NOT_FOUND, "A2A Proxy not found".to_string()));
    }
    if !can_mutate(proxy.tenant_id.as_deref(), tenant_context(&context)) {
        return Err((StatusCode::FORBIDDEN, "A2A Proxy is outside this token's permitted scope".into()));
    }

    let previous_backend = proxy.backend.clone();
    if let Some(name) = request.name {
        proxy.name = name;
    }
    if let Some(description) = request.description {
        proxy.description = description;
    }
    if let Some(status) = request.status {
        proxy.status = status;
    }
    if let Some(backend) = request.backend {
        proxy.backend = backend;
    }
    if let Some(agent_card) = request.agent_card {
        proxy.agent_card = agent_card;
    }
    if let Some(agent_identity) = request.agent_identity {
        proxy.agent_identity = agent_identity;
    }
    proxy.updated_at = chrono::Utc::now();
    if !keeps_secret_destination(&previous_backend, &proxy.backend) {
        editor
            .require_secret_choice(&proxy.id)
            .await?;
    }

    let _bindings = crate::identity::handlers::surface_grants::hold_provider_bindings().await;
    validate_backend_secret(
        secrets_store.as_ref(),
        proxy.tenant_id.as_deref(),
        &proxy.backend,
        Some(&previous_backend),
        &context,
        &scope,
    )
    .await?;

    proxy
        .validate()
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    store
        .update(&proxy)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::proxy::agent_card_cache::invalidate_all();

    Ok(Json(proxy))
}

pub async fn delete_a2a_proxy<S: A2aProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _updating = hold_a2a_proxy_updates().await;
    let proxy = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "A2A Proxy not found".to_string()))?;
    if !can_access(proxy.tenant_id.as_deref(), tenant_context(&context))
        || !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::A2aProxies, &proxy.id)
    {
        return Err((StatusCode::NOT_FOUND, "A2A Proxy not found".to_string()));
    }
    if !can_mutate(proxy.tenant_id.as_deref(), tenant_context(&context)) {
        return Err((StatusCode::FORBIDDEN, "A2A Proxy is outside this token's permitted scope".into()));
    }

    store
        .delete(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::proxy::agent_card_cache::invalidate_all();

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a2a_proxies::filesystem::FileSystemA2aProxyStore;
    use crate::a2a_proxies::types::{
        A2aProxyBackend, CopilotDirectLineBackend, DEFAULT_DIRECT_LINE_BASE_URL, DEFAULT_DIRECT_LINE_MAX_POLL_ATTEMPTS,
        DEFAULT_DIRECT_LINE_POLL_INTERVAL_MS, DEFAULT_DIRECT_LINE_TIMEOUT_SECS, DirectLineCredentialMode,
    };
    use crate::auth::types::UserRole;
    use crate::config::agent_surface::AgentSurface;
    use crate::surfaces::{AgentSurfaceStore, FileSystemAgentSurfaceStore};

    fn backend() -> A2aProxyBackend {
        A2aProxyBackend::CopilotDirectLine(CopilotDirectLineBackend {
            secret_id: "direct-line-secret".to_string(),
            credential_mode: DirectLineCredentialMode::Secret,
            base_url: DEFAULT_DIRECT_LINE_BASE_URL.to_string(),
            timeout_secs: DEFAULT_DIRECT_LINE_TIMEOUT_SECS,
            poll_interval_ms: DEFAULT_DIRECT_LINE_POLL_INTERVAL_MS,
            max_poll_attempts: DEFAULT_DIRECT_LINE_MAX_POLL_ATTEMPTS,
        })
    }

    fn backend_with(
        secret_id: &str,
        base_url: &str,
    ) -> A2aProxyBackend {
        let A2aProxyBackend::CopilotDirectLine(mut config) = backend();
        config.secret_id = secret_id.to_string();
        config.base_url = base_url.to_string();
        A2aProxyBackend::CopilotDirectLine(config)
    }

    fn direct_line_secrets() -> Option<Arc<dyn SecretsStore>> {
        Some(Arc::new(crate::integrations::definitions::test_secrets::Secrets(vec![
            ("appliance-direct-line", None, "appliance"),
            ("tenant-a-direct-line", Some("tenant-a"), "tenant-a"),
            ("tenant-b-direct-line", Some("tenant-b"), "tenant-b"),
        ])))
    }

    fn tenant_a() -> Option<Extension<PatTenantContext>> {
        Some(Extension(PatTenantContext {
            token_id: "agat_test".into(),
            tenant_id: "tenant-a".into(),
        }))
    }

    async fn in_mode<T>(
        mode: crate::config::credential_policy::RuleMode,
        future: impl std::future::Future<Output = T>,
    ) -> T {
        let policy: &'static crate::config::credential_policy::CredentialPolicyConfig =
            Box::leak(Box::new(crate::config::credential_policy::CredentialPolicyConfig {
                tenant_credential_isolation: mode,
                ..Default::default()
            }));
        crate::config::credential_policy::TEST_CREDENTIAL_POLICY
            .scope(policy, future)
            .await
    }

    async fn create_for_tenant_a(
        store: &Arc<FileSystemA2aProxyStore>,
        secret_id: &str,
    ) -> Result<Json<A2aProxy>, (StatusCode, String)> {
        create_for_tenant_a_with(store, direct_line_secrets(), secret_id).await
    }

    async fn create_for_tenant_a_with(
        store: &Arc<FileSystemA2aProxyStore>,
        secrets: Option<Arc<dyn SecretsStore>>,
        secret_id: &str,
    ) -> Result<Json<A2aProxy>, (StatusCode, String)> {
        let request: CreateA2aProxyRequest = serde_json::from_value(serde_json::json!({
            "name": "worker",
            "backend": {"kind": "copilot_direct_line", "secret_id": secret_id, "base_url": DEFAULT_DIRECT_LINE_BASE_URL}
        }))
        .expect("request");
        create_a2a_proxy(
            Extension(store.clone()),
            Extension(secrets),
            None,
            tenant_a(),
            None,
            ProxyEditor::signed_in_as(UserRole::Administrator).await,
            Json(request),
        )
        .await
    }

    async fn stored_tenant_a_proxy(
        store: &Arc<FileSystemA2aProxyStore>,
        secret_id: &str,
    ) -> String {
        let mut proxy = A2aProxy::new(
            "worker".to_string(),
            "before".to_string(),
            backend_with(secret_id, DEFAULT_DIRECT_LINE_BASE_URL),
            None,
        );
        proxy.tenant_id = Some("tenant-a".to_string());
        store
            .create(&proxy)
            .await
            .expect("create");
        proxy.id
    }

    async fn update_for_tenant_a(
        store: &Arc<FileSystemA2aProxyStore>,
        id: &str,
        update: serde_json::Value,
    ) -> Result<Json<A2aProxy>, (StatusCode, String)> {
        let request: UpdateA2aProxyRequest = serde_json::from_value(update).expect("request");
        update_a2a_proxy(
            Extension(store.clone()),
            Extension(direct_line_secrets()),
            Path(id.to_string()),
            tenant_a(),
            None,
            ProxyEditor::signed_in_as(UserRole::Administrator).await,
            Json(request),
        )
        .await
    }

    fn refused(result: Result<Json<A2aProxy>, (StatusCode, String)>) {
        let error = result.expect_err("refused");
        assert_eq!(error, (StatusCode::BAD_REQUEST, "A2A proxy secret is not accessible".to_string()));
    }

    impl ProxyEditor {
        /// A signed-in user of `role`, under the default permissions, with no access token.
        async fn signed_in_as(role: UserRole) -> Self {
            Self::with_token(role, None).await
        }

        /// A user of `role` calling with an access token limited to `scopes`, if any.
        async fn with_token(
            role: UserRole,
            scopes: Option<&[&str]>,
        ) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let users = dir.path().join("users");
            std::fs::create_dir_all(&users).expect("users dir");
            let now = chrono::Utc::now();
            let user = serde_json::json!({
                "user_id": "editor", "username": "editor", "passkeys": [], "role": role,
                "status": "approved", "created_at": now, "updated_at": now
            });
            std::fs::write(users.join("editor.json"), user.to_string()).expect("user");
            let storage = crate::auth::storage::PasskeyStorage::new(
                users
                    .to_string_lossy()
                    .into_owned(),
                dir.path()
                    .join("avatars")
                    .to_string_lossy()
                    .into_owned(),
            )
            .await
            .expect("users");
            Self {
                guard: Some(RbacGuard::new(Arc::new(storage), Arc::new(crate::rbac::RbacConfig::default()))),
                user_id: Some("editor".to_string()),
                pat: scopes.map(|scopes| {
                    PatContext(Some(
                        scopes
                            .iter()
                            .map(|scope| scope.to_string())
                            .collect(),
                    ))
                }),
                _users: Some(Arc::new(dir)),
            }
        }
    }

    async fn appliance_store() -> (tempfile::TempDir, Arc<FileSystemA2aProxyStore>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().to_path_buf())
                .await
                .expect("store"),
        );
        (dir, store)
    }

    async fn create_as(
        store: &Arc<FileSystemA2aProxyStore>,
        editor: ProxyEditor,
    ) -> Result<Json<A2aProxy>, (StatusCode, String)> {
        let request: CreateA2aProxyRequest = serde_json::from_value(serde_json::json!({
            "name": "worker",
            "backend": {"kind": "copilot_direct_line", "secret_id": "appliance-direct-line"}
        }))
        .expect("request");
        create_a2a_proxy(
            Extension(store.clone()),
            Extension(direct_line_secrets()),
            None,
            None,
            None,
            editor,
            Json(request),
        )
        .await
    }

    async fn update_as(
        store: &Arc<FileSystemA2aProxyStore>,
        editor: ProxyEditor,
        id: &str,
        update: serde_json::Value,
    ) -> Result<Json<A2aProxy>, (StatusCode, String)> {
        let request: UpdateA2aProxyRequest = serde_json::from_value(update).expect("request");
        update_a2a_proxy(
            Extension(store.clone()),
            Extension(direct_line_secrets()),
            Path(id.to_string()),
            None,
            None,
            editor,
            Json(request),
        )
        .await
    }

    fn forbidden(result: Result<Json<A2aProxy>, (StatusCode, String)>) {
        let error = result.expect_err("refused");
        assert_eq!(error, (StatusCode::FORBIDDEN, SECRET_CHOICE_FORBIDDEN.to_string()));
    }

    #[tokio::test]
    async fn creating_a_proxy_needs_secrets_view() {
        let (_dir, store) = appliance_store().await;
        forbidden(create_as(&store, ProxyEditor::signed_in_as(UserRole::PowerUser).await).await);
        forbidden(
            create_as(&store, ProxyEditor::with_token(UserRole::Administrator, Some(&["a2a_proxies.edit"])).await)
                .await,
        );
        forbidden(
            create_as(
                &store,
                ProxyEditor {
                    guard: None,
                    user_id: Some("editor".to_string()),
                    pat: None,
                    _users: None,
                },
            )
            .await,
        );
        assert!(
            store
                .list_all()
                .await
                .expect("list")
                .is_empty(),
            "a refused create stores nothing"
        );

        let Json(by_administrator) = create_as(&store, ProxyEditor::signed_in_as(UserRole::Administrator).await)
            .await
            .expect("an administrator holds secrets.view");
        let Json(by_token) = create_as(
            &store,
            ProxyEditor::with_token(UserRole::Administrator, Some(&["a2a_proxies.edit", "secrets.view"])).await,
        )
        .await
        .expect("a token whose scopes name secrets.view");
        for created in [by_administrator, by_token] {
            assert_eq!(created.backend, backend_with("appliance-direct-line", DEFAULT_DIRECT_LINE_BASE_URL));
        }
        assert_eq!(
            store
                .list_all()
                .await
                .expect("list")
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn without_secrets_view_a_proxy_can_be_edited_but_not_where_its_secret_goes() {
        let (_dir, store) = appliance_store().await;
        let Json(created) = create_as(&store, ProxyEditor::signed_in_as(UserRole::Administrator).await)
            .await
            .expect("created");
        let id = created.id;
        let backend = serde_json::to_value(&created.backend).expect("backend");
        let poweruser = || ProxyEditor::signed_in_as(UserRole::PowerUser);

        let Json(renamed) = update_as(
            &store,
            poweruser().await,
            &id,
            serde_json::json!({"name": "renamed", "description": "changed", "status": "disabled", "backend": backend}),
        )
        .await
        .expect("a save that keeps the secret and base URL");
        assert_eq!((renamed.name.as_str(), renamed.description.as_str()), ("renamed", "changed"));

        let regional = "https://europe.directline.botframework.com/v3/directline";
        forbidden(
            update_as(
                &store,
                poweruser().await,
                &id,
                serde_json::json!({"backend": {"kind": "copilot_direct_line", "secret_id": "appliance-direct-line", "base_url": regional}}),
            )
            .await,
        );
        forbidden(
            update_as(
                &store,
                poweruser().await,
                &id,
                serde_json::json!({"backend": {"kind": "copilot_direct_line", "secret_id": "tenant-a-direct-line"}}),
            )
            .await,
        );
        let kept = store
            .get(&id)
            .await
            .expect("get")
            .expect("stored");
        assert_eq!(kept.backend, created.backend, "a refused save changes nothing");

        let Json(moved) = update_as(
            &store,
            ProxyEditor::signed_in_as(UserRole::Administrator).await,
            &id,
            serde_json::json!({"backend": {"kind": "copilot_direct_line", "secret_id": "appliance-direct-line", "base_url": regional}}),
        )
        .await
        .expect("an administrator may move the secret to a regional Direct Line host");
        assert_eq!(moved.backend, backend_with("appliance-direct-line", regional));
    }

    #[tokio::test]
    async fn a_new_tenant_proxy_names_only_its_own_tenants_direct_line_secret() {
        use crate::config::credential_policy::RuleMode;
        for mode in [RuleMode::Warn, RuleMode::Enforce] {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = Arc::new(
                FileSystemA2aProxyStore::new(dir.path().to_path_buf())
                    .await
                    .expect("store"),
            );
            in_mode(mode, async {
                refused(create_for_tenant_a(&store, "appliance-direct-line").await);
                refused(create_for_tenant_a(&store, "tenant-b-direct-line").await);
                let Json(created) = create_for_tenant_a(&store, "tenant-a-direct-line")
                    .await
                    .expect("own tenant's secret");
                assert_eq!(created.tenant_id.as_deref(), Some("tenant-a"));

                refused(
                    update_for_tenant_a(
                        &store,
                        &created.id,
                        serde_json::json!({"backend": {"kind": "copilot_direct_line", "secret_id": "appliance-direct-line"}}),
                    )
                    .await,
                );
            })
            .await;
            assert_eq!(
                store
                    .list_all()
                    .await
                    .expect("list")
                    .len(),
                1,
                "{mode:?}"
            );
        }
    }

    /// Lets the first read of a proxy go on only when the test says so, so another update can run
    /// between that read and the write that follows it.
    struct ReadPausingStore {
        inner: Arc<FileSystemA2aProxyStore>,
        pause: tokio::sync::Mutex<Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>>,
    }

    #[async_trait::async_trait]
    impl A2aProxyStore for ReadPausingStore {
        async fn create(
            &self,
            proxy: &A2aProxy,
        ) -> anyhow::Result<()> {
            self.inner.create(proxy).await
        }

        async fn get(
            &self,
            id: &str,
        ) -> anyhow::Result<Option<A2aProxy>> {
            let read = self.inner.get(id).await;
            let pause = self.pause.lock().await.take();
            if let Some((has_read, go_on)) = pause {
                let _ = has_read.send(());
                let _ = go_on.await;
            }
            read
        }

        async fn list_all(&self) -> anyhow::Result<Vec<A2aProxy>> {
            self.inner.list_all().await
        }

        async fn delete(
            &self,
            id: &str,
        ) -> anyhow::Result<()> {
            self.inner.delete(id).await
        }

        async fn update(
            &self,
            proxy: &A2aProxy,
        ) -> anyhow::Result<()> {
            self.inner.update(proxy).await
        }
    }

    async fn update_in(
        store: &Arc<ReadPausingStore>,
        editor: ProxyEditor,
        id: &str,
        update: serde_json::Value,
    ) -> Result<Json<A2aProxy>, (StatusCode, String)> {
        let request: UpdateA2aProxyRequest = serde_json::from_value(update).expect("request");
        update_a2a_proxy(
            Extension(store.clone()),
            Extension(direct_line_secrets()),
            Path(id.to_string()),
            None,
            None,
            editor,
            Json(request),
        )
        .await
    }

    /// A poweruser's rename keeps the secret and base URL it read. An administrator who moves the
    /// secret meanwhile is not undone by the rename's write: the updates run one after the other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_save_that_keeps_the_secret_does_not_undo_a_move_made_while_it_ran() {
        let (_dir, inner) = appliance_store().await;
        let Json(created) = create_as(&inner, ProxyEditor::signed_in_as(UserRole::Administrator).await)
            .await
            .expect("created");
        let id = created.id;
        let (has_read, rename_has_read) = tokio::sync::oneshot::channel();
        let (go_on, rename_goes_on) = tokio::sync::oneshot::channel();
        let store = Arc::new(ReadPausingStore {
            inner: inner.clone(),
            pause: tokio::sync::Mutex::new(Some((has_read, rename_goes_on))),
        });
        let poweruser = ProxyEditor::signed_in_as(UserRole::PowerUser).await;
        let administrator = ProxyEditor::signed_in_as(UserRole::Administrator).await;
        let read_backend = serde_json::to_value(&created.backend).expect("backend");
        let regional = "https://europe.directline.botframework.com/v3/directline";

        let renaming = tokio::spawn({
            let (store, id) = (store.clone(), id.clone());
            async move {
                update_in(&store, poweruser, &id, serde_json::json!({"name": "renamed", "backend": read_backend})).await
            }
        });
        rename_has_read
            .await
            .expect("the rename has read the proxy");
        let moving = tokio::spawn({
            let (store, id) = (store.clone(), id.clone());
            async move {
                update_in(
                    &store,
                    administrator,
                    &id,
                    serde_json::json!({"backend": {"kind": "copilot_direct_line", "secret_id": "appliance-direct-line", "base_url": regional}}),
                )
                .await
            }
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
        while !moving.is_finished() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        go_on
            .send(())
            .expect("the rename goes on");

        let Json(renamed) = renaming
            .await
            .unwrap()
            .expect("the rename is saved");
        assert_eq!(renamed.backend, created.backend);
        let Json(moved) = moving
            .await
            .unwrap()
            .expect("the move is saved");
        assert_eq!(moved.name, "renamed", "the move reads the proxy after the rename");
        let stored = inner
            .get(&id)
            .await
            .expect("get")
            .expect("stored");
        assert_eq!(stored.name, "renamed");
        assert_eq!(stored.backend, backend_with("appliance-direct-line", regional), "the move stands");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saving_a_proxy_waits_for_a_secret_delete_in_progress() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().to_path_buf())
                .await
                .expect("store"),
        );
        let id = stored_tenant_a_proxy(&store, "tenant-a-direct-line").await;
        let deleting = crate::identity::handlers::surface_grants::hold_provider_bindings_exclusively().await;
        let creating = tokio::spawn({
            let store = store.clone();
            async move { create_for_tenant_a(&store, "tenant-a-direct-line").await }
        });
        let updating = tokio::spawn({
            let store = store.clone();
            async move { update_for_tenant_a(&store, &id, serde_json::json!({"description": "after"})).await }
        });
        crate::identity::handlers::surface_grants::assert_waiting_on_bindings(
            &creating,
            "a create waits for the secret delete that holds the lock",
        )
        .await;
        crate::identity::handlers::surface_grants::assert_waiting_on_bindings(
            &updating,
            "an update waits for the secret delete that holds the lock",
        )
        .await;
        drop(deleting);
        let Json(created) = creating
            .await
            .unwrap()
            .expect("and is saved once it ends");
        assert_eq!(created.tenant_id.as_deref(), Some("tenant-a"));
        let Json(updated) = updating
            .await
            .unwrap()
            .expect("and is saved once it ends");
        assert_eq!(updated.description, "after");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn creating_a_proxy_naming_a_secret_deleted_while_it_waited_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().join("proxies"))
                .await
                .expect("store"),
        );
        let secrets: Arc<dyn SecretsStore> = Arc::new(
            crate::secrets::FilesystemSecretsStore::new_async(
                dir.path()
                    .join("secrets")
                    .to_str()
                    .expect("path"),
            )
            .await
            .expect("secrets store"),
        );
        let secret = secrets
            .create(crate::secrets::CreateSecretRequest {
                tenant_id: Some("tenant-a".into()),
                name: "tenant-a-direct-line".into(),
                secret_id: "tenant-a-direct-line".into(),
                description: None,
                value: "tenant-a".into(),
                secret_type: "general".into(),
                tags: vec![],
            })
            .await
            .expect("secret");
        let deleting = crate::identity::handlers::surface_grants::hold_provider_bindings_exclusively().await;
        let creating = tokio::spawn({
            let store = store.clone();
            let secrets = secrets.clone();
            async move { create_for_tenant_a_with(&store, Some(secrets), "tenant-a-direct-line").await }
        });
        crate::identity::handlers::surface_grants::assert_waiting_on_bindings(
            &creating,
            "the create waits for the secret delete that holds the lock",
        )
        .await;
        secrets
            .delete(&secret.id)
            .await
            .expect("delete");
        drop(deleting);

        refused(creating.await.unwrap());
        assert!(
            store
                .list_all()
                .await
                .expect("list")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_stored_appliance_wide_direct_line_secret_is_kept_only_in_warn_mode_and_at_its_base_url() {
        use crate::config::credential_policy::RuleMode;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().to_path_buf())
                .await
                .expect("store"),
        );
        let id = stored_tenant_a_proxy(&store, "appliance-direct-line").await;

        in_mode(RuleMode::Warn, async {
            let Json(renamed) = update_for_tenant_a(&store, &id, serde_json::json!({"name": "renamed"}))
                .await
                .expect("a kept reference saves in warn mode");
            assert_eq!(renamed.name, "renamed");
            refused(
                update_for_tenant_a(
                    &store,
                    &id,
                    serde_json::json!({"backend": {"kind": "copilot_direct_line", "secret_id": "appliance-direct-line", "base_url": "https://europe.directline.botframework.com/v3/directline"}}),
                )
                .await,
            );
        })
        .await;
        in_mode(RuleMode::Enforce, async {
            refused(update_for_tenant_a(&store, &id, serde_json::json!({"name": "enforced"})).await);
        })
        .await;
        let kept = store
            .get(&id)
            .await
            .expect("get")
            .expect("stored");
        assert_eq!(kept.name, "renamed");
        assert_eq!(kept.backend, backend_with("appliance-direct-line", DEFAULT_DIRECT_LINE_BASE_URL));

        let other = stored_tenant_a_proxy(&store, "tenant-b-direct-line").await;
        in_mode(RuleMode::Warn, async {
            refused(update_for_tenant_a(&store, &other, serde_json::json!({"name": "renamed"})).await);
        })
        .await;
    }

    #[tokio::test]
    async fn a_tenant_cannot_update_or_delete_an_operators_proxy_it_can_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().to_path_buf())
                .await
                .expect("store"),
        );
        let proxy = A2aProxy::new("operator".to_string(), "before".to_string(), backend(), None);
        let id = proxy.id.clone();
        store
            .create(&proxy)
            .await
            .expect("create");
        let tenant = || {
            Some(Extension(PatTenantContext {
                token_id: "agat_test".into(),
                tenant_id: "tenant-a".into(),
            }))
        };
        let open_scope = || {
            Some(Extension(PatResourceScope(Arc::new(
                regex::Regex::new(r"\ATENANT:tenant-a:a2a-proxies:.*\z").unwrap(),
            ))))
        };

        assert!(
            get_a2a_proxy(Extension(store.clone()), Path(id.clone()), tenant(), open_scope())
                .await
                .is_ok(),
            "reading an operator's proxy stays allowed"
        );
        let request: UpdateA2aProxyRequest =
            serde_json::from_value(serde_json::json!({ "description": "hijacked" })).expect("request");
        let err = update_a2a_proxy(
            Extension(store.clone()),
            Extension(None),
            Path(id.clone()),
            tenant(),
            open_scope(),
            ProxyEditor::signed_in_as(UserRole::Administrator).await,
            Json(request),
        )
        .await
        .expect_err("update refused");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let err = delete_a2a_proxy(Extension(store.clone()), Path(id.clone()), tenant(), open_scope())
            .await
            .expect_err("delete refused");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let kept = store
            .get(&id)
            .await
            .expect("get")
            .expect("still there");
        assert_eq!(kept.description, "before");

        assert_eq!(
            delete_a2a_proxy(Extension(store.clone()), Path(id), None, None)
                .await
                .expect("an appliance-wide caller is unaffected"),
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn another_tenants_proxy_is_not_found_on_update_or_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().to_path_buf())
                .await
                .expect("store"),
        );
        let mut proxy = A2aProxy::new("theirs".to_string(), "before".to_string(), backend(), None);
        proxy.tenant_id = Some("tenant-b".to_string());
        let id = proxy.id.clone();
        store
            .create(&proxy)
            .await
            .expect("create");
        let tenant = || {
            Some(Extension(PatTenantContext {
                token_id: "agat_test".into(),
                tenant_id: "tenant-a".into(),
            }))
        };

        let request: UpdateA2aProxyRequest =
            serde_json::from_value(serde_json::json!({ "description": "hijacked" })).expect("request");
        let err = update_a2a_proxy(
            Extension(store.clone()),
            Extension(None),
            Path(id.clone()),
            tenant(),
            None,
            ProxyEditor::signed_in_as(UserRole::Administrator).await,
            Json(request),
        )
        .await
        .expect_err("update refused");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        let err = delete_a2a_proxy(Extension(store.clone()), Path(id.clone()), tenant(), None)
            .await
            .expect_err("delete refused");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        let kept = store
            .get(&id)
            .await
            .expect("get")
            .expect("still there");
        assert_eq!(kept.description, "before");
    }

    #[tokio::test]
    async fn delete_does_not_mutate_surfaces_that_reference_proxy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().join("a2a_proxies"))
                .await
                .expect("proxy store"),
        );
        let surface_store = FileSystemAgentSurfaceStore::new(
            dir.path()
                .join("agent_surfaces"),
        )
        .await
        .expect("surface store");
        let proxy = A2aProxy::new("worker".to_string(), "direct line worker".to_string(), backend(), None);
        let proxy_id = proxy.id.clone();
        proxy_store
            .create(&proxy)
            .await
            .expect("create proxy");
        let surface: AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "surface-with-a2a-proxy-target",
            "name": "surface with A2A Proxy target",
            "description": "proves A2A Proxy deletion leaves surface config intact",
            "access_point": {
                "listen_address": "http://localhost:20000",
                "route": "/worker",
                "protocol": "a2a"
            },
            "target": {
                "endpoint": format!("a2a-proxy://{proxy_id}"),
                "a2a_proxy_id": proxy_id
            }
        }))
        .expect("surface fixture");
        let surface_id = surface.surface_id.clone();
        let endpoint_before = surface
            .target
            .endpoint
            .clone();
        let a2a_proxy_id_before = surface
            .target
            .a2a_proxy_id
            .clone();
        surface_store
            .save(&surface)
            .await
            .expect("save surface referencing proxy");

        let status = delete_a2a_proxy(Extension(proxy_store.clone()), Path(proxy.id.clone()), None, None)
            .await
            .expect("delete proxy through handler");

        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(
            proxy_store
                .get(&proxy.id)
                .await
                .expect("get deleted proxy")
                .is_none()
        );
        let surface_after = surface_store
            .get(&surface_id)
            .await
            .expect("get surface after proxy delete")
            .expect("surface should remain after proxy delete");
        assert_eq!(surface_after.target.endpoint, endpoint_before);
        assert_eq!(
            surface_after
                .target
                .a2a_proxy_id,
            a2a_proxy_id_before
        );
    }

    #[tokio::test]
    async fn update_preserves_immutable_id_and_updates_timestamp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemA2aProxyStore::new(dir.path().to_path_buf())
                .await
                .expect("store"),
        );
        let mut proxy = A2aProxy::new("worker".to_string(), "before".to_string(), backend(), None);
        proxy.updated_at = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("fixed timestamp")
            .with_timezone(&chrono::Utc);
        let id = proxy.id.clone();
        let original_updated_at = proxy.updated_at;
        store
            .create(&proxy)
            .await
            .expect("create proxy");
        let secrets_store: Arc<dyn SecretsStore> = Arc::new(
            crate::secrets::FilesystemSecretsStore::new_async(
                dir.path()
                    .join("secrets")
                    .to_str()
                    .expect("secrets path"),
            )
            .await
            .expect("secrets store"),
        );
        secrets_store
            .create(crate::secrets::CreateSecretRequest {
                tenant_id: None,
                name: "Direct Line".to_string(),
                secret_id: "direct-line-secret".to_string(),
                description: None,
                value: "test-secret".to_string(),
                secret_type: "General".to_string(),
                tags: Vec::new(),
            })
            .await
            .expect("create referenced secret");

        let Json(updated) = update_a2a_proxy(
            Extension(store.clone()),
            Extension(Some(secrets_store)),
            Path(id.clone()),
            None,
            None,
            ProxyEditor::signed_in_as(UserRole::Administrator).await,
            Json(UpdateA2aProxyRequest {
                name: Some("worker-renamed".to_string()),
                description: Some("after".to_string()),
                status: None,
                backend: None,
                agent_card: None,
                agent_identity: None,
            }),
        )
        .await
        .expect("update proxy");

        assert_eq!(updated.id, id);
        assert_eq!(updated.name, "worker-renamed");
        assert!(updated.updated_at > original_updated_at);
        let persisted = store
            .get(&id)
            .await
            .expect("get persisted")
            .expect("persisted proxy");
        assert_eq!(persisted.id, id);
        assert_eq!(persisted.updated_at, updated.updated_at);
    }

    /// A delete waits while an update or a tenant move holds the update lock, so a proxy deleted
    /// meanwhile is not written back by the update that read it before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deleting_an_a2a_proxy_waits_for_an_update_in_progress() {
        let (_dir, store) = appliance_store().await;
        let proxy = A2aProxy::new("worker".to_string(), "before".to_string(), backend(), None);
        let id = proxy.id.clone();
        store
            .create(&proxy)
            .await
            .expect("create");
        let updating = hold_a2a_proxy_updates().await;

        let deleting = tokio::spawn({
            let store = store.clone();
            let id = id.clone();
            async move { delete_a2a_proxy(Extension(store), Path(id), None, None).await }
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
        while tokio::time::Instant::now() < deadline {
            assert!(!deleting.is_finished(), "the delete waits for the update that holds the lock");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        drop(updating);

        assert_eq!(
            deleting
                .await
                .unwrap()
                .expect("and deletes the proxy once it ends"),
            StatusCode::NO_CONTENT
        );
        assert!(
            store
                .get(&id)
                .await
                .expect("get")
                .is_none()
        );
    }

    /// A proxy stored with a base URL off the Direct Line hosts, as one saved before that rule could
    /// be, takes no save at all until its base URL is corrected: a rename and a disable are refused
    /// and leave it as it was.
    #[tokio::test]
    async fn a_proxy_stored_off_the_direct_line_hosts_takes_no_rename_or_disable() {
        let (dir, store) = appliance_store().await;
        let stored = serde_json::json!({
            "id": "proxy-1", "name": "worker",
            "backend": {
                "kind": "copilot_direct_line", "secret_id": "appliance-direct-line",
                "base_url": "https://directline.invalid/v3/directline"
            },
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
        });
        std::fs::write(
            dir.path()
                .join("proxy-1.json"),
            stored.to_string(),
        )
        .expect("stored proxy");
        let stored_now = || async {
            serde_json::to_value(
                store
                    .get("proxy-1")
                    .await
                    .expect("get")
                    .expect("still stored"),
            )
            .expect("proxy as JSON")
        };
        let before = stored_now().await;

        for update in [serde_json::json!({"name": "renamed"}), serde_json::json!({"status": "disabled"})] {
            let refused =
                update_as(&store, ProxyEditor::signed_in_as(UserRole::Administrator).await, "proxy-1", update.clone())
                    .await
                    .expect_err("refused");
            assert_eq!(refused.0, StatusCode::BAD_REQUEST, "{update}: {refused:?}");
            assert_eq!(stored_now().await, before, "{update}");
        }
    }
}
