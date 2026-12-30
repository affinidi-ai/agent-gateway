//! Workload issuer CRUD: `/v1/sts/workload-issuers`.
//!
//! Every endpoint is gated by the `workload_issuers.*` permissions, which only
//! administrators hold by default. A workload issuer belongs to a tenant, or to
//! the appliance when it has none, as an STS client does. An access token
//! limited to named resources cannot manage workload issuers.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use tracing::{error, info};

use crate::auth::storage::PasskeyStorage;
use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::jwt_bearer::models::JwksSource;
use crate::rbac::{Feature, RbacConfig};
use crate::sts::admin::{ErrorBody, require_permission, tenant_context};
use crate::sts::resource_owners::StsResourceOwners;
use crate::sts::workload_issuers::{RequiredClaim, WorkloadIssuer, WorkloadIssuerStorage};
use crate::tenancy::{PatTenantContext, can_access, can_mutate, tenant_for_create};

/// Axum state for the workload issuer admin handlers.
pub type WorkloadIssuerAdminState = Arc<dyn WorkloadIssuerStorage>;

/// Saves and deletes one workload issuer at a time, so two saves cannot both
/// pass the overlap check and a save cannot restore a deleted issuer.
static SAVES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Body for create and update.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIssuerRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub name: String,
    pub issuer: String,
    pub jwks_source: JwksSource,
    #[serde(default)]
    pub required_claim: Option<RequiredClaim>,
    #[serde(default)]
    pub accept_untyped_grants: bool,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub max_ttl_secs: Option<u64>,
}

type Refusal = (StatusCode, Json<ErrorBody>);

fn refusal(
    status: StatusCode,
    message: impl Into<String>,
) -> Refusal {
    (status, ErrorBody::json(message))
}

fn internal() -> Refusal {
    refusal(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

fn not_found() -> Refusal {
    refusal(StatusCode::NOT_FOUND, "workload issuer not found")
}

fn to_issuer(
    id: String,
    body: WorkloadIssuerRequest,
) -> WorkloadIssuer {
    let now = chrono::Utc::now();
    WorkloadIssuer {
        id,
        tenant_id: body.tenant_id,
        name: body.name,
        issuer: body.issuer,
        jwks_source: body.jwks_source,
        required_claim: body.required_claim,
        accept_untyped_grants: body.accept_untyped_grants,
        allowed_resources: body.allowed_resources,
        allowed_scopes: body.allowed_scopes,
        max_ttl_secs: body.max_ttl_secs,
        created_at: now,
        updated_at: now,
    }
}

async fn allow(
    user_id: &str,
    storage: &PasskeyStorage,
    rbac_config: &RbacConfig,
    feature: Feature,
    pat: &Option<Extension<PatContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> Result<(), Refusal> {
    require_permission(
        user_id,
        storage,
        rbac_config,
        &feature,
        pat.as_ref()
            .map(|Extension(pat)| pat),
    )
    .await?;
    if scope.is_some() {
        return Err(refusal(
            StatusCode::FORBIDDEN,
            "an access token limited to named resources cannot manage workload issuers",
        ));
    }
    Ok(())
}

/// Checks a workload issuer as a save would and writes it: created when
/// `existing` is `None`, otherwise in place of it.
async fn save(
    store: &dyn WorkloadIssuerStorage,
    owners: &dyn StsResourceOwners,
    issuer: WorkloadIssuer,
    existing: Option<&WorkloadIssuer>,
) -> Result<WorkloadIssuer, Refusal> {
    issuer
        .validate()
        .map_err(|message| refusal(StatusCode::BAD_REQUEST, message))?;
    if let JwksSource::Remote { jwks_uri } = &issuer.jwks_source
        && crate::jwt_bearer::jwks::vet_jwks_uri(jwks_uri)
            .await
            .is_err()
    {
        return Err(refusal(
            StatusCode::BAD_REQUEST,
            "jwks_uri rejected: its host must resolve to neither loopback nor cloud metadata",
        ));
    }
    for resource in &issuer.allowed_resources {
        match crate::sts::resource_owners::ensure_client_may_target(owners, issuer.tenant_id.as_deref(), resource).await
        {
            Ok(()) => {}
            Err(crate::sts::errors::StsError::InvalidTarget(_)) => {
                return Err(refusal(
                    StatusCode::BAD_REQUEST,
                    "allowed_resources includes a resource this workload issuer cannot reach",
                ));
            }
            Err(_) => return Err(internal()),
        }
    }
    let _save = SAVES.lock().await;
    let others = store
        .list()
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to list workload issuers before a save");
            internal()
        })?;
    for other in others
        .iter()
        .filter(|other| other.id != issuer.id && other.overlaps(&issuer))
    {
        for resource in issuer
            .allowed_resources
            .iter()
            .filter(|resource| {
                other
                    .allowed_resources
                    .contains(resource)
            })
        {
            if other
                .reaches(owners, resource)
                .await
                .map_err(|_| internal())?
            {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "another workload issuer already accepts grants from this issuer for one of these resources; list \
                     different resources, or give each a required_claim with the same name and a different value",
                ));
            }
        }
    }
    let saved = match existing {
        None => store.create(issuer).await,
        Some(_) => store.update(issuer).await,
    };
    saved.map_err(|e| {
        error!(error = %e, "Failed to save a workload issuer");
        internal()
    })
}

/// `POST /v1/sts/workload-issuers`
#[allow(clippy::too_many_arguments)]
pub async fn create_workload_issuer(
    Extension(user_id): Extension<String>,
    Extension(passkey_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    State(store): State<WorkloadIssuerAdminState>,
    Extension(owners): Extension<Arc<dyn StsResourceOwners>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut body): Json<WorkloadIssuerRequest>,
) -> Response {
    if let Err(refused) =
        allow(&user_id, &passkey_storage, &rbac_config, Feature::WorkloadIssuersEdit, &pat, &scope).await
    {
        return refused.into_response();
    }
    body.tenant_id = match tenant_for_create(body.tenant_id.take(), pat.is_some(), tenant_context(&context)) {
        Ok(tenant_id) => tenant_id,
        Err(message) => return refusal(StatusCode::FORBIDDEN, message).into_response(),
    };
    let issuer = to_issuer(String::new(), body);
    if !can_mutate(issuer.tenant_id.as_deref(), tenant_context(&context)) {
        return refusal(StatusCode::FORBIDDEN, "workload issuer is outside this token's permitted scope")
            .into_response();
    }
    match save(store.as_ref(), owners.as_ref(), issuer, None).await {
        Ok(created) => {
            info!(id = %created.id, issuer = %created.issuer, "Workload issuer created");
            (StatusCode::CREATED, Json(created)).into_response()
        }
        Err(refused) => refused.into_response(),
    }
}

/// `GET /v1/sts/workload-issuers`
pub async fn list_workload_issuers(
    Extension(user_id): Extension<String>,
    Extension(passkey_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    State(store): State<WorkloadIssuerAdminState>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Response {
    if let Err(refused) =
        allow(&user_id, &passkey_storage, &rbac_config, Feature::WorkloadIssuersView, &pat, &scope).await
    {
        return refused.into_response();
    }
    match store.list().await {
        Ok(mut issuers) => {
            issuers.retain(|issuer| can_access(issuer.tenant_id.as_deref(), tenant_context(&context)));
            (StatusCode::OK, Json(issuers)).into_response()
        }
        Err(e) => {
            error!(error = %e, "Failed to list workload issuers");
            internal().into_response()
        }
    }
}

/// The stored workload issuer `id`, when this caller may see it.
async fn visible(
    store: &dyn WorkloadIssuerStorage,
    id: &str,
    context: &Option<Extension<PatTenantContext>>,
) -> Result<WorkloadIssuer, Refusal> {
    match store.get(id).await {
        Ok(Some(issuer)) if can_access(issuer.tenant_id.as_deref(), tenant_context(context)) => Ok(issuer),
        Ok(_) => Err(not_found()),
        Err(e) => {
            error!(%id, error = %e, "Failed to read a workload issuer");
            Err(internal())
        }
    }
}

/// `GET /v1/sts/workload-issuers/{id}`
pub async fn get_workload_issuer(
    Extension(user_id): Extension<String>,
    Extension(passkey_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    State(store): State<WorkloadIssuerAdminState>,
    Path(id): Path<String>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Response {
    if let Err(refused) =
        allow(&user_id, &passkey_storage, &rbac_config, Feature::WorkloadIssuersView, &pat, &scope).await
    {
        return refused.into_response();
    }
    match visible(store.as_ref(), &id, &context).await {
        Ok(issuer) => (StatusCode::OK, Json(issuer)).into_response(),
        Err(refused) => refused.into_response(),
    }
}

/// `PUT /v1/sts/workload-issuers/{id}`: replaces everything but the tenant.
#[allow(clippy::too_many_arguments)]
pub async fn update_workload_issuer(
    Extension(user_id): Extension<String>,
    Extension(passkey_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    State(store): State<WorkloadIssuerAdminState>,
    Path(id): Path<String>,
    Extension(owners): Extension<Arc<dyn StsResourceOwners>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut body): Json<WorkloadIssuerRequest>,
) -> Response {
    if let Err(refused) =
        allow(&user_id, &passkey_storage, &rbac_config, Feature::WorkloadIssuersEdit, &pat, &scope).await
    {
        return refused.into_response();
    }
    let existing = match visible(store.as_ref(), &id, &context).await {
        Ok(existing) => existing,
        Err(refused) => return refused.into_response(),
    };
    if !can_mutate(existing.tenant_id.as_deref(), tenant_context(&context)) {
        return refusal(StatusCode::FORBIDDEN, "workload issuer is outside this token's permitted scope")
            .into_response();
    }
    body.tenant_id = existing.tenant_id.clone();
    match save(store.as_ref(), owners.as_ref(), to_issuer(id.clone(), body), Some(&existing)).await {
        Ok(updated) => {
            info!(%id, "Workload issuer updated");
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(refused) => refused.into_response(),
    }
}

/// `DELETE /v1/sts/workload-issuers/{id}`: its agents' grants are refused at
/// once; tokens already issued for them are refused where they are presented.
pub async fn delete_workload_issuer(
    Extension(user_id): Extension<String>,
    Extension(passkey_storage): Extension<Arc<PasskeyStorage>>,
    Extension(rbac_config): Extension<Arc<RbacConfig>>,
    State(store): State<WorkloadIssuerAdminState>,
    Path(id): Path<String>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Response {
    if let Err(refused) =
        allow(&user_id, &passkey_storage, &rbac_config, Feature::WorkloadIssuersDelete, &pat, &scope).await
    {
        return refused.into_response();
    }
    let existing = match visible(store.as_ref(), &id, &context).await {
        Ok(existing) => existing,
        Err(refused) => return refused.into_response(),
    };
    if !can_mutate(existing.tenant_id.as_deref(), tenant_context(&context)) {
        return refusal(StatusCode::FORBIDDEN, "workload issuer is outside this token's permitted scope")
            .into_response();
    }
    // Not between an update's read and write, which would store the issuer again.
    let _save = SAVES.lock().await;
    match store.delete(&id).await {
        Ok(()) => {
            info!(%id, "Workload issuer deleted");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => {
            error!(%id, error = %e, "Failed to delete a workload issuer");
            internal().into_response()
        }
    }
}

/// The workload issuer admin router. The caller layers session authentication
/// and the `PasskeyStorage` and `RbacConfig` extensions, as for the STS client
/// router.
pub fn create_workload_issuer_router(
    store: WorkloadIssuerAdminState,
    resource_owners: Arc<dyn StsResourceOwners>,
) -> Router {
    Router::new()
        .route("/v1/sts/workload-issuers", post(create_workload_issuer).get(list_workload_issuers))
        .route(
            "/v1/sts/workload-issuers/{id}",
            get(get_workload_issuer)
                .put(update_workload_issuer)
                .delete(delete_workload_issuer),
        )
        .with_state(store)
        .layer(Extension(resource_owners))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sts::workload_issuers::FileSystemWorkloadIssuerStore;
    use crate::sts::workload_issuers::tests::workload_issuer;

    struct Fixture {
        _temp: tempfile::TempDir,
        storage: Arc<PasskeyStorage>,
        store: WorkloadIssuerAdminState,
    }

    async fn fixture() -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let storage = Arc::new(crate::sts::admin::tests::admin_storage(&temp).await);
        let store: WorkloadIssuerAdminState = Arc::new(
            FileSystemWorkloadIssuerStore::new(temp.path().join("wi"))
                .await
                .unwrap(),
        );
        Fixture { _temp: temp, storage, store }
    }

    fn body() -> WorkloadIssuerRequest {
        let issuer = workload_issuer();
        WorkloadIssuerRequest {
            tenant_id: None,
            name: issuer.name,
            issuer: issuer.issuer,
            jwks_source: JwksSource::Static {
                jwks: vec![
                    serde_json::from_value(serde_json::json!({"kty": "EC", "crv": "P-256", "x": "x", "y": "y"}))
                        .unwrap(),
                ],
            },
            required_claim: None,
            accept_untyped_grants: false,
            allowed_resources: issuer.allowed_resources,
            allowed_scopes: issuer.allowed_scopes,
            max_ttl_secs: None,
        }
    }

    fn tenant(id: &str) -> Option<Extension<PatTenantContext>> {
        Some(Extension(PatTenantContext {
            token_id: format!("token-{id}"),
            tenant_id: id.into(),
        }))
    }

    async fn create(
        fixture: &Fixture,
        body: WorkloadIssuerRequest,
        context: Option<Extension<PatTenantContext>>,
    ) -> (StatusCode, serde_json::Value) {
        let pat = context
            .as_ref()
            .map(|_| Extension(PatContext(None)));
        let response = create_workload_issuer(
            Extension("admin".to_string()),
            Extension(fixture.storage.clone()),
            Extension(Arc::new(RbacConfig::default())),
            State(fixture.store.clone()),
            Extension(Arc::new(crate::sts::resource_owners::NoResourceOwners) as Arc<dyn StsResourceOwners>),
            pat,
            context,
            None,
            Json(body),
        )
        .await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    #[tokio::test]
    async fn an_administrator_registers_a_workload_issuer() {
        let fixture = fixture().await;
        let (status, created) = create(&fixture, body(), None).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["issuer"], "https://identity.anthropic.com/issuers/iss_abc");
        assert!(created["tenant_id"].is_null());
        assert_eq!(
            fixture
                .store
                .list()
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn an_invalid_workload_issuer_is_refused() {
        let fixture = fixture().await;
        let mut invalid = body();
        invalid
            .allowed_resources
            .clear();
        let (status, refused) = create(&fixture, invalid, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            refused["error"]
                .as_str()
                .unwrap()
                .contains("allowed_resources")
        );
        assert!(
            fixture
                .store
                .list()
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_second_issuer_whose_grants_could_overlap_is_refused() {
        let fixture = fixture().await;
        assert_eq!(
            create(&fixture, body(), None)
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            create(&fixture, body(), None)
                .await
                .0,
            StatusCode::CONFLICT
        );

        let shared = |value: &str| WorkloadIssuerRequest {
            issuer: "https://identity.anthropic.com/agents".into(),
            required_claim: Some(RequiredClaim {
                name: "tenant".into(),
                value: value.into(),
            }),
            ..body()
        };
        assert_eq!(
            create(&fixture, shared("org_1"), None)
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            create(&fixture, shared("org_2"), None)
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            create(&fixture, shared("org_1"), None)
                .await
                .0,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn a_registration_that_can_no_longer_reach_the_resource_does_not_block_its_owner() {
        struct OwnedByTenantB;
        #[async_trait::async_trait]
        impl StsResourceOwners for OwnedByTenantB {
            async fn declaring_tenants(
                &self,
                _resource: &str,
            ) -> anyhow::Result<Vec<Option<String>>> {
                Ok(vec![Some("tenant-b".into())])
            }
        }
        let of = |tenant: &str| WorkloadIssuer {
            id: format!("wi-{tenant}"),
            tenant_id: Some(tenant.into()),
            ..workload_issuer()
        };
        let fixture = fixture().await;
        fixture
            .store
            .create(of("tenant-a"))
            .await
            .unwrap();

        let saved = save(fixture.store.as_ref(), &OwnedByTenantB, of("tenant-b"), None).await;

        assert!(saved.is_ok(), "{:?}", saved.map_err(|(status, _)| status));
    }

    #[tokio::test]
    async fn tenants_register_one_platform_for_their_own_resources() {
        let fixture = fixture().await;
        for (tenant, resource) in [("tenant-a", "https://a.example/mcp"), ("tenant-b", "https://b.example/mcp")] {
            let registration = WorkloadIssuerRequest {
                tenant_id: Some(tenant.into()),
                allowed_resources: vec![resource.into()],
                ..body()
            };
            let (status, response) = create(&fixture, registration, None).await;
            assert_eq!(status, StatusCode::CREATED, "{tenant}: {response}");
        }
    }

    #[tokio::test]
    async fn an_update_does_not_overlap_itself_and_keeps_its_tenant() {
        let fixture = fixture().await;
        let (_, created) = create(
            &fixture,
            WorkloadIssuerRequest {
                tenant_id: Some("tenant-a".into()),
                ..body()
            },
            tenant("tenant-a"),
        )
        .await;
        let id = created["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(created["tenant_id"], "tenant-a");
        let mut renamed = body();
        renamed.name = "Renamed".into();
        renamed.tenant_id = Some("tenant-b".into());
        let response = update_workload_issuer(
            Extension("admin".to_string()),
            Extension(fixture.storage.clone()),
            Extension(Arc::new(RbacConfig::default())),
            State(fixture.store.clone()),
            Path(id.clone()),
            Extension(Arc::new(crate::sts::resource_owners::NoResourceOwners) as Arc<dyn StsResourceOwners>),
            None,
            None,
            None,
            Json(renamed),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let stored = fixture
            .store
            .get(&id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.name, "Renamed");
        assert_eq!(stored.tenant_id.as_deref(), Some("tenant-a"));
    }

    #[tokio::test]
    async fn a_tenant_sees_and_changes_only_its_own_and_reads_appliance_issuers() {
        let fixture = fixture().await;
        let (_, global) = create(&fixture, body(), None).await;
        let (_, other) = create(
            &fixture,
            WorkloadIssuerRequest {
                issuer: "https://identity.anthropic.com/issuers/iss_b".into(),
                ..body()
            },
            tenant("tenant-b"),
        )
        .await;
        let id = |value: &serde_json::Value| {
            value["id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let get = |id: String| {
            let fixture = &fixture;
            async move {
                get_workload_issuer(
                    Extension("admin".to_string()),
                    Extension(fixture.storage.clone()),
                    Extension(Arc::new(RbacConfig::default())),
                    State(fixture.store.clone()),
                    Path(id),
                    Some(Extension(PatContext(None))),
                    tenant("tenant-a"),
                    None,
                )
                .await
                .status()
            }
        };
        assert_eq!(get(id(&global)).await, StatusCode::OK);
        assert_eq!(get(id(&other)).await, StatusCode::NOT_FOUND);

        let delete = delete_workload_issuer(
            Extension("admin".to_string()),
            Extension(fixture.storage.clone()),
            Extension(Arc::new(RbacConfig::default())),
            State(fixture.store.clone()),
            Path(id(&global)),
            Some(Extension(PatContext(None))),
            tenant("tenant-a"),
            None,
        )
        .await;
        assert_eq!(delete.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            fixture
                .store
                .list()
                .await
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn a_resource_scoped_token_cannot_manage_workload_issuers() {
        let fixture = fixture().await;
        let response = list_workload_issuers(
            Extension("admin".to_string()),
            Extension(fixture.storage.clone()),
            Extension(Arc::new(RbacConfig::default())),
            State(fixture.store.clone()),
            Some(Extension(PatContext(None))),
            None,
            Some(Extension(PatResourceScope(Arc::new(regex::Regex::new("^surfaces/s-1$").unwrap())))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn an_unknown_field_is_refused() {
        let mut value = serde_json::json!({
            "name": "n", "issuer": "https://i.example", "jwks_source": {"type": "remote", "jwks_uri": "https://i.example/jwks"},
        });
        assert!(serde_json::from_value::<WorkloadIssuerRequest>(value.clone()).is_ok());
        value["allowed_audiences"] = serde_json::json!([]);
        assert!(serde_json::from_value::<WorkloadIssuerRequest>(value).is_err());
    }

    #[tokio::test]
    async fn a_delete_waits_for_a_save_in_progress() {
        let fixture = fixture().await;
        let (_, created) = create(&fixture, body(), None).await;
        let id = created["id"]
            .as_str()
            .unwrap()
            .to_string();
        let saving = SAVES.lock().await;
        let delete = tokio::spawn(delete_workload_issuer(
            Extension("admin".to_string()),
            Extension(fixture.storage.clone()),
            Extension(Arc::new(RbacConfig::default())),
            State(fixture.store.clone()),
            Path(id),
            None,
            None,
            None,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!delete.is_finished(), "a delete must not run inside a save");
        drop(saving);
        assert_eq!(delete.await.unwrap().status(), StatusCode::NO_CONTENT);
    }
}
