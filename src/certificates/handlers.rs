//! HTTP handlers for certificate endpoints

use super::{CertificateResponse, CertificateStore, CreateCertificateRequest, UpdateCertificateRequest};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use std::sync::Arc;
use tracing::info;

use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::tenancy::{
    PatTenantContext, ResourceKind, can_access, can_mutate, scope_allows_resource, tenant_for_create,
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

pub async fn list_certificates(
    State(store): State<Arc<dyn CertificateStore>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    info!("[Certificates] Listing all certificates");
    match store.list_all().await {
        Ok(mut certificates) => {
            let context = tenant_context(&context);
            let scope = resource_scope(&scope);
            certificates.retain(|certificate| {
                can_access(
                    certificate
                        .tenant_id
                        .as_deref(),
                    context,
                ) && scope_allows_resource(scope, context, ResourceKind::Certificates, &certificate.id)
            });
            info!("[Certificates] Found {} certificates", certificates.len());
            Ok(Json(certificates))
        }
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

pub async fn get_certificate(
    State(store): State<Arc<dyn CertificateStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    info!("[Certificates] Getting certificate: {}", id);
    match store.get(&id).await {
        Ok(Some(certificate))
            if can_access(
                certificate
                    .tenant_id
                    .as_deref(),
                tenant_context(&context),
            ) && scope_allows_resource(
                resource_scope(&scope),
                tenant_context(&context),
                ResourceKind::Certificates,
                &certificate.id,
            ) =>
        {
            Ok(Json(CertificateResponse::from(&certificate)))
        }
        Ok(Some(_)) => Err((StatusCode::NOT_FOUND, format!("Certificate not found: {id}"))),
        Ok(None) => {
            info!("[Certificates] Certificate not found: {}", id);
            Err((StatusCode::NOT_FOUND, format!("Certificate not found: {}", id)))
        }
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

pub async fn create_certificate(
    State(store): State<Arc<dyn CertificateStore>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut request): Json<CreateCertificateRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    request.tenant_id = tenant_for_create(request.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| (StatusCode::FORBIDDEN, message.to_string()))?;
    let id = uuid::Uuid::new_v4().to_string();
    let certificate_id = uuid::Uuid::new_v4().to_string();
    if !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::Certificates, &id) {
        return Err((StatusCode::FORBIDDEN, "certificate is outside this token's permitted scope".into()));
    }
    crate::config::enforce_add("secrets.certificates")
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e.message()))?;
    info!("[Certificates] CREATE request received for: {}", request.name);
    match store
        .create_with_ids(request, id, certificate_id)
        .await
    {
        Ok(certificate) => Ok((StatusCode::CREATED, Json(CertificateResponse::from(&certificate)))),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

pub async fn update_certificate(
    State(store): State<Arc<dyn CertificateStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(request): Json<UpdateCertificateRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let existing = store
        .get(&id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Certificate not found: {id}")))?;
    if !can_access(existing.tenant_id.as_deref(), tenant_context(&context))
        || !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::Certificates, &id)
    {
        return Err((StatusCode::NOT_FOUND, format!("Certificate not found: {id}")));
    }
    if !can_mutate(existing.tenant_id.as_deref(), tenant_context(&context)) {
        return Err((StatusCode::FORBIDDEN, "certificate is outside this token's permitted scope".into()));
    }
    info!("[Certificates] UPDATE request received for: {}", id);
    match store
        .update(&id, request)
        .await
    {
        Ok(certificate) => Ok(Json(CertificateResponse::from(&certificate))),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

pub async fn delete_certificate(
    State(store): State<Arc<dyn CertificateStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let existing = store
        .get(&id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Certificate not found: {id}")))?;
    if !can_access(existing.tenant_id.as_deref(), tenant_context(&context))
        || !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::Certificates, &id)
    {
        return Err((StatusCode::NOT_FOUND, format!("Certificate not found: {id}")));
    }
    if !can_mutate(existing.tenant_id.as_deref(), tenant_context(&context)) {
        return Err((StatusCode::FORBIDDEN, "certificate is outside this token's permitted scope".into()));
    }
    info!("[Certificates] DELETE request received for: {}", id);
    match store.delete(&id).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use regex::Regex;

    use super::*;

    struct CountingStore {
        creates: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl CertificateStore for CountingStore {
        async fn list_all(&self) -> Result<Vec<super::super::CertificateListItem>, String> {
            Ok(Vec::new())
        }

        async fn get(
            &self,
            _id: &str,
        ) -> Result<Option<super::super::Certificate>, String> {
            Ok(None)
        }

        async fn create_with_ids(
            &self,
            _request: CreateCertificateRequest,
            _id: String,
            _certificate_id: String,
        ) -> Result<super::super::Certificate, String> {
            self.creates
                .fetch_add(1, Ordering::SeqCst);
            unreachable!()
        }

        async fn update(
            &self,
            _id: &str,
            _request: UpdateCertificateRequest,
        ) -> Result<super::super::Certificate, String> {
            unreachable!()
        }

        async fn delete(
            &self,
            _id: &str,
        ) -> Result<(), String> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn out_of_scope_certificate_is_rejected_before_store_write() {
        let counting_store = Arc::new(CountingStore { creates: AtomicUsize::new(0) });
        let store: Arc<dyn CertificateStore> = counting_store.clone();
        let scope = PatResourceScope(Arc::new(Regex::new(r"\Anever-match\z").unwrap()));
        let request = CreateCertificateRequest {
            tenant_id: None,
            name: "test".into(),
            description: None,
            tags: None,
            kind: Default::default(),
            certificate_pem: "pem".into(),
            private_key_pem: None,
            expires_at: None,
            active: None,
            identity_did: None,
        };

        let result = create_certificate(State(store.clone()), None, None, Some(Extension(scope)), Json(request)).await;

        match result {
            Err((status, _)) => assert_eq!(status, StatusCode::FORBIDDEN),
            Ok(_) => panic!("out-of-scope certificate creation unexpectedly succeeded"),
        }
        assert_eq!(
            counting_store
                .creates
                .load(Ordering::SeqCst),
            0
        );
    }

    async fn stored_certificate(
        tenant_id: Option<&str>
    ) -> (Arc<dyn CertificateStore>, super::super::Certificate, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn CertificateStore> = Arc::new(
            super::super::FilesystemCertificateStore::new(dir.path().to_path_buf())
                .await
                .unwrap(),
        );
        let certificate = store
            .create_with_ids(
                CreateCertificateRequest {
                    tenant_id: tenant_id.map(str::to_string),
                    name: "Operator certificate".into(),
                    description: None,
                    tags: None,
                    kind: Default::default(),
                    certificate_pem: "pem".into(),
                    private_key_pem: None,
                    expires_at: None,
                    active: None,
                    identity_did: None,
                },
                "certificate-a".into(),
                "certificate-id-a".into(),
            )
            .await
            .unwrap();
        (store, certificate, dir)
    }

    fn tenant_a() -> Option<Extension<PatTenantContext>> {
        Some(Extension(PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        }))
    }

    fn rename() -> Json<UpdateCertificateRequest> {
        Json(UpdateCertificateRequest {
            name: Some("Tenant certificate".into()),
            description: None,
            tags: None,
            kind: None,
            certificate_pem: None,
            private_key_pem: None,
            expires_at: None,
            active: None,
            identity_did: None,
        })
    }

    async fn json_body(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn no_certificate_answer_carries_its_private_key() {
        const KEY: &str = "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----";
        const NEW_KEY: &str = "-----BEGIN PRIVATE KEY-----\nnew key\n-----END PRIVATE KEY-----";
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn CertificateStore> = Arc::new(
            super::super::FilesystemCertificateStore::new(dir.path().to_path_buf())
                .await
                .unwrap(),
        );
        let stored_key = async |id: &str| {
            store
                .get(id)
                .await
                .unwrap()
                .unwrap()
                .private_key_pem
        };
        let request = CreateCertificateRequest {
            tenant_id: None,
            name: "Operator certificate".into(),
            description: None,
            tags: None,
            kind: Default::default(),
            certificate_pem: "pem".into(),
            private_key_pem: Some(KEY.into()),
            expires_at: None,
            active: None,
            identity_did: None,
        };

        let created = create_certificate(State(store.clone()), None, None, None, Json(request))
            .await
            .unwrap();
        let created = json_body(created.into_response()).await;
        let id = created["id"]
            .as_str()
            .unwrap()
            .to_string();
        let read = get_certificate(State(store.clone()), Path(id.clone()), None, None)
            .await
            .unwrap();
        let read = json_body(read.into_response()).await;
        let updated = update_certificate(State(store.clone()), Path(id.clone()), None, None, rename())
            .await
            .unwrap();
        let updated = json_body(updated.into_response()).await;
        assert_eq!(
            stored_key(&id)
                .await
                .as_deref(),
            Some(KEY),
            "an update without a key keeps the stored one"
        );
        let rekey = Json(UpdateCertificateRequest {
            private_key_pem: Some(NEW_KEY.into()),
            ..rename().0
        });
        let rekeyed = update_certificate(State(store.clone()), Path(id.clone()), None, None, rekey)
            .await
            .unwrap();
        let rekeyed = json_body(rekeyed.into_response()).await;
        assert_eq!(
            stored_key(&id)
                .await
                .as_deref(),
            Some(NEW_KEY),
            "an update with a key replaces it"
        );

        for answer in [&created, &read, &updated, &rekeyed] {
            assert!(
                answer
                    .get("private_key_pem")
                    .is_none(),
                "{answer}"
            );
            assert!(
                !answer
                    .to_string()
                    .contains("PRIVATE KEY"),
                "{answer}"
            );
            assert_eq!(answer["certificate_pem"], "pem", "{answer}");
            assert_eq!(answer["has_private_key"], true, "{answer}");
        }
    }

    #[tokio::test]
    async fn a_certificate_answer_says_when_no_private_key_is_stored() {
        let (store, certificate, _dir) = stored_certificate(None).await;
        let read = get_certificate(State(store.clone()), Path(certificate.id.clone()), None, None)
            .await
            .unwrap();
        assert_eq!(json_body(read.into_response()).await["has_private_key"], false);

        let blank = Json(UpdateCertificateRequest {
            private_key_pem: Some(" \n".into()),
            ..rename().0
        });
        let updated = update_certificate(State(store.clone()), Path(certificate.id.clone()), None, None, blank)
            .await
            .unwrap();
        assert_eq!(json_body(updated.into_response()).await["has_private_key"], false, "a blank key is no key");
    }

    #[tokio::test]
    async fn a_tenant_token_cannot_update_or_delete_an_appliance_wide_certificate() {
        let (store, certificate, _dir) = stored_certificate(None).await;

        let read = get_certificate(State(store.clone()), Path(certificate.id.clone()), tenant_a(), None).await;
        assert_eq!(read.into_response().status(), StatusCode::OK);

        let update =
            update_certificate(State(store.clone()), Path(certificate.id.clone()), tenant_a(), None, rename()).await;
        assert_eq!(
            update
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );

        let delete = delete_certificate(State(store.clone()), Path(certificate.id.clone()), tenant_a(), None).await;
        assert_eq!(
            delete
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );

        let after = store
            .get(&certificate.id)
            .await
            .unwrap()
            .expect("appliance-wide certificate must survive");
        assert_eq!(after.name, "Operator certificate");
        assert_eq!(after.updated_at, certificate.updated_at);
    }

    #[tokio::test]
    async fn another_tenants_certificate_is_not_found_on_update_or_delete() {
        let (store, certificate, _dir) = stored_certificate(Some("tenant-b")).await;

        let update =
            update_certificate(State(store.clone()), Path(certificate.id.clone()), tenant_a(), None, rename()).await;
        assert_eq!(
            update
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );

        let delete = delete_certificate(State(store.clone()), Path(certificate.id.clone()), tenant_a(), None).await;
        assert_eq!(
            delete
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::NOT_FOUND)
        );

        let after = store
            .get(&certificate.id)
            .await
            .unwrap()
            .expect("another tenant's certificate must survive");
        assert_eq!(after.name, "Operator certificate");
        assert_eq!(after.updated_at, certificate.updated_at);
    }

    #[tokio::test]
    async fn a_tenant_token_can_update_and_delete_its_own_certificate() {
        let (store, certificate, _dir) = stored_certificate(Some("tenant-a")).await;

        let update =
            update_certificate(State(store.clone()), Path(certificate.id.clone()), tenant_a(), None, rename()).await;
        assert_eq!(
            update
                .into_response()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            store
                .get(&certificate.id)
                .await
                .unwrap()
                .map(|c| c.name),
            Some("Tenant certificate".to_string())
        );

        let delete = delete_certificate(State(store.clone()), Path(certificate.id.clone()), tenant_a(), None).await;
        assert_eq!(
            delete
                .into_response()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(
            store
                .get(&certificate.id)
                .await
                .unwrap()
                .is_none()
        );
    }
}
