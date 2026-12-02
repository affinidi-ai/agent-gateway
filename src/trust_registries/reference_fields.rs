//! Idempotent publishing of human-readable names as trust-registry reference fields.
//!
//! Publishing is best effort: every entry point either spawns a task or returns a
//! [`PublishOutcome`]; none returns an error or blocks the operation that triggered it.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use dashmap::DashMap;
use tracing::{debug, info, warn};

use super::communication::{RegistryAddress, TrustRegistryError, TrustRegistryListenerManager};
use super::types::{CreateReferenceFieldRequest, ReferenceFieldType, UpdateReferenceFieldRequest};
use crate::authorities::{AuthorityStore, types::Authority};
use crate::config::agent_surface::AgentSurface;
use crate::identity::display_name::{
    DisplayName, managed_surfaces_by_did, resolve_managed_display_name, sanitize_description,
};
use crate::identity::filesystem::AgentIdentityRecord;
use crate::issuers::{IssuerStore, types::Issuer};

const PUBLISHED_CACHE_CAP: usize = 10_000;

/// Sends a reference field to the trust registry `tr_did` names for a resource
/// of `tenant_id`: that tenant's registry, else an appliance-wide one, never
/// another tenant's.
#[async_trait]
pub trait ReferenceFieldClient: Send + Sync {
    async fn create_reference_field(
        &self,
        tr_did: &str,
        tenant_id: Option<&str>,
        request: &CreateReferenceFieldRequest,
    ) -> Result<(), TrustRegistryError>;

    async fn update_reference_field(
        &self,
        tr_did: &str,
        tenant_id: Option<&str>,
        request: &UpdateReferenceFieldRequest,
    ) -> Result<(), TrustRegistryError>;
}

#[async_trait]
impl ReferenceFieldClient for TrustRegistryListenerManager {
    async fn create_reference_field(
        &self,
        tr_did: &str,
        tenant_id: Option<&str>,
        request: &CreateReferenceFieldRequest,
    ) -> Result<(), TrustRegistryError> {
        let registry = RegistryAddress::Did { did: tr_did, tenant_id };
        TrustRegistryListenerManager::create_reference_field(self, registry, request).await
    }

    async fn update_reference_field(
        &self,
        tr_did: &str,
        tenant_id: Option<&str>,
        request: &UpdateReferenceFieldRequest,
    ) -> Result<(), TrustRegistryError> {
        let registry = RegistryAddress::Did { did: tr_did, tenant_id };
        TrustRegistryListenerManager::update_reference_field(self, registry, request).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceFieldValue {
    pub field_type: ReferenceFieldType,
    pub id: String,
    pub name: DisplayName,
    pub description: Option<String>,
}

impl ReferenceFieldValue {
    pub fn entity(
        id: &str,
        name: DisplayName,
    ) -> Self {
        Self {
            field_type: ReferenceFieldType::Entity,
            id: id.to_string(),
            name,
            description: None,
        }
    }

    fn content_hash(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.name
            .as_str()
            .hash(&mut hasher);
        self.description
            .hash(&mut hasher);
        hasher.finish()
    }

    fn create_request(&self) -> CreateReferenceFieldRequest {
        CreateReferenceFieldRequest {
            id: self.id.clone(),
            field_type: self.field_type,
            name: self.name.as_str().to_string(),
            description: self.description.clone(),
            context: None,
        }
    }

    fn update_request(&self) -> UpdateReferenceFieldRequest {
        UpdateReferenceFieldRequest {
            id: self.id.clone(),
            field_type: self.field_type,
            name: Some(self.name.as_str().to_string()),
            description: Some(
                self.description
                    .clone()
                    .unwrap_or_default(),
            ),
            context: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    Created,
    Updated,
    UpdatedAfterRetry,
    Unchanged,
    /// The registry is reached in a way that has no reference fields.
    Unsupported,
    Failed,
}

type PublishedKey = (String, ReferenceFieldType, String);

/// Remembers the content last published per `(TR DID, field type, id)` so repeat
/// triggers with an unchanged name skip the wire. Successes are remembered, and
/// so is a registry that has no reference fields, so it is not asked again.
#[derive(Default)]
pub struct ReferenceFieldPublisher {
    published: DashMap<PublishedKey, u64>,
}

static GLOBAL_PUBLISHER: LazyLock<ReferenceFieldPublisher> = LazyLock::new(ReferenceFieldPublisher::default);

impl ReferenceFieldPublisher {
    pub fn global() -> &'static ReferenceFieldPublisher {
        &GLOBAL_PUBLISHER
    }

    /// Create the field; on a conflict update it, and on an update conflict resend
    /// the update once. Any other failure is logged and left for the next trigger.
    pub async fn publish(
        &self,
        client: &dyn ReferenceFieldClient,
        tr_did: &str,
        tenant_id: Option<&str>,
        value: &ReferenceFieldValue,
    ) -> PublishOutcome {
        let key = (tr_did.to_string(), value.field_type, value.id.clone());
        let hash = value.content_hash();
        if self
            .published
            .get(&key)
            .is_some_and(|published| *published == hash)
        {
            return PublishOutcome::Unchanged;
        }

        let outcome = match client
            .create_reference_field(tr_did, tenant_id, &value.create_request())
            .await
        {
            Ok(_) => PublishOutcome::Created,
            Err(e) if e.is_conflict() => Self::update_with_retry(client, tr_did, tenant_id, value).await,
            Err(TrustRegistryError::Unsupported(reason)) => {
                debug!(trust_registry_did = %tr_did, reason = %reason, "Reference field not published");
                PublishOutcome::Unsupported
            }
            Err(e) => {
                warn!(
                    trust_registry_did = %tr_did,
                    field_type = ?value.field_type,
                    id = %value.id,
                    error = %e,
                    "Reference field create failed; will retry on the next trigger"
                );
                PublishOutcome::Failed
            }
        };

        if !matches!(outcome, PublishOutcome::Failed | PublishOutcome::Unsupported) {
            if self.published.len() >= PUBLISHED_CACHE_CAP {
                self.published.clear();
            }
            self.published
                .insert(key, hash);
            info!(
                trust_registry_did = %tr_did,
                field_type = ?value.field_type,
                id = %value.id,
                outcome = ?outcome,
                "Reference field published"
            );
        }
        outcome
    }

    async fn update_with_retry(
        client: &dyn ReferenceFieldClient,
        tr_did: &str,
        tenant_id: Option<&str>,
        value: &ReferenceFieldValue,
    ) -> PublishOutcome {
        let request = value.update_request();
        match client
            .update_reference_field(tr_did, tenant_id, &request)
            .await
        {
            Ok(_) => return PublishOutcome::Updated,
            Err(e) if e.is_conflict() => {
                debug!(
                    trust_registry_did = %tr_did,
                    id = %value.id,
                    "Reference field update hit a concurrent modification; retrying once"
                );
            }
            Err(e) => {
                warn!(
                    trust_registry_did = %tr_did,
                    field_type = ?value.field_type,
                    id = %value.id,
                    error = %e,
                    "Reference field update failed; will retry on the next trigger"
                );
                return PublishOutcome::Failed;
            }
        }
        match client
            .update_reference_field(tr_did, tenant_id, &request)
            .await
        {
            Ok(_) => PublishOutcome::UpdatedAfterRetry,
            Err(e) => {
                warn!(
                    trust_registry_did = %tr_did,
                    field_type = ?value.field_type,
                    id = %value.id,
                    error = %e,
                    "Reference field update retry failed; giving up until the next trigger"
                );
                PublishOutcome::Failed
            }
        }
    }

    pub async fn publish_all(
        &self,
        client: &dyn ReferenceFieldClient,
        tr_dids: &BTreeSet<String>,
        tenant_id: Option<&str>,
        values: &[ReferenceFieldValue],
    ) -> Vec<PublishOutcome> {
        let mut outcomes = Vec::with_capacity(tr_dids.len() * values.len());
        for tr_did in tr_dids {
            for value in values {
                outcomes.push(
                    self.publish(client, tr_did, tenant_id, value)
                        .await,
                );
            }
        }
        outcomes
    }

    pub async fn publish_issuer_fields(
        &self,
        client: &dyn ReferenceFieldClient,
        authority_store: Option<&dyn AuthorityStore>,
        issuer: &Issuer,
    ) -> Vec<PublishOutcome> {
        let Some(tr_did) = issuer
            .trust_registry_did
            .as_deref()
        else {
            return Vec::new();
        };
        let authority = match (
            authority_store,
            issuer
                .authority_did
                .as_deref(),
        ) {
            (Some(store), Some(authority_did)) => match store
                .find_by_did(authority_did)
                .await
            {
                Ok(authority) => authority.filter(|a| authority_visible_to_issuer(a, issuer)),
                Err(e) => {
                    warn!(issuer_id = %issuer.id, error = %e, "Authority lookup for reference field failed");
                    None
                }
            },
            _ => None,
        };
        let values = issuer_reference_values(issuer, authority.as_ref());
        self.publish_all(client, &BTreeSet::from([tr_did.to_string()]), issuer.tenant_id.as_deref(), &values)
            .await
    }

    pub async fn publish_authority_fields(
        &self,
        client: &dyn ReferenceFieldClient,
        issuers: &[Issuer],
        authority: &Authority,
    ) -> Vec<PublishOutcome> {
        let Some(value) = authority_reference_value(authority) else {
            return Vec::new();
        };
        let mut outcomes = Vec::new();
        for (tenant_id, tr_dids) in registries_for_authority(authority, issuers) {
            outcomes.extend(
                self.publish_all(client, &tr_dids, tenant_id.as_deref(), std::slice::from_ref(&value))
                    .await,
            );
        }
        outcomes
    }
}

fn authority_visible_to_issuer(
    authority: &Authority,
    issuer: &Issuer,
) -> bool {
    visible_to_tenant(authority.tenant_id.as_deref(), issuer.tenant_id.as_deref())
}

/// A global (unowned) record is visible to every tenant; an owned one only to its own tenant.
fn visible_to_tenant(
    owner: Option<&str>,
    tenant_id: Option<&str>,
) -> bool {
    owner.is_none() || owner == tenant_id
}

fn named_value(
    field_type: ReferenceFieldType,
    id: &str,
    raw_name: &str,
    raw_description: Option<&str>,
) -> Option<ReferenceFieldValue> {
    match DisplayName::parse(raw_name) {
        Ok(name) => Some(ReferenceFieldValue {
            field_type,
            id: id.to_string(),
            name,
            description: sanitize_description(raw_description),
        }),
        Err(e) => {
            warn!(field_type = ?field_type, id, error = %e, "Skipping reference field with an invalid name");
            None
        }
    }
}

/// Entity field for the issuer and, when known, the authority field for its authority.
pub fn issuer_reference_values(
    issuer: &Issuer,
    authority: Option<&Authority>,
) -> Vec<ReferenceFieldValue> {
    named_value(ReferenceFieldType::Entity, &issuer.did, &issuer.name, issuer.description.as_deref())
        .into_iter()
        .chain(authority.and_then(authority_reference_value))
        .collect()
}

pub fn authority_reference_value(authority: &Authority) -> Option<ReferenceFieldValue> {
    named_value(
        ReferenceFieldType::Authority,
        &authority.did,
        &authority.name,
        authority
            .description
            .as_deref(),
    )
}

/// Authority field for a DID written as a record's `authority_id`: the Authority
/// register entry with that DID, else the Issuer with that DID. Only entries that are
/// global or owned by `tenant_id` are named.
pub async fn authority_value_for_did(
    did: &str,
    tenant_id: Option<&str>,
    authorities: Option<&dyn AuthorityStore>,
    issuers: Option<&dyn IssuerStore>,
) -> Option<ReferenceFieldValue> {
    if let Some(authority) = find_authority(did, authorities)
        .await
        .filter(|a| visible_to_tenant(a.tenant_id.as_deref(), tenant_id))
    {
        return authority_reference_value(&authority);
    }
    let issuer = find_issuer(did, tenant_id, issuers).await?;
    named_value(ReferenceFieldType::Authority, &issuer.did, &issuer.name, issuer.description.as_deref())
}

/// Entity field for an Issuer DID written as a record's `entity_id`, when the Issuer is
/// global or owned by `tenant_id`.
pub async fn issuer_entity_value_for_did(
    did: &str,
    tenant_id: Option<&str>,
    issuers: Option<&dyn IssuerStore>,
) -> Option<ReferenceFieldValue> {
    let issuer = find_issuer(did, tenant_id, issuers).await?;
    named_value(ReferenceFieldType::Entity, &issuer.did, &issuer.name, issuer.description.as_deref())
}

async fn find_authority(
    did: &str,
    authorities: Option<&dyn AuthorityStore>,
) -> Option<Authority> {
    match authorities?
        .find_by_did(did)
        .await
    {
        Ok(authority) => authority,
        Err(e) => {
            warn!(did, error = %e, "Authority lookup for reference field failed");
            None
        }
    }
}

async fn find_issuer(
    did: &str,
    tenant_id: Option<&str>,
    issuers: Option<&dyn IssuerStore>,
) -> Option<Issuer> {
    match issuers?
        .find_by_did(did)
        .await
    {
        Ok(issuer) => issuer.filter(|i| visible_to_tenant(i.tenant_id.as_deref(), tenant_id)),
        Err(e) => {
            warn!(did, error = %e, "Issuer lookup for reference field failed");
            None
        }
    }
}

/// Trust registries the authority's issuers are registered with.
/// The trust registry DIDs of the Issuers recording under `authority`, by the
/// tenant of those Issuers, whose registries they are reached through.
pub fn registries_for_authority(
    authority: &Authority,
    issuers: &[Issuer],
) -> BTreeMap<Option<String>, BTreeSet<String>> {
    let mut registries: BTreeMap<Option<String>, BTreeSet<String>> = BTreeMap::new();
    for issuer in issuers
        .iter()
        .filter(|issuer| {
            issuer
                .authority_did
                .as_deref()
                == Some(authority.did.as_str())
        })
        .filter(|issuer| authority_visible_to_issuer(authority, issuer))
    {
        if let Some(tr_did) = &issuer.trust_registry_did {
            registries
                .entry(issuer.tenant_id.clone())
                .or_default()
                .insert(tr_did.clone());
        }
    }
    registries
}

/// Entity fields naming every managed DID of `surface`; shared managed DIDs publish nothing.
/// `live_surfaces` are the gateway's surfaces, `surface` taking the place of its stored copy.
pub fn surface_reference_values(
    surface: &AgentSurface,
    records: &[AgentIdentityRecord],
    live_surfaces: &[AgentSurface],
) -> Vec<ReferenceFieldValue> {
    let live = |id: &str| {
        if id == surface.surface_id {
            return Some(surface);
        }
        live_surfaces
            .iter()
            .find(|s| s.surface_id == id)
    };
    let mut by_did: Vec<_> = managed_surfaces_by_did(records, live)
        .into_iter()
        .filter(|(_, surfaces)| surfaces.contains(&surface.surface_id))
        .collect();
    by_did.sort_by(|a, b| a.0.cmp(&b.0));
    by_did
        .into_iter()
        .filter_map(|(did, surfaces)| {
            resolve_managed_display_name(surface, &surfaces, None)
                .publishable(&did)
                .map(|name| ReferenceFieldValue::entity(&did, name.clone()))
        })
        .collect()
}

pub fn spawn_issuer_publish(
    client: Arc<dyn ReferenceFieldClient>,
    authority_store: Option<Arc<dyn AuthorityStore>>,
    issuer: Issuer,
) {
    tokio::spawn(async move {
        ReferenceFieldPublisher::global()
            .publish_issuer_fields(client.as_ref(), authority_store.as_deref(), &issuer)
            .await;
    });
}

pub fn spawn_authority_publish(
    client: Arc<dyn ReferenceFieldClient>,
    issuer_store: Arc<dyn IssuerStore>,
    authority: Authority,
) {
    tokio::spawn(async move {
        let issuers = match issuer_store.list_all().await {
            Ok(issuers) => issuers,
            Err(e) => {
                warn!(authority_id = %authority.id, error = %e, "Issuer lookup for authority reference field failed");
                return;
            }
        };
        ReferenceFieldPublisher::global()
            .publish_authority_fields(client.as_ref(), &issuers, &authority)
            .await;
    });
}

/// The entries of every Trust Recorder of a stored surface: its own, and its Transit
/// Points', on the surface and in its variants.
fn rename_publish_entries(surface: &AgentSurface) -> Vec<crate::config::types::TrustRecorderEntry> {
    let variant_points = surface
        .variants
        .iter()
        .filter_map(|variant| {
            variant
                .overrides
                .transit
                .as_ref()
                .and_then(|transit| transit.points.as_deref())
        })
        .flatten();
    surface
        .trust_recorder()
        .into_iter()
        .chain(
            surface
                .transit_points()
                .iter()
                .chain(variant_points)
                .filter_map(|point| point.trust_recorder.as_ref()),
        )
        .flat_map(|recorder| {
            recorder
                .entries
                .iter()
                .cloned()
        })
        .collect()
}

/// Republish the entity fields of a surface's managed DIDs to the trust registries its
/// Trust Recorders, its own and its Transit Points' (variants included), write to, after the
/// surface was renamed.
pub fn spawn_surface_rename_publish(surface: AgentSurface) {
    let entries = rename_publish_entries(&surface);
    if entries.is_empty() {
        return;
    }
    let recorder = crate::config::types::TrustRecorderConfig { entries };
    let Some(manager) = crate::gateways::connection_points::get_trust_registry_listener_manager() else {
        return;
    };
    let Some(vc_issuer) = crate::gateways::connection_points::get_vc_issuer() else {
        return;
    };
    tokio::spawn(async move {
        let Some(tr_store) = manager.store().await else {
            return;
        };
        let records = match vc_issuer
            .get_identity_store()
            .list_all()
            .await
        {
            Ok(records) => records,
            Err(e) => {
                warn!(surface_id = %surface.surface_id, error = %e, "Identity lookup for surface rename failed");
                return;
            }
        };
        let Some(surface_store) = vc_issuer.surface_store() else {
            warn!(surface_id = %surface.surface_id, "No surface store for surface rename; names not republished");
            return;
        };
        let live_surfaces = match surface_store.list_all().await {
            Ok(surfaces) => surfaces,
            Err(e) => {
                warn!(surface_id = %surface.surface_id, error = %e, "Surface lookup for surface rename failed");
                return;
            }
        };
        let values = surface_reference_values(&surface, &records, &live_surfaces);
        if values.is_empty() {
            return;
        }
        let tr_dids = crate::trust_registry_verification::trust_recorder::recorder_registry_dids(
            &recorder,
            surface.tenant_id.as_deref(),
            tr_store.as_ref(),
        )
        .await;
        ReferenceFieldPublisher::global()
            .publish_all(manager.as_ref(), &tr_dids, surface.tenant_id.as_deref(), &values)
            .await;
    });
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Call {
        Create(String, serde_json::Value),
        Update(String, serde_json::Value),
    }

    pub(crate) type Reply = Result<(), TrustRegistryError>;

    #[derive(Default)]
    pub(crate) struct FakeClient {
        calls: Mutex<Vec<Call>>,
        tenants: Mutex<Vec<(String, Option<String>)>>,
        create_replies: Mutex<Vec<Reply>>,
        update_replies: Mutex<Vec<Reply>>,
    }

    impl FakeClient {
        pub(crate) fn with_replies(
            create: Vec<Reply>,
            update: Vec<Reply>,
        ) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                tenants: Mutex::new(Vec::new()),
                create_replies: Mutex::new(create),
                update_replies: Mutex::new(update),
            }
        }

        pub(crate) fn calls(&self) -> Vec<Call> {
            self.calls
                .lock()
                .unwrap()
                .clone()
        }

        /// The registry DID and tenant each call was sent for, in order.
        pub(crate) fn tenants(&self) -> Vec<(String, Option<String>)> {
            self.tenants
                .lock()
                .unwrap()
                .clone()
        }

        fn record_tenant(
            &self,
            tr_did: &str,
            tenant_id: Option<&str>,
        ) {
            self.tenants
                .lock()
                .unwrap()
                .push((tr_did.to_string(), tenant_id.map(str::to_string)));
        }

        fn next(replies: &Mutex<Vec<Reply>>) -> Reply {
            let mut replies = replies.lock().unwrap();
            if replies.is_empty() {
                Ok(())
            } else {
                replies.remove(0)
            }
        }
    }

    #[async_trait]
    impl ReferenceFieldClient for FakeClient {
        async fn create_reference_field(
            &self,
            tr_did: &str,
            tenant_id: Option<&str>,
            request: &CreateReferenceFieldRequest,
        ) -> Result<(), TrustRegistryError> {
            self.record_tenant(tr_did, tenant_id);
            let body = serde_json::to_value(request).unwrap();
            self.calls
                .lock()
                .unwrap()
                .push(Call::Create(tr_did.to_string(), body));
            Self::next(&self.create_replies)
        }

        async fn update_reference_field(
            &self,
            tr_did: &str,
            tenant_id: Option<&str>,
            request: &UpdateReferenceFieldRequest,
        ) -> Result<(), TrustRegistryError> {
            self.record_tenant(tr_did, tenant_id);
            let body = serde_json::to_value(request).unwrap();
            self.calls
                .lock()
                .unwrap()
                .push(Call::Update(tr_did.to_string(), body));
            Self::next(&self.update_replies)
        }
    }

    pub(crate) fn conflict() -> Reply {
        Err(TrustRegistryError::ProblemReport(
            crate::trust_registries::communication::TR_CONFLICT_CODE.to_string(),
            "exists".to_string(),
        ))
    }

    pub(crate) fn internal_error() -> Reply {
        Err(TrustRegistryError::ProblemReport("e.p.msg.internal-error".to_string(), "missing".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::identity::filesystem::IdentityOrigin;
    use crate::identity::test_helpers::{test_surface_identity_record, test_surface_with_managed_identity};

    fn value(name: &str) -> ReferenceFieldValue {
        ReferenceFieldValue::entity("did:web:agent", DisplayName::parse(name).unwrap())
    }

    fn issuer(
        did: &str,
        authority_did: Option<&str>,
        tr_did: Option<&str>,
    ) -> Issuer {
        let mut issuer = Issuer::new(
            format!("id-{did}"),
            "Billing Issuer".to_string(),
            did.to_string(),
            serde_json::Value::Null,
            serde_json::Value::Null,
        );
        issuer.authority_did = authority_did.map(str::to_string);
        issuer.trust_registry_did = tr_did.map(str::to_string);
        issuer
    }

    fn authority(name: &str) -> Authority {
        let now = chrono::Utc::now();
        Authority {
            id: "auth-1".to_string(),
            tenant_id: None,
            name: name.to_string(),
            description: Some("Root of trust".to_string()),
            did: "did:web:authority".to_string(),
            context: None,
            created_at: now,
            updated_at: now,
        }
    }

    async fn stores_with(
        authorities: &[Authority],
        issuers: &[Issuer],
    ) -> (crate::authorities::FileSystemAuthorityStore, crate::issuers::FileSystemIssuerStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let authority_store = crate::authorities::FileSystemAuthorityStore::new(dir.path().join("authorities"))
            .await
            .unwrap();
        let issuer_store = crate::issuers::FileSystemIssuerStore::new(dir.path().join("issuers"))
            .await
            .unwrap();
        for a in authorities {
            authority_store
                .create(a)
                .await
                .unwrap();
        }
        for i in issuers {
            issuer_store
                .create(i)
                .await
                .unwrap();
        }
        (authority_store, issuer_store, dir)
    }

    #[tokio::test]
    async fn authority_value_for_did_names_an_authority_register_entry() {
        let (authorities, issuers, _dir) = stores_with(&[authority("ABC Authority")], &[]).await;

        let value = authority_value_for_did("did:web:authority", None, Some(&authorities), Some(&issuers))
            .await
            .unwrap();

        assert_eq!(value.field_type, ReferenceFieldType::Authority);
        assert_eq!(value.id, "did:web:authority");
        assert_eq!(value.name.as_str(), "ABC Authority");
        assert_eq!(value.description.as_deref(), Some("Root of trust"));
    }

    #[tokio::test]
    async fn authority_value_for_did_names_an_issuer_used_as_authority() {
        let gateway_did = "did:web:gateway";
        let issuer_did = "did:web:gateway:issuers:abc";
        let (authorities, issuers, _dir) = stores_with(&[], &[issuer(issuer_did, Some(gateway_did), None)]).await;

        let value = authority_value_for_did(issuer_did, None, Some(&authorities), Some(&issuers))
            .await
            .unwrap();

        assert_eq!(value.field_type, ReferenceFieldType::Authority);
        assert_eq!(value.id, issuer_did);
        assert_eq!(value.name.as_str(), "Billing Issuer");
        assert!(
            authority_value_for_did(gateway_did, None, Some(&authorities), Some(&issuers))
                .await
                .is_none(),
            "an Issuer's registration authority is not the Issuer"
        );
    }

    #[tokio::test]
    async fn authority_value_for_did_is_none_for_unknown_did_or_missing_stores() {
        let (authorities, issuers, _dir) = stores_with(&[authority("ABC Authority")], &[]).await;

        assert!(
            authority_value_for_did("did:web:unknown", None, Some(&authorities), Some(&issuers))
                .await
                .is_none()
        );
        assert!(
            authority_value_for_did("did:web:authority", None, None, None)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn issuer_entity_value_for_did_names_the_issuer_as_an_entity() {
        let issuer_did = "did:web:gateway:issuers:abc";
        let (_authorities, issuers, _dir) = stores_with(&[], &[issuer(issuer_did, None, None)]).await;

        let value = issuer_entity_value_for_did(issuer_did, None, Some(&issuers))
            .await
            .unwrap();

        assert_eq!(value.field_type, ReferenceFieldType::Entity);
        assert_eq!(value.id, issuer_did);
        assert_eq!(value.name.as_str(), "Billing Issuer");
        assert!(
            issuer_entity_value_for_did("did:web:unknown", None, Some(&issuers))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn authority_value_for_did_names_only_global_or_same_tenant_entries() {
        let mut owned = authority("Tenant A Authority");
        owned.tenant_id = Some("tenant-a".to_string());
        let issuer_did = "did:web:gateway:issuers:abc";
        let mut owned_issuer = issuer(issuer_did, None, None);
        owned_issuer.tenant_id = Some("tenant-a".to_string());
        let (authorities, issuers, _dir) = stores_with(&[owned], &[owned_issuer]).await;

        let same_tenant =
            authority_value_for_did("did:web:authority", Some("tenant-a"), Some(&authorities), Some(&issuers))
                .await
                .unwrap();
        assert_eq!(same_tenant.name.as_str(), "Tenant A Authority");
        assert_eq!(
            authority_value_for_did(issuer_did, Some("tenant-a"), Some(&authorities), Some(&issuers))
                .await
                .unwrap()
                .name
                .as_str(),
            "Billing Issuer"
        );

        for tenant in [Some("tenant-b"), None] {
            assert!(
                authority_value_for_did("did:web:authority", tenant, Some(&authorities), Some(&issuers))
                    .await
                    .is_none(),
                "tenant-a Authority must not be named for {tenant:?}"
            );
            assert!(
                authority_value_for_did(issuer_did, tenant, Some(&authorities), Some(&issuers))
                    .await
                    .is_none(),
                "tenant-a Issuer must not be named for {tenant:?}"
            );
        }
    }

    #[tokio::test]
    async fn authority_value_for_did_names_global_entries_for_any_tenant() {
        let (authorities, issuers, _dir) = stores_with(&[authority("ABC Authority")], &[]).await;

        for tenant in [Some("tenant-a"), None] {
            let value = authority_value_for_did("did:web:authority", tenant, Some(&authorities), Some(&issuers))
                .await
                .unwrap();
            assert_eq!(value.name.as_str(), "ABC Authority");
        }
    }

    #[tokio::test]
    async fn authority_value_for_did_falls_back_to_a_visible_issuer_when_the_authority_is_hidden() {
        let mut hidden = authority("Tenant A Authority");
        hidden.tenant_id = Some("tenant-a".to_string());
        let mut visible = issuer("did:web:authority", None, None);
        visible.tenant_id = Some("tenant-b".to_string());
        let (authorities, issuers, _dir) = stores_with(&[hidden], &[visible]).await;

        let value = authority_value_for_did("did:web:authority", Some("tenant-b"), Some(&authorities), Some(&issuers))
            .await
            .unwrap();

        assert_eq!(value.field_type, ReferenceFieldType::Authority);
        assert_eq!(value.name.as_str(), "Billing Issuer");
    }

    #[tokio::test]
    async fn issuer_entity_value_for_did_hides_another_tenants_issuer() {
        let issuer_did = "did:web:gateway:issuers:abc";
        let mut owned = issuer(issuer_did, None, None);
        owned.tenant_id = Some("tenant-a".to_string());
        let (_authorities, issuers, _dir) = stores_with(&[], &[owned]).await;

        let value = issuer_entity_value_for_did(issuer_did, Some("tenant-a"), Some(&issuers))
            .await
            .unwrap();
        assert_eq!(value.name.as_str(), "Billing Issuer");
        assert!(
            issuer_entity_value_for_did(issuer_did, Some("tenant-b"), Some(&issuers))
                .await
                .is_none()
        );
        assert!(
            issuer_entity_value_for_did(issuer_did, None, Some(&issuers))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn publish_creates_and_caches() {
        let client = FakeClient::default();
        let publisher = ReferenceFieldPublisher::default();

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Created
        );
        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Unchanged
        );

        assert_eq!(
            client.calls(),
            vec![Call::Create(
                "did:tr".to_string(),
                serde_json::json!({"id": "did:web:agent", "field_type": "entity", "name": "OXYGEN"})
            )]
        );
    }

    #[tokio::test]
    async fn publish_updates_on_create_conflict() {
        let client = FakeClient::with_replies(vec![conflict()], vec![]);
        let publisher = ReferenceFieldPublisher::default();

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Updated
        );

        assert_eq!(
            client.calls()[1],
            Call::Update(
                "did:tr".to_string(),
                serde_json::json!({"id": "did:web:agent", "field_type": "entity", "name": "OXYGEN", "description": ""})
            )
        );
    }

    #[tokio::test]
    async fn publish_retries_update_once_after_conflict() {
        let client = FakeClient::with_replies(vec![conflict()], vec![conflict()]);
        let publisher = ReferenceFieldPublisher::default();

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::UpdatedAfterRetry
        );
        assert_eq!(client.calls().len(), 3);
    }

    #[tokio::test]
    async fn publish_gives_up_after_second_update_conflict_and_does_not_cache() {
        let client = FakeClient::with_replies(vec![conflict()], vec![conflict(), conflict()]);
        let publisher = ReferenceFieldPublisher::default();

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Failed
        );
        assert_eq!(client.calls().len(), 3);

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Created
        );
        assert_eq!(client.calls().len(), 4);
    }

    #[tokio::test]
    async fn publish_internal_error_fails_without_caching() {
        let client = FakeClient::with_replies(vec![conflict()], vec![internal_error()]);
        let publisher = ReferenceFieldPublisher::default();

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Failed
        );
        assert_eq!(client.calls().len(), 2);
        assert!(publisher.published.is_empty());
    }

    #[tokio::test]
    async fn publish_unreachable_registry_fails_without_update() {
        let client = FakeClient::with_replies(vec![Err(TrustRegistryError::Timeout("down".to_string()))], vec![]);
        let publisher = ReferenceFieldPublisher::default();

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Failed
        );
        assert_eq!(client.calls().len(), 1);
    }

    #[tokio::test]
    async fn a_registry_without_reference_fields_is_not_remembered_as_published() {
        let client = FakeClient::with_replies(
            vec![Err(TrustRegistryError::Unsupported("no reference fields".to_string())), Ok(())],
            vec![],
        );
        let publisher = ReferenceFieldPublisher::default();

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Unsupported
        );
        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("OXYGEN"))
                .await,
            PublishOutcome::Created,
            "a registry added again under the same DID through its connection point gets its fields"
        );
        assert_eq!(client.calls().len(), 2);
    }

    #[tokio::test]
    async fn publish_rename_updates_existing_field() {
        let client = FakeClient::with_replies(vec![Ok(()), conflict()], vec![]);
        let publisher = ReferenceFieldPublisher::default();
        publisher
            .publish(&client, "did:tr", None, &value("OXYGEN"))
            .await;

        assert_eq!(
            publisher
                .publish(&client, "did:tr", None, &value("HELIUM"))
                .await,
            PublishOutcome::Updated
        );

        match &client.calls()[2] {
            Call::Update(_, body) => assert_eq!(body["name"], "HELIUM"),
            other => panic!("Expected update, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn publish_caches_per_registry() {
        let client = FakeClient::default();
        let publisher = ReferenceFieldPublisher::default();
        let outcomes = publisher
            .publish_all(
                &client,
                &BTreeSet::from(["did:tr:a".to_string(), "did:tr:b".to_string()]),
                None,
                &[value("OXYGEN")],
            )
            .await;

        assert_eq!(outcomes, vec![PublishOutcome::Created, PublishOutcome::Created]);
    }

    #[test]
    fn create_request_serializes_with_tr_field_names() {
        let mut value = value("OXYGEN");
        value.field_type = ReferenceFieldType::Authority;
        value.description = Some("desc".to_string());

        assert_eq!(
            serde_json::to_value(value.create_request()).unwrap(),
            serde_json::json!({"id": "did:web:agent", "field_type": "authority", "name": "OXYGEN", "description": "desc"})
        );
    }

    #[test]
    fn issuer_values_include_entity_and_authority() {
        let issuer = issuer("did:web:issuer", Some("did:web:authority"), Some("did:tr"));

        let values = issuer_reference_values(&issuer, Some(&authority("Acme")));

        assert_eq!(values.len(), 2);
        assert_eq!(values[0].field_type, ReferenceFieldType::Entity);
        assert_eq!(values[0].id, "did:web:issuer");
        assert_eq!(values[0].name.as_str(), "Billing Issuer");
        assert_eq!(values[1].field_type, ReferenceFieldType::Authority);
        assert_eq!(values[1].id, "did:web:authority");
        assert_eq!(values[1].name.as_str(), "Acme");
        assert_eq!(
            values[1]
                .description
                .as_deref(),
            Some("Root of trust")
        );
    }

    #[test]
    fn issuer_values_skip_invalid_names() {
        let mut issuer = issuer("did:web:issuer", None, Some("did:tr"));
        issuer.name = "bad\nname".to_string();

        assert!(issuer_reference_values(&issuer, Some(&authority("  "))).is_empty());
    }

    #[test]
    fn registries_for_authority_deduplicates_and_filters() {
        let authority = authority("Acme");
        let mut other_tenant = issuer("did:web:i4", Some("did:web:authority"), Some("did:tr:c"));
        other_tenant.tenant_id = Some("t2".to_string());
        let mut scoped = authority.clone();
        scoped.tenant_id = Some("t1".to_string());
        let issuers = vec![
            issuer("did:web:i1", Some("did:web:authority"), Some("did:tr:a")),
            issuer("did:web:i2", Some("did:web:authority"), Some("did:tr:a")),
            issuer("did:web:i3", Some("did:web:authority"), Some("did:tr:b")),
            issuer("did:web:i5", Some("did:web:other"), Some("did:tr:d")),
            issuer("did:web:i6", Some("did:web:authority"), None),
            other_tenant,
        ];

        assert_eq!(
            registries_for_authority(&authority, &issuers),
            BTreeMap::from([
                (None, BTreeSet::from(["did:tr:a".to_string(), "did:tr:b".to_string()])),
                (Some("t2".to_string()), BTreeSet::from(["did:tr:c".to_string()])),
            ])
        );
        assert!(registries_for_authority(&scoped, &issuers).is_empty());
    }

    #[tokio::test]
    async fn names_go_through_the_registries_of_their_issuers_tenants() {
        let client = FakeClient::default();
        let publisher = ReferenceFieldPublisher::default();
        let mut owned = issuer("did:web:i1", Some("did:web:authority"), Some("did:tr:a"));
        owned.tenant_id = Some("t1".to_string());
        let global = issuer("did:web:i2", Some("did:web:authority"), Some("did:tr:b"));

        publisher
            .publish_issuer_fields(&client, None, &owned)
            .await;
        publisher
            .publish_authority_fields(&client, &[owned, global], &authority("Acme"))
            .await;

        let sent = client.tenants();
        let tenants_of = |did: &str| {
            sent.iter()
                .filter(|(tr_did, _)| tr_did == did)
                .map(|(_, tenant)| tenant.clone())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(tenants_of("did:tr:a"), BTreeSet::from([Some("t1".to_string())]));
        assert_eq!(tenants_of("did:tr:b"), BTreeSet::from([None]));
    }

    #[test]
    fn a_rename_republishes_to_the_registries_of_variant_transit_point_recorders() {
        let entry = |registry: &str| {
            serde_json::json!({
                "trust_registry_id": registry, "issuer_did": "did:example:issuer",
                "authority_did": "did:example:authority", "include_owned_agent": true
            })
        };
        let surface: AgentSurface = serde_json::from_value(serde_json::json!({
            "name": "renamed",
            "access_point": {
                "listen_address": "http://localhost:8080", "route": "/a2a", "protocol": "a2a",
                "trust_recorder": { "entries": [entry("tr-surface")] }
            },
            "target": { "endpoint": "https://agent.example.com" },
            "transit": { "points": [{
                "alias": "base", "target_endpoint": "https://base.example.com",
                "trust_recorder": { "entries": [entry("tr-base-point")] }
            }]},
            "variants": [{
                "id": "variant-dev", "alias": "dev", "name": "Development", "enabled": true,
                "overrides": { "transit": { "points": [{
                    "alias": "base", "target_endpoint": "https://base.example.com",
                    "trust_recorder": { "entries": [entry("tr-variant-point")] }
                }]}}
            }]
        }))
        .expect("surface");

        let registries: Vec<String> = rename_publish_entries(&surface)
            .into_iter()
            .map(|entry| entry.trust_registry_id)
            .collect();

        assert!(registries.contains(&"tr-base-point".to_string()), "{registries:?}");
        assert!(registries.contains(&"tr-variant-point".to_string()), "{registries:?}");
    }

    #[test]
    fn surface_values_name_managed_dids_and_skip_shared_ones() {
        let surface = test_surface_with_managed_identity("s1", "OXYGEN");
        let mut managed = test_surface_identity_record("did:web:managed", "s1");
        managed.origin = Some(IdentityOrigin::Managed);
        let mut shared = test_surface_identity_record("did:web:shared", "s1");
        shared.origin = Some(IdentityOrigin::Managed);
        let mut shared_elsewhere = test_surface_identity_record("did:web:shared", "s2");
        shared_elsewhere.identity_hash = "other".to_string();
        shared_elsewhere.origin = Some(IdentityOrigin::Managed);
        let mut caller = test_surface_identity_record("did:web:caller", "s1");
        caller.origin = Some(IdentityOrigin::ExternalCaller);
        let unrelated = test_surface_identity_record("did:web:unrelated", "s9");

        let elsewhere = test_surface_with_managed_identity("s2", "");

        let values =
            surface_reference_values(&surface, &[managed, shared, shared_elsewhere, caller, unrelated], &[elsewhere]);

        assert_eq!(values, vec![ReferenceFieldValue::entity("did:web:managed", DisplayName::parse("OXYGEN").unwrap())]);
    }

    #[test]
    fn surface_values_name_did_also_seen_as_caller_or_on_deleted_surface() {
        let surface = test_surface_with_managed_identity("s1", "OXYGEN");
        let mut managed = test_surface_identity_record("did:web:managed", "s1");
        managed.origin = Some(IdentityOrigin::Managed);
        let mut seen_as_caller = test_surface_identity_record("did:web:managed", "s2");
        seen_as_caller.identity_hash = "caller-use".to_string();
        seen_as_caller.origin = Some(IdentityOrigin::Managed);
        seen_as_caller.channel_usage[0].role = Some(IdentityOrigin::ExternalCaller);
        let mut deleted_elsewhere = test_surface_identity_record("did:web:managed", "s3");
        deleted_elsewhere.identity_hash = "deleted".to_string();
        deleted_elsewhere.origin = Some(IdentityOrigin::Managed);
        let caller_surface = test_surface_with_managed_identity("s2", "");

        let values =
            surface_reference_values(&surface, &[managed, seen_as_caller, deleted_elsewhere], &[caller_surface]);

        assert_eq!(values, vec![ReferenceFieldValue::entity("did:web:managed", DisplayName::parse("OXYGEN").unwrap())]);
    }

    #[test]
    fn surface_values_skip_legacy_records_without_origin() {
        let surface = test_surface_with_managed_identity("s1", "OXYGEN");
        let mut legacy = test_surface_identity_record("did:web:legacy", "s1");
        legacy.origin = None;
        legacy.is_local = true;
        let mut managed = test_surface_identity_record("did:web:managed", "s1");
        managed.origin = Some(IdentityOrigin::Managed);

        let values = surface_reference_values(&surface, &[legacy, managed], &[]);

        assert_eq!(values, vec![ReferenceFieldValue::entity("did:web:managed", DisplayName::parse("OXYGEN").unwrap())]);
    }
}
