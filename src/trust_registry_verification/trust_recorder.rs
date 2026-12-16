//! Trust Recorder runtime stage.
//!
//! Writes `TrAdminRecordRequest`s to one or more configured trust registries
//! on the MA→AP response leg. Fire-and-forget: any per-record failure is
//! logged, the response continues, and the per-entry outcome is kept as the
//! agent's recorder status (see [`super::recorder_status`]).
//!
//! A record the registry is known to hold is not sent again until
//! [`KnownRecords`] lets it go: after the re-check interval, or once the
//! registry's connection has been replaced.
//!
//! Wire path: `AgentSurface::access_point::trust_recorder`.
//! Frontend element: `www/default/src/components/surface-builder/elements/trust-recorder/`.
//!
//! Since removing the legacy `VCIssuer::register_agent_in_trust_registry`
//! writer, Trust Recorder is the **only** stage that writes agent-in-TR
//! records. Both the direct and `fabric://` request pipelines fire it on
//! discovery + response.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use dashmap::{DashMap, DashSet};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::authority_source::MissingAuthorities;
use super::recorder_status::{EntryStatus, RecorderReason, global_store};

use crate::authorities::AuthorityStore;
use crate::config::agent_surface::AgentSurface;
use crate::config::types::{EntityTarget, TrustRecorderConfig, TrustRecorderEntry};
use crate::identity::display_name::DisplayName;
use crate::trust_registries::TrustRegistryListenerManager;
use crate::trust_registries::communication::{RegistryAddress, TrustRegistryError};
use crate::trust_registries::reference_fields::{
    ReferenceFieldPublisher, ReferenceFieldValue, authority_value_for_did, issuer_entity_value_for_did,
};
use crate::trust_registries::store::TrustRegistryStore;
use crate::trust_registries::types::TrAdminRecordRequest;

/// Template token operators can put in a `TrustRecorderEntry.authority_did`
/// slot to have the recorder resolve the surface's Issuer DID at write
/// time (instead of a static literal DID). Resolves to `Issuer.did` for
/// the surface's `issuer_id`; when that isn't configured or the issuer
/// can't be looked up, the entry is skipped with a WARN.
///
/// Kept in sync with the frontend constant of the same name in
/// `www/default/src/components/surface-builder/elements/trust-recorder/definition.ts`.
pub const SURFACE_ISSUER_DID_TEMPLATE: &str = "{{ surface.issuer_did }}";

/// How long a record the registry holds is not sent again, unless
/// `[trust_registry] recorder_recheck_interval_secs` sets another interval.
pub const DEFAULT_RECORD_RECHECK_INTERVAL: Duration = Duration::from_secs(3600);

const KNOWN_RECORDS_CAP: usize = 10_000;

/// Result of writing one record to a trust registry.
///
/// `detail` is the registry error text for the operator log only; it is never
/// stored or sent to the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordOutcome {
    Created,
    AlreadyExisted,
    Failed { reason: RecorderReason, detail: String },
}

/// Seam over the registry write protocol so the recorder's outcome handling
/// does not depend on which protocol the registry speaks.
#[async_trait]
pub trait RecordWriter: Send + Sync {
    /// Write `record` to the stored registry `trust_registry_id`, over that
    /// registry's own connection.
    async fn write_record(
        &self,
        trust_registry_id: &str,
        record: &TrAdminRecordRequest,
    ) -> RecordOutcome;

    /// The generation of the connection that now serves the stored registry
    /// `trust_registry_id`, or `None` while it has none.
    async fn connection_generation(
        &self,
        trust_registry_id: &str,
    ) -> Option<u64>;
}

#[async_trait]
impl RecordWriter for TrustRegistryListenerManager {
    async fn write_record(
        &self,
        trust_registry_id: &str,
        record: &TrAdminRecordRequest,
    ) -> RecordOutcome {
        match self
            .create_record(RegistryAddress::Stored(trust_registry_id), record)
            .await
        {
            Ok(_) => RecordOutcome::Created,
            Err(e) => classify_write_error(&e),
        }
    }

    async fn connection_generation(
        &self,
        trust_registry_id: &str,
    ) -> Option<u64> {
        TrustRegistryListenerManager::connection_generation(self, trust_registry_id).await
    }
}

/// A digest of the registry a record goes to and of the fields a trust
/// registry tells one record from another by, so what is kept per record stays
/// small however long those fields are. A record's `context` is left out: a
/// record the registry already holds is never rewritten to change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RecordKey([u8; 32]);

impl RecordKey {
    fn new(
        trust_registry_id: &str,
        record: &TrAdminRecordRequest,
    ) -> Self {
        let mut digest = Sha256::new();
        for field in [
            trust_registry_id,
            &record.authority_id,
            &record.entity_id,
            &record.action,
            &record.resource,
            &record.record_type,
        ] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        Self(digest.finalize().into())
    }
}

#[derive(Debug, Clone, Copy)]
struct Held {
    generation: u64,
    since: Instant,
}

/// Records each trust registry is known to hold, because the recorder created
/// them or the registry answered that they already exist. A known record is
/// not sent again until `recheck_after` has passed since it was learned, or
/// the registry is served by another connection than the one that sent it.
/// A record learned while the registry had no connection before or after the
/// write is not kept. While one response sends a record, no other response
/// sends it. Held in memory only, so a restart sends every record once more.
pub struct KnownRecords {
    recheck_after: Duration,
    held: DashMap<RecordKey, Held>,
    sending: DashSet<RecordKey>,
}

/// A record one response is sending. Dropped without being learned, after a
/// failed write or with a cancelled task, it lets the next response send it.
struct Claim<'a> {
    sending: Option<&'a DashSet<RecordKey>>,
    key: RecordKey,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if let Some(sending) = self.sending {
            sending.remove(&self.key);
        }
    }
}

static KNOWN_RECORDS: OnceLock<KnownRecords> = OnceLock::new();

/// Set how long a record the registry holds is not sent again. First call
/// wins; without one, [`DEFAULT_RECORD_RECHECK_INTERVAL`] applies.
pub fn init_known_records(recheck_after: Duration) {
    let _ = KNOWN_RECORDS.set(KnownRecords::new(recheck_after));
}

fn known_records() -> &'static KnownRecords {
    KNOWN_RECORDS.get_or_init(|| KnownRecords::new(DEFAULT_RECORD_RECHECK_INTERVAL))
}

impl KnownRecords {
    fn new(recheck_after: Duration) -> Self {
        Self {
            recheck_after,
            held: DashMap::new(),
            sending: DashSet::new(),
        }
    }

    fn is_fresh(
        &self,
        held: &Held,
        now: Instant,
    ) -> bool {
        now.saturating_duration_since(held.since) < self.recheck_after
    }

    fn holds(
        &self,
        key: &RecordKey,
        generation: Option<u64>,
    ) -> bool {
        let Some(generation) = generation else {
            return false;
        };
        self.held
            .get(key)
            .is_some_and(|held| held.generation == generation && self.is_fresh(&held, Instant::now()))
    }

    /// Claims `key` for one response to send, or `None` while another
    /// response is sending it. With a zero interval every response sends.
    fn claim(
        &self,
        key: RecordKey,
    ) -> Option<Claim<'_>> {
        if self.recheck_after.is_zero() {
            return Some(Claim { sending: None, key });
        }
        self.sending
            .insert(key)
            .then_some(Claim {
                sending: Some(&self.sending),
                key,
            })
    }

    /// Keeps the claimed record as held over connection `generation`, then
    /// releases the claim.
    fn learn(
        &self,
        claim: Claim<'_>,
        generation: Option<u64>,
    ) {
        self.remember(claim.key, generation);
    }

    fn remember(
        &self,
        key: RecordKey,
        generation: Option<u64>,
    ) {
        let Some(generation) = generation else {
            return;
        };
        if self.recheck_after.is_zero() {
            return;
        }
        if self.held.len() >= KNOWN_RECORDS_CAP && !self.held.contains_key(&key) {
            let now = Instant::now();
            self.held
                .retain(|_, held| self.is_fresh(held, now));
            if self.held.len() >= KNOWN_RECORDS_CAP {
                self.held.clear();
            }
        }
        self.held.insert(
            key,
            Held {
                generation,
                since: Instant::now(),
            },
        );
    }
}

/// A duplicate is what a registry answers when it already holds the record,
/// such as the first response after a restart, so it is not a failure.
/// A registry that declares no code of its own for it says so only in the
/// refusal's text.
fn classify_write_error(error: &TrustRegistryError) -> RecordOutcome {
    let duplicate = error.is_conflict()
        || matches!(error, TrustRegistryError::ProblemReport(_, comment) if comment.contains("already exists"));
    if duplicate {
        return RecordOutcome::AlreadyExisted;
    }
    let reason = match error {
        TrustRegistryError::Timeout(_) => RecorderReason::NoResponse,
        TrustRegistryError::ProblemReport(..) => RecorderReason::Rejected,
        _ => RecorderReason::Error,
    };
    RecordOutcome::Failed {
        reason,
        detail: error.to_string(),
    }
}

struct ReadyEntry<'a> {
    entry: &'a TrustRecorderEntry,
    authority_did: String,
    tr_did: String,
}

enum Resolution<'a> {
    Ready(ReadyEntry<'a>),
    Skipped(EntryStatus),
}

async fn resolve_entries<'a>(
    cfg: &'a TrustRecorderConfig,
    resolved_issuer_did: Option<&str>,
    tenant_id: Option<&str>,
    tr_store: &dyn TrustRegistryStore,
    authorities: Option<&dyn AuthorityStore>,
) -> Vec<Resolution<'a>> {
    let missing = MissingAuthorities::find(
        cfg.entries
            .iter()
            .map(|entry| (entry.authority_did.as_str(), entry.authority_source)),
        authorities,
    )
    .await;
    let mut resolutions = Vec::with_capacity(cfg.entries.len());
    for entry in &cfg.entries {
        let Some(authority_did) = resolve_authority_did(entry, resolved_issuer_did) else {
            resolutions.push(Resolution::Skipped(EntryStatus::skipped(
                &entry.trust_registry_id,
                RecorderReason::NoSurfaceIssuer,
            )));
            continue;
        };
        if missing.fails_entry(entry) {
            warn!(
                trust_registry_id = %entry.trust_registry_id,
                authority = %entry.authority_did,
                "Trust Recorder: the entry's Authority no longer exists, skipping entry"
            );
            resolutions.push(Resolution::Skipped(EntryStatus::skipped(
                &entry.trust_registry_id,
                RecorderReason::AuthorityNotFound,
            )));
            continue;
        }
        match lookup_entry_tr_did(tr_store, &entry.trust_registry_id, tenant_id).await {
            Ok(tr_did) => resolutions.push(Resolution::Ready(ReadyEntry { entry, authority_did, tr_did })),
            Err(reason) => {
                resolutions.push(Resolution::Skipped(EntryStatus::skipped(&entry.trust_registry_id, reason)))
            }
        }
    }
    resolutions
}

/// Writes every record of every ready entry, sequentially, and returns one
/// status per entry in configuration order. A record `known` says the registry
/// holds, or that another response is sending, is not sent and counts as
/// already existing. A record sent is learned under the connection that served
/// the registry before the write, or, when it had none, the one the write
/// opened. Skipped entries pass through; entries that declare no records are
/// left out.
async fn write_entries<W: RecordWriter + ?Sized>(
    writer: &W,
    known: &KnownRecords,
    resolutions: &[Resolution<'_>],
    agent_did: &str,
    context: Option<&serde_json::Value>,
) -> Vec<EntryStatus> {
    let mut statuses = Vec::with_capacity(resolutions.len());
    for resolution in resolutions {
        let ready = match resolution {
            Resolution::Skipped(status) => {
                statuses.push(status.clone());
                continue;
            }
            Resolution::Ready(ready) => ready,
        };
        let records = build_records(ready.entry, agent_did, &ready.authority_did, context);
        if records.is_empty() {
            continue;
        }
        let trust_registry_id = &ready.entry.trust_registry_id;
        let before = writer
            .connection_generation(trust_registry_id)
            .await;
        let (mut created, mut already_existed, mut failed) = (0, 0, 0);
        let mut first_failure = None;
        let mut learned = Vec::new();
        for record in &records {
            let key = RecordKey::new(trust_registry_id, record);
            if known.holds(&key, before) {
                already_existed += 1;
                continue;
            }
            let Some(claim) = known.claim(key) else {
                already_existed += 1;
                continue;
            };
            match writer
                .write_record(trust_registry_id, record)
                .await
            {
                RecordOutcome::Created => {
                    created += 1;
                    learned.push(claim);
                    info!(
                        trust_registry_did = %ready.tr_did,
                        authority = %record.authority_id,
                        entity = %record.entity_id,
                        action = %record.action,
                        resource = %record.resource,
                        "Trust Recorder: record created"
                    );
                }
                RecordOutcome::AlreadyExisted => {
                    already_existed += 1;
                    learned.push(claim);
                    debug!(
                        trust_registry_did = %ready.tr_did,
                        action = %record.action,
                        resource = %record.resource,
                        "Trust Recorder: record already exists (idempotent)"
                    );
                }
                RecordOutcome::Failed { reason, detail } => {
                    failed += 1;
                    first_failure.get_or_insert(reason);
                    warn!(
                        trust_registry_did = %ready.tr_did,
                        error = %detail,
                        action = %record.action,
                        resource = %record.resource,
                        "Trust Recorder: create_record failed (non-fatal)"
                    );
                }
            }
        }
        if !learned.is_empty() {
            let generation = match before {
                Some(generation) => Some(generation),
                None => {
                    writer
                        .connection_generation(trust_registry_id)
                        .await
                }
            };
            for claim in learned {
                known.learn(claim, generation);
            }
        }
        statuses.push(EntryStatus::from_counts(trust_registry_id, created, already_existed, failed, first_failure));
    }
    statuses
}

/// Write all triples declared by `cfg` for `agent_did` to their target
/// trust registries. Runs sequentially per entry × per triple; errors are
/// logged and the loop continues (never fails the response leg). Returns one
/// [`EntryStatus`] per entry that was skipped or wrote at least one record.
///
/// Resolves each entry's `trust_registry_id` → TR DID via `tr_store`.
/// The TR DID is required by `TrustRegistryListenerManager::create_record`.
///
/// `resolved_issuer_did` is the pre-computed value for the
/// `{{ surface.issuer_did }}` template — usually the surface's `Issuer.did`
/// resolved by [`spawn_trust_recorder`] before firing the task. Pass
/// `None` when no surface Issuer is configured; entries whose
/// `authority_did` uses the template are then skipped with a WARN.
pub async fn apply_trust_recorder(
    cfg: &TrustRecorderConfig,
    agent_did: &str,
    resolved_issuer_did: Option<&str>,
    tenant_id: Option<&str>,
    display_name: Option<&DisplayName>,
    tr_manager: Arc<TrustRegistryListenerManager>,
    tr_store: Arc<dyn TrustRegistryStore>,
) -> Vec<EntryStatus> {
    if cfg.entries.is_empty() {
        return Vec::new();
    }
    debug!(
        entry_count = cfg.entries.len(),
        agent_did = agent_did,
        "Trust Recorder: recording {} entry(ies)",
        cfg.entries.len()
    );

    let authorities = crate::gateways::connection_points::get_authority_store();
    let resolutions =
        resolve_entries(cfg, resolved_issuer_did, tenant_id, tr_store.as_ref(), authorities.as_deref()).await;
    let context = display_name.map(record_context);
    let statuses = write_entries(tr_manager.as_ref(), known_records(), &resolutions, agent_did, context.as_ref()).await;

    let targets: Vec<(&TrustRecorderEntry, String, String)> = resolutions
        .iter()
        .filter_map(|resolution| match resolution {
            Resolution::Ready(ready) => Some((ready.entry, ready.authority_did.clone(), ready.tr_did.clone())),
            Resolution::Skipped(_) => None,
        })
        .collect();
    let issuers = crate::gateways::connection_points::get_issuer_store();
    let fields = recorder_reference_fields(
        &targets,
        agent_did,
        display_name,
        tenant_id,
        authorities.as_deref(),
        issuers.as_deref(),
    )
    .await;
    let publisher = ReferenceFieldPublisher::global();
    for (tr_did, value) in &fields {
        publisher
            .publish(tr_manager.as_ref(), tr_did, tenant_id, value)
            .await;
    }
    statuses
}

/// Names for the DIDs the recorder wrote, per trust registry: the agent entity (when
/// named), each authority, and each Issuer used as a record entity. Authorities and
/// Issuers are named only when global or owned by the surface's `tenant_id`.
async fn recorder_reference_fields(
    targets: &[(&TrustRecorderEntry, String, String)],
    agent_did: &str,
    display_name: Option<&DisplayName>,
    tenant_id: Option<&str>,
    authorities: Option<&dyn crate::authorities::AuthorityStore>,
    issuers: Option<&dyn crate::issuers::IssuerStore>,
) -> Vec<(String, ReferenceFieldValue)> {
    let mut fields: Vec<(String, ReferenceFieldValue)> = Vec::new();
    let mut push = |tr_did: &str, value: ReferenceFieldValue| {
        if !fields
            .iter()
            .any(|(t, v)| t == tr_did && v.field_type == value.field_type && v.id == value.id)
        {
            fields.push((tr_did.to_string(), value));
        }
    };
    for (entry, authority_did, tr_did) in targets {
        if let Some(name) = display_name {
            push(tr_did, ReferenceFieldValue::entity(agent_did, name.clone()));
        }
        if let Some(value) = authority_value_for_did(authority_did, tenant_id, authorities, issuers).await {
            push(tr_did, value);
        }
        let issuer_is_entity = entry
            .custom_resources
            .iter()
            .any(|r| r.entity_target == EntityTarget::Issuer);
        if issuer_is_entity
            && let Some(value) = issuer_entity_value_for_did(&entry.issuer_did, tenant_id, issuers).await
        {
            push(tr_did, value);
        }
    }
    fields
}

/// Resolve a Trust Recorder entry's `trust_registry_id` to the TR DID that
/// `TrustRegistryListenerManager` addresses. Fails (with a WARN) with the
/// reason the entry is skipped when the TR is unknown, not connected yet, or
/// another tenant's than the surface's `tenant_id`: its connection writes as
/// that tenant's DID, so it is not found.
async fn lookup_entry_tr_did(
    tr_store: &dyn TrustRegistryStore,
    trust_registry_id: &str,
    tenant_id: Option<&str>,
) -> Result<String, RecorderReason> {
    let tr = match tr_store
        .get(trust_registry_id)
        .await
    {
        Ok(Some(tr)) => tr,
        Ok(None) => {
            warn!(
                trust_registry_id = %trust_registry_id,
                "Trust Recorder: TR not found, skipping entry"
            );
            return Err(RecorderReason::RegistryNotFound);
        }
        Err(e) => {
            warn!(
                trust_registry_id = %trust_registry_id,
                error = %e,
                "Trust Recorder: TR lookup failed, skipping entry"
            );
            return Err(RecorderReason::Error);
        }
    };

    if !tr.serves_tenant(tenant_id) {
        warn!(
            trust_registry_id = %trust_registry_id,
            "Trust Recorder: TR belongs to another tenant than the surface, skipping entry"
        );
        return Err(RecorderReason::RegistryNotFound);
    }

    let tr_did = tr
        .query_did()
        .map(str::to_string);
    tr_did.ok_or_else(|| {
        warn!(
            trust_registry_id = %trust_registry_id,
            "Trust Recorder: TR has no resolved DID (not connected yet), skipping entry"
        );
        RecorderReason::RegistryNotConnected
    })
}

/// Distinct TR DIDs a Trust Recorder configuration of a surface of
/// `tenant_id` writes to.
pub async fn recorder_registry_dids(
    cfg: &TrustRecorderConfig,
    tenant_id: Option<&str>,
    tr_store: &dyn TrustRegistryStore,
) -> BTreeSet<String> {
    let mut dids = BTreeSet::new();
    for entry in &cfg.entries {
        if let Ok(did) = lookup_entry_tr_did(tr_store, &entry.trust_registry_id, tenant_id).await {
            dids.insert(did);
        }
    }
    dids
}

/// Trust-record context snapshot naming a managed agent.
pub fn record_context(name: &DisplayName) -> serde_json::Value {
    serde_json::json!({ "displayName": name, "origin": "managed" })
}

async fn resolve_recorder_display_name(
    agent_did: &str,
    surface_id: &str,
) -> Option<DisplayName> {
    crate::gateways::connection_points::get_vc_issuer()?
        .surface_display_name(agent_did, surface_id)
        .await?
        .publishable(agent_did)
        .cloned()
}

/// Resolve `entry.authority_did` for the current write, expanding the
/// `{{ surface.issuer_did }}` template against the surface-resolved issuer
/// DID. Returns `None` (with a WARN) when the template is used but no
/// resolved issuer is available — that entry is skipped fail-safe rather
/// than falling back to a literal template string, which would produce a
/// registry record with a `{{ … }}` `authority_id` (garbage).
fn resolve_authority_did(
    entry: &TrustRecorderEntry,
    resolved_issuer_did: Option<&str>,
) -> Option<String> {
    if entry.authority_did.trim() == SURFACE_ISSUER_DID_TEMPLATE {
        match resolved_issuer_did {
            Some(did) if !did.is_empty() => Some(did.to_string()),
            _ => {
                warn!(
                    trust_registry_id = %entry.trust_registry_id,
                    template = SURFACE_ISSUER_DID_TEMPLATE,
                    "Trust Recorder: `surface.issuer_did` template unresolved (surface has no issuer configured), skipping entry"
                );
                None
            }
        }
    } else {
        Some(entry.authority_did.clone())
    }
}

/// Fire-and-forget wrapper that spawns a `tokio` task to run
/// `apply_trust_recorder`. Centralises the gate every call site would
/// otherwise duplicate: `agent_did` must be `did:`-prefixed,
/// `surface.trust_recorder()` must have at least one entry, and a
/// `TrustRegistryListenerManager` must be available. The async
/// `tr_manager.store()` lookup runs inside the spawned task, so callers do
/// not need to `.await` before firing.
///
/// The spawned task also resolves `surface.issuer_id → Issuer.did` (via
/// the global `IssuerStore`) so entries authored with
/// `authority_did = "{{ surface.issuer_did }}"` write records whose
/// `authority_id` matches the surface's Issuer at record time.
///
/// Safe to fire on every eligible request: a record the registry is known to
/// hold is not sent again (see [`KnownRecords`]), and a duplicate is logged at
/// `DEBUG`. Never blocks the response.
pub fn spawn_trust_recorder(
    surface: &AgentSurface,
    agent_did: &str,
    tr_manager: Option<Arc<TrustRegistryListenerManager>>,
) {
    if let Some(recorder) = surface.trust_recorder() {
        spawn_recorder(surface, recorder, agent_did, tr_manager);
    }
}

/// [`spawn_trust_recorder`] for `recorder_cfg`, which may be the Trust Recorder of one of
/// `surface`'s Transit Points, writing the records of the DID it calls out under.
pub fn spawn_recorder(
    surface: &AgentSurface,
    recorder_cfg: &TrustRecorderConfig,
    agent_did: &str,
    tr_manager: Option<Arc<TrustRegistryListenerManager>>,
) {
    if !agent_did.starts_with("did:") {
        return;
    }
    if recorder_cfg
        .entries
        .is_empty()
    {
        return;
    }
    let Some(tr_manager) = tr_manager else {
        return;
    };
    let cfg = recorder_cfg.clone();
    let did = agent_did.to_string();
    let issuer_id = surface.issuer_id.clone();
    let surface_id = surface.surface_id.clone();
    let tenant_id = surface.tenant_id.clone();
    let started_at = chrono::Utc::now();
    tokio::spawn(async move {
        let Some(store) = tr_manager.store().await else {
            return;
        };
        let resolved_issuer_did = resolve_surface_issuer_did(issuer_id.as_deref()).await;
        let display_name = resolve_recorder_display_name(&did, &surface_id).await;
        let entries = apply_trust_recorder(
            &cfg,
            &did,
            resolved_issuer_did.as_deref(),
            tenant_id.as_deref(),
            display_name.as_ref(),
            tr_manager,
            store,
        )
        .await;
        if let Some(status_store) = global_store()
            && let Err(e) = status_store
                .record(&surface_id, &did, entries, started_at, chrono::Utc::now())
                .await
        {
            warn!(surface_id = %surface_id, error = %e, "Trust Recorder: failed to store status");
        }
    });
}

/// Look up `surface.issuer_id → Issuer.did` via the process-global
/// `IssuerStore`. Returns `None` when the issuer_id is unset, the store
/// isn't initialised, or the lookup fails — the caller decides how to
/// treat the missing value (per-entry, whether to skip or use a literal).
async fn resolve_surface_issuer_did(issuer_id: Option<&str>) -> Option<String> {
    let issuer_id = issuer_id?;
    let store = crate::gateways::connection_points::get_issuer_store()?;
    match store.get(issuer_id).await {
        Ok(Some(issuer)) => Some(issuer.did),
        Ok(None) => {
            warn!(
                issuer_id = %issuer_id,
                "Trust Recorder: surface issuer_id not found in issuer store"
            );
            None
        }
        Err(e) => {
            warn!(
                issuer_id = %issuer_id,
                error = %e,
                "Trust Recorder: issuer store lookup failed"
            );
            None
        }
    }
}

/// Expand one `TrustRecorderEntry` into the concrete TrAdmin records it
/// declares: the optional `ownedAgent` triple plus a `custom_resources`
/// fan-out (each with its own action/resource/entity_target).
///
/// `authority_did` is the value passed to every emitted record — usually
/// `entry.authority_did` verbatim, but the `{{ surface.issuer_did }}`
/// template gets expanded upstream in [`resolve_authority_did`].
///
/// `context` is attached only to records whose entity is the agent itself.
fn build_records(
    entry: &TrustRecorderEntry,
    agent_did: &str,
    authority_did: &str,
    context: Option<&serde_json::Value>,
) -> Vec<TrAdminRecordRequest> {
    let mut out = Vec::new();

    if entry.include_owned_agent {
        out.push(TrAdminRecordRequest {
            authority_id: authority_did.to_string(),
            entity_id: agent_did.to_string(),
            action: "is".to_string(),
            resource: "ownedAgent".to_string(),
            record_type: "recognition".to_string(),
            authorized: true,
            recognized: true,
            context: context.cloned(),
        });
    }
    for resource in &entry.custom_resources {
        let action = resource.action.trim();
        let res = resource.resource.trim();
        let record_type = resource.record_type.trim();
        if action.is_empty() || res.is_empty() || record_type.is_empty() {
            continue;
        }
        let (entity_id, record_context) = match resource.entity_target {
            EntityTarget::Issuer => (entry.issuer_did.clone(), None),
            EntityTarget::Agent => (agent_did.to_string(), context.cloned()),
        };
        out.push(TrAdminRecordRequest {
            authority_id: authority_did.to_string(),
            entity_id,
            action: action.to_string(),
            resource: res.to_string(),
            record_type: record_type.to_string(),
            authorized: true,
            recognized: true,
            context: record_context,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::types::CustomResource;
    use crate::identity::display_name::ManagedDisplayName;
    use crate::trust_registry_verification::recorder_status::RecorderState;

    fn base_entry() -> TrustRecorderEntry {
        TrustRecorderEntry {
            trust_registry_id: "tr-1".into(),
            issuer_did: "did:example:issuer".into(),
            authority_did: "did:example:authority".into(),
            authority_source: None,
            include_owned_agent: false,
            custom_resources: vec![],
        }
    }

    async fn issuer_store_with(
        issuers: &[crate::issuers::types::Issuer]
    ) -> (crate::issuers::FileSystemIssuerStore, tempfile::TempDir) {
        use crate::issuers::IssuerStore;
        let dir = tempfile::tempdir().unwrap();
        let store = crate::issuers::FileSystemIssuerStore::new(dir.path().to_path_buf())
            .await
            .unwrap();
        for issuer in issuers {
            store
                .create(issuer)
                .await
                .unwrap();
        }
        (store, dir)
    }

    fn named_issuer(
        did: &str,
        name: &str,
    ) -> crate::issuers::types::Issuer {
        crate::issuers::types::Issuer::new(
            format!("id-{did}"),
            name.to_string(),
            did.to_string(),
            serde_json::Value::Null,
            serde_json::Value::Null,
        )
    }

    fn summary(fields: &[(String, ReferenceFieldValue)]) -> Vec<(String, String, String, String)> {
        fields
            .iter()
            .map(|(tr, v)| (tr.clone(), format!("{:?}", v.field_type), v.id.clone(), v.name.as_str().to_string()))
            .collect()
    }

    #[tokio::test]
    async fn recorder_reference_fields_name_the_agent_authority_and_issuer_entity() {
        let issuer_did = "did:web:gw:issuers:abc";
        let (issuers, _dir) = issuer_store_with(&[named_issuer(issuer_did, "ABC Issuer")]).await;
        let mut entry = base_entry();
        entry.issuer_did = issuer_did.into();
        entry.custom_resources = vec![CustomResource {
            action: "issue".into(),
            resource: "credential".into(),
            entity_target: EntityTarget::Issuer,
            record_type: "authorization".into(),
        }];
        let targets = vec![(&entry, issuer_did.to_string(), "did:example:tr".to_string())];
        let name = DisplayName::parse("OXYGEN").unwrap();

        let fields =
            recorder_reference_fields(&targets, "did:example:agent", Some(&name), None, None, Some(&issuers)).await;

        assert_eq!(
            summary(&fields),
            vec![
                ("did:example:tr".into(), "Entity".into(), "did:example:agent".into(), "OXYGEN".into()),
                ("did:example:tr".into(), "Authority".into(), issuer_did.into(), "ABC Issuer".into()),
                ("did:example:tr".into(), "Entity".into(), issuer_did.into(), "ABC Issuer".into()),
            ]
        );
    }

    #[tokio::test]
    async fn recorder_reference_fields_skip_unknown_dids_and_unnamed_agents() {
        let (issuers, _dir) = issuer_store_with(&[]).await;
        let mut entry = base_entry();
        entry.custom_resources = vec![CustomResource {
            action: "issue".into(),
            resource: "credential".into(),
            entity_target: EntityTarget::Issuer,
            record_type: "authorization".into(),
        }];
        let targets = vec![(&entry, "did:example:authority".to_string(), "did:example:tr".to_string())];

        let fields = recorder_reference_fields(&targets, "did:example:agent", None, None, None, Some(&issuers)).await;

        assert!(fields.is_empty());
    }

    #[tokio::test]
    async fn recorder_reference_fields_skip_another_tenants_issuer() {
        let issuer_did = "did:web:gw:issuers:abc";
        let mut owned = named_issuer(issuer_did, "Tenant A Issuer");
        owned.tenant_id = Some("tenant-a".to_string());
        let (issuers, _dir) = issuer_store_with(&[owned]).await;
        let mut entry = base_entry();
        entry.issuer_did = issuer_did.into();
        entry.custom_resources = vec![CustomResource {
            action: "issue".into(),
            resource: "credential".into(),
            entity_target: EntityTarget::Issuer,
            record_type: "authorization".into(),
        }];
        let targets = vec![(&entry, issuer_did.to_string(), "did:example:tr".to_string())];
        let name = DisplayName::parse("OXYGEN").unwrap();

        let other_tenant = recorder_reference_fields(
            &targets,
            "did:example:agent",
            Some(&name),
            Some("tenant-b"),
            None,
            Some(&issuers),
        )
        .await;
        let same_tenant = recorder_reference_fields(
            &targets,
            "did:example:agent",
            Some(&name),
            Some("tenant-a"),
            None,
            Some(&issuers),
        )
        .await;

        assert_eq!(
            summary(&other_tenant),
            vec![("did:example:tr".into(), "Entity".into(), "did:example:agent".into(), "OXYGEN".into())]
        );
        assert_eq!(
            summary(&same_tenant),
            vec![
                ("did:example:tr".into(), "Entity".into(), "did:example:agent".into(), "OXYGEN".into()),
                ("did:example:tr".into(), "Authority".into(), issuer_did.into(), "Tenant A Issuer".into()),
                ("did:example:tr".into(), "Entity".into(), issuer_did.into(), "Tenant A Issuer".into()),
            ]
        );
    }

    #[tokio::test]
    async fn recorder_reference_fields_publish_once_per_registry() {
        let issuer_did = "did:web:gw:issuers:abc";
        let (issuers, _dir) = issuer_store_with(&[named_issuer(issuer_did, "ABC Issuer")]).await;
        let entry = base_entry();
        let targets = vec![
            (&entry, issuer_did.to_string(), "did:example:tr-1".to_string()),
            (&entry, issuer_did.to_string(), "did:example:tr-1".to_string()),
            (&entry, issuer_did.to_string(), "did:example:tr-2".to_string()),
        ];

        let fields = recorder_reference_fields(&targets, "did:example:agent", None, None, None, Some(&issuers)).await;

        assert_eq!(
            summary(&fields),
            vec![
                ("did:example:tr-1".into(), "Authority".into(), issuer_did.into(), "ABC Issuer".into()),
                ("did:example:tr-2".into(), "Authority".into(), issuer_did.into(), "ABC Issuer".into()),
            ]
        );
    }

    #[test]
    fn empty_entry_yields_no_records() {
        let e = base_entry();
        assert!(build_records(&e, "did:example:agent", &e.authority_did, None).is_empty());
    }

    #[test]
    fn owned_agent_uses_authority_did_and_agent_entity() {
        let mut e = base_entry();
        e.include_owned_agent = true;
        let recs = build_records(&e, "did:example:agent", &e.authority_did, None);
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.resource, "ownedAgent");
        assert_eq!(r.action, "is");
        assert_eq!(r.entity_id, "did:example:agent");
        assert_eq!(r.authority_id, "did:example:authority");
        assert_ne!(r.authority_id, r.entity_id);
    }

    #[test]
    fn custom_resources_respect_entity_target_and_skip_blanks() {
        let mut e = base_entry();
        e.custom_resources = vec![
            CustomResource {
                action: "is".into(),
                resource: "paymentAgent".into(),
                entity_target: EntityTarget::Agent,
                record_type: "recognition".into(),
            },
            CustomResource {
                action: "register".into(),
                resource: "agents".into(),
                entity_target: EntityTarget::Issuer,
                record_type: "authorization".into(),
            },
            CustomResource {
                action: "  ".into(),
                resource: "blank".into(),
                entity_target: EntityTarget::Agent,
                record_type: "recognition".into(),
            },
            CustomResource {
                action: "is".into(),
                resource: "  ".into(),
                entity_target: EntityTarget::Agent,
                record_type: "recognition".into(),
            },
            CustomResource {
                action: "is".into(),
                resource: "logs".into(),
                entity_target: EntityTarget::Agent,
                record_type: "  ".into(),
            },
        ];
        let recs = build_records(&e, "did:example:agent", &e.authority_did, None);
        assert_eq!(recs.len(), 2);

        assert_eq!(recs[0].action, "is");
        assert_eq!(recs[0].resource, "paymentAgent");
        assert_eq!(recs[0].entity_id, "did:example:agent");
        assert_eq!(recs[0].authority_id, "did:example:authority");
        assert_eq!(recs[0].record_type, "recognition");

        assert_eq!(recs[1].action, "register");
        assert_eq!(recs[1].resource, "agents");
        assert_eq!(recs[1].entity_id, "did:example:issuer");
        assert_eq!(recs[1].authority_id, "did:example:authority");
        assert_eq!(recs[1].record_type, "authorization");
    }

    #[test]
    fn resolve_authority_did_returns_literal_verbatim() {
        let e = base_entry();
        let resolved = resolve_authority_did(&e, Some("did:example:issuer-runtime"));
        assert_eq!(resolved.as_deref(), Some("did:example:authority"));
    }

    #[test]
    fn resolve_authority_did_expands_surface_issuer_template() {
        let mut e = base_entry();
        e.authority_did = SURFACE_ISSUER_DID_TEMPLATE.to_string();
        let resolved = resolve_authority_did(&e, Some("did:example:issuer-runtime"));
        assert_eq!(resolved.as_deref(), Some("did:example:issuer-runtime"));
    }

    #[test]
    fn resolve_authority_did_skips_entry_when_template_unresolved() {
        let mut e = base_entry();
        e.authority_did = SURFACE_ISSUER_DID_TEMPLATE.to_string();
        // No resolved issuer available (surface has no issuer_id or lookup failed).
        assert!(resolve_authority_did(&e, None).is_none());
        // Empty string is treated the same as None — never emit a record
        // with an empty `authority_id`.
        assert!(resolve_authority_did(&e, Some("")).is_none());
    }

    #[test]
    fn build_records_uses_template_expanded_authority_end_to_end() {
        let mut e = base_entry();
        e.authority_did = SURFACE_ISSUER_DID_TEMPLATE.to_string();
        e.include_owned_agent = true;
        e.custom_resources = vec![CustomResource {
            action: "sign".into(),
            resource: "invoice".into(),
            entity_target: EntityTarget::Agent,
            record_type: "authorization".into(),
        }];
        let resolved = resolve_authority_did(&e, Some("did:example:issuer-runtime")).unwrap();
        let recs = build_records(&e, "did:example:agent", &resolved, None);
        assert_eq!(recs.len(), 2);
        // Both emitted records now carry the resolved DID as authority_id,
        // matching what a downstream Trust Check `authority = verified issuer`
        // query will look for.
        assert_eq!(recs[0].authority_id, "did:example:issuer-runtime");
        assert_eq!(recs[1].authority_id, "did:example:issuer-runtime");
    }

    fn oxygen() -> DisplayName {
        DisplayName::parse("OXYGEN").unwrap()
    }

    #[test]
    fn record_context_has_exact_shape() {
        assert_eq!(record_context(&oxygen()), serde_json::json!({"displayName": "OXYGEN", "origin": "managed"}));
        assert_eq!(
            serde_json::to_string(&record_context(&oxygen())).unwrap(),
            r#"{"displayName":"OXYGEN","origin":"managed"}"#
        );
    }

    #[test]
    fn context_is_attached_only_to_agent_entity_records() {
        let mut e = base_entry();
        e.include_owned_agent = true;
        e.custom_resources = vec![
            CustomResource {
                action: "is".into(),
                resource: "paymentAgent".into(),
                entity_target: EntityTarget::Agent,
                record_type: "recognition".into(),
            },
            CustomResource {
                action: "register".into(),
                resource: "agents".into(),
                entity_target: EntityTarget::Issuer,
                record_type: "authorization".into(),
            },
        ];
        let context = record_context(&oxygen());

        let recs = build_records(&e, "did:example:agent", &e.authority_did, Some(&context));

        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].context.as_ref(), Some(&context));
        assert_eq!(recs[1].context.as_ref(), Some(&context));
        assert_eq!(recs[2].entity_id, "did:example:issuer");
        assert_eq!(recs[2].context, None);
    }

    #[test]
    fn shared_managed_did_yields_records_without_context() {
        let mut e = base_entry();
        e.include_owned_agent = true;
        let shared = ManagedDisplayName::Shared {
            surface_ids: vec!["s1".into(), "s2".into()],
        };
        let context = shared
            .publishable("did:example:agent")
            .map(record_context);

        let recs = build_records(&e, "did:example:agent", &e.authority_did, context.as_ref());

        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].context, None);
    }

    struct ScriptedWriter {
        outcomes: std::sync::Mutex<std::collections::VecDeque<RecordOutcome>>,
        calls: std::sync::Mutex<Vec<(String, String, String)>>,
        generation: std::sync::Mutex<Option<u64>>,
        connects_on_write: std::sync::Mutex<Option<Option<u64>>>,
    }

    impl ScriptedWriter {
        fn new(outcomes: Vec<RecordOutcome>) -> Self {
            Self {
                outcomes: std::sync::Mutex::new(outcomes.into()),
                calls: std::sync::Mutex::new(Vec::new()),
                generation: std::sync::Mutex::new(Some(1)),
                connects_on_write: std::sync::Mutex::new(None),
            }
        }

        fn connect_during_next_write(
            &self,
            generation: Option<u64>,
        ) {
            *self
                .connects_on_write
                .lock()
                .unwrap() = Some(generation);
        }

        fn connect_as(
            &self,
            generation: Option<u64>,
        ) {
            *self
                .generation
                .lock()
                .unwrap() = generation;
        }

        fn calls(&self) -> Vec<(String, String, String)> {
            self.calls
                .lock()
                .unwrap()
                .clone()
        }
    }

    #[async_trait]
    impl RecordWriter for ScriptedWriter {
        async fn write_record(
            &self,
            trust_registry_id: &str,
            record: &TrAdminRecordRequest,
        ) -> RecordOutcome {
            self.calls
                .lock()
                .unwrap()
                .push((trust_registry_id.to_string(), record.action.clone(), record.resource.clone()));
            if let Some(generation) = self
                .connects_on_write
                .lock()
                .unwrap()
                .take()
            {
                self.connect_as(generation);
            }
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(RecordOutcome::Created)
        }

        async fn connection_generation(
            &self,
            _trust_registry_id: &str,
        ) -> Option<u64> {
            *self
                .generation
                .lock()
                .unwrap()
        }
    }

    fn nothing_known() -> KnownRecords {
        KnownRecords::new(DEFAULT_RECORD_RECHECK_INTERVAL)
    }

    fn entry_writing(
        registry: &str,
        resources: &[&str],
    ) -> TrustRecorderEntry {
        let mut entry = base_entry();
        entry.trust_registry_id = registry.into();
        entry.custom_resources = resources
            .iter()
            .map(|resource| CustomResource {
                action: "is".into(),
                resource: (*resource).into(),
                entity_target: EntityTarget::Agent,
                record_type: "recognition".into(),
            })
            .collect();
        entry
    }

    fn ready(entry: &TrustRecorderEntry) -> Resolution<'_> {
        Resolution::Ready(ReadyEntry {
            entry,
            authority_did: "did:example:authority".into(),
            tr_did: format!("did:example:{}", entry.trust_registry_id),
        })
    }

    fn failure(
        reason: RecorderReason,
        detail: &str,
    ) -> RecordOutcome {
        RecordOutcome::Failed { reason, detail: detail.into() }
    }

    #[tokio::test]
    async fn created_records_make_a_recorded_entry_and_go_to_the_entrys_registry() {
        let entry = entry_writing("tr-1", &["a", "b"]);
        let writer = ScriptedWriter::new(vec![RecordOutcome::Created, RecordOutcome::Created]);

        let statuses = write_entries(&writer, &nothing_known(), &[ready(&entry)], "did:example:agent", None).await;

        assert_eq!(statuses, vec![EntryStatus::from_counts("tr-1", 2, 0, 0, None)]);
        assert_eq!(
            writer.calls(),
            vec![("tr-1".into(), "is".into(), "a".into()), ("tr-1".into(), "is".into(), "b".into()),]
        );
    }

    #[tokio::test]
    async fn duplicate_records_still_count_as_recorded() {
        let entry = entry_writing("tr-1", &["a"]);
        let writer = ScriptedWriter::new(vec![RecordOutcome::AlreadyExisted]);

        let statuses = write_entries(&writer, &nothing_known(), &[ready(&entry)], "did:example:agent", None).await;

        assert_eq!(statuses, vec![EntryStatus::from_counts("tr-1", 0, 1, 0, None)]);
        assert_eq!(statuses[0].state, RecorderState::Recorded);
    }

    #[tokio::test]
    async fn one_failed_record_among_written_ones_makes_the_entry_partial() {
        let entry = entry_writing("tr-1", &["a", "b", "c"]);
        let writer = ScriptedWriter::new(vec![
            RecordOutcome::Created,
            failure(RecorderReason::NoResponse, "Timeout: no reply"),
            RecordOutcome::AlreadyExisted,
        ]);

        let statuses = write_entries(&writer, &nothing_known(), &[ready(&entry)], "did:example:agent", None).await;

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, RecorderState::Partial);
        assert_eq!(statuses[0].reason, Some(RecorderReason::NoResponse));
        assert_eq!((statuses[0].created, statuses[0].already_existed, statuses[0].failed), (1, 1, 1));
        assert_eq!(writer.calls().len(), 3, "a failure must not stop the remaining records");
    }

    #[tokio::test]
    async fn every_record_failing_makes_a_failed_entry_with_the_first_failure_reason() {
        let entry = entry_writing("tr-1", &["a", "b"]);
        let writer = ScriptedWriter::new(vec![
            failure(RecorderReason::Rejected, "Problem report [e.p.x]: no"),
            failure(RecorderReason::NoResponse, "Timeout"),
        ]);

        let statuses = write_entries(&writer, &nothing_known(), &[ready(&entry)], "did:example:agent", None).await;

        assert_eq!(statuses[0].state, RecorderState::Failed);
        assert_eq!(statuses[0].reason, Some(RecorderReason::Rejected));
        assert_eq!(statuses[0].failed, 2);
    }

    #[tokio::test]
    async fn registry_error_text_never_reaches_the_status() {
        let entry = entry_writing("tr-1", &["a"]);
        let writer = ScriptedWriter::new(vec![failure(RecorderReason::Error, "internal host db.corp:5432 refused")]);

        let statuses = write_entries(&writer, &nothing_known(), &[ready(&entry)], "did:example:agent", None).await;

        let json = serde_json::to_string(&statuses).unwrap();
        assert!(!json.contains("db.corp"), "status leaked registry error text: {json}");
    }

    #[tokio::test]
    async fn skipped_entries_keep_their_place_and_entries_without_records_are_left_out() {
        let writes = entry_writing("tr-b", &["a"]);
        let declares_nothing = entry_writing("tr-d", &[]);
        let resolutions = vec![
            Resolution::Skipped(EntryStatus::skipped("tr-a", RecorderReason::NoSurfaceIssuer)),
            ready(&writes),
            Resolution::Skipped(EntryStatus::skipped("tr-c", RecorderReason::RegistryNotConnected)),
            ready(&declares_nothing),
        ];
        let writer = ScriptedWriter::new(vec![]);

        let statuses = write_entries(&writer, &nothing_known(), &resolutions, "did:example:agent", None).await;

        let order: Vec<(&str, RecorderState)> = statuses
            .iter()
            .map(|s| (s.trust_registry_id.as_str(), s.state))
            .collect();
        assert_eq!(
            order,
            vec![("tr-a", RecorderState::Skipped), ("tr-b", RecorderState::Recorded), ("tr-c", RecorderState::Skipped),]
        );
        assert_eq!(writer.calls().len(), 1);
    }

    fn owned_agent_entry(registry: &str) -> TrustRecorderEntry {
        let mut entry = base_entry();
        entry.trust_registry_id = registry.into();
        entry.include_owned_agent = true;
        entry
    }

    async fn reply(
        writer: &ScriptedWriter,
        known: &KnownRecords,
        entry: &TrustRecorderEntry,
    ) -> Vec<EntryStatus> {
        write_entries(writer, known, &[ready(entry)], "did:example:agent", None).await
    }

    #[tokio::test]
    async fn repeated_replies_do_not_send_a_record_the_registry_already_holds() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![RecordOutcome::Created]);
        let known = nothing_known();
        reply(&writer, &known, &entry).await;

        let mut statuses = Vec::new();
        for _ in 0..10 {
            statuses = reply(&writer, &known, &entry).await;
        }

        assert_eq!(writer.calls(), vec![("tr-1".into(), "is".into(), "ownedAgent".into())]);
        assert_eq!(statuses, vec![EntryStatus::from_counts("tr-1", 0, 1, 0, None)]);
        assert_eq!(statuses[0].state, RecorderState::Recorded);
    }

    #[tokio::test]
    async fn a_record_the_registry_says_already_exists_is_not_sent_again() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![RecordOutcome::AlreadyExisted]);
        let known = nothing_known();

        reply(&writer, &known, &entry).await;
        let statuses = reply(&writer, &known, &entry).await;

        assert_eq!(writer.calls().len(), 1);
        assert_eq!(statuses, vec![EntryStatus::from_counts("tr-1", 0, 1, 0, None)]);
    }

    #[tokio::test]
    async fn a_record_that_failed_is_sent_again_on_the_next_reply() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![failure(RecorderReason::NoResponse, "Timeout")]);
        let known = nothing_known();

        let first = reply(&writer, &known, &entry).await;
        let second = reply(&writer, &known, &entry).await;
        let third = reply(&writer, &known, &entry).await;

        assert_eq!(writer.calls().len(), 2);
        assert_eq!(first[0].state, RecorderState::Failed);
        assert_eq!(second, vec![EntryStatus::from_counts("tr-1", 1, 0, 0, None)]);
        assert_eq!(third, vec![EntryStatus::from_counts("tr-1", 0, 1, 0, None)]);
    }

    #[tokio::test]
    async fn a_reconnected_registry_is_sent_its_records_once_more() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![RecordOutcome::Created, RecordOutcome::AlreadyExisted]);
        let known = nothing_known();
        reply(&writer, &known, &entry).await;

        writer.connect_as(Some(2));
        reply(&writer, &known, &entry).await;
        reply(&writer, &known, &entry).await;

        assert_eq!(writer.calls().len(), 2);
    }

    #[tokio::test]
    async fn a_record_is_sent_on_every_reply_while_its_registry_has_no_connection() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![]);
        writer.connect_as(None);
        let known = nothing_known();

        reply(&writer, &known, &entry).await;
        reply(&writer, &known, &entry).await;

        assert_eq!(writer.calls().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_known_record_is_sent_again_once_the_recheck_interval_has_passed() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![]);
        let known = KnownRecords::new(Duration::from_secs(60));
        reply(&writer, &known, &entry).await;

        tokio::time::advance(Duration::from_secs(59)).await;
        reply(&writer, &known, &entry).await;
        assert_eq!(writer.calls().len(), 1, "still within the interval");

        tokio::time::advance(Duration::from_secs(1)).await;
        reply(&writer, &known, &entry).await;
        assert_eq!(writer.calls().len(), 2, "the interval has passed");

        reply(&writer, &known, &entry).await;
        assert_eq!(writer.calls().len(), 2, "the record sent again is known again");
    }

    #[tokio::test]
    async fn a_zero_recheck_interval_sends_every_record_on_every_reply() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![]);
        let known = KnownRecords::new(Duration::ZERO);

        for _ in 0..3 {
            reply(&writer, &known, &entry).await;
        }

        assert_eq!(writer.calls().len(), 3);
    }

    #[tokio::test]
    async fn a_record_is_known_only_for_its_own_registry_agent_and_fields() {
        let writer = ScriptedWriter::new(vec![]);
        let known = nothing_known();
        reply(&writer, &known, &owned_agent_entry("tr-1")).await;

        reply(&writer, &known, &owned_agent_entry("tr-1")).await;
        reply(&writer, &known, &owned_agent_entry("tr-2")).await;
        write_entries(&writer, &known, &[ready(&owned_agent_entry("tr-1"))], "did:example:other-agent", None).await;
        reply(&writer, &known, &entry_writing("tr-1", &["paymentAgent"])).await;

        assert_eq!(
            writer.calls(),
            vec![
                ("tr-1".into(), "is".into(), "ownedAgent".into()),
                ("tr-2".into(), "is".into(), "ownedAgent".into()),
                ("tr-1".into(), "is".into(), "ownedAgent".into()),
                ("tr-1".into(), "is".into(), "paymentAgent".into()),
            ]
        );
    }

    fn key_for_agent(agent: usize) -> RecordKey {
        let entry = owned_agent_entry("tr-1");
        let records = build_records(&entry, &format!("did:example:agent-{agent}"), "did:example:authority", None);
        RecordKey::new("tr-1", &records[0])
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_memory_forgets_expired_records_before_any_other() {
        let known = KnownRecords::new(Duration::from_secs(60));
        known.remember(key_for_agent(0), Some(1));
        tokio::time::advance(Duration::from_secs(61)).await;
        for agent in 1..KNOWN_RECORDS_CAP {
            known.remember(key_for_agent(agent), Some(1));
        }
        known.remember(key_for_agent(1), Some(1));
        assert_eq!(known.held.len(), KNOWN_RECORDS_CAP, "learning a known record again forgets nothing");

        known.remember(key_for_agent(KNOWN_RECORDS_CAP), Some(1));

        assert_eq!(known.held.len(), KNOWN_RECORDS_CAP);
        assert!(
            !known
                .held
                .contains_key(&key_for_agent(0)),
            "the expired record is forgotten"
        );
        assert!(known.holds(&key_for_agent(1), Some(1)));
        assert!(known.holds(&key_for_agent(KNOWN_RECORDS_CAP), Some(1)));
    }

    #[tokio::test]
    async fn a_full_memory_of_fresh_records_starts_over() {
        let known = nothing_known();
        for agent in 0..KNOWN_RECORDS_CAP {
            known.remember(key_for_agent(agent), Some(1));
        }

        known.remember(key_for_agent(KNOWN_RECORDS_CAP), Some(1));

        assert_eq!(known.held.len(), 1);
        assert!(known.holds(&key_for_agent(KNOWN_RECORDS_CAP), Some(1)));
    }

    #[test]
    fn record_keys_tell_every_field_and_the_registry_apart() {
        let record = TrAdminRecordRequest {
            authority_id: "did:example:authority".into(),
            entity_id: "did:example:agent".into(),
            action: "is".into(),
            resource: "ownedAgent".into(),
            record_type: "recognition".into(),
            authorized: true,
            recognized: true,
            context: None,
        };
        let key = RecordKey::new("tr-1", &record);
        let mut with_context = record.clone();
        with_context.context = Some(serde_json::json!({"displayName": "OXYGEN"}));
        assert_eq!(RecordKey::new("tr-1", &with_context), key, "context does not tell records apart");

        let mut others = vec![RecordKey::new("tr-2", &record)];
        let changes: [fn(&mut TrAdminRecordRequest); 5] = [
            |r: &mut TrAdminRecordRequest| r.authority_id.push('x'),
            |r: &mut TrAdminRecordRequest| r.entity_id.push('x'),
            |r: &mut TrAdminRecordRequest| r.action.push('x'),
            |r: &mut TrAdminRecordRequest| r.resource.push('x'),
            |r: &mut TrAdminRecordRequest| r.record_type.push('x'),
        ];
        for change in changes {
            let mut changed = record.clone();
            change(&mut changed);
            others.push(RecordKey::new("tr-1", &changed));
        }
        let mut shifted = record.clone();
        shifted.action = "isowned".into();
        shifted.resource = "Agent".into();
        others.push(RecordKey::new("tr-1", &shifted));

        for other in &others {
            assert_ne!(*other, key);
        }
    }

    #[derive(Default)]
    struct HeldWriter {
        calls: std::sync::atomic::AtomicUsize,
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl RecordWriter for HeldWriter {
        async fn write_record(
            &self,
            _trust_registry_id: &str,
            _record: &TrAdminRecordRequest,
        ) -> RecordOutcome {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.started.notify_one();
            self.release.notified().await;
            RecordOutcome::Created
        }

        async fn connection_generation(
            &self,
            _trust_registry_id: &str,
        ) -> Option<u64> {
            Some(1)
        }
    }

    async fn within_a_second<F: std::future::Future>(reply: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(1), reply)
            .await
            .expect("the reply does not wait for a write")
    }

    #[tokio::test]
    async fn a_reply_does_not_send_a_record_another_reply_is_sending() {
        let entry = owned_agent_entry("tr-1");
        let resolutions = [ready(&entry)];
        let writer = HeldWriter::default();
        let known = nothing_known();

        let (first, second) = within_a_second(async {
            tokio::join!(write_entries(&writer, &known, &resolutions, "did:example:agent", None), async {
                writer
                    .started
                    .notified()
                    .await;
                let second = write_entries(&writer, &known, &resolutions, "did:example:agent", None).await;
                writer.release.notify_one();
                second
            })
        })
        .await;
        let third = within_a_second(write_entries(&writer, &known, &resolutions, "did:example:agent", None)).await;

        assert_eq!(
            writer
                .calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(first, vec![EntryStatus::from_counts("tr-1", 1, 0, 0, None)]);
        assert_eq!(second, vec![EntryStatus::from_counts("tr-1", 0, 1, 0, None)]);
        assert_eq!(third, second);
    }

    #[tokio::test]
    async fn a_reply_cancelled_while_sending_lets_the_next_reply_send() {
        let entry = owned_agent_entry("tr-1");
        let resolutions = [ready(&entry)];
        let held = HeldWriter::default();
        let known = nothing_known();
        let mut cancelled = Box::pin(write_entries(&held, &known, &resolutions, "did:example:agent", None));
        tokio::select! {
            _ = &mut cancelled => panic!("the write is held"),
            _ = held.started.notified() => {}
        }
        drop(cancelled);

        let writer = ScriptedWriter::new(vec![]);
        let statuses = reply(&writer, &known, &entry).await;

        assert_eq!(writer.calls().len(), 1);
        assert_eq!(statuses, vec![EntryStatus::from_counts("tr-1", 1, 0, 0, None)]);
    }

    #[tokio::test]
    async fn a_record_sent_over_a_new_connection_is_known_on_that_connection() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![]);
        writer.connect_as(None);
        writer.connect_during_next_write(Some(7));
        let known = nothing_known();

        reply(&writer, &known, &entry).await;
        reply(&writer, &known, &entry).await;

        assert_eq!(writer.calls().len(), 1);
    }

    #[tokio::test]
    async fn a_registry_reconnected_during_a_write_is_sent_the_record_again() {
        let entry = owned_agent_entry("tr-1");
        let writer = ScriptedWriter::new(vec![RecordOutcome::Created, RecordOutcome::AlreadyExisted]);
        writer.connect_during_next_write(Some(2));
        let known = nothing_known();

        reply(&writer, &known, &entry).await;
        reply(&writer, &known, &entry).await;
        reply(&writer, &known, &entry).await;

        assert_eq!(writer.calls().len(), 2, "sent once over each connection");
    }

    #[test]
    fn write_errors_are_classified_into_outcomes() {
        use crate::trust_registries::communication::TR_CONFLICT_CODE;
        let failed_with = |error: TrustRegistryError| match classify_write_error(&error) {
            RecordOutcome::Failed { reason, .. } => reason,
            other => panic!("expected a failure, got {other:?}"),
        };

        assert_eq!(
            classify_write_error(&TrustRegistryError::ProblemReport(TR_CONFLICT_CODE.into(), "x".into())),
            RecordOutcome::AlreadyExisted
        );
        assert_eq!(
            classify_write_error(&TrustRegistryError::ProblemReport(
                "registry/record/put:alreadyExists".into(),
                "x".into()
            )),
            RecordOutcome::AlreadyExisted,
            "a registry reached by admin DID answers a duplicate this way"
        );
        assert_eq!(
            classify_write_error(&TrustRegistryError::ProblemReport(
                "e.p.msg.other".into(),
                "Record already exists: k".into()
            )),
            RecordOutcome::AlreadyExisted
        );
        assert_eq!(
            failed_with(TrustRegistryError::ConnectionError("account already exists".into())),
            RecorderReason::Error,
            "only a registry's own refusal says a record already exists"
        );
        assert_eq!(failed_with(TrustRegistryError::Timeout("t".into())), RecorderReason::NoResponse);
        assert_eq!(
            failed_with(TrustRegistryError::ProblemReport("e.p.me.unauthorized".into(), "no".into())),
            RecorderReason::Rejected
        );
        for error in [
            TrustRegistryError::SendError("s".into()),
            TrustRegistryError::NoConnection("n".into()),
            TrustRegistryError::ConnectionError("c".into()),
            TrustRegistryError::StaleConnection("s".into()),
            TrustRegistryError::ParseError("p".into()),
            TrustRegistryError::NotFound("f".into()),
        ] {
            assert_eq!(failed_with(error), RecorderReason::Error);
        }
    }

    #[test]
    fn a_failure_outcome_keeps_the_registry_text_for_the_operator_log() {
        match classify_write_error(&TrustRegistryError::Timeout("No response within 10s".into())) {
            RecordOutcome::Failed { detail, .. } => assert!(detail.contains("No response within 10s")),
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    async fn store_with(
        registries: &[(&str, Option<&str>)]
    ) -> (crate::trust_registries::FileSystemTrustRegistryStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::trust_registries::FileSystemTrustRegistryStore::new(dir.path().to_path_buf())
            .await
            .unwrap();
        for (id, main_did) in registries {
            let mut registry = crate::trust_registries::types::TrustRegistry::new(
                format!("registry {id}"),
                String::new(),
                "https://example.com/oob".into(),
                crate::trust_registries::did_manager::DidMethod::default(),
            );
            registry.id = (*id).into();
            registry.main_did = main_did.map(str::to_string);
            store
                .create(&registry)
                .await
                .unwrap();
        }
        (store, dir)
    }

    #[tokio::test]
    async fn entries_are_resolved_or_skipped_with_the_reason_in_configuration_order() {
        let (store, _dir) = store_with(&[("tr-connected", Some("did:example:tr")), ("tr-pending", None)]).await;
        let mut cfg = TrustRecorderConfig::default();
        let mut templated = entry_writing("tr-connected", &["a"]);
        templated.authority_did = SURFACE_ISSUER_DID_TEMPLATE.into();
        cfg.entries = vec![
            entry_writing("tr-connected", &["a"]),
            entry_writing("tr-pending", &["a"]),
            entry_writing("tr-missing", &["a"]),
            templated,
        ];

        let resolutions = resolve_entries(&cfg, None, None, &store, None).await;

        let summary: Vec<String> = resolutions
            .iter()
            .map(|r| match r {
                Resolution::Ready(ready) => format!("ready {} -> {}", ready.entry.trust_registry_id, ready.tr_did),
                Resolution::Skipped(status) => format!("skipped {} {:?}", status.trust_registry_id, status.reason),
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                "ready tr-connected -> did:example:tr".to_string(),
                "skipped tr-pending Some(RegistryNotConnected)".to_string(),
                "skipped tr-missing Some(RegistryNotFound)".to_string(),
                "skipped tr-connected Some(NoSurfaceIssuer)".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn an_entry_naming_another_tenants_registry_is_skipped() {
        let (store, _dir) = store_with(&[("tr-shared", Some("did:example:shared"))]).await;
        for (id, tenant) in [("tr-own", "tenant-a"), ("tr-other", "tenant-b")] {
            let mut registry = crate::trust_registries::types::TrustRegistry::new(
                format!("registry {id}"),
                String::new(),
                "https://example.com/oob".into(),
                crate::trust_registries::did_manager::DidMethod::default(),
            );
            registry.id = id.into();
            registry.main_did = Some(format!("did:example:{id}"));
            registry.tenant_id = Some(tenant.into());
            store
                .create(&registry)
                .await
                .unwrap();
        }
        let cfg = TrustRecorderConfig {
            entries: vec![
                entry_writing("tr-own", &["a"]),
                entry_writing("tr-shared", &["a"]),
                entry_writing("tr-other", &["a"]),
            ],
        };

        let resolutions = resolve_entries(&cfg, None, Some("tenant-a"), &store, None).await;

        let summary: Vec<String> = resolutions
            .iter()
            .map(|r| match r {
                Resolution::Ready(ready) => format!("ready {}", ready.entry.trust_registry_id),
                Resolution::Skipped(status) => format!("skipped {} {:?}", status.trust_registry_id, status.reason),
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                "ready tr-own".to_string(),
                "ready tr-shared".to_string(),
                "skipped tr-other Some(RegistryNotFound)".to_string(),
            ]
        );
        assert_eq!(
            recorder_registry_dids(&cfg, Some("tenant-a"), &store).await,
            BTreeSet::from(["did:example:tr-own".to_string(), "did:example:shared".to_string()]),
            "names are published to the same registries"
        );
    }

    #[tokio::test]
    async fn an_entry_whose_authority_is_gone_is_skipped_before_its_registry_is_looked_up() {
        use crate::authorities::AuthorityStore;
        use crate::trust_registry_verification::authority_source::AuthoritySource;

        let (store, _dir) = store_with(&[("tr-connected", Some("did:example:tr"))]).await;
        let authorities_dir = tempfile::TempDir::new().unwrap();
        let authorities = crate::authorities::FileSystemAuthorityStore::new(
            authorities_dir
                .path()
                .to_path_buf(),
        )
        .await
        .unwrap();
        authorities
            .create(&crate::authorities::types::Authority::new(
                "authority-1".into(),
                "Present".into(),
                "did:example:present".into(),
                None,
                None,
            ))
            .await
            .unwrap();
        let linked = |trust_registry_id: &str, did: &str| {
            let mut entry = entry_writing(trust_registry_id, &["a"]);
            entry.authority_did = did.into();
            entry.authority_source = Some(AuthoritySource::Authority);
            entry
        };
        let cfg = TrustRecorderConfig {
            entries: vec![
                linked("tr-connected", "did:example:present"),
                linked("tr-missing", "did:example:gone"),
                entry_writing("tr-connected", &["a"]),
            ],
        };

        let resolutions = resolve_entries(&cfg, None, None, &store, Some(&authorities)).await;

        let summary: Vec<String> = resolutions
            .iter()
            .map(|r| match r {
                Resolution::Ready(ready) => {
                    format!("ready {} as {}", ready.entry.trust_registry_id, ready.authority_did)
                }
                Resolution::Skipped(status) => format!("skipped {} {:?}", status.trust_registry_id, status.reason),
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                "ready tr-connected as did:example:present".to_string(),
                "skipped tr-missing Some(AuthorityNotFound)".to_string(),
                "ready tr-connected as did:example:authority".to_string(),
            ],
            "a missing Authority is reported over the missing registry of the same entry"
        );
    }

    #[tokio::test]
    async fn the_template_authority_resolves_when_the_surface_has_an_issuer() {
        let (store, _dir) = store_with(&[("tr-1", Some("did:example:tr"))]).await;
        let mut entry = entry_writing("tr-1", &["a"]);
        entry.authority_did = SURFACE_ISSUER_DID_TEMPLATE.into();
        let cfg = TrustRecorderConfig { entries: vec![entry] };

        let resolutions = resolve_entries(&cfg, Some("did:example:issuer-runtime"), None, &store, None).await;

        match &resolutions[0] {
            Resolution::Ready(ready) => assert_eq!(ready.authority_did, "did:example:issuer-runtime"),
            Resolution::Skipped(status) => panic!("unexpected skip: {status:?}"),
        }
    }

    #[tokio::test]
    async fn repeated_runs_store_the_status_only_when_the_outcome_changes() {
        use crate::trust_registry_verification::recorder_status::TrustRecorderStatusStore;
        let entry = entry_writing("tr-1", &["a"]);
        let status_store = TrustRecorderStatusStore::in_memory();
        let now = chrono::Utc::now();
        let run = |outcome: RecordOutcome, at: chrono::DateTime<chrono::Utc>| {
            let entry = &entry;
            let status_store = &status_store;
            async move {
                let writer = ScriptedWriter::new(vec![outcome]);
                let statuses =
                    write_entries(&writer, &nothing_known(), &[ready(entry)], "did:example:agent", None).await;
                status_store
                    .record("surface-1", "did:example:agent", statuses, at, at)
                    .await
                    .unwrap()
            }
        };

        assert!(run(RecordOutcome::Created, now).await);
        assert!(run(RecordOutcome::AlreadyExisted, now + chrono::Duration::seconds(1)).await);
        assert!(!run(RecordOutcome::AlreadyExisted, now + chrono::Duration::seconds(2)).await);
        assert!(run(failure(RecorderReason::NoResponse, "Timeout"), now + chrono::Duration::seconds(3)).await);

        let status = status_store
            .status_for("surface-1", "did:example:agent")
            .await
            .unwrap();
        assert_eq!(status.state, RecorderState::Failed);
        assert_eq!(status.reason, Some(RecorderReason::NoResponse));
    }
}
