use super::did_manager::DidMethod;
use super::transport::{RegistrySetup, RegistryTransportKind};
use crate::storage::filesystem::StorableEntity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Represents the status of a trust registry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TrustRegistryStatus {
    #[default]
    Active,
    Disabled,
}

/// Represents the connection status of a trust registry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TrustRegistryConnectionStatus {
    /// Connection is being established via OOB handshake
    #[default]
    Connecting,
    /// Waiting for the registry's operator: to approve the connection
    /// point's setup message, or to list the gateway's DID as an admin DID
    #[serde(rename = "awaiting_approval")]
    AwaitingApproval,
    /// Connection established and ready for communication
    Connected,
    /// Connection was previously established but is now disconnected
    Disconnected,
    /// Connection attempt failed
    Failed,
}

/// Why the mediator between the gateway and a trust registry limited or could
/// not deliver that connection's traffic: the `reason` label of
/// `agent_gateway_trust_registry_mediator_limited_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediatorLimit {
    /// The recipient's queue or the mediator's forwarding queue is full.
    QueueFull,
    /// Another of the mediator's limits, such as its rate limit.
    RateLimited,
    /// The mediator dropped a message after its forwarding retries.
    ForwardAbandoned,
    /// The mediator's storage is full.
    StorageFull,
    /// The mediator could not resolve a DID, such as a forward's next hop.
    DidResolve,
    /// A Trust Tasks refusal marked retryable.
    Retryable,
    /// A query could not be handed to the mediator before its deadline.
    ForwardTimeout,
}

impl MediatorLimit {
    pub const ALL: [Self; 7] = [
        Self::QueueFull,
        Self::RateLimited,
        Self::ForwardAbandoned,
        Self::StorageFull,
        Self::DidResolve,
        Self::Retryable,
        Self::ForwardTimeout,
    ];

    /// The metric's `reason` label.
    pub fn label(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::RateLimited => "rate_limited",
            Self::ForwardAbandoned => "forward_abandoned",
            Self::StorageFull => "storage_full",
            Self::DidResolve => "did_resolve",
            Self::Retryable => "retryable",
            Self::ForwardTimeout => "forward_timeout",
        }
    }

    /// What an operator checks on the mediator.
    pub fn hint(self) -> &'static str {
        match self {
            Self::StorageFull => "The mediator's storage is full and needs its operator",
            Self::DidResolve => "The mediator could not resolve a DID; check its DID resolver",
            Self::QueueFull | Self::RateLimited | Self::ForwardAbandoned | Self::Retryable | Self::ForwardTimeout => {
                "Check the mediator's rate and queue limits"
            }
        }
    }
}

/// Why a registry is Failed: for a reason that clears by itself, which the
/// gateway retries in the background, or because it was rejected, which needs a
/// manual reconnect. A Failed registry with no recorded kind is treated as
/// rejected.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Temporary,
    Rejected,
}

/// Represents a trust registry record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRegistry {
    /// Unique identifier for this trust registry
    pub id: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,

    /// Trust registry name
    pub name: String,

    /// Trust registry description
    pub description: String,

    /// How the gateway reaches the registry: through its connection point,
    /// or as one of its admin DIDs
    #[serde(default)]
    pub transport: RegistryTransportKind,

    /// OOB invitation URL from the trust registry's connection point; empty
    /// for a registry reached by admin DID
    #[serde(default)]
    pub oob_url: String,

    /// The trust registry's DID (discovered from OOB handshake)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,

    /// The canonical DID of the trust registry (extracted from OOB URL `main_did` query param).
    /// This is the DID that agents reference in their trust-registry extensions.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub main_did: Option<String>,

    /// The gateway's per-registry did:web identity (created during OOB handshake)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub our_did: Option<String>,

    /// The trust registry's secure DID (discovered from OOB handshake
    /// connection-accepted, or given for a registry reached by admin DID)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_did: Option<String>,

    /// Mediator URL extracted from OOB invitation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mediator_url: Option<String>,

    /// Mediator DID resolved from the mediator URL during OOB handshake, or
    /// given for a registry reached by admin DID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mediator_did: Option<String>,

    /// The did:webvh version (`versionId`) last vetted for this registry's
    /// registry and mediator DID, by DID. A log served later is refused unless it
    /// holds that entry, so an older or forked log is never vetted. Empty when
    /// neither DID is a did:webvh.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vetted_did_versions: BTreeMap<String, String>,

    /// DID method to use for the per-registry identity (web or peer)
    #[serde(default)]
    pub did_method: DidMethod,

    /// Connection status of the trust registry
    pub connection_status: TrustRegistryConnectionStatus,

    /// Why the registry is Failed, while it is
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<FailureKind>,

    /// Whether the registry itself has approved a connection point's setup
    /// message. Set by `setup/approved`, cleared by a rejection the registry's
    /// own DID sends; a record stored before it existed reads as not approved.
    #[serde(default)]
    pub registry_approved: bool,

    /// Status of the trust registry
    pub status: TrustRegistryStatus,

    /// Timestamp when this record was created
    pub created_at: chrono::DateTime<chrono::Utc>,

    /// Timestamp when this record was last updated
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl TrustRegistry {
    /// Whether a resource of `tenant_id` may use this registry: it is that
    /// tenant's own, or appliance-wide.
    pub fn serves_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> bool {
        self.tenant_id.is_none() || self.tenant_id.as_deref() == tenant_id
    }

    pub fn new(
        name: String,
        description: String,
        oob_url: String,
        did_method: DidMethod,
    ) -> Self {
        let now = chrono::Utc::now();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            tenant_id: None,
            name,
            description,
            transport: RegistryTransportKind::ConnectionPoint,
            oob_url,
            did: None,
            main_did: None,
            our_did: None,
            registry_did: None,
            mediator_url: None,
            mediator_did: None,
            vetted_did_versions: BTreeMap::new(),
            did_method,
            connection_status: TrustRegistryConnectionStatus::Connecting,
            failure_kind: None,
            registry_approved: false,
            status: TrustRegistryStatus::Active,
            created_at: now,
            updated_at: now,
        }
    }

    /// A registry set up as `setup` asks: through its connection point's OOB
    /// invitation, or as one of its admin DIDs through the mediator it names.
    pub fn from_setup(
        name: String,
        description: String,
        setup: RegistrySetup,
        did_method: DidMethod,
    ) -> Self {
        match setup {
            RegistrySetup::ConnectionPoint { oob_url } => Self::new(name, description, oob_url, did_method),
            RegistrySetup::AdminDid { registry_did, mediator_did } => {
                let mut registry = Self::new(name, description, String::new(), did_method);
                registry.transport = RegistryTransportKind::AdminDid;
                registry.did = Some(registry_did.clone());
                registry.registry_did = Some(registry_did);
                registry.mediator_did = Some(mediator_did);
                registry
            }
        }
    }

    /// Move the connection to `status`, keeping `failure_kind` in step: Failed
    /// is a rejection, any other new status clears why it failed, and staying in
    /// the same status keeps it, so a background retry's attempt still reads as
    /// one. A failure a background retry recovers is [`Self::fail_temporarily`].
    pub fn set_connection_status(
        &mut self,
        status: TrustRegistryConnectionStatus,
    ) {
        self.failure_kind = match status {
            TrustRegistryConnectionStatus::Failed => Some(FailureKind::Rejected),
            _ if status == self.connection_status => self.failure_kind,
            _ => None,
        };
        self.connection_status = status;
    }

    /// Mark the registry Failed for a reason a background retry recovers.
    pub fn fail_temporarily(&mut self) {
        self.connection_status = TrustRegistryConnectionStatus::Failed;
        self.failure_kind = Some(FailureKind::Temporary);
    }

    /// Whether the registry is being recovered by a background retry: Failed
    /// for a temporary reason, or Connecting while an attempt runs.
    pub fn is_recovering(&self) -> bool {
        self.failure_kind == Some(FailureKind::Temporary)
            && matches!(
                self.connection_status,
                TrustRegistryConnectionStatus::Failed | TrustRegistryConnectionStatus::Connecting
            )
    }

    /// Show Connecting while a background retry's attempt runs, for a registry
    /// Failed for a temporary reason. Whether the record changed.
    pub fn begin_recovery_attempt(&mut self) -> bool {
        let failed_for_now = self.connection_status == TrustRegistryConnectionStatus::Failed
            && self.failure_kind == Some(FailureKind::Temporary);
        if failed_for_now {
            self.connection_status = TrustRegistryConnectionStatus::Connecting;
        }
        failed_for_now
    }

    /// Whether a reconnect of this registry waits for the registry to answer a
    /// probe before it shows Connected again: a connection point the registry
    /// approved earlier that shows Connecting.
    pub fn awaits_confirmation(&self) -> bool {
        self.transport == RegistryTransportKind::ConnectionPoint
            && self.registry_approved
            && self.connection_status == TrustRegistryConnectionStatus::Connecting
    }

    /// The DID queries and records for this registry are addressed to: its
    /// canonical DID, else the DID it answered the OOB invitation with.
    pub fn query_did(&self) -> Option<&str> {
        self.main_did
            .as_deref()
            .or(self.registry_did.as_deref())
            .or(self.did.as_deref())
    }
}

impl StorableEntity for TrustRegistry {
    fn id(&self) -> &str {
        &self.id
    }
}

/// Request body for a TRQP query (authorization or recognition)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrqpQueryRequest {
    /// The DID of the authority who authorised/recognised the entity
    pub authority_id: String,
    /// The DID of the entity being verified
    pub entity_id: String,
    /// The action the entity is authorised/recognised to perform
    pub action: String,
    /// The resource identifier where the entity can perform the action
    pub resource: String,
}

/// Response body for a TRQP authorization query.
///
/// Per the [TRQP authorization response schema][spec], the registry echoes
/// the query fields (`authority_id`/`entity_id`/`action`/`resource`)
/// alongside the `authorized` decision. They are modelled as optional so
/// registries that omit them still parse, but when a registry does return
/// them we validate they match the request via
/// [`Self::validate_echoes_request`] — a mismatch means the registry
/// answered a different question than we asked, which we surface as a
/// parse error rather than silently trusting the decision.
///
/// [spec]: https://trustoverip.github.io/tswg-trust-registry-protocol/approved/#authorization-response-schema
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrqpAuthorizationResponse {
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_requested: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_evaluated: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl TrqpAuthorizationResponse {
    /// If the registry echoed any of the query fields, they MUST match the
    /// request. Absent echoes are tolerated (some registries return only
    /// the decision). Returns the first mismatching field on failure.
    pub fn validate_echoes_request(
        &self,
        request: &TrqpQueryRequest,
    ) -> Result<(), TrqpEchoMismatch> {
        check_echo("authority_id", self.authority_id.as_deref(), &request.authority_id)?;
        check_echo("entity_id", self.entity_id.as_deref(), &request.entity_id)?;
        check_echo("action", self.action.as_deref(), &request.action)?;
        check_echo("resource", self.resource.as_deref(), &request.resource)?;
        Ok(())
    }
}

/// Response body for a TRQP recognition query.
///
/// Same shape as [`TrqpAuthorizationResponse`] but keyed on `recognized`.
/// See that type for the echo-validation contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrqpRecognitionResponse {
    pub recognized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_requested: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_evaluated: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl TrqpRecognitionResponse {
    /// See [`TrqpAuthorizationResponse::validate_echoes_request`].
    pub fn validate_echoes_request(
        &self,
        request: &TrqpQueryRequest,
    ) -> Result<(), TrqpEchoMismatch> {
        check_echo("authority_id", self.authority_id.as_deref(), &request.authority_id)?;
        check_echo("entity_id", self.entity_id.as_deref(), &request.entity_id)?;
        check_echo("action", self.action.as_deref(), &request.action)?;
        check_echo("resource", self.resource.as_deref(), &request.resource)?;
        Ok(())
    }
}

/// A TRQP response echoed one of the query fields with a value that does
/// not match what the gateway asked. Surfaces as a parse error at the
/// transport boundary so the caller sees "the registry answered a
/// different question" rather than silently accepting the decision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("trqp response echoed {field}='{got}' but request had '{expected}'")]
pub struct TrqpEchoMismatch {
    pub field: &'static str,
    pub expected: String,
    pub got: String,
}

fn check_echo(
    field: &'static str,
    got: Option<&str>,
    expected: &str,
) -> Result<(), TrqpEchoMismatch> {
    if let Some(got) = got
        && got != expected
    {
        return Err(TrqpEchoMismatch {
            field,
            expected: expected.to_string(),
            got: got.to_string(),
        });
    }
    Ok(())
}

/// Request body for TR Admin create/update record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrAdminRecordRequest {
    pub authority_id: String,
    pub entity_id: String,
    pub action: String,
    pub resource: String,
    pub record_type: String,
    pub authorized: bool,
    pub recognized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<serde_json::Value>,
}

/// Response body for TR Admin record operations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrAdminRecordResponse {
    pub authority_id: String,
    pub entity_id: String,
    pub action: String,
    pub resource: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recognized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<serde_json::Value>,
}

/// Response body for TR Admin list records
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrAdminListRecordsResponse {
    pub count: usize,
    pub records: Vec<TrAdminRecordResponse>,
    /// Where the listing continues; absent when it holds every record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Whether the gateway kept only the first records of a longer answer.
    #[serde(skip)]
    pub capped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRegistryListRecordsResponse {
    pub count: usize,
    pub records: Vec<TrAdminRecordResponse>,
    pub round_trip_ms: u64,
    /// Whether the registry holds more records than one listing reads.
    pub truncated: bool,
}

impl TrustRegistryListRecordsResponse {
    pub fn from_list_records(
        response: TrAdminListRecordsResponse,
        round_trip_ms: u64,
    ) -> Self {
        Self {
            count: response.count,
            records: response.records,
            round_trip_ms,
            truncated: response.capped || response.next_cursor.is_some(),
        }
    }
}

/// Alias for a trust registry record returned from search_records / list_records.
/// Uses the same shape as TrAdminRecordResponse for consistency.
#[allow(dead_code)]
pub type TrustRecord = TrAdminRecordResponse;

/// DIDComm problem report for trust registry errors
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrProblemReport {
    pub code: String,
    pub comment: String,
}

/// Kind of a TR reference field: the human-readable metadata attached to an id
/// used in trust records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceFieldType {
    Authority,
    Entity,
}

/// Request body for TR Admin `create-reference-field`
#[derive(Debug, Clone, Serialize)]
pub struct CreateReferenceFieldRequest {
    pub id: String,
    pub field_type: ReferenceFieldType,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Request body for TR Admin `update-reference-field`; absent fields stay unchanged.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateReferenceFieldRequest {
    pub id: String,
    pub field_type: ReferenceFieldType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_in(
        status: TrustRegistryConnectionStatus,
        failure_kind: Option<FailureKind>,
    ) -> TrustRegistry {
        let mut registry = TrustRegistry::new(
            "registry".into(),
            String::new(),
            "https://registry.example/oob".into(),
            DidMethod::default(),
        );
        registry.connection_status = status;
        registry.failure_kind = failure_kind;
        registry
    }

    #[test]
    fn every_mediator_limit_reason_is_documented_with_a_distinct_label() {
        let docs = include_str!("../../docs/OBSERVABILITY.md");
        let labels: std::collections::HashSet<&str> = MediatorLimit::ALL
            .iter()
            .map(|reason| reason.label())
            .collect();
        assert_eq!(labels.len(), MediatorLimit::ALL.len());
        for label in labels {
            assert!(docs.contains(&format!("| `{label}` |")), "docs/OBSERVABILITY.md lists no `{label}` row");
        }
    }

    #[test]
    fn leaving_failed_clears_why_the_registry_failed() {
        for next in [
            TrustRegistryConnectionStatus::Connected,
            TrustRegistryConnectionStatus::AwaitingApproval,
            TrustRegistryConnectionStatus::Connecting,
        ] {
            for kind in [FailureKind::Temporary, FailureKind::Rejected] {
                let mut registry = registry_in(TrustRegistryConnectionStatus::Failed, Some(kind));

                registry.set_connection_status(next.clone());

                assert_eq!(registry.connection_status, next);
                assert_eq!(registry.failure_kind, None, "{kind:?} → {next:?}");
            }
        }
    }

    #[test]
    fn a_status_change_away_from_a_recovery_attempt_clears_its_temporary_reason() {
        let mut registry = registry_in(TrustRegistryConnectionStatus::Connecting, Some(FailureKind::Temporary));

        registry.set_connection_status(TrustRegistryConnectionStatus::Connected);

        assert_eq!(registry.failure_kind, None);
        assert!(!registry.is_recovering());
    }

    #[test]
    fn staying_in_a_status_keeps_a_recovery_attempt_recovering() {
        let mut registry = registry_in(TrustRegistryConnectionStatus::Connecting, Some(FailureKind::Temporary));

        registry.set_connection_status(TrustRegistryConnectionStatus::Connecting);

        assert_eq!(registry.failure_kind, Some(FailureKind::Temporary));
        assert!(registry.is_recovering());
    }

    #[test]
    fn failed_is_a_rejection_unless_marked_temporary() {
        let mut registry = registry_in(TrustRegistryConnectionStatus::Failed, Some(FailureKind::Temporary));
        registry.set_connection_status(TrustRegistryConnectionStatus::Failed);
        assert_eq!(registry.failure_kind, Some(FailureKind::Rejected));

        let mut registry = registry_in(TrustRegistryConnectionStatus::Connected, None);
        registry.fail_temporarily();
        assert_eq!(registry.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(registry.failure_kind, Some(FailureKind::Temporary));
    }

    #[test]
    fn only_a_temporary_failure_begins_a_recovery_attempt() {
        let mut temporary = registry_in(TrustRegistryConnectionStatus::Failed, Some(FailureKind::Temporary));
        assert!(temporary.begin_recovery_attempt());
        assert_eq!(temporary.connection_status, TrustRegistryConnectionStatus::Connecting);
        assert!(temporary.is_recovering());

        for (status, kind) in [
            (TrustRegistryConnectionStatus::Failed, Some(FailureKind::Rejected)),
            (TrustRegistryConnectionStatus::Failed, None),
            (TrustRegistryConnectionStatus::Connected, Some(FailureKind::Temporary)),
        ] {
            let mut registry = registry_in(status.clone(), kind);
            assert!(!registry.begin_recovery_attempt(), "{status:?} {kind:?}");
            assert_eq!(registry.connection_status, status);
        }
    }

    #[test]
    fn a_stale_temporary_reason_on_a_settled_registry_is_not_recovering() {
        for status in [TrustRegistryConnectionStatus::Connected, TrustRegistryConnectionStatus::AwaitingApproval] {
            assert!(!registry_in(status, Some(FailureKind::Temporary)).is_recovering());
        }
    }

    #[test]
    fn query_did_prefers_the_canonical_then_the_registry_then_the_inviter_did() {
        let mut registry = TrustRegistry::new(
            "registry".into(),
            String::new(),
            "https://registry.example/oob".into(),
            DidMethod::default(),
        );
        assert_eq!(registry.query_did(), None);

        registry.did = Some("did:example:inviter".into());
        assert_eq!(registry.query_did(), Some("did:example:inviter"));

        registry.registry_did = Some("did:example:registry".into());
        assert_eq!(registry.query_did(), Some("did:example:registry"));

        registry.main_did = Some("did:example:main".into());
        assert_eq!(registry.query_did(), Some("did:example:main"));
    }

    /// Some trust registries return only the decision boolean on the
    /// not-matched path (`{ "recognized": false }`). The decision field is
    /// the registry's only TRQP obligation, so a minimal payload must parse.
    #[test]
    fn recognition_response_parses_with_only_decision_field() {
        let body = serde_json::json!({ "recognized": false });
        let parsed: TrqpRecognitionResponse =
            serde_json::from_value(body).expect("minimal recognition response must parse");
        assert!(!parsed.recognized);
    }

    /// Same contract for the authorization variant.
    #[test]
    fn authorization_response_parses_with_only_decision_field() {
        let body = serde_json::json!({ "authorized": true });
        let parsed: TrqpAuthorizationResponse =
            serde_json::from_value(body).expect("minimal authorization response must parse");
        assert!(parsed.authorized);
    }

    /// Registry-supplied echo fields (`authority_id`/`entity_id`/`action`/
    /// `resource`) are optional per the TRQP spec. When present they parse
    /// into the response struct so callers can validate them against the
    /// request via [`TrqpRecognitionResponse::validate_echoes_request`].
    #[test]
    fn recognition_response_parses_echo_fields() {
        let body = serde_json::json!({
            "authority_id": "did:web:auth",
            "entity_id": "did:web:ent",
            "action": "is",
            "resource": "ownedAgent",
            "recognized": true,
        });
        let parsed: TrqpRecognitionResponse =
            serde_json::from_value(body).expect("populated recognition response must parse");
        assert!(parsed.recognized);
        assert_eq!(parsed.authority_id.as_deref(), Some("did:web:auth"));
        assert_eq!(parsed.entity_id.as_deref(), Some("did:web:ent"));
        assert_eq!(parsed.action.as_deref(), Some("is"));
        assert_eq!(parsed.resource.as_deref(), Some("ownedAgent"));
    }

    /// Absent echo fields must not trip the validator — some registries
    /// return only the decision.
    #[test]
    fn validate_echoes_request_accepts_absent_echoes() {
        let request = TrqpQueryRequest {
            authority_id: "did:web:auth".to_string(),
            entity_id: "did:web:ent".to_string(),
            action: "is".to_string(),
            resource: "ownedAgent".to_string(),
        };
        let resp: TrqpRecognitionResponse = serde_json::from_value(serde_json::json!({ "recognized": true })).unwrap();
        assert!(
            resp.validate_echoes_request(&request)
                .is_ok()
        );
    }

    /// A present echo field that does not match the request is rejected —
    /// the registry answered a different question than we asked.
    #[test]
    fn validate_echoes_request_rejects_mismatched_echo() {
        let request = TrqpQueryRequest {
            authority_id: "did:web:auth".to_string(),
            entity_id: "did:web:ent".to_string(),
            action: "is".to_string(),
            resource: "ownedAgent".to_string(),
        };
        let resp: TrqpAuthorizationResponse = serde_json::from_value(serde_json::json!({
            "authorized": true,
            "entity_id": "did:web:someone-else",
        }))
        .unwrap();
        let err = resp
            .validate_echoes_request(&request)
            .expect_err("mismatched entity_id must be rejected");
        assert_eq!(err.field, "entity_id");
        assert_eq!(err.expected, "did:web:ent");
        assert_eq!(err.got, "did:web:someone-else");
    }

    /// A response missing the decision field must still be rejected —
    /// echoes are decorative, but the decision is the contract.
    #[test]
    fn recognition_response_rejects_missing_decision_field() {
        let body = serde_json::json!({ "authority_id": "did:web:auth" });
        let result: Result<TrqpRecognitionResponse, _> = serde_json::from_value(body);
        assert!(result.is_err(), "missing `recognized` must remain a parse error");
    }
}
