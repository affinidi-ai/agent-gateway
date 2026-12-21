//! How the gateway reaches a trust registry, and the wire form each request takes.
//!
//! Both transports are DIDComm through a mediator and send TRQP queries as
//! `trqp/1.0` messages. They differ in how the connection is set up and how
//! records are written:
//!
//! - [`RegistryTransportKind::ConnectionPoint`]: the gateway accepts the OOB
//!   invitation of the registry's connection point, the registry approves the
//!   connection, and records are written with the `tr-admin/1.0` protocol.
//! - [`RegistryTransportKind::AdminDid`]: the gateway addresses the registry by
//!   its DID through a named mediator. The registry's operator lists the
//!   gateway's DID in `ADMIN_DIDS`, and records are written as signed
//!   `registry/record/*` Trust Tasks.

use std::fmt;
use std::sync::Arc;

use affinidi_messaging_didcomm::Message as DIDCommMessage;
use affinidi_tdk_common::secrets_resolver::secrets::{KeyType, Secret};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use trust_tasks_proof::affinidi::{CryptoSuite, SignOptions, sign_trust_task};

use super::communication::{MAX_REFUSAL_MESSAGE_CHARS, TrustRegistryError, capped, new_request_thread, thread_message};
use super::types::{
    CreateReferenceFieldRequest, TrAdminListRecordsResponse, TrAdminRecordRequest, TrAdminRecordResponse,
    TrqpQueryRequest, UpdateReferenceFieldRequest,
};

/// DIDComm message type that carries a Trust Task document as its body.
pub(crate) const TRUST_TASK_ENVELOPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";
const RECORD_PUT: &str = "https://trusttasks.org/spec/registry/record/put/0.3";
const RECORD_DELETE: &str = "https://trusttasks.org/spec/registry/record/delete/0.2";
const RECORD_QUERY: &str = "https://trusttasks.org/spec/registry/record/query/0.3";

/// Code of a `registry/record/put` refused because a record already holds its key.
pub(crate) const PUT_ALREADY_EXISTS: &str = "registry/record/put:alreadyExists";
/// Code of a Trust Task refused because its issuer may not do what it asks.
pub(crate) const PERMISSION_DENIED: &str = "permissionDenied";

/// Longest DID the admin API accepts for a registry or its mediator.
const MAX_DID_CHARS: usize = 2048;

mod tr_admin {
    pub const CREATE_RECORD: &str = "https://affinidi.com/didcomm/protocols/tr-admin/1.0/create-record";
    pub const UPDATE_RECORD: &str = "https://affinidi.com/didcomm/protocols/tr-admin/1.0/update-record";
    pub const DELETE_RECORD: &str = "https://affinidi.com/didcomm/protocols/tr-admin/1.0/delete-record";
    pub const LIST_RECORDS: &str = "https://affinidi.com/didcomm/protocols/tr-admin/1.0/list-records";
    pub const CREATE_REFERENCE_FIELD: &str =
        "https://affinidi.com/didcomm/protocols/tr-admin/1.0/create-reference-field";
    pub const UPDATE_REFERENCE_FIELD: &str =
        "https://affinidi.com/didcomm/protocols/tr-admin/1.0/update-reference-field";
}

mod trqp {
    pub const QUERY_AUTHORIZATION: &str = "https://affinidi.com/didcomm/protocols/trqp/1.0/query-authorization";
    pub const QUERY_RECOGNITION: &str = "https://affinidi.com/didcomm/protocols/trqp/1.0/query-recognition";
}

/// How a stored trust registry is reached, as the admin API and the store name it.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegistryTransportKind {
    /// OOB invitation of the registry's connection point; `tr-admin/1.0` writes.
    #[default]
    ConnectionPoint,
    /// The registry's DID and mediator; the gateway's DID is a registry admin.
    AdminDid,
}

/// What a new registry is reached by, validated from the create request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrySetup {
    ConnectionPoint { oob_url: String },
    AdminDid { registry_did: String, mediator_did: String },
}

impl RegistrySetup {
    /// The setup a create request asks for: an OOB URL for a connection point,
    /// or a registry DID and a mediator DID for an admin DID. Fields of the
    /// other transport are refused, so a request cannot mean both.
    pub fn from_request(
        kind: RegistryTransportKind,
        oob_url: Option<String>,
        registry_did: Option<String>,
        mediator_did: Option<String>,
    ) -> Result<Self, String> {
        let present = |value: &Option<String>| {
            value
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
        };
        match kind {
            RegistryTransportKind::ConnectionPoint => {
                if present(&registry_did) || present(&mediator_did) {
                    return Err("registry_did and mediator_did apply only to the admin_did transport".to_string());
                }
                let oob_url = oob_url
                    .map(|url| url.trim().to_string())
                    .filter(|url| !url.is_empty())
                    .ok_or("oob_url is required for the connection_point transport")?;
                Ok(Self::ConnectionPoint { oob_url })
            }
            RegistryTransportKind::AdminDid => {
                if present(&oob_url) {
                    return Err("oob_url applies only to the connection_point transport".to_string());
                }
                Ok(Self::AdminDid {
                    registry_did: required_did("registry_did", registry_did)?,
                    mediator_did: required_did("mediator_did", mediator_did)?,
                })
            }
        }
    }
}

/// The DID methods a registry or mediator DID of the admin_did transport may use: the ones
/// the gateway resolves when it vets them.
#[cfg(feature = "didwebvh")]
pub(crate) const ADMIN_DID_METHODS: &str = "a did:web, did:webvh or did:peer";
#[cfg(not(feature = "didwebvh"))]
pub(crate) const ADMIN_DID_METHODS: &str = "a did:web or did:peer";

fn is_admin_did_method(did: &str) -> bool {
    did.starts_with("did:web:")
        || did.starts_with("did:peer:")
        || (cfg!(feature = "didwebvh") && did.starts_with("did:webvh:"))
}

fn required_did(
    field: &str,
    value: Option<String>,
) -> Result<String, String> {
    let did = value
        .map(|did| did.trim().to_string())
        .filter(|did| !did.is_empty())
        .ok_or_else(|| format!("{field} is required for the admin_did transport"))?;
    if did.chars().count() > MAX_DID_CHARS {
        return Err(format!("{field} is longer than {MAX_DID_CHARS} characters"));
    }
    if did
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("{field} must not contain whitespace or control characters"));
    }
    crate::identity::credential_identity::validate_did(&did).map_err(|e| format!("{field}: {e}"))?;
    if did.contains(['/', '?', '#']) {
        return Err(format!("{field} must be a DID, not a DID URL with a path, query or fragment"));
    }
    if !is_admin_did_method(&did) {
        return Err(format!("{field} must be {ADMIN_DID_METHODS}"));
    }
    Ok(did)
}

/// A request to a trust registry, before a transport gives it a wire form.
pub(crate) enum RegistryOperation<'a> {
    QueryAuthorization(&'a TrqpQueryRequest),
    QueryRecognition(&'a TrqpQueryRequest),
    CreateRecord(&'a TrAdminRecordRequest),
    UpdateRecord(&'a TrAdminRecordRequest),
    DeleteRecord(&'a TrAdminRecordRequest),
    /// The records the gateway may read: every record over a connection point,
    /// one page of the records under the gateway's own DID over an admin DID.
    ListRecords(RecordPage<'a>),
    CreateReferenceField(&'a CreateReferenceFieldRequest),
    UpdateReferenceField(&'a UpdateReferenceFieldRequest),
}

/// Which page of a listing to ask a registry reached by admin DID for: the one
/// after `cursor`, or the first, of at most `limit` records, or the registry's
/// default page size. A connection point lists every record at once.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RecordPage<'a> {
    pub(crate) cursor: Option<&'a str>,
    pub(crate) limit: Option<u32>,
}

impl RegistryOperation<'_> {
    /// Whether this is a TRQP query, which no transport signs.
    pub(crate) fn is_trqp_query(&self) -> bool {
        matches!(self, Self::QueryAuthorization(_) | Self::QueryRecognition(_))
    }
}

/// The wire form of one connection's requests.
#[derive(Clone, Debug)]
pub(crate) enum RegistryTransport {
    ConnectionPoint,
    AdminDid(AdminDidSigner),
}

/// The key the gateway signs its Trust Tasks to a registry with.
#[derive(Clone)]
pub(crate) struct AdminDidSigner {
    key: Arc<Secret>,
}

impl fmt::Debug for AdminDidSigner {
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        f.debug_struct("AdminDidSigner")
            .field("verification_method", &self.key.id)
            .finish_non_exhaustive()
    }
}

impl AdminDidSigner {
    /// The Ed25519 `#key-1` of `did` among `secrets`: the key every per-registry
    /// identity lists under `authentication`.
    pub(crate) fn from_secrets(
        did: &str,
        secrets: &[Secret],
    ) -> Result<Self, TrustRegistryError> {
        let key_id = format!("{did}#key-1");
        let secret = secrets
            .iter()
            .find(|secret| secret.id == key_id && secret.get_key_type() == KeyType::Ed25519)
            .ok_or_else(|| {
                TrustRegistryError::ConnectionError(format!("the identity {did} has no Ed25519 authentication key"))
            })?;
        Ok(Self { key: Arc::new(secret.clone()) })
    }

    async fn sign(
        &self,
        document: &Value,
    ) -> Result<Value, TrustRegistryError> {
        sign_trust_task(
            document,
            self.key.as_ref(),
            SignOptions::new()
                .with_cryptosuite(CryptoSuite::EddsaJcs2022)
                .with_proof_purpose("authentication"),
        )
        .await
        .map_err(|e| TrustRegistryError::SendError(format!("could not sign the Trust Task: {e}")))
    }
}

impl RegistryTransport {
    /// The kind of transport this is, as a stored registry records it.
    pub(crate) fn kind(&self) -> RegistryTransportKind {
        match self {
            Self::ConnectionPoint => RegistryTransportKind::ConnectionPoint,
            Self::AdminDid(_) => RegistryTransportKind::AdminDid,
        }
    }

    /// The transport of a stored registry of `kind`, signing as `our_did` with
    /// its stored `secrets` when it is reached by admin DID.
    pub(crate) fn for_stored(
        kind: RegistryTransportKind,
        our_did: &str,
        secrets: &[Secret],
    ) -> Result<Self, TrustRegistryError> {
        Ok(match kind {
            RegistryTransportKind::ConnectionPoint => Self::ConnectionPoint,
            RegistryTransportKind::AdminDid => Self::AdminDid(AdminDidSigner::from_secrets(our_did, secrets)?),
        })
    }

    /// The message that carries `operation` from `from` to the registry `to`,
    /// and the thread the registry's reply answers.
    pub(crate) async fn request(
        &self,
        operation: &RegistryOperation<'_>,
        from: &str,
        to: &str,
    ) -> Result<(DIDCommMessage, String), TrustRegistryError> {
        let thread_id = new_request_thread();
        let (message_type, body) = match (self, trqp_request(operation)?) {
            (_, Some(trqp)) => trqp,
            (Self::ConnectionPoint, None) => tr_admin_request(operation)?,
            (Self::AdminDid(signer), None) => {
                let (type_uri, payload) = trust_task_request(operation, from)?;
                let document = trust_task_document(type_uri, payload, from, to, &thread_id);
                (TRUST_TASK_ENVELOPE, signer.sign(&document).await?)
            }
        };
        let message = thread_message(from, to, message_type, body, &thread_id);
        Ok((message, thread_id))
    }

    /// The registry's answer to `operation` in the form the connection point
    /// protocol gives it, so callers read both transports alike.
    pub(crate) fn read_reply(
        &self,
        operation: &RegistryOperation<'_>,
        body: Value,
    ) -> Result<Value, TrustRegistryError> {
        match self {
            Self::AdminDid(_) if trqp_request(operation)?.is_none() => read_trust_task_reply(operation, body),
            _ => Ok(body),
        }
    }
}

fn trqp_request(operation: &RegistryOperation<'_>) -> Result<Option<(&'static str, Value)>, TrustRegistryError> {
    let (message_type, query) = match operation {
        RegistryOperation::QueryAuthorization(query) => (trqp::QUERY_AUTHORIZATION, query),
        RegistryOperation::QueryRecognition(query) => (trqp::QUERY_RECOGNITION, query),
        _ => return Ok(None),
    };
    Ok(Some((message_type, to_body(query)?)))
}

fn tr_admin_request(operation: &RegistryOperation<'_>) -> Result<(&'static str, Value), TrustRegistryError> {
    Ok(match operation {
        RegistryOperation::CreateRecord(record) => (tr_admin::CREATE_RECORD, to_body(record)?),
        RegistryOperation::UpdateRecord(record) => (tr_admin::UPDATE_RECORD, to_body(record)?),
        RegistryOperation::DeleteRecord(record) => (tr_admin::DELETE_RECORD, to_body(record)?),
        RegistryOperation::ListRecords(_) => (tr_admin::LIST_RECORDS, json!({})),
        RegistryOperation::CreateReferenceField(request) => (tr_admin::CREATE_REFERENCE_FIELD, to_body(request)?),
        RegistryOperation::UpdateReferenceField(request) => (tr_admin::UPDATE_REFERENCE_FIELD, to_body(request)?),
        RegistryOperation::QueryAuthorization(_) | RegistryOperation::QueryRecognition(_) => {
            return Err(TrustRegistryError::ParseError("a TRQP query has no tr-admin form".to_string()));
        }
    })
}

fn to_body<T: Serialize>(value: &T) -> Result<Value, TrustRegistryError> {
    serde_json::to_value(value).map_err(|e| TrustRegistryError::ParseError(format!("Failed to serialize request: {e}")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordPut<'a> {
    expected_existing: bool,
    record: TaskRecord<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskRecord<'a> {
    action: &'a str,
    authority_id: &'a str,
    authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<&'a Map<String, Value>>,
    entity_id: &'a str,
    recognized: bool,
    record_type: &'a str,
    resource: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordKey<'a> {
    action: &'a str,
    authority_id: &'a str,
    entity_id: &'a str,
    resource: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordQuery<'a> {
    authority_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u32>,
}

impl<'a> TaskRecord<'a> {
    fn from_request(record: &'a TrAdminRecordRequest) -> Result<Self, TrustRegistryError> {
        if !matches!(record.record_type.as_str(), "authorization" | "recognition") {
            return Err(TrustRegistryError::ParseError(format!(
                "record type '{}' is neither authorization nor recognition",
                record.record_type
            )));
        }
        let context = match &record.context {
            None | Some(Value::Null) => None,
            Some(Value::Object(context)) if context.is_empty() => None,
            Some(Value::Object(context)) => Some(context),
            Some(_) => {
                return Err(TrustRegistryError::ParseError("a record's context must be a JSON object".to_string()));
            }
        };
        Ok(Self {
            action: &record.action,
            authority_id: &record.authority_id,
            authorized: record.authorized,
            context,
            entity_id: &record.entity_id,
            recognized: record.recognized,
            record_type: &record.record_type,
            resource: &record.resource,
        })
    }
}

impl<'a> RecordKey<'a> {
    fn from_request(record: &'a TrAdminRecordRequest) -> Self {
        Self {
            action: &record.action,
            authority_id: &record.authority_id,
            entity_id: &record.entity_id,
            resource: &record.resource,
        }
    }
}

/// The Trust Task type of a write or admin read.
fn trust_task_type(operation: &RegistryOperation<'_>) -> Result<&'static str, TrustRegistryError> {
    match operation {
        RegistryOperation::CreateRecord(_) | RegistryOperation::UpdateRecord(_) => Ok(RECORD_PUT),
        RegistryOperation::DeleteRecord(_) => Ok(RECORD_DELETE),
        RegistryOperation::ListRecords(_) => Ok(RECORD_QUERY),
        other => Err(not_a_trust_task(other)),
    }
}

/// Why `operation` has no Trust Task form.
fn not_a_trust_task(operation: &RegistryOperation<'_>) -> TrustRegistryError {
    if operation.is_trqp_query() {
        TrustRegistryError::ParseError("a TRQP query is not sent as a Trust Task".to_string())
    } else {
        TrustRegistryError::Unsupported("a registry reached by admin DID has no reference fields".to_string())
    }
}

/// The Trust Task type and payload of a write or admin read. `issuer` is the
/// authority the records the gateway lists are held under.
fn trust_task_request(
    operation: &RegistryOperation<'_>,
    issuer: &str,
) -> Result<(&'static str, Value), TrustRegistryError> {
    let type_uri = trust_task_type(operation)?;
    let payload = match operation {
        RegistryOperation::CreateRecord(record) | RegistryOperation::UpdateRecord(record) => to_body(&RecordPut {
            expected_existing: matches!(operation, RegistryOperation::UpdateRecord(_)),
            record: TaskRecord::from_request(record)?,
        })?,
        RegistryOperation::DeleteRecord(record) => to_body(&RecordKey::from_request(record))?,
        RegistryOperation::ListRecords(page) => to_body(&RecordQuery {
            authority_id: issuer,
            cursor: page.cursor,
            limit: page.limit,
        })?,
        other => return Err(not_a_trust_task(other)),
    };
    Ok((type_uri, payload))
}

/// An unsigned Trust Task document. Its `threadId` is the DIDComm thread, so the
/// registry's reply, and any refusal of it, comes back on a thread the reader
/// knows as one of the gateway's requests.
fn trust_task_document(
    type_uri: &str,
    payload: Value,
    issuer: &str,
    recipient: &str,
    thread_id: &str,
) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "threadId": thread_id,
        "issuer": issuer,
        "recipient": recipient,
        "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "payload": payload,
    })
}

#[derive(Deserialize)]
struct WriteReply {
    ok: bool,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QueryReply {
    records: Vec<QueryRecord>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QueryRecord {
    action: String,
    authority_id: String,
    entity_id: String,
    resource: String,
    #[serde(default)]
    authorized: Option<bool>,
    #[serde(default)]
    recognized: Option<bool>,
    #[serde(default)]
    context: Option<Map<String, Value>>,
}

impl From<QueryRecord> for TrAdminRecordResponse {
    fn from(record: QueryRecord) -> Self {
        Self {
            authority_id: record.authority_id,
            entity_id: record.entity_id,
            action: record.action,
            resource: record.resource,
            authorized: record.authorized,
            recognized: record.recognized,
            context: record
                .context
                .filter(|context| !context.is_empty())
                .map(Value::Object),
        }
    }
}

fn echo(record: &TrAdminRecordRequest) -> TrAdminRecordResponse {
    TrAdminRecordResponse {
        authority_id: record.authority_id.clone(),
        entity_id: record.entity_id.clone(),
        action: record.action.clone(),
        resource: record.resource.clone(),
        authorized: Some(record.authorized),
        recognized: Some(record.recognized),
        context: record.context.clone(),
    }
}

/// Read a `#response` document to `operation`, refusing any other document.
fn read_trust_task_reply(
    operation: &RegistryOperation<'_>,
    body: Value,
) -> Result<Value, TrustRegistryError> {
    let type_uri = trust_task_type(operation)?;
    let expected = format!("{type_uri}#response");
    if body
        .get("type")
        .and_then(Value::as_str)
        != Some(expected.as_str())
    {
        return Err(TrustRegistryError::ParseError(format!("the registry did not answer with a {expected} document")));
    }
    let payload = body
        .get("payload")
        .cloned()
        .ok_or_else(|| TrustRegistryError::ParseError("the registry's response has no payload".to_string()))?;
    let parse = |e: serde_json::Error| TrustRegistryError::ParseError(format!("Failed to parse response: {e}"));
    match operation {
        RegistryOperation::CreateRecord(record)
        | RegistryOperation::UpdateRecord(record)
        | RegistryOperation::DeleteRecord(record) => {
            let reply: WriteReply = serde_json::from_value(payload).map_err(parse)?;
            if !reply.ok {
                return Err(TrustRegistryError::ProblemReport(
                    type_uri.to_string(),
                    reply
                        .message
                        .map(|message| capped(&message, MAX_REFUSAL_MESSAGE_CHARS))
                        .unwrap_or_default(),
                ));
            }
            to_body(&echo(record))
        }
        RegistryOperation::ListRecords(_) => {
            let reply: QueryReply = serde_json::from_value(payload).map_err(parse)?;
            let records: Vec<TrAdminRecordResponse> = reply
                .records
                .into_iter()
                .map(TrAdminRecordResponse::from)
                .collect();
            to_body(&TrAdminListRecordsResponse {
                count: records.len(),
                records,
                next_cursor: reply.next_cursor,
                capped: false,
            })
        }
        _ => Err(TrustRegistryError::ParseError("no Trust Task reply is read for this request".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_registries::communication::is_request_thread;
    use crate::trust_registries::types::ReferenceFieldType;

    const GATEWAY: &str = "did:example:gateway";
    const REGISTRY: &str = "did:example:registry";

    fn record() -> TrAdminRecordRequest {
        TrAdminRecordRequest {
            authority_id: "did:example:authority".to_string(),
            entity_id: "did:example:entity".to_string(),
            action: "issue".to_string(),
            resource: "vc".to_string(),
            record_type: "authorization".to_string(),
            authorized: false,
            recognized: true,
            context: None,
        }
    }

    fn signer() -> (AdminDidSigner, Secret) {
        let mut key = Secret::generate_ed25519(None, None);
        key.id = format!("{GATEWAY}#key-1");
        let signer = AdminDidSigner::from_secrets(GATEWAY, std::slice::from_ref(&key)).expect("signer");
        (signer, key)
    }

    #[test]
    fn test_setup_connection_point_requires_an_oob_url() {
        let setup = RegistrySetup::from_request(
            RegistryTransportKind::ConnectionPoint,
            Some(" https://registry.example/oob ".to_string()),
            None,
            None,
        );
        assert_eq!(
            setup,
            Ok(RegistrySetup::ConnectionPoint {
                oob_url: "https://registry.example/oob".to_string()
            })
        );
        let missing = RegistrySetup::from_request(RegistryTransportKind::ConnectionPoint, None, None, None);
        assert_eq!(missing, Err("oob_url is required for the connection_point transport".to_string()));
    }

    #[test]
    fn test_setup_admin_did_requires_both_dids() {
        let setup = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some("did:web:registry.example".to_string()),
            Some(" did:web:mediator.example ".to_string()),
        );
        assert_eq!(
            setup,
            Ok(RegistrySetup::AdminDid {
                registry_did: "did:web:registry.example".to_string(),
                mediator_did: "did:web:mediator.example".to_string(),
            })
        );
        let missing = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some("did:web:registry.example".to_string()),
            None,
        );
        assert_eq!(missing, Err("mediator_did is required for the admin_did transport".to_string()));
    }

    #[test]
    fn test_setup_refuses_fields_of_the_other_transport() {
        let oob_on_admin = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            Some("https://registry.example/oob".to_string()),
            Some("did:web:registry.example".to_string()),
            Some("did:web:mediator.example".to_string()),
        );
        assert_eq!(oob_on_admin, Err("oob_url applies only to the connection_point transport".to_string()));
        let did_on_connection_point = RegistrySetup::from_request(
            RegistryTransportKind::ConnectionPoint,
            Some("https://registry.example/oob".to_string()),
            Some("did:web:registry.example".to_string()),
            None,
        );
        assert_eq!(
            did_on_connection_point,
            Err("registry_did and mediator_did apply only to the admin_did transport".to_string())
        );
    }

    #[test]
    fn test_setup_admin_did_refuses_a_malformed_did() {
        for (did, reason) in [
            ("https://registry.example", "registry_did: 'https://registry.example' is not in 'did:METHOD:ID' form"),
            ("did:web:registry example", "registry_did must not contain whitespace or control characters"),
            ("did:Web:registry.example", "registry_did: DID method 'Web' must be lowercase alphanumeric"),
        ] {
            let setup = RegistrySetup::from_request(
                RegistryTransportKind::AdminDid,
                None,
                Some(did.to_string()),
                Some("did:web:mediator.example".to_string()),
            );
            assert_eq!(setup, Err(reason.to_string()), "{did}");
        }
        let long = format!("did:web:{}", "a".repeat(MAX_DID_CHARS));
        let setup = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some(long),
            Some("did:web:mediator.example".to_string()),
        );
        assert_eq!(setup, Err(format!("registry_did is longer than {MAX_DID_CHARS} characters")));
    }

    #[test]
    fn test_setup_admin_did_refuses_a_did_method_it_cannot_vet() {
        let key = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let registry = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some(key.to_string()),
            Some("did:web:mediator.example".to_string()),
        );
        assert_eq!(registry, Err(format!("registry_did must be {ADMIN_DID_METHODS}")));
        let mediator = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some("did:peer:2.Ez6LSregistry".to_string()),
            Some(key.to_string()),
        );
        assert_eq!(mediator, Err(format!("mediator_did must be {ADMIN_DID_METHODS}")));
        #[cfg(feature = "didwebvh")]
        assert_eq!(ADMIN_DID_METHODS, "a did:web, did:webvh or did:peer");
    }

    #[test]
    fn test_setup_admin_did_refuses_a_did_url() {
        for registry in [
            "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:registry.example?versionId=1-Qm",
            "did:web:registry.example#key-1",
            "did:web:registry.example/whois",
        ] {
            let setup = RegistrySetup::from_request(
                RegistryTransportKind::AdminDid,
                None,
                Some(registry.to_string()),
                Some("did:web:mediator.example".to_string()),
            );
            assert_eq!(
                setup,
                Err("registry_did must be a DID, not a DID URL with a path, query or fragment".to_string()),
                "{registry}"
            );
        }
        let mediator = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some("did:web:registry.example".to_string()),
            Some("did:web:mediator.example?service=didcomm".to_string()),
        );
        assert_eq!(
            mediator,
            Err("mediator_did must be a DID, not a DID URL with a path, query or fragment".to_string())
        );
    }

    #[cfg(not(feature = "didwebvh"))]
    #[test]
    fn test_setup_admin_did_refuses_a_did_webvh_in_a_build_that_cannot_resolve_it() {
        let did_webvh = "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:registry.example";
        let setup = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some(did_webvh.to_string()),
            Some("did:web:mediator.example".to_string()),
        );
        assert_eq!(setup, Err("registry_did must be a did:web or did:peer".to_string()));
    }

    #[cfg(feature = "didwebvh")]
    #[test]
    fn test_setup_admin_did_accepts_a_did_webvh_registry_and_mediator() {
        let registry = "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:registry.example";
        let mediator = "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:mediator.example";
        let setup = RegistrySetup::from_request(
            RegistryTransportKind::AdminDid,
            None,
            Some(registry.to_string()),
            Some(mediator.to_string()),
        );
        assert_eq!(
            setup,
            Ok(RegistrySetup::AdminDid {
                registry_did: registry.to_string(),
                mediator_did: mediator.to_string()
            })
        );
    }

    #[test]
    fn test_transport_kind_defaults_to_connection_point_and_uses_snake_case() {
        assert_eq!(RegistryTransportKind::default(), RegistryTransportKind::ConnectionPoint);
        assert_eq!(serde_json::to_value(RegistryTransportKind::AdminDid).unwrap(), json!("admin_did"));
        assert_eq!(
            serde_json::from_value::<RegistryTransportKind>(json!("connection_point")).unwrap(),
            RegistryTransportKind::ConnectionPoint
        );
    }

    #[test]
    fn test_signer_needs_the_ed25519_authentication_key() {
        let mut agreement = Secret::generate_x25519(None, None).expect("x25519");
        agreement.id = format!("{GATEWAY}#key-2");
        let missing = AdminDidSigner::from_secrets(GATEWAY, &[agreement]);
        assert!(matches!(missing, Err(TrustRegistryError::ConnectionError(_))), "{missing:?}");

        let (signer, _) = signer();
        assert!(format!("{signer:?}").contains(&format!("{GATEWAY}#key-1")));
    }

    #[test]
    fn test_put_payload_keeps_the_registry_wire_form() {
        let record = record();
        let payload = to_body(&RecordPut {
            expected_existing: false,
            record: TaskRecord::from_request(&record).unwrap(),
        })
        .unwrap();
        assert_eq!(
            serde_json::to_string(&payload).unwrap(),
            r#"{"expectedExisting":false,"record":{"action":"issue","authorityId":"did:example:authority","authorized":false,"entityId":"did:example:entity","recognized":true,"recordType":"authorization","resource":"vc"}}"#
        );
    }

    #[test]
    fn test_an_update_is_a_put_of_a_record_the_registry_holds() {
        let record = record();
        let (create_type, create) = trust_task_request(&RegistryOperation::CreateRecord(&record), GATEWAY).unwrap();
        let (update_type, update) = trust_task_request(&RegistryOperation::UpdateRecord(&record), GATEWAY).unwrap();
        assert_eq!((create_type, update_type), (RECORD_PUT, RECORD_PUT));
        assert_eq!(create["expectedExisting"], json!(false));
        assert_eq!(update["expectedExisting"], json!(true));
        assert_eq!(update["record"], create["record"]);

        let (update_type, update) = tr_admin_request(&RegistryOperation::UpdateRecord(&record)).unwrap();
        assert_eq!(update_type, tr_admin::UPDATE_RECORD);
        assert_eq!(update, to_body(&record).unwrap());
    }

    #[test]
    fn test_put_payload_carries_a_context_object_and_drops_an_empty_one() {
        let mut record = record();
        record.context = Some(json!({}));
        let empty = to_body(&TaskRecord::from_request(&record).unwrap()).unwrap();
        assert!(empty.get("context").is_none());

        record.context = Some(json!({ "tier": "gold" }));
        let with_context = to_body(&TaskRecord::from_request(&record).unwrap()).unwrap();
        assert_eq!(with_context["context"], json!({ "tier": "gold" }));

        record.context = Some(json!(["not", "an", "object"]));
        assert!(matches!(TaskRecord::from_request(&record), Err(TrustRegistryError::ParseError(_))));
    }

    #[test]
    fn test_put_refuses_an_unknown_record_type() {
        let mut record = record();
        record.record_type = "membership".to_string();
        assert!(matches!(TaskRecord::from_request(&record), Err(TrustRegistryError::ParseError(_))));
    }

    #[test]
    fn test_delete_and_list_payloads_keep_the_registry_wire_form() {
        let record = record();
        let (delete_type, delete) = trust_task_request(&RegistryOperation::DeleteRecord(&record), GATEWAY).unwrap();
        assert_eq!(delete_type, RECORD_DELETE);
        assert_eq!(
            serde_json::to_string(&delete).unwrap(),
            r#"{"action":"issue","authorityId":"did:example:authority","entityId":"did:example:entity","resource":"vc"}"#
        );
        let (list_type, list) =
            trust_task_request(&RegistryOperation::ListRecords(RecordPage::default()), GATEWAY).unwrap();
        assert_eq!(list_type, RECORD_QUERY);
        assert_eq!(list, json!({ "authorityId": GATEWAY }));
        let page = RecordPage {
            cursor: Some("c1"),
            limit: Some(1),
        };
        let (_, next) = trust_task_request(&RegistryOperation::ListRecords(page), GATEWAY).unwrap();
        assert_eq!(next, json!({ "authorityId": GATEWAY, "cursor": "c1", "limit": 1 }));
    }

    #[tokio::test]
    async fn test_admin_did_write_is_a_signed_trust_task_on_the_request_thread() {
        let (signer, key) = signer();
        let transport = RegistryTransport::AdminDid(signer);
        let record = record();

        let (message, thread_id) = transport
            .request(&RegistryOperation::CreateRecord(&record), GATEWAY, REGISTRY)
            .await
            .expect("request");

        assert!(is_request_thread(&thread_id), "{thread_id}");
        assert_eq!(message.typ, TRUST_TASK_ENVELOPE);
        assert_eq!(message.thid.as_deref(), Some(thread_id.as_str()));
        assert_eq!(message.from.as_deref(), Some(GATEWAY));
        let document = &message.body;
        assert_eq!(document["type"], json!(RECORD_PUT));
        assert_eq!(document["threadId"], json!(thread_id));
        assert_eq!(document["issuer"], json!(GATEWAY));
        assert_eq!(document["recipient"], json!(REGISTRY));
        assert!(
            document["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("urn:uuid:"))
        );
        assert!(
            document["issuedAt"]
                .as_str()
                .is_some_and(|at| chrono::DateTime::parse_from_rfc3339(at).is_ok())
        );
        assert_eq!(document["payload"]["record"]["entityId"], json!("did:example:entity"));

        let proof = &document["proof"];
        assert_eq!(proof["type"], json!("DataIntegrityProof"));
        assert_eq!(proof["cryptosuite"], json!("eddsa-jcs-2022"));
        assert_eq!(proof["proofPurpose"], json!("authentication"));
        assert_eq!(proof["verificationMethod"], json!(key.id));

        let mut unsigned = document.clone();
        unsigned
            .as_object_mut()
            .unwrap()
            .remove("proof");
        let proof: affinidi_data_integrity::DataIntegrityProof = serde_json::from_value(proof.clone()).unwrap();
        proof
            .verify_with_public_key(
                &unsigned,
                key.get_public_bytes(),
                affinidi_data_integrity::VerifyOptions::default(),
            )
            .expect("the proof verifies with the gateway's authentication key");
    }

    #[tokio::test]
    async fn test_a_generated_identity_signs_trust_tasks_its_document_authenticates() {
        use crate::trust_registries::did_manager::{DidMethod, generate_trust_registry_identity};
        let dir = tempfile::tempdir().expect("tempdir");
        for (id, method) in [("tr-peer", DidMethod::Peer), ("tr-web", DidMethod::Web)] {
            let (our_did, secrets, document) = generate_trust_registry_identity(
                id,
                "gateway.example",
                dir.path(),
                "did:example:mediator",
                "did:example:mediator",
                method.clone(),
                #[cfg(feature = "didwebvh")]
                None,
                #[cfg(feature = "didwebvh")]
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("a {method:?} identity generates: {e}"));
            let signer = AdminDidSigner::from_secrets(&our_did, &secrets)
                .unwrap_or_else(|e| panic!("a {method:?} identity has a signing key: {e:?}"));
            let key = secrets
                .iter()
                .find(|secret| secret.id == format!("{our_did}#key-1"))
                .expect("the signing key is #key-1");
            let authenticates = serde_json::to_value(&document).expect("the document serializes")["authentication"]
                .as_array()
                .is_some_and(|methods| {
                    methods.iter().any(|method| {
                        method.as_str() == Some(key.id.as_str())
                            || method.as_str() == Some("#key-1")
                            || method["id"].as_str() == Some(key.id.as_str())
                    })
                });
            assert!(authenticates, "{method:?}: the registry checks the proof against the document's authentication");

            let record = record();
            let (message, _) = RegistryTransport::AdminDid(signer)
                .request(&RegistryOperation::CreateRecord(&record), &our_did, REGISTRY)
                .await
                .expect("the write is signed");
            let mut unsigned = message.body.clone();
            let proof = unsigned
                .as_object_mut()
                .unwrap()
                .remove("proof")
                .expect("the write carries a proof");
            let proof: affinidi_data_integrity::DataIntegrityProof = serde_json::from_value(proof).unwrap();
            assert_eq!(proof.verification_method, key.id);
            proof
                .verify_with_public_key(
                    &unsigned,
                    key.get_public_bytes(),
                    affinidi_data_integrity::VerifyOptions::default(),
                )
                .unwrap_or_else(|e| panic!("{method:?}: the proof verifies with the generated key: {e:?}"));
        }
    }

    #[tokio::test]
    async fn test_admin_did_sends_trqp_queries_unchanged() {
        let (signer, _) = signer();
        let query = TrqpQueryRequest {
            authority_id: "did:example:authority".to_string(),
            entity_id: "did:example:entity".to_string(),
            action: "is".to_string(),
            resource: "ownedAgent".to_string(),
        };
        for transport in [RegistryTransport::ConnectionPoint, RegistryTransport::AdminDid(signer)] {
            let (message, _) = transport
                .request(&RegistryOperation::QueryRecognition(&query), GATEWAY, REGISTRY)
                .await
                .expect("request");
            assert_eq!(message.typ, trqp::QUERY_RECOGNITION);
            assert_eq!(message.body["entity_id"], json!("did:example:entity"));
            assert!(
                message
                    .body
                    .get("proof")
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn test_connection_point_write_uses_tr_admin() {
        let record = record();
        let (message, thread_id) = RegistryTransport::ConnectionPoint
            .request(&RegistryOperation::CreateRecord(&record), GATEWAY, REGISTRY)
            .await
            .expect("request");
        assert_eq!(message.typ, tr_admin::CREATE_RECORD);
        assert_eq!(message.body["record_type"], json!("authorization"));
        assert!(is_request_thread(&thread_id));
    }

    #[tokio::test]
    async fn test_admin_did_has_no_reference_fields() {
        let (signer, _) = signer();
        let request = CreateReferenceFieldRequest {
            id: "did:example:entity".to_string(),
            field_type: ReferenceFieldType::Entity,
            name: "Agent".to_string(),
            description: None,
            context: None,
        };
        let refused = RegistryTransport::AdminDid(signer)
            .request(&RegistryOperation::CreateReferenceField(&request), GATEWAY, REGISTRY)
            .await;
        assert!(matches!(refused, Err(TrustRegistryError::Unsupported(_))), "{refused:?}");
    }

    #[test]
    fn test_admin_did_reads_a_put_response_as_the_written_record() {
        let (signer, _) = signer();
        let record = record();
        let reply = RegistryTransport::AdminDid(signer)
            .read_reply(
                &RegistryOperation::CreateRecord(&record),
                json!({
                    "id": "urn:uuid:reply",
                    "type": format!("{RECORD_PUT}#response"),
                    "payload": { "ok": true, "wasCreated": true },
                }),
            )
            .unwrap();
        let written: TrAdminRecordResponse = serde_json::from_value(reply).unwrap();
        assert_eq!(written.entity_id, "did:example:entity");
        assert_eq!(written.authority_id, "did:example:authority");
        assert_eq!(written.authorized, Some(false));
        assert_eq!(written.recognized, Some(true));
    }

    #[test]
    fn test_admin_did_refuses_a_reply_of_another_type_or_not_ok() {
        let (signer, _) = signer();
        let transport = RegistryTransport::AdminDid(signer);
        let record = record();
        let other_type = transport.read_reply(
            &RegistryOperation::CreateRecord(&record),
            json!({ "type": format!("{RECORD_DELETE}#response"), "payload": { "ok": true } }),
        );
        assert!(matches!(other_type, Err(TrustRegistryError::ParseError(_))), "{other_type:?}");

        let not_ok = transport.read_reply(
            &RegistryOperation::DeleteRecord(&record),
            json!({ "type": format!("{RECORD_DELETE}#response"), "payload": { "ok": false, "message": "kept" } }),
        );
        match not_ok {
            Err(TrustRegistryError::ProblemReport(code, message)) => {
                assert_eq!(code, RECORD_DELETE);
                assert_eq!(message, "kept");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn test_admin_did_reads_a_query_response_as_a_record_list() {
        let (signer, _) = signer();
        let reply = RegistryTransport::AdminDid(signer)
            .read_reply(
                &RegistryOperation::ListRecords(RecordPage::default()),
                json!({
                    "type": format!("{RECORD_QUERY}#response"),
                    "payload": {
                        "records": [{
                            "action": "is",
                            "authorityId": GATEWAY,
                            "entityId": "did:example:agent",
                            "resource": "ownedAgent",
                            "recordType": "recognition",
                            "recognized": true,
                            "context": {},
                        }],
                        "nextCursor": "c1",
                    },
                }),
            )
            .unwrap();
        let listed: TrAdminListRecordsResponse = serde_json::from_value(reply).unwrap();
        assert_eq!(listed.count, 1);
        assert_eq!(listed.records[0].entity_id, "did:example:agent");
        assert_eq!(listed.records[0].authority_id, GATEWAY);
        assert_eq!(listed.records[0].recognized, Some(true));
        assert_eq!(listed.records[0].authorized, None);
        assert_eq!(listed.records[0].context, None);
        assert_eq!(listed.next_cursor.as_deref(), Some("c1"), "the next page's cursor is kept");
    }

    #[test]
    fn test_connection_point_reply_is_passed_through() {
        let body = json!({ "count": 0, "records": [] });
        let reply = RegistryTransport::ConnectionPoint
            .read_reply(&RegistryOperation::ListRecords(RecordPage::default()), body.clone())
            .unwrap();
        assert_eq!(reply, body);
    }
}
