//! Trust Registry Connection-Point-Based Communication
//!
//! This module manages DIDComm communication with external trust registries
//! using a connection-point-based approach. Each trust registry gets its own
//! per-registry did:web identity. The trust registry service creates a connection
//! point with an OOB invitation URL, and this gateway accepts that invitation to
//! establish the connection.
//!
//! Follows the same patterns as gateway connection points in
//! src/gateways/connection_points/ but with trust-registry-specific types.

use affinidi_messaging_didcomm::Message as DIDCommMessage;
use affinidi_messaging_sdk::errors::TrustTaskRefusal;
use affinidi_tdk_common::secrets_resolver::secrets::Secret;
use reqwest::Method;
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock, oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use crate::comm::connection_health::ReconnectPolicy;
use crate::comm::didcomm::trust_registry::PollResult;

use super::did_manager::{DidMethod, generate_trust_registry_identity, load_trust_registry_secrets};
use super::store::TrustRegistryStore;
use super::transport::{
    AdminDidSigner, PERMISSION_DENIED, PUT_ALREADY_EXISTS, RecordPage, RegistryOperation, RegistryTransport,
    RegistryTransportKind,
};
use super::types::{
    CreateReferenceFieldRequest, TrAdminListRecordsResponse, TrAdminRecordRequest, TrAdminRecordResponse,
    TrProblemReport, TrqpAuthorizationResponse, TrqpQueryRequest, TrqpRecognitionResponse,
    TrustRegistryConnectionStatus, UpdateReferenceFieldRequest,
};
use crate::egress::{EgressError, EgressPolicy, bdd_egress_allowlist, guarded_send_inner};
use crate::gateways::connection_points::first_call_retry::FirstCallRetry;
use crate::mediators::utils::{fetch_mediator_did_from_url, set_acl_to_allow_everything_and_more};

// =============================================================================
// Trust Registry DIDComm Protocol Message Types
// =============================================================================

/// Problem report message type (DIDComm standard)
const MSG_TYPE_PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

/// Maximum number of preflight readiness polls after a fresh WebSocket is opened.
const WS_READY_MAX_ATTEMPTS: u8 = 5;
/// Time to wait for the WebSocket preflight check on each attempt.
const WS_READY_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// Back-off delay between failed preflight attempts.
const WS_READY_RETRY_DELAY: Duration = Duration::from_millis(300);
/// How long closing a connection waits for its websocket shutdown.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for a build requested by a manual, startup or promotion reconnect.
const RECONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// When a reconnected connection point that waits for confirmation is probed:
/// at once, then twice more while the mediator may still be busy.
#[cfg(not(test))]
const CONFIRMATION_DELAYS: [Duration; 3] = [Duration::ZERO, Duration::from_secs(10), Duration::from_secs(30)];
#[cfg(test)]
const CONFIRMATION_DELAYS: [Duration; 3] = [Duration::ZERO; 3];
/// Longest a build may run, covering the first-call repeat on a listed mediator;
/// a build still running then is aborted and fails, and the clients it has not
/// installed are shut down.
const BUILD_TIMEOUT: Duration = Duration::from_secs(90);
/// Longest wait for the mediator to admit a fresh DID before a query is sent.
const QUERY_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a connection's websocket may deliver nothing before a query checks
/// it with a status request first.
const PREFLIGHT_QUIET: Duration = Duration::from_secs(30);

/// Whether a query checks its connection with a status request before sending:
/// only once the websocket has been quiet for [`PREFLIGHT_QUIET`]. While
/// replies keep arriving the socket is evidently live, and a status request per
/// query would only add mediator load and, when the mediator is slow, tear
/// down a working connection.
fn needs_preflight(liveness: &Liveness) -> bool {
    !liveness.heard_within(PREFLIGHT_QUIET)
}

/// Refusal returned while this node is in Standby.
const STANDBY_REFUSAL: &str = "this node is in Standby and does not open trust registry connections";

/// The clients a build has created and not yet installed. Dropping it shuts
/// them down, so a build aborted at `BUILD_TIMEOUT` does not leave a mediator
/// websocket competing with the next build for the same DID.
pub(super) struct BuildClients {
    label: String,
    atms: std::sync::Mutex<Vec<Arc<affinidi_messaging_sdk::ATM>>>,
}

impl BuildClients {
    fn new(label: &str) -> Self {
        Self {
            label: label.to_string(),
            atms: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub(super) fn hold(
        &self,
        client: &crate::comm::didcomm::client::DIDCommClient,
    ) {
        self.atms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(client.atm()));
    }

    /// Hand the held clients over to the connection map, which closes them from here on.
    fn release(&self) {
        self.atms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl Drop for BuildClients {
    fn drop(&mut self) {
        let atms = std::mem::take(
            self.atms
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if atms.is_empty() {
            return;
        }
        debug!("Shutting down {} uninstalled client(s) of the trust registry build for {}", atms.len(), self.label);
        #[cfg(test)]
        super::test_builds::record_shutdown(&self.label);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        for atm in atms {
            runtime.spawn(async move { atm.graceful_shutdown().await });
        }
    }
}

/// Connection protocol message types
#[allow(dead_code)]
pub(crate) mod connection {
    pub const SETUP: &str = "https://affinidi.com/didcomm/protocols/connection/1.0/setup";
    pub const SETUP_RECEIVED: &str = "https://affinidi.com/didcomm/protocols/connection/1.0/setup/received";
    pub const SETUP_APPROVED: &str = "https://affinidi.com/didcomm/protocols/connection/1.0/setup/approved";
}

/// Problem-report code a trust registry returns when a write collides with existing state.
pub const TR_CONFLICT_CODE: &str = "e.p.msg.conflict";

// =============================================================================
// Connection Types
// =============================================================================

/// The identity and route of a registry the gateway has just connected to
pub struct RegistryConnectionInfo {
    /// The gateway's per-registry DID
    pub our_did: String,
    /// The trust registry's DID the gateway sends to
    pub registry_did: String,
    /// Mediator URL extracted from an OOB invitation; none for an admin DID
    pub mediator_url: Option<String>,
    /// Mediator DID resolved from the mediator URL
    pub mediator_did: String,
    /// The canonical DID of the trust registry (from OOB URL `main_did` query param)
    pub main_did: Option<String>,
    /// Reports `creation_failed` for `our_did` unless the caller reports `created`
    /// once the registry's record is saved.
    pub announcement: crate::event_hook::CreationGuard,
}

/// Parsed data from an OOB invitation URL
struct ParsedOobInvitation {
    /// The inviter's DID (from the OOB invitation `from` field)
    inviter_did: String,
    /// Mediator DID resolved from the mediator URL
    mediator_did: String,
    /// Mediator URL extracted from the OOB invitation URL path
    mediator_url: String,
    /// The canonical DID of the trust registry (from OOB URL `main_did` query param, base64-decoded)
    main_did: Option<String>,
}

/// An active per-registry connection to a trust registry
#[derive(Clone)]
pub(crate) struct TrustRegistryConnection {
    /// Trust registry ID
    pub(crate) trust_registry_id: String,
    /// Our per-registry did:web
    pub(crate) our_did: String,
    /// The trust registry's DID (target for messages)
    pub(crate) registry_did: String,
    /// The canonical DID of the trust registry (used for connection lookup by DID)
    pub(crate) main_did: Option<String>,
    /// Mediator DID for routing
    pub(crate) mediator_did: String,
    /// Whether this is a temporary connection for querying public registries
    #[allow(dead_code)]
    pub(crate) is_temporary: bool,
    /// The wire form of this connection's requests
    pub(crate) transport: RegistryTransport,
    /// DIDComm client (wraps ATM + profile)
    pub(crate) client: crate::comm::didcomm::client::DIDCommClient,
    /// In-flight query response waiters keyed by DIDComm thread id (`thid`).
    /// Shared across clones so the single stream reader can deliver a response
    /// to whichever `send_and_await` call registered that thread.
    pub(crate) response_waiters: ResponseWaiters,
    /// When the mediator websocket last delivered a message on this connection.
    pub(crate) liveness: Liveness,
}

/// When a connection's mediator websocket last delivered a message, shared
/// across clones. A new connection has not been heard from, so its first query
/// waits for the mediator to admit the socket.
#[derive(Clone, Default)]
pub(crate) struct Liveness(Arc<std::sync::Mutex<Option<Instant>>>);

impl Liveness {
    pub(crate) fn heard(&self) {
        if let Ok(mut last) = self.0.lock() {
            *last = Some(Instant::now());
        }
    }

    /// Treat the websocket as quiet, so the next query checks it first.
    pub(crate) fn forget(&self) {
        if let Ok(mut last) = self.0.lock() {
            *last = None;
        }
    }

    /// [`Self::forget`], unless the websocket delivered something at or after
    /// `since`: a socket still delivering is slow, not dead.
    fn forget_unless_heard_since(
        &self,
        since: Instant,
    ) {
        if let Ok(mut last) = self.0.lock()
            && last.is_none_or(|last| last < since)
        {
            *last = None;
        }
    }

    /// Whether the websocket delivered something at or after `since`.
    fn heard_since(
        &self,
        since: Instant,
    ) -> bool {
        self.0
            .lock()
            .is_ok_and(|last| last.is_some_and(|last| last >= since))
    }

    pub(super) fn heard_within(
        &self,
        window: Duration,
    ) -> bool {
        self.0
            .lock()
            .is_ok_and(|last| last.is_some_and(|last| last.elapsed() < window))
    }
}

/// Maps an in-flight query's `thid` to the oneshot that its `send_and_await`
/// caller is awaiting. The stream reader delivers responses here.
pub(crate) type ResponseWaiters = Arc<Mutex<HashMap<String, oneshot::Sender<PollResult>>>>;

/// Starts the thread id of every request `send_and_await` sends, so the reader
/// can tell a late reply to one of them from the registry rejecting the gateway,
/// however long ago and on whichever connection the request was sent.
pub(crate) const REQUEST_THREAD_PREFIX: &str = "ag-req-";

/// Whether `thid` is the thread of a request `send_and_await` sent.
pub(crate) fn is_request_thread(thid: &str) -> bool {
    thid.starts_with(REQUEST_THREAD_PREFIX)
}

/// A query thread that `send_and_await` is waiting on. Unless a response was
/// delivered to it, dropping it removes its waiter, however the query was
/// abandoned: by its own deadline, by a caller's outer timeout dropping the
/// future, or by the reader closing.
struct PendingQuery {
    waiters: ResponseWaiters,
    thid: String,
    answered: bool,
    /// Set while the query is being forwarded or awaits its answer, and taken
    /// once `send_and_await` settles it. Still set on drop, the query was
    /// cancelled, as by a Trust Check's own timeout, at that stage.
    in_flight: Option<InFlight>,
}

/// Whether a background retry's attempt builds: see
/// [`TrustRegistryListenerManager::begin_recovery_attempt`].
#[derive(Debug, PartialEq, Eq)]
enum RecoveryStart {
    Build,
    /// The store failed; another attempt follows on the backoff.
    RetryLater,
    /// The store no longer holds the registry; its retry ends.
    Gone,
}

tokio::task_local! {
    /// When the Trust Check running a query gives up on it, set by the Trust
    /// Check executor around its own timeout. A query dropped from then on was
    /// cut short by that timeout, not cancelled by its caller.
    pub(crate) static TRUST_CHECK_DEADLINE: Instant;
}

/// When a query with `deadline` runs out of time: then, or at its Trust
/// Check's timeout when that comes first.
fn gives_up_at(deadline: Instant) -> Instant {
    TRUST_CHECK_DEADLINE
        .try_with(|trust_check| deadline.min(*trust_check))
        .unwrap_or(deadline)
}

/// The `trust_registry_id` metric label of every temporary connection.
pub(super) const TEMPORARY_METRIC_LABEL: &str = "temporary";

/// A query `send_and_await` has not settled yet.
struct InFlight {
    metric_label: String,
    liveness: Liveness,
    sent_at: Instant,
    forwarded: bool,
    /// When the query runs out of time: its own deadline, or its Trust
    /// Check's timeout when that comes first.
    gives_up_at: Instant,
}

impl InFlight {
    /// A query that gave up: the next query checks a websocket that delivered
    /// nothing since this one was sent, and a forward that ran out of time is
    /// counted as the mediator stalling it.
    fn give_up(
        self,
        timed_out: bool,
    ) {
        if timed_out && !self.forwarded {
            crate::metrics::backends::prometheus::track_trust_registry_mediator_limited(
                &self.metric_label,
                super::types::MediatorLimit::ForwardTimeout,
            );
        }
        self.liveness
            .forget_unless_heard_since(self.sent_at);
    }
}

impl Drop for PendingQuery {
    /// A query dropped once it ran out of time gave up as a timed-out one
    /// does. One dropped earlier, as when its caller hangs up or the gateway
    /// shuts down, says nothing about the connection and changes nothing.
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take()
            && Instant::now() >= in_flight.gives_up_at
        {
            in_flight.give_up(true);
        }
        if self.answered {
            return;
        }
        if let Ok(mut waiters) = self.waiters.try_lock() {
            waiters.remove(&self.thid);
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (waiters, thid) = (self.waiters.clone(), std::mem::take(&mut self.thid));
            runtime.spawn(async move {
                waiters
                    .lock()
                    .await
                    .remove(&thid);
            });
        }
    }
}

/// Register a waiter for `thid`, returning the receiver the caller awaits.
async fn register_waiter_in(
    waiters: &ResponseWaiters,
    thid: String,
) -> oneshot::Receiver<PollResult> {
    let (tx, rx) = oneshot::channel();
    waiters
        .lock()
        .await
        .insert(thid, tx);
    rx
}

/// Deliver a response to the waiter for `thid`. Returns `true` when a waiter
/// was found and the value was sent (i.e. the receiver had not been dropped).
async fn deliver_response_in(
    waiters: &ResponseWaiters,
    thid: &str,
    result: PollResult,
) -> bool {
    let sender = waiters
        .lock()
        .await
        .remove(thid);
    match sender {
        Some(tx) => tx.send(result).is_ok(),
        None => false,
    }
}

impl TrustRegistryConnection {
    /// Register a waiter for `thid`, returning the receiver the caller awaits.
    async fn register_waiter(
        &self,
        thid: String,
    ) -> oneshot::Receiver<PollResult> {
        register_waiter_in(&self.response_waiters, thid).await
    }

    /// Deliver a response to the waiter registered for `thid`. Returns `true`
    /// when a waiter was found (and consumed), `false` otherwise.
    pub(crate) async fn deliver_response(
        &self,
        thid: &str,
        result: PollResult,
    ) -> bool {
        deliver_response_in(&self.response_waiters, thid, result).await
    }

    /// Drop every pending waiter so their receivers resolve with a
    /// `RecvError`. Called when the stream reader exits (disconnect) so
    /// outstanding queries fail fast instead of blocking until timeout.
    pub(crate) async fn fail_all_waiters(&self) {
        self.response_waiters
            .lock()
            .await
            .clear();
    }

    /// Fail every pending waiter and stop this connection's mediator websocket.
    ///
    /// Dropping the client is not enough: the SDK keeps its websocket task
    /// alive and reconnecting, so a replaced or removed connection that is not
    /// closed competes with its successor for the mediator's single websocket
    /// per DID.
    async fn close(&self) {
        self.fail_all_waiters().await;
        let atm = Arc::clone(self.client.atm());
        let shutdown = tokio::spawn(async move { atm.graceful_shutdown().await });
        if tokio::time::timeout(CLOSE_TIMEOUT, shutdown)
            .await
            .is_err()
        {
            warn!(
                "Trust registry '{}': websocket shutdown still running after {:?}, continuing in the background",
                self.trust_registry_id, CLOSE_TIMEOUT
            );
        }
    }

    /// Whether `other` is this same connection, i.e. shares its DIDComm client.
    fn is_same_client(
        &self,
        other: &TrustRegistryConnection,
    ) -> bool {
        Arc::ptr_eq(self.client.atm(), other.client.atm())
    }

    /// The `trust_registry_id` label this connection's metrics carry: its
    /// registry's id, or one fixed label for every temporary connection, whose
    /// throwaway id would add a series per connection.
    pub(super) fn metric_label(&self) -> &str {
        if self.is_temporary {
            TEMPORARY_METRIC_LABEL
        } else {
            &self.trust_registry_id
        }
    }

    /// Whether this connection is addressed to `did`, by its canonical or transport DID.
    pub(super) fn serves(
        &self,
        did: &str,
    ) -> bool {
        self.main_did.as_deref() == Some(did) || self.registry_did == did
    }
}

/// Which trust registry a request goes to.
#[derive(Clone, Copy, Debug)]
pub enum RegistryAddress<'a> {
    /// The stored registry with this id, over its own connection only.
    Stored(&'a str),
    /// The stored registry with this id, over its own connection only, when it
    /// is `tenant_id`'s own or an appliance-wide one. Another tenant's registry,
    /// whose connection speaks as that tenant's DID, is not found.
    StoredFor { id: &'a str, tenant_id: Option<&'a str> },
    /// The registry with this DID, for a resource of `tenant_id`: the tenant's
    /// own stored registry with that DID, else an appliance-wide one, else a
    /// temporary connection. Never another tenant's registry, whose connection
    /// signs as that tenant's DID. Only TRQP queries reach a registry reached
    /// by admin DID this way.
    Did { did: &'a str, tenant_id: Option<&'a str> },
}

impl std::fmt::Display for RegistryAddress<'_> {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::Stored(id) | Self::StoredFor { id, .. } => write!(f, "trust registry '{id}'"),
            Self::Did { did, .. } => write!(f, "trust registry {did}"),
        }
    }
}

/// How many records one page of a listing asks a registry reached by admin DID
/// for: the most it serves in a page.
const LIST_PAGE_LIMIT: u32 = 200;
/// How many pages one listing reads before it stops and reports the rest unread.
const MAX_LIST_PAGES: usize = 20;
/// How many records one listing keeps, however many a registry answers with.
const MAX_LIST_RECORDS: usize = LIST_PAGE_LIMIT as usize * MAX_LIST_PAGES;

/// Whether an answer to a one-record query under the gateway's own DID says
/// the registry lists that DID as an admin: any answer does, a refusal with
/// `permissionDenied` says it does not, and every other failure says nothing.
fn admin_access_from<T>(answer: Result<T, TrustRegistryError>) -> Result<bool, TrustRegistryError> {
    match answer {
        Ok(_) => Ok(true),
        Err(e) if e.is_permission_denied() => Ok(false),
        Err(e) => Err(e),
    }
}

/// How long one listing may take, across all its pages.
const LIST_DEADLINE: Duration = Duration::from_secs(30);

/// Read a listing page by page with `fetch`, which is given the cursor of the
/// page to read and the time left until `deadline`, until a page has no next
/// cursor or [`MAX_LIST_PAGES`] were read. A listing that runs out of time
/// after its first page stops there, and one whose pages hold more than
/// [`MAX_LIST_RECORDS`] keeps only that many and is marked capped. The result
/// keeps the cursor of the first page left unread.
async fn read_pages<F, Fut>(
    deadline: Instant,
    mut fetch: F,
) -> Result<TrAdminListRecordsResponse, TrustRegistryError>
where
    F: FnMut(Option<String>, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<TrAdminListRecordsResponse, TrustRegistryError>>,
{
    let mut records = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..MAX_LIST_PAGES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let listed = match fetch(cursor.clone(), remaining).await {
            Ok(listed) => listed,
            Err(TrustRegistryError::Timeout(reason)) if page > 0 => {
                debug!(pages = page, reason = %reason, "A trust registry listing ran out of time");
                break;
            }
            Err(e) => return Err(e),
        };
        let room = MAX_LIST_RECORDS - records.len();
        if listed.records.len() > room {
            debug!(
                pages = page + 1,
                kept = MAX_LIST_RECORDS,
                "A trust registry listing holds more records than one listing keeps"
            );
            records.extend(
                listed
                    .records
                    .into_iter()
                    .take(room),
            );
            return Ok(TrAdminListRecordsResponse {
                count: records.len(),
                records,
                next_cursor: cursor,
                capped: true,
            });
        }
        records.extend(listed.records);
        match listed.next_cursor {
            None => {
                cursor = None;
                break;
            }
            Some(next) if cursor.as_deref() == Some(next.as_str()) => {
                return Err(TrustRegistryError::ParseError(
                    "the registry answered a page with its own cursor".to_string(),
                ));
            }
            Some(next) => cursor = Some(next),
        }
    }
    Ok(TrAdminListRecordsResponse {
        count: records.len(),
        records,
        next_cursor: cursor,
        capped: false,
    })
}

/// Error type for trust registry communication
#[derive(Clone, Debug, Error)]
pub enum TrustRegistryError {
    #[error("Trust registry not found: {0}")]
    NotFound(String),
    #[error("No connection established: {0}")]
    NoConnection(String),
    #[error("Connection error: {0}")]
    ConnectionError(String),
    #[error("Send error: {0}")]
    SendError(String),
    #[error("Timeout: {0}")]
    Timeout(String),
    #[error("Problem report [{0}]: {1}")]
    ProblemReport(String, String),
    #[error("Parse error: {0}")]
    ParseError(String),
    #[error("Stale connection: {0}")]
    StaleConnection(String),
    #[error("Not supported: {0}")]
    Unsupported(String),
    #[error("Mediator refusal [{0}]: {1}")]
    MediatorRefusal(String, String),
}

impl TrustRegistryError {
    /// True only for a refusal whose code says a record already holds the key
    /// written: [`TR_CONFLICT_CODE`] or [`PUT_ALREADY_EXISTS`]. A refusal the
    /// mediator sent counts too, since the mediator relays the registry's
    /// conflict under that code when it translates the registry's answer.
    pub fn is_conflict(&self) -> bool {
        matches!(
            self,
            Self::ProblemReport(code, _) | Self::MediatorRefusal(code, _)
                if code == TR_CONFLICT_CODE || code == PUT_ALREADY_EXISTS
        )
    }

    /// True only for a Trust Task refused because the gateway may not do what
    /// it asked. A refusal the mediator sent counts too, since the mediator
    /// relays the registry's verdict under that code when it translates the
    /// registry's answer.
    pub fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            Self::ProblemReport(code, _) | Self::MediatorRefusal(code, _) if code == PERMISSION_DENIED
        )
    }

    /// True for a refusal the mediator sent that carries the registry's own
    /// verdict, a conflict or a permission denied, which the mediator relays
    /// under the registry's code.
    pub fn relays_registry_verdict(&self) -> bool {
        matches!(self, Self::MediatorRefusal(..)) && (self.is_conflict() || self.is_permission_denied())
    }
}

fn problem_report_error(body: serde_json::Value) -> TrustRegistryError {
    match serde_json::from_value::<TrProblemReport>(body) {
        Ok(problem) => TrustRegistryError::ProblemReport(problem.code, problem.comment),
        Err(e) => TrustRegistryError::ParseError(format!("Failed to parse problem report: {}", e)),
    }
}

/// How much of a refusal's code and message reach an error string. The SDK
/// caps a refusal's `code` and `message` but keeps `details`, which is where
/// `mediator_code` reads from, exactly as the peer sent it, so this path caps
/// what it takes rather than resting on the SDK's own limits.
const MAX_REFUSAL_CODE_CHARS: usize = 256;
pub(super) const MAX_REFUSAL_MESSAGE_CHARS: usize = 2048;

/// Peer-chosen text cut to `max_chars`, so no field of a refusal can fill an
/// error string that is logged and recorded.
pub(super) fn capped(
    value: &str,
    max_chars: usize,
) -> String {
    value
        .chars()
        .take(max_chars)
        .collect()
}

/// The error a refusal produces when it arrives as the `trust-task-error`
/// document a mediator from v0.52 sends, rather than as a problem report. The
/// code is the one the mediator gives the same refusal in a problem report
/// (`details.mediatorCode`) when it translated one, so a code
/// [`TrustRegistryError::is_conflict`] knows is read the same in either form;
/// otherwise it is the Trust Tasks code as it arrived. A registry answering
/// with its own [`TR_CONFLICT_CODE`] in the new form would carry no mediator
/// code and would not be read as a conflict; none sends that form today.
fn refusal_error(refusal: &TrustTaskRefusal) -> TrustRegistryError {
    TrustRegistryError::ProblemReport(
        capped(refusal.mediator_code(), MAX_REFUSAL_CODE_CHARS),
        refusal
            .message
            .as_deref()
            .map(|message| capped(message, MAX_REFUSAL_MESSAGE_CHARS))
            .unwrap_or_default(),
    )
}

/// A new thread for a request to a trust registry.
pub(crate) fn new_request_thread() -> String {
    format!("{REQUEST_THREAD_PREFIX}{}", uuid::Uuid::new_v4())
}

/// A request to a trust registry on `thread_id`. Its id is that thread, so a
/// refusal naming the refused request by its id (`inResponseTo`) names a
/// thread the reader recognises as the gateway's.
pub(crate) fn thread_message(
    from: &str,
    to: &str,
    message_type: &str,
    body: serde_json::Value,
    thread_id: &str,
) -> DIDCommMessage {
    DIDCommMessage::build(thread_id.to_string(), message_type.to_string(), body)
        .from(from.to_string())
        .to(to.to_string())
        .thid(thread_id.to_string())
        .finalize()
}

/// Deserialise a registry response into the expected typed shape, returning
/// a [`TrustRegistryError::ParseError`] with a terse message. The raw
/// response body is logged separately at `debug!` (capped to 512 bytes)
/// so operators can distinguish schema drift, an unexpected error envelope,
/// or a `{}` reply from each other by raising the log level — without
/// leaking response bodies into error strings that may reach clients or
/// audit trails.
fn parse_registry_response<T: serde::de::DeserializeOwned>(
    response: serde_json::Value
) -> Result<T, TrustRegistryError> {
    serde_json::from_value::<T>(response.clone()).map_err(|e| {
        let preview = build_body_preview(&response);
        debug!(body = %preview, "TRQP response parse failure");
        TrustRegistryError::ParseError(format!("Failed to parse response: {}", e))
    })
}

/// Truncated, UTF-8-safe JSON preview of a registry response body, capped
/// at 512 bytes so a pathological reply can't blow up log lines.
fn build_body_preview(response: &serde_json::Value) -> String {
    let mut preview = serde_json::to_string(response).unwrap_or_else(|_| "<unprintable>".to_string());
    const MAX_PREVIEW_BYTES: usize = 512;
    if preview.len() > MAX_PREVIEW_BYTES {
        let mut end = MAX_PREVIEW_BYTES;
        while end > 0 && !preview.is_char_boundary(end) {
            end -= 1;
        }
        preview.truncate(end);
        preview.push_str("…(truncated)");
    }
    preview
}

/// True only when the body is a **literal** JSON object with zero keys
/// (`{}`). Used by the TRQP query paths as the sentinel some registries
/// emit on the "no matching record" case (spec violation, tolerated by
/// the gateway). Every other shape (`null`, `[]`, non-object, object
/// with echoed fields but no boolean) is deliberately NOT matched here
/// so genuine schema drift still surfaces as
/// [`TrustRegistryError::ParseError`].
fn is_empty_object(response: &serde_json::Value) -> bool {
    response
        .as_object()
        .is_some_and(|obj| obj.is_empty())
}

/// Poll the connection's preflight until the WebSocket is ready or attempts are exhausted.
pub(crate) async fn await_websocket_ready(client: &crate::comm::didcomm::client::DIDCommClient) {
    for attempt in 0..WS_READY_MAX_ATTEMPTS {
        if client
            .preflight_check(WS_READY_CHECK_TIMEOUT)
            .await
            .is_ok()
        {
            return;
        }
        if attempt + 1 < WS_READY_MAX_ATTEMPTS {
            tokio::time::sleep(WS_READY_RETRY_DELAY).await;
        }
    }
}

// =============================================================================
// Connection ownership
// =============================================================================

/// What a build is for: a stored registry by ID, or a temporary connection to a
/// public registry by its DID. At most one build runs per key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum BuildKey {
    Stored(String),
    Temporary(String),
}

/// How a build obtains its client.
enum BuildPlan {
    /// From the registry's stored keys. A Failed registry is rebuilt only when
    /// `allow_failed` is set, which only a manual reconnect does.
    Stored { allow_failed: bool },
    /// By accepting the registry's OOB invitation under a new identity.
    Oob { oob_url: String, did_method: DidMethod, extras: oneshot::Sender<SetupExtras> },
    /// By addressing the registry's DID through its mediator under a new
    /// identity, which the registry's operator lists as an admin.
    /// An identity it creates is handed to `kept` when its client then fails.
    /// `route` is the route as vetted just before, when it was; otherwise the
    /// build vets it.
    AdminDid {
        registry_did: String,
        mediator_did: String,
        did_method: DidMethod,
        route: Option<VettedRoute>,
        extras: oneshot::Sender<SetupExtras>,
        kept: oneshot::Sender<KeptIdentity>,
    },
    /// Under a throwaway identity, for a registry DID no stored registry has.
    Temporary,
}

impl BuildPlan {
    /// Whether this build sets a new registry up under a new identity.
    fn is_setup(&self) -> bool {
        matches!(self, Self::Oob { .. } | Self::AdminDid { .. })
    }

    /// Whether a live client for the key satisfies the request instead of a build.
    fn accepts_current(&self) -> bool {
        !self.is_setup()
    }
}

/// The identity an admin DID setup created before its client failed. Its keys
/// are stored, so the registry keeps the DID: the mediator's administrator can
/// admit it, and a reconnect builds from it rather than making another.
pub struct KeptIdentity {
    pub our_did: String,
    pub announcement: crate::event_hook::CreationGuard,
}

/// A failed setup, with the identity it kept when it got that far.
pub struct SetupError {
    pub error: TrustRegistryError,
    pub kept: Option<Box<KeptIdentity>>,
}

impl From<TrustRegistryError> for SetupError {
    fn from(error: TrustRegistryError) -> Self {
        Self { error, kept: None }
    }
}

/// The parts of a new registry's setup that do not live on the connection.
struct SetupExtras {
    mediator_url: Option<String>,
    announcement: crate::event_hook::CreationGuard,
}

type BuildOutcome = Result<TrustRegistryConnection, TrustRegistryError>;

/// A failed build, and whether the registry is retried in the background.
struct BuildFailure {
    error: TrustRegistryError,
    retry: bool,
}

impl BuildFailure {
    fn retry(error: TrustRegistryError) -> Self {
        Self { error, retry: true }
    }

    fn fatal(error: TrustRegistryError) -> Self {
        Self { error, retry: false }
    }
}

/// Builds in flight, and registries deleted while this process runs.
#[derive(Default)]
struct Ownership {
    builds: HashMap<BuildKey, watch::Receiver<Option<BuildOutcome>>>,
    deleted: HashSet<String>,
}

/// The scheduled background retry of a stored registry whose last build failed.
struct Retry {
    failures: u64,
    task: tokio::task::AbortHandle,
    /// When the background retry builds again; until then queries do not.
    due: Instant,
}

/// The live client a request can use, or the build it waits for.
#[derive(Clone)]
enum Pending {
    Ready(TrustRegistryConnection),
    Building(watch::Receiver<Option<BuildOutcome>>),
}

// =============================================================================
// Listener Manager
// =============================================================================

/// Manages per-registry DIDComm connections to trust registries.
///
/// Each trust registry gets its own connection with a unique did:web identity.
/// Connections are keyed by trust registry ID.
///
/// The manager is the only owner of those connections: every client is built
/// by one build per registry, which callers request and wait for, and installed
/// only while the node is Active and the registry is not deleted.
pub struct TrustRegistryListenerManager {
    /// Active connections keyed by trust registry ID
    connections: Arc<RwLock<HashMap<String, TrustRegistryConnection>>>,
    /// Domain for generating did:web identities
    domain: String,
    /// Base storage path for trust registry keys
    storage_path: PathBuf,
    /// Shared encrypted secrets store for per-registry DIDComm keys
    secrets_store: Option<Arc<dyn crate::secrets::SecretsStore>>,
    /// Default timeout for waiting on responses
    default_timeout: Duration,
    /// Optional trust registry store for reconnecting from persisted state
    store: RwLock<Option<Arc<dyn TrustRegistryStore>>>,
    /// DID:webvh identity store (shared with channel identity system)
    #[cfg(feature = "didwebvh")]
    didwebvh_identity_store: RwLock<Option<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>>,
    /// DID:webvh log storage (shared with channel identity system)
    #[cfg(feature = "didwebvh")]
    didwebvh_log_storage: RwLock<Option<Arc<dyn crate::storage::DidLogStorage>>>,
    /// Dashboard WebSocket broadcaster for connection-status changes, used by
    /// the per-connection stream readers.
    ws_state: RwLock<Option<crate::server::websocket::WsState>>,
    /// Per-registry stream reader tasks keyed by trust registry ID. Each reader
    /// is the sole consumer of its connection's mediator websocket.
    readers: Arc<RwLock<HashMap<String, tokio::task::AbortHandle>>>,
    /// Whether connections may be established; false while in Standby mode.
    listeners_active: Arc<AtomicBool>,
    /// Reports each stored registry's DID to the event hook receiver.
    event_hook: std::sync::OnceLock<Arc<crate::event_hook::EventHook>>,
    /// Tells whether a registry's mediator is one the directory lists.
    mediator_directory: std::sync::OnceLock<Arc<crate::event_hook::MediatorDirectory>>,
    /// Builds in flight and deleted registries. A client is installed only
    /// while this lock is held.
    ownership: Mutex<Ownership>,
    /// Background retries keyed by trust registry ID.
    retries: Mutex<HashMap<String, Retry>>,
    retry_policy: ReconnectPolicy,
    self_ref: Weak<Self>,
}

impl TrustRegistryListenerManager {
    /// Create a listener manager that retries failed builds by `retry_policy`.
    pub(crate) fn with_retry_policy(
        domain: String,
        storage_path: PathBuf,
        secrets_store: Option<Arc<dyn crate::secrets::SecretsStore>>,
        retry_policy: ReconnectPolicy,
    ) -> Arc<Self> {
        Arc::new_cyclic(|self_ref| Self {
            connections: Arc::new(RwLock::new(HashMap::new())),
            domain,
            storage_path,
            secrets_store,
            default_timeout: Duration::from_secs(10),
            store: RwLock::new(None),
            #[cfg(feature = "didwebvh")]
            didwebvh_identity_store: RwLock::new(None),
            #[cfg(feature = "didwebvh")]
            didwebvh_log_storage: RwLock::new(None),
            ws_state: RwLock::new(None),
            readers: Arc::new(RwLock::new(HashMap::new())),
            listeners_active: Arc::new(AtomicBool::new(true)),
            event_hook: std::sync::OnceLock::new(),
            mediator_directory: std::sync::OnceLock::new(),
            ownership: Mutex::new(Ownership::default()),
            retries: Mutex::new(HashMap::new()),
            retry_policy,
            self_ref: self_ref.clone(),
        })
    }

    /// Attach the event hook and the mediator directory, so a stored registry's DID
    /// is announced before the gateway first contacts its mediator.
    pub fn set_event_hook(
        &self,
        hook: Option<Arc<crate::event_hook::EventHook>>,
        directory: Option<Arc<crate::event_hook::MediatorDirectory>>,
    ) {
        if let Some(hook) = hook {
            let _ = self.event_hook.set(hook);
        }
        if let Some(directory) = directory {
            let _ = self
                .mediator_directory
                .set(directory);
        }
    }

    /// Tell the event hook receiver that `trust_registry`'s DID is no longer used.
    pub fn announce_deleted(
        &self,
        trust_registry: &super::types::TrustRegistry,
    ) {
        if let (Some(hook), Some(our_did), Some(mediator_did)) =
            (self.event_hook.get(), &trust_registry.our_did, &trust_registry.mediator_did)
        {
            hook.emit(
                crate::event_hook::EventKind::Deleted,
                trust_registry_payload(&trust_registry.id, mediator_did, our_did),
            );
        }
    }

    /// Set the trust registry store for reconnecting from persisted state.
    /// Called after the store is initialized in the orchestrator.
    pub async fn set_store(
        &self,
        store: Arc<dyn TrustRegistryStore>,
    ) {
        *self.store.write().await = Some(store);
    }

    /// Return the currently attached trust-registry store, if any.
    /// Used by the Trust Recorder stage to resolve `trust_registry_id` →
    /// TR DID without re-plumbing the store as a separate dependency.
    pub async fn store(&self) -> Option<Arc<dyn TrustRegistryStore>> {
        self.store
            .read()
            .await
            .clone()
    }

    /// The DID resolvers the connections' clients pack messages with.
    pub async fn tdk_states(&self) -> Vec<Arc<affinidi_tdk_common::TDKSharedState>> {
        self.connections
            .read()
            .await
            .values()
            .map(|connection| Arc::clone(connection.client.tdk_state()))
            .collect()
    }

    /// Attach the dashboard WebSocket broadcaster so stream readers can push
    /// connection-status changes. Called once during orchestrator init.
    pub async fn set_ws_state(
        &self,
        ws_state: crate::server::websocket::WsState,
    ) {
        *self.ws_state.write().await = Some(ws_state);
    }

    /// Ensure a stream reader is running for `trust_registry_id` (idempotent).
    ///
    /// The reader is the sole consumer of the connection's mediator websocket:
    /// it demultiplexes query responses to `send_and_await` waiters and drives
    /// setup/approval status transitions. Safe to call after every
    /// connection-creation site; a second call while a reader is live is a no-op.
    pub(crate) async fn spawn_reader(
        &self,
        trust_registry_id: &str,
    ) {
        let mut readers = self.readers.write().await;
        if readers.contains_key(trust_registry_id) {
            return;
        }

        let connections = self.connections.clone();
        let store = self
            .store
            .read()
            .await
            .clone();
        let ws_state = self
            .ws_state
            .read()
            .await
            .clone();
        let tr_id = trust_registry_id.to_string();
        let readers_ref = self.readers.clone();
        let tr_id_for_task = tr_id.clone();

        let handle = tokio::spawn(async move {
            super::reader::run(connections, tr_id_for_task.clone(), store, ws_state).await;
            readers_ref
                .write()
                .await
                .remove(&tr_id_for_task);
        });

        readers.insert(tr_id, handle.abort_handle());
    }

    /// Abort the stream reader for `trust_registry_id`, if one is running.
    pub(crate) async fn stop_reader(
        &self,
        trust_registry_id: &str,
    ) {
        if let Some(handle) = self
            .readers
            .write()
            .await
            .remove(trust_registry_id)
        {
            handle.abort();
            debug!("TR reader: aborted for '{}'", trust_registry_id);
        }
    }

    pub fn is_active(&self) -> bool {
        self.listeners_active
            .load(Ordering::SeqCst)
    }

    pub fn activate(&self) {
        let was_active = self
            .listeners_active
            .swap(true, Ordering::SeqCst);
        if !was_active {
            info!("Trust registry listeners activated");
        }
    }

    pub fn deactivate(&self) {
        let was_active = self
            .listeners_active
            .swap(false, Ordering::SeqCst);
        if was_active {
            info!("Trust registry listeners deactivated");
        }
    }

    /// Migrates every `did:webvh` registry's DIDComm key off the operator-facing secrets
    /// store onto disk. Idempotent; returns the count migrated. Post-fix registries are no-ops.
    #[cfg(feature = "didwebvh")]
    pub async fn migrate_didcomm_secrets_to_disk(&self) -> usize {
        let store = match self
            .store
            .read()
            .await
            .as_ref()
        {
            Some(store) => store.clone(),
            None => return 0,
        };
        let identity_store = match self
            .didwebvh_identity_store
            .read()
            .await
            .as_ref()
        {
            Some(id_store) => id_store.clone(),
            None => return 0,
        };
        let Some(secrets_store) = self.secrets_store.clone() else {
            return 0;
        };

        let registries = match store.list_all().await {
            Ok(registries) => registries,
            Err(e) => {
                error!("Trust registry: failed to list registries for secret migration: {}", e);
                return 0;
            }
        };

        let mut migrated = 0usize;
        for tr in registries {
            let Some(our_did) = tr.our_did.as_deref() else {
                continue;
            };
            if !our_did.starts_with("did:webvh:") {
                continue;
            }
            match super::did_manager::migrate_didcomm_secret_to_disk(
                &identity_store,
                &secrets_store,
                &self.storage_path,
                &tr.id,
                our_did,
            )
            .await
            {
                Ok(true) => migrated += 1,
                Ok(false) => {}
                Err(e) => warn!("Trust registry: secret migration failed for '{}': {}", tr.id, e),
            }
        }
        migrated
    }

    /// Reconnect every reconnectable trust registry from persisted state,
    /// including one Failed for a temporary reason, whose background retry a
    /// restart or a spell in Standby ended; a rejected registry still waits for
    /// a manual reconnect. A failed attempt goes on retrying in the background.
    /// Idempotent: registries that already have a live connection are skipped.
    /// Returns the number of registries newly reconnected.
    pub async fn reconnect_all_from_store(&self) -> usize {
        // Runs before reconnect so migrated webvh keys load from disk below.
        #[cfg(feature = "didwebvh")]
        {
            let migrated = self
                .migrate_didcomm_secrets_to_disk()
                .await;
            if migrated > 0 {
                info!("Trust registry: migrated {} DIDComm secret(s) off the secrets store to disk", migrated);
            }
        }

        let store = {
            let guard = self.store.read().await;
            match guard.as_ref() {
                Some(store) => store.clone(),
                None => {
                    warn!("Trust registry: reconnection skipped, no store configured");
                    return 0;
                }
            }
        };

        let registries = match store.list_all().await {
            Ok(registries) => registries,
            Err(e) => {
                error!("Trust registry: failed to list registries for reconnection: {}", e);
                return 0;
            }
        };

        let mut reconnected = 0usize;
        let mut awaiting_confirmation = Vec::new();
        for tr in registries {
            let temporarily_failed = tr.connection_status == TrustRegistryConnectionStatus::Failed
                && tr.failure_kind == Some(super::types::FailureKind::Temporary);
            if !temporarily_failed
                && !matches!(
                    tr.connection_status,
                    TrustRegistryConnectionStatus::Connected
                        | TrustRegistryConnectionStatus::AwaitingApproval
                        | TrustRegistryConnectionStatus::Connecting
                )
            {
                continue;
            }

            if self
                .connections
                .read()
                .await
                .contains_key(&tr.id)
            {
                continue;
            }

            if tr.our_did.is_none() || tr.registry_did.is_none() || tr.mediator_did.is_none() {
                warn!(
                    "Trust registry: skipping reconnect for '{}' ({:?}), missing DID fields",
                    tr.id, tr.connection_status
                );
                continue;
            }

            if temporarily_failed {
                match self
                    .begin_recovery_attempt(&tr.id)
                    .await
                {
                    RecoveryStart::Build => {}
                    RecoveryStart::RetryLater => {
                        warn!(
                            "Trust registry: '{}' could not be shown Connecting; retrying it in the background",
                            tr.id
                        );
                        self.schedule_retry(&tr.id)
                            .await;
                        continue;
                    }
                    RecoveryStart::Gone => continue,
                }
            }
            let pending = match self
                .request_build(BuildKey::Stored(tr.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
                .await
            {
                Ok(pending) => pending,
                Err(e) => {
                    warn!("Trust registry: reconnect failed for '{}': {}", tr.id, e);
                    self.mark_temporarily_failed(&tr.id)
                        .await;
                    continue;
                }
            };
            match Self::await_build(pending.clone(), Some(Instant::now() + RECONNECT_TIMEOUT)).await {
                Ok(_) => {
                    info!("🔗 Trust registry: reconnected to '{}'", tr.id);
                    reconnected += 1;
                    if tr.awaits_confirmation() {
                        awaiting_confirmation.push(tr.id.clone());
                    }
                }
                Err(e) => {
                    warn!("Trust registry: reconnect failed for '{}': {}", tr.id, e);
                    self.mark_temporarily_failed_once_built(&tr.id, pending)
                        .await;
                }
            }
        }

        futures::future::join_all(
            awaiting_confirmation
                .iter()
                .map(|id| self.confirm_reconnected(id)),
        )
        .await;

        reconnected
    }

    /// Close every connection and stop every background retry. Call after
    /// [`Self::deactivate`]: a build that finishes afterwards sees the node
    /// inactive and closes its client instead of installing it.
    pub async fn disconnect_all(&self) -> usize {
        drop(self.ownership.lock().await);
        for (_, retry) in self
            .retries
            .lock()
            .await
            .drain()
        {
            retry.task.abort();
        }
        let ids: Vec<String> = self
            .connections
            .read()
            .await
            .keys()
            .cloned()
            .collect();
        let count = ids.len();
        futures::future::join_all(
            ids.iter()
                .map(|id| self.remove_connection(id)),
        )
        .await;
        count
    }

    /// Set the DID:webvh stores for identity creation.
    /// Called after the stores are initialized in the orchestrator.
    #[cfg(feature = "didwebvh")]
    pub async fn set_didwebvh_stores(
        &self,
        identity_store: Option<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>,
        log_storage: Option<Arc<dyn crate::storage::DidLogStorage>>,
    ) {
        *self
            .didwebvh_identity_store
            .write()
            .await = identity_store;
        *self
            .didwebvh_log_storage
            .write()
            .await = log_storage;
    }

    // =========================================================================
    // OOB Acceptance & Connection
    // =========================================================================

    /// Accept an OOB invitation from a trust registry and establish a connection.
    ///
    /// 1. Parses the OOB invitation URL to extract inviter's DID and mediator
    /// 2. Generates a per-registry did:web identity
    /// 3. Creates ATM instance and connects to the mediator
    /// 4. Sends connection-setup message with our secure DID
    /// 5. Polls for connection-accepted response with registry's secure DID
    /// 6. Registers the connection for future message exchange
    ///
    /// The owner runs the acceptance as the registry's build, so it is refused
    /// on a Standby node or for a deleted registry.
    pub async fn accept_oob_and_connect(
        &self,
        trust_registry_id: &str,
        oob_url: &str,
        did_method: &DidMethod,
    ) -> Result<RegistryConnectionInfo, TrustRegistryError> {
        let (extras, setup) = oneshot::channel();
        let plan = BuildPlan::Oob {
            oob_url: oob_url.to_string(),
            did_method: did_method.clone(),
            extras,
        };
        self.set_up(trust_registry_id, plan, setup)
            .await
    }

    /// Connect to the registry `registry_did` through `mediator_did` under a new
    /// per-registry identity, without a setup message: the registry admits the
    /// identity once its operator lists it in `ADMIN_DIDS`. Refused on a
    /// Standby node or for a deleted registry, as an OOB acceptance is. When the
    /// identity was created but its client failed, the error keeps it. A `route`
    /// vetted just before is used as it is; without one, the route is vetted.
    pub async fn connect_admin_did_and_wait(
        &self,
        trust_registry_id: &str,
        registry_did: &str,
        mediator_did: &str,
        did_method: &DidMethod,
        route: Option<VettedRoute>,
    ) -> Result<RegistryConnectionInfo, SetupError> {
        let (extras, setup) = oneshot::channel();
        let (kept, mut kept_identity) = oneshot::channel();
        let plan = BuildPlan::AdminDid {
            registry_did: registry_did.to_string(),
            mediator_did: mediator_did.to_string(),
            did_method: did_method.clone(),
            route,
            extras,
            kept,
        };
        self.set_up(trust_registry_id, plan, setup)
            .await
            .map_err(|error| SetupError {
                error,
                kept: kept_identity
                    .try_recv()
                    .ok()
                    .map(Box::new),
            })
    }

    /// Run a setup `plan` as the registry's build and wait for the connection it installs.
    async fn set_up(
        &self,
        trust_registry_id: &str,
        plan: BuildPlan,
        setup: oneshot::Receiver<SetupExtras>,
    ) -> Result<RegistryConnectionInfo, TrustRegistryError> {
        let pending = self
            .request_build(BuildKey::Stored(trust_registry_id.to_string()), plan, None)
            .await?;
        let connection = Self::await_build(pending, None).await?;
        let extras = setup.await.map_err(|_| {
            TrustRegistryError::ConnectionError(format!(
                "trust registry '{}' was connected by another build",
                trust_registry_id
            ))
        })?;
        Ok(RegistryConnectionInfo {
            our_did: connection.our_did,
            registry_did: connection.registry_did,
            mediator_url: extras.mediator_url,
            mediator_did: connection.mediator_did,
            main_did: connection.main_did,
            announcement: extras.announcement,
        })
    }

    /// Accept the OOB invitation and send connection-setup, returning the
    /// connection for the owner to install.
    async fn connect_oob(
        &self,
        trust_registry_id: &str,
        oob_url: &str,
        did_method: &DidMethod,
        clients: &BuildClients,
    ) -> Result<(TrustRegistryConnection, SetupExtras), TrustRegistryError> {
        #[cfg(test)]
        if let Some(built) = super::test_builds::run(trust_registry_id, clients).await {
            let client = built.map_err(TrustRegistryError::ConnectionError)?;
            let our_did = format!("did:example:gateway-{}", trust_registry_id);
            let mediator_did = "did:example:mediator".to_string();
            let announcement = crate::event_hook::CreationGuard::start(
                self.event_hook.get().cloned(),
                trust_registry_payload(trust_registry_id, &mediator_did, &our_did),
            );
            let connection = TrustRegistryConnection {
                trust_registry_id: trust_registry_id.to_string(),
                our_did,
                registry_did: format!("did:example:registry-{}", trust_registry_id),
                main_did: None,
                mediator_did,
                is_temporary: false,
                transport: RegistryTransport::ConnectionPoint,
                client,
                response_waiters: Arc::new(Mutex::new(HashMap::new())),
                liveness: Default::default(),
            };
            let extras = SetupExtras {
                mediator_url: Some("https://mediator.example".to_string()),
                announcement,
            };
            return Ok((connection, extras));
        }

        info!("Accepting OOB invitation for trust registry '{}': {}", trust_registry_id, oob_url);

        // Step 1: Fetch and parse OOB invitation
        let parsed_oob = parse_oob_invitation(oob_url)
            .await
            .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to parse OOB invitation: {}", e)))?;

        let inviter_did = parsed_oob.inviter_did;
        let mediator_did = parsed_oob.mediator_did;
        let mediator_url = parsed_oob.mediator_url;
        let main_did = parsed_oob.main_did;

        info!(
            "OOB invitation parsed:\n  Inviter DID: {}\n  Mediator DID: {}\n  Mediator URL: {}\n  Main DID: {:?}",
            inviter_did, mediator_did, mediator_url, main_did
        );

        // Step 2: Generate per-registry identity
        let (our_did, secrets, did_doc) = generate_trust_registry_identity(
            trust_registry_id,
            &self.domain,
            &self.storage_path,
            &mediator_url,
            &mediator_did,
            did_method.clone(),
            #[cfg(feature = "didwebvh")]
            self.didwebvh_identity_store
                .read()
                .await
                .clone(),
            #[cfg(feature = "didwebvh")]
            self.didwebvh_log_storage
                .read()
                .await
                .clone(),
        )
        .await
        .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to generate identity: {}", e)))?;

        info!("Generated per-registry identity: {}", our_did);

        // A retried setup can reuse the registry's DID, and the mediator allows
        // one websocket per DID.
        self.remove_connection(trust_registry_id)
            .await;

        let announcement = crate::event_hook::CreationGuard::start(
            self.event_hook.get().cloned(),
            trust_registry_payload(trust_registry_id, &mediator_did, &our_did),
        );
        let first_call_retry = crate::gateways::connection_points::first_call_retry::policy_for_listed(
            self.mediator_directory.get(),
            &mediator_did,
        )
        .await;

        // Step 3: Create DIDComm client and connect (pre-cache our DID doc to avoid HTTPS resolution)
        let client = create_tr_client(
            trust_registry_id,
            &our_did,
            &mediator_did,
            &secrets,
            None,
            &[(&our_did, &did_doc)],
            first_call_retry,
            clients,
        )
        .await
        .map_err(TrustRegistryError::ConnectionError)?;

        // Set ACL to allow messages from the trust registry
        set_acl_to_allow_everything_and_more(client.atm(), client.profile().clone())
            .await
            .map_err(|e| {
                warn!("Could not set ACL for trust registry: {:?}", e);
            })
            .ok();

        // Step 4: Send connection-setup message
        let setup_body = json!({
            "channel_did": our_did,
        });

        let message_id = uuid::Uuid::new_v4().to_string();
        let thread_id = uuid::Uuid::new_v4().to_string();

        let message = DIDCommMessage::build(message_id.clone(), connection::SETUP.to_string(), setup_body)
            .from(our_did.clone())
            .to(inviter_did.clone())
            .thid(thread_id.clone())
            .finalize();

        info!("Sending connection-setup to {} (thid: {})", inviter_did, thread_id);

        if let Err(e) = crate::comm::didcomm::trust_registry::pack_and_forward(
            &client,
            &message,
            &our_did,
            &inviter_did,
            &mediator_did,
        )
        .await
        {
            client
                .atm()
                .graceful_shutdown()
                .await;
            return Err(TrustRegistryError::SendError(e));
        }

        info!("✓ Connection setup sent to trust registry");

        // Step 5: Register the connection using the inviter DID as the registry DID.
        // The trust registry will process the setup asynchronously (approval flow).
        let connection = TrustRegistryConnection {
            trust_registry_id: trust_registry_id.to_string(),
            our_did,
            registry_did: inviter_did,
            main_did,
            mediator_did,
            is_temporary: false,
            transport: RegistryTransport::ConnectionPoint,
            client,
            response_waiters: Arc::new(Mutex::new(HashMap::new())),
            liveness: Default::default(),
        };

        info!("🔗 Trust registry '{}' connection established — awaiting registry-side approval", trust_registry_id);

        Ok((
            connection,
            SetupExtras {
                mediator_url: Some(mediator_url),
                announcement,
            },
        ))
    }

    /// Vet the mediator, generate the per-registry identity and open its client
    /// to the registry's mediator, returning the connection for the owner to
    /// install. Nothing is sent to the registry: whether it admits the identity
    /// is checked with [`Self::check_admin_access`]. When the client fails, the
    /// identity is handed to `kept`.
    #[allow(clippy::too_many_arguments)]
    async fn connect_admin_did(
        &self,
        trust_registry_id: &str,
        registry_did: &str,
        mediator_did: &str,
        did_method: &DidMethod,
        route: Option<VettedRoute>,
        kept: oneshot::Sender<KeptIdentity>,
        clients: &BuildClients,
    ) -> Result<(TrustRegistryConnection, SetupExtras), TrustRegistryError> {
        #[cfg(test)]
        let built = match super::test_builds::run(trust_registry_id, clients).await {
            Some(built) => Some(built),
            None => super::test_builds::run(registry_did, clients).await,
        };
        #[cfg(test)]
        if let Some(built) = built {
            let our_did = format!("did:example:gateway-{}", trust_registry_id);
            let announcement = crate::event_hook::CreationGuard::start(
                self.event_hook.get().cloned(),
                trust_registry_payload(trust_registry_id, mediator_did, &our_did),
            );
            let client = match built {
                Ok(client) => client,
                Err(reason) => {
                    let _ = kept.send(KeptIdentity { our_did, announcement });
                    return Err(TrustRegistryError::ConnectionError(reason));
                }
            };
            let signer = super::test_builds::admin_did_signer(&our_did);
            let connection = TrustRegistryConnection {
                trust_registry_id: trust_registry_id.to_string(),
                our_did,
                registry_did: registry_did.to_string(),
                main_did: None,
                mediator_did: mediator_did.to_string(),
                is_temporary: false,
                transport: RegistryTransport::AdminDid(signer),
                client,
                response_waiters: Arc::new(Mutex::new(HashMap::new())),
                liveness: Default::default(),
            };
            let extras = SetupExtras {
                mediator_url: None,
                announcement,
            };
            return Ok((connection, extras));
        }

        info!(
            trust_registry_id = %trust_registry_id,
            registry_did = %registry_did,
            mediator_did = %mediator_did,
            "Connecting to trust registry by admin DID"
        );
        let route = match route {
            Some(route) => route,
            None => {
                let vetted = self
                    .stored_vetted_versions(trust_registry_id)
                    .await?;
                self.vet_route(trust_registry_id, registry_did, mediator_did, &vetted)
                    .await?
            }
        };

        let (our_did, secrets, did_doc) = generate_trust_registry_identity(
            trust_registry_id,
            &self.domain,
            &self.storage_path,
            mediator_did,
            mediator_did,
            did_method.clone(),
            #[cfg(feature = "didwebvh")]
            self.didwebvh_identity_store
                .read()
                .await
                .clone(),
            #[cfg(feature = "didwebvh")]
            self.didwebvh_log_storage
                .read()
                .await
                .clone(),
        )
        .await
        .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to generate identity: {}", e)))?;
        let signer = AdminDidSigner::from_secrets(&our_did, &secrets)?;

        self.remove_connection(trust_registry_id)
            .await;

        let announcement = crate::event_hook::CreationGuard::start(
            self.event_hook.get().cloned(),
            trust_registry_payload(trust_registry_id, mediator_did, &our_did),
        );
        let first_call_retry = crate::gateways::connection_points::first_call_retry::policy_for_listed(
            self.mediator_directory.get(),
            mediator_did,
        )
        .await;
        let client = match create_tr_client(
            trust_registry_id,
            &our_did,
            mediator_did,
            &secrets,
            Some(route.mediator),
            &[(&our_did, &did_doc), (registry_did, &route.registry)],
            first_call_retry,
            clients,
        )
        .await
        {
            Ok(client) => client,
            Err(reason) => {
                warn!(trust_registry_id = %trust_registry_id, our_did = %our_did, "The mediator refused or did not answer the new identity; keeping it");
                let _ = kept.send(KeptIdentity { our_did, announcement });
                return Err(TrustRegistryError::ConnectionError(reason));
            }
        };

        set_acl_to_allow_everything_and_more(client.atm(), client.profile().clone())
            .await
            .map_err(|e| {
                warn!("Could not set ACL for trust registry: {:?}", e);
            })
            .ok();

        info!(trust_registry_id = %trust_registry_id, our_did = %our_did, "Trust registry identity created; awaiting the registry's admin listing");

        let connection = TrustRegistryConnection {
            trust_registry_id: trust_registry_id.to_string(),
            our_did,
            registry_did: registry_did.to_string(),
            main_did: None,
            mediator_did: mediator_did.to_string(),
            is_temporary: false,
            transport: RegistryTransport::AdminDid(signer),
            client,
            response_waiters: Arc::new(Mutex::new(HashMap::new())),
            liveness: Default::default(),
        };
        Ok((
            connection,
            SetupExtras {
                mediator_url: None,
                announcement,
            },
        ))
    }

    /// Rebuild a stored registry's client from its stored keys, for a manual
    /// reconnect. Replaces the current client even when it looks healthy, joins a
    /// build already running, ignores the background backoff and restarts it.
    /// A Failed registry is rebuilt too. The identity is never changed.
    pub async fn reconnect(
        &self,
        trust_registry_id: &str,
    ) -> Result<TrustRegistryConnection, TrustRegistryError> {
        debug!("Reconnecting to trust registry '{}'", trust_registry_id);
        self.clear_retry(trust_registry_id)
            .await;
        let current = self
            .connections
            .read()
            .await
            .get(trust_registry_id)
            .cloned();
        let pending = self
            .request_build(
                BuildKey::Stored(trust_registry_id.to_string()),
                BuildPlan::Stored { allow_failed: true },
                current.as_ref(),
            )
            .await?;
        Self::await_build(pending, Some(Instant::now() + RECONNECT_TIMEOUT)).await
    }

    /// Build a stored registry's client from its stored keys. The current
    /// client is closed only once the keys load, because the mediator allows one
    /// websocket per DID.
    async fn connect_stored(
        &self,
        registry: &super::types::TrustRegistry,
        clients: &BuildClients,
    ) -> Result<TrustRegistryConnection, BuildFailure> {
        let (Some(our_did), Some(registry_did), Some(mediator_did)) = (
            registry.our_did.as_deref(),
            registry
                .registry_did
                .as_deref(),
            registry
                .mediator_did
                .as_deref(),
        ) else {
            return Err(BuildFailure::fatal(TrustRegistryError::ConnectionError(format!(
                "trust registry '{}' has no stored identity; delete and recreate it",
                registry.id
            ))));
        };
        let connection = |client, transport| TrustRegistryConnection {
            trust_registry_id: registry.id.clone(),
            our_did: our_did.to_string(),
            registry_did: registry_did.to_string(),
            main_did: registry.main_did.clone(),
            mediator_did: mediator_did.to_string(),
            is_temporary: false,
            transport,
            client,
            response_waiters: Arc::new(Mutex::new(HashMap::new())),
            liveness: Default::default(),
        };

        #[cfg(test)]
        if let Some(built) = super::test_builds::run(&registry.id, clients).await {
            self.remove_connection(&registry.id)
                .await;
            let transport = match registry.transport {
                super::transport::RegistryTransportKind::ConnectionPoint => RegistryTransport::ConnectionPoint,
                super::transport::RegistryTransportKind::AdminDid => {
                    RegistryTransport::AdminDid(super::test_builds::admin_did_signer(our_did))
                }
            };
            return built
                .map(|client| connection(client, transport))
                .map_err(|e| BuildFailure::retry(TrustRegistryError::ConnectionError(e)));
        }

        let route = if registry.transport == RegistryTransportKind::AdminDid {
            Some(
                self.vet_route(&registry.id, registry_did, mediator_did, &registry.vetted_did_versions)
                    .await
                    .map_err(BuildFailure::retry)?,
            )
        } else {
            None
        };
        let (secrets, did_doc_to_cache) = self
            .load_stored_secrets(&registry.id, our_did, mediator_did)
            .await
            .map_err(BuildFailure::retry)?;
        let transport =
            RegistryTransport::for_stored(registry.transport, our_did, &secrets).map_err(BuildFailure::fatal)?;

        self.remove_connection(&registry.id)
            .await;

        let mut documents: Vec<(&str, &serde_json::Value)> = Vec::new();
        if let Some(doc) = did_doc_to_cache.as_ref() {
            documents.push((our_did, doc));
        }
        if let Some(route) = route.as_ref() {
            documents.push((registry_did, &route.registry));
        }
        let client = create_tr_client(
            &registry.id,
            our_did,
            mediator_did,
            &secrets,
            route
                .as_ref()
                .map(|route| route.mediator.clone()),
            &documents,
            FirstCallRetry::never(),
            clients,
        )
        .await
        .map_err(|e| BuildFailure::retry(TrustRegistryError::ConnectionError(e)))?;

        set_acl_to_allow_everything_and_more(client.atm(), client.profile().clone())
            .await
            .map_err(|e| {
                warn!("Could not set ACL for trust registry reconnection: {:?}", e);
            })
            .ok();

        Ok(connection(client, transport))
    }

    /// Vet the route of the registry `trust_registry_id` against the did:webvh
    /// versions vetted for it before, `vetted`, and record the versions vetted now.
    async fn vet_route(
        &self,
        trust_registry_id: &str,
        registry_did: &str,
        mediator_did: &str,
        vetted: &BTreeMap<String, String>,
    ) -> Result<VettedRoute, TrustRegistryError> {
        let route = vet_admin_did_route(registry_did, mediator_did, vetted).await?;
        if route.versions != *vetted {
            self.record_vetted_versions(trust_registry_id, &route.versions)
                .await;
        }
        Ok(route)
    }

    /// The did:webvh versions last vetted for the stored registry
    /// `trust_registry_id`: none without a store or a record, refused when the
    /// store cannot be read.
    async fn stored_vetted_versions(
        &self,
        trust_registry_id: &str,
    ) -> Result<BTreeMap<String, String>, TrustRegistryError> {
        let Some(store) = self.store().await else {
            return Ok(BTreeMap::new());
        };
        store
            .get(trust_registry_id)
            .await
            .map(|registry| {
                registry
                    .map(|registry| registry.vetted_did_versions)
                    .unwrap_or_default()
            })
            .map_err(|e| {
                warn!(trust_registry_id = %trust_registry_id, error = %e, "Reading the did:webvh versions vetted failed");
                TrustRegistryError::ConnectionError("the trust registry's record could not be read".to_string())
            })
    }

    /// Raise the stored registry's vetted did:webvh versions to `versions`. A
    /// failed write is logged: the versions vetted before stay in force.
    async fn record_vetted_versions(
        &self,
        trust_registry_id: &str,
        versions: &BTreeMap<String, String>,
    ) {
        let Some(store) = self.store().await else {
            return;
        };
        let versions = versions.clone();
        let raised = store
            .modify(
                trust_registry_id,
                Box::new(move |registry| raise_vetted_versions(&mut registry.vetted_did_versions, versions)),
            )
            .await;
        if let Err(e) = raised {
            warn!(trust_registry_id = %trust_registry_id, error = %e, "Recording the did:webvh versions vetted failed");
        }
    }

    /// Load a stored registry's DIDComm keys and the DID document to pre-cache.
    async fn load_stored_secrets(
        &self,
        trust_registry_id: &str,
        our_did: &str,
        mediator_did: &str,
    ) -> Result<(Vec<Secret>, Option<serde_json::Value>), TrustRegistryError> {
        // For did:webvh identities, prefer key material persisted on disk (parity
        // with connection points and did:web/did:peer). Registries created before
        // this kept the X25519 in the shared secrets store, so fall back to the
        // identity store when no disk key files exist.
        #[cfg(feature = "didwebvh")]
        let webvh_data = if our_did.starts_with("did:webvh:") {
            if let Ok(secrets) = load_trust_registry_secrets(trust_registry_id, &self.storage_path).await {
                let did_doc =
                    super::did_manager::build_did_web_document(our_did, &secrets, mediator_did).map_err(|e| {
                        TrustRegistryError::ConnectionError(format!("Failed to build DIDComm DID document: {}", e))
                    })?;
                Some((secrets, did_doc))
            } else {
                let identity_store = self
                    .didwebvh_identity_store
                    .read()
                    .await
                    .clone();
                let log_storage = self
                    .didwebvh_log_storage
                    .read()
                    .await
                    .clone();
                let secrets_store = self.secrets_store.clone();

                match (identity_store, log_storage) {
                    (Some(id_store), Some(_log_store)) => {
                        let secrets = super::did_manager::derive_didcomm_secrets_from_identity_store(
                            &id_store,
                            secrets_store.as_ref(),
                            our_did,
                        )
                        .await
                        .map_err(|e| {
                            TrustRegistryError::ConnectionError(format!(
                                "Failed to derive secrets from identity store: {}",
                                e
                            ))
                        })?;
                        // Build DIDComm-compatible DID document from secrets (uses correct did:webvh IDs)
                        let did_doc = super::did_manager::build_did_web_document(our_did, &secrets, mediator_did)
                            .map_err(|e| {
                                TrustRegistryError::ConnectionError(format!(
                                    "Failed to build DIDComm DID document: {}",
                                    e
                                ))
                            })?;
                        Some((secrets, did_doc))
                    }
                    _ => {
                        warn!("DID:webvh stores not available for reconnect, falling back to disk");
                        None
                    }
                }
            }
        } else {
            None
        };

        #[cfg(feature = "didwebvh")]
        let (secrets, did_doc_to_cache) = if let Some((secrets, did_doc)) = webvh_data {
            (secrets, Some(did_doc))
        } else {
            let secrets = load_trust_registry_secrets(trust_registry_id, &self.storage_path)
                .await
                .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to load secrets: {}", e)))?;
            let did_doc_to_cache = crate::storage::did_artifacts::read_did_document(
                &self
                    .storage_path
                    .join(trust_registry_id),
            )
            .await
            .ok()
            .flatten()
            .and_then(|content| serde_json::from_str::<serde_json::Value>(&content).ok());
            (secrets, did_doc_to_cache)
        };

        #[cfg(not(feature = "didwebvh"))]
        let (secrets, did_doc_to_cache) = {
            let secrets = load_trust_registry_secrets(trust_registry_id, &self.storage_path)
                .await
                .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to load secrets: {}", e)))?;
            let did_doc_to_cache = crate::storage::did_artifacts::read_did_document(
                &self
                    .storage_path
                    .join(trust_registry_id),
            )
            .await
            .ok()
            .flatten()
            .and_then(|content| serde_json::from_str::<serde_json::Value>(&content).ok());
            (secrets, did_doc_to_cache)
        };

        Ok((secrets, did_doc_to_cache))
    }

    /// Remove a connection by trust registry ID
    pub async fn remove_connection(
        &self,
        trust_registry_id: &str,
    ) {
        self.stop_reader(trust_registry_id)
            .await;
        let removed = {
            let mut connections = self.connections.write().await;
            connections.remove(trust_registry_id)
        };
        if let Some(connection) = removed {
            connection.close().await;
            info!("Removed connection for trust registry {}", trust_registry_id);
        }
    }

    /// Stop owning a deleted registry: builds still running for it close their
    /// client instead of installing it, later build requests are refused, its
    /// background retry stops, and its current connection is closed, failing the
    /// queries waiting on it.
    ///
    /// Returns once a build still running for it has finished, so its keys can
    /// be removed without that build writing them again.
    pub async fn delete_registry(
        &self,
        trust_registry_id: &str,
    ) {
        let running = {
            let mut ownership = self.ownership.lock().await;
            ownership
                .deleted
                .insert(trust_registry_id.to_string());
            ownership
                .builds
                .get(&BuildKey::Stored(trust_registry_id.to_string()))
                .cloned()
        };
        self.clear_retry(trust_registry_id)
            .await;
        self.remove_connection(trust_registry_id)
            .await;
        if let Some(running) = running {
            let _ = Self::await_build(Pending::Building(running), Some(Instant::now() + BUILD_TIMEOUT)).await;
        }
    }

    /// Own a registry again after its record could not be deleted, so the next
    /// query or reconnect can build it.
    pub async fn restore_registry(
        &self,
        trust_registry_id: &str,
    ) {
        self.ownership
            .lock()
            .await
            .deleted
            .remove(trust_registry_id);
    }

    /// Store `connection` under its registry id, closing any connection it
    /// replaces and stopping that connection's reader, and return the
    /// connection that now serves its registry. A temporary connection and a
    /// stored registry's connection to the same registry DID live side by
    /// side: the stored registries decide which one a request uses, and a
    /// stored registry's connection signs as the DID of its own tenant.
    /// Refused, and the connection closed, while the node is Standby or the
    /// registry is deleted.
    async fn install_connection(
        &self,
        connection: TrustRegistryConnection,
    ) -> Result<TrustRegistryConnection, TrustRegistryError> {
        let ownership = self.ownership.lock().await;
        let refusal = if !self.is_active() {
            Some(TrustRegistryError::NoConnection(STANDBY_REFUSAL.to_string()))
        } else if !connection.is_temporary
            && ownership
                .deleted
                .contains(&connection.trust_registry_id)
        {
            Some(TrustRegistryError::NotFound(format!("trust registry '{}' was deleted", connection.trust_registry_id)))
        } else {
            None
        };
        if let Some(refusal) = refusal {
            drop(ownership);
            connection.close().await;
            return Err(refusal);
        }

        let displaced = self
            .connections
            .write()
            .await
            .insert(
                connection
                    .trust_registry_id
                    .clone(),
                connection.clone(),
            );
        drop(ownership);

        if let Some(replaced) = displaced {
            self.stop_reader(&replaced.trust_registry_id)
                .await;
            replaced.close().await;
            debug!("Closed replaced connection for trust registry '{}'", replaced.trust_registry_id);
        }
        Ok(connection)
    }

    /// The stored registry `did` names for a resource of `tenant_id`, as
    /// [`registry_for_tenant`] picks it. Without a store no registry is stored;
    /// a store that cannot be read is an error, so a stored registry is never
    /// taken for a public one.
    async fn find_stored_trust_registry(
        &self,
        did: &str,
        tenant_id: Option<&str>,
        usable: impl Fn(&super::types::TrustRegistry) -> bool,
    ) -> Result<Option<super::types::TrustRegistry>, TrustRegistryError> {
        let store = self.store.read().await;
        let Some(store) = store.as_ref() else {
            return Ok(None);
        };
        let registries = store
            .list_all()
            .await
            .map_err(|e| {
                warn!("Failed to query trust registry store for DID '{}': {}", did, e);
                TrustRegistryError::ConnectionError(format!("the trust registry store could not be read: {}", e))
            })?;
        Ok(registry_for_tenant(registries, did, tenant_id, usable))
    }

    /// The id of the stored registry `did` names for a resource of `tenant_id`:
    /// the tenant's own registry with that DID, else an appliance-wide one. Never
    /// another tenant's, whose connection signs as that tenant's DID.
    pub async fn stored_registry_id_for(
        &self,
        did: &str,
        tenant_id: Option<&str>,
    ) -> Result<Option<String>, TrustRegistryError> {
        let store = self
            .store()
            .await
            .ok_or_else(|| TrustRegistryError::NoConnection("no trust registry store is configured".to_string()))?;
        let registries = store
            .list_all()
            .await
            .map_err(|e| {
                TrustRegistryError::ConnectionError(format!("the trust registry store could not be read: {e}"))
            })?;
        Ok(registry_for_tenant(registries, did, tenant_id, |_| true).map(|tr| tr.id))
    }

    /// The stored record of `trust_registry_id`.
    async fn stored_registry(
        &self,
        trust_registry_id: &str,
    ) -> Result<super::types::TrustRegistry, TrustRegistryError> {
        let store = self
            .store()
            .await
            .ok_or_else(|| TrustRegistryError::NoConnection("no trust registry store is configured".to_string()))?;
        store
            .get(trust_registry_id)
            .await
            .map_err(|e| {
                TrustRegistryError::ConnectionError(format!(
                    "failed to read trust registry '{}': {}",
                    trust_registry_id, e
                ))
            })?
            .ok_or_else(|| TrustRegistryError::NotFound(format!("trust registry '{}' not found", trust_registry_id)))
    }

    /// The refusal to query `trust_registry_id`'s live connection when its
    /// stored record is Failed. Without a store, or without a record, there is none.
    async fn failed_refusal(
        &self,
        trust_registry_id: &str,
    ) -> Result<Option<TrustRegistryError>, TrustRegistryError> {
        let Some(store) = self.store().await else {
            return Ok(None);
        };
        let registry = store
            .get(trust_registry_id)
            .await
            .map_err(|e| {
                TrustRegistryError::ConnectionError(format!(
                    "failed to read trust registry '{}': {}",
                    trust_registry_id, e
                ))
            })?;
        let Some(registry) =
            registry.filter(|registry| registry.connection_status == TrustRegistryConnectionStatus::Failed)
        else {
            return Ok(None);
        };
        Ok(Some(
            self.marked_failed(trust_registry_id, registry.failure_kind)
                .await,
        ))
    }

    /// Get active connection count
    #[allow(dead_code)]
    pub async fn active_connection_count(&self) -> usize {
        self.connections
            .read()
            .await
            .len()
    }

    // =========================================================================
    // TRQP Query Methods
    // =========================================================================

    /// Query authorization from a trust registry.
    ///
    /// Returns `Ok(None)` when the registry answers with a literal empty
    /// JSON object `{}`. That shape is not spec-compliant (the TRQP
    /// authorization-response schema requires `authorized`) but some
    /// registries emit it for the "no matching record" case, so the
    /// adapter interprets it as a clean negative verdict rather than a
    /// schema error. Every other shape mismatch still surfaces as
    /// `TrustRegistryError::ParseError`.
    pub async fn query_authorization(
        &self,
        registry: RegistryAddress<'_>,
        query: &TrqpQueryRequest,
    ) -> Result<Option<TrqpAuthorizationResponse>, TrustRegistryError> {
        let response = self
            .send_with_reconnect(registry, &RegistryOperation::QueryAuthorization(query), self.default_timeout)
            .await?;

        if is_empty_object(&response) {
            return Ok(None);
        }
        let parsed: TrqpAuthorizationResponse = parse_registry_response(response)?;
        parsed
            .validate_echoes_request(query)
            .map_err(|e| TrustRegistryError::ParseError(e.to_string()))?;
        Ok(Some(parsed))
    }

    /// Query recognition from a trust registry. See [`Self::query_authorization`]
    /// for the `Ok(None)`-on-empty-body contract.
    pub async fn query_recognition(
        &self,
        registry: RegistryAddress<'_>,
        query: &TrqpQueryRequest,
    ) -> Result<Option<TrqpRecognitionResponse>, TrustRegistryError> {
        let response = self
            .send_with_reconnect(registry, &RegistryOperation::QueryRecognition(query), self.default_timeout)
            .await?;

        if is_empty_object(&response) {
            return Ok(None);
        }
        let parsed: TrqpRecognitionResponse = parse_registry_response(response)?;
        parsed
            .validate_echoes_request(query)
            .map_err(|e| TrustRegistryError::ParseError(e.to_string()))?;
        Ok(Some(parsed))
    }

    // =========================================================================
    // Record Methods
    // =========================================================================

    /// Create a record in a trust registry
    pub async fn create_record(
        &self,
        registry: RegistryAddress<'_>,
        record: &TrAdminRecordRequest,
    ) -> Result<TrAdminRecordResponse, TrustRegistryError> {
        let response = self
            .send_with_reconnect(registry, &RegistryOperation::CreateRecord(record), self.default_timeout)
            .await?;

        parse_registry_response(response)
    }

    /// Replace the record a trust registry holds under `record`'s key
    pub async fn update_record(
        &self,
        registry: RegistryAddress<'_>,
        record: &TrAdminRecordRequest,
    ) -> Result<TrAdminRecordResponse, TrustRegistryError> {
        let response = self
            .send_with_reconnect(registry, &RegistryOperation::UpdateRecord(record), self.default_timeout)
            .await?;

        parse_registry_response(response)
    }

    /// Delete multiple records from a trust registry sequentially.
    /// Fails fast on the first error.
    pub async fn delete_records(
        &self,
        registry: RegistryAddress<'_>,
        records: &[TrAdminRecordRequest],
    ) -> Result<Vec<TrAdminRecordResponse>, TrustRegistryError> {
        let mut responses = Vec::with_capacity(records.len());
        for record in records {
            responses.push(
                self.delete_record(registry, record)
                    .await?,
            );
        }
        Ok(responses)
    }

    /// Delete a record from a trust registry
    pub async fn delete_record(
        &self,
        registry: RegistryAddress<'_>,
        record: &TrAdminRecordRequest,
    ) -> Result<TrAdminRecordResponse, TrustRegistryError> {
        let response = self
            .send_with_reconnect(registry, &RegistryOperation::DeleteRecord(record), self.default_timeout)
            .await?;

        parse_registry_response(response)
    }

    /// List the records the gateway may read from a trust registry: all of
    /// them over a connection point, those under the gateway's own DID over an
    /// admin DID, page by page. A listing stops after [`MAX_LIST_PAGES`] pages,
    /// [`MAX_LIST_RECORDS`] records, or once [`LIST_DEADLINE`] has passed, and
    /// the rest is reported unread.
    pub async fn list_records(
        &self,
        registry: RegistryAddress<'_>,
    ) -> Result<TrAdminListRecordsResponse, TrustRegistryError> {
        read_pages(Instant::now() + LIST_DEADLINE, |cursor, remaining| async move {
            let page = RecordPage {
                cursor: cursor.as_deref(),
                limit: Some(LIST_PAGE_LIMIT),
            };
            self.list_records_page(
                registry,
                page,
                self.default_timeout
                    .min(remaining),
            )
            .await
        })
        .await
    }

    /// After a reconnect, probe an approved connection point that shows
    /// Connecting until the registry answers and it is marked Connected, or the
    /// attempts in [`CONFIRMATION_DELAYS`] run out. It stops as soon as the
    /// record no longer waits for confirmation (confirmed, failed again,
    /// deleted), or the node is no longer active.
    pub async fn confirm_reconnected(
        &self,
        trust_registry_id: &str,
    ) {
        for delay in CONFIRMATION_DELAYS {
            tokio::time::sleep(delay).await;
            if !self.is_active()
                || !self
                    .awaits_confirmation(trust_registry_id)
                    .await
            {
                return;
            }
            if self
                .probe_connection(trust_registry_id)
                .await
            {
                return;
            }
        }
        debug!("Trust registry '{}' did not answer a probe after a reconnect; it stays Connecting", trust_registry_id);
    }

    async fn awaits_confirmation(
        &self,
        trust_registry_id: &str,
    ) -> bool {
        let store = self
            .store
            .read()
            .await
            .clone();
        let Some(store) = store else {
            return false;
        };
        matches!(store.get(trust_registry_id).await, Ok(Some(tr)) if tr.awaits_confirmation())
    }

    /// Ask the registry for one record over its stored connection, a tr-admin
    /// request only an approved connection is served, and confirm the
    /// connection when the answer is read. Returns whether it was answered.
    async fn probe_connection(
        &self,
        trust_registry_id: &str,
    ) -> bool {
        let page = RecordPage { cursor: None, limit: Some(1) };
        match self
            .list_records_page(RegistryAddress::Stored(trust_registry_id), page, self.default_timeout)
            .await
        {
            Ok(_) => {
                let store = self
                    .store
                    .read()
                    .await
                    .clone();
                let ws_state = self
                    .ws_state
                    .read()
                    .await
                    .clone();
                super::reader::confirm_connected_after_probe(trust_registry_id, &store, &ws_state).await;
                true
            }
            Err(e) => {
                debug!(error = ?e, "Trust registry '{}' did not answer the probe after a reconnect", trust_registry_id);
                false
            }
        }
    }

    async fn list_records_page(
        &self,
        registry: RegistryAddress<'_>,
        page: RecordPage<'_>,
        timeout: Duration,
    ) -> Result<TrAdminListRecordsResponse, TrustRegistryError> {
        if timeout.is_zero() {
            return Err(TrustRegistryError::Timeout("no time left to list the trust registry's records".to_string()));
        }
        let response = self
            .send_with_reconnect(registry, &RegistryOperation::ListRecords(page), timeout)
            .await?;
        parse_registry_response(response)
    }

    /// Whether the stored registry `trust_registry_id`, reached by admin DID,
    /// lists `our_did` as one of its admin DIDs: a signed `registry/record/query`
    /// for one record under that DID is answered rather than refused with
    /// `permissionDenied`. The query goes over the registry's own connection,
    /// and only while that connection signs as `our_did`. Any other failure is
    /// returned, since it says nothing about the registry's admin list.
    pub async fn check_admin_access(
        &self,
        trust_registry_id: &str,
        our_did: &str,
    ) -> Result<bool, TrustRegistryError> {
        let live = self
            .connections
            .read()
            .await
            .get(trust_registry_id)
            .cloned();
        if let Some(connection) = live
            && (connection.our_did != our_did || connection.transport.kind() != RegistryTransportKind::AdminDid)
        {
            return Err(TrustRegistryError::NoConnection(format!(
                "trust registry '{trust_registry_id}' is connected under another identity; reconnect it"
            )));
        }
        let page = RecordPage { cursor: None, limit: Some(1) };
        admin_access_from(
            self.list_records_page(RegistryAddress::Stored(trust_registry_id), page, self.default_timeout)
                .await,
        )
    }

    /// Create a reference field in a trust registry
    pub async fn create_reference_field(
        &self,
        registry: RegistryAddress<'_>,
        request: &CreateReferenceFieldRequest,
    ) -> Result<(), TrustRegistryError> {
        self.send_with_reconnect(registry, &RegistryOperation::CreateReferenceField(request), self.default_timeout)
            .await?;
        Ok(())
    }

    /// Update an existing reference field in a trust registry
    pub async fn update_reference_field(
        &self,
        registry: RegistryAddress<'_>,
        request: &UpdateReferenceFieldRequest,
    ) -> Result<(), TrustRegistryError> {
        self.send_with_reconnect(registry, &RegistryOperation::UpdateReferenceField(request), self.default_timeout)
            .await?;
        Ok(())
    }

    // =========================================================================
    // Internal Methods
    // =========================================================================

    /// Ask the owner for `key`'s client. Returns the live client when it can be
    /// used, otherwise joins the build running for `key` or starts one. `stale` is
    /// the client the caller found unusable: a different live client is returned
    /// without a rebuild, because another build already replaced it.
    async fn request_build(
        &self,
        key: BuildKey,
        plan: BuildPlan,
        stale: Option<&TrustRegistryConnection>,
    ) -> Result<Pending, TrustRegistryError> {
        let mut ownership = self.ownership.lock().await;
        if !self.is_active() {
            return Err(TrustRegistryError::NoConnection(STANDBY_REFUSAL.to_string()));
        }
        if let BuildKey::Stored(id) = &key
            && ownership.deleted.contains(id)
        {
            return Err(TrustRegistryError::NotFound(format!("trust registry '{}' was deleted", id)));
        }
        if let Some(building) = ownership.builds.get(&key) {
            return Ok(Pending::Building(building.clone()));
        }
        if plan.is_setup()
            && self
                .current_connection(&key)
                .await
                .is_some()
        {
            return Err(TrustRegistryError::ConnectionError(format!(
                "trust registry {:?} is already connected, so it is not set up again",
                key
            )));
        }
        if plan.accepts_current()
            && let Some(current) = self
                .current_connection(&key)
                .await
            && stale.is_none_or(|stale| !current.is_same_client(stale))
        {
            return Ok(Pending::Ready(current));
        }
        let Some(manager) = self.self_ref.upgrade() else {
            return Err(TrustRegistryError::NoConnection("the trust registry manager is shutting down".to_string()));
        };

        let (outcome_tx, outcome_rx) = watch::channel(None);
        ownership
            .builds
            .insert(key.clone(), outcome_rx.clone());
        let replaces_stale = stale.is_some();
        tokio::spawn(async move {
            manager
                .run_build(key, plan, replaces_stale, outcome_tx)
                .await
        });
        Ok(Pending::Building(outcome_rx))
    }

    /// Wait for a requested client, until `deadline` when one is given.
    async fn await_build(
        pending: Pending,
        deadline: Option<Instant>,
    ) -> BuildOutcome {
        let mut outcome = match pending {
            Pending::Ready(connection) => return Ok(connection),
            Pending::Building(outcome) => outcome,
        };
        let finished = outcome.wait_for(Option::is_some);
        let finished = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, finished)
                .await
                .map_err(|_| {
                    TrustRegistryError::Timeout("the trust registry connection is still being built".to_string())
                })?,
            None => finished.await,
        };
        finished
            .ok()
            .and_then(|outcome| outcome.clone())
            .unwrap_or_else(|| {
                Err(TrustRegistryError::ConnectionError("the trust registry build ended without a result".to_string()))
            })
    }

    /// The live client `key` currently resolves to.
    async fn current_connection(
        &self,
        key: &BuildKey,
    ) -> Option<TrustRegistryConnection> {
        let connections = self.connections.read().await;
        match key {
            BuildKey::Stored(id) => connections.get(id).cloned(),
            BuildKey::Temporary(did) => connections
                .values()
                .find(|c| c.is_temporary && c.serves(did))
                .cloned(),
        }
    }

    /// Run one build to completion, whether or not anyone still waits for it,
    /// then publish its outcome and retire it. A failed build that
    /// `replaces_stale` connection marks its registry Failed for a temporary
    /// reason while it is retried. Boxed because a failed build schedules a
    /// retry that requests a build again.
    fn run_build(
        self: Arc<Self>,
        key: BuildKey,
        plan: BuildPlan,
        replaces_stale: bool,
        outcome_tx: watch::Sender<Option<BuildOutcome>>,
    ) -> futures::future::BoxFuture<'static, ()> {
        Box::pin(self.run_build_inner(key, plan, replaces_stale, outcome_tx))
    }

    async fn run_build_inner(
        self: Arc<Self>,
        key: BuildKey,
        plan: BuildPlan,
        replaces_stale: bool,
        outcome_tx: watch::Sender<Option<BuildOutcome>>,
    ) {
        let builder = Arc::clone(&self);
        let build_key = key.clone();
        let retry_on_timeout = matches!(plan, BuildPlan::Stored { .. });
        let mut build = tokio::spawn(async move {
            builder
                .build_and_install(&build_key, plan)
                .await
        });
        let result = match tokio::time::timeout(BUILD_TIMEOUT, &mut build).await {
            Ok(joined) => joined.unwrap_or_else(|e| {
                Err(BuildFailure::fatal(TrustRegistryError::ConnectionError(format!(
                    "the trust registry build failed: {}",
                    e
                ))))
            }),
            Err(_) => {
                build.abort();
                Err(BuildFailure {
                    error: TrustRegistryError::Timeout(format!(
                        "the trust registry build did not finish within {:?}",
                        BUILD_TIMEOUT
                    )),
                    retry: retry_on_timeout,
                })
            }
        };

        if let BuildKey::Stored(id) = &key {
            let will_retry = result
                .as_ref()
                .err()
                .is_some_and(|failure| failure.retry);
            self.finish_recovery_attempt(id, result.is_ok(), will_retry)
                .await;
            match &result {
                Ok(_) => self.clear_retry(id).await,
                Err(failure) if failure.retry => {
                    self.schedule_retry(id).await;
                    if replaces_stale {
                        self.mark_temporarily_failed(id)
                            .await;
                    }
                }
                Err(_) => {}
            }
        }
        let outcome = result.map_err(|failure| failure.error);
        if let Err(e) = &outcome {
            warn!("Trust registry build for {:?} failed: {}", key, e);
        }

        let mut ownership = self.ownership.lock().await;
        ownership.builds.remove(&key);
        outcome_tx.send_replace(Some(outcome));
    }

    /// Build `key`'s client by `plan`, install it and start its reader.
    async fn build_and_install(
        &self,
        key: &BuildKey,
        plan: BuildPlan,
    ) -> Result<TrustRegistryConnection, BuildFailure> {
        let clients = BuildClients::new(match key {
            BuildKey::Stored(id) => id,
            BuildKey::Temporary(did) => did,
        });
        let (connection, extras) = match (key, plan) {
            (BuildKey::Stored(id), BuildPlan::Stored { allow_failed }) => {
                let registry = self
                    .buildable_registry(id, allow_failed)
                    .await?;
                let connection = self
                    .connect_stored(&registry, &clients)
                    .await?;
                if let Err(refusal) = self
                    .buildable_registry(id, allow_failed)
                    .await
                {
                    connection.close().await;
                    return Err(refusal);
                }
                (connection, None)
            }
            (BuildKey::Stored(id), BuildPlan::Oob { oob_url, did_method, extras }) => {
                let (connection, oob) = self
                    .connect_oob(id, &oob_url, &did_method, &clients)
                    .await
                    .map_err(BuildFailure::fatal)?;
                (connection, Some((extras, oob)))
            }
            (
                BuildKey::Stored(id),
                BuildPlan::AdminDid {
                    registry_did,
                    mediator_did,
                    did_method,
                    route,
                    extras,
                    kept,
                },
            ) => {
                let (connection, setup) = self
                    .connect_admin_did(id, &registry_did, &mediator_did, &did_method, route, kept, &clients)
                    .await
                    .map_err(BuildFailure::fatal)?;
                (connection, Some((extras, setup)))
            }
            (BuildKey::Temporary(did), BuildPlan::Temporary) => {
                let stale: Vec<String> = self
                    .connections
                    .read()
                    .await
                    .values()
                    .filter(|c| c.is_temporary && c.serves(did))
                    .map(|c| c.trust_registry_id.clone())
                    .collect();
                for stale_id in stale {
                    self.remove_connection(&stale_id)
                        .await;
                }
                (
                    self.connect_temporary(did, &clients)
                        .await
                        .map_err(BuildFailure::fatal)?,
                    None,
                )
            }
            (key, _) => {
                return Err(BuildFailure::fatal(TrustRegistryError::ConnectionError(format!(
                    "no build plan applies to {:?}",
                    key
                ))));
            }
        };

        let installed = self
            .install_connection(connection)
            .await;
        clients.release();
        let connection = installed.map_err(BuildFailure::fatal)?;
        self.spawn_reader(&connection.trust_registry_id)
            .await;
        if let Some((extras_tx, extras)) = extras {
            let _ = extras_tx.send(extras);
        }
        Ok(connection)
    }

    /// The stored record of a registry a stored build may connect: it exists,
    /// and is not Failed unless `allow_failed`.
    async fn buildable_registry(
        &self,
        trust_registry_id: &str,
        allow_failed: bool,
    ) -> Result<super::types::TrustRegistry, BuildFailure> {
        let registry = self
            .stored_registry(trust_registry_id)
            .await
            .map_err(|e| match e {
                TrustRegistryError::ConnectionError(_) => BuildFailure::retry(e),
                e => BuildFailure::fatal(e),
            })?;
        if registry.connection_status == TrustRegistryConnectionStatus::Failed && !allow_failed {
            return Err(BuildFailure::fatal(
                self.marked_failed(trust_registry_id, registry.failure_kind)
                    .await,
            ));
        }
        Ok(registry)
    }

    /// Retry `trust_registry_id` in the background after its latest build
    /// failed, waiting longer after each consecutive failure. Nothing is
    /// scheduled for a deleted registry or on a Standby node.
    async fn schedule_retry(
        &self,
        trust_registry_id: &str,
    ) {
        let Some(manager) = self.self_ref.upgrade() else {
            return;
        };
        if !self.is_active()
            || self
                .ownership
                .lock()
                .await
                .deleted
                .contains(trust_registry_id)
        {
            return;
        }
        let mut retries = self.retries.lock().await;
        let failures = retries
            .get(trust_registry_id)
            .map_or(0, |retry| retry.failures)
            + 1;
        let delay = Duration::from_secs(
            self.retry_policy
                .backoff_seconds(failures),
        );
        let id = trust_registry_id.to_string();
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            debug!("Trust registry: background retry {} for '{}'", failures, id);
            let key = BuildKey::Stored(id.clone());
            // A successful build stops this retry, so a connection still
            // installed is the one whose rebuild failed. It is kept when its
            // websocket has recovered meanwhile.
            let stale = manager
                .current_connection(&key)
                .await;
            if stale
                .as_ref()
                .is_some_and(|stale| !needs_preflight(&stale.liveness))
            {
                debug!("Trust registry: '{}' recovered by itself, ending its retry", id);
                manager
                    .finish_recovery_attempt(&id, true, false)
                    .await;
                manager
                    .end_retry(&id, failures)
                    .await;
                return;
            }
            if !manager.is_active() {
                debug!("Trust registry: background retry for '{}' not started on a Standby node", id);
                manager
                    .end_retry(&id, failures)
                    .await;
                return;
            }
            match manager
                .begin_recovery_attempt(&id)
                .await
            {
                RecoveryStart::Build => {}
                RecoveryStart::RetryLater => {
                    warn!(
                        "Trust registry: '{}' could not be shown Connecting for its background retry; retrying later",
                        id
                    );
                    manager.retry_later(id).await;
                    return;
                }
                RecoveryStart::Gone => {
                    debug!("Trust registry: '{}' is no longer stored, ending its retry", id);
                    manager
                        .end_retry(&id, failures)
                        .await;
                    return;
                }
            }
            if let Err(e) = manager
                .request_build(key, BuildPlan::Stored { allow_failed: false }, stale.as_ref())
                .await
            {
                debug!("Trust registry: background retry for '{}' not started: {}", id, e);
                manager
                    .abandon_recovery_attempt(&id)
                    .await;
                manager
                    .end_retry(&id, failures)
                    .await;
            }
        });
        if let Some(previous) = retries.insert(
            trust_registry_id.to_string(),
            Retry {
                failures,
                task: task.abort_handle(),
                due: Instant::now() + delay,
            },
        ) {
            previous.task.abort();
        }
        info!("Trust registry: retrying '{}' in {:?}", trust_registry_id, delay);
    }

    /// [`Self::schedule_retry`] from a retry's own task. Boxed because that task
    /// is the one it schedules.
    fn retry_later(
        self: Arc<Self>,
        trust_registry_id: String,
    ) -> futures::future::BoxFuture<'static, ()> {
        Box::pin(async move {
            self.schedule_retry(&trust_registry_id)
                .await
        })
    }

    /// The refusal of a build a query would start while `trust_registry_id`'s
    /// last build failed and its background retry is not yet due. Every build
    /// opens a mediator websocket, so building on each query would keep a
    /// throttling mediator refusing the gateway's DID.
    async fn backing_off(
        &self,
        trust_registry_id: &str,
    ) -> Result<(), TrustRegistryError> {
        let wait = self
            .next_attempt_in(trust_registry_id)
            .await;
        if wait.is_zero() {
            return Ok(());
        }
        Err(TrustRegistryError::NoConnection(format!(
            "trust registry '{}' is reconnecting after a failed attempt; next attempt in {}s",
            trust_registry_id,
            wait.as_secs().max(1)
        )))
    }

    /// How long until `trust_registry_id`'s background retry is due: zero
    /// when none is scheduled or it is due now.
    async fn next_attempt_in(
        &self,
        trust_registry_id: &str,
    ) -> Duration {
        self.retries
            .lock()
            .await
            .get(trust_registry_id)
            .map_or(Duration::ZERO, |retry| {
                retry
                    .due
                    .saturating_duration_since(Instant::now())
            })
    }

    /// The refusal of a query to `trust_registry_id` while it is Failed for
    /// `kind`: a temporary failure names when its next retry is, when one is
    /// waiting; any other needs a reconnect.
    async fn marked_failed(
        &self,
        trust_registry_id: &str,
        kind: Option<super::types::FailureKind>,
    ) -> TrustRegistryError {
        if kind != Some(super::types::FailureKind::Temporary) {
            return TrustRegistryError::NoConnection(format!(
                "trust registry '{}' is marked Failed; reconnect it to retry",
                trust_registry_id
            ));
        }
        let wait = self
            .next_attempt_in(trust_registry_id)
            .await;
        let next = if wait.is_zero() {
            String::new()
        } else {
            format!("; next attempt in {}s", wait.as_secs().max(1))
        };
        TrustRegistryError::NoConnection(format!(
            "trust registry '{}' is temporarily unavailable; retrying automatically{}",
            trust_registry_id, next
        ))
    }

    /// Remove `trust_registry_id`'s retry entry if it is still the one
    /// scheduled after `failures` failures, leaving a newer one in place.
    async fn end_retry(
        &self,
        trust_registry_id: &str,
        failures: u64,
    ) {
        let mut retries = self.retries.lock().await;
        if retries
            .get(trust_registry_id)
            .is_some_and(|retry| retry.failures == failures)
        {
            retries.remove(trust_registry_id);
        }
    }

    /// Stop `trust_registry_id`'s background retry and reset its backoff.
    async fn clear_retry(
        &self,
        trust_registry_id: &str,
    ) {
        if let Some(retry) = self
            .retries
            .lock()
            .await
            .remove(trust_registry_id)
        {
            retry.task.abort();
        }
    }

    /// The live client of the stored registry `trust_registry_id`, or the one
    /// the owner builds from its stored keys by `deadline`. A registry marked
    /// Failed is refused.
    async fn connection_for_stored(
        &self,
        trust_registry_id: &str,
        deadline: Instant,
    ) -> BuildOutcome {
        let live = self
            .connections
            .read()
            .await
            .get(trust_registry_id)
            .filter(|c| !c.is_temporary)
            .cloned();
        if let Some(connection) = live {
            if let Some(refusal) = self
                .failed_refusal(trust_registry_id)
                .await?
            {
                return Err(refusal);
            }
            return Ok(connection);
        }
        let registry = self
            .stored_registry(trust_registry_id)
            .await?;
        if registry.connection_status == TrustRegistryConnectionStatus::Failed {
            return Err(self
                .marked_failed(trust_registry_id, registry.failure_kind)
                .await);
        }
        self.backing_off(&registry.id)
            .await?;
        let pending = self
            .request_build(BuildKey::Stored(registry.id), BuildPlan::Stored { allow_failed: false }, None)
            .await?;
        Self::await_build(pending, Some(deadline)).await
    }

    /// [`Self::connection_for_stored`] for a resource of `tenant_id`: another
    /// tenant's registry is not found.
    async fn connection_for_tenant(
        &self,
        trust_registry_id: &str,
        tenant_id: Option<&str>,
        deadline: Instant,
    ) -> BuildOutcome {
        if !self
            .stored_registry(trust_registry_id)
            .await?
            .serves_tenant(tenant_id)
        {
            return Err(TrustRegistryError::NotFound(format!("trust registry '{trust_registry_id}'")));
        }
        self.connection_for_stored(trust_registry_id, deadline)
            .await
    }

    /// The live client of the registry `trust_registry_did` names for a
    /// resource of `tenant_id`, or the one the owner builds for it by
    /// `deadline`: from the stored registry [`registry_for_tenant`] picks, or a
    /// temporary connection when it picks none. Only a TRQP query is sent to a
    /// registry reached by admin DID this way, so another transport's registry
    /// with the same DID is picked for the rest.
    async fn connection_for_did(
        &self,
        trust_registry_did: &str,
        tenant_id: Option<&str>,
        operation: &RegistryOperation<'_>,
        deadline: Instant,
    ) -> BuildOutcome {
        let usable = |tr: &super::types::TrustRegistry| {
            operation.is_trqp_query() || tr.transport != RegistryTransportKind::AdminDid
        };
        if let Some(registry) = self
            .find_stored_trust_registry(trust_registry_did, tenant_id, usable)
            .await?
        {
            if registry.transport == RegistryTransportKind::AdminDid && !operation.is_trqp_query() {
                return Err(TrustRegistryError::Unsupported(format!(
                    "trust registry {trust_registry_did} is reached by admin DID, so only its id addresses it"
                )));
            }
            return self
                .connection_for_stored(&registry.id, deadline)
                .await;
        }
        let key = BuildKey::Temporary(trust_registry_did.to_string());
        if let Some(temporary) = self
            .current_connection(&key)
            .await
        {
            return Ok(temporary);
        }
        let pending = self
            .request_build(key, BuildPlan::Temporary, None)
            .await?;
        Self::await_build(pending, Some(deadline)).await
    }

    /// A replacement for `stale`, built by `deadline` unless another build
    /// already replaced it. While a failed build backs off, no build starts, so
    /// `stale` is left as it is: the SDK may still recover its websocket, which
    /// the next query checks again.
    async fn rebuild(
        &self,
        stale: &TrustRegistryConnection,
        deadline: Instant,
    ) -> BuildOutcome {
        let (key, plan) = if stale.is_temporary {
            (BuildKey::Temporary(stale.registry_did.clone()), BuildPlan::Temporary)
        } else {
            let key = BuildKey::Stored(
                stale
                    .trust_registry_id
                    .clone(),
            );
            if let Some(replacement) = self
                .current_connection(&key)
                .await
                .filter(|current| !current.is_same_client(stale))
            {
                return Ok(replacement);
            }
            self.backing_off(&stale.trust_registry_id)
                .await?;
            (key, BuildPlan::Stored { allow_failed: false })
        };
        let pending = self
            .request_build(key, plan, Some(stale))
            .await?;
        Self::await_build(pending, Some(deadline)).await
    }

    /// Build a temporary connection to a public trust registry under a
    /// throwaway did:peer identity, for the owner to install.
    async fn connect_temporary(
        &self,
        trust_registry_did: &str,
        clients: &BuildClients,
    ) -> Result<TrustRegistryConnection, TrustRegistryError> {
        let temp_id = format!("temp-{}", uuid::Uuid::new_v4());

        #[cfg(test)]
        if let Some(built) = super::test_builds::run(trust_registry_did, clients).await {
            return built
                .map(|client| TrustRegistryConnection {
                    trust_registry_id: temp_id.clone(),
                    our_did: "did:example:temporary".to_string(),
                    registry_did: trust_registry_did.to_string(),
                    main_did: Some(trust_registry_did.to_string()),
                    mediator_did: "did:example:mediator".to_string(),
                    is_temporary: true,
                    transport: RegistryTransport::ConnectionPoint,
                    client,
                    response_waiters: Arc::new(Mutex::new(HashMap::new())),
                    liveness: Default::default(),
                })
                .map_err(TrustRegistryError::ConnectionError);
        }

        info!("Creating temporary connection for public trust registry '{}'", trust_registry_did);

        // Step 1: Resolve the trust registry DID to discover mediator
        let (mediator_url, mediator_did) = resolve_mediator_from_did(trust_registry_did).await?;

        info!("Resolved mediator for '{}': url={}, did={}", trust_registry_did, mediator_url, mediator_did);

        // Step 2: Generate ephemeral did:peer identity (not persisted to disk)
        let temp_storage = std::env::temp_dir().join("affinidi-tr-temp");
        let (our_did, secrets, did_doc) = generate_trust_registry_identity(
            &temp_id,
            &self.domain,
            &temp_storage,
            &mediator_url,
            &mediator_did,
            DidMethod::Peer,
            #[cfg(feature = "didwebvh")]
            None,
            #[cfg(feature = "didwebvh")]
            None,
        )
        .await
        .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to generate ephemeral identity: {}", e)))?;

        // Clean up temp keys from disk (ephemeral, not needed after ATM creation)
        let temp_keys_path = temp_storage.join(&temp_id);
        if temp_keys_path.exists() {
            let _ = tokio::fs::remove_dir_all(&temp_keys_path).await;
        }

        // Step 3: Create DIDComm client
        let client = create_tr_client(
            &temp_id,
            &our_did,
            &mediator_did,
            &secrets,
            None,
            &[(&our_did, &did_doc)],
            FirstCallRetry::never(),
            clients,
        )
        .await
        .map_err(TrustRegistryError::ConnectionError)?;

        set_acl_to_allow_everything_and_more(client.atm(), client.profile().clone())
            .await
            .map_err(|e| {
                warn!("Could not set ACL for temporary trust registry connection: {:?}", e);
            })
            .ok();

        info!("✓ Temporary connection created for public trust registry '{}' (id: {})", trust_registry_did, temp_id);
        Ok(TrustRegistryConnection {
            trust_registry_id: temp_id,
            our_did,
            registry_did: trust_registry_did.to_string(),
            main_did: Some(trust_registry_did.to_string()),
            mediator_did,
            is_temporary: true,
            transport: RegistryTransport::ConnectionPoint,
            client,
            response_waiters: Arc::new(Mutex::new(HashMap::new())),
            liveness: Default::default(),
        })
    }

    /// Send with stale connection recovery, all within `timeout`. A missing
    /// client, and on StaleConnection a replacement, is requested from the owner
    /// and waited for, then the send is retried once. Queries never build
    /// clients themselves; a build that outlives the call still installs its
    /// client for the next one.
    async fn send_with_reconnect(
        &self,
        registry: RegistryAddress<'_>,
        operation: &RegistryOperation<'_>,
        timeout: Duration,
    ) -> Result<serde_json::Value, TrustRegistryError> {
        let deadline = Instant::now() + timeout;
        let connection = match registry {
            RegistryAddress::Stored(trust_registry_id) => {
                self.connection_for_stored(trust_registry_id, deadline)
                    .await?
            }
            RegistryAddress::StoredFor { id, tenant_id } => {
                self.connection_for_tenant(id, tenant_id, deadline)
                    .await?
            }
            RegistryAddress::Did { did, tenant_id } => {
                self.connection_for_did(did, tenant_id, operation, deadline)
                    .await?
            }
        };

        self.send_over(&connection, registry, operation, deadline)
            .await
    }

    /// Send `operation` over `connection`, rebuilding it once when it is stale.
    /// A stored registry whose rebuild fails is marked Failed for a temporary
    /// reason by the build, whether or not this query still waits for it.
    async fn send_over(
        &self,
        connection: &TrustRegistryConnection,
        registry: RegistryAddress<'_>,
        operation: &RegistryOperation<'_>,
        deadline: Instant,
    ) -> Result<serde_json::Value, TrustRegistryError> {
        match self
            .send_and_await(connection, operation, deadline)
            .await
        {
            Err(TrustRegistryError::StaleConnection(reason)) => {
                warn!("Stale connection to {}: {}. Reconnecting (one attempt).", registry, reason);

                let fresh = self
                    .rebuild(connection, deadline)
                    .await?;

                // enable_websocket() may return before the WS is fully ready.
                tokio::time::timeout_at(deadline, await_websocket_ready(&fresh.client))
                    .await
                    .map_err(|_| {
                        TrustRegistryError::Timeout("the rebuilt trust registry connection is not ready".to_string())
                    })?;

                self.send_and_await(&fresh, operation, deadline)
                    .await
            }
            other => other,
        }
    }

    /// Mark a Connected registry, or one a background retry is already
    /// recovering, Failed for a temporary reason while a retry is scheduled for
    /// it, so its status shows the reconnection the retry makes and a built
    /// connection makes it Connected again. A registry in any other state, such
    /// as a setup the registry has yet to approve, or with no retry scheduled,
    /// is left as it is: it becomes Connected only by the registry's approval
    /// or an access check.
    async fn mark_temporarily_failed(
        &self,
        trust_registry_id: &str,
    ) {
        if !self
            .retries
            .lock()
            .await
            .contains_key(trust_registry_id)
        {
            return;
        }
        let marked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marking = Arc::clone(&marked);
        self.change_status(trust_registry_id, move |record| {
            if record.connection_status == TrustRegistryConnectionStatus::Connected || record.is_recovering() {
                record.fail_temporarily();
                marking.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        })
        .await;
        if marked.load(std::sync::atomic::Ordering::Relaxed) {
            warn!(
                "Trust registry '{}': its connection could not be rebuilt; marked Failed, retrying automatically",
                trust_registry_id
            );
        }
    }

    /// After a reconnect to `trust_registry_id` failed: once its build
    /// `pending` has failed, and so scheduled its retry, the registry is
    /// marked Failed for a temporary reason, also when the reconnect stopped
    /// waiting before the build ended.
    async fn mark_temporarily_failed_once_built(
        &self,
        trust_registry_id: &str,
        pending: Pending,
    ) {
        if let Pending::Building(outcome) = &pending
            && outcome.borrow().is_none()
        {
            let Some(manager) = self.self_ref.upgrade() else {
                return;
            };
            let id = trust_registry_id.to_string();
            tokio::spawn(async move {
                if Self::await_build(pending, None)
                    .await
                    .is_err()
                {
                    manager
                        .mark_temporarily_failed(&id)
                        .await;
                }
            });
            return;
        }
        self.mark_temporarily_failed(trust_registry_id)
            .await;
    }

    /// Before a background retry: a registry Failed for a temporary reason
    /// shows Connecting while the attempt runs. The attempt builds unless the
    /// record could not be read or written and still shows Failed for a
    /// temporary reason, since a build refuses a Failed record as a rejection,
    /// or the store no longer holds the record.
    async fn begin_recovery_attempt(
        &self,
        trust_registry_id: &str,
    ) -> RecoveryStart {
        match self
            .change_status(trust_registry_id, |record| {
                record.begin_recovery_attempt();
            })
            .await
        {
            Some(record)
                if record.connection_status == TrustRegistryConnectionStatus::Failed
                    && record.failure_kind == Some(super::types::FailureKind::Temporary) =>
            {
                RecoveryStart::RetryLater
            }
            Some(_) => RecoveryStart::Build,
            None => match self.store().await {
                Some(store)
                    if !matches!(
                        store
                            .get(trust_registry_id)
                            .await,
                        Ok(None)
                    ) =>
                {
                    RecoveryStart::RetryLater
                }
                _ => RecoveryStart::Gone,
            },
        }
    }

    /// After a background retry's build could not start: a registry that shows
    /// Connecting for that attempt is Failed for a temporary reason again.
    async fn abandon_recovery_attempt(
        &self,
        trust_registry_id: &str,
    ) {
        self.change_status(trust_registry_id, |record| {
            if record.connection_status == TrustRegistryConnectionStatus::Connecting && record.is_recovering() {
                record.fail_temporarily();
            }
        })
        .await;
    }

    /// After a build of a registry a background retry is recovering: a built
    /// connection makes it Connected again; an attempt that will be retried
    /// leaves it Failed; one that will not makes it a rejection, which needs a
    /// reconnect. A registry that moved on meanwhile, such as one a setup
    /// message made AwaitingApproval, is left as it is.
    async fn finish_recovery_attempt(
        &self,
        trust_registry_id: &str,
        built: bool,
        will_retry: bool,
    ) {
        self.change_status(trust_registry_id, move |record| {
            if !record.is_recovering() {
                return;
            }
            if built {
                record.set_connection_status(TrustRegistryConnectionStatus::Connected);
            } else if will_retry {
                record.fail_temporarily();
            } else {
                record.set_connection_status(TrustRegistryConnectionStatus::Failed);
            }
        })
        .await;
    }

    /// Apply `change` to the stored record of `trust_registry_id`, and refresh
    /// the dashboard when its status changed. The record as written, or `None`
    /// without a store or a record, or when the read or the write failed.
    async fn change_status(
        &self,
        trust_registry_id: &str,
        change: impl FnOnce(&mut super::types::TrustRegistry) + Send + 'static,
    ) -> Option<super::types::TrustRegistry> {
        let store = self.store().await?;
        let before = match store
            .get(trust_registry_id)
            .await
        {
            Ok(before) => before?,
            Err(e) => {
                error!("Trust registry '{}': failed to read its status: {}", trust_registry_id, e);
                return None;
            }
        };
        let written = match store
            .modify(
                trust_registry_id,
                Box::new(move |record| {
                    let status = record
                        .connection_status
                        .clone();
                    let kind = record.failure_kind;
                    change(record);
                    if record.connection_status != status || record.failure_kind != kind {
                        record.updated_at = chrono::Utc::now();
                    }
                }),
            )
            .await
        {
            Ok(written) => written?,
            Err(e) => {
                error!("Trust registry '{}': failed to update its status: {}", trust_registry_id, e);
                return None;
            }
        };
        if written.connection_status != before.connection_status {
            info!(
                "Trust registry '{}': status {:?} → {:?}",
                trust_registry_id, before.connection_status, written.connection_status
            );
            if let Some(ws_state) = self
                .ws_state
                .read()
                .await
                .as_ref()
            {
                ws_state.broadcast(crate::server::WsUpdate::RefreshDashboard);
            }
        }
        Some(written)
    }

    /// Send `operation` in the connection's wire form and await the response
    /// the stream reader demultiplexes back to us by thread id (`thid`). Each
    /// attempt is a new message, so a resent Trust Task is signed afresh.
    ///
    /// The per-connection stream reader ([`super::reader`]) is the sole
    /// consumer of the mediator websocket; it delivers each response to the
    /// waiter registered here. This means the reader **must** be running for
    /// the connection or the response is cached in the SDK and never arrives
    /// (surfacing as a timeout).
    async fn send_and_await(
        &self,
        connection: &TrustRegistryConnection,
        operation: &RegistryOperation<'_>,
        deadline: Instant,
    ) -> Result<serde_json::Value, TrustRegistryError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TrustRegistryError::Timeout("no time left to send to the trust registry".to_string()));
        }
        let (message, thread_id) = within(
            deadline,
            "built",
            connection
                .transport
                .request(operation, &connection.our_did, &connection.registry_did),
        )
        .await??;

        debug!("Sending {} to trust registry {} (thid: {})", message.typ, connection.registry_did, thread_id);

        #[cfg(test)]
        if let Some(answer) = super::test_builds::reply_to(&connection.trust_registry_id, &message) {
            return read_answer(connection, operation, answer);
        }

        // Stale-connection detection so `send_with_reconnect` can recover. The
        // status response is matched via the SDK `wanted_list`, which has
        // priority over the reader's `next` waiter, so this never steals a
        // query response from the reader.
        if needs_preflight(&connection.liveness) {
            let client = connection.client.clone();
            let timeout = QUERY_PREFLIGHT_TIMEOUT.min(remaining);
            self.check_status(connection, async move {
                client
                    .preflight_check(timeout)
                    .await
            })
            .await?;
        }

        // Register the waiter BEFORE forwarding so a fast response can't race
        // ahead of us and be dropped by the reader as unmatched.
        let rx = connection
            .register_waiter(thread_id.clone())
            .await;
        let sent_at = Instant::now();
        let mut pending = PendingQuery {
            waiters: connection
                .response_waiters
                .clone(),
            thid: thread_id.clone(),
            answered: false,
            in_flight: Some(InFlight {
                metric_label: connection
                    .metric_label()
                    .to_string(),
                liveness: connection.liveness.clone(),
                sent_at,
                forwarded: false,
                gives_up_at: gives_up_at(deadline),
            }),
        };

        let forwarded = within(
            deadline,
            "forwarded",
            crate::comm::didcomm::trust_registry::pack_and_forward(
                &connection.client,
                &message,
                &connection.our_did,
                &connection.registry_did,
                &connection.mediator_did,
            ),
        )
        .await
        .and_then(|forwarded| forwarded.map_err(TrustRegistryError::SendError));
        if let Err(error) = forwarded {
            if let Some(in_flight) = pending.in_flight.take() {
                in_flight.give_up(matches!(error, TrustRegistryError::Timeout(_)));
            }
            return Err(error);
        }
        if let Some(in_flight) = pending.in_flight.as_mut() {
            in_flight.forwarded = true;
        }

        info!(
            "Message forwarded via mediator, waiting for response (timeout: {})",
            wait_label(deadline.saturating_duration_since(Instant::now()))
        );

        let waited = tokio::time::timeout_at(deadline, rx).await;
        pending.in_flight = None;
        match waited {
            Ok(Ok(result)) => {
                pending.answered = true;
                read_answer(connection, operation, result)
            }
            Ok(Err(_recv_err)) => {
                // Sender dropped: the reader exited (disconnect) and failed all
                // waiters. Treat as stale so `send_with_reconnect` reconnects.
                Err(TrustRegistryError::StaleConnection("stream reader closed before a response arrived".to_string()))
            }
            Err(_elapsed) => Err(unanswered(connection, remaining, &thread_id, sent_at)),
        }
    }
}

impl TrustRegistryListenerManager {
    /// Run a query's status check of `connection` on its own task, so a query
    /// cancelled during the check, as by a Trust Check timeout shorter than the
    /// check, does not lose its result: a stale connection it finds then is
    /// rebuilt at once, rather than checked again by every later query.
    async fn check_status(
        &self,
        connection: &TrustRegistryConnection,
        check: impl std::future::Future<Output = Result<(), String>> + Send + 'static,
    ) -> Result<(), TrustRegistryError> {
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let checking = connection.clone();
        let manager = self.self_ref.clone();
        tokio::spawn(async move {
            let checked_at = Instant::now();
            let outcome = status_checked(&checking, check.await, checked_at);
            if let Err(Err(TrustRegistryError::StaleConnection(reason))) = outcome_tx.send(outcome)
                && let Some(manager) = manager.upgrade()
            {
                warn!(
                    "Stale connection to trust registry '{}': {}. Its query gave up first; reconnecting.",
                    checking.trust_registry_id, reason
                );
                if let Err(e) = manager
                    .rebuild(&checking, Instant::now() + RECONNECT_TIMEOUT)
                    .await
                {
                    debug!(
                        "Trust registry '{}': reconnect after a status check failed: {}",
                        checking.trust_registry_id, e
                    );
                }
            }
        });
        outcome_rx
            .await
            .unwrap_or_else(|_| {
                Err(TrustRegistryError::StaleConnection("the status check ended without a result".to_string()))
            })
    }
}

/// What a query does after the status check it started at `checked_at`. A check
/// that failed while the websocket delivered something, such as another query's
/// answer, was slow, not a sign of a dead socket, so the query goes ahead rather
/// than rebuild a connection that works.
fn status_checked(
    connection: &TrustRegistryConnection,
    checked: Result<(), String>,
    checked_at: Instant,
) -> Result<(), TrustRegistryError> {
    match checked {
        Ok(()) => {
            connection.liveness.heard();
            Ok(())
        }
        Err(reason)
            if connection
                .liveness
                .heard_since(checked_at) =>
        {
            debug!(
                "Trust registry '{}': {}, but its websocket delivered traffic meanwhile; not reconnecting",
                connection.trust_registry_id, reason
            );
            Ok(())
        }
        Err(reason) => Err(TrustRegistryError::StaleConnection(reason)),
    }
}

/// The timeout of a query its connection never answered. When the websocket
/// has delivered nothing since the query was `sent_at`, it may have died
/// without the reader seeing it, so the next query checks it first.
fn unanswered(
    connection: &TrustRegistryConnection,
    waited: Duration,
    thread_id: &str,
    sent_at: Instant,
) -> TrustRegistryError {
    connection
        .liveness
        .forget_unless_heard_since(sent_at);
    TrustRegistryError::Timeout(format!("No response within {} for thread {}", wait_label(waited), thread_id))
}

/// The output of `step`, or a timeout saying the request was not `what` in
/// time once `deadline` passes first.
async fn within<T>(
    deadline: Instant,
    what: &str,
    step: impl std::future::Future<Output = T>,
) -> Result<T, TrustRegistryError> {
    tokio::time::timeout_at(deadline, step)
        .await
        .map_err(|_| TrustRegistryError::Timeout(format!("the trust registry request was not {what} in time")))
}

/// What the registry's answer to `operation` says: a refusal as its error,
/// anything else read in the connection's wire form.
fn read_answer(
    connection: &TrustRegistryConnection,
    operation: &RegistryOperation<'_>,
    result: PollResult,
) -> Result<serde_json::Value, TrustRegistryError> {
    let refusal = if result.msg_type == MSG_TYPE_PROBLEM_REPORT {
        Some(problem_report_error(result.body.clone()))
    } else {
        TrustTaskRefusal::from_document(&result.body).map(|refusal| refusal_error(&refusal))
    };
    if let Some(refusal) = refusal {
        return Err(match refusal {
            TrustRegistryError::ProblemReport(code, message) if result.from_mediator => {
                TrustRegistryError::MediatorRefusal(
                    capped(&code, MAX_REFUSAL_CODE_CHARS),
                    capped(&message, MAX_REFUSAL_MESSAGE_CHARS),
                )
            }
            other => other,
        });
    }
    info!("Received response: {}", result.msg_type);
    connection
        .transport
        .read_reply(operation, result.body)
}

// =============================================================================
// OOB Invitation Parsing
// =============================================================================

/// Dev/test escape hatch: when `AG_ALLOW_LOCAL_OOB` is set to `1`/`true`/`yes`
/// (case-insensitive), OOB-invitation URLs bypass the SSRF check so BDD and
/// local development can point at loopback / private-IP mediators. Never set
/// in production.
fn skip_outbound_url_validation() -> bool {
    skip_outbound_url_validation_for(
        std::env::var("AG_ALLOW_LOCAL_OOB")
            .ok()
            .as_deref(),
    )
}

/// [`skip_outbound_url_validation`] for an `AG_ALLOW_LOCAL_OOB` value, so tests
/// can supply it without changing the process environment.
fn skip_outbound_url_validation_for(value: Option<&str>) -> bool {
    let enabled = value
        .map(|v| {
            matches!(
                v.to_ascii_lowercase()
                    .as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false);
    if enabled {
        warn!(
            "AG_ALLOW_LOCAL_OOB is set: OOB URL SSRF validation is DISABLED. \
             This is for dev/test only and must never be set in production."
        );
    }
    enabled
}

/// Validate that a caller-supplied URL is safe for outbound HTTP requests (SSRF prevention).
///
/// Enforces:
/// - Scheme allowlist: only `http` and `https`.
/// - Blocks `localhost` / `*.localhost` domain names.
/// - Blocks all IPv4 private, loopback, link-local (169.254/16 — covers AWS/GCP metadata),
///   unspecified, broadcast, and CGN (100.64/10) ranges.
/// - Blocks IPv6 loopback, unspecified, unique-local (fc00::/7), and link-local (fe80::/10).
fn validate_outbound_url(url: &url::Url) -> Result<(), String> {
    match url.scheme() {
        "http" | "https" => {}
        scheme => return Err(format!("OOB URL scheme '{}' is not allowed; only http and https are permitted", scheme)),
    }

    let host = url
        .host()
        .ok_or_else(|| "OOB URL missing host".to_string())?;

    match host {
        url::Host::Domain(domain) => {
            let lower = domain.to_lowercase();
            if lower == "localhost" || lower.ends_with(".localhost") {
                return Err(format!("OOB URL host '{}' is not permitted (loopback)", domain));
            }
        }
        url::Host::Ipv4(addr) => {
            if is_blocked_ipv4(addr) {
                return Err(format!("OOB URL host '{}' is in a blocked IP range", addr));
            }
        }
        url::Host::Ipv6(addr) => {
            if is_blocked_ipv6(addr) {
                return Err(format!("OOB URL host '{}' is in a blocked IP range", addr));
            }
        }
    }

    Ok(())
}

fn is_blocked_ipv4(addr: std::net::Ipv4Addr) -> bool {
    addr.is_loopback()                                                     // 127.0.0.0/8
        || addr.is_private()                                               // 10/8, 172.16/12, 192.168/16
        || addr.is_link_local()                                            // 169.254.0.0/16 (AWS/GCP metadata)
        || addr.is_unspecified()                                           // 0.0.0.0
        || addr.is_broadcast()                                             // 255.255.255.255
        || (addr.octets()[0] == 100 && (addr.octets()[1] & 0xC0) == 64) // 100.64.0.0/10 CGN
}

fn is_blocked_ipv6(addr: std::net::Ipv6Addr) -> bool {
    addr.is_loopback()                               // ::1
        || addr.is_unspecified()                     // ::
        || (addr.segments()[0] & 0xFE00) == 0xFC00  // fc00::/7 unique-local
        || (addr.segments()[0] & 0xFFC0) == 0xFE80 // fe80::/10 link-local
}

/// Parse an OOB invitation URL and extract the inviter's DID, mediator DID, and mediator URL.
///
/// Supports two OOB URL formats:
///   1. Inline: `https://mediator.example.com?_oob=<base64_encoded_invitation>`
///   2. Referenced: `https://mediator.example.com/oob?_oobid=<id>` (fetches invitation from the URL)
///
/// The invitation JSON contains:
///   { "from": "did:...", "body": { "accept": [...] } }
///
/// The mediator DID is resolved from the mediator URL's DID document.
/// Decode a base64-encoded string, trying URL_SAFE_NO_PAD, URL_SAFE, then STANDARD encodings.
fn decode_base64(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(input))
}

async fn parse_oob_invitation(oob_url: &str) -> Result<ParsedOobInvitation, String> {
    let url = url::Url::parse(oob_url).map_err(|e| format!("Invalid OOB URL: {}", e))?;
    if !skip_outbound_url_validation() {
        validate_outbound_url(&url)?;
    }

    // Extract optional main_did query parameter (base64-encoded DID string)
    let main_did = url
        .query_pairs()
        .find(|(key, _)| key == "main_did")
        .and_then(|(_, value)| {
            let decoded_bytes = decode_base64(value.as_ref()).ok()?;
            String::from_utf8(decoded_bytes).ok()
        });

    // Check for inline _oob parameter first, then referenced _oobid
    let oob_inline = url
        .query_pairs()
        .find(|(key, _)| key == "_oob")
        .map(|(_, value)| value.to_string());

    let oob_id = url
        .query_pairs()
        .find(|(key, _)| key == "_oobid")
        .map(|(_, value)| value.to_string());

    let invitation: serde_json::Value = if let Some(oob_param) = oob_inline {
        // Inline: decode base64 from _oob parameter
        let decoded = decode_base64(&oob_param).map_err(|e| format!("Failed to decode OOB base64: {}", e))?;

        serde_json::from_slice(&decoded).map_err(|e| format!("Failed to parse OOB JSON: {}", e))?
    } else if oob_id.is_some() {
        // Referenced: fetch the invitation from the full (attacker-supplied) OOB
        // URL through the SSRF egress guard (DNS-pinned, redirect-revalidated).
        let response = guarded_oob_get(oob_url, true).await?;

        if !response.status().is_success() {
            return Err(format!("OOB invitation fetch failed with status {}", response.status()));
        }

        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| format!("Failed to parse OOB invitation response: {}", e))?;

        // The mediator may return the invitation directly or wrapped in a response envelope
        // with the invitation base64-encoded in a "data" field.
        if body.get("from").is_some() {
            // Direct invitation JSON
            body
        } else if let Some(data_str) = body
            .get("data")
            .and_then(|v| v.as_str())
        {
            // Envelope format: { "data": "<base64_encoded_invitation>" }
            let decoded = decode_base64(data_str).map_err(|e| format!("Failed to decode OOB data base64: {}", e))?;

            serde_json::from_slice(&decoded)
                .map_err(|e| format!("Failed to parse OOB invitation from data field: {}", e))?
        } else {
            return Err(format!(
                "OOB response has no 'from' field or 'data' envelope. Keys: {:?}",
                body.as_object()
                    .map(|o| o.keys().collect::<Vec<_>>())
                    .unwrap_or_default()
            ));
        }
    } else {
        return Err("OOB URL missing _oob or _oobid parameter".to_string());
    };

    // Extract inviter's DID
    let inviter_did = invitation
        .get("from")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "OOB invitation missing 'from' field".to_string())?;

    // Extract mediator URL from the OOB URL path (everything up to the last path segment)
    // e.g. http://localhost:7037/mediator/v1/oob?... → http://localhost:7037/mediator/v1
    let base = format!(
        "{}://{}{}",
        url.scheme(),
        url.host_str()
            .ok_or_else(|| "OOB URL missing host".to_string())?,
        url.port()
            .map(|p| format!(":{}", p))
            .unwrap_or_default()
    );
    let path = url
        .path()
        .trim_end_matches('/');
    let mediator_url = if let Some(pos) = path.rfind('/') {
        format!("{}{}", base, &path[..pos])
    } else {
        base
    };

    // Resolve mediator DID from the mediator's well-known endpoint
    let mediator_did = fetch_mediator_did_from_url(&mediator_url)
        .await
        .map_err(|e| format!("Failed to resolve mediator DID: {}", e))?;

    Ok(ParsedOobInvitation {
        inviter_did,
        mediator_did,
        mediator_url,
        main_did,
    })
}

/// Every DIDComm service endpoint a DID document lists, in order: the
/// `serviceEndpoint` of each `DIDCommMessaging` or `dm` service, given as a URI,
/// an object with a `uri`, or an array of either.
fn didcomm_service_endpoints(did_doc: &serde_json::Value) -> Vec<String> {
    fn collect(
        endpoint: &serde_json::Value,
        uris: &mut Vec<String>,
    ) {
        match endpoint {
            serde_json::Value::String(uri) => uris.push(uri.clone()),
            serde_json::Value::Object(entry) => {
                if let Some(uri) = entry
                    .get("uri")
                    .and_then(|uri| uri.as_str())
                {
                    uris.push(uri.to_string());
                }
            }
            serde_json::Value::Array(entries) => {
                for entry in entries {
                    collect(entry, uris);
                }
            }
            _ => {}
        }
    }
    let is_didcomm = |service: &serde_json::Value| match service.get("type") {
        Some(serde_json::Value::String(kind)) => kind == "DIDCommMessaging" || kind == "dm",
        Some(serde_json::Value::Array(kinds)) => kinds
            .iter()
            .any(|kind| matches!(kind.as_str(), Some("DIDCommMessaging" | "dm"))),
        _ => false,
    };
    let mut uris = Vec::new();
    for service in did_doc
        .get("service")
        .and_then(|services| services.as_array())
        .into_iter()
        .flatten()
        .filter(|service| is_didcomm(service))
    {
        if let Some(endpoint) = service.get("serviceEndpoint") {
            collect(endpoint, &mut uris);
        }
    }
    uris
}

/// The first DIDComm service endpoint a DID document lists.
fn extract_didcomm_service_endpoint(
    did_doc: &serde_json::Value,
    did: &str,
) -> Result<String, TrustRegistryError> {
    if did_doc
        .get("service")
        .and_then(|s| s.as_array())
        .is_none()
    {
        return Err(TrustRegistryError::ConnectionError(format!("DID document for '{}' has no 'service' array", did)));
    }
    didcomm_service_endpoints(did_doc)
        .into_iter()
        .next()
        .ok_or_else(|| {
            TrustRegistryError::ConnectionError(format!(
                "DID document for '{}' has no DIDCommMessaging/dm service endpoint",
                did
            ))
        })
}

/// What a refused mediator DID is told. The reason is logged instead, so the
/// answer cannot be used to probe which internal addresses exist.
pub(crate) const MEDIATOR_REFUSED: &str = "the mediator DID must resolve to DIDComm endpoints at allowed addresses";

/// What a refused registry DID is told. The reason is logged instead.
pub(crate) const REGISTRY_DID_REFUSED: &str = "the registry DID must resolve, and be reached through the mediator DID";

/// A vetted DID's document and, for a did:webvh, the version (`versionId`) vetted.
pub(crate) type VettedDid = (serde_json::Value, Option<String>);

/// The DID documents of a registry reached by admin DID and of its mediator,
/// as vetted. Its client is built with both cached, so the messaging SDK does
/// not fetch either document itself.
pub(crate) struct VettedRoute {
    pub(crate) mediator: serde_json::Value,
    pub(crate) registry: serde_json::Value,
    /// The did:webvh versions vetted, by DID.
    pub(crate) versions: BTreeMap<String, String>,
}

impl VettedRoute {
    /// The route through `mediator_did`, vetted as `mediator`, to `registry_did`,
    /// vetted as `registry`.
    pub(crate) fn new(
        mediator_did: &str,
        mediator: VettedDid,
        registry_did: &str,
        registry: VettedDid,
    ) -> Self {
        let (mediator, mediator_version) = mediator;
        let (registry, registry_version) = registry;
        let versions = [(mediator_did, mediator_version), (registry_did, registry_version)]
            .into_iter()
            .filter_map(|(did, version)| Some((did.to_string(), version?)))
            .collect();
        Self { mediator, registry, versions }
    }
}

/// Vet the mediator and the registry of a registry reached by admin DID, as
/// [`vet_mediator_did`] and [`vet_registry_did`] do, each did:webvh held to the
/// version `vetted` names for it.
pub(crate) async fn vet_admin_did_route(
    registry_did: &str,
    mediator_did: &str,
    vetted: &BTreeMap<String, String>,
) -> Result<VettedRoute, TrustRegistryError> {
    let mediator = vet_mediator_did(
        mediator_did,
        vetted
            .get(mediator_did)
            .map(String::as_str),
    )
    .await?;
    let registry = vet_registry_did(
        registry_did,
        mediator_did,
        vetted
            .get(registry_did)
            .map(String::as_str),
    )
    .await?;
    Ok(VettedRoute::new(mediator_did, mediator, registry_did, registry))
}

/// Raise each DID's version in `vetted` to the one in `versions`, never to an
/// earlier one: two builds that vet at once may finish in either order.
fn raise_vetted_versions(
    vetted: &mut BTreeMap<String, String>,
    versions: BTreeMap<String, String>,
) {
    let number = |version: &str| -> u64 {
        version
            .split_once('-')
            .and_then(|(number, _)| number.parse().ok())
            .unwrap_or(0)
    };
    for (did, version) in versions {
        if vetted
            .get(&did)
            .is_none_or(|current| number(&version) >= number(current))
        {
            vetted.insert(did, version);
        }
    }
}

/// The DID document of `mediator_did`, refused unless it is a did:web, did:webvh
/// or did:peer whose document lists a DIDComm endpoint, and every endpoint it
/// lists is an address the strict egress policy allows. The messaging SDK
/// connects to those endpoints itself, so they are vetted before it is handed
/// the DID. `AG_ALLOW_LOCAL_OOB` lifts the address check for local development,
/// as it does for OOB invitations. A did:webvh's log must hold the version
/// `vetted`, when given.
pub(crate) async fn vet_mediator_did(
    mediator_did: &str,
    vetted: Option<&str>,
) -> Result<VettedDid, TrustRegistryError> {
    vet_mediator_did_inner(mediator_did, skip_outbound_url_validation(), bdd_egress_allowlist().as_deref(), vetted)
        .await
}

/// The DID document of `registry_did`, refused unless it is a did:web, did:webvh
/// or did:peer, and each DIDComm endpoint it lists is `mediator_did` or an address
/// the strict egress policy allows. A message to the registry is routed by its
/// document, so an endpoint naming another DID would have the messaging SDK
/// resolve that DID outside the egress guard. A did:webvh's log must hold the
/// version `vetted`, when given.
pub(crate) async fn vet_registry_did(
    registry_did: &str,
    mediator_did: &str,
    vetted: Option<&str>,
) -> Result<VettedDid, TrustRegistryError> {
    vet_registry_did_inner(
        registry_did,
        mediator_did,
        skip_outbound_url_validation(),
        bdd_egress_allowlist().as_deref(),
        vetted,
    )
    .await
}

async fn vet_mediator_did_inner(
    mediator_did: &str,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
    vetted: Option<&str>,
) -> Result<VettedDid, TrustRegistryError> {
    let refused = |reason: String| {
        warn!(mediator_did = %mediator_did, reason = ?reason, "Mediator DID refused");
        TrustRegistryError::ConnectionError(MEDIATOR_REFUSED.to_string())
    };
    let (document, version) = resolve_for_vetting(mediator_did, skip_guard, exact_allowlist, vetted)
        .await
        .map_err(refused)?;
    let endpoints = didcomm_service_endpoints(&document);
    if endpoints.is_empty() {
        return Err(refused("its DID document lists no DIDComm endpoint".to_string()));
    }
    if !skip_guard {
        for endpoint in &endpoints {
            vet_endpoint_url(endpoint, exact_allowlist)
                .await
                .map_err(refused)?;
        }
    }
    Ok((document, version))
}

async fn vet_registry_did_inner(
    registry_did: &str,
    mediator_did: &str,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
    vetted: Option<&str>,
) -> Result<VettedDid, TrustRegistryError> {
    let refused = |reason: String| {
        warn!(registry_did = %registry_did, reason = ?reason, "Registry DID refused");
        TrustRegistryError::ConnectionError(REGISTRY_DID_REFUSED.to_string())
    };
    let (document, version) = resolve_for_vetting(registry_did, skip_guard, exact_allowlist, vetted)
        .await
        .map_err(refused)?;
    for endpoint in didcomm_service_endpoints(&document) {
        if endpoint.starts_with("did:") {
            let routed_through = endpoint
                .split('#')
                .next()
                .unwrap_or_default();
            if routed_through != mediator_did {
                return Err(refused(format!("it is reached through '{routed_through}', not the mediator DID")));
            }
        } else if !skip_guard {
            vet_endpoint_url(&endpoint, exact_allowlist)
                .await
                .map_err(refused)?;
        }
    }
    Ok((document, version))
}

/// The document of a did:web or a did:webvh, fetched through the strict egress
/// guard (a did:webvh's log verified first), or of a did:peer, read from the DID
/// itself. No other method is resolved.
async fn resolve_for_vetting(
    did: &str,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
    vetted: Option<&str>,
) -> Result<VettedDid, String> {
    tokio::time::timeout(DID_RESOLUTION_TIMEOUT, resolve_any_for_vetting(did, skip_guard, exact_allowlist, vetted))
        .await
        .map_err(|_| format!("it was not resolved within {} s", DID_RESOLUTION_TIMEOUT.as_secs()))?
}

/// How long resolving one registry or mediator DID may take: its fetches, redirects and
/// verification together.
const DID_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(30);

async fn resolve_any_for_vetting(
    did: &str,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
    vetted: Option<&str>,
) -> Result<VettedDid, String> {
    #[cfg(feature = "didwebvh")]
    if did.starts_with("did:webvh:") {
        return resolve_did_webvh_document_inner(did, skip_guard, exact_allowlist, vetted)
            .await
            .map(|(document, version)| (document, Some(version)));
    }
    #[cfg(not(feature = "didwebvh"))]
    let _ = vetted;
    let document = if did.starts_with("did:web:") {
        resolve_did_web_document_inner(did, skip_guard, exact_allowlist)
            .await
            .map_err(|e| e.to_string())
    } else if did.starts_with("did:peer:") {
        resolve_did_peer_document(did).map_err(|e| e.to_string())
    } else {
        Err(format!("only {} is resolved", super::transport::ADMIN_DID_METHODS))
    }?;
    Ok((document, None))
}

/// Refuse a DIDComm endpoint unless it is an `http`, `https`, `ws` or `wss`
/// URL the strict egress policy allows at every address its host resolves to.
async fn vet_endpoint_url(
    endpoint: &str,
    exact_allowlist: Option<&str>,
) -> Result<(), String> {
    let mut url = url::Url::parse(endpoint).map_err(|e| format!("endpoint '{endpoint}' is not a URL: {e}"))?;
    let scheme = match url.scheme() {
        "https" | "wss" => "https",
        "http" | "ws" => "http",
        other => return Err(format!("endpoint scheme '{other}' is not allowed")),
    };
    url.set_scheme(scheme)
        .map_err(|()| format!("endpoint '{endpoint}' has no {scheme} form"))?;
    crate::egress::vet_strict(url.as_str(), exact_allowlist)
        .await
        .map_err(|e| format!("endpoint '{endpoint}': {e}"))
}

/// The registry among `registries` that `did` names for a resource of
/// `tenant_id`: the tenant's own registry with that DID, else an
/// appliance-wide one. Never another tenant's, whose connection signs as that
/// tenant's DID. Of several, one `usable` accepts comes first, then a
/// Connected one, then the first stored.
fn registry_for_tenant(
    registries: Vec<super::types::TrustRegistry>,
    did: &str,
    tenant_id: Option<&str>,
    usable: impl Fn(&super::types::TrustRegistry) -> bool,
) -> Option<super::types::TrustRegistry> {
    let owner_rank = |tr: &super::types::TrustRegistry| match tr.tenant_id.as_deref() {
        None => Some(1),
        owner if owner == tenant_id => Some(0),
        Some(_) => None,
    };
    registries
        .into_iter()
        .filter(|tr| {
            tr.main_did.as_deref() == Some(did)
                || tr.registry_did.as_deref() == Some(did)
                || tr.did.as_deref() == Some(did)
        })
        .filter_map(|tr| owner_rank(&tr).map(|rank| (rank, tr)))
        .min_by_key(|(rank, tr)| {
            (*rank, !usable(tr), tr.connection_status != super::types::TrustRegistryConnectionStatus::Connected)
        })
        .map(|(_, tr)| tr)
}

/// Resolve a trust registry DID to discover its mediator endpoint and DID.
///
/// Supported DID methods:
/// - `did:web` — fetches DID document via HTTPS, extracts `DIDCommMessaging` service endpoint.
/// - `did:peer` — self-describing; resolves the DID document from the DID string itself,
///   extracts the `dm` service endpoint.
///
/// The mediator DID is resolved from the discovered service endpoint.
async fn resolve_mediator_from_did(did: &str) -> Result<(String, String), TrustRegistryError> {
    let did_doc: serde_json::Value = if did.starts_with("did:web:") {
        resolve_did_web_document(did).await?
    } else if did.starts_with("did:peer:") {
        resolve_did_peer_document(did)?
    } else {
        return Err(TrustRegistryError::ConnectionError(format!(
            "Temporary connections only supported for did:web and did:peer registries, got '{}'",
            did
        )));
    };

    let mediator_url = extract_didcomm_service_endpoint(&did_doc, did)?;

    // Resolve mediator DID from the service endpoint
    let mediator_did = fetch_mediator_did_from_url(&mediator_url)
        .await
        .map_err(|e| {
            TrustRegistryError::ConnectionError(format!(
                "Failed to resolve mediator DID from '{}': {}",
                mediator_url, e
            ))
        })?;

    Ok((mediator_url, mediator_did))
}

/// GET an attacker-influenceable OOB / did:web URL through the shared SSRF
/// egress guard (`EgressPolicy::Strict`): the host is validated, DNS-resolved
/// once and pinned, and every redirect hop is re-validated — closing the
/// DNS-rebinding and public→internal-redirect gaps that a static URL check
/// (`validate_outbound_url`) leaves open.
///
/// The dev/test escape hatch `AG_ALLOW_LOCAL_OOB` (see
/// [`skip_outbound_url_validation`]) falls back to the plain short-timeout
/// client so local loopback fixtures keep resolving; production (env unset)
/// always goes through the guard.
///
/// On a guard block the detailed reason (including the resolved internal IP) is
/// logged server-side only and a generic message is returned, so the HTTP body
/// can't be used as a DNS-rebind / SSRF oracle.
async fn guarded_oob_get(
    url: &str,
    accept_json: bool,
) -> Result<reqwest::Response, String> {
    guarded_oob_get_inner(url, accept_json, skip_outbound_url_validation(), bdd_egress_allowlist().as_deref()).await
}

async fn guarded_oob_get_inner(
    url: &str,
    accept_json: bool,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
) -> Result<reqwest::Response, String> {
    if skip_guard {
        let client =
            crate::http_client::with_short_timeout().map_err(|e| format!("Failed to create HTTP client: {}", e))?;
        let mut request = client.get(url);
        if accept_json {
            request = request.header(ACCEPT, "application/json");
        }
        return request
            .send()
            .await
            .map_err(|e| format!("Failed to fetch {}: {}", url, e));
    }

    let mut headers = HeaderMap::new();
    if accept_json {
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    }

    match guarded_send_inner(
        Method::GET,
        url,
        headers,
        None,
        EgressPolicy::Strict,
        Duration::from_secs(crate::http_client::SHORT_TIMEOUT_SECS),
        exact_allowlist,
    )
    .await
    {
        Ok(response) => Ok(response),
        Err(EgressError::Blocked(reason)) => {
            warn!("OOB/did:web fetch blocked by egress policy for {}: {}", url, reason);
            Err("URL blocked by egress policy".to_string())
        }
        Err(other) => Err(format!("Failed to fetch {}: {}", url, other)),
    }
}

/// The URL of a did:web's document: its `:`-separated segments become the host
/// and path, and only then is a `%3A` in the host read as the port's colon.
fn did_web_document_url(did: &str) -> String {
    let mut segments = did
        .strip_prefix("did:web:")
        .unwrap_or(did)
        .split(':');
    let host = segments
        .next()
        .unwrap_or_default()
        .replace("%3A", ":")
        .replace("%3a", ":");
    let path: Vec<&str> = segments.collect();
    if path.is_empty() {
        format!("https://{host}/.well-known/did.json")
    } else {
        format!("https://{host}/{}/did.json", path.join("/"))
    }
}

/// The most of a did:web document the gateway reads.
const MAX_DID_DOCUMENT_BYTES: usize = 256 * 1024;

/// The most of a did:webvh's log or witness proofs the gateway reads: the limit didwebvh-rs's
/// own resolver applies, so a log the DIDComm SDK can resolve is never refused here.
#[cfg(feature = "didwebvh")]
const MAX_DID_WEBVH_FILE_BYTES: usize = didwebvh_rs::resolve::DEFAULT_MAX_RESPONSE_BYTES as usize;

/// The body of a DID file answered by a host the DID names, refused once it passes `max_bytes`
/// or the short request timeout.
async fn read_did_file(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<bytes::Bytes, String> {
    let limits =
        crate::proxy::upstream_body::UpstreamBodyLimits::new(max_bytes, None, crate::http_client::SHORT_TIMEOUT_SECS);
    crate::proxy::upstream_body::read_bounded(response, limits)
        .await
        .map_err(|e| e.to_string())
}

/// Resolve a did:web to its DID document via HTTPS.
async fn resolve_did_web_document(did: &str) -> Result<serde_json::Value, TrustRegistryError> {
    resolve_did_web_document_inner(did, skip_outbound_url_validation(), bdd_egress_allowlist().as_deref()).await
}

async fn resolve_did_web_document_inner(
    did: &str,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
) -> Result<serde_json::Value, TrustRegistryError> {
    let did_doc_url = did_web_document_url(did);

    debug!("Resolving DID document for '{}' from: {}", did, did_doc_url);

    let response = guarded_oob_get_inner(&did_doc_url, false, skip_guard, exact_allowlist)
        .await
        .map_err(TrustRegistryError::ConnectionError)?;

    if !response.status().is_success() {
        return Err(TrustRegistryError::ConnectionError(format!(
            "DID document fetch failed with status {} for '{}'",
            response.status(),
            did
        )));
    }

    let body = read_did_file(response, MAX_DID_DOCUMENT_BYTES)
        .await
        .map_err(|e| {
            TrustRegistryError::ConnectionError(format!("Failed to read DID document for '{}': {}", did, e))
        })?;
    serde_json::from_slice(&body)
        .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to parse DID document for '{}': {}", did, e)))
}

/// The most witnesses a did:webvh's log may name in any entry. Verifying a log checks each
/// witness's proofs against every earlier entry, so the work grows with entries times witnesses.
#[cfg(feature = "didwebvh")]
const MAX_DID_WEBVH_WITNESSES: usize = 16;

/// How many did:webvh logs are verified at once, each on a blocking thread. A
/// verification outlives a resolution that timed out, so this bounds the CPU
/// they can take together.
#[cfg(feature = "didwebvh")]
static DID_WEBVH_VERIFICATIONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

/// The current document of a did:webvh. Its log (and its witness proofs, when
/// the log names witnesses) is fetched through the strict egress guard, as a
/// did:web's document is, then verified with didwebvh-rs on a blocking thread:
/// the SCID, the hash chain, every entry's proof and authorisation, and the
/// witness threshold. A log naming more than [`MAX_DID_WEBVH_WITNESSES`]
/// witnesses, a log that does not hold the version `vetted` (the one vetted
/// last, when there was one), a deactivated DID and a document whose `id` is not
/// `did` are refused. Returns the document and the version it is at.
#[cfg(feature = "didwebvh")]
async fn resolve_did_webvh_document_inner(
    did: &str,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
    vetted: Option<&str>,
) -> Result<(serde_json::Value, String), String> {
    use didwebvh_rs::DIDWebVHState;
    use didwebvh_rs::prelude::LogEntryMethods;

    let url = didwebvh_rs::url::WebVHURL::parse_did_url(did).map_err(|e| format!("not a did:webvh: {e}"))?;
    let log = fetch_did_webvh_file(&url, "did.jsonl", skip_guard, exact_allowlist).await?;
    let entries = DIDWebVHState::parse_log_entries(&log).map_err(|e| format!("its log does not parse: {e}"))?;
    let witnesses = entries
        .iter()
        .filter_map(|entry| {
            entry
                .log_entry
                .get_parameters()
                .witness
        })
        .filter_map(|witness| {
            witness
                .witnesses()
                .map(<[_]>::len)
        })
        .max()
        .unwrap_or(0);
    if witnesses > MAX_DID_WEBVH_WITNESSES {
        return Err(format!("its log names {witnesses} witnesses, more than {MAX_DID_WEBVH_WITNESSES}"));
    }
    if let Some(vetted) = vetted
        && !entries.iter().any(|entry| {
            entry
                .log_entry
                .get_version_id()
                == vetted
        })
    {
        return Err(format!("its log does not hold version {vetted}, the last one vetted"));
    }
    let witness_proofs = if DIDWebVHState::needs_witness_proofs(&entries) {
        Some(fetch_did_webvh_file(&url, "did-witness.json", skip_guard, exact_allowlist).await?)
    } else {
        None
    };
    let permit = DID_WEBVH_VERIFICATIONS
        .acquire()
        .await
        .map_err(|e| format!("its log could not be verified: {e}"))?;
    let requested = did.to_string();
    let (document, deactivated, version) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        tokio::runtime::Handle::current().block_on(async move {
            let mut state = DIDWebVHState::default();
            let (entry, metadata) = state
                .resolve_log(&requested, &log, witness_proofs.as_deref())
                .await
                .map_err(|e| format!("its log does not verify: {e}"))?;
            let document = entry
                .get_did_document()
                .map_err(|e| format!("its document cannot be read: {e}"))?;
            Ok::<_, String>((document, metadata.deactivated, metadata.version_id))
        })
    })
    .await
    .map_err(|e| format!("its log could not be verified: {e}"))??;
    if deactivated {
        return Err("it is deactivated".to_string());
    }
    if document
        .get("id")
        .and_then(serde_json::Value::as_str)
        != Some(did)
    {
        return Err("its document names another DID".to_string());
    }
    Ok((document, version))
}

/// One file of a did:webvh (`did.jsonl`, `did-witness.json`), fetched through
/// the strict egress guard and read up to [`MAX_DID_WEBVH_FILE_BYTES`].
#[cfg(feature = "didwebvh")]
async fn fetch_did_webvh_file(
    url: &didwebvh_rs::url::WebVHURL,
    file: &str,
    skip_guard: bool,
    exact_allowlist: Option<&str>,
) -> Result<String, String> {
    let policy = if skip_guard || exact_allowlist.is_some() {
        didwebvh_rs::prelude::HostPolicy::AllowPrivate
    } else {
        didwebvh_rs::prelude::HostPolicy::PublicOnly
    };
    let file_url = url
        .get_fetch_url(file, policy)
        .map_err(|e| format!("no URL for its {file}: {e}"))?;
    let response = guarded_oob_get_inner(file_url.as_str(), false, skip_guard, exact_allowlist).await?;
    if !response.status().is_success() {
        return Err(format!("its {file} was answered with status {}", response.status()));
    }
    let body = read_did_file(response, MAX_DID_WEBVH_FILE_BYTES)
        .await
        .map_err(|e| format!("its {file} could not be read: {e}"))?;
    String::from_utf8(body.to_vec()).map_err(|_| format!("its {file} is not UTF-8"))
}

/// Resolve a did:peer to its DID document (self-describing, no network call).
fn resolve_did_peer_document(did: &str) -> Result<serde_json::Value, TrustRegistryError> {
    use std::str::FromStr;
    let peer_did = affinidi_did_common::DID::from_str(did)
        .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to parse did:peer '{}': {:?}", did, e)))?;
    let doc = peer_did
        .resolve()
        .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to resolve did:peer '{}': {:?}", did, e)))?;
    serde_json::to_value(&doc)
        .map_err(|e| TrustRegistryError::ConnectionError(format!("Failed to serialize did:peer document: {}", e)))
}

// =============================================================================
// ATM Instance Creation
// =============================================================================

pub(crate) fn trust_registry_payload(
    trust_registry_id: &str,
    mediator_did: &str,
    our_did: &str,
) -> crate::event_hook::ConnectionPointPayload {
    crate::event_hook::ConnectionPointPayload::minted(
        trust_registry_id,
        &format!("Trust registry {trust_registry_id}"),
        "",
        "",
        "",
        mediator_did,
        our_did,
    )
}

/// Create a DIDComm client for trust registry communication.
///
/// Wraps `DIDCommClient::new_with_mediator_document` + DID document
/// pre-caching + `enable_websocket`. `mediator_document` is cached before the
/// client's profile is built, which resolves the mediator. `documents` are
/// cached **before** enabling the WebSocket: `enable_websocket` triggers
/// mediator authentication, which resolves our `did:web` over HTTPS, and at
/// startup the gateway's own HTTP server may not be ready yet.
async fn create_tr_client(
    registry_name: &str,
    our_did: &str,
    mediator_did: &str,
    secrets: &[Secret],
    mediator_document: Option<serde_json::Value>,
    documents: &[(&str, &serde_json::Value)],
    first_call_retry: FirstCallRetry,
    clients: &BuildClients,
) -> Result<crate::comm::didcomm::client::DIDCommClient, String> {
    let mut client = crate::comm::didcomm::client::DIDCommClient::new_with_mediator_document(
        our_did.to_string(),
        secrets.to_vec(),
        Some(mediator_did.to_string()),
        mediator_document,
        Some(format!("trust-registry-{}", registry_name)),
    )
    .await?;
    clients.hold(&client);

    let prepared = async {
        for (did, doc) in documents {
            client
                .cache_did_document(did, (*doc).clone())
                .await?;
            debug!(did = %did, "Pre-cached DID document in ATM resolver");
        }
        client
            .enable_websocket_with(first_call_retry)
            .await
    }
    .await;

    // A failed enable may already have started the websocket transport.
    if let Err(e) = prepared {
        client
            .atm()
            .graceful_shutdown()
            .await;
        return Err(e);
    }

    Ok(client)
}

/// Whole milliseconds with an `ms` unit, for a wait shown in a log line.
///
/// The `Debug` form of a `Duration` carries nanoseconds (`9.999827541s`), a digit run that
/// the phone number redaction rule masks.
fn wait_label(wait: Duration) -> String {
    format!("{}ms", wait.as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: &str) -> url::Url {
        url::Url::parse(url).expect("test URL must be syntactically valid")
    }

    #[test]
    fn test_wait_label_survives_example_redaction() {
        let redactor = crate::observability::log_redact::example_redactor();
        for wait in [Duration::new(9, 999_827_541), Duration::from_millis(29_999), Duration::from_secs(30)] {
            let line = format!("waiting for response (timeout: {})", wait_label(wait));
            assert_eq!(
                redactor
                    .redact(&line)
                    .as_ref(),
                line
            );
        }
    }

    #[test]
    fn test_wait_label_formats_whole_milliseconds() {
        assert_eq!(wait_label(Duration::new(9, 999_827_541)), "9999ms");
        assert_eq!(wait_label(Duration::from_secs(30)), "30000ms");
        assert_eq!(wait_label(Duration::ZERO), "0ms");
    }

    // --- Active/Standby gate ---

    async fn deleted_events_after(
        registries: &[super::super::types::TrustRegistry],
        expected: usize,
    ) -> Vec<String> {
        let manager = test_manager();
        let (url, captured) = crate::event_hook::tests_support::serve(204, "").await;
        let hook = crate::event_hook::EventHook::new(crate::event_hook::EventHookSettings {
            hook_url: Some(url),
            ..crate::event_hook::EventHookSettings::default()
        });
        manager.set_event_hook(hook, None);
        for registry in registries {
            manager.announce_deleted(registry);
        }
        for _ in 0..100 {
            if captured.lock().unwrap().len() >= expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        captured
            .lock()
            .unwrap()
            .iter()
            .map(|call| call.body.clone())
            .collect()
    }

    fn stored_registry(
        our_did: Option<&str>,
        mediator_did: Option<&str>,
    ) -> super::super::types::TrustRegistry {
        let mut registry = super::super::types::TrustRegistry::new(
            "tr".into(),
            String::new(),
            "https://oob.example".into(),
            DidMethod::Peer,
        );
        registry.our_did = our_did.map(str::to_string);
        registry.mediator_did = mediator_did.map(str::to_string);
        registry
    }

    #[tokio::test]
    async fn deleting_a_connected_registry_reports_its_did() {
        let bodies =
            deleted_events_after(&[stored_registry(Some("did:peer:2.ours"), Some("did:web:mediator.example"))], 1)
                .await;
        assert_eq!(bodies.len(), 1, "one event: {bodies:?}");
        let event: serde_json::Value = serde_json::from_str(&bodies[0]).unwrap();
        assert_eq!(event["event"], "connection_point.deleted");
        assert_eq!(event["connection_point"]["did"], "did:peer:2.ours");
        assert_eq!(event["connection_point"]["mediator_did"], "did:web:mediator.example");
    }

    #[tokio::test]
    async fn deleting_a_registry_that_never_connected_reports_nothing() {
        let bodies = deleted_events_after(
            &[
                stored_registry(None, None),
                stored_registry(Some("did:peer:2.half"), None),
                stored_registry(Some("did:peer:2.sentinel"), Some("did:web:mediator.example")),
            ],
            1,
        )
        .await;
        assert_eq!(bodies.len(), 1, "only the connected registry is reported: {bodies:?}");
        assert!(bodies[0].contains("did:peer:2.sentinel"));
    }

    fn test_manager() -> Arc<TrustRegistryListenerManager> {
        let dir = tempfile::tempdir().expect("tempdir");
        TrustRegistryListenerManager::with_retry_policy(
            "example.com".to_string(),
            dir.path().to_path_buf(),
            None,
            ReconnectPolicy::default(),
        )
    }

    #[test]
    fn active_flag_defaults_true_and_toggles_idempotently() {
        let mgr = test_manager();
        assert!(mgr.is_active(), "a fresh manager is active by default");

        mgr.deactivate();
        assert!(!mgr.is_active());
        mgr.deactivate();
        assert!(!mgr.is_active(), "deactivate is idempotent");

        mgr.activate();
        assert!(mgr.is_active());
        mgr.activate();
        assert!(mgr.is_active(), "activate is idempotent");
    }

    #[tokio::test]
    async fn reconnect_all_from_store_returns_zero_without_store() {
        let mgr = test_manager();
        assert_eq!(
            mgr.reconnect_all_from_store()
                .await,
            0
        );
    }

    #[tokio::test]
    async fn disconnect_all_on_empty_is_noop() {
        let mgr = test_manager();
        mgr.disconnect_all().await;
        assert_eq!(
            mgr.active_connection_count()
                .await,
            0
        );
    }

    // --- connection lifecycle: one live mediator session per registry ---

    async fn test_connection(trust_registry_id: &str) -> TrustRegistryConnection {
        connection_to(trust_registry_id, "did:example:registry").await
    }

    async fn connection_to(
        trust_registry_id: &str,
        registry_did: &str,
    ) -> TrustRegistryConnection {
        TrustRegistryConnection {
            trust_registry_id: trust_registry_id.to_string(),
            our_did: "did:example:gateway".to_string(),
            registry_did: registry_did.to_string(),
            main_did: None,
            mediator_did: "did:example:mediator".to_string(),
            is_temporary: false,
            transport: RegistryTransport::ConnectionPoint,
            client: super::super::test_builds::offline_client().await,
            response_waiters: empty_waiters(),
            liveness: Default::default(),
        }
    }

    fn any_trqp() -> RegistryOperation<'static> {
        static QUERY: std::sync::LazyLock<TrqpQueryRequest> = std::sync::LazyLock::new(any_query);
        RegistryOperation::QueryAuthorization(&QUERY)
    }

    fn any_query() -> TrqpQueryRequest {
        TrqpQueryRequest {
            entity_id: "did:example:entity".to_string(),
            authority_id: "did:example:authority".to_string(),
            action: "issue".to_string(),
            resource: "credential".to_string(),
        }
    }

    async fn temporary_connection_to(registry_did: &str) -> TrustRegistryConnection {
        let mut connection = connection_to(&format!("temp-{}", uuid::Uuid::new_v4()), registry_did).await;
        connection.is_temporary = true;
        connection.main_did = Some(registry_did.to_string());
        connection
    }

    async fn connection_of(
        mgr: &TrustRegistryListenerManager,
        trust_registry_id: &str,
    ) -> Option<TrustRegistryConnection> {
        mgr.connections
            .read()
            .await
            .get(trust_registry_id)
            .cloned()
    }

    #[tokio::test]
    async fn installing_a_connection_closes_the_one_it_replaces() {
        let mgr = test_manager();
        let first = test_connection("tr-1").await;
        let pending = first
            .register_waiter("thread-1".to_string())
            .await;
        mgr.install_connection(first.clone())
            .await
            .expect("an Active node installs");

        mgr.spawn_reader("tr-1").await;

        let second = test_connection("tr-1").await;
        mgr.install_connection(second.clone())
            .await
            .expect("an Active node installs");

        assert!(pending.await.is_err(), "the replaced connection must be closed");
        assert!(
            !mgr.readers
                .read()
                .await
                .contains_key("tr-1"),
            "the replaced connection's reader must be stopped"
        );
        let stored = connection_of(&mgr, "tr-1")
            .await
            .expect("the replacement is stored");
        assert!(stored.is_same_client(&second));
        assert_eq!(
            mgr.active_connection_count()
                .await,
            1
        );
    }

    #[tokio::test]
    async fn installing_a_connection_keeps_other_registries_open() {
        let mgr = test_manager();
        let first = test_connection("tr-1").await;
        let _pending = first
            .register_waiter("thread-1".to_string())
            .await;
        mgr.install_connection(first.clone())
            .await
            .expect("an Active node installs");

        mgr.install_connection(connection_to("tr-2", "did:example:other-registry").await)
            .await
            .expect("an Active node installs");

        assert!(
            first
                .response_waiters
                .lock()
                .await
                .contains_key("thread-1"),
            "a connection for another registry must stay open"
        );
        assert_eq!(
            mgr.active_connection_count()
                .await,
            2
        );
    }

    #[tokio::test]
    async fn remove_connection_closes_the_removed_connection() {
        let mgr = test_manager();
        let connection = test_connection("tr-1").await;
        let pending = connection
            .register_waiter("thread-1".to_string())
            .await;
        mgr.install_connection(connection)
            .await
            .expect("an Active node installs");

        mgr.remove_connection("tr-1")
            .await;

        assert!(pending.await.is_err(), "the removed connection must be closed");
        assert!(
            connection_of(&mgr, "tr-1")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_stale_temporary_connection_is_removed_when_it_cannot_be_replaced() {
        let mgr = test_manager();
        let connection = temporary_connection_to("did:example:registry").await;
        let temp_id = connection
            .trust_registry_id
            .clone();
        mgr.install_connection(connection)
            .await
            .expect("an Active node installs");
        tokio::time::pause();
        tokio::time::advance(PREFLIGHT_QUIET * 2).await;

        let query = any_query();
        let result = mgr
            .send_with_reconnect(
                RegistryAddress::Did {
                    did: "did:example:registry",
                    tenant_id: None,
                },
                &RegistryOperation::QueryAuthorization(&query),
                Duration::from_secs(1),
            )
            .await;

        assert!(result.is_err(), "an unresolvable registry DID cannot get a new temporary connection");
        assert!(
            connection_of(&mgr, &temp_id)
                .await
                .is_none(),
            "the stale temporary connection must be removed"
        );
    }

    // --- ownership: one build per registry, owned by the manager ---

    /// A manager with a store, whose background retries wait `retry_seconds`.
    async fn owned_manager(
        retry_seconds: u64
    ) -> (Arc<TrustRegistryListenerManager>, Arc<super::super::FileSystemTrustRegistryStore>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = TrustRegistryListenerManager::with_retry_policy(
            "example.com".to_string(),
            dir.path().join("keys"),
            None,
            ReconnectPolicy {
                initial_backoff_seconds: retry_seconds,
                max_backoff_seconds: retry_seconds,
                backoff_multiplier: 1.0,
            },
        );
        let store = Arc::new(
            super::super::FileSystemTrustRegistryStore::new(dir.path().join("records"))
                .await
                .expect("store"),
        );
        mgr.set_store(store.clone())
            .await;
        (mgr, store, dir)
    }

    /// A stored registry with an identity, addressed to a DID unique to the test.
    async fn stored_with_identity(
        store: &super::super::FileSystemTrustRegistryStore,
        status: TrustRegistryConnectionStatus,
    ) -> super::super::types::TrustRegistry {
        let mut registry = stored_registry(Some("did:example:gateway"), Some("did:example:mediator"));
        registry.registry_did = Some(format!("did:example:registry-{}", registry.id));
        registry.connection_status = status;
        store
            .create(&registry)
            .await
            .expect("create");
        registry
    }

    fn registry_did_of(registry: &super::super::types::TrustRegistry) -> String {
        registry
            .registry_did
            .clone()
            .expect("the registry has a DID")
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    async fn eventually_connected(
        mgr: &TrustRegistryListenerManager,
        trust_registry_id: &str,
    ) -> Option<TrustRegistryConnection> {
        for _ in 0..100 {
            if let Some(connection) = connection_of(mgr, trust_registry_id).await {
                return Some(connection);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        None
    }

    #[tokio::test]
    async fn a_status_check_that_outlasts_its_cancelled_query_still_rebuilds_a_stale_connection() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let stale = connection_to(&registry.id, &registry_did_of(&registry)).await;
        mgr.install_connection(stale.clone())
            .await
            .expect("an Active node installs");
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        let release = Arc::new(tokio::sync::Notify::new());
        let held = release.clone();

        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            mgr.check_status(&stale, async move {
                held.notified().await;
                Err("Pre-flight timed out after 3s".to_string())
            }),
        )
        .await;
        assert!(cancelled.is_err(), "the query gave up during its status check");
        assert_eq!(super::super::test_builds::calls(&registry.id), 0, "nothing is rebuilt before the check ends");
        release.notify_one();

        let rebuilt = eventually_rebuilt(&mgr, &registry.id, &stale)
            .await
            .expect("the stale connection is replaced");
        assert!(!rebuilt.is_same_client(&stale));
        assert_eq!(super::super::test_builds::calls(&registry.id), 1);
    }

    #[tokio::test]
    async fn a_status_check_that_passes_after_its_query_gave_up_rebuilds_nothing() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let live = connection_to(&registry.id, &registry_did_of(&registry)).await;
        mgr.install_connection(live.clone())
            .await
            .expect("an Active node installs");
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        let release = Arc::new(tokio::sync::Notify::new());
        let held = release.clone();

        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            mgr.check_status(&live, async move {
                held.notified().await;
                Ok(())
            }),
        )
        .await;
        assert!(cancelled.is_err(), "the query gave up during its status check");
        release.notify_one();
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(super::super::test_builds::calls(&registry.id), 0);
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_some_and(|current| current.is_same_client(&live)),
            "the live connection stays installed"
        );
        assert!(
            live.liveness
                .heard_within(PREFLIGHT_QUIET),
            "the answer counts as hearing from the websocket"
        );
    }

    #[tokio::test]
    async fn a_failed_status_check_its_query_still_awaits_leaves_the_rebuild_to_that_query() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let stale = connection_to(&registry.id, &registry_did_of(&registry)).await;
        mgr.install_connection(stale.clone())
            .await
            .expect("an Active node installs");
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        let outcome = mgr
            .check_status(&stale, async { Err("Pre-flight timed out after 3s".to_string()) })
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(matches!(outcome, Err(TrustRegistryError::StaleConnection(_))), "{outcome:?}");
        assert_eq!(super::super::test_builds::calls(&registry.id), 0, "the query rebuilds, not the check");
    }

    async fn eventually_rebuilt(
        mgr: &TrustRegistryListenerManager,
        trust_registry_id: &str,
        stale: &TrustRegistryConnection,
    ) -> Option<TrustRegistryConnection> {
        for _ in 0..100 {
            if let Some(current) = connection_of(mgr, trust_registry_id).await
                && !current.is_same_client(stale)
            {
                return Some(current);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        None
    }

    #[tokio::test]
    async fn concurrent_rebuilds_of_a_stale_registry_share_one_build() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let did = registry_did_of(&registry);
        let stale = connection_to(&registry.id, &did).await;
        mgr.install_connection(stale.clone())
            .await
            .expect("an Active node installs");
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);

        let callers: Vec<_> = (0..5)
            .map(|_| {
                let (mgr, stale) = (mgr.clone(), stale.clone());
                tokio::spawn(async move {
                    mgr.rebuild(&stale, soon())
                        .await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        gate.notify_one();

        let mut rebuilt = Vec::new();
        for caller in callers {
            rebuilt.push(
                caller
                    .await
                    .unwrap()
                    .expect("every caller gets the rebuilt client"),
            );
        }
        assert_eq!(super::super::test_builds::calls(&registry.id), 1, "exactly one build runs");
        assert!(
            rebuilt
                .iter()
                .all(|c| c.is_same_client(&rebuilt[0]) && !c.is_same_client(&stale)),
            "every caller uses the same new client"
        );
        let current = connection_of(&mgr, &registry.id)
            .await
            .expect("installed");
        assert!(current.is_same_client(&rebuilt[0]));
    }

    #[tokio::test]
    async fn a_rebuild_request_for_a_replaced_client_returns_the_replacement_without_a_build() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let did = registry_did_of(&registry);
        let stale = connection_to(&registry.id, &did).await;
        let fresh = connection_to(&registry.id, &did).await;
        mgr.install_connection(stale.clone())
            .await
            .expect("an Active node installs");
        mgr.install_connection(fresh.clone())
            .await
            .expect("an Active node installs");
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        let current = mgr
            .rebuild(&stale, soon())
            .await
            .expect("the replacement is returned");

        assert!(current.is_same_client(&fresh));
        assert_eq!(super::super::test_builds::calls(&registry.id), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_build_aborted_at_its_timeout_shuts_down_the_client_it_created() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let held = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Stall(held.clone())]);

        let pending = mgr
            .request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
            .await
            .expect("the build starts");
        held.notified().await;
        assert_eq!(super::super::test_builds::shutdowns(&registry.id), 0);

        tokio::time::advance(BUILD_TIMEOUT + Duration::from_secs(1)).await;
        let outcome = TrustRegistryListenerManager::await_build(pending, None).await;

        assert!(matches!(outcome, Err(TrustRegistryError::Timeout(_))), "got {:?}", outcome.err());
        assert_eq!(super::super::test_builds::shutdowns(&registry.id), 1);
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_build_that_installs_its_client_does_not_shut_it_down() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        let pending = mgr
            .request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
            .await
            .expect("the build starts");
        let installed = TrustRegistryListenerManager::await_build(pending, None)
            .await
            .expect("the build installs its client");

        assert_eq!(super::super::test_builds::shutdowns(&registry.id), 0);
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_some_and(|current| current.is_same_client(&installed))
        );
    }

    #[tokio::test]
    async fn a_query_never_waits_past_its_timeout_and_the_build_is_installed_afterwards() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);

        let query = any_query();
        let started = Instant::now();
        let result = mgr
            .send_with_reconnect(
                RegistryAddress::Did {
                    did: &registry_did_of(&registry),
                    tenant_id: None,
                },
                &RegistryOperation::QueryAuthorization(&query),
                Duration::from_millis(300),
            )
            .await;

        assert!(matches!(result, Err(TrustRegistryError::Timeout(_))), "got {:?}", result.err());
        assert!(started.elapsed() < Duration::from_secs(2), "the query gave up within its own timeout");
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_none()
        );
        gate.notify_one();
        assert!(
            eventually_connected(&mgr, &registry.id)
                .await
                .is_some(),
            "the build completes and installs its client for the next query"
        );
        assert_eq!(super::super::test_builds::calls(&registry.id), 1);
    }

    /// A store that cannot be read.
    struct UnreadableStore;

    #[async_trait::async_trait]
    impl TrustRegistryStore for UnreadableStore {
        async fn create(
            &self,
            _trust_registry: &super::super::types::TrustRegistry,
        ) -> anyhow::Result<()> {
            Err(anyhow::anyhow!("the disk is unreadable"))
        }

        async fn get(
            &self,
            _id: &str,
        ) -> anyhow::Result<Option<super::super::types::TrustRegistry>> {
            Err(anyhow::anyhow!("the disk is unreadable"))
        }

        async fn get_by_did(
            &self,
            _did: &str,
        ) -> anyhow::Result<Option<super::super::types::TrustRegistry>> {
            Err(anyhow::anyhow!("the disk is unreadable"))
        }

        async fn list_all(&self) -> anyhow::Result<Vec<super::super::types::TrustRegistry>> {
            Err(anyhow::anyhow!("the disk is unreadable"))
        }

        async fn delete(
            &self,
            _id: &str,
        ) -> anyhow::Result<()> {
            Err(anyhow::anyhow!("the disk is unreadable"))
        }

        async fn modify(
            &self,
            _id: &str,
            _change: super::super::store::RegistryChange,
        ) -> anyhow::Result<Option<super::super::types::TrustRegistry>> {
            Err(anyhow::anyhow!("the disk is unreadable"))
        }
    }

    #[tokio::test]
    async fn an_unreadable_store_fails_the_query_instead_of_using_a_temporary_identity() {
        let mgr = test_manager();
        mgr.set_store(Arc::new(UnreadableStore))
            .await;
        let did = format!("did:example:stored-{}", uuid::Uuid::new_v4());
        super::super::test_builds::install(&did, vec![super::super::test_builds::Outcome::Connect]);

        let result = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await;

        assert!(matches!(result, Err(TrustRegistryError::ConnectionError(_))), "got {:?}", result.err());
        assert_eq!(super::super::test_builds::calls(&did), 0, "no temporary connection is built");
    }

    #[tokio::test]
    async fn without_a_store_a_registry_is_queried_as_a_public_one() {
        let mgr = test_manager();
        let did = format!("did:example:public-{}", uuid::Uuid::new_v4());
        super::super::test_builds::install(&did, vec![super::super::test_builds::Outcome::Connect]);

        let connection = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await
            .expect("a temporary connection is built");

        assert!(connection.is_temporary);
        assert_eq!(super::super::test_builds::calls(&did), 1);
    }

    #[tokio::test]
    async fn concurrent_queries_to_a_public_registry_share_one_temporary_connection() {
        let (mgr, _store, _dir) = owned_manager(60).await;
        let did = format!("did:example:public-{}", uuid::Uuid::new_v4());
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&did, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);

        let callers: Vec<_> = (0..4)
            .map(|_| {
                let (mgr, did) = (mgr.clone(), did.clone());
                tokio::spawn(async move {
                    mgr.connection_for_did(&did, None, &any_trqp(), soon())
                        .await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        gate.notify_one();

        let mut connections = Vec::new();
        for caller in callers {
            connections.push(
                caller
                    .await
                    .unwrap()
                    .expect("connected"),
            );
        }
        assert_eq!(super::super::test_builds::calls(&did), 1, "one temporary connection is built");
        assert!(
            connections
                .iter()
                .all(|c| c.is_temporary && c.is_same_client(&connections[0]))
        );
        assert_eq!(
            mgr.active_connection_count()
                .await,
            1
        );
    }

    /// A stored registry with `did`, owned by `tenant_id`, whose connection is live.
    async fn live_registry_of(
        mgr: &TrustRegistryListenerManager,
        store: &super::super::FileSystemTrustRegistryStore,
        did: &str,
        tenant_id: Option<&str>,
    ) -> TrustRegistryConnection {
        let mut registry = stored_registry(Some("did:example:gateway"), Some("did:example:mediator"));
        registry.registry_did = Some(did.to_string());
        registry.tenant_id = tenant_id.map(str::to_string);
        registry.connection_status = TrustRegistryConnectionStatus::Connected;
        store
            .create(&registry)
            .await
            .expect("create");
        mgr.install_connection(connection_to(&registry.id, did).await)
            .await
            .expect("an Active node installs")
    }

    #[tokio::test]
    async fn a_did_reaches_the_tenants_own_registry_else_an_appliance_wide_one_never_another_tenants() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let did = format!("did:example:shared-{}", uuid::Uuid::new_v4());
        let tenant_b = live_registry_of(&mgr, &store, &did, Some("tenant-b")).await;
        super::super::test_builds::install(&did, vec![super::super::test_builds::Outcome::Connect]);
        let reached = |tenant: Option<&'static str>| {
            let (mgr, did) = (mgr.clone(), did.clone());
            async move {
                mgr.connection_for_did(&did, tenant, &any_trqp(), soon())
                    .await
                    .expect("the DID is served")
            }
        };

        assert_eq!(
            reached(Some("tenant-b"))
                .await
                .trust_registry_id,
            tenant_b.trust_registry_id
        );
        let for_tenant_a = reached(Some("tenant-a")).await;
        assert!(for_tenant_a.is_temporary, "another tenant's connection is never used");
        assert!(
            reached(None)
                .await
                .is_temporary,
            "nor for an appliance-wide resource"
        );
        assert_eq!(super::super::test_builds::calls(&did), 1, "one temporary connection serves both");

        let appliance_wide = live_registry_of(&mgr, &store, &did, None).await;
        assert_eq!(
            reached(Some("tenant-a"))
                .await
                .trust_registry_id,
            appliance_wide.trust_registry_id,
            "an appliance-wide registry serves a tenant without its own"
        );
        assert_eq!(
            reached(None)
                .await
                .trust_registry_id,
            appliance_wide.trust_registry_id
        );
        assert_eq!(
            reached(Some("tenant-b"))
                .await
                .trust_registry_id,
            tenant_b.trust_registry_id
        );
    }

    #[tokio::test]
    async fn a_stored_registrys_connection_leaves_the_temporary_connection_to_its_did_open() {
        let mgr = test_manager();
        let did = format!("did:example:public-{}", uuid::Uuid::new_v4());
        let temporary = mgr
            .install_connection(temporary_connection_to(&did).await)
            .await
            .expect("an Active node installs");

        mgr.install_connection(connection_to("tr-1", &did).await)
            .await
            .expect("an Active node installs");

        assert!(
            connection_of(&mgr, &temporary.trust_registry_id)
                .await
                .is_some_and(|current| current.is_same_client(&temporary)),
            "tenants without a registry of their own keep using the temporary connection"
        );
    }

    #[tokio::test]
    async fn a_query_for_a_stored_registry_rebuilds_it_under_its_stored_identity() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::AwaitingApproval).await;
        let did = registry_did_of(&registry);
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        super::super::test_builds::install(&did, vec![super::super::test_builds::Outcome::Connect]);

        let connection = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await
            .expect("rebuilt");

        assert_eq!(connection.trust_registry_id, registry.id);
        assert!(!connection.is_temporary);
        assert_eq!(connection.our_did, "did:example:gateway", "the stored identity is used");
        assert_eq!(super::super::test_builds::calls(&did), 0, "no temporary connection is built");
    }

    #[tokio::test]
    async fn a_query_for_a_failed_registry_fails_fast_without_a_build() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Failed).await;
        let did = registry_did_of(&registry);
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        super::super::test_builds::install(&did, vec![super::super::test_builds::Outcome::Connect]);

        let result = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await;

        assert!(matches!(result, Err(TrustRegistryError::NoConnection(_))), "got {:?}", result.err());
        assert_eq!(super::super::test_builds::calls(&registry.id), 0);
        assert_eq!(super::super::test_builds::calls(&did), 0);
    }

    #[tokio::test]
    async fn a_registry_marked_failed_is_not_queried_over_its_live_connection() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let mut registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let did = registry_did_of(&registry);
        mgr.install_connection(connection_to(&registry.id, &did).await)
            .await
            .expect("installed");
        assert!(
            mgr.connection_for_did(&did, None, &any_trqp(), soon())
                .await
                .is_ok()
        );

        registry.connection_status = TrustRegistryConnectionStatus::Failed;
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );
        let result = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await;

        assert!(matches!(result, Err(TrustRegistryError::NoConnection(_))), "got {:?}", result.err());
    }

    #[tokio::test]
    async fn automatic_builds_skip_a_failed_registry_and_manual_reconnect_rebuilds_it() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Failed).await;
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        let automatic = TrustRegistryListenerManager::await_build(
            mgr.request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
                .await
                .expect("requested"),
            Some(soon()),
        )
        .await;
        assert!(matches!(automatic, Err(TrustRegistryError::NoConnection(_))));
        assert_eq!(super::super::test_builds::calls(&registry.id), 0);
        assert!(
            !mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "a Failed registry is not retried in the background"
        );

        let manual = mgr
            .reconnect(&registry.id)
            .await
            .expect("a manual reconnect rebuilds a Failed registry");
        assert_eq!(super::super::test_builds::calls(&registry.id), 1);
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .expect("installed")
                .is_same_client(&manual)
        );
    }

    // --- Temporary failure and automatic recovery ---

    async fn record_of(
        store: &super::super::FileSystemTrustRegistryStore,
        trust_registry_id: &str,
    ) -> super::super::types::TrustRegistry {
        store
            .get(trust_registry_id)
            .await
            .expect("get")
            .expect("the registry is stored")
    }

    async fn eventually_status(
        store: &super::super::FileSystemTrustRegistryStore,
        trust_registry_id: &str,
        status: TrustRegistryConnectionStatus,
    ) -> bool {
        for _ in 0..100 {
            if record_of(store, trust_registry_id)
                .await
                .connection_status
                == status
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    async fn temporarily_failed(
        store: &super::super::FileSystemTrustRegistryStore
    ) -> super::super::types::TrustRegistry {
        failed_for(store, super::super::types::FailureKind::Temporary).await
    }

    async fn failed_for(
        store: &super::super::FileSystemTrustRegistryStore,
        kind: super::super::types::FailureKind,
    ) -> super::super::types::TrustRegistry {
        let registry = stored_with_identity(store, TrustRegistryConnectionStatus::Failed).await;
        store
            .modify(&registry.id, Box::new(move |record| record.failure_kind = Some(kind)))
            .await
            .expect("modify")
            .expect("stored")
    }

    #[tokio::test]
    async fn a_recovery_attempt_leaves_a_registry_that_moved_on_meanwhile() {
        for status in [TrustRegistryConnectionStatus::AwaitingApproval, TrustRegistryConnectionStatus::Connected] {
            for (built, will_retry) in [(true, false), (false, true), (false, false)] {
                let (mgr, store, _dir) = owned_manager(600).await;
                let registry = stored_with_identity(&store, status.clone()).await;
                store
                    .modify(
                        &registry.id,
                        Box::new(|record| record.failure_kind = Some(super::super::types::FailureKind::Temporary)),
                    )
                    .await
                    .expect("modify");

                mgr.finish_recovery_attempt(&registry.id, built, will_retry)
                    .await;

                assert_eq!(
                    record_of(&store, &registry.id)
                        .await
                        .connection_status,
                    status,
                    "built {built}, will retry {will_retry}"
                );
            }
        }
    }

    /// The stored records, refusing every read and write while `unreadable` is
    /// set, and the next `failing_writes` writes.
    struct FlakyStore {
        records: Arc<super::super::FileSystemTrustRegistryStore>,
        unreadable: std::sync::atomic::AtomicBool,
        failing_writes: std::sync::atomic::AtomicUsize,
    }

    impl FlakyStore {
        fn readable(&self) -> anyhow::Result<()> {
            if self
                .unreadable
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(anyhow::anyhow!("the disk is busy"));
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl TrustRegistryStore for FlakyStore {
        async fn create(
            &self,
            trust_registry: &super::super::types::TrustRegistry,
        ) -> anyhow::Result<()> {
            self.readable()?;
            self.records
                .create(trust_registry)
                .await
        }

        async fn get(
            &self,
            id: &str,
        ) -> anyhow::Result<Option<super::super::types::TrustRegistry>> {
            self.readable()?;
            self.records.get(id).await
        }

        async fn get_by_did(
            &self,
            did: &str,
        ) -> anyhow::Result<Option<super::super::types::TrustRegistry>> {
            self.readable()?;
            self.records
                .get_by_did(did)
                .await
        }

        async fn list_all(&self) -> anyhow::Result<Vec<super::super::types::TrustRegistry>> {
            self.readable()?;
            self.records.list_all().await
        }

        async fn delete(
            &self,
            id: &str,
        ) -> anyhow::Result<()> {
            self.readable()?;
            self.records.delete(id).await
        }

        async fn modify(
            &self,
            id: &str,
            change: super::super::store::RegistryChange,
        ) -> anyhow::Result<Option<super::super::types::TrustRegistry>> {
            self.readable()?;
            if self
                .failing_writes
                .try_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                return Err(anyhow::anyhow!("the disk is busy"));
            }
            self.records
                .modify(id, change)
                .await
        }
    }

    #[tokio::test]
    async fn a_retry_that_cannot_show_the_registry_connecting_tries_again_later_instead_of_rejecting_it() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = temporarily_failed(&store).await;
        let flaky = Arc::new(FlakyStore {
            records: store.clone(),
            unreadable: std::sync::atomic::AtomicBool::new(false),
            failing_writes: std::sync::atomic::AtomicUsize::new(1),
        });
        mgr.set_store(flaky.clone())
            .await;
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        mgr.schedule_retry(&registry.id)
            .await;

        tokio::time::sleep(Duration::from_millis(1500)).await;

        assert_eq!(super::super::test_builds::calls(&registry.id), 0, "nothing is built against the Failed record");
        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(
            stored.failure_kind,
            Some(super::super::types::FailureKind::Temporary),
            "a store error is not turned into a rejection"
        );
        assert!(
            mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "another attempt is scheduled"
        );

        assert!(
            eventually_status(&store, &registry.id, TrustRegistryConnectionStatus::Connected).await,
            "the next attempt connects the registry"
        );
        assert_eq!(super::super::test_builds::calls(&registry.id), 1);
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_recovery_attempt_may_build_unless_the_record_still_shows_a_temporary_failure() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let recovering = temporarily_failed(&store).await;
        let rejected = failed_for(&store, super::super::types::FailureKind::Rejected).await;
        let connected = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let unreadable = temporarily_failed(&store).await;
        let flaky = Arc::new(FlakyStore {
            records: store.clone(),
            unreadable: std::sync::atomic::AtomicBool::new(false),
            failing_writes: std::sync::atomic::AtomicUsize::new(0),
        });
        mgr.set_store(flaky.clone())
            .await;

        assert_eq!(
            mgr.begin_recovery_attempt(&recovering.id)
                .await,
            RecoveryStart::Build,
            "shown Connecting"
        );
        assert_eq!(
            mgr.begin_recovery_attempt(&connected.id)
                .await,
            RecoveryStart::Build,
            "nothing to show"
        );
        assert_eq!(
            mgr.begin_recovery_attempt(&rejected.id)
                .await,
            RecoveryStart::Build,
            "a rejection is left to its build, which ends the retry"
        );
        assert_eq!(
            mgr.begin_recovery_attempt("never-stored")
                .await,
            RecoveryStart::Gone
        );
        flaky
            .unreadable
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            mgr.begin_recovery_attempt(&unreadable.id)
                .await,
            RecoveryStart::RetryLater,
            "the record could not be read"
        );
        assert_eq!(
            record_of(&store, &unreadable.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Failed
        );
    }

    #[tokio::test]
    async fn a_retry_of_a_registry_removed_outside_the_api_ends() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = temporarily_failed(&store).await;
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        mgr.schedule_retry(&registry.id)
            .await;
        store
            .delete(&registry.id)
            .await
            .expect("the record is removed on disk");

        tokio::time::sleep(Duration::from_millis(1500)).await;

        assert!(
            !mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "no further attempt is scheduled"
        );
        assert_eq!(super::super::test_builds::calls(&registry.id), 0);
    }

    #[tokio::test]
    async fn a_retry_due_on_a_standby_node_leaves_the_registry_failed() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = temporarily_failed(&store).await;
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        mgr.schedule_retry(&registry.id)
            .await;

        mgr.deactivate();
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed, "no attempt runs on Standby");
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
        assert_eq!(super::super::test_builds::calls(&registry.id), 0);
    }

    #[tokio::test]
    async fn a_retry_attempt_that_cannot_start_shows_the_registry_failed_again() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = temporarily_failed(&store).await;
        mgr.begin_recovery_attempt(&registry.id)
            .await;

        mgr.abandon_recovery_attempt(&registry.id)
            .await;

        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
    }

    #[tokio::test]
    async fn abandoning_a_retry_leaves_a_registry_that_moved_on() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connecting).await;

        mgr.abandon_recovery_attempt(&registry.id)
            .await;

        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Connecting
        );
    }

    #[tokio::test]
    async fn a_restart_reconnects_a_registry_that_failed_for_a_temporary_reason() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = temporarily_failed(&store).await;
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        let reconnected = mgr
            .reconnect_all_from_store()
            .await;

        assert_eq!(reconnected, 1);
        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connected);
        assert_eq!(stored.failure_kind, None);
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_restart_goes_on_retrying_a_temporarily_failed_registry_it_cannot_reach() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = temporarily_failed(&store).await;
        super::super::test_builds::install(
            &registry.id,
            vec![super::super::test_builds::Outcome::Fail("mediator unreachable".to_string())],
        );

        let reconnected = mgr
            .reconnect_all_from_store()
            .await;

        assert_eq!(reconnected, 0);
        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
        assert!(
            mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "a background retry is scheduled again"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_restart_that_cannot_reconnect_a_connected_registry_marks_it_failed_for_a_temporary_reason() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        super::super::test_builds::install(
            &registry.id,
            vec![super::super::test_builds::Outcome::Fail("mediator unreachable".to_string())],
        );

        let reconnected = mgr
            .reconnect_all_from_store()
            .await;

        assert_eq!(reconnected, 0);
        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
        assert!(
            mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "a background retry is scheduled"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_restart_that_stops_waiting_marks_a_connected_registry_failed_once_its_build_fails() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(
            &registry.id,
            vec![super::super::test_builds::Outcome::HoldThenFail(gate.clone(), "mediator unreachable".to_string())],
        );

        let reconnected = mgr
            .reconnect_all_from_store()
            .await;
        assert_eq!(reconnected, 0);
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Connected,
            "the build is still running"
        );

        gate.notify_one();

        assert!(
            eventually_status(&store, &registry.id, TrustRegistryConnectionStatus::Failed).await,
            "the failed build marks the registry Failed"
        );
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .failure_kind,
            Some(super::super::types::FailureKind::Temporary)
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_restart_leaves_a_rejected_registry_for_a_manual_reconnect() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = failed_for(&store, super::super::types::FailureKind::Rejected).await;
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        let reconnected = mgr
            .reconnect_all_from_store()
            .await;

        assert_eq!(reconnected, 0);
        assert_eq!(super::super::test_builds::calls(&registry.id), 0, "nothing is built");
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Failed
        );
    }

    #[test]
    fn a_registry_stored_before_failure_kinds_reads_as_having_none() {
        let mut stored = serde_json::to_value(stored_registry(None, None)).expect("serialize");
        assert!(
            stored
                .get("failure_kind")
                .is_none(),
            "no field is written while there is no failure kind"
        );
        stored
            .as_object_mut()
            .expect("object")
            .remove("failure_kind");

        let read: super::super::types::TrustRegistry = serde_json::from_value(stored).expect("deserialize");

        assert_eq!(read.failure_kind, None);
    }

    fn pending_retry() -> Retry {
        Retry {
            failures: 1,
            task: tokio::spawn(std::future::pending::<()>()).abort_handle(),
            due: Instant::now() + Duration::from_secs(600),
        }
    }

    /// A manager whose Connected registry has a connection installed that has
    /// delivered nothing, so its next query finds it stale, and whose builds
    /// get `outcome`.
    async fn manager_with_silent_connection(
        outcome: super::super::test_builds::Outcome
    ) -> (
        Arc<TrustRegistryListenerManager>,
        TrustRegistryConnection,
        super::super::types::TrustRegistry,
        Arc<super::super::FileSystemTrustRegistryStore>,
        tempfile::TempDir,
    ) {
        manager_with_silent_connection_in(TrustRegistryConnectionStatus::Connected, 600, vec![outcome]).await
    }

    async fn manager_with_silent_connection_in(
        status: TrustRegistryConnectionStatus,
        retry_seconds: u64,
        outcomes: Vec<super::super::test_builds::Outcome>,
    ) -> (
        Arc<TrustRegistryListenerManager>,
        TrustRegistryConnection,
        super::super::types::TrustRegistry,
        Arc<super::super::FileSystemTrustRegistryStore>,
        tempfile::TempDir,
    ) {
        let (mgr, store, dir) = owned_manager(retry_seconds).await;
        let registry = stored_with_identity(&store, status).await;
        super::super::test_builds::install(&registry.id, outcomes);
        let silent = connection_to(&registry.id, &registry_did_of(&registry)).await;
        mgr.connections
            .write()
            .await
            .insert(registry.id.clone(), silent.clone());
        (mgr, silent, registry, store, dir)
    }

    #[tokio::test]
    async fn a_silent_connection_that_cannot_be_rebuilt_marks_the_registry_failed_for_a_temporary_reason() {
        let (mgr, silent, registry, store, _dir) =
            manager_with_silent_connection(super::super::test_builds::Outcome::Fail("mediator busy".to_string())).await;

        let sent = mgr
            .send_over(&silent, RegistryAddress::Stored(&registry.id), &any_trqp(), soon())
            .await;

        assert!(sent.is_err(), "nothing answers a dead connection");
        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_rebuild_that_fails_after_its_query_stopped_waiting_still_marks_the_registry_failed() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (mgr, silent, registry, store, _dir) = manager_with_silent_connection(
            super::super::test_builds::Outcome::HoldThenFail(gate.clone(), "mediator busy".to_string()),
        )
        .await;

        let sent = mgr
            .send_over(
                &silent,
                RegistryAddress::Stored(&registry.id),
                &any_trqp(),
                Instant::now() + Duration::from_millis(200),
            )
            .await;
        assert!(sent.is_err(), "the query gives up while the build still runs");
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Connected,
            "the build has not failed yet"
        );

        gate.notify_one();
        let mut stored = record_of(&store, &registry.id).await;
        for _ in 0..100 {
            if stored.connection_status == TrustRegistryConnectionStatus::Failed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            stored = record_of(&store, &registry.id).await;
        }
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
        mgr.delete_registry(&registry.id)
            .await;
    }

    /// A registry Failed for a temporary reason whose background retry has
    /// begun: it shows Connecting, its retry is scheduled, its stale
    /// connection is still installed and the retry's build runs as `outcome`.
    async fn retry_build_held(
        outcome: super::super::test_builds::Outcome
    ) -> (
        Arc<TrustRegistryListenerManager>,
        TrustRegistryConnection,
        super::super::types::TrustRegistry,
        Arc<super::super::FileSystemTrustRegistryStore>,
        tempfile::TempDir,
    ) {
        let (mgr, silent, registry, store, dir) =
            manager_with_silent_connection_in(TrustRegistryConnectionStatus::Connected, 600, vec![outcome]).await;
        store
            .modify(&registry.id, Box::new(|record| record.fail_temporarily()))
            .await
            .expect("modify");
        mgr.retries
            .lock()
            .await
            .insert(registry.id.clone(), pending_retry());
        mgr.begin_recovery_attempt(&registry.id)
            .await;
        mgr.request_build(
            BuildKey::Stored(registry.id.clone()),
            BuildPlan::Stored { allow_failed: false },
            Some(&silent),
        )
        .await
        .expect("the retry's build starts");
        (mgr, silent, registry, store, dir)
    }

    async fn eventually_recorded(
        store: &super::super::FileSystemTrustRegistryStore,
        trust_registry_id: &str,
        status: TrustRegistryConnectionStatus,
    ) -> super::super::types::TrustRegistry {
        let mut stored = record_of(store, trust_registry_id).await;
        for _ in 0..100 {
            if stored.connection_status == status {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            stored = record_of(store, trust_registry_id).await;
        }
        stored
    }

    fn assert_still_recovering(stored: &super::super::types::TrustRegistry) {
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connecting);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
    }

    #[tokio::test]
    async fn a_query_that_gives_up_during_a_retry_build_leaves_the_registry_recovering() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (mgr, silent, registry, store, _dir) =
            retry_build_held(super::super::test_builds::Outcome::Hold(gate.clone())).await;

        let sent = mgr
            .send_over(
                &silent,
                RegistryAddress::Stored(&registry.id),
                &any_trqp(),
                Instant::now() + Duration::from_millis(200),
            )
            .await;

        assert!(sent.is_err(), "the query gives up while the retry's build still runs");
        assert_still_recovering(&record_of(&store, &registry.id).await);
        gate.notify_one();
        let stored = eventually_recorded(&store, &registry.id, TrustRegistryConnectionStatus::Connected).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connected);
        assert_eq!(stored.failure_kind, None);
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_retry_build_that_fails_after_a_query_gave_up_stays_a_temporary_failure() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (mgr, silent, registry, store, _dir) = retry_build_held(super::super::test_builds::Outcome::HoldThenFail(
            gate.clone(),
            "mediator busy".to_string(),
        ))
        .await;

        let _ = mgr
            .send_over(
                &silent,
                RegistryAddress::Stored(&registry.id),
                &any_trqp(),
                Instant::now() + Duration::from_millis(200),
            )
            .await;
        gate.notify_one();

        let stored = eventually_recorded(&store, &registry.id, TrustRegistryConnectionStatus::Failed).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(
            stored.failure_kind,
            Some(super::super::types::FailureKind::Temporary),
            "a busy mediator never leaves the registry for a manual reconnect"
        );
        assert!(
            mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "the next retry is scheduled"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    fn refusal_from_mediator(code: &str) -> affinidi_messaging_didcomm::Message {
        affinidi_messaging_didcomm::Message::build(
            uuid::Uuid::new_v4().to_string(),
            MSG_TYPE_PROBLEM_REPORT.to_string(),
            serde_json::json!({ "code": code, "comment": "from the mediator" }),
        )
        .thid(uuid::Uuid::new_v4().to_string())
        .from("did:example:mediator".to_string())
        .finalize()
    }

    #[tokio::test]
    async fn a_mediator_limit_during_a_retry_build_leaves_the_registry_recovering() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (mgr, silent, registry, store, _dir) =
            retry_build_held(super::super::test_builds::Outcome::Hold(gate.clone())).await;
        let reader_store = Some(store.clone() as Arc<dyn super::super::store::TrustRegistryStore>);

        super::super::reader::handle_message(
            refusal_from_mediator("e.p.limits.queue.peer"),
            &silent,
            &reader_store,
            &None,
        )
        .await;

        assert_still_recovering(&record_of(&store, &registry.id).await);
        gate.notify_one();
        let stored = eventually_recorded(&store, &registry.id, TrustRegistryConnectionStatus::Connected).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connected);
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_rejection_during_a_retry_build_is_not_undone_by_the_build() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (mgr, silent, registry, store, _dir) =
            retry_build_held(super::super::test_builds::Outcome::Hold(gate.clone())).await;
        let reader_store = Some(store.clone() as Arc<dyn super::super::store::TrustRegistryStore>);

        super::super::reader::handle_message(
            refusal_from_mediator("e.p.me.res.forwarding.refused"),
            &silent,
            &reader_store,
            &None,
        )
        .await;
        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Rejected));
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_first_build_that_fails_leaves_the_registry_status_to_its_retry() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        super::super::test_builds::install(
            &registry.id,
            vec![super::super::test_builds::Outcome::Fail("mediator unreachable".to_string())],
        );

        let built = TrustRegistryListenerManager::await_build(
            mgr.request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
                .await
                .expect("requested"),
            Some(soon()),
        )
        .await;

        assert!(built.is_err());
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Connected,
            "no connection was found dead"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_query_that_fails_while_its_websocket_still_delivers_keeps_the_registry_connected() {
        let (mgr, live, registry, _dir) = manager_backing_off_with(true).await;
        let store = mgr
            .store()
            .await
            .expect("store");

        let sent = mgr
            .send_over(&live, RegistryAddress::Stored(&registry.id), &any_trqp(), soon())
            .await;

        assert!(sent.is_err(), "an offline client cannot forward");
        assert_eq!(
            store
                .get(&registry.id)
                .await
                .expect("get")
                .expect("stored")
                .connection_status,
            TrustRegistryConnectionStatus::Connected,
            "a failed query alone says nothing about the connection"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_registry_is_marked_failed_for_a_temporary_reason_only_while_a_retry_is_scheduled() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;

        mgr.mark_temporarily_failed(&registry.id)
            .await;
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Connected,
            "nothing would bring it back by itself"
        );

        mgr.retries
            .lock()
            .await
            .insert(registry.id.clone(), pending_retry());
        mgr.mark_temporarily_failed(&registry.id)
            .await;

        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
    }

    #[tokio::test]
    async fn a_connecting_registry_is_never_marked_failed_for_a_temporary_reason() {
        for approved in [false, true] {
            let (mgr, store, _dir) = owned_manager(60).await;
            let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connecting).await;
            store
                .modify(&registry.id, Box::new(move |record| record.registry_approved = approved))
                .await
                .expect("modify");
            mgr.retries
                .lock()
                .await
                .insert(registry.id.clone(), pending_retry());

            mgr.mark_temporarily_failed(&registry.id)
                .await;

            let stored = record_of(&store, &registry.id).await;
            assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connecting, "approved {approved}");
            assert_eq!(stored.failure_kind, None, "approved {approved}");
        }
    }

    #[tokio::test]
    async fn a_registry_being_recovered_stays_failed_for_a_temporary_reason() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = temporarily_failed(&store).await;
        store
            .modify(
                &registry.id,
                Box::new(|record| record.connection_status = TrustRegistryConnectionStatus::Connecting),
            )
            .await
            .expect("modify");
        mgr.retries
            .lock()
            .await
            .insert(registry.id.clone(), pending_retry());

        mgr.mark_temporarily_failed(&registry.id)
            .await;

        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(super::super::types::FailureKind::Temporary));
    }

    #[tokio::test]
    async fn a_setup_whose_rebuild_fails_stays_connecting_and_is_retried() {
        let (mgr, silent, registry, store, _dir) = manager_with_silent_connection_in(
            TrustRegistryConnectionStatus::Connecting,
            600,
            vec![super::super::test_builds::Outcome::Fail("mediator busy".to_string())],
        )
        .await;

        let sent = mgr
            .send_over(&silent, RegistryAddress::Stored(&registry.id), &any_trqp(), soon())
            .await;

        assert!(sent.is_err(), "nothing answers a dead connection");
        let stored = record_of(&store, &registry.id).await;
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Connecting);
        assert_eq!(stored.failure_kind, None);
        assert!(
            mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "a background retry is scheduled"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_setup_rebuilt_by_its_retry_waits_for_approval_instead_of_showing_connected() {
        let (mgr, silent, registry, store, _dir) = manager_with_silent_connection_in(
            TrustRegistryConnectionStatus::Connecting,
            1,
            vec![
                super::super::test_builds::Outcome::Fail("mediator busy".to_string()),
                super::super::test_builds::Outcome::Connect,
            ],
        )
        .await;

        let _ = mgr
            .send_over(&silent, RegistryAddress::Stored(&registry.id), &any_trqp(), soon())
            .await;
        let mut retried = false;
        for _ in 0..100 {
            if super::super::test_builds::calls(&registry.id) >= 2
                && !mgr
                    .retries
                    .lock()
                    .await
                    .contains_key(&registry.id)
            {
                retried = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        assert!(retried, "the background retry built a connection");
        let stored = record_of(&store, &registry.id).await;
        assert_eq!(
            stored.connection_status,
            TrustRegistryConnectionStatus::Connecting,
            "only the registry's approval makes a setup Connected"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_registry_awaiting_approval_is_never_marked_failed_for_a_temporary_reason() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::AwaitingApproval).await;
        mgr.retries
            .lock()
            .await
            .insert(registry.id.clone(), pending_retry());

        mgr.mark_temporarily_failed(&registry.id)
            .await;

        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::AwaitingApproval
        );
    }

    #[tokio::test]
    async fn a_temporarily_failed_registry_shows_connecting_while_a_retry_runs_then_connected() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = temporarily_failed(&store).await;
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);

        mgr.schedule_retry(&registry.id)
            .await;

        assert!(
            eventually_status(&store, &registry.id, TrustRegistryConnectionStatus::Connecting).await,
            "the retry attempt shows Connecting"
        );
        gate.notify_one();
        assert!(eventually_status(&store, &registry.id, TrustRegistryConnectionStatus::Connected).await);
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .failure_kind,
            None,
            "a recovered registry has no failure kind"
        );
    }

    #[tokio::test]
    async fn a_failed_retry_goes_back_to_failed_and_the_next_one_recovers() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = temporarily_failed(&store).await;
        super::super::test_builds::install(
            &registry.id,
            vec![
                super::super::test_builds::Outcome::Fail("mediator busy".to_string()),
                super::super::test_builds::Outcome::Connect,
            ],
        );

        mgr.schedule_retry(&registry.id)
            .await;

        for _ in 0..100 {
            if super::super::test_builds::calls(&registry.id) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(super::super::test_builds::calls(&registry.id), 1, "the first attempt ran");
        assert!(
            eventually_status(&store, &registry.id, TrustRegistryConnectionStatus::Failed).await,
            "a failed attempt leaves the registry Failed"
        );
        assert!(
            eventually_status(&store, &registry.id, TrustRegistryConnectionStatus::Connected).await,
            "the next attempt recovers it"
        );
        assert_eq!(super::super::test_builds::calls(&registry.id), 2);
    }

    #[tokio::test]
    async fn a_registry_failed_by_a_rejection_is_not_retried_in_the_background() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Failed).await;
        store
            .modify(
                &registry.id,
                Box::new(|record| record.failure_kind = Some(super::super::types::FailureKind::Rejected)),
            )
            .await
            .expect("modify");
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        mgr.schedule_retry(&registry.id)
            .await;
        tokio::time::sleep(Duration::from_millis(1_500)).await;

        assert_eq!(super::super::test_builds::calls(&registry.id), 0);
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .connection_status,
            TrustRegistryConnectionStatus::Failed
        );
    }

    #[tokio::test]
    async fn a_query_to_a_temporarily_failed_registry_says_it_is_retrying() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = temporarily_failed(&store).await;

        let Err(error) = mgr
            .connection_for_stored(&registry.id, soon())
            .await
        else {
            panic!("a Failed registry is not queried");
        };

        match error {
            TrustRegistryError::NoConnection(reason) => {
                assert!(reason.contains("retrying automatically"), "{reason}");
                assert!(!reason.contains("reconnect it"), "{reason}");
            }
            other => panic!("expected NoConnection, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_query_to_a_temporarily_failed_registry_names_its_next_attempt_with_its_connection_installed() {
        let (mgr, silent, registry, store, _dir) =
            manager_with_silent_connection(super::super::test_builds::Outcome::Connect).await;
        store
            .modify(&registry.id, Box::new(|record| record.fail_temporarily()))
            .await
            .expect("modify");
        mgr.retries
            .lock()
            .await
            .insert(registry.id.clone(), pending_retry());
        assert!(
            mgr.connections
                .read()
                .await
                .contains_key(&silent.trust_registry_id),
            "the stale connection is still installed"
        );

        let Err(TrustRegistryError::NoConnection(reason)) = mgr
            .connection_for_stored(&registry.id, soon())
            .await
        else {
            panic!("a temporarily failed registry is not queried");
        };

        assert!(reason.contains("retrying automatically"), "{reason}");
        assert!(reason.contains("next attempt in"), "{reason}");
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn reconnect_without_a_stored_identity_fails_without_a_retry() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_registry(None, None);
        store
            .create(&registry)
            .await
            .expect("create");

        let result = mgr
            .reconnect(&registry.id)
            .await;

        assert!(
            matches!(&result, Err(TrustRegistryError::ConnectionError(reason)) if reason.contains("delete and recreate")),
            "got {:?}",
            result.err()
        );
        assert!(
            !mgr.retries
                .lock()
                .await
                .contains_key(&registry.id)
        );
    }

    #[tokio::test]
    async fn reconnect_keeps_the_current_connection_when_secrets_cannot_load() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let connection = connection_to(&registry.id, &registry_did_of(&registry)).await;
        let _pending = connection
            .register_waiter("thread-1".to_string())
            .await;
        mgr.install_connection(connection.clone())
            .await
            .expect("an Active node installs");

        let result = mgr
            .reconnect(&registry.id)
            .await;

        assert!(result.is_err(), "missing key files fail the reconnect");
        assert!(
            connection
                .response_waiters
                .lock()
                .await
                .contains_key("thread-1"),
            "the current connection must stay open"
        );
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .expect("the current connection stays stored")
                .is_same_client(&connection)
        );
    }

    #[tokio::test]
    async fn reconnect_closes_the_current_connection_before_building_a_new_one() {
        let (mgr, store, dir) = owned_manager(60).await;
        let mut registry = stored_registry(None, Some("did:example:mediator"));
        let (our_did, _, _) = generate_trust_registry_identity(
            &registry.id,
            "example.com",
            &dir.path().join("keys"),
            "https://mediator.example.com",
            "did:example:mediator",
            DidMethod::Peer,
            #[cfg(feature = "didwebvh")]
            None,
            #[cfg(feature = "didwebvh")]
            None,
        )
        .await
        .expect("a did:peer identity generates offline");
        registry.our_did = Some(our_did);
        registry.registry_did = Some("did:example:registry".to_string());
        store
            .create(&registry)
            .await
            .expect("create");
        let connection = test_connection(&registry.id).await;
        let pending = connection
            .register_waiter("thread-1".to_string())
            .await;
        mgr.install_connection(connection)
            .await
            .expect("an Active node installs");

        let result = mgr
            .reconnect(&registry.id)
            .await;

        assert!(result.is_err(), "an unresolvable mediator cannot connect");
        let closed = tokio::time::timeout(Duration::from_secs(5), pending).await;
        assert!(matches!(closed, Ok(Err(_))), "the current connection must be closed");
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn reconnect_ignores_the_backoff_and_restarts_it() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        super::super::test_builds::install(
            &registry.id,
            vec![super::super::test_builds::Outcome::Fail("mediator unreachable".to_string())],
        );
        for _ in 0..2 {
            let _ = TrustRegistryListenerManager::await_build(
                mgr.request_build(
                    BuildKey::Stored(registry.id.clone()),
                    BuildPlan::Stored { allow_failed: false },
                    None,
                )
                .await
                .expect("requested"),
                Some(soon()),
            )
            .await;
        }
        let failures = |mgr: Arc<TrustRegistryListenerManager>, id: String| async move {
            mgr.retries
                .lock()
                .await
                .get(&id)
                .map(|retry| retry.failures)
        };
        assert_eq!(failures(mgr.clone(), registry.id.clone()).await, Some(2));

        let result = mgr
            .reconnect(&registry.id)
            .await;

        assert!(result.is_err());
        assert_eq!(super::super::test_builds::calls(&registry.id), 3, "the reconnect builds at once");
        assert_eq!(failures(mgr.clone(), registry.id.clone()).await, Some(1), "the backoff restarts");
    }

    #[tokio::test]
    async fn a_query_while_a_failed_build_backs_off_fails_fast_without_building() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let did = registry_did_of(&registry);
        super::super::test_builds::install(
            &registry.id,
            vec![super::super::test_builds::Outcome::Fail("mediator rate limited".to_string())],
        );
        let first = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await;
        assert!(first.is_err(), "the first build fails");

        let during_backoff = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await;

        match during_backoff {
            Err(TrustRegistryError::NoConnection(reason)) => {
                assert!(reason.contains("next attempt in"), "{reason}")
            }
            other => panic!("expected a fast NoConnection, got {:?}", other.err()),
        }
        assert_eq!(super::super::test_builds::calls(&registry.id), 1, "the backoff is not cut short by a query");
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_stale_connection_is_not_rebuilt_while_a_failed_build_backs_off() {
        let (mgr, store, _dir) = owned_manager(600).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let did = registry_did_of(&registry);
        let stale = connection_to(&registry.id, &did).await;
        super::super::test_builds::install(
            &registry.id,
            vec![super::super::test_builds::Outcome::Fail("mediator rate limited".to_string())],
        );
        assert!(
            mgr.rebuild(&stale, soon())
                .await
                .is_err(),
            "the first rebuild fails"
        );

        let during_backoff = mgr
            .rebuild(&stale, soon())
            .await;

        assert!(matches!(during_backoff, Err(TrustRegistryError::NoConnection(_))), "{:?}", during_backoff.err());
        assert_eq!(super::super::test_builds::calls(&registry.id), 1);
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_background_retry_recovers_a_registry_without_traffic() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        super::super::test_builds::install(
            &registry.id,
            vec![
                super::super::test_builds::Outcome::Fail("mediator unreachable".to_string()),
                super::super::test_builds::Outcome::Connect,
            ],
        );

        let first = TrustRegistryListenerManager::await_build(
            mgr.request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
                .await
                .expect("requested"),
            Some(soon()),
        )
        .await;
        assert!(first.is_err());

        assert!(
            eventually_connected(&mgr, &registry.id)
                .await
                .is_some(),
            "the background retry installs the client"
        );
        assert_eq!(super::super::test_builds::calls(&registry.id), 2);
        let mut retry_pending = true;
        for _ in 0..100 {
            retry_pending = mgr
                .retries
                .lock()
                .await
                .contains_key(&registry.id);
            if !retry_pending {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!retry_pending, "a successful build stops the retries");
    }

    #[tokio::test]
    async fn a_standby_node_refuses_to_build() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let did = registry_did_of(&registry);
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);
        mgr.deactivate();

        let query = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await;
        let reconnect = mgr
            .reconnect(&registry.id)
            .await;

        assert!(matches!(query, Err(TrustRegistryError::NoConnection(_))));
        assert!(matches!(reconnect, Err(TrustRegistryError::NoConnection(_))));
        assert_eq!(super::super::test_builds::calls(&registry.id), 0, "no client is built");
        assert_eq!(
            store
                .get(&registry.id)
                .await
                .unwrap()
                .unwrap()
                .connection_status,
            TrustRegistryConnectionStatus::Connected,
            "nothing is written"
        );
    }

    #[tokio::test]
    async fn a_build_running_when_the_node_steps_down_is_not_installed() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);
        let pending = mgr
            .request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
            .await
            .expect("requested");
        tokio::time::sleep(Duration::from_millis(100)).await;

        mgr.deactivate();
        mgr.disconnect_all().await;
        gate.notify_one();

        let outcome = TrustRegistryListenerManager::await_build(pending, Some(soon())).await;
        assert!(matches!(outcome, Err(TrustRegistryError::NoConnection(_))), "got {:?}", outcome.err());
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_delete_is_final() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);
        let pending = mgr
            .request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
            .await
            .expect("requested");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let delete = {
            let (mgr, id) = (mgr.clone(), registry.id.clone());
            tokio::spawn(async move { mgr.delete_registry(&id).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        gate.notify_one();
        delete
            .await
            .expect("delete task");
        store
            .delete(&registry.id)
            .await
            .expect("delete");

        let outcome = TrustRegistryListenerManager::await_build(pending, Some(soon())).await;
        assert!(matches!(outcome, Err(TrustRegistryError::NotFound(_))), "got {:?}", outcome.err());
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_none(),
            "the running build's client is never installed"
        );
        let later = mgr
            .request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: true }, None)
            .await;
        assert!(matches!(later, Err(TrustRegistryError::NotFound(_))), "later rebuilds are refused");
        assert_eq!(super::super::test_builds::calls(&registry.id), 1);
        assert!(
            store
                .get(&registry.id)
                .await
                .unwrap()
                .is_none(),
            "nothing brings the record back"
        );
    }

    #[tokio::test]
    async fn deleting_a_registry_fails_the_queries_waiting_on_it() {
        let mgr = test_manager();
        let connection = test_connection("tr-1").await;
        let pending = connection
            .register_waiter("thread-1".to_string())
            .await;
        mgr.install_connection(connection)
            .await
            .expect("an Active node installs");

        mgr.delete_registry("tr-1")
            .await;

        assert!(pending.await.is_err());
        let reinstalled = mgr
            .install_connection(test_connection("tr-1").await)
            .await;
        assert!(matches!(reinstalled, Err(TrustRegistryError::NotFound(_))));
    }

    use super::super::test_builds::peer_did_with_endpoint as peer_mediator;

    #[tokio::test]
    async fn a_mediator_whose_endpoint_is_an_internal_address_is_refused() {
        for endpoint in
            ["http://169.254.169.254/latest", "wss://127.0.0.1:7037/ws", "https://10.0.0.5", "ftp://mediator.example"]
        {
            match vet_mediator_did_inner(&peer_mediator(endpoint), false, None, None).await {
                Err(TrustRegistryError::ConnectionError(reason)) => {
                    assert_eq!(reason, MEDIATOR_REFUSED, "for {endpoint}")
                }
                other => panic!("expected {endpoint} to be refused, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_mediator_at_a_public_address_is_accepted() {
        for endpoint in ["https://1.2.3.4/", "wss://1.2.3.4/ws"] {
            let (document, _) = vet_mediator_did_inner(&peer_mediator(endpoint), false, None, None)
                .await
                .unwrap_or_else(|e| panic!("{endpoint} is public: {e:?}"));
            assert_eq!(didcomm_service_endpoints(&document), vec![endpoint.to_string()], "the vetted document");
        }
    }

    #[tokio::test]
    async fn a_registry_reached_through_its_mediator_or_a_public_address_is_accepted() {
        let mediator = peer_mediator("https://1.2.3.4/");
        for endpoint in [mediator.clone(), format!("{mediator}#didcomm"), "https://1.2.3.4/registry".to_string()] {
            let registry = peer_mediator(&endpoint);
            let (document, _) = vet_registry_did_inner(&registry, &mediator, false, None, None)
                .await
                .unwrap_or_else(|e| panic!("{endpoint} is allowed: {e:?}"));
            assert_eq!(didcomm_service_endpoints(&document), vec![endpoint], "the vetted document");
        }
    }

    #[tokio::test]
    async fn a_registry_reached_through_another_did_or_an_internal_address_is_refused() {
        let mediator = peer_mediator("https://1.2.3.4/");
        for (endpoint, skip_guard) in [
            ("did:web:elsewhere.example", false),
            ("did:web:elsewhere.example", true),
            ("http://169.254.169.254/latest", false),
            ("ftp://registry.example", false),
        ] {
            match vet_registry_did_inner(&peer_mediator(endpoint), &mediator, skip_guard, None, None).await {
                Err(TrustRegistryError::ConnectionError(reason)) => {
                    assert_eq!(reason, REGISTRY_DID_REFUSED, "for {endpoint}")
                }
                other => panic!("expected {endpoint} to be refused, got {other:?}"),
            }
        }
        let key = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        assert!(
            matches!(
                vet_registry_did_inner(key, &mediator, true, None, None).await,
                Err(TrustRegistryError::ConnectionError(_))
            ),
            "a did:key is never resolved"
        );
    }

    #[tokio::test]
    async fn a_mediator_did_of_another_method_or_without_an_endpoint_is_refused() {
        for did in ["did:example:mediator", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"] {
            assert!(
                matches!(
                    vet_mediator_did_inner(did, false, None, None).await,
                    Err(TrustRegistryError::ConnectionError(_))
                ),
                "{did}"
            );
        }
    }

    #[tokio::test]
    async fn local_development_lifts_the_mediator_address_check() {
        vet_mediator_did_inner(&peer_mediator("http://127.0.0.1:7037"), true, None, None)
            .await
            .expect("AG_ALLOW_LOCAL_OOB admits a local mediator");
    }

    /// A did:webvh hosted at `listener`'s port on this machine, whose document
    /// lists `endpoint` as its DIDComm endpoint: the DID, its one-entry log and
    /// its update key.
    #[cfg(feature = "didwebvh")]
    async fn local_did_webvh(
        listener: &TcpListener,
        endpoint: &str,
    ) -> (String, String, didwebvh_rs::prelude::Secret) {
        let (did, log, update_key, _) = local_did_webvh_with_witnesses(listener, endpoint, &[]).await;
        (did, log, update_key)
    }

    /// [`local_did_webvh`] whose log names `witnesses` (threshold 1), when any, and
    /// their proofs for the entry, as `did-witness.json` would serve them (`[]`
    /// when it names none).
    #[cfg(feature = "didwebvh")]
    async fn local_did_webvh_with_witnesses(
        listener: &TcpListener,
        endpoint: &str,
        witnesses: &[(String, didwebvh_rs::prelude::Secret)],
    ) -> (String, String, didwebvh_rs::prelude::Secret, String) {
        use didwebvh_rs::prelude::{CreateDIDConfig, KeyType, Parameters, create_did, generate_did_key};
        use didwebvh_rs::witness::{Witness, Witnesses};

        let port = listener
            .local_addr()
            .unwrap()
            .port();
        let (_, update_key) = generate_did_key(KeyType::Ed25519).unwrap();
        let witness = (!witnesses.is_empty()).then(|| {
            std::sync::Arc::new(Witnesses::Value {
                threshold: 1,
                witnesses: witnesses
                    .iter()
                    .map(|(_, key)| Witness {
                        id: didwebvh_rs::Multibase::new(
                            key.get_public_keymultibase()
                                .unwrap(),
                        ),
                    })
                    .collect(),
            })
        });
        let parameters = Parameters {
            update_keys: Some(std::sync::Arc::new(vec![didwebvh_rs::Multibase::new(
                update_key
                    .get_public_keymultibase()
                    .unwrap(),
            )])),
            witness,
            ..Default::default()
        };
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "{DID}",
            "service": [{ "id": "{DID}#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": [{ "uri": endpoint }] }],
        });
        let mut config = CreateDIDConfig::builder()
            .address(format!("http://localhost:{port}/"))
            .authorization_key(update_key.clone())
            .did_document(document)
            .parameters(parameters)
            // A minute ago, so an entry a test adds now has a later versionTime.
            .version_time(std::time::SystemTime::from(chrono::Utc::now() - chrono::Duration::minutes(1)));
        for (witness_did, witness_key) in witnesses {
            config = config.witness_secret(witness_did.clone(), witness_key.clone());
        }
        let created = create_did(config.build().unwrap())
            .await
            .unwrap();
        let log = serde_json::to_string(created.log_entry()).unwrap();
        let witness_proofs = serde_json::to_string(created.witness_proofs()).unwrap();
        (created.did().to_string(), log, update_key, witness_proofs)
    }

    /// A witness: its did:key and its signing key.
    #[cfg(feature = "didwebvh")]
    fn new_witness() -> (String, didwebvh_rs::prelude::Secret) {
        didwebvh_rs::prelude::generate_did_key(didwebvh_rs::prelude::KeyType::Ed25519).unwrap()
    }

    /// Serves `log` as the answer to every request to `listener`.
    #[cfg(feature = "didwebvh")]
    fn serve_did_log(
        listener: TcpListener,
        log: String,
    ) {
        serve_every_request(listener, format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{log}", log.len()));
    }

    /// Serves `log` at `did.jsonl`, and `witness_proofs`, when given, at
    /// `did-witness.json`. Any other request is answered `404`.
    #[cfg(feature = "didwebvh")]
    fn serve_did_webvh_files(
        listener: TcpListener,
        log: String,
        witness_proofs: Option<String>,
    ) {
        const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let ok = |body: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
        };
        let log = ok(&log);
        let witness_proofs = witness_proofs.map(|proofs| ok(&proofs));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let read = sock
                    .read(&mut buf)
                    .await
                    .unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]);
                let path = request
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default();
                let response = if path.ends_with("/did.jsonl") {
                    log.as_str()
                } else if path.ends_with("/did-witness.json") {
                    witness_proofs
                        .as_deref()
                        .unwrap_or(NOT_FOUND)
                } else {
                    NOT_FOUND
                };
                let _ = sock
                    .write_all(response.as_bytes())
                    .await;
                let _ = sock.flush().await;
            }
        });
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_witnessed_did_webvh_is_vetted_with_its_witness_proofs() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, _, witness_proofs) =
            local_did_webvh_with_witnesses(&listener, "https://1.2.3.4/", &[new_witness()]).await;
        assert!(log.contains("\"witness\""), "the log names its witness");
        serve_did_webvh_files(listener, log, Some(witness_proofs));

        let (document, _) = vet_mediator_did_inner(&did, true, None, None)
            .await
            .expect("a witnessed did:webvh whose witness proofs meet the threshold is accepted");
        assert_eq!(didcomm_service_endpoints(&document), vec!["https://1.2.3.4/".to_string()]);
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_witnessed_did_webvh_without_its_witness_proofs_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, _, _) = local_did_webvh_with_witnesses(&listener, "https://1.2.3.4/", &[new_witness()]).await;
        serve_did_webvh_files(listener, log, None);

        match resolve_did_webvh_document_inner(&did, true, None, None).await {
            Err(reason) => assert!(reason.contains("did-witness.json") && reason.contains("404"), "{reason}"),
            Ok(_) => panic!("a witnessed log without its did-witness.json must be refused"),
        }
        match vet_mediator_did_inner(&did, true, None, None).await {
            Err(TrustRegistryError::ConnectionError(reason)) => assert_eq!(reason, MEDIATOR_REFUSED),
            other => panic!("a witnessed log without its did-witness.json must be refused, got {other:?}"),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_witnessed_did_webvh_with_another_entrys_witness_proofs_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let witness = [new_witness()];
        let (did, log, _, _) = local_did_webvh_with_witnesses(&listener, "https://1.2.3.4/", &witness).await;
        let other = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (_, _, _, other_proofs) = local_did_webvh_with_witnesses(&other, "https://1.2.3.4/", &witness).await;
        serve_did_webvh_files(listener, log, Some(other_proofs));

        match resolve_did_webvh_document_inner(&did, true, None, None).await {
            Err(reason) => assert!(reason.starts_with("its log does not verify"), "{reason}"),
            Ok(_) => panic!("witness proofs for another entry must not meet the threshold"),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_log_over_the_size_limit_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, _) = local_did_webvh(&listener, "https://1.2.3.4/").await;
        serve_did_log(listener, format!("{log}{}", "\n".repeat(MAX_DID_WEBVH_FILE_BYTES)));

        match resolve_did_webvh_document_inner(&did, true, None, None).await {
            Err(reason) => assert!(reason.contains(&format!("exceeds {MAX_DID_WEBVH_FILE_BYTES} bytes")), "{reason}"),
            Ok(_) => panic!("a log over the size limit must be refused"),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_log_naming_too_many_witnesses_is_refused_unverified() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let witnesses: Vec<_> = (0..=MAX_DID_WEBVH_WITNESSES)
            .map(|_| new_witness())
            .collect();
        let (did, log, _, witness_proofs) =
            local_did_webvh_with_witnesses(&listener, "https://1.2.3.4/", &witnesses).await;
        serve_did_webvh_files(listener, log, Some(witness_proofs));

        match resolve_did_webvh_document_inner(&did, true, None, None).await {
            Err(reason) => assert_eq!(
                reason,
                format!("its log names {} witnesses, more than {MAX_DID_WEBVH_WITNESSES}", MAX_DID_WEBVH_WITNESSES + 1)
            ),
            Ok(_) => panic!("a log naming more witnesses than the limit must be refused"),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_whose_document_names_another_did_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, _) = local_did_webvh(&listener, "https://1.2.3.4/").await;
        serve_did_log(listener, log);

        let another = format!("{did}:whois");
        match resolve_did_webvh_document_inner(&another, true, None, None).await {
            Err(reason) => assert_eq!(reason, "its document names another DID"),
            Ok((document, _)) => panic!("{another} resolved to {}", document["id"]),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_mediator_is_vetted_from_its_verified_log() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, _) = local_did_webvh(&listener, "https://1.2.3.4/").await;
        serve_did_log(listener, log);

        let (document, _) = vet_mediator_did_inner(&did, true, None, None)
            .await
            .expect("a did:webvh mediator whose log verifies is accepted");
        assert_eq!(document["id"], json!(did));
        assert_eq!(didcomm_service_endpoints(&document), vec!["https://1.2.3.4/".to_string()]);
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_registry_reached_through_its_did_webvh_mediator_is_accepted() {
        let mediator = "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:mediator.example";
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (registry, log, _) = local_did_webvh(&listener, mediator).await;
        serve_did_log(listener, log);

        let (document, _) = vet_registry_did_inner(&registry, mediator, true, None, None)
            .await
            .expect("a registry reached through the mediator DID is accepted");
        assert_eq!(didcomm_service_endpoints(&document), vec![mediator.to_string()]);
        let another = "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:other-mediator.example";
        match vet_registry_did_inner(&registry, another, true, None, None).await {
            Err(TrustRegistryError::ConnectionError(reason)) => assert_eq!(reason, REGISTRY_DID_REFUSED),
            other => panic!("a registry reached through another mediator must be refused, got {other:?}"),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_whose_log_does_not_verify_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, _) = local_did_webvh(&listener, "https://1.2.3.4/").await;
        serve_did_log(listener, log.replace("https://1.2.3.4/", "https://5.6.7.8/"));

        match vet_mediator_did_inner(&did, true, None, None).await {
            Err(TrustRegistryError::ConnectionError(reason)) => assert_eq!(reason, MEDIATOR_REFUSED),
            other => panic!("a tampered log must be refused, got {other:?}"),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_deactivated_did_webvh_is_refused() {
        use didwebvh_rs::prelude::{UpdateDIDConfig, update_did};

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, update_key) = local_did_webvh(&listener, "https://1.2.3.4/").await;
        let mut state = didwebvh_rs::DIDWebVHState::default();
        state
            .resolve_log(&did, &log, None)
            .await
            .unwrap();
        let deactivation = update_did(
            UpdateDIDConfig::builder()
                .state(state)
                .signing_key(update_key)
                .deactivate(true)
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let log = format!("{log}\n{}", serde_json::to_string(deactivation.log_entry()).unwrap());
        serve_did_log(listener, log);

        match resolve_did_webvh_document_inner(&did, true, None, None).await {
            Err(reason) => assert_eq!(reason, "it is deactivated"),
            Ok(_) => panic!("a deactivated did:webvh must be refused"),
        }
        match vet_mediator_did_inner(&did, true, None, None).await {
            Err(TrustRegistryError::ConnectionError(reason)) => assert_eq!(reason, MEDIATOR_REFUSED),
            other => panic!("a deactivated did:webvh must be refused, got {other:?}"),
        }
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_log_without_the_version_last_vetted_is_refused() {
        use didwebvh_rs::prelude::{UpdateDIDConfig, update_did};

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, first, update_key) = local_did_webvh(&listener, "https://1.2.3.4/").await;
        let first_version = serde_json::from_str::<serde_json::Value>(&first).unwrap()["versionId"]
            .as_str()
            .unwrap()
            .to_string();
        let mut state = didwebvh_rs::DIDWebVHState::default();
        state
            .resolve_log(&did, &first, None)
            .await
            .unwrap();
        let update = update_did(
            UpdateDIDConfig::builder()
                .state(state)
                .signing_key(update_key)
                .ttl(60)
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let latest = format!("{first}\n{}", serde_json::to_string(update.log_entry()).unwrap());
        tokio::spawn(async move {
            for log in [latest, first] {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let response =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{log}", log.len());
                let _ = sock
                    .write_all(response.as_bytes())
                    .await;
            }
        });

        let (_, version) = resolve_did_webvh_document_inner(&did, true, None, Some(&first_version))
            .await
            .expect("a log that holds the version vetted last, and goes on from it, is accepted");
        assert!(version.starts_with("2-"), "{version}");

        match resolve_did_webvh_document_inner(&did, true, None, Some(&version)).await {
            Err(reason) => assert_eq!(reason, format!("its log does not hold version {version}, the last one vetted")),
            Ok(_) => panic!("a log that ends before the version vetted last must be refused"),
        }
    }

    #[test]
    fn vetted_did_versions_are_raised_and_never_lowered() {
        let mut vetted = BTreeMap::from([
            ("did:webvh:a".to_string(), "10-x".to_string()),
            ("did:webvh:b".to_string(), "1-y".to_string()),
        ]);
        raise_vetted_versions(
            &mut vetted,
            BTreeMap::from([
                ("did:webvh:a".to_string(), "9-older".to_string()),
                ("did:webvh:b".to_string(), "2-z".to_string()),
                ("did:webvh:c".to_string(), "1-w".to_string()),
            ]),
        );
        assert_eq!(
            vetted,
            BTreeMap::from([
                ("did:webvh:a".to_string(), "10-x".to_string()),
                ("did:webvh:b".to_string(), "2-z".to_string()),
                ("did:webvh:c".to_string(), "1-w".to_string()),
            ])
        );
    }

    #[test]
    fn a_vetted_route_keeps_the_did_webvh_versions_only() {
        let route = VettedRoute::new(
            "did:webvh:Qm:mediator.example",
            (json!({}), Some("3-m".to_string())),
            "did:web:registry.example",
            (json!({}), None),
        );
        assert_eq!(route.versions, BTreeMap::from([("did:webvh:Qm:mediator.example".to_string(), "3-m".to_string())]));
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_on_an_internal_address_is_refused_by_the_egress_guard() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let (did, log, _) = local_did_webvh(&listener, "https://1.2.3.4/").await;
        serve_did_log(listener, log);

        match vet_mediator_did_inner(&did, false, None, None).await {
            Err(TrustRegistryError::ConnectionError(reason)) => assert_eq!(reason, MEDIATOR_REFUSED),
            other => panic!("a did:webvh on this machine must be refused without AG_ALLOW_LOCAL_OOB, got {other:?}"),
        }
    }

    #[test]
    fn every_didcomm_endpoint_of_a_document_is_listed() {
        let document = json!({
            "service": [
                { "type": "DIDCommMessaging", "serviceEndpoint": [{ "uri": "https://m.example" }, { "uri": "wss://m.example/ws" }] },
                { "type": ["dm"], "serviceEndpoint": "https://other.example" },
                { "type": "LinkedDomains", "serviceEndpoint": "https://ignored.example" },
            ]
        });
        assert_eq!(
            didcomm_service_endpoints(&document),
            ["https://m.example", "wss://m.example/ws", "https://other.example"]
        );
        assert!(didcomm_service_endpoints(&json!({})).is_empty());
    }

    #[tokio::test]
    async fn a_registry_did_names_the_tenants_own_registry_before_an_appliance_wide_one() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let did = "did:example:shared-registry";
        let mut ids = Vec::new();
        for tenant in [Some("tenant-b"), None, Some("tenant-a")] {
            let mut registry = stored_registry(Some("did:example:gateway"), Some("did:example:mediator"));
            registry.registry_did = Some(did.to_string());
            registry.tenant_id = tenant.map(str::to_string);
            store
                .create(&registry)
                .await
                .expect("create");
            ids.push(registry.id);
        }
        let named = |tenant: Option<&'static str>| {
            let mgr = mgr.clone();
            async move {
                mgr.stored_registry_id_for(did, tenant)
                    .await
                    .expect("the store reads")
            }
        };

        assert_eq!(
            named(Some("tenant-a"))
                .await
                .as_ref(),
            Some(&ids[2]),
            "a tenant's own registry first"
        );
        assert_eq!(
            named(Some("tenant-c"))
                .await
                .as_ref(),
            Some(&ids[1]),
            "then an appliance-wide one"
        );
        assert_eq!(named(None).await.as_ref(), Some(&ids[1]), "appliance-wide resources use appliance-wide registries");
        assert_eq!(
            mgr.stored_registry_id_for("did:example:unknown", Some("tenant-a"))
                .await
                .expect("the store reads"),
            None
        );
    }

    #[tokio::test]
    async fn a_registry_did_never_names_another_tenants_registry() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let mut registry = stored_registry(Some("did:example:gateway"), Some("did:example:mediator"));
        registry.registry_did = Some("did:example:registry".to_string());
        registry.tenant_id = Some("tenant-b".to_string());
        store
            .create(&registry)
            .await
            .expect("create");

        for tenant in [Some("tenant-a"), None] {
            assert_eq!(
                mgr.stored_registry_id_for("did:example:registry", tenant)
                    .await
                    .expect("the store reads"),
                None,
                "for {tenant:?}"
            );
        }
    }

    fn registry_named(
        tenant_id: Option<&str>,
        transport: RegistryTransportKind,
        status: TrustRegistryConnectionStatus,
    ) -> super::super::types::TrustRegistry {
        let mut registry = stored_registry(Some("did:example:gateway"), Some("did:example:mediator"));
        registry.registry_did = Some("did:example:shared-registry".to_string());
        registry.tenant_id = tenant_id.map(str::to_string);
        registry.transport = transport;
        registry.connection_status = status;
        registry
    }

    #[test]
    fn of_a_tenants_registries_for_one_did_the_connected_one_is_picked() {
        let failed =
            registry_named(Some("tenant-a"), RegistryTransportKind::AdminDid, TrustRegistryConnectionStatus::Failed);
        let connected =
            registry_named(Some("tenant-a"), RegistryTransportKind::AdminDid, TrustRegistryConnectionStatus::Connected);
        let shared = registry_named(None, RegistryTransportKind::AdminDid, TrustRegistryConnectionStatus::Connected);

        let picked = registry_for_tenant(
            vec![shared.clone(), failed.clone(), connected.clone()],
            "did:example:shared-registry",
            Some("tenant-a"),
            |_| true,
        );
        assert_eq!(picked.map(|tr| tr.id), Some(connected.id), "the tenant's Connected registry");

        let only_failed =
            registry_for_tenant(vec![shared, failed.clone()], "did:example:shared-registry", Some("tenant-a"), |_| {
                true
            });
        assert_eq!(only_failed.map(|tr| tr.id), Some(failed.id), "the tenant's own registry comes before a shared one");
    }

    #[test]
    fn a_request_only_a_connection_point_serves_picks_the_connection_point_registry() {
        let admin =
            registry_named(Some("tenant-a"), RegistryTransportKind::AdminDid, TrustRegistryConnectionStatus::Connected);
        let point = registry_named(
            Some("tenant-a"),
            RegistryTransportKind::ConnectionPoint,
            TrustRegistryConnectionStatus::AwaitingApproval,
        );
        let registries = vec![admin.clone(), point.clone()];
        let did = "did:example:shared-registry";

        let signed = registry_for_tenant(registries.clone(), did, Some("tenant-a"), |tr| {
            tr.transport != RegistryTransportKind::AdminDid
        });
        assert_eq!(signed.map(|tr| tr.id), Some(point.id), "a signed request goes over the connection point");
        let query = registry_for_tenant(registries, did, Some("tenant-a"), |_| true);
        assert_eq!(query.map(|tr| tr.id), Some(admin.id), "a query takes the Connected registry");
    }

    #[tokio::test]
    async fn each_stored_registry_is_reached_over_its_own_connection_when_they_share_a_did() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let first = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let second = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        for registry in [&first, &second] {
            mgr.install_connection(connection_to(&registry.id, "did:example:shared-registry").await)
                .await
                .expect("an Active node installs");
        }

        for registry in [&first, &second] {
            let reached = mgr
                .connection_for_stored(&registry.id, soon())
                .await
                .expect("the registry's own connection");
            assert_eq!(reached.trust_registry_id, registry.id);
        }
    }

    #[tokio::test]
    async fn a_stored_registry_is_reached_for_its_own_tenant_and_not_for_another() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let mut registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        registry.tenant_id = Some("tenant-b".to_string());
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );
        mgr.install_connection(connection_to(&registry.id, &registry_did_of(&registry)).await)
            .await
            .expect("an Active node installs");

        let own = mgr
            .connection_for_tenant(&registry.id, Some("tenant-b"), soon())
            .await
            .expect("the tenant's own registry");
        assert_eq!(own.trust_registry_id, registry.id);
        for tenant in [Some("tenant-a"), None] {
            match mgr
                .connection_for_tenant(&registry.id, tenant, soon())
                .await
            {
                Err(TrustRegistryError::NotFound(_)) => {}
                Err(other) => panic!("expected not found for {tenant:?}, got {other:?}"),
                Ok(_) => panic!("another tenant's registry must not be reached for {tenant:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_failed_stored_registry_is_not_reached_by_its_id() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Failed).await;

        match mgr
            .connection_for_stored(&registry.id, soon())
            .await
        {
            Err(TrustRegistryError::NoConnection(reason)) => assert!(reason.contains("marked Failed"), "{reason}"),
            Err(other) => panic!("expected the Failed refusal, got {other:?}"),
            Ok(_) => panic!("a Failed registry must not be reached"),
        }
    }

    #[tokio::test]
    async fn only_a_trqp_query_reaches_a_registry_reached_by_admin_did_through_its_did() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let mut registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        registry.transport = RegistryTransportKind::AdminDid;
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .unwrap()
        );
        let did = registry_did_of(&registry);
        let mut admin = connection_to(&registry.id, &did).await;
        admin.transport =
            RegistryTransport::AdminDid(super::super::test_builds::admin_did_signer("did:example:gateway"));
        mgr.install_connection(admin)
            .await
            .expect("an Active node installs");

        let listing = RegistryOperation::ListRecords(RecordPage::default());
        match mgr
            .connection_for_did(&did, None, &listing, soon())
            .await
        {
            Err(TrustRegistryError::Unsupported(_)) => {}
            Err(other) => panic!("expected the admin DID refusal, got {other:?}"),
            Ok(_) => panic!("a signed request must not reach an admin DID connection by DID"),
        }

        let query = any_query();
        let reached = mgr
            .connection_for_did(&did, None, &RegistryOperation::QueryRecognition(&query), soon())
            .await
            .expect("a TRQP query is served");
        assert_eq!(reached.trust_registry_id, registry.id);
    }

    #[tokio::test]
    async fn an_access_check_refuses_a_connection_under_another_identity() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::AwaitingApproval).await;
        mgr.install_connection(connection_to(&registry.id, "did:example:registry").await)
            .await
            .expect("an Active node installs");
        assert!(
            matches!(
                mgr.check_admin_access(&registry.id, "did:example:gateway")
                    .await,
                Err(TrustRegistryError::NoConnection(_))
            ),
            "a connection point connection is not an admin DID one"
        );

        let mut admin = connection_to(&registry.id, "did:example:registry").await;
        admin.transport =
            RegistryTransport::AdminDid(super::super::test_builds::admin_did_signer("did:example:gateway"));
        mgr.install_connection(admin)
            .await
            .expect("an Active node installs");
        assert!(
            matches!(
                mgr.check_admin_access(&registry.id, "did:example:another")
                    .await,
                Err(TrustRegistryError::NoConnection(_))
            ),
            "a connection signing as another DID is refused"
        );
    }

    #[test]
    fn an_access_check_reads_any_answer_as_listed_and_only_permission_denied_as_not() {
        assert!(matches!(admin_access_from(Ok(())), Ok(true)));
        assert!(matches!(
            admin_access_from::<()>(Err(TrustRegistryError::ProblemReport(PERMISSION_DENIED.into(), "no".into()))),
            Ok(false)
        ));
        for error in [
            TrustRegistryError::ProblemReport("proofInvalid".into(), String::new()),
            TrustRegistryError::Timeout("no answer".into()),
            TrustRegistryError::NoConnection("marked Failed".into()),
        ] {
            assert!(admin_access_from::<()>(Err(error.clone())).is_err(), "{error:?} says nothing about the list");
        }
    }

    #[test]
    fn an_access_check_reads_a_permission_denied_the_mediator_relayed_as_not_listed() {
        assert!(matches!(
            admin_access_from::<()>(Err(TrustRegistryError::MediatorRefusal(PERMISSION_DENIED.into(), "no".into()))),
            Ok(false)
        ));
        assert!(
            admin_access_from::<()>(Err(TrustRegistryError::MediatorRefusal(
                "e.p.me.res.forwarding.refused".into(),
                String::new()
            )))
            .is_err(),
            "a refusal of the mediator's own says nothing about the list"
        );
    }

    fn listed_page(
        entities: &[&str],
        next_cursor: Option<&str>,
    ) -> TrAdminListRecordsResponse {
        TrAdminListRecordsResponse {
            count: entities.len(),
            records: entities
                .iter()
                .map(|entity| TrAdminRecordResponse {
                    authority_id: "did:example:gateway".into(),
                    entity_id: entity.to_string(),
                    action: "is".into(),
                    resource: "ownedAgent".into(),
                    authorized: None,
                    recognized: Some(true),
                    context: None,
                })
                .collect(),
            next_cursor: next_cursor.map(str::to_string),
            capped: false,
        }
    }

    #[tokio::test]
    async fn a_listing_follows_each_next_cursor_to_the_last_page() {
        let asked = std::sync::Mutex::new(Vec::new());
        let listed = read_pages(soon(), |cursor, _| {
            asked
                .lock()
                .unwrap()
                .push(cursor.clone());
            async move {
                Ok(match cursor.as_deref() {
                    None => listed_page(&["a", "b"], Some("2")),
                    Some("2") => listed_page(&["c"], Some("3")),
                    _ => listed_page(&["d"], None),
                })
            }
        })
        .await
        .expect("every page reads");

        assert_eq!(*asked.lock().unwrap(), vec![None, Some("2".to_string()), Some("3".to_string())]);
        let entities: Vec<_> = listed
            .records
            .iter()
            .map(|r| r.entity_id.as_str())
            .collect();
        assert_eq!(entities, ["a", "b", "c", "d"]);
        assert_eq!(listed.count, 4);
        assert_eq!(listed.next_cursor, None);
    }

    #[tokio::test]
    async fn a_listing_stops_after_its_page_limit_and_keeps_the_next_cursor() {
        let pages = std::sync::atomic::AtomicUsize::new(0);
        let listed = read_pages(soon(), |_, _| {
            let page = pages.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            async move { Ok(listed_page(&["x"], Some(&page.to_string()))) }
        })
        .await
        .expect("every page reads");

        assert_eq!(pages.load(std::sync::atomic::Ordering::SeqCst), MAX_LIST_PAGES);
        assert_eq!(listed.count, MAX_LIST_PAGES);
        assert_eq!(listed.next_cursor, Some(MAX_LIST_PAGES.to_string()), "the rest is reported unread");
    }

    #[tokio::test]
    async fn a_listing_that_repeats_its_cursor_is_refused() {
        let result = read_pages(soon(), |_, _| async { Ok(listed_page(&["x"], Some("same"))) }).await;
        assert!(matches!(result, Err(TrustRegistryError::ParseError(_))), "{result:?}");
    }

    #[tokio::test]
    async fn a_listing_fails_on_the_first_page_that_fails() {
        let result = read_pages(soon(), |cursor, _| async move {
            match cursor {
                None => Ok(listed_page(&["a"], Some("2"))),
                Some(_) => Err(TrustRegistryError::ProblemReport("e.p.me.res.storage".into(), String::new())),
            }
        })
        .await;
        assert!(matches!(result, Err(TrustRegistryError::ProblemReport(..))), "{result:?}");

        let first = read_pages(soon(), |_, _| async { Err(TrustRegistryError::Timeout("no answer".into())) }).await;
        assert!(matches!(first, Err(TrustRegistryError::Timeout(_))), "{first:?}");
    }

    #[tokio::test]
    async fn a_listing_shares_one_deadline_and_reports_the_rest_unread_when_it_runs_out() {
        let deadline = Instant::now() + Duration::from_secs(30);
        let given = std::sync::Mutex::new(Vec::new());
        let listed = read_pages(deadline, |cursor, remaining| {
            given
                .lock()
                .unwrap()
                .push(remaining);
            async move {
                match cursor.as_deref() {
                    None => Ok(listed_page(&["a"], Some("2"))),
                    Some("2") => Ok(listed_page(&["b"], Some("3"))),
                    _ => Err(TrustRegistryError::Timeout("no time left".into())),
                }
            }
        })
        .await
        .expect("the pages read before the deadline are kept");

        assert_eq!(listed.count, 2);
        assert_eq!(listed.next_cursor.as_deref(), Some("3"), "the rest is reported unread");
        let given = given.lock().unwrap();
        assert_eq!(given.len(), 3);
        assert!(
            given
                .iter()
                .all(|remaining| *remaining <= Duration::from_secs(30)),
            "{given:?}"
        );
        assert!(
            given
                .windows(2)
                .all(|pair| pair[1] <= pair[0]),
            "each page gets what is left: {given:?}"
        );
    }

    #[tokio::test]
    async fn a_registry_answering_every_record_at_once_is_capped_and_reported_unread() {
        let entities: Vec<String> = (0..MAX_LIST_RECORDS + 5)
            .map(|n| format!("did:example:agent-{n}"))
            .collect();
        let entities: Vec<&str> = entities
            .iter()
            .map(String::as_str)
            .collect();
        let pages = std::sync::atomic::AtomicUsize::new(0);

        let listed = read_pages(soon(), |_, _| {
            pages.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let page = listed_page(&entities, None);
            async move { Ok(page) }
        })
        .await
        .expect("a capped listing is still a listing");

        assert_eq!(pages.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(listed.count, MAX_LIST_RECORDS);
        assert_eq!(listed.records.len(), MAX_LIST_RECORDS);
        assert_eq!(
            listed.records[MAX_LIST_RECORDS - 1].entity_id,
            format!("did:example:agent-{}", MAX_LIST_RECORDS - 1)
        );
        assert!(listed.capped, "the records left out are reported");
    }

    #[tokio::test]
    async fn a_listing_of_exactly_the_records_one_listing_keeps_is_not_capped() {
        let entities: Vec<String> = (0..LIST_PAGE_LIMIT as usize)
            .map(|n| format!("did:example:agent-{n}"))
            .collect();
        let entities: Vec<&str> = entities
            .iter()
            .map(String::as_str)
            .collect();

        let listed = read_pages(soon(), |cursor, _| {
            let next = cursor
                .as_deref()
                .map_or(1, |c| c.parse::<usize>().unwrap() + 1);
            let page = listed_page(
                &entities,
                (next < MAX_LIST_PAGES)
                    .then(|| next.to_string())
                    .as_deref(),
            );
            async move { Ok(page) }
        })
        .await
        .expect("every page is read");

        assert_eq!(listed.count, MAX_LIST_RECORDS);
        assert!(!listed.capped);
        assert_eq!(listed.next_cursor, None);
    }

    #[tokio::test]
    async fn a_step_still_pending_at_the_deadline_is_a_timeout() {
        let stalled =
            within(Instant::now() + Duration::from_millis(20), "forwarded", std::future::pending::<()>()).await;

        match stalled {
            Err(TrustRegistryError::Timeout(reason)) => {
                assert_eq!(reason, "the trust registry request was not forwarded in time");
            }
            other => panic!("Expected Timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_step_that_finishes_before_the_deadline_gives_its_output() {
        let finished = within(soon(), "forwarded", async { 7 }).await;

        assert!(matches!(finished, Ok(7)), "{finished:?}");
    }

    #[test]
    fn a_did_web_document_url_keeps_the_port_on_the_host() {
        for (did, url) in [
            ("did:web:registry.example", "https://registry.example/.well-known/did.json"),
            ("did:web:registry.example%3A8443", "https://registry.example:8443/.well-known/did.json"),
            ("did:web:registry.example%3a8443", "https://registry.example:8443/.well-known/did.json"),
            ("did:web:registry.example%3A8443:tr:main", "https://registry.example:8443/tr/main/did.json"),
            ("did:web:example.com:user:alice", "https://example.com/user/alice/did.json"),
        ] {
            assert_eq!(did_web_document_url(did), url, "{did}");
        }
    }

    #[tokio::test]
    async fn a_leftover_temporary_connection_does_not_serve_a_failed_stored_registry() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Failed).await;
        let did = registry_did_of(&registry);
        mgr.install_connection(temporary_connection_to(&did).await)
            .await
            .expect("an Active node installs");

        let result = mgr
            .connection_for_did(&did, None, &any_trqp(), soon())
            .await;

        assert!(
            matches!(result, Err(TrustRegistryError::NoConnection(_))),
            "got {:?}",
            result
                .ok()
                .map(|c| c.trust_registry_id)
        );
    }

    #[tokio::test]
    async fn a_temporary_connection_is_installed_beside_a_stored_registrys_connection_to_its_did() {
        let mgr = test_manager();
        let did = format!("did:example:public-{}", uuid::Uuid::new_v4());
        let stored = mgr
            .install_connection(connection_to("tr-1", &did).await)
            .await
            .expect("an Active node installs");
        let temporary = temporary_connection_to(&did).await;

        let serving = mgr
            .install_connection(temporary.clone())
            .await
            .expect("an Active node installs");

        assert!(serving.is_same_client(&temporary), "a stored registry's connection is never handed out instead");
        assert!(
            connection_of(&mgr, "tr-1")
                .await
                .is_some_and(|current| current.is_same_client(&stored))
        );
    }

    #[tokio::test]
    async fn a_build_whose_registry_is_marked_failed_meanwhile_is_not_installed() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let mut registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);
        let pending = mgr
            .request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
            .await
            .expect("requested");
        tokio::time::sleep(Duration::from_millis(100)).await;

        registry.connection_status = TrustRegistryConnectionStatus::Failed;
        assert!(
            crate::trust_registries::store::overwrite(store.as_ref(), &registry)
                .await
                .expect("update")
        );
        gate.notify_one();

        let outcome = TrustRegistryListenerManager::await_build(pending, Some(soon())).await;
        assert!(matches!(outcome, Err(TrustRegistryError::NoConnection(_))), "got {:?}", outcome.err());
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn delete_waits_for_a_running_build_to_finish() {
        let (mgr, store, _dir) = owned_manager(60).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let gate = Arc::new(tokio::sync::Notify::new());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Hold(gate.clone())]);
        let _pending = mgr
            .request_build(BuildKey::Stored(registry.id.clone()), BuildPlan::Stored { allow_failed: false }, None)
            .await
            .expect("requested");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let delete = {
            let (mgr, id) = (mgr.clone(), registry.id.clone());
            tokio::spawn(async move { mgr.delete_registry(&id).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!delete.is_finished(), "delete waits while the build runs");

        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(5), delete)
            .await
            .expect("delete returns once the build finishes")
            .expect("delete task");
        assert!(
            connection_of(&mgr, &registry.id)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn no_retry_is_scheduled_for_a_deleted_registry_or_on_a_standby_node() {
        let (mgr, _store, _dir) = owned_manager(60).await;
        mgr.delete_registry("tr-deleted")
            .await;
        mgr.schedule_retry("tr-deleted")
            .await;
        mgr.deactivate();
        mgr.schedule_retry("tr-standby")
            .await;

        assert!(
            mgr.retries
                .lock()
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_build_that_cannot_read_the_store_is_retried() {
        let mgr = test_manager();
        mgr.set_store(Arc::new(UnreadableStore))
            .await;

        let result = mgr
            .reconnect("tr-unreadable")
            .await;

        assert!(matches!(result, Err(TrustRegistryError::ConnectionError(_))), "got {:?}", result.err());
        assert!(
            mgr.retries
                .lock()
                .await
                .contains_key("tr-unreadable"),
            "a transient store error keeps the retries going"
        );
        mgr.delete_registry("tr-unreadable")
            .await;
    }

    #[tokio::test]
    async fn a_refused_background_retry_leaves_no_entry() {
        let (mgr, _store, _dir) = owned_manager(1).await;
        mgr.schedule_retry("tr-1")
            .await;
        mgr.deactivate();

        for _ in 0..60 {
            if mgr
                .retries
                .lock()
                .await
                .is_empty()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the refused retry's entry was left behind");
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_checks_its_connection_only_after_the_websocket_went_quiet() {
        let liveness = Liveness::default();
        liveness.heard();
        assert!(!needs_preflight(&liveness), "just heard from");

        tokio::time::advance(PREFLIGHT_QUIET - Duration::from_secs(1)).await;
        assert!(!needs_preflight(&liveness), "heard from within the quiet window");

        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(needs_preflight(&liveness), "quiet for longer than the window");

        liveness.heard();
        assert!(!needs_preflight(&liveness), "a delivered message makes it live again");
    }

    #[tokio::test(start_paused = true)]
    async fn clones_of_a_connection_share_when_it_was_last_heard_from() {
        let liveness = Liveness::default();
        let clone = liveness.clone();
        tokio::time::advance(PREFLIGHT_QUIET * 2).await;

        clone.heard();

        assert!(!needs_preflight(&liveness));
    }

    #[tokio::test]
    async fn a_new_connection_checks_its_websocket_before_its_first_query() {
        let connection = connection_to("tr-new", "did:example:registry").await;

        assert!(needs_preflight(&connection.liveness), "nothing has been heard on a socket just enabled");
    }

    #[tokio::test]
    async fn a_query_the_websocket_delivered_nothing_for_makes_the_next_query_check_it() {
        let connection = connection_to("tr-silent", "did:example:registry").await;
        connection.liveness.heard();
        let sent_at = Instant::now();

        let error = unanswered(&connection, Duration::from_secs(10), "ag-req-1", sent_at);

        assert!(matches!(error, TrustRegistryError::Timeout(_)), "{error:?}");
        assert!(needs_preflight(&connection.liveness), "a socket silent since the query was sent may be dead");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_answer_on_a_websocket_still_delivering_keeps_it_live() {
        let connection = connection_to("tr-slow", "did:example:registry").await;
        let sent_at = Instant::now();
        tokio::time::advance(Duration::from_secs(1)).await;
        connection.liveness.heard();

        unanswered(&connection, Duration::from_secs(10), "ag-req-1", sent_at);

        assert!(!needs_preflight(&connection.liveness), "other answers arrived after the query was sent");
    }

    #[tokio::test(start_paused = true)]
    async fn a_status_check_that_fails_while_the_websocket_delivers_keeps_the_connection() {
        let connection = connection_to("tr-busy", "did:example:registry").await;
        let checked_at = Instant::now();
        tokio::time::advance(Duration::from_secs(1)).await;
        connection.liveness.heard();

        let checked = status_checked(&connection, Err("Pre-flight timed out after 3s".to_string()), checked_at);

        assert!(checked.is_ok(), "another query's answer arrived during the check: {checked:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_status_check_that_fails_on_a_silent_websocket_finds_the_connection_stale() {
        let connection = connection_to("tr-dead", "did:example:registry").await;
        connection.liveness.heard();
        tokio::time::advance(Duration::from_secs(1)).await;
        let checked_at = Instant::now();

        let checked = status_checked(&connection, Err("Pre-flight timed out after 3s".to_string()), checked_at);

        assert!(
            matches!(&checked, Err(TrustRegistryError::StaleConnection(reason)) if reason == "Pre-flight timed out after 3s"),
            "traffic before the check does not show the socket is alive now: {checked:?}"
        );
    }

    #[tokio::test]
    async fn a_status_check_that_succeeds_marks_the_websocket_live() {
        let connection = connection_to("tr-ok", "did:example:registry").await;
        assert!(needs_preflight(&connection.liveness));

        let checked = status_checked(&connection, Ok(()), Instant::now());

        assert!(checked.is_ok(), "{checked:?}");
        assert!(!needs_preflight(&connection.liveness), "the mediator just answered");
    }

    async fn manager_backing_off_with(
        liveness_heard: bool
    ) -> (
        Arc<TrustRegistryListenerManager>,
        TrustRegistryConnection,
        super::super::types::TrustRegistry,
        tempfile::TempDir,
    ) {
        let (mgr, store, dir) = owned_manager(600).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let installed = connection_to(&registry.id, &registry_did_of(&registry)).await;
        if liveness_heard {
            installed.liveness.heard();
        }
        mgr.connections
            .write()
            .await
            .insert(registry.id.clone(), installed.clone());
        mgr.retries
            .lock()
            .await
            .insert(
                registry.id.clone(),
                Retry {
                    failures: 1,
                    task: tokio::spawn(std::future::pending::<()>()).abort_handle(),
                    due: Instant::now() + Duration::from_secs(600),
                },
            );
        (mgr, installed, registry, dir)
    }

    #[tokio::test]
    async fn a_quiet_connection_is_still_tried_while_a_rebuild_backs_off() {
        let (mgr, _installed, registry, _dir) = manager_backing_off_with(false).await;

        let result = mgr
            .connection_for_stored(&registry.id, soon())
            .await;

        assert_eq!(
            result
                .map(|c| c.trust_registry_id)
                .ok(),
            Some(registry.id.clone()),
            "its status check, not the backoff, decides whether it still works"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_stale_connection_stays_installed_while_its_rebuild_backs_off() {
        let (mgr, stale, registry, _dir) = manager_backing_off_with(false).await;

        let rebuilt = mgr
            .rebuild(&stale, soon())
            .await;

        assert!(matches!(rebuilt, Err(TrustRegistryError::NoConnection(_))), "{:?}", rebuilt.err());
        assert!(
            mgr.connections
                .read()
                .await
                .contains_key(&registry.id),
            "the SDK may still recover its websocket, so the next query checks it again"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_query_whose_forward_fails_makes_the_next_query_check_the_websocket() {
        let connection = connection_to("tr-unsent", "did:example:registry").await;
        connection.liveness.heard();
        let (mgr, _store, _dir) = owned_manager(600).await;

        let sent = mgr
            .send_and_await(&connection, &any_trqp(), soon())
            .await;

        assert!(sent.is_err(), "an offline client cannot forward");
        assert!(needs_preflight(&connection.liveness), "a socket that cannot send may be dead");
    }

    #[tokio::test]
    async fn an_ending_retry_leaves_a_newer_retry_in_place() {
        let (mgr, _store, _dir) = owned_manager(600).await;
        mgr.retries
            .lock()
            .await
            .insert(
                "tr-newer".to_string(),
                Retry {
                    failures: 2,
                    task: tokio::spawn(std::future::pending::<()>()).abort_handle(),
                    due: Instant::now() + Duration::from_secs(600),
                },
            );

        mgr.end_retry("tr-newer", 1)
            .await;

        assert!(
            mgr.retries
                .lock()
                .await
                .contains_key("tr-newer"),
            "the backoff a later failure set stays"
        );
        mgr.end_retry("tr-newer", 2)
            .await;
        assert!(
            !mgr.retries
                .lock()
                .await
                .contains_key("tr-newer")
        );
    }

    #[tokio::test]
    async fn a_background_retry_keeps_a_connection_whose_websocket_recovered() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let recovered = connection_to(&registry.id, &registry_did_of(&registry)).await;
        mgr.connections
            .write()
            .await
            .insert(registry.id.clone(), recovered.clone());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        mgr.schedule_retry(&registry.id)
            .await;
        recovered.liveness.heard();

        let deadline = Instant::now() + Duration::from_secs(10);
        while mgr
            .retries
            .lock()
            .await
            .contains_key(&registry.id)
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(super::super::test_builds::calls(&registry.id), 0, "no websocket is opened for a live connection");
        assert!(
            !mgr.retries
                .lock()
                .await
                .contains_key(&registry.id),
            "the retry ends"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_temporarily_failed_registry_whose_websocket_recovered_is_connected_again() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = temporarily_failed(&store).await;
        let recovered = connection_to(&registry.id, &registry_did_of(&registry)).await;
        mgr.connections
            .write()
            .await
            .insert(registry.id.clone(), recovered.clone());
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        mgr.schedule_retry(&registry.id)
            .await;
        recovered.liveness.heard();

        assert!(
            eventually_status(&store, &registry.id, TrustRegistryConnectionStatus::Connected).await,
            "a connection that recovered by itself makes the registry Connected"
        );
        assert_eq!(super::super::test_builds::calls(&registry.id), 0, "no websocket is opened for a live connection");
        assert_eq!(
            record_of(&store, &registry.id)
                .await
                .failure_kind,
            None
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_rebuild_returns_the_replacement_already_installed_while_a_retry_is_pending() {
        let (mgr, replacement, registry, _dir) = manager_backing_off_with(true).await;
        let stale = connection_to(&registry.id, &registry_did_of(&registry)).await;

        let rebuilt = mgr
            .rebuild(&stale, soon())
            .await;

        assert!(
            rebuilt.is_ok_and(|fresh| fresh.is_same_client(&replacement)),
            "the query moves to the connection another build installed"
        );
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[tokio::test]
    async fn a_background_retry_rebuilds_the_stale_connection_left_installed() {
        let (mgr, store, _dir) = owned_manager(1).await;
        let registry = stored_with_identity(&store, TrustRegistryConnectionStatus::Connected).await;
        let stale = connection_to(&registry.id, &registry_did_of(&registry)).await;
        mgr.connections
            .write()
            .await
            .insert(registry.id.clone(), stale);
        super::super::test_builds::install(&registry.id, vec![super::super::test_builds::Outcome::Connect]);

        mgr.schedule_retry(&registry.id)
            .await;

        let deadline = Instant::now() + Duration::from_secs(10);
        while super::super::test_builds::calls(&registry.id) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(super::super::test_builds::calls(&registry.id), 1, "the retry builds a replacement");
        mgr.delete_registry(&registry.id)
            .await;
    }

    #[test]
    fn problem_report_error_detects_exact_conflict_code() {
        let body = json!({ "code": "e.p.msg.conflict", "comment": "Reference field already exists" });

        let error = problem_report_error(body);

        assert!(error.is_conflict());
        match error {
            TrustRegistryError::ProblemReport(code, comment) => {
                assert_eq!(code, TR_CONFLICT_CODE);
                assert_eq!(comment, "Reference field already exists");
            }
            other => panic!("Expected ProblemReport, got {other:?}"),
        }
    }

    #[test]
    fn a_trust_task_refusal_becomes_the_same_error_a_problem_report_does() {
        let refusal = TrustTaskRefusal::from_document(&json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "type": "https://trusttasks.org/spec/trust-task-error/0.6",
            "payload": { "code": "messaging/account/get:unknownAccount", "message": "account not found", "retryable": false },
        }))
        .expect("a trust-task-error");

        let error = refusal_error(&refusal);

        match &error {
            TrustRegistryError::ProblemReport(code, comment) => {
                assert_eq!(code, "messaging/account/get:unknownAccount", "the Trust Tasks code is kept as it arrived");
                assert_eq!(comment, "account not found");
            }
            other => panic!("Expected ProblemReport, got {other:?}"),
        }
        assert!(!error.is_conflict(), "a mediator refusal is not a registry write conflict");
    }

    #[test]
    fn a_registry_refusing_a_put_of_an_existing_record_is_a_conflict() {
        let refusal = TrustTaskRefusal::from_document(&json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000002",
            "type": "https://trusttasks.org/spec/trust-task-error/0.6",
            "payload": { "code": PUT_ALREADY_EXISTS, "message": "record exists", "retryable": false },
        }))
        .expect("a trust-task-error");

        let error = refusal_error(&refusal);

        assert!(error.is_conflict(), "{error:?}");
        assert!(!error.is_permission_denied());
    }

    #[test]
    fn a_refusal_the_mediator_translated_is_read_as_the_conflict_it_answers() {
        let refusal = TrustTaskRefusal::from_document(&json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000003",
            "type": "https://trusttasks.org/spec/trust-task-error/0.6",
            "payload": {
                "code": "registry/record/create:conflict",
                "message": "Reference field already exists",
                "retryable": false,
                "details": { "mediatorCode": TR_CONFLICT_CODE },
            },
        }))
        .expect("a trust-task-error");

        let error = refusal_error(&refusal);

        assert!(error.is_conflict(), "the code the same refusal carries as a problem report decides");
        match error {
            TrustRegistryError::ProblemReport(code, comment) => {
                assert_eq!(code, TR_CONFLICT_CODE);
                assert_eq!(comment, "Reference field already exists");
            }
            other => panic!("Expected ProblemReport, got {other:?}"),
        }
    }

    #[test]
    fn a_refusals_code_is_capped_before_it_reaches_an_error_string() {
        let refusal = TrustTaskRefusal::from_document(&json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000004",
            "type": "https://trusttasks.org/spec/trust-task-error/0.6",
            "payload": {
                "code": "messaging/account/get:unknownAccount",
                "retryable": false,
                "details": { "mediatorCode": "e".repeat(10_000) },
            },
        }))
        .expect("a trust-task-error");

        match refusal_error(&refusal) {
            TrustRegistryError::ProblemReport(code, _) => {
                assert_eq!(
                    code.chars().count(),
                    MAX_REFUSAL_CODE_CHARS,
                    "the SDK leaves details uncapped, so this path must cap it"
                );
            }
            other => panic!("Expected ProblemReport, got {other:?}"),
        }
    }

    #[test]
    fn a_refusals_message_is_capped_before_it_reaches_an_error_string() {
        let refusal = TrustTaskRefusal::from_document(&json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000005",
            "type": "https://trusttasks.org/spec/trust-task-error/0.6",
            "payload": {
                "code": "messaging/account/get:unknownAccount",
                "message": "m".repeat(10_000),
                "retryable": false,
            },
        }))
        .expect("a trust-task-error");

        match refusal_error(&refusal) {
            TrustRegistryError::ProblemReport(_, message) => {
                assert!(
                    message.chars().count() <= MAX_REFUSAL_MESSAGE_CHARS,
                    "the message reaches a Trust Check detail, so this path caps it: {} chars",
                    message.chars().count()
                );
            }
            other => panic!("Expected ProblemReport, got {other:?}"),
        }
    }

    #[test]
    fn a_query_is_identified_by_the_thread_it_opens() {
        let thread_id = new_request_thread();
        let message = thread_message(
            "did:example:gateway",
            "did:example:registry",
            "https://example.org/query",
            json!({}),
            &thread_id,
        );

        assert!(is_request_thread(&thread_id), "a query's thread marks it as the gateway's");
        assert_eq!(message.thid.as_deref(), Some(thread_id.as_str()));
        assert_eq!(message.id, thread_id, "a refusal naming the query by its id names the thread the reader knows");
    }

    #[test]
    fn a_trust_task_refusal_without_a_message_keeps_its_code() {
        let refusal = TrustTaskRefusal::from_document(&json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000002",
            "type": "https://trusttasks.org/spec/trust-task-error/0.6",
            "payload": { "code": "messaging/account/get:notAuthorised", "retryable": false },
        }))
        .expect("a trust-task-error");

        match refusal_error(&refusal) {
            TrustRegistryError::ProblemReport(code, comment) => {
                assert_eq!(code, "messaging/account/get:notAuthorised");
                assert_eq!(comment, "");
            }
            other => panic!("Expected ProblemReport, got {other:?}"),
        }
    }

    #[test]
    fn problem_report_error_rejects_non_exact_conflict_codes() {
        for code in ["e.p.msg.internal-error", "conflict", "e.p.msg.conflict-x", "E.P.MSG.CONFLICT"] {
            let error = problem_report_error(json!({ "code": code, "comment": "x" }));
            assert!(!error.is_conflict(), "{code} must not be treated as a conflict");
        }
    }

    #[test]
    fn problem_report_error_reports_malformed_body_as_parse_error() {
        let error = problem_report_error(json!({ "unexpected": true }));

        assert!(matches!(error, TrustRegistryError::ParseError(_)), "got {error:?}");
        assert!(!error.is_conflict());
    }

    #[test]
    fn non_problem_report_errors_are_not_conflicts() {
        assert!(!TrustRegistryError::Timeout("e.p.msg.conflict".to_string()).is_conflict());
        assert!(!TrustRegistryError::SendError("e.p.msg.conflict".to_string()).is_conflict());
    }

    // --- response-waiter demux: the contract send_and_await + reader rely on ---

    fn empty_waiters() -> ResponseWaiters {
        Arc::new(Mutex::new(HashMap::new()))
    }

    #[test]
    fn only_request_threads_are_recognised_as_request_threads() {
        assert!(is_request_thread(&format!("{REQUEST_THREAD_PREFIX}{}", uuid::Uuid::new_v4())));
        assert!(!is_request_thread(&uuid::Uuid::new_v4().to_string()));
        assert!(!is_request_thread(""));
    }

    fn pending_query(
        waiters: &ResponseWaiters,
        thid: &str,
    ) -> PendingQuery {
        PendingQuery {
            waiters: waiters.clone(),
            thid: thid.to_string(),
            answered: false,
            in_flight: None,
        }
    }

    /// A query that has run out of time.
    fn in_flight(
        connection: &TrustRegistryConnection,
        forwarded: bool,
    ) -> InFlight {
        in_flight_until(connection, forwarded, Instant::now())
    }

    fn in_flight_until(
        connection: &TrustRegistryConnection,
        forwarded: bool,
        gives_up_at: Instant,
    ) -> InFlight {
        InFlight {
            metric_label: connection
                .metric_label()
                .to_string(),
            liveness: connection.liveness.clone(),
            sent_at: Instant::now(),
            forwarded,
            gives_up_at,
        }
    }

    fn forward_timeouts(trust_registry_id: &str) -> u64 {
        crate::metrics::backends::prometheus::TRUST_REGISTRY_MEDIATOR_LIMITED
            .with_label_values(&[trust_registry_id, "forward_timeout"])
            .get()
    }

    #[tokio::test]
    async fn a_forward_timeout_on_a_temporary_connection_is_counted_under_one_fixed_label() {
        let temp_id = format!("temp-{}", uuid::Uuid::new_v4());
        let mut connection = connection_to(&temp_id, "did:example:registry").await;
        connection.is_temporary = true;
        let before = forward_timeouts(TEMPORARY_METRIC_LABEL);

        in_flight(&connection, false).give_up(true);

        assert_eq!(forward_timeouts(TEMPORARY_METRIC_LABEL), before + 1);
        assert_eq!(forward_timeouts(&temp_id), 0, "no series per temporary connection");
    }

    #[tokio::test]
    async fn a_registry_connection_is_counted_under_its_own_id() {
        let connection = connection_to("tr-own-label", "did:example:registry").await;

        assert_eq!(connection.metric_label(), "tr-own-label");
    }

    #[tokio::test]
    async fn a_query_cut_short_by_its_timeout_while_awaiting_its_answer_makes_the_next_query_check_the_websocket() {
        let connection = connection_to("tr-cancelled-wait", "did:example:registry").await;
        connection.liveness.heard();
        let waiters = empty_waiters();
        let mut pending = pending_query(&waiters, "thid-cancelled-wait");
        pending.in_flight = Some(in_flight(&connection, true));

        drop(pending);

        assert!(needs_preflight(&connection.liveness), "nothing was delivered since the query was sent");
        assert_eq!(forward_timeouts("tr-cancelled-wait"), 0, "the query had been forwarded");
    }

    #[tokio::test]
    async fn a_query_cut_short_by_its_timeout_while_forwarding_is_counted_as_a_forward_timeout() {
        let connection = connection_to("tr-cancelled-forward", "did:example:registry").await;
        connection.liveness.heard();
        let waiters = empty_waiters();
        let mut pending = pending_query(&waiters, "thid-cancelled-forward");
        pending.in_flight = Some(in_flight(&connection, false));

        drop(pending);

        assert_eq!(forward_timeouts("tr-cancelled-forward"), 1);
        assert!(needs_preflight(&connection.liveness), "the forward stalled with nothing delivered");
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_its_caller_drops_before_it_runs_out_of_time_counts_nothing_and_keeps_the_websocket_live() {
        let connection = connection_to("tr-caller-hung-up", "did:example:registry").await;
        connection.liveness.heard();
        let waiters = empty_waiters();
        let mut forwarding = pending_query(&waiters, "thid-hung-up-forwarding");
        forwarding.in_flight = Some(in_flight_until(&connection, false, Instant::now() + Duration::from_secs(10)));
        let mut awaiting = pending_query(&waiters, "thid-hung-up-awaiting");
        awaiting.in_flight = Some(in_flight_until(&connection, true, Instant::now() + Duration::from_secs(10)));
        tokio::time::advance(Duration::from_secs(1)).await;

        drop(forwarding);
        drop(awaiting);

        assert_eq!(forward_timeouts("tr-caller-hung-up"), 0, "a caller hanging up is not the mediator");
        assert!(!needs_preflight(&connection.liveness), "the websocket was not found quiet");
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_runs_out_of_time_at_its_trust_checks_timeout_when_that_comes_first() {
        let deadline = Instant::now() + Duration::from_secs(30);
        let trust_check = Instant::now() + Duration::from_secs(2);

        assert_eq!(gives_up_at(deadline), deadline, "no Trust Check is running");
        assert_eq!(
            TRUST_CHECK_DEADLINE
                .scope(trust_check, async { gives_up_at(deadline) })
                .await,
            trust_check
        );
        assert_eq!(
            TRUST_CHECK_DEADLINE
                .scope(deadline + Duration::from_secs(5), async { gives_up_at(deadline) })
                .await,
            deadline,
            "a later Trust Check timeout leaves the query's own deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_query_on_a_websocket_still_delivering_keeps_it_live() {
        let connection = connection_to("tr-cancelled-busy", "did:example:registry").await;
        let waiters = empty_waiters();
        let mut pending = pending_query(&waiters, "thid-cancelled-busy");
        pending.in_flight = Some(in_flight(&connection, true));
        tokio::time::advance(Duration::from_secs(1)).await;
        connection.liveness.heard();

        drop(pending);

        assert!(!needs_preflight(&connection.liveness), "other answers arrived after the query was sent");
    }

    #[tokio::test]
    async fn a_settled_query_does_nothing_more_when_dropped() {
        let connection = connection_to("tr-settled", "did:example:registry").await;
        connection.liveness.heard();
        let waiters = empty_waiters();
        let pending = pending_query(&waiters, "thid-settled");

        drop(pending);

        assert!(!needs_preflight(&connection.liveness));
        assert_eq!(forward_timeouts("tr-settled"), 0);
    }

    fn problem_report() -> PollResult {
        PollResult {
            msg_type: MSG_TYPE_PROBLEM_REPORT.to_string(),
            body: json!({ "code": "e.p.req.time" }),
            from_mediator: false,
        }
    }

    #[tokio::test]
    async fn a_conflict_the_mediator_translated_and_sent_is_still_a_conflict() {
        let connection = test_connection("tr-mediator-conflict").await;
        let operation = RegistryOperation::ListRecords(Default::default());
        let translated = PollResult {
            msg_type: "https://trusttasks.org/spec/trust-task-error/0.6".to_string(),
            body: json!({
                "id": "urn:uuid:00000000-0000-4000-8000-000000000005",
                "type": "https://trusttasks.org/spec/trust-task-error/0.6",
                "payload": {
                    "code": "registry/record/create:conflict",
                    "message": "Reference field already exists",
                    "retryable": false,
                    "details": { "mediatorCode": TR_CONFLICT_CODE },
                },
            }),
            from_mediator: true,
        };

        let Err(error) = read_answer(&connection, &operation, translated) else {
            panic!("a refusal is an error");
        };

        assert!(
            matches!(&error, TrustRegistryError::MediatorRefusal(code, _) if code == TR_CONFLICT_CODE),
            "the mediator stays named as the sender: {error:?}"
        );
        assert!(error.is_conflict(), "an existing record still turns the create into an update");
    }

    #[test]
    fn a_mediator_refusal_for_another_reason_is_not_a_conflict() {
        let error = TrustRegistryError::MediatorRefusal("e.p.limits.queue.peer".to_string(), "queue full".to_string());

        assert!(!error.is_conflict());
    }

    #[tokio::test]
    async fn a_refusal_the_mediator_sent_reads_as_the_mediators_not_the_registrys() {
        let connection = test_connection("tr-mediator-refusal").await;
        let operation = RegistryOperation::ListRecords(Default::default());
        let refusal = |from_mediator| PollResult {
            msg_type: MSG_TYPE_PROBLEM_REPORT.to_string(),
            body: json!({ "code": "w.m.me.res.storage.busy", "comment": "try again later" }),
            from_mediator,
        };

        let Err(mediator) = read_answer(&connection, &operation, refusal(true)) else {
            panic!("a refusal is an error");
        };
        let Err(registry) = read_answer(&connection, &operation, refusal(false)) else {
            panic!("a refusal is an error");
        };

        assert!(
            matches!(&mediator, TrustRegistryError::MediatorRefusal(code, message)
                if code == "w.m.me.res.storage.busy" && message == "try again later"),
            "{mediator:?}"
        );
        assert!(matches!(registry, TrustRegistryError::ProblemReport(..)), "{registry:?}");
    }

    #[tokio::test]
    async fn a_query_dropped_by_an_outer_timeout_has_its_waiter_removed() {
        let waiters = empty_waiters();
        let rx = register_waiter_in(&waiters, "thid-dropped".to_string()).await;
        let pending = pending_query(&waiters, "thid-dropped");

        let outer = tokio::time::timeout(std::time::Duration::from_millis(20), async move {
            let _pending = pending;
            rx.await
        })
        .await;

        assert!(outer.is_err(), "the outer timeout dropped the query");
        assert!(
            waiters
                .lock()
                .await
                .is_empty(),
            "the waiter is removed"
        );
        assert!(!deliver_response_in(&waiters, "thid-dropped", problem_report()).await);
    }

    #[tokio::test]
    async fn a_dropped_query_has_its_waiter_removed_once_the_waiters_are_unlocked() {
        let waiters = empty_waiters();
        let _rx = register_waiter_in(&waiters, "thid-busy".to_string()).await;
        let pending = pending_query(&waiters, "thid-busy");

        let held = waiters.lock().await;
        drop(pending);
        drop(held);

        for _ in 0..100 {
            if waiters
                .lock()
                .await
                .is_empty()
            {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the waiter was never removed");
    }

    #[tokio::test]
    async fn an_oob_invitation_is_not_accepted_again_while_the_registry_is_connected() {
        let mgr = test_manager();
        let id = format!("tr-{}", uuid::Uuid::new_v4());
        mgr.install_connection(test_connection(&id).await)
            .await
            .expect("installed");
        super::super::test_builds::install(&id, vec![super::super::test_builds::Outcome::Connect]);

        let result = mgr
            .accept_oob_and_connect(&id, "https://registry.example/oob", &DidMethod::Peer)
            .await;

        assert!(matches!(result, Err(TrustRegistryError::ConnectionError(_))));
        assert_eq!(super::super::test_builds::calls(&id), 0, "no OOB build runs");
    }

    #[tokio::test]
    async fn deliver_routes_response_to_matching_thid() {
        let waiters = empty_waiters();
        let rx = register_waiter_in(&waiters, "thread-1".to_string()).await;

        let delivered = deliver_response_in(
            &waiters,
            "thread-1",
            PollResult {
                msg_type: "resp".to_string(),
                body: json!({ "ok": true }),
                from_mediator: false,
            },
        )
        .await;

        assert!(delivered, "a registered waiter must receive its response");
        let received = rx
            .await
            .expect("waiter receives the value");
        assert_eq!(received.msg_type, "resp");
        assert_eq!(received.body, json!({ "ok": true }));
    }

    #[tokio::test]
    async fn deliver_to_unknown_thid_reports_no_waiter() {
        let waiters = empty_waiters();
        let delivered = deliver_response_in(
            &waiters,
            "no-such-thread",
            PollResult {
                msg_type: "resp".to_string(),
                body: json!({}),
                from_mediator: false,
            },
        )
        .await;
        assert!(!delivered, "an unmatched thid must report false so the reader logs+drops");
    }

    #[tokio::test]
    async fn concurrent_waiters_are_demuxed_independently() {
        let waiters = empty_waiters();
        let rx_a = register_waiter_in(&waiters, "a".to_string()).await;
        let rx_b = register_waiter_in(&waiters, "b".to_string()).await;

        // Deliver out of registration order to prove routing is keyed by thid.
        assert!(
            deliver_response_in(
                &waiters,
                "b",
                PollResult {
                    msg_type: "B".into(),
                    body: json!(2),
                    from_mediator: false,
                }
            )
            .await
        );
        assert!(
            deliver_response_in(
                &waiters,
                "a",
                PollResult {
                    msg_type: "A".into(),
                    body: json!(1),
                    from_mediator: false,
                }
            )
            .await
        );

        assert_eq!(rx_a.await.expect("a").body, json!(1));
        assert_eq!(rx_b.await.expect("b").body, json!(2));
    }

    #[tokio::test]
    async fn clearing_waiters_makes_receivers_fail_fast() {
        let waiters = empty_waiters();
        let rx = register_waiter_in(&waiters, "orphan".to_string()).await;

        // fail_all_waiters drops every sender.
        waiters.lock().await.clear();

        assert!(
            rx.await.is_err(),
            "a dropped sender must resolve the receiver as RecvError so send_and_await returns StaleConnection"
        );
    }

    // --- parse_registry_response: terse error message; body preview lives in debug log ---

    #[test]
    fn parse_error_message_is_terse_and_does_not_leak_body() {
        let body = json!({ "authority_id": "did:web:authority", "entity_id": "did:web:agent" });
        let err = parse_registry_response::<TrqpRecognitionResponse>(body).unwrap_err();
        let msg = match err {
            TrustRegistryError::ParseError(m) => m,
            other => panic!("expected ParseError, got: {:?}", other),
        };
        assert!(msg.starts_with("Failed to parse response: "), "unexpected prefix: {}", msg);
        assert!(msg.contains("missing field"), "expected serde detail in: {}", msg);
        assert!(!msg.contains("body:"), "body preview must not appear in error message: {}", msg);
        assert!(!msg.contains("did:web:authority"), "body content must not appear in error message: {}", msg);
        assert!(!msg.contains("did:web:agent"), "body content must not appear in error message: {}", msg);
    }

    #[test]
    fn parse_error_message_does_not_leak_error_envelope() {
        let body = json!({ "error": "registry unavailable" });
        let err = parse_registry_response::<TrqpRecognitionResponse>(body).unwrap_err();
        let msg = match err {
            TrustRegistryError::ParseError(m) => m,
            other => panic!("expected ParseError, got: {:?}", other),
        };
        assert!(msg.starts_with("Failed to parse response: "), "unexpected prefix: {}", msg);
        assert!(!msg.contains("registry unavailable"), "body content must not appear in error message: {}", msg);
    }

    // --- is_empty_object: only the literal `{}` counts (guardrail 1) ---

    #[test]
    fn is_empty_object_matches_only_the_literal_empty_object() {
        assert!(is_empty_object(&json!({})), "literal {{}} is the sentinel");
        assert!(!is_empty_object(&json!(null)), "null must not match");
        assert!(!is_empty_object(&json!([])), "empty array must not match");
        assert!(!is_empty_object(&json!("")), "empty string must not match");
        assert!(!is_empty_object(&json!({ "recognized": null })), "explicit null field is spec drift, not empty");
        assert!(
            !is_empty_object(&json!({ "entity_id": "did:web:agent" })),
            "partial object (echoed field, no boolean) is spec drift, not empty"
        );
        assert!(!is_empty_object(&json!({ "totally_unrelated": true })), "wrong-shape object is spec drift, not empty");
    }

    #[test]
    fn body_preview_truncates_long_bodies_at_char_boundary() {
        let long_value = "x".repeat(2_000);
        let body = json!({ "noise": long_value });
        let preview = build_body_preview(&body);
        assert!(preview.contains("…(truncated)"), "expected truncation marker in: {}", preview);
        assert!(preview.len() < 1_500, "preview should be capped, got len={}", preview.len());
    }

    #[test]
    fn body_preview_is_verbatim_when_short() {
        let body = json!({ "authority_id": "did:web:a", "entity_id": "did:web:e" });
        let preview = build_body_preview(&body);
        assert_eq!(preview, "{\"authority_id\":\"did:web:a\",\"entity_id\":\"did:web:e\"}");
        assert!(!preview.contains("…(truncated)"));
    }

    #[test]
    fn parse_success_returns_typed_value() {
        let body = json!({ "recognized": true });
        let resp: TrqpRecognitionResponse = parse_registry_response(body).expect("must parse");
        assert!(resp.recognized);
    }

    // --- allowed schemes ---

    #[test]
    fn allows_https() {
        assert!(validate_outbound_url(&parse("https://mediator.example.com/oob?_oobid=abc")).is_ok());
    }

    #[test]
    fn allows_http() {
        assert!(validate_outbound_url(&parse("http://mediator.example.com/oob?_oob=abc")).is_ok());
    }

    // --- scheme blocklist (gadget 1: verbatim fetch) ---

    #[test]
    fn rejects_file_scheme() {
        let err = validate_outbound_url(&parse("file:///etc/passwd")).unwrap_err();
        assert!(err.contains("not allowed"), "unexpected error: {}", err);
    }

    #[test]
    fn rejects_ftp_scheme() {
        let err = validate_outbound_url(&parse("ftp://example.com/resource")).unwrap_err();
        assert!(err.contains("not allowed"), "unexpected error: {}", err);
    }

    // --- localhost (both gadgets) ---

    #[test]
    fn rejects_localhost() {
        let err = validate_outbound_url(&parse("http://localhost/oob?_oobid=x")).unwrap_err();
        assert!(err.contains("not permitted"), "unexpected error: {}", err);
    }

    #[test]
    fn rejects_localhost_subdomain() {
        let err = validate_outbound_url(&parse("http://evil.localhost/oob?_oobid=x")).unwrap_err();
        assert!(err.contains("not permitted"), "unexpected error: {}", err);
    }

    // --- IPv4 loopback (gadget 1 + gadget 2 via mediator_url) ---

    #[test]
    fn rejects_ipv4_loopback_127_0_0_1() {
        assert!(validate_outbound_url(&parse("http://127.0.0.1/oob?_oobid=x")).is_err());
    }

    #[test]
    fn rejects_ipv4_loopback_127_1_2_3() {
        assert!(validate_outbound_url(&parse("http://127.1.2.3/oob?_oobid=x")).is_err());
    }

    // --- IPv4 private ranges ---

    #[test]
    fn rejects_rfc1918_10_block() {
        assert!(validate_outbound_url(&parse("http://10.0.0.1/oob?_oobid=x")).is_err());
    }

    #[test]
    fn rejects_rfc1918_172_16_block() {
        assert!(validate_outbound_url(&parse("http://172.16.0.1/oob?_oobid=x")).is_err());
    }

    #[test]
    fn rejects_rfc1918_192_168_block() {
        assert!(validate_outbound_url(&parse("http://192.168.1.1/oob?_oobid=x")).is_err());
    }

    // --- link-local / cloud metadata (gadget 2: mediator did.json probe) ---

    #[test]
    fn rejects_aws_metadata_ip() {
        assert!(validate_outbound_url(&parse("http://169.254.169.254/latest/meta-data/")).is_err());
    }

    #[test]
    fn rejects_link_local_169_254() {
        assert!(validate_outbound_url(&parse("http://169.254.0.1/oob?_oobid=x")).is_err());
    }

    // --- other blocked IPv4 ---

    #[test]
    fn rejects_unspecified_0_0_0_0() {
        assert!(validate_outbound_url(&parse("http://0.0.0.0/oob?_oobid=x")).is_err());
    }

    #[test]
    fn rejects_cgn_100_64_block() {
        assert!(validate_outbound_url(&parse("http://100.64.0.1/oob?_oobid=x")).is_err());
    }

    // --- IPv6 blocked ranges ---

    #[test]
    fn rejects_ipv6_loopback() {
        assert!(validate_outbound_url(&parse("http://[::1]/oob?_oobid=x")).is_err());
    }

    #[test]
    fn rejects_ipv6_unique_local_fc00() {
        assert!(validate_outbound_url(&parse("http://[fc00::1]/oob?_oobid=x")).is_err());
    }

    #[test]
    fn rejects_ipv6_link_local_fe80() {
        assert!(validate_outbound_url(&parse("http://[fe80::1]/oob?_oobid=x")).is_err());
    }

    // --- public addresses must pass ---

    #[test]
    fn allows_public_ipv4() {
        assert!(validate_outbound_url(&parse("https://203.0.113.1/oob?_oob=abc")).is_ok());
    }

    #[test]
    fn allows_public_domain() {
        assert!(validate_outbound_url(&parse("https://mediator.affinidi.com/oob?_oob=abc")).is_ok());
    }

    // --- AG_ALLOW_LOCAL_OOB env-gated bypass (dev/test only) ---

    #[test]
    fn skip_outbound_url_validation_defaults_off() {
        assert!(!skip_outbound_url_validation_for(None));
    }

    #[test]
    fn skip_outbound_url_validation_accepts_truthy_values() {
        for v in ["1", "true", "TRUE", "yes", "YES", "Yes"] {
            assert!(skip_outbound_url_validation_for(Some(v)), "expected true for {v:?}");
        }
    }

    #[test]
    fn skip_outbound_url_validation_rejects_other_values() {
        for v in ["0", "false", "no", "", "on", "enabled"] {
            assert!(!skip_outbound_url_validation_for(Some(v)), "expected false for {v:?}");
        }
    }

    // --- did:web / OOB egress guard (SSRF) --------------------------------------

    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Loopback server answering every request with `response`. Loops for reuse.
    async fn spawn_oob_server(response: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        serve_every_request(listener, response);
        addr
    }

    /// Answers every request to `listener` with `response`. Loops for reuse.
    fn serve_every_request(
        listener: TcpListener,
        response: impl Into<std::sync::Arc<str>>,
    ) {
        let response: std::sync::Arc<str> = response.into();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(response.as_bytes())
                    .await;
                let _ = sock.flush().await;
            }
        });
    }

    /// The answer to a GET of a server on this machine that answers `response`.
    async fn answer_from(response: String) -> reqwest::Response {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        serve_every_request(listener, response);
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}/did.json"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_did_document_over_the_size_limit_is_refused() {
        let over = "x".repeat(MAX_DID_DOCUMENT_BYTES + 1);
        let declared = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{over}", over.len());
        let chunked =
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{over}\r\n0\r\n\r\n", over.len());
        for response in [declared, chunked] {
            let refusal = read_did_file(answer_from(response).await, MAX_DID_DOCUMENT_BYTES)
                .await
                .expect_err("a document over the limit is refused");
            assert!(refusal.contains(&format!("exceeds {MAX_DID_DOCUMENT_BYTES} bytes")), "{refusal}");
        }

        let at_limit = "x".repeat(MAX_DID_DOCUMENT_BYTES);
        let answer =
            answer_from(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{at_limit}", at_limit.len())).await;
        let body = read_did_file(answer, MAX_DID_DOCUMENT_BYTES)
            .await
            .expect("a document at the limit is read");
        assert_eq!(body.len(), MAX_DID_DOCUMENT_BYTES);
    }

    #[tokio::test]
    async fn resolve_did_web_blocks_loopback_fail_closed() {
        // did:web:127.0.0.1 → https://127.0.0.1/.well-known/did.json — blocked
        // before any connection is attempted.
        let err = resolve_did_web_document_inner("did:web:127.0.0.1", false, None)
            .await
            .expect_err("loopback did:web must be rejected");
        let msg = err.to_string();
        assert!(
            msg.to_lowercase()
                .contains("blocked by egress policy"),
            "expected a generic egress-block message, got: {msg}"
        );
        // M-1: the resolved internal address must never leak to the caller.
        assert!(!msg.contains("127.0.0.1"), "error body must not leak the resolved IP, got: {msg}");
    }

    #[tokio::test]
    async fn resolve_did_web_blocks_private_and_metadata_fail_closed() {
        for did in ["did:web:10.0.0.1", "did:web:169.254.169.254", "did:web:192.168.1.1"] {
            let result = resolve_did_web_document_inner(did, false, None).await;
            assert!(result.is_err(), "{did} must be blocked by the egress guard");
        }
    }

    #[tokio::test]
    async fn guarded_oob_get_blocks_loopback_and_hides_ip() {
        let result = guarded_oob_get_inner("http://127.0.0.1:1/oob", true, false, None).await;
        let err = result.expect_err("loopback OOB URL must be blocked");
        assert_eq!(err, "URL blocked by egress policy", "must return a generic message with no address");
    }

    #[tokio::test]
    async fn guarded_oob_get_resolves_allowlisted_loopback() {
        let addr = spawn_oob_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let url = format!("http://{addr}/oob");
        let allow = url.clone();
        let response = guarded_oob_get_inner(&url, true, false, Some(&allow))
            .await
            .expect("allow-listed loopback OOB URL must resolve");
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn guarded_oob_get_skip_hatch_permits_loopback() {
        // Dev/test escape hatch (AG_ALLOW_LOCAL_OOB) falls back to the legacy
        // client so local fixtures keep resolving without the egress guard.
        let addr = spawn_oob_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let url = format!("http://{addr}/oob");
        let response = guarded_oob_get_inner(&url, false, true, None)
            .await
            .expect("skip hatch must allow loopback fetch");
        assert_eq!(response.status(), 200);
    }
}
