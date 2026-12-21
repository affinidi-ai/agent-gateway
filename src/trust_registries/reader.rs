//! Per-registry DIDComm stream reader.
//!
//! Each active trust-registry connection has exactly one reader task draining
//! the mediator websocket via `live_stream_next`. It is the **sole** consumer of
//! that stream: it demultiplexes query responses back to the `send_and_await`
//! waiter registered under the response's thread id (`thid`), and drives the
//! connection setup/approval status transitions that were previously handled by
//! the standalone worker loop.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_didcomm::Message as DIDCommMessage;
use affinidi_messaging_sdk::errors::TrustTaskRefusal;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use super::communication::{TrustRegistryConnection, connection, is_request_thread};
use super::store::TrustRegistryStore;
use super::transport::RegistryTransportKind;
use super::types::{MediatorLimit, TrustRegistry, TrustRegistryConnectionStatus};
use crate::comm::didcomm::trust_registry::PollResult;
use crate::server::websocket::WsState;

/// Problem report message type (DIDComm standard).
const MSG_TYPE_PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

/// How long a single `live_stream_next` call blocks before returning `None`,
/// letting the loop re-check that its connection still exists.
const READ_WAIT: Duration = Duration::from_secs(300);

type Connections = Arc<RwLock<HashMap<String, TrustRegistryConnection>>>;

/// Drive the reader loop for a single registry connection until the connection
/// is removed from the map (graceful stop) or the task is aborted.
pub(crate) async fn run(
    connections: Connections,
    trust_registry_id: String,
    store: Option<Arc<dyn TrustRegistryStore>>,
    ws_state: Option<WsState>,
) {
    info!("TR reader: starting for '{}'", trust_registry_id);
    record_approval_of_connected(&trust_registry_id, &store).await;
    let downgrade_receiver = format!("Trust registry connection '{trust_registry_id}'");

    loop {
        let connection = {
            let guard = connections.read().await;
            match guard.get(&trust_registry_id) {
                Some(c) => c.clone(),
                None => {
                    debug!("TR reader: connection '{}' gone, stopping", trust_registry_id);
                    break;
                }
            }
        };

        match connection
            .client
            .live_stream_next(READ_WAIT, true)
            .await
        {
            Ok(Some((message, metadata))) => {
                // Sender identity is verified natively by the SDK's authcrypt-only
                // UnpackPolicy (anoncrypt/plaintext envelopes are purged at pickup),
                // so any message delivered here has a cryptographically verified
                // `from`.
                if crate::gateways::peer_envelope::check_inbound(
                    &downgrade_receiver,
                    &metadata,
                    connection
                        .client
                        .ml_kem_identity(),
                    |sender| sent_by_registry(&connection, Some(sender)),
                )
                .await
                {
                    continue;
                }
                handle_message(message, &connection, &store, &ws_state).await;
            }
            Ok(None) => {
                // Timeout or a transient disconnect. The SDK reconnects the
                // socket in the background; re-check the connection and retry.
                connection.liveness.forget();
                continue;
            }
            Err(e) => {
                warn!("TR reader: stream error for '{}': {:?}", trust_registry_id, e);
                stream_lost(&connection).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    // Reader exiting — release any queries still awaiting on this connection so
    // they fail fast rather than block until their own timeout.
    if let Some(connection) = connections
        .read()
        .await
        .get(&trust_registry_id)
    {
        connection
            .fail_all_waiters()
            .await;
    }
    info!("TR reader: stopped for '{}'", trust_registry_id);
}

/// Fail the queries waiting on `connection` and have the next one check its
/// websocket, which the SDK reconnects in the background.
async fn stream_lost(connection: &TrustRegistryConnection) {
    connection
        .fail_all_waiters()
        .await;
    connection.liveness.forget();
}

/// Route one inbound message: demux query responses by `thid`, otherwise drive
/// connection-setup status transitions.
pub(super) async fn handle_message(
    message: DIDCommMessage,
    connection: &TrustRegistryConnection,
    store: &Option<Arc<dyn TrustRegistryStore>>,
    ws_state: &Option<WsState>,
) {
    connection.liveness.heard();
    let thid = message
        .thid
        .clone()
        .or_else(|| message.pthid.clone())
        .unwrap_or_else(|| message.id.clone());
    let sender = message.from.as_deref();

    // A mediator from v0.52 refuses with a `trust-task-error` document where an
    // earlier one sent a problem report. Both are routed by the query they
    // answer; the newer form can also name that query in its own correlators.
    // No other message carries such a document, so reading it first takes
    // nothing from the arms below.
    let refusal = TrustTaskRefusal::from_document(&message.body);
    if refusal.is_some() || message.typ == MSG_TYPE_PROBLEM_REPORT {
        if may_reject(connection, sender) {
            handle_refusal(&message, refusal.as_ref(), &thid, connection, store, ws_state).await;
        } else {
            ignore_unverified_signal(connection, &message.typ, sender);
        }
        return;
    }

    match message.typ.as_str() {
        _ if !sent_by_registry(connection, sender) => {
            ignore_unverified_signal(connection, &message.typ, sender);
        }
        connection::SETUP_RECEIVED | connection::SETUP_APPROVED
            if connection.transport.kind() == RegistryTransportKind::AdminDid =>
        {
            warn!(
                trust_registry_id = %connection.trust_registry_id,
                message_type = %message.typ,
                "TR reader: a connection point setup message on an admin DID connection, ignoring"
            );
        }
        connection::SETUP_RECEIVED => {
            info!("TR reader: setup/received for '{}'", connection.trust_registry_id);
            update_status(
                &connection.trust_registry_id,
                TrustRegistryConnectionStatus::AwaitingApproval,
                store,
                ws_state,
            )
            .await;
        }
        connection::SETUP_APPROVED => {
            info!("TR reader: setup/approved for '{}'", connection.trust_registry_id);
            update_status(&connection.trust_registry_id, TrustRegistryConnectionStatus::Connected, store, ws_state)
                .await;
        }
        other => {
            let result = PollResult {
                msg_type: message.typ.clone(),
                body: message.body.clone(),
                from_mediator: false,
            };
            if !connection
                .deliver_response(&thid, result)
                .await
            {
                debug!(
                    "TR reader: no waiter for message type '{}' (thid {}) on '{}', ignoring",
                    other, thid, connection.trust_registry_id
                );
            }
        }
    }
}

fn unmarked_connected(tr: &TrustRegistry) -> bool {
    tr.transport == RegistryTransportKind::ConnectionPoint
        && tr.connection_status == TrustRegistryConnectionStatus::Connected
        && !tr.registry_approved
}

/// A connection point reaches Connected through the registry's approval, so a
/// Connected record stored before `registry_approved` existed is marked now.
/// The stored status is trusted: a record a forged message made Connected before
/// the sender check on `setup/approved` existed is marked too.
async fn record_approval_of_connected(
    trust_registry_id: &str,
    store: &Option<Arc<dyn TrustRegistryStore>>,
) {
    let Some(store) = store else {
        return;
    };
    match store
        .get(trust_registry_id)
        .await
    {
        Ok(Some(tr)) if unmarked_connected(&tr) => {
            let marked = store
                .modify(
                    trust_registry_id,
                    Box::new(|tr| {
                        if unmarked_connected(tr) {
                            tr.registry_approved = true;
                        }
                    }),
                )
                .await;
            if let Err(e) = marked {
                error!("TR reader: failed to record the approval of '{}': {}", trust_registry_id, e);
            }
        }
        Ok(_) => {}
        Err(e) => {
            debug!("TR reader: could not read '{}' to record its approval: {}", trust_registry_id, e);
        }
    }
}

/// A reconnect does not make the registry send `setup/approved` again, so a
/// connection point that was approved before stays `Connecting` although it
/// works. The registry's answer to a read of its records, a tr-admin request
/// that only an approved connection can make, moves it to `Connected`. A public
/// trust query does not: it is answered whether or not the registry approved
/// this connection.
pub(super) async fn confirm_connected_after_probe(
    trust_registry_id: &str,
    store: &Option<Arc<dyn TrustRegistryStore>>,
    ws_state: &Option<WsState>,
) {
    let Some(store) = store else {
        return;
    };
    match store
        .get(trust_registry_id)
        .await
    {
        Ok(Some(tr)) if tr.awaits_confirmation() => {
            let confirmed = store
                .modify(
                    trust_registry_id,
                    Box::new(|tr| {
                        if tr.awaits_confirmation() {
                            tr.set_connection_status(TrustRegistryConnectionStatus::Connected);
                            tr.updated_at = chrono::Utc::now();
                        }
                    }),
                )
                .await;
            match confirmed {
                Ok(Some(updated)) if updated.connection_status == TrustRegistryConnectionStatus::Connected => {
                    info!(
                        "TR reader: '{}' answered the probe while Connecting, marking it Connected",
                        trust_registry_id
                    );
                    if let Some(ws_state) = ws_state {
                        ws_state.broadcast(crate::server::WsUpdate::RefreshDashboard);
                    }
                }
                Ok(_) => {}
                Err(e) => error!("TR reader: failed to confirm the connection of '{}': {}", trust_registry_id, e),
            }
        }
        Ok(_) => {}
        Err(e) => debug!("TR reader: could not read '{}' to confirm it is connected: {}", trust_registry_id, e),
    }
}

/// A rejection sent by the registry's own DID withdraws its approval, so a later
/// reconnect is not confirmed by a probe answer. A refusal the mediator relays,
/// such as a queue limit, says nothing about the registry's approval and leaves
/// it.
async fn withdraw_approval(
    connection: &TrustRegistryConnection,
    store: &Option<Arc<dyn TrustRegistryStore>>,
) {
    let Some(store) = store else {
        return;
    };
    if let Err(e) = store
        .modify(&connection.trust_registry_id, Box::new(|tr| tr.registry_approved = false))
        .await
    {
        error!("TR reader: failed to withdraw the approval of '{}': {}", connection.trust_registry_id, e);
    }
}

/// Route a refusal the way a problem report has always been routed: to the
/// waiter of the query it answers, ignored when that query is no longer
/// awaited, and otherwise taken as the gateway being rejected. A DIDComm
/// warning answers no query and never rejects; a `trust-task-error` whose code
/// is a warning still answers its query. A
/// `trust-task-error` can name its query in its own correlators as well as in
/// its envelope. `refusal` is that document when the refusal came in that
/// form.
async fn handle_refusal(
    message: &DIDCommMessage,
    refusal: Option<&TrustTaskRefusal>,
    thid: &str,
    connection: &TrustRegistryConnection,
    store: &Option<Arc<dyn TrustRegistryStore>>,
    ws_state: &Option<WsState>,
) {
    let (code, comment) = refusal_reason(message, refusal);
    if is_warning(&code) && refusal.is_none() {
        if code == DUPLICATE_CHANNEL {
            connection.liveness.forget();
        }
        warn!(
            code = ?for_log(&code, 128),
            comment = ?for_log(&comment, 256),
            "TR reader: warning for '{}', keeping its status and its queries",
            connection.trust_registry_id
        );
        return;
    }
    if let Some(reason) = mediator_limit(message, refusal) {
        if sent_by_registry(connection, message.from.as_deref()) {
            warn!(
                code = ?for_log(&code, 128),
                reason = reason.label(),
                "TR reader: trust registry '{}' is limiting this gateway's traffic; its trust checks may fail \
                 until that clears",
                connection.trust_registry_id
            );
        } else {
            crate::metrics::backends::prometheus::track_trust_registry_mediator_limited(
                connection.metric_label(),
                reason,
            );
            warn!(
            code = ?for_log(&code, 128),
            reason = reason.label(),
            "TR reader: the mediator could not deliver traffic to trust registry '{}'; its trust checks may \
             fail until that clears. {}",
                connection.trust_registry_id,
                reason.hint()
            );
        }
    }
    let result = PollResult {
        msg_type: message.typ.clone(),
        body: message.body.clone(),
        from_mediator: !sent_by_registry(connection, message.from.as_deref()),
    };
    for query_thread in std::iter::once(thid).chain(named_threads(refusal)) {
        if connection
            .deliver_response(query_thread, result.clone())
            .await
        {
            debug!("TR reader: delivered refusal to waiter (thid {})", query_thread);
            return;
        }
    }
    // A refusal answering a query of the gateway's own never fails the
    // registry, however late it arrives. A correlator naming anything else
    // says nothing about the gateway's queries, so it changes nothing.
    if is_request_thread(thid) || named_threads(refusal).any(is_request_thread) {
        warn!(
            thid = ?for_log(thid, 64),
            "TR reader: refusal for '{}' answers a query the gateway no longer awaits, ignoring",
            connection.trust_registry_id
        );
        return;
    }
    if is_warning(&code) || (is_transient(message, refusal) && waits_out_refusals(connection, store).await) {
        debug!(
            comment = ?for_log(&comment, 256),
            "TR reader: passing refusal for '{}', keeping its status",
            connection.trust_registry_id
        );
        return;
    }
    // Not a reply to a query → the registry rejected the gateway.
    let from_registry = sent_by_registry(connection, message.from.as_deref());
    error!(
        code = ?for_log(&code, 128),
        comment = ?for_log(&comment, 256),
        from_registry,
        "TR reader: refusal for '{}'",
        connection.trust_registry_id
    );
    if from_registry {
        withdraw_approval(connection, store).await;
    }
    update_status(&connection.trust_registry_id, TrustRegistryConnectionStatus::Failed, store, ws_state).await;
}

/// Whether a refusal reports a passing transport condition rather than the
/// registry turning the gateway away: a DIDComm warning (`w.` sorter, such as
/// the mediator closing a superseded websocket), or any refusal
/// [`mediator_limit`] gives a reason for.
fn is_transient(
    message: &DIDCommMessage,
    refusal: Option<&TrustTaskRefusal>,
) -> bool {
    let (code, _) = refusal_reason(message, refusal);
    is_warning(&code) || mediator_limit(message, refusal).is_some()
}

/// A DIDComm warning (`w.` sorter) refuses nothing, whatever the status.
fn is_warning(code: &str) -> bool {
    code.starts_with("w.")
}

/// The mediator's descriptor for a message it refused under one of its limits,
/// such as `e.p.limits.rate`.
const LIMITS: &str = "limits";

/// The mediator's descriptor for a message it refused because a queue is full:
/// `e.p.limits.queue`, or that with `.peer`, `.sender` or `.recipient`.
const LIMITS_QUEUE: &str = "limits.queue";

/// The mediator's descriptor for a message it dropped after its forwarding retries ran out.
const FORWARDING_ABANDONED: &str = "me.res.forwarding.abandoned";

/// The mediator's descriptor for a forward it refused because its forwarding queue is full.
const FORWARDING_QUEUE_LIMIT: &str = "me.res.forwarding.queue.limit";

/// The mediator's descriptor for a message it refused because its storage is full.
const STORAGE_FULL: &str = "me.res.storage.full";

/// The descriptor for a DID the mediator could not resolve, such as the next
/// hop of a forward.
const DID_RESOLVE: &str = "did.resolve";

/// Whether problem code `code` (`sorter.scope.descriptor`) carries `descriptor`.
fn has_descriptor(
    code: &str,
    descriptor: &str,
) -> bool {
    code.split_once('.')
        .and_then(|(_, rest)| rest.split_once('.'))
        .is_some_and(|(_, rest)| rest == descriptor || rest.starts_with(&format!("{descriptor}.")))
}

/// The mediator's warning on a websocket it closes because another one for the
/// same DID replaced it.
const DUPLICATE_CHANNEL: &str = "w.websocket.duplicate-channel";

/// Whether the registry can wait out a passing refusal: see [`may_wait_out`].
async fn waits_out_refusals(
    connection: &TrustRegistryConnection,
    store: &Option<Arc<dyn TrustRegistryStore>>,
) -> bool {
    let Some(store) = store else {
        return true;
    };
    may_wait_out(
        store
            .get(&connection.trust_registry_id)
            .await,
    )
}

/// Whether a registry read as `read` waits out a passing refusal: it is
/// Connected; the registry approved its setup, as when a reconnect is
/// Connecting again; it is being retried after a temporary failure, whatever
/// it shows while the retry runs; or its record cannot be read just now, which
/// says nothing about the connection. Only a setup the registry has not
/// approved fails on one, since a refused setup is never answered.
fn may_wait_out(read: anyhow::Result<Option<TrustRegistry>>) -> bool {
    match read {
        Ok(Some(registry)) => {
            registry.connection_status == TrustRegistryConnectionStatus::Connected
                || registry.registry_approved
                || registry.is_recovering()
        }
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Why the mediator limited the connection, as a metric label, when a refusal
/// reports a mediator limit or another condition on the mediator's side that
/// reconnecting would not change, rather than a warning or a rejection.
fn mediator_limit(
    message: &DIDCommMessage,
    refusal: Option<&TrustTaskRefusal>,
) -> Option<MediatorLimit> {
    let (code, _) = refusal_reason(message, refusal);
    if has_descriptor(&code, LIMITS_QUEUE) || has_descriptor(&code, FORWARDING_QUEUE_LIMIT) {
        Some(MediatorLimit::QueueFull)
    } else if has_descriptor(&code, LIMITS) {
        Some(MediatorLimit::RateLimited)
    } else if has_descriptor(&code, FORWARDING_ABANDONED) {
        Some(MediatorLimit::ForwardAbandoned)
    } else if has_descriptor(&code, STORAGE_FULL) {
        Some(MediatorLimit::StorageFull)
    } else if has_descriptor(&code, DID_RESOLVE) {
        Some(MediatorLimit::DidResolve)
    } else if refusal.is_some_and(|refusal| refusal.retryable) {
        Some(MediatorLimit::Retryable)
    } else {
        None
    }
}

/// The threads a `trust-task-error` names in its own correlators: its
/// `threadId`, and the id `inResponseTo` gives the refused request. These are
/// what `TrustTaskRefusal::answers` matches a request on, and either can name
/// a query of the gateway's own when the envelope's thread does not.
fn named_threads(refusal: Option<&TrustTaskRefusal>) -> impl Iterator<Item = &str> {
    refusal
        .into_iter()
        .flat_map(|refusal| {
            refusal
                .thread_id
                .as_deref()
                .into_iter()
                .chain(
                    refusal
                        .in_response_to
                        .as_ref()
                        .and_then(|refused| refused.id.as_deref()),
                )
        })
}

/// Peer-chosen text, capped so one field cannot fill the log; the caller
/// renders it with `?` so a newline in it cannot forge a line.
fn for_log(
    value: &str,
    max_chars: usize,
) -> String {
    value
        .chars()
        .take(max_chars)
        .collect()
}

/// The code and explanation to log, read from whichever form the refusal
/// arrived in.
fn refusal_reason(
    message: &DIDCommMessage,
    refusal: Option<&TrustTaskRefusal>,
) -> (String, String) {
    if let Some(refusal) = refusal {
        return (
            refusal
                .mediator_code()
                .to_string(),
            refusal
                .message
                .clone()
                .unwrap_or_default(),
        );
    }
    let field = |name: &str| {
        message
            .body
            .get(name)
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let code = field("code");
    (
        if code.is_empty() {
            "unknown".to_string()
        } else {
            code
        },
        field("comment"),
    )
}

fn sent_by_registry(
    connection: &TrustRegistryConnection,
    sender: Option<&str>,
) -> bool {
    sender.is_some_and(|did| connection.serves(did))
}

/// Whether `sender` may refuse on the registry's behalf: the registry itself,
/// or the mediator that relays its refusals.
fn may_reject(
    connection: &TrustRegistryConnection,
    sender: Option<&str>,
) -> bool {
    sent_by_registry(connection, sender) || sender.is_some_and(|did| did == connection.mediator_did)
}

fn ignore_unverified_signal(
    connection: &TrustRegistryConnection,
    message_type: &str,
    sender: Option<&str>,
) {
    warn!(
        sender = ?sender.map(|did| for_log(did, 64)),
        message_type = ?for_log(message_type, 128),
        "TR reader: ignoring a message for '{}' from a sender that is not the registry",
        connection.trust_registry_id
    );
}

/// Whether a registry message may move the connection from `current` to `next`.
/// Setup messages only move it forward; a rejection may fail it from any state.
fn may_move(
    current: &TrustRegistryConnectionStatus,
    next: &TrustRegistryConnectionStatus,
) -> bool {
    use TrustRegistryConnectionStatus::*;
    match next {
        AwaitingApproval => matches!(current, Connecting | AwaitingApproval),
        Connected => matches!(current, Connecting | AwaitingApproval | Connected),
        Failed => true,
        Connecting | Disconnected => false,
    }
}

/// Persist a connection-status change and refresh the dashboard. A no-op when
/// no store is configured or the current status does not allow the change.
async fn update_status(
    tr_id: &str,
    new_status: TrustRegistryConnectionStatus,
    store: &Option<Arc<dyn TrustRegistryStore>>,
    ws_state: &Option<WsState>,
) {
    let Some(store) = store else {
        return;
    };

    let status_label = format!("{:?}", new_status);
    let applied = new_status.clone();
    let change = Box::new(move |tr: &mut TrustRegistry| {
        if may_move(&tr.connection_status, &new_status) {
            if new_status == TrustRegistryConnectionStatus::Connected {
                tr.registry_approved = true;
            }
            tr.set_connection_status(new_status);
            tr.updated_at = chrono::Utc::now();
        }
    });
    match store
        .modify(tr_id, change)
        .await
    {
        Ok(Some(updated)) if updated.connection_status != applied => {
            warn!(
                "TR reader: kept '{}' at {:?}; a registry message cannot move it to {}",
                tr_id, updated.connection_status, status_label
            );
            return;
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            debug!("TR reader: trust registry '{}' was deleted; its status was not written", tr_id);
            return;
        }
        Err(e) => {
            error!("TR reader: failed to update status for '{}': {}", tr_id, e);
            return;
        }
    }

    info!("TR reader: updated '{}' status to {}", tr_id, status_label);

    if let Some(ws_state) = ws_state {
        ws_state.broadcast(crate::server::WsUpdate::RefreshDashboard);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_registries::FileSystemTrustRegistryStore;
    use crate::trust_registries::did_manager::DidMethod;
    use crate::trust_registries::types::TrustRegistry;
    use tokio::sync::Mutex;

    async fn registry_with(
        status: TrustRegistryConnectionStatus
    ) -> (TrustRegistryConnection, Option<Arc<dyn TrustRegistryStore>>, tempfile::TempDir) {
        registry_shaped(|registry| registry.connection_status = status).await
    }

    async fn registry_shaped(
        shape: impl FnOnce(&mut TrustRegistry)
    ) -> (TrustRegistryConnection, Option<Arc<dyn TrustRegistryStore>>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FileSystemTrustRegistryStore::new(dir.path().join("records"))
            .await
            .expect("store");
        let mut registry = TrustRegistry::new(
            "registry".to_string(),
            String::new(),
            "https://registry.example/oob".to_string(),
            DidMethod::Peer,
        );
        shape(&mut registry);
        store
            .create(&registry)
            .await
            .expect("create");
        let connection = TrustRegistryConnection {
            trust_registry_id: registry.id,
            our_did: "did:example:gateway".to_string(),
            registry_did: "did:example:registry".to_string(),
            main_did: None,
            mediator_did: "did:example:mediator".to_string(),
            is_temporary: false,
            transport: crate::trust_registries::transport::RegistryTransport::ConnectionPoint,
            client: crate::trust_registries::test_builds::offline_client().await,
            response_waiters: Arc::new(Mutex::new(HashMap::new())),
            liveness: Default::default(),
        };
        (connection, Some(Arc::new(store) as Arc<dyn TrustRegistryStore>), dir)
    }

    const REGISTRY: &str = "did:example:registry";
    const STRANGER: &str = "did:example:stranger";

    fn problem_report(thid: &str) -> DIDCommMessage {
        DIDCommMessage::build(
            uuid::Uuid::new_v4().to_string(),
            MSG_TYPE_PROBLEM_REPORT.to_string(),
            serde_json::json!({ "code": "e.p.rejected", "comment": "rejected" }),
        )
        .thid(thid.to_string())
        .from(REGISTRY.to_string())
        .finalize()
    }

    fn sent_by(
        mut message: DIDCommMessage,
        from: Option<&str>,
    ) -> DIDCommMessage {
        message.from = from.map(str::to_string);
        message
    }

    /// The same refusal in the form a mediator from v0.52 sends: a
    /// `trust-task-error` document under the Trust Tasks envelope type.
    fn trust_task_error(thid: &str) -> DIDCommMessage {
        DIDCommMessage::build(
            uuid::Uuid::new_v4().to_string(),
            "https://trusttasks.org/binding/didcomm/0.1/envelope".to_string(),
            serde_json::json!({
                "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
                "type": "https://trusttasks.org/spec/trust-task-error/0.6",
                "payload": {
                    "code": "messaging/account/get:unknownAccount",
                    "message": "account not found",
                    "retryable": false,
                },
            }),
        )
        .thid(thid.to_string())
        .from(REGISTRY.to_string())
        .finalize()
    }

    /// A query built as `send_and_await` builds one: the thread its waiter is
    /// registered under, and what a refusal of it names by `correlator` — the
    /// thread as `threadId`, or the query's own id as `inResponseTo`.
    fn named_query(
        connection: &TrustRegistryConnection,
        correlator: &str,
    ) -> (String, String) {
        let thread = super::super::communication::new_request_thread();
        let query = super::super::communication::thread_message(
            &connection.our_did,
            &connection.registry_did,
            "https://example.org/query",
            serde_json::json!({}),
            &thread,
        );
        let named = if correlator == "threadId" {
            thread.clone()
        } else {
            query.id
        };
        (thread, named)
    }

    /// A refusal arriving on `thid` that names `named` in its own
    /// `correlator`, the way only the `trust-task-error` form can.
    fn trust_task_error_naming(
        thid: &str,
        correlator: &str,
        named: &str,
    ) -> DIDCommMessage {
        let mut message = trust_task_error(thid);
        if correlator == "threadId" {
            message.body["threadId"] = serde_json::json!(named);
        } else {
            message.body["payload"]["inResponseTo"] = serde_json::json!({
                "typeUri": "https://trusttasks.org/spec/trust-task/0.6",
                "id": named,
            });
        }
        message
    }

    async fn status_of(
        store: &Option<Arc<dyn TrustRegistryStore>>,
        connection: &TrustRegistryConnection,
    ) -> TrustRegistryConnectionStatus {
        store
            .as_ref()
            .expect("store")
            .get(&connection.trust_registry_id)
            .await
            .expect("get")
            .expect("the registry is stored")
            .connection_status
    }

    fn setup_message(msg_type: &str) -> DIDCommMessage {
        DIDCommMessage::build(
            uuid::Uuid::new_v4().to_string(),
            msg_type.to_string(),
            serde_json::json!({ "channel_did": "did:example:registry" }),
        )
        .thid(uuid::Uuid::new_v4().to_string())
        .from(REGISTRY.to_string())
        .finalize()
    }

    #[tokio::test]
    async fn setup_received_moves_the_registry_to_awaiting_approval() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connecting).await;

        handle_message(setup_message(connection::SETUP_RECEIVED), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::AwaitingApproval);
    }

    #[tokio::test]
    async fn setup_approved_moves_the_registry_to_connected() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::AwaitingApproval).await;

        handle_message(setup_message(connection::SETUP_APPROVED), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    async fn approved(
        connection: &TrustRegistryConnection,
        store: &Option<Arc<dyn TrustRegistryStore>>,
    ) {
        store
            .as_ref()
            .expect("store")
            .modify(&connection.trust_registry_id, Box::new(|tr| tr.registry_approved = true))
            .await
            .expect("modify");
    }

    /// Register a waiter for a fresh thread, as `send_and_await` does.
    /// The receiver is returned so it stays alive: a delivery only counts
    /// while it has not been dropped.
    async fn awaited_thread(
        connection: &TrustRegistryConnection
    ) -> (String, tokio::sync::oneshot::Receiver<PollResult>) {
        let thid = super::super::communication::new_request_thread();
        let (tx, rx) = tokio::sync::oneshot::channel();
        connection
            .response_waiters
            .lock()
            .await
            .insert(thid.clone(), tx);
        (thid, rx)
    }

    #[tokio::test]
    async fn a_connected_record_stored_before_the_marker_is_marked_when_its_reader_starts() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

        record_approval_of_connected(&connection.trust_registry_id, &store).await;

        let stored = store
            .as_ref()
            .expect("store")
            .get(&connection.trust_registry_id)
            .await
            .expect("get")
            .expect("stored");
        assert!(stored.registry_approved);
    }

    #[tokio::test]
    async fn a_registry_that_is_not_connected_is_not_marked_when_its_reader_starts() {
        for status in [
            TrustRegistryConnectionStatus::Connecting,
            TrustRegistryConnectionStatus::AwaitingApproval,
            TrustRegistryConnectionStatus::Failed,
        ] {
            let (connection, store, _dir) = registry_with(status).await;

            record_approval_of_connected(&connection.trust_registry_id, &store).await;

            let stored = store
                .as_ref()
                .expect("store")
                .get(&connection.trust_registry_id)
                .await
                .expect("get")
                .expect("stored");
            assert!(!stored.registry_approved);
        }
    }

    async fn set_record(
        store: &Option<Arc<dyn TrustRegistryStore>>,
        connection: &TrustRegistryConnection,
        change: impl FnOnce(&mut TrustRegistry) + Send + 'static,
    ) {
        store
            .as_ref()
            .expect("store")
            .modify(&connection.trust_registry_id, Box::new(change))
            .await
            .expect("modify");
    }

    async fn approval_of(
        store: &Option<Arc<dyn TrustRegistryStore>>,
        connection: &TrustRegistryConnection,
    ) -> bool {
        store
            .as_ref()
            .expect("store")
            .get(&connection.trust_registry_id)
            .await
            .expect("get")
            .expect("stored")
            .registry_approved
    }

    #[tokio::test]
    async fn a_rejection_from_the_registry_withdraws_its_approval_so_a_reconnect_stays_connecting() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        approved(&connection, &store).await;

        handle_message(problem_report("thid-rejection"), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed);
        assert!(!approval_of(&store, &connection).await);

        set_record(&store, &connection, |tr| tr.connection_status = TrustRegistryConnectionStatus::Connecting).await;
        confirm_connected_after_probe(&connection.trust_registry_id, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connecting);
    }

    #[tokio::test]
    async fn a_refusal_relayed_by_the_mediator_keeps_the_approval_so_a_reconnect_reaches_connected() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        approved(&connection, &store).await;
        let mediator = connection
            .mediator_did
            .clone();

        handle_message(sent_by(problem_report("thid-limit"), Some(&mediator)), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed);
        assert!(approval_of(&store, &connection).await);

        set_record(&store, &connection, |tr| tr.connection_status = TrustRegistryConnectionStatus::Connecting).await;
        confirm_connected_after_probe(&connection.trust_registry_id, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn a_refusal_answering_the_probe_leaves_an_approved_connecting_registry_connecting() {
        for refusal in [problem_report, trust_task_error] {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connecting).await;
            approved(&connection, &store).await;
            let (thid, _waiting) = awaited_thread(&connection).await;

            handle_message(refusal(&thid), &connection, &store, &None).await;

            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connecting);
            assert!(approval_of(&store, &connection).await);
        }
    }

    #[tokio::test]
    async fn a_connected_admin_did_registry_is_not_marked_when_its_reader_starts() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        set_record(&store, &connection, |tr| tr.transport = RegistryTransportKind::AdminDid).await;

        record_approval_of_connected(&connection.trust_registry_id, &store).await;

        assert!(!approval_of(&store, &connection).await);
    }

    #[tokio::test]
    async fn the_probe_answer_moves_an_approved_connecting_connection_point_to_connected() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connecting).await;
        approved(&connection, &store).await;

        confirm_connected_after_probe(&connection.trust_registry_id, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn the_probe_answer_does_not_move_a_registry_that_is_not_approved_and_connecting() {
        for status in [
            TrustRegistryConnectionStatus::Connecting,
            TrustRegistryConnectionStatus::AwaitingApproval,
            TrustRegistryConnectionStatus::Failed,
            TrustRegistryConnectionStatus::Connected,
        ] {
            for approval in [false, true] {
                if approval && status == TrustRegistryConnectionStatus::Connecting {
                    continue;
                }
                let (connection, store, _dir) = registry_with(status.clone()).await;
                if approval {
                    approved(&connection, &store).await;
                }

                confirm_connected_after_probe(&connection.trust_registry_id, &store, &None).await;

                assert_eq!(status_of(&store, &connection).await, status, "approved: {approval}");
            }
        }
    }

    #[tokio::test]
    async fn the_probe_answer_does_not_move_an_approved_connecting_admin_did_registry() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connecting).await;
        approved(&connection, &store).await;
        set_record(&store, &connection, |tr| tr.transport = RegistryTransportKind::AdminDid).await;

        confirm_connected_after_probe(&connection.trust_registry_id, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connecting);
    }

    #[tokio::test]
    async fn setup_approved_records_that_the_registry_approved() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::AwaitingApproval).await;

        handle_message(setup_message(connection::SETUP_APPROVED), &connection, &store, &None).await;

        let stored = store
            .as_ref()
            .expect("store")
            .get(&connection.trust_registry_id)
            .await
            .expect("get")
            .expect("stored");
        assert!(stored.registry_approved);
    }

    #[tokio::test]
    async fn a_problem_report_answering_a_request_no_longer_awaited_keeps_the_status() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

        let thid = format!("{}timed-out", super::super::communication::REQUEST_THREAD_PREFIX);
        handle_message(problem_report(&thid), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn an_unmatched_problem_report_on_any_other_thread_marks_the_registry_failed() {
        for status in [
            TrustRegistryConnectionStatus::Connecting,
            TrustRegistryConnectionStatus::AwaitingApproval,
            TrustRegistryConnectionStatus::Connected,
        ] {
            let (connection, store, _dir) = registry_with(status).await;

            handle_message(problem_report("thid-rejection"), &connection, &store, &None).await;

            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed);
        }
    }

    #[tokio::test]
    async fn a_trust_task_error_answering_a_request_no_longer_awaited_keeps_the_status() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

        let thid = format!("{}timed-out", super::super::communication::REQUEST_THREAD_PREFIX);
        handle_message(trust_task_error(&thid), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn a_trust_task_error_naming_a_query_no_longer_awaited_keeps_the_status() {
        for correlator in ["threadId", "inResponseTo"] {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
            let named = named_query(&connection, correlator).1;

            handle_message(
                trust_task_error_naming("mediator-thread-1", correlator, &named),
                &connection,
                &store,
                &None,
            )
            .await;

            assert_eq!(
                status_of(&store, &connection).await,
                TrustRegistryConnectionStatus::Connected,
                "a refusal naming a query of the gateway's by {correlator} answers that query"
            );
        }
    }

    #[tokio::test]
    async fn a_trust_task_error_naming_a_request_the_gateway_never_sent_marks_the_registry_failed() {
        for status in [
            TrustRegistryConnectionStatus::Connecting,
            TrustRegistryConnectionStatus::AwaitingApproval,
            TrustRegistryConnectionStatus::Connected,
        ] {
            for correlator in ["threadId", "inResponseTo"] {
                let before = format!("{status:?}");
                let (connection, store, _dir) = registry_with(status.clone()).await;

                handle_message(
                    trust_task_error_naming("mediator-thread-1", correlator, "registry-thread-1"),
                    &connection,
                    &store,
                    &None,
                )
                .await;

                assert_eq!(
                    status_of(&store, &connection).await,
                    TrustRegistryConnectionStatus::Failed,
                    "from {before}, a {correlator} naming no query of the gateway's is a rejection"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_trust_task_error_naming_a_waiting_query_is_delivered_to_it() {
        for correlator in ["threadId", "inResponseTo"] {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
            let (thread, named) = named_query(&connection, correlator);
            let (waiter, mut answer) = tokio::sync::oneshot::channel();
            connection
                .response_waiters
                .lock()
                .await
                .insert(thread, waiter);

            handle_message(
                trust_task_error_naming("mediator-thread-1", correlator, &named),
                &connection,
                &store,
                &None,
            )
            .await;

            let delivered = answer
                .try_recv()
                .unwrap_or_else(|_| panic!("a refusal naming the query by {correlator} reaches its waiter"));
            assert_eq!(delivered.body["payload"]["code"], "messaging/account/get:unknownAccount");
            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
        }
    }

    #[tokio::test]
    async fn an_unmatched_trust_task_error_on_any_other_thread_marks_the_registry_failed() {
        for status in [
            TrustRegistryConnectionStatus::Connecting,
            TrustRegistryConnectionStatus::AwaitingApproval,
            TrustRegistryConnectionStatus::Connected,
        ] {
            let before = format!("{status:?}");
            let (connection, store, _dir) = registry_with(status).await;

            handle_message(trust_task_error("thid-rejection"), &connection, &store, &None).await;

            assert_eq!(
                status_of(&store, &connection).await,
                TrustRegistryConnectionStatus::Failed,
                "a refusal from {before} ends the same way in either form"
            );
        }
    }

    #[tokio::test]
    async fn a_message_that_is_not_a_refusal_keeps_the_status() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let unanswered = DIDCommMessage::build(
            uuid::Uuid::new_v4().to_string(),
            connection::SETUP.to_string(),
            serde_json::json!({}),
        )
        .thid("thid-unmatched".to_string())
        .finalize();

        handle_message(unanswered, &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[test]
    fn a_refusal_is_read_from_whichever_form_it_arrived_in() {
        let document = trust_task_error("thid-rejection");
        let refusal = TrustTaskRefusal::from_document(&document.body).expect("a trust-task-error");
        assert_eq!(
            refusal_reason(&document, Some(&refusal)),
            ("messaging/account/get:unknownAccount".to_string(), "account not found".to_string()),
            "a trust-task-error keeps its code and message under payload"
        );

        assert_eq!(
            refusal_reason(&problem_report("thid-rejection"), None),
            ("e.p.rejected".to_string(), "rejected".to_string())
        );

        let bare = DIDCommMessage::build(
            uuid::Uuid::new_v4().to_string(),
            MSG_TYPE_PROBLEM_REPORT.to_string(),
            serde_json::json!({}),
        )
        .finalize();
        assert_eq!(refusal_reason(&bare, None), ("unknown".to_string(), String::new()));
    }

    #[tokio::test]
    async fn a_refusal_relayed_by_the_registry_mediator_marks_the_registry_failed() {
        for refusal in [problem_report("thid-rejection"), trust_task_error("thid-rejection")] {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connecting).await;
            let mediator = connection
                .mediator_did
                .clone();

            handle_message(sent_by(refusal, Some(&mediator)), &connection, &store, &None).await;

            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed);
        }
    }

    fn problem_report_coded(
        code: &str,
        from: &str,
    ) -> DIDCommMessage {
        DIDCommMessage::build(
            uuid::Uuid::new_v4().to_string(),
            MSG_TYPE_PROBLEM_REPORT.to_string(),
            serde_json::json!({ "code": code, "comment": "transient" }),
        )
        .thid(uuid::Uuid::new_v4().to_string())
        .from(from.to_string())
        .finalize()
    }

    #[tokio::test]
    async fn a_duplicate_channel_warning_from_the_mediator_keeps_a_connected_registry() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();

        handle_message(problem_report_coded("w.websocket.duplicate-channel", &mediator), &connection, &store, &None)
            .await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn a_duplicate_channel_warning_makes_the_next_query_check_the_websocket() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();
        connection.liveness.heard();

        handle_message(problem_report_coded("w.websocket.duplicate-channel", &mediator), &connection, &store, &None)
            .await;

        assert!(
            !connection
                .liveness
                .heard_within(Duration::from_secs(3600)),
            "the mediator closes the socket it sends this warning on"
        );
    }

    #[tokio::test]
    async fn a_warning_on_a_query_thread_is_not_that_query_answer() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();
        connection.liveness.heard();
        let thread = super::super::communication::new_request_thread();
        let (waiter, mut answer) = tokio::sync::oneshot::channel();
        connection
            .response_waiters
            .lock()
            .await
            .insert(thread.clone(), waiter);
        let mut warning = problem_report_coded("w.websocket.duplicate-channel", &mediator);
        warning.thid = Some(thread);

        handle_message(warning, &connection, &store, &None).await;

        assert!(answer.try_recv().is_err(), "the query still waits for its own answer");
        assert!(
            !connection
                .liveness
                .heard_within(Duration::from_secs(3600)),
            "the mediator closes the socket it sends this warning on"
        );
    }

    #[tokio::test]
    async fn a_stream_error_makes_the_next_query_check_the_websocket() {
        let (connection, _store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        connection.liveness.heard();

        stream_lost(&connection).await;

        assert!(
            !connection
                .liveness
                .heard_within(Duration::from_secs(3600))
        );
    }

    #[tokio::test]
    async fn a_warning_before_the_setup_is_approved_keeps_the_status() {
        for status in [TrustRegistryConnectionStatus::Connecting, TrustRegistryConnectionStatus::AwaitingApproval] {
            let (connection, store, _dir) = registry_with(status.clone()).await;
            let mediator = connection
                .mediator_did
                .clone();

            handle_message(
                problem_report_coded("w.websocket.duplicate-channel", &mediator),
                &connection,
                &store,
                &None,
            )
            .await;

            assert_eq!(status_of(&store, &connection).await, status, "a warning refuses nothing");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn any_message_the_websocket_delivers_marks_the_connection_heard_from() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let quiet = Duration::from_secs(3600);
        tokio::time::advance(quiet).await;
        assert!(
            !connection
                .liveness
                .heard_within(quiet)
        );

        handle_message(sent_by(problem_report("thid-anything"), Some(STRANGER)), &connection, &store, &None).await;

        assert!(
            connection
                .liveness
                .heard_within(Duration::from_secs(1))
        );
    }

    #[tokio::test]
    async fn a_mediator_limit_is_counted_for_the_registry_it_limits() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();
        let counted = |reason: &str| {
            crate::metrics::backends::prometheus::TRUST_REGISTRY_MEDIATOR_LIMITED
                .with_label_values(&[
                    connection
                        .trust_registry_id
                        .as_str(),
                    reason,
                ])
                .get()
        };

        handle_message(problem_report_coded("e.p.limits.queue.peer", &mediator), &connection, &store, &None).await;
        handle_message(problem_report_coded("e.p.limits.rate", &mediator), &connection, &store, &None).await;
        handle_message(problem_report_coded("e.p.me.res.forwarding.abandoned", &mediator), &connection, &store, &None)
            .await;

        assert_eq!(counted("queue_full"), 1);
        assert_eq!(counted("rate_limited"), 1);
        assert_eq!(counted("forward_abandoned"), 1);
    }

    #[test]
    fn a_limit_is_read_only_where_the_mediator_names_its_limits() {
        let limit = |code: &str| mediator_limit(&problem_report_coded(code, "did:example:mediator"), None);

        assert_eq!(limit("e.p.limits.queue.sender"), Some(MediatorLimit::QueueFull));
        assert_eq!(limit("e.p.limits.queue"), Some(MediatorLimit::QueueFull));
        assert_eq!(limit("e.p.limits.rate"), Some(MediatorLimit::RateLimited));
        assert_eq!(limit("e.p.me.limits.queue.peer"), None);
        assert_eq!(limit("e.p.api.limits.listed"), None);
        assert_eq!(limit("e.p.limitsx.queue"), None);
    }

    const MEDIATOR_SIDE_CODES: [(&str, &str); 3] = [
        ("e.p.me.res.forwarding.queue.limit", "queue_full"),
        ("e.m.me.res.storage.full", "storage_full"),
        ("e.p.did.resolve", "did_resolve"),
    ];

    #[tokio::test]
    async fn a_full_forwarding_queue_full_storage_or_an_unresolved_did_is_counted_with_its_reason() {
        for (code, reason) in MEDIATOR_SIDE_CODES {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
            let mediator = connection
                .mediator_did
                .clone();

            handle_message(problem_report_coded(code, &mediator), &connection, &store, &None).await;

            assert_eq!(
                crate::metrics::backends::prometheus::TRUST_REGISTRY_MEDIATOR_LIMITED
                    .with_label_values(&[
                        connection
                            .trust_registry_id
                            .as_str(),
                        reason,
                    ])
                    .get(),
                1,
                "{code}"
            );
        }
    }

    #[tokio::test]
    async fn a_limit_on_a_temporary_connection_is_counted_under_one_fixed_label() {
        let (mut connection, _store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        connection.trust_registry_id = format!("temp-{}", uuid::Uuid::new_v4());
        connection.is_temporary = true;
        let mediator = connection
            .mediator_did
            .clone();
        let counted = |label: &str| {
            crate::metrics::backends::prometheus::TRUST_REGISTRY_MEDIATOR_LIMITED
                .with_label_values(&[label, "did_resolve"])
                .get()
        };
        let before = counted(super::super::communication::TEMPORARY_METRIC_LABEL);

        handle_message(problem_report_coded("e.p.did.resolve", &mediator), &connection, &None, &None).await;

        assert!(counted(super::super::communication::TEMPORARY_METRIC_LABEL) > before);
        assert_eq!(counted(&connection.trust_registry_id), 0, "no series per temporary connection");
    }

    #[tokio::test]
    async fn a_full_forwarding_queue_full_storage_or_an_unresolved_did_keeps_a_connected_registry() {
        for (code, _) in MEDIATOR_SIDE_CODES {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
            let mediator = connection
                .mediator_did
                .clone();

            handle_message(problem_report_coded(code, &mediator), &connection, &store, &None).await;

            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected, "{code}");
        }
    }

    #[tokio::test]
    async fn an_unresolved_did_before_the_setup_is_approved_marks_the_registry_failed() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connecting).await;
        let mediator = connection
            .mediator_did
            .clone();

        handle_message(problem_report_coded("e.p.did.resolve", &mediator), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed);
    }

    #[test]
    fn a_descriptor_matches_whole_segments_after_the_sorter_and_scope() {
        assert!(has_descriptor("e.p.did.resolve", DID_RESOLVE));
        assert!(has_descriptor("e.m.me.res.storage.full", STORAGE_FULL));
        assert!(has_descriptor("e.p.me.res.storage.full.disk", STORAGE_FULL));
        assert!(!has_descriptor("e.p.me.res.storage.fullness", STORAGE_FULL));
        assert!(!has_descriptor("e.p.xdid.resolve", DID_RESOLVE));
        assert!(!has_descriptor("e.p.trust.did.resolve", DID_RESOLVE));
        assert!(!has_descriptor("did.resolve", DID_RESOLVE));
    }

    #[test]
    fn a_registry_whose_record_cannot_be_read_waits_out_a_passing_refusal() {
        assert!(may_wait_out(Err(anyhow::anyhow!("store briefly unreadable"))));
        assert!(!may_wait_out(Ok(None)), "a deleted registry has nothing to keep");
    }

    #[tokio::test]
    async fn a_limit_the_registry_itself_sends_is_not_counted_as_the_mediator() {
        for (code, reason) in [("e.p.limits.queue.peer", "queue_full"), ("e.p.limits.rate", "rate_limited")] {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

            handle_message(problem_report_coded(code, REGISTRY), &connection, &store, &None).await;

            assert_eq!(
                crate::metrics::backends::prometheus::TRUST_REGISTRY_MEDIATOR_LIMITED
                    .with_label_values(&[
                        connection
                            .trust_registry_id
                            .as_str(),
                        reason,
                    ])
                    .get(),
                0,
                "{code} from the registry"
            );
            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected, "{code}");
        }
    }

    #[tokio::test]
    async fn a_limit_refusal_from_the_mediator_or_the_registry_keeps_a_connected_registry() {
        for code in ["e.p.limits.queue.peer", "e.p.limits.rate"] {
            for from in ["did:example:mediator", REGISTRY] {
                let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

                handle_message(problem_report_coded(code, from), &connection, &store, &None).await;

                assert_eq!(
                    status_of(&store, &connection).await,
                    TrustRegistryConnectionStatus::Connected,
                    "{code} from {from}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_passing_refusal_before_the_setup_is_approved_marks_the_registry_failed() {
        for status in [TrustRegistryConnectionStatus::Connecting, TrustRegistryConnectionStatus::AwaitingApproval] {
            let (connection, store, _dir) = registry_with(status.clone()).await;
            let mediator = connection
                .mediator_did
                .clone();

            handle_message(problem_report_coded("e.p.limits.queue.peer", &mediator), &connection, &store, &None).await;

            assert_eq!(
                status_of(&store, &connection).await,
                TrustRegistryConnectionStatus::Failed,
                "a setup refused while {status:?} is never approved, so the operator must reconnect"
            );
        }
    }

    async fn record_of(
        store: &Option<Arc<dyn TrustRegistryStore>>,
        connection: &TrustRegistryConnection,
    ) -> TrustRegistry {
        store
            .as_ref()
            .expect("store")
            .get(&connection.trust_registry_id)
            .await
            .expect("get")
            .expect("the registry is stored")
    }

    #[tokio::test]
    async fn a_passing_refusal_while_a_temporary_failure_is_retried_keeps_the_retry_going() {
        for status in [TrustRegistryConnectionStatus::Connecting, TrustRegistryConnectionStatus::Failed] {
            for code in ["e.p.limits.queue.peer", "e.m.me.res.storage.full"] {
                let (connection, store, _dir) = registry_shaped(|registry| {
                    registry.connection_status = status.clone();
                    registry.failure_kind = Some(crate::trust_registries::types::FailureKind::Temporary);
                })
                .await;
                let mediator = connection
                    .mediator_did
                    .clone();

                handle_message(problem_report_coded(code, &mediator), &connection, &store, &None).await;

                let record = record_of(&store, &connection).await;
                assert_eq!(record.connection_status, status, "{code} while {status:?}");
                assert_eq!(
                    record.failure_kind,
                    Some(crate::trust_registries::types::FailureKind::Temporary),
                    "{code} while {status:?} must not leave the registry for a manual reconnect"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_passing_refusal_while_an_approved_registry_reconnects_keeps_it_connecting() {
        let (connection, store, _dir) = registry_shaped(|registry| {
            registry.connection_status = TrustRegistryConnectionStatus::Connecting;
            registry.registry_approved = true;
        })
        .await;
        let mediator = connection
            .mediator_did
            .clone();

        handle_message(problem_report_coded("e.p.limits.queue.peer", &mediator), &connection, &store, &None).await;

        let record = record_of(&store, &connection).await;
        assert_eq!(record.connection_status, TrustRegistryConnectionStatus::Connecting);
        assert_eq!(record.failure_kind, None);
    }

    #[tokio::test]
    async fn a_refusal_that_does_not_pass_still_fails_a_recovering_registry() {
        let (connection, store, _dir) = registry_shaped(|registry| {
            registry.connection_status = TrustRegistryConnectionStatus::Connecting;
            registry.failure_kind = Some(crate::trust_registries::types::FailureKind::Temporary);
        })
        .await;
        let mediator = connection
            .mediator_did
            .clone();

        handle_message(problem_report_coded("e.p.me.res.forwarding.refused", &mediator), &connection, &store, &None)
            .await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed);
    }

    #[tokio::test]
    async fn a_forward_the_mediator_abandoned_keeps_a_connected_registry() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();

        handle_message(problem_report_coded("e.p.me.res.forwarding.abandoned", &mediator), &connection, &store, &None)
            .await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn a_forward_the_next_hop_refused_marks_the_registry_failed() {
        for code in ["e.p.me.res.forwarding.refused", "e.p.me.res.forwarding.endpoint-not-permitted"] {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
            let mediator = connection
                .mediator_did
                .clone();

            handle_message(problem_report_coded(code, &mediator), &connection, &store, &None).await;

            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed, "{code}");
        }
    }

    #[tokio::test]
    async fn a_retryable_trust_task_error_keeps_a_connected_registry() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mut refusal = trust_task_error("thid-transient");
        refusal.body["payload"]["retryable"] = serde_json::json!(true);

        handle_message(refusal, &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[test]
    fn only_warnings_limits_and_retryable_refusals_are_transient() {
        let report = |code: &str| problem_report_coded(code, REGISTRY);
        assert!(is_transient(&report("w.websocket.duplicate-channel"), None));
        assert!(is_transient(&report("e.p.limits.queue.peer"), None));
        assert!(!is_transient(&report("e.p.rejected"), None));
        assert!(!is_transient(&report("e.p.msg.forbidden"), None));
        assert!(!is_transient(&report("waiting"), None), "a code is a warning only by its `w.` sorter");

        let document = trust_task_error("thid");
        let mut refusal = TrustTaskRefusal::from_document(&document.body).expect("a trust-task-error");
        assert!(!is_transient(&document, Some(&refusal)));
        refusal.retryable = true;
        assert!(is_transient(&document, Some(&refusal)));
    }

    #[tokio::test]
    async fn a_refusal_from_another_sender_or_none_keeps_the_status() {
        for from in [Some(STRANGER), None] {
            for refusal in [problem_report("thid-rejection"), trust_task_error("thid-rejection")] {
                let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

                handle_message(sent_by(refusal, from), &connection, &store, &None).await;

                assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected, "{from:?}");
            }
        }
    }

    #[tokio::test]
    async fn setup_messages_from_another_sender_or_none_keep_the_status() {
        for from in [Some(STRANGER), None] {
            for message_type in [connection::SETUP_RECEIVED, connection::SETUP_APPROVED] {
                let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connecting).await;

                handle_message(sent_by(setup_message(message_type), from), &connection, &store, &None).await;

                assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connecting, "{from:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_late_setup_received_does_not_downgrade_a_connected_registry() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

        handle_message(setup_message(connection::SETUP_RECEIVED), &connection, &store, &None).await;

        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn setup_messages_do_not_move_a_registry_reached_by_admin_did() {
        for message_type in [connection::SETUP_RECEIVED, connection::SETUP_APPROVED] {
            let (mut connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::AwaitingApproval).await;
            connection.transport = crate::trust_registries::transport::RegistryTransport::AdminDid(
                crate::trust_registries::test_builds::admin_did_signer("did:example:gateway"),
            );

            handle_message(setup_message(message_type), &connection, &store, &None).await;

            assert_eq!(
                status_of(&store, &connection).await,
                TrustRegistryConnectionStatus::AwaitingApproval,
                "only an access check moves it, not {message_type}"
            );
        }
    }

    #[tokio::test]
    async fn setup_messages_do_not_revive_a_failed_registry() {
        for message_type in [connection::SETUP_RECEIVED, connection::SETUP_APPROVED] {
            let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Failed).await;

            handle_message(setup_message(message_type), &connection, &store, &None).await;

            assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Failed);
        }
    }

    #[test]
    fn registry_messages_cannot_move_a_connection_back_to_connecting_or_disconnected() {
        for current in [
            TrustRegistryConnectionStatus::Connecting,
            TrustRegistryConnectionStatus::AwaitingApproval,
            TrustRegistryConnectionStatus::Connected,
            TrustRegistryConnectionStatus::Failed,
        ] {
            assert!(!may_move(&current, &TrustRegistryConnectionStatus::Connecting));
            assert!(!may_move(&current, &TrustRegistryConnectionStatus::Disconnected));
            assert!(may_move(&current, &TrustRegistryConnectionStatus::Failed));
        }
    }

    fn reply(
        thid: &str,
        from: &str,
    ) -> DIDCommMessage {
        DIDCommMessage::build(
            uuid::Uuid::new_v4().to_string(),
            "https://example.org/registry/query-response".to_string(),
            serde_json::json!({ "recognized": true }),
        )
        .thid(thid.to_string())
        .from(from.to_string())
        .finalize()
    }

    async fn awaiting(
        connection: &TrustRegistryConnection,
        thid: &str,
    ) -> tokio::sync::oneshot::Receiver<PollResult> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        connection
            .response_waiters
            .lock()
            .await
            .insert(thid.to_string(), tx);
        rx
    }

    #[tokio::test]
    async fn only_the_registry_answers_a_pending_query() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();
        let mut pending = awaiting(&connection, "thid-query").await;

        for forger in [STRANGER, mediator.as_str()] {
            handle_message(reply("thid-query", forger), &connection, &store, &None).await;
            assert!(pending.try_recv().is_err(), "{forger} answers nothing");
        }

        handle_message(reply("thid-query", REGISTRY), &connection, &store, &None).await;
        assert_eq!(
            pending
                .try_recv()
                .unwrap()
                .body,
            serde_json::json!({ "recognized": true })
        );
    }

    #[tokio::test]
    async fn a_refusal_delivered_to_a_query_says_whether_the_mediator_sent_it() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();
        let mut from_mediator = awaiting(&connection, "thid-mediator").await;
        let mut from_registry = awaiting(&connection, "thid-registry").await;

        handle_message(sent_by(problem_report("thid-mediator"), Some(&mediator)), &connection, &store, &None).await;
        handle_message(problem_report("thid-registry"), &connection, &store, &None).await;

        assert!(
            from_mediator
                .try_recv()
                .unwrap()
                .from_mediator
        );
        assert!(
            !from_registry
                .try_recv()
                .unwrap()
                .from_mediator
        );
    }

    #[tokio::test]
    async fn a_retryable_trust_task_error_with_a_warning_code_answers_its_query_and_is_counted() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mediator = connection
            .mediator_did
            .clone();
        let mut answer = awaiting(&connection, "thid-busy").await;
        let mut refusal = sent_by(trust_task_error("thid-busy"), Some(&mediator));
        refusal.body["payload"]["retryable"] = serde_json::json!(true);
        refusal.body["payload"]["details"] = serde_json::json!({ "mediatorCode": "w.m.me.res.storage.busy" });

        handle_message(refusal, &connection, &store, &None).await;

        assert!(
            answer
                .try_recv()
                .expect("the query gets the refusal")
                .from_mediator
        );
        assert_eq!(
            crate::metrics::backends::prometheus::TRUST_REGISTRY_MEDIATOR_LIMITED
                .with_label_values(&[
                    connection
                        .trust_registry_id
                        .as_str(),
                    "retryable",
                ])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn a_rejection_records_why_the_registry_failed() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;

        handle_message(problem_report("registry-thread-1"), &connection, &store, &None).await;

        let stored = store
            .as_ref()
            .expect("store")
            .get(&connection.trust_registry_id)
            .await
            .expect("get")
            .expect("stored");
        assert_eq!(stored.connection_status, TrustRegistryConnectionStatus::Failed);
        assert_eq!(stored.failure_kind, Some(crate::trust_registries::types::FailureKind::Rejected));
    }

    #[tokio::test]
    async fn a_refusal_from_another_sender_answers_no_pending_query() {
        let (connection, store, _dir) = registry_with(TrustRegistryConnectionStatus::Connected).await;
        let mut pending = awaiting(&connection, "thid-query").await;

        handle_message(sent_by(problem_report("thid-query"), Some(STRANGER)), &connection, &store, &None).await;
        assert!(pending.try_recv().is_err());

        handle_message(problem_report("thid-query"), &connection, &store, &None).await;
        assert_eq!(
            pending
                .try_recv()
                .unwrap()
                .msg_type,
            MSG_TYPE_PROBLEM_REPORT
        );
        assert_eq!(status_of(&store, &connection).await, TrustRegistryConnectionStatus::Connected);
    }
}
