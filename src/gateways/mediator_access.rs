//! The pause of a pairing that waits until its mediator admits the DIDs it minted.
//!
//! A mediator that only admits known DIDs refuses each new DID until its
//! administrator adds it. Creating a Connection Point and adding a gateway can
//! therefore stop right after minting their DIDs, show them, and continue when the
//! operator says so. Continuing authenticates every DID first and stops at the
//! first one the mediator still refuses.

use std::sync::Arc;

use affinidi_messaging_sdk::errors::ATMError;
use affinidi_tdk_common::secrets_resolver::secrets::Secret;
use axum::{Json, http::StatusCode, response::IntoResponse};
use chrono::{DateTime, Utc};
use serde::Serialize;

/// How long a paused pairing lasts when its invitation names no expiry.
pub const DEFAULT_INVITATION_LIFETIME: chrono::Duration = chrono::Duration::days(7);

/// What a DID is for in the pairing.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DidRole {
    /// The inviter's Connection Point, which receives connection-setup.
    ConnectionPoint,
    /// The acceptor's handshake DID, which receives connection-accepted.
    Temporary,
    /// The DID the paired gateway is reached at once the pairing completes.
    Permanent,
}

impl DidRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionPoint => "connection_point",
            Self::Temporary => "temporary",
            Self::Permanent => "permanent",
        }
    }
}

/// One DID the mediator must admit before the pairing can continue.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AwaitedDid {
    pub role: DidRole,
    pub did: String,
    pub mediator_did: String,
    /// The name of `mediator_did`, when the response names each DID's mediator: an
    /// acceptance with mediator federation keeps its permanent DID on its own mediator.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mediator_name: String,
}

/// Names the mediator of every DID in `access`, as the dashboard shows them.
pub async fn name_each_mediator<M: crate::mediators::MediatorStore>(
    mediator_store: &M,
    mut access: MediatorAccess,
) -> MediatorAccess {
    for awaited in &mut access.dids {
        awaited.mediator_name = mediator_name(mediator_store, &awaited.mediator_did).await;
    }
    access
}

/// What a paused pairing waits for: its DIDs and the mediator that must admit
/// them, until the invitation expires.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MediatorAccess {
    pub mediator_did: String,
    /// The stored mediator's name, else its DID.
    pub mediator_name: String,
    pub dids: Vec<AwaitedDid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Why continuing a paused pairing did not go ahead.
#[derive(Debug)]
pub enum ContinueError {
    /// The mediator still refuses this DID.
    Refused(AwaitedDid),
    Failed(StatusCode, String),
}

impl From<(StatusCode, String)> for ContinueError {
    fn from((status, message): (StatusCode, String)) -> Self {
        Self::Failed(status, message)
    }
}

impl IntoResponse for ContinueError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Refused(awaited) => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "code": "mediator_access_refused",
                    "role": awaited.role.as_str(),
                    "did": awaited.did,
                    "mediator_did": awaited.mediator_did,
                    "message": "The mediator still refuses this DID. Ask its administrator to add it, then continue.",
                })),
            )
                .into_response(),
            Self::Failed(status, message) => (status, message).into_response(),
        }
    }
}

enum Admission {
    Admitted,
    Refused,
    /// The mediator can't fetch the DID's document, so it can't read anything the DID
    /// sends. Admitting the DID would not help.
    Unresolvable,
}

/// A mediator that does not admit a DID answers its authentication with `403` (on a live
/// explicit_allow mediator, as the last error of the SDK's authentication retries), or
/// denies it by ACL. Anything else, a socket timeout included, says nothing about
/// admission: Continue answers that it could not check (`502`), not that the DID is
/// refused, so a slow mediator never sends the operator to add DIDs it already admits.
///
/// A mediator that can't resolve the DID also answers `403`, as its failure to unpack
/// the DID's message (see [`cannot_resolve_sender`]); that is not a refusal either.
fn classify(result: Result<(), ATMError>) -> Result<Admission, String> {
    match result {
        Ok(()) => Ok(Admission::Admitted),
        Err(error) if cannot_resolve_sender(&error) => Ok(Admission::Unresolvable),
        Err(error) if refuses_admission(&error) => Ok(Admission::Refused),
        Err(error) => Err(error.to_string()),
    }
}

/// The problem code a mediator answers with when it can't unpack a message.
const UNPACK_ERROR_CODE: &str = "e.p.message.unpack";

/// What the mediator's unpack failure says when it could not get the sender's key.
const MISSING_SENDER_KEY: &str = "public key of sender";

/// Whether the mediator refused to unpack the DID's message because it can't get the
/// sender's public key, which it reads from the DID's document: e.g. a did:web or
/// did:webvh on a host it can't reach. The mediator answers `403` with problem code
/// `e.p.message.unpack` and a message naming the missing sender key.
///
/// Only a `403` (or an error that carries no HTTP status) counts: a `5xx` with the same
/// text says the mediator failed, so Continue answers that it could not check. A JSON
/// answer must carry the code as its problem code (see [`problem_code`]), not just
/// somewhere in its text.
fn cannot_resolve_sender(error: &ATMError) -> bool {
    let Some(status) = error.http_status() else {
        return names_unresolvable_sender(&error.to_string());
    };
    if status.status != 403 {
        return false;
    }
    match serde_json::from_str::<serde_json::Value>(&status.body) {
        Ok(body) => {
            problem_code(&body).as_deref() == Some(UNPACK_ERROR_CODE)
                && body
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|message| message.contains(MISSING_SENDER_KEY))
        }
        Err(_) => names_unresolvable_sender(&status.body) || names_unresolvable_sender(&error.to_string()),
    }
}

/// The mediator's error type for an answer that carries a DIDComm problem report.
const PROBLEM_REPORT_ERROR: &str = "DIDCommProblemReport";

/// The problem code of a mediator's JSON error answer. The mediator sends a problem
/// report as `errorCodeStr` `DIDCommProblemReport` with the report itself, as JSON text,
/// in `message`; its `code` is the problem code. Any other answer names its code in
/// `errorCodeStr`.
fn problem_code(body: &serde_json::Value) -> Option<String> {
    let error_code = body
        .get("errorCodeStr")?
        .as_str()?;
    if error_code != PROBLEM_REPORT_ERROR {
        return Some(error_code.to_string());
    }
    let report: serde_json::Value = serde_json::from_str(
        body.get("message")?
            .as_str()?,
    )
    .ok()?;
    Some(
        report
            .get("code")?
            .as_str()?
            .to_string(),
    )
}

/// Whether `text`, a mediator's answer that is not JSON, is its unpack failure for a
/// sender key it could not get.
fn names_unresolvable_sender(text: &str) -> bool {
    text.contains(UNPACK_ERROR_CODE) && text.contains(MISSING_SENDER_KEY)
}

fn refuses_admission(error: &ATMError) -> bool {
    if let Some(status) = error.http_status() {
        return status.status == 403;
    }
    matches!(error, ATMError::ACLDenied(_))
}

/// Authenticates `awaited.did` on its mediator, then opens the live stream, which the
/// mediator's replies arrive on, and reads its own account.
///
/// The authentication runs over HTTP first. On the live stream the SDK authenticates
/// inside its websocket task, which only logs a refusal and retries, so the caller would
/// get a socket timeout with no status. Over HTTP the mediator's `403` comes back as the
/// error, which [`classify`] reads as a refusal.
async fn admission(
    awaited: &AwaitedDid,
    secrets: Vec<Secret>,
    mediator_document: Option<serde_json::Value>,
) -> Result<Admission, String> {
    #[cfg(test)]
    if let Some(answer) =
        crate::gateways::connection_points::test_mediator::authentication(&awaited.mediator_did, &awaited.did)
    {
        return classify(answer);
    }

    let client = crate::comm::didcomm::client::DIDCommClient::new_with_mediator_document(
        awaited.did.clone(),
        secrets,
        Some(awaited.mediator_did.clone()),
        mediator_document,
        Some(format!("mediator-access-{}", uuid::Uuid::new_v4())),
    )
    .await?;
    let atm = client.atm();
    let checked = async {
        client
            .tdk_state()
            .authentication()
            .authenticate(awaited.did.clone(), awaited.mediator_did.clone(), 3, None)
            .await?;
        let profile = atm
            .profile_add(client.profile(), true)
            .await?;
        atm.trust_tasks()
            .account_get(&profile, None)
            .await
            .map(|_| ())
    }
    .await;
    atm.graceful_shutdown().await;
    classify(checked)
}

/// What Continue answers when the mediator can't resolve `did`, minted on this
/// gateway's `did_domain`. Only a did:web or did:webvh on a local DID domain
/// explains why, since a hosted mediator likely can't fetch a document served
/// there, so only that DID gets the did:peer advice.
fn unresolvable_message(
    did: &str,
    did_domain: &str,
) -> String {
    let fetched = did.starts_with("did:web:") || did.starts_with("did:webvh:");
    let advice = if fetched && crate::url_validation::is_local_did_domain(did_domain) {
        "A did:web or did:webvh on localhost or a local-network address can't be reached by a hosted mediator; use did:peer."
    } else {
        "Check that the DID's host is reachable from the mediator."
    };
    format!("The mediator can't resolve {did}: it can't fetch this DID's document. {advice}")
}

/// Fails with [`ContinueError::Refused`] while the mediator refuses `awaited`.
/// `did_domain` is this gateway's DID domain, which words the answer when the
/// mediator can't resolve the DID.
pub async fn require_admitted(
    awaited: &AwaitedDid,
    secrets: Vec<Secret>,
    mediator_document: Option<serde_json::Value>,
    did_domain: &str,
) -> Result<(), ContinueError> {
    match admission(awaited, secrets, mediator_document).await {
        Ok(Admission::Admitted) => Ok(()),
        Ok(Admission::Refused) => {
            tracing::info!(did = %awaited.did, role = awaited.role.as_str(), "The mediator does not admit this DID yet");
            Err(ContinueError::Refused(awaited.clone()))
        }
        Ok(Admission::Unresolvable) => {
            tracing::warn!(did = %awaited.did, role = awaited.role.as_str(), "The mediator can't resolve this DID");
            Err(ContinueError::Failed(StatusCode::BAD_GATEWAY, unresolvable_message(&awaited.did, did_domain)))
        }
        Err(error) => Err(ContinueError::Failed(
            StatusCode::BAD_GATEWAY,
            format!("Could not check whether the mediator admits {}: {error}", awaited.did),
        )),
    }
}

static CONTINUE_LOCKS: std::sync::LazyLock<dashmap::DashMap<String, Arc<tokio::sync::Mutex<()>>>> =
    std::sync::LazyLock::new(dashmap::DashMap::new);

/// Keeps a pairing's lock entry in the map while it is in use and removes it when
/// the last user is gone, also when a request is cancelled mid-wait.
struct LockEntry {
    key: String,
    lock: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl Drop for LockEntry {
    fn drop(&mut self) {
        self.lock.take();
        CONTINUE_LOCKS.remove_if(&self.key, |_, lock| Arc::strong_count(lock) == 1);
    }
}

/// The pairing's lock held, with its map entry kept until the guard is dropped.
pub struct ContinueGuard {
    _held: tokio::sync::OwnedMutexGuard<()>,
    _entry: LockEntry,
}

/// Serialises the continuation of one paused pairing, so two requests cannot both
/// open its invitation or send its connection-setup.
pub async fn lock(key: &str) -> ContinueGuard {
    let lock = CONTINUE_LOCKS
        .entry(key.to_string())
        .or_default()
        .clone();
    let entry = LockEntry {
        key: key.to_string(),
        lock: Some(lock.clone()),
    };
    ContinueGuard {
        _held: lock.lock_owned().await,
        _entry: entry,
    }
}

/// Marks the reservation on `reserving_id` consumed once the pairing stored its permanent
/// connection point, which from then on owns the DID's events.
pub(crate) async fn mark_reservation_consumed<P: crate::gateways::connection_points::ConnectionPointStore + ?Sized>(
    store: &P,
    reserving_id: &str,
) {
    let Ok(Some(mut point)) = store.get(reserving_id).await else {
        return;
    };
    let Some(reserved) = point
        .reserved_permanent
        .as_mut()
    else {
        return;
    };
    if reserved.consumed {
        return;
    }
    reserved.consumed = true;
    if let Err(e) = store
        .update_if_exists(&point)
        .await
    {
        tracing::warn!(connection_point_id = reserving_id, %e, "Could not mark the reservation consumed");
    }
}

/// When an accepted invitation stops being usable: its `expires_time`, else
/// [`DEFAULT_INVITATION_LIFETIME`] from `now`. The invitation comes from the inviter,
/// so its `expires_time` is capped at the same lifetime: an acceptance never keeps
/// its keys, secret and listener for longer.
pub fn invitation_expiry(
    expires_time: Option<u64>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    let longest = now + DEFAULT_INVITATION_LIFETIME;
    expires_time
        .and_then(|secs| i64::try_from(secs).ok())
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
        .map_or(longest, |expires_at| expires_at.min(longest))
}

/// The name the dashboard shows for a mediator: its stored record's, else its DID.
pub async fn mediator_name<M: crate::mediators::MediatorStore>(
    mediator_store: &M,
    mediator_did: &str,
) -> String {
    mediator_store
        .list_all()
        .await
        .ok()
        .and_then(|mediators| {
            mediators
                .into_iter()
                .find(|mediator| mediator.did == mediator_did)
                .map(|mediator| mediator.name)
        })
        .unwrap_or_else(|| mediator_did.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateways::connection_points::test_mediator::UNRESOLVABLE_SENDER_BODY;

    fn status_error(status: u16) -> ATMError {
        ATMError::HttpStatus(Box::new(affinidi_messaging_sdk::errors::HttpStatusError::new("account get", status)))
    }

    fn awaited() -> AwaitedDid {
        AwaitedDid {
            role: DidRole::Permanent,
            did: "did:peer:2.permanent".to_string(),
            mediator_did: "did:web:mediator.example".to_string(),
            mediator_name: String::new(),
        }
    }

    /// Drives the real SDK against a mediator that refuses every authentication with `403`,
    /// as a live explicit_allow mediator does for a DID it has not admitted. The refusal must
    /// come back as such, not as the live stream's 10-second timeout.
    #[tokio::test]
    async fn a_mediator_that_refuses_the_authentication_refuses_admission() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let refusing = axum::Router::new().fallback(|| async { StatusCode::FORBIDDEN });
        let server = tokio::spawn(async move {
            axum::serve(listener, refusing)
                .await
                .unwrap();
        });

        let mediator_did = format!("did:web:refusing-mediator-{}.test", uuid::Uuid::new_v4());
        let mediator_document = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": mediator_did,
            "verificationMethod": [],
            "service": [{
                "id": format!("{mediator_did}#auth"),
                "type": "Authentication",
                "serviceEndpoint": format!("http://{address}/authenticate"),
            }],
        });
        let awaited = AwaitedDid {
            mediator_did: mediator_did.clone(),
            ..awaited()
        };

        let started = std::time::Instant::now();
        let result = admission(&awaited, Vec::new(), Some(mediator_document)).await;
        server.abort();

        assert!(matches!(result, Ok(Admission::Refused)), "{:?}", result.err());
        assert!(started.elapsed() < std::time::Duration::from_secs(9), "took {:?}", started.elapsed());
    }

    #[test]
    fn a_403_or_an_acl_denial_is_a_refusal() {
        assert!(matches!(classify(Err(status_error(403))), Ok(Admission::Refused)));
        assert!(matches!(classify(Err(ATMError::ACLDenied("blocked".into()))), Ok(Admission::Refused)));
        assert!(matches!(classify(Ok(())), Ok(Admission::Admitted)));
    }

    #[test]
    fn other_failures_are_not_a_refusal() {
        for status in [401, 404, 500, 503] {
            assert!(classify(Err(status_error(status))).is_err(), "{status}");
        }
    }

    /// What a live explicit_allow mediator returns for a DID it does not admit: a `403`
    /// on `/authenticate/challenge`, as the last error of the authentication retries.
    #[test]
    fn a_live_explicit_allow_refusal_is_a_refusal() {
        use affinidi_did_authentication::errors::DIDAuthError;

        let refused = ATMError::from(DIDAuthError::RetriesExhausted {
            attempts: 3,
            last: Box::new(DIDAuthError::HttpStatus(Box::new(affinidi_messaging_sdk::errors::HttpStatusError::new(
                "authentication request",
                403,
            )))),
        });

        assert!(matches!(classify(Err(refused)), Ok(Admission::Refused)));
    }

    #[test]
    fn a_mediator_that_cannot_resolve_the_sender_is_not_a_refusal() {
        let unresolvable = ATMError::HttpStatus(Box::new(affinidi_messaging_sdk::errors::HttpStatusError::from_parts(
            "authentication request",
            403,
            None,
            None,
            UNRESOLVABLE_SENDER_BODY,
        )));
        assert!(matches!(classify(Err(unresolvable)), Ok(Admission::Unresolvable)));

        let retried = ATMError::from(affinidi_did_authentication::errors::DIDAuthError::RetriesExhausted {
            attempts: 3,
            last: Box::new(affinidi_did_authentication::errors::DIDAuthError::HttpStatus(Box::new(
                affinidi_messaging_sdk::errors::HttpStatusError::from_parts(
                    "authentication request",
                    403,
                    None,
                    None,
                    UNRESOLVABLE_SENDER_BODY,
                ),
            ))),
        });
        assert!(matches!(classify(Err(retried)), Ok(Admission::Unresolvable)));
    }

    fn body_error(
        status: u16,
        body: &str,
    ) -> ATMError {
        ATMError::HttpStatus(Box::new(affinidi_messaging_sdk::errors::HttpStatusError::from_parts(
            "authentication request",
            status,
            None,
            None,
            body,
        )))
    }

    #[test]
    fn a_403_whose_json_carries_the_unpack_code_is_unresolvable() {
        let body = serde_json::json!({
            "httpCode": 403,
            "errorCodeStr": "e.p.message.unpack",
            "message": "authcrypt requires the public key of sender did:web:localhost%3A8451:connection-points:cp#key-2",
        })
        .to_string();

        assert!(matches!(classify(Err(body_error(403, &body))), Ok(Admission::Unresolvable)));
    }

    #[test]
    fn a_5xx_carrying_the_unpack_text_is_could_not_check() {
        for status in [500, 502, 503] {
            assert!(classify(Err(body_error(status, UNRESOLVABLE_SENDER_BODY))).is_err(), "{status}");
            assert!(
                classify(Err(body_error(status, "e.p.message.unpack: requires the public key of sender did:peer:2")))
                    .is_err(),
                "{status}"
            );
        }
    }

    /// A JSON answer whose error code is not the unpack failure is a refusal, even when
    /// its message quotes the unpack text.
    #[test]
    fn a_403_json_with_another_code_quoting_the_unpack_text_stays_a_refusal() {
        let body = serde_json::json!({
            "errorCodeStr": "e.p.authentication.denied",
            "message": "e.p.message.unpack: requires the public key of sender did:peer:2",
        })
        .to_string();

        assert!(matches!(classify(Err(body_error(403, &body))), Ok(Admission::Refused)));
    }

    /// A problem report with another code is a refusal, even when its text names the
    /// sender key.
    #[test]
    fn a_problem_report_with_another_code_stays_a_refusal() {
        let report = serde_json::json!({
            "code": "e.p.authorization.access_list.denied",
            "comment": "requires the public key of sender did:peer:2 (e.p.message.unpack)",
        })
        .to_string();
        let body = serde_json::json!({
            "httpCode": 403,
            "errorCodeStr": "DIDCommProblemReport",
            "message": report,
        })
        .to_string();

        assert!(matches!(classify(Err(body_error(403, &body))), Ok(Admission::Refused)));
    }

    #[test]
    fn the_problem_code_is_read_from_a_problem_report() {
        let body: serde_json::Value = serde_json::from_str(UNRESOLVABLE_SENDER_BODY).unwrap();
        assert_eq!(problem_code(&body).as_deref(), Some("e.p.message.unpack"));

        let flat = serde_json::json!({"errorCodeStr": "e.p.authentication.denied"});
        assert_eq!(problem_code(&flat).as_deref(), Some("e.p.authentication.denied"));

        let broken = serde_json::json!({"errorCodeStr": "DIDCommProblemReport", "message": "not json"});
        assert_eq!(problem_code(&broken), None);
    }

    #[test]
    fn a_403_that_is_not_json_is_read_as_text() {
        let body = "e.p.message.unpack: Couldn't decrypt message: requires the public key of sender did:peer:2";

        assert!(matches!(classify(Err(body_error(403, body))), Ok(Admission::Unresolvable)));
    }

    #[test]
    fn another_403_body_stays_a_refusal() {
        let refused = ATMError::HttpStatus(Box::new(affinidi_messaging_sdk::errors::HttpStatusError::from_parts(
            "authentication request",
            403,
            None,
            None,
            r#"{"errorCodeStr":"e.p.authentication.denied","message":"DID is not allowed"}"#,
        )));
        assert!(matches!(classify(Err(refused)), Ok(Admission::Refused)));
    }

    #[test]
    fn the_unresolvable_sender_is_read_from_the_mediator_answer() {
        assert!(names_unresolvable_sender(UNRESOLVABLE_SENDER_BODY));
        assert!(!names_unresolvable_sender("e.p.message.unpack: Couldn't decrypt message: invalid tag"));
        assert!(!names_unresolvable_sender("requires the public key of sender did:peer:2"));
    }

    #[test]
    fn the_unresolvable_message_on_a_local_did_domain_advises_did_peer() {
        assert_eq!(
            unresolvable_message("did:web:localhost%3A8451:connection-points:cp", "localhost:8451"),
            "The mediator can't resolve did:web:localhost%3A8451:connection-points:cp: it can't fetch this DID's \
             document. A did:web or did:webvh on localhost or a local-network address can't be reached by a hosted \
             mediator; use did:peer."
        );
    }

    #[test]
    fn the_unresolvable_message_for_a_did_webvh_on_a_private_did_domain_advises_did_peer() {
        assert!(
            unresolvable_message("did:webvh:QmScid:192.168.1.2%3A9000:connection-points:cp", "192.168.1.2:9000")
                .ends_with("use did:peer.")
        );
    }

    #[test]
    fn the_unresolvable_message_for_a_did_peer_on_a_local_did_domain_stays_neutral() {
        let message = unresolvable_message("did:peer:2.Vz6Mk", "localhost:8451");
        assert_eq!(
            message,
            "The mediator can't resolve did:peer:2.Vz6Mk: it can't fetch this DID's document. Check that the DID's \
             host is reachable from the mediator."
        );
        assert!(!message.contains("use did:peer"));
    }

    #[test]
    fn the_unresolvable_message_on_a_public_did_domain_stays_neutral() {
        let message = unresolvable_message("did:web:gateway.example.com:connection-points:cp", "gateway.example.com");
        assert_eq!(
            message,
            "The mediator can't resolve did:web:gateway.example.com:connection-points:cp: it can't fetch this DID's \
             document. Check that the DID's host is reachable from the mediator."
        );
        assert!(!message.contains("did:peer"));
    }

    #[test]
    fn a_socket_timeout_is_could_not_check_not_a_refusal() {
        for reason in ["WebSocket is not active", "WebSocket isActive? command timed out"] {
            assert!(classify(Err(ATMError::TransportError(reason.to_string()))).is_err(), "{reason}");
        }
    }

    #[tokio::test]
    async fn a_refusal_answers_409_naming_the_refused_did() {
        let response = ContinueError::Refused(awaited()).into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "mediator_access_refused");
        assert_eq!(body["role"], "permanent");
        assert_eq!(body["did"], "did:peer:2.permanent");
        assert_eq!(body["mediator_did"], "did:web:mediator.example");
    }

    #[tokio::test]
    async fn a_mediator_that_refuses_the_did_keeps_the_pause() {
        let mediator = "did:web:refusing.mediator-access.example";
        crate::gateways::connection_points::test_mediator::install(mediator, Err("unused".to_string()));
        let mut refused = awaited();
        refused.mediator_did = mediator.to_string();
        refused.did = format!("did:peer:2.{}", uuid::Uuid::new_v4());
        crate::gateways::connection_points::test_mediator::refuse(&refused.did);

        let outcome = require_admitted(&refused, Vec::new(), None, "test.local").await;
        assert!(matches!(outcome, Err(ContinueError::Refused(ref did)) if *did == refused));

        crate::gateways::connection_points::test_mediator::admit(&refused.did);
        assert!(
            require_admitted(&refused, Vec::new(), None, "test.local")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn require_admitted_answers_502_when_the_mediator_cannot_resolve_the_did() {
        let mediator = "did:web:unresolving.mediator-access.example";
        crate::gateways::connection_points::test_mediator::install(mediator, Err("unused".to_string()));
        let mut unresolvable = awaited();
        unresolvable.mediator_did = mediator.to_string();
        unresolvable.did = format!("did:web:localhost%3A8451:connection-points:{}", uuid::Uuid::new_v4());
        crate::gateways::connection_points::test_mediator::unresolvable(&unresolvable.did);

        let outcome = require_admitted(&unresolvable, Vec::new(), None, "localhost:8451").await;

        match outcome {
            Err(ContinueError::Failed(status, message)) => {
                assert_eq!(status, StatusCode::BAD_GATEWAY);
                assert!(message.starts_with(&format!("The mediator can't resolve {}", unresolvable.did)), "{message}");
                assert!(message.ends_with("use did:peer."), "{message}");
            }
            other => panic!("Expected a 502, got {other:?}"),
        }
    }

    #[test]
    fn an_invitation_expires_at_its_expires_time() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        assert_eq!(invitation_expiry(Some(1_800_086_400), now), DateTime::from_timestamp(1_800_086_400, 0).unwrap());
    }

    #[tokio::test]
    async fn a_continue_lock_leaves_no_entry_behind_once_released() {
        let key = "lock-entry-test";
        {
            let _first = lock(key).await;
            assert!(CONTINUE_LOCKS.contains_key(key));
        }
        assert!(!CONTINUE_LOCKS.contains_key(key), "the entry is removed with its last guard");
    }

    #[test]
    fn an_invitation_that_expires_later_than_seven_days_is_capped_at_seven_days() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        assert_eq!(invitation_expiry(Some(4_000_000_000), now), now + chrono::Duration::days(7));
    }

    #[test]
    fn an_invitation_without_expiry_lasts_seven_days() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        assert_eq!(invitation_expiry(None, now), now + chrono::Duration::days(7));
    }
}
