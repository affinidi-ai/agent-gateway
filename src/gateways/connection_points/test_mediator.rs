//! Test-only stand-in for the mediator-facing steps of a Connection Point: a
//! mediator DID with an installed outcome gets that OOB invitation result, and
//! its listener connects without a live mediator socket. An installed mediator
//! can first refuse the DID a set number of times, which the first-call retry
//! has to ride out. An installed mediator admits every DID except those marked
//! refused or unresolvable, which the mediator access check of a paused pairing
//! reads.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

use super::first_call_retry::FirstCallRetry;

pub(crate) type OobOutcome = Result<(String, String, Value), String>;

#[derive(Clone)]
struct Installed {
    outcome: OobOutcome,
    refusals_left: Arc<AtomicU32>,
    calls: Arc<AtomicU32>,
    retry: FirstCallRetry,
}

fn outcomes() -> &'static dashmap::DashMap<String, Installed> {
    static OUTCOMES: std::sync::OnceLock<dashmap::DashMap<String, Installed>> = std::sync::OnceLock::new();
    OUTCOMES.get_or_init(dashmap::DashMap::new)
}

pub(crate) fn install(
    mediator_did: &str,
    outcome: OobOutcome,
) {
    install_refusing(mediator_did, outcome, 0, FirstCallRetry::default());
}

pub(crate) fn install_refusing(
    mediator_did: &str,
    outcome: OobOutcome,
    refusals: u32,
    retry: FirstCallRetry,
) {
    outcomes().insert(
        mediator_did.to_string(),
        Installed {
            outcome,
            refusals_left: Arc::new(AtomicU32::new(refusals)),
            calls: Arc::new(AtomicU32::new(0)),
            retry,
        },
    );
}

pub(crate) fn first_calls(mediator_did: &str) -> u32 {
    outcomes()
        .get(mediator_did)
        .map_or(0, |installed| {
            installed
                .calls
                .load(Ordering::SeqCst)
        })
}

pub(super) async fn oob_invitation(
    mediator_did: &str,
    retried: bool,
) -> Option<OobOutcome> {
    let installed = outcomes()
        .get(mediator_did)
        .map(|installed| installed.clone())?;
    let retry = if retried {
        installed.retry
    } else {
        FirstCallRetry::never()
    };
    let admitted = retry
        .run(
            || {
                installed
                    .calls
                    .fetch_add(1, Ordering::SeqCst);
                let refused = installed
                    .refusals_left
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1))
                    .is_ok();
                async move {
                    if refused {
                        Err("refused")
                    } else {
                        Ok(())
                    }
                }
            },
            |_| true,
            || "timed out",
        )
        .await;
    Some(match admitted {
        Ok(()) => installed.outcome,
        Err(reason) => Err(format!("Failed to add profile to ATM: {reason}")),
    })
}

pub(super) fn connects_offline(mediator_did: &str) -> bool {
    outcomes().contains_key(mediator_did)
}

fn refused_dids() -> &'static dashmap::DashSet<String> {
    static REFUSED: std::sync::OnceLock<dashmap::DashSet<String>> = std::sync::OnceLock::new();
    REFUSED.get_or_init(dashmap::DashSet::new)
}

pub(crate) fn refuse(did: &str) {
    refused_dids().insert(did.to_string());
}

pub(crate) fn admit(did: &str) {
    refused_dids().remove(did);
    unresolvable_dids().remove(did);
}

fn unresolvable_dids() -> &'static dashmap::DashSet<String> {
    static UNRESOLVABLE: std::sync::OnceLock<dashmap::DashSet<String>> = std::sync::OnceLock::new();
    UNRESOLVABLE.get_or_init(dashmap::DashSet::new)
}

/// Makes an installed mediator answer `did`'s authentication as a hosted mediator does
/// when it can't fetch the DID's document: a `403` with its unpack failure.
pub(crate) fn unresolvable(did: &str) {
    unresolvable_dids().insert(did.to_string());
}

/// What a hosted mediator answers when it can't fetch the document of a did:webvh on
/// localhost: a `403` carrying a DIDComm problem report, as JSON text in `message`, whose
/// code says it can't unpack the message. The shape is a real mediator's answer.
pub(crate) const UNRESOLVABLE_SENDER_BODY: &str = r#"{"sessionId":"","httpCode":403,"errorCode":32,"errorCodeStr":"DIDCommProblemReport","message":"{\"code\":\"e.p.message.unpack\",\"comment\":\"Failed to unpack message. Reason: {1}\",\"args\":[\"Couldn't decrypt message: authcrypt sender key binding failed: authcrypt requires the public key of sender did:webvh:QmScid:localhost%3A8451:connection-points:cp#key-2\"]}"}"#;

/// How an installed mediator answers `did`'s authentication; `None` for any other
/// mediator. A refused DID gets a plain `403`, an unresolvable one a `403` carrying
/// [`UNRESOLVABLE_SENDER_BODY`].
pub(crate) fn authentication(
    mediator_did: &str,
    did: &str,
) -> Option<Result<(), affinidi_messaging_sdk::errors::ATMError>> {
    use affinidi_messaging_sdk::errors::{ATMError, HttpStatusError};

    if !outcomes().contains_key(mediator_did) {
        return None;
    }
    let body = if unresolvable_dids().contains(did) {
        UNRESOLVABLE_SENDER_BODY
    } else if refused_dids().contains(did) {
        ""
    } else {
        return Some(Ok(()));
    };
    Some(Err(ATMError::HttpStatus(Box::new(HttpStatusError::from_parts(
        "authentication request",
        403,
        None,
        None,
        body,
    )))))
}
