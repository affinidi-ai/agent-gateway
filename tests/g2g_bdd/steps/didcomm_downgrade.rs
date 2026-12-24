//! DIDComm downgrade detection between gateways on ML-KEM key agreement.

use std::time::Duration;

use cucumber::{given, then, when};
use serde_json::Value;

use crate::bdd_support::admin_client::PeerEnvelopeRecord;
use crate::harness::classical_peer::PeerBehaviour;
use crate::world::G2gWorld;

const ML_KEM_1024: &str = "mlkem1024";
const NOTIFICATION_TITLE: &str = "DIDComm downgrade from a peer";
const NOTIFICATION_TIMEOUT: Duration = Duration::from_secs(10);

#[given(expr = "a fabric with {int} gateways on ML-KEM-1024 key agreement")]
async fn fabric_on_ml_kem(
    world: &mut G2gWorld,
    count: usize,
) {
    for index in 1..=count {
        world
            .topology
            .plan_mut(index)
            .didcomm
            .get_or_insert_with(Default::default)
            .key_agreement_algorithm = Some(ML_KEM_1024);
    }
}

#[given(expr = "a fabric with {int} gateways where only gateway {int} is on ML-KEM-1024 key agreement")]
async fn fabric_where_only_one_gateway_is_on_ml_kem(
    world: &mut G2gWorld,
    count: usize,
    gw_index: usize,
) {
    world.topology.gateway_count = world
        .topology
        .gateway_count
        .max(count);
    world
        .topology
        .plan_mut(gw_index)
        .didcomm
        .get_or_insert_with(Default::default)
        .key_agreement_algorithm = Some(ML_KEM_1024);
}

#[given(expr = "gateway {int} refuses DIDComm downgrades")]
async fn gateway_refuses_downgrades(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .plan_mut(gw_index)
        .didcomm
        .get_or_insert_with(Default::default)
        .refuse_downgrade = true;
}

#[given(expr = "gateway {int} has pinged gateway {int} with a post-quantum envelope")]
async fn gateway_has_pinged_with_a_post_quantum_envelope(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    ping_until_answered(world, from_gw, to_gw).await;
    let last_envelope = envelope_from(world, to_gw, from_gw)
        .await
        .map(|envelope| envelope.last_envelope);
    if last_envelope.as_deref() != Some("post_quantum") {
        precondition_not_reached(format!(
            "gateway {to_gw} should have received a post-quantum envelope from gateway {from_gw}, but its record is {last_envelope:?}"
        ));
    }
}

#[given(expr = "gateway {int} has pinged gateway {int}")]
async fn gateway_has_pinged(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    ping_until_answered(world, from_gw, to_gw).await;
}

#[given(expr = "gateway {int} has pinged gateway {int} and holds a post-quantum record of it")]
async fn gateway_holds_a_post_quantum_record(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    ping_until_answered(world, from_gw, to_gw).await;
    let last_envelope = envelope_from(world, from_gw, to_gw)
        .await
        .map(|envelope| envelope.last_envelope);
    if last_envelope.as_deref() != Some("post_quantum") {
        precondition_not_reached(format!(
            "gateway {from_gw} should hold a post-quantum record of gateway {to_gw}, but its record is {last_envelope:?}"
        ));
    }
}

#[given(expr = "gateway {int} replies to gateway {int} with classical envelopes")]
#[given(expr = "gateway {int} replies to gateway {int} without its ML-DSA-87 signature")]
async fn gateway_replies_classically(
    world: &mut G2gWorld,
    gw_index: usize,
    toward: usize,
) {
    world.start().await;
    world
        .harness_mut()
        .replace_with_classical_peer(gw_index, toward, PeerBehaviour::PongsClassically)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
}

#[when(expr = "gateway {int} pings gateway {int} with a classical envelope")]
#[when(expr = "gateway {int} pings gateway {int} without its ML-DSA-87 signature")]
async fn gateway_pings_classically(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    world.start().await;
    world
        .harness_mut()
        .replace_with_classical_peer(from_gw, to_gw, PeerBehaviour::Silent)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    let answered = world
        .harness()
        .classical_peer_pings(from_gw, to_gw)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    world
        .ping_results
        .insert((from_gw, to_gw), answered);
}

#[when(expr = "gateway {int} pings gateway {int} once")]
async fn gateway_pings_once(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    world.start().await;
    let answered = world
        .harness()
        .ping_once(from_gw, to_gw)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    if let Some(failure) = world
        .harness()
        .classical_peer_failure()
    {
        panic!("{failure}");
    }
    world
        .ping_results
        .insert((from_gw, to_gw), answered);
}

#[then(expr = "the ping from gateway {int} to gateway {int} times out")]
async fn ping_times_out(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    let answered = world
        .ping_results
        .get(&(from_gw, to_gw))
        .copied()
        .unwrap_or_else(|| panic!("no ping recorded from gateway {from_gw} to gateway {to_gw}"));
    assert!(!answered, "ping from gateway {from_gw} to gateway {to_gw} was answered");
}

#[then(
    expr = "the administrator of gateway {int} has a DIDComm downgrade notification naming gateway {int} saying the message was accepted"
)]
async fn administrator_has_an_accepted_downgrade_notification(
    world: &mut G2gWorld,
    receiver_gw: usize,
    peer_gw: usize,
) {
    await_downgrade_notification(world, receiver_gw, peer_gw, false).await;
}

#[then(
    expr = "the administrator of gateway {int} has a DIDComm downgrade notification naming gateway {int} saying the message was refused"
)]
async fn administrator_has_a_refused_downgrade_notification(
    world: &mut G2gWorld,
    receiver_gw: usize,
    peer_gw: usize,
) {
    await_downgrade_notification(world, receiver_gw, peer_gw, true).await;
}

async fn await_downgrade_notification(
    world: &G2gWorld,
    receiver_gw: usize,
    peer_gw: usize,
    refused: bool,
) {
    let peer_did = peer_did(world, receiver_gw, peer_gw);
    let deadline = tokio::time::Instant::now() + NOTIFICATION_TIMEOUT;
    loop {
        let notifications = downgrade_notifications(world, receiver_gw).await;
        if notifications
            .iter()
            .any(|notification| {
                notification["metadata"]["peer_did"] == peer_did.as_str()
                    && notification["metadata"]["refused"] == refused
            })
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "gateway {receiver_gw}'s administrator has no downgrade notification naming {peer_did} with refused={refused}: {notifications:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[then(expr = "the administrator of gateway {int} has no DIDComm downgrade notification")]
async fn no_administrator_has_a_downgrade_notification(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    let notifications = downgrade_notifications(world, gw_index).await;
    assert!(notifications.is_empty(), "gateway {gw_index}'s administrator was alerted: {notifications:?}");
}

#[then(regex = r"^gateway (\d+) shows (\d+) DIDComm downgrades? from gateway (\d+)$")]
async fn gateway_shows_downgrades(
    world: &mut G2gWorld,
    receiver_gw: usize,
    downgrades: u64,
    peer_gw: usize,
) {
    let envelope = envelope_from(world, receiver_gw, peer_gw)
        .await
        .unwrap_or_else(|| panic!("gateway {receiver_gw} shows no DIDComm envelope from gateway {peer_gw}"));
    assert_eq!(envelope.downgrades, downgrades, "downgrades gateway {receiver_gw} counts from gateway {peer_gw}");
    assert_eq!(envelope.last_envelope, "classical", "last envelope from gateway {peer_gw}");
}

#[then(expr = "gateway {int} holds did:webvh Connection Points with ML-KEM-1024 keys toward gateway {int}")]
async fn gateway_holds_ml_kem_webvh_connection_points(
    world: &mut G2gWorld,
    gw_index: usize,
    toward: usize,
) {
    let did = peer_did(world, gw_index, toward);
    assert!(did.starts_with("did:webvh:"), "gateway {toward}'s Connection Point DID {did} is not did:webvh");
    let remote_id = world
        .harness()
        .remote_id(gw_index, toward)
        .unwrap_or_else(|| panic!("gateway {gw_index} has no record of gateway {toward}"))
        .to_string();
    let record = world
        .harness()
        .gw(gw_index)
        .admin
        .get_gateway(&remote_id)
        .await
        .unwrap_or_else(|error| panic!("read gateway {gw_index}'s record of gateway {toward}: {error:#}"));
    assert_eq!(
        record
            .didcomm_key_agreement
            .as_deref(),
        Some("post_quantum"),
        "gateway {gw_index}'s Connection Points toward gateway {toward} should publish ML-KEM-1024"
    );
}

#[then(expr = "gateway {int} shows no DIDComm envelope from gateway {int}")]
async fn gateway_shows_no_envelope(
    world: &mut G2gWorld,
    receiver_gw: usize,
    peer_gw: usize,
) {
    let envelope = envelope_from(world, receiver_gw, peer_gw).await;
    assert!(envelope.is_none(), "gateway {receiver_gw} shows an envelope from gateway {peer_gw}: {envelope:?}");
}

async fn ping_until_answered(
    world: &mut G2gWorld,
    from_gw: usize,
    to_gw: usize,
) {
    world.start().await;
    let answered = world
        .harness()
        .ping(from_gw, to_gw)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    if !answered {
        precondition_not_reached(format!("ping from gateway {from_gw} to gateway {to_gw} was not answered"));
    }
    world
        .ping_results
        .insert((from_gw, to_gw), answered);
}

/// A Given whose setup did not hold: not a failure of the behaviour under test.
fn precondition_not_reached(message: String) -> ! {
    panic!("precondition not reached: {message}")
}

/// The DID gateway `receiver_gw` holds for `peer_gw`, which is the sender of the peer's messages.
fn peer_did(
    world: &G2gWorld,
    receiver_gw: usize,
    peer_gw: usize,
) -> String {
    world
        .harness()
        .remote_peer_did(receiver_gw, peer_gw)
        .unwrap_or_else(|| panic!("gateway {receiver_gw} holds no DID for gateway {peer_gw}"))
        .to_string()
}

/// What gateway `receiver_gw` shows of the envelopes of its peer gateway `peer_gw`.
async fn envelope_from(
    world: &G2gWorld,
    receiver_gw: usize,
    peer_gw: usize,
) -> Option<PeerEnvelopeRecord> {
    let remote_id = world
        .harness()
        .remote_id(receiver_gw, peer_gw)
        .unwrap_or_else(|| panic!("gateway {receiver_gw} has no record of gateway {peer_gw}"))
        .to_string();
    world
        .harness()
        .gw(receiver_gw)
        .admin
        .get_gateway(&remote_id)
        .await
        .unwrap_or_else(|error| panic!("read gateway {receiver_gw}'s record of gateway {peer_gw}: {error:#}"))
        .peer_envelope
}

async fn downgrade_notifications(
    world: &G2gWorld,
    gw_index: usize,
) -> Vec<Value> {
    world
        .harness()
        .gw(gw_index)
        .admin
        .notifications()
        .await
        .unwrap_or_else(|error| panic!("read gateway {gw_index}'s notifications: {error:#}"))
        .into_iter()
        .filter(|notification| notification["title"] == NOTIFICATION_TITLE)
        .collect()
}
