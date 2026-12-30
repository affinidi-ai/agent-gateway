//! A trust registry reached through its connection point, kept or failed by
//! what the registry and the mediator between them report.

use std::time::{Duration, Instant};

use cucumber::{given, then, when};

use crate::bdd_support::trust_registry_stub::TrustRegistryStub;
use crate::world::G2gWorld;

const SETTLE: Duration = Duration::from_secs(60);
const HOLD: Duration = Duration::from_secs(5);
/// Long enough for a background retry: the reconnect policy's first backoff
/// is 30 seconds, and one attempt may fall due while the mediator is still down.
const RECOVERY: Duration = Duration::from_secs(180);

#[given(expr = "the mediator holds at most {int} messages from one sender for one recipient")]
async fn the_mediator_holds_at_most(
    world: &mut G2gWorld,
    limit: u32,
) {
    world.mediator_queued_messages_per_peer = Some(limit);
}

#[given(expr = "gateway {int} is connected to a trust registry through its connection point")]
async fn gateway_is_connected_to_a_trust_registry(
    world: &mut G2gWorld,
    gw: usize,
) {
    world
        .topology
        .plan_mut(gw)
        .local_oob = true;
    world.start().await;
    if let Some(limit) = world.mediator_queued_messages_per_peer {
        managed_mediator(world)
            .limit_queued_messages_per_peer(limit)
            .await
            .expect("the scenario mediator restarts with the lower limit");
    }
    let stub = TrustRegistryStub::start(world.harness().mediator())
        .await
        .expect("the trust registry stand-in starts on the scenario mediator");
    let registry = world
        .harness()
        .gw(gw)
        .admin
        .create_trust_registry("stand-in registry", "reached through its connection point", stub.oob_url())
        .await
        .expect("the gateway adds the trust registry");
    let id = registry.id;
    world.trust_registry_stub = Some(stub);
    world.trust_registry_id = Some(id);
    await_status(world, gw, "connected").await;
}

#[when(expr = "the trust registry reports {string} to the gateway")]
async fn the_trust_registry_reports(
    world: &mut G2gWorld,
    code: String,
) {
    world
        .trust_registry_stub
        .as_ref()
        .expect("a trust registry stand-in is connected")
        .report(&code)
        .await
        .expect("the report is sent through the mediator");
}

/// The stand-in answers after any report it sent, over the same mediator
/// queue, and the gateway reads its messages in order: an answer shows that
/// an earlier report reached the gateway and was handled.
#[then(expr = "gateway {int} still gets answers from the trust registry")]
async fn gateway_still_gets_answers(
    world: &mut G2gWorld,
    gw: usize,
) {
    let stub = world
        .trust_registry_stub
        .as_ref()
        .expect("a trust registry stand-in is connected");
    let answered = stub.answered();
    world
        .harness()
        .gw(gw)
        .admin
        .list_trust_registry_records(registry_id(world))
        .await
        .expect("the gateway lists the trust registry's records");
    tokio::time::timeout(SETTLE, async {
        while stub.answered() <= answered {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the trust registry answered the listing");
}

#[then(expr = "gateway {int} shows the trust registry as {string}")]
async fn gateway_shows_the_trust_registry_as(
    world: &mut G2gWorld,
    gw: usize,
    status: String,
) {
    await_status(world, gw, &status).await;
}

/// A limit the registry sends itself is the registry's, not the mediator's.
#[then(expr = "gateway {int} does not count the mediator limiting the trust registry as {string}")]
async fn gateway_does_not_count_the_mediator_limit(
    world: &mut G2gWorld,
    gw: usize,
    reason: String,
) {
    assert_eq!(
        mediator_limits_counted(world, gw, &reason).await,
        0.0,
        "a limit the trust registry sent was counted as the mediator's"
    );
}

async fn mediator_limits_counted(
    world: &G2gWorld,
    gw: usize,
    reason: &str,
) -> f64 {
    let id = registry_id(world);
    world
        .harness()
        .gw(gw)
        .admin
        .prometheus_metrics()
        .await
        .expect("the gateway's metrics are scraped")
        .lines()
        .filter(|line| line.starts_with("agent_gateway_trust_registry_mediator_limited_total{"))
        .filter(|line| line.contains(&format!("trust_registry_id=\"{id}\"")))
        .filter(|line| line.contains(&format!("reason=\"{reason}\"")))
        .filter_map(|line| {
            line.rsplit(' ')
                .next()?
                .parse::<f64>()
                .ok()
        })
        .sum::<f64>()
}

/// What changes the status reaches the gateway at no set time, so the
/// registry must stay in it for a while rather than merely be in it once.
#[then(regex = r"^gateway (\d+) keeps the trust registry (connected|failed)$")]
async fn gateway_keeps_the_trust_registry(
    world: &mut G2gWorld,
    gw: usize,
    status: String,
) {
    let until = Instant::now() + HOLD;
    while Instant::now() < until {
        assert_eq!(status_of(world, gw).await, status, "the trust registry did not stay {status}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// The gateway holds the registry as Failed, as a mediator outage (a
/// temporary reason) or a rejection left it. It is stopped to write that, so a
/// restart is what brings it back.
#[given(regex = r"^gateway (\d+) stored the trust registry as failed (for a temporary reason|by a rejection)$")]
async fn gateway_stored_the_trust_registry_as_failed(
    world: &mut G2gWorld,
    gw: usize,
    why: String,
) {
    let id = registry_id(world).to_string();
    let failure_kind = if why == "by a rejection" {
        "rejected"
    } else {
        "temporary"
    };
    world
        .harness_mut()
        .stop_gateway_and_edit_storage(gw, |base_dir| {
            use anyhow::Context as _;
            let path = base_dir
                .join("_storage/trust_registries")
                .join(format!("{id}.json"));
            let mut record: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?,
            )?;
            record["connection_status"] = serde_json::json!("failed");
            record["failure_kind"] = serde_json::json!(failure_kind);
            std::fs::write(&path, serde_json::to_string_pretty(&record)?)?;
            Ok(())
        })
        .unwrap_or_else(|error| panic!("{error:#}"));
}

#[when("the mediator stops")]
async fn the_mediator_stops(world: &mut G2gWorld) {
    managed_mediator(world)
        .stop()
        .await
        .expect("the scenario mediator stops");
}

#[when("the mediator starts again")]
async fn the_mediator_starts_again(world: &mut G2gWorld) {
    managed_mediator(world)
        .start_again()
        .await
        .expect("the scenario mediator starts again");
}

#[given("the trust registry has stopped collecting its messages")]
async fn the_trust_registry_stops_collecting(world: &mut G2gWorld) {
    world
        .trust_registry_stub
        .as_ref()
        .expect("a trust registry stand-in is connected")
        .stop_collecting()
        .await;
}

/// The queries go out together, so they queue at the mediator side by side
/// rather than each waiting out its own timeout first.
#[when(expr = "gateway {int} sends the trust registry {int} queries at once")]
async fn gateway_sends_queries_at_once(
    world: &mut G2gWorld,
    gw: usize,
    count: usize,
) {
    let admin = &world.harness().gw(gw).admin;
    let id = registry_id(world);
    futures::future::join_all((0..count).map(|_| admin.list_trust_registry_records(id))).await;
}

/// A dead connection is found by a query: the gateway keeps querying, as
/// trust checks do, until the registry shows Failed.
#[given(expr = "the mediator is down and gateway {int} has marked the trust registry failed")]
async fn the_mediator_is_down_and_the_trust_registry_failed(
    world: &mut G2gWorld,
    gw: usize,
) {
    the_mediator_stops(world).await;
    gateway_marks_the_trust_registry_failed(world, gw).await;
}

#[then(expr = "gateway {int} marks the trust registry failed while the mediator is down")]
async fn gateway_marks_the_trust_registry_failed(
    world: &mut G2gWorld,
    gw: usize,
) {
    let deadline = Instant::now() + RECOVERY;
    loop {
        let _ = world
            .harness()
            .gw(gw)
            .admin
            .list_trust_registry_records(registry_id(world))
            .await;
        let status = status_of(world, gw).await;
        if status == "failed" {
            return;
        }
        assert!(Instant::now() < deadline, "the trust registry stayed {status} while the mediator was down");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[then(expr = "gateway {int} connects the trust registry again by itself")]
async fn gateway_connects_the_trust_registry_again(
    world: &mut G2gWorld,
    gw: usize,
) {
    let deadline = Instant::now() + RECOVERY;
    loop {
        let status = status_of(world, gw).await;
        if status == "connected" {
            return;
        }
        assert!(Instant::now() < deadline, "the trust registry stayed {status}, with no reconnect");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A limit the mediator sends is counted as the mediator's.
#[then(expr = "gateway {int} counts the mediator limiting the trust registry as {string}")]
async fn gateway_counts_the_mediator_limit(
    world: &mut G2gWorld,
    gw: usize,
    reason: String,
) {
    let deadline = Instant::now() + SETTLE;
    while mediator_limits_counted(world, gw, &reason).await == 0.0 {
        assert!(Instant::now() < deadline, "the mediator's limit was never counted as {reason}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn managed_mediator(world: &G2gWorld) -> &crate::bdd_support::mediator::ScenarioDockerMediator {
    world
        .harness()
        .managed_mediator()
        .expect("the scenario runs on a mediator this harness started")
}

fn registry_id(world: &G2gWorld) -> &str {
    world
        .trust_registry_id
        .as_deref()
        .expect("a trust registry is stored")
}

async fn status_of(
    world: &G2gWorld,
    gw: usize,
) -> String {
    world
        .harness()
        .gw(gw)
        .admin
        .get_trust_registry(registry_id(world))
        .await
        .expect("the trust registry is read")
        .connection_status
}

async fn await_status(
    world: &G2gWorld,
    gw: usize,
    expected: &str,
) {
    let deadline = Instant::now() + SETTLE;
    loop {
        let status = status_of(world, gw).await;
        if status == expected {
            return;
        }
        assert!(Instant::now() < deadline, "the trust registry stayed {status}, not {expected}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
