//! A trust registry reached through its connection point, kept or failed by
//! what the registry and the mediator between them report.

use std::time::{Duration, Instant};

use cucumber::{given, then, when};

use crate::bdd_support::trust_registry_stub::TrustRegistryStub;
use crate::world::G2gWorld;

const SETTLE: Duration = Duration::from_secs(60);
const HOLD: Duration = Duration::from_secs(5);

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

#[when(expr = "the trust registry reports {string} to gateway {int}")]
async fn the_trust_registry_reports(
    world: &mut G2gWorld,
    code: String,
    _gw: usize,
) {
    world
        .trust_registry_stub
        .as_ref()
        .expect("a trust registry stand-in is connected")
        .report(&code)
        .await
        .expect("the report is sent through the mediator");
}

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
    assert!(stub.answered() > answered, "the trust registry answered the listing");
}

#[then(expr = "gateway {int} shows the trust registry as {string}")]
async fn gateway_shows_the_trust_registry_as(
    world: &mut G2gWorld,
    gw: usize,
    status: String,
) {
    await_status(world, gw, &status).await;
}

/// The operator's evidence that the mediator, not the registry, is failing
/// trust checks: the gateway's mediator limit counter for this registry.
#[then(expr = "gateway {int} counts the mediator limiting the trust registry as {string}")]
async fn gateway_counts_the_mediator_limit(
    world: &mut G2gWorld,
    gw: usize,
    reason: String,
) {
    let id = registry_id(world).to_string();
    let deadline = Instant::now() + SETTLE;
    loop {
        let exposition = world
            .harness()
            .gw(gw)
            .admin
            .prometheus_metrics()
            .await
            .expect("the gateway's metrics are scraped");
        let counted = exposition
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
            .sum::<f64>();
        if counted >= 1.0 {
            return;
        }
        assert!(Instant::now() < deadline, "no mediator limit counted for the trust registry as {reason}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// The report reaches the gateway at no set time, so the registry must stay
/// connected for a while rather than merely be connected once.
#[then(expr = "gateway {int} keeps the trust registry connected")]
async fn gateway_keeps_the_trust_registry_connected(
    world: &mut G2gWorld,
    gw: usize,
) {
    let until = Instant::now() + HOLD;
    while Instant::now() < until {
        let status = status_of(world, gw).await;
        assert_eq!(status, "connected", "the trust registry did not stay connected");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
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
