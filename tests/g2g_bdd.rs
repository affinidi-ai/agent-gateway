#[path = "bdd_support/mod.rs"]
mod bdd_support;
#[path = "g2g_bdd/harness/mod.rs"]
mod harness;
#[path = "g2g_bdd/steps/mod.rs"]
mod steps;
#[path = "g2g_bdd/world.rs"]
mod world;

use bdd_support::mediator::{
    MediatorEnvCheck, ScenarioDockerMediator, check_remote_mediator_env, configured_mediator_tunnels,
    configured_parallelism, remote_mediator_urls,
};
use bdd_support::tags::{
    PublicMediatorScenarios, include_known_bugs_from_env, public_mediator_scenarios_from_env,
    public_mediators_from_env, public_mediators_required_from_env, requires_managed_mediator,
    requires_several_mediators, should_run_for_tags, uses_in_process_mediator,
};
use cucumber::World;
use cucumber::gherkin::{Feature, Rule, Scenario};

use world::G2gWorld;

/// The tags of a scenario: its feature's, its rule's and its own.
fn scenario_tags<'a>(
    feature: &'a Feature,
    rule: Option<&'a Rule>,
    scenario: &'a Scenario,
) -> impl Iterator<Item = &'a String> {
    feature
        .tags
        .iter()
        .chain(
            rule.into_iter()
                .flat_map(|rule| rule.tags.iter()),
        )
        .chain(scenario.tags.iter())
}

#[tokio::main]
async fn main() {
    if let Err(message) = check_remote_mediator_env() {
        eprintln!("{message}");
        std::process::exit(2);
    }

    let parallelism = match configured_parallelism() {
        Ok(parallelism) => parallelism,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };

    match ScenarioDockerMediator::validate_env(parallelism) {
        Ok(MediatorEnvCheck::Run) => {}
        Ok(MediatorEnvCheck::Skip(message)) => {
            eprintln!("{message}");
            return;
        }
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    }

    // The `@public-mediators` scenarios need tunnels, held only for the pass that
    // runs them (G2G_BDD_PUBLIC_MEDIATORS=only). CI sets
    // G2G_REQUIRE_PUBLIC_MEDIATORS so a missing tunnel configuration fails that
    // pass instead of silently skipping the scenarios.
    if let Err(message) = configured_mediator_tunnels() {
        eprintln!("{message}");
        std::process::exit(2);
    }
    let selection = match public_mediator_scenarios_from_env() {
        Ok(selection) => selection,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    if selection != PublicMediatorScenarios::Skip && !public_mediators_from_env() {
        if public_mediators_required_from_env() {
            eprintln!(
                "G2G_REQUIRE_PUBLIC_MEDIATORS is set but G2G_BDD_MEDIATOR_TUNNELS is not: the \
                 @public-mediators scenarios cannot run. Run through scripts/g2g-tunnels.sh with ASP_PAT set."
            );
            std::process::exit(2);
        }
        eprintln!(
            "WARNING: skipping the @public-mediators scenarios (mediator-to-mediator relay): \
             G2G_BDD_MEDIATOR_TUNNELS is not set. Set ASP_PAT (in .env or the environment) and run `make gw-e2e` \
             to include them."
        );
    }

    let include_known_bugs = include_known_bugs_from_env();
    let remote_mediators = remote_mediator_urls();
    let feature_path = std::env::var("BDD_FEATURE_PATH").unwrap_or_else(|_| "tests/features/g2g".to_string());

    eprintln!("Running g2g_bdd with scenario parallelism: {parallelism}");
    if let Some(urls) = &remote_mediators {
        eprintln!(
            "Mediator: {} deployed mediator(s) from the environment; @managed-mediator scenarios are left out and \
             @in-process-mediator scenarios still run on a local mediator",
            urls.len()
        );
    }
    let skip_managed_mediator = remote_mediators.is_some();
    let skip_multi_mediator = remote_mediators
        .as_ref()
        .is_some_and(|urls| urls.len() < 2);
    if feature_path != "tests/features/g2g" {
        eprintln!("Feature path: {feature_path}");
    }

    G2gWorld::cucumber()
        .max_concurrent_scenarios(Some(parallelism))
        .before(|feature, rule, scenario, world| {
            world
                .topology
                .in_process_mediator = uses_in_process_mediator(scenario_tags(feature, rule, scenario));
            Box::pin(async {})
        })
        .filter_run_and_exit(feature_path, move |feature, rule, scenario| {
            let tags = || scenario_tags(feature, rule, scenario);
            if skip_managed_mediator && requires_managed_mediator(tags()) {
                return false;
            }
            if skip_multi_mediator && requires_several_mediators(tags()) {
                return false;
            }
            should_run_for_tags(tags(), include_known_bugs, false)
        })
        .await;
}
