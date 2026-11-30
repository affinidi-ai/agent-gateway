#[path = "bdd_support/mod.rs"]
mod bdd_support;
#[path = "g2g_bdd/harness/mod.rs"]
mod harness;
#[path = "g2g_bdd/steps/mod.rs"]
mod steps;
#[path = "g2g_bdd/world.rs"]
mod world;

use bdd_support::mediator::{
    MediatorEnvCheck, ScenarioDockerMediator, configured_mediator_tunnels, configured_parallelism,
};
use bdd_support::tags::{
    PublicMediatorScenarios, include_known_bugs_from_env, public_mediator_scenarios_from_env,
    public_mediators_from_env, public_mediators_required_from_env, should_run_for_tags,
};
use cucumber::World;

use world::G2gWorld;

#[tokio::main]
async fn main() {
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
    let feature_path = std::env::var("BDD_FEATURE_PATH").unwrap_or_else(|_| "tests/features/g2g".to_string());

    eprintln!("Running g2g_bdd with scenario parallelism: {parallelism}");
    if feature_path != "tests/features/g2g" {
        eprintln!("Feature path: {feature_path}");
    }

    G2gWorld::cucumber()
        .max_concurrent_scenarios(Some(parallelism))
        .filter_run_and_exit(feature_path, move |feature, rule, scenario| {
            should_run_for_tags(
                feature
                    .tags
                    .iter()
                    .chain(
                        rule.iter()
                            .flat_map(|rule| rule.tags.iter()),
                    )
                    .chain(scenario.tags.iter()),
                include_known_bugs,
                false,
            )
        })
        .await;
}
