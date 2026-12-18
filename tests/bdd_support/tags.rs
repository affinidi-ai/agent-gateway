pub fn include_known_bugs_from_env() -> bool {
    std::env::var("BDD_INCLUDE_KNOWN_BUGS")
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false)
}

/// Whether `G2G_BDD_MEDIATOR_TUNNELS` names public https URLs for the mediators,
/// which scenarios tagged `@public-mediators` need.
pub fn public_mediators_from_env() -> bool {
    crate::bdd_support::mediator::configured_mediator_tunnels()
        .map(|tunnels| !tunnels.is_empty())
        .unwrap_or(false)
}

/// Whether the run must include the `@public-mediators` scenarios: CI sets
/// this so they cannot be skipped by a missing configuration.
pub fn public_mediators_required_from_env() -> bool {
    std::env::var("G2G_REQUIRE_PUBLIC_MEDIATORS")
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false)
}

/// Which `@public-mediators` scenarios a run selects, from
/// `G2G_BDD_PUBLIC_MEDIATORS`. They need tunnels, which should be held for as
/// short a time as possible, so a full run is two passes: `skip` runs everything
/// else with no tunnels, then `only` runs just these with tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicMediatorScenarios {
    /// Run them when tunnels are configured, skip them otherwise.
    Auto,
    /// Run only them.
    Only,
    /// Leave them out, silently.
    Skip,
}

pub fn public_mediator_scenarios_from_env() -> std::result::Result<PublicMediatorScenarios, String> {
    match std::env::var("G2G_BDD_PUBLIC_MEDIATORS")
        .unwrap_or_default()
        .trim()
    {
        "" | "auto" => Ok(PublicMediatorScenarios::Auto),
        "only" => Ok(PublicMediatorScenarios::Only),
        "skip" => Ok(PublicMediatorScenarios::Skip),
        other => Err(format!("G2G_BDD_PUBLIC_MEDIATORS must be auto, only or skip, got {other:?}")),
    }
}

/// Scenarios that drive the mediator itself, such as flushing its store,
/// rather than merely using it. They need a mediator this harness started, so
/// a run against a deployed mediator leaves them out instead of reporting a
/// pass nobody earned.
pub const MANAGED_MEDIATOR_TAG: &str = "managed-mediator";

pub fn requires_managed_mediator<'a>(tags: impl IntoIterator<Item = &'a String>) -> bool {
    tags.into_iter()
        .any(|tag| tag == MANAGED_MEDIATOR_TAG)
}

/// Scenarios that home gateways on different mediators. A run against
/// deployed mediators can only hold them when the environment names at least
/// two, so with one they are left out rather than failing on a mediator that
/// was never provided.
pub const MULTI_MEDIATOR_TAG: &str = "multi-mediator";

pub fn requires_several_mediators<'a>(tags: impl IntoIterator<Item = &'a String>) -> bool {
    tags.into_iter()
        .any(|tag| tag == MULTI_MEDIATOR_TAG)
}

/// Scenarios whose gateways pair through a mediator that runs inside the test
/// process, over `did:webvh` Connection Points. The scenario's mediator is its
/// own, so a run against deployed mediators still runs them. Not combinable
/// with the managed-mediator or multi-mediator tags.
pub const IN_PROCESS_MEDIATOR_TAG: &str = "in-process-mediator";

pub fn uses_in_process_mediator<'a>(tags: impl IntoIterator<Item = &'a String>) -> bool {
    tags.into_iter()
        .any(|tag| tag == IN_PROCESS_MEDIATOR_TAG)
}

pub fn should_run_for_tags<'a>(
    tags: impl IntoIterator<Item = &'a String>,
    include_known_bugs: bool,
    debug: bool,
) -> bool {
    should_run_for_tags_with(
        tags,
        include_known_bugs,
        public_mediators_from_env(),
        public_mediator_scenarios_from_env().unwrap_or(PublicMediatorScenarios::Auto),
        debug,
    )
}

/// `@public-mediators` scenarios relay between mediators, which only forward to
/// public https URLs; they run only when those URLs are configured, and the
/// selection decides whether they are the only ones that run or are left out.
pub fn should_run_for_tags_with<'a>(
    tags: impl IntoIterator<Item = &'a String>,
    include_known_bugs: bool,
    public_mediators: bool,
    selection: PublicMediatorScenarios,
    debug: bool,
) -> bool {
    let tags: Vec<&String> = tags.into_iter().collect();
    if debug {
        return tags
            .iter()
            .any(|tag| *tag == "debug");
    }
    let public = tags
        .iter()
        .any(|tag| *tag == "public-mediators");
    if tags
        .iter()
        .any(|tag| *tag == "wip" || (!include_known_bugs && *tag == "known-bug"))
    {
        return false;
    }
    match selection {
        PublicMediatorScenarios::Skip => !public,
        PublicMediatorScenarios::Only => public && public_mediators,
        PublicMediatorScenarios::Auto => !public || public_mediators,
    }
}

#[cfg(test)]
mod tests {
    fn tags(values: &[&str]) -> Vec<String> {
        values
            .iter()
            .map(|value| value.to_string())
            .collect()
    }

    #[test]
    fn scenarios_without_control_tags_run_by_default() {
        let tags = tags(&["mcp"]);

        assert!(super::should_run_for_tags(&tags, false, false));
    }

    #[test]
    fn wip_scenarios_do_not_run_even_when_known_bugs_are_included() {
        let tags = tags(&["wip"]);

        assert!(!super::should_run_for_tags(&tags, false, false));
        assert!(!super::should_run_for_tags(&tags, true, false));
    }

    #[test]
    fn public_mediator_scenarios_run_only_with_public_mediators() {
        use super::PublicMediatorScenarios::Auto;
        let tags = tags(&["public-mediators"]);

        assert!(!super::should_run_for_tags_with(&tags, false, false, Auto, false));
        assert!(!super::should_run_for_tags_with(&tags, true, false, Auto, false));
        assert!(super::should_run_for_tags_with(&tags, false, true, Auto, false));
    }

    #[test]
    fn the_selection_splits_public_mediator_scenarios_from_the_rest() {
        use super::PublicMediatorScenarios::{Auto, Only, Skip};
        let public = tags(&["public-mediators"]);
        let plain = tags(&["mcp"]);

        // `skip` leaves them out even with tunnels, and keeps everything else.
        assert!(!super::should_run_for_tags_with(&public, false, true, Skip, false));
        assert!(super::should_run_for_tags_with(&plain, false, false, Skip, false));
        // `only` runs just them, and only with tunnels.
        assert!(super::should_run_for_tags_with(&public, false, true, Only, false));
        assert!(!super::should_run_for_tags_with(&public, false, false, Only, false));
        assert!(!super::should_run_for_tags_with(&plain, false, true, Only, false));
        // `auto` runs everything else always.
        assert!(super::should_run_for_tags_with(&plain, false, false, Auto, false));
    }

    #[test]
    fn wip_stays_out_of_every_selection() {
        use super::PublicMediatorScenarios::{Only, Skip};
        let tags = tags(&["wip", "public-mediators"]);

        assert!(!super::should_run_for_tags_with(&tags, true, true, Only, false));
        assert!(!super::should_run_for_tags_with(&tags, true, true, Skip, false));
    }

    #[test]
    fn managed_mediator_scenarios_are_recognised() {
        assert!(super::requires_managed_mediator(&tags(&["managed-mediator"])));
        assert!(!super::requires_managed_mediator(&tags(&["mcp"])));
    }

    #[test]
    fn multi_mediator_scenarios_are_recognised() {
        assert!(super::requires_several_mediators(&tags(&["multi-mediator"])));
        assert!(!super::requires_several_mediators(&tags(&["managed-mediator"])));
    }

    #[test]
    fn in_process_mediator_scenarios_are_recognised() {
        assert!(super::uses_in_process_mediator(&tags(&["in-process-mediator"])));
        assert!(!super::uses_in_process_mediator(&tags(&["managed-mediator"])));
    }

    #[test]
    fn known_bug_scenarios_are_opt_in() {
        let tags = tags(&["known-bug"]);

        assert!(!super::should_run_for_tags(&tags, false, false));
        assert!(super::should_run_for_tags(&tags, true, false));
    }
}
