//! Integration events about Workload Authorization Grants: a grant redeemed, or refused after
//! its platform signature verified; a new agent recorded in trust registries; and a workload
//! issuer registration created, changed or deleted. They go to every active integration whose
//! event set holds them, and never carry a grant, a token or a key.

use std::collections::HashMap;

use crate::integrations::delivery::dispatch::dispatch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadEvent {
    GrantRedeemed,
    GrantRefused,
    AgentRecorded,
    IssuerCreated,
    IssuerUpdated,
    IssuerDeleted,
}

impl WorkloadEvent {
    #[cfg(test)]
    const ALL: [Self; 6] = [
        Self::GrantRedeemed,
        Self::GrantRefused,
        Self::AgentRecorded,
        Self::IssuerCreated,
        Self::IssuerUpdated,
        Self::IssuerDeleted,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GrantRedeemed => "workload.grant_redeemed",
            Self::GrantRefused => "workload.grant_refused",
            Self::AgentRecorded => "workload.agent_recorded",
            Self::IssuerCreated => "workload.issuer_created",
            Self::IssuerUpdated => "workload.issuer_updated",
            Self::IssuerDeleted => "workload.issuer_deleted",
        }
    }

    fn severity(
        self,
        facts: &WorkloadEventFacts,
    ) -> &'static str {
        match self {
            Self::GrantRefused => "warning",
            Self::AgentRecorded => match facts.outcome.as_deref() {
                Some("recorded") => "info",
                Some("failed") => "error",
                _ => "warning",
            },
            Self::GrantRedeemed | Self::IssuerCreated | Self::IssuerUpdated | Self::IssuerDeleted => "info",
        }
    }
}

/// What a workload event says; each event fills the facts that apply to it.
#[derive(Clone, Debug, Default)]
pub struct WorkloadEventFacts {
    pub issuer_id: Option<String>,
    pub issuer_url: Option<String>,
    pub platform: Option<String>,
    pub agent: Option<String>,
    pub grant_id: Option<String>,
    pub resource: Option<String>,
    pub token_id: Option<String>,
    pub scopes: Vec<String>,
    pub reason: Option<String>,
    pub surface_id: Option<String>,
    pub agent_did: Option<String>,
    pub trust_registries: Vec<String>,
    pub outcome: Option<String>,
    pub tenant_id: Option<String>,
    pub actor: Option<String>,
}

fn runtime_values(
    event: WorkloadEvent,
    facts: WorkloadEventFacts,
) -> HashMap<String, String> {
    let severity = event.severity(&facts);
    let text = |value: Option<String>| value.unwrap_or_default();
    HashMap::from([
        ("EVENT_TYPE".to_string(), event.as_str().to_string()),
        ("WORKLOAD_ISSUER_ID".to_string(), text(facts.issuer_id)),
        ("WORKLOAD_ISSUER_URL".to_string(), text(facts.issuer_url)),
        ("WORKLOAD_PLATFORM".to_string(), text(facts.platform)),
        ("WORKLOAD_AGENT".to_string(), text(facts.agent)),
        ("WORKLOAD_GRANT_ID".to_string(), text(facts.grant_id)),
        ("WORKLOAD_RESOURCE".to_string(), text(facts.resource)),
        ("WORKLOAD_TOKEN_ID".to_string(), text(facts.token_id)),
        ("WORKLOAD_SCOPES".to_string(), facts.scopes.join(" ")),
        ("WORKLOAD_REASON".to_string(), text(facts.reason)),
        ("WORKLOAD_SURFACE_ID".to_string(), text(facts.surface_id)),
        ("WORKLOAD_AGENT_DID".to_string(), text(facts.agent_did)),
        (
            "WORKLOAD_TRUST_REGISTRIES".to_string(),
            facts
                .trust_registries
                .join(","),
        ),
        ("WORKLOAD_OUTCOME".to_string(), text(facts.outcome)),
        ("WORKLOAD_TENANT_ID".to_string(), text(facts.tenant_id)),
        ("WORKLOAD_ACTOR".to_string(), text(facts.actor)),
        ("SEVERITY".to_string(), severity.to_string()),
    ])
}

/// Raises a workload event without making the caller wait.
pub fn raise_workload_event(
    event: WorkloadEvent,
    facts: WorkloadEventFacts,
) {
    dispatch(event.as_str(), runtime_values(event, facts));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_workload_event_is_in_the_catalog_with_the_variables_it_fills() {
        for event in WorkloadEvent::ALL {
            let listed = crate::integrations::events::find_event(event.as_str())
                .unwrap_or_else(|| panic!("{} is in the catalog", event.as_str()));
            assert_eq!(listed.family, "workload");
            for key in runtime_values(event, WorkloadEventFacts::default()).keys() {
                assert!(
                    listed
                        .variables
                        .contains(&key.as_str()),
                    "{} offers {key}",
                    event.as_str()
                );
            }
        }
    }

    #[test]
    fn a_redemption_carries_the_grant_and_the_token_but_no_credential() {
        let values = runtime_values(
            WorkloadEvent::GrantRedeemed,
            WorkloadEventFacts {
                issuer_id: Some("wi-1".into()),
                platform: Some("https://identity.platform.example/agents".into()),
                agent: Some("agent-7".into()),
                grant_id: Some("grant-1".into()),
                resource: Some("https://gateway.example/mcp".into()),
                token_id: Some("token-1".into()),
                scopes: vec!["tools:read".into(), "tools:call".into()],
                tenant_id: Some("tenant-a".into()),
                ..Default::default()
            },
        );
        assert_eq!(values["EVENT_TYPE"], "workload.grant_redeemed");
        assert_eq!(values["WORKLOAD_AGENT"], "agent-7");
        assert_eq!(values["WORKLOAD_GRANT_ID"], "grant-1");
        assert_eq!(values["WORKLOAD_TOKEN_ID"], "token-1");
        assert_eq!(values["WORKLOAD_SCOPES"], "tools:read tools:call");
        assert_eq!(values["WORKLOAD_REASON"], "");
        assert_eq!(values["SEVERITY"], "info");
    }

    #[test]
    fn a_refusal_warns_and_a_recording_reports_its_outcome() {
        assert_eq!(runtime_values(WorkloadEvent::GrantRefused, WorkloadEventFacts::default())["SEVERITY"], "warning");
        let recorded = |outcome: &str| {
            runtime_values(
                WorkloadEvent::AgentRecorded,
                WorkloadEventFacts {
                    outcome: Some(outcome.into()),
                    trust_registries: vec!["tr-1".into(), "tr-2".into()],
                    ..Default::default()
                },
            )
        };
        assert_eq!(recorded("recorded")["SEVERITY"], "info");
        assert_eq!(recorded("partial")["SEVERITY"], "warning");
        assert_eq!(recorded("failed")["SEVERITY"], "error");
        assert_eq!(recorded("recorded")["WORKLOAD_TRUST_REGISTRIES"], "tr-1,tr-2");
    }
}
