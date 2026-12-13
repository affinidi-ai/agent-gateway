//! Records each new agent a Workload Authorization Grant brings to an MCP Access Point in the
//! trust registries that Access Point's `workload_agent_recorder` names, when the MCP issuer
//! issues the agent's token. The DID recorded is the one the Access Point's `from_jwt_claim`
//! inbound identity gives the agent, derived from the token's claims exactly as its first
//! request will derive it, so a peer can find the agent in the registry before it calls.
//!
//! It runs after the token is returned and never delays or refuses it. An agent already
//! recorded in the registry of every entry costs one read of the in-memory recorder status
//! store; a new agent costs one trust registry write per entry, made by the Trust Recorder.

use std::collections::HashMap;

use serde_json::Value;

use crate::config::agent_surface::AgentSurface;
use crate::config::types::TrustRecorderConfig;
use crate::source_auth::ManagedIdentityConfig;
use crate::trust_registry_verification::recorder_status::{RecorderState, RecorderStatus};

/// The surface whose Access Point accepts the MCP issuer's tokens for a resource, resolved for
/// the variant that does, and the base surface's workload agent recorder.
pub(crate) struct RecorderTarget {
    pub surface: AgentSurface,
    pub recorder: TrustRecorderConfig,
}

/// The surface of `surfaces` that records the agents of `resource`: one whose Access Point, or
/// an enabled variant's, accepts the MCP issuer's tokens for it and whose workload agent
/// recorder has entries.
pub(crate) fn recorder_target(
    surfaces: &[AgentSurface],
    resource: &str,
) -> Option<RecorderTarget> {
    surfaces
        .iter()
        .find_map(|surface| {
            let recorder = surface
                .access_point
                .workload_agent_recorder
                .as_ref()
                .filter(|recorder| !recorder.entries.is_empty())?;
            let alias = crate::mcp::resource_server::access_point_alias_for_resource(surface, resource)?;
            let resolved = surface
                .resolve_variant(alias.as_deref())
                .ok()?;
            Some(RecorderTarget {
                surface: resolved,
                recorder: recorder.clone(),
            })
        })
}

/// The identity fields and hash the `from_jwt_claim` inbound identity of `surface` derives from
/// the token `claims`: the same a request carrying that token resolves.
pub(crate) fn agent_identity(
    surface: &AgentSurface,
    claims: &Value,
) -> Option<(HashMap<String, Value>, String)> {
    let Some(ManagedIdentityConfig::FromJwtClaim { claim, namespace_claims }) = surface.inbound_identity() else {
        return None;
    };
    crate::identity::credential_identity::jwt_claim_fields_and_hash(claim, namespace_claims, claims).ok()
}

/// Whether `status` shows the agent recorded in the registry of every entry of `recorder`.
pub(crate) fn already_recorded(
    status: Option<&RecorderStatus>,
    recorder: &TrustRecorderConfig,
) -> bool {
    let Some(status) = status else {
        return false;
    };
    recorder
        .entries
        .iter()
        .all(|entry| {
            status
                .entries
                .iter()
                .any(|recorded| {
                    recorded.trust_registry_id == entry.trust_registry_id && recorded.state == RecorderState::Recorded
                })
        })
}

/// How recording went across the entries: `recorded`, `partial`, `failed` or `skipped`, as the
/// recorder status store would show it.
pub(crate) fn recording_outcome(
    entries: &[crate::trust_registry_verification::recorder_status::EntryStatus]
) -> &'static str {
    match RecorderStatus::from_entries(entries.to_vec(), None).state {
        RecorderState::Recorded => "recorded",
        RecorderState::Partial => "partial",
        RecorderState::Skipped => "skipped",
        RecorderState::Failed | RecorderState::NotAttempted => "failed",
    }
}

/// Records the agent of `token_claims` for `resource`, in the background, when the surface that
/// serves the resource records its workload agents and the agent is not recorded yet.
pub fn record_new_agent(
    resource: &str,
    token_claims: &Value,
) {
    if !crate::identity::credential_identity::pepper_is_configured() {
        return;
    }
    let Some(surfaces) = crate::gateways::connection_points::message_processor::get_agent_surface_store() else {
        return;
    };
    let resource = resource.to_string();
    let claims = token_claims.clone();
    tokio::spawn(async move {
        let listed = match surfaces.list_all().await {
            Ok(listed) => listed,
            Err(error) => {
                tracing::warn!(%error, "Could not read the surfaces to record a workload agent");
                return;
            }
        };
        let Some(target) = recorder_target(&listed, &resource) else {
            return;
        };
        let Some((fields, hash)) = agent_identity(&target.surface, &claims) else {
            tracing::warn!(
                surface_id = %target.surface.surface_id,
                "The token carries no claim the Access Point's from_jwt_claim identity reads; the workload agent is not recorded"
            );
            return;
        };
        let Some(issuer) = crate::gateways::connection_points::message_processor::get_vc_issuer() else {
            return;
        };
        let surface_id = target
            .surface
            .surface_id
            .clone();
        let known = issuer
            .get_identity_store()
            .find_by_hash(&hash)
            .await
            .ok()
            .flatten()
            .map(|record| record.did);
        if let (Some(did), Some(statuses)) =
            (known.as_deref(), crate::trust_registry_verification::recorder_status::global_store())
            && already_recorded(
                statuses
                    .status_for(&surface_id, did)
                    .await
                    .as_ref(),
                &target.recorder,
            )
        {
            return;
        }
        let did = match known {
            Some(did) => did,
            None => match issuer
                .issue_or_get_caller_credential(
                    fields,
                    Some(hash),
                    Some(surface_id.clone()),
                    target
                        .surface
                        .issuer_id
                        .clone(),
                )
                .await
            {
                Ok(identity) => identity.did,
                Err(error) => {
                    tracing::warn!(%surface_id, %error, "Could not mint the DID of a workload agent to record it");
                    return;
                }
            },
        };
        let facts = crate::integrations::workload_integration_triggers::WorkloadEventFacts {
            surface_id: Some(surface_id.clone()),
            agent_did: Some(did.clone()),
            trust_registries: target
                .recorder
                .entries
                .iter()
                .map(|entry| {
                    entry
                        .trust_registry_id
                        .clone()
                })
                .collect(),
            tenant_id: target
                .surface
                .tenant_id
                .clone(),
            ..Default::default()
        };
        crate::trust_registry_verification::spawn_recorder_then(
            &target.surface,
            &target.recorder,
            &did,
            crate::gateways::connection_points::message_processor::get_trust_registry_listener_manager(),
            move |entries| {
                crate::integrations::workload_integration_triggers::raise_workload_event(
                    crate::integrations::workload_integration_triggers::WorkloadEvent::AgentRecorded,
                    crate::integrations::workload_integration_triggers::WorkloadEventFacts {
                        outcome: Some(recording_outcome(entries).to_string()),
                        ..facts
                    },
                );
            },
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_registry_verification::recorder_status::EntryStatus;
    use serde_json::json;

    const RESOURCE: &str = "https://gateway.example/mcp";

    fn surface(
        id: &str,
        recorder_entries: Value,
    ) -> AgentSurface {
        serde_json::from_value(json!({
            "surface_id": id, "name": id,
            "access_point": {
                "listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp",
                "workload_agent_recorder": {"entries": recorder_entries}
            },
            "target": {"endpoint": "https://tools.example/mcp"},
            "mcp_http": {"authorization": {"resource": RESOURCE, "scopes": []}},
            "identity_slots": {"inbound": {"type": "from_jwt_claim", "claim": "sub", "namespace_claims": []}},
            "variants": [{"id": "beta", "alias": "beta", "name": "Beta", "enabled": true, "overrides": {}}]
        }))
        .unwrap()
    }

    fn entry(registry: &str) -> Value {
        json!({"trust_registry_id": registry, "issuer_did": "did:web:issuer.example",
            "authority_did": "did:web:authority.example"})
    }

    #[test]
    fn the_surface_serving_the_resource_records_its_agents_for_the_base_and_each_variant() {
        let surfaces = vec![surface("other", json!([entry("tr-1")])), surface("news", json!([entry("tr-1")]))];
        let mut surfaces = surfaces;
        surfaces[0]
            .mcp_http
            .as_mut()
            .unwrap()
            .authorization
            .as_mut()
            .unwrap()
            .resource = "https://gateway.example/other".into();

        let base = recorder_target(&surfaces, RESOURCE).expect("the base Access Point serves it");
        assert_eq!(base.surface.surface_id, "news");
        assert_eq!(base.recorder.entries.len(), 1);
        let variant = recorder_target(&surfaces, &format!("{RESOURCE}$beta")).expect("so does the variant");
        assert_eq!(variant.surface.surface_id, "news");
        assert!(recorder_target(&surfaces, "https://gateway.example/elsewhere").is_none());
    }

    #[test]
    fn a_surface_without_recorder_entries_records_nothing() {
        let surfaces = vec![surface("news", json!([]))];
        assert!(recorder_target(&surfaces, RESOURCE).is_none());
    }

    #[test]
    fn the_agent_identity_is_the_one_its_requests_resolve() {
        let target = surface("news", json!([entry("tr-1")]));
        let claims = json!({"sub": "urn:affinidi:mcp:subject:ab", "workload": {"iss": "https://p.example"}});
        let (fields, hash) = agent_identity(&target, &claims).expect("the claim is present");
        let (expected_fields, expected_hash) =
            crate::identity::credential_identity::jwt_claim_fields_and_hash("sub", &[], &claims).unwrap();
        assert_eq!(hash, expected_hash);
        assert_eq!(fields, expected_fields);
        assert!(agent_identity(&target, &json!({"iss": "x"})).is_none(), "no sub, no identity");
    }

    fn status(entries: &[(&str, RecorderState)]) -> RecorderStatus {
        RecorderStatus {
            state: RecorderState::Recorded,
            reason: None,
            last_attempt_at: None,
            entries: entries
                .iter()
                .map(|(registry, state)| EntryStatus {
                    trust_registry_id: registry.to_string(),
                    state: *state,
                    reason: None,
                    created: 1,
                    already_existed: 0,
                    failed: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn the_recording_outcome_follows_the_recorder_status_state() {
        let outcome = |states: &[RecorderState]| {
            let entries: Vec<EntryStatus> = status(
                &states
                    .iter()
                    .enumerate()
                    .map(|(i, state)| (["tr-1", "tr-2"][i], *state))
                    .collect::<Vec<_>>(),
            )
            .entries;
            recording_outcome(&entries)
        };
        assert_eq!(outcome(&[RecorderState::Recorded, RecorderState::Recorded]), "recorded");
        assert_eq!(outcome(&[RecorderState::Recorded, RecorderState::Failed]), "partial");
        assert_eq!(outcome(&[RecorderState::Failed, RecorderState::Skipped]), "failed");
        assert_eq!(outcome(&[RecorderState::Skipped]), "skipped");
    }

    #[test]
    fn an_agent_is_already_recorded_only_once_every_entrys_registry_holds_it() {
        let recorder: TrustRecorderConfig =
            serde_json::from_value(json!({"entries": [entry("tr-1"), entry("tr-2")]})).unwrap();

        assert!(!already_recorded(None, &recorder), "never attempted");
        assert!(!already_recorded(Some(&status(&[("tr-1", RecorderState::Recorded)])), &recorder), "tr-2 missing");
        assert!(
            !already_recorded(
                Some(&status(&[("tr-1", RecorderState::Recorded), ("tr-2", RecorderState::Failed)])),
                &recorder
            ),
            "tr-2 failed"
        );
        assert!(already_recorded(
            Some(&status(&[("tr-1", RecorderState::Recorded), ("tr-2", RecorderState::Recorded)])),
            &recorder
        ));
    }
}
