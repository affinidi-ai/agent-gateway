//! The identity presentation a request received over Fabric carries: checked
//! once, and recorded in the VP Audit Log whether or not a surface policy runs.

use crate::{channel_info, channel_warn};

/// An identity presentation is attributed to the sending gateway only when its
/// issuer is one of that connection's issuers: the peer's attested issuer DID
/// or an issuer DID the operator trusts for the connection.
fn issuer_matches_peer(
    issuer_did: Option<&str>,
    peer_issuers: &crate::gateways::types::PeerIssuers,
) -> bool {
    issuer_did.is_some_and(|issuer| peer_issuers.accepts(issuer))
}

fn require_peer_issuer(
    verified: crate::identity::VerifiedAgentPresentation,
    peer_issuers: &crate::gateways::types::PeerIssuers,
) -> anyhow::Result<crate::identity::VerifiedAgentPresentation> {
    if issuer_matches_peer(verified.issuer_did.as_deref(), peer_issuers) {
        Ok(verified)
    } else {
        // Name the remedy, not just the mismatch. The overwhelmingly common
        // cause is a peer that moved its issuer DID — to a trust agent, say —
        // after this connection recorded the old one. The attested issuer is
        // deliberately not settable through the API, so an operator who does
        // not know about re-attestation sees every request from that peer fail
        // with nothing pointing at the cure.
        anyhow::bail!(
            "identity presentation issuer {:?} is not an issuer of the sending connection \
             {peer_issuers}; if the peer has moved its issuer DID, re-attest the connection \
             (DELETE then POST /v1/gateways/{{id}}/issuer), or add the new issuer with \
             POST /v1/gateways/{{id}}/trusted-issuers",
            verified.issuer_did
        )
    }
}

/// The identity presentation a Fabric request carried, checked once: the
/// outcome the caller's identity, `input.identity_binding` and the VP Audit Log
/// all use, and the presentation itself when it verified.
#[derive(Debug)]
pub(super) struct CheckedPresentation {
    /// `Ok(None)` when the request carried no presentation.
    pub(super) outcome: Result<Option<crate::surface_context::IdentityBindingContext>, String>,
    pub(super) vp_jwt: Option<String>,
}

impl CheckedPresentation {
    pub(super) fn none() -> Self {
        Self {
            outcome: Ok(None),
            vp_jwt: None,
        }
    }

    /// The caller DID and its issuer, when the presentation verified.
    pub(super) fn verified_caller(&self) -> Option<(String, String)> {
        match &self.outcome {
            Ok(Some(binding)) => Some((binding.agent_did.clone(), binding.gateway_did.clone())),
            _ => None,
        }
    }
}

/// Verifies a presentation a peer sent: its signatures, that its holder is its
/// credentials' subject, that it is addressed to the receiving Connection
/// Point, and that its issuer is one of the sending connection's issuers.
async fn verify_fabric_presentation(
    vc_issuer: &crate::identity::VCIssuer,
    vp_jwt: &str,
    peer_issuers: &crate::gateways::types::PeerIssuers,
    recipient_did: Option<&str>,
) -> anyhow::Result<crate::identity::VerifiedAgentPresentation> {
    require_peer_issuer(
        vc_issuer
            .verify_agent_presentation_for(vp_jwt, recipient_did, Some(peer_issuers))
            .await?,
        peer_issuers,
    )
}

/// Verifies `vp_jwt` with [`verify_fabric_presentation`] and, when it
/// verifies, stores its holder in the identity store as a verified external DID.
/// A presentation this gateway has no verifier for fails the check.
pub(super) async fn check_fabric_presentation(
    vc_issuer: Option<&crate::identity::VCIssuer>,
    vp_jwt: &str,
    peer_issuers: &crate::gateways::types::PeerIssuers,
    recipient_did: Option<&str>,
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
) -> CheckedPresentation {
    let verification = match vc_issuer {
        Some(vc_issuer) => verify_fabric_presentation(vc_issuer, vp_jwt, peer_issuers, recipient_did)
            .await
            .map(|verified| (vc_issuer, verified)),
        None => Err(anyhow::anyhow!("no verifier is available to check the identity presentation")),
    };
    let (vc_issuer, verified) = match verification {
        Ok(verified) => verified,
        Err(error) => {
            let reason = crate::audit::request_events::capped_identity_binding_detail(&format!("{error:#}"));
            channel_warn!(config_id, "✗ GW2: VP verification FAILED: {} - request carries no caller identity", reason);
            return CheckedPresentation {
                outcome: Err(reason),
                vp_jwt: None,
            };
        }
    };
    channel_info!(config_id, "✓ GW2: VP verification succeeded for DID: {}", verified.holder_did);
    if let Err(e) = vc_issuer
        .get_identity_store()
        .store_external_did(
            &verified.holder_did,
            verified
                .identity_fields
                .clone(),
            surface
                .config_id()
                .map(str::to_string),
            true,
        )
        .await
    {
        channel_warn!(config_id, "GW2: Failed to store external DID reference: {}", e);
    }
    let binding = crate::surface_context::IdentityBindingContext::from_verified_parts(
        verified.holder_did,
        verified
            .issuer_did
            .unwrap_or_default(),
        verified.identity_fields,
        verified.raw_credentials,
        true,
    );
    CheckedPresentation {
        outcome: Ok(Some(binding)),
        vp_jwt: Some(vp_jwt.to_string()),
    }
}

/// The identity binding of a request received over Fabric: the presentation
/// [`super::extract_caller_identity_inbound`] checked, recorded in the VP Audit
/// Log once, whether or not a surface policy runs. An MCP request's binding was
/// recorded at admission; a DIDComm request and an agent-card fetch record
/// nothing. A presentation that failed its check yields `None`.
pub(super) fn fabric_identity_binding(
    surface: &crate::config::agent_surface::AgentSurface,
    config_id: &str,
    method: &str,
    path: &str,
    checked: CheckedPresentation,
) -> Option<crate::surface_context::IdentityBindingContext> {
    match surface.channel_protocol() {
        crate::config::ChannelProtocol::Mcp => return checked.outcome.ok().flatten(),
        crate::config::ChannelProtocol::DIDComm => return None,
        crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2 => {}
    }
    if crate::proxy::paths::is_public_request(method, path)
        || crate::proxy::handler::is_fabric_card_fetch(surface, method, path)
    {
        return None;
    }
    let CheckedPresentation {
        outcome: binding_result,
        vp_jwt,
    } = checked;
    let trace_id = crate::observability::policy_audit::current_span_trace_id();
    crate::observability::identity_binding_audit::audit_extraction(
        &crate::audit::request_events::RequestFacts {
            surface_id: config_id,
            channel_name: &surface.name,
            trace_id: trace_id.as_deref(),
            via_fabric: true,
        },
        None,
        &binding_result,
    );
    if let Ok(Some(ref binding)) = binding_result
        && crate::delegation_vault::audit::identity_binding_vp_audit_enabled()
        && let Some(vp_jwt) = vp_jwt
    {
        crate::delegation_vault::audit::submit(crate::delegation_vault::audit::vp_injected_event(
            crate::delegation_vault::audit::VpInjection {
                agent_did: Some(binding.agent_did.as_str()),
                user_hash: None,
                surface_id: surface.config_id(),
                channel_name: &surface.name,
                target_endpoint: &surface.target.endpoint,
                protocol: &format!("{:?}", surface.channel_protocol()).to_lowercase(),
                mcp_tool_name: None,
                vp_jwt: &vp_jwt,
                trace_id: trace_id.as_deref(),
                detail: "request_path_fabric_received".to_string(),
                caller: crate::delegation_vault::audit::binding_caller_context(binding),
                via_fabric: true,
            },
        ));
    }
    binding_result.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREDENTIAL_EXT: &str = crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION;
    const BINDING_EXT: &str = crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION;
    const RAW_IDENTITY_EXT: &str = crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION;
    const RECEIVING_CONNECTION_POINT_DID: &str = "did:example:receiving-cp";

    fn surface(protocol: &str) -> crate::config::agent_surface::AgentSurface {
        serde_json::from_value(serde_json::json!({
            "surface_id": "gated", "name": "gated",
            "access_point": {"listen_address": "https://gateway.example", "route": "/gated", "protocol": protocol},
            "target": {"endpoint": "https://agent.example"}
        }))
        .unwrap()
    }

    fn connection_of(issuer_did: Option<&str>) -> crate::gateways::types::PeerIssuers {
        crate::gateways::types::PeerIssuers {
            attested: issuer_did.map(str::to_string),
            trusted: Vec::new(),
            require_addressed_presentations: false,
        }
    }

    const PEER_ISSUER: &str = "did:web:peer.example";

    fn peer_issuers(trusted: &[&str]) -> crate::gateways::types::PeerIssuers {
        crate::gateways::types::PeerIssuers {
            attested: Some(PEER_ISSUER.to_string()),
            trusted: trusted
                .iter()
                .map(|did| did.to_string())
                .collect(),
            require_addressed_presentations: false,
        }
    }

    #[test]
    fn identity_issued_by_the_sending_gateway_matches() {
        assert!(issuer_matches_peer(Some(PEER_ISSUER), &peer_issuers(&[])));
    }

    #[test]
    fn identity_without_issuer_does_not_match() {
        assert!(!issuer_matches_peer(None, &peer_issuers(&[])));
        assert!(!issuer_matches_peer(None, &peer_issuers(&["did:web:other.example"])));
    }

    #[test]
    fn identity_issued_by_another_gateway_does_not_match() {
        assert!(!issuer_matches_peer(Some("did:web:other.example"), &peer_issuers(&[])));
    }

    #[test]
    fn identity_issued_by_an_issuer_trusted_for_the_connection_matches() {
        let issuers = peer_issuers(&["did:web:other.example"]);

        assert!(issuer_matches_peer(Some("did:web:other.example"), &issuers));
        assert!(!issuer_matches_peer(Some("did:web:third.example"), &issuers));
    }

    #[test]
    fn operator_trusted_issuer_matches_without_an_attested_issuer() {
        let issuers = crate::gateways::types::PeerIssuers {
            attested: None,
            trusted: vec!["did:web:legacy.example".to_string()],
            require_addressed_presentations: false,
        };

        assert!(issuer_matches_peer(Some("did:web:legacy.example"), &issuers));
        assert!(!issuer_matches_peer(Some(PEER_ISSUER), &issuers));
    }

    fn identity_bindings(
        events: Vec<crate::delegation_vault::audit::DelegationAuditEvent>
    ) -> Vec<crate::delegation_vault::audit::DelegationAuditAction> {
        events
            .into_iter()
            .map(|event| event.event)
            .filter(|event| {
                matches!(
                    event,
                    crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingVerified { .. }
                        | crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingFailed { .. }
                )
            })
            .collect()
    }

    async fn received_identity_binding_events(
        surface: &crate::config::agent_surface::AgentSurface,
        method: &str,
        path: &str,
        checked: CheckedPresentation,
    ) -> (
        Option<crate::surface_context::IdentityBindingContext>,
        Vec<crate::delegation_vault::audit::DelegationAuditEvent>,
    ) {
        crate::audit::producer::capture(async { fabric_identity_binding(surface, "gated", method, path, checked) })
            .await
    }

    async fn received_identity_binding(
        surface: &crate::config::agent_surface::AgentSurface,
        method: &str,
        path: &str,
    ) -> (
        Option<crate::surface_context::IdentityBindingContext>,
        Vec<crate::delegation_vault::audit::DelegationAuditAction>,
    ) {
        let (binding, events) =
            received_identity_binding_events(surface, method, path, CheckedPresentation::none()).await;
        (binding, identity_bindings(events))
    }

    fn verified_binding() -> crate::surface_context::IdentityBindingContext {
        crate::surface_context::IdentityBindingContext::from_verified_parts(
            "did:web:agent.example".to_string(),
            "did:web:peer.example".to_string(),
            std::collections::HashMap::new(),
            Vec::new(),
            true,
        )
    }

    fn assert_one_failure(
        recorded: &[crate::delegation_vault::audit::DelegationAuditAction],
        expected: crate::audit::events::IdentityBindingFailure,
    ) {
        match recorded {
            [crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingFailed { outcome, .. }] => {
                assert_eq!(*outcome, expected);
            }
            other => panic!("expected one {expected:?} identity binding, got {other:?}"),
        }
    }

    async fn inbound_presentation(
        extensions: &[&str],
        metadata: serde_json::Value,
        peer_issuers: &crate::gateways::types::PeerIssuers,
        vc_issuer: Option<&std::sync::Arc<crate::identity::VCIssuer>>,
    ) -> (Option<String>, CheckedPresentation) {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "1",
            "method": "message/send",
            "params": { "message": { "role": "user", "parts": [], "extensions": extensions, "metadata": metadata } }
        });
        let (identity, _, _, presentation) = super::super::extract_caller_identity_inbound(
            &surface("a2a"),
            "channel-1",
            "cfg-1",
            &serde_json::to_vec(&body).unwrap(),
            None,
            None,
            peer_issuers,
            vc_issuer,
            Some(RECEIVING_CONNECTION_POINT_DID),
        )
        .await;
        (identity, presentation)
    }

    #[tokio::test]
    async fn the_credential_presentation_is_the_one_checked_when_both_extensions_are_present() {
        let signed = crate::identity::test_helpers::signed_agent_presentation().await;
        let (identity, presentation) = inbound_presentation(
            &[CREDENTIAL_EXT, BINDING_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "verifiablePresentation": signed.presentation.to_string() },
                BINDING_EXT: { "verifiablePresentation": "not-a-jwt" },
            }),
            &connection_of(Some(&signed.issuer_did)),
            Some(&signed.issuer),
        )
        .await;

        assert_eq!(identity.as_deref(), Some(signed.holder_did.as_str()));
        let binding = presentation
            .outcome
            .expect("the credential presentation verifies")
            .expect("a presentation was checked");
        assert!(binding.verified);
        assert_eq!(binding.agent_did, signed.holder_did);
        assert_eq!(binding.gateway_did, signed.issuer_did);
        assert_eq!(
            presentation.vp_jwt.as_deref(),
            Some(
                signed
                    .presentation
                    .to_string()
                    .as_str()
            )
        );
    }

    #[tokio::test]
    async fn a_presentation_from_a_foreign_issuer_is_returned_as_its_failure() {
        let signed = crate::identity::test_helpers::signed_agent_presentation().await;
        let (identity, presentation) = inbound_presentation(
            &[CREDENTIAL_EXT],
            serde_json::json!({ CREDENTIAL_EXT: { "verifiablePresentation": signed.presentation.to_string() } }),
            &connection_of(Some("did:web:peer.example")),
            Some(&signed.issuer),
        )
        .await;

        assert_eq!(identity, None);
        let error = presentation
            .outcome
            .expect_err("an issuer outside the connection fails the check");
        assert!(error.contains("not an issuer of the sending connection"), "{error}");
        assert_eq!(presentation.vp_jwt, None);
    }

    #[tokio::test]
    async fn a_presentation_whose_holder_is_not_its_credential_subject_yields_no_caller_identity() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_for_another_subject("did:web:someone-else").await;
        let (identity, presentation) = inbound_presentation(
            &[CREDENTIAL_EXT],
            serde_json::json!({ CREDENTIAL_EXT: { "verifiablePresentation": signed.presentation.to_string() } }),
            &connection_of(Some(&signed.issuer_did)),
            Some(&signed.issuer),
        )
        .await;

        assert_eq!(identity, None, "a presentation assembled from another subject's credential identifies no caller");
        let error = presentation
            .outcome
            .expect_err("a holder that is not the credential subject fails the check");
        assert!(error.contains("does not match VC subject"), "{error}");
    }

    #[tokio::test]
    async fn the_identity_binding_presentation_is_checked_when_it_is_the_only_one() {
        let signed = crate::identity::test_helpers::signed_agent_presentation().await;
        let (identity, presentation) = inbound_presentation(
            &[BINDING_EXT],
            serde_json::json!({ BINDING_EXT: { "verifiablePresentation": signed.presentation.to_string() } }),
            &connection_of(Some(&signed.issuer_did)),
            Some(&signed.issuer),
        )
        .await;

        assert_eq!(identity.as_deref(), Some(signed.holder_did.as_str()));
        let binding = presentation
            .outcome
            .expect("the identity binding presentation verifies")
            .expect("a presentation was checked");
        assert_eq!(binding.agent_did, signed.holder_did);
    }

    #[tokio::test]
    async fn a_presentation_under_an_extension_the_message_does_not_declare_is_not_read() {
        let signed = crate::identity::test_helpers::signed_agent_presentation().await;
        let (identity, presentation) = inbound_presentation(
            &[RAW_IDENTITY_EXT],
            serde_json::json!({ CREDENTIAL_EXT: { "verifiablePresentation": signed.presentation.to_string() } }),
            &connection_of(Some(&signed.issuer_did)),
            Some(&signed.issuer),
        )
        .await;

        assert_eq!(identity, None);
        assert!(matches!(presentation.outcome, Ok(None)), "{:?}", presentation.outcome);
    }

    #[tokio::test]
    async fn a_presentation_this_gateway_cannot_verify_is_a_failed_check() {
        let signed = crate::identity::test_helpers::signed_agent_presentation().await;
        let (identity, presentation) = inbound_presentation(
            &[CREDENTIAL_EXT, RAW_IDENTITY_EXT],
            serde_json::json!({
                CREDENTIAL_EXT: { "verifiablePresentation": signed.presentation.to_string() },
                RAW_IDENTITY_EXT: { "agentId": "agent-7" },
            }),
            &connection_of(Some(&signed.issuer_did)),
            None,
        )
        .await;

        assert_eq!(identity, None, "no weaker identity source is consulted for a presentation that was not checked");
        let error = presentation
            .outcome
            .expect_err("a presentation without a verifier fails the check");
        assert!(error.contains("no verifier"), "{error}");
    }

    #[tokio::test]
    async fn a_request_without_a_presentation_returns_none_checked() {
        let (_, presentation) = inbound_presentation(
            &[RAW_IDENTITY_EXT],
            serde_json::json!({ RAW_IDENTITY_EXT: { "agentId": "agent-7" } }),
            &connection_of(Some("did:web:peer.example")),
            None,
        )
        .await;

        assert!(matches!(presentation.outcome, Ok(None)), "{:?}", presentation.outcome);
        assert_eq!(presentation.vp_jwt, None);
    }

    #[tokio::test]
    async fn a_verified_presentation_received_over_fabric_is_recorded_with_the_presentation() {
        let checked = CheckedPresentation {
            outcome: Ok(Some(verified_binding())),
            vp_jwt: Some("{\"presentation\":\"received\"}".to_string()),
        };
        let (binding, events) = received_identity_binding_events(&surface("a2a"), "POST", "/rpc", checked).await;

        assert_eq!(
            binding
                .expect("the verified binding")
                .agent_did,
            "did:web:agent.example"
        );
        let kinds: Vec<&str> = events
            .iter()
            .map(|event| crate::delegation_vault::audit::action_category(&event.event))
            .collect();
        assert_eq!(kinds, ["identity_binding_verified", "vp_injected"], "{events:?}");
        assert_eq!(events[1].detail.as_deref(), Some("request_path_fabric_received"));
        assert!(events[1].via_fabric);
    }

    #[tokio::test]
    async fn a_failed_presentation_received_over_fabric_is_recorded_as_invalid() {
        let checked = CheckedPresentation {
            outcome: Err("identity presentation issuer is not an issuer of the sending connection".to_string()),
            vp_jwt: None,
        };
        let (binding, events) = received_identity_binding_events(&surface("a2a"), "POST", "/rpc", checked).await;

        assert!(binding.is_none());
        assert_one_failure(&identity_bindings(events), crate::audit::events::IdentityBindingFailure::Invalid);
    }

    #[tokio::test]
    async fn a_failed_presentation_received_over_fabric_keeps_at_most_256_characters_of_its_diagnostic() {
        let diagnostic = "é".repeat(400);
        let checked = CheckedPresentation {
            outcome: Err(diagnostic.clone()),
            vp_jwt: None,
        };
        let (_, events) = received_identity_binding_events(&surface("a2a"), "POST", "/rpc", checked).await;

        match &identity_bindings(events)[..] {
            [crate::delegation_vault::audit::DelegationAuditAction::IdentityBindingFailed { error_detail, .. }] => {
                let kept = error_detail
                    .as_deref()
                    .expect("a diagnostic is kept");
                assert_eq!(kept.chars().count(), 256);
                assert!(diagnostic.starts_with(kept));
            }
            other => panic!("expected one failed identity binding, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_mcp_request_received_over_fabric_keeps_its_admission_binding_and_records_nothing_more() {
        let checked = CheckedPresentation {
            outcome: Ok(Some(verified_binding())),
            vp_jwt: None,
        };
        let (binding, events) = received_identity_binding_events(&surface("mcp"), "POST", "/rpc", checked).await;

        assert_eq!(
            binding
                .expect("the admission binding")
                .agent_did,
            "did:web:agent.example"
        );
        assert!(events.is_empty(), "{events:?}");
    }

    #[tokio::test]
    async fn an_a2a_request_received_over_fabric_without_a_presentation_records_an_absent_identity_binding() {
        let (binding, recorded) = received_identity_binding(&surface("a2a"), "POST", "/rpc").await;

        assert!(binding.is_none());
        assert_one_failure(&recorded, crate::audit::events::IdentityBindingFailure::Absent);
    }

    #[tokio::test]
    async fn an_ap2_request_without_a_presentation_received_over_fabric_is_recorded_as_absent() {
        let (binding, recorded) = received_identity_binding(&surface("ap2"), "POST", "/rpc").await;

        assert!(binding.is_none());
        assert_one_failure(&recorded, crate::audit::events::IdentityBindingFailure::Absent);
    }

    #[tokio::test]
    async fn an_agent_card_fetch_received_over_fabric_records_no_identity_binding() {
        let (binding, recorded) =
            received_identity_binding(&surface("a2a"), "GET", "/.well-known/agent-card.json").await;

        assert!(binding.is_none());
        assert!(recorded.is_empty(), "{recorded:?}");
    }

    #[tokio::test]
    async fn an_agent_card_fetch_at_a_configured_card_location_received_over_fabric_records_no_identity_binding() {
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "gated", "name": "gated",
            "access_point": {
                "listen_address": "https://gateway.example", "route": "/gated", "protocol": "a2a",
                "agent_card_path": "/cards/alpha"
            },
            "target": {"endpoint": "https://agent.example"}
        }))
        .unwrap();
        let (binding, recorded) = received_identity_binding(&surface, "GET", "/cards/alpha").await;

        assert!(binding.is_none());
        assert!(recorded.is_empty(), "{recorded:?}");
    }

    #[tokio::test]
    async fn a_didcomm_request_received_over_fabric_records_no_identity_binding() {
        let (binding, recorded) = received_identity_binding(&surface("didcomm"), "POST", "/rpc").await;

        assert!(binding.is_none());
        assert!(recorded.is_empty(), "{recorded:?}");
    }
}
