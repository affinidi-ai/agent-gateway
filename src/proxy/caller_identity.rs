//! Unified caller-identity abstraction for the Agent Gateway proxy.
//!
//! Both the classical **HTTP path** (identity extracted via `x-identity` field markers)
//! and the **DID-aware path** (agent presents a `did:webvh` DID through message metadata
//! or the `X-DID-Identity` header) converge onto a single [`CallerIdentity`] value before
//! policy evaluation, audit logging, and upstream header injection.
//!
//! # Why a common abstraction?
//!
//! HTTP agents and DID-aware agents currently take divergent code paths that duplicate
//! logic for policy input building and upstream forwarding.  The [`CallerIdentity`] type
//! is the AG-internal representation of *who is calling*.  Once both paths produce one,
//! all downstream code works uniformly.
//!
//! # February demo scope
//!
//! For the demo, Agent DNA is randomly generated at identity-creation time (no real
//! measurement infrastructure).  The `identity_source` field signals to the managed agent
//! how much trust the gateway itself places in the presented identity.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// How the caller's identity was established by the Agent Gateway.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum IdentitySource {
    /// The gateway derived the caller's DID itself: from the credential it
    /// authenticated (`from_jwt_claim`, `from_api_key`) or from `x-identity`
    /// fields. Also the label of an `anonymous` caller.
    GatewayComputed,
    /// The request asserts the DID, for example in its A2A metadata, or carries
    /// an identity presentation no trust anchor vouches for, which is not bound
    /// to the request and could be a replayed copy. The transit token and
    /// response policy also use it for any DID the inbound identity resolved.
    SelfPresented,
    /// The DID comes from an identity presentation that verified and whose
    /// issuer is a trust anchor.
    VerifiedPresentation,
    /// The request arrived over Fabric, and the caller DID comes from a
    /// presentation one of the connection's issuers signed: the peer gateway
    /// vouches for it.
    FabricPresentation,
    /// The request arrived over Fabric, and its caller comes from anything else
    /// the peer sent, or the request names none.
    FabricAsserted,
}

impl std::fmt::Display for IdentitySource {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::GatewayComputed => write!(f, "gateway-computed"),
            Self::SelfPresented => write!(f, "self-presented"),
            Self::VerifiedPresentation => write!(f, "verified-presentation"),
            Self::FabricPresentation => write!(f, "fabric-presentation"),
            Self::FabricAsserted => write!(f, "fabric-asserted"),
        }
    }
}

/// Who is calling, and how the gateway established it.
///
/// [`CallerIdentity::for_target`] builds the caller a Target is told about,
/// from the inbound identity the surface resolved for the request and the
/// request's agent context, and [`CallerHeaders::build`] turns it into the
/// caller-info headers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerIdentity {
    /// The caller's DID (gateway-computed or self-presented).
    pub did: String,

    /// The caller's resolved DID document in JSON form, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did_document: Option<serde_json::Value>,

    /// Agent DNA extracted from the caller's agent card or DID document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_dna: Option<crate::identity::uai::types::AgentDna>,

    /// How the gateway established this identity.
    pub identity_source: IdentitySource,

    /// Raw identity key–value fields: `x-identity`-extracted values (HTTP path) or
    /// DID-document service-endpoint metadata (DID-aware path).
    #[serde(default)]
    pub identity_fields: HashMap<String, serde_json::Value>,
}

impl CallerIdentity {
    /// Construct from a gateway-computed identity (classical HTTP-client path).
    pub fn from_gateway_computed(
        did: String,
        identity_fields: HashMap<String, serde_json::Value>,
    ) -> Self {
        Self {
            did,
            did_document: None,
            agent_dna: None,
            identity_source: IdentitySource::GatewayComputed,
            identity_fields,
        }
    }

    /// Construct from a self-presented DID (DID-aware client — unverified by the gateway).
    pub fn from_self_presented(
        did: String,
        did_document: Option<serde_json::Value>,
        agent_dna: Option<crate::identity::uai::types::AgentDna>,
    ) -> Self {
        Self {
            did,
            did_document,
            agent_dna,
            identity_source: IdentitySource::SelfPresented,
            identity_fields: HashMap::new(),
        }
    }

    /// The caller a Target is told about in the caller-info headers: the DID
    /// the surface's inbound identity resolved, labelled by how it was proven,
    /// otherwise a DID the request asserts (`self-presented`), otherwise
    /// `anonymous`. The Agent DNA in `agent` is kept only beside the DID it came
    /// with, so a Target never reads one agent's DNA beside another's DID.
    pub fn for_target(
        resolved: Option<&crate::surface_context::ExtensionIdentityContext>,
        agent: Option<&crate::surface_context::AgentContext>,
    ) -> Self {
        use crate::surface_context::IdentityVerification;

        let resolved = resolved.and_then(|identity| {
            identity
                .did
                .as_deref()
                .map(|did| (did, identity.verification))
        });
        let caller = match resolved {
            Some((did, IdentityVerification::Vp)) => Self::from_verified_presentation(did.to_string(), None, None),
            Some((did, IdentityVerification::VpUnanchored)) => Self::from_self_presented(did.to_string(), None, None),
            Some((did, IdentityVerification::SourceAuth | IdentityVerification::Unverified)) => {
                Self::from_gateway_computed(did.to_string(), HashMap::new())
            }
            None => match agent.and_then(|agent| agent.did.as_deref()) {
                Some(did) => Self::from_self_presented(did.to_string(), None, None),
                None => Self::from_gateway_computed("anonymous".to_string(), HashMap::new()),
            },
        };
        let agent_dna = agent
            .filter(|agent| agent.did.as_deref() == Some(caller.did.as_str()))
            .and_then(|agent| agent.agent_dna.clone());
        Self { agent_dna, ..caller }
    }

    /// Construct from a verified presentation (DID-aware client, `did.jsonl` proof chain
    /// verified by the gateway).
    pub fn from_verified_presentation(
        did: String,
        did_document: Option<serde_json::Value>,
        agent_dna: Option<crate::identity::uai::types::AgentDna>,
    ) -> Self {
        Self {
            did,
            did_document,
            agent_dna,
            identity_source: IdentitySource::VerifiedPresentation,
            identity_fields: HashMap::new(),
        }
    }
}

/// Standard HTTP header names injected by the Agent Gateway on every upstream request.
///
/// These headers are set regardless of whether the caller used the HTTP path or the
/// DID-aware path and let managed agents know *who* is calling and *how* the gateway
/// verified that claim.
///
/// ## Header summary
///
/// | Header | Value | Always present |
/// |---|---|---|
/// | `x-caller-did` | The caller's DID, or `anonymous` (see [`CallerIdentity::for_target`]) | Yes |
/// | `x-caller-identity-source` | `gateway-computed` / `self-presented` / `verified-presentation` | Yes |
/// | `x-caller-dna-uai` | UAI string from caller's Agent DNA | When DNA is available |
/// | `x-gateway-did` | The AG's own DID | When configured |
pub struct CallerHeaders;

impl CallerHeaders {
    /// The caller's DID.
    pub const CALLER_DID: &'static str = "x-caller-did";

    /// How the gateway established the caller's identity.
    pub const CALLER_IDENTITY_SOURCE: &'static str = "x-caller-identity-source";

    /// UAI string from the caller's Agent DNA (omitted when DNA is unavailable).
    pub const CALLER_DNA_UAI: &'static str = "x-caller-dna-uai";

    /// The Agent Gateway's own DID (omitted when not configured).
    pub const GATEWAY_DID: &'static str = "x-gateway-did";

    /// The surface's DID:webvh identity, in the `header` DID injection mode.
    pub const DID_IDENTITY: &'static str = "x-did-identity";

    /// The surface's DID:webvh document, in the `signed_header` DID injection mode.
    pub const DID_SIGNED_IDENTITY: &'static str = "x-did-signed-identity";

    /// Every header the gateway sets about the caller or itself on a request to
    /// a managed agent: the caller-info headers [`Self::build`] makes and the
    /// DID identity headers. Only the gateway sets these.
    pub const NAMES: [&'static str; 6] = [
        Self::CALLER_DID,
        Self::CALLER_IDENTITY_SOURCE,
        Self::CALLER_DNA_UAI,
        Self::GATEWAY_DID,
        Self::DID_IDENTITY,
        Self::DID_SIGNED_IDENTITY,
    ];

    /// Whether `name` is one of [`Self::NAMES`], in any case, or a caller key
    /// header ([`crate::config::caller_key::is_caller_key_header`]). The Access
    /// Point, Fabric receive and Transit Point request filters drop these from
    /// what a caller or a peer gateway sent, so an agent or a Transit Point's
    /// target sees only the values the gateway sets.
    pub fn is_caller_info_header(name: &str) -> bool {
        Self::NAMES
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
            || crate::config::caller_key::is_caller_key_header(name)
    }

    /// Build the caller-info header set from a [`CallerIdentity`].
    ///
    /// Returns a `Vec<(name, value)>` suitable for appending to an outgoing
    /// `reqwest::RequestBuilder` via `.header(name, value)`.
    ///
    /// `gateway_did` is the AGW's own DID; pass `None` when it is not configured.
    pub fn build(
        identity: &CallerIdentity,
        gateway_did: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut headers = Vec::with_capacity(4);

        headers.push((Self::CALLER_DID.to_string(), identity.did.clone()));
        headers.push((
            Self::CALLER_IDENTITY_SOURCE.to_string(),
            identity
                .identity_source
                .to_string(),
        ));

        if let Some(dna) = &identity.agent_dna
            && !dna.uai.is_empty()
        {
            headers.push((Self::CALLER_DNA_UAI.to_string(), dna.uai.clone()));
        }

        if let Some(did) = gateway_did
            && !did.is_empty()
        {
            headers.push((Self::GATEWAY_DID.to_string(), did.to_string()));
        }

        headers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ─── IdentitySource ───────────────────────────────────────────────────────

    #[test]
    fn test_identity_source_display_gateway_computed() {
        assert_eq!(IdentitySource::GatewayComputed.to_string(), "gateway-computed");
    }

    #[test]
    fn test_identity_source_display_self_presented() {
        assert_eq!(IdentitySource::SelfPresented.to_string(), "self-presented");
    }

    #[test]
    fn test_identity_source_display_verified_presentation() {
        assert_eq!(IdentitySource::VerifiedPresentation.to_string(), "verified-presentation");
    }

    /// IdentitySource round-trips through serde with kebab-case JSON strings.
    #[test]
    fn test_identity_source_serde_round_trip() {
        let variants = [
            (IdentitySource::GatewayComputed, "\"gateway-computed\""),
            (IdentitySource::SelfPresented, "\"self-presented\""),
            (IdentitySource::VerifiedPresentation, "\"verified-presentation\""),
        ];
        for (variant, expected_json) in &variants {
            let serialized = serde_json::to_string(variant).unwrap();
            assert_eq!(&serialized, expected_json, "Unexpected serialized form for {:?}", variant);

            let deserialized: IdentitySource = serde_json::from_str(expected_json).unwrap();
            assert_eq!(&deserialized, variant, "Deserialized value must match original");
        }
    }

    // ─── CallerIdentity constructors ──────────────────────────────────────────

    #[test]
    fn test_from_gateway_computed_sets_source_and_fields() {
        let mut fields = HashMap::new();
        fields.insert("email".to_string(), serde_json::json!("alice@example.com"));

        let identity = CallerIdentity::from_gateway_computed("did:example:alice".to_string(), fields.clone());

        assert_eq!(identity.did, "did:example:alice");
        assert_eq!(identity.identity_source, IdentitySource::GatewayComputed);
        assert!(
            identity
                .did_document
                .is_none(),
            "did_document must be None for gateway-computed path"
        );
        assert!(identity.agent_dna.is_none(), "agent_dna must be None for gateway-computed path");
        assert_eq!(
            identity
                .identity_fields
                .get("email"),
            fields.get("email")
        );
    }

    #[test]
    fn test_from_self_presented_sets_source_and_document() {
        let doc = serde_json::json!({"id": "did:webvh:example.com:bob"});
        let identity =
            CallerIdentity::from_self_presented("did:webvh:example.com:bob".to_string(), Some(doc.clone()), None);

        assert_eq!(identity.did, "did:webvh:example.com:bob");
        assert_eq!(identity.identity_source, IdentitySource::SelfPresented);
        assert_eq!(
            identity
                .did_document
                .as_ref()
                .unwrap(),
            &doc
        );
        assert!(identity.agent_dna.is_none());
        assert!(
            identity
                .identity_fields
                .is_empty(),
            "identity_fields must be empty for DID-aware path"
        );
    }

    #[test]
    fn test_from_verified_presentation_sets_source() {
        let identity =
            CallerIdentity::from_verified_presentation("did:webvh:example.com:carol".to_string(), None, None);

        assert_eq!(identity.identity_source, IdentitySource::VerifiedPresentation);
        assert_eq!(identity.did, "did:webvh:example.com:carol");
    }

    #[test]
    fn test_caller_identity_serde_round_trip() {
        let identity = CallerIdentity::from_gateway_computed("did:example:dave".to_string(), HashMap::new());

        let json = serde_json::to_string(&identity).unwrap();
        let restored: CallerIdentity = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.did, identity.did);
        assert_eq!(restored.identity_source, identity.identity_source);
    }

    // ─── CallerHeaders::build ─────────────────────────────────────────────────

    fn make_identity(source: IdentitySource) -> CallerIdentity {
        CallerIdentity {
            did: "did:example:test".to_string(),
            did_document: None,
            agent_dna: None,
            identity_source: source,
            identity_fields: HashMap::new(),
        }
    }

    fn agent_dna(uai: &str) -> crate::identity::uai::types::AgentDna {
        let genesis = crate::identity::uai::types::GenesisFingerprint {
            code_hash: "a".repeat(64),
            model_spec: crate::identity::uai::types::ModelSpec {
                provider: "test".to_string(),
                model: "test".to_string(),
                version: None,
            },
            config_hash: "b".repeat(64),
            ownership_proof: None,
            genesis_hash: "c".repeat(64),
            computed_at: "2024-01-01T00:00:00Z".to_string(),
        };
        crate::identity::uai::types::AgentDna {
            uai: uai.to_string(),
            birth_event: crate::identity::uai::types::BirthEvent {
                scid: "scid".to_string(),
                timestamp: "2024-01-01T00:00:00Z".to_string(),
                initial_genesis: genesis.clone(),
                birth_entry_hash: "d".repeat(64),
            },
            genesis,
            behavioral: crate::identity::uai::types::BehavioralFingerprint {
                latency_profile_hash: None,
                challenge_response_hash: None,
                token_pattern_hash: None,
                behavioral_hash: "e".repeat(64),
                measured_at: "2024-01-01T00:00:00Z".to_string(),
            },
            operational: crate::identity::uai::types::OperationalFingerprint {
                tee_attestation: None,
                cloud_attestation: None,
                capabilities_hash: "f".repeat(64),
                operational_hash: "g".repeat(64),
                attested_at: "2024-01-01T00:00:00Z".to_string(),
            },
            attestations: crate::identity::uai::types::AttestationData {
                merkle_root: "h".repeat(64),
                count: 1,
                last_updated: None,
            },
        }
    }

    fn header_value<'a>(
        headers: &'a [(String, String)],
        name: &str,
    ) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Minimal build: no DNA, no gateway DID → exactly 2 headers.
    #[test]
    fn test_caller_headers_minimal() {
        let identity = make_identity(IdentitySource::GatewayComputed);
        let headers = CallerHeaders::build(&identity, None);

        assert_eq!(headers.len(), 2, "Expected exactly 2 headers, got {}", headers.len());
        assert_eq!(header_value(&headers, CallerHeaders::CALLER_DID), Some("did:example:test"));
        assert_eq!(header_value(&headers, CallerHeaders::CALLER_IDENTITY_SOURCE), Some("gateway-computed"));
    }

    /// Identity source is reflected correctly for each variant.
    #[test]
    fn test_caller_headers_identity_source_variants() {
        let cases = [
            (IdentitySource::GatewayComputed, "gateway-computed"),
            (IdentitySource::SelfPresented, "self-presented"),
            (IdentitySource::VerifiedPresentation, "verified-presentation"),
        ];
        for (source, expected) in &cases {
            let identity = make_identity(source.clone());
            let headers = CallerHeaders::build(&identity, None);
            assert_eq!(
                header_value(&headers, CallerHeaders::CALLER_IDENTITY_SOURCE),
                Some(*expected),
                "Unexpected identity source header for {:?}",
                source
            );
        }
    }

    /// When DNA has a non-empty UAI, x-caller-dna-uai is present.
    #[test]
    fn test_caller_headers_with_dna_uai() {
        let mut identity = make_identity(IdentitySource::SelfPresented);
        identity.agent_dna = Some(agent_dna("uai:1:scid:abc12345.def12345.ghi12345.jkl12345"));

        let headers = CallerHeaders::build(&identity, None);

        assert_eq!(headers.len(), 3, "Expected 3 headers with DNA, got {}", headers.len());
        assert_eq!(
            header_value(&headers, CallerHeaders::CALLER_DNA_UAI),
            Some("uai:1:scid:abc12345.def12345.ghi12345.jkl12345")
        );
    }

    /// When DNA is present but UAI is empty, x-caller-dna-uai is omitted.
    #[test]
    fn test_caller_headers_empty_uai_omitted() {
        let mut identity = make_identity(IdentitySource::GatewayComputed);
        identity.agent_dna = Some(agent_dna(""));

        let headers = CallerHeaders::build(&identity, None);

        assert_eq!(headers.len(), 2, "x-caller-dna-uai must be omitted when UAI is empty");
        assert!(
            header_value(&headers, CallerHeaders::CALLER_DNA_UAI).is_none(),
            "x-caller-dna-uai header must not be present when UAI is empty"
        );
    }

    /// gateway_did = Some(non-empty) → x-gateway-did is appended.
    #[test]
    fn test_caller_headers_with_gateway_did() {
        let identity = make_identity(IdentitySource::GatewayComputed);
        let headers = CallerHeaders::build(&identity, Some("did:webvh:example.com:gw"));

        assert_eq!(headers.len(), 3, "Expected 3 headers with gateway DID, got {}", headers.len());
        assert_eq!(header_value(&headers, CallerHeaders::GATEWAY_DID), Some("did:webvh:example.com:gw"));
    }

    /// gateway_did = Some("") → x-gateway-did is omitted.
    #[test]
    fn test_caller_headers_empty_gateway_did_omitted() {
        let identity = make_identity(IdentitySource::GatewayComputed);
        let headers = CallerHeaders::build(&identity, Some(""));

        assert_eq!(headers.len(), 2, "x-gateway-did must be omitted when gateway_did is empty string");
        assert!(header_value(&headers, CallerHeaders::GATEWAY_DID).is_none(), "x-gateway-did must not be present");
    }

    /// gateway_did = None → x-gateway-did is omitted.
    #[test]
    fn test_caller_headers_none_gateway_did_omitted() {
        let identity = make_identity(IdentitySource::GatewayComputed);
        let headers = CallerHeaders::build(&identity, None);

        assert!(
            header_value(&headers, CallerHeaders::GATEWAY_DID).is_none(),
            "x-gateway-did must not be present when gateway_did is None"
        );
    }

    /// Constants match expected wire-format header names.
    #[test]
    fn test_caller_headers_constant_values() {
        assert_eq!(CallerHeaders::CALLER_DID, "x-caller-did");
        assert_eq!(CallerHeaders::CALLER_IDENTITY_SOURCE, "x-caller-identity-source");
        assert_eq!(CallerHeaders::CALLER_DNA_UAI, "x-caller-dna-uai");
        assert_eq!(CallerHeaders::GATEWAY_DID, "x-gateway-did");
    }

    // ─── CallerIdentity::for_target ───────────────────────────────────────────

    fn resolved(
        did: &str,
        verification: crate::surface_context::IdentityVerification,
    ) -> crate::surface_context::ExtensionIdentityContext {
        crate::surface_context::ExtensionIdentityContext {
            did: Some(did.to_string()),
            identity_hash: None,
            verification,
        }
    }

    fn agent(
        did: Option<&str>,
        uai: Option<&str>,
    ) -> crate::surface_context::AgentContext {
        crate::surface_context::AgentContext {
            trust_verification: None,
            source_trust_verification: None,
            target_trust_verification: None,
            did: did.map(str::to_string),
            did_verified: false,
            did_verification: None,
            agent_dna: uai.map(agent_dna),
            trust_registry_did: None,
            provider_did: None,
            authority_did: None,
            identity_issuer_did: None,
            tr_identity_mismatch: false,
        }
    }

    fn did_and_source(identity: &CallerIdentity) -> (&str, String) {
        (
            identity.did.as_str(),
            identity
                .identity_source
                .to_string(),
        )
    }

    #[test]
    fn the_target_is_told_the_resolved_caller_did_labelled_by_how_it_was_proven() {
        use crate::surface_context::IdentityVerification;
        for (verification, source) in [
            (IdentityVerification::Vp, "verified-presentation"),
            (IdentityVerification::VpUnanchored, "self-presented"),
            (IdentityVerification::SourceAuth, "gateway-computed"),
            (IdentityVerification::Unverified, "gateway-computed"),
        ] {
            let caller = CallerIdentity::for_target(Some(&resolved("did:web:resolved.example", verification)), None);
            assert_eq!(did_and_source(&caller), ("did:web:resolved.example", source.to_string()), "{verification:?}");
        }
    }

    #[test]
    fn the_resolved_caller_did_wins_over_a_did_the_body_asserts() {
        let caller = CallerIdentity::for_target(
            Some(&resolved("did:web:resolved.example", crate::surface_context::IdentityVerification::SourceAuth)),
            Some(&agent(Some("did:web:asserted.example"), None)),
        );
        assert_eq!(did_and_source(&caller), ("did:web:resolved.example", "gateway-computed".to_string()));
    }

    #[test]
    fn a_did_only_the_body_asserts_is_self_presented() {
        let caller = CallerIdentity::for_target(None, Some(&agent(Some("did:web:asserted.example"), None)));
        assert_eq!(did_and_source(&caller), ("did:web:asserted.example", "self-presented".to_string()));
    }

    #[test]
    fn a_caller_with_no_did_is_anonymous() {
        for agent_context in [None, Some(agent(None, None))] {
            let caller = CallerIdentity::for_target(None, agent_context.as_ref());
            assert_eq!(did_and_source(&caller), ("anonymous", "gateway-computed".to_string()));
        }
    }

    #[test]
    fn agent_dna_is_told_beside_the_did_it_came_with() {
        let source_auth = crate::surface_context::IdentityVerification::SourceAuth;
        for resolved_identity in [None, Some(resolved("did:web:caller.example", source_auth))] {
            let caller = CallerIdentity::for_target(
                resolved_identity.as_ref(),
                Some(&agent(Some("did:web:caller.example"), Some("uai:caller"))),
            );
            let headers = CallerHeaders::build(&caller, None);
            assert_eq!(header_value(&headers, CallerHeaders::CALLER_DNA_UAI), Some("uai:caller"), "{caller:?}");
        }
    }

    #[test]
    fn agent_dna_is_not_told_beside_a_did_it_did_not_come_with() {
        let source_auth = crate::surface_context::IdentityVerification::SourceAuth;
        for (resolved_identity, agent_did) in
            [(Some(resolved("did:web:resolved.example", source_auth)), Some("did:web:asserted.example")), (None, None)]
        {
            let caller =
                CallerIdentity::for_target(resolved_identity.as_ref(), Some(&agent(agent_did, Some("uai:asserted"))));
            let headers = CallerHeaders::build(&caller, None);
            assert_eq!(header_value(&headers, CallerHeaders::CALLER_DNA_UAI), None, "{caller:?}");
        }
    }

    /// Every header the gateway builds, and each DID identity header it sets,
    /// is a caller-info header, in any case, and so is the default caller key
    /// header, also spelled with `_`; no other header is.
    #[test]
    fn every_header_the_gateway_builds_is_a_caller_info_header() {
        let identity = make_identity(IdentitySource::SelfPresented);
        let built = CallerHeaders::build(&identity, Some("did:web:gateway.example"));
        for name in built
            .iter()
            .map(|(name, _)| name.as_str())
            .chain([
                CallerHeaders::CALLER_DNA_UAI,
                "X-DID-Identity",
                "X-DID-Signed-Identity",
                "x-caller-key",
                "x_caller_key",
            ])
        {
            assert!(CallerHeaders::is_caller_info_header(name), "{name}");
            assert!(CallerHeaders::is_caller_info_header(&name.to_uppercase()), "{name}");
        }
        for other in ["x-caller-context", "x-caller", "x-gateway-trace-id", "authorization"] {
            assert!(!CallerHeaders::is_caller_info_header(other), "{other}");
        }
    }
}
