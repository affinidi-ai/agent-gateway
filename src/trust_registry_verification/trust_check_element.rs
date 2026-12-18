//! Trust Check element — per-leg, per-trust-registry verification declared on
//! an Agent Surface and evaluated against a TRQP endpoint at request time.
//!
//! Persisted on `AccessPoint.trust_check_list` (caller leg) and on two
//! target-leg lists: `TransitPoint.trust_check_list`, run for requests the
//! managed agent sends through that Transit Point, and
//! `Target.trust_check_list`, run for the managed agent's own `a2a-proxy://`
//! target and for fabric send. This module owns the configuration shape and
//! the runtime result shape only.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Structured error surfaced by a Trust Check probe (per-element).
///
/// `code` is machine-readable and used both by OPA (via
/// `input.trust_check_results.<leg>[_].error.code`) and by Prometheus
/// `result` labelling. `message` carries a human-readable description
/// for audit / logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustCheckError {
    /// Machine-readable error code
    pub code: String,
    /// Human-readable error message
    pub message: String,
    /// The check failed before any trust registry was queried: the registry it
    /// names is unknown to the surface's tenant, or cannot be queried that way.
    /// Not part of the policy input.
    #[serde(skip)]
    pub registry_not_queried: bool,
    /// The registry's mediator refused the query, so the registry never saw
    /// it; recorded under the code of a refusal from the registry itself. Not
    /// part of the policy input.
    #[serde(skip)]
    pub refused_by_mediator: bool,
}

/// Per-element `name` cap: max code points (chars), not bytes.
pub const TRUST_CHECK_NAME_MAX_CODE_POINTS: usize = 64;

/// Per-element `id` cap: max code points (chars), not bytes. Kept separate
/// from `TRUST_CHECK_NAME_MAX_CODE_POINTS` because the two fields serve
/// different roles — `id` is Rego-addressable and audit-visible; `name` is
/// a free display label — even though today both caps are the same value.
pub const TRUST_CHECK_ID_MAX_CODE_POINTS: usize = 64;

/// Per-authority timeout of a multi-authority element. Fixed: such an
/// element cannot set `timeout_secs`.
pub const TRUST_CHECK_MULTI_AUTHORITY_TIMEOUT_SECS: u32 = 5;

/// TRQP query family supported in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrqpQueryType {
    /// "Is `entity_id` authorised by `authority_id` to perform `action`
    /// on `resource`?" — requires `action` and `resource` on the query;
    /// sent verbatim on the wire.
    Authorization,
    /// "Does `authority_id` recognise `entity_id`?" — `action` and
    /// `resource` are optional on the element. When absent or blank,
    /// the wire adapter defaults them to `"is"` / `"ownedAgent"` so
    /// 4-tuple-indexed registries still match the recognition record.
    /// A future custom-query mode will let the dashboard set these
    /// explicitly per element.
    Recognition,
}

/// TRQP query parameters. All values are template strings resolved against
/// the request context before dispatch; resolution rules land with the
/// executor in MR-2.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrqpQueryParams {
    /// Authority DID (or template) the query is asked against. Empty when
    /// `authority_ids` is set.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub authority_id: String,

    /// Authority DIDs (or templates) the query is asked against, each in its
    /// own TRQP query with its own result. Mutually exclusive with
    /// `authority_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_ids: Option<Vec<String>>,

    /// Entity DID (or template). Blank inherits the placement-derived
    /// subject DID at execution time.
    #[serde(default)]
    pub entity_id: String,

    /// Required for `query_type = authorization`; optional for
    /// `query_type = recognition` (the wire adapter defaults to `"is"`
    /// when absent or blank — see `TrqpQueryType::Recognition`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,

    /// Required for `query_type = authorization`; optional for
    /// `query_type = recognition` (the wire adapter defaults to
    /// `"ownedAgent"` when absent or blank — see
    /// `TrqpQueryType::Recognition`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// Trust Check configuration element. One per `(trust_registry, query_type)`
/// pair on a leg; duplicates are permitted (an OPA rule iterates with
/// `some r in input.trust_check_results.<leg>`).
///
/// `deny_unknown_fields` is deliberately **not** set: stored surfaces may
/// carry the legacy `phase` field from when the caller leg had two seams
/// (`pre_identity` / `post_identity`). The collapse to a single
/// post-identity caller seam drops the field from the struct; serde simply
/// ignores it on load, so existing on-disk configs keep deserialising
/// without a migration step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustCheckElement {
    /// Surface-unique element id. Required on the wire so a Rego rule can
    /// match a specific result on `input.trust_check_results.{caller|target}[]`
    /// (by id, not array index — element order is stored config). The dashboard
    /// generates this as a UUID at element creation and hides the field;
    /// operators editing the surface JSON directly may use any string.
    pub id: String,

    /// Foreign key into the trust-registries store.
    pub trust_registry_id: String,

    /// The register `query.authority_id` was picked from. Absent on a
    /// template and on an element not yet classified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_source: Option<super::authority_source::AuthoritySource>,

    /// The register each literal DID of `query.authority_ids` was picked
    /// from, keyed by DID. Templates never have an entry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub authority_sources: BTreeMap<String, super::authority_source::AuthoritySource>,

    pub query_type: TrqpQueryType,

    pub query: TrqpQueryParams,

    /// Optional per-element override of the TRQP request timeout.
    /// `None` (the default — the dashboard never emits this field) defers
    /// to the [`TrustRegistryListenerManager`] default timeout, which is
    /// the only timeout knob the trust-registry transport itself exposes.
    /// Operators editing the surface JSON directly may set a value to
    /// tighten the bound for a specific element; `Some(n)` wraps the TRQP
    /// call in `tokio::time::timeout(Duration::from_secs(n), …)` on top of
    /// the transport's own timeout. Refused on an element that sets
    /// `query.authority_ids`, whose authorities each wait
    /// [`TRUST_CHECK_MULTI_AUTHORITY_TIMEOUT_SECS`].
    ///
    /// [`TrustRegistryListenerManager`]: crate::trust_registries::communication::TrustRegistryListenerManager
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,

    /// Operator-visible label, optional, free UTF-8 text. Max
    /// [`TRUST_CHECK_NAME_MAX_CODE_POINTS`] code points; control / DEL /
    /// C1 / bidi-override codepoints are rejected by [`Self::validate`].
    /// Display-only — Rego must address results by `id`, not `name`.
    /// Mirrored onto [`TrustCheckResult::name`] by the executor at runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Whom the element asks about. Only a Transit Point's list may hold
    /// [`TrustCheckSubject::ManagedAgent`] elements.
    #[serde(default, skip_serializing_if = "TrustCheckSubject::is_target")]
    pub subject: TrustCheckSubject,
}

/// Whom a Trust Check element asks the trust registry about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustCheckSubject {
    /// The other side of the leg: the caller on the caller leg, the
    /// destination or Managed Agent target on the target leg.
    #[default]
    Target,
    /// The managed agent calling out through the Transit Point, by the DID it
    /// calls out under. Its results are `input.trust_check_results.managed_agent`.
    ManagedAgent,
}

impl TrustCheckSubject {
    pub fn is_target(&self) -> bool {
        *self == Self::Target
    }
}

/// Element-level validation errors raised by [`TrustCheckElement::validate`].
/// List-level errors (duplicate `id`) live on
/// [`crate::config::agent_surface::TrustCheckValidationError`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrustCheckElementValidationError {
    #[error("id must not be blank")]
    IdBlank,
    #[error("id exceeds {max} code points (got {got})")]
    IdTooLong { got: usize, max: usize },
    #[error("id contains control or bidi-override codepoints")]
    IdForbiddenChars,
    #[error("query.authority_id must not be blank")]
    AuthorityBlank,
    #[error("query.authority_id and query.authority_ids cannot both be set")]
    AuthorityBothSet,
    #[error("query.authority_ids must not be empty")]
    AuthoritiesEmpty,
    #[error("query.authority_ids[{index}] must not be blank")]
    AuthoritiesEntryBlank { index: usize },
    #[error("query.authority_ids[{index}] repeats an earlier entry")]
    AuthoritiesDuplicate { index: usize },
    #[error("authority_sources cannot be set without query.authority_ids")]
    AuthoritySourcesWithoutList,
    #[error("authority_source cannot be set when query.authority_ids is set; use authority_sources")]
    AuthoritySourceWithList,
    #[error("authority_sources holds a DID that query.authority_ids does not list")]
    AuthoritySourcesUnlisted,
    #[error("timeout_secs cannot be set when query.authority_ids is set")]
    AuthoritiesTimeoutSet,
    #[error("name exceeds {max} code points (got {got})")]
    NameTooLong { got: usize, max: usize },
    #[error("name contains control or bidi-override codepoints")]
    NameForbiddenChars,
}

impl TrustCheckElement {
    /// Validate the per-element invariants documented on the field comments.
    /// Called by the list-level walker on every PUT / PATCH and on hot
    /// reload from disk; the executor does not re-validate at request time.
    pub fn validate(&self) -> Result<(), TrustCheckElementValidationError> {
        if self.id.trim().is_empty() {
            return Err(TrustCheckElementValidationError::IdBlank);
        }
        let id_count = self.id.chars().count();
        if id_count > TRUST_CHECK_ID_MAX_CODE_POINTS {
            return Err(TrustCheckElementValidationError::IdTooLong {
                got: id_count,
                max: TRUST_CHECK_ID_MAX_CODE_POINTS,
            });
        }
        if self
            .id
            .chars()
            .any(is_forbidden_name_char)
        {
            return Err(TrustCheckElementValidationError::IdForbiddenChars);
        }
        self.validate_authorities()?;
        if let Some(name) = &self.name {
            let count = name.chars().count();
            if count > TRUST_CHECK_NAME_MAX_CODE_POINTS {
                return Err(TrustCheckElementValidationError::NameTooLong {
                    got: count,
                    max: TRUST_CHECK_NAME_MAX_CODE_POINTS,
                });
            }
            if name
                .chars()
                .any(is_forbidden_name_char)
            {
                return Err(TrustCheckElementValidationError::NameForbiddenChars);
            }
        }
        Ok(())
    }

    fn validate_authorities(&self) -> Result<(), TrustCheckElementValidationError> {
        let single_set = !self
            .query
            .authority_id
            .trim()
            .is_empty();
        let Some(authorities) = &self.query.authority_ids else {
            return if !single_set {
                Err(TrustCheckElementValidationError::AuthorityBlank)
            } else if !self
                .authority_sources
                .is_empty()
            {
                Err(TrustCheckElementValidationError::AuthoritySourcesWithoutList)
            } else {
                Ok(())
            };
        };
        if single_set {
            return Err(TrustCheckElementValidationError::AuthorityBothSet);
        }
        if self
            .authority_source
            .is_some()
        {
            return Err(TrustCheckElementValidationError::AuthoritySourceWithList);
        }
        if self.timeout_secs.is_some() {
            return Err(TrustCheckElementValidationError::AuthoritiesTimeoutSet);
        }
        if authorities.is_empty() {
            return Err(TrustCheckElementValidationError::AuthoritiesEmpty);
        }
        let mut seen = HashSet::with_capacity(authorities.len());
        for (index, authority) in authorities.iter().enumerate() {
            let authority = authority.trim();
            if authority.is_empty() {
                return Err(TrustCheckElementValidationError::AuthoritiesEntryBlank { index });
            }
            if !seen.insert(authority) {
                return Err(TrustCheckElementValidationError::AuthoritiesDuplicate { index });
            }
        }
        if self
            .authority_sources
            .keys()
            .any(|did| !authorities.contains(did))
        {
            return Err(TrustCheckElementValidationError::AuthoritySourcesUnlisted);
        }
        Ok(())
    }

    /// One single-authority element per listed authority, in configuration
    /// order, each keeping this element's `id`, taking its `authority_source`
    /// from `authority_sources` and waiting
    /// [`TRUST_CHECK_MULTI_AUTHORITY_TIMEOUT_SECS`]. A single-authority
    /// element is returned unchanged. An empty list, which validation
    /// refuses, yields one element with a blank `authority_id` so the
    /// executor fails it instead of the check producing no result.
    pub fn per_authority(&self) -> Vec<TrustCheckElement> {
        let Some(authorities) = &self.query.authority_ids else {
            return vec![self.clone()];
        };
        let for_authority = |authority: &String| TrustCheckElement {
            authority_source: self
                .authority_sources
                .get(authority)
                .copied(),
            authority_sources: BTreeMap::new(),
            query: TrqpQueryParams {
                authority_id: authority.clone(),
                authority_ids: None,
                ..self.query.clone()
            },
            timeout_secs: Some(TRUST_CHECK_MULTI_AUTHORITY_TIMEOUT_SECS),
            ..self.clone()
        };
        if authorities.is_empty() {
            return vec![for_authority(&String::new())];
        }
        authorities
            .iter()
            .map(for_authority)
            .collect()
    }
}

/// `elements` with every multi-authority element replaced by its
/// [`TrustCheckElement::per_authority`] expansion, in configuration order.
/// Borrows `elements` when none lists several authorities.
pub fn expand_authorities(elements: &[TrustCheckElement]) -> Cow<'_, [TrustCheckElement]> {
    if elements
        .iter()
        .all(|element| {
            element
                .query
                .authority_ids
                .is_none()
        })
    {
        return Cow::Borrowed(elements);
    }
    Cow::Owned(
        elements
            .iter()
            .flat_map(TrustCheckElement::per_authority)
            .collect(),
    )
}

/// True for codepoints disallowed in a `TrustCheckElement.name`: every
/// Unicode control character (C0 `U+0000–U+001F`, DEL `U+007F`, C1
/// `U+0080–U+009F`) plus the bidi-override range (`U+202A–U+202E`,
/// `U+2066–U+2069`) which is not classified as control but can rewrite
/// the visual order of an operator-facing label.
fn is_forbidden_name_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Runtime result for a single Trust Check element, serialised into
/// `PolicyInput.trust_check_results` for OPA consumption.
/// `ok = false` with `error.code = NOT_RECOGNIZED` / `NOT_AUTHORIZED`
/// is a clean negative TRQP response (the registry answered "no");
/// `ok = false` with any other `error.code` is a stage failure (timeout,
/// transport, template resolution, problem-report, parse error, etc.).
///
/// The `authority_id` / `entity_id` / `action` / `resource` fields carry
/// the **evaluated** TRQP query as it was actually sent to the registry
/// (or would have been, on a pre-dispatch failure). `action` / `resource`
/// are always populated — for recognition queries with no operator-set
/// value the wire defaults (`"is"` / `"ownedAgent"`, see
/// [`crate::trust_registry_verification::trqp_adapter::RECOGNITION_DEFAULT_ACTION`])
/// are filled in so Rego rules see the same tuple the registry saw.
/// `query_resolved = true` means every template placeholder in the
/// source element resolved; `false` means the executor fell back to the
/// raw template strings because resolution failed
/// (`TEMPLATE_RESOLUTION_FAILED`) or the target's agent card was
/// unavailable (`AGENT_CARD_UNAVAILABLE`).
///
/// `authority_id` / `entity_id` are `Option<String>` because the two
/// "unavailable" codes emitted by the outbound target-leg pre-check
/// (`AGENT_CARD_UNAVAILABLE`, `TRUST_REGISTRY_METADATA_UNAVAILABLE`)
/// carry no meaningful value for these fields — the pipeline never got
/// as far as resolving them and the raw template strings would be noise,
/// not signal. Every other path (success, clean deny, transport / parse
/// / timeout / problem-report failures, and `TEMPLATE_RESOLUTION_FAILED`)
/// keeps setting them to `Some(...)` with either the resolved value or
/// the raw template string. Serialized with
/// `#[serde(skip_serializing_if = "Option::is_none")]`, so the wire
/// simply omits the fields on the two "unavailable" paths.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrustCheckResult {
    /// Mirrors [`TrustCheckElement::id`] so a Rego rule can address a
    /// specific result via `input.trust_check_results.{caller|target}[]`
    /// without depending on array index (element order is stored config,
    /// not a stable contract). Always present on the wire. An element that
    /// lists several authorities yields one result per authority, all with
    /// this `id` and each with its own `authority_id`, except the codes that
    /// omit it (see `docs/POLICY.md#several-authorities-in-one-query`).
    pub id: String,
    pub trust_registry_id: String,
    pub query_type: TrqpQueryType,
    pub ok: bool,
    pub error: Option<TrustCheckError>,
    /// Mirrors [`TrustCheckElement::name`] from the element that produced
    /// this result. Display-only — Rego addresses by `id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Evaluated TRQP authority as it was actually sent (or would have
    /// been sent, on a pre-dispatch failure). `Some(post-substitution)`
    /// when `query_resolved = true`; `Some(raw template)` on
    /// `TEMPLATE_RESOLUTION_FAILED`; `None` on `AGENT_CARD_UNAVAILABLE`
    /// / `TRUST_REGISTRY_METADATA_UNAVAILABLE`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,

    /// Evaluated TRQP entity; same resolution semantics as
    /// `authority_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,

    /// Evaluated TRQP action, always present. Post template substitution
    /// when `query_resolved = true`; raw template string when
    /// `query_resolved = false`. Recognition queries with no
    /// operator-set value are filled with the wire default (`"is"`).
    pub action: String,

    /// Evaluated TRQP resource, always present. Same semantics as
    /// `action`; recognition default is `"ownedAgent"`.
    pub resource: String,

    /// `true` when every template placeholder resolved. `false` when
    /// the executor fell back to the raw template strings because
    /// resolution failed (`TEMPLATE_RESOLUTION_FAILED`) or the target's
    /// agent card / TR metadata extension was unavailable
    /// (`AGENT_CARD_UNAVAILABLE` / `TRUST_REGISTRY_METADATA_UNAVAILABLE`).
    pub query_resolved: bool,
}

/// `input.trust_check_results` block as seen by OPA: per-leg result lists,
/// each preserving the configured order from the matching `trust_check_list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TrustCheckResultsContext {
    pub caller: Vec<TrustCheckResult>,
    pub target: Vec<TrustCheckResult>,
    /// A Transit Point's managed-agent elements; absent from policy input
    /// when the Transit Point has none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub managed_agent: Vec<TrustCheckResult>,
}

/// Trust Check codes for a query its trust registry never answered.
const UNANSWERED_CODES: [&str; 3] = [
    super::trust_check_executor::TRUST_REGISTRY_UNREACHABLE,
    super::trust_check_executor::QUERY_FAILED,
    super::trust_check_executor::QUERY_TIMEOUT,
];

/// The reason a caller is told when a policy refuses it without a reason of its
/// own (none, or [`crate::policies::opa::DEFAULT_DENY_REASON`]) and a Trust
/// Check about the caller got no answer from its trust registry: "trust
/// registry could not be reached (`<code>`)". Only caller-leg and managed-agent
/// checks count, never a target-leg one, which concerns the operator's own
/// registry rather than the caller. Only the code is given, never the check's
/// detail. `None` when the policy gave a reason or no such check went
/// unanswered.
pub fn unreachable_registry_reason(
    policy_reason: Option<&str>,
    results: Option<&TrustCheckResultsContext>,
) -> Option<String> {
    let policy_gave_reason =
        policy_reason.is_some_and(|reason| !reason.is_empty() && reason != crate::policies::opa::DEFAULT_DENY_REASON);
    if policy_gave_reason {
        return None;
    }
    let results = results?;
    results
        .caller
        .iter()
        .chain(&results.managed_agent)
        .filter_map(|result| result.error.as_ref())
        .filter(|error| !error.registry_not_queried)
        .find(|error| error.refused_by_mediator || UNANSWERED_CODES.contains(&error.code.as_str()))
        .map(|error| format!("trust registry could not be reached ({})", error.code))
}

/// Placement-derived leg label. Threaded from the runtime call site to the
/// audit/observability layer; never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustCheckLeg {
    /// `AccessPoint.trust_check_list` — caller-side verification.
    Caller,
    /// Target-side verification: the routed Transit Point's
    /// `trust_check_list` on the outbound path, or `Target.trust_check_list`
    /// for an `a2a-proxy://` target and fabric send.
    Target,
    /// A Transit Point's managed-agent elements, which ask about the managed
    /// agent calling out through it: the self recognition check.
    ManagedAgent,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_query(authority: &str) -> TrqpQueryParams {
        TrqpQueryParams {
            authority_id: authority.to_string(),
            authority_ids: None,
            entity_id: "{{input.caller.did}}".to_string(),
            action: None,
            resource: None,
        }
    }

    fn elem_with_name(
        id: &str,
        name: Option<&str>,
    ) -> TrustCheckElement {
        TrustCheckElement {
            id: id.to_string(),
            trust_registry_id: "tr-x".to_string(),
            authority_source: None,
            authority_sources: BTreeMap::new(),
            query_type: TrqpQueryType::Recognition,
            query: base_query("did:a"),
            timeout_secs: None,
            name: name.map(str::to_string),
            subject: Default::default(),
        }
    }

    #[test]
    fn element_round_trips_with_authorization_query() {
        let elem = TrustCheckElement {
            id: "tc-1".to_string(),
            trust_registry_id: "tr-a".to_string(),
            authority_source: None,
            authority_sources: BTreeMap::new(),
            query_type: TrqpQueryType::Authorization,
            query: TrqpQueryParams {
                authority_ids: None,
                authority_id: "{{input.caller.gateway.did}}".to_string(),
                entity_id: "{{input.caller.did}}".to_string(),
                action: Some("invoke".to_string()),
                resource: Some("{{input.http.path}}".to_string()),
            },
            timeout_secs: Some(5),
            name: None,
            subject: Default::default(),
        };
        let json = serde_json::to_value(&elem).unwrap();
        assert_eq!(json["query_type"], "authorization");
        assert_eq!(json["query"]["action"], "invoke");
        let back: TrustCheckElement = serde_json::from_value(json).unwrap();
        assert_eq!(back, elem);
    }

    #[test]
    fn recognition_query_omits_action_and_resource_on_wire() {
        let elem = TrustCheckElement {
            id: "tc-2".to_string(),
            trust_registry_id: "tr-b".to_string(),
            authority_source: None,
            authority_sources: BTreeMap::new(),
            query_type: TrqpQueryType::Recognition,
            query: TrqpQueryParams {
                authority_ids: None,
                authority_id: "{{input.target.gateway.did}}".to_string(),
                entity_id: "{{input.target.did}}".to_string(),
                action: None,
                resource: None,
            },
            timeout_secs: None,
            name: None,
            subject: Default::default(),
        };
        let json = serde_json::to_value(&elem).unwrap();
        assert!(
            json["query"]
                .get("action")
                .is_none()
        );
        assert!(
            json["query"]
                .get("resource")
                .is_none()
        );
        let back: TrustCheckElement = serde_json::from_value(json).unwrap();
        assert_eq!(back, elem);
    }

    #[test]
    fn timeout_defaults_to_none_when_absent() {
        let v = json!({
            "id": "tc-3",
            "trust_registry_id": "tr-c",
            "query_type": "recognition",
            "query": { "authority_id": "did:a", "entity_id": "did:e" }
        });
        let elem: TrustCheckElement = serde_json::from_value(v).unwrap();
        assert_eq!(elem.timeout_secs, None);
    }

    #[test]
    fn timeout_round_trips_as_some_when_set() {
        let v = json!({
            "id": "tc-3b",
            "trust_registry_id": "tr-c",
            "query_type": "recognition",
            "query": { "authority_id": "did:a", "entity_id": "did:e" },
            "timeout_secs": 7
        });
        let elem: TrustCheckElement = serde_json::from_value(v).unwrap();
        assert_eq!(elem.timeout_secs, Some(7));
        let back = serde_json::to_value(&elem).unwrap();
        assert_eq!(back["timeout_secs"], 7);
    }

    #[test]
    fn timeout_omitted_from_wire_when_none() {
        let elem = TrustCheckElement {
            id: "tc-3c".to_string(),
            trust_registry_id: "tr-c".to_string(),
            authority_source: None,
            authority_sources: BTreeMap::new(),
            query_type: TrqpQueryType::Recognition,
            query: TrqpQueryParams {
                authority_ids: None,
                authority_id: "did:a".to_string(),
                entity_id: "did:e".to_string(),
                action: None,
                resource: None,
            },
            timeout_secs: None,
            name: None,
            subject: Default::default(),
        };
        let v = serde_json::to_value(&elem).unwrap();
        assert!(
            v.get("timeout_secs")
                .is_none(),
            "None must be omitted on the wire so the TR transport default applies"
        );
    }

    #[test]
    fn unknown_query_type_is_rejected() {
        let v = json!({
            "id": "tc-4",
            "trust_registry_id": "tr-c",
            "query_type": "delegation",
            "query": { "authority_id": "did:a", "entity_id": "did:e" }
        });
        assert!(serde_json::from_value::<TrustCheckElement>(v).is_err());
    }

    #[test]
    fn legacy_phase_field_is_ignored_on_load() {
        let v = json!({
            "id": "tc-5",
            "trust_registry_id": "tr-c",
            "query_type": "recognition",
            "query": { "authority_id": "did:a", "entity_id": "did:e" },
            "phase": "pre_identity"
        });
        let elem: TrustCheckElement =
            serde_json::from_value(v).expect("stored configs may carry a legacy `phase` field");
        assert_eq!(elem.id, "tc-5");
        let back = serde_json::to_value(&elem).unwrap();
        assert!(back.get("phase").is_none(), "re-serialised element must not echo the legacy phase field");
    }

    #[test]
    fn results_context_serializes_both_legs_even_when_empty() {
        let ctx = TrustCheckResultsContext::default();
        let v = serde_json::to_value(&ctx).unwrap();
        assert_eq!(v, json!({ "caller": [], "target": [] }));
    }

    #[test]
    fn result_with_clean_denial_keeps_error_null() {
        let r = TrustCheckResult {
            id: "tc-r1".to_string(),
            trust_registry_id: "tr-a".to_string(),
            query_type: TrqpQueryType::Authorization,
            ok: false,
            error: None,
            name: None,
            authority_id: Some("did:example:auth".to_string()),
            entity_id: Some("did:example:agent".to_string()),
            action: "invoke".to_string(),
            resource: "tool:x".to_string(),
            query_resolved: true,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"], serde_json::Value::Null);
        assert_eq!(v["id"], "tc-r1");
        assert!(v.get("name").is_none(), "None name must be omitted on the wire");
        assert_eq!(v["authority_id"], "did:example:auth");
        assert_eq!(v["entity_id"], "did:example:agent");
        assert_eq!(v["action"], "invoke");
        assert_eq!(v["resource"], "tool:x");
        assert_eq!(v["query_resolved"], true);
    }

    #[test]
    fn result_always_serialises_action_and_resource() {
        // A recognition result whose element omits action/resource is
        // still serialised with both fields — the wire defaults
        // (`"is"` / `"ownedAgent"`) are filled in by the executor before
        // constructing the result, so Rego rules see the same tuple the
        // registry saw.
        let r = TrustCheckResult {
            id: "tc-r2".to_string(),
            trust_registry_id: "tr-a".to_string(),
            query_type: TrqpQueryType::Recognition,
            ok: true,
            error: None,
            name: Some("primary registry".to_string()),
            authority_id: Some("did:example:auth".to_string()),
            entity_id: Some("did:example:agent".to_string()),
            action: "is".to_string(),
            resource: "ownedAgent".to_string(),
            query_resolved: true,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["id"], "tc-r2");
        assert_eq!(v["name"], "primary registry");
        assert_eq!(v["action"], "is", "action must always be present on the wire");
        assert_eq!(v["resource"], "ownedAgent", "resource must always be present on the wire");
        assert_eq!(v["query_resolved"], true);
    }

    #[test]
    fn serde_default_name_omits_field_on_wire() {
        let elem = elem_with_name("tc-n0", None);
        let v = serde_json::to_value(&elem).unwrap();
        assert!(v.get("name").is_none(), "None must be omitted on the wire so the dashboard never sees a stray field");
    }

    #[test]
    fn serde_round_trips_name() {
        let elem = elem_with_name("tc-n1", Some("internal registry"));
        let v = serde_json::to_value(&elem).unwrap();
        assert_eq!(v["name"], "internal registry");
        let back: TrustCheckElement = serde_json::from_value(v).unwrap();
        assert_eq!(back, elem);
    }

    #[test]
    fn validate_accepts_minimal_element() {
        let elem = elem_with_name("tc-ok", None);
        assert_eq!(elem.validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_blank_authority() {
        let mut elem = elem_with_name("tc-bad", None);
        elem.query.authority_id = "   ".to_string();
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::AuthorityBlank));
    }

    #[test]
    fn validate_rejects_empty_id() {
        let elem = elem_with_name("", None);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::IdBlank));
    }

    #[test]
    fn validate_rejects_whitespace_only_id() {
        let elem = elem_with_name("   ", None);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::IdBlank));
    }

    #[test]
    fn validate_accepts_64_codepoint_id() {
        let elem = elem_with_name(&"a".repeat(64), None);
        assert_eq!(elem.validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_id_over_64_codepoints() {
        let elem = elem_with_name(&"a".repeat(65), None);
        assert_eq!(
            elem.validate(),
            Err(TrustCheckElementValidationError::IdTooLong {
                got: 65,
                max: TRUST_CHECK_ID_MAX_CODE_POINTS,
            })
        );
    }

    #[test]
    fn validate_rejects_id_with_c0_control() {
        let elem = elem_with_name("tc\u{0007}id", None);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::IdForbiddenChars));
    }

    #[test]
    fn validate_rejects_id_with_bidi_override() {
        let elem = elem_with_name("tc\u{202E}id", None);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::IdForbiddenChars));
    }

    #[test]
    fn validate_accepts_64_codepoint_emoji_name() {
        let elem = elem_with_name("tc-emoji", Some(&"\u{1F642}".repeat(64)));
        assert_eq!(elem.validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_name_over_64_codepoints() {
        let elem = elem_with_name("tc-long", Some(&"\u{1F642}".repeat(65)));
        assert_eq!(
            elem.validate(),
            Err(TrustCheckElementValidationError::NameTooLong {
                got: 65,
                max: TRUST_CHECK_NAME_MAX_CODE_POINTS,
            })
        );
    }

    #[test]
    fn validate_rejects_name_with_c0_control() {
        let elem = elem_with_name("tc-ctrl", Some("\u{0007}foo"));
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::NameForbiddenChars));
    }

    #[test]
    fn validate_rejects_name_with_bidi_override() {
        let elem = elem_with_name("tc-bidi", Some("foo\u{202E}bar"));
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::NameForbiddenChars));
    }

    fn multi(authorities: &[&str]) -> TrustCheckElement {
        let mut elem = elem_with_name("authority-recognised", None);
        elem.query.authority_id = String::new();
        elem.query.authority_ids = Some(
            authorities
                .iter()
                .map(|a| a.to_string())
                .collect(),
        );
        elem
    }

    #[test]
    fn multi_authority_element_round_trips_without_authority_id() {
        let v = json!({
            "id": "authority-recognised",
            "trust_registry_id": "tr-main",
            "query_type": "recognition",
            "query": {
                "authority_ids": ["did:web:authority-a", "did:web:authority-b"],
                "entity_id": "{{input.caller.did}}"
            },
            "authority_sources": { "did:web:authority-a": "authority" }
        });
        let elem: TrustCheckElement = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(elem.query.authority_id, "");
        assert_eq!(elem.validate(), Ok(()));
        assert_eq!(serde_json::to_value(&elem).unwrap(), v);
    }

    #[test]
    fn single_authority_element_serialises_as_before() {
        let v = serde_json::to_value(elem_with_name("tc", None)).unwrap();
        assert_eq!(v["query"]["authority_id"], "did:a");
        assert!(
            v["query"]
                .get("authority_ids")
                .is_none()
        );
        assert!(
            v.get("authority_sources")
                .is_none()
        );
    }

    #[test]
    fn validate_accepts_a_long_authority_list() {
        let dids: Vec<String> = (0..100)
            .map(|i| format!("did:web:authority-{i}"))
            .collect();
        let refs: Vec<&str> = dids
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(multi(&refs).validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_both_authority_fields() {
        let mut elem = multi(&["did:web:authority-a"]);
        elem.query.authority_id = "did:web:authority-b".to_string();
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::AuthorityBothSet));
    }

    #[test]
    fn validate_rejects_neither_authority_field() {
        let mut elem = elem_with_name("tc", None);
        elem.query.authority_id = String::new();
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::AuthorityBlank));
    }

    #[test]
    fn validate_rejects_authority_sources_without_authority_list() {
        use crate::trust_registry_verification::authority_source::AuthoritySource;

        let mut elem = elem_with_name("tc", None);
        elem.authority_sources
            .insert("did:a".to_string(), AuthoritySource::Authority);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::AuthoritySourcesWithoutList));
    }

    #[test]
    fn validate_rejects_authority_source_beside_authority_list() {
        use crate::trust_registry_verification::authority_source::AuthoritySource;

        let mut elem = multi(&["did:web:authority-a"]);
        elem.authority_source = Some(AuthoritySource::Authority);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::AuthoritySourceWithList));
    }

    #[test]
    fn validate_rejects_authority_sources_entry_not_in_authority_list() {
        use crate::trust_registry_verification::authority_source::AuthoritySource;

        let mut elem = multi(&["did:web:authority-a"]);
        elem.authority_sources
            .insert("did:web:authority-a".to_string(), AuthoritySource::Authority);
        assert_eq!(elem.validate(), Ok(()));
        elem.authority_sources
            .insert("did:web:authority-b".to_string(), AuthoritySource::Authority);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::AuthoritySourcesUnlisted));
    }

    #[test]
    fn validate_rejects_empty_authority_list() {
        assert_eq!(multi(&[]).validate(), Err(TrustCheckElementValidationError::AuthoritiesEmpty));
    }

    #[test]
    fn validate_rejects_blank_authority_entry() {
        assert_eq!(
            multi(&["did:web:authority-a", "  "]).validate(),
            Err(TrustCheckElementValidationError::AuthoritiesEntryBlank { index: 1 })
        );
    }

    #[test]
    fn validate_rejects_duplicate_authority_entry() {
        assert_eq!(
            multi(&["did:web:authority-a", "did:web:authority-b", " did:web:authority-a"]).validate(),
            Err(TrustCheckElementValidationError::AuthoritiesDuplicate { index: 2 })
        );
    }

    #[test]
    fn per_authority_expands_in_order_with_default_timeout() {
        let expanded = multi(&["did:web:authority-a", "did:web:authority-b"]).per_authority();
        let authorities: Vec<&str> = expanded
            .iter()
            .map(|e| e.query.authority_id.as_str())
            .collect();
        assert_eq!(authorities, ["did:web:authority-a", "did:web:authority-b"]);
        assert!(expanded.iter().all(|e| {
            e.id == "authority-recognised"
                && e.query
                    .authority_ids
                    .is_none()
                && e.timeout_secs == Some(TRUST_CHECK_MULTI_AUTHORITY_TIMEOUT_SECS)
        }));
    }

    #[test]
    fn per_authority_takes_each_source_from_the_authority_sources_map() {
        use crate::trust_registry_verification::authority_source::AuthoritySource;

        let mut elem = multi(&["did:web:authority-a", "did:web:authority-b"]);
        elem.authority_sources
            .insert("did:web:authority-a".to_string(), AuthoritySource::Authority);
        let sources: Vec<_> = elem
            .per_authority()
            .into_iter()
            .map(|e| (e.authority_source, e.authority_sources.is_empty()))
            .collect();
        assert_eq!(sources, [(Some(AuthoritySource::Authority), true), (None, true)]);
    }

    #[test]
    fn validate_rejects_timeout_on_authority_list() {
        let mut elem = multi(&["did:web:authority-a"]);
        elem.timeout_secs = Some(2);
        assert_eq!(elem.validate(), Err(TrustCheckElementValidationError::AuthoritiesTimeoutSet));
    }

    #[test]
    fn validate_keeps_timeout_on_single_authority_element() {
        let mut elem = elem_with_name("tc", None);
        elem.timeout_secs = Some(2);
        assert_eq!(elem.validate(), Ok(()));
    }

    #[test]
    fn per_authority_leaves_a_single_authority_element_unchanged() {
        let elem = elem_with_name("tc", None);
        assert_eq!(elem.per_authority(), vec![elem.clone()]);
        assert!(matches!(expand_authorities(std::slice::from_ref(&elem)), Cow::Borrowed(_)));
    }

    #[test]
    fn expand_authorities_flattens_mixed_lists_in_order() {
        let single = elem_with_name("single", None);
        let elements = [multi(&["did:web:authority-a", "did:web:authority-b"]), single];
        let expanded = expand_authorities(&elements);
        let pairs: Vec<(&str, &str)> = expanded
            .iter()
            .map(|e| (e.id.as_str(), e.query.authority_id.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("authority-recognised", "did:web:authority-a"),
                ("authority-recognised", "did:web:authority-b"),
                ("single", "did:a")
            ]
        );
    }
}

#[cfg(test)]
mod unreachable_registry_reason_tests {
    use super::*;

    fn result(error: Option<(&str, &str)>) -> TrustCheckResult {
        TrustCheckResult {
            id: "check".to_string(),
            trust_registry_id: "tr-a".to_string(),
            query_type: TrqpQueryType::Recognition,
            ok: error.is_none(),
            error: error.map(|(code, message)| TrustCheckError {
                registry_not_queried: false,
                refused_by_mediator: false,
                code: code.to_string(),
                message: message.to_string(),
            }),
            name: None,
            authority_id: None,
            entity_id: None,
            action: "is".to_string(),
            resource: "ownedAgent".to_string(),
            query_resolved: true,
        }
    }

    fn caller_results(errors: &[Option<(&str, &str)>]) -> TrustCheckResultsContext {
        TrustCheckResultsContext {
            caller: errors
                .iter()
                .map(|error| result(*error))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_refusal_without_a_reason_names_the_check_that_got_no_answer() {
        for code in ["TRUST_REGISTRY_UNREACHABLE", "QUERY_FAILED", "QUERY_TIMEOUT"] {
            let results = caller_results(&[None, Some((code, "internal detail"))]);

            assert_eq!(
                unreachable_registry_reason(None, Some(&results)),
                Some(format!("trust registry could not be reached ({code})"))
            );
        }
    }

    #[test]
    fn the_default_deny_reason_counts_as_no_reason() {
        let results = caller_results(&[Some(("TRUST_REGISTRY_UNREACHABLE", "detail"))]);

        assert_eq!(
            unreachable_registry_reason(Some(crate::policies::opa::DEFAULT_DENY_REASON), Some(&results)),
            Some("trust registry could not be reached (TRUST_REGISTRY_UNREACHABLE)".to_string())
        );
    }

    #[test]
    fn a_reason_the_policy_gave_wins() {
        let results = caller_results(&[Some(("TRUST_REGISTRY_UNREACHABLE", "detail"))]);

        assert_eq!(unreachable_registry_reason(Some("caller is not trusted"), Some(&results)), None);
    }

    #[test]
    fn checks_that_were_answered_give_no_reason() {
        let answered =
            caller_results(&[None, Some(("NOT_RECOGNIZED", "no")), Some(("TRUST_REGISTRY_PROBLEM_REPORT", "x"))]);

        assert_eq!(unreachable_registry_reason(None, Some(&answered)), None);
        assert_eq!(unreachable_registry_reason(None, None), None);
    }

    #[test]
    fn a_target_check_without_an_answer_is_never_named() {
        let target = TrustCheckResultsContext {
            target: vec![result(Some(("QUERY_TIMEOUT", "slow")))],
            ..Default::default()
        };

        assert_eq!(unreachable_registry_reason(None, Some(&target)), None);
    }

    #[test]
    fn a_check_whose_registry_was_never_queried_is_never_named() {
        let mut unknown = result(Some(("TRUST_REGISTRY_UNREACHABLE", "trust registry 'tr-gone' not found")));
        if let Some(error) = unknown.error.as_mut() {
            error.registry_not_queried = true;
        }
        let caller = TrustCheckResultsContext {
            caller: vec![unknown.clone()],
            ..Default::default()
        };
        let with_an_outage = TrustCheckResultsContext {
            caller: vec![unknown, result(Some(("QUERY_TIMEOUT", "exceeded 2s budget")))],
            ..Default::default()
        };

        assert_eq!(unreachable_registry_reason(None, Some(&caller)), None);
        assert_eq!(
            unreachable_registry_reason(None, Some(&with_an_outage)),
            Some("trust registry could not be reached (QUERY_TIMEOUT)".to_string()),
            "a registry that did not answer is still named"
        );
    }

    #[test]
    fn a_query_the_mediator_refused_is_named_but_a_refusal_from_the_registry_is_not() {
        let mut mediator = result(Some(("TRUST_REGISTRY_PROBLEM_REPORT", "mediator refused [e.p.limits.queue.peer]")));
        if let Some(error) = mediator.error.as_mut() {
            error.refused_by_mediator = true;
        }
        let refused_by_the_mediator = TrustCheckResultsContext {
            caller: vec![mediator],
            ..Default::default()
        };
        let refused_by_the_registry = TrustCheckResultsContext {
            caller: vec![result(Some(("TRUST_REGISTRY_PROBLEM_REPORT", "[e.p.trust.denied] no")))],
            ..Default::default()
        };

        assert_eq!(
            unreachable_registry_reason(None, Some(&refused_by_the_mediator)),
            Some("trust registry could not be reached (TRUST_REGISTRY_PROBLEM_REPORT)".to_string())
        );
        assert_eq!(unreachable_registry_reason(None, Some(&refused_by_the_registry)), None);
    }

    #[test]
    fn a_managed_agent_check_without_an_answer_counts_too() {
        let managed_agent = TrustCheckResultsContext {
            managed_agent: vec![result(Some(("QUERY_FAILED", "send")))],
            ..Default::default()
        };

        assert_eq!(
            unreachable_registry_reason(None, Some(&managed_agent)),
            Some("trust registry could not be reached (QUERY_FAILED)".to_string())
        );
    }
}
