//! Appliance-wide (global) policy assignments: reusable policies enforced on
//! **every** object of a plane (every gateway, or every agent surface),
//! independent of each object's own OPA configuration. Evaluated deny-overrides
//! alongside the per-object policies at the enforcement point.

use crate::policies::policy_definitions::{FileSystemPolicyDefinitionStore, PolicyType, content_hash};
use crate::storage::filesystem::{StorableEntity, StorageBackend, rwlock_storage};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tracing::{error, warn};

/// The fixed document id — there is exactly one global-assignments document.
const GLOBAL_DOC_ID: &str = "global";

/// The two policy planes that can be enforced appliance-wide.
pub const PLANE_GATEWAY: &str = "gateway";
pub const PLANE_AGENT_SURFACE: &str = "agent_surface";

/// One globally-enforced policy assignment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GlobalAssignment {
    /// Stored policy-definition id enforced globally for the plane.
    pub policy_id: String,
    /// When true the policy is evaluated and recorded but **not** enforced (a
    /// would-be deny is logged and the request proceeds) — for safe rollout.
    #[serde(default)]
    pub monitor_only: bool,
}

/// Appliance-wide policy assignments, keyed by plane (`gateway`,
/// `agent_surface`). Persisted as a single document.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct GlobalPolicyAssignments {
    /// Ordered assignments per plane. A missing/empty key means no global policy
    /// is enforced for that plane.
    #[serde(default)]
    pub assignments: HashMap<String, Vec<GlobalAssignment>>,
}

impl GlobalPolicyAssignments {
    /// Whether any assignment (across all planes) references `policy_id` — used
    /// to recompile the global set when a referenced policy definition changes.
    pub fn references_policy(
        &self,
        policy_id: &str,
    ) -> bool {
        self.assignments
            .values()
            .flatten()
            .any(|a| a.policy_id == policy_id)
    }

    /// Drop every assignment of `policy_id` across all planes, removing planes
    /// left empty. Returns whether anything was removed.
    pub fn remove_policy(
        &mut self,
        policy_id: &str,
    ) -> bool {
        let before = self
            .assignments
            .values()
            .map(Vec::len)
            .sum::<usize>();
        for list in self.assignments.values_mut() {
            list.retain(|a| a.policy_id != policy_id);
        }
        self.assignments
            .retain(|_, list| !list.is_empty());
        let after = self
            .assignments
            .values()
            .map(Vec::len)
            .sum::<usize>();
        after != before
    }

    /// The planes that enforce `policy_id` appliance-wide — used to report a
    /// policy's blast radius.
    pub fn planes_enforcing(
        &self,
        policy_id: &str,
    ) -> Vec<String> {
        self.assignments
            .iter()
            .filter(|(_, list)| {
                list.iter()
                    .any(|a| a.policy_id == policy_id)
            })
            .map(|(plane, _)| plane.clone())
            .collect()
    }
}

/// The Rego query path for a plane, or `None` for an unknown plane.
fn plane_query(plane: &str) -> Option<String> {
    let pkg = match plane {
        PLANE_GATEWAY => super::GATEWAY_POLICY_PACKAGE,
        PLANE_AGENT_SURFACE => super::SURFACE_POLICY_PACKAGE,
        _ => return None,
    };
    Some(format!("data.{}.allow", pkg))
}

/// The policy type a plane's definitions must declare.
pub fn plane_policy_type(plane: &str) -> Option<PolicyType> {
    match plane {
        PLANE_GATEWAY => Some(PolicyType::Gateway),
        PLANE_AGENT_SURFACE => Some(PolicyType::AgentSurface),
        _ => None,
    }
}

/// Row wrapper so the single global-assignments document can be stored via the
/// id-keyed [`StorableEntity`] filesystem backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GlobalPolicyDocument {
    #[serde(default = "global_doc_id")]
    id: String,
    #[serde(flatten)]
    assignments: GlobalPolicyAssignments,
}

fn global_doc_id() -> String {
    GLOBAL_DOC_ID.to_string()
}

impl StorableEntity for GlobalPolicyDocument {
    fn id(&self) -> &str {
        &self.id
    }
}

/// File-based store for the single global policy-assignments document.
pub struct FileSystemGlobalPolicyStore {
    storage: Box<dyn StorageBackend<GlobalPolicyDocument>>,
    /// Held by [`Self::update`] from reading the assignments until the change
    /// is recorded, so concurrent changes neither lose one another nor record
    /// against a stale version.
    writes: tokio::sync::Mutex<()>,
}

impl FileSystemGlobalPolicyStore {
    pub async fn new(storage_dir: String) -> Result<Self> {
        let storage = rwlock_storage(PathBuf::from(storage_dir), "global_policy").await?;
        Ok(Self {
            storage,
            writes: tokio::sync::Mutex::new(()),
        })
    }

    /// Applies `edit` to the stored assignments and, when it reports a
    /// change, saves them and records the policies attached, detached or
    /// switched through `source`. Returns the saved assignments, or `None`
    /// when `edit` changed nothing.
    pub async fn update(
        &self,
        edit: impl FnOnce(&mut GlobalPolicyAssignments) -> bool,
        source: crate::audit::events::PolicyChangeSource,
    ) -> Result<Option<GlobalPolicyAssignments>> {
        let _write = self.writes.lock().await;
        let before = self.get().await;
        let mut after = before.clone();
        if !edit(&mut after) {
            return Ok(None);
        }
        self.save(after.clone())
            .await?;
        crate::audit::policy_changes::assignments_written(&before, &after, source).await;
        Ok(Some(after))
    }

    /// Reconcile the in-memory cache with the shared-storage directory, so a
    /// node promoted from standby enforces the active writer's latest
    /// appliance-wide assignments rather than a stale boot snapshot.
    pub async fn refresh_from_disk(&self) -> Result<()> {
        self.storage
            .refresh_from_disk()
            .await
    }

    /// Load the current assignments (empty when none have been saved yet).
    pub async fn get(&self) -> GlobalPolicyAssignments {
        self.storage
            .get(GLOBAL_DOC_ID)
            .await
            .ok()
            .flatten()
            .map(|d| d.assignments)
            .unwrap_or_default()
    }

    /// Replace the assignments document.
    pub async fn save(
        &self,
        assignments: GlobalPolicyAssignments,
    ) -> Result<()> {
        self.storage
            .save(&GlobalPolicyDocument {
                id: GLOBAL_DOC_ID.to_string(),
                assignments,
            })
            .await
    }
}

/// One compiled globally-enforced policy plus its attestation evidence.
struct GlobalCompiledPolicy {
    engine: regorus::Engine,
    defines_caller_rule: bool,
    monitor_only: bool,
    policy_id: String,
    policy_name: String,
    version: Option<u32>,
    content_hash: String,
}

/// The compiled global set for one plane. `broken` is set when an **enforced**
/// (non-monitor) member could not be resolved/compiled, so the whole plane
/// fails closed at evaluation.
struct GlobalSet {
    policies: Vec<GlobalCompiledPolicy>,
    broken: bool,
}

/// The outcome of evaluating the appliance-wide set for a plane, carrying the
/// deciding policy's attestation evidence when it denied.
#[derive(Debug, Clone)]
pub struct GlobalDecision {
    pub allow: bool,
    pub reason: Option<String>,
    pub policy_id: Option<String>,
    pub policy_name: Option<String>,
    pub version: Option<u32>,
    pub content_hash: Option<String>,
    /// The deny comes from a policy that could not be evaluated, not from its decision.
    pub error: bool,
}

impl GlobalDecision {
    fn allow() -> Self {
        Self {
            allow: true,
            reason: None,
            policy_id: None,
            policy_name: None,
            version: None,
            content_hash: None,
            error: false,
        }
    }

    fn allow_with(
        policy_id: Option<String>,
        policy_name: Option<String>,
        version: Option<u32>,
        content_hash: Option<String>,
    ) -> Self {
        Self {
            allow: true,
            reason: None,
            policy_id,
            policy_name,
            version,
            content_hash,
            error: false,
        }
    }

    fn deny(
        reason: &str,
        policy_id: Option<String>,
        policy_name: Option<String>,
        version: Option<u32>,
        content_hash: Option<String>,
    ) -> Self {
        Self {
            allow: false,
            reason: Some(reason.to_string()),
            policy_id,
            policy_name,
            version,
            content_hash,
            error: false,
        }
    }
}

/// Manager for appliance-wide policy sets. Holds a compiled set per plane and
/// evaluates them deny-overrides ahead of each object's own policy.
pub struct GlobalPolicyManager {
    engines: RwLock<HashMap<String, GlobalSet>>,
    policy_definition_store: RwLock<Option<Arc<FileSystemPolicyDefinitionStore>>>,
}

impl GlobalPolicyManager {
    pub fn new() -> Self {
        Self {
            engines: RwLock::new(HashMap::new()),
            policy_definition_store: RwLock::new(None),
        }
    }

    /// Set (or replace) the definition store used to resolve each assignment's
    /// Rego at refresh time.
    pub fn set_policy_definition_store(
        &self,
        store: Arc<FileSystemPolicyDefinitionStore>,
    ) {
        *self
            .policy_definition_store
            .write()
            .expect("policy_definition_store lock poisoned") = Some(store);
    }

    /// Recompile every plane's global set from the current assignments. An
    /// enforced member that is missing/disabled/empty or fails to compile marks
    /// its plane `broken` (fail-closed); a monitor-only member with the same
    /// failure is skipped without breaking the plane.
    pub async fn refresh(
        &self,
        assignments: &GlobalPolicyAssignments,
    ) {
        let _access_change =
            crate::mcp::subscriptions::AccessChange::begin(crate::mcp::subscriptions::AccessScope::Appliance);
        let store = self
            .policy_definition_store
            .read()
            .expect("policy_definition_store lock poisoned")
            .clone();

        let mut new_engines: HashMap<String, GlobalSet> = HashMap::new();
        for (plane, list) in &assignments.assignments {
            if plane_query(plane).is_none() {
                continue;
            }
            let expected_type = plane_policy_type(plane);
            let mut set = GlobalSet {
                policies: Vec::new(),
                broken: false,
            };
            for a in list {
                let def = match &store {
                    Some(s) => s.get(&a.policy_id).await,
                    None => None,
                };
                let usable = def.filter(|d| {
                    d.enabled
                        && !d.policy.trim().is_empty()
                        && expected_type
                            .as_ref()
                            .is_none_or(|t| &d.policy_type == t)
                });
                let Some(def) = usable else {
                    if !a.monitor_only {
                        set.broken = true;
                        error!(
                            plane = %plane,
                            policy_id = %a.policy_id,
                            "Global policy assignment unresolved/disabled/wrong-type — plane fails closed (appliance-wide deny) until corrected"
                        );
                    }
                    continue;
                };
                let mut engine = regorus::Engine::new();
                match super::policy_definitions::check_rego_complexity(&def.policy)
                    .map_err(anyhow::Error::msg)
                    .and_then(|()| engine.add_policy(format!("global_{}_{}", plane, a.policy_id), def.policy.clone()))
                {
                    Ok(_) => {
                        let hash = def
                            .content_hash
                            .clone()
                            .unwrap_or_else(|| content_hash(&def.policy_type, &def.policy));
                        set.policies
                            .push(GlobalCompiledPolicy {
                                defines_caller_rule: plane == PLANE_GATEWAY
                                    && super::caller_rule::defines_on_load(
                                        &engine,
                                        super::GATEWAY_POLICY_PACKAGE,
                                        &a.policy_id,
                                    ),
                                engine,
                                monitor_only: a.monitor_only,
                                policy_id: a.policy_id.clone(),
                                policy_name: def.name,
                                version: def.version,
                                content_hash: hash,
                            });
                    }
                    Err(_) if a.monitor_only => {}
                    Err(reason) => {
                        set.broken = true;
                        error!(
                            plane = %plane,
                            policy_id = %a.policy_id,
                            %reason,
                            "Global policy assignment failed to compile — plane fails closed (appliance-wide deny) until corrected"
                        );
                    }
                }
            }
            if !set.policies.is_empty() || set.broken {
                new_engines.insert(plane.clone(), set);
            }
        }
        *self
            .engines
            .write()
            .expect("engines lock poisoned") = new_engines;
    }

    /// Whether any appliance-wide policy is enforced (or broken) for a plane.
    pub fn has_global(
        &self,
        plane: &str,
    ) -> bool {
        self.engines
            .read()
            .expect("engines lock poisoned")
            .get(plane)
            .map(|s| !s.policies.is_empty() || s.broken)
            .unwrap_or(false)
    }

    /// Whether a member of a plane's appliance-wide set defines the caller rule.
    pub fn has_global_caller_rule(
        &self,
        plane: &str,
    ) -> bool {
        self.engines
            .read()
            .expect("engines lock poisoned")
            .get(plane)
            .is_some_and(|s| {
                s.policies
                    .iter()
                    .any(|p| p.defines_caller_rule)
            })
    }

    /// Evaluate the appliance-wide set for a plane, deny-overrides. A monitor-only
    /// member that would deny is logged but does not block. A broken plane, or an
    /// enforced member that denies or errors, denies (fail-closed).
    pub fn evaluate_global(
        &self,
        plane: &str,
        input: &serde_json::Value,
    ) -> GlobalDecision {
        let listened = super::input_capture::is_listened(input);
        let (policies, decision, error) = {
            let engines = self
                .engines
                .read()
                .expect("engines lock poisoned");
            let Some(set) = engines.get(plane) else {
                return GlobalDecision::allow();
            };
            if set.broken {
                return GlobalDecision::deny("Appliance-wide policy failed to compile", None, None, None, None);
            }
            let Some(query) = plane_query(plane) else {
                return GlobalDecision::allow();
            };
            let policies = listened.then(|| {
                set.policies
                    .iter()
                    .map(|p| super::input_capture::CapturedPolicy {
                        id: Some(p.policy_id.clone()),
                        name: Some(p.policy_name.clone()),
                        version: p.version,
                    })
                    .collect::<Vec<_>>()
            });
            let (decision, error) = Self::evaluate_set(set, plane, query, input);
            (policies, decision, error)
        };
        let capture = policies.and_then(|policies| super::input_capture::begin("appliance", plane, input, || policies));
        if let Some(capture) = capture {
            let decided_by = if decision.allow {
                None
            } else {
                decision.policy_id.as_deref()
            };
            let outcome = match error {
                Some(reason) => Err(reason),
                None => Ok((decision.allow, decision.reason.as_deref())),
            };
            capture
                .decided_by(decided_by)
                .finish(outcome);
        }
        decision
    }

    /// Evaluate the gateway caller rule (`caller_deny`) of a plane's appliance-wide set,
    /// deny-overrides. `None` when no member defines it. A monitor-only member that would
    /// deny is logged and does not block.
    pub fn evaluate_global_caller_rule(
        &self,
        plane: &str,
        input: &serde_json::Value,
    ) -> Option<GlobalDecision> {
        let listened = super::input_capture::is_listened(input);
        let package = match plane {
            PLANE_GATEWAY => super::GATEWAY_POLICY_PACKAGE,
            _ => return None,
        };
        let (policies, decision) = {
            let engines = self
                .engines
                .read()
                .expect("engines lock poisoned");
            let set = engines.get(plane)?;
            let policies = listened.then(|| {
                set.policies
                    .iter()
                    .map(|p| super::input_capture::CapturedPolicy {
                        id: Some(p.policy_id.clone()),
                        name: Some(p.policy_name.clone()),
                        version: p.version,
                    })
                    .collect::<Vec<_>>()
            });
            (policies, Self::evaluate_caller_set(set, plane, package, input)?)
        };
        if let Some(capture) =
            policies.and_then(|policies| super::input_capture::begin("appliance", plane, input, || policies))
        {
            let decided_by = if decision.allow {
                None
            } else {
                decision.policy_id.as_deref()
            };
            let outcome = match (&decision.reason, decision.error) {
                (Some(reason), true) => Err(reason.as_str()),
                (reason, _) => Ok((decision.allow, reason.as_deref())),
            };
            capture
                .caller_rule()
                .decided_by(decided_by)
                .finish(outcome);
        }
        Some(decision)
    }

    /// Evaluate the caller rule of a plane's compiled set, deny-overrides. `None` when no
    /// member defines it.
    fn evaluate_caller_set(
        set: &GlobalSet,
        plane: &str,
        package: &str,
        input: &serde_json::Value,
    ) -> Option<GlobalDecision> {
        let denied = |reason: &str, p: Option<&GlobalCompiledPolicy>| {
            GlobalDecision::deny(
                reason,
                p.map(|p| p.policy_id.clone()),
                p.map(|p| p.policy_name.clone()),
                p.and_then(|p| p.version),
                p.map(|p| p.content_hash.clone()),
            )
        };
        let errored = |reason: &str, p: Option<&GlobalCompiledPolicy>| GlobalDecision {
            error: true,
            ..denied(reason, p)
        };
        let Ok(input_json) = serde_json::to_string(input) else {
            return Some(errored("Failed to serialize policy input", None));
        };
        let mut first_defining: Option<&GlobalCompiledPolicy> = None;
        for p in set
            .policies
            .iter()
            .filter(|p| p.defines_caller_rule)
        {
            let mut engine = p.engine.clone();
            if let Err(e) = engine.set_input_json(&input_json) {
                if p.monitor_only {
                    warn!(policy_id = %p.policy_id, plane = %plane, error = %e, "monitor-only appliance-wide caller rule could not read its input");
                    continue;
                }
                return Some(errored("Appliance-wide caller rule input error", Some(p)));
            }
            match super::caller_rule::evaluate(&mut engine, package) {
                Ok(super::caller_rule::CallerRuleOutcome::Allow) => {
                    first_defining.get_or_insert(p);
                }
                Ok(super::caller_rule::CallerRuleOutcome::Deny(reason)) => {
                    first_defining.get_or_insert(p);
                    if p.monitor_only {
                        warn!(policy_id = %p.policy_id, plane = %plane, reason = %reason, "monitor-only appliance-wide caller rule would deny");
                        continue;
                    }
                    return Some(denied(&reason, Some(p)));
                }
                failed => {
                    if !p.monitor_only {
                        return Some(errored("Appliance-wide caller rule evaluation error", Some(p)));
                    }
                    let error = failed
                        .err()
                        .unwrap_or_else(|| "the gateway caller rule was not found".to_string());
                    first_defining.get_or_insert(p);
                    warn!(policy_id = %p.policy_id, plane = %plane, error = %error, "monitor-only appliance-wide caller rule failed to evaluate");
                }
            }
        }
        first_defining.map(|p| {
            GlobalDecision::allow_with(
                Some(p.policy_id.clone()),
                Some(p.policy_name.clone()),
                p.version,
                Some(p.content_hash.clone()),
            )
        })
    }

    /// Evaluate `input` against a plane's compiled set, deny-overrides. The second value
    /// is the deny reason when the deny comes from an error rather than a decision.
    fn evaluate_set(
        set: &GlobalSet,
        plane: &str,
        query: String,
        input: &serde_json::Value,
    ) -> (GlobalDecision, Option<&'static str>) {
        let errored = |reason: &'static str, p: Option<&GlobalCompiledPolicy>| {
            (
                GlobalDecision::deny(
                    reason,
                    p.map(|p| p.policy_id.clone()),
                    p.map(|p| p.policy_name.clone()),
                    p.and_then(|p| p.version),
                    p.map(|p| p.content_hash.clone()),
                ),
                Some(reason),
            )
        };
        let input_json = match serde_json::to_string(input) {
            Ok(j) => j,
            Err(_) => return errored("Failed to serialize policy input", None),
        };
        let first_policy = set.policies.first();
        for p in &set.policies {
            let mut engine = p.engine.clone();
            if engine
                .set_input_json(&input_json)
                .is_err()
            {
                if p.monitor_only {
                    continue;
                }
                return errored("Appliance-wide policy input error", Some(p));
            }
            let allow = match engine.eval_bool_query(query.clone(), false) {
                Ok(a) => a,
                // Wrong package / missing `allow` → treat as deny (fail-closed).
                Err(e)
                    if e.to_string()
                        .contains(super::REGORUS_QUERY_NO_VALUE_MARKER) =>
                {
                    false
                }
                Err(_) if p.monitor_only => continue,
                Err(_) => return errored("Appliance-wide policy evaluation error", Some(p)),
            };
            if !allow {
                if p.monitor_only {
                    warn!(policy_id = %p.policy_id, plane = %plane, "monitor-only appliance-wide policy would deny");
                    continue;
                }
                return (
                    GlobalDecision::deny(
                        "Blocked by appliance-wide policy",
                        Some(p.policy_id.clone()),
                        Some(p.policy_name.clone()),
                        p.version,
                        Some(p.content_hash.clone()),
                    ),
                    None,
                );
            }
        }
        (
            GlobalDecision::allow_with(
                first_policy.map(|p| p.policy_id.clone()),
                first_policy.map(|p| p.policy_name.clone()),
                first_policy.and_then(|p| p.version),
                first_policy.map(|p| p.content_hash.clone()),
            ),
            None,
        )
    }
}

impl Default for GlobalPolicyManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policies::policy_definitions::PolicyDefinition;

    #[test]
    fn for_plane_references_and_planes_enforcing() {
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![
                GlobalAssignment {
                    policy_id: "p1".to_string(),
                    monitor_only: false,
                },
                GlobalAssignment {
                    policy_id: "p2".to_string(),
                    monitor_only: true,
                },
            ],
        );
        assert!(a.references_policy("p2"));
        assert!(!a.references_policy("nope"));
        assert_eq!(a.planes_enforcing("p1"), vec![PLANE_GATEWAY.to_string()]);
        assert!(
            a.planes_enforcing("nope")
                .is_empty()
        );
    }

    #[test]
    fn remove_policy_prunes_assignments_and_empty_planes() {
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![
                GlobalAssignment {
                    policy_id: "p1".to_string(),
                    monitor_only: false,
                },
                GlobalAssignment {
                    policy_id: "p2".to_string(),
                    monitor_only: true,
                },
            ],
        );
        a.assignments.insert(
            PLANE_AGENT_SURFACE.to_string(),
            vec![GlobalAssignment {
                policy_id: "p1".to_string(),
                monitor_only: false,
            }],
        );

        assert!(a.remove_policy("p1"));
        assert!(!a.references_policy("p1"));
        assert!(
            !a.assignments
                .contains_key(PLANE_AGENT_SURFACE)
        );
        assert_eq!(
            a.assignments[PLANE_GATEWAY]
                .iter()
                .map(|x| x.policy_id.as_str())
                .collect::<Vec<_>>(),
            vec!["p2"]
        );
    }

    #[test]
    fn remove_policy_unreferenced_is_noop() {
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![GlobalAssignment {
                policy_id: "p1".to_string(),
                monitor_only: false,
            }],
        );
        let snapshot = a.clone();
        assert!(!a.remove_policy("nope"));
        assert_eq!(a, snapshot);
    }

    #[tokio::test]
    async fn store_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FileSystemGlobalPolicyStore::new(
            dir.path()
                .to_string_lossy()
                .to_string(),
        )
        .await
        .expect("store");
        assert!(
            store
                .get()
                .await
                .assignments
                .is_empty()
        );
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![GlobalAssignment {
                policy_id: "p1".to_string(),
                monitor_only: false,
            }],
        );
        store
            .save(a.clone())
            .await
            .expect("save");
        assert_eq!(store.get().await, a);
    }

    fn on_gateway_plane(policy_ids: &[&str]) -> GlobalPolicyAssignments {
        let mut assignments = GlobalPolicyAssignments::default();
        assignments
            .assignments
            .insert(
                PLANE_GATEWAY.to_string(),
                policy_ids
                    .iter()
                    .map(|id| GlobalAssignment {
                        policy_id: id.to_string(),
                        monitor_only: false,
                    })
                    .collect(),
            );
        assignments
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_replacements_record_a_chain_of_changes() {
        use crate::audit::context::in_management_request;
        use crate::audit::events::{Actor, PolicyChangeSource};
        use crate::delegation_vault::audit::action_category;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemGlobalPolicyStore::new(
                dir.path()
                    .to_string_lossy()
                    .to_string(),
            )
            .await
            .expect("store"),
        );
        let ((), mut records) = crate::audit::producer::capture(in_management_request(Actor::user("u-1"), async {
            store
                .update(
                    |assignments| {
                        *assignments = on_gateway_plane(&["a"]);
                        true
                    },
                    PolicyChangeSource::Api,
                )
                .await
                .expect("update");
        }))
        .await;
        let replace = |policy: &'static str| {
            let store = store.clone();
            in_management_request(Actor::user("u-1"), async move {
                store
                    .update(
                        |assignments| {
                            *assignments = on_gateway_plane(&[policy]);
                            true
                        },
                        PolicyChangeSource::Api,
                    )
                    .await
                    .expect("update");
            })
        };
        records.extend(crate::audit::producer::capture_spawned(vec![replace("b"), replace("c")]).await);

        let changes: Vec<(&str, String)> = records
            .iter()
            .map(|record| {
                let category = action_category(&record.event);
                let id = serde_json::to_value(&record.event).unwrap()[category]["policy_definition_id"]
                    .as_str()
                    .unwrap()
                    .to_string();
                (category, id)
            })
            .collect();
        assert_eq!(changes.len(), 5, "{changes:?}");
        let second = changes[1..3]
            .iter()
            .find(|(category, _)| *category == "policy_attached")
            .map(|(_, id)| id.clone())
            .expect("the second write attaches a policy");
        let third = if second == "b" {
            "c"
        } else {
            "b"
        };
        let write = |range: std::ops::Range<usize>| -> std::collections::BTreeSet<(&str, String)> {
            changes[range]
                .iter()
                .cloned()
                .collect()
        };
        assert_eq!(
            write(1..3),
            [("policy_detached", "a".to_string()), ("policy_attached", second.clone())].into(),
            "{changes:?}"
        );
        assert_eq!(
            write(3..5),
            [("policy_detached", second), ("policy_attached", third.to_string())].into(),
            "{changes:?}"
        );
    }

    #[tokio::test]
    async fn an_update_that_changes_nothing_saves_and_records_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FileSystemGlobalPolicyStore::new(
            dir.path()
                .to_string_lossy()
                .to_string(),
        )
        .await
        .expect("store");

        let (updated, records) = crate::audit::producer::capture(crate::audit::context::in_management_request(
            crate::audit::events::Actor::user("u-1"),
            store
                .update(|assignments| assignments.remove_policy("nope"), crate::audit::events::PolicyChangeSource::Api),
        ))
        .await;

        assert_eq!(updated.expect("update"), None);
        assert!(records.is_empty());
    }

    pub(crate) async fn store_with(defs: Vec<PolicyDefinition>) -> Arc<FileSystemPolicyDefinitionStore> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            FileSystemPolicyDefinitionStore::new(
                dir.path()
                    .to_string_lossy()
                    .into_owned(),
            )
            .await
            .expect("store"),
        );
        for d in defs {
            store
                .save(d)
                .await
                .expect("save def");
        }
        // Leak the tempdir so the backing files survive for the test's lifetime.
        std::mem::forget(dir);
        store
    }

    pub(crate) fn gw_def(
        id: &str,
        rego: &str,
    ) -> PolicyDefinition {
        PolicyDefinition {
            id: id.to_string(),
            tenant_id: None,
            name: id.to_string(),
            description: String::new(),
            policy_type: PolicyType::Gateway,
            policy: rego.to_string(),
            enabled: true,
            created_at: "t".to_string(),
            updated_at: None,
            version: None,
            content_hash: None,
            sample_input: None,
        }
    }

    #[tokio::test]
    async fn a_captured_appliance_set_names_every_member_and_only_a_denying_one_decides() {
        use crate::policies::input_capture::{listening, received_captures};
        let allow = gw_def("cap-allow", "package gateway.policy\ndefault allow = true");
        let deny = gw_def("cap-deny", "package gateway.policy\ndefault allow = false");
        let manager = GlobalPolicyManager::new();
        manager.set_policy_definition_store(store_with(vec![allow, deny]).await);
        let assign = |ids: &[&str]| {
            let mut assignments = GlobalPolicyAssignments::default();
            assignments
                .assignments
                .insert(
                    PLANE_GATEWAY.to_string(),
                    ids.iter()
                        .map(|id| GlobalAssignment {
                            policy_id: id.to_string(),
                            monitor_only: false,
                        })
                        .collect(),
                );
            assignments
        };
        let (_listening, mut dashboard) = listening("appliance-cap-surface");
        let input = serde_json::json!({ "channel": { "config_id": "appliance-cap-surface" } });

        manager
            .refresh(&assign(&["cap-allow", "cap-deny"]))
            .await;
        manager.evaluate_global(PLANE_GATEWAY, &input);
        let denied = received_captures(&mut dashboard);
        manager
            .refresh(&assign(&["cap-allow"]))
            .await;
        manager.evaluate_global(PLANE_GATEWAY, &input);
        let allowed = received_captures(&mut dashboard);

        assert_eq!(denied.len(), 1, "{denied:?}");
        assert_eq!(denied[0]["decision"], "deny");
        let ids: Vec<&str> = denied[0]["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|policy| policy["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["cap-allow", "cap-deny"]);
        assert_eq!(denied[0]["decided_by"], "cap-deny");
        assert_eq!(allowed.len(), 1, "{allowed:?}");
        assert_eq!(allowed[0]["decision"], "allow");
        assert!(
            allowed[0]
                .get("decided_by")
                .is_none(),
            "{allowed:?}"
        );
    }

    async fn captured_appliance_evaluation(
        rego: &str,
        surface_id: &str,
    ) -> (GlobalDecision, Vec<serde_json::Value>) {
        use crate::policies::input_capture::{listening, received_captures};
        let manager = GlobalPolicyManager::new();
        manager.set_policy_definition_store(store_with(vec![gw_def("cap-member", rego)]).await);
        let mut assignments = GlobalPolicyAssignments::default();
        assignments
            .assignments
            .insert(
                PLANE_GATEWAY.to_string(),
                vec![GlobalAssignment {
                    policy_id: "cap-member".to_string(),
                    monitor_only: false,
                }],
            );
        manager
            .refresh(&assignments)
            .await;
        let (_listening, mut dashboard) = listening(surface_id);
        let input = serde_json::json!({ "channel": { "config_id": surface_id } });
        let decision = manager.evaluate_global(PLANE_GATEWAY, &input);
        (decision, received_captures(&mut dashboard))
    }

    #[tokio::test]
    async fn a_captured_appliance_member_that_fails_to_evaluate_is_an_error_and_still_denies() {
        let conflicting =
            "package gateway.policy\n\nallow := true if {\n    true\n}\n\nallow := false if {\n    true\n}\n";

        let (decision, captures) = captured_appliance_evaluation(conflicting, "appliance-cap-error").await;

        assert!(!decision.allow);
        assert_eq!(decision.policy_id.as_deref(), Some("cap-member"));
        assert_eq!(decision.reason.as_deref(), Some("Appliance-wide policy evaluation error"));
        assert_eq!(captures.len(), 1, "{captures:?}");
        assert_eq!(captures[0]["decision"], "error");
        assert_eq!(captures[0]["reason"], "Appliance-wide policy evaluation error");
        assert_eq!(captures[0]["decided_by"], "cap-member");
    }

    #[tokio::test]
    async fn a_captured_appliance_member_that_denies_is_a_deny() {
        let (decision, captures) =
            captured_appliance_evaluation("package gateway.policy\ndefault allow = false", "appliance-cap-deny").await;

        assert!(!decision.allow);
        assert_eq!(decision.policy_id.as_deref(), Some("cap-member"));
        assert_eq!(captures.len(), 1, "{captures:?}");
        assert_eq!(captures[0]["decision"], "deny");
        assert_eq!(captures[0]["reason"], "Blocked by appliance-wide policy");
        assert_eq!(captures[0]["decided_by"], "cap-member");
    }

    #[tokio::test]
    async fn a_captured_appliance_member_without_allow_is_a_deny_not_an_error() {
        let (decision, captures) =
            captured_appliance_evaluation("package surface.policy\ndefault allow = true", "appliance-cap-no-value")
                .await;

        assert!(!decision.allow);
        assert_eq!(decision.policy_id.as_deref(), Some("cap-member"));
        assert_eq!(captures.len(), 1, "{captures:?}");
        assert_eq!(captures[0]["decision"], "deny");
        assert_eq!(captures[0]["reason"], "Blocked by appliance-wide policy");
        assert_eq!(captures[0]["decided_by"], "cap-member");
    }

    #[tokio::test]
    async fn evaluate_global_deny_overrides_monitor_only_and_fail_closed() {
        let allow = gw_def("allow", "package gateway.policy\ndefault allow = true");
        let deny = gw_def("deny", "package gateway.policy\ndefault allow = false");
        let store = store_with(vec![allow, deny]).await;

        let manager = GlobalPolicyManager::new();
        manager.set_policy_definition_store(store);

        // Enforced deny in the set → deny with the deciding policy's evidence.
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![
                GlobalAssignment {
                    policy_id: "allow".to_string(),
                    monitor_only: false,
                },
                GlobalAssignment {
                    policy_id: "deny".to_string(),
                    monitor_only: false,
                },
            ],
        );
        manager.refresh(&a).await;
        assert!(manager.has_global(PLANE_GATEWAY));
        let d = manager.evaluate_global(PLANE_GATEWAY, &serde_json::json!({}));
        assert!(!d.allow);
        assert_eq!(d.policy_id.as_deref(), Some("deny"));
        assert_eq!(d.version, Some(1));

        // The same deny as monitor-only → allowed (would-be deny only logged).
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![GlobalAssignment {
                policy_id: "deny".to_string(),
                monitor_only: true,
            }],
        );
        manager.refresh(&a).await;
        assert!(
            manager
                .evaluate_global(PLANE_GATEWAY, &serde_json::json!({}))
                .allow
        );

        // A missing enforced policy → broken plane → fail-closed deny.
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![GlobalAssignment {
                policy_id: "gone".to_string(),
                monitor_only: false,
            }],
        );
        manager.refresh(&a).await;
        assert!(manager.has_global(PLANE_GATEWAY));
        assert!(
            !manager
                .evaluate_global(PLANE_GATEWAY, &serde_json::json!({}))
                .allow
        );

        // Clearing assignments → no global for the plane → allow.
        manager
            .refresh(&GlobalPolicyAssignments::default())
            .await;
        assert!(!manager.has_global(PLANE_GATEWAY));
        assert!(
            manager
                .evaluate_global(PLANE_GATEWAY, &serde_json::json!({}))
                .allow
        );
    }

    #[tokio::test]
    async fn deleted_and_pruned_policy_stops_enforcing_without_failing_closed() {
        let allow = gw_def("allow", "package gateway.policy\ndefault allow = true");
        let deny = gw_def("deny", "package gateway.policy\ndefault allow = false");
        let store = store_with(vec![allow, deny]).await;
        let manager = GlobalPolicyManager::new();
        manager.set_policy_definition_store(store.clone());

        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            PLANE_GATEWAY.to_string(),
            vec![
                GlobalAssignment {
                    policy_id: "allow".to_string(),
                    monitor_only: false,
                },
                GlobalAssignment {
                    policy_id: "deny".to_string(),
                    monitor_only: false,
                },
            ],
        );
        manager.refresh(&a).await;
        assert!(
            !manager
                .evaluate_global(PLANE_GATEWAY, &serde_json::json!({}))
                .allow
        );

        store
            .delete("deny")
            .await
            .expect("delete deny");
        assert!(a.remove_policy("deny"));
        manager.refresh(&a).await;

        assert!(manager.has_global(PLANE_GATEWAY));
        let d = manager.evaluate_global(PLANE_GATEWAY, &serde_json::json!({}));
        assert!(d.allow);
    }

    const VERIFIED_CALLERS_ONLY: &str = r#"package gateway.policy

default allow := true

caller_deny contains "caller identity not proven" if {
    not input.extension_identity.verified
}
"#;

    async fn appliance_gateway_set(members: &[(&str, &str, bool)]) -> GlobalPolicyManager {
        let manager = GlobalPolicyManager::new();
        manager.set_policy_definition_store(
            store_with(
                members
                    .iter()
                    .map(|(id, rego, _)| gw_def(id, rego))
                    .collect(),
            )
            .await,
        );
        let mut assignments = GlobalPolicyAssignments::default();
        assignments
            .assignments
            .insert(
                PLANE_GATEWAY.to_string(),
                members
                    .iter()
                    .map(|(id, _, monitor_only)| GlobalAssignment {
                        policy_id: id.to_string(),
                        monitor_only: *monitor_only,
                    })
                    .collect(),
            );
        manager
            .refresh(&assignments)
            .await;
        manager
    }

    #[test]
    fn an_appliance_member_that_defines_the_caller_rule_but_reads_as_not_defining_it_denies() {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy("plain".to_string(), "package gateway.policy\ndefault allow := true".to_string())
            .unwrap();
        let set = GlobalSet {
            policies: vec![GlobalCompiledPolicy {
                engine,
                defines_caller_rule: true,
                monitor_only: false,
                policy_id: "plain".to_string(),
                policy_name: "plain".to_string(),
                version: None,
                content_hash: "hash".to_string(),
            }],
            broken: false,
        };

        let decision = GlobalPolicyManager::evaluate_caller_set(
            &set,
            PLANE_GATEWAY,
            crate::policies::GATEWAY_POLICY_PACKAGE,
            &serde_json::json!({}),
        )
        .expect("a member counted as defining the rule must not be skipped");

        assert!(!decision.allow);
        assert!(decision.error);
        assert_eq!(decision.policy_id.as_deref(), Some("plain"));
    }

    #[tokio::test]
    async fn an_appliance_set_without_a_caller_rule_makes_no_caller_decision() {
        let manager = appliance_gateway_set(&[("plain", "package gateway.policy\ndefault allow := true", false)]).await;

        let decision = manager.evaluate_global_caller_rule(PLANE_GATEWAY, &serde_json::json!({}));

        assert!(decision.is_none(), "{decision:?}");
    }

    #[tokio::test]
    async fn an_appliance_caller_rule_denies_an_unverified_caller_with_its_reason() {
        let manager = appliance_gateway_set(&[
            ("plain", "package gateway.policy\ndefault allow := true", false),
            ("callers", VERIFIED_CALLERS_ONLY, false),
        ])
        .await;

        let decision = manager
            .evaluate_global_caller_rule(PLANE_GATEWAY, &serde_json::json!({}))
            .expect("a member defines a caller rule");

        assert!(!decision.allow);
        assert_eq!(decision.reason.as_deref(), Some("caller identity not proven"));
        assert_eq!(decision.policy_id.as_deref(), Some("callers"));
    }

    #[tokio::test]
    async fn an_appliance_caller_rule_allows_a_verified_caller() {
        let manager = appliance_gateway_set(&[("callers", VERIFIED_CALLERS_ONLY, false)]).await;

        let decision = manager
            .evaluate_global_caller_rule(
                PLANE_GATEWAY,
                &serde_json::json!({ "extension_identity": { "verified": true } }),
            )
            .expect("a member defines a caller rule");

        assert!(decision.allow);
        assert_eq!(decision.policy_id.as_deref(), Some("callers"));
    }

    #[tokio::test]
    async fn a_monitor_only_appliance_caller_rule_does_not_deny() {
        let manager = appliance_gateway_set(&[("callers", VERIFIED_CALLERS_ONLY, true)]).await;

        let decision = manager
            .evaluate_global_caller_rule(PLANE_GATEWAY, &serde_json::json!({}))
            .expect("a member defines a caller rule");

        assert!(decision.allow, "{decision:?}");
    }

    const FAILING_CALLER_RULE: &str = r#"package gateway.policy

default allow := true

caller_deny contains msg if {
    msg := concat(", ", input.not_an_array)
}
"#;

    #[tokio::test]
    async fn a_monitor_only_appliance_caller_rule_that_fails_to_evaluate_does_not_deny() {
        let manager = appliance_gateway_set(&[("failing", FAILING_CALLER_RULE, true)]).await;

        let decision = manager
            .evaluate_global_caller_rule(PLANE_GATEWAY, &serde_json::json!({ "not_an_array": 7 }))
            .expect("the failing member defines a caller rule");

        assert!(decision.allow, "{decision:?}");
        assert!(!decision.error, "{decision:?}");
    }

    #[tokio::test]
    async fn an_appliance_caller_rule_that_fails_to_evaluate_denies() {
        let manager = appliance_gateway_set(&[("failing", FAILING_CALLER_RULE, false)]).await;

        let decision = manager
            .evaluate_global_caller_rule(PLANE_GATEWAY, &serde_json::json!({ "not_an_array": 7 }))
            .expect("the failing member defines a caller rule");

        assert!(!decision.allow);
        assert!(decision.error);
        assert_eq!(decision.reason.as_deref(), Some("Appliance-wide caller rule evaluation error"));
        assert_eq!(decision.policy_id.as_deref(), Some("failing"));
    }

    #[tokio::test]
    async fn a_captured_appliance_caller_rule_that_fails_to_evaluate_is_shown_as_an_error() {
        use crate::policies::input_capture::{listening, received_captures};
        let failing = r#"package gateway.policy

default allow := true

caller_deny contains msg if {
    msg := concat(", ", input.not_an_array)
}
"#;
        let manager = appliance_gateway_set(&[("failing", failing, false)]).await;
        let (_listening, mut dashboard) = listening("appliance-caller-rule-error-surface");

        manager.evaluate_global_caller_rule(
            PLANE_GATEWAY,
            &serde_json::json!({
                "channel": { "config_id": "appliance-caller-rule-error-surface" },
                "not_an_array": 7,
            }),
        );
        let captures = received_captures(&mut dashboard);

        assert_eq!(captures.len(), 1, "{captures:?}");
        assert_eq!(captures[0]["decision"], "error");
        assert_eq!(captures[0]["reason"], "Appliance-wide caller rule evaluation error");
    }

    #[tokio::test]
    async fn a_captured_appliance_caller_rule_is_shown_in_its_own_slot() {
        use crate::policies::input_capture::{listening, received_captures};
        let manager = appliance_gateway_set(&[("callers", VERIFIED_CALLERS_ONLY, false)]).await;
        let (_listening, mut dashboard) = listening("appliance-caller-rule-surface");

        manager.evaluate_global_caller_rule(
            PLANE_GATEWAY,
            &serde_json::json!({ "channel": { "config_id": "appliance-caller-rule-surface" } }),
        );
        let captures = received_captures(&mut dashboard);

        assert_eq!(captures.len(), 1, "{captures:?}");
        assert_eq!(captures[0]["slot"], "appliance gateway caller rule");
        assert_eq!(captures[0]["decision"], "deny");
        assert_eq!(captures[0]["reason"], "caller identity not proven");
    }
}
