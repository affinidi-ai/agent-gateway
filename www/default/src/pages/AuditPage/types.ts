export interface PolicyDecisionData {
  scope: string;
  /** Which request flow produced the decision: access_point | transit_point | fabric */
  flow?: string | null;
  policy_id: string;
  policy_name?: string | null;
  policy_definition_id?: string | null;
  decision: string;
  deny_reason?: string | null;
  surface_id?: string | null;
  caller_did?: string | null;
  http_method?: string | null;
  http_path?: string | null;
  /** Monotonic version of the enforced policy revision, when versioned. */
  policy_version?: number | null;
  /** `sha256:<hex>` content hash of the exact Rego enforced (attestation) — matches the SHA shown on the Policies list. */
  policy_content_hash?: string | null;
  /** `caller` for a decision of the gateway caller rule (`caller_deny`); absent for the policy's own `allow`. */
  stage?: string | null;
}

export interface TrustCheckData {
  leg: string;
  /**
   * Resolved (or, on a pre-dispatch failure, templated) TRQP authority id.
   * Omitted from the JSONL — and therefore `undefined` here — on the
   * target-leg "unavailable" paths (`AGENT_CARD_UNAVAILABLE`,
   * `TRUST_REGISTRY_METADATA_UNAVAILABLE`) where the raw template strings
   * would be noise; renderers must handle the absent case.
   */
  authority_id?: string | null;
  /** Same absence semantics as `authority_id`. */
  entity_id?: string | null;
  ok: boolean;
  error_code?: string | null;
}

/** A request the gateway refused. */
export interface RequestRejectedData {
  /** `routing`, `admission` or `forward`. */
  stage: string;
  /** e.g. `no_route`, `unknown_variant`, `variant_disabled`, `misconfigured_default`. */
  reason: string;
  /** The HTTP status the caller received; absent on Fabric, where no HTTP response is involved. */
  http_status?: number | null;
  /** The JSON-RPC error code the caller received, when the refusal was one. */
  rpc_error_code?: number | null;
  /** On `unknown_variant` only: the alias the URL named. Caller-chosen text. */
  requested_variant?: string | null;
  /**
   * On `target_auth_failed` only: whether the gateway refused the request, the Target refused
   * the credential, or the request was forwarded without the credential.
   */
  target_auth?: {
    outcome: 'rejected' | 'refused_by_target' | 'passthrough';
    /** The alias of the Transit Point whose credential failed; absent for the Target. */
    transit_point?: string | null;
    /** The token endpoint's OAuth `error` code, when it returned one. */
    oauth_error?: string | null;
    /** On `refused_by_target` only: the status the Target refused the credential with. */
    upstream_status?: number | null;
  } | null;
}

/** An Access Point request handed to its target. */
export interface RequestForwardedData {
  /** `access_point`. */
  flow: string;
  /** The caller's DID, only when source authentication verified the caller. */
  caller_did?: string | null;
}

/** A Transit Point request handed to its target. It names no caller. */
export interface TransitRequestForwardedData {
  /** The Transit Point's alias. */
  transit_point: string;
}

export interface TraceTerminatedData {
  /** This gateway's own trace for the request (its audit + caller-facing leg). */
  own_trace_id: string;
  /** The fresh trace forwarded downstream (what the next hop sees). */
  downstream_trace_id: string;
  /** Which request flow terminated the trace: access_point | transit_point | fabric */
  flow: string;
}

/** The audit events a management change to a policy, or to where one applies, records. */
export const POLICY_CHANGE_EVENTS = [
  'policy_created',
  'policy_updated',
  'policy_deleted',
  'policy_attached',
  'policy_detached',
  'policy_attachment_changed',
  'policy_change_refused',
] as const;

export type PolicyChangeEvent = (typeof POLICY_CHANGE_EVENTS)[number];

export interface PolicyChangeActor {
  kind: 'user' | 'pat' | 'system';
  /** The user id, the access token's id, or `gateway`. */
  id: string;
  /** For an access token, the id of the user it belongs to. */
  user_id?: string | null;
}

export interface PolicyChangeTarget {
  kind: 'surface' | 'gateway' | 'appliance';
  id?: string | null;
  name?: string | null;
}

/** The body every policy change event shares. Never carries Rego text. */
export interface PolicyChangeData {
  policy_definition_id?: string | null;
  policy_name?: string | null;
  policy_type?: string | null;
  policy_version?: number | null;
  policy_content_hash?: string | null;
  previous_policy_version?: number | null;
  previous_policy_content_hash?: string | null;
  changed?: string[];
  target?: PolicyChangeTarget | null;
  scope?: string | null;
  slot?: string | null;
  /** The variant whose slot was written, or `_base_` for a base slot. */
  surface_variant?: string | null;
  /** `surface_variant` on records written before the rename; read through `policyChange`. */
  variant?: string | null;
  transit_point?: string | null;
  mcp_tool_name?: string | null;
  gate?: string | null;
  plane?: string | null;
  mode?: string | null;
  previous_mode?: string | null;
  enabled?: boolean | null;
  previous_enabled?: boolean | null;
  actor: PolicyChangeActor;
  /** `api`, `ownership` or `definition_deleted`. */
  source: string;
  /** On a refusal: the change that was attempted. */
  action?: PolicyChangeEvent | null;
  status?: number | null;
  reason?: string | null;
}

/** How a leg of a surface obtains the credential it sends. */
export type TargetAuthMethodKind =
  | 'none'
  | 'static_secret'
  | 'credential_provider'
  | 'credential_lookup';

/** A `target_auth_changed` record: one leg of a surface whose Target authentication changed. */
export interface TargetAuthChangeData {
  actor: PolicyChangeActor;
  /** The variant's alias, or `_base_` for the base surface. */
  surface_variant?: string | null;
  variant_id?: string | null;
  /** `target` or `transit_point`. */
  leg: string;
  transit_point_id?: string | null;
  /** The Transit Point's alias. */
  transit_point?: string | null;
  previous_method: TargetAuthMethodKind;
  method: TargetAuthMethodKind;
  previous_provider_id?: string | null;
  provider_id?: string | null;
  /** The parts a change replaced, by name; absent when the setting was added or removed. */
  changed?: string[];
}

/** A `secret_force_deleted` record. Never carries the secret's value. */
export interface SecretForceDeleteData {
  actor: PolicyChangeActor;
  secret_id: string;
  force?: boolean;
  /** The records that still used the secret, by kind and id. */
  referrers?: { kind: string; id: string }[];
}

/** A `workload_grant_redeemed` record. Never carries the grant or the token itself. */
export interface WorkloadGrantRedemptionData {
  workload_issuer_id: string;
  grant_issuer: string;
  grant_subject: string;
  grant_jti: string;
  grant_expires_at: number;
  grant_fingerprint: string;
  resource: string;
  token_subject: string;
  token_jti: string;
  token_expires_at: number;
  scopes?: string[];
}

export type AuditEventField =
  | string
  | { policy_decision: PolicyDecisionData }
  | { trust_check: TrustCheckData }
  | { trace_terminated: TraceTerminatedData }
  | { request_rejected: RequestRejectedData }
  | { request_forwarded: RequestForwardedData }
  | { transit_request_forwarded: TransitRequestForwardedData }
  | { target_auth_changed: TargetAuthChangeData }
  | { secret_force_deleted: SecretForceDeleteData }
  | { workload_grant_redeemed: WorkloadGrantRedemptionData }
  | Partial<Record<PolicyChangeEvent, PolicyChangeData>>
  | Record<string, unknown>;

export interface AuditCaller {
  did?: string;
  auth_method?: string;
  /** The value of the JWT strategy's principal claim, when it is not `sub`. */
  principal?: string;
  email?: string;
  name?: string;
  email_redacted?: string;
  name_redacted?: string;
  [key: string]: unknown;
}

export interface AuditEntry {
  id?: string;
  /** When the event happened, RFC 3339. */
  occurred_at: string;
  /** Raw event field — a string for unit variants, object for struct variants */
  event: AuditEventField;
  caller?: AuditCaller;
  surface_id?: string | null;
  /** Human-readable surface/channel name */
  channel_name?: string | null;
  /**
   * The variant of the surface that served the request: its alias, `_base_` when the base
   * surface served it, or `_unknown_` when the URL named a variant the surface doesn't have.
   */
  surface_variant?: string | null;
  /** Credential provider machine id */
  provider_id?: string | null;
  /** Human-readable credential provider name */
  provider_name?: string | null;
  /** Channel protocol (a2a, mcp, …) */
  protocol?: string | null;
  /** MCP tool name, when the request was an MCP tool call */
  mcp_tool_name?: string | null;
  via_fabric?: boolean;
  vp_jwt?: string;
  /** Actual resolved DID identity of the agent (holder) — populated on vp_injected */
  agent_identity_did?: string | null;
  /** Agent endpoint DID used as vault namespace — populated on vp_injected */
  agent_did?: string | null;
  /** Request trace ID — correlates all audit events for the same request */
  trace_id?: string | null;
  /** SHA-256 fingerprint of the VP JWT — populated on vp_injected */
  vp_fingerprint?: string | null;
  /**
   * On consent_expired only: when the consent ended, RFC 3339. `occurred_at` is when the gateway
   * removed it. Absent when the end is not known and on records stored before it existed.
   */
  expired_at?: string | null;
  [key: string]: unknown;
}

export interface AuditResponse {
  events: AuditEntry[];
  total: number;
  page: number;
  limit: number;
  category_counts?: Record<string, number>;
  /**
   * Whether the read stopped before the end of the audit history, so `total`
   * and `category_counts` describe the records it reached.
   */
  truncated?: boolean;
  /**
   * Records the history holds that the read could not return — a line too long
   * to assemble, or one an interrupted append left half-written. The counts are
   * lower bounds by this many even when the read reached the end.
   */
  dropped_records?: number;
  /** Bytes the audit history takes on disk: the live log and the rotated files. */
  history_bytes?: number;
  /** Advisory size the history is shown against; `0` for none. Nothing is enforced at it. */
  soft_cap_bytes?: number;
}

export interface WorkloadIntent {
  protocol?: string;
  method?: string;
  tool?: string;
  resourceUri?: string;
  promptName?: string;
}

/** A policy decision embedded (and signed) inside a VP's `workloadBinding.policyDecisions`. */
export interface EmbeddedDecision {
  scope: string;
  flow?: string;
  policy: string;
  policy_name?: string;
  policy_id?: string;
  policy_definition_id?: string;
  decision: string;
  deny_reason?: string;
  surface_id?: string;
  caller_did?: string;
  http_method?: string;
  http_path?: string;
}

export type DecisionFilter = '' | 'allow' | 'deny';
export type FlowFilter = '' | 'access_point' | 'transit_point' | 'fabric';
export type ScopeFilter = '' | 'gateway' | 'surface' | 'mcp_tool' | 'response';
