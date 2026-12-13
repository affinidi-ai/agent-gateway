/**
 * Workload Binding — form ⇆ API converters and validation.
 *
 * Shared by the `workload-binding` element definition, its config panel, and
 * the transit-point factory (which aggregates the per-Transit-Point
 * `transit.points[*].workload_binding` slice). Kept converter-only so the
 * wire shape lives in one place.
 *
 * Wire shape (Transit Point-scoped, matches the backend `WorkloadBindingConfig`):
 *   {
 *     "enabled": true,
 *     "caller_source": "transit_token" | "authorization_bearer_jwt" | "did",
 *     "caller_context_fields": ["sub", "email"],   // omitted when empty
 *     "chain_caller_credentials": false,            // omitted when false
 *     "provenance": "commitment"                    // Target leg only, omitted when off
 *   }
 *
 * The legacy `agent_fields` / `user_fields` shape is intentionally NOT produced
 * here — Workload Binding is now Transit Point-scoped and caller-context driven.
 */

export type WorkloadBindingCallerSource = 'transit_token' | 'authorization_bearer_jwt' | 'did';

/**
 * How much the Target's presentation says about the Workload Authorization Grant behind a
 * caller holding a token the MCP issuer issued for one; each level adds to the one before.
 */
export type WorkloadBindingProvenance = 'method' | 'platform' | 'commitment' | 'full';

export const WORKLOAD_BINDING_PROVENANCE_LEVELS: readonly WorkloadBindingProvenance[] = [
  'method',
  'platform',
  'commitment',
  'full',
];

/** Which leg a binding is on: only the Target's carries `provenance`. */
export type WorkloadBindingLeg = 'target' | 'transit_point';

/** The caller field the gateway writes a grant's provenance under; no caller claim may use it. */
const WORKLOAD_GRANT_PROVENANCE_FIELD = '@workload_grant';

export function isProvenanceLevel(value: unknown): value is WorkloadBindingProvenance {
  return WORKLOAD_BINDING_PROVENANCE_LEVELS.includes(value as WorkloadBindingProvenance);
}

/** Panel/form state for a Transit Point's Workload Binding. */
export interface WorkloadBindingFormConfig {
  enabled: boolean;
  caller_source: WorkloadBindingCallerSource;
  /** Operator-configured allowlist of caller claim names and dot paths. */
  caller_context_fields: string[];
  /** Chain a caller-supplied VC/VP into the binding VP. */
  chain_caller_credentials: boolean;
  /**
   * The Target leg's provenance level, absent or empty when off. Kept as stored, so a value
   * the dashboard does not know is shown and refused rather than dropped.
   */
  provenance?: string;
}

/** Wire shape written to `transit.points[*].workload_binding`. */
export interface WorkloadBindingApi {
  enabled: boolean;
  caller_source: WorkloadBindingCallerSource;
  caller_context_fields?: string[];
  chain_caller_credentials?: boolean;
  provenance?: WorkloadBindingProvenance;
}

const CALLER_SOURCES: WorkloadBindingCallerSource[] = [
  'transit_token',
  'authorization_bearer_jwt',
  'did',
];

export function defaultWorkloadBindingConfig(): WorkloadBindingFormConfig {
  return {
    enabled: false,
    caller_source: 'transit_token',
    caller_context_fields: [],
    chain_caller_credentials: false,
  };
}

function normalizeCallerSource(value: unknown): WorkloadBindingCallerSource {
  return CALLER_SOURCES.includes(value as WorkloadBindingCallerSource)
    ? (value as WorkloadBindingCallerSource)
    : 'transit_token';
}

/** Hydrate panel state from the wire shape (or a null/missing value). */
export function workloadBindingApiToForm(api: unknown): WorkloadBindingFormConfig {
  if (!api || typeof api !== 'object') {
    return defaultWorkloadBindingConfig();
  }
  const raw = api as Record<string, unknown>;
  const fields = Array.isArray(raw.caller_context_fields)
    ? (raw.caller_context_fields as unknown[]).filter((f): f is string => typeof f === 'string')
    : [];
  return {
    enabled: raw.enabled === true,
    caller_source: normalizeCallerSource(raw.caller_source),
    caller_context_fields: fields,
    chain_caller_credentials: raw.chain_caller_credentials === true,
    // Always set, so a canvas copy of an earlier value never fills it in.
    provenance: typeof raw.provenance === 'string' ? raw.provenance : undefined,
  };
}

/**
 * Serialize panel state to the wire shape. Returns `undefined` when the binding
 * is disabled so the owning Transit Point omits `workload_binding` entirely.
 * `caller_context_fields` is omitted when empty and `chain_caller_credentials`
 * when false, matching the backend's `skip_serializing_if` wire shape.
 * `provenance` is written for the Target leg only, which the gateway requires.
 */
export function workloadBindingFormToApi(
  config: WorkloadBindingFormConfig | null | undefined,
  leg: WorkloadBindingLeg = 'transit_point'
): WorkloadBindingApi | undefined {
  if (!config || !config.enabled) {
    return undefined;
  }
  const fields = config.caller_context_fields.map(f => f.trim()).filter(f => f.length > 0);
  const api: WorkloadBindingApi = {
    enabled: true,
    caller_source: config.caller_source,
  };
  if (fields.length > 0) {
    api.caller_context_fields = fields;
  }
  if (config.chain_caller_credentials) {
    api.chain_caller_credentials = true;
  }
  if (leg === 'target' && isProvenanceLevel(config.provenance)) {
    api.provenance = config.provenance;
  }
  return api;
}

export interface WorkloadBindingValidationError {
  field?: string;
  message: string;
}

/** The longest caller field the gateway accepts, in characters. */
const MAX_CALLER_FIELD_LENGTH = 128;

/**
 * Validate the caller allowlist, mirroring the backend
 * `WorkloadBindingConfig::validate`: reject blank, duplicate and over-long
 * entries, whitespace around a path segment, claim paths with an empty
 * segment (`a..b`, `.a`, `a.`) and the field reserved for a grant's
 * provenance. Entries are checked trimmed, as Save sends them. A provenance
 * other than off must be one of the four levels the gateway reads.
 */
export function validateWorkloadBinding(
  config: WorkloadBindingFormConfig | null | undefined
): WorkloadBindingValidationError[] {
  if (!config) return [];
  const errors: WorkloadBindingValidationError[] = [];
  if (config.provenance && !isProvenanceLevel(config.provenance)) {
    errors.push({
      field: 'provenance',
      message: 'Provenance must be Method, Platform, Commitment or Full',
    });
  }
  const seen = new Set<string>();
  for (const raw of config.caller_context_fields) {
    const name = raw.trim();
    if (name.length === 0) {
      errors.push({
        field: 'caller_context_fields',
        message: 'Caller field names cannot be blank',
      });
      continue;
    }
    const characters = [...name];
    if (characters.length > MAX_CALLER_FIELD_LENGTH) {
      const shown = characters.slice(0, MAX_CALLER_FIELD_LENGTH).join('');
      errors.push({
        field: 'caller_context_fields',
        message: `Caller field '${shown}…' is longer than ${MAX_CALLER_FIELD_LENGTH} characters`,
      });
      continue;
    }
    if (name.split('.').some(segment => segment.trim() !== segment)) {
      errors.push({
        field: 'caller_context_fields',
        message: `Caller field '${name}' has whitespace around a path segment`,
      });
      continue;
    }
    if (name.split('.').some(segment => segment.length === 0)) {
      errors.push({
        field: 'caller_context_fields',
        message: `Caller field '${name}' has an empty path segment`,
      });
      continue;
    }
    if (name === WORKLOAD_GRANT_PROVENANCE_FIELD) {
      errors.push({
        field: 'caller_context_fields',
        message: `Caller field '${name}' is reserved for the gateway's provenance`,
      });
      continue;
    }
    if (seen.has(name)) {
      errors.push({ field: 'caller_context_fields', message: `Duplicate caller field '${name}'` });
      continue;
    }
    seen.add(name);
  }
  return errors;
}
