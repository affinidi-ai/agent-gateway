import { getCachedRoutingConfig } from '../access-point/defaults';
import { isInboundIdentity } from '../identity/placement';
import {
  readEntries,
  trustRecorderEntriesIncompleteReason,
  type TrustRecorderEntry,
} from '../trust-recorder/definition';
import type { CanvasNode, FeatureDependency } from '../types';

/**
 * Record new agents: the Gateway Tokens element's switch and trust registry entries, written
 * as `access_point.workload_agent_recorder`. When the MCP issuer issues the first token for a
 * Workload Authorization Grant, the gateway records the DID the Access Point's From JWT Claims
 * inbound Identity gives that agent in these registries, once per agent.
 */

export const RECORD_NEW_AGENTS = 'record_new_agents';
export const AGENT_RECORDER_ENTRIES = 'agent_recorder_entries';

export const RECORDER_NEEDS_JWT_CLAIM_IDENTITY =
  "Recording new agents needs the Access Point's Identity to be From JWT Claims";

export const RECORDER_NEEDS_STABLE_CALLER_DIDS =
  'Recording new agents needs AG_IDENTITY_HASH_PEPPER set on this gateway';

export interface WorkloadAgentRecorder {
  on: boolean;
  entries: TrustRecorderEntry[];
}

export function readWorkloadAgentRecorder(config: unknown): WorkloadAgentRecorder {
  const c = config && typeof config === 'object' ? (config as Record<string, unknown>) : {};
  return {
    on: c[RECORD_NEW_AGENTS] === true,
    entries: readEntries({ entries: c[AGENT_RECORDER_ENTRIES] }),
  };
}

/**
 * The element's config fields for a stored `access_point.workload_agent_recorder`. Both are
 * always set, so a canvas copy of an earlier setting never fills them in.
 */
export function workloadAgentRecorderFromStored(stored: unknown): Record<string, unknown> {
  const entries = readEntries(stored);
  return { [RECORD_NEW_AGENTS]: entries.length > 0, [AGENT_RECORDER_ENTRIES]: entries };
}

/** The `access_point.workload_agent_recorder` value to save, or undefined to leave it out. */
export function workloadAgentRecorderPayload(
  config: unknown
): { entries: TrustRecorderEntry[] } | undefined {
  const { on, entries } = readWorkloadAgentRecorder(config);
  return on && entries.length > 0 ? { entries } : undefined;
}

export function workloadAgentRecorderIncompleteReason(config: unknown): string | null {
  const { on, entries } = readWorkloadAgentRecorder(config);
  if (!on) return null;
  if (entries.length === 0) return 'Add a trust registry to record new agents in';
  const reason = trustRecorderEntriesIncompleteReason(entries);
  return reason ? `Record new agents: ${reason}` : null;
}

/** The Identity on the Access Point → Managed Agent request arrow, if there is one. */
export function inboundIdentityNode(
  allNodes: readonly CanvasNode[] | undefined
): CanvasNode | undefined {
  return allNodes?.find(n => n.type === 'identity' && isInboundIdentity(n));
}

/**
 * The gateway's save rules for recording new agents, checked while the switch is on. The
 * Identity rule is the base surface's, so a variant view, which holds the variant's own
 * Identity, does not check it.
 */
export const workloadAgentRecorderDependencies: FeatureDependency[] = [
  {
    description: 'Recording new agents needs a From JWT Claims inbound Identity',
    condition: (c, ctx) => readWorkloadAgentRecorder(c).on && !ctx.base,
    check: (_c, ctx) => inboundIdentityNode(ctx.allNodes)?.config?.type === 'from_jwt_claim',
    severity: 'error',
    message: RECORDER_NEEDS_JWT_CLAIM_IDENTITY,
  },
  {
    description: 'Recording new agents needs caller DIDs that stay the same across restarts',
    condition: c => readWorkloadAgentRecorder(c).on,
    check: () => getCachedRoutingConfig()?.stable_caller_dids !== false,
    severity: 'error',
    message: RECORDER_NEEDS_STABLE_CALLER_DIDS,
  },
];
