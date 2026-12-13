import {
  callerDidOf,
  categoryLabel,
  changedPartsLabel,
  eventTypeName,
  fieldStr,
  flowLabel,
  modeLabel,
  policyChange,
  policyChangeTitle,
  policyDecision,
  isTargetAuthPassthrough,
  requestForwarded,
  requestRejected,
  scopeLabel,
  secretForceDelete,
  slotLabel,
  surfaceIdOf,
  targetAuthChange,
  targetAuthMethodLabel,
  targetLabel,
  traceTerminated,
  transitRequestForwarded,
  trustCheck,
  workloadGrantRedemption,
} from './auditHelpers';
import type {
  AuditEntry,
  PolicyChangeActor,
  PolicyChangeData,
  PolicyChangeEvent,
  TargetAuthChangeData,
} from './types';
import { isBaseSurfaceVariant, surfaceVariantPhrase } from '../../utils/surfaceVariant';
import { formatDateTime } from '../../utils/stringUtils';

export type EventTone = 'allow' | 'deny' | 'warn' | 'neutral';

/**
 * The time a consent record's `detail` gives under `key`, as it is shown; `null` when the detail
 * has no such time. The detail is `key:value` pairs joined by commas.
 */
function consentTime(detail: unknown, key: string): string | null {
  if (typeof detail !== 'string') return null;
  const pair = detail.split(',').find(part => part.startsWith(`${key}:`));
  const time = pair ? new Date(pair.slice(key.length + 1)) : null;
  return time && !Number.isNaN(time.getTime()) ? formatDateTime(time, true) : null;
}

/** A user's name for their id, when it is known. */
export type UserNameResolver = (userId: string) => string | undefined;

export interface EventNarrative {
  title: string;
  tone: EventTone;
  summary: string;
  detail?: string;
}

const DENY_EVENTS = new Set([
  'refresh_failed',
  'token_revoked',
  'user_tokens_revoked',
  'token_not_found',
]);

const ALLOW_EVENTS = new Set([
  'vp_injected',
  'token_injected',
  'token_refreshed',
  'consent_granted',
  'workload_grant_redeemed',
]);

/** Human-readable clause explaining why a trust check failed, keyed by TRQP error code. */
const TRUST_ERROR_LABEL: Record<string, string> = {
  TRUST_REGISTRY_UNREACHABLE: 'the trust registry was unreachable',
  QUERY_FAILED: 'the registry query failed',
  QUERY_TIMEOUT: 'the registry query timed out',
  TRUST_REGISTRY_PROBLEM_REPORT: 'the registry returned a problem report',
  TRUST_REGISTRY_PARSE_ERROR: 'the registry response could not be parsed',
  TEMPLATE_RESOLUTION_FAILED: 'a query template could not be resolved',
  AUTHORITY_NOT_FOUND: 'the Authority this Trust Check uses no longer exists',
  AGENT_CARD_UNAVAILABLE: "the target's agent card was unavailable",
  IDENTITY_VP_VERIFICATION_FAILED: "the target's agent identity credential could not be verified",
  TARGET_AGENT_IDENTITY_UNAVAILABLE: "the target's agent card carries no agent identity credential",
  MANAGED_AGENT_IDENTITY_UNAVAILABLE: 'no managed agent identity was resolved for the request',
};

export function trustErrorClause(code?: string | null, leg?: string | null): string | undefined {
  if (!code) return undefined;
  if (code === 'TRUST_REGISTRY_METADATA_UNAVAILABLE') {
    return leg === 'caller'
      ? "the caller's request payload is missing the trust registry metadata extension"
      : "the target's agent card is missing the trust registry metadata extension";
  }
  return TRUST_ERROR_LABEL[code] ?? code;
}

function isAllowDecision(decision?: string | null): boolean {
  return decision === 'allow' || decision === 'Allow';
}

/** Semantic tone for an entry — drives the list-item title colour and accent. */
export function eventTone(entry: AuditEntry): EventTone {
  const change = policyChange(entry);
  if (change) return describePolicyChange(change.name, change.change).tone;
  const pd = policyDecision(entry);
  if (pd) return isAllowDecision(pd.decision) ? 'allow' : 'deny';
  const tc = trustCheck(entry);
  if (tc) return tc.ok ? 'allow' : 'deny';
  const rejected = requestRejected(entry);
  if (rejected) return isTargetAuthPassthrough(rejected) ? 'warn' : 'deny';
  const name = eventTypeName(entry);
  if (name === 'secret_force_deleted') return 'warn';
  if (name === 'consent_required' || name === 'consent_expired' || name === 'consent_limited')
    return 'warn';
  if (DENY_EVENTS.has(name)) return 'deny';
  if (ALLOW_EVENTS.has(name)) return 'allow';
  return 'neutral';
}

/** Who made a policy change, e.g. "user alice" or "access token tok-1 of alice". */
export function actorLabel(actor: PolicyChangeActor, userName?: UserNameResolver): string {
  const user = (id: string) => userName?.(id) ?? `user ${id}`;
  switch (actor.kind) {
    case 'user':
      return `user ${userName?.(actor.id) ?? actor.id}`;
    case 'pat':
      return actor.user_id
        ? `access token ${actor.id} of ${user(actor.user_id)}`
        : `access token ${actor.id}`;
    case 'system':
      return 'the gateway';
    default:
      // A kind this dashboard does not know yet: name it as recorded.
      return `${String((actor as { kind: unknown }).kind)} ${actor.id}`;
  }
}

const REFUSED_VERB: Partial<Record<string, string>> = {
  policy_created: 'Creating',
  policy_updated: 'Updating',
  policy_deleted: 'Deleting',
  policy_attached: 'Attaching',
  policy_detached: 'Detaching',
  policy_attachment_changed: 'Changing',
  policy_change_refused: 'Changing',
};

const SOURCE_CLAUSE: Record<string, string> = {
  definition_deleted: ', because the policy definition was deleted',
  ownership: ', by reassigning its owner',
};

function describePolicyChange(
  name: PolicyChangeEvent,
  change: PolicyChangeData,
  userName?: UserNameResolver
): EventNarrative {
  const policy = change.policy_name || change.policy_definition_id;
  const quoted = policy ? `“${policy}”` : 'a policy';
  const versioned =
    typeof change.policy_version === 'number' ? `${quoted} v${change.policy_version}` : quoted;
  const target = targetLabel(change);
  const slot = slotLabel(change);
  // A change to a base slot also applies to every variant that inherits the slot.
  const variantPhrase = isBaseSurfaceVariant(change.surface_variant)
    ? 'on the base surface and the variants that inherit it'
    : surfaceVariantPhrase(change.surface_variant);
  const variant = variantPhrase ? `, ${variantPhrase}` : '';
  const where =
    change.target?.kind === 'surface' && slot
      ? `${target} as ${surfaceSlotPhrase(change, slot)}${variant}`
      : `${target ?? 'its target'}${variant}`;
  const detail = `By ${actorLabel(change.actor, userName)}${SOURCE_CLAUSE[change.source] ?? ''}.`;
  const tone: EventTone =
    name === 'policy_change_refused'
      ? 'deny'
      : name === 'policy_deleted' || name === 'policy_detached'
        ? 'warn'
        : 'neutral';
  const narrative = (summary: string) => ({
    title: policyChangeTitle(name),
    tone,
    summary,
    detail,
  });

  switch (name) {
    case 'policy_created':
      return narrative(`Policy definition ${versioned} was created.`);
    case 'policy_deleted':
      return narrative(`Policy definition ${quoted} was deleted.`);
    case 'policy_updated': {
      const on = !change.policy_definition_id && target ? ` on ${target}` : '';
      const versions =
        typeof change.previous_policy_version === 'number' &&
        typeof change.policy_version === 'number' &&
        change.previous_policy_version !== change.policy_version
          ? ` from v${change.previous_policy_version} to v${change.policy_version}`
          : '';
      const parts = changedPartsLabel(change.changed);
      return narrative(`${quoted}${on} changed${versions}${parts ? `: ${parts}` : ''}.`);
    }
    case 'policy_attached': {
      // An attachment that decides nothing yet must not read like an enforced one.
      const inactive =
        change.mode === 'monitor_only'
          ? `, ${modeLabel(change.mode)}`
          : change.enabled === false
            ? ', disabled'
            : '';
      return narrative(`${versioned} was added to ${where}${inactive}.`);
    }
    case 'policy_detached':
      return narrative(`${versioned} was removed from ${where}.`);
    case 'policy_attachment_changed':
      if (change.previous_mode && change.mode) {
        return narrative(
          `${quoted} on ${where} switched from ${modeLabel(change.previous_mode)} to ${modeLabel(change.mode)}.`
        );
      }
      return narrative(`${quoted} on ${where} was ${change.enabled ? 'enabled' : 'disabled'}.`);
    case 'policy_change_refused': {
      const attempted = change.action ?? 'policy_change_refused';
      const owner = attempted === 'policy_updated' && change.changed?.includes('owner');
      const verb = owner ? 'Reassigning the owner of' : (REFUSED_VERB[attempted] ?? 'Changing');
      const object = policy
        ? quoted
        : attempted === 'policy_created'
          ? 'a policy definition'
          : `a policy${target ? ` to ${target}` : ''}`;
      const status = [change.status, change.reason?.replace(/_/g, ' ')].filter(Boolean).join(', ');
      return narrative(`${verb} ${object} was refused${status ? ` (${status})` : ''}.`);
    }
  }
}

/**
 * Where a forwarded request went, as its record names it, e.g.
 * "https://agent.example/mcp over Fabric, on variant beta".
 */
function forwardedTo(entry: AuditEntry): string {
  const variantPhrase = surfaceVariantPhrase(entry.surface_variant);
  return `${fieldStr(entry.target_endpoint) ?? 'its target'}${entry.via_fabric ? ' over Fabric' : ''}${
    variantPhrase ? `, ${variantPhrase}` : ''
  }`;
}

/** A surface slot as the policy a surface holds, e.g. "its inbound policy". */
function surfaceSlotPhrase(change: PolicyChangeData, slot: string): string {
  if (change.slot === 'transit_point' && change.transit_point) {
    return `the ${change.scope === 'response' ? 'response' : 'request'} policy of transit point ${change.transit_point}`;
  }
  if (change.slot === 'mcp_tool' && change.mcp_tool_name) {
    return `the MCP tool policy for ${change.mcp_tool_name}`;
  }
  if (change.slot === 'mcp_tool_gate' && change.gate) {
    const point = change.transit_point ? ` on transit point ${change.transit_point}` : '';
    return `the condition of MCP tool gate ${change.gate}${point}`;
  }
  return `its ${slot}`;
}

/** The leg a Target authentication change names, e.g. "the Target of Orders, on variant beta". */
function targetAuthLeg(change: TargetAuthChangeData, surface?: string): string {
  const leg =
    change.leg === 'transit_point'
      ? `Transit Point ${change.transit_point ?? change.transit_point_id ?? ''}`.trim()
      : 'the Target';
  const variantPhrase = isBaseSurfaceVariant(change.surface_variant)
    ? undefined
    : surfaceVariantPhrase(change.surface_variant);
  return `${leg}${surface ? ` of ${surface}` : ''}${variantPhrase ? `, ${variantPhrase}` : ''}`;
}

function describeTargetAuthChange(
  change: TargetAuthChangeData,
  surface: string | undefined,
  userName?: UserNameResolver
): EventNarrative {
  const leg = targetAuthLeg(change, surface);
  const provider = change.provider_id ? ` (provider ${change.provider_id})` : '';
  let summary: string;
  if (change.previous_method === 'none' && change.method !== 'none') {
    summary = `Target authentication was added to ${leg}: it now uses ${targetAuthMethodLabel(change.method)}${provider}.`;
  } else if (change.method === 'none' && change.previous_method !== 'none') {
    summary = `Target authentication was removed from ${leg}: it no longer sends a credential.`;
  } else if (change.previous_method !== change.method) {
    summary = `Target authentication of ${leg} changed from ${targetAuthMethodLabel(change.previous_method)} to ${targetAuthMethodLabel(change.method)}${provider}.`;
  } else {
    const parts = changedPartsLabel(change.changed);
    summary = `Target authentication of ${leg} changed${parts ? `: ${parts}` : ''}.`;
  }
  return {
    title: 'Target authentication changed',
    tone: 'neutral',
    summary,
    detail: `By ${actorLabel(change.actor, userName)}.`,
  };
}

/**
 * Turns an audit entry into a human-friendly title + two-line description used
 * by the master list. Title colour comes from {@link eventTone}; the summary and
 * detail lines read as plain English so an operator can scan the log without
 * decoding badges.
 */
export function describeEntry(entry: AuditEntry, userName?: UserNameResolver): EventNarrative {
  const change = policyChange(entry);
  if (change) return describePolicyChange(change.name, change.change, userName);
  const tone = eventTone(entry);
  const pd = policyDecision(entry);
  const tc = trustCheck(entry);
  const name = eventTypeName(entry);
  const surface = entry.channel_name || surfaceIdOf(entry) || undefined;
  const caller = callerDidOf(entry) || undefined;
  const provider = entry.provider_name || entry.provider_id || undefined;

  if (pd) {
    const allow = isAllowDecision(pd.decision);
    const target =
      pd.http_method && pd.http_path
        ? `${pd.http_method} ${pd.http_path}`
        : surface
          ? `request to ${surface}`
          : 'request';
    const policyName = pd.policy_name || pd.policy_id || 'policy';
    const flow = pd.flow ? ` on the ${flowLabel(pd.flow)} leg` : '';
    const variantPhrase = surfaceVariantPhrase(entry.surface_variant);
    // A gateway policy is the same for every surface and variant: name where it applied, never
    // as a policy of that variant.
    const gatewayPolicy =
      pd.stage === 'caller' ? 'Caller rule of gateway-wide policy' : 'Gateway-wide policy';
    const summary =
      pd.scope === 'gateway'
        ? `${gatewayPolicy} “${policyName}”${flow}${surface ? `, applied to ${surface}` : ''}${
            variantPhrase ? `, ${variantPhrase.replace(/^on variant /, 'variant ')}` : ''
          }.`
        : `${scopeLabel(pd.scope)} policy “${policyName}”${flow}${variantPhrase ? `, ${variantPhrase}` : ''}.`;
    const parts: string[] = [];
    if (caller) parts.push(`Caller ${caller}`);
    if (surface) parts.push(caller ? `→ ${surface}` : surface);
    if (entry.protocol) parts.push(`(${entry.protocol})`);
    let detail = parts.join(' ');
    if (!allow && pd.deny_reason) {
      detail = detail ? `${detail} — ${pd.deny_reason}` : pd.deny_reason;
    }
    return {
      title: `${allow ? 'Allowed' : 'Denied'} ${target}`,
      tone,
      summary,
      detail: detail || undefined,
    };
  }

  const rejected = requestRejected(entry);
  if (rejected) {
    const variantPhrase = surfaceVariantPhrase(entry.surface_variant, rejected.requested_variant);
    const where = `${surface ?? 'an unmatched route'}${variantPhrase ? `, ${variantPhrase}` : ''}`;
    // `http_status` is absent on Fabric, where no HTTP response is involved.
    const answered =
      typeof rejected.http_status === 'number'
        ? `The caller got HTTP ${rejected.http_status}${
            typeof rejected.rpc_error_code === 'number'
              ? ` with JSON-RPC error ${rejected.rpc_error_code}`
              : ''
          }.`
        : entry.via_fabric
          ? 'Refused over Fabric, so no HTTP status was recorded.'
          : undefined;
    const transitPoint = rejected.target_auth?.transit_point;
    if (isTargetAuthPassthrough(rejected)) {
      const credential = transitPoint
        ? `the credential of Transit Point ${transitPoint}`
        : 'the Target credential';
      return {
        title: 'Forwarded without Target credential',
        tone,
        summary: `Forwarded on ${where} without ${credential}: target auth failed, and the fallback is passthrough.`,
      };
    }
    if (rejected.target_auth?.outcome === 'refused_by_target') {
      const status = rejected.target_auth.upstream_status;
      const refusedBy = transitPoint ? `Transit Point ${transitPoint}` : 'The Target';
      return {
        title: 'Target refused the credential',
        tone,
        summary: `${refusedBy} on ${where} refused the gateway's credential${
          status != null ? ` with ${status}` : ''
        }.`,
        detail: answered,
      };
    }
    return {
      title: 'Request refused',
      tone,
      summary: `Refused at ${rejected.stage} on ${where}: ${rejected.reason.replace(/_/g, ' ')}.`,
      detail: answered,
    };
  }

  if (tc) {
    // `authority_id` / `entity_id` are omitted on the target-leg
    // "unavailable" paths (`AGENT_CARD_UNAVAILABLE`,
    // `TRUST_REGISTRY_METADATA_UNAVAILABLE`), so the summary falls
    // back to a plain phrasing that doesn't invent noise strings.
    const leg = tc.leg.replace(/_/g, ' ');
    const summary =
      tc.authority_id && tc.entity_id
        ? `The ${leg} leg verified ${tc.entity_id} against ${tc.authority_id}.`
        : `The ${leg} leg trust check could not be evaluated.`;
    return {
      title: tc.ok ? 'Trust check passed' : 'Trust check failed',
      tone,
      summary,
      detail:
        !tc.ok && tc.error_code
          ? `Failed because ${trustErrorClause(tc.error_code, tc.leg)}.`
          : undefined,
    };
  }

  const authChange = targetAuthChange(entry);
  if (authChange) return describeTargetAuthChange(authChange, surface, userName);

  const redemption = workloadGrantRedemption(entry);
  if (redemption) {
    return {
      title: 'Workload grant redeemed',
      tone,
      summary: `Agent ${redemption.grant_subject} of ${redemption.grant_issuer} got an access token for ${redemption.resource}.`,
      detail: `Grant ${redemption.grant_jti} was used up; token ${redemption.token_jti} was issued for it.`,
    };
  }

  const forced = secretForceDelete(entry);
  if (forced) {
    const count = forced.referrers?.length ?? 0;
    return {
      title: 'Secret force-deleted',
      tone,
      summary:
        count > 0
          ? `Secret ${forced.secret_id} was deleted while ${count} ${count === 1 ? 'record' : 'records'} still used it.`
          : `Secret ${forced.secret_id} was deleted with force.`,
      detail: `By ${actorLabel(forced.actor, userName)}.`,
    };
  }

  const tt = traceTerminated(entry);
  if (tt) {
    const leg = `${flowLabel(tt.flow)} leg`;
    return {
      title: 'Trace terminated at egress',
      tone: 'neutral',
      summary: `This gateway kept its own trace and forwarded a fresh one on the ${leg}${
        surface ? ` to ${surface}` : ''
      }.`,
      detail: `own ${tt.own_trace_id} → downstream ${tt.downstream_trace_id}`,
    };
  }

  if (requestForwarded(entry)) {
    return {
      title: 'Request forwarded',
      tone,
      summary: `The Access Point${surface ? ` of ${surface}` : ''} forwarded the request to ${forwardedTo(entry)}.`,
      detail: caller
        ? `Caller ${caller}${entry.protocol ? ` (${entry.protocol})` : ''}.`
        : 'No verified caller.',
    };
  }

  const transitForwarded = transitRequestForwarded(entry);
  if (transitForwarded) {
    return {
      title: 'Transit request forwarded',
      tone,
      summary: `Transit Point ${transitForwarded.transit_point}${surface ? ` of ${surface}` : ''} forwarded the request to ${forwardedTo(entry)}.`,
      detail:
        'The original caller is on the Access Point’s Request Forwarded record of the same trace.',
    };
  }

  switch (name) {
    case 'vp_injected': {
      const holder = entry.agent_identity_did || entry.agent_did || caller;
      return {
        title: 'Verifiable Presentation injected',
        tone,
        summary: holder
          ? `A signed VP for agent ${holder} was injected into the request.`
          : 'A signed VP was injected into the request.',
        detail: surface
          ? `Forwarded to ${surface}${entry.protocol ? ` (${entry.protocol})` : ''}.`
          : undefined,
      };
    }
    case 'token_injected':
    case 'token_refreshed': {
      const action = name === 'token_injected' ? 'injected' : 'refreshed';
      const scopes = Array.isArray(entry.scopes) ? (entry.scopes as string[]) : [];
      return {
        title: `Access token ${action}`,
        tone,
        summary: provider
          ? `A ${provider} access token was ${action}${
              entry.inject_as ? ` as ${entry.inject_as}` : ''
            }.`
          : `An access token was ${action}.`,
        detail: scopes.length ? `Scopes: ${scopes.join(', ')}.` : undefined,
      };
    }
    case 'consent_granted': {
      const end = consentTime(entry.detail, 'consent_expires_at');
      return {
        title: 'Consent granted',
        tone,
        summary: provider
          ? `The user granted consent for ${provider}.`
          : 'The user granted consent.',
        detail: end ? `It ends ${end}.` : undefined,
      };
    }
    case 'consent_required':
      return {
        title: 'Consent required',
        tone,
        summary: provider
          ? `Access to ${provider} is paused until the user grants consent.`
          : 'Access is paused until the user grants consent.',
      };
    case 'consent_expired':
      return {
        title: 'Consent expired',
        tone,
        summary: provider
          ? `The consent for ${provider} reached its time limit, so the stored credential was removed.`
          : 'A consent reached its time limit, so the stored credential was removed.',
        detail: 'The person is asked to consent again the next time the agent needs it.',
      };
    case 'consent_limited': {
      const end = consentTime(entry.detail, 'consent_expires_at');
      const previous = consentTime(entry.detail, 'previous_end');
      return {
        title: 'Consent limited',
        tone,
        summary: provider
          ? `An operator made the consent for ${provider} end sooner.`
          : 'An operator made a consent end sooner.',
        detail: end
          ? `It now ends ${end}${previous ? `, not ${previous}` : ''}. The credential is used until then. It was not revoked.`
          : 'The credential is used until its new end. It was not revoked.',
      };
    }
    case 'refresh_failed':
      return {
        title: 'Token refresh failed',
        tone,
        summary: provider
          ? `Refreshing the ${provider} token failed.`
          : 'Refreshing the access token failed.',
      };
    case 'token_revoked':
      return {
        title: 'Token revoked',
        tone,
        summary: provider ? `The ${provider} token was revoked.` : 'The token was revoked.',
      };
    case 'user_tokens_revoked':
      return {
        title: 'User tokens revoked',
        tone,
        summary: 'All of the user’s stored tokens were revoked.',
      };
    case 'token_not_found':
      return {
        title: 'Token not found',
        tone,
        summary: provider ? `No stored ${provider} token was found.` : 'No stored token was found.',
      };
    default:
      return {
        title: categoryLabel(name),
        tone,
        summary: surface ? `Event recorded for ${surface}.` : 'Audit event recorded.',
        detail: caller ? `Caller ${caller}.` : undefined,
      };
  }
}
