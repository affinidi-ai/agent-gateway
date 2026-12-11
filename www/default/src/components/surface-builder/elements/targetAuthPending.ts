import { isTransitPointType } from './edges/archetypes';
import {
  managedAgentTargetAuth,
  type ManagedAgentTargetAuthForm,
} from './managed-agent/targetAuth';
import {
  transitPointTargetAuth,
  type TransitPointTargetAuthForm,
} from './transit-point/targetAuth';
import type { CanvasNode } from './types';

/**
 * Whether a Managed Agent or Transit Point has Target authentication switched on with no secret
 * or provider picked yet, so the surface payload carries none for it. A draft is built from that
 * payload, so the editors keep no new draft meanwhile: reopening one would show Target
 * authentication off, and Save would remove a stored one.
 */
export function hasPendingTargetAuth(nodes: ReadonlyArray<CanvasNode>): boolean {
  return nodes.some(node => {
    if (node.type === 'target') {
      const config = node.config as ManagedAgentTargetAuthForm | undefined;
      return !!config?.target_auth_enabled && !managedAgentTargetAuth(config);
    }
    if (isTransitPointType(node.type)) {
      const config = node.config as TransitPointTargetAuthForm | undefined;
      const type = config?.auth_type;
      return !!type && type !== 'none' && !transitPointTargetAuth(config);
    }
    return false;
  });
}
