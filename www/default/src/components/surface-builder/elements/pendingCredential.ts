import { transitCredentialsToApi } from './_shared/TransitCredentialBindingSection';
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
 * Whether a credential setting is switched on with no secret or provider picked yet, so the
 * surface payload carries none for it: Target authentication on a Managed Agent or a Transit
 * Point, or a Transit Point's credential binding. A draft is built from that payload, so the
 * editors keep no new draft meanwhile: reopening one would show the setting off, and Save would
 * remove a stored one.
 */
export function hasPendingCredential(nodes: ReadonlyArray<CanvasNode>): boolean {
  return nodes.some(node => {
    if (node.type === 'target') {
      const config = node.config as ManagedAgentTargetAuthForm | undefined;
      return !!config?.target_auth_enabled && !managedAgentTargetAuth(config);
    }
    if (isTransitPointType(node.type)) {
      const config = node.config as
        | (TransitPointTargetAuthForm & { transit_credentials?: unknown })
        | undefined;
      const type = config?.auth_type;
      const binding = config?.transit_credentials;
      return (
        (!!type && type !== 'none' && !transitPointTargetAuth(config)) ||
        (!!binding && !transitCredentialsToApi(binding))
      );
    }
    return false;
  });
}
