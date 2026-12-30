import type { OutboundCredentialFormRow } from './_shared/OutboundCredentialsListSection';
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
 * Point, a Transit Point's credential binding, or a Credential Delegation binding beside one
 * that has its provider. A draft is built from that payload, so the editors keep no new draft
 * meanwhile: reopening one would show the setting off or drop the binding, and Save would remove
 * a stored one. A Credential Delegation element whose bindings all lack a provider is not
 * pending: reopening takes those from the canvas.
 */
export function hasPendingCredential(nodes: ReadonlyArray<CanvasNode>): boolean {
  return nodes.some(node => {
    if (node.type === 'credential-delegation') {
      const rows = node.config?.outbound_credentials_form as
        | ReadonlyArray<Partial<OutboundCredentialFormRow> | null>
        | undefined;
      if (!Array.isArray(rows)) return false;
      return (
        rows.some(row => !row?.credential_provider_id) &&
        rows.some(row => !!row?.credential_provider_id)
      );
    }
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
