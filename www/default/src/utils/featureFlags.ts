import { useApp } from '../context/AppContext';
import type { Settings } from '../types';

/** Whether the agent-pay UI is shown: `feature_flags.agent_pay_delegation`, off unless `true`. */
export const agentPayEnabled = (settings: Settings | null | undefined): boolean =>
  settings?.feature_flags?.agent_pay_delegation === true;

/**
 * `agent_pay_delegation` from the loaded settings, and whether they have loaded
 * yet: before they have, the flag reads off.
 */
export function useAgentPayFlag(): { enabled: boolean; loaded: boolean } {
  const { state } = useApp();
  return { enabled: agentPayEnabled(state.settings), loaded: state.settings !== null };
}

/** Whether policy input can be captured: `feature_flags.policy_input_capture`, off unless `true`. */
export const policyInputCaptureEnabled = (settings: Settings | null | undefined): boolean =>
  settings?.feature_flags?.policy_input_capture === true;

/**
 * `policy_input_capture` from the loaded settings, and whether they have loaded
 * yet: before they have, the flag reads off. `loadFailed` says the settings could
 * not be read, so the flag reads off without being off; `retry` loads them again.
 */
export function usePolicyInputCaptureFlag(): {
  enabled: boolean;
  loaded: boolean;
  loadFailed: boolean;
  retry: () => Promise<void>;
} {
  const { state, actions } = useApp();
  return {
    enabled: policyInputCaptureEnabled(state.settings),
    loaded: state.settings !== null,
    loadFailed: state.settingsLoadFailed,
    retry: actions.loadSettings,
  };
}

/** Whether Workload Authorization Grants are on: `feature_flags.workload_authorization_grants`, off unless `true`. */
export const workloadGrantsEnabled = (settings: Settings | null | undefined): boolean =>
  settings?.feature_flags?.workload_authorization_grants === true;

/**
 * `workload_authorization_grants` from the loaded settings, and whether they have
 * loaded yet: before they have, the flag reads off.
 */
export function useWorkloadGrantsFlag(): { enabled: boolean; loaded: boolean } {
  const { state } = useApp();
  return { enabled: workloadGrantsEnabled(state.settings), loaded: state.settings !== null };
}

/** Permissions any one of which opens Credentials: a workload-issuers-only caller only while the grants flag is on. */
export const credentialsPermissions = (workloadGrantsOn: boolean): readonly string[] => [
  'settings.view',
  'credential_providers.view',
  'delegation_vault.view',
  ...(workloadGrantsOn ? ['workload_issuers.view'] : []),
];

/** Permissions any one of which opens Connections: a payment-gateways-only caller only while agent-pay is on, and a trust-agents-only caller always. */
export const connectionsPermissions = (agentPayOn: boolean): readonly string[] =>
  agentPayOn
    ? ['gateways.view', 'payment_gateways.view', 'vta_connections.view']
    : ['gateways.view', 'vta_connections.view'];
