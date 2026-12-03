import React, { useState } from 'react';
import { apiClient } from '../../api';
import type { TrustRegistry } from '../../types';
import { getErrorMessage } from '../../utils/apiError';
import { listRecordsMessage } from './registryDetails';

type Tone = 'success' | 'warning' | 'danger';
type Action = 'reconnect' | 'check-access' | 'list-records';

interface ActionResult {
  tone: Tone;
  text: string;
}

interface RegistryConnectionActionsProps {
  registry: TrustRegistry;
  onRegistryChange: (registry: TrustRegistry) => void;
}

const NOT_LISTED =
  "The registry doesn't list this gateway's admin DID yet. Ask its operator to append it to ADMIN_DIDS and restart the registry, then check again.";
const LISTED =
  "The registry lists this gateway's admin DID, so it accepts this gateway's records. The registry is Connected.";

/**
 * Reconnect, Check access and List records for one registry, with the outcome of the last one
 * shown beside the buttons in a status region that stays on the page.
 */
const RegistryConnectionActions: React.FC<RegistryConnectionActionsProps> = ({
  registry,
  onRegistryChange,
}) => {
  const [running, setRunning] = useState<Action | null>(null);
  const [result, setResult] = useState<ActionResult | null>(null);

  const run = async (action: Action, work: () => Promise<ActionResult>, failure: string) => {
    setRunning(action);
    setResult(null);
    let outcome: ActionResult;
    try {
      outcome = await work();
    } catch (err) {
      outcome = { tone: 'danger', text: getErrorMessage(err, failure) };
    }
    setResult(outcome);
    setRunning(null);
  };

  const reconnect = () =>
    run(
      'reconnect',
      async () => {
        const updated = await apiClient.reconnectTrustRegistry(registry.id);
        onRegistryChange(updated);
        return {
          tone: 'success',
          text:
            updated.transport === 'admin_did'
              ? 'Reconnected with the same admin DID. Use Check access to see whether the registry lists it.'
              : 'Reconnection initiated.',
        };
      },
      'Failed to reconnect'
    );

  const checkAccess = () =>
    run(
      'check-access',
      async () => {
        const checked = await apiClient.checkTrustRegistryAccess(registry.id);
        onRegistryChange(checked);
        return checked.connection_status === 'connected'
          ? { tone: 'success', text: LISTED }
          : { tone: 'warning', text: NOT_LISTED };
      },
      'Failed to check access'
    );

  const listRecords = () =>
    run(
      'list-records',
      async () => ({
        tone: 'success',
        text: listRecordsMessage(
          registry.name,
          await apiClient.listTrustRegistryRecords(registry.id)
        ),
      }),
      'Failed to list records'
    );

  const status = registry.connection_status;
  const spinner = (
    <span className="spinner-border spinner-border-sm me-1" aria-hidden="true"></span>
  );

  return (
    <div className="mt-3" data-testid="trust-registry-editor-actions">
      <div className="d-flex flex-wrap" style={{ gap: '0.5rem' }}>
        {(status === 'failed' || status === 'disconnected') && (
          <button
            type="button"
            className="btn btn-sm btn-warning"
            data-testid="trust-registry-editor-reconnect-button"
            onClick={reconnect}
            disabled={running !== null}
            title="Restores the connection using this gateway's stored DID for the registry, or completes the setup if it never connected. If a connected registry still fails, delete and re-add it."
          >
            {running === 'reconnect' ? (
              spinner
            ) : (
              <i className="fas fa-redo me-1" aria-hidden="true"></i>
            )}
            {running === 'reconnect' ? 'Reconnecting...' : 'Reconnect'}
          </button>
        )}
        {registry.transport === 'admin_did' && registry.our_did && (
          <button
            type="button"
            className={`btn btn-sm ${status === 'connected' ? 'btn-outline-primary' : 'btn-primary'}`}
            data-testid="trust-registry-editor-check-access-button"
            onClick={checkAccess}
            disabled={running !== null}
            title="Asks the registry whether it lists this gateway's admin DID, and updates the connection status"
          >
            {running === 'check-access' ? (
              spinner
            ) : (
              <i className="fas fa-user-check me-1" aria-hidden="true"></i>
            )}
            {running === 'check-access' ? 'Checking...' : 'Check access'}
          </button>
        )}
        {status === 'connected' && (
          <button
            type="button"
            className="btn btn-sm btn-outline-primary"
            data-testid="trust-registry-editor-ping-button"
            onClick={listRecords}
            disabled={running !== null}
            title="Lists the registry's records to confirm the connection is live, and reports the round-trip time and how many records it holds"
          >
            {running === 'list-records' ? (
              spinner
            ) : (
              <i className="fas fa-heartbeat me-1" aria-hidden="true"></i>
            )}
            List records
          </button>
        )}
      </div>
      <div role="status" data-testid="trust-registry-editor-action-result">
        {result && (
          <div className={`alert alert-${result.tone} py-2 px-3 mt-2 mb-0`} data-tone={result.tone}>
            {result.text}
          </div>
        )}
      </div>
    </div>
  );
};

export default RegistryConnectionActions;
