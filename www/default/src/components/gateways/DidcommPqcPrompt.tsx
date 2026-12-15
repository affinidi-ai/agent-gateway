import React, { useCallback, useState } from 'react';
import { apiClient } from '../../api';
import { AppButton } from '../shared/AppButton';
import { PqcRotatePrompt } from '../../pages/VtaConnectionsPage/PqcRotatePrompt';
import { showToast } from '../../utils/toaster';
import type { GatewayListItem } from '../../utils/gateways';

interface DidcommPqcPromptProps {
  gateway: Pick<GatewayListItem, 'id' | 'didcomm_key_agreement'>;
  /** Whether the user may edit gateways. */
  canEdit: boolean;
  /** Called after an upgrade, so the page reads the new posture. */
  onUpgraded: () => void | Promise<void>;
}

interface ConnectionPointUpgrade {
  connection_point_id: string;
  outcome?: 'unchanged' | 'upgraded' | null;
  error?: string | null;
  restart_error?: string | null;
  publish_error?: string | null;
}

export const NEEDS_WEBVH_DOMAIN_MESSAGE =
  'DIDComm with this gateway is not PQC safe: its did:peer or did:key identity cannot carry ML-KEM keys. It needs a did:webvh domain.';

/**
 * Offers to add ML-KEM-1024 and ML-KEM-768 keys to a remote gateway's DIDComm
 * identities, or says why it cannot.
 */
export const DidcommPqcPrompt: React.FC<DidcommPqcPromptProps> = ({
  gateway,
  canEdit,
  onUpgraded,
}) => {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);

  const upgrade = useCallback(async () => {
    setBusy(true);
    try {
      const response = await apiClient.fetch(
        `/api/v1/gateways/${encodeURIComponent(gateway.id)}/didcomm/ml-kem`,
        { method: 'POST' }
      );
      if (!response.ok) {
        showToast('error', (await response.text()) || 'The DIDComm keys could not be updated.');
        return;
      }
      const body: { connection_points: ConnectionPointUpgrade[] } = await response.json();
      const failed = body.connection_points.filter(cp => cp.error);
      const notRestarted = body.connection_points.filter(cp => cp.restart_error);
      const notPublished = body.connection_points.filter(cp => cp.publish_error);
      if (failed.length || notRestarted.length || notPublished.length) {
        showToast(
          'error',
          [
            ...failed.map(cp => `${cp.connection_point_id}: ${cp.error}`),
            ...notPublished.map(
              cp =>
                `${cp.connection_point_id}: the DID log has the ML-KEM keys, but not every copy peers read was updated (${cp.publish_error}). Publish the new DID version by hand.`
            ),
            ...notRestarted.map(
              cp =>
                `${cp.connection_point_id}: the ML-KEM keys are published, but its listener did not restart. Restart the gateway so it can open messages sent to the new keys.`
            ),
          ].join('; ')
        );
      } else {
        showToast('success', 'DIDComm keys updated. Peers see them once their caches refresh.');
      }
      setConfirming(false);
      await onUpgraded();
    } catch (e) {
      showToast('error', e instanceof Error ? e.message : 'The DIDComm keys could not be updated.');
    } finally {
      setBusy(false);
    }
  }, [gateway.id, onUpgraded]);

  if (gateway.didcomm_key_agreement === 'needs_webvh_domain') {
    return (
      <div
        className="small text-warning mt-1"
        onClick={e => e.stopPropagation()}
        data-testid={`gateway-didcomm-needs-webvh-${gateway.id}`}
      >
        <i className="fas fa-triangle-exclamation me-1" aria-hidden="true" />
        {NEEDS_WEBVH_DOMAIN_MESSAGE}
      </div>
    );
  }
  if (gateway.didcomm_key_agreement !== 'classical' || !canEdit) return null;

  return (
    <div onClick={e => e.stopPropagation()}>
      {!confirming && (
        <PqcRotatePrompt
          label="Make DIDComm PQC safe"
          onRotate={() => setConfirming(true)}
          data-testid={`gateway-didcomm-pqc-${gateway.id}`}
        />
      )}
      {confirming && (
        <div className="alert alert-warning small mt-1 mb-0" role="alertdialog">
          <p className="mb-2" data-testid={`gateway-didcomm-pqc-confirm-text-${gateway.id}`}>
            This gateway's DID documents for this connection gain ML-KEM-1024 and ML-KEM-768 keys,
            which are post-quantum safe. Existing keys stay, so messages keep flowing. Peers cache
            DID documents: another gateway sees the new keys within a day, or longer if it caches
            DID documents longer, a mediator within 5 minutes.
          </p>
          <AppButton
            variant="primary"
            size="sm"
            className="me-2"
            loading={busy}
            loadingLabel="Updating…"
            onClick={() => void upgrade()}
            data-testid={`gateway-didcomm-pqc-confirm-${gateway.id}`}
          >
            Add ML-KEM keys
          </AppButton>
          <AppButton
            variant="outline-secondary"
            size="sm"
            disabled={busy}
            onClick={() => setConfirming(false)}
            data-testid={`gateway-didcomm-pqc-cancel-${gateway.id}`}
          >
            Cancel
          </AppButton>
        </div>
      )}
    </div>
  );
};
