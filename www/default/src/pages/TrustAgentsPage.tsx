import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { usePermissions } from '../context/PermissionsContext';
import { AppButton } from '../components/shared/AppButton';
import { Badge } from '../components/shared/Badge';
import { EmptyState } from '../components/shared/EmptyState';
import { ROUTES, trustAgentResumePath } from '../routes';
import { showToast } from '../utils/toaster';
import { DOCS_URL } from '../config/docs';
import { VtaConnectionsList } from './VtaConnectionsPage/VtaConnectionsList';
import { ControlKeyCard } from './VtaConnectionsPage/ControlKeyCard';
import { StrandedAgentsError, useVtaConnections } from './VtaConnectionsPage/useVtaConnections';
import { hasWebvhIdentity } from './VtaConnectionsPage/vtaConnectionHelpers';
import type { ControlKeyAlgorithm, VtaConnection } from './VtaConnectionsPage/types';

/** What a Verifiable Trust Agent is for, shown while none is connected. */
const EMPTY_BODY =
  'A Verifiable Trust Agent holds the keys the gateway signs tokens and credentials with, so they never sit on the gateway. Add one to choose it as the signing key source for the gateway, an issuer or a surface.';

interface TrustAgentsPageProps {
  /** The Connections page's shared filter; the tab then shows no filter of its own. */
  externalSearchTerm?: string;
  onCountChange?: (filtered: number, total: number) => void;
}

/**
 * The Verifiable Trust Agent tab of Connections — the agents this gateway
 * can sign through, and what state each connection's pairing is in.
 */
const TrustAgentsPage: React.FC<TrustAgentsPageProps> = ({ externalSearchTerm, onCountChange }) => {
  const navigate = useNavigate();
  const { hasPermission } = usePermissions();
  const {
    connections,
    deployment,
    loading,
    error,
    reload,
    refresh,
    rotateControlKey,
    cancelControlKeyRotation,
    verify,
    revoke,
  } = useVtaConnections();
  const search = externalSearchTerm ?? '';
  const isEmbedded = externalSearchTerm !== undefined;
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmRevoke, setConfirmRevoke] = useState<string | null>(null);
  const [strandedConfirm, setStrandedConfirm] = useState<string | null>(null);

  const canEdit = hasPermission('vta_connections.edit');
  const canRotateKeys = hasPermission('key_management.edit');
  const canDelete = hasPermission('vta_connections.delete');

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return connections;
    return connections.filter(
      c =>
        c.name.toLowerCase().includes(needle) ||
        c.vta_did.toLowerCase().includes(needle) ||
        c.endpoint.toLowerCase().includes(needle)
    );
  }, [connections, search]);

  const anyRotating = connections.some(c => Boolean(c.control_key_state?.rotation));
  useEffect(() => {
    if (!anyRotating) return undefined;
    const timer = setInterval(() => void refresh(), 10000);
    return () => clearInterval(timer);
  }, [anyRotating, refresh]);

  const handleRotateKey = useCallback(
    async (connection: VtaConnection, algorithm?: ControlKeyAlgorithm) => {
      setBusyId(connection.id);
      try {
        const outcome = await rotateControlKey(connection, algorithm);
        showToast(
          'success',
          outcome === 'under_way'
            ? `${connection.name}: control key rotation is under way.`
            : hasWebvhIdentity(connection)
              ? `${connection.name}: control key rotated. Its DID did not change.`
              : `${connection.name}: control key rotated. It now signs in as a new did:webvh.`
        );
      } catch (e) {
        showToast(
          'error',
          e instanceof Error ? e.message : 'The control key could not be rotated.'
        );
      } finally {
        setBusyId(null);
      }
    },
    [rotateControlKey]
  );

  const handleCancelRotation = useCallback(
    async (connection: VtaConnection) => {
      setBusyId(connection.id);
      try {
        await cancelControlKeyRotation(connection);
        showToast('success', `${connection.name}: rotation cancelled. The previous key is in use.`);
      } catch (e) {
        showToast('error', e instanceof Error ? e.message : 'The rotation could not be cancelled.');
      } finally {
        setBusyId(null);
      }
    },
    [cancelControlKeyRotation]
  );

  const handleVerify = useCallback(
    async (connection: VtaConnection) => {
      setBusyId(connection.id);
      try {
        await verify(connection);
        showToast('success', `${connection.name} is connected.`);
      } catch (e) {
        showToast('error', e instanceof Error ? e.message : 'Verification failed.');
      } finally {
        setBusyId(null);
      }
    },
    [verify]
  );

  const handleRevoke = useCallback(
    async (connection: VtaConnection) => {
      // Two-step: the first click arms, the second commits — the shared
      // destructive pattern, because revoking stops every surface mapped to
      // this connection from signing immediately.
      // The stranded-agents acknowledgement covers only the click right after the
      // server's 409, so arming any row drops it and a later revoke asks again.
      if (confirmRevoke !== connection.id) {
        setConfirmRevoke(connection.id);
        setStrandedConfirm(null);
        showToast('error', `Click Revoke again to stop ${connection.name} signing.`);
        return;
      }
      const acknowledged = strandedConfirm === connection.id;
      setConfirmRevoke(null);
      setStrandedConfirm(null);
      setBusyId(connection.id);
      try {
        await revoke(connection, acknowledged);
        showToast('success', `${connection.name} is revoked and can no longer sign.`);
      } catch (e) {
        if (e instanceof StrandedAgentsError) {
          setStrandedConfirm(connection.id);
          setConfirmRevoke(connection.id);
          showToast('error', `${e.message} Click Revoke again to proceed.`);
        } else {
          showToast('error', e instanceof Error ? e.message : 'Revoke failed.');
        }
      } finally {
        setBusyId(null);
      }
    },
    [confirmRevoke, strandedConfirm, revoke]
  );

  useEffect(() => {
    onCountChange?.(filtered.length, connections.length);
  }, [filtered.length, connections.length, onCountChange]);

  const connectButton = canEdit ? (
    <AppButton
      variant="primary"
      size="md"
      data-testid="trust-agents-connect-button"
      onClick={() => navigate(ROUTES.TRUST_AGENT_CONNECT)}
      iconStart={<i className="fas fa-plus fa-sm me-1" aria-hidden="true" />}
    >
      Add VTA
    </AppButton>
  ) : null;

  return (
    <div className={isEmbedded ? '' : 'container-fluid'} data-testid="page-trust-agents">
      {deployment?.control_key && (
        <ControlKeyCard
          controlKey={deployment.control_key}
          canRotate={canRotateKeys}
          onRotated={reload}
        />
      )}

      <div className="card shadow mb-4">
        <div className="card-header py-3 d-flex justify-content-between align-items-center">
          <h6 className="m-0 font-weight-bold text-primary">
            <i className="fas fa-robot me-2" aria-hidden="true" />
            Verifiable Trust Agents
            <Badge
              value={filtered.length}
              suffix={search ? ` of ${connections.length}` : undefined}
              className="ms-2"
              ariaLabel={`${filtered.length} VTA connections`}
            />
          </h6>
          {connectButton}
        </div>

        <div className="card-body">
          {loading && (
            <div className="text-center py-4">
              <div className="spinner-border text-primary" role="status" />
            </div>
          )}

          {error && !loading && (
            <div className="alert alert-danger">
              <i className="fas fa-exclamation-triangle me-2" aria-hidden="true" />
              {error}
              <AppButton
                variant="outline-danger"
                size="sm"
                className="ms-3"
                onClick={() => void reload()}
              >
                Retry
              </AppButton>
            </div>
          )}

          {!loading && !error && connections.length === 0 && (
            <EmptyState
              icon="fa-robot"
              title="Add your first Verifiable Trust Agent"
              body={EMPTY_BODY}
              docsHref={DOCS_URL.connections}
            />
          )}

          {!loading && !error && connections.length > 0 && filtered.length === 0 && (
            <div className="text-center text-muted py-5">
              <i className="fas fa-search fa-3x mb-3" aria-hidden="true" />
              <p className="mb-0">No connections match your search.</p>
            </div>
          )}

          {!loading && !error && filtered.length > 0 && (
            <VtaConnectionsList
              connections={filtered}
              busyId={busyId}
              canEdit={canEdit}
              canDelete={canDelete}
              canRotateKeys={canRotateKeys}
              onOpen={connection => navigate(trustAgentResumePath(connection.id))}
              onVerify={handleVerify}
              onRevoke={handleRevoke}
              onRotateKey={handleRotateKey}
              onCancelRotation={handleCancelRotation}
            />
          )}
        </div>
      </div>
    </div>
  );
};

export default TrustAgentsPage;
