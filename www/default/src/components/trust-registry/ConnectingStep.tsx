import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, apiClient } from '../../api';
import type { TrustRegistry } from '../../types';
import { getErrorMessage } from '../../utils/apiError';
import AdminDidSetup from './AdminDidSetup';
import {
  createTrustRegistryBody,
  failedTrustRegistryId,
  TrustRegistryDetails,
} from './registryDetails';

interface ConnectingStepProps {
  details: TrustRegistryDetails;
  onComplete: (trustRegistry: TrustRegistry) => void;
  /** Return to the details form, after the failed registry, if any, is deleted. */
  onBackToDetails: () => void;
  onOpenRegistry: (id: string) => void;
}

type Attempt =
  | { state: 'working'; progress: number; message: string }
  | {
      state: 'failed';
      message: string;
      /** The registry the failed create stored, which Retry reconnects. */
      registryId: string | null;
      registry: TrustRegistry | null;
    };

const CONNECT_FAILED = 'Failed to connect to trust registry';

const ConnectingStep: React.FC<ConnectingStepProps> = ({
  details,
  onComplete,
  onBackToDetails,
  onOpenRegistry,
}) => {
  const adminDid = details.transport === 'admin_did';
  const [attempt, setAttempt] = useState<Attempt>({
    state: 'working',
    progress: 10,
    message: 'Initiating connection...',
  });
  const [leaving, setLeaving] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const mounted = useRef(true);
  const onCompleteRef = useRef(onComplete);
  onCompleteRef.current = onComplete;

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const fail = useCallback(async (err: unknown, registryId: string | null) => {
    const registry = registryId
      ? await apiClient.getTrustRegistry(registryId).catch(() => null)
      : null;
    if (!mounted.current) return;
    setAttempt({
      state: 'failed',
      message: getErrorMessage(err, CONNECT_FAILED),
      registryId,
      registry,
    });
  }, []);

  useEffect(() => {
    let cancelled = false;
    const timers: ReturnType<typeof setTimeout>[] = [];
    const pause = (ms: number) =>
      new Promise<void>(resolve => {
        timers.push(setTimeout(resolve, ms));
      });
    const working = (progress: number, message: string) =>
      setAttempt({ state: 'working', progress, message });

    const connect = async () => {
      working(20, adminDid ? "Creating this gateway's admin DID..." : 'Parsing OOB invitation...');
      await pause(400);
      if (cancelled) return;
      working(
        40,
        adminDid
          ? "Connecting through the registry's mediator..."
          : 'Establishing secure DIDComm connection...'
      );

      let created: TrustRegistry;
      try {
        created = await apiClient.createTrustRegistry(createTrustRegistryBody(details));
      } catch (err) {
        if (!cancelled) await fail(err, failedTrustRegistryId(err));
        return;
      }

      if (cancelled) return;
      working(80, 'Verifying connection...');
      await pause(400);
      if (cancelled) return;
      const status = created.connection_status;
      working(
        100,
        adminDid
          ? "Admin DID created! The registry's operator lists it next."
          : status === 'awaiting_approval' || status === 'connecting'
            ? 'Setup sent! Awaiting trust registry admin approval.'
            : 'Connection established!'
      );
      await pause(500);
      if (cancelled) return;
      onCompleteRef.current(created);
    };

    connect();

    return () => {
      cancelled = true;
      timers.forEach(clearTimeout);
    };
  }, [details, adminDid, fail]);

  const retry = async (registryId: string) => {
    setDeleteError('');
    setAttempt({
      state: 'working',
      progress: 40,
      message: adminDid
        ? "Connecting again through the registry's mediator..."
        : 'Connecting to the trust registry again...',
    });
    try {
      await apiClient.reconnectTrustRegistry(registryId);
      const registry = await apiClient.getTrustRegistry(registryId);
      if (mounted.current) onCompleteRef.current(registry);
    } catch (err) {
      await fail(err, registryId);
    }
  };

  const backToDetails = async (registryId: string | null) => {
    setDeleteError('');
    if (registryId) {
      setLeaving(true);
      try {
        await apiClient.deleteTrustRegistry(registryId);
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 404)) {
          if (mounted.current) {
            setDeleteError(
              `The failed registry could not be deleted, so the details stay here: ${getErrorMessage(err)}`
            );
            setLeaving(false);
          }
          return;
        }
      }
    }
    onBackToDetails();
  };

  if (attempt.state === 'failed') {
    const { registryId, registry } = attempt;
    const refusedDid = adminDid ? registry?.our_did : undefined;
    return (
      <div className="card shadow" data-testid="wizard-step-connect-failed">
        <div className="card-header py-3">
          <h6 className="m-0 font-weight-bold text-primary">
            <i className="fas fa-plug me-2" aria-hidden="true"></i> Connecting to Trust Registry
          </h6>
        </div>
        <div className="card-body">
          <div className="text-center pt-4 pb-3">
            <div className="mb-4">
              <i
                className="fas fa-exclamation-triangle hero-status-icon danger"
                aria-hidden="true"
              ></i>
            </div>
            <h5 className="mb-2">Couldn&apos;t connect to the trust registry</h5>
            <p className="mb-2" data-testid="trust-registry-connect-error">
              {attempt.message}
            </p>
            {registryId && (
              <p className="text-muted small mb-0">
                The registry is saved as Failed. <strong>Retry</strong> connects it again with the
                same details; <strong>Back to details</strong> deletes it first.
              </p>
            )}
          </div>

          {refusedDid && (
            <div className="mx-auto mb-3" style={{ maxWidth: '640px' }}>
              <p className="mb-2" data-testid="trust-registry-connect-mediator-refused">
                The registry&apos;s mediator refused this gateway&apos;s admin DID. If the mediator
                admits only listed DIDs (Explicit Allow), its administrator adds this DID; then use{' '}
                <strong>Retry</strong>.
              </p>
              <AdminDidSetup adminDid={refusedDid} />
            </div>
          )}

          {deleteError && (
            <div
              className="alert alert-danger mx-auto"
              role="alert"
              style={{ maxWidth: '640px' }}
              data-testid="trust-registry-connect-delete-error"
            >
              {deleteError}
            </div>
          )}

          <div className="d-flex justify-content-center flex-wrap" style={{ gap: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary"
              data-testid="wizard-back"
              onClick={() => backToDetails(registryId)}
              disabled={leaving}
            >
              <i className="fas fa-arrow-left me-1" aria-hidden="true"></i>
              {leaving ? 'Deleting the failed registry...' : 'Back to details'}
            </button>
            {registryId && (
              <>
                <button
                  type="button"
                  className="btn btn-outline-primary"
                  data-testid="trust-registry-connect-open-button"
                  onClick={() => onOpenRegistry(registryId)}
                  disabled={leaving}
                >
                  <i className="fas fa-external-link-alt me-1" aria-hidden="true"></i> Open registry
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  data-testid="trust-registry-connect-retry-button"
                  onClick={() => retry(registryId)}
                  disabled={leaving}
                >
                  <i className="fas fa-redo me-1" aria-hidden="true"></i> Retry
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="card shadow" data-testid="wizard-step-connecting">
      <div className="card-header py-3">
        <h6 className="m-0 font-weight-bold text-primary">
          <i className="fas fa-plug me-2" aria-hidden="true"></i> Connecting to Trust Registry
        </h6>
      </div>
      <div className="card-body">
        <div className="text-center py-5">
          <div className="mb-4">
            <div
              className="spinner-border text-primary"
              style={{ width: '3rem', height: '3rem' }}
              role="status"
            >
              <span className="visually-hidden">Connecting</span>
            </div>
          </div>

          <h5 className="mb-3">{attempt.message}</h5>

          <div className="progress mb-3 mx-auto" style={{ height: '25px', maxWidth: '500px' }}>
            <div
              className="progress-bar progress-bar-striped progress-bar-animated"
              role="progressbar"
              style={{ width: `${attempt.progress}%` }}
              aria-valuenow={attempt.progress}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              {attempt.progress}%
            </div>
          </div>
        </div>

        <div className="alert alert-info" role="note">
          <i className="fas fa-info-circle me-2" aria-hidden="true"></i>
          <strong>What&apos;s happening?</strong>
          <p className="mb-0 mt-2">
            {adminDid
              ? "The gateway is creating this gateway's admin DID for the registry and connecting to the registry's mediator with it. This may take a few seconds."
              : 'The gateway is accepting the OOB invitation, creating its DID for this registry, and establishing a secure DIDComm connection with the trust registry. This may take a few seconds.'}
          </p>
        </div>
      </div>
    </div>
  );
};

export default ConnectingStep;
