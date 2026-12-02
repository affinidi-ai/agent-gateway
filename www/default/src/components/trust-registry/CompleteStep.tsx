import React from 'react';
import type { TrustRegistry } from '../../types';
import AdminDidSetup from './AdminDidSetup';
import ConnectionStatusBadge from './ConnectionStatusBadge';

interface CompleteStepProps {
  trustRegistry: TrustRegistry;
  onFinish: () => void;
  onViewTrustRegistry: () => void;
}

const CompleteStep: React.FC<CompleteStepProps> = ({
  trustRegistry,
  onFinish,
  onViewTrustRegistry,
}) => {
  const adminDid = trustRegistry.transport === 'admin_did';
  const waiting = trustRegistry.connection_status !== 'connected';
  const setupDid = adminDid ? trustRegistry.our_did : undefined;
  const didRows: Array<[string, string | undefined]> = [
    ['Our DID', adminDid ? undefined : trustRegistry.our_did],
    ['Registry DID', trustRegistry.registry_did],
    ['Main DID', trustRegistry.main_did],
    ['Mediator DID', adminDid ? trustRegistry.mediator_did : undefined],
  ];

  return (
    <div className="card shadow" data-testid="wizard-step-complete">
      <div className="card-body">
        <div className="text-center py-5">
          <div className="mb-4">
            <i
              className={`fas ${waiting ? 'fa-hourglass-half hero-status-icon info' : 'fa-check-circle hero-status-icon success'}`}
              aria-hidden="true"
              data-testid="trust-registry-complete-icon"
            ></i>
          </div>

          <h3 className="mb-3" data-testid="trust-registry-complete-heading">
            {waiting
              ? 'Registry added — waiting for its operator'
              : 'Trust Registry Added Successfully!'}
          </h3>

          <p className="text-muted mb-4" data-testid="trust-registry-complete-summary">
            {!waiting
              ? 'The trust registry connection has been established.'
              : adminDid
                ? "The registry accepts this gateway's records once its operator lists this gateway's admin DID. Send the operator the steps below."
                : "The registry's operator approves this gateway's connection. The registry's page shows Connected once they have."}
          </p>

          <div className="card bg-light mb-4 mx-auto" style={{ maxWidth: '600px' }}>
            <div className="card-body text-start">
              <h5 className="font-weight-bold mb-3 text-center">{trustRegistry.name}</h5>

              {didRows.map(([label, value]) =>
                value ? (
                  <div className="mb-3" key={label}>
                    <strong>{label}:</strong>
                    <div className="mt-1">
                      <code className="text-break" style={{ fontSize: '0.85rem' }}>
                        {value}
                      </code>
                    </div>
                  </div>
                ) : null
              )}

              {trustRegistry.description && (
                <div className="mb-3">
                  <strong>Description:</strong>
                  <div className="mt-1">{trustRegistry.description}</div>
                </div>
              )}

              <div className="mb-3">
                <strong>Connection Status:</strong>
                <div className="mt-1">
                  <ConnectionStatusBadge
                    status={trustRegistry.connection_status}
                    testId="trust-registry-complete-status"
                  />
                </div>
              </div>

              <div className="mb-0">
                <strong>Created:</strong>
                <div className="mt-1">{new Date(trustRegistry.created_at).toLocaleString()}</div>
              </div>
            </div>
          </div>

          {setupDid && waiting && (
            <div className="mx-auto mb-4" style={{ maxWidth: '600px' }}>
              <AdminDidSetup adminDid={setupDid}>
                Then open the registry&apos;s page and use <strong>Check access</strong> to confirm
                the registry lists this DID.
              </AdminDidSetup>
            </div>
          )}

          <div className="d-flex justify-content-center flex-wrap" style={{ gap: '1rem' }}>
            <button
              type="button"
              className="btn btn-secondary"
              data-testid="trust-registry-complete-list-button"
              onClick={onFinish}
            >
              <i className="fas fa-list me-2" aria-hidden="true"></i> View All Trust Registries
            </button>
            <button
              type="button"
              className="btn btn-primary"
              data-testid="trust-registry-complete-open-button"
              onClick={onViewTrustRegistry}
            >
              <i className="fas fa-arrow-right me-2" aria-hidden="true"></i> Open Registry Page
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default CompleteStep;
