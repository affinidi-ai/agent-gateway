import React from 'react';
import type { TrustRegistry, TrustRegistryConnectionStatus } from '../../types';
import AdminDidSetup from './AdminDidSetup';

interface CompleteStepProps {
  trustRegistry: TrustRegistry;
  onFinish: () => void;
  onViewTrustRegistry: () => void;
}

const connectionStatusBadge = (status: TrustRegistryConnectionStatus) => {
  switch (status) {
    case 'connected':
      return <span className="badge text-bg-success">CONNECTED</span>;
    case 'connecting':
      return <span className="badge text-bg-warning">CONNECTING</span>;
    case 'awaiting_approval':
      return <span className="badge text-bg-info">AWAITING APPROVAL</span>;
    case 'disconnected':
      return <span className="badge text-bg-secondary">DISCONNECTED</span>;
    case 'failed':
      return <span className="badge text-bg-danger">FAILED</span>;
    default:
      return <span className="badge text-bg-secondary">{(status as string)?.toUpperCase()}</span>;
  }
};

const CompleteStep: React.FC<CompleteStepProps> = ({
  trustRegistry,
  onFinish,
  onViewTrustRegistry,
}) => {
  const adminDid = trustRegistry.transport === 'admin_did';
  return (
    <div className="card shadow">
      <div className="card-body">
        <div className="text-center py-5">
          <div className="mb-4">
            <i className="fas fa-check-circle hero-status-icon success"></i>
          </div>

          <h3 className="mb-3">Trust Registry Added Successfully!</h3>

          <p className="text-muted mb-4">
            {adminDid
              ? 'This gateway has its DID for the registry. The registry accepts it once its operator lists it as an admin DID.'
              : 'The trust registry connection has been established.'}
          </p>

          <div className="card bg-light mb-4 mx-auto" style={{ maxWidth: '600px' }}>
            <div className="card-body text-start">
              <h5 className="font-weight-bold mb-3 text-center">{trustRegistry.name}</h5>

              {trustRegistry.our_did && (
                <div className="mb-3">
                  <strong>Our DID:</strong>
                  <div className="mt-1">
                    <code style={{ fontSize: '0.85rem', wordBreak: 'break-all' }}>
                      {trustRegistry.our_did}
                    </code>
                  </div>
                </div>
              )}

              {trustRegistry.registry_did && (
                <div className="mb-3">
                  <strong>Registry DID:</strong>
                  <div className="mt-1">
                    <code style={{ fontSize: '0.85rem', wordBreak: 'break-all' }}>
                      {trustRegistry.registry_did}
                    </code>
                  </div>
                </div>
              )}

              {trustRegistry.main_did && (
                <div className="mb-3">
                  <strong>Main DID:</strong>
                  <div className="mt-1">
                    <code style={{ fontSize: '0.85rem', wordBreak: 'break-all' }}>
                      {trustRegistry.main_did}
                    </code>
                  </div>
                </div>
              )}

              {trustRegistry.description && (
                <div className="mb-3">
                  <strong>Description:</strong>
                  <div className="mt-1">{trustRegistry.description}</div>
                </div>
              )}

              <div className="mb-3">
                <strong>Connection Status:</strong>
                <div className="mt-1">{connectionStatusBadge(trustRegistry.connection_status)}</div>
              </div>

              <div className="mb-0">
                <strong>Created:</strong>
                <div className="mt-1">{new Date(trustRegistry.created_at).toLocaleString()}</div>
              </div>
            </div>
          </div>

          {adminDid && trustRegistry.our_did && (
            <div className="mx-auto mb-4" style={{ maxWidth: '600px' }}>
              <AdminDidSetup ourDid={trustRegistry.our_did} />
            </div>
          )}

          <div className="d-flex justify-content-center" style={{ gap: '1rem' }}>
            <button type="button" className="btn btn-secondary" onClick={onFinish}>
              <i className="fas fa-list me-2"></i> View All Trust Registries
            </button>
            <button type="button" className="btn btn-primary" onClick={onViewTrustRegistry}>
              <i className="fas fa-edit me-2"></i> Edit Trust Registry
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default CompleteStep;
