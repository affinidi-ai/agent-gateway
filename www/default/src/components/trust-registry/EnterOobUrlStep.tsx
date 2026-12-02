import React, { useState } from 'react';
import { validateUrl } from '../../utils/urlValidation';
import type { TrustRegistryTransport } from '../../types';
import { emptyTrustRegistryDetails, isDid, TrustRegistryDetails } from './registryDetails';

interface EnterOobUrlStepProps {
  initial?: TrustRegistryDetails;
  onNext: (details: TrustRegistryDetails) => void;
  onCancel: () => void;
}

/** The first problem with `details`, or `null` when they can be sent. */
export const detailsError = (details: TrustRegistryDetails): string | null => {
  if (!details.name) return 'Name is required';
  if (details.transport === 'connection_point') {
    if (!details.oobUrl) return 'OOB URL is required';
    const result = validateUrl(details.oobUrl);
    return result.valid ? null : result.error;
  }
  if (!details.registryDid) return 'Registry DID is required';
  if (!isDid(details.registryDid)) return 'Registry DID must be a DID, such as did:web:…';
  if (!details.mediatorDid) return 'Mediator DID is required';
  if (!isDid(details.mediatorDid)) return 'Mediator DID must be a DID, such as did:web:…';
  return null;
};

const EnterOobUrlStep: React.FC<EnterOobUrlStepProps> = ({
  initial = emptyTrustRegistryDetails,
  onNext,
  onCancel,
}) => {
  const [details, setDetails] = useState<TrustRegistryDetails>(initial);
  const [error, setError] = useState('');

  const set = (field: keyof TrustRegistryDetails) => (value: string) =>
    setDetails(current => ({ ...current, [field]: value }));

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed: TrustRegistryDetails = {
      ...details,
      name: details.name.trim(),
      description: details.description.trim(),
      oobUrl: details.oobUrl.trim(),
      registryDid: details.registryDid.trim(),
      mediatorDid: details.mediatorDid.trim(),
    };
    const problem = detailsError(trimmed);
    setError(problem ?? '');
    if (!problem) {
      onNext(trimmed);
    }
  };

  const adminDid = details.transport === 'admin_did';

  return (
    <div className="card shadow">
      <div className="card-header py-3">
        <h6 className="m-0 font-weight-bold text-primary">
          <i className="fas fa-link me-2"></i> Enter Trust Registry Connection Details
        </h6>
      </div>
      <div className="card-body">
        <p className="text-muted mb-4">
          Connect through the registry's connection point with the OOB (Out-of-Band) invitation URL
          its operator gives you, or as one of the registry's admin DIDs, which its operator lists
          after this gateway creates its DID.
        </p>

        {error && (
          <div
            className="alert alert-danger"
            role="alert"
            data-testid="trust-registry-details-error"
          >
            <i className="fas fa-exclamation-circle me-2"></i>
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate>
          <div className="mb-3">
            <label htmlFor="name" className="form-label">
              Name *
            </label>
            <input
              type="text"
              className="form-control"
              id="name"
              value={details.name}
              onChange={e => set('name')(e.target.value)}
              placeholder="e.g. Affinidi Trust Registry"
              autoFocus
              required
            />
          </div>

          <div className="mb-3">
            <label htmlFor="description" className="form-label">
              Description
            </label>
            <textarea
              className="form-control"
              id="description"
              rows={2}
              value={details.description}
              onChange={e => set('description')(e.target.value)}
              placeholder="Optional description of this trust registry"
            />
          </div>

          <div className="mb-3">
            <label htmlFor="didMethod" className="form-label">
              DID Method
            </label>
            <select
              className="form-select dropdown-styling"
              id="didMethod"
              value={details.didMethod}
              onChange={e => set('didMethod')(e.target.value)}
            >
              <option value="web">Web (did:web)</option>
              <option value="webvh">WebVH (did:webvh)</option>
              <option value="peer">Peer (did:peer)</option>
            </select>
            <small className="form-text text-muted">
              The DID method used to generate the per-registry identity for this connection.
            </small>
          </div>

          <div className="mb-3">
            <label htmlFor="transport" className="form-label">
              Connection Method
            </label>
            <select
              className="form-select dropdown-styling"
              id="transport"
              data-testid="trust-registry-transport-select"
              value={details.transport}
              onChange={e => set('transport')(e.target.value as TrustRegistryTransport)}
            >
              <option value="connection_point">Connection point invitation (OOB URL)</option>
              <option value="admin_did">Admin DID</option>
            </select>
            <small className="form-text text-muted">
              {adminDid
                ? "The gateway sends signed Trust Tasks as one of the registry's admin DIDs. The operator adds the gateway's new DID to ADMIN_DIDS and restarts the registry."
                : "The gateway accepts the registry's invitation and waits for its operator to approve the connection."}
            </small>
          </div>

          {adminDid ? (
            <>
              <div className="mb-3">
                <label htmlFor="registryDid" className="form-label">
                  Registry DID *
                </label>
                <input
                  type="text"
                  className="form-control"
                  id="registryDid"
                  data-testid="trust-registry-registry-did-input"
                  value={details.registryDid}
                  onChange={e => set('registryDid')(e.target.value)}
                  placeholder="did:web:trust-registry.example.com"
                  required
                />
                <small className="form-text text-muted">
                  The DID the registry receives DIDComm messages on.
                </small>
              </div>
              <div className="mb-4">
                <label htmlFor="mediatorDid" className="form-label">
                  Mediator DID *
                </label>
                <input
                  type="text"
                  className="form-control"
                  id="mediatorDid"
                  data-testid="trust-registry-mediator-did-input"
                  value={details.mediatorDid}
                  onChange={e => set('mediatorDid')(e.target.value)}
                  placeholder="did:web:mediator.example.com"
                  required
                />
                <small className="form-text text-muted">
                  The DIDComm mediator the registry listens on. If it uses Explicit Allow, its
                  administrator must admit the gateway's new DID too.
                </small>
              </div>
            </>
          ) : (
            <div className="mb-4">
              <label htmlFor="oobUrl" className="form-label">
                OOB Invitation URL *
              </label>
              <input
                type="url"
                className="form-control"
                id="oobUrl"
                value={details.oobUrl}
                onChange={e => set('oobUrl')(e.target.value)}
                placeholder="https://trust-registry.example.com/oob?_oobid=..."
                required
              />
              <small className="form-text text-muted">
                The trust registry administrator provides this URL. It contains the invitation to
                establish a secure connection.
              </small>
            </div>
          )}

          <div className="d-flex justify-content-between">
            <button
              type="button"
              data-testid="wizard-cancel"
              className="btn btn-secondary"
              onClick={onCancel}
            >
              <i className="fas fa-times me-1"></i> Cancel
            </button>
            <button type="submit" data-testid="wizard-next" className="btn btn-primary">
              Connect <i className="fas fa-arrow-right ms-1"></i>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default EnterOobUrlStep;
