import React, { useState } from 'react';
import { validateUrl } from '../../utils/urlValidation';
import { isDid } from '../../utils/did';
import type { TrustRegistryTransport } from '../../types';
import {
  emptyTrustRegistryDetails,
  TRUST_REGISTRY_TRANSPORT_LABELS,
  TrustRegistryDetails,
} from './registryDetails';

interface EnterOobUrlStepProps {
  initial?: TrustRegistryDetails;
  onNext: (details: TrustRegistryDetails) => void;
  onCancel: () => void;
}

/** Whether `did` is a DID of a method the gateway resolves for an admin DID registry. */
const isResolvableDid = (did: string): boolean =>
  isDid(did) &&
  (did.startsWith('did:web:') || did.startsWith('did:webvh:') || did.startsWith('did:peer:'));

/** The first problem with `details`, or `null` when they can be sent. */
export const detailsError = (details: TrustRegistryDetails): string | null => {
  if (!details.name) return 'Name is required';
  if (details.transport === 'connection_point') {
    if (!details.oobUrl) return 'OOB URL is required';
    const result = validateUrl(details.oobUrl);
    return result.valid ? null : result.error;
  }
  if (!details.registryDid) return 'Registry DID is required';
  if (!isResolvableDid(details.registryDid))
    return 'Registry DID must be a did:web, did:webvh or did:peer, such as did:web:…';
  if (!details.mediatorDid) return 'Mediator DID is required';
  if (!isResolvableDid(details.mediatorDid))
    return 'Mediator DID must be a did:web, did:webvh or did:peer, such as did:web:…';
  return null;
};

const TRANSPORTS = Object.keys(TRUST_REGISTRY_TRANSPORT_LABELS) as TrustRegistryTransport[];

interface DidTextareaProps {
  id: string;
  testId: string;
  value: string;
  placeholder: string;
  onChange: (value: string) => void;
}

/** A two-row field that shows a long DID whole and, like an input, takes no line breaks. */
const DidTextarea: React.FC<DidTextareaProps> = ({ id, testId, value, placeholder, onChange }) => (
  <textarea
    className="form-control"
    id={id}
    data-testid={testId}
    rows={2}
    value={value}
    onChange={e => onChange(e.target.value.replace(/[\r\n]+/g, ''))}
    onKeyDown={e => {
      if (e.key === 'Enter') e.preventDefault();
    }}
    placeholder={placeholder}
    spellCheck={false}
    autoCapitalize="off"
    autoComplete="off"
    style={{ resize: 'none' }}
    required
  />
);

const EnterOobUrlStep: React.FC<EnterOobUrlStepProps> = ({
  initial = emptyTrustRegistryDetails,
  onNext,
  onCancel,
}) => {
  const [details, setDetails] = useState<TrustRegistryDetails>(initial);
  const [error, setError] = useState('');

  const set = <K extends keyof TrustRegistryDetails>(field: K, value: TrustRegistryDetails[K]) =>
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
    <div className="card shadow" data-testid="wizard-step-details">
      <div className="card-header py-3">
        <h6 className="m-0 font-weight-bold text-primary">
          <i className="fas fa-link me-2" aria-hidden="true"></i> Enter Trust Registry Connection
          Details
        </h6>
      </div>
      <div className="card-body">
        <p className="text-muted mb-4">
          Connect through the registry&apos;s connection point with the OOB (Out-of-Band) invitation
          URL its operator gives you, or by Admin DID: this gateway creates its admin DID for the
          registry, and the registry&apos;s operator lists it.
        </p>

        {error && (
          <div
            className="alert alert-danger"
            role="alert"
            data-testid="trust-registry-details-error"
          >
            <i className="fas fa-exclamation-circle me-2" aria-hidden="true"></i>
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
              onChange={e => set('name', e.target.value)}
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
              onChange={e => set('description', e.target.value)}
              placeholder="Optional description of this trust registry"
            />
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
              onChange={e => set('transport', e.target.value as TrustRegistryTransport)}
            >
              {TRANSPORTS.map(transport => (
                <option key={transport} value={transport}>
                  {TRUST_REGISTRY_TRANSPORT_LABELS[transport]}
                </option>
              ))}
            </select>
            <small className="form-text text-muted">
              {adminDid
                ? "This gateway creates its admin DID for the registry and sends the registry signed Trust Tasks with it. The registry's operator appends that DID to ADMIN_DIDS and restarts the registry."
                : "The gateway accepts the registry's invitation and waits for its operator to approve the connection."}
            </small>
          </div>

          {adminDid ? (
            <>
              <div className="mb-3">
                <label htmlFor="registryDid" className="form-label">
                  Registry DID *
                </label>
                <DidTextarea
                  id="registryDid"
                  testId="trust-registry-registry-did-input"
                  value={details.registryDid}
                  onChange={value => set('registryDid', value)}
                  placeholder="did:web:trust-registry.example.com"
                />
                <small className="form-text text-muted">
                  The DID the registry receives DIDComm messages on.
                </small>
              </div>
              <div className="mb-3">
                <label htmlFor="mediatorDid" className="form-label">
                  Mediator DID *
                </label>
                <DidTextarea
                  id="mediatorDid"
                  testId="trust-registry-mediator-did-input"
                  value={details.mediatorDid}
                  onChange={value => set('mediatorDid', value)}
                  placeholder="did:web:mediator.example.com"
                />
                <small className="form-text text-muted">
                  The DIDComm mediator the registry listens on. If it uses Explicit Allow, its
                  administrator must admit this gateway&apos;s admin DID too.
                </small>
              </div>
            </>
          ) : (
            <div className="mb-3">
              <label htmlFor="oobUrl" className="form-label">
                OOB Invitation URL *
              </label>
              <input
                type="url"
                className="form-control"
                id="oobUrl"
                value={details.oobUrl}
                onChange={e => set('oobUrl', e.target.value)}
                placeholder="https://trust-registry.example.com/oob?_oobid=..."
                required
              />
              <small className="form-text text-muted">
                The trust registry administrator provides this URL. It contains the invitation to
                establish a secure connection.
              </small>
            </div>
          )}

          <div className="mb-4">
            <label htmlFor="didMethod" className="form-label">
              DID Method
            </label>
            <select
              className="form-select dropdown-styling"
              id="didMethod"
              value={details.didMethod}
              onChange={e => set('didMethod', e.target.value)}
            >
              <option value="web">Web (did:web)</option>
              <option value="webvh">WebVH (did:webvh)</option>
              <option value="peer">Peer (did:peer)</option>
            </select>
            <small className="form-text text-muted">
              {adminDid
                ? "The DID method of this gateway's admin DID for the registry."
                : 'The DID method of the DID this gateway creates for this connection.'}
            </small>
          </div>

          <div className="d-flex justify-content-between">
            <button
              type="button"
              data-testid="wizard-cancel"
              className="btn btn-secondary"
              onClick={onCancel}
            >
              <i className="fas fa-times me-1" aria-hidden="true"></i> Cancel
            </button>
            <button type="submit" data-testid="wizard-next" className="btn btn-primary">
              Connect <i className="fas fa-arrow-right ms-1" aria-hidden="true"></i>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default EnterOobUrlStep;
