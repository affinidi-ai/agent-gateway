import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api';
import { CopyButton } from '../components/shared/CopyButton';
import { DeleteButton } from '../components/shared/DeleteButton';
import FieldHelp from '../components/shared/FieldHelp';
import AdminDidSetup from '../components/trust-registry/AdminDidSetup';
import ConnectionStatusBadge from '../components/trust-registry/ConnectionStatusBadge';
import RegistryConnectionActions from '../components/trust-registry/RegistryConnectionActions';
import { TRUST_REGISTRY_TRANSPORT_LABELS } from '../components/trust-registry/registryDetails';
import type { TrustRegistry } from '../types';
import { getErrorMessage } from '../utils/apiError';
import { showToast } from '../utils/toaster';
import { useSafeNavigate } from '../hooks/useSafeNavigate';

interface CopyFieldProps {
  label: string;
  value: string;
  helpId: string;
  help: React.ReactNode;
  testId?: string;
}

const CopyField: React.FC<CopyFieldProps> = ({ label, value, helpId, help, testId }) => (
  <div className="mb-3">
    <label className="form-label text-muted mb-1">
      {label}{' '}
      <FieldHelp testId={helpId} ariaLabel={`About ${label}`}>
        {help}
      </FieldHelp>
    </label>
    <div className="d-flex align-items-center">
      <code className="text-break" style={{ fontSize: '0.8rem' }} data-testid={testId}>
        {value}
      </code>
      <CopyButton text={value} title={`Copy ${label}`} aria-label={`Copy ${label}`} />
    </div>
  </div>
);

const LIST_PATH = '/connections?tab=trust-registries';

const EditTrustRegistryPage: React.FC = () => {
  const { navigate } = useSafeNavigate();
  const { id } = useParams<{ id: string }>();

  const [loading, setLoading] = useState(true);
  const [registry, setRegistry] = useState<TrustRegistry | null>(null);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  // The values last loaded, so a refresh replaces only the fields the user hasn't edited.
  const loaded = useRef({ name: '', description: '' });

  const fetchTrustRegistry = useCallback(async () => {
    if (!id) return;
    try {
      const fetched = await apiClient.getTrustRegistry(id);
      const loadedBefore = loaded.current;
      const next = { name: fetched.name, description: fetched.description || '' };
      loaded.current = next;
      setRegistry(fetched);
      setName(current => (current === loadedBefore.name ? next.name : current));
      setDescription(current =>
        current === loadedBefore.description ? next.description : current
      );
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to load trust registry'));
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    fetchTrustRegistry();
  }, [fetchTrustRegistry]);

  useEffect(() => {
    const handler = (event: Event) => {
      const detail = (event as CustomEvent<{ type?: string } | undefined>).detail;
      if (detail?.type === 'refresh_dashboard') {
        fetchTrustRegistry();
      }
    };
    window.addEventListener('ws-message', handler);
    return () => window.removeEventListener('ws-message', handler);
  }, [fetchTrustRegistry]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    if (!name.trim()) {
      setError('Name is required');
      return;
    }

    try {
      setSaving(true);
      await apiClient.put(`/trust-registries/${encodeURIComponent(id ?? '')}`, {
        name: name.trim(),
        description: description.trim(),
      });
      showToast('success', 'Trust registry updated!');
      navigate(LIST_PATH);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to save trust registry'));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!id) return;
    try {
      setSaving(true);
      await apiClient.deleteTrustRegistry(id);
      navigate(LIST_PATH);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to delete trust registry'));
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="container mt-4">
        <div className="text-center py-4">
          <div className="spinner-border" role="status">
            <span className="visually-hidden">Loading</span>
          </div>
        </div>
      </div>
    );
  }

  if (!registry) {
    return (
      <div className="container-fluid">
        <div className="alert alert-danger">{error || 'Trust registry not found'}</div>
      </div>
    );
  }

  const adminDid = registry.transport === 'admin_did';
  const showSetup = adminDid && !!registry.our_did && registry.connection_status !== 'connected';

  return (
    <div className="container-fluid" data-testid="page-trust-registry-editor">
      <div className="mb-3">
        <button
          className="btn btn-sm btn-secondary"
          data-testid="trust-registry-editor-back-button"
          onClick={() => navigate(LIST_PATH)}
          aria-label="Back to trust registries"
        >
          <i className="fas fa-arrow-left" aria-hidden="true"></i>
        </button>
      </div>
      <div className="card shadow mb-4">
        <div className="card-header py-3 d-flex justify-content-between align-items-center">
          <h6 className="m-0 font-weight-bold text-primary">
            <i className="fas fa-edit" aria-hidden="true"></i> Edit Trust Registry: {registry.name}
            <span className="ms-2">
              <ConnectionStatusBadge status={registry.connection_status} />
            </span>
          </h6>
        </div>
        <div className="card-body">
          {error && (
            <div className="alert alert-danger" role="alert">
              {error}
            </div>
          )}

          <div className="card bg-light mb-4">
            <div className="card-header py-2">
              <strong>
                <i className="fas fa-plug me-1" aria-hidden="true"></i> Connection Details
              </strong>
            </div>
            <div className="card-body">
              <div className="mb-3">
                <label className="form-label text-muted mb-1">
                  Connection Method{' '}
                  <FieldHelp testId="field-help-tr-transport" ariaLabel="About Connection Method">
                    How this gateway reaches the registry: through the registry&apos;s connection
                    point, from its OOB invitation, or by Admin DID, sending signed Trust Tasks
                    through the registry&apos;s mediator under this gateway&apos;s admin DID.
                  </FieldHelp>
                </label>
                <div data-testid="trust-registry-editor-transport">
                  {TRUST_REGISTRY_TRANSPORT_LABELS[registry.transport]}
                </div>
              </div>

              {!adminDid && (
                <CopyField
                  label="OOB URL"
                  value={registry.oob_url}
                  helpId="field-help-tr-oob-url"
                  help="The out-of-band invitation URL provided by the registry administrator, used to establish this DIDComm (a secure agent-to-agent messaging protocol) connection. Not needed for day-to-day use, kept for reference and troubleshooting."
                />
              )}

              {registry.our_did && !showSetup && (
                <CopyField
                  label={adminDid ? 'Gateway admin DID' : 'Our DID'}
                  value={registry.our_did}
                  helpId="field-help-tr-our-did"
                  testId="trust-registry-editor-our-did"
                  help={
                    adminDid
                      ? "This gateway's admin DID for the registry, created when the registry was added. The registry's operator lists it in ADMIN_DIDS, and the registry accepts records under it as their authority."
                      : "This gateway's own DID for this registry, created when the registry was added. It's the DID the trust registry uses to identify this gateway."
                  }
                />
              )}

              {registry.registry_did && (
                <CopyField
                  label="Registry DID"
                  value={registry.registry_did}
                  helpId="field-help-tr-registry-did"
                  help="The trust registry's own DIDComm (a secure agent-to-agent messaging protocol) identity, discovered during the OOB handshake or entered for an admin DID connection. Distinct from Main DID, which is the identity agents reference when naming this registry."
                />
              )}

              {registry.main_did && (
                <CopyField
                  label="Main DID"
                  value={registry.main_did}
                  helpId="field-help-tr-main-did"
                  help="The trust registry's canonical DID, populated from the OOB invitation. This is the DID agents reference when they name this registry in their own request metadata."
                />
              )}

              {adminDid && registry.mediator_did && (
                <CopyField
                  label="Mediator DID"
                  value={registry.mediator_did}
                  helpId="field-help-tr-mediator-did"
                  help="The DIDComm mediator the registry listens on, which this gateway sends its Trust Tasks through."
                />
              )}

              <div className="mb-0">
                <label className="form-label text-muted mb-1">
                  Connection Status{' '}
                  <FieldHelp
                    testId="field-help-tr-connection-status"
                    ariaLabel="About Connection Status"
                  >
                    CONNECTING and AWAITING APPROVAL are normal during setup. A registry reached by
                    admin DID is AWAITING APPROVAL until Check access finds this gateway&apos;s
                    admin DID listed by the registry. CONNECTED means this gateway can send TRQP
                    (Trust Registry Query Protocol) queries, also called Trust Checks, to this
                    registry. DISCONNECTED or FAILED means those queries won&apos;t run until you
                    reconnect.
                  </FieldHelp>
                </label>
                <div>
                  <ConnectionStatusBadge
                    status={registry.connection_status}
                    testId="trust-registry-editor-status"
                  />
                </div>
                {adminDid && (
                  <small className="form-text text-muted d-block">
                    Connected means the registry lists this gateway&apos;s admin DID in its{' '}
                    <code>ADMIN_DIDS</code>.
                  </small>
                )}
              </div>

              {showSetup && registry.our_did && (
                <div className="mt-3">
                  <AdminDidSetup adminDid={registry.our_did}>
                    Then use <strong>Check access</strong> below to confirm the registry lists this
                    DID.
                  </AdminDidSetup>
                </div>
              )}

              <RegistryConnectionActions registry={registry} onRegistryChange={setRegistry} />
            </div>
          </div>

          <form onSubmit={handleSave}>
            <div className="mb-3">
              <label htmlFor="name" className="form-label">
                Name *
              </label>
              <input
                type="text"
                className="form-control"
                id="name"
                value={name}
                onChange={e => setName(e.target.value)}
                required
              />
            </div>
            <div className="mb-4">
              <label htmlFor="description" className="form-label">
                Description
              </label>
              <textarea
                className="form-control"
                id="description"
                rows={3}
                value={description}
                onChange={e => setDescription(e.target.value)}
              />
            </div>
            <div className="d-flex gap-2">
              <button
                type="submit"
                data-testid="trust-registry-editor-save-button"
                className="btn btn-primary"
                disabled={saving}
              >
                {saving ? (
                  <>
                    <span
                      className="spinner-border spinner-border-sm me-2"
                      role="status"
                      aria-hidden="true"
                    ></span>
                    Saving...
                  </>
                ) : (
                  <>
                    <i className="fas fa-save me-2" aria-hidden="true"></i> Save
                  </>
                )}
              </button>
              <DeleteButton onDelete={handleDelete} disabled={saving} variant="danger">
                Delete
              </DeleteButton>
              <button
                type="button"
                className="btn btn-secondary"
                data-testid="trust-registry-editor-cancel-button"
                onClick={() => navigate(LIST_PATH)}
                disabled={saving}
              >
                Cancel
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};

export default EditTrustRegistryPage;
