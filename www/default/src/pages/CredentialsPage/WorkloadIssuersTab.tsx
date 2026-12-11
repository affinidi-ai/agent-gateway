import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../../api';
import { usePermissions } from '../../context/PermissionsContext';
import { formatDateTime } from '../../utils/stringUtils';
import { formatApiError } from '../../utils/apiError';
import { AppButton } from '../../components/shared/AppButton';
import { DeleteButton } from '../../components/shared/DeleteButton';
import { EmptyState } from '../../components/shared/EmptyState';
import type { WorkloadIssuer } from '../EditWorkloadIssuerPage/workloadIssuerForm';

interface WorkloadIssuersTabProps {
  externalSearchTerm?: string;
}

const matches = (issuer: WorkloadIssuer, term: string): boolean =>
  [issuer.name, issuer.issuer, issuer.required_claim?.value ?? ''].some(value =>
    value.toLowerCase().includes(term)
  );

/** The agent platforms whose Workload Authorization Grants the MCP issuer accepts. */
const WorkloadIssuersTab: React.FC<WorkloadIssuersTabProps> = ({ externalSearchTerm = '' }) => {
  const navigate = useNavigate();
  const { hasPermission } = usePermissions();
  const canEdit = hasPermission('workload_issuers.edit');
  const canDelete = hasPermission('workload_issuers.delete');
  const [issuers, setIssuers] = useState<WorkloadIssuer[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await apiClient.fetch('/api/v1/sts/workload-issuers');
      if (!response.ok) {
        throw new Error(
          formatApiError(response.status, await response.text(), response.statusText)
        );
      }
      const listed: unknown = await response.json();
      if (!Array.isArray(listed)) {
        throw new Error(
          'The gateway answered with something other than a list of workload issuers'
        );
      }
      setIssuers(listed as WorkloadIssuer[]);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Failed to load workload issuers');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const remove = async (issuer: WorkloadIssuer) => {
    setDeleteError(null);
    try {
      const response = await apiClient.fetch(
        `/api/v1/sts/workload-issuers/${encodeURIComponent(issuer.id)}`,
        { method: 'DELETE' }
      );
      if (!response.ok) {
        throw new Error(
          formatApiError(response.status, await response.text(), response.statusText)
        );
      }
      setIssuers(prev => prev.filter(item => item.id !== issuer.id));
    } catch (e: unknown) {
      setDeleteError(
        `Failed to delete ${issuer.name}: ${e instanceof Error ? e.message : 'request failed'}`
      );
    }
  };

  const term = externalSearchTerm.trim().toLowerCase();
  const filtered = issuers.filter(issuer => matches(issuer, term));
  const open = (issuer: WorkloadIssuer) => canEdit && navigate(`/workload-issuers/${issuer.id}`);

  return (
    <div className="card shadow mb-4">
      <div className="card-header py-3 d-flex justify-content-between align-items-center">
        <h6 className="m-0 font-weight-bold text-primary">
          <i className="fas fa-robot"></i> Workload Issuers
        </h6>
        {canEdit && (
          <AppButton
            variant="primary"
            size="sm"
            className="shadow-sm"
            data-testid="workload-issuers-add-button"
            onClick={() => navigate('/workload-issuers/new')}
            iconStart={<i className="fas fa-plus fa-sm me-1" aria-hidden="true" />}
          >
            Add Workload Issuer
          </AppButton>
        )}
      </div>

      <div className="card-body">
        {loading && (
          <div className="text-center py-4">
            <div className="spinner-border text-primary" role="status" />
          </div>
        )}

        {error && (
          <div className="alert alert-danger" data-testid="workload-issuers-error">
            <i className="fas fa-exclamation-triangle me-2"></i>
            {error}
            <AppButton
              variant="outline-danger"
              size="sm"
              className="ms-3"
              data-testid="workload-issuers-retry-button"
              onClick={load}
            >
              Retry
            </AppButton>
          </div>
        )}

        {deleteError && (
          <div className="alert alert-danger" data-testid="workload-issuers-delete-error">
            <i className="fas fa-exclamation-triangle me-2"></i>
            {deleteError}
          </div>
        )}

        {!loading && !error && issuers.length === 0 && (
          <EmptyState
            icon="fa-robot"
            title="No workload issuers yet"
            body="A workload issuer is an agent platform, such as Claude Managed Agents, whose agents present Workload Authorization Grants at this gateway's MCP issuer for a token to an MCP Access Point. Register each platform you trust."
          />
        )}

        {!loading && !error && issuers.length > 0 && filtered.length === 0 && (
          <div className="text-center text-muted py-5">
            <i className="fas fa-search fa-3x mb-3" aria-hidden="true" />
            <p className="mb-0">No workload issuers match your search.</p>
          </div>
        )}

        {!loading && !error && filtered.length > 0 && (
          <div className="table-responsive">
            <table className="table table-hover table-sm" width="100%" cellSpacing="0">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Agents</th>
                  <th>Access</th>
                  <th>Token Lifetime</th>
                  <th>Updated</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map(issuer => (
                  <tr
                    key={issuer.id}
                    data-testid={`workload-issuer-row-${issuer.id}`}
                    onClick={() => open(issuer)}
                    style={{ cursor: canEdit ? 'pointer' : 'default' }}
                  >
                    <td>
                      <strong>{issuer.name}</strong>
                      <div>
                        <small className="text-muted font-monospace text-break">
                          {issuer.issuer}
                        </small>
                      </div>
                    </td>
                    <td>
                      {issuer.required_claim ? (
                        <span className="badge text-bg-primary text-wrap text-break me-1">
                          {issuer.required_claim.name} = {issuer.required_claim.value}
                        </span>
                      ) : (
                        <small className="text-muted me-1">Every agent of this issuer</small>
                      )}
                      {issuer.accept_untyped_grants && (
                        <span
                          className="badge text-bg-warning"
                          title="Grants without the oauth-wag+jwt type are accepted"
                        >
                          Untyped grants
                        </span>
                      )}
                    </td>
                    <td>
                      <div>
                        <small>
                          <span className="badge badge-secondary me-1">Resources</span>
                          {issuer.allowed_resources.length}
                        </small>
                      </div>
                      <div>
                        <small>
                          <span className="badge badge-secondary me-1">Scopes</span>
                          {issuer.allowed_scopes.length === 0
                            ? 'none'
                            : issuer.allowed_scopes.length}
                        </small>
                      </div>
                    </td>
                    <td>
                      <small>
                        {issuer.max_ttl_secs != null ? `${issuer.max_ttl_secs} s` : 'Default'}
                      </small>
                    </td>
                    <td>
                      <small>{formatDateTime(issuer.updated_at)}</small>
                    </td>
                    <td onClick={e => e.stopPropagation()} style={{ whiteSpace: 'nowrap' }}>
                      {canEdit && (
                        <AppButton
                          variant="outline-primary"
                          size="sm"
                          className="me-1"
                          data-testid={`workload-issuer-edit-button-${issuer.id}`}
                          onClick={() => navigate(`/workload-issuers/${issuer.id}`)}
                          aria-label={`Edit ${issuer.name}`}
                          iconStart={<i className="fas fa-edit" aria-hidden="true" />}
                        />
                      )}
                      {canDelete && (
                        <DeleteButton
                          data-testid={`workload-issuer-delete-button-${issuer.id}`}
                          aria-label={`Delete ${issuer.name}`}
                          confirmTitle="Click again to delete: its agents' grants and tokens stop working"
                          onDelete={() => remove(issuer)}
                        />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default WorkloadIssuersTab;
