import React, { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { apiClient } from '../api';
import { usePageTitle } from '../context/PageTitleContext';
import { usePermissions } from '../context/PermissionsContext';
import FieldHelp from '../components/shared/FieldHelp';
import JwksSourceField from '../components/shared/JwksSourceField';
import { useJwksUriCheck } from '../hooks/useJwksUriCheck';
import { formatApiError } from '../utils/apiError';
import ResourceListField from './EditWorkloadIssuerPage/ResourceListField';
import {
  EMPTY_FORM,
  MAX_TOKEN_LIFETIME_SECS,
  ResourceOption,
  WorkloadIssuerForm,
  formFromIssuer,
  requestBody,
  resourceOptions,
} from './EditWorkloadIssuerPage/workloadIssuerForm';

const LIST_PATH = '/credentials?tab=workload-issuers';

const EditWorkloadIssuerPage: React.FC = () => {
  const navigate = useNavigate();
  const { id } = useParams<{ id: string }>();
  const isNew = !id || id === 'new';
  usePageTitle(isNew ? 'New Workload Issuer' : 'Edit Workload Issuer');
  const { hasPermission } = usePermissions();
  const canCheckJwksUri = hasPermission('jwt_verification_strategies.edit');
  const canListSurfaces = hasPermission('surfaces.view');

  const [form, setForm] = useState<WorkloadIssuerForm>(EMPTY_FORM);
  const [loading, setLoading] = useState(!isNew);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [options, setOptions] = useState<ResourceOption[]>([]);
  const [optionsUnavailable, setOptionsUnavailable] = useState(false);
  const jwksUriCheck = useJwksUriCheck();

  useEffect(() => {
    if (isNew) return;
    let cancelled = false;
    (async () => {
      try {
        const response = await apiClient.fetch(
          `/api/v1/sts/workload-issuers/${encodeURIComponent(id!)}`
        );
        if (!response.ok) {
          throw new Error(
            formatApiError(response.status, await response.text(), response.statusText)
          );
        }
        const issuer = await response.json();
        if (!cancelled) setForm(formFromIssuer(issuer));
      } catch (e: unknown) {
        if (!cancelled) {
          setLoadFailed(true);
          setError(e instanceof Error ? e.message : 'Failed to load the workload issuer');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [id, isNew, loadAttempt]);

  const retryLoad = () => {
    setLoadFailed(false);
    setError(null);
    setLoading(true);
    setLoadAttempt(attempt => attempt + 1);
  };

  useEffect(() => {
    if (!canListSurfaces) return;
    let cancelled = false;
    apiClient
      .listSurfaces()
      .then(surfaces => {
        if (!cancelled) setOptions(resourceOptions(surfaces));
      })
      .catch(() => {
        if (!cancelled) setOptionsUnavailable(true);
      });
    return () => {
      cancelled = true;
    };
  }, [canListSurfaces]);

  const update = (changes: Partial<WorkloadIssuerForm>) =>
    setForm(prev => ({ ...prev, ...changes }));

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const built = requestBody(form);
    if ('error' in built) {
      setError(built.error);
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const response = await apiClient.fetch(
        isNew
          ? '/api/v1/sts/workload-issuers'
          : `/api/v1/sts/workload-issuers/${encodeURIComponent(id!)}`,
        {
          method: isNew ? 'POST' : 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(built.body),
        }
      );
      if (!response.ok) {
        throw new Error(
          formatApiError(response.status, await response.text(), response.statusText)
        );
      }
      navigate(LIST_PATH);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="container-fluid text-center py-5">
        <div className="spinner-border text-primary" role="status" />
      </div>
    );
  }

  if (loadFailed) {
    return (
      <div className="container-fluid" data-testid="page-workload-issuer-editor">
        <div className="alert alert-danger" role="alert" data-testid="workload-issuer-editor-error">
          <i className="fas fa-exclamation-triangle me-2"></i>
          {error}
        </div>
        <button type="button" className="btn btn-primary btn-sm me-2" onClick={retryLoad}>
          Retry
        </button>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => navigate(LIST_PATH)}
        >
          Back to workload issuers
        </button>
      </div>
    );
  }

  return (
    <div className="container-fluid" data-testid="page-workload-issuer-editor">
      <div className="mb-3">
        <button
          className="btn btn-secondary btn-sm"
          data-testid="workload-issuer-editor-back-button"
          aria-label="Back to workload issuers"
          onClick={() => navigate(LIST_PATH)}
        >
          <i className="fas fa-arrow-left"></i>
        </button>
      </div>
      <div className="card shadow mb-4">
        <div className="card-header py-3">
          <h6 className="m-0 font-weight-bold text-primary">
            <i className="fas fa-robot me-2"></i>
            {isNew ? 'New Workload Issuer' : 'Edit Workload Issuer'}
          </h6>
        </div>
        <div className="card-body">
          {error && (
            <div
              className="alert alert-danger"
              role="alert"
              data-testid="workload-issuer-editor-error"
            >
              <i className="fas fa-exclamation-triangle me-2"></i>
              {error}
            </div>
          )}

          <p className="text-muted mb-3">
            A workload issuer is an agent platform, such as Claude Managed Agents, that you trust to
            vouch for its agents. Each agent presents a short-lived Workload Authorization Grant the
            platform signed at this gateway&apos;s MCP issuer, with no client secret, and gets an
            access token for one of the MCP Access Points listed below.
          </p>

          <form onSubmit={handleSubmit}>
            <div className="mb-3">
              <label htmlFor="name">
                Name <span className="text-danger">*</span>
              </label>
              <input
                id="name"
                type="text"
                className="form-control"
                data-testid="workload-issuer-editor-name-input"
                value={form.name}
                onChange={e => update({ name: e.target.value })}
                placeholder="e.g. Claude Managed Agents"
                maxLength={200}
                required
              />
              <small className="form-text text-muted">Human-readable label shown in the UI.</small>
            </div>

            <div className="mb-3">
              <div className="field-label-with-help">
                <label htmlFor="issuer" className="mb-0">
                  Issuer URL <span className="text-danger">*</span>
                </label>
                <FieldHelp ariaLabel="About Issuer URL" testId="field-help-workload-issuer-url">
                  The exact <code>iss</code> of the platform&apos;s grants. Claude Managed Agents
                  shows yours in its console, in the form{' '}
                  <code>https://identity.anthropic.com/issuers/iss_…</code>; Claude Tag signs every
                  organisation&apos;s grants as <code>https://identity.anthropic.com/agents</code>.
                </FieldHelp>
              </div>
              <input
                id="issuer"
                type="url"
                className="form-control font-monospace"
                data-testid="workload-issuer-editor-issuer-input"
                value={form.issuer}
                onChange={e => update({ issuer: e.target.value })}
                placeholder="https://identity.anthropic.com/issuers/iss_…"
                required
              />
              <small className="form-text text-muted">
                A grant whose issuer is not exactly this is not accepted.
              </small>
            </div>

            <JwksSourceField
              type={form.keySource}
              jwksUri={form.jwksUri}
              jwks={form.jwks}
              onTypeChange={keySource => {
                update({ keySource });
                jwksUriCheck.reset();
              }}
              onJwksUriChange={jwksUri => {
                update({ jwksUri });
                if (canCheckJwksUri) jwksUriCheck.schedule(jwksUri);
              }}
              onJwksChange={jwks => update({ jwks })}
              check={
                canCheckJwksUri
                  ? {
                      state: jwksUriCheck.state,
                      error: jwksUriCheck.error,
                      run: () => jwksUriCheck.check(form.jwksUri),
                    }
                  : null
              }
              testIdPrefix="workload-issuer-editor"
              sourceHelp={
                <>
                  Grants are verified only with these keys, never with a key or key location a grant
                  names. Use the <code>jwks_uri</code> the platform publishes in its OpenID
                  configuration under the issuer URL.
                </>
              }
              uriPlaceholder="https://identity.anthropic.com/agents/jwks.json"
              uriHint={
                <>An https URL. The keys are cached, and fetched again after the issuer is saved.</>
              }
              staticHint="Paste a JSON array of the platform's public JWK objects."
            />

            <div className="mb-3">
              <div className="form-check form-switch">
                <input
                  className="form-check-input"
                  type="checkbox"
                  role="switch"
                  id="require-claim"
                  data-testid="workload-issuer-editor-require-claim-switch"
                  checked={form.requireClaim}
                  onChange={e => update({ requireClaim: e.target.checked })}
                />
                <label className="form-check-label" htmlFor="require-claim">
                  <span className="field-label-with-help">
                    Accept only grants that carry a claim
                    <FieldHelp
                      ariaLabel="About accepting only grants that carry a claim"
                      testId="field-help-workload-required-claim"
                    >
                      Use this when the issuer signs grants for other customers too, as Claude Tag
                      does for every organisation. Without it, every agent of every customer of that
                      issuer is accepted.
                    </FieldHelp>
                  </span>
                  <small className="text-muted d-block">
                    For an issuer others share: name the claim that identifies your organisation,
                    such as <code>tenant</code> with your organisation ID.
                  </small>
                </label>
              </div>
              {form.requireClaim && (
                <div className="row g-2 mt-1">
                  <div className="col-md-4">
                    <label htmlFor="claim-name" className="small">
                      Claim <span className="text-danger">*</span>
                    </label>
                    <input
                      id="claim-name"
                      type="text"
                      className="form-control font-monospace"
                      data-testid="workload-issuer-editor-claim-name-input"
                      value={form.claimName}
                      onChange={e => update({ claimName: e.target.value })}
                      maxLength={128}
                    />
                  </div>
                  <div className="col-md-8">
                    <label htmlFor="claim-value" className="small">
                      Value <span className="text-danger">*</span>
                    </label>
                    <input
                      id="claim-value"
                      type="text"
                      className="form-control font-monospace"
                      data-testid="workload-issuer-editor-claim-value-input"
                      value={form.claimValue}
                      onChange={e => update({ claimValue: e.target.value })}
                      placeholder="org_…"
                      maxLength={256}
                    />
                  </div>
                </div>
              )}
            </div>

            <div className="mb-3">
              <div className="form-check form-switch">
                <input
                  className="form-check-input"
                  type="checkbox"
                  role="switch"
                  id="accept-untyped-grants"
                  data-testid="workload-issuer-editor-untyped-switch"
                  checked={form.acceptUntypedGrants}
                  onChange={e => update({ acceptUntypedGrants: e.target.checked })}
                />
                <label className="form-check-label" htmlFor="accept-untyped-grants">
                  <span className="field-label-with-help">
                    Accept untyped grants
                    <FieldHelp
                      ariaLabel="About accepting untyped grants"
                      testId="field-help-workload-untyped-grants"
                    >
                      A grant&apos;s <code>oauth-wag+jwt</code> type stops a token the platform
                      signed for another purpose from being presented as a grant. Without it, the
                      grant&apos;s audience, which must name this gateway alone, does that job.
                    </FieldHelp>
                  </span>
                  <small className="text-muted d-block">
                    Accepts grants whose header has no <code>typ</code>, or <code>JWT</code>, for a
                    platform that does not type its grants, such as Claude Tag. Leave off for Claude
                    Managed Agents.
                  </small>
                </label>
              </div>
            </div>

            <ResourceListField
              value={form.allowedResources}
              onChange={allowedResources => update({ allowedResources })}
              options={options}
              optionsUnavailable={optionsUnavailable}
            />

            <div className="mb-3">
              <label htmlFor="allowed_scopes">Allowed Scopes</label>
              <textarea
                id="allowed_scopes"
                className="form-control font-monospace"
                data-testid="workload-issuer-editor-scopes-input"
                rows={3}
                value={form.allowedScopes}
                onChange={e => update({ allowedScopes: e.target.value })}
                placeholder={'tools:read\ntools:write'}
              />
              <small className="form-text text-muted">
                One scope per line. A token gets the scopes its agent asks for, or else those its
                grant names, from this list only. Empty = tokens carry no scope, which an Access
                Point that requires one refuses.
              </small>
            </div>

            <div className="mb-3">
              <label htmlFor="max_ttl_secs">Token Lifetime (seconds)</label>
              <input
                id="max_ttl_secs"
                type="number"
                min={1}
                max={MAX_TOKEN_LIFETIME_SECS}
                className="form-control"
                data-testid="workload-issuer-editor-ttl-input"
                value={form.maxTtlSecs}
                onChange={e => update({ maxTtlSecs: e.target.value })}
                placeholder="300 (leave blank for the gateway default)"
              />
              <small className="form-text text-muted">
                How long an issued token lasts, at most {MAX_TOKEN_LIFETIME_SECS} seconds. It is not
                cut to the grant&apos;s own short lifetime.
              </small>
            </div>

            <hr />

            <div className="d-flex gap-2">
              <button
                type="submit"
                data-testid="workload-issuer-editor-save-button"
                className="btn btn-primary"
                disabled={saving}
              >
                {saving ? (
                  <>
                    <span className="spinner-border spinner-border-sm me-1" /> Saving…
                  </>
                ) : (
                  <>
                    <i className="fas fa-save me-1"></i>{' '}
                    {isNew ? 'Create Workload Issuer' : 'Save Changes'}
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                data-testid="workload-issuer-editor-cancel-button"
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

export default EditWorkloadIssuerPage;
