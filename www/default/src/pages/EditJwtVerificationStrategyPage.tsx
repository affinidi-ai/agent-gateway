import React, { useState, useEffect } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { apiClient } from '../api';
import { formatApiError } from '../utils/apiError';
import { usePageTitle } from '../context/PageTitleContext';
import { validateUrl } from '../utils/urlValidation';
import FieldHelp from '../components/shared/FieldHelp';
import { Link } from '../components/shared/Link';
import { DOCS_URL } from '../config/docs';
import { showToast } from '../utils/toaster';
import { joinWarnings, parseWarningHeader } from '../utils/warningHeader';
import { strategyDeleteError } from './SettingsPage/StrategiesTab';
import JwksSourceField, { JwksSourceType } from '../components/shared/JwksSourceField';
import { useJwksUriCheck } from '../hooks/useJwksUriCheck';

interface JwksSourceForm {
  type: JwksSourceType;
  jwks_uri: string;
  jwks: string; // JSON textarea value
}

interface JwtVerificationStrategyForm {
  name: string;
  expected_issuer: string;
  principal_claim: string;
  jwks_source: JwksSourceForm;
}

const EMPTY_FORM: JwtVerificationStrategyForm = {
  name: '',
  expected_issuer: '',
  principal_claim: '',
  jwks_source: {
    type: 'remote',
    jwks_uri: '',
    jwks: '',
  },
};

const EditJwtVerificationStrategyPage: React.FC = () => {
  const navigate = useNavigate();
  const { id } = useParams<{ id: string }>();
  const isNew = !id || id === 'new';
  usePageTitle(isNew ? 'New JWT Verification Strategy' : 'Edit JWT Verification Strategy');

  const [form, setForm] = useState<JwtVerificationStrategyForm>(EMPTY_FORM);
  const [loading, setLoading] = useState(!isNew);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const jwksUriCheck = useJwksUriCheck();
  const jwksUriCheckState = jwksUriCheck.state;

  useEffect(() => {
    if (!isNew) {
      loadStrategy();
    }
  }, [id]);

  const loadStrategy = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await apiClient.fetch(
        `/api/v1/jwt-verification-strategies/${encodeURIComponent(id!)}`
      );
      if (!response.ok) {
        throw new Error(`Failed to load strategy: ${response.statusText}`);
      }
      const data = await response.json();
      const src = data.jwks_source ?? {};
      setForm({
        name: data.name ?? '',
        expected_issuer: data.expected_issuer ?? '',
        principal_claim: data.principal_claim ?? '',
        jwks_source: {
          type: src.type === 'static' ? 'static' : 'remote',
          jwks_uri: src.jwks_uri ?? '',
          jwks: src.jwks ? JSON.stringify(src.jwks, null, 2) : '',
        },
      });
    } catch (e: any) {
      setError(e.message ?? 'Unknown error');
    } finally {
      setLoading(false);
    }
  };

  const handleChange = (
    e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>
  ) => {
    const { name, value } = e.target;
    setForm(prev => ({ ...prev, [name]: value }));
  };

  const handleJwksSourceTypeChange = (type: JwksSourceType) => {
    setForm(prev => ({ ...prev, jwks_source: { ...prev.jwks_source, type } }));
    jwksUriCheck.reset();
  };

  const handleJwksUriChange = (jwks_uri: string) => {
    setForm(prev => ({ ...prev, jwks_source: { ...prev.jwks_source, jwks_uri } }));
    jwksUriCheck.schedule(jwks_uri);
  };

  const handleJwksChange = (jwks: string) => {
    setForm(prev => ({ ...prev, jwks_source: { ...prev.jwks_source, jwks } }));
  };

  const checkJwksUri = () => jwksUriCheck.check(form.jwks_source.jwks_uri);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) {
      setError('Name is required.');
      return;
    }
    if (!form.expected_issuer.trim()) {
      setError('Expected Issuer is required.');
      return;
    }
    if (form.jwks_source.type === 'remote' && !form.jwks_source.jwks_uri.trim()) {
      setError('JWKS URI is required for remote JWKS source.');
      return;
    }
    if (form.jwks_source.type === 'remote') {
      const jwksCheck = validateUrl(form.jwks_source.jwks_uri);
      if (!jwksCheck.valid) {
        setError(`JWKS URI: ${jwksCheck.error}`);
        return;
      }
    }
    if (form.jwks_source.type === 'remote' && jwksUriCheckState !== 'ok') {
      if (jwksUriCheckState === 'checking') {
        setError('Please wait, JWKS URI check is still in progress.');
      } else if (jwksUriCheckState === 'error') {
        setError('JWKS URI check failed. Fix the URI before saving.');
      } else {
        // idle — trigger the check and surface a message
        setError('Please verify the JWKS URI is reachable before saving.');
        checkJwksUri();
      }
      return;
    }

    let jwksSourcePayload: any;
    if (form.jwks_source.type === 'remote') {
      jwksSourcePayload = { type: 'remote', jwks_uri: form.jwks_source.jwks_uri.trim() };
    } else {
      let parsedJwks: any[];
      try {
        parsedJwks = JSON.parse(form.jwks_source.jwks || '[]');
        if (!Array.isArray(parsedJwks))
          throw new Error('JWKS must be a JSON array of JWK objects.');
      } catch (e: any) {
        setError(`Invalid JWKS JSON: ${e.message}`);
        return;
      }
      jwksSourcePayload = { type: 'static', jwks: parsedJwks };
    }

    setSaving(true);
    setError(null);

    const principalClaim = form.principal_claim.trim();
    const body = {
      name: form.name.trim(),
      expected_issuer: form.expected_issuer.trim(),
      jwks_source: jwksSourcePayload,
      ...(isNew && principalClaim ? { principal_claim: principalClaim } : {}),
    };

    try {
      const url = isNew
        ? '/api/v1/jwt-verification-strategies'
        : `/api/v1/jwt-verification-strategies/${encodeURIComponent(id!)}`;
      const method = isNew ? 'POST' : 'PUT';

      const response = await apiClient.fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      if (!response.ok) {
        const text = await response.text();
        throw new Error(
          response.status === 409
            ? strategyDeleteError(response.status, text, response.statusText)
            : formatApiError(response.status, text, response.statusText)
        );
      }

      const warnings = parseWarningHeader(response.headers?.get('Warning'));
      if (warnings.length > 0) {
        showToast('warning', joinWarnings(warnings), { autoRemove: false });
      }
      navigate('/settings?tab=strategies');
    } catch (e: any) {
      setError(e.message ?? 'Save failed');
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

  return (
    <div className="container-fluid" data-testid="page-jwt-strategy-editor">
      <div className="mb-3">
        <button
          className="btn btn-secondary btn-sm"
          data-testid="jwt-strategy-editor-back-button"
          onClick={() => navigate('/settings?tab=strategies')}
        >
          <i className="fas fa-arrow-left"></i>
        </button>
      </div>
      <div className="card shadow mb-4">
        <div className="card-header py-3">
          <h6 className="m-0 font-weight-bold text-primary">Strategy Configuration</h6>
        </div>
        <div className="card-body">
          {error && (
            <div className="alert alert-danger">
              <i className="fas fa-exclamation-triangle me-2"></i>
              {error}
            </div>
          )}

          <p className="text-muted mb-3">
            A JWT verification strategy tells the gateway how to check that a bearer token presented
            by a caller is genuine: which issuer to trust, and where to find the public keys used to
            verify the token's signature. Create one before referencing it from a caller-auth
            configuration.{' '}
            <Link href={DOCS_URL.jwtStrategies} external variant="inline">
              Learn more
            </Link>
          </p>

          <form onSubmit={handleSubmit}>
            {/* Name */}
            <div className="mb-3">
              <label htmlFor="name">
                Name <span className="text-danger">*</span>
              </label>
              <input
                id="name"
                name="name"
                type="text"
                className="form-control"
                value={form.name}
                onChange={handleChange}
                placeholder="e.g. Okta Production"
                required
              />
              <small className="form-text text-muted">
                Human-readable label shown in the UI and referenced in channel configs.
              </small>
            </div>

            {/* Expected Issuer */}
            <div className="mb-3">
              <div className="field-label-with-help">
                <label htmlFor="expected_issuer" className="mb-0">
                  Expected Issuer <span className="text-danger">*</span>
                </label>
                <FieldHelp ariaLabel="About Expected Issuer" testId="field-help-expected-issuer">
                  The exact value the token's issuer (<code>iss</code>) field must match, usually
                  your identity provider's base URL.
                </FieldHelp>
              </div>
              <input
                id="expected_issuer"
                name="expected_issuer"
                type="text"
                className="form-control"
                value={form.expected_issuer}
                onChange={handleChange}
                placeholder="https://accounts.example.com"
                required
              />
              <small className="form-text text-muted">
                If a token's issuer doesn't match exactly, it's rejected, even if the signature is
                valid.
              </small>
            </div>

            {/* Caller identity claim */}
            <div className="mb-3">
              <div className="field-label-with-help">
                <label htmlFor="principal_claim" className="mb-0">
                  Caller identity claim
                </label>
                <FieldHelp
                  ariaLabel="About Caller identity claim"
                  testId="field-help-principal-claim"
                >
                  The token claim whose value names the caller. It decides which delegated
                  credentials a caller uses, so it cannot be changed after the strategy is created:
                  create a new strategy to use another claim.
                </FieldHelp>
              </div>
              <input
                id="principal_claim"
                data-testid="jwt-strategy-editor-principal-claim-input"
                name="principal_claim"
                type="text"
                className="form-control"
                value={form.principal_claim}
                onChange={handleChange}
                placeholder="sub"
                disabled={!isNew}
                maxLength={128}
              />
              <small className="form-text text-muted">
                Leave empty to use <code>sub</code>. Use <code>oid</code> for Microsoft Entra, whose{' '}
                <code>sub</code> differs for each application.
              </small>
            </div>

            <JwksSourceField
              type={form.jwks_source.type}
              jwksUri={form.jwks_source.jwks_uri}
              jwks={form.jwks_source.jwks}
              onTypeChange={handleJwksSourceTypeChange}
              onJwksUriChange={handleJwksUriChange}
              onJwksChange={handleJwksChange}
              check={{
                state: jwksUriCheck.state,
                error: jwksUriCheck.error,
                run: checkJwksUri,
              }}
              testIdPrefix="jwt-strategy-editor"
              sourceHelp={
                <>
                  Pick Remote URL if your identity provider publishes a JWKS endpoint, which is true
                  for most providers. Pick Static Keys only for offline or air-gapped setups where
                  the gateway can&apos;t reach that endpoint.
                </>
              }
              uriPlaceholder="https://accounts.example.com/.well-known/jwks.json"
              uriHint={
                <>
                  URL of the JSON Web Key Set endpoint. Keys will be cached with TTL from the
                  server&apos;s <code>Cache-Control</code> header (default 24 h).
                </>
              }
              staticHint="Paste a JSON array of JWK objects. These keys are used to verify incoming tokens without any HTTP requests."
            />

            <hr />

            <div className="d-flex">
              <button
                type="submit"
                data-testid="jwt-strategy-editor-save-button"
                className="btn btn-primary me-2"
                disabled={saving}
              >
                {saving ? (
                  <>
                    <span className="spinner-border spinner-border-sm me-1" /> Saving…
                  </>
                ) : (
                  <>
                    <i className="fas fa-save me-1"></i>{' '}
                    {isNew ? 'Create Strategy' : 'Save Changes'}
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                data-testid="jwt-strategy-editor-cancel-button"
                onClick={() => navigate('/settings?tab=strategies')}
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

export default EditJwtVerificationStrategyPage;
