import React from 'react';
import FieldHelp from './FieldHelp';
import type { JwksUriCheckState } from '../../hooks/useJwksUriCheck';

export type JwksSourceType = 'remote' | 'static';

interface JwksUriCheck {
  state: JwksUriCheckState;
  error: string | null;
  run: () => void;
}

interface JwksSourceFieldProps {
  type: JwksSourceType;
  jwksUri: string;
  jwks: string;
  onTypeChange: (type: JwksSourceType) => void;
  onJwksUriChange: (uri: string) => void;
  onJwksChange: (jwks: string) => void;
  /** The reachability check of a remote URI; `null` shows no Check URI button. */
  check: JwksUriCheck | null;
  /** Prefix of the field's test ids, such as `jwt-strategy-editor`. */
  testIdPrefix: string;
  /** What the JWKS Source help says. */
  sourceHelp: React.ReactNode;
  uriPlaceholder: string;
  uriHint: React.ReactNode;
  staticHint: React.ReactNode;
}

/**
 * Where the public keys that verify a token come from: a JWKS URL the gateway
 * fetches, or a JWK array given inline.
 */
const JwksSourceField: React.FC<JwksSourceFieldProps> = ({
  type,
  jwksUri,
  jwks,
  onTypeChange,
  onJwksUriChange,
  onJwksChange,
  check,
  testIdPrefix,
  sourceHelp,
  uriPlaceholder,
  uriHint,
  staticHint,
}) => {
  const checkState = check?.state ?? 'idle';
  return (
    <>
      <div className="mb-3">
        <div className="field-label-with-help">
          <label className="mb-0">
            JWKS Source <span className="text-danger">*</span>
          </label>
          <FieldHelp ariaLabel="About JWKS Source" testId="field-help-jwks-source">
            {sourceHelp}
          </FieldHelp>
        </div>
        <small className="form-text text-muted d-block mb-2">
          Where the gateway gets the public keys (JWKS = JSON Web Key Set) used to check a
          token&apos;s signature.
        </small>
        <div className="d-flex gap-3">
          <div className="form-check me-3">
            <input
              className="form-check-input"
              type="radio"
              id="jwks-source-remote"
              name="jwks_source_type"
              value="remote"
              checked={type === 'remote'}
              onChange={() => onTypeChange('remote')}
            />
            <label className="form-check-label" htmlFor="jwks-source-remote">
              Remote URL
              <small className="d-block text-muted">Fetch JWKS from a URL (with caching)</small>
            </label>
          </div>
          <div className="form-check">
            <input
              className="form-check-input"
              type="radio"
              id="jwks-source-static"
              name="jwks_source_type"
              value="static"
              checked={type === 'static'}
              onChange={() => onTypeChange('static')}
            />
            <label className="form-check-label" htmlFor="jwks-source-static">
              Static Keys
              <small className="d-block text-muted">Inline JWK array, no HTTP fetch</small>
            </label>
          </div>
        </div>
      </div>

      {type === 'remote' && (
        <div className="mb-3">
          <label htmlFor="jwks_uri">
            JWKS URI <span className="text-danger">*</span>
          </label>
          <div className="input-group">
            <input
              id="jwks_uri"
              name="jwks_uri"
              type="url"
              className={`form-control${checkState === 'error' ? ' is-invalid' : checkState === 'ok' ? ' is-valid' : ''}`}
              data-testid={`${testIdPrefix}-jwks-uri-input`}
              value={jwksUri}
              onChange={e => onJwksUriChange(e.target.value)}
              placeholder={uriPlaceholder}
              required
            />
            {check && (
              <div className="input-group-append">
                <button
                  type="button"
                  className="btn btn-outline-secondary"
                  data-testid={`${testIdPrefix}-check-jwks-button`}
                  onClick={check.run}
                  disabled={checkState === 'checking' || !jwksUri.trim()}
                >
                  {checkState === 'checking' ? (
                    <>
                      <span className="spinner-border spinner-border-sm me-1" />
                      Checking…
                    </>
                  ) : (
                    <>
                      <i className="fas fa-plug me-1" />
                      Check URI
                    </>
                  )}
                </button>
              </div>
            )}
            {checkState === 'error' && (
              <div className="invalid-feedback d-block">
                <i className="fas fa-exclamation-triangle me-1" />
                {check?.error}
              </div>
            )}
            {checkState === 'ok' && (
              <div className="valid-feedback d-block">
                <i className="fas fa-check me-1" />
                JWKS URI is reachable and valid.
              </div>
            )}
          </div>
          <small className="form-text text-muted">{uriHint}</small>
        </div>
      )}

      {type === 'static' && (
        <div className="mb-3">
          <label htmlFor="jwks">
            JWK Array <span className="text-danger">*</span>
          </label>
          <textarea
            id="jwks"
            name="jwks"
            className="form-control font-monospace"
            data-testid={`${testIdPrefix}-jwks-input`}
            rows={10}
            value={jwks}
            onChange={e => onJwksChange(e.target.value)}
            placeholder={
              '[\n  {\n    "kty": "RSA",\n    "use": "sig",\n    "kid": "my-key-1",\n    ...\n  }\n]'
            }
          />
          <small className="form-text text-muted">{staticHint}</small>
        </div>
      )}
    </>
  );
};

export default JwksSourceField;
