import React, { useState } from 'react';
import FieldHelp from '../../components/shared/FieldHelp';
import { AppButton } from '../../components/shared/AppButton';
import type { ResourceOption } from './workloadIssuerForm';

interface ResourceListFieldProps {
  value: string[];
  onChange: (resources: string[]) => void;
  options: ResourceOption[];
  /** The Access Points could not be listed, so none is offered. */
  optionsUnavailable: boolean;
}

/**
 * The MCP Access Points a workload issuer's agents may get a token for: the
 * resources this gateway's Access Points and Transit Points declare, picked
 * from a list, and any other resource typed in.
 */
const ResourceListField: React.FC<ResourceListFieldProps> = ({
  value,
  onChange,
  options,
  optionsUnavailable,
}) => {
  const [typed, setTyped] = useState('');
  const labels = new Map(options.map(option => [option.resource, option.label]));
  const offered = options.filter(option => !value.includes(option.resource));

  const add = (resource: string) => {
    const trimmed = resource.trim();
    if (trimmed && !value.includes(trimmed)) onChange([...value, trimmed]);
  };

  return (
    <div className="mb-3">
      <div className="field-label-with-help">
        <label htmlFor="workload-issuer-resource-select" className="mb-0">
          MCP Access Points <span className="text-danger">*</span>
        </label>
        <FieldHelp ariaLabel="About MCP Access Points" testId="field-help-workload-resources">
          An agent names the resource it wants in its token request. The gateway issues a token only
          for a resource listed here, and only an MCP Access Point protected by the gateway&apos;s
          MCP issuer accepts it.
        </FieldHelp>
      </div>
      <small className="form-text text-muted d-block mb-2">
        The resources this issuer&apos;s agents may get a token for.
      </small>

      {value.length === 0 ? (
        <p className="text-muted small mb-2" data-testid="workload-issuer-editor-no-resources">
          None yet. Agents of this issuer get no token until one is added.
        </p>
      ) : (
        <ul className="list-group mb-2" data-testid="workload-issuer-editor-resources">
          {value.map((resource, index) => (
            <li
              key={resource}
              className="list-group-item d-flex justify-content-between align-items-center gap-2"
            >
              <div className="text-break">
                <div>
                  {labels.get(resource) ?? (
                    <span className="text-muted">Not an Access Point this gateway lists</span>
                  )}
                </div>
                <small className="font-monospace">{resource}</small>
              </div>
              <AppButton
                variant="outline-danger"
                size="sm"
                data-testid={`workload-issuer-editor-remove-resource-button-${index}`}
                aria-label={`Remove ${resource}`}
                onClick={() => onChange(value.filter(item => item !== resource))}
                iconStart={<i className="fas fa-times" aria-hidden="true" />}
              />
            </li>
          ))}
        </ul>
      )}

      {offered.length > 0 && (
        <select
          id="workload-issuer-resource-select"
          className="form-select mb-2"
          data-testid="workload-issuer-editor-resource-select"
          value=""
          onChange={e => add(e.target.value)}
        >
          <option value="">Add an MCP Access Point…</option>
          {offered.map(option => (
            <option key={option.resource} value={option.resource}>
              {option.label}: {option.resource}
            </option>
          ))}
        </select>
      )}
      {optionsUnavailable && (
        <small className="form-text text-muted d-block mb-2">
          The Access Points could not be listed. Type a resource below.
        </small>
      )}

      <div className="input-group">
        <input
          type="url"
          className="form-control font-monospace"
          aria-label="Another resource"
          data-testid="workload-issuer-editor-resource-input"
          value={typed}
          onChange={e => setTyped(e.target.value)}
          onKeyDown={e => {
            if (e.key === 'Enter') {
              e.preventDefault();
              add(typed);
              setTyped('');
            }
          }}
          placeholder="https://gateway.example/mcp/alpha"
        />
        <AppButton
          variant="outline-secondary"
          type="button"
          data-testid="workload-issuer-editor-add-resource-button"
          disabled={!typed.trim()}
          onClick={() => {
            add(typed);
            setTyped('');
          }}
          iconStart={<i className="fas fa-plus fa-sm me-1" aria-hidden="true" />}
        >
          Add
        </AppButton>
      </div>
    </div>
  );
};

export default ResourceListField;
