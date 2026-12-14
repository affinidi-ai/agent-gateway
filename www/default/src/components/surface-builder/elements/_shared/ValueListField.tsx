import React, { useState } from 'react';
import FieldHelp from '../../../shared/FieldHelp';

export interface ValueListFieldProps {
  /** Test id prefix of the editor the list belongs to, e.g. `caller-auth-discovery`. */
  testIdPrefix: string;
  /** Test id segment for this list, e.g. `authorization-server`. */
  slug: string;
  noun: string;
  label: string;
  required?: boolean;
  /** Shows the values without letting them be changed. */
  disabled?: boolean;
  help: React.ReactNode;
  hint: string;
  placeholder: string;
  values: string[];
  max?: number;
  problemOf: (value: string) => string | null;
  errors: string[];
  onChange: (values: string[]) => void;
}

/** A removable list of values with an add field, checked one by one as they are added. */
const ValueListField: React.FC<ValueListFieldProps> = ({
  testIdPrefix,
  slug,
  noun,
  label,
  required,
  disabled = false,
  help,
  hint,
  placeholder,
  values,
  max,
  problemOf,
  errors,
  onChange,
}) => {
  const [draft, setDraft] = useState('');
  const [addError, setAddError] = useState<string | null>(null);
  const inputId = `${testIdPrefix}-${slug}-input`;
  const full = disabled || (max !== undefined && values.length >= max);

  const add = () => {
    const value = draft.trim();
    if (!value) return;
    const problem = values.includes(value) ? `This ${noun} is already listed` : problemOf(value);
    if (problem) {
      setAddError(problem);
      return;
    }
    onChange([...values, value]);
    setDraft('');
    setAddError(null);
  };

  return (
    <div className="mb-3">
      <div className="d-flex align-items-center gap-1 mb-1">
        <label htmlFor={inputId} className="form-label fw-bold mb-0">
          {label} {required && <span className="text-danger">*</span>}
        </label>
        <FieldHelp testId={`field-help-${testIdPrefix}-${slug}`} ariaLabel={`About ${label}`}>
          {help}
        </FieldHelp>
      </div>
      {values.length > 0 && (
        <ul className="list-unstyled d-flex flex-wrap gap-2 mb-2">
          {values.map((value, index) => (
            <li
              key={`${index}:${value}`}
              className="bg-light border rounded d-inline-flex align-items-center"
              style={{
                fontSize: '0.875rem',
                color: '#000',
                padding: '0.35rem 0.6rem',
                gap: '0.6rem',
              }}
              data-testid={`${testIdPrefix}-${slug}-${index}`}
            >
              <span className="text-break">{value}</span>
              <button
                type="button"
                disabled={disabled}
                className="btn btn-outline-danger p-0"
                style={{ lineHeight: 1, width: '1.4rem', height: '1.4rem' }}
                aria-label={`Remove ${value}`}
                data-testid={`${testIdPrefix}-remove-${slug}-${index}-button`}
                onClick={() => onChange(values.filter((_, i) => i !== index))}
              >
                <i className="fas fa-trash" aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <div className="input-group">
        <input
          id={inputId}
          type="text"
          className={`form-control${addError ? ' is-invalid' : ''}`}
          placeholder={placeholder}
          value={draft}
          disabled={full}
          data-testid={inputId}
          onChange={e => {
            setDraft(e.target.value);
            setAddError(null);
          }}
          onKeyDown={e => {
            if (e.key === 'Enter') {
              e.preventDefault();
              add();
            }
          }}
        />
        <button
          type="button"
          className="btn btn-outline-secondary"
          disabled={full || !draft.trim()}
          data-testid={`${testIdPrefix}-add-${slug}-button`}
          onClick={add}
        >
          Add
        </button>
      </div>
      {addError && (
        <div className="invalid-feedback d-block" data-testid={`${inputId}-error`}>
          {addError}
        </div>
      )}
      {errors.map(message => (
        <div
          key={message}
          className="invalid-feedback d-block"
          data-testid={`${testIdPrefix}-${slug}s-error`}
        >
          {message}
        </div>
      ))}
      <small className="form-text text-muted">{hint}</small>
    </div>
  );
};

export default ValueListField;
