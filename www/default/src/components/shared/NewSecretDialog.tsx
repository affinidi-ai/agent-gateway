import React, { useEffect, useRef, useState } from 'react';
import { Alert, Button, CloseButton, Form, Modal, Spinner } from 'react-bootstrap';
import { apiClient } from '../../api';
import { getErrorMessage } from '../../utils/apiError';
import { generateSecretValue, loadSecretTypes, DEFAULT_SECRET_TYPES } from '../../utils/secretForm';
import { toSecretId } from '../../utils/stringUtils';
import { showToast } from '../../utils/toaster';
import { announceSecretsChanged, type SecretListEntry } from './useSecretList';

interface NewSecretDialogProps {
  testId: string;
  /** The type the form starts with, when the gateway offers it. */
  secretType?: string;
  /** The tenant the new secret belongs to: a string for a tenant, otherwise none is sent. */
  tenantId?: string | null;
  onCreated: (secret: SecretListEntry) => void;
  onClose: () => void;
}

export const CREATE_TIMEOUT_MS = 30000;
const TIMED_OUT = Symbol('timed out');

function initialType(types: string[], preferred?: string): string {
  if (preferred && types.includes(preferred)) return preferred;
  return types.includes('General') ? 'General' : types[0];
}

function orTimeout<T>(request: Promise<T>): Promise<T | typeof TIMED_OUT> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<typeof TIMED_OUT>(resolve => {
    timer = setTimeout(() => resolve(TIMED_OUT), CREATE_TIMEOUT_MS);
  });
  return Promise.race([request, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Creates a secret without leaving the page: name, secret ID (from the name until edited),
 * type and value, locked while a create is sent so what is created is what is shown. Keys
 * pressed in it never reach a `document` or `window` listener, so neither the page's shortcuts
 * nor a toast's (such as the undo toast's U) act behind it; Escape still closes it, and
 * Cmd/Ctrl+S creates.
 */
export const NewSecretDialog: React.FC<NewSecretDialogProps> = ({
  testId,
  secretType,
  tenantId,
  onCreated,
  onClose,
}) => {
  const [types, setTypes] = useState<string[]>(DEFAULT_SECRET_TYPES);
  const [type, setType] = useState(() => initialType(DEFAULT_SECRET_TYPES, secretType));
  const typeTouchedRef = useRef(false);
  const [name, setName] = useState('');
  const [secretId, setSecretId] = useState('');
  const [secretIdEdited, setSecretIdEdited] = useState(false);
  const [value, setValue] = useState('');
  const [reveal, setReveal] = useState(false);
  const [saving, setSaving] = useState(false);
  const [unanswered, setUnanswered] = useState(false);
  const [lateCreated, setLateCreated] = useState<string | null>(null);
  const [error, setError] = useState('');
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    let current = true;
    loadSecretTypes().then(loaded => {
      if (!current) return;
      setTypes(loaded);
      if (!typeTouchedRef.current) setType(initialType(loaded, secretType));
    });
    return () => {
      current = false;
    };
  }, [secretType]);

  useEffect(() => {
    const createOnSave = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 's') {
        e.preventDefault();
        formRef.current?.requestSubmit();
      }
    };
    const keepInDialog = (e: KeyboardEvent) => {
      if (e.key === 'Escape') return;
      e.stopPropagation();
      createOnSave(e);
    };
    const keepFromPage = (e: KeyboardEvent) => {
      e.stopPropagation();
      createOnSave(e);
    };
    const dialog = formRef.current?.closest('.modal');
    dialog?.addEventListener('keydown', keepInDialog as EventListener);
    document.addEventListener('keydown', keepFromPage);
    return () => {
      dialog?.removeEventListener('keydown', keepInDialog as EventListener);
      document.removeEventListener('keydown', keepFromPage);
    };
  }, []);

  const effectiveId = secretIdEdited ? secretId : toSecretId(name);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving || unanswered) return;
    if (!name.trim()) return setError('Enter a name for the secret.');
    if (!effectiveId.trim()) return setError('Enter a secret ID.');
    if (!value.trim()) return setError('Enter the secret value.');
    setSaving(true);
    setError('');
    try {
      const request = apiClient.post<SecretListEntry>('/secrets/new', {
        name: name.trim(),
        secret_id: effectiveId.trim(),
        value,
        secret_type: type,
        tags: [],
        ...(typeof tenantId === 'string' ? { tenant_id: tenantId } : {}),
      });
      const response = await orTimeout(request);
      if (response === TIMED_OUT) {
        request.then(
          late => {
            announceSecretsChanged(late.data);
            setError('');
            setLateCreated(late.data.name);
          },
          (err: unknown) => {
            setUnanswered(false);
            setError(getErrorMessage(err, 'Couldn’t create the secret.'));
          }
        );
        announceSecretsChanged();
        setUnanswered(true);
        setError(
          'The gateway didn’t answer in time. The secret may still be created, so Create stays off until it answers. You can close this dialog.'
        );
        setSaving(false);
        return;
      }
      setValue('');
      announceSecretsChanged(response.data);
      showToast('success', `Secret "${response.data.name}" created`);
      onCreated(response.data);
      onClose();
    } catch (err) {
      setError(getErrorMessage(err, 'Couldn’t create the secret.'));
      setSaving(false);
    }
  };

  return (
    <Modal
      show
      onHide={() => !saving && onClose()}
      centered
      data-testid={testId}
      aria-labelledby={`${testId}-title`}
    >
      <Form ref={formRef} onSubmit={submit} noValidate>
        <Modal.Header>
          <Modal.Title id={`${testId}-title`} as="h5">
            New secret
          </Modal.Title>
          {!saving && <CloseButton onClick={onClose} data-testid={`${testId}-close-button`} />}
        </Modal.Header>
        <Modal.Body>
          {error && (
            <Alert variant="danger" className="py-2 small" data-testid={`${testId}-error`}>
              {error}
            </Alert>
          )}
          {lateCreated !== null && (
            <Alert variant="success" className="py-2 small" data-testid={`${testId}-created`}>
              The gateway has now created &quot;{lateCreated}&quot;. Close this dialog and pick it
              from the list.
            </Alert>
          )}
          <fieldset disabled={saving} className="border-0 p-0 m-0">
            <Form.Group className="mb-3" controlId={`${testId}-name`}>
              <Form.Label className="fw-bold">
                Name <span className="text-danger">*</span>
              </Form.Label>
              <Form.Control
                autoFocus
                value={name}
                onChange={e => setName(e.target.value)}
                placeholder="e.g. Billing API token"
                data-testid={`${testId}-name`}
              />
            </Form.Group>
            <Form.Group className="mb-3" controlId={`${testId}-id`}>
              <Form.Label className="fw-bold">
                Secret ID <span className="text-danger">*</span>
              </Form.Label>
              <Form.Control
                value={effectiveId}
                onChange={e => {
                  setSecretIdEdited(true);
                  setSecretId(e.target.value);
                }}
                data-testid={`${testId}-id`}
              />
              <Form.Text className="text-muted">
                Surfaces refer to the secret by this ID. It can&apos;t be changed later.
              </Form.Text>
            </Form.Group>
            <Form.Group className="mb-3" controlId={`${testId}-type`}>
              <Form.Label className="fw-bold">Type</Form.Label>
              <Form.Select
                value={type}
                onChange={e => {
                  typeTouchedRef.current = true;
                  setType(e.target.value);
                }}
                data-testid={`${testId}-type`}
              >
                {types.map(t => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </Form.Select>
            </Form.Group>
            <Form.Group controlId={`${testId}-value`}>
              <Form.Label className="fw-bold">
                Value <span className="text-danger">*</span>
              </Form.Label>
              <div className="d-flex gap-2 align-items-start">
                {reveal ? (
                  <Form.Control
                    as="textarea"
                    rows={4}
                    className="font-monospace"
                    spellCheck={false}
                    value={value}
                    onChange={e => setValue(e.target.value)}
                    placeholder="API key, password, token, certificate, etc."
                    data-testid={`${testId}-value`}
                  />
                ) : (
                  <Form.Control
                    type="password"
                    autoComplete="new-password"
                    className="font-monospace"
                    spellCheck={false}
                    value={value}
                    onChange={e => setValue(e.target.value)}
                    placeholder="API key, password, token, etc."
                    data-testid={`${testId}-value`}
                  />
                )}
                <Button
                  variant="outline-secondary"
                  onClick={() => setValue(generateSecretValue())}
                  data-testid={`${testId}-generate-button`}
                >
                  Generate
                </Button>
              </div>
              <Form.Check
                className="mt-2 small"
                id={`${testId}-reveal`}
                label="Show the value you entered"
                checked={reveal}
                onChange={e => setReveal(e.target.checked)}
                data-testid={`${testId}-reveal-checkbox`}
              />
              {!reveal && (
                <Form.Text className="text-muted">
                  To paste a value with line breaks, such as a certificate, show the value first.
                </Form.Text>
              )}
            </Form.Group>
          </fieldset>
        </Modal.Body>
        <Modal.Footer>
          <Button
            variant="secondary"
            onClick={onClose}
            disabled={saving}
            data-testid={`${testId}-cancel-button`}
          >
            Cancel
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={saving || unanswered}
            data-testid={`${testId}-create-button`}
          >
            {saving && <Spinner size="sm" className="me-2" aria-hidden="true" />}
            Create secret
          </Button>
        </Modal.Footer>
      </Form>
    </Modal>
  );
};
