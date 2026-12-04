import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, apiClient } from '../../api';
import type { SecretOption } from './SecretOptions';

/** A secret as the secrets list returns it. The list never carries a secret's value. */
export interface SecretListEntry extends SecretOption {
  secret_type?: string;
  description?: string;
}

export type SecretListStatus = 'idle' | 'loading' | 'ready' | 'failed' | 'denied';

const listeners = new Set<(created?: SecretListEntry) => void>();

/**
 * Tells every mounted secret list that the secrets changed, so each one reads them again. A
 * `created` secret is added to each list at once, so a picker that selects it never shows it as
 * missing while the list is read.
 */
export function announceSecretsChanged(created?: SecretListEntry): void {
  listeners.forEach(listener => listener(created));
}

let sharedRead: Promise<{ data: SecretListEntry[] }> | null = null;

/**
 * One `GET /secrets/` for every list that starts a read in the same pass, such as all the open
 * pickers on a window focus. A read started later, such as the one after a create, is a new one.
 */
function readSecrets(): Promise<{ data: SecretListEntry[] }> {
  if (!sharedRead) {
    sharedRead = apiClient.get<SecretListEntry[]>('/secrets/');
    Promise.resolve().then(() => {
      sharedRead = null;
    });
  }
  return sharedRead;
}

function withCreated(list: SecretListEntry[], created?: SecretListEntry): SecretListEntry[] {
  if (!created || typeof created.secret_id !== 'string') return list;
  if (list.some(secret => secret.secret_id === created.secret_id)) return list;
  return [...list, created];
}

/**
 * The secrets in the secrets store, read while `enabled`. The list is read again when the
 * window regains focus, so a secret created in another tab appears without a reload, and when
 * `announceSecretsChanged` is called, so a secret created in place appears in every picker.
 *
 * `reload` reads the list again on request, keeping the current one on screen while
 * `refreshing`. A refused read reports `denied` and any other failure `failed`, and a read
 * after either keeps that status until it succeeds, so a picker does not go back to loading
 * and unmount an open Add secret dialog; a failed background read (focus or announcement)
 * after a successful one keeps the list it has.
 */
export function useSecretList(enabled = true): {
  secrets: SecretListEntry[];
  status: SecretListStatus;
  refreshing: boolean;
  reload: () => void;
} {
  const [secrets, setSecrets] = useState<SecretListEntry[]>([]);
  const [status, setStatus] = useState<SecretListStatus>(enabled ? 'loading' : 'idle');
  const [refreshing, setRefreshing] = useState(false);
  const [request, setRequest] = useState<{ count: number; quiet: boolean }>({
    count: 0,
    quiet: false,
  });
  const loadedRef = useRef(false);

  useEffect(() => {
    if (!enabled) return;
    let current = true;
    setRefreshing(true);
    setStatus(current => (current === 'idle' ? 'loading' : current));
    readSecrets()
      .then(res => {
        if (!current) return;
        loadedRef.current = true;
        setSecrets(Array.isArray(res.data) ? res.data : []);
        setStatus('ready');
      })
      .catch((error: unknown) => {
        if (!current) return;
        if (request.quiet && loadedRef.current) return;
        setStatus(error instanceof ApiError && error.status === 403 ? 'denied' : 'failed');
      })
      .finally(() => {
        if (current) setRefreshing(false);
      });
    return () => {
      current = false;
    };
  }, [enabled, request]);

  const reload = useCallback(
    () => setRequest(previous => ({ count: previous.count + 1, quiet: false })),
    []
  );

  useEffect(() => {
    if (!enabled) return;
    const reloadQuietly = () =>
      setRequest(previous => ({ count: previous.count + 1, quiet: true }));
    const onChanged = (created?: SecretListEntry) => {
      if (created) setSecrets(list => withCreated(list, created));
      reloadQuietly();
    };
    window.addEventListener('focus', reloadQuietly);
    listeners.add(onChanged);
    return () => {
      window.removeEventListener('focus', reloadQuietly);
      listeners.delete(onChanged);
    };
  }, [enabled]);

  return { secrets, status, refreshing, reload };
}
