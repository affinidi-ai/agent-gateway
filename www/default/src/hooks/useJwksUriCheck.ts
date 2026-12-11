import { useCallback, useEffect, useRef, useState } from 'react';
import { apiClient } from '../api';

export type JwksUriCheckState = 'idle' | 'checking' | 'ok' | 'error';

/**
 * Asks the gateway whether a JWKS URI can be fetched and returns a valid key set
 * (`POST /v1/jwt-verification-strategies/validate-jwks-uri`). `schedule` checks
 * once the user has stopped typing; only the latest check's answer is kept.
 */
export function useJwksUriCheck() {
  const [state, setState] = useState<JwksUriCheckState>('idle');
  const [error, setError] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const latest = useRef(0);

  const cancelScheduled = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };

  const check = useCallback(async (uri: string) => {
    const target = uri.trim();
    if (!target) return;
    const attempt = ++latest.current;
    setState('checking');
    setError(null);
    try {
      const response = await apiClient.fetch(
        '/api/v1/jwt-verification-strategies/validate-jwks-uri',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ uri: target }),
        }
      );
      const result = await response.json();
      if (attempt !== latest.current) return;
      if (response.ok && result.valid) {
        setState('ok');
      } else {
        setState('error');
        setError(result.error ?? 'JWKS URI returned an invalid response');
      }
    } catch (e: unknown) {
      if (attempt !== latest.current) return;
      setState('error');
      setError(e instanceof Error ? e.message : 'Network error while checking JWKS URI');
    }
  }, []);

  const reset = useCallback(() => {
    cancelScheduled();
    latest.current += 1;
    setState('idle');
    setError(null);
  }, []);

  const schedule = useCallback(
    (uri: string) => {
      reset();
      if (uri.trim()) {
        timer.current = setTimeout(() => check(uri), 800);
      }
    },
    [check, reset]
  );

  useEffect(() => cancelScheduled, []);

  return { state, error, check, reset, schedule };
}
