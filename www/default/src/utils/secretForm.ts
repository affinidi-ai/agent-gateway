import { apiClient } from '../api';

export const DEFAULT_SECRET_TYPES = [
  'General',
  'ApiKey',
  'DatabasePassword',
  'Certificate',
  'SshKey',
  'Token',
];

const VALUE_CHARSET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+';

/** A cryptographically random 32-character value (letters, digits, symbols), suitable as a client secret. */
export function generateSecretValue(): string {
  const bytes = new Uint32Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, n => VALUE_CHARSET[n % VALUE_CHARSET.length]).join('');
}

/** The secret types the gateway configures, or the defaults when it lists none or can't be read. */
export async function loadSecretTypes(): Promise<string[]> {
  try {
    const response = await apiClient.get<{ secrets?: { secret_types?: unknown } }>(
      '/gateway/config'
    );
    const types = response.data?.secrets?.secret_types;
    if (Array.isArray(types)) {
      const named = types.filter((t): t is string => typeof t === 'string' && t !== '');
      if (named.length > 0) return named;
    }
  } catch {
    // The defaults stand in for a configuration that can't be read.
  }
  return DEFAULT_SECRET_TYPES;
}
