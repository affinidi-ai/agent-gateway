import { hasPendingCredential } from '../pendingCredential';
import { EMPTY_TRANSIT_CREDENTIALS } from '../_shared/TransitCredentialBindingSection';
import type { CanvasNode } from '../types';

const node = (type: string, config: Record<string, unknown>) =>
  ({ id: type, type, config }) as unknown as CanvasNode;

describe('hasPendingCredential', () => {
  it.each([
    ['a Managed Agent with no secret picked', node('target', { target_auth_enabled: true })],
    [
      'a Managed Agent with no provider picked',
      node('target', { target_auth_enabled: true, target_auth_source: 'provider' }),
    ],
    ['a Transit Point with no secret picked', node('transit-point-a2a', { auth_type: 'bearer' })],
    [
      'a Transit Point credential binding with no provider picked',
      node('transit-point-mcp', {
        transit_credentials: { ...EMPTY_TRANSIT_CREDENTIALS, scopes: 'read write' },
      }),
    ],
    [
      'a Credential Delegation binding with no provider beside one with its provider',
      node('credential-delegation', {
        outbound_credentials_form: [
          { credential_provider_id: 'cp-1', scopes: '' },
          { credential_provider_id: '', scopes: 'read write' },
        ],
      }),
    ],
  ])('is true for %s', (_name, pending) => {
    expect(hasPendingCredential([node('access-point', {}), pending])).toBe(true);
  });

  it.each([
    ['no Target authentication', node('target', { target_auth_enabled: false })],
    [
      'a Managed Agent with its secret picked',
      node('target', { target_auth_enabled: true, target_auth_secret_id: 'sec-1' }),
    ],
    [
      'a Transit Point with its secret picked',
      node('transit-point-a2a', { auth_type: 'bearer', auth_secret: 'sec-1' }),
    ],
    ['a Transit Point set to none', node('transit-point-mcp', { auth_type: 'none' })],
    ['a Transit Point whose form was never edited', node('transit-point-mcp', {})],
    [
      'a Transit Point credential binding with its provider picked',
      node('transit-point-mcp', {
        transit_credentials: { ...EMPTY_TRANSIT_CREDENTIALS, credential_provider_id: 'cp-1' },
      }),
    ],
    [
      'a stored Transit Point credential binding',
      node('transit-point-a2a', {
        transit_credentials: { credential_provider_id: 'cp-1', scopes: ['read'] },
      }),
    ],
    [
      'a Transit Point credential binding switched off',
      node('transit-point-a2a', { transit_credentials: null }),
    ],
    [
      'a Credential Delegation element whose bindings all lack a provider',
      node('credential-delegation', {
        outbound_credentials_form: [{ credential_provider_id: '', scopes: 'read' }],
      }),
    ],
    [
      'a Credential Delegation element whose bindings all have a provider',
      node('credential-delegation', {
        outbound_credentials_form: [
          { credential_provider_id: 'cp-1', scopes: '' },
          { credential_provider_id: 'cp-2', scopes: 'read' },
        ],
      }),
    ],
    [
      'a Credential Delegation element with no binding',
      node('credential-delegation', { outbound_credentials_form: [] }),
    ],
    ['another element', node('custom-metadata', { auth_type: 'bearer' })],
  ])('is false for %s', (_name, settled) => {
    expect(hasPendingCredential([settled])).toBe(false);
  });
});
