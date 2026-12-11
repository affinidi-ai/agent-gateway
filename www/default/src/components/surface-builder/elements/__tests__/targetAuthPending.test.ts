import { hasPendingTargetAuth } from '../targetAuthPending';
import type { CanvasNode } from '../types';

const node = (type: string, config: Record<string, unknown>) =>
  ({ id: type, type, config }) as unknown as CanvasNode;

describe('hasPendingTargetAuth', () => {
  it.each([
    ['a Managed Agent with no secret picked', node('target', { target_auth_enabled: true })],
    [
      'a Managed Agent with no provider picked',
      node('target', { target_auth_enabled: true, target_auth_source: 'provider' }),
    ],
    ['a Transit Point with no secret picked', node('transit-point-a2a', { auth_type: 'bearer' })],
  ])('is true for %s', (_name, pending) => {
    expect(hasPendingTargetAuth([node('access-point', {}), pending])).toBe(true);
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
    ['another element', node('custom-metadata', { auth_type: 'bearer' })],
  ])('is false for %s', (_name, settled) => {
    expect(hasPendingTargetAuth([settled])).toBe(false);
  });
});
