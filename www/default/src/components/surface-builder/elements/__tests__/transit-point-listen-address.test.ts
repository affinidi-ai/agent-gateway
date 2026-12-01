import { getCachedOutboundListenAddresses } from '../access-point/defaults';
import { registry } from '../index';
import type { SurfaceContext } from '../types';

jest.mock('../access-point/defaults', () => {
  const actual = jest.requireActual('../access-point/defaults');
  return {
    __esModule: true,
    ...actual,
    getCachedOutboundListenAddresses: jest.fn(),
  };
});

const mockOutbound = getCachedOutboundListenAddresses as jest.MockedFunction<
  typeof getCachedOutboundListenAddresses
>;

function makeCtx(): SurfaceContext {
  return {
    protocol: 'a2a',
    accessPoint: null,
    target: null,
    transitPoints: [],
    allNodes: [],
  };
}

function listenAddressErrors(config: Record<string, unknown>): string[] {
  return registry
    .getDependencyWarnings('transit-point-a2a', config, makeCtx())
    .filter(w => w.severity === 'error')
    .map(w => w.message);
}

describe('transit-point listen_address validation', () => {
  afterEach(() => mockOutbound.mockReset());

  it('skips the check while the routing config has not loaded', () => {
    mockOutbound.mockReturnValue(null);
    expect(
      listenAddressErrors({
        target_endpoint: 'https://upstream.example.com',
        listen_address: 'https://not-a-listener.example.com',
      })
    ).toEqual([]);
  });

  it('passes when listen_address is a configured outbound listener', () => {
    mockOutbound.mockReturnValue(['https://out.example.com']);
    expect(
      listenAddressErrors({
        target_endpoint: 'https://upstream.example.com',
        listen_address: 'https://out.example.com',
      })
    ).toEqual([]);
  });

  it('faults when listen_address is set but not a configured outbound listener', () => {
    mockOutbound.mockReturnValue(['https://out.example.com']);
    expect(
      listenAddressErrors({
        target_endpoint: 'https://upstream.example.com',
        listen_address: 'https://inbound-only.example.com',
      })
    ).toEqual([
      'Listen address is not a configured outbound listener. Pick one from the dropdown.',
    ]);
  });

  it('reports a missing outbound listener when none are configured', () => {
    mockOutbound.mockReturnValue([]);
    expect(
      listenAddressErrors({
        target_endpoint: 'https://upstream.example.com',
        listen_address: 'https://out.example.com',
      })
    ).toEqual([
      'No outbound listener is configured. Add an outbound listener before using a transit point.',
    ]);
  });

  it('does not flag an empty listen_address (handled by incompleteReason)', () => {
    mockOutbound.mockReturnValue(['https://out.example.com']);
    expect(
      listenAddressErrors({
        target_endpoint: 'https://upstream.example.com',
        listen_address: '',
      })
    ).toEqual([]);
  });
});

describe('transit-point Listen Path typed without a prefix', () => {
  const incompleteReason = (config: Record<string, unknown>) =>
    registry.get('transit-point-a2a')?.incompleteReason?.(config);
  const typedWithoutPrefix = {
    listen_address: 'https://out.example.com',
    route_prefix: '',
    route_suffix: 'partner-a',
  };

  // The panel keeps the stored path while no prefix is picked, so the typed one would
  // be dropped on save, whatever the point routes to.
  it('blocks the save on a URL route and on a gateway route alike', () => {
    for (const target of [
      { target_endpoint: 'https://upstream.example.com' },
      { endpoint_type: 'gateway', gateway_id: 'gw-1', target_endpoint: 'fabric://gw-1/surface-1' },
    ]) {
      expect(incompleteReason({ ...typedWithoutPrefix, ...target })).toBe(
        'Pick a surface prefix for the Listen Path'
      );
    }
  });

  it('leaves a picked prefix with a path, an empty pair and an empty path saveable', () => {
    for (const pair of [
      { route_prefix: '/outbound/agents', route_suffix: 'partner-a' },
      { route_prefix: '', route_suffix: '' },
      { route_prefix: '/outbound/agents', route_suffix: '' },
      { route_prefix: '', route_suffix: '   ' },
    ]) {
      expect(
        incompleteReason({
          listen_address: 'https://out.example.com',
          target_endpoint: 'https://upstream.example.com',
          ...pair,
        })
      ).toBeNull();
    }
  });

  it('blocks a typed path that differs from the stored one', () => {
    expect(
      incompleteReason({
        ...typedWithoutPrefix,
        target_endpoint: 'https://upstream.example.com',
        listen_path: '/legacy/partner-b',
      })
    ).toBe('Pick a surface prefix for the Listen Path');
  });

  // A stored path whose prefix is no longer offered loads with its path and no prefix.
  it('keeps a stored path the picker cannot place saveable while it is untouched', () => {
    for (const target of [
      { target_endpoint: 'https://upstream.example.com' },
      { endpoint_type: 'gateway', gateway_id: 'gw-1', target_endpoint: 'fabric://gw-1/surface-1' },
    ]) {
      expect(
        incompleteReason({ ...typedWithoutPrefix, ...target, listen_path: '/legacy/partner-a' })
      ).toBeNull();
    }
  });
});

describe('a stored Transit Point with no listener of its own', () => {
  const pointConfigs = (transit: Record<string, unknown>) =>
    registry
      .nodesFromPayload({
        name: 's',
        access_point: { route: '/a2a', protocol: 'a2a' },
        target: { endpoint: 'https://agent.example.com/a2a' },
        transit: {
          points: [
            {
              id: 'tp-1',
              alias: 'partner',
              protocol: 'a2a',
              target_endpoint: 'https://upstream.example.com',
            },
            {
              id: 'tp-2',
              alias: 'own',
              protocol: 'a2a',
              target_endpoint: 'https://upstream.example.com',
              listen_address: 'https://own.example.com',
            },
          ],
          ...transit,
        },
      })
      .filter(n => n.type === 'transit-point-a2a')
      .map(n => n.config ?? {});

  // The panel seeds a node with no address as a new one, so the inherited listener has
  // to be on the node, or opening it would move the point and give it a random path.
  it('shows the surface outbound listener it answers on', () => {
    const [inherited, own] = pointConfigs({
      outbound_listen_address: 'https://second.example.com',
    });

    expect(inherited.listen_address).toBe('https://second.example.com');
    expect(inherited.listen_path).toBeUndefined();
    expect(own.listen_address).toBe('https://own.example.com');
  });

  it('is left without one when the surface names none', () => {
    const [inherited] = pointConfigs({});

    expect(inherited.listen_address).toBeUndefined();
  });

  // Sent with the surface's address as its own, the point would stay there once Transit
  // Settings named another listener.
  it('is saved without one, so it keeps following the surface outbound listener', () => {
    const nodes = registry.nodesFromPayload({
      name: 's',
      access_point: { route: '/a2a', protocol: 'a2a' },
      target: { endpoint: 'https://agent.example.com/a2a' },
      transit: {
        outbound_listen_address: 'https://second.example.com',
        points: [
          {
            id: 'tp-1',
            alias: 'partner',
            protocol: 'a2a',
            target_endpoint: 'https://upstream.example.com',
          },
          {
            id: 'tp-2',
            alias: 'own',
            protocol: 'a2a',
            target_endpoint: 'https://upstream.example.com',
            listen_address: 'https://own.example.com',
          },
        ],
      },
    });
    const saved = registry.buildPayload({
      protocol: 'a2a',
      surfaceMeta: { name: 's', tags: [], status: 'active' },
      allNodes: nodes,
      nodesOfType: type => nodes.filter(n => n.type === type),
      firstNodeOfType: type => nodes.find(n => n.type === type),
    });

    expect(saved.transit.outbound_listen_address).toBe('https://second.example.com');
    const [inherited, own] = saved.transit.points;
    expect(inherited.alias).toBe('partner');
    expect(inherited).not.toHaveProperty('listen_address');
    expect(own.listen_address).toBe('https://own.example.com');
  });
});
