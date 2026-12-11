import { surfaceChanges } from '../surfaceChanges';

type Payload = Record<string, any>;

const basePayload = (): Payload => ({
  name: 'orders',
  status: 'active',
  tags: [],
  access_point: {
    listen_address: '0.0.0.0:8443',
    route: '/orders',
    protocol: 'a2a',
    public: false,
    caller_authentication: {
      methods: [{ type: 'api_key', secret_id: 'key-1', extraction: { source: 'header' } }],
    },
  },
  target: {
    endpoint: 'https://agent.example/a2a',
    networking: { timeout: { request_secs: 30, connect_secs: 5, idle_secs: 90 } },
  },
});

interface SignatureParts {
  snapshots?: Record<string, Payload>;
  variants?: unknown[];
  name?: string;
  description?: string;
}

const signature = ({
  snapshots = { __base__: basePayload() },
  variants = [],
  name = 'orders',
  description = '',
}: SignatureParts = {}) =>
  JSON.stringify({
    variantsSig: JSON.stringify({ d: null, v: variants, s: snapshots }),
    name,
    description,
    tagsCsv: '',
    status: 'active',
    protocol: 'a2a',
    publishToDid: false,
    terminateTraceId: false,
    issuerId: '',
    didwebvh: {},
    jsonOverride: null,
  });

const edited = (edit: (payload: Payload) => void): Payload => {
  const payload = basePayload();
  edit(payload);
  return payload;
};

describe('surfaceChanges', () => {
  it('finds no change between equal signatures', () => {
    expect(surfaceChanges(signature(), signature())).toEqual({ count: 0, changedElementIds: {} });
  });

  it('counts an edited Managed Agent once and names it', () => {
    const current = signature({
      snapshots: { __base__: edited(p => (p.target.endpoint = 'https://other.example/a2a')) },
    });
    expect(surfaceChanges(signature(), current)).toEqual({
      count: 1,
      changedElementIds: { __base__: ['target'] },
    });
  });

  it('counts a Caller Context edit on the Caller Context only, not on the Access Point', () => {
    const current = signature({
      snapshots: {
        __base__: edited(
          p => (p.access_point.caller_authentication.methods[0].secret_id = 'key-2')
        ),
      },
    });
    const changes = surfaceChanges(signature(), current);
    expect(changes.count).toBe(1);
    expect(changes.changedElementIds.__base__).not.toContain('access-point');
  });

  it('counts a Networking edit on Networking only, not on the Managed Agent', () => {
    const current = signature({
      snapshots: { __base__: edited(p => (p.target.networking.timeout.request_secs = 60)) },
    });
    const changes = surfaceChanges(signature(), current);
    expect(changes.count).toBe(1);
    expect(changes.changedElementIds.__base__).not.toContain('target');
  });

  it("counts a Transit Point's Rate Limit edit on the Rate Limit only", () => {
    const withTransitPoint = (requests: number) =>
      signature({
        snapshots: {
          __base__: edited(p => {
            p.transit = {
              points: [
                {
                  id: 'tp-1',
                  alias: 'search',
                  target_endpoint: 'https://search.example/a2a',
                  protocol: 'a2a',
                  rate_limit: { requests, window_secs: 60 },
                  per_caller_rate_limit: { requests: 10, window_secs: 60 },
                },
              ],
            };
          }),
        },
      });
    const changes = surfaceChanges(withTransitPoint(60), withTransitPoint(120));
    expect(changes.count).toBe(1);
    expect(changes.changedElementIds.__base__).toEqual(['rate-limit-transit-point-a2a-1']);
  });

  it('counts an added element and a removed element', () => {
    const added = signature({
      snapshots: {
        __base__: edited(p => (p.access_point.rate_limit = { requests_per_minute: 60 })),
      },
    });
    expect(surfaceChanges(signature(), added).count).toBe(1);
    expect(surfaceChanges(added, signature()).count).toBe(1);
  });

  it('counts each edited element', () => {
    const current = signature({
      snapshots: {
        __base__: edited(p => {
          p.target.endpoint = 'https://other.example/a2a';
          p.access_point.caller_authentication.methods[0].secret_id = 'key-2';
        }),
      },
    });
    expect(surfaceChanges(signature(), current).count).toBe(2);
  });

  it('counts each setting outside the canvas', () => {
    const current = signature({ name: 'orders-v2', description: 'Order agent' });
    expect(surfaceChanges(signature(), current)).toEqual({ count: 2, changedElementIds: {} });
  });

  it('does not count where elements sit on the canvas', () => {
    const laidOut = (x: number) =>
      signature({
        snapshots: {
          __base__: edited(p => {
            p.canvas = {
              version: 1,
              view: { x, y: 0, k: 1 },
              nodes: [{ id: 'target', type: 'target', position: { x, y: 10 } }],
            };
          }),
        },
      });
    expect(surfaceChanges(laidOut(0), laidOut(120)).count).toBe(0);
  });

  it('counts an element edited in two variants once', () => {
    const variants = [{ id: 'v1', alias: 'beta' }];
    const target = (p: Payload) => (p.target.endpoint = 'https://other.example/a2a');
    const before = signature({
      variants,
      snapshots: { __base__: basePayload(), v1: basePayload() },
    });
    const after = signature({
      variants,
      snapshots: { __base__: edited(target), v1: edited(target) },
    });
    expect(surfaceChanges(before, after)).toEqual({
      count: 1,
      changedElementIds: { __base__: ['target'], v1: ['target'] },
    });
  });

  it('counts an added variant as one change', () => {
    const after = signature({
      variants: [{ id: 'v1', alias: 'beta' }],
      snapshots: { __base__: basePayload(), v1: basePayload() },
    });
    expect(surfaceChanges(signature(), after).count).toBe(1);
  });

  it('finds no change in a signature it cannot read', () => {
    expect(surfaceChanges('not json', signature()).count).toBe(0);
    expect(surfaceChanges(signature(), '{"name":"x"}').count).toBe(0);
  });
});
