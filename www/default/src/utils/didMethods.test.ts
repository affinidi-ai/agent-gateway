import { renderHook, waitFor } from '@testing-library/react';
import { apiClient } from '../api';
import {
  CONNECTION_POINT_DID_METHODS,
  DID_METHODS_TIMEOUT_MS,
  PAYMENT_GATEWAY_DID_METHODS,
  defaultDidMethod,
  didHostReason,
  didMethodBlocked,
  effectiveDidMethod,
  useDidMethodSupport,
  webDidBlocked,
  webDidReason,
  webDidsBlocked,
} from './didMethods';

jest.mock('../api', () => ({ apiClient: { get: jest.fn() } }));

const get = apiClient.get as jest.Mock;
const local = {
  did_host: 'localhost:8976',
  did_host_is_local: true,
  did_host_is_loopback: true,
  did_web_unresolvable: true,
  recommended: 'peer' as const,
};
const privateHost = {
  did_host: '192.168.1.20:8976',
  did_host_is_local: true,
  did_host_is_loopback: false,
  did_web_unresolvable: false,
  recommended: 'peer' as const,
};
const publicHost = {
  did_host: 'gateway.example.com',
  did_host_is_local: false,
  did_host_is_loopback: false,
  did_web_unresolvable: false,
  recommended: 'web' as const,
};

describe('useDidMethodSupport', () => {
  beforeEach(() => get.mockReset());

  it('is loading, with no support, until the gateway answers', async () => {
    let answer: (value: unknown) => void = () => {};
    get.mockReturnValue(new Promise(resolve => (answer = resolve)));
    const { result } = renderHook(() => useDidMethodSupport());

    expect(result.current).toEqual({ support: null, loading: true });

    answer({ data: local });
    await waitFor(() => expect(result.current).toEqual({ support: local, loading: false }));
  });

  it('reads where the DIDs live from the connection points route by default', async () => {
    get.mockResolvedValue({ data: local });
    const { result } = renderHook(() => useDidMethodSupport());

    await waitFor(() => expect(result.current).toEqual({ support: local, loading: false }));
    expect(get).toHaveBeenCalledWith(CONNECTION_POINT_DID_METHODS, {
      timeout: DID_METHODS_TIMEOUT_MS,
    });
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('reads the route it is given', async () => {
    get.mockResolvedValue({ data: publicHost });
    const { result } = renderHook(() => useDidMethodSupport(PAYMENT_GATEWAY_DID_METHODS));

    await waitFor(() => expect(result.current).toEqual({ support: publicHost, loading: false }));
    expect(PAYMENT_GATEWAY_DID_METHODS).toBe('/payment-gateways/did-methods');
    expect(get).toHaveBeenCalledWith('/payment-gateways/did-methods', {
      timeout: DID_METHODS_TIMEOUT_MS,
    });
  });

  it('is unknown, and no longer loading, when the request fails', async () => {
    get.mockRejectedValue(new Error('Not Found (404)'));
    const { result } = renderHook(() => useDidMethodSupport());

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.support).toBeNull();
  });

  it.each([
    ['another shape', []],
    [
      'no loopback flag',
      { did_host: 'localhost:8976', did_host_is_local: true, recommended: 'peer' },
    ],
  ])('is unknown when the answer has %s', async (_case, data) => {
    get.mockResolvedValue({ data });
    const { result } = renderHook(() => useDidMethodSupport());

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.support).toBeNull();
  });
});

describe('DID method choice', () => {
  it("defaults to the gateway's recommendation, else Web", () => {
    expect(defaultDidMethod(null)).toBe('web');
    expect(defaultDidMethod(publicHost)).toBe('web');
    expect(defaultDidMethod(local)).toBe('peer');
    expect(defaultDidMethod(privateHost)).toBe('peer');
    // The server decides; the flags aren't read again.
    expect(defaultDidMethod({ ...local, recommended: 'web' })).toBe('web');
  });

  it('blocks Web and WebVH only for a known hosted mediator on a loopback DID host', () => {
    expect(webDidsBlocked(local, false)).toBe(true);
    expect(webDidsBlocked(local, true)).toBe(false);
    expect(webDidsBlocked(local, undefined)).toBe(false);
    expect(webDidsBlocked(privateHost, false)).toBe(false);
    expect(webDidsBlocked(publicHost, false)).toBe(false);
    expect(webDidsBlocked(null, false)).toBe(false);
  });

  it('words the reason to match the tier', () => {
    expect(didHostReason(local)).toBe(
      "This gateway runs on localhost:8976, so a hosted mediator can't fetch a did:web or did:webvh from it. Use did:peer, or run the gateway on a public domain."
    );
    expect(didHostReason(privateHost)).toBe(
      "This gateway's DIDs are on 192.168.1.20:8976, a local-network address a hosted mediator usually can't reach. Use did:peer unless the mediator is on the same network."
    );
  });

  it('keeps a picked method unless it is blocked', () => {
    expect(effectiveDidMethod('webvh', local, undefined)).toBe('webvh');
    expect(effectiveDidMethod('webvh', local, false)).toBe('peer');
    expect(effectiveDidMethod('webvh', privateHost, false)).toBe('webvh');
    expect(effectiveDidMethod('', privateHost, false)).toBe('peer');
    expect(effectiveDidMethod('', null, false)).toBe('web');
  });

  it('blocks did:web for every mediator on a localhost name, and nothing else', () => {
    const loopbackAddress = { ...local, did_host: '127.0.0.1:8443', did_web_unresolvable: false };
    expect(webDidBlocked(local)).toBe(true);
    expect(webDidBlocked(loopbackAddress)).toBe(false);
    expect(webDidBlocked(null)).toBe(false);
    expect(didMethodBlocked('web', local, true)).toBe(true);
    expect(didMethodBlocked('web', loopbackAddress, true)).toBe(false);
    expect(didMethodBlocked('webvh', local, true)).toBe(false);
    expect(didMethodBlocked('peer', local, false)).toBe(false);
    expect(effectiveDidMethod('web', local, true)).toBe('peer');
    expect(effectiveDidMethod('webvh', local, true)).toBe('webvh');
    expect(webDidReason('localhost:8976')).toBe(
      'This gateway serves its DIDs on localhost:8976 over plain HTTP, but a did:web is always fetched over HTTPS, so no mediator can resolve it. Use did:peer or did:webvh.'
    );
  });

  it('reads did_web_unresolvable, which older gateways leave out', async () => {
    get.mockResolvedValue({ data: local });
    const { result } = renderHook(() => useDidMethodSupport());
    await waitFor(() => expect(result.current.support?.did_web_unresolvable).toBe(true));

    const { did_web_unresolvable: _left_out, ...olderAnswer } = local;
    get.mockResolvedValue({ data: olderAnswer });
    const { result: older } = renderHook(() => useDidMethodSupport());
    await waitFor(() => expect(older.current.loading).toBe(false));
    expect(older.current.support?.did_web_unresolvable).toBe(false);
  });

  it('commits no default while the support is loading, but keeps a picked method', () => {
    expect(effectiveDidMethod('', null, false, true)).toBe('');
    expect(effectiveDidMethod('webvh', null, false, true)).toBe('webvh');
    expect(effectiveDidMethod('', null, false, false)).toBe('web');
  });
});
