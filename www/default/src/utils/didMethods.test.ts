import { renderHook, waitFor } from '@testing-library/react';
import { apiClient } from '../api';
import {
  defaultDidMethod,
  didHostReason,
  effectiveDidMethod,
  useDidMethodSupport,
  webDidsBlocked,
} from './didMethods';

jest.mock('../api', () => ({ apiClient: { get: jest.fn() } }));

const get = apiClient.get as jest.Mock;
const local = {
  did_host: 'localhost:8976',
  did_host_is_local: true,
  did_host_is_loopback: true,
  recommended: 'peer' as const,
};
const privateHost = {
  did_host: '192.168.1.20:8976',
  did_host_is_local: true,
  did_host_is_loopback: false,
  recommended: 'peer' as const,
};
const publicHost = {
  did_host: 'gateway.example.com',
  did_host_is_local: false,
  did_host_is_loopback: false,
  recommended: 'web' as const,
};

describe('useDidMethodSupport', () => {
  beforeEach(() => get.mockReset());

  it('reads where the DIDs live', async () => {
    get.mockResolvedValue({ data: local });
    const { result } = renderHook(() => useDidMethodSupport());

    await waitFor(() => expect(result.current).toEqual(local));
    expect(get).toHaveBeenCalledWith('/connection-points/did-methods');
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('is unknown when the request fails', async () => {
    get.mockRejectedValue(new Error('Not Found (404)'));
    const { result } = renderHook(() => useDidMethodSupport());

    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(result.current).toBeNull();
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

    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(result.current).toBeNull();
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
});
