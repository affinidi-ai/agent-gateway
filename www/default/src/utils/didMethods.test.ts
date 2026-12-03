import { renderHook, waitFor } from '@testing-library/react';
import { apiClient } from '../api';
import {
  defaultDidMethod,
  effectiveDidMethod,
  useDidMethodSupport,
  webDidsBlocked,
} from './didMethods';

jest.mock('../api', () => ({ apiClient: { get: jest.fn() } }));

const get = apiClient.get as jest.Mock;
const local = { did_host: 'localhost:8976', did_host_is_local: true, recommended: 'peer' as const };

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

  it('is unknown when the answer has another shape', async () => {
    get.mockResolvedValue({ data: [] });
    const { result } = renderHook(() => useDidMethodSupport());

    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(result.current).toBeNull();
  });
});

describe('DID method choice', () => {
  it('defaults to Peer only on a local DID host', () => {
    expect(defaultDidMethod(null)).toBe('web');
    expect(defaultDidMethod({ ...local, did_host_is_local: false })).toBe('web');
    expect(defaultDidMethod(local)).toBe('peer');
  });

  it('blocks Web and WebVH only for a known hosted mediator on a local DID host', () => {
    expect(webDidsBlocked(local, false)).toBe(true);
    expect(webDidsBlocked(local, true)).toBe(false);
    expect(webDidsBlocked(local, undefined)).toBe(false);
    expect(webDidsBlocked(null, false)).toBe(false);
  });

  it('keeps a picked method unless it is blocked', () => {
    expect(effectiveDidMethod('webvh', local, undefined)).toBe('webvh');
    expect(effectiveDidMethod('webvh', local, false)).toBe('peer');
    expect(effectiveDidMethod('', null, false)).toBe('web');
  });
});
