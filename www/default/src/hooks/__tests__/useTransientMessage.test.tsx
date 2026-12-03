import { act, renderHook } from '@testing-library/react';
import { useTransientMessage } from '../useTransientMessage';

describe('useTransientMessage', () => {
  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  it('clears a message after its time', () => {
    const { result } = renderHook(() => useTransientMessage());

    act(() => result.current[1]('Saved', 2000));
    expect(result.current[0]).toBe('Saved');

    act(() => jest.advanceTimersByTime(1999));
    expect(result.current[0]).toBe('Saved');
    act(() => jest.advanceTimersByTime(1));
    expect(result.current[0]).toBeNull();
  });

  it('keeps a newer message for its own full time', () => {
    const { result } = renderHook(() => useTransientMessage());

    act(() => result.current[1]('First', 2000));
    act(() => jest.advanceTimersByTime(1500));
    act(() => result.current[1]('Second', 2000));
    act(() => jest.advanceTimersByTime(1000));

    expect(result.current[0]).toBe('Second');
  });

  it('leaves no timer running once unmounted', () => {
    const { result, unmount } = renderHook(() => useTransientMessage());

    act(() => result.current[1]('Saved', 2000));
    unmount();

    expect(jest.getTimerCount()).toBe(0);
  });
});
