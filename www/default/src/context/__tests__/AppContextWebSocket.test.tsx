import React from 'react';
import { act, render } from '@testing-library/react';
import { AppProvider, useApp } from '../AppContext';
import { apiClient, sessionManager } from '../../api';

jest.mock('../../api', () => ({
  apiClient: {
    fetch: jest.fn(),
    getUserSettings: jest.fn(),
    getUserSettingsOverrides: jest.fn(),
    getDashboardStats: jest.fn(),
  },
  sessionManager: { sessionEnded: jest.fn(), expireSession: jest.fn() },
}));

/** A WebSocket stand-in that records every socket the dashboard opens. */
class FakeWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static opened: FakeWebSocket[] = [];

  readyState = FakeWebSocket.CONNECTING;
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  send = jest.fn();
  close = jest.fn();

  constructor(readonly url: string) {
    FakeWebSocket.opened.push(this);
  }
}

const originalWebSocket = global.WebSocket;
const never = () => new Promise<never>(() => {});
const authCheck = '/api/auth/check';

let actions: ReturnType<typeof useApp>['actions'];
const Actions: React.FC = () => {
  actions = useApp().actions;
  return null;
};

const authChecks = () =>
  (apiClient.fetch as jest.Mock).mock.calls.filter(([url]) => url === authCheck).length;

/** Let the promise callbacks queued so far run. */
const settle = async () => {
  for (let i = 0; i < 10; i += 1) {
    await Promise.resolve();
  }
};

beforeEach(() => {
  jest.useFakeTimers();
  FakeWebSocket.opened = [];
  global.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
  jest.clearAllMocks();
  (apiClient.getUserSettings as jest.Mock).mockImplementation(never);
  (apiClient.getUserSettingsOverrides as jest.Mock).mockImplementation(never);
  (apiClient.getDashboardStats as jest.Mock).mockImplementation(never);
  (apiClient.fetch as jest.Mock).mockImplementation((url: string) =>
    url === authCheck
      ? Promise.resolve(
          new Response(JSON.stringify({ authenticated: true }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        )
      : never()
  );
});

afterEach(() => {
  jest.useRealTimers();
  global.WebSocket = originalWebSocket;
});

const mount = () =>
  render(
    <AppProvider>
      <Actions />
    </AppProvider>
  );

const connect = () => {
  act(() => actions.connectWebSocket());
  return FakeWebSocket.opened[FakeWebSocket.opened.length - 1];
};

test('a socket the gateway closes for an ended session returns to sign-in once and never reconnects', async () => {
  mount();
  const socket = connect();

  act(() => socket.onclose?.({ code: 1008 }));
  await act(async () => {
    await settle();
    jest.advanceTimersByTime(60_000);
  });

  expect(sessionManager.sessionEnded).toHaveBeenCalledTimes(1);
  expect(sessionManager.expireSession).not.toHaveBeenCalled();
  expect(FakeWebSocket.opened).toHaveLength(1);
  expect(authChecks()).toBe(0);
});

test('a socket closed for another reason checks the session and reconnects', async () => {
  mount();
  const socket = connect();

  act(() => socket.onclose?.({ code: 1006 }));
  await act(async () => {
    await settle();
    jest.advanceTimersByTime(1_000);
  });

  expect(authChecks()).toBe(1);
  expect(FakeWebSocket.opened).toHaveLength(2);
  expect(sessionManager.sessionEnded).not.toHaveBeenCalled();
});

test('an ended-session close of a socket already let go is ignored', async () => {
  mount();
  const disconnected = connect();
  act(() => actions.disconnectWebSocket());
  act(() => disconnected.onclose?.({ code: 1008 }));

  const superseded = connect();
  act(() => actions.disconnectWebSocket());
  connect();
  act(() => superseded.onclose?.({ code: 1008 }));
  await act(async () => {
    await settle();
    jest.advanceTimersByTime(60_000);
  });

  expect(sessionManager.sessionEnded).not.toHaveBeenCalled();
  expect(FakeWebSocket.opened).toHaveLength(3);
  expect(authChecks()).toBe(0);
});
