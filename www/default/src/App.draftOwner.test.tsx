import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import App from './App';
import { DRAFTS_WITHOUT_SIGN_IN } from './context/DraftOwnerContext';

jest.mock('./pages/AuthenticatedApp', () => {
  const { useDraftOwner } = jest.requireActual('./context/DraftOwnerContext');
  const DraftOwner = () => {
    const owner: string | null = useDraftOwner();
    return <div data-testid="draft-owner">{owner === null ? 'none' : owner}</div>;
  };
  return { __esModule: true, default: DraftOwner };
});
jest.mock('./pages/LoginPage', () => {
  const SignIn = ({ onLogin }: { onLogin: () => void }) => (
    <button type="button" onClick={onLogin}>
      Sign in
    </button>
  );
  return { __esModule: true, default: SignIn };
});

const answer = (status: number, body?: unknown) =>
  Promise.resolve(
    new Response(body === undefined ? '' : JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    })
  );

const fetchMock = jest.fn();

beforeEach(() => {
  fetchMock.mockReset();
  global.fetch = fetchMock;
});

const draftOwner = async () => (await screen.findByTestId('draft-owner')).textContent;

test('drafts belong to the signed-in user, named by user id', async () => {
  fetchMock.mockReturnValue(
    answer(200, {
      authenticated: true,
      username: 'alice',
      user_id: 'user-1',
      consent_required: false,
    })
  );

  render(<App />);

  expect(await draftOwner()).toBe('user-1');
});

test('drafts are shared when the gateway runs without sign-in', async () => {
  fetchMock.mockReturnValue(answer(404));

  render(<App />);

  expect(await draftOwner()).toBe(DRAFTS_WITHOUT_SIGN_IN);
});

test('no drafts are kept when the signed-in user has no id', async () => {
  fetchMock.mockReturnValue(
    answer(200, { authenticated: true, username: 'alice', consent_required: false })
  );

  render(<App />);

  expect(await draftOwner()).toBe('none');
});

test('drafts belong to the user who signs in after the page opened', async () => {
  fetchMock.mockReturnValueOnce(answer(401)).mockReturnValueOnce(
    answer(200, {
      authenticated: true,
      username: 'bob',
      user_id: 'user-2',
      consent_required: false,
    })
  );

  render(<App />);
  fireEvent.click(await screen.findByRole('button', { name: 'Sign in' }));

  expect(await draftOwner()).toBe('user-2');
});
