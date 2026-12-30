import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { DraftOwnerProvider } from '../../context/DraftOwnerContext';
import { listDrafts, type SurfaceDraft, writeDraft } from '../../utils/surfaceDrafts';
import { useSignOutWithDrafts } from '../useSignOutWithDrafts';

const USER = 'user-1';
const OTHER = 'user-2';

const draft = (surfaceId: string, savedFingerprint: string | null): SurfaceDraft => ({
  surfaceId,
  name: surfaceId,
  snapshot: '{"payload":{}}',
  savedFingerprint,
  changeCount: 2,
  keptAt: '2026-12-11T06:00:00.000Z',
});

const Harness: React.FC<{ signOut: () => void }> = ({ signOut }) => {
  const { requestSignOut, confirm } = useSignOutWithDrafts(signOut, 'Sign Out');
  return (
    <>
      <button type="button" onClick={e => requestSignOut(e.currentTarget)}>
        Sign Out
      </button>
      {confirm}
    </>
  );
};

const renderHarness = (owner: string | null, signOut: () => void) => {
  render(
    <DraftOwnerProvider value={owner}>
      <Harness signOut={signOut} />
    </DraftOwnerProvider>
  );
};

const clickSignOut = () => fireEvent.click(screen.getByRole('button', { name: 'Sign Out' }));

describe('useSignOutWithDrafts', () => {
  beforeEach(() => localStorage.clear());

  it('signs out at once when the user keeps no drafts', () => {
    const signOut = jest.fn();
    renderHarness(USER, signOut);

    clickSignOut();

    expect(signOut).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('sign-out-drafts-confirm')).not.toBeInTheDocument();
  });

  it('warns with the count, then deletes the drafts and signs out', async () => {
    writeDraft(USER, draft('saved-surface', 'fingerprint'));
    writeDraft(USER, draft('never-saved', null));
    const signOut = jest.fn();
    renderHarness(USER, signOut);

    clickSignOut();

    const warning = await screen.findByTestId('sign-out-drafts-confirm');
    expect(warning).toHaveTextContent('2 unsaved drafts will be deleted');
    expect(signOut).not.toHaveBeenCalled();
    expect(listDrafts(USER)).toHaveLength(2);

    fireEvent.click(screen.getByTestId('sign-out-drafts-confirm-confirm'));

    expect(signOut).toHaveBeenCalledTimes(1);
    expect(listDrafts(USER)).toEqual([]);
    expect(screen.queryByTestId('sign-out-drafts-confirm')).not.toBeInTheDocument();
  });

  it('names one draft in the singular', async () => {
    writeDraft(USER, draft('saved-surface', 'fingerprint'));
    renderHarness(USER, jest.fn());

    clickSignOut();

    expect(await screen.findByTestId('sign-out-drafts-confirm')).toHaveTextContent(
      '1 unsaved draft will be deleted'
    );
  });

  it('keeps the drafts and stays signed in on Cancel', async () => {
    writeDraft(USER, draft('saved-surface', 'fingerprint'));
    const signOut = jest.fn();
    renderHarness(USER, signOut);

    clickSignOut();
    fireEvent.click(await screen.findByTestId('sign-out-drafts-confirm-cancel'));

    expect(signOut).not.toHaveBeenCalled();
    expect(listDrafts(USER)).toHaveLength(1);
    expect(screen.queryByTestId('sign-out-drafts-confirm')).not.toBeInTheDocument();
  });

  it("counts and deletes only the signed-in user's drafts", async () => {
    writeDraft(USER, draft('mine', 'fingerprint'));
    writeDraft(OTHER, draft('theirs', 'fingerprint'));
    writeDraft(OTHER, draft('theirs-too', null));
    const signOut = jest.fn();
    renderHarness(USER, signOut);

    clickSignOut();
    expect(await screen.findByTestId('sign-out-drafts-confirm')).toHaveTextContent(
      '1 unsaved draft will be deleted'
    );
    fireEvent.click(screen.getByTestId('sign-out-drafts-confirm-confirm'));

    expect(signOut).toHaveBeenCalledTimes(1);
    expect(listDrafts(USER)).toEqual([]);
    expect(listDrafts(OTHER)).toHaveLength(2);
  });

  it('signs out at once when the signed-in user is not known', () => {
    writeDraft(USER, draft('mine', 'fingerprint'));
    const signOut = jest.fn();
    renderHarness(null, signOut);

    clickSignOut();

    expect(signOut).toHaveBeenCalledTimes(1);
    expect(listDrafts(USER)).toHaveLength(1);
  });
});
