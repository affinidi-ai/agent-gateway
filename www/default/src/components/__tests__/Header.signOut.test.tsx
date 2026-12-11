import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import Header from '../Header';
import { DraftOwnerProvider } from '../../context/DraftOwnerContext';
import { PageTitleProvider } from '../../context/PageTitleContext';
import { apiClient } from '../../api';
import { listDrafts, writeDraft } from '../../utils/surfaceDrafts';

jest.mock('../../context/AppContext', () => ({
  useApp: () => ({
    state: { theme: 'light', sidebarCollapsed: false },
    actions: { toggleSidebar: jest.fn(), toggleTheme: jest.fn() },
    getCurrentStats: () => ({}),
  }),
}));

const renderHeader = (onLogout: () => void) =>
  render(
    <DraftOwnerProvider value="user-1">
      <PageTitleProvider>
        <MemoryRouter>
          <Header onLogout={onLogout} />
        </MemoryRouter>
      </PageTitleProvider>
    </DraftOwnerProvider>
  );

beforeEach(() => {
  localStorage.clear();
  jest.spyOn(apiClient, 'get').mockResolvedValue({ data: { username: 'romanb' } } as never);
  writeDraft('user-1', {
    surfaceId: 'billing',
    name: 'Billing',
    snapshot: '{"payload":{}}',
    savedFingerprint: 'abc',
    changeCount: 1,
    keptAt: '2026-12-11T08:00:00.000Z',
  });
});

describe('Header Sign Out with drafts', () => {
  it('returns the focus to the user menu button when the warning is cancelled', async () => {
    const onLogout = jest.fn();
    renderHeader(onLogout);

    fireEvent.click(screen.getByTestId('topbar-user-menu-button'));
    fireEvent.click(screen.getByTestId('topbar-sign-out-button'));
    const cancel = await screen.findByTestId('sign-out-drafts-confirm-cancel');
    expect(cancel).toHaveFocus();

    fireEvent.click(cancel);

    expect(screen.getByTestId('topbar-user-menu-button')).toHaveFocus();
    expect(onLogout).not.toHaveBeenCalled();
    expect(listDrafts('user-1')).toHaveLength(1);
  });
});
