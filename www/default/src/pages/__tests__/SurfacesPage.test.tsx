import React from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import SurfacesPage from '../SurfacesPage';
import { type AgentSurface, apiClient } from '../../api';
import { DraftOwnerProvider } from '../../context/DraftOwnerContext';
import { usePermissions } from '../../context/PermissionsContext';
import { type SurfaceDraft, writeDraft } from '../../utils/surfaceDrafts';

jest.mock('../../api', () => ({
  ...jest.requireActual('../../api'),
  apiClient: { listSurfaces: jest.fn() },
}));

jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: jest.fn(),
}));

jest.mock('../../context/AppContext', () => ({
  useApp: () => ({ getCurrentStats: () => null }),
}));

jest.mock('../../hooks/useLimitGuard', () => ({
  useLimitGuard: () => ({ guard: (_key: string, run: () => void) => run(), balloonNode: null }),
}));

const USER = 'user-1';
const NEW_ID = '0b6f1a52-3c4d-4e5f-8a9b-0c1d2e3f4a5b';

const grant = (...permissions: string[]) =>
  (usePermissions as jest.Mock).mockReturnValue({
    hasPermission: (permission: string) => permissions.includes(permission),
  });

const surface = (
  id: string,
  overrides: { status?: string; access_point_status?: 'ready' | 'not_ready' } = {}
): AgentSurface =>
  ({
    surface_id: id,
    name: `${id} name`,
    status: overrides.status ?? 'active',
    access_point_status: overrides.access_point_status ?? 'ready',
    access_point: { protocol: 'mcp', route: `/mcp/${id}`, listen_address: '0.0.0.0:8080' },
    target: { endpoint: 'https://agent.example.com/mcp' },
    tags: [],
  }) as unknown as AgentSurface;

const draft = (surfaceId: string, overrides: Partial<SurfaceDraft> = {}): SurfaceDraft => ({
  surfaceId,
  name: `${surfaceId} draft`,
  snapshot: '{"payload":{}}',
  savedFingerprint: 'fingerprint',
  changeCount: 3,
  keptAt: '2026-12-11T06:00:00.000Z',
  ...overrides,
});

const neverSaved = (name: string, protocol = 'mcp'): SurfaceDraft =>
  draft(NEW_ID, {
    name,
    snapshot: JSON.stringify({ payload: { access_point: { protocol } }, customName: null }),
    savedFingerprint: null,
    changeCount: 0,
  });

const Location: React.FC = () => {
  const location = useLocation();
  return <div data-testid="location">{`${location.pathname}${location.search}`}</div>;
};

const renderPage = (surfaces: AgentSurface[], owner: string | null = USER) => {
  (apiClient.listSurfaces as jest.Mock).mockResolvedValue(surfaces);
  render(
    <DraftOwnerProvider value={owner}>
      <MemoryRouter initialEntries={['/surfaces']}>
        <Routes>
          <Route path="/surfaces" element={<SurfacesPage />} />
          <Route path="*" element={<Location />} />
        </Routes>
      </MemoryRouter>
    </DraftOwnerProvider>
  );
};

const rowIds = () =>
  screen
    .getAllByRole('row')
    .map(row => row.getAttribute('data-testid'))
    .filter(Boolean);

describe('SurfacesPage status and drafts', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    localStorage.clear();
    sessionStorage.clear();
    grant('surfaces.view', 'surfaces.edit');
  });

  it('shows Ready, Draft or Disabled in the Status column', async () => {
    renderPage([
      surface('ready'),
      surface('closed', { access_point_status: 'not_ready' }),
      surface('off', { status: 'disabled', access_point_status: 'not_ready' }),
    ]);

    expect(await screen.findByTestId('surfaces-state-ready')).toHaveTextContent('Ready');
    expect(screen.getByTestId('surfaces-state-closed')).toHaveTextContent('Draft');
    expect(screen.getByTestId('surfaces-state-off')).toHaveTextContent('Disabled');
    expect(screen.getByTestId('surfaces-state-ready')).toHaveClass('text-bg-success');
    expect(screen.getByTestId('surfaces-state-closed')).toHaveClass('text-bg-warning');
    expect(screen.getByTestId('surfaces-state-off')).toHaveClass('text-bg-secondary');
    expect(screen.getByRole('columnheader', { name: 'Status' })).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'Transit Points' })).toHaveClass('text-nowrap');
    expect(within(screen.getByTestId('surfaces-row-off')).getAllByText('Disabled')).toHaveLength(1);
  });

  it('adds the count of unsaved changes kept for a surface, after its status', async () => {
    writeDraft(USER, draft('ready'));
    writeDraft(USER, draft('off', { changeCount: 1 }));
    renderPage([surface('ready'), surface('off', { status: 'disabled' }), surface('clean')]);

    expect(await screen.findByTestId('surfaces-note-ready')).toHaveTextContent(
      '· 3 unsaved changes'
    );
    expect(screen.getByTestId('surfaces-state-off')).toHaveTextContent('Disabled');
    expect(screen.getByTestId('surfaces-note-off')).toHaveTextContent('· 1 unsaved change');
    expect(screen.queryByTestId('surfaces-note-clean')).not.toBeInTheDocument();
  });

  it('shows no count for a draft with no changes left', async () => {
    writeDraft(USER, draft('ready', { changeCount: 0 }));
    renderPage([surface('ready')]);

    expect(await screen.findByTestId('surfaces-state-ready')).toHaveTextContent('Ready');
    expect(screen.queryByTestId('surfaces-note-ready')).not.toBeInTheDocument();
  });

  it('lists a never-saved surface first, as Draft with no note, and continues it', async () => {
    writeDraft(USER, neverSaved('mcp_surface_3'));
    renderPage([surface('ready')]);

    const row = await screen.findByTestId(`surfaces-draft-row-${NEW_ID}`);
    expect(rowIds()).toEqual([`surfaces-draft-row-${NEW_ID}`, 'surfaces-row-ready']);
    expect(within(row).getByText('mcp_surface_3')).toBeInTheDocument();
    expect(within(row).getByText('MCP')).toBeInTheDocument();
    expect(screen.getByTestId(`surfaces-state-${NEW_ID}`)).toHaveTextContent('Draft');
    expect(screen.queryByTestId(`surfaces-note-${NEW_ID}`)).not.toBeInTheDocument();

    fireEvent.click(row);

    expect(screen.getByTestId('location')).toHaveTextContent(`/surfaces/new?draft=${NEW_ID}`);
  });

  it.each([
    ['a never-saved surface', `surfaces-draft-row-${NEW_ID}`, `/surfaces/new?draft=${NEW_ID}`],
    ['a saved surface', 'surfaces-row-ready', '/surfaces/ready'],
  ])('opens %s with Enter on its focused row', async (_kind, rowId, url) => {
    writeDraft(USER, neverSaved('mcp_surface_3'));
    renderPage([surface('ready')]);

    const row = await screen.findByTestId(rowId);
    expect(row).toHaveAttribute('tabindex', '0');
    fireEvent.keyDown(within(row).getAllByRole('cell')[0], { key: 'Enter' });
    expect(screen.queryByTestId('location')).toBeNull();

    fireEvent.keyDown(row, { key: 'Enter' });

    expect(screen.getByTestId('location')).toHaveTextContent(url);
  });

  it('shows no protocol for a never-saved surface whose draft names none', async () => {
    writeDraft(
      USER,
      draft(NEW_ID, { name: 'unknown', savedFingerprint: null, snapshot: '{"payload":{}}' })
    );
    renderPage([]);

    const row = await screen.findByTestId(`surfaces-draft-row-${NEW_ID}`);
    expect(within(row).queryByText('MCP')).not.toBeInTheDocument();
    expect(within(row).getByText('unknown')).toBeInTheDocument();
  });

  it('shows never-saved surfaces in place of the first-surface empty state', async () => {
    writeDraft(USER, neverSaved('mcp_surface_1'));
    renderPage([]);

    expect(await screen.findByTestId(`surfaces-draft-row-${NEW_ID}`)).toBeInTheDocument();
    expect(screen.queryByText('Create your first Agent Surface')).not.toBeInTheDocument();
  });

  it("shows nothing of another user's drafts", async () => {
    writeDraft('user-2', draft('ready'));
    writeDraft('user-2', neverSaved('theirs'));
    renderPage([surface('ready')]);

    expect(await screen.findByTestId('surfaces-state-ready')).toHaveTextContent('Ready');
    expect(screen.queryByTestId('surfaces-note-ready')).not.toBeInTheDocument();
    expect(screen.queryByTestId(`surfaces-draft-row-${NEW_ID}`)).not.toBeInTheDocument();
  });

  it('shows no drafts while the signed-in user is not known', async () => {
    writeDraft(USER, draft('ready'));
    writeDraft(USER, neverSaved('mine'));
    renderPage([surface('ready')], null);

    expect(await screen.findByTestId('surfaces-state-ready')).toHaveTextContent('Ready');
    expect(screen.queryByTestId('surfaces-note-ready')).not.toBeInTheDocument();
    expect(screen.queryByTestId(`surfaces-draft-row-${NEW_ID}`)).not.toBeInTheDocument();
  });

  it('hides never-saved surfaces from a user who cannot edit surfaces', async () => {
    grant('surfaces.view');
    writeDraft(USER, neverSaved('mine'));
    renderPage([]);

    expect(await screen.findByText('Create your first Agent Surface')).toBeInTheDocument();
    expect(screen.queryByTestId(`surfaces-draft-row-${NEW_ID}`)).not.toBeInTheDocument();
  });

  it('filters never-saved surfaces by name and hides them under recent activity', async () => {
    writeDraft(USER, neverSaved('billing_draft'));
    renderPage([surface('ready')]);
    await screen.findByTestId(`surfaces-draft-row-${NEW_ID}`);

    fireEvent.change(screen.getByTestId('surfaces-search-input'), {
      target: { value: 'BILLING' },
    });
    expect(screen.getByTestId(`surfaces-draft-row-${NEW_ID}`)).toBeInTheDocument();

    fireEvent.change(screen.getByTestId('surfaces-search-input'), {
      target: { value: 'nothing-like-it' },
    });
    expect(screen.queryByTestId(`surfaces-draft-row-${NEW_ID}`)).not.toBeInTheDocument();

    fireEvent.change(screen.getByTestId('surfaces-search-input'), { target: { value: '' } });
    fireEvent.click(screen.getByTestId('surfaces-recent-toggle'));
    expect(screen.queryByTestId(`surfaces-draft-row-${NEW_ID}`)).not.toBeInTheDocument();
  });
});
