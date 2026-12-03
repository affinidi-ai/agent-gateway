import React from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import EditTrustRegistryPage from '../EditTrustRegistryPage';
import { ApiError, apiClient } from '../../api';

jest.mock('../../api', () => ({
  ApiError: jest.requireActual('../../api').ApiError,
  apiClient: {
    getTrustRegistry: jest.fn(),
    checkTrustRegistryAccess: jest.fn(),
    listTrustRegistryRecords: jest.fn(),
    reconnectTrustRegistry: jest.fn(),
  },
}));

jest.mock('../../hooks/useSafeNavigate', () => ({
  useSafeNavigate: () => ({ navigate: jest.fn() }),
}));

const api = apiClient as jest.Mocked<typeof apiClient>;

const ADMIN_DID = 'did:peer:2.Ez6LSgatewayadmindidforthisregistry';

const adminDidRegistry = (connection_status: string) =>
  ({
    id: 'tr-1',
    name: 'OSS registry',
    description: '',
    transport: 'admin_did',
    oob_url: '',
    our_did: ADMIN_DID,
    registry_did: 'did:web:registry.example',
    mediator_did: 'did:web:mediator.example',
    connection_status,
    status: 'active',
    created_at: '2026-11-18T10:00:00Z',
    updated_at: '2026-11-18T10:00:00Z',
  }) as never;

const registry = (name: string, description: string) =>
  ({
    id: 'tr-1',
    name,
    description,
    transport: 'connection_point',
    oob_url: 'https://registry.example/oob',
    connection_status: 'connected',
    status: 'active',
    created_at: '2026-11-18T10:00:00Z',
    updated_at: '2026-11-18T10:00:00Z',
  }) as never;

const renderPage = ({ strict = false } = {}) => {
  const page = (
    <MemoryRouter initialEntries={['/trust-registries/tr-1']}>
      <Routes>
        <Route path="/trust-registries/:id" element={<EditTrustRegistryPage />} />
      </Routes>
    </MemoryRouter>
  );
  return render(strict ? <React.StrictMode>{page}</React.StrictMode> : page);
};

const refreshDashboard = () =>
  act(() => {
    window.dispatchEvent(new CustomEvent('ws-message', { detail: { type: 'refresh_dashboard' } }));
  });

const result = () => screen.getByTestId('trust-registry-editor-action-result');

describe('EditTrustRegistryPage', () => {
  beforeEach(() => {
    jest.resetAllMocks();
  });

  it('shows an admin DID registry its operator setup, with the admin DID once and no OOB URL', async () => {
    api.getTrustRegistry.mockResolvedValueOnce(adminDidRegistry('awaiting_approval'));
    renderPage();

    expect(await screen.findByTestId('trust-registry-admin-did')).toHaveTextContent(ADMIN_DID);
    expect(screen.getAllByText(ADMIN_DID)).toHaveLength(1);
    expect(api.getTrustRegistry).toHaveBeenCalledWith('tr-1');
    expect(screen.getByTestId('trust-registry-editor-transport')).toHaveTextContent('Admin DID');
    expect(screen.queryByText('OOB URL')).not.toBeInTheDocument();
    expect(screen.getByText('did:web:mediator.example')).toBeInTheDocument();
    expect(screen.getByTestId('trust-registry-editor-status')).toHaveTextContent(
      'AWAITING APPROVAL'
    );
    expect(
      screen.getByText(/Connected means the registry lists this gateway's admin DID/)
    ).toBeInTheDocument();
  });

  it('puts Check access right after the setup panel', async () => {
    api.getTrustRegistry.mockResolvedValueOnce(adminDidRegistry('awaiting_approval'));
    renderPage();

    const button = await screen.findByTestId('trust-registry-editor-check-access-button');
    const actions = screen.getByTestId('trust-registry-editor-actions');
    const setup = screen.getByTestId('trust-registry-admin-did-setup');
    const follows = (a: HTMLElement, b: HTMLElement) =>
      Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    expect(follows(setup, actions)).toBe(true);
    expect(follows(actions, screen.getByLabelText('Name *'))).toBe(true);
    expect(follows(screen.getByTestId('trust-registry-editor-status'), setup)).toBe(true);
    expect(actions).toContainElement(button);
    expect(actions).toContainElement(result());
  });

  it('connects an admin DID registry once Check access finds the DID listed', async () => {
    api.getTrustRegistry.mockResolvedValue(adminDidRegistry('awaiting_approval'));
    api.checkTrustRegistryAccess.mockResolvedValueOnce(adminDidRegistry('connected'));
    renderPage({ strict: true });

    fireEvent.click(await screen.findByTestId('trust-registry-editor-check-access-button'));

    await waitFor(() =>
      expect(screen.getByTestId('trust-registry-editor-status')).toHaveTextContent('CONNECTED')
    );
    expect(api.checkTrustRegistryAccess).toHaveBeenCalledWith('tr-1');
    expect(result()).toHaveAttribute('role', 'status');
    expect(within(result()).getByText(/The registry lists this gateway's admin DID/)).toHaveClass(
      'alert-success'
    );
    expect(screen.queryByTestId('trust-registry-admin-did-setup')).not.toBeInTheDocument();
    expect(screen.getByTestId('trust-registry-editor-our-did')).toHaveTextContent(ADMIN_DID);
    expect(screen.getByText('Gateway admin DID')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('says beside the button, as a warning and not an error, that the DID is not listed yet', async () => {
    api.getTrustRegistry.mockResolvedValueOnce(adminDidRegistry('awaiting_approval'));
    api.checkTrustRegistryAccess.mockResolvedValueOnce(adminDidRegistry('awaiting_approval'));
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registry-editor-check-access-button'));

    const message = await within(result()).findByText(
      /The registry doesn't list this gateway's admin DID yet/
    );
    expect(message).toHaveClass('alert-warning');
    expect(message).not.toHaveClass('alert-danger');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByTestId('trust-registry-admin-did-setup')).toBeInTheDocument();
  });

  it('shows a failed check beside the button as an error', async () => {
    api.getTrustRegistry.mockResolvedValueOnce(adminDidRegistry('failed'));
    api.checkTrustRegistryAccess.mockRejectedValueOnce(
      new ApiError(
        'Trust registry has no identity yet; reconnect it first (409)',
        409,
        undefined,
        'Trust registry has no identity yet; reconnect it first'
      )
    );
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registry-editor-check-access-button'));

    const message = await within(result()).findByText(/reconnect it first \(409\)/);
    expect(message).toHaveClass('alert-danger');
    expect(screen.getByTestId('trust-registry-editor-status')).toHaveTextContent('FAILED');
  });

  it('reconnects a failed registry and shows its new status', async () => {
    api.getTrustRegistry.mockResolvedValueOnce(adminDidRegistry('failed'));
    api.reconnectTrustRegistry.mockResolvedValueOnce(adminDidRegistry('awaiting_approval'));
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registry-editor-reconnect-button'));

    await waitFor(() =>
      expect(screen.getByTestId('trust-registry-editor-status')).toHaveTextContent(
        'AWAITING APPROVAL'
      )
    );
    expect(api.reconnectTrustRegistry).toHaveBeenCalledWith('tr-1');
    expect(within(result()).getByText(/Reconnected with the same admin DID/)).toHaveClass(
      'alert-success'
    );
  });

  it('shows how many records List records found, and when there are more', async () => {
    api.getTrustRegistry.mockResolvedValueOnce(registry('Registry', ''));
    api.listTrustRegistryRecords
      .mockResolvedValueOnce({ count: 3, records: [], round_trip_ms: 9, truncated: false })
      .mockResolvedValueOnce({ count: 100, records: [], round_trip_ms: 11, truncated: true });
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registry-editor-ping-button'));
    expect(
      await within(result()).findByText('Ping to "Registry" successful (9ms): 3 records listed.')
    ).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('trust-registry-editor-ping-button'));
    expect(
      await within(result()).findByText(/100 records listed; the registry holds more/)
    ).toBeInTheDocument();
  });

  it('offers no Check access for a connection point registry', async () => {
    api.getTrustRegistry.mockResolvedValueOnce(registry('Registry', 'Stored description'));
    renderPage();

    await screen.findByLabelText('Name *');

    expect(
      screen.queryByTestId('trust-registry-editor-check-access-button')
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId('trust-registry-admin-did-setup')).not.toBeInTheDocument();
    expect(screen.getByTestId('trust-registry-editor-transport')).toHaveTextContent(
      'Connection point invitation (OOB URL)'
    );
  });

  it('keeps an edited field and updates an untouched one when the dashboard refreshes', async () => {
    api.getTrustRegistry
      .mockResolvedValueOnce(registry('Registry', 'Stored description'))
      .mockResolvedValueOnce(registry('Registry renamed', 'Newer description'));
    renderPage();
    const name = await screen.findByLabelText('Name *');

    fireEvent.change(name, { target: { value: 'My unsaved name' } });
    refreshDashboard();

    await waitFor(() => expect(api.getTrustRegistry).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.getByLabelText('Description')).toHaveValue('Newer description')
    );
    expect(screen.getByLabelText('Name *')).toHaveValue('My unsaved name');
    expect(screen.getByLabelText('Name *')).toBe(name);
  });

  it('takes the refreshed values while nothing was edited', async () => {
    api.getTrustRegistry
      .mockResolvedValueOnce(registry('Registry', 'Stored description'))
      .mockResolvedValueOnce(registry('Registry renamed', 'Newer description'));
    renderPage();
    await screen.findByLabelText('Name *');

    refreshDashboard();

    await waitFor(() => expect(screen.getByLabelText('Name *')).toHaveValue('Registry renamed'));
    expect(screen.getByLabelText('Description')).toHaveValue('Newer description');
  });
});
