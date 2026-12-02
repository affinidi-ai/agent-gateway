import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import EditTrustRegistryPage from '../EditTrustRegistryPage';
import { apiClient } from '../../api';

jest.mock('../../api', () => ({
  apiClient: {
    get: jest.fn(),
    checkTrustRegistryAccess: jest.fn(),
  },
}));

jest.mock('../../hooks/useSafeNavigate', () => ({
  useSafeNavigate: () => ({ navigate: jest.fn() }),
}));

const mockGet = apiClient.get as jest.Mock;
const mockCheckAccess = apiClient.checkTrustRegistryAccess as jest.Mock;

const adminDidRegistry = (connection_status: string) => ({
  id: 'tr-1',
  name: 'OSS registry',
  description: '',
  transport: 'admin_did',
  oob_url: '',
  our_did: 'did:peer:2.gateway',
  registry_did: 'did:web:registry.example',
  mediator_did: 'did:web:mediator.example',
  connection_status,
  status: 'active',
  created_at: '2026-11-18T10:00:00Z',
  updated_at: '2026-11-18T10:00:00Z',
});

const registry = (name: string, description: string) => ({
  data: {
    id: 'tr-1',
    name,
    description,
    oob_url: 'https://registry.example/oob',
    connection_status: 'connected',
    status: 'active',
    created_at: '2026-11-18T10:00:00Z',
    updated_at: '2026-11-18T10:00:00Z',
  },
});

const renderPage = () =>
  render(
    <MemoryRouter initialEntries={['/trust-registries/tr-1']}>
      <Routes>
        <Route path="/trust-registries/:id" element={<EditTrustRegistryPage />} />
      </Routes>
    </MemoryRouter>
  );

const refreshDashboard = () =>
  act(() => {
    window.dispatchEvent(new CustomEvent('ws-message', { detail: { type: 'refresh_dashboard' } }));
  });

describe('EditTrustRegistryPage', () => {
  beforeEach(() => {
    mockGet.mockReset();
    mockCheckAccess.mockReset();
  });

  it('shows an admin DID registry its operator setup and no OOB URL', async () => {
    mockGet.mockResolvedValueOnce({ data: adminDidRegistry('awaiting_approval') });
    renderPage();

    expect(await screen.findByTestId('trust-registry-admin-dids-line')).toHaveTextContent(
      'ADMIN_DIDS=did:peer:2.gateway'
    );
    expect(screen.getByTestId('trust-registry-editor-transport')).toHaveTextContent('Admin DID');
    expect(screen.queryByText('OOB URL')).not.toBeInTheDocument();
    expect(screen.getByText('did:web:mediator.example')).toBeInTheDocument();
    expect(screen.getAllByText('AWAITING APPROVAL').length).toBeGreaterThan(0);
  });

  it('connects an admin DID registry once Check access finds the DID listed', async () => {
    mockGet.mockResolvedValueOnce({ data: adminDidRegistry('awaiting_approval') });
    mockCheckAccess.mockResolvedValueOnce(adminDidRegistry('connected'));
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registry-editor-check-access-button'));

    await waitFor(() => expect(screen.getAllByText('CONNECTED').length).toBeGreaterThan(0));
    expect(mockCheckAccess).toHaveBeenCalledWith('tr-1');
    expect(screen.getByRole('alert')).toHaveTextContent(
      "The registry lists this gateway's DID as an admin DID."
    );
    expect(screen.queryByTestId('trust-registry-admin-did-setup')).not.toBeInTheDocument();
  });

  it('says the DID is not listed yet while the registry refuses it', async () => {
    mockGet.mockResolvedValueOnce({ data: adminDidRegistry('awaiting_approval') });
    mockCheckAccess.mockResolvedValueOnce(adminDidRegistry('awaiting_approval'));
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registry-editor-check-access-button'));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      "The registry does not list this gateway's DID yet."
    );
    expect(screen.getByTestId('trust-registry-admin-did-setup')).toBeInTheDocument();
  });

  it('offers no Check access for a connection point registry', async () => {
    mockGet.mockResolvedValueOnce(registry('Registry', 'Stored description'));
    renderPage();

    await screen.findByLabelText('Name *');

    expect(
      screen.queryByTestId('trust-registry-editor-check-access-button')
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId('trust-registry-admin-did-setup')).not.toBeInTheDocument();
  });

  it('keeps an edited field and updates an untouched one when the dashboard refreshes', async () => {
    mockGet
      .mockResolvedValueOnce(registry('Registry', 'Stored description'))
      .mockResolvedValueOnce(registry('Registry renamed', 'Newer description'));
    renderPage();
    const name = await screen.findByLabelText('Name *');

    fireEvent.change(name, { target: { value: 'My unsaved name' } });
    refreshDashboard();

    await waitFor(() => expect(mockGet).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.getByLabelText('Description')).toHaveValue('Newer description')
    );
    expect(screen.getByLabelText('Name *')).toHaveValue('My unsaved name');
    expect(screen.getByLabelText('Name *')).toBe(name);
  });

  it('takes the refreshed values while nothing was edited', async () => {
    mockGet
      .mockResolvedValueOnce(registry('Registry', 'Stored description'))
      .mockResolvedValueOnce(registry('Registry renamed', 'Newer description'));
    renderPage();
    await screen.findByLabelText('Name *');

    refreshDashboard();

    await waitFor(() => expect(screen.getByLabelText('Name *')).toHaveValue('Registry renamed'));
    expect(screen.getByLabelText('Description')).toHaveValue('Newer description');
  });
});
