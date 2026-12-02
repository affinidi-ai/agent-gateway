import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import TrustRegistriesPage from '../TrustRegistriesPage';
import { ApiError, apiClient } from '../../api';

jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}));
jest.mock('../../hooks/useLimitGuard', () => ({
  useLimitGuard: () => ({ guard: (_: string, action: () => void) => action(), balloonNode: null }),
}));
jest.mock('../../api', () => ({
  ApiError: jest.requireActual('../../api').ApiError,
  apiClient: {
    listTrustRegistries: jest.fn(),
    listTrustRegistryRecords: jest.fn(),
    deleteTrustRegistry: jest.fn(),
  },
}));

const api = apiClient as jest.Mocked<typeof apiClient>;

const registry = (over: Record<string, unknown>) =>
  ({
    id: 'tr-1',
    name: 'OSS registry',
    description: 'Open source registry',
    transport: 'admin_did',
    oob_url: '',
    registry_did: 'did:web:registry.example',
    connection_status: 'connected',
    status: 'active',
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-01T10:00:00Z',
    ...over,
  }) as never;

const renderPage = () =>
  render(
    <MemoryRouter>
      <TrustRegistriesPage />
    </MemoryRouter>
  );

describe('TrustRegistriesPage', () => {
  beforeEach(() => jest.resetAllMocks());

  it('shows each connection status with the shared badge', async () => {
    api.listTrustRegistries.mockResolvedValue([
      registry({}),
      registry({ id: 'tr-2', name: 'Waiting', connection_status: 'awaiting_approval' }),
    ]);
    renderPage();

    expect(await screen.findByText('CONNECTED')).toHaveClass('badge', 'text-bg-success');
    expect(screen.getByText('AWAITING APPROVAL')).toHaveClass('badge', 'text-bg-info');
    expect(screen.queryByTestId('trust-registries-ping-button-tr-2')).not.toBeInTheDocument();
  });

  it('says how many records a ping listed', async () => {
    api.listTrustRegistries.mockResolvedValue([registry({})]);
    api.listTrustRegistryRecords.mockResolvedValue({
      count: 100,
      records: [],
      round_trip_ms: 7,
      truncated: true,
    });
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registries-ping-button-tr-1'));

    expect(
      await screen.findByText(
        'Ping to "OSS registry" successful (7ms): 100 records listed; the registry holds more than one listing reads.'
      )
    ).toBeInTheDocument();
    expect(api.listTrustRegistryRecords).toHaveBeenCalledWith('tr-1');
  });

  it('shows a failed ping as an error', async () => {
    api.listTrustRegistries.mockResolvedValue([registry({})]);
    api.listTrustRegistryRecords.mockRejectedValue(
      new ApiError('Failed to list records: timeout (502)', 502, undefined, 'timeout')
    );
    renderPage();

    fireEvent.click(await screen.findByTestId('trust-registries-ping-button-tr-1'));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Failed to list records: timeout (502)'
    );
  });
});
