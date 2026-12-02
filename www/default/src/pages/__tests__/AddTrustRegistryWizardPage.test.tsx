import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import AddTrustRegistryWizardPage from '../AddTrustRegistryWizardPage';
import { ApiError, apiClient } from '../../api';

jest.mock('../../api', () => ({
  ApiError: jest.requireActual('../../api').ApiError,
  apiClient: {
    createTrustRegistry: jest.fn(),
    getTrustRegistry: jest.fn(),
    reconnectTrustRegistry: jest.fn(),
    deleteTrustRegistry: jest.fn(),
  },
}));

const mockNavigate = jest.fn();
jest.mock('react-router-dom', () => ({
  ...jest.requireActual('react-router-dom'),
  useNavigate: () => mockNavigate,
}));

const api = apiClient as jest.Mocked<typeof apiClient>;

const ADMIN_DID = 'did:peer:2.Ez6LSgatewayadmindidforthisregistry';

const failedRegistry = (connection_status = 'failed') =>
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
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-01T10:00:00Z',
  }) as never;

const refusedCreate = () =>
  new ApiError(
    'Trust registry connection failed (502)',
    502,
    undefined,
    JSON.stringify({ error: 'Trust registry connection failed', trust_registry_id: 'tr-1' })
  );

const fill = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

const submitAdminDidRegistry = async () => {
  render(
    <MemoryRouter>
      <AddTrustRegistryWizardPage />
    </MemoryRouter>
  );
  fill('Name *', 'OSS registry');
  fireEvent.change(screen.getByTestId('trust-registry-transport-select'), {
    target: { value: 'admin_did' },
  });
  fill('Registry DID *', 'did:web:registry.example');
  fill('Mediator DID *', 'did:web:mediator.example');
  fireEvent.click(screen.getByTestId('wizard-next'));
  await screen.findByTestId('wizard-step-connect-failed', {}, { timeout: 3000 });
};

describe('AddTrustRegistryWizardPage after a failed create', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    api.createTrustRegistry.mockRejectedValue(refusedCreate());
    api.getTrustRegistry.mockResolvedValue(failedRegistry());
  });

  it('Retry reconnects the stored registry and goes on to Complete without a second create', async () => {
    api.reconnectTrustRegistry.mockResolvedValue(failedRegistry('awaiting_approval'));
    api.getTrustRegistry
      .mockResolvedValueOnce(failedRegistry())
      .mockResolvedValueOnce(failedRegistry('awaiting_approval'));
    await submitAdminDidRegistry();

    fireEvent.click(screen.getByTestId('trust-registry-connect-retry-button'));

    expect(await screen.findByTestId('trust-registry-complete-heading')).toHaveTextContent(
      'Registry added — waiting for its operator'
    );
    expect(api.reconnectTrustRegistry).toHaveBeenCalledWith('tr-1');
    expect(api.createTrustRegistry).toHaveBeenCalledTimes(1);
  });

  it('Back to details deletes the failed registry and keeps what was entered', async () => {
    api.deleteTrustRegistry.mockResolvedValue(undefined);
    await submitAdminDidRegistry();

    fireEvent.click(screen.getByTestId('wizard-back'));

    expect(await screen.findByTestId('wizard-step-details')).toBeInTheDocument();
    expect(api.deleteTrustRegistry).toHaveBeenCalledWith('tr-1');
    expect(screen.getByLabelText('Name *')).toHaveValue('OSS registry');
    expect(screen.getByTestId('trust-registry-transport-select')).toHaveValue('admin_did');
    expect(screen.getByLabelText('Registry DID *')).toHaveValue('did:web:registry.example');
    expect(screen.getByLabelText('Mediator DID *')).toHaveValue('did:web:mediator.example');
  });

  it('Back to details stays on the failure when the delete fails', async () => {
    api.deleteTrustRegistry.mockRejectedValue(
      new ApiError('Failed to delete trust registry (500)', 500, undefined, 'boom')
    );
    await submitAdminDidRegistry();

    fireEvent.click(screen.getByTestId('wizard-back'));

    expect(await screen.findByTestId('trust-registry-connect-delete-error')).toBeInTheDocument();
    expect(screen.queryByTestId('wizard-step-details')).not.toBeInTheDocument();
  });

  it('Open registry goes to the failed registry page', async () => {
    await submitAdminDidRegistry();

    fireEvent.click(screen.getByTestId('trust-registry-connect-open-button'));

    await waitFor(() => expect(mockNavigate).toHaveBeenCalledWith('/trust-registries/tr-1'));
  });
});
