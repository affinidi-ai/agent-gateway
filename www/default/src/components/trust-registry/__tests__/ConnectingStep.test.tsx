import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import ConnectingStep from '../ConnectingStep';
import { ApiError, apiClient } from '../../../api';
import { emptyTrustRegistryDetails, TrustRegistryDetails } from '../registryDetails';

jest.mock('../../../api', () => ({
  ApiError: jest.requireActual('../../../api').ApiError,
  apiClient: {
    createTrustRegistry: jest.fn(),
    getTrustRegistry: jest.fn(),
    reconnectTrustRegistry: jest.fn(),
    deleteTrustRegistry: jest.fn(),
  },
}));

const api = apiClient as jest.Mocked<typeof apiClient>;

const ADMIN_DID = 'did:peer:2.Ez6LSgatewayadmindidforthisregistry';

const connectionPoint: TrustRegistryDetails = {
  ...emptyTrustRegistryDetails,
  name: 'Local TR Web',
  description: 'main-based did:web validation',
  oobUrl: 'http://localhost:7037/oob?_oobid=test',
  didMethod: 'web',
};

const adminDidDetails: TrustRegistryDetails = {
  ...emptyTrustRegistryDetails,
  name: 'OSS registry',
  transport: 'admin_did',
  oobUrl: 'https://left-over.example/oob',
  registryDid: 'did:web:registry.example',
  mediatorDid: 'did:web:mediator.example',
  didMethod: 'peer',
};

const registry = (over: Record<string, unknown> = {}) =>
  ({
    id: 'tr-1',
    name: 'OSS registry',
    description: '',
    transport: 'admin_did',
    oob_url: '',
    our_did: ADMIN_DID,
    registry_did: 'did:web:registry.example',
    mediator_did: 'did:web:mediator.example',
    connection_status: 'failed',
    status: 'active',
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-01T10:00:00Z',
    ...over,
  }) as never;

const refusedCreate = (body: unknown) =>
  new ApiError(
    'Trust registry connection failed (502)',
    502,
    undefined,
    body === undefined ? null : JSON.stringify(body)
  );

const renderStep = (details: TrustRegistryDetails, strict = false) => {
  const handlers = {
    onComplete: jest.fn(),
    onBackToDetails: jest.fn(),
    onOpenRegistry: jest.fn(),
  };
  const step = <ConnectingStep details={details} {...handlers} />;
  render(strict ? <React.StrictMode>{step}</React.StrictMode> : step);
  return handlers;
};

const runConnection = async () => {
  await act(async () => {
    jest.advanceTimersByTime(400);
  });
};

describe('ConnectingStep', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    jest.useFakeTimers();
  });

  afterEach(() => {
    jest.runOnlyPendingTimers();
    jest.useRealTimers();
  });

  it('completes the connection flow under React StrictMode with one create', async () => {
    const created = registry({ transport: 'connection_point', connection_status: 'connecting' });
    api.createTrustRegistry.mockResolvedValue(created);
    const { onComplete } = renderStep(connectionPoint, true);

    await runConnection();
    await waitFor(() => expect(api.createTrustRegistry).toHaveBeenCalledTimes(1));
    expect(api.createTrustRegistry).toHaveBeenCalledWith({
      name: 'Local TR Web',
      description: 'main-based did:web validation',
      transport: 'connection_point',
      oob_url: 'http://localhost:7037/oob?_oobid=test',
      did_method: 'web',
    });

    await act(async () => {
      jest.advanceTimersByTime(900);
    });
    await waitFor(() => expect(onComplete).toHaveBeenCalledWith(created));
    expect(api.createTrustRegistry).toHaveBeenCalledTimes(1);
  });

  it('sends the registry and mediator DIDs, and no OOB URL, for an admin DID', async () => {
    const created = registry({ connection_status: 'awaiting_approval' });
    api.createTrustRegistry.mockResolvedValue(created);
    const { onComplete } = renderStep(adminDidDetails);

    await runConnection();
    await waitFor(() => expect(api.createTrustRegistry).toHaveBeenCalledTimes(1));
    expect(api.createTrustRegistry).toHaveBeenCalledWith({
      name: 'OSS registry',
      description: '',
      transport: 'admin_did',
      registry_did: 'did:web:registry.example',
      mediator_did: 'did:web:mediator.example',
      did_method: 'peer',
    });
    await act(async () => {
      jest.advanceTimersByTime(900);
    });
    await waitFor(() => expect(onComplete).toHaveBeenCalledWith(created));
  });

  it('shows the failure, and Retry reconnects the stored registry instead of creating another', async () => {
    api.createTrustRegistry.mockRejectedValue(
      refusedCreate({ error: 'Trust registry connection failed', trust_registry_id: 'tr-1' })
    );
    const reconnected = registry({ connection_status: 'awaiting_approval' });
    api.getTrustRegistry.mockResolvedValueOnce(registry()).mockResolvedValueOnce(reconnected);
    api.reconnectTrustRegistry.mockResolvedValue(reconnected);
    const { onComplete } = renderStep(adminDidDetails);

    await runConnection();
    expect(await screen.findByTestId('wizard-step-connect-failed')).toBeInTheDocument();
    expect(screen.getByTestId('trust-registry-connect-error')).toHaveTextContent(
      'Trust registry connection failed (502)'
    );

    fireEvent.click(screen.getByTestId('trust-registry-connect-retry-button'));

    await waitFor(() => expect(onComplete).toHaveBeenCalledWith(reconnected));
    expect(api.reconnectTrustRegistry).toHaveBeenCalledWith('tr-1');
    expect(api.getTrustRegistry).toHaveBeenLastCalledWith('tr-1');
    expect(api.createTrustRegistry).toHaveBeenCalledTimes(1);
  });

  it('stays on the failure view when Retry fails too', async () => {
    api.createTrustRegistry.mockRejectedValue(refusedCreate({ trust_registry_id: 'tr-1' }));
    api.getTrustRegistry.mockResolvedValue(registry());
    api.reconnectTrustRegistry.mockRejectedValue(
      new ApiError('Reconnection failed (502)', 502, undefined, 'Reconnection failed')
    );
    const { onComplete } = renderStep(adminDidDetails);

    await runConnection();
    fireEvent.click(await screen.findByTestId('trust-registry-connect-retry-button'));

    await waitFor(() =>
      expect(screen.getByTestId('trust-registry-connect-error')).toHaveTextContent(
        'Reconnection failed (502)'
      )
    );
    expect(screen.getByTestId('trust-registry-connect-retry-button')).toBeEnabled();
    expect(onComplete).not.toHaveBeenCalled();
    expect(api.createTrustRegistry).toHaveBeenCalledTimes(1);
  });

  it('shows the setup panel and says the mediator refused the admin DID it kept', async () => {
    api.createTrustRegistry.mockRejectedValue(refusedCreate({ trust_registry_id: 'tr-1' }));
    api.getTrustRegistry.mockResolvedValue(registry());
    renderStep(adminDidDetails);

    await runConnection();

    expect(await screen.findByTestId('trust-registry-connect-mediator-refused')).toHaveTextContent(
      "The registry's mediator refused this gateway's admin DID"
    );
    expect(screen.getByTestId('trust-registry-admin-did')).toHaveTextContent(ADMIN_DID);
    expect(screen.getAllByText(ADMIN_DID)).toHaveLength(1);
  });

  it('shows no setup panel for a failed connection point registry', async () => {
    api.createTrustRegistry.mockRejectedValue(refusedCreate({ trust_registry_id: 'tr-1' }));
    api.getTrustRegistry.mockResolvedValue(
      registry({ transport: 'connection_point', our_did: 'did:peer:2.cp' })
    );
    renderStep(connectionPoint);

    await runConnection();

    expect(await screen.findByTestId('trust-registry-connect-retry-button')).toBeInTheDocument();
    expect(screen.queryByTestId('trust-registry-admin-did-setup')).not.toBeInTheDocument();
    expect(screen.queryByTestId('trust-registry-connect-mediator-refused')).not.toBeInTheDocument();
  });

  it('opens the failed registry', async () => {
    api.createTrustRegistry.mockRejectedValue(refusedCreate({ trust_registry_id: 'tr-1' }));
    api.getTrustRegistry.mockResolvedValue(registry());
    const { onOpenRegistry } = renderStep(adminDidDetails);

    await runConnection();
    fireEvent.click(await screen.findByTestId('trust-registry-connect-open-button'));

    expect(onOpenRegistry).toHaveBeenCalledWith('tr-1');
  });

  it('deletes the failed registry before going back to the details', async () => {
    api.createTrustRegistry.mockRejectedValue(refusedCreate({ trust_registry_id: 'tr-1' }));
    api.getTrustRegistry.mockResolvedValue(registry());
    api.deleteTrustRegistry.mockResolvedValue(undefined);
    const { onBackToDetails } = renderStep(adminDidDetails);

    await runConnection();
    fireEvent.click(await screen.findByTestId('wizard-back'));

    await waitFor(() => expect(onBackToDetails).toHaveBeenCalledTimes(1));
    expect(api.deleteTrustRegistry).toHaveBeenCalledWith('tr-1');
  });

  it('stays when the failed registry cannot be deleted', async () => {
    api.createTrustRegistry.mockRejectedValue(refusedCreate({ trust_registry_id: 'tr-1' }));
    api.getTrustRegistry.mockResolvedValue(registry());
    api.deleteTrustRegistry.mockRejectedValue(
      new ApiError('Failed to delete trust registry (500)', 500, undefined, 'boom')
    );
    const { onBackToDetails } = renderStep(adminDidDetails);

    await runConnection();
    fireEvent.click(await screen.findByTestId('wizard-back'));

    expect(await screen.findByTestId('trust-registry-connect-delete-error')).toHaveTextContent(
      'The failed registry could not be deleted'
    );
    expect(onBackToDetails).not.toHaveBeenCalled();
    expect(screen.getByTestId('trust-registry-connect-retry-button')).toBeEnabled();
  });

  it('goes back when the failed registry is already gone', async () => {
    api.createTrustRegistry.mockRejectedValue(refusedCreate({ trust_registry_id: 'tr-1' }));
    api.getTrustRegistry.mockResolvedValue(registry());
    api.deleteTrustRegistry.mockRejectedValue(
      new ApiError('Trust registry not found (404)', 404, undefined, 'Trust registry not found')
    );
    const { onBackToDetails } = renderStep(adminDidDetails);

    await runConnection();
    fireEvent.click(await screen.findByTestId('wizard-back'));

    await waitFor(() => expect(onBackToDetails).toHaveBeenCalledTimes(1));
  });

  it('offers only Back when the create stored nothing', async () => {
    api.createTrustRegistry.mockRejectedValue(
      new ApiError('OOB URL is invalid (400)', 400, undefined, 'OOB URL is invalid')
    );
    const { onBackToDetails } = renderStep(connectionPoint);

    await runConnection();
    expect(await screen.findByTestId('trust-registry-connect-error')).toHaveTextContent(
      'OOB URL is invalid (400)'
    );
    expect(screen.queryByTestId('trust-registry-connect-retry-button')).not.toBeInTheDocument();
    expect(screen.queryByTestId('trust-registry-connect-open-button')).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('wizard-back'));

    await waitFor(() => expect(onBackToDetails).toHaveBeenCalledTimes(1));
    expect(api.deleteTrustRegistry).not.toHaveBeenCalled();
    expect(api.getTrustRegistry).not.toHaveBeenCalled();
  });
});
