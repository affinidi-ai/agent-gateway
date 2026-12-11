import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import AddPaymentGatewayWizardPage from '../../AddPaymentGatewayWizardPage';
import { APPROVAL_POLL_MS } from '../AwaitApprovalStep';
import { VERIFY_RETRY_MS } from '../VerifyPaymentGatewayStep';
import { ApiError, apiClient } from '../../../api';
import { useOptionalPermissions } from '../../../context/PermissionsContext';

jest.mock('../../../context/PermissionsContext', () => ({
  useOptionalPermissions: jest.fn(),
}));

jest.mock('../../../api', () => {
  const actual = jest.requireActual('../../../api');
  return {
    ApiError: actual.ApiError,
    apiClient: { get: jest.fn(), getPaymentGatewayInfo: jest.fn() },
  };
});

jest.mock('../../../context/AppContext', () => ({
  useApp: () => ({ state: { settings: { feature_flags: {} } } }),
}));

jest.mock(
  '../../../components/gateway-add-via-oob/ConnectStep',
  () =>
    ({
      endpoint,
      name,
      oobLink,
      acceptorMediatorId,
      didMethod,
      onConnected,
    }: {
      endpoint: string;
      name: string;
      oobLink: string;
      acceptorMediatorId?: string;
      didMethod?: string;
      onConnected: (gateway: { id: string }) => void;
    }) => (
      <div data-testid="stub-connect">
        {endpoint} {name} {oobLink}
        <span data-testid="stub-connect-mediator">{acceptorMediatorId ?? ''}</span>
        <span data-testid="stub-connect-did-method">{didMethod ?? ''}</span>
        <button onClick={() => onConnected({ id: 'gw-new' })}>connected</button>
      </div>
    )
);

const mockGet = apiClient.get as jest.Mock;
const mockedPermissions = useOptionalPermissions as jest.Mock;
const mockInfo = apiClient.getPaymentGatewayInfo as jest.Mock;

const INFO = {
  info_version: '1',
  role: 'payment',
  protocols: ['x402'],
  payment_methods: [{ protocol: 'x402', kind: 'onChain', network: 'base' }],
  payable_count: 1,
  units: ['USDC'],
};

const record = (status: string) => ({
  id: 'gw-new',
  name: 'Agent Pay',
  description: '',
  did: 'did:peer:2.x',
  gateway_type: 'remote',
  status,
  role: 'payment',
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
});

const Where: React.FC = () => {
  const location = useLocation();
  return <div data-testid="where">{location.pathname + location.search}</div>;
};

const LOOPBACK = {
  did_host: 'localhost:8451',
  did_host_is_local: true,
  did_host_is_loopback: true,
  recommended: 'peer',
};

/** Next on the details step, once the DID method support has answered. */
async function nextWhenReady() {
  await waitFor(() => expect(screen.getByTestId('wizard-next')).toBeEnabled());
  fireEvent.click(screen.getByTestId('wizard-next'));
}

/** Leaves the details step with a name, then fills the link step and moves on. */
async function fillDetailsAndLink() {
  fireEvent.change(screen.getByTestId('wizard-oob-name-input'), {
    target: { value: 'Agent Pay' },
  });
  await nextWhenReady();
  fireEvent.change(screen.getByTestId('wizard-oob-link-input'), {
    target: { value: 'https://mediator.example/oob?_oobid=abc' },
  });
  fireEvent.change(screen.getByTestId('wizard-oob-secret-input'), {
    target: { value: 's3cret' },
  });
  fireEvent.click(screen.getByTestId('wizard-next'));
}

function renderWizard(path = '/payment-gateways/connect') {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route
          path="*"
          element={
            <>
              <AddPaymentGatewayWizardPage />
              <Where />
            </>
          }
        />
      </Routes>
    </MemoryRouter>
  );
}

beforeEach(() => {
  jest.clearAllMocks();
  mockedPermissions.mockReturnValue(null);
  mockGet.mockResolvedValue({ data: record('active') });
  mockInfo.mockResolvedValue(INFO);
});

afterEach(() => {
  jest.useRealTimers();
});

describe('AddPaymentGatewayWizardPage', () => {
  it('starts at the details step in payment gateway wording and refuses an empty name', async () => {
    renderWizard();

    expect(screen.getByTestId('wizard-step-details')).toHaveTextContent(
      'Enter Payment Gateway Details'
    );
    expect(screen.getByTestId('wizard-progress-step-enter-details')).toHaveClass('active');
    await nextWhenReady();

    expect(screen.getByTestId('wizard-oob-details-error')).toHaveTextContent(
      'Payment gateway name is required'
    );
    expect(screen.queryByTestId('wizard-step-link')).not.toBeInTheDocument();
  });

  it('offers no mediator picker without mediators.view and connects with no mediator chosen', async () => {
    renderWizard();

    expect(screen.queryByTestId('wizard-oob-acceptor-mediator')).not.toBeInTheDocument();
    expect(mockGet).not.toHaveBeenCalledWith('/mediators');
    await fillDetailsAndLink();

    expect(screen.getByTestId('stub-connect-mediator')).toBeEmptyDOMElement();
  });

  it('offers the mediator picker in payment wording and hands the choice to the connect step', async () => {
    mockedPermissions.mockReturnValue({
      hasPermission: (feature: string) => feature === 'mediators.view',
    });
    mockGet.mockImplementation((url: string) =>
      Promise.resolve({
        data:
          url === '/mediators'
            ? [{ id: 'm-own', name: 'Own mediator', registered: true, status: 'active' }]
            : record('active'),
      })
    );
    renderWizard();

    const picker = await screen.findByTestId('wizard-oob-acceptor-mediator');
    expect(await screen.findByText('Own mediator')).toBeInTheDocument();
    expect(mockGet).toHaveBeenCalledWith('/mediators');
    expect(screen.getByText("Use agent-pay's mediator (default)")).toBeInTheDocument();
    expect(screen.getByTestId('wizard-step-details')).toHaveTextContent(
      "By default the connection is homed on agent-pay's mediator."
    );
    expect(screen.getByTestId('wizard-step-details')).not.toHaveTextContent("inviter's mediator");

    fireEvent.change(picker, { target: { value: 'm-own' } });
    await fillDetailsAndLink();

    expect(screen.getByTestId('stub-connect')).toHaveTextContent(
      '/payment-gateways/connect-via-oob'
    );
    expect(screen.getByTestId('stub-connect-mediator')).toHaveTextContent('m-own');
  });

  it('connects through the payment gateway route, waits for approval, verifies and completes', async () => {
    jest.useFakeTimers();
    // The first read of the new gateway awaits approval; the next ones find it active.
    let gatewayReads = 0;
    mockGet.mockImplementation((url: string) =>
      Promise.resolve({
        data:
          url === '/payment-gateways/gw-new' && gatewayReads++ === 0
            ? record('awaiting-approval')
            : record('active'),
      })
    );
    renderWizard();

    await fillDetailsAndLink();

    expect(screen.getByTestId('stub-connect')).toHaveTextContent(
      '/payment-gateways/connect-via-oob Agent Pay https://mediator.example/oob?_oobid=abc'
    );
    fireEvent.click(screen.getByText('connected'));

    expect(await screen.findByTestId('payment-gateway-approval-status')).toHaveTextContent(
      'AWAITING APPROVAL'
    );
    expect(screen.getByTestId('wizard-step-approval')).toHaveTextContent(
      'agent-pay must approve this connection'
    );
    expect(screen.getByTestId('where')).toHaveTextContent('/payment-gateways/connect?id=gw-new');
    expect(mockGet).toHaveBeenCalledWith('/payment-gateways/gw-new');

    await act(async () => {
      jest.advanceTimersByTime(APPROVAL_POLL_MS);
    });

    expect(await screen.findByTestId('payment-gateway-verify-ok')).toBeInTheDocument();
    expect(screen.getByTestId('payment-gateway-verify-offer')).toHaveTextContent('base');
    fireEvent.click(screen.getByTestId('wizard-next'));

    expect(screen.getByTestId('wizard-step-complete')).toHaveTextContent('Payment gateway ready');
    fireEvent.click(screen.getByTestId('wizard-oob-view-button'));
    expect(screen.getByTestId('where')).toHaveTextContent('/payment-gateways/gw-new');
  });

  it('resumes a created payment gateway from ?id= and moves on once it is active', async () => {
    renderWizard('/payment-gateways/connect?id=gw-new');

    expect(await screen.findByTestId('wizard-step-verify')).toBeInTheDocument();
    expect(screen.queryByTestId('wizard-step-details')).not.toBeInTheDocument();
    expect(await screen.findByTestId('payment-gateway-verify-ok')).toBeInTheDocument();
    expect(mockInfo).toHaveBeenCalledWith('gw-new');
  });

  it('says so when the resumed payment gateway no longer exists', async () => {
    mockGet.mockRejectedValue(new ApiError('Gateway not found (404)', 404));
    renderWizard('/payment-gateways/connect?id=gone');

    expect(await screen.findByTestId('payment-gateway-approval-error')).toHaveTextContent(
      'no longer exists'
    );
    fireEvent.click(screen.getByTestId('wizard-cancel'));
    expect(screen.getByTestId('where')).toHaveTextContent('/connections?tab=payment-gateways');
  });

  it('fails verification for a gateway that is not a payment gateway (502)', async () => {
    mockInfo.mockRejectedValue(new ApiError('payment gateway not verified (502)', 502));
    renderWizard('/payment-gateways/connect?id=gw-new');

    const error = await screen.findByTestId('payment-gateway-verify-error');
    expect(error).toHaveTextContent('not as a payment gateway');
    expect(error).toHaveTextContent('agent-pay is up to date');
    expect(error).not.toHaveTextContent('502');
    expect(screen.getByTestId('wizard-next')).toBeDisabled();
  });

  it('retries an unreachable payment gateway (503) until it answers', async () => {
    jest.useFakeTimers();
    mockInfo
      .mockRejectedValueOnce(new ApiError('payment gateway unavailable (503)', 503))
      .mockResolvedValue(INFO);
    renderWizard('/payment-gateways/connect?id=gw-new');

    expect(await screen.findByTestId('payment-gateway-verify-error')).toHaveTextContent(
      'not reachable yet'
    );
    expect(screen.getByTestId('wizard-next')).toBeDisabled();

    await act(async () => {
      jest.advanceTimersByTime(VERIFY_RETRY_MS);
    });

    expect(await screen.findByTestId('payment-gateway-verify-ok')).toBeInTheDocument();
    expect(mockInfo).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId('wizard-next')).toBeEnabled();
  });

  it('warns when agent-pay exposes no payment surface and re-checks on request', async () => {
    mockInfo.mockResolvedValue({ ...INFO, payable_count: 0 });
    renderWizard('/payment-gateways/connect?id=gw-new');

    expect(await screen.findByTestId('payment-gateway-verify-no-surface')).toHaveTextContent(
      'expose a payment surface on the connection point'
    );
    expect(screen.getByTestId('wizard-next')).toBeEnabled();

    mockInfo.mockResolvedValue(INFO);
    fireEvent.click(screen.getByTestId('payment-gateway-verify-recheck-button'));

    expect(await screen.findByTestId('payment-gateway-verify-ok')).toBeInTheDocument();
    expect(screen.queryByTestId('payment-gateway-verify-no-surface')).not.toBeInTheDocument();
    expect(mockInfo).toHaveBeenCalledTimes(2);
  });

  describe('DID method', () => {
    /** GETs that answer at once, except the DID methods, which answer when the test says. */
    function deferDidMethods() {
      const answer: { resolve?: (v: unknown) => void; reject?: (e: Error) => void } = {};
      mockGet.mockImplementation((url: string) =>
        url === '/payment-gateways/did-methods'
          ? new Promise((resolve, reject) => Object.assign(answer, { resolve, reject }))
          : Promise.resolve({ data: record('active') })
      );
      return answer;
    }

    it('reads the payment gateway route, not the connection points one', async () => {
      mockGet.mockResolvedValue({ data: LOOPBACK });
      renderWizard();

      await waitFor(() =>
        expect(screen.getByTestId('wizard-oob-did-method-select')).toHaveValue('peer')
      );
      expect(mockGet).toHaveBeenCalledWith('/payment-gateways/did-methods', expect.anything());
      expect(mockGet).not.toHaveBeenCalledWith('/connection-points/did-methods', expect.anything());
    });

    it('keeps Next disabled while the DID methods load, then starts with the recommended Peer', async () => {
      const answer = deferDidMethods();
      renderWizard();

      fireEvent.change(screen.getByTestId('wizard-oob-name-input'), {
        target: { value: 'Agent Pay' },
      });
      expect(screen.getByTestId('wizard-oob-did-method-select')).toHaveValue('');
      expect(screen.getByTestId('wizard-next')).toBeDisabled();
      fireEvent.click(screen.getByTestId('wizard-next'));
      expect(screen.getByTestId('wizard-step-details')).toBeInTheDocument();

      await act(async () => answer.resolve!({ data: LOOPBACK }));

      expect(screen.getByTestId('wizard-oob-did-method-select')).toHaveValue('peer');
      fireEvent.click(screen.getByTestId('wizard-next'));
      fireEvent.change(screen.getByTestId('wizard-oob-link-input'), {
        target: { value: 'https://mediator.example/oob?_oobid=abc' },
      });
      fireEvent.change(screen.getByTestId('wizard-oob-secret-input'), {
        target: { value: 's3cret' },
      });
      fireEvent.click(screen.getByTestId('wizard-next'));
      expect(screen.getByTestId('stub-connect-did-method')).toHaveTextContent('peer');
    });

    it('falls back to Web once the DID methods request failed', async () => {
      const answer = deferDidMethods();
      renderWizard();
      expect(screen.getByTestId('wizard-next')).toBeDisabled();

      await act(async () => answer.reject!(new ApiError('Forbidden (403)', 403)));

      expect(screen.getByTestId('wizard-oob-did-method-select')).toHaveValue('web');
      expect(screen.getByTestId('wizard-next')).toBeEnabled();
    });
  });
});
