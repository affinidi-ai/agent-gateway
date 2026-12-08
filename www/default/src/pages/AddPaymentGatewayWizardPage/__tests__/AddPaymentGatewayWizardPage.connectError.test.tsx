import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import AddPaymentGatewayWizardPage from '../../AddPaymentGatewayWizardPage';

// The real API client and Connect step: only `fetch` is stubbed, so the gateway's
// error body goes through the same parsing a browser sees.
jest.mock('../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => null,
}));

const fetchMock = jest.fn();

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    statusText: status === 200 ? 'OK' : 'Bad Request',
    headers: { 'Content-Type': 'application/json' },
  });

const UNREACHABLE = "did:web needs a public host: the mediator can't fetch it from localhost:8451";

beforeEach(() => {
  fetchMock.mockReset();
  global.fetch = fetchMock;
  jest.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  jest.restoreAllMocks();
});

test('a 400 did_method_unreachable from connect-via-oob shows its message in the wizard', async () => {
  fetchMock.mockImplementation((url: string) =>
    Promise.resolve(
      url.endsWith('/payment-gateways/did-methods')
        ? json(200, {
            did_host: 'localhost:8451',
            did_host_is_local: true,
            did_host_is_loopback: true,
            recommended: 'peer',
          })
        : json(400, {
            code: 'did_method_unreachable',
            did_method: 'web',
            did_host: 'localhost:8451',
            mediator_host: 'mediator.example.com',
            message: UNREACHABLE,
          })
    )
  );
  render(
    <MemoryRouter initialEntries={['/payment-gateways/connect']}>
      <AddPaymentGatewayWizardPage />
    </MemoryRouter>
  );

  const select = screen.getByTestId('wizard-oob-did-method-select');
  await waitFor(() => expect(select).toHaveValue('peer'));
  fireEvent.change(select, { target: { value: 'web' } });
  fireEvent.change(screen.getByTestId('wizard-oob-name-input'), {
    target: { value: 'Agent Pay' },
  });
  fireEvent.click(screen.getByTestId('wizard-next'));
  fireEvent.change(screen.getByTestId('wizard-oob-link-input'), {
    target: { value: 'https://mediator.example.com/oob?_oobid=abc' },
  });
  fireEvent.change(screen.getByTestId('wizard-oob-secret-input'), {
    target: { value: 's3cret' },
  });
  fireEvent.click(screen.getByTestId('wizard-next'));

  const error = await screen.findByTestId('wizard-oob-connect-error', {}, { timeout: 3000 });
  expect(error).toHaveTextContent(UNREACHABLE);
  expect(screen.queryByTestId('mediator-access-explanation')).not.toBeInTheDocument();

  const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
  expect(post?.[0]).toMatch(/\/api\/v1\/payment-gateways\/connect-via-oob$/);
  expect(JSON.parse(post?.[1].body)).toMatchObject({ did_method: 'web', name: 'Agent Pay' });
});
