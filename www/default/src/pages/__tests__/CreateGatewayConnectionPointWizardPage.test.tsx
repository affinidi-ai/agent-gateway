import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import CreateGatewayConnectionPointWizardPage from '../CreateGatewayConnectionPointWizardPage';
import { ApiError, apiClient } from '../../api';
import { DID_METHODS_TIMEOUT_MS } from '../../utils/didMethods';

jest.mock('../../api', () => ({
  ApiError: jest.requireActual('../../api').ApiError,
  apiClient: { post: jest.fn(), get: jest.fn() },
}));

jest.mock(
  '../../components/gateway-create-connection-point/SelectMediatorStep',
  () =>
    ({ onNext }: { onNext: (id: string, mediator?: unknown) => void }) => (
      <button
        onClick={() =>
          onNext('mediator-1', { id: 'mediator-1', did: 'did:web:m', endpoint_is_local: false })
        }
      >
        pick mediator
      </button>
    )
);

jest.mock(
  '../../components/gateway-create-connection-point/EnterDetailsStep',
  () =>
    ({
      onCreate,
      didMethodSupport,
      didMethodLoading,
      mediatorEndpointIsLocal,
    }: {
      onCreate: (...args: unknown[]) => void;
      didMethodSupport?: { did_host: string } | null;
      didMethodLoading?: boolean;
      mediatorEndpointIsLocal?: boolean;
    }) => (
      <>
        <button
          onClick={() =>
            onCreate('gw-1', 'Partner link', 'For the partner', 's3cr3t', 3600, 'peer')
          }
        >
          create
        </button>
        <span data-testid="stub-did-host">{didMethodSupport?.did_host ?? 'unknown'}</span>
        <span data-testid="stub-mediator-local">{String(mediatorEndpointIsLocal)}</span>
        <span data-testid="stub-did-loading">{String(didMethodLoading)}</span>
      </>
    )
);

jest.mock(
  '../../components/gateway-create-connection-point/CompleteStep',
  () =>
    ({ connectionPoint }: { connectionPoint: { name: string } }) => (
      <div>created {connectionPoint.name}</div>
    )
);

const post = apiClient.post as jest.Mock;

beforeEach(() => {
  post.mockReset();
  (apiClient.get as jest.Mock).mockReset().mockResolvedValue({ data: [] });
});

function renderWizard() {
  render(
    <MemoryRouter>
      <CreateGatewayConnectionPointWizardPage />
    </MemoryRouter>
  );
}

test('creates the connection point from its details, with no integration step', async () => {
  post.mockResolvedValue({ data: { connection_point: { name: 'Partner link' } } });
  renderWizard();

  expect(screen.queryByText('Integrations')).not.toBeInTheDocument();
  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));

  expect(await screen.findByText('created Partner link')).toBeInTheDocument();
  expect(post).toHaveBeenCalledWith('/connection-points', {
    gateway_id: 'gw-1',
    mediator_id: 'mediator-1',
    name: 'Partner link',
    description: 'For the partner',
    secret: 's3cr3t',
    expiry_seconds: 3600,
    did_method: 'peer',
    await_mediator_access: true,
  });
});

test('a failed creation shows why and stays on the details', async () => {
  post.mockRejectedValue(new Error('Mediator unreachable (502)'));
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));

  expect(await screen.findByRole('alert')).toHaveTextContent('Mediator unreachable (502)');
  expect(await screen.findByText('create')).toBeInTheDocument();
});

test('the details step gets where the DIDs live and whether the picked mediator is local', async () => {
  (apiClient.get as jest.Mock).mockImplementation((url: string) =>
    Promise.resolve(
      url === '/connection-points/did-methods'
        ? {
            data: {
              did_host: 'localhost:8976',
              did_host_is_local: true,
              did_host_is_loopback: true,
              recommended: 'peer',
            },
          }
        : { data: [] }
    )
  );
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));

  expect(await screen.findByText('localhost:8976')).toBeInTheDocument();
  expect(screen.getByTestId('stub-mediator-local')).toHaveTextContent('false');
  expect(screen.getByTestId('stub-did-loading')).toHaveTextContent('false');
  expect(apiClient.get).toHaveBeenCalledWith('/connection-points/did-methods', {
    timeout: DID_METHODS_TIMEOUT_MS,
  });
});

test('the details step knows while the DID methods are still loading', async () => {
  let answer: (value: unknown) => void = () => {};
  (apiClient.get as jest.Mock).mockImplementation((url: string) =>
    url === '/connection-points/did-methods'
      ? new Promise(resolve => (answer = resolve))
      : Promise.resolve({ data: [] })
  );
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  expect(screen.getByTestId('stub-did-loading')).toHaveTextContent('true');
  expect(screen.getByTestId('stub-did-host')).toHaveTextContent('unknown');

  await act(async () => answer({ data: [] }));
  expect(screen.getByTestId('stub-did-loading')).toHaveTextContent('false');
});

test('a DID method the mediator cannot reach shows the reason and stays on the details', async () => {
  const message =
    "did:web needs a public host: the mediator can't fetch it from localhost:8976 (400)";
  post.mockRejectedValue(
    new ApiError(
      message,
      400,
      'did_method_unreachable',
      JSON.stringify({
        code: 'did_method_unreachable',
        did_method: 'web',
        did_host: 'localhost:8976',
        mediator_host: 'mediator.example.com',
        message: "did:web needs a public host: the mediator can't fetch it from localhost:8976",
      })
    )
  );
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));

  expect(await screen.findByRole('alert')).toHaveTextContent(message);
  expect(await screen.findByText('create')).toBeInTheDocument();
  expect(screen.queryByTestId('mediator-access-explanation')).not.toBeInTheDocument();
});

const paused = {
  data: {
    connection_point: { id: 'cp-1', name: 'Partner link' },
    mediator_access: {
      mediator_did: 'did:web:mediator',
      mediator_name: 'Test mediator',
      dids: [
        { role: 'connection_point', did: 'did:peer:2.cp', mediator_did: 'did:web:mediator' },
        { role: 'permanent', did: 'did:peer:2.perm', mediator_did: 'did:web:mediator' },
      ],
    },
  },
};

const refused = () =>
  new ApiError(
    'refused',
    409,
    'mediator_access_refused',
    JSON.stringify({
      code: 'mediator_access_refused',
      role: 'connection_point',
      did: 'did:peer:2.cp',
    })
  );

test('a mediator that admits the new DIDs goes straight to Complete, with no pause to answer', async () => {
  post
    .mockResolvedValueOnce(paused)
    .mockResolvedValueOnce({ data: { connection_point: { id: 'cp-1', name: 'Partner link' } } });
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));

  expect(await screen.findByText('created Partner link')).toBeInTheDocument();
  expect(post).toHaveBeenLastCalledWith('/connection-points/cp-1/continue', {});
  expect(screen.queryByTestId('mediator-access-explanation')).not.toBeInTheDocument();
  expect(screen.queryByText('Mediator Access')).not.toBeInTheDocument();
});

test('a mediator that refuses the first try shows the DIDs to allow, without a "still refuses" alert', async () => {
  post.mockResolvedValueOnce(paused).mockRejectedValueOnce(refused());
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));

  expect(await screen.findByTestId('mediator-access-explanation')).toHaveTextContent(
    'This Test mediator most probably uses Explicit Allow'
  );
  expect(screen.getByTestId('mediator-access-did-connection_point')).toBeInTheDocument();
  expect(screen.queryByTestId('mediator-access-refused')).not.toBeInTheDocument();
  expect(screen.getByText('Copy All DIDs as a Bundle')).toBeInTheDocument();
});

test('Continue after the DIDs are still refused says which one', async () => {
  post
    .mockResolvedValueOnce(paused)
    .mockRejectedValueOnce(refused())
    .mockRejectedValueOnce(refused());
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));
  fireEvent.click(await screen.findByTestId('mediator-access-continue-button'));

  expect(await screen.findByTestId('mediator-access-refused')).toHaveTextContent(
    'still refuses the Connection Point DID'
  );
  expect(post).toHaveBeenCalledTimes(3);
});

test('continuing from Connections shows the DIDs at once, without testing the connection', async () => {
  (apiClient.get as jest.Mock).mockImplementation((url: string) =>
    Promise.resolve(
      url.endsWith('/mediator-access')
        ? { data: paused.data.mediator_access }
        : { data: { id: 'cp-1', mediator_id: 'mediator-1' } }
    )
  );
  render(
    <MemoryRouter initialEntries={['/gateways/publish?resume=cp-1']}>
      <CreateGatewayConnectionPointWizardPage />
    </MemoryRouter>
  );

  expect(await screen.findByTestId('mediator-access-did-connection_point')).toBeInTheDocument();
  expect(screen.getByText('Copy All DIDs as a Bundle')).toBeInTheDocument();
  expect(post).not.toHaveBeenCalled();
});

test('another failure of the first try offers to try again instead of the DIDs to allow', async () => {
  post
    .mockResolvedValueOnce(paused)
    .mockRejectedValueOnce(new Error('Mediator unreachable (502)'))
    .mockResolvedValueOnce({ data: { connection_point: { id: 'cp-1', name: 'Partner link' } } });
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));

  expect(await screen.findByTestId('first-try-error')).toHaveTextContent(
    'Mediator unreachable (502)'
  );
  expect(screen.queryByTestId('mediator-access-explanation')).not.toBeInTheDocument();
  expect(screen.queryByText('Mediator Access')).not.toBeInTheDocument();

  fireEvent.click(screen.getByTestId('first-try-retry-button'));

  expect(await screen.findByText('created Partner link')).toBeInTheDocument();
  expect(post).toHaveBeenLastCalledWith('/connection-points/cp-1/continue', {});
});

const cannotResolve = () =>
  new ApiError(
    "The mediator can't resolve did:webvh:localhost%3A8976:cp: DID document not found (502)",
    502,
    undefined,
    JSON.stringify({
      message: "The mediator can't resolve did:webvh:localhost%3A8976:cp: DID document not found",
    })
  );

test('a mediator that cannot resolve the DIDs on the first try says so, not the DIDs to allow', async () => {
  post.mockResolvedValueOnce(paused).mockRejectedValueOnce(cannotResolve());
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));

  expect(await screen.findByTestId('first-try-error')).toHaveTextContent(
    "The mediator can't resolve did:webvh:localhost%3A8976:cp"
  );
  expect(screen.queryByTestId('mediator-access-explanation')).not.toBeInTheDocument();
  expect(screen.queryByText('Mediator Access')).not.toBeInTheDocument();
});

test('Continue that the mediator cannot resolve shows why, not a refusal', async () => {
  post
    .mockResolvedValueOnce(paused)
    .mockRejectedValueOnce(refused())
    .mockRejectedValueOnce(cannotResolve());
  renderWizard();

  fireEvent.click(screen.getByText('pick mediator'));
  fireEvent.click(screen.getByText('create'));
  fireEvent.click(await screen.findByTestId('mediator-access-continue-button'));

  expect(await screen.findByTestId('mediator-access-error')).toHaveTextContent(
    "The mediator can't resolve did:webvh"
  );
  expect(screen.queryByTestId('mediator-access-refused')).not.toBeInTheDocument();
});

test('a resume that cannot load says why and offers the way back to Connections', async () => {
  (apiClient.get as jest.Mock).mockRejectedValue(
    new Error('Connection point is not waiting for mediator access')
  );
  render(
    <MemoryRouter initialEntries={['/gateways/publish?resume=cp-1']}>
      <CreateGatewayConnectionPointWizardPage />
    </MemoryRouter>
  );

  expect(await screen.findByTestId('wizard-resume-unavailable-message')).toHaveTextContent(
    'Connection point is not waiting for mediator access'
  );
  expect(screen.getByTestId('wizard-resume-back-button')).toBeInTheDocument();
  expect(screen.queryByTestId('mediator-access-explanation')).not.toBeInTheDocument();
});

test('resuming a pause whose invitation expired says so instead of offering the DIDs', async () => {
  (apiClient.get as jest.Mock).mockImplementation((url: string) =>
    Promise.resolve(
      url.endsWith('/mediator-access')
        ? { data: { ...paused.data.mediator_access, expires_at: '2020-01-01T00:00:00Z' } }
        : { data: { id: 'cp-1', mediator_id: 'mediator-1' } }
    )
  );
  render(
    <MemoryRouter initialEntries={['/gateways/publish?resume=cp-1']}>
      <CreateGatewayConnectionPointWizardPage />
    </MemoryRouter>
  );

  expect(await screen.findByTestId('wizard-resume-unavailable-message')).toHaveTextContent(
    'Its invitation expired on'
  );
  expect(screen.queryByTestId('mediator-access-continue-button')).not.toBeInTheDocument();
});

/** Navigates within the same router, so the wizard stays mounted and only `?resume=` changes. */
function GoTo({ to }: { to: string }) {
  const navigate = useNavigate();
  return <button onClick={() => navigate(to)}>switch pairing</button>;
}

/** GETs that answer only when the test says so, keyed by URL. */
function deferGets() {
  const answers: Record<string, { resolve: (v: unknown) => void; reject: (e: Error) => void }> = {};
  (apiClient.get as jest.Mock).mockImplementation(
    (url: string) => new Promise((resolve, reject) => (answers[url] = { resolve, reject }))
  );
  return answers;
}

test.each(['answers', 'fails'])(
  'a resume for the previous connection point that %s late changes nothing',
  async outcome => {
    const answers = deferGets();
    const access = (did: string) => ({
      data: {
        ...paused.data.mediator_access,
        dids: [{ role: 'connection_point', did, mediator_did: 'did:web:mediator' }],
      },
    });
    render(
      <MemoryRouter initialEntries={['/gateways/publish?resume=cp-1']}>
        <GoTo to="/gateways/publish?resume=cp-2" />
        <CreateGatewayConnectionPointWizardPage />
      </MemoryRouter>
    );
    fireEvent.click(screen.getByText('switch pairing'));

    await act(async () => {
      answers['/connection-points/cp-2'].resolve({
        data: { id: 'cp-2', mediator_id: 'mediator-1' },
      });
      answers['/connection-points/cp-2/mediator-access'].resolve(access('did:peer:2.second'));
    });
    await act(async () => {
      if (outcome === 'answers') {
        answers['/connection-points/cp-1'].resolve({
          data: { id: 'cp-1', mediator_id: 'mediator-1' },
        });
        answers['/connection-points/cp-1/mediator-access'].resolve(access('did:peer:2.first'));
      } else {
        answers['/connection-points/cp-1'].reject(new Error('Connection point not found'));
      }
    });

    expect(screen.getByTestId('mediator-access-did-connection_point')).toHaveTextContent(
      'did:peer:2.second'
    );
    expect(screen.queryByTestId('wizard-resume-unavailable-message')).not.toBeInTheDocument();
    post.mockResolvedValue({ data: { connection_point: { id: 'cp-2', name: 'Second' } } });
    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));
    await waitFor(() => expect(post).toHaveBeenCalledWith('/connection-points/cp-2/continue', {}));
  }
);

test.each(['succeeds', 'is refused'])(
  'a Continue for the previous connection point that %s late changes nothing',
  async outcome => {
    (apiClient.get as jest.Mock).mockImplementation((url: string) => {
      const id = url.includes('cp-2') ? 'cp-2' : 'cp-1';
      return Promise.resolve(
        url.endsWith('/mediator-access')
          ? {
              data: {
                ...paused.data.mediator_access,
                dids: [
                  {
                    role: 'connection_point',
                    did: `did:peer:2.${id}`,
                    mediator_did: 'did:web:mediator',
                  },
                ],
              },
            }
          : { data: { id, mediator_id: 'mediator-1' } }
      );
    });
    let answer: { resolve: (v: unknown) => void; reject: (e: Error) => void } | undefined;
    post.mockImplementation(() => new Promise((resolve, reject) => (answer = { resolve, reject })));
    render(
      <MemoryRouter initialEntries={['/gateways/publish?resume=cp-1']}>
        <GoTo to="/gateways/publish?resume=cp-2" />
        <CreateGatewayConnectionPointWizardPage />
      </MemoryRouter>
    );
    fireEvent.click(await screen.findByTestId('mediator-access-continue-button'));
    expect(post).toHaveBeenCalledWith('/connection-points/cp-1/continue', {});

    fireEvent.click(screen.getByText('switch pairing'));
    expect(await screen.findByTestId('mediator-access-did-connection_point')).toHaveTextContent(
      'did:peer:2.cp-2'
    );
    await act(async () => {
      if (outcome === 'succeeds') {
        answer!.resolve({ data: { connection_point: { id: 'cp-1', name: 'First' } } });
      } else {
        answer!.reject(refused());
      }
    });

    expect(screen.queryByText('created First')).not.toBeInTheDocument();
    expect(screen.getByTestId('mediator-access-did-connection_point')).toHaveTextContent(
      'did:peer:2.cp-2'
    );
    expect(screen.queryByTestId('mediator-access-refused')).not.toBeInTheDocument();
    expect(screen.getByTestId('mediator-access-continue-button')).not.toBeDisabled();
  }
);
