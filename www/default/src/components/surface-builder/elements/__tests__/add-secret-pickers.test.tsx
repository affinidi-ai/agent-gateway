import React, { useState } from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import ManagedAgentAuthFullscreen from '../managed-agent/ManagedAgentAuthFullscreen';
import ResponseAuthSection from '../managed-agent/ResponseAuthSection';
import TransitCallerSection from '../transit-point/TransitCallerSection';
import CustomMetadataPanel from '../custom-metadata/CustomMetadataPanel';
import { SurfaceMetaProvider } from '../../SurfaceMetaContext';
import { ApiError, apiClient } from '../../../../api';

jest.mock('../../../../api', () => {
  class MockApiError extends Error {
    readonly status: number;
    constructor(message: string, status: number) {
      super(message);
      this.status = status;
    }
  }
  return {
    apiClient: { get: jest.fn(), post: jest.fn(), fetch: jest.fn(), getLimits: jest.fn() },
    ApiError: MockApiError,
  };
});

jest.mock('../../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({ hasPermission: () => true }),
}));

const get = apiClient.get as jest.Mock;
const post = apiClient.post as jest.Mock;
const getLimits = apiClient.getLimits as jest.Mock;

beforeEach(() => {
  get.mockResolvedValue({ data: [] });
  getLimits.mockResolvedValue([]);
  (apiClient.fetch as jest.Mock).mockResolvedValue({ ok: true, json: () => Promise.resolve([]) });
});

async function createSecret(button: string, name: string, expectedType: string) {
  fireEvent.click(await screen.findByTestId(button));
  const dialog = `${button}-dialog`;
  await waitFor(() => expect(screen.getByTestId(`${dialog}-type`)).toHaveValue(expectedType));
  fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: name } });
  fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'v' } });
  const secretId = name.toLowerCase().replace(/ /g, '_');
  post.mockResolvedValue({ data: { id: 'new', name, secret_id: secretId } });
  fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
  await waitFor(() => expect(screen.queryByTestId(dialog)).toBeNull());
  expect(post).toHaveBeenCalledWith(
    '/secrets/new',
    expect.objectContaining({ secret_id: secretId, secret_type: expectedType })
  );
  return secretId;
}

const targetAuth = {
  endpoint: 'https://agent.example.com',
  target_auth_enabled: true,
  target_auth_header_name: 'Authorization',
  target_auth_header_format: 'Bearer {value}',
  target_auth_source: 'secret',
  target_auth_secret_id: '',
};

function setupManagedAgent(config: Record<string, unknown>) {
  const updateField = jest.fn();
  render(
    <ManagedAgentAuthFullscreen
      node={{ id: 'target', type: 'target', label: 'T', configured: true, config } as any}
      config={config}
      updateField={updateField}
      updateFields={jest.fn()}
    />
  );
  return updateField;
}

describe('Add secret on the Managed Agent target secret', () => {
  it.each([
    ['bearer', 'Token'],
    ['api_key', 'ApiKey'],
  ])(
    'creates the secret of a %s header with the %s type and picks it',
    async (authType, secretType) => {
      const updateField = setupManagedAgent({ ...targetAuth, target_auth_type: authType });
      const secretId = await createSecret(
        'managed-agent-auth-add-secret-button',
        'Agent token',
        secretType
      );
      expect(updateField).toHaveBeenCalledWith('target_auth_secret_id', secretId);
    }
  );

  it('says the list could not be read, never that no secret exists, and reads it again', async () => {
    get.mockRejectedValueOnce(new ApiError('Server error', 500));
    setupManagedAgent({ ...targetAuth, target_auth_type: 'bearer' });
    expect(
      await screen.findByTestId('managed-agent-target-auth-secret-load-error')
    ).toHaveTextContent('Couldn’t load secrets.');
    expect(screen.queryByText(/No secrets configured yet/)).toBeNull();
    get.mockResolvedValueOnce({ data: [{ id: '1', name: 'Agent token', secret_id: 'tok' }] });
    fireEvent.click(screen.getByTestId('managed-agent-target-auth-secret-retry'));
    expect(await screen.findByText('Agent token (tok)')).toBeInTheDocument();
    expect(screen.queryByTestId('managed-agent-target-auth-secret-load-error')).toBeNull();
  });

  it('shows the limit instead of the dialog when no more secrets can be added', async () => {
    getLimits.mockResolvedValue([
      { id: 'secrets.secret', name: 'Secrets', description: '', limit: 5, current: 5 },
    ]);
    setupManagedAgent({ ...targetAuth, target_auth_type: 'bearer' });
    await waitFor(() => expect(getLimits).toHaveBeenCalled());
    await act(async () => undefined);
    fireEvent.click(await screen.findByTestId('managed-agent-auth-add-secret-button'));
    expect(screen.getByText(/reached the limit of 5 for Secrets/)).toBeInTheDocument();
    expect(screen.queryByTestId('managed-agent-auth-add-secret-button-dialog')).toBeNull();
  });

  it('reads the limits again after a secret is created', async () => {
    setupManagedAgent({ ...targetAuth, target_auth_type: 'bearer' });
    await waitFor(() => expect(getLimits).toHaveBeenCalledTimes(1));
    await createSecret('managed-agent-auth-add-secret-button', 'Agent token', 'Token');
    await waitFor(() => expect(getLimits).toHaveBeenCalledTimes(2));
  });
});

describe('Add secret on Response Authentication', () => {
  it('creates an ApiKey secret and writes it to the API key setting', async () => {
    const onChange = jest.fn();
    render(
      <ResponseAuthSection
        endpoint="https://agent.example.com"
        value={{ api_key: { header_name: 'X-Agent-Key', secret_id: '' } }}
        onChange={onChange}
      />
    );
    const secretId = await createSecret(
      'managed-agent-response-auth-add-secret-button',
      'Agent key',
      'ApiKey'
    );
    expect(onChange).toHaveBeenCalledWith({
      api_key: { header_name: 'X-Agent-Key', secret_id: secretId },
    });
  });
});

describe('Add secret on a Transit Point caller API key', () => {
  let latest: Record<string, any> = {};

  function Harness() {
    const [config, setConfig] = useState<Record<string, any>>({
      id: 'tp',
      require_transit_token: false,
    });
    latest = config;
    return (
      <SurfaceMetaProvider value={{ surfaceId: 'surface-1' } as any}>
        <TransitCallerSection
          config={config}
          alias="crm"
          updateField={(f, v) => setConfig(c => ({ ...c, [f]: v }))}
          updateFields={fields => setConfig(c => ({ ...c, ...fields }))}
        />
      </SurfaceMetaProvider>
    );
  }

  it('creates an ApiKey secret and writes it to the caller authentication', async () => {
    render(<Harness />);
    fireEvent.change(screen.getByTestId('transit-point-caller-auth-method'), {
      target: { value: 'api_key' },
    });
    const secretId = await createSecret(
      'transit-point-caller-auth-add-secret-button',
      'Partner keys',
      'ApiKey'
    );
    await waitFor(() => expect(latest.source_auth.secret_id).toBe(secretId));
    expect(latest.source_auth.type).toBe('api_key');
  });
});

const secretReads = () => get.mock.calls.filter(([path]) => path === '/secrets/').length;

describe('reading the secret list', () => {
  it('sends one read for every picker open at once, also on a window focus', async () => {
    render(
      <>
        <ManagedAgentAuthFullscreen
          node={{ id: 'a', type: 'target', label: 'A', configured: true } as any}
          config={{ ...targetAuth, target_auth_type: 'bearer' }}
          updateField={jest.fn()}
          updateFields={jest.fn()}
        />
        <ResponseAuthSection
          endpoint="https://agent.example.com"
          value={{ api_key: { header_name: 'X-Agent-Key', secret_id: '' } }}
          onChange={jest.fn()}
        />
      </>
    );
    await waitFor(() => expect(secretReads()).toBe(1));
    fireEvent.focus(window);
    await waitFor(() => expect(secretReads()).toBe(2));
  });

  it('offers Add secret while the list is still loading', () => {
    get.mockReturnValue(new Promise(() => undefined));
    setupManagedAgent({ ...targetAuth, target_auth_type: 'bearer' });
    expect(screen.getByText(/Loading secrets…/)).toBeInTheDocument();
    expect(screen.getByTestId('managed-agent-auth-add-secret-button')).toBeInTheDocument();
  });
});

describe('a secret list that cannot be read', () => {
  beforeEach(() => {
    get.mockImplementation((path: string) =>
      path === '/secrets/'
        ? Promise.reject(new ApiError('Server error', 500))
        : Promise.resolve({ data: [] })
    );
  });

  it('is reported, not called empty, by the Response Authentication picker', async () => {
    render(
      <ResponseAuthSection
        endpoint="https://agent.example.com"
        value={{ api_key: { header_name: 'X-Agent-Key', secret_id: '' } }}
        onChange={jest.fn()}
      />
    );
    expect(
      await screen.findByTestId('managed-agent-response-auth-secret-load-error')
    ).toHaveTextContent('Couldn’t load secrets.');
    expect(screen.queryByText(/No secrets configured yet/)).toBeNull();

    get.mockReturnValue(new Promise(() => undefined));
    const retry = screen.getByTestId('managed-agent-response-auth-secret-retry');
    fireEvent.click(retry);
    await waitFor(() => expect(retry).toBeDisabled());
  });

  it('is reported, not called empty, by the Transit Point caller key picker', async () => {
    render(
      <SurfaceMetaProvider value={{ surfaceId: 'surface-1' } as any}>
        <TransitCallerSection
          config={{
            id: 'tp',
            require_transit_token: false,
            source_auth: {
              type: 'api_key',
              extraction: { source: 'http_header', field: 'X-API-Key' },
              secret_id: '',
            },
          }}
          alias="crm"
          updateField={jest.fn()}
          updateFields={jest.fn()}
        />
      </SurfaceMetaProvider>
    );
    expect(
      await screen.findByTestId('transit-point-caller-auth-secret-load-error')
    ).toHaveTextContent('Couldn’t load secrets.');
    expect(screen.getByTestId('transit-point-caller-auth-add-secret-button')).toBeInTheDocument();
  });

  it('is reported, not called empty, by the Metadata Injection menu', async () => {
    render(
      <CustomMetadataPanel
        {...({
          node: { id: 'custom-metadata', type: 'custom-metadata', label: 'M', configured: true },
          config: { entries: [{ key: 'x-key', value: '', target: 'header' }] },
          updateField: jest.fn(),
          updateFields: jest.fn(),
          protocol: 'a2a',
          allNodes: [],
        } as any)}
      />
    );
    fireEvent.click(screen.getByTitle('Select secret'));
    expect(await screen.findByTestId('custom-metadata-secret-load-error')).toHaveTextContent(
      'Couldn’t load secrets.'
    );
    expect(screen.queryByText(/No secrets configured yet/)).toBeNull();
    get.mockResolvedValue({ data: [{ id: '1', name: 'Partner key', secret_id: 'partner_key' }] });
    fireEvent.click(screen.getByTestId('custom-metadata-secret-retry'));
    expect(await screen.findByText('Partner key')).toBeInTheDocument();
  });
});
