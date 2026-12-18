import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import CallerAuthMethodFields from '../CallerAuthMethodFields';
import { ApiError, apiClient } from '../../../../../api';

jest.mock('../../../../../api', () => {
  class MockApiError extends Error {
    readonly status: number;
    constructor(message: string, status: number) {
      super(message);
      this.status = status;
    }
  }
  return {
    apiClient: { get: jest.fn(), post: jest.fn(), fetch: jest.fn() },
    ApiError: MockApiError,
  };
});

jest.mock('../../../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({ hasPermission: () => true }),
}));

const get = apiClient.get as jest.Mock;
const post = apiClient.post as jest.Mock;
const dialog = 'caller-auth-add-secret-button-dialog';

beforeEach(() => {
  get.mockImplementation((path: string) =>
    Promise.resolve({
      data: path === '/secrets/' ? [{ id: '1', name: 'Agent keys', secret_id: 'agent_keys' }] : {},
    })
  );
  (apiClient.fetch as jest.Mock).mockResolvedValue({ ok: true, json: () => Promise.resolve([]) });
  post.mockReset();
});

function setupFields(config: Record<string, unknown> = {}) {
  const updateField = jest.fn();
  render(
    <MemoryRouter>
      <CallerAuthMethodFields
        config={{ method_type: 'api_key', ...config }}
        updateField={updateField}
        updateFields={jest.fn()}
        protocol="mcp"
        allNodes={[]}
        hasAttemptedSave={false}
        allowDiscovery={false}
      />
    </MemoryRouter>
  );
  return updateField;
}

test('creates an API key secret in place and picks it for the method', async () => {
  const updateField = setupFields();
  fireEvent.click(await screen.findByTestId('caller-auth-add-secret-button'));
  await waitFor(() => expect(screen.getByTestId(`${dialog}-type`)).toHaveValue('ApiKey'));
  fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: 'Sales agent keys' } });
  fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'k1,k2' } });
  post.mockResolvedValue({
    data: { id: '2', name: 'Sales agent keys', secret_id: 'sales_agent_keys' },
  });
  fireEvent.click(screen.getByTestId(`${dialog}-create-button`));

  await waitFor(() =>
    expect(updateField).toHaveBeenCalledWith('api_key_secret_id', 'sales_agent_keys')
  );
  expect(post).toHaveBeenCalledWith(
    '/secrets/new',
    expect.objectContaining({ secret_id: 'sales_agent_keys', secret_type: 'ApiKey' })
  );
  expect(post.mock.calls[0][1]).not.toHaveProperty('tenant_id');
});

test('says the secret store method checks a key listed in a secret on the Secrets tab', () => {
  setupFields();
  expect(
    screen.getByText(
      "Callers send a key that matches one listed in a secret on the Secrets tab. Use this when you don't need to tell callers apart."
    )
  ).toBeInTheDocument();
});

test('says the provider method checks keys made for this surface on the API Keys tab', () => {
  setupFields({ method_type: 'api_key_provider' });
  expect(
    screen.getByText(
      'Callers send a key made for this surface on the API Keys tab. Use this to identify each caller and revoke their key on its own.'
    )
  ).toBeInTheDocument();
});

test('says the list could not be read, never that no secret exists, and reads it again', async () => {
  get.mockImplementation((path: string) =>
    path === '/secrets/'
      ? Promise.reject(new ApiError('Server error', 500))
      : Promise.resolve({ data: {} })
  );
  setupFields({ api_key_secret_id: 'agent_keys' });
  expect(await screen.findByTestId('caller-auth-secret-load-error')).toHaveTextContent(
    'Couldn’t load secrets.'
  );
  expect(screen.queryByText(/No secrets configured yet/)).toBeNull();
  expect(screen.queryByText(/not found/)).toBeNull();
  expect(screen.getByTestId('caller-auth-add-secret-button')).toBeInTheDocument();

  get.mockImplementation((path: string) =>
    Promise.resolve({
      data: path === '/secrets/' ? [{ id: '1', name: 'Agent keys', secret_id: 'agent_keys' }] : {},
    })
  );
  fireEvent.click(screen.getByTestId('caller-auth-secret-retry'));
  expect(await screen.findByText('Agent keys')).toBeInTheDocument();
  expect(screen.queryByTestId('caller-auth-secret-load-error')).toBeNull();
});

test('says the user has no access to secrets when the list is refused', async () => {
  get.mockImplementation((path: string) =>
    path === '/secrets/'
      ? Promise.reject(new ApiError('Forbidden', 403))
      : Promise.resolve({ data: {} })
  );
  setupFields();
  expect(await screen.findByTestId('caller-auth-secret-denied')).toHaveTextContent(
    'You don’t have access to secrets.'
  );
  expect(screen.queryByText(/No secrets configured yet/)).toBeNull();
});
