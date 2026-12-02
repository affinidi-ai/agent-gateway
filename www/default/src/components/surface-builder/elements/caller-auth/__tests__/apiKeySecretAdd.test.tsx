import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import CallerAuthMethodFields from '../CallerAuthMethodFields';
import { apiClient } from '../../../../../api';

jest.mock('../../../../../api', () => ({
  apiClient: { get: jest.fn(), post: jest.fn(), fetch: jest.fn() },
  ApiError: class ApiError extends Error {},
}));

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

function setupFields() {
  const updateField = jest.fn();
  render(
    <MemoryRouter>
      <CallerAuthMethodFields
        config={{ method_type: 'api_key' }}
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
