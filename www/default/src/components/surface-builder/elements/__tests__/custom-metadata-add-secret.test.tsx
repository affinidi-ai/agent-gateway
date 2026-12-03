import React from 'react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import CustomMetadataPanel from '../custom-metadata/CustomMetadataPanel';

let resolveSecrets: (value: { data: unknown[] }) => void = () => undefined;

jest.mock('../../../../api', () => ({
  apiClient: {
    get: (path: string) =>
      path === '/secrets/'
        ? new Promise(resolve => {
            resolveSecrets = resolve;
          })
        : Promise.resolve({ data: {} }),
    post: () => Promise.resolve({ data: {} }),
  },
  ApiError: class ApiError extends Error {},
}));

jest.mock('../../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({ hasPermission: () => true }),
}));

test('keeps the Add secret dialog open when the secret list arrives', async () => {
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
  expect(screen.getByText(/Loading secrets/)).toBeInTheDocument();
  fireEvent.click(screen.getByTestId('custom-metadata-add-secret-button'));
  const name = await screen.findByTestId('custom-metadata-add-secret-button-dialog-name');
  fireEvent.change(name, { target: { value: 'Partner key' } });

  await act(async () => {
    resolveSecrets({ data: [{ id: '1', name: 'Existing key', secret_id: 'existing_key' }] });
  });

  expect(await screen.findByText('Existing key')).toBeInTheDocument();
  expect(screen.getByTestId('custom-metadata-add-secret-button-dialog-name')).toHaveValue(
    'Partner key'
  );
});
