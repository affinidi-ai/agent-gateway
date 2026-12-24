import React, { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import CallerAuthMethodFields from '../CallerAuthMethodFields';
import { apiClient } from '../../../../../api';

jest.mock('../../../../../api', () => ({
  apiClient: { get: jest.fn(), post: jest.fn(), fetch: jest.fn() },
}));

jest.mock('../../../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({ hasPermission: () => true }),
}));

beforeEach(() => {
  (apiClient.get as jest.Mock).mockResolvedValue({ data: [] });
  (apiClient.fetch as jest.Mock).mockResolvedValue({ ok: true, json: () => Promise.resolve([]) });
});

const Fields: React.FC<{
  initial: Record<string, unknown>;
  latest: { config?: Record<string, unknown> };
}> = ({ initial, latest }) => {
  const [config, setConfig] = useState(initial);
  latest.config = config;
  const updateFields = (fields: Record<string, unknown>) =>
    setConfig(prev => ({ ...prev, ...fields }));
  return (
    <MemoryRouter>
      <CallerAuthMethodFields
        config={config}
        updateField={(field, value) => updateFields({ [field]: value })}
        updateFields={updateFields}
        protocol="mcp"
        allNodes={[]}
        hasAttemptedSave={false}
        allowDiscovery={false}
      />
    </MemoryRouter>
  );
};

const methods = [
  { method_type: 'api_key', header: 'X-API-Key', protocolField: 'apiKey' },
  { method_type: 'api_key_provider', header: 'X-API-Key', protocolField: 'apiKey' },
  { method_type: 'did_auth', header: 'X-Session-Token', protocolField: 'sessionId' },
];

describe.each(methods)(
  '$method_type credential location',
  ({ method_type, header, protocolField }) => {
    it('offers only an HTTP header to a method that reads one', () => {
      render(
        <Fields
          initial={{ method_type, extraction_source: 'http_header', extraction_field: header }}
          latest={{}}
        />
      );

      expect(screen.queryAllByRole('radio')).toHaveLength(0);
      expect(screen.queryByText('Protocol-Specific')).toBeNull();
      expect(screen.getByLabelText('HTTP Header Name')).toHaveValue(header);
    });

    it('moves a stored method that reads the request body to an HTTP header', () => {
      const latest: { config?: Record<string, unknown> } = {};
      render(
        <Fields
          initial={{ method_type, extraction_source: 'mcp_meta', extraction_field: protocolField }}
          latest={latest}
        />
      );

      expect(screen.getByRole('radio', { name: /Protocol-Specific/ })).toBeChecked();
      fireEvent.click(screen.getByRole('radio', { name: /HTTP Header/ }));

      expect(latest.config).toEqual({
        method_type,
        extraction_source: 'http_header',
        extraction_field: header,
      });
      expect(screen.queryAllByRole('radio')).toHaveLength(0);
      expect(screen.getByLabelText('HTTP Header Name')).toHaveValue(header);
    });
  }
);
