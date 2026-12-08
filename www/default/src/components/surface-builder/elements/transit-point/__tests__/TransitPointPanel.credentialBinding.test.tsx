import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import TransitPointPanel from '../TransitPointPanel';
import { fetchRoutingConfig } from '../../access-point/defaults';
import { apiClient } from '../../../../../api';
import type { CanvasNode } from '../../../SurfaceCanvas';
import type { ConfigPanelProps } from '../../types';

jest.mock('../../../../../api', () => ({
  apiClient: { get: jest.fn(), fetch: jest.fn() },
  ApiError: class extends Error {},
}));

jest.mock('../../access-point/defaults', () => ({
  ...jest.requireActual('../../access-point/defaults'),
  fetchRoutingConfig: jest.fn(),
}));

const STORED_BINDING = {
  credential_provider_id: 'prov-1',
  scopes: ['repo', 'read:user'],
  consent_mode: 'on_demand',
  inject_as: { type: 'bearer_header' },
};

beforeEach(() => {
  (fetchRoutingConfig as jest.Mock).mockResolvedValue({
    available_listen_addresses: [],
    available_outbound_listen_addresses: [],
    channel_path_prefix: [],
  });
  (apiClient.get as jest.Mock).mockResolvedValue({ data: [] });
  (apiClient.fetch as jest.Mock).mockResolvedValue({
    ok: true,
    json: () =>
      Promise.resolve([
        { id: 'prov-1', name: 'GitHub', provider_type: 'oauth2_authorization_code' },
      ]),
  });
});

function openTransitPoint() {
  const updateField = jest.fn();
  const config = {
    id: 'tp-1',
    alias: 'partner',
    target_endpoint: 'https://partner.example.com',
    transit_credentials: STORED_BINDING,
  };
  render(
    <TransitPointPanel
      {...({
        node: {
          id: 'transit-point-a2a-1',
          type: 'transit-point-a2a',
          label: '',
          configured: true,
          config,
        } as CanvasNode,
        config,
        updateField,
        updateFields: jest.fn(),
        replaceCommit: jest.fn(),
        protocol: 'a2a',
        allNodes: [],
      } as unknown as ConfigPanelProps)}
    />
  );
  const bindingWrites = () =>
    updateField.mock.calls.filter(([field]) => field === 'transit_credentials');
  return { bindingWrites };
}

const scopes = () => screen.getByPlaceholderText('repo, read:user (empty = provider defaults)');

describe('a Transit Point opened with a stored credential binding', () => {
  it('shows the binding without writing it back', async () => {
    const { bindingWrites } = openTransitPoint();

    expect(screen.getByLabelText('Inject outbound credential')).toBeChecked();
    expect(scopes()).toHaveValue('repo, read:user');
    expect(await screen.findByRole('option', { name: 'GitHub' })).toBeInTheDocument();
    expect(bindingWrites()).toEqual([]);
  });

  it('writes the binding once it is edited', () => {
    const { bindingWrites } = openTransitPoint();

    fireEvent.change(scopes(), { target: { value: 'repo' } });

    expect(bindingWrites()).toEqual([
      [
        'transit_credentials',
        expect.objectContaining({
          credential_provider_id: 'prov-1',
          scopes: 'repo',
          consent_mode: 'on_demand',
          inject_as_type: 'bearer_header',
        }),
      ],
    ]);
  });
});
