import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import AgentPayRoute from '../../components/AgentPayRoute';
import WorkloadGrantsRoute from '../../components/WorkloadGrantsRoute';
import { agentPayEnabled, connectionsPermissions, workloadGrantsEnabled } from '../featureFlags';
import type { Settings } from '../../types';

let mockSettings: Partial<Settings> | null = null;

jest.mock('../../context/AppContext', () => ({
  useApp: () => ({ state: { settings: mockSettings } }),
}));

describe('agentPayEnabled', () => {
  it('is on only for an explicit true', () => {
    expect(agentPayEnabled(null)).toBe(false);
    expect(agentPayEnabled({} as Settings)).toBe(false);
    expect(agentPayEnabled({ feature_flags: {} } as Settings)).toBe(false);
    expect(agentPayEnabled({ feature_flags: { agent_pay_delegation: false } } as Settings)).toBe(
      false
    );
    expect(agentPayEnabled({ feature_flags: { agent_pay_delegation: true } } as Settings)).toBe(
      true
    );
  });
});

function renderRoute(path = '/payment-gateways/gw-1') {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route
          path="/payment-gateways/:id"
          element={
            <AgentPayRoute>
              <div data-testid="flagged-page" />
            </AgentPayRoute>
          }
        />
        <Route path="/connections" element={<div data-testid="connections" />} />
      </Routes>
    </MemoryRouter>
  );
}

describe('AgentPayRoute', () => {
  it('renders nothing, and does not redirect, while the settings load', () => {
    mockSettings = null;
    renderRoute();
    expect(screen.queryByTestId('flagged-page')).not.toBeInTheDocument();
    expect(screen.queryByTestId('connections')).not.toBeInTheDocument();
  });

  it('renders the page while agent-pay is on', () => {
    mockSettings = { feature_flags: { agent_pay_delegation: true } };
    renderRoute();
    expect(screen.getByTestId('flagged-page')).toBeInTheDocument();
  });

  it('redirects to Connections while agent-pay is off', () => {
    mockSettings = { feature_flags: {} };
    renderRoute();
    expect(screen.queryByTestId('flagged-page')).not.toBeInTheDocument();
    expect(screen.getByTestId('connections')).toBeInTheDocument();
  });
});

describe('workloadGrantsEnabled', () => {
  it('is on only for an explicit true', () => {
    expect(workloadGrantsEnabled(null)).toBe(false);
    expect(workloadGrantsEnabled({ feature_flags: {} } as Settings)).toBe(false);
    expect(
      workloadGrantsEnabled({ feature_flags: { workload_authorization_grants: false } } as Settings)
    ).toBe(false);
    expect(
      workloadGrantsEnabled({ feature_flags: { workload_authorization_grants: true } } as Settings)
    ).toBe(true);
  });
});

describe('WorkloadGrantsRoute', () => {
  const renderEditor = () =>
    render(
      <MemoryRouter initialEntries={['/workload-issuers/new']}>
        <Routes>
          <Route
            path="/workload-issuers/new"
            element={
              <WorkloadGrantsRoute>
                <div data-testid="flagged-page" />
              </WorkloadGrantsRoute>
            }
          />
          <Route path="/credentials" element={<div data-testid="credentials" />} />
        </Routes>
      </MemoryRouter>
    );

  it('renders nothing, and does not redirect, while the settings load', () => {
    mockSettings = null;
    renderEditor();
    expect(screen.queryByTestId('flagged-page')).not.toBeInTheDocument();
    expect(screen.queryByTestId('credentials')).not.toBeInTheDocument();
  });

  it('renders the editor while grants are on, and goes to Credentials while they are off', () => {
    mockSettings = { feature_flags: { workload_authorization_grants: true } };
    const { unmount } = renderEditor();
    expect(screen.getByTestId('flagged-page')).toBeInTheDocument();
    unmount();

    mockSettings = { feature_flags: {} };
    renderEditor();
    expect(screen.queryByTestId('flagged-page')).not.toBeInTheDocument();
    expect(screen.getByTestId('credentials')).toBeInTheDocument();
  });
});

describe('connectionsPermissions', () => {
  it('admits a payment-gateways-only caller only while agent-pay is on, and a trust-agents-only caller always', () => {
    expect(connectionsPermissions(true)).toEqual([
      'gateways.view',
      'payment_gateways.view',
      'vta_connections.view',
    ]);
    expect(connectionsPermissions(false)).toEqual(['gateways.view', 'vta_connections.view']);
  });
});

describe('the settings used when they cannot be loaded', () => {
  it('load, so pages waiting for them render, with agent-pay off', () => {
    const { FALLBACK_SETTINGS } = jest.requireActual('../../context/AppContext');
    expect(FALLBACK_SETTINGS).not.toBeNull();
    expect(agentPayEnabled(FALLBACK_SETTINGS)).toBe(false);
  });
});
