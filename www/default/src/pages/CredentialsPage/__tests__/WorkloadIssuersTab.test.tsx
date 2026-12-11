import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { apiClient } from '../../../api';
import WorkloadIssuersTab from '../WorkloadIssuersTab';

let mockGranted = new Set<string>();
jest.mock('../../../context/PermissionsContext', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => mockGranted.has(p), loading: false }),
}));

jest.mock('../../../api', () => ({
  apiClient: { fetch: jest.fn() },
}));

const ok = (data: unknown) =>
  Promise.resolve({
    ok: true,
    status: 200,
    statusText: 'OK',
    json: () => Promise.resolve(data),
    text: () => Promise.resolve(JSON.stringify(data)),
  });

const failed = (status: number) =>
  Promise.resolve({
    ok: false,
    status,
    statusText: 'Internal Server Error',
    json: () => Promise.resolve({ error: 'Internal server error' }),
    text: () => Promise.resolve(JSON.stringify({ error: 'Internal server error' })),
  });

const issuer = (id: string, changes: Record<string, unknown> = {}) => ({
  id,
  name: `Platform ${id}`,
  issuer: `https://${id}.platform.example`,
  jwks_source: { type: 'remote', jwks_uri: `https://${id}.platform.example/jwks.json` },
  required_claim: null,
  accept_untyped_grants: false,
  allowed_resources: ['https://gateway.example/mcp/alpha'],
  allowed_scopes: [],
  max_ttl_secs: null,
  created_at: '2026-12-10T00:00:00Z',
  updated_at: '2026-12-10T00:00:00Z',
  ...changes,
});

const Where = () => <div data-testid="where">{useLocation().pathname}</div>;

const renderTab = (search = '') =>
  render(
    <MemoryRouter initialEntries={['/credentials']}>
      <Routes>
        <Route path="/credentials" element={<WorkloadIssuersTab externalSearchTerm={search} />} />
        <Route path="*" element={<Where />} />
      </Routes>
    </MemoryRouter>
  );

describe('WorkloadIssuersTab', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockGranted = new Set([
      'workload_issuers.view',
      'workload_issuers.edit',
      'workload_issuers.delete',
    ]);
  });

  it('lists each issuer with whom it accepts, its access and its lifetime', async () => {
    (apiClient.fetch as jest.Mock).mockImplementation(() =>
      ok([
        issuer('managed', { allowed_scopes: ['read', 'write'], max_ttl_secs: 120 }),
        issuer('tag', {
          required_claim: { name: 'tenant', value: 'org_1' },
          accept_untyped_grants: true,
        }),
      ])
    );
    renderTab();

    const managed = await screen.findByTestId('workload-issuer-row-managed');
    expect(managed).toHaveTextContent('Every agent of this issuer');
    expect(managed).toHaveTextContent('Scopes2');
    expect(managed).toHaveTextContent('120 s');
    const tag = screen.getByTestId('workload-issuer-row-tag');
    expect(tag).toHaveTextContent('tenant = org_1');
    expect(tag).toHaveTextContent('Untyped grants');
    expect(tag).toHaveTextContent('Scopesnone');
    expect(tag).toHaveTextContent('Default');
  });

  it('filters by name, issuer or required claim value', async () => {
    (apiClient.fetch as jest.Mock).mockImplementation(() =>
      ok([
        issuer('managed'),
        issuer('tag', { required_claim: { name: 'tenant', value: 'org_77' } }),
      ])
    );
    renderTab('ORG_77');

    expect(await screen.findByTestId('workload-issuer-row-tag')).toBeInTheDocument();
    expect(screen.queryByTestId('workload-issuer-row-managed')).toBeNull();
  });

  it('says what a workload issuer is when there are none', async () => {
    (apiClient.fetch as jest.Mock).mockImplementation(() => ok([]));
    renderTab();

    expect(await screen.findByText('No workload issuers yet')).toBeInTheDocument();
  });

  it('shows an answer that is not a list as a failed read', async () => {
    (apiClient.fetch as jest.Mock).mockImplementation(() => ok({ issuers: [] }));
    renderTab();

    expect(await screen.findByTestId('workload-issuers-error')).toHaveTextContent(
      'something other than a list of workload issuers'
    );
  });

  it('shows a failed read with a Retry that reads again', async () => {
    (apiClient.fetch as jest.Mock)
      .mockImplementationOnce(() => failed(500))
      .mockImplementation(() => ok([issuer('managed')]));
    renderTab();

    expect(await screen.findByTestId('workload-issuers-error')).toHaveTextContent(
      'Internal server error (500)'
    );
    fireEvent.click(screen.getByTestId('workload-issuers-retry-button'));
    expect(await screen.findByTestId('workload-issuer-row-managed')).toBeInTheDocument();
  });

  it('deletes an issuer on the second click', async () => {
    (apiClient.fetch as jest.Mock).mockImplementation(() => ok([issuer('managed')]));
    renderTab();

    const remove = await screen.findByTestId('workload-issuer-delete-button-managed');
    fireEvent.click(remove);
    expect(
      (apiClient.fetch as jest.Mock).mock.calls.some(([, init]) => init?.method === 'DELETE')
    ).toBe(false);
    fireEvent.click(remove);

    await waitFor(() => expect(screen.queryByTestId('workload-issuer-row-managed')).toBeNull());
    expect(apiClient.fetch).toHaveBeenCalledWith('/api/v1/sts/workload-issuers/managed', {
      method: 'DELETE',
    });
  });

  it('opens an issuer in the editor, and offers no changes to a viewer', async () => {
    (apiClient.fetch as jest.Mock).mockImplementation(() => ok([issuer('managed')]));
    const { unmount } = renderTab();
    fireEvent.click(await screen.findByTestId('workload-issuer-row-managed'));
    expect(screen.getByTestId('where')).toHaveTextContent('/workload-issuers/managed');
    unmount();

    mockGranted = new Set(['workload_issuers.view']);
    renderTab();
    expect(await screen.findByTestId('workload-issuer-row-managed')).toBeInTheDocument();
    expect(screen.queryByTestId('workload-issuers-add-button')).toBeNull();
    expect(screen.queryByTestId('workload-issuer-edit-button-managed')).toBeNull();
    expect(screen.queryByTestId('workload-issuer-delete-button-managed')).toBeNull();
  });
});
