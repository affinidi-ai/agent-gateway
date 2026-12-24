import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { apiClient } from '../../api';
import { PageTitleProvider } from '../../context/PageTitleContext';
import EditWorkloadIssuerPage from '../EditWorkloadIssuerPage';

let mockGranted = new Set<string>();
jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => mockGranted.has(p), loading: false }),
}));

jest.mock('../../api', () => ({
  apiClient: {
    fetch: jest.fn(),
    listSurfaces: jest.fn(),
  },
}));

const ok = (data: unknown) =>
  Promise.resolve({
    ok: true,
    status: 200,
    statusText: 'OK',
    json: () => Promise.resolve(data),
    text: () => Promise.resolve(JSON.stringify(data)),
  });

const refused = (status: number, error: string) =>
  Promise.resolve({
    ok: false,
    status,
    statusText: 'Conflict',
    json: () => Promise.resolve({ error }),
    text: () => Promise.resolve(JSON.stringify({ error })),
  });

const storedIssuer = {
  id: 'wi-1',
  name: 'Claude Tag',
  issuer: 'https://identity.anthropic.com/agents',
  jwks_source: { type: 'remote', jwks_uri: 'https://identity.anthropic.com/agents/jwks.json' },
  required_claim: { name: 'tenant', value: 'org_1' },
  accept_untyped_grants: true,
  allowed_resources: ['https://gateway.example/mcp/alpha', 'https://elsewhere.example/mcp'],
  allowed_scopes: ['read'],
  max_ttl_secs: null,
  created_at: '2026-12-10T00:00:00Z',
  updated_at: '2026-12-10T00:00:00Z',
};

const surfaces = [
  { name: 'Alpha', mcp_http: { authorization: { resource: 'https://gateway.example/mcp/alpha' } } },
  { name: 'Beta', mcp_http: { authorization: { resource: 'https://gateway.example/mcp/beta' } } },
];

const Where = () => <div data-testid="where">{useLocation().pathname + useLocation().search}</div>;

const renderPage = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <PageTitleProvider>
        <Routes>
          <Route path="/workload-issuers/new" element={<EditWorkloadIssuerPage />} />
          <Route path="/workload-issuers/:id" element={<EditWorkloadIssuerPage />} />
          <Route path="/credentials" element={<Where />} />
        </Routes>
      </PageTitleProvider>
    </MemoryRouter>
  );

const sent = (method: string) => {
  const call = (apiClient.fetch as jest.Mock).mock.calls.find(
    ([, init]: [string, RequestInit | undefined]) => init?.method === method
  );
  expect(call).toBeDefined();
  return { url: call[0] as string, body: JSON.parse(call[1].body as string) };
};

const type = (testId: string, value: string) =>
  fireEvent.change(screen.getByTestId(testId), { target: { value } });

describe('EditWorkloadIssuerPage', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockGranted = new Set(['workload_issuers.edit', 'surfaces.view']);
    (apiClient.listSurfaces as jest.Mock).mockResolvedValue(surfaces);
    (apiClient.fetch as jest.Mock).mockImplementation(() => ok(storedIssuer));
  });

  it('creates a workload issuer for an Access Point picked from the list', async () => {
    renderPage('/workload-issuers/new');
    type('workload-issuer-editor-name-input', 'Managed Agents');
    type('workload-issuer-editor-issuer-input', 'https://identity.anthropic.com/issuers/iss_abc');
    type(
      'workload-issuer-editor-jwks-uri-input',
      'https://identity.anthropic.com/issuers/iss_abc/jwks.json'
    );
    const select = await screen.findByTestId('workload-issuer-editor-resource-select');
    fireEvent.change(select, { target: { value: 'https://gateway.example/mcp/beta' } });
    type('workload-issuer-editor-scopes-input', 'read');
    fireEvent.click(screen.getByTestId('workload-issuer-editor-save-button'));

    await waitFor(() =>
      expect(screen.getByTestId('where')).toHaveTextContent('/credentials?tab=workload-issuers')
    );
    const { url, body } = sent('POST');
    expect(url).toBe('/api/v1/sts/workload-issuers');
    expect(body).toEqual({
      name: 'Managed Agents',
      issuer: 'https://identity.anthropic.com/issuers/iss_abc',
      jwks_source: {
        type: 'remote',
        jwks_uri: 'https://identity.anthropic.com/issuers/iss_abc/jwks.json',
      },
      required_claim: null,
      accept_untyped_grants: false,
      allowed_resources: ['https://gateway.example/mcp/beta'],
      allowed_scopes: ['read'],
      max_ttl_secs: null,
    });
  });

  it('opens a stored issuer, names a listed resource and keeps an unlisted one, and saves it in place', async () => {
    renderPage('/workload-issuers/wi-1');

    expect(await screen.findByTestId('workload-issuer-editor-name-input')).toHaveValue(
      'Claude Tag'
    );
    expect(screen.getByTestId('workload-issuer-editor-require-claim-switch')).toBeChecked();
    expect(screen.getByTestId('workload-issuer-editor-claim-value-input')).toHaveValue('org_1');
    expect(screen.getByTestId('workload-issuer-editor-untyped-switch')).toBeChecked();
    const listed = await screen.findByTestId('workload-issuer-editor-resources');
    await waitFor(() => expect(listed).toHaveTextContent('Alpha'));
    expect(listed).toHaveTextContent('Not an Access Point this gateway lists');

    fireEvent.click(screen.getByTestId('workload-issuer-editor-remove-resource-button-1'));
    fireEvent.click(screen.getByTestId('workload-issuer-editor-untyped-switch'));
    fireEvent.click(screen.getByTestId('workload-issuer-editor-save-button'));

    await screen.findByTestId('where');
    const { url, body } = sent('PUT');
    expect(url).toBe('/api/v1/sts/workload-issuers/wi-1');
    expect(body.allowed_resources).toEqual(['https://gateway.example/mcp/alpha']);
    expect(body.accept_untyped_grants).toBe(false);
    expect(body.required_claim).toEqual({ name: 'tenant', value: 'org_1' });
  });

  it("shows the gateway's refusal and stays on the page", async () => {
    (apiClient.fetch as jest.Mock).mockImplementation((_url: string, init?: RequestInit) =>
      init?.method === 'PUT'
        ? refused(409, 'another workload issuer already accepts grants from this issuer')
        : ok(storedIssuer)
    );
    renderPage('/workload-issuers/wi-1');
    fireEvent.click(await screen.findByTestId('workload-issuer-editor-save-button'));

    expect(await screen.findByTestId('workload-issuer-editor-error')).toHaveTextContent(
      'another workload issuer already accepts grants from this issuer (409)'
    );
    expect(screen.queryByTestId('where')).toBeNull();
  });

  it('refuses to save without a resource, before asking the gateway', async () => {
    renderPage('/workload-issuers/new');
    type('workload-issuer-editor-name-input', 'Managed Agents');
    type('workload-issuer-editor-issuer-input', 'https://identity.anthropic.com/issuers/iss_abc');
    type(
      'workload-issuer-editor-jwks-uri-input',
      'https://identity.anthropic.com/issuers/iss_abc/jwks.json'
    );
    fireEvent.click(screen.getByTestId('workload-issuer-editor-save-button'));

    expect(await screen.findByTestId('workload-issuer-editor-error')).toHaveTextContent(
      /at least one MCP Access Point/
    );
    expect(
      (apiClient.fetch as jest.Mock).mock.calls.some(([, init]) => init?.method === 'POST')
    ).toBe(false);
  });

  it('adds a typed resource and offers no Access Points or URI check without the permissions', async () => {
    mockGranted = new Set(['workload_issuers.edit']);
    renderPage('/workload-issuers/new');

    expect(screen.queryByTestId('workload-issuer-editor-resource-select')).toBeNull();
    expect(screen.queryByTestId('workload-issuer-editor-check-jwks-button')).toBeNull();
    expect(apiClient.listSurfaces).not.toHaveBeenCalled();

    type('workload-issuer-editor-resource-input', ' https://gateway.example/mcp/typed ');
    fireEvent.click(screen.getByTestId('workload-issuer-editor-add-resource-button'));
    expect(screen.getByTestId('workload-issuer-editor-resources')).toHaveTextContent(
      'https://gateway.example/mcp/typed'
    );
  });
});

describe('a workload issuer that fails to load', () => {
  it('offers a retry and no form to save', async () => {
    mockGranted = new Set(['workload_issuers.edit']);
    (apiClient.fetch as jest.Mock).mockReset();
    (apiClient.fetch as jest.Mock)
      .mockImplementationOnce(() => refused(500, 'the store is down'))
      .mockImplementation(() => ok(storedIssuer));
    renderPage('/workload-issuers/wi-1');

    fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));

    expect(await screen.findByDisplayValue('Claude Tag')).toBeInTheDocument();
  });

  it('does not show the form while it is failed', async () => {
    mockGranted = new Set(['workload_issuers.edit']);
    (apiClient.fetch as jest.Mock).mockReset();
    (apiClient.fetch as jest.Mock).mockImplementation(() => refused(500, 'the store is down'));
    renderPage('/workload-issuers/wi-1');

    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByTestId('workload-issuer-editor-name-input')).not.toBeInTheDocument();
  });
});
