import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import EditIssuerPage from '../EditIssuerPage';
import { apiClient } from '../../api';

jest.mock('../../api', () => ({
  apiClient: {
    get: jest.fn(),
    put: jest.fn(),
    post: jest.fn(),
    delete: jest.fn(),
    fetch: jest.fn(),
    listTrustRegistries: jest.fn(),
    getGatewayDidDocument: jest.fn(),
  },
}));
jest.mock('../../hooks/useSafeNavigate', () => ({
  useSafeNavigate: () => ({ navigate: jest.fn() }),
}));
jest.mock('../../utils/toaster', () => ({ showToast: jest.fn() }));
jest.mock('../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({ hasPermission: () => true }),
}));

const api = apiClient as unknown as Record<string, jest.Mock>;

const GATEWAY_DID = 'did:web:gateway.example';
const ADMIN_DID = 'did:peer:2.Ez6LSgatewayadmindidforthisregistry';

const registryBase = {
  description: '',
  status: 'active',
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z',
};

const CONNECTION_POINT = {
  ...registryBase,
  id: 'tr-cp',
  name: 'Connection point registry',
  transport: 'connection_point',
  oob_url: 'https://cp.example/oob',
  main_did: 'did:web:cp-registry.example',
  our_did: 'did:peer:2.cp',
  connection_status: 'connected',
};

const ADMIN = {
  ...registryBase,
  id: 'tr-admin',
  name: 'OSS registry',
  transport: 'admin_did',
  oob_url: '',
  registry_did: 'did:web:oss-registry.example',
  mediator_did: 'did:web:mediator.example',
  our_did: ADMIN_DID,
  connection_status: 'connected',
};

const TENANT_ADMIN = {
  ...ADMIN,
  id: 'tr-tenant-admin',
  name: "A tenant's OSS registry",
  tenant_id: 'tenant-a',
  our_did: 'did:peer:2.Ez6LStenantsadmindid',
};

const open = async (registries: unknown[] = [CONNECTION_POINT, ADMIN]) => {
  api.get.mockResolvedValue({ data: undefined });
  api.post.mockResolvedValue({ data: {} });
  api.listTrustRegistries.mockResolvedValue(registries);
  api.getGatewayDidDocument.mockResolvedValue({ id: GATEWAY_DID });
  api.fetch.mockImplementation((url: string) =>
    Promise.resolve({
      ok: true,
      json: () =>
        Promise.resolve(
          url.includes('/vta/status') ? { default_resolution: { backend: 'local' } } : []
        ),
    })
  );
  render(
    <MemoryRouter initialEntries={['/issuers/new']}>
      <Routes>
        <Route path="/issuers/:id" element={<EditIssuerPage embeddedId="new" />} />
      </Routes>
    </MemoryRouter>
  );
  await screen.findByRole('option', { name: 'OSS registry' });
  await waitFor(() => expect(api.getGatewayDidDocument).toHaveBeenCalled());
};

const pickRegistry = (did: string) =>
  fireEvent.change(screen.getByLabelText('Trust Registry'), { target: { value: did } });
const authority = () => screen.getByTestId('issuer-authority-did-input');

describe('EditIssuerPage authority for a trust registry', () => {
  beforeEach(() => jest.resetAllMocks());

  it("fills in the gateway's DID for a connection point registry", async () => {
    await open();
    pickRegistry('did:web:cp-registry.example');

    await waitFor(() => expect(authority()).toHaveValue(GATEWAY_DID));
    expect(screen.queryByTestId('issuer-authority-did-admin-hint')).not.toBeInTheDocument();
    expect(screen.queryByTestId('issuer-authority-did-admin-warning')).not.toBeInTheDocument();
  });

  it("fills in the registry's admin DID for an admin DID registry and says why", async () => {
    await open();
    pickRegistry('did:web:oss-registry.example');

    expect(authority()).toHaveValue(ADMIN_DID);
    expect(screen.getByTestId('issuer-authority-did-admin-hint')).toHaveTextContent(
      'ADMIN_AUTHORITIES'
    );
    expect(screen.queryByTestId('issuer-authority-did-admin-warning')).not.toBeInTheDocument();
  });

  it("uses the appliance-wide registry's admin DID and never offers another tenant's registry", async () => {
    await open([
      { ...TENANT_ADMIN, connection_status: 'connected' },
      { ...ADMIN, connection_status: 'failed' },
    ]);
    pickRegistry('did:web:oss-registry.example');

    expect(authority()).toHaveValue(ADMIN_DID);
    expect(
      screen.queryByRole('option', { name: "A tenant's OSS registry" })
    ).not.toBeInTheDocument();
  });

  it('follows a registry change while the authority was not typed', async () => {
    await open();
    pickRegistry('did:web:oss-registry.example');
    expect(authority()).toHaveValue(ADMIN_DID);

    pickRegistry('did:web:cp-registry.example');

    expect(authority()).toHaveValue(GATEWAY_DID);
  });

  it('warns, without blocking the save, when another authority is typed for an admin DID registry', async () => {
    await open();
    pickRegistry('did:web:oss-registry.example');

    fireEvent.change(authority(), { target: { value: 'did:web:authority.example' } });

    expect(screen.getByTestId('issuer-authority-did-admin-warning')).toHaveTextContent(
      'ADMIN_AUTHORITIES'
    );
    pickRegistry('did:web:cp-registry.example');
    expect(authority()).toHaveValue('did:web:authority.example');
    expect(screen.queryByTestId('issuer-authority-did-admin-warning')).not.toBeInTheDocument();

    pickRegistry('did:web:oss-registry.example');
    fireEvent.change(screen.getByLabelText('Issuer Name'), { target: { value: 'Research' } });
    fireEvent.change(screen.getByLabelText('Issuer Description'), {
      target: { value: 'Research team' },
    });
    fireEvent.click(screen.getByTestId('issuer-editor-save-button'));

    await waitFor(() => expect(api.post).toHaveBeenCalled());
    expect(api.post).toHaveBeenCalledWith(
      '/issuers',
      expect.objectContaining({
        trust_registry_did: 'did:web:oss-registry.example',
        authority_did: 'did:web:authority.example',
      })
    );
  });

  it("sends the registry's admin DID as the authority when it was left as filled in", async () => {
    await open();
    pickRegistry('did:web:oss-registry.example');
    fireEvent.change(screen.getByLabelText('Issuer Name'), { target: { value: 'Research' } });
    fireEvent.change(screen.getByLabelText('Issuer Description'), {
      target: { value: 'Research team' },
    });

    fireEvent.click(screen.getByTestId('issuer-editor-save-button'));

    await waitFor(() => expect(api.post).toHaveBeenCalled());
    expect(api.post).toHaveBeenCalledWith('/issuers', {
      name: 'Research',
      description: 'Research team',
      trust_registry_did: 'did:web:oss-registry.example',
      authority_did: ADMIN_DID,
    });
  });
});
