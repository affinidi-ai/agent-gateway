import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, useLocation } from 'react-router-dom';
import CredentialsPage from '../CredentialsPage';

let mockGranted = new Set<string>();
jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => mockGranted.has(p), loading: false }),
}));
jest.mock('../SettingsPage/StrategiesTab', () => () => <div data-testid="strategies-tab" />);
jest.mock('../SettingsPage/CredentialProvidersTab', () => () => (
  <div data-testid="providers-tab" />
));
jest.mock('../CredentialsPage/CredentialTokensTab', () => () => <div data-testid="tokens-tab" />);
jest.mock('../CredentialsPage/DelegatedAccessTab', () => () => <div data-testid="delegated-tab" />);
jest.mock('../CredentialsPage/useDelegationVault', () => ({
  useDelegationVault: () => ({ tokens: [], providers: {}, loading: false, vaultError: null }),
}));
jest.mock('../CredentialsPage/StsClientsTab', () => () => <div data-testid="sts-tab" />);
jest.mock('../CredentialsPage/WorkloadIssuersTab', () => () => (
  <div data-testid="workload-issuers-tab" />
));
let mockGrantsOn = true;
jest.mock('../../utils/featureFlags', () => ({
  useWorkloadGrantsFlag: () => ({ enabled: mockGrantsOn, loaded: true }),
}));

const Search = () => <div data-testid="search">{useLocation().search}</div>;

const visit = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <CredentialsPage />
      <Search />
    </MemoryRouter>
  );

afterEach(() => {
  mockGranted = new Set();
  mockGrantsOn = true;
});

describe('CredentialsPage tab permissions', () => {
  it('opens on Credential Providers for credential_providers.view without settings.view', () => {
    mockGranted = new Set(['credential_providers.view']);
    visit('/credentials');

    expect(screen.getByTestId('credentials-credential-providers-tab-trigger')).toHaveAttribute(
      'aria-selected',
      'true'
    );
    expect(screen.getByTestId('providers-tab')).toBeInTheDocument();
    expect(screen.queryByTestId('credentials-jwt-verification-tab-trigger')).toBeNull();
    expect(screen.queryByTestId('credentials-credential-tokens-tab-trigger')).toBeNull();
    expect(screen.queryByTestId('credentials-delegated-access-tab-trigger')).toBeNull();
  });

  it('leaves the Delegated Access tab for a user without delegation_vault.view', () => {
    mockGranted = new Set(['settings.view', 'credential_providers.view']);
    visit('/credentials?tab=delegated-access');

    expect(screen.queryByTestId('delegated-tab')).toBeNull();
    expect(screen.queryByTestId('credentials-credential-tokens-tab-trigger')).toBeNull();
    expect(screen.getByTestId('search')).toHaveTextContent('?tab=jwt-verification');
  });

  it('shows the vault tabs, and no others, for delegation_vault.view alone', () => {
    mockGranted = new Set(['delegation_vault.view']);
    visit('/credentials');

    expect(screen.getByTestId('credentials-credential-tokens-tab-trigger')).toHaveAttribute(
      'aria-selected',
      'true'
    );
    expect(screen.getByTestId('credentials-delegated-access-tab-trigger')).toBeInTheDocument();
    expect(screen.queryByTestId('credentials-jwt-verification-tab-trigger')).toBeNull();
    expect(screen.queryByTestId('credentials-credential-providers-tab-trigger')).toBeNull();
  });

  it('opens on JWT Verification for settings.view', () => {
    mockGranted = new Set(['settings.view', 'credential_providers.view']);
    visit('/credentials');

    expect(screen.getByTestId('credentials-jwt-verification-tab-trigger')).toHaveAttribute(
      'aria-selected',
      'true'
    );
  });

  it('opens the Workload Issuers tab for workload_issuers.view', () => {
    mockGranted = new Set(['settings.view', 'workload_issuers.view']);
    visit('/credentials?tab=workload-issuers');

    expect(screen.getByTestId('credentials-workload-issuers-tab-trigger')).toHaveAttribute(
      'aria-selected',
      'true'
    );
    expect(screen.getByTestId('workload-issuers-tab')).toBeInTheDocument();
  });

  it('opens on Workload Issuers for a user who may view only those', () => {
    mockGranted = new Set(['workload_issuers.view']);
    visit('/credentials');

    expect(screen.getByTestId('credentials-workload-issuers-tab-trigger')).toHaveAttribute(
      'aria-selected',
      'true'
    );
  });

  it('hides the Workload Issuers tab while workload_authorization_grants is off, whatever the permissions', () => {
    mockGrantsOn = false;
    mockGranted = new Set(['settings.view', 'workload_issuers.view']);
    visit('/credentials?tab=workload-issuers');

    expect(screen.queryByTestId('credentials-workload-issuers-tab-trigger')).toBeNull();
    expect(screen.queryByTestId('workload-issuers-tab')).toBeNull();
    expect(screen.getByTestId('search')).toHaveTextContent('?tab=jwt-verification');
  });

  it('leaves the Workload Issuers tab for a user without workload_issuers.view', () => {
    mockGranted = new Set(['settings.view', 'sts_clients.view']);
    visit('/credentials?tab=workload-issuers');

    expect(screen.queryByTestId('credentials-workload-issuers-tab-trigger')).toBeNull();
    expect(screen.queryByTestId('workload-issuers-tab')).toBeNull();
    expect(screen.getByTestId('search')).toHaveTextContent('?tab=jwt-verification');
  });

  it('leaves the Credential Providers tab for a user without credential_providers.view', () => {
    mockGranted = new Set(['settings.view']);
    visit('/credentials?tab=credential-providers');

    expect(screen.queryByTestId('credentials-credential-providers-tab-trigger')).toBeNull();
    expect(screen.queryByTestId('providers-tab')).toBeNull();
    expect(screen.getByTestId('search')).toHaveTextContent('?tab=jwt-verification');
  });
});
