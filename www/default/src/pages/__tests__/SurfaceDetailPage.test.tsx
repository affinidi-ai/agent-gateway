import React from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import SurfaceDetailPage from '../SurfaceDetailPage';
import { ApiError, apiClient } from '../../api';
import type { AgentSurface } from '../../api';
import {
  closeKeptToast,
  showKeepOpenWarningToast,
  showSuccessCountdownToast,
  showToast,
  showUndoToast,
} from '../../utils/toaster';
import { DraftOwnerProvider } from '../../context/DraftOwnerContext';
import {
  listDrafts,
  readDraft,
  savedSurfaceFingerprint,
  writeDraft,
} from '../../utils/surfaceDrafts';
import { formatDateTime } from '../../utils/stringUtils';
import { runNavGuard } from '../../utils/navGuard';

jest.mock('../../utils/toaster', () => ({
  ...jest.requireActual('../../utils/toaster'),
  showToast: jest.fn(),
  showKeepOpenWarningToast: jest.fn(),
  showSuccessCountdownToast: jest.fn(),
  showUndoToast: jest.fn(),
  closeKeptToast: jest.fn(),
}));

const keepOpenToast = showKeepOpenWarningToast as jest.Mock;
const successToast = showSuccessCountdownToast as jest.Mock;
const closeKept = closeKeptToast as jest.Mock;
jest.mock('../../components/surface-builder/SurfaceCanvas', () => ({
  getIncompleteReason: () => null,
}));
let mockDeniedPermission: string | null = null;
jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({
    hasPermission: (permission: string) => permission !== mockDeniedPermission,
    loading: false,
  }),
}));
jest.mock('../../context/PageTitleContext', () => ({ usePageTitle: () => undefined }));
jest.mock('../../context/AppContext', () => ({
  useApp: () => ({ getCurrentStats: () => null }),
}));
jest.mock('../../components/surface-builder/hooks/useSurfacePolicyDefinitions', () => ({
  useSurfacePolicyDefinitions: () => ({ status: 'loaded', ids: new Set<string>() }),
}));
jest.mock('../../components/surface-builder/hooks/useSurfaceBuilder', () => {
  const actual = jest.requireActual('../../components/surface-builder/hooks/useSurfaceBuilder');
  return {
    ...actual,
    useSurfaceBuilder: (...args: unknown[]) => {
      const builder = actual.useSurfaceBuilder(...args);
      return {
        ...builder,
        hasIncompleteNodes: false,
        hasValidationErrors: false,
        hasDependencyErrors: false,
        dependencyErrors: [],
        state: {
          ...builder.state,
          nodes: builder.state.nodes.map((n: object) => ({ ...n, configured: true })),
        },
      };
    },
  };
});
jest.mock(
  '../../components/surface-builder/SurfaceFormShell',
  () => (props: any) => MockSurfaceFormShell(props)
);

function MockSurfaceFormShell(props: any) {
  const accessPoint = () => props.builder.state.nodes.find((n: any) => n.id === 'access-point');
  const setPublic = (value: boolean) => {
    props.builder.handleNodeUpdate('access-point', { ...accessPoint().config, public: value });
  };
  const fillRouteParts = () => {
    props.builder.handleNodeUpdate('access-point', {
      ...accessPoint().config,
      route_prefix: '/agents',
      route_suffix: 'a',
    });
  };
  return (
    <div>
      {props.editorHeader}
      {props.topBanner}
      <output data-testid="changed-node-ids">{(props.changedNodeIds ?? []).join(',')}</output>
      <output data-testid="meta-warnings">{(props.saveWarnings ?? []).join('|')}</output>
      <button onClick={() => setPublic(true)}>Turn on Public access</button>
      <button onClick={() => setPublic(false)}>Close Access Point</button>
      <button onClick={fillRouteParts}>Fill in the route parts</button>
      <button onClick={() => props.setMeta.setDescription('edited')}>Edit the description</button>
      <button
        onClick={() => {
          const { public: _public, ...config } = accessPoint().config;
          props.builder.handleNodeUpdate('access-point', config);
        }}
      >
        Undo Public access
      </button>
      <button onClick={() => props.setJsonOverride('{ "name": ')}>Type unfinished config</button>
      <button
        onClick={() => {
          const target = props.builder.state.nodes.find((n: any) => n.id === 'target');
          props.builder.handleNodeUpdate('target', { ...target.config, target_auth_secret_id: '' });
        }}
      >
        Clear the Target authentication secret
      </button>
      <button
        onClick={() => {
          const target = props.builder.state.nodes.find((n: any) => n.id === 'target');
          props.builder.handleNodeUpdate('target', {
            ...target.config,
            target_auth_enabled: false,
          });
        }}
      >
        Turn off Target authentication
      </button>
      <output data-testid="config-text">{props.jsonOverride ?? ''}</output>
      <output data-testid="config-error">{props.jsonError ?? ''}</output>
      <output data-testid="access-point-route-suffix">
        {String(accessPoint()?.config?.route_suffix)}
      </output>
      <output data-testid="access-point-notice">{props.accessPointNotice ?? ''}</output>
      <output data-testid="legacy-access-point">{String(props.legacyAccessPoint)}</output>
      <output data-testid="access-point-public">
        {String(
          props.builder.state.nodes.find((n: any) => n.id === 'access-point')?.config?.public
        )}
      </output>
      <output data-testid="selected-node-type">
        {props.builder.state.nodes.find((n: any) => n.id === props.builder.state.selectedNodeId)
          ?.type ?? ''}
      </output>
      {props.manageActions}
    </div>
  );
}

function LocationProbe() {
  const location = useLocation();
  const navigate = useNavigate();
  return (
    <>
      <output data-testid="location-state">{JSON.stringify(location.state)}</output>
      <output data-testid="location-url">{`${location.pathname}${location.search}${location.hash}`}</output>
      <button onClick={() => navigate('/surfaces/s2')}>Open another surface</button>
    </>
  );
}

const surface = {
  surface_id: 's1',
  name: 'agent',
  status: 'active',
  access_point: { listen_address: 'https://gw.example', route: '/agents/a', protocol: 'a2a' },
  target: { endpoint: 'https://agent.example' },
} as unknown as AgentSurface;

const createWarning =
  "Transit Point 'crm' serves callers it does not authenticate and is reachable from other hosts: 0.0.0.0:8080";

const renderAt = (state: unknown, search = '', hash = '') =>
  render(
    <MemoryRouter initialEntries={[{ pathname: '/surfaces/s1', search, hash, state }]}>
      <Routes>
        <Route
          path="/surfaces/:surfaceId"
          element={
            <>
              <SurfaceDetailPage />
              <LocationProbe />
            </>
          }
        />
      </Routes>
    </MemoryRouter>
  );

beforeEach(() => {
  jest.restoreAllMocks();
  (showToast as jest.Mock).mockReset();
  keepOpenToast.mockReset();
  successToast.mockReset();
  closeKept.mockReset();
  jest.spyOn(apiClient, 'getSurface').mockResolvedValue(surface);
});

describe('SurfaceDetailPage save warnings', () => {
  it('shows the warnings a create carried here, then clears them from the route state', async () => {
    renderAt({ saveWarnings: [createWarning] });
    await screen.findByTestId('meta-warnings');

    expect(screen.getByTestId('meta-warnings')).toHaveTextContent(createWarning);
    expect(screen.getByTestId('location-state')).toHaveTextContent('null');
  });

  it('keeps the query string and hash when it clears the route state', async () => {
    renderAt({ saveWarnings: [createWarning] }, '?tab=elements', '#crm');
    await screen.findByTestId('meta-warnings');

    expect(screen.getByTestId('location-state')).toHaveTextContent('null');
    expect(screen.getByTestId('location-url')).toHaveTextContent('/surfaces/s1?tab=elements#crm');
  });

  it('does not show one surface warnings on another surface', async () => {
    renderAt({ saveWarnings: [createWarning] });
    await screen.findByTestId('meta-warnings');
    expect(screen.getByTestId('meta-warnings')).toHaveTextContent(createWarning);

    fireEvent.click(screen.getByText('Open another surface'));

    await waitFor(() => expect(apiClient.getSurface).toHaveBeenCalledWith('s2'));
    expect(await screen.findByTestId('meta-warnings')).toBeEmptyDOMElement();
  });

  it('closes a kept save-warnings toast only when the page moves to another surface', async () => {
    renderAt(null);
    await screen.findByTestId('meta-warnings');
    expect(closeKept).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText('Open another surface'));

    await waitFor(() => expect(apiClient.getSurface).toHaveBeenCalledWith('s2'));
    expect(closeKept).toHaveBeenCalledTimes(1);
  });

  it('closes a kept save-warnings toast when the page is left', async () => {
    const { unmount } = renderAt(null);
    await screen.findByTestId('meta-warnings');

    unmount();

    expect(closeKept).toHaveBeenCalledTimes(1);
  });

  it('ignores route state that is not a list of warnings', async () => {
    renderAt({ saveWarnings: [1] });
    await screen.findByTestId('meta-warnings');

    expect(screen.getByTestId('meta-warnings')).toBeEmptyDOMElement();
  });

  it('shows the warnings an update answered with in the one keep-open toast, with no banner', async () => {
    const updateWarning = createWarning.replace('crm', 'hr');
    jest.spyOn(apiClient, 'updateSurface').mockImplementation(async (_id, _payload, options) => {
      options?.onWarnings?.([updateWarning]);
      return surface;
    });
    renderAt(null);
    fireEvent.click(await screen.findByTestId('surface-save-button'));
    await waitFor(() => expect(keepOpenToast).toHaveBeenCalled());

    expect(screen.getByTestId('meta-warnings')).toHaveTextContent(updateWarning);
    expect(screen.queryByText('The last save drew a warning')).not.toBeInTheDocument();
    expect(showToast).not.toHaveBeenCalled();
    expect(keepOpenToast).toHaveBeenCalledTimes(1);
    expect(keepOpenToast).toHaveBeenCalledWith(expect.stringContaining(updateWarning));
  });
});

const PUBLIC_MESSAGE =
  'This Access Point is public. Anyone who can reach it can call your agent without credentials.';
const NOT_READY_MESSAGE =
  'This Access Point is not ready for external access. Add source authentication (a caller_authentication method), or set access_point.public to true to allow callers without credentials.';
const LEGACY_OPEN_MESSAGE =
  'This Access Point is neither closed nor public, and it admits callers without credentials. Add source authentication, or set access_point.public to false to close it or to true to keep it open.';

const API_KEY_AUTH = {
  methods: [
    {
      type: 'api_key',
      extraction: { source: 'http_header', field: 'X-Api-Key' },
      secret_id: 'sec-1',
    },
  ],
};

const stored = (accessPoint: Record<string, unknown>): AgentSurface =>
  ({
    surface_id: 'srf-1',
    name: 'orders',
    description: '',
    status: 'active',
    tags: [],
    access_point: {
      listen_address: 'https://gw.example',
      route: '/agents/orders',
      protocol: 'mcp',
      ...accessPoint,
    },
    target: { endpoint: 'https://agent.example' },
  }) as unknown as AgentSurface;

const toast = showToast as jest.Mock;

describe('SurfaceDetailPage save', () => {
  let updateSurface: jest.SpyInstance;

  const renderPage = async (surface: AgentSurface, warnings: string[] = []) => {
    jest.spyOn(apiClient, 'getSurface').mockResolvedValue(surface);
    updateSurface.mockImplementation(
      async (
        _id: string,
        payload: Partial<AgentSurface>,
        options?: { onWarnings?: (warnings: string[]) => void }
      ) => {
        options?.onWarnings?.(warnings);
        return { ...surface, ...payload };
      }
    );
    render(
      <MemoryRouter initialEntries={['/surfaces/srf-1']}>
        <Routes>
          <Route path="/surfaces/:surfaceId" element={<SurfaceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );
    await screen.findByTestId('surface-save-button');
  };

  // A save shows one toast: success, or the saved message with its warnings.
  const save = async () => {
    fireEvent.click(screen.getByTestId('surface-save-button'));
    await waitFor(() => expect(updateSurface).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(
        toast.mock.calls.length + keepOpenToast.mock.calls.length + successToast.mock.calls.length
      ).toBe(1)
    );
    return updateSurface.mock.calls[0][1] as AgentSurface;
  };

  const warningToasts = () => keepOpenToast.mock.calls.map(c => c[0]);

  beforeEach(() => {
    jest.restoreAllMocks();
    toast.mockReset();
    keepOpenToast.mockReset();
    successToast.mockReset();
    updateSurface = jest.spyOn(apiClient, 'updateSurface');
  });

  it("hides the response's public warning after Public access is turned on", async () => {
    await renderPage(
      stored({ public: false, caller_authentication: { ...API_KEY_AUTH, on_failure: 'reject' } }),
      [PUBLIC_MESSAGE]
    );
    fireEvent.click(screen.getByText('Turn on Public access'));

    const sent = await save();

    expect(sent.access_point.public).toBe(true);
    expect(sent.access_point.caller_authentication).not.toHaveProperty('on_failure');
    expect(warningToasts()).toEqual([]);
    expect(successToast).toHaveBeenCalledWith('Agent Surface "orders" saved');
  });

  it('saves a surface stored without public and no Caller Context, showing no gateway warning', async () => {
    await renderPage(stored({}), [LEGACY_OPEN_MESSAGE]);
    expect(screen.getByTestId('legacy-access-point')).toHaveTextContent('true');

    const sent = await save();

    expect(sent.access_point).not.toHaveProperty('public');
    expect(warningToasts()).toEqual([]);
    expect(toast.mock.calls.some(c => c[0] === 'error')).toBe(false);
  });

  it('closes a surface stored without public once the operator closes it', async () => {
    await renderPage(
      stored({ caller_authentication: { ...API_KEY_AUTH, on_failure: 'continue' } })
    );
    fireEvent.click(screen.getByText('Close Access Point'));

    const sent = await save();

    expect(sent.access_point.public).toBe(false);
    expect(sent.access_point.caller_authentication).not.toHaveProperty('on_failure');
    await waitFor(() =>
      expect(screen.getByTestId('legacy-access-point')).toHaveTextContent('false')
    );
  });

  it('saves a closed surface with no Caller Context, showing no not-ready warning', async () => {
    await renderPage(stored({ public: false }), [NOT_READY_MESSAGE]);

    const sent = await save();

    expect(sent.access_point.public).toBe(false);
    expect(warningToasts()).toEqual([]);
    expect(successToast).toHaveBeenCalledWith('Agent Surface "orders" saved');
    expect(toast.mock.calls.some(c => c[0] === 'error')).toBe(false);
  });

  it('never sends access_point_status back', async () => {
    await renderPage({ ...stored({ public: true }), access_point_status: 'ready' });

    const sent = await save();

    expect(sent).not.toHaveProperty('access_point_status');
  });
});

describe('SurfaceDetailPage Access Point readiness notice', () => {
  const notice = () => screen.getByTestId('access-point-notice');

  const renderPage = async (surface: AgentSurface) => {
    jest.spyOn(apiClient, 'getSurface').mockResolvedValue(surface);
    render(
      <MemoryRouter initialEntries={['/surfaces/srf-1']}>
        <Routes>
          <Route path="/surfaces/:surfaceId" element={<SurfaceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );
    await screen.findByTestId('surface-save-button');
  };

  beforeEach(() => {
    jest.restoreAllMocks();
    toast.mockReset();
  });

  it('shows not ready, then save to activate, then clears after the save', async () => {
    const closed = { ...stored({ public: false }), access_point_status: 'not_ready' as const };
    await renderPage(closed);
    expect(notice()).toHaveTextContent(/^not_ready$/);

    fireEvent.click(screen.getByText('Turn on Public access'));
    expect(notice()).toHaveTextContent(/^save_to_activate$/);

    jest
      .spyOn(apiClient, 'updateSurface')
      .mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => ({
        ...closed,
        ...payload,
        access_point_status: 'ready',
      }));
    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() => expect(notice()).toHaveTextContent(/^$/));
  });

  it('shows nothing for a ready surface', async () => {
    await renderPage({
      ...stored({ public: false, caller_authentication: API_KEY_AUTH }),
      access_point_status: 'ready',
    });
    expect(notice()).toHaveTextContent(/^$/);
  });

  it('shows nothing for a surface stored without public', async () => {
    await renderPage(stored({}));
    expect(notice()).toHaveTextContent(/^$/);
  });
});

describe('SurfaceDetailPage API key references', () => {
  let updateSurface: jest.SpyInstance;

  const REVOKED_WARNING =
    'The API key this Identity uses was revoked. Select an active API key of this surface.';

  const withKey = (
    keyId: string,
    references: AgentSurface['api_key_references'],
    extra: Partial<AgentSurface> = {}
  ): AgentSurface =>
    ({
      ...stored({ public: true }),
      access_point: {
        listen_address: 'https://gw.example',
        route: '/agents/orders',
        protocol: 'a2a',
        public: true,
      },
      identity_slots: { protected: { type: 'from_api_key', api_key_id: keyId } },
      api_key_references: references,
      ...extra,
    }) as unknown as AgentSurface;

  const renderPage = async (surface: AgentSurface) => {
    jest.spyOn(apiClient, 'getSurface').mockResolvedValue(surface);
    updateSurface.mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => ({
      ...surface,
      ...payload,
    }));
    render(
      <MemoryRouter initialEntries={['/surfaces/srf-1']}>
        <Routes>
          <Route path="/surfaces/:surfaceId" element={<SurfaceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );
    await screen.findByTestId('surface-save-button');
  };

  const errorToasts = () => toast.mock.calls.filter(c => c[0] === 'error').map(c => c[1]);

  beforeEach(() => {
    jest.restoreAllMocks();
    toast.mockReset();
    updateSurface = jest.spyOn(apiClient, 'updateSurface');
  });

  it('blocks Save on a blocking base key and sends no PUT', async () => {
    await renderPage(
      withKey('atgk_bad', [{ key_id: 'atgk_bad', status: 'revoked', blocking: true }])
    );

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() => expect(errorToasts()).toEqual([`Identity: ${REVOKED_WARNING}`]));
    expect(updateSurface).not.toHaveBeenCalled();
  });

  it('blocks Save on a blocking key of an inactive variant, naming the variant', async () => {
    await renderPage(
      withKey(
        'atgk_good',
        [
          { key_id: 'atgk_good', status: 'active', blocking: false },
          { key_id: 'atgk_bad', status: 'revoked', blocking: true },
        ],
        {
          variants: [
            {
              id: 'v-beta',
              alias: 'beta',
              name: 'Beta',
              overrides: {
                identity_slots: { protected: { type: 'from_api_key', api_key_id: 'atgk_bad' } },
              },
            },
          ],
        }
      )
    );

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() =>
      expect(errorToasts()).toEqual([`Variant "Beta" — Identity: ${REVOKED_WARNING}`])
    );
    expect(updateSurface).not.toHaveBeenCalled();
  });

  it('saves with an active key', async () => {
    await renderPage(
      withKey('atgk_good', [{ key_id: 'atgk_good', status: 'active', blocking: false }])
    );

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() => expect(updateSurface).toHaveBeenCalledTimes(1));
    expect(errorToasts()).toEqual([]);
  });

  it('saves with a key of another surface that does not block', async () => {
    await renderPage(
      withKey('atgk_other', [{ key_id: 'atgk_other', status: 'unavailable', blocking: false }])
    );

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() => expect(updateSurface).toHaveBeenCalledTimes(1));
    expect(errorToasts()).toEqual([]);
    const sent = updateSurface.mock.calls[0][1] as AgentSurface;
    expect(sent).not.toHaveProperty('api_key_references');
    expect(sent).not.toHaveProperty('serving_status');
  });

  it('blocks Save on a key of another surface that blocks', async () => {
    await renderPage(
      withKey('atgk_other', [{ key_id: 'atgk_other', status: 'unavailable', blocking: true }])
    );

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() =>
      expect(errorToasts()).toEqual([
        'Identity: The API key this Identity uses belongs to another surface. Select an active API key of this surface.',
      ])
    );
    expect(updateSurface).not.toHaveBeenCalled();
  });
});

describe('SurfaceDetailPage Target authentication header clash', () => {
  let updateSurface: jest.SpyInstance;

  const targetAuth = (headerName: string) => ({
    method: {
      static_secret: {
        secret_id: 'partner-key',
        header_name: headerName,
        header_format: '{value}',
      },
    },
    auth_type: 'custom',
    fallback: 'reject',
  });

  const withBinding = (over: Record<string, unknown>): AgentSurface =>
    ({
      ...stored({
        public: true,
        caller_authentication: {
          methods: [
            {
              type: 'api_key',
              secret_id: 'caller-key',
              extraction: { source: 'http_header', field: 'X-Api-Key' },
            },
          ],
        },
      }),
      outbound_credentials: [
        {
          credential_provider_id: 'prov-1',
          scopes: ['read'],
          consent_mode: 'on_demand',
          required_for: 'all',
          inject_as: { type: 'bearer_header' },
        },
      ],
      ...over,
    }) as unknown as AgentSurface;

  const withVariantTarget = (headerName: string): AgentSurface =>
    withBinding({
      variants: [
        {
          id: 'v-beta',
          alias: 'beta',
          name: 'Beta',
          overrides: {
            target: { endpoint: 'https://agent.example', auth: targetAuth(headerName) },
          },
        },
      ],
    });

  const withTransitPoint = (headerName: string): AgentSurface =>
    withBinding({
      transit: {
        points: [
          {
            id: 'tp-1',
            alias: 'partner',
            protocol: 'mcp',
            listen_address: '0.0.0.0:0',
            target_endpoint: 'https://partner.example',
            require_transit_token: true,
            target_auth: targetAuth(headerName),
          },
        ],
      },
    });

  const renderPage = async (surface: AgentSurface) => {
    jest.spyOn(apiClient, 'getSurface').mockResolvedValue(surface);
    updateSurface.mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => ({
      ...surface,
      ...payload,
    }));
    render(
      <MemoryRouter initialEntries={['/surfaces/srf-1']}>
        <Routes>
          <Route path="/surfaces/:surfaceId" element={<SurfaceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );
    await screen.findByTestId('surface-save-button');
  };

  const errorToasts = () => toast.mock.calls.filter(c => c[0] === 'error').map(c => c[1]);

  beforeEach(() => {
    jest.restoreAllMocks();
    toast.mockReset();
    updateSurface = jest.spyOn(apiClient, 'updateSurface');
  });

  it('blocks Save from the base view on a header clash in an inactive variant, naming the variant', async () => {
    await renderPage(withVariantTarget('Authorization'));

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() =>
      expect(errorToasts()).toEqual([
        'Variant "Beta": target.auth.header_name Authorization is already sent by a credential binding',
      ])
    );
    expect(updateSurface).not.toHaveBeenCalled();
  });

  it('jumps from a header clash on a Transit Point to that Transit Point', async () => {
    await renderPage(withTransitPoint('Authorization'));

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() =>
      expect(errorToasts()).toEqual([
        "transit.points['partner'].target_auth.header_name Authorization is already sent by a credential binding",
      ])
    );
    expect(updateSurface).not.toHaveBeenCalled();
    expect(screen.getByTestId('selected-node-type')).toHaveTextContent('');
    const { action } = toast.mock.calls.find(c => c[0] === 'error')![2];
    expect(action.label).toBe('Show me');

    act(() => action.onClick());

    expect(screen.getByTestId('selected-node-type')).toHaveTextContent('transit-point-mcp');
  });

  it('saves when the variant sends its Target credential in a header nothing else sends', async () => {
    await renderPage(withVariantTarget('X-Partner-Key'));

    fireEvent.click(screen.getByTestId('surface-save-button'));

    await waitFor(() => expect(updateSurface).toHaveBeenCalledTimes(1));
    expect(errorToasts()).toEqual([]);
  });
});

describe('SurfaceDetailPage serving status', () => {
  const renderPage = async (surface: AgentSurface) => {
    jest.spyOn(apiClient, 'getSurface').mockResolvedValue(surface);
    render(
      <MemoryRouter initialEntries={['/surfaces/srf-1']}>
        <Routes>
          <Route path="/surfaces/:surfaceId" element={<SurfaceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );
    await screen.findByTestId('surface-save-button');
  };

  beforeEach(() => {
    jest.restoreAllMocks();
    toast.mockReset();
  });

  it('says the surface is refusing requests when it is not serving', async () => {
    await renderPage({ ...stored({ public: true }), serving_status: 'not_serving' });

    expect(screen.getByTestId('surface-refusing-requests')).toHaveTextContent(
      'This surface is refusing requests'
    );
  });

  it.each(['serving', 'not_judged', undefined] as const)(
    'shows no refusing notice when serving_status is %s',
    async servingStatus => {
      await renderPage({ ...stored({ public: true }), serving_status: servingStatus });

      expect(screen.queryByTestId('surface-refusing-requests')).toBeNull();
    }
  );
});

describe('SurfaceDetailPage delete', () => {
  afterEach(() => {
    mockDeniedPermission = null;
  });

  const renderWithList = () =>
    render(
      <MemoryRouter initialEntries={['/surfaces/s1']}>
        <Routes>
          <Route path="/surfaces/:surfaceId" element={<SurfaceDetailPage />} />
          <Route path="/surfaces" element={<output data-testid="surfaces-list" />} />
        </Routes>
      </MemoryRouter>
    );

  const openConfirmation = async () => {
    fireEvent.click(await screen.findByTestId('surface-delete-button'));
    return screen.findByTestId('surface-delete-confirm');
  };

  it('asks for confirmation, naming the surface, and deletes nothing on the first click', async () => {
    const deleteSurface = jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
    renderWithList();

    const confirmation = await openConfirmation();

    expect(screen.getByRole('dialog', { name: 'Delete Surface?' })).toBe(confirmation);
    expect(screen.getByTestId('surface-delete-confirm-name')).toHaveTextContent('Delete agent?');
    expect(confirmation).toHaveTextContent(
      'You are about to permanently delete this surface and all associated configuration. This action cannot be undone.'
    );
    expect(confirmation).toHaveTextContent('Are you sure you want to continue?');
    expect(deleteSurface).not.toHaveBeenCalled();
  });

  it('names the surface by its id when it has no name', async () => {
    jest.spyOn(apiClient, 'getSurface').mockResolvedValue({ ...surface, name: '' });
    renderWithList();
    await openConfirmation();

    expect(screen.getByTestId('surface-delete-confirm-name')).toHaveTextContent('Delete s1?');
  });

  it('focuses Cancel, and on Cancel closes without deleting and refocuses the delete button', async () => {
    const deleteSurface = jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
    renderWithList();
    await openConfirmation();

    const cancel = screen.getByTestId('surface-delete-confirm-cancel');
    // The popover takes focus in an effect that runs after it is placed, while
    // openConfirmation resolves as soon as the balloon is in the DOM, so the
    // two are not ordered: wait for the focus rather than assume it landed.
    await waitFor(() => expect(cancel).toHaveFocus());
    fireEvent.click(cancel);

    expect(screen.queryByTestId('surface-delete-confirm')).toBeNull();
    expect(screen.getByTestId('surface-delete-button')).toHaveFocus();
    expect(deleteSurface).not.toHaveBeenCalled();
  });

  it('closes without deleting on Escape', async () => {
    const deleteSurface = jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
    renderWithList();
    await openConfirmation();

    fireEvent.keyDown(document, { key: 'Escape' });

    expect(screen.queryByTestId('surface-delete-confirm')).toBeNull();
    expect(deleteSurface).not.toHaveBeenCalled();
  });

  it('closes when the delete button is clicked again', async () => {
    renderWithList();
    await openConfirmation();

    fireEvent.click(screen.getByTestId('surface-delete-button'));

    expect(screen.queryByTestId('surface-delete-confirm')).toBeNull();
  });

  it('does not save on Cmd+S while the confirmation is open', async () => {
    const updateSurface = jest.spyOn(apiClient, 'updateSurface');
    renderWithList();
    await openConfirmation();

    fireEvent.keyDown(screen.getByTestId('surface-delete-confirm-cancel'), {
      key: 's',
      metaKey: true,
    });

    expect(updateSurface).not.toHaveBeenCalled();
  });

  it('shows no delete button without surfaces.delete, even with surfaces.edit', async () => {
    mockDeniedPermission = 'surfaces.delete';
    renderWithList();

    expect(await screen.findByTestId('surface-save-button')).toBeInTheDocument();
    expect(screen.queryByTestId('surface-delete-button')).toBeNull();
  });

  it('shows the delete button with surfaces.delete, even without surfaces.edit', async () => {
    mockDeniedPermission = 'surfaces.edit';
    renderWithList();

    await openConfirmation();

    expect(screen.getByTestId('surface-delete-confirm-confirm')).toBeEnabled();
  });

  it('cannot open the confirmation while a save runs', async () => {
    jest.spyOn(apiClient, 'updateSurface').mockReturnValue(new Promise(() => {}));
    const deleteSurface = jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
    renderWithList();
    fireEvent.click(await screen.findByTestId('surface-save-button'));

    expect(await screen.findByTestId('surface-delete-button')).toBeDisabled();
    fireEvent.click(screen.getByTestId('surface-delete-button'));

    expect(screen.queryByTestId('surface-delete-confirm')).toBeNull();
    expect(deleteSurface).not.toHaveBeenCalled();
  });

  it('sends one delete when Delete is clicked twice', async () => {
    const deleteSurface = jest
      .spyOn(apiClient, 'deleteSurface')
      .mockReturnValue(new Promise(() => {}));
    renderWithList();
    await openConfirmation();

    fireEvent.click(screen.getByTestId('surface-delete-confirm-confirm'));
    fireEvent.click(screen.getByTestId('surface-delete-confirm-confirm'));

    expect(deleteSurface).toHaveBeenCalledTimes(1);
  });

  it('closes the confirmation when the page moves to another surface', async () => {
    const deleteSurface = jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
    render(
      <MemoryRouter initialEntries={['/surfaces/s1']}>
        <Routes>
          <Route
            path="/surfaces/:surfaceId"
            element={
              <>
                <SurfaceDetailPage />
                <LocationProbe />
              </>
            }
          />
        </Routes>
      </MemoryRouter>
    );
    await openConfirmation();

    fireEvent.click(screen.getByRole('button', { name: 'Open another surface' }));

    await waitFor(() =>
      expect((apiClient.getSurface as jest.Mock).mock.calls.map(call => call[0])).toContain('s2')
    );
    await screen.findByTestId('surface-delete-button');
    await act(() => new Promise<void>(resolve => requestAnimationFrame(() => resolve())));

    expect(screen.queryByTestId('surface-delete-confirm')).toBeNull();
    expect(deleteSurface).not.toHaveBeenCalled();
  });

  it('deletes the surface and returns to the surface list on Delete', async () => {
    const deleteSurface = jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
    renderWithList();
    await openConfirmation();

    fireEvent.click(screen.getByTestId('surface-delete-confirm-confirm'));

    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    expect(deleteSurface).toHaveBeenCalledTimes(1);
    expect(deleteSurface).toHaveBeenCalledWith('s1');
    expect(showToast).toHaveBeenCalledWith('success', 'Surface "agent" deleted');
  });

  it('closes the confirmation, shows the error and refocuses the delete button when the delete fails', async () => {
    let rejectDelete: (error: Error) => void = () => {};
    jest.spyOn(apiClient, 'deleteSurface').mockReturnValue(
      new Promise<void>((_resolve, reject) => {
        rejectDelete = reject;
      })
    );
    renderWithList();
    await openConfirmation();

    fireEvent.click(screen.getByTestId('surface-delete-confirm-confirm'));

    expect(await screen.findByTestId('surface-delete-button')).toBeDisabled();
    expect(screen.getByTestId('surface-delete-confirm-cancel')).toBeDisabled();
    rejectDelete(new Error('Surface is in use'));

    expect(await screen.findByTestId('surface-error-alert')).toHaveTextContent('Surface is in use');
    expect(screen.queryByTestId('surface-delete-confirm')).toBeNull();
    expect(screen.queryByTestId('surfaces-list')).toBeNull();
    await waitFor(() => expect(screen.getByTestId('surface-delete-button')).toHaveFocus());
  });
});

describe('SurfaceDetailPage drafts', () => {
  const renderDraftPage = (owner: string | null = 'user-1') =>
    render(
      <DraftOwnerProvider value={owner}>
        <MemoryRouter initialEntries={['/surfaces/s1']}>
          <Routes>
            <Route
              path="/surfaces/:surfaceId"
              element={
                <>
                  <SurfaceDetailPage />
                  <LocationProbe />
                </>
              }
            />
            <Route path="/surfaces" element={<output data-testid="surfaces-list" />} />
            <Route path="/secrets" element={<output data-testid="secrets-page" />} />
          </Routes>
        </MemoryRouter>
      </DraftOwnerProvider>
    );

  const editAndKeep = async () => {
    fireEvent.click(await screen.findByText('Turn on Public access'));
    await waitFor(() => expect(readDraft('user-1', 's1')).not.toBeNull());
  };

  /** Keeps a draft as the editor writes it, then reopens the surface as a new visit. */
  const reopenWithDraft = async (keptAt = '2026-12-01T09:30:00.000Z') => {
    const { unmount } = renderDraftPage();
    await editAndKeep();
    writeDraft('user-1', { ...readDraft('user-1', 's1')!, keptAt });
    unmount();
    renderDraftPage();
    return screen.findByTestId('surface-draft-banner');
  };

  const leavePrompted = () => {
    const event = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(event);
    return event.defaultPrevented;
  };

  beforeEach(() => {
    localStorage.clear();
    (showUndoToast as jest.Mock).mockReset();
    jest
      .spyOn(apiClient, 'getSurface')
      .mockImplementation(async (id: string) => ({ ...surface, surface_id: id }));
  });

  it('keeps a change as a draft of the signed-in user, from the saved version it started on', async () => {
    renderDraftPage();

    await editAndKeep();

    const draft = readDraft('user-1', 's1');
    expect(draft?.name).toBe('agent');
    expect(draft?.savedFingerprint).toBe(savedSurfaceFingerprint(surface));
    expect(listDrafts('user-2')).toEqual([]);
  });

  it('keeps no draft while nothing changed', async () => {
    renderDraftPage();
    await screen.findByTestId('surface-save-button');
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

    expect(listDrafts('user-1')).toEqual([]);
  });

  it('restores the draft on open and says it is not live yet, without keeping it again', async () => {
    const banner = await reopenWithDraft();

    expect(banner).toHaveTextContent(
      `You have unsaved changes from ${formatDateTime('2026-12-01T09:30:00.000Z', true)}. They aren't live yet; the gateway is still running the last saved version.`
    );
    expect(screen.getByTestId('access-point-public')).toHaveTextContent('true');
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(readDraft('user-1', 's1')?.keptAt).toBe('2026-12-01T09:30:00.000Z');
  });

  it('does not show one user the draft of another', async () => {
    const { unmount } = renderDraftPage();
    await editAndKeep();
    unmount();

    renderDraftPage('user-2');
    await screen.findByTestId('surface-save-button');

    expect(screen.queryByTestId('surface-draft-banner')).toBeNull();
    expect(screen.getByTestId('access-point-public')).toHaveTextContent('undefined');
  });

  it('deletes the draft after a successful save', async () => {
    jest
      .spyOn(apiClient, 'updateSurface')
      .mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => ({
        ...surface,
        ...payload,
      }));
    await reopenWithDraft();

    fireEvent.click(screen.getByTestId('surface-draft-save-button'));

    await waitFor(() => expect(screen.queryByTestId('surface-draft-banner')).toBeNull());
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(readDraft('user-1', 's1')).toBeNull();
  });

  it('keeps the draft and shows why when a save fails', async () => {
    jest.spyOn(apiClient, 'updateSurface').mockRejectedValue(new Error('Route already in use'));
    renderDraftPage();
    await editAndKeep();

    fireEvent.click(screen.getByTestId('surface-save-button'));

    expect(await screen.findByTestId('surface-error-alert')).toHaveTextContent(
      'Route already in use'
    );
    expect(readDraft('user-1', 's1')).not.toBeNull();
  });

  it('leaves on Back without a question or an Undo toast, and keeps the draft', async () => {
    renderDraftPage();
    await editAndKeep();

    fireEvent.click(screen.getByTitle('Back to surfaces'));

    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    expect(showUndoToast).not.toHaveBeenCalled();
    expect(readDraft('user-1', 's1')).not.toBeNull();
  });

  it('does not ask before the tab closes', async () => {
    renderDraftPage();
    await editAndKeep();

    expect(leavePrompted()).toBe(false);
  });

  it('names the return banner buttons Discard changes and Save and apply, with the save icon', async () => {
    await reopenWithDraft();

    expect(screen.getByTestId('surface-draft-discard-button')).toHaveTextContent(
      /^Discard changes$/
    );
    const save = screen.getByTestId('surface-draft-save-button');
    expect(save).toHaveTextContent('Save and apply');
    expect(save.innerHTML).toMatch(/^<i class="fas fa-save /);
  });

  it('asks before Discard, and keeps the changes on Cancel', async () => {
    await reopenWithDraft();

    fireEvent.click(screen.getByTestId('surface-draft-discard-button'));
    expect(await screen.findByTestId('surface-draft-discard-confirm-confirm')).toHaveTextContent(
      /^Discard changes$/
    );
    fireEvent.click(screen.getByTestId('surface-draft-discard-confirm-cancel'));

    expect(screen.queryByTestId('surface-draft-discard-confirm')).toBeNull();
    expect(screen.getByTestId('surface-draft-banner')).toBeInTheDocument();
    expect(readDraft('user-1', 's1')).not.toBeNull();
  });

  it('returns to the last saved version on Discard and deletes the draft', async () => {
    await reopenWithDraft();

    fireEvent.click(screen.getByTestId('surface-draft-discard-button'));
    fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-confirm'));

    await waitFor(() =>
      expect(screen.getByTestId('access-point-public')).toHaveTextContent('undefined')
    );
    expect(screen.queryByTestId('surface-draft-banner')).toBeNull();
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(readDraft('user-1', 's1')).toBeNull();
  });

  it('deletes the draft when the surface is deleted', async () => {
    jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
    renderDraftPage();
    await editAndKeep();

    fireEvent.click(screen.getByTestId('surface-delete-button'));
    fireEvent.click(await screen.findByTestId('surface-delete-confirm-confirm'));

    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    expect(readDraft('user-1', 's1')).toBeNull();
  });

  it('keeps each surface its own draft when the page moves to another surface', async () => {
    renderDraftPage();
    await editAndKeep();

    fireEvent.click(screen.getByRole('button', { name: 'Open another surface' }));
    await waitFor(() =>
      expect((apiClient.getSurface as jest.Mock).mock.calls.map(call => call[0])).toContain('s2')
    );
    await screen.findByTestId('surface-save-button');
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

    expect(readDraft('user-1', 's2')).toBeNull();
    expect(readDraft('user-1', 's1')).not.toBeNull();
    expect(screen.getByTestId('access-point-public')).toHaveTextContent('undefined');
  });

  it('asks before the tab closes, with no banner, when the browser refuses the draft', async () => {
    jest.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });
    renderDraftPage();

    fireEvent.click(await screen.findByText('Turn on Public access'));

    await waitFor(() => expect(leavePrompted()).toBe(true));
    expect(screen.queryByTestId('surface-draft-banner')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/);
  });

  it('asks before Back when the browser refuses the draft, and leaves only on Discard', async () => {
    const setItem = jest.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });
    renderDraftPage();
    fireEvent.click(await screen.findByText('Turn on Public access'));
    await waitFor(() => expect(leavePrompted()).toBe(true));

    fireEvent.click(screen.getByTitle('Back to surfaces'));
    fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-cancel'));

    expect(screen.queryByTestId('surfaces-list')).toBeNull();
    expect(screen.getByTestId('access-point-public')).toHaveTextContent('true');

    fireEvent.click(screen.getByTitle('Back to surfaces'));
    fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-confirm'));

    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    setItem.mockRestore();
  });

  it('removes the earlier draft once the changes are undone after the browser refused one', async () => {
    renderDraftPage();
    await editAndKeep();
    const setItem = jest.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });

    fireEvent.click(screen.getByText('Close Access Point'));
    await waitFor(() => expect(leavePrompted()).toBe(true));
    fireEvent.click(screen.getByText('Undo Public access'));

    await waitFor(() => expect(readDraft('user-1', 's1')).toBeNull());
    setItem.mockRestore();
  });

  it('opens the saved surface and drops a stored draft whose snapshot is not one', async () => {
    const { unmount } = renderDraftPage();
    await editAndKeep();
    unmount();
    const key = Object.keys(localStorage)[0];
    localStorage.setItem(key, JSON.stringify({ ...readDraft('user-1', 's1'), snapshot: 'null' }));

    renderDraftPage();

    expect(await screen.findByTestId('access-point-public')).toHaveTextContent('undefined');
    expect(screen.queryByTestId('surface-draft-banner')).toBeNull();
    expect(localStorage.getItem(key)).toBeNull();
  });

  const serveSurfaceWithTargetAuth = () =>
    (apiClient.getSurface as jest.Mock).mockImplementation(async (id: string) => ({
      ...surface,
      surface_id: id,
      target: {
        endpoint: 'https://agent.example',
        auth: {
          method: {
            static_secret: {
              secret_id: 'sec-1',
              header_name: 'Authorization',
              header_format: 'Bearer {value}',
            },
          },
          fallback: 'reject',
        },
      },
    }));

  const keptTargetAuth = () => JSON.parse(readDraft('user-1', 's1')!.snapshot).payload.target.auth;

  it('keeps no new draft while Target authentication has no secret picked, so the stored one stays', async () => {
    serveSurfaceWithTargetAuth();
    renderDraftPage();
    await editAndKeep();
    const kept = readDraft('user-1', 's1')!;
    expect(keptTargetAuth()).toBeDefined();

    fireEvent.click(screen.getByText('Clear the Target authentication secret'));
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

    expect(readDraft('user-1', 's1')).toEqual(kept);
  });

  it('counts the changes as not kept while Target authentication has no secret picked', async () => {
    serveSurfaceWithTargetAuth();
    renderDraftPage();
    await editAndKeep();
    expect(screen.getByTestId('surface-editor-kept')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Clear the Target authentication secret'));

    await waitFor(() => expect(screen.queryByTestId('surface-editor-kept')).toBeNull());
    expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/);
    expect(leavePrompted()).toBe(true);
    fireEvent.click(screen.getByTitle('Back to surfaces'));
    expect(await screen.findByTestId('surface-draft-discard-confirm')).toBeInTheDocument();
    expect(screen.queryByTestId('surfaces-list')).toBeNull();
  });

  it('keeps the changes made meanwhile once Target authentication is turned off', async () => {
    serveSurfaceWithTargetAuth();
    renderDraftPage();
    await editAndKeep();
    fireEvent.click(screen.getByText('Clear the Target authentication secret'));
    await waitFor(() => expect(screen.queryByTestId('surface-editor-kept')).toBeNull());

    fireEvent.click(screen.getByText('Turn off Target authentication'));

    await waitFor(() => expect(keptTargetAuth()).toBeUndefined());
    expect(screen.getByTestId('surface-editor-kept')).toBeInTheDocument();
    expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
    expect(leavePrompted()).toBe(false);
  });

  it('keeps the Config view text that does not parse yet with the draft', async () => {
    const { unmount } = renderDraftPage();
    fireEvent.click(await screen.findByText('Type unfinished config'));
    await waitFor(() => expect(readDraft('user-1', 's1')).not.toBeNull());
    unmount();

    renderDraftPage();

    await waitFor(() => expect(screen.getByTestId('config-text')).toHaveTextContent('{ "name":'));
    // The reason it does not apply comes back with it, so Save sends nothing.
    expect(screen.getByTestId('config-error')).not.toBeEmptyDOMElement();
    const updateSurface = jest.spyOn(apiClient, 'updateSurface').mockResolvedValue(surface);
    fireEvent.click(screen.getByTestId('surface-draft-save-button'));
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(updateSurface).not.toHaveBeenCalled();
    expect(readDraft('user-1', 's1')).not.toBeNull();
  });

  it('asks before a sidebar link while nothing is kept, and goes there on Discard', async () => {
    renderDraftPage(null);
    fireEvent.click(await screen.findByText('Turn on Public access'));
    await waitFor(() => expect(leavePrompted()).toBe(true));
    const link = document.createElement('a');
    document.body.appendChild(link);

    let allowed = true;
    act(() => {
      allowed = runNavGuard({ to: '/secrets', anchor: link });
    });

    expect(allowed).toBe(false);
    expect(await screen.findByTestId('surface-draft-discard-confirm-confirm')).toHaveTextContent(
      /^Discard changes$/
    );
    fireEvent.click(screen.getByTestId('surface-draft-discard-confirm-confirm'));
    expect(await screen.findByTestId('secrets-page')).toBeInTheDocument();
    link.remove();
  });

  it('follows a sidebar link without a question while the changes are kept', async () => {
    renderDraftPage();
    await editAndKeep();

    expect(runNavGuard({ to: '/secrets', anchor: document.body })).toBe(true);
    expect(screen.queryByTestId('surface-draft-discard-confirm')).toBeNull();
  });

  describe('another tab of this browser', () => {
    /** What the browser sends this tab when another tab writes `key`, or deletes it (`null`). */
    const fromAnotherTab = (key: string, newValue: string | null) =>
      act(() => {
        window.dispatchEvent(
          new StorageEvent('storage', { key, newValue, storageArea: localStorage })
        );
      });

    it('asks before the tab closes and before a sidebar link once another tab deletes the draft', async () => {
      renderDraftPage();
      await editAndKeep();
      const key = localStorage.key(0)!;
      localStorage.removeItem(key);

      fromAnotherTab(key, null);

      expect(leavePrompted()).toBe(true);
      expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
      expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/);
      let allowed = true;
      act(() => {
        allowed = runNavGuard({ to: '/secrets', anchor: document.body });
      });
      expect(allowed).toBe(false);
    });

    it('asks once another tab clears the browser storage', async () => {
      renderDraftPage();
      await editAndKeep();

      fromAnotherTab(null as unknown as string, null);

      expect(leavePrompted()).toBe(true);
    });

    it('keeps asking nothing when another tab changes the draft of another surface', async () => {
      renderDraftPage();
      await editAndKeep();

      fromAnotherTab(`${localStorage.key(0)!}0`, '{}');

      expect(leavePrompted()).toBe(false);
      expect(screen.getByTestId('surface-editor-kept')).toBeInTheDocument();
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
    });

    it('leaves the draft another tab wrote when its own changes are undone', async () => {
      renderDraftPage();
      await editAndKeep();
      const theirs = { ...readDraft('user-1', 's1')!, keptAt: '2026-12-16T09:00:00.000Z' };
      writeDraft('user-1', theirs);
      const key = localStorage.key(0)!;
      fromAnotherTab(key, localStorage.getItem(key));

      fireEvent.click(screen.getByText('Undo Public access'));
      await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

      expect(readDraft('user-1', 's1')).toEqual(theirs);
      expect(leavePrompted()).toBe(false);
    });

    /** Another tab keeps its own changes over the draft this tab kept; returns what it kept. */
    const replacedByAnotherTab = () => {
      const theirs = { ...readDraft('user-1', 's1')!, keptAt: '2026-12-16T09:00:00.000Z' };
      writeDraft('user-1', theirs);
      const key = localStorage.key(0)!;
      fromAnotherTab(key, localStorage.getItem(key));
      return theirs;
    };

    it.each([
      [
        'Back and Discard changes',
        async () => {
          fireEvent.click(screen.getByTitle('Back to surfaces'));
          fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-confirm'));
          expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
        },
      ],
      [
        'Discard changes',
        async () => {
          fireEvent.click(screen.getByTestId('surface-editor-discard-button'));
          fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-confirm'));
          await waitFor(() =>
            expect(screen.getByTestId('access-point-public')).toHaveTextContent('undefined')
          );
        },
      ],
      [
        'Save and apply',
        async () => {
          const updateSurface = jest
            .spyOn(apiClient, 'updateSurface')
            .mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => ({
              ...surface,
              ...payload,
            }));
          fireEvent.click(screen.getByTestId('surface-save-button'));
          await waitFor(() => expect(updateSurface).toHaveBeenCalledTimes(1));
        },
      ],
    ])('leaves the draft another tab wrote on %s', async (_name, finish) => {
      renderDraftPage();
      await editAndKeep();
      const theirs = replacedByAnotherTab();

      await finish();
      await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

      expect(readDraft('user-1', 's1')).toEqual(theirs);
    });

    it('deletes the draft another tab wrote when the surface is deleted', async () => {
      jest.spyOn(apiClient, 'deleteSurface').mockResolvedValue();
      renderDraftPage();
      await editAndKeep();
      replacedByAnotherTab();

      fireEvent.click(screen.getByTestId('surface-delete-button'));
      fireEvent.click(await screen.findByTestId('surface-delete-confirm-confirm'));

      expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
      expect(readDraft('user-1', 's1')).toBeNull();
    });

    it('keeps its changes again with its next change, and no longer asks', async () => {
      renderDraftPage();
      await editAndKeep();
      const key = localStorage.key(0)!;
      localStorage.removeItem(key);
      fromAnotherTab(key, null);
      expect(leavePrompted()).toBe(true);

      fireEvent.click(screen.getByText('Edit the description'));

      await waitFor(() => expect(readDraft('user-1', 's1')).not.toBeNull());
      expect(leavePrompted()).toBe(false);
      expect(screen.getByTestId('surface-editor-kept')).toBeInTheDocument();
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
    });
  });

  describe('saved or deleted since editing started', () => {
    const savedMeanwhile = { ...surface, target: { endpoint: 'https://teammate.example' } };
    const serve = (saved: AgentSurface) =>
      (apiClient.getSurface as jest.Mock).mockImplementation(async (id: string) => ({
        ...saved,
        surface_id: id,
      }));
    const notFound = () =>
      (apiClient.getSurface as jest.Mock).mockRejectedValue(
        new ApiError("Surface 's1' not found", 404)
      );
    const changedBanner = () => screen.findByTestId('surface-changed-since-banner');

    /** Keeps a draft, then reopens the surface after a teammate saved it. */
    const reopenAfterTeammateSaved = async () => {
      const { unmount } = renderDraftPage();
      await editAndKeep();
      unmount();
      serve(savedMeanwhile as AgentSurface);
      renderDraftPage();
      return changedBanner();
    };

    it('warns on open, instead of the return banner, and keeps the restored changes', async () => {
      const banner = await reopenAfterTeammateSaved();

      expect(banner).toHaveTextContent(
        'This surface changed since you started editing. "Save anyway" replaces whatever someone else saved in the meantime.'
      );
      expect(screen.getByTestId('surface-changed-since-discard-button')).toHaveTextContent(
        'Discard my changes'
      );
      expect(screen.getByTestId('surface-changed-since-save-button')).toHaveTextContent(
        'Save anyway'
      );
      expect(screen.getByTestId('surface-changed-since-save-button').innerHTML).toMatch(
        /^<i class="fas fa-save /
      );
      expect(screen.queryByTestId('surface-draft-banner')).toBeNull();
      expect(screen.getByTestId('access-point-public')).toHaveTextContent('true');
      expect(screen.queryByTestId('surface-editor-discard-button')).toBeNull();
      expect(screen.queryByTestId('surface-save-button')).toBeNull();
    });

    it('does not warn on open when nobody saved since the draft started', async () => {
      await reopenWithDraft();

      expect(screen.queryByTestId('surface-changed-since-banner')).toBeNull();
    });

    it('saves over the newer save on Save anyway and deletes the draft', async () => {
      const update = jest
        .spyOn(apiClient, 'updateSurface')
        .mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => ({
          ...surface,
          ...payload,
        }));
      await reopenAfterTeammateSaved();

      fireEvent.click(screen.getByTestId('surface-changed-since-save-button'));

      await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(screen.queryByTestId('surface-changed-since-banner')).toBeNull());
      await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
      expect(readDraft('user-1', 's1')).toBeNull();
    });

    it('returns to the newer save on Discard my changes', async () => {
      await reopenAfterTeammateSaved();

      fireEvent.click(screen.getByTestId('surface-changed-since-discard-button'));
      const confirm = await screen.findByTestId('surface-draft-discard-confirm-confirm');
      expect(confirm).toHaveTextContent(/^Discard my changes$/);
      fireEvent.click(confirm);

      await waitFor(() =>
        expect(screen.getByTestId('access-point-public')).toHaveTextContent('undefined')
      );
      expect(screen.queryByTestId('surface-changed-since-banner')).toBeNull();
      await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
      expect(readDraft('user-1', 's1')).toBeNull();
    });

    it('checks before Save, and saves nothing when the surface was saved meanwhile', async () => {
      const update = jest.spyOn(apiClient, 'updateSurface');
      renderDraftPage();
      await editAndKeep();
      serve(savedMeanwhile as AgentSurface);

      fireEvent.click(screen.getByTestId('surface-save-button'));

      expect(await changedBanner()).toBeInTheDocument();
      expect(update).not.toHaveBeenCalled();
      expect(readDraft('user-1', 's1')).not.toBeNull();
    });

    it('saves again later without a warning after its own save', async () => {
      let stored = surface;
      (apiClient.getSurface as jest.Mock).mockImplementation(async () => stored);
      const update = jest
        .spyOn(apiClient, 'updateSurface')
        .mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => {
          stored = { ...surface, ...payload } as AgentSurface;
          return stored;
        });
      renderDraftPage();
      await editAndKeep();
      fireEvent.click(screen.getByTestId('surface-save-button'));
      await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(screen.queryByTestId('surface-editor-change-count')).toBeNull());

      fireEvent.click(screen.getByText('Close Access Point'));
      await screen.findByTestId('surface-editor-change-count');
      fireEvent.click(screen.getByTestId('surface-save-button'));

      await waitFor(() => expect(update).toHaveBeenCalledTimes(2));
      expect(screen.queryByTestId('surface-changed-since-banner')).toBeNull();
    });

    it('says the surface is gone when it was deleted before Save, and discards to the list', async () => {
      const update = jest.spyOn(apiClient, 'updateSurface');
      renderDraftPage();
      await editAndKeep();
      notFound();

      fireEvent.click(screen.getByTestId('surface-save-button'));

      expect(await screen.findByTestId('surface-deleted-since-banner')).toHaveTextContent(
        "Surface 's1' not found"
      );
      expect(screen.queryByTestId('surface-changed-since-save-button')).toBeNull();
      expect(screen.queryByTestId('surface-save-button')).toBeNull();
      expect(screen.queryByTestId('surface-editor-discard-button')).toBeNull();
      expect(update).not.toHaveBeenCalled();

      fireEvent.click(screen.getByTestId('surface-deleted-since-discard-button'));
      fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-confirm'));

      expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
      expect(readDraft('user-1', 's1')).toBeNull();
    });

    it('offers to discard the draft of a surface deleted since it was kept', async () => {
      const { unmount } = renderDraftPage();
      await editAndKeep();
      unmount();
      notFound();

      renderDraftPage();
      fireEvent.click(await screen.findByTestId('surface-deleted-discard-button'));
      fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-confirm'));

      expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
      expect(readDraft('user-1', 's1')).toBeNull();
    });

    it('offers no discard when the surface cannot be read for another reason, or has no draft', async () => {
      const { unmount } = renderDraftPage();
      await editAndKeep();
      unmount();
      (apiClient.getSurface as jest.Mock).mockRejectedValue(new ApiError('Gateway timeout', 504));
      const view = renderDraftPage();
      expect(await screen.findByRole('alert')).toHaveTextContent('Gateway timeout');
      expect(screen.queryByTestId('surface-deleted-discard-button')).toBeNull();
      view.unmount();

      localStorage.clear();
      notFound();
      renderDraftPage();
      expect(await screen.findByRole('alert')).toHaveTextContent("Surface 's1' not found");
      expect(screen.queryByTestId('surface-deleted-discard-button')).toBeNull();
    });
  });

  describe('editor header', () => {
    const header = () => screen.findByTestId('surface-editor-header');

    it('shows the name, the saved state and Save and apply, with nothing unsaved', async () => {
      renderDraftPage();

      expect(await header()).toHaveTextContent('agent');
      expect(screen.getByTestId('surface-editor-state')).toHaveTextContent('Ready');
      expect(screen.getByTestId('surface-save-button')).toHaveTextContent('Save and apply');
      expect(screen.queryByTestId('surface-editor-change-count')).toBeNull();
      expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
      expect(screen.queryByTestId('surface-editor-discard-button')).toBeNull();
      expect(screen.getAllByRole('button', { name: /save/i })).toHaveLength(1);
    });

    it('counts the unsaved changes, says where they are kept and keeps the count with the draft', async () => {
      renderDraftPage();

      await editAndKeep();

      expect(screen.getByTestId('surface-editor-change-count')).toHaveTextContent(
        '1 unsaved change'
      );
      expect(screen.getByTestId('surface-editor-kept')).toHaveTextContent(
        'Kept in this browser only'
      );
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
      expect(readDraft('user-1', 's1')?.changeCount).toBe(1);
    });

    it('does not count the route parts an opened panel fills in', async () => {
      renderDraftPage();
      await header();

      fireEvent.click(screen.getByText('Fill in the route parts'));

      await waitFor(() =>
        expect(screen.getByTestId('access-point-route-suffix')).toHaveTextContent(/^a$/)
      );
      await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
      expect(screen.queryByTestId('surface-editor-change-count')).toBeNull();
      expect(screen.getByTestId('changed-node-ids')).toBeEmptyDOMElement();
      expect(readDraft('user-1', 's1')).toBeNull();
    });

    it('counts a real change alone when a panel also filled in its route parts', async () => {
      renderDraftPage();
      await header();

      fireEvent.click(screen.getByText('Fill in the route parts'));
      fireEvent.click(screen.getByText('Edit the description'));

      expect(await screen.findByTestId('surface-editor-change-count')).toHaveTextContent(
        '1 unsaved change'
      );
      expect(screen.getByTestId('access-point-route-suffix')).toHaveTextContent(/^a$/);
      expect(screen.getByTestId('changed-node-ids')).toBeEmptyDOMElement();
    });

    it('drops a kept draft whose only difference is the route parts, with no banner', async () => {
      const { unmount } = renderDraftPage();
      await header();
      fireEvent.click(screen.getByText('Fill in the route parts'));
      fireEvent.click(screen.getByText('Edit the description'));
      await waitFor(() => expect(readDraft('user-1', 's1')).not.toBeNull());
      unmount();
      const saved = { ...surface, description: 'edited' } as AgentSurface;
      (apiClient.getSurface as jest.Mock).mockResolvedValue(saved);
      writeDraft('user-1', {
        ...readDraft('user-1', 's1')!,
        savedFingerprint: savedSurfaceFingerprint(saved),
      });

      renderDraftPage();

      await waitFor(() => expect(readDraft('user-1', 's1')).toBeNull());
      expect(screen.getByTestId('access-point-route-suffix')).toHaveTextContent(/^a$/);
      expect(screen.queryByTestId('surface-draft-banner')).toBeNull();
      expect(screen.queryByTestId('surface-changed-since-banner')).toBeNull();
      expect(screen.queryByTestId('surface-editor-change-count')).toBeNull();
    });

    it('says the changes are lost if you leave when no draft can be kept', async () => {
      renderDraftPage(null);
      await header();
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();

      fireEvent.click(screen.getByText('Turn on Public access'));

      expect(await screen.findByTestId('surface-editor-change-count')).toHaveTextContent(
        '1 unsaved change'
      );
      expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
      expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/);
    });

    it.each([
      ['Disabled', { status: 'disabled' }],
      ['Draft', { access_point_status: 'not_ready' }],
    ])('shows %s for the saved surface', async (state, saved) => {
      (apiClient.getSurface as jest.Mock).mockImplementation(async (id: string) => ({
        ...surface,
        ...saved,
        surface_id: id,
      }));
      renderDraftPage();

      await header();

      expect(screen.getByTestId('surface-editor-state')).toHaveTextContent(state);
    });

    it('returns to the last saved version on Discard changes and deletes the draft', async () => {
      renderDraftPage();
      await editAndKeep();

      fireEvent.click(screen.getByTestId('surface-editor-discard-button'));
      const question = await screen.findByTestId('surface-draft-discard-confirm');
      expect(question).toHaveTextContent('Discard changes?');
      expect(question).toHaveTextContent(
        'Your unsaved changes are deleted. The surface stays as it was last saved.'
      );
      fireEvent.click(screen.getByTestId('surface-draft-discard-confirm-confirm'));

      await waitFor(() =>
        expect(screen.getByTestId('access-point-public')).toHaveTextContent('undefined')
      );
      expect(screen.queryByTestId('surface-editor-change-count')).toBeNull();
      await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
      expect(readDraft('user-1', 's1')).toBeNull();
    });

    it('marks the changed element on the canvas until the change is discarded', async () => {
      renderDraftPage();
      await header();
      expect(screen.getByTestId('changed-node-ids')).toBeEmptyDOMElement();

      await editAndKeep();
      expect(screen.getByTestId('changed-node-ids')).toHaveTextContent(/^access-point$/);

      fireEvent.click(screen.getByTestId('surface-editor-discard-button'));
      fireEvent.click(await screen.findByTestId('surface-draft-discard-confirm-confirm'));
      await waitFor(() => expect(screen.getByTestId('changed-node-ids')).toBeEmptyDOMElement());
    });

    it('marks the changed elements of a restored draft', async () => {
      await reopenWithDraft();

      expect(screen.getByTestId('changed-node-ids')).toHaveTextContent(/^access-point$/);
    });

    it('leaves Discard and Save and apply to the return banner while it shows', async () => {
      const banner = await reopenWithDraft();

      expect(screen.getByTestId('surface-editor-change-count')).toHaveTextContent(
        '1 unsaved change'
      );
      expect(screen.queryByTestId('surface-editor-discard-button')).toBeNull();
      expect(screen.queryByTestId('surface-save-button')).toBeNull();
      expect(within(banner).getByTestId('surface-draft-discard-button')).toBeInTheDocument();
      expect(screen.getAllByRole('button', { name: 'Save and apply' })).toHaveLength(1);
    });

    it('clears the count after Save and apply', async () => {
      jest
        .spyOn(apiClient, 'updateSurface')
        .mockImplementation(async (_id: string, payload: Partial<AgentSurface>) => ({
          ...surface,
          ...payload,
        }));
      renderDraftPage();
      await editAndKeep();

      fireEvent.click(screen.getByTestId('surface-save-button'));

      await waitFor(() => expect(screen.queryByTestId('surface-editor-change-count')).toBeNull());
      expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
      expect(screen.getByTestId('changed-node-ids')).toBeEmptyDOMElement();
    });
  });
});
