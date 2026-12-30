import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import AddSurfacePage from '../AddSurfacePage';
import { apiClient } from '../../api';
import type { AgentSurface } from '../../api';
import { fetchRoutingConfig } from '../../components/surface-builder/elements/access-point/defaults';
import {
  showKeepOpenWarningToast,
  showSuccessCountdownToast,
  showToast,
  showUndoToast,
} from '../../utils/toaster';
import { DraftOwnerProvider } from '../../context/DraftOwnerContext';
import { listDrafts, writeDraft, type SurfaceDraft } from '../../utils/surfaceDrafts';
import { runNavGuard } from '../../utils/navGuard';

jest.mock('../../utils/toaster', () => ({
  ...jest.requireActual('../../utils/toaster'),
  showToast: jest.fn(),
  showKeepOpenWarningToast: jest.fn(),
  showSuccessCountdownToast: jest.fn(),
  showUndoToast: jest.fn(),
}));

const keepOpenToast = showKeepOpenWarningToast as jest.Mock;
const successToast = showSuccessCountdownToast as jest.Mock;
jest.mock('../../components/surface-builder/SurfaceCanvas', () => ({
  getIncompleteReason: () => null,
}));
jest.mock('../../components/surface-builder/elements/access-point/defaults', () => ({
  ...jest.requireActual('../../components/surface-builder/elements/access-point/defaults'),
  fetchRoutingConfig: jest.fn(),
}));
jest.mock('../../components/surface-builder/hooks/useSurfacePolicyDefinitions', () => ({
  useSurfacePolicyDefinitions: () => ({ status: 'loaded', ids: new Set<string>() }),
}));
jest.mock('../../components/surface-builder/templates/useSurfaceTemplates', () => ({
  useSurfaceTemplates: () => ({ templates: [], loading: false, error: null }),
}));
let mockCompleteCanvas = false;
jest.mock('../../components/surface-builder/hooks/useSurfaceBuilder', () => {
  const actual = jest.requireActual('../../components/surface-builder/hooks/useSurfaceBuilder');
  return {
    ...actual,
    useSurfaceBuilder: (...args: unknown[]) => {
      const builder = actual.useSurfaceBuilder(...args);
      if (!mockCompleteCanvas) return builder;
      return {
        ...builder,
        hasIncompleteNodes: false,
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
  return (
    <div>
      <output data-testid="name">{props.meta.name}</output>
      <input
        aria-label="Name"
        value={props.meta.name}
        onChange={e => props.setMeta.setName(e.target.value)}
      />
      <input
        aria-label="Description"
        value={props.meta.description}
        onChange={e => props.setMeta.setDescription(e.target.value)}
      />
      <button onClick={() => props.setMeta.setProtocol('mcp')}>Switch to MCP</button>
      <button onClick={() => props.onApplyJsonPayload(JSON.parse(props.configEditorValue))}>
        Apply config
      </button>
      <button
        onClick={() => {
          const ap = props.builder.state.nodes.find((n: any) => n.id === 'access-point');
          props.builder.handleNodeUpdate('access-point', { ...ap.config, public: true });
        }}
      >
        Turn on Public access
      </button>
      <button
        onClick={() => {
          const target = props.builder.state.nodes.find((n: any) => n.id === 'target');
          props.builder.handleNodeUpdate('target', {
            ...target.config,
            endpoint: 'https://agent.example',
          });
        }}
      >
        Set target
      </button>
      <button
        onClick={() => {
          const target = props.builder.state.nodes.find((n: any) => n.id === 'target');
          props.builder.handleNodeUpdate('target', { ...target.config, target_auth_enabled: true });
        }}
      >
        Turn on Target authentication
      </button>
      <button onClick={() => props.setJsonOverride('{ "name": ')}>Type unfinished config</button>
      <output data-testid="config-text">{props.jsonOverride ?? ''}</output>
      <output data-testid="config-error">{props.jsonError ?? ''}</output>
      <output data-testid="node-types">
        {props.builder.state.nodes.map((n: any) => n.type).join(',')}
      </output>
      <output data-testid="access-point-notice">{props.accessPointNotice ?? ''}</output>
      {props.editorHeader}
      {props.manageActions}
    </div>
  );
}

if (typeof globalThis.crypto?.randomUUID !== 'function') {
  Object.defineProperty(globalThis, 'crypto', {
    value: { randomUUID: () => '00000000-0000-4000-8000-000000000000' },
    configurable: true,
  });
}

const routingConfig = fetchRoutingConfig as jest.Mock;

const existing = [
  { name: 'a2a_surface_1', access_point: { protocol: 'a2a' } },
] as unknown as AgentSurface[];

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (v: T) => void;
  reject: (e: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  const d = {} as Deferred<T>;
  d.promise = new Promise<T>((resolve, reject) => {
    d.resolve = resolve;
    d.reject = reject;
  });
  return d;
}

const isDirty = () => {
  const ev = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(ev);
  return ev.defaultPrevented;
};

/** What the browser sends this tab when another tab writes `key`, or deletes it (`null`). */
const fromAnotherTab = (key: string, newValue: string | null) =>
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key, newValue, storageArea: localStorage }));
  });

const renderPage = () =>
  render(
    <MemoryRouter initialEntries={['/surfaces/new?protocol=a2a']}>
      <AddSurfacePage />
    </MemoryRouter>
  );

const routeSeeded = () =>
  act(async () => {
    await routingConfig.mock.results[0].value;
  });

const editDescription = () =>
  fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'edited' } });

describe('AddSurfacePage default name and unsaved changes', () => {
  let list: Deferred<AgentSurface[]>;

  beforeEach(() => {
    jest.restoreAllMocks();
    routingConfig.mockReset();
    routingConfig.mockResolvedValue({
      available_listen_addresses: ['https://gw.example'],
      channel_path_prefix: [{ id: 'agents', name: 'Agents', prefix: '/agents' }],
    });
    list = deferred<AgentSurface[]>();
    jest.spyOn(apiClient, 'listSurfaces').mockReturnValue(list.promise);
  });

  it('numbers past existing surfaces without marking the page dirty', async () => {
    renderPage();
    await routeSeeded();
    expect(screen.getByTestId('name')).toHaveTextContent(/^a2a_surface_1$/);

    await act(async () => list.resolve(existing));

    expect(screen.getByTestId('name')).toHaveTextContent(/^a2a_surface_2$/);
    expect(isDirty()).toBe(false);
    editDescription();
    expect(isDirty()).toBe(true);
  });

  it('falls back to the first name when the list fails, without marking the page dirty', async () => {
    renderPage();
    await routeSeeded();

    await act(async () => list.reject(new Error('offline')));

    expect(screen.getByTestId('name')).toHaveTextContent(/^a2a_surface_1$/);
    expect(isDirty()).toBe(false);
    editDescription();
    expect(isDirty()).toBe(true);
  });

  it('follows a protocol switch', async () => {
    renderPage();
    await routeSeeded();
    await act(async () => list.resolve(existing));

    fireEvent.click(screen.getByText('Switch to MCP'));

    expect(screen.getByTestId('name')).toHaveTextContent(/^mcp_surface_1$/);
  });

  it('keeps a typed name across a protocol switch', async () => {
    renderPage();
    await routeSeeded();
    await act(async () => list.resolve(existing));

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'payments' } });
    fireEvent.click(screen.getByText('Switch to MCP'));

    expect(screen.getByTestId('name')).toHaveTextContent(/^payments$/);
  });

  it('treats a typed name equal to the generated one as the default', async () => {
    renderPage();
    await routeSeeded();
    await act(async () => list.resolve(existing));

    const nameInput = screen.getByLabelText('Name');
    fireEvent.change(nameInput, { target: { value: 'a2a_surface_2x' } });
    expect(isDirty()).toBe(true);
    fireEvent.change(nameInput, { target: { value: 'a2a_surface_2' } });

    expect(isDirty()).toBe(false);
    fireEvent.click(screen.getByText('Switch to MCP'));
    expect(screen.getByTestId('name')).toHaveTextContent(/^mcp_surface_1$/);
  });

  it('marks the page dirty when an edit lands before the list loads', async () => {
    renderPage();
    await routeSeeded();

    editDescription();
    await act(async () => list.resolve(existing));

    expect(screen.getByTestId('name')).toHaveTextContent(/^a2a_surface_2$/);
    expect(isDirty()).toBe(true);
  });

  it('keeps the generated name following the protocol after an unchanged Config apply', async () => {
    renderPage();
    await routeSeeded();
    await act(async () => list.resolve(existing));

    fireEvent.click(screen.getByText('Apply config'));
    expect(screen.getByTestId('name')).toHaveTextContent(/^a2a_surface_2$/);
    fireEvent.click(screen.getByText('Switch to MCP'));

    expect(screen.getByTestId('name')).toHaveTextContent(/^mcp_surface_1$/);
  });

  it('keeps a typed name after an unchanged Config apply and a protocol switch', async () => {
    renderPage();
    await routeSeeded();
    await act(async () => list.resolve(existing));

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'payments' } });
    fireEvent.click(screen.getByText('Apply config'));
    fireEvent.click(screen.getByText('Switch to MCP'));

    expect(screen.getByTestId('name')).toHaveTextContent(/^payments$/);
  });
});

describe('AddSurfacePage caller access on create', () => {
  const toast = showToast as jest.Mock;
  let createSurface: jest.SpyInstance;

  beforeEach(() => {
    jest.restoreAllMocks();
    toast.mockReset();
    keepOpenToast.mockReset();
    successToast.mockReset();
    routingConfig.mockReset();
    routingConfig.mockResolvedValue({
      available_listen_addresses: ['https://gw.example'],
      channel_path_prefix: [{ id: 'agents', name: 'Agents', prefix: '/agents' }],
    });
    jest.spyOn(apiClient, 'listSurfaces').mockResolvedValue([]);
    createSurface = jest
      .spyOn(apiClient, 'createSurface')
      .mockResolvedValue({} as unknown as AgentSurface);
  });

  const create = () => {
    fireEvent.click(screen.getByText('Set target'));
    const button = screen.getByTestId('add-surface-create-button');
    expect(button).toBeEnabled();
    fireEvent.click(button);
  };

  const answeringWith = (warnings: string[]) =>
    createSurface.mockImplementation(async (_payload, options) => {
      options?.onWarnings?.(warnings);
      return {} as AgentSurface;
    });

  it("creates a surface with no Caller Context and leaves the response's not-ready warning out of the toast", async () => {
    const notReady =
      'This Access Point is not ready for external access. Add source authentication (a caller_authentication method), or set access_point.public to true to allow callers without credentials.';
    answeringWith([notReady]);
    renderPage();
    await routeSeeded();

    create();

    await waitFor(() => expect(createSurface).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(successToast).toHaveBeenCalledWith(expect.stringContaining('created'))
    );
    expect(toast.mock.calls.filter(c => c[0] === 'error')).toEqual([]);
    expect(keepOpenToast).not.toHaveBeenCalled();
  });

  it('shows the not-ready notice from the draft until Public access is on', async () => {
    renderPage();
    await routeSeeded();

    expect(screen.getByTestId('access-point-notice')).toHaveTextContent(/^not_ready$/);
    fireEvent.click(screen.getByText('Turn on Public access'));
    expect(screen.getByTestId('access-point-notice')).toHaveTextContent(/^$/);
  });

  it("creates a public surface and hides the response's public warning", async () => {
    const publicMessage =
      'This Access Point is public. Anyone who can reach it can call your agent without credentials.';
    answeringWith([publicMessage]);
    renderPage();
    await routeSeeded();
    fireEvent.click(screen.getByText('Turn on Public access'));

    create();

    await waitFor(() =>
      expect(successToast).toHaveBeenCalledWith(expect.stringContaining('created'))
    );
    expect(keepOpenToast).not.toHaveBeenCalled();
    expect(createSurface).toHaveBeenCalledTimes(1);
    expect(createSurface.mock.calls[0][0].access_point.public).toBe(true);
  });
});

function LocationProbe() {
  const location = useLocation();
  return (
    <output data-testid="location">
      {location.pathname} {JSON.stringify(location.state)}
    </output>
  );
}

describe('AddSurfacePage create warnings', () => {
  beforeAll(() => {
    mockCompleteCanvas = true;
  });
  afterAll(() => {
    mockCompleteCanvas = false;
  });

  const warning =
    "Transit Point 'crm' serves callers it does not authenticate and is reachable from other hosts: 0.0.0.0:8080";

  beforeEach(() => {
    jest.restoreAllMocks();
    (showToast as jest.Mock).mockReset();
    keepOpenToast.mockReset();
    successToast.mockReset();
    routingConfig.mockReset();
    routingConfig.mockResolvedValue({
      available_listen_addresses: ['https://gw.example'],
      channel_path_prefix: [{ id: 'agents', name: 'Agents', prefix: '/agents' }],
    });
    jest.spyOn(apiClient, 'listSurfaces').mockResolvedValue(existing);
  });

  const renderAt = () =>
    render(
      <MemoryRouter initialEntries={['/surfaces/new?protocol=a2a']}>
        <Routes>
          <Route path="/surfaces/new" element={<AddSurfacePage />} />
          <Route path="*" element={<LocationProbe />} />
        </Routes>
      </MemoryRouter>
    );

  const create = async (warnings: string[]) => {
    jest.spyOn(apiClient, 'createSurface').mockImplementation(async (_payload, options) => {
      options?.onWarnings?.(warnings);
      return { surface_id: 'new-id' } as AgentSurface;
    });
    renderAt();
    await routeSeeded();
    fireEvent.click(screen.getByTestId('add-surface-create-button'));
    await waitFor(() =>
      expect(keepOpenToast.mock.calls.length + successToast.mock.calls.length).toBe(1)
    );
  };

  it("opens the new surface's page with the gateway warnings, in one toast", async () => {
    await create([warning]);

    expect(showToast).not.toHaveBeenCalled();
    expect(successToast).not.toHaveBeenCalled();
    expect(keepOpenToast).toHaveBeenCalledTimes(1);
    expect(keepOpenToast).toHaveBeenCalledWith(
      expect.stringContaining(`created, with warnings:\n${warning}`)
    );
    expect(await screen.findByTestId('location')).toHaveTextContent(
      `/surfaces/new-id ${JSON.stringify({ saveWarnings: [warning] })}`
    );
  });

  it("carries only the warnings that are not the Access Point's", async () => {
    const notReady =
      "variant 'beta': This Access Point is not ready for external access. Add source authentication (a caller_authentication method), or set access_point.public to true to allow callers without credentials.";
    await create([notReady, warning]);

    expect(keepOpenToast.mock.calls[0][0]).not.toContain(notReady);
    expect(await screen.findByTestId('location')).toHaveTextContent(
      `/surfaces/new-id ${JSON.stringify({ saveWarnings: [warning] })}`
    );
  });

  it('returns to the surface list when the gateway answers with only Access Point warnings', async () => {
    const publicMessage =
      'This Access Point is public. Anyone who can reach it can call your agent without credentials.';
    await create([publicMessage]);

    const shown = [
      ...successToast.mock.calls.map(c => c[0]),
      ...keepOpenToast.mock.calls.map(c => c[0]),
    ];
    expect(shown).toHaveLength(1);
    expect(shown[0]).toContain('created');
    expect(shown[0]).not.toContain(publicMessage);
    expect(await screen.findByTestId('location')).toHaveTextContent(/^\/surfaces null$/);
  });

  it('returns to the surface list when the gateway answers with none', async () => {
    await create([]);

    const shown = [
      ...successToast.mock.calls.map(c => c[0]),
      ...keepOpenToast.mock.calls.map(c => c[0]),
    ];
    expect(shown).toHaveLength(1);
    expect(shown[0]).not.toContain('Transit Point');
    expect(await screen.findByTestId('location')).toHaveTextContent(/^\/surfaces null$/);
  });
});

describe('AddSurfacePage drafts', () => {
  let createSurface: jest.SpyInstance;

  function UrlProbe() {
    const location = useLocation();
    return <output data-testid="url">{`${location.pathname}${location.search}`}</output>;
  }

  const renderDraftPage = (url = '/surfaces/new?protocol=a2a', owner: string | null = 'user-1') =>
    render(
      <DraftOwnerProvider value={owner}>
        <MemoryRouter initialEntries={[url]}>
          <Routes>
            <Route
              path="/surfaces/new"
              element={
                <>
                  <AddSurfacePage />
                  <UrlProbe />
                </>
              }
            />
            <Route path="/surfaces" element={<output data-testid="surfaces-list" />} />
            <Route path="/secrets" element={<output data-testid="secrets-page" />} />
          </Routes>
        </MemoryRouter>
      </DraftOwnerProvider>
    );

  const onlyDraft = (owner = 'user-1'): SurfaceDraft => {
    const drafts = listDrafts(owner);
    expect(drafts).toHaveLength(1);
    return drafts[0];
  };

  /** Starts a surface, keeps a change as its draft, and leaves the page. */
  const keepDraft = async () => {
    const { unmount } = renderDraftPage();
    await routeSeeded();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'payments' } });
    editDescription();
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));
    unmount();
    return onlyDraft();
  };

  beforeAll(() => {
    mockCompleteCanvas = true;
  });

  afterAll(() => {
    mockCompleteCanvas = false;
  });

  beforeEach(() => {
    jest.restoreAllMocks();
    localStorage.clear();
    (showUndoToast as jest.Mock).mockReset();
    routingConfig.mockReset();
    routingConfig.mockResolvedValue({
      available_listen_addresses: ['https://gw.example'],
      channel_path_prefix: [{ id: 'agents', name: 'Agents', prefix: '/agents' }],
    });
    jest.spyOn(apiClient, 'listSurfaces').mockResolvedValue([]);
    createSurface = jest
      .spyOn(apiClient, 'createSurface')
      .mockResolvedValue({} as unknown as AgentSurface);
  });

  it('keeps a new surface as a draft once it changes, and names the draft in the address', async () => {
    renderDraftPage();
    await routeSeeded();

    editDescription();

    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));
    const draft = onlyDraft();
    expect(draft.savedFingerprint).toBeNull();
    expect(draft.name).toBe('a2a_surface_1');
    expect(screen.getByTestId('url')).toHaveTextContent(`/surfaces/new?draft=${draft.surfaceId}`);
  });

  it('keeps no draft while nothing changed', async () => {
    renderDraftPage();
    await routeSeeded();
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

    expect(listDrafts('user-1')).toEqual([]);
  });

  it('continues a draft from its address without the protocol picker', async () => {
    const draft = await keepDraft();

    renderDraftPage(`/surfaces/new?draft=${draft.surfaceId}`);

    expect(await screen.findByLabelText('Description')).toHaveValue('edited');
    expect(screen.getByTestId('name')).toHaveTextContent(/^payments$/);
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(onlyDraft().surfaceId).toBe(draft.surfaceId);
  });

  it('creates the surface under the id of its draft and deletes the draft', async () => {
    const draft = await keepDraft();
    renderDraftPage(`/surfaces/new?draft=${draft.surfaceId}`);
    fireEvent.click(await screen.findByText('Set target'));

    fireEvent.click(screen.getByTestId('add-surface-create-button'));

    await waitFor(() => expect(createSurface).toHaveBeenCalledTimes(1));
    expect(createSurface.mock.calls[0][0].surface_id).toBe(draft.surfaceId);
    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    expect(listDrafts('user-1')).toEqual([]);
  });

  it('keeps the draft when the create fails', async () => {
    createSurface.mockRejectedValue(new Error('Route already in use'));
    renderDraftPage();
    await routeSeeded();
    fireEvent.click(screen.getByText('Set target'));
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));

    fireEvent.click(screen.getByTestId('add-surface-create-button'));

    await waitFor(() => expect(createSurface).toHaveBeenCalledTimes(1));
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(listDrafts('user-1')).toHaveLength(1);
  });

  it('keeps the draft when its changes are undone', async () => {
    renderDraftPage();
    await routeSeeded();
    editDescription();
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));

    fireEvent.change(screen.getByLabelText('Description'), { target: { value: '' } });
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

    expect(listDrafts('user-1')).toHaveLength(1);
  });

  it('leaves on Back without a question or an Undo toast, and keeps the draft', async () => {
    renderDraftPage();
    await routeSeeded();
    editDescription();
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));

    fireEvent.click(screen.getByTestId('add-surface-back-button'));

    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    expect(showUndoToast).not.toHaveBeenCalled();
    expect(isDirty()).toBe(false);
    expect(listDrafts('user-1')).toHaveLength(1);
  });

  it('asks before Back when the browser refuses the draft, and leaves only on Discard', async () => {
    jest.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });
    renderDraftPage();
    await routeSeeded();
    editDescription();
    await waitFor(() => expect(isDirty()).toBe(true));
    expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/);

    fireEvent.click(screen.getByTestId('add-surface-back-button'));
    fireEvent.click(await screen.findByTestId('add-surface-discard-confirm-cancel'));

    expect(screen.queryByTestId('surfaces-list')).toBeNull();

    fireEvent.click(screen.getByTestId('add-surface-back-button'));
    fireEvent.click(await screen.findByTestId('add-surface-discard-confirm-confirm'));

    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
  });

  it('asks before Back while Target authentication has no secret picked, and keeps no draft', async () => {
    renderDraftPage();
    await routeSeeded();
    fireEvent.click(screen.getByText('Turn on Target authentication'));
    editDescription();
    await waitFor(() => expect(isDirty()).toBe(true));

    fireEvent.click(screen.getByTestId('add-surface-back-button'));

    expect(await screen.findByTestId('add-surface-discard-confirm')).toBeInTheDocument();
    expect(screen.queryByTestId('surfaces-list')).toBeNull();
    expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
    expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/);
    expect(listDrafts('user-1')).toEqual([]);
  });

  it('keeps the Config view text that does not parse yet with the draft', async () => {
    const { unmount } = renderDraftPage();
    await routeSeeded();
    fireEvent.click(screen.getByText('Type unfinished config'));
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));
    const draft = onlyDraft();
    unmount();

    renderDraftPage(`/surfaces/new?draft=${draft.surfaceId}`);

    await waitFor(() => expect(screen.getByTestId('config-text')).toHaveTextContent('{ "name":'));
    // The reason it does not apply comes back with it, so Save stays blocked.
    expect(screen.getByTestId('config-error')).not.toBeEmptyDOMElement();
  });

  it('restores a draft whose Transit Points share a listen path, for the operator to correct', async () => {
    const id = '11111111-1111-4111-8111-111111111111';
    const point = (alias: string) => ({
      id: `tp-${alias}`,
      alias,
      protocol: 'a2a',
      target_endpoint: `https://${alias}.example`,
      listen_address: 'https://gw.example',
      listen_path: '/out/same',
    });
    writeDraft('user-1', {
      surfaceId: id,
      name: 'clash',
      snapshot: JSON.stringify({
        payload: {
          access_point: {
            listen_address: 'https://gw.example',
            route: '/agents/a',
            protocol: 'a2a',
          },
          target: { endpoint: 'https://agent.example' },
          transit: { points: [point('crm'), point('erp')] },
        },
        customName: 'clash',
      }),
      savedFingerprint: null,
      changeCount: 0,
      keptAt: '2026-12-14T09:00:00.000Z',
    });

    renderDraftPage(`/surfaces/new?draft=${id}`);

    await waitFor(() =>
      expect(
        screen.getByTestId('node-types').textContent?.match(/transit-point-a2a/g)
      ).toHaveLength(2)
    );
    expect(screen.getByTestId('name')).toHaveTextContent(/^clash$/);
  });

  it('asks before a sidebar link when the browser refuses the draft, and goes there on Discard', async () => {
    jest.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });
    renderDraftPage();
    await routeSeeded();
    editDescription();
    await waitFor(() => expect(isDirty()).toBe(true));
    const link = document.createElement('a');
    document.body.appendChild(link);

    let allowed = true;
    act(() => {
      allowed = runNavGuard({ to: '/secrets', anchor: link });
    });

    expect(allowed).toBe(false);
    expect(await screen.findByTestId('add-surface-discard-confirm-confirm')).toHaveTextContent(
      /^Discard changes$/
    );
    fireEvent.click(screen.getByTestId('add-surface-discard-confirm-confirm'));
    expect(await screen.findByTestId('secrets-page')).toBeInTheDocument();
    link.remove();
  });

  it('follows a sidebar link without a question while the draft is kept', async () => {
    renderDraftPage();
    await routeSeeded();
    editDescription();
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));

    expect(runNavGuard({ to: '/secrets', anchor: document.body })).toBe(true);
    expect(screen.queryByTestId('add-surface-discard-confirm')).toBeNull();
  });

  it('starts a new surface, with the picker, from the draft address of another user', async () => {
    const draft = await keepDraft();

    renderDraftPage(`/surfaces/new?draft=${draft.surfaceId}`, 'user-2');
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

    expect(screen.queryByLabelText('Description')).toBeNull();
    expect(listDrafts('user-2')).toEqual([]);
  });

  it("starts a new surface, with the picker, from the draft address of a saved surface, and leaves that surface's draft alone", async () => {
    const savedDraft: SurfaceDraft = {
      surfaceId: '22222222-2222-4222-8222-222222222222',
      name: 'created since',
      snapshot: JSON.stringify({
        payload: { access_point: { protocol: 'a2a', route: '/agents/saved' } },
      }),
      savedFingerprint: 'fingerprint-of-the-saved-surface',
      changeCount: 1,
      keptAt: '2026-12-15T09:00:00.000Z',
    };
    writeDraft('user-1', savedDraft);

    renderDraftPage(`/surfaces/new?draft=${savedDraft.surfaceId}`);
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

    expect(screen.queryByLabelText('Description')).toBeNull();
    expect(listDrafts('user-1')).toEqual([savedDraft]);
  });

  it('keeps a new surface as a draft when the routing request brings no route', async () => {
    routingConfig.mockResolvedValue(null);
    renderDraftPage();
    await routeSeeded();
    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(listDrafts('user-1')).toEqual([]);

    editDescription();

    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));
    expect(onlyDraft().savedFingerprint).toBeNull();
  });

  it('asks before leaving once another tab writes the draft, until its next change is kept', async () => {
    renderDraftPage();
    await routeSeeded();
    editDescription();
    expect(await screen.findByTestId('surface-editor-kept')).toBeInTheDocument();
    const key = localStorage.key(0)!;

    fromAnotherTab(`${key}0`, '{}');
    expect(screen.getByTestId('surface-editor-kept')).toBeInTheDocument();
    expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
    expect(isDirty()).toBe(false);

    fromAnotherTab(key, localStorage.getItem(key));

    expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
    expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/);
    expect(isDirty()).toBe(true);
    fireEvent.click(screen.getByTestId('add-surface-back-button'));
    fireEvent.click(await screen.findByTestId('add-surface-discard-confirm-cancel'));
    expect(screen.queryByTestId('surfaces-list')).toBeNull();

    fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'edited again' } });

    expect(await screen.findByTestId('surface-editor-kept')).toBeInTheDocument();
    expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
    expect(isDirty()).toBe(false);
  });

  /** Another tab keeps its own changes over the draft this tab kept; returns what it kept. */
  const replacedByAnotherTab = () => {
    const theirs = { ...onlyDraft(), keptAt: '2026-12-16T09:00:00.000Z' };
    writeDraft('user-1', theirs);
    const key = localStorage.key(0)!;
    fromAnotherTab(key, localStorage.getItem(key));
    return theirs;
  };

  it('leaves the draft another tab wrote on Discard changes', async () => {
    renderDraftPage();
    await routeSeeded();
    editDescription();
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));
    const theirs = replacedByAnotherTab();

    fireEvent.click(screen.getByTestId('surface-editor-discard-button'));
    fireEvent.click(await screen.findByTestId('add-surface-discard-confirm-confirm'));

    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    expect(onlyDraft()).toEqual(theirs);
  });

  it('deletes the draft another tab wrote once the surface is created', async () => {
    renderDraftPage();
    await routeSeeded();
    fireEvent.click(screen.getByText('Set target'));
    await waitFor(() => expect(listDrafts('user-1')).toHaveLength(1));
    replacedByAnotherTab();

    fireEvent.click(screen.getByTestId('add-surface-create-button'));

    await waitFor(() => expect(createSurface).toHaveBeenCalledTimes(1));
    expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
    expect(listDrafts('user-1')).toEqual([]);
  });

  describe('editor header', () => {
    it('shows the name as Draft with Save and apply, and nothing kept yet', async () => {
      renderDraftPage();
      await routeSeeded();

      const header = screen.getByTestId('surface-editor-header');
      expect(header).toHaveTextContent('a2a_surface_1');
      expect(screen.getByTestId('surface-editor-state')).toHaveTextContent('Draft');
      expect(screen.getByTestId('add-surface-create-button')).toHaveTextContent('Save and apply');
      expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
      expect(screen.queryByTestId('surface-editor-discard-button')).toBeNull();
    });

    it('says the draft is kept in this browser only, with no count', async () => {
      renderDraftPage();
      await routeSeeded();

      editDescription();

      expect(await screen.findByTestId('surface-editor-kept')).toHaveTextContent(
        'Kept in this browser only'
      );
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();
      expect(screen.queryByTestId('surface-editor-change-count')).toBeNull();
    });

    it('says the changes are lost if you leave when no draft can be kept', async () => {
      renderDraftPage(undefined, null);
      await routeSeeded();
      expect(screen.queryByTestId('surface-editor-lost')).toBeNull();

      editDescription();

      await waitFor(() =>
        expect(screen.getByTestId('surface-editor-lost')).toHaveTextContent(/^Lost if you leave$/)
      );
      expect(screen.queryByTestId('surface-editor-kept')).toBeNull();
      expect(listDrafts('user-1')).toEqual([]);
    });

    it('keeps the draft when Discard changes is cancelled', async () => {
      renderDraftPage();
      await routeSeeded();
      editDescription();

      fireEvent.click(await screen.findByTestId('surface-editor-discard-button'));
      fireEvent.click(await screen.findByTestId('add-surface-discard-confirm-cancel'));

      expect(screen.queryByTestId('add-surface-discard-confirm')).toBeNull();
      expect(listDrafts('user-1')).toHaveLength(1);
    });

    it('deletes the draft on Discard changes and returns to the surfaces', async () => {
      renderDraftPage();
      await routeSeeded();
      editDescription();

      fireEvent.click(await screen.findByTestId('surface-editor-discard-button'));
      const question = await screen.findByTestId('add-surface-discard-confirm');
      expect(question).toHaveAccessibleName('Discard this unsaved surface?');
      expect(question).toHaveTextContent(
        /^Discard this unsaved surface\?\s*Cancel\s*Discard changes$/
      );
      const confirm = screen.getByTestId('add-surface-discard-confirm-confirm');
      expect(confirm).toHaveTextContent(/^Discard changes$/);
      fireEvent.click(confirm);

      expect(await screen.findByTestId('surfaces-list')).toBeInTheDocument();
      expect(listDrafts('user-1')).toEqual([]);
    });
  });
});
