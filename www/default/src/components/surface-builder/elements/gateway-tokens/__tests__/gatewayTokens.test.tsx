import React, { useState } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import { registry } from '../../index';
import { buildCanvasBlob } from '../../registry';
import { deriveEdges } from '../../edges/deriveEdges';
import { tryDrop } from '../../edges/archetypes';
import { nodesFromSurface } from '../../../nodesFromSurface';
import { withResourceAuthorizationSettled } from '../settle';
import { matchTokenSources, stsClientSources, workloadIssuerSources } from '../tokenSources';
import { gatewayTokensCanvasReason } from '../canvasReason';
import GatewayTokensPanel from '../GatewayTokensPanel';
import ElementPalette from '../../../ElementPalette';
import { SurfaceMetaProvider, type SurfaceMetaValue } from '../../../SurfaceMetaContext';
import type { CanvasNode, ConfigPanelProps, SurfaceContext } from '../../types';
import type { AgentSurface } from '../../../../../api';
import { apiClient } from '../../../../../api';

let mockWagOn = true;
let mockPermissions = new Set(['sts_clients.view', 'workload_issuers.view']);
let mockRouting: Record<string, unknown> | null = {
  mcp_issuer: 'https://gateway.example/api/oauth2/mcp',
};

jest.mock('../../../../../api', () => ({ apiClient: { fetch: jest.fn() } }));
jest.mock('../../../../../utils/featureFlags', () => ({
  useAgentPayFlag: () => ({ enabled: false, loaded: true }),
  useWorkloadGrantsFlag: () => ({ enabled: mockWagOn, loaded: true }),
}));
jest.mock('../../../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({
    loading: false,
    hasPermission: (feature: string) => mockPermissions.has(feature),
  }),
}));
jest.mock('../../access-point/defaults', () => ({
  ...jest.requireActual('../../access-point/defaults'),
  fetchRoutingConfig: () => Promise.resolve(mockRouting),
  getCachedRoutingConfig: () => mockRouting,
}));

const RESOURCE = 'https://gateway.example/mcp/news';
const STS_CLIENTS = [
  {
    id: 'c1',
    client_id: 'alpha',
    name: 'Alpha',
    allowed_audiences: [RESOURCE],
    allowed_scopes: ['tools'],
  },
  { id: 'c2', client_id: 'bravo', name: '', allowed_audiences: [RESOURCE], allowed_scopes: [] },
  {
    id: 'c3',
    client_id: 'charlie',
    name: 'Charlie',
    allowed_audiences: ['https://other.example'],
    allowed_scopes: [],
  },
];
const WORKLOAD_ISSUERS = [
  { id: 'w1', name: 'Claude Managed Agents', allowed_resources: [RESOURCE], allowed_scopes: [] },
];

let stsClients: unknown[] = STS_CLIENTS;
let workloadIssuers: unknown[] = WORKLOAD_ISSUERS;
const json = (body: unknown, status = 200) =>
  ({ ok: status < 300, status, json: () => Promise.resolve(body) }) as Response;

beforeEach(() => {
  mockWagOn = true;
  mockPermissions = new Set(['sts_clients.view', 'workload_issuers.view']);
  mockRouting = { mcp_issuer: 'https://gateway.example/api/oauth2/mcp' };
  stsClients = STS_CLIENTS;
  workloadIssuers = WORKLOAD_ISSUERS;
  (apiClient.fetch as jest.Mock).mockImplementation((url: string) =>
    Promise.resolve(
      url === '/api/v1/sts/clients'
        ? json(stsClients)
        : url === '/api/v1/sts/workload-issuers'
          ? json(workloadIssuers)
          : json({}, 404)
    )
  );
});

const accessPoint: CanvasNode = {
  id: 'access-point',
  type: 'access-point',
  label: 'Access Point',
  configured: true,
  config: { listen_address: 'https://gateway.example', route: '/mcp/news' },
};
const target: CanvasNode = {
  id: 'target',
  type: 'target',
  label: 'Target',
  configured: true,
  config: { endpoint: 'https://upstream.example/mcp' },
};
const node = (type: CanvasNode['type'], config: Record<string, unknown> = {}): CanvasNode => ({
  id: type,
  type,
  label: '',
  configured: true,
  config,
  slotId: `request:${type}`,
});

const definition = () => registry.get('gateway-tokens')!;

const surfaceContext = (
  allNodes: CanvasNode[],
  protocol: 'mcp' | 'a2a' = 'mcp'
): SurfaceContext => ({
  protocol,
  accessPoint: accessPoint.config,
  target: target.config,
  transitPoints: [],
  allNodes,
});

const failingDependencies = (config: Record<string, unknown>, ctx: SurfaceContext) =>
  (definition().featureDependencies ?? [])
    .filter(rule => rule.condition(config, ctx) && !rule.check(config, ctx))
    .map(rule => (typeof rule.message === 'string' ? rule.message : rule.message(config, ctx)));

describe('the Gateway Tokens element', () => {
  it('is an MCP element named for both kinds of token, right after Caller Context', () => {
    const def = definition();
    expect(def.label).toBe('Gateway Tokens (STS/WAG)');
    expect(def.protocols).toEqual(['mcp']);
    expect(def.paletteCategory).toBe('policy');
    expect(def.paletteOrder).toBeGreaterThan(registry.get('caller-auth')!.paletteOrder);
    expect(def.paletteOrder).toBeLessThan(registry.get('policy')!.paletteOrder);
    expect(def.payloadPath).toBe('mcp_http.authorization');
  });

  it('writes its resource and scopes to mcp_http.authorization', () => {
    const nodes = [
      accessPoint,
      node('gateway-tokens', { resource: RESOURCE, scopes: ['tools'] }),
      target,
    ];
    const payload = registry.buildPayload({
      protocol: 'mcp',
      surfaceMeta: { name: 's', tags: [], status: 'active' },
      allNodes: nodes,
      nodesOfType: type => nodes.filter(n => n.type === type),
      firstNodeOfType: type => nodes.find(n => n.type === type),
    });
    expect(payload.mcp_http).toEqual({ authorization: { resource: RESOURCE, scopes: ['tools'] } });
  });

  it('loads a stored mcp_http.authorization as the first element on the request arrow', () => {
    const nodes = nodesFromSurface({
      name: 's',
      status: 'active',
      tags: [],
      protocol: 'mcp',
      access_point: { listen_address: 'https://gateway.example', route: '/mcp/news' },
      target: { endpoint: 'https://upstream.example/mcp' },
      mcp_http: { allowed_origins: [], authorization: { resource: RESOURCE, scopes: [] } },
    } as unknown as AgentSurface);
    expect(nodes.find(n => n.type === 'gateway-tokens')).toMatchObject({
      id: 'gateway-tokens',
      slotId: 'request:gateway-tokens',
      parentId: 'access-point',
      config: { resource: RESOURCE, scopes: [] },
    });
    expect(nodes.find(n => n.id === 'target')?.parentId).toBe('gateway-tokens');
  });

  it('is incomplete until it has a resource', () => {
    expect(definition().incompleteReason({ resource: '', scopes: [] })).toBe(
      'Enter the resource URL'
    );
    expect(definition().incompleteReason({ resource: RESOURCE, scopes: [] })).toBeNull();
  });

  it('refuses a resource or scope the gateway would refuse', () => {
    const validate = definition().validate!;
    expect(validate({ resource: RESOURCE, scopes: ['tools'] })).toEqual([]);
    expect(validate({ resource: 'http://gateway.example/mcp/news', scopes: [] })).toEqual([
      expect.objectContaining({ field: 'resource' }),
    ]);
    expect(validate({ resource: RESOURCE, scopes: ['two words'] })).toEqual([
      expect.objectContaining({ field: 'scopes' }),
    ]);
  });

  it('needs an MCP Access Point, its own route, and no Caller Context beside it', () => {
    const config = { resource: RESOURCE, scopes: [] };
    const tokens = node('gateway-tokens', config);
    expect(failingDependencies(config, surfaceContext([accessPoint, tokens, target]))).toEqual([]);
    expect(
      failingDependencies(config, surfaceContext([accessPoint, tokens, target], 'a2a'))
    ).toEqual(['Gateway Tokens need an MCP Access Point']);
    expect(
      failingDependencies(
        { resource: 'https://gateway.example/mcp/other', scopes: [] },
        surfaceContext([accessPoint, tokens, target])
      )
    ).toEqual(["The resource URL's path must be the Access Point route exactly"]);
    expect(
      failingDependencies(
        config,
        surfaceContext([accessPoint, tokens, node('caller-auth'), target])
      )
    ).toEqual(["Gateway Tokens and Caller Context can't both be on the Access Point: remove one"]);
  });
});

const ready = (sources: unknown[]) => ({
  state: 'ready' as const,
  sources: stsClientSources(sources),
});
const known = (sts: unknown[], wag: { state: 'off' } | ReturnType<typeof ready>) => ({
  mcpIssuer: 'https://gateway.example/api/oauth2/mcp',
  stsClients: ready(sts),
  workloadIssuers: wag,
});

describe('a saved canvas', () => {
  const surface = (authorization?: { resource: string; scopes: string[] }) => ({
    name: 'news',
    status: 'active',
    tags: [],
    access_point: {
      listen_address: 'https://gateway.example',
      route: '/mcp/news',
      protocol: 'mcp',
    },
    target: { endpoint: 'https://tools.example/mcp' },
    ...(authorization ? { mcp_http: { authorization } } : {}),
  });
  const gatewayTokens = (payload: unknown) =>
    registry.nodesFromPayload(payload).find(node => node.type === 'gateway-tokens');
  const canvasOf = (payload: unknown) => buildCanvasBlob(registry.nodesFromPayload(payload));

  it('does not restore a requirement removed outside the dashboard', () => {
    const canvas = canvasOf(surface({ resource: RESOURCE, scopes: ['tools'] }));

    expect(gatewayTokens({ ...surface(), canvas })).toBeUndefined();
  });

  it('keeps an element saved without a resource', () => {
    const nodes = registry.nodesFromPayload(surface({ resource: RESOURCE, scopes: [] }));
    const canvas = buildCanvasBlob(
      nodes.map(node =>
        node.type === 'gateway-tokens' ? { ...node, config: { resource: '', scopes: [] } } : node
      )
    );

    expect(gatewayTokens({ ...surface(), canvas })).toBeDefined();
  });

  it('takes the stored requirement over the canvas one', () => {
    const canvas = canvasOf(surface({ resource: RESOURCE, scopes: ['tools'] }));

    const node = gatewayTokens({ ...surface({ resource: RESOURCE, scopes: ['read'] }), canvas });

    expect(node?.config).toEqual({ resource: RESOURCE, scopes: ['read'] });
  });
});

describe('the canvas', () => {
  const tokens = node('gateway-tokens', { resource: RESOURCE, scopes: [] });
  const issuer = { mcp_issuer: 'https://gateway.example/api/oauth2/mcp' } as never;

  it('draws the element unconfigured while nothing can get a token for it', () => {
    expect(gatewayTokensCanvasReason(tokens, issuer, known([], { state: 'off' }))).toBe(
      'Nothing can get a token yet'
    );
    expect(
      gatewayTokensCanvasReason(tokens, issuer, known(STS_CLIENTS, { state: 'off' }))
    ).toBeNull();
    expect(
      gatewayTokensCanvasReason(
        tokens,
        issuer,
        known(
          [],
          ready(WORKLOAD_ISSUERS.map(w => ({ ...w, allowed_audiences: w.allowed_resources })))
        )
      )
    ).toBeNull();
  });

  it('says nothing about sources it could not read or the user may not view', () => {
    expect(
      gatewayTokensCanvasReason(tokens, issuer, {
        mcpIssuer: 'https://gateway.example/api/oauth2/mcp',
        stsClients: { state: 'denied' },
        workloadIssuers: { state: 'off' },
      })
    ).toBeNull();
    expect(gatewayTokensCanvasReason(tokens, issuer, undefined)).toBeNull();
  });

  it("matches a variant's own resource", () => {
    const variantClient = [
      { id: 'v', name: 'V', allowed_audiences: [`${RESOURCE}$beta`], allowed_scopes: [] },
    ];
    expect(
      gatewayTokensCanvasReason(tokens, issuer, known(variantClient, { state: 'off' }), 'beta')
    ).toBeNull();
    expect(gatewayTokensCanvasReason(tokens, issuer, known(variantClient, { state: 'off' }))).toBe(
      'Nothing can get a token yet'
    );
  });

  it('draws the element unconfigured while the gateway has no MCP issuer', () => {
    const tokens = node('gateway-tokens', { resource: RESOURCE, scopes: [] });
    expect(gatewayTokensCanvasReason(tokens, { mcp_issuer: null } as never)).toBe(
      'No MCP issuer on this gateway'
    );
    expect(
      gatewayTokensCanvasReason(tokens, {
        mcp_issuer: 'https://gateway.example/api/oauth2/mcp',
      } as never)
    ).toBeNull();
    expect(gatewayTokensCanvasReason(tokens, null)).toBeNull();
    expect(
      gatewayTokensCanvasReason(node('caller-auth'), { mcp_issuer: null } as never)
    ).toBeNull();
  });
});

describe('the Access Point → Managed Agent request arrow', () => {
  const arrow = (nodes: CanvasNode[]) => deriveEdges(nodes).find(e => e.archetype === 'ap-ma')!;
  const chained = (middle: CanvasNode): CanvasNode[] => [
    accessPoint,
    { ...middle, parentId: 'access-point' },
    { ...target, parentId: middle.id },
  ];

  it('takes Gateway Tokens first', () => {
    const result = tryDrop(
      arrow([accessPoint, { ...target, parentId: 'access-point' }]),
      'gateway-tokens',
      'request'
    );
    expect(result).toEqual({ ok: true, slotId: 'request:gateway-tokens' });
  });

  it('refuses Gateway Tokens while Caller Context is on it', () => {
    const result = tryDrop(arrow(chained(node('caller-auth'))), 'gateway-tokens', 'request');
    expect(result).toMatchObject({ ok: false, conflictingNodeId: 'caller-auth' });
    expect(result.ok ? '' : result.reason).toMatch(/remove Caller authentication first/);
  });

  it('refuses Caller Context while Gateway Tokens are on it', () => {
    const result = tryDrop(arrow(chained(node('gateway-tokens'))), 'caller-auth', 'request');
    expect(result).toMatchObject({ ok: false, conflictingNodeId: 'gateway-tokens' });
    expect(result.ok ? '' : result.reason).toMatch(/remove Gateway tokens first/);
  });
});

describe('withResourceAuthorizationSettled', () => {
  const stored = {
    mcp_http: {
      allowed_origins: ['https://app.example'],
      authorization: { resource: RESOURCE, scopes: [] },
    },
  } as Partial<AgentSurface>;

  it('keeps the stored mcp_http settings beside the authorization the element writes', () => {
    const next = {
      mcp_http: { authorization: { resource: RESOURCE, scopes: ['tools'] } },
    } as Partial<AgentSurface>;
    expect(withResourceAuthorizationSettled(stored, next).mcp_http).toEqual({
      allowed_origins: ['https://app.example'],
      authorization: { resource: RESOURCE, scopes: ['tools'] },
    });
  });

  it('sends a removed element as a null authorization, keeping the other settings', () => {
    expect(withResourceAuthorizationSettled(stored, {}).mcp_http).toEqual({
      allowed_origins: ['https://app.example'],
      authorization: null,
    });
  });

  it('leaves a surface that never had one alone', () => {
    const next = { name: 's' } as Partial<AgentSurface>;
    expect(withResourceAuthorizationSettled({}, next)).toBe(next);
  });
});

describe('matchTokenSources', () => {
  it('counts the sources that list the resource and allow every required scope', () => {
    const match = matchTokenSources(stsClientSources(STS_CLIENTS), RESOURCE, ['tools']);
    expect(match.allowed).toEqual([{ id: 'c1', name: 'Alpha' }]);
    expect(match.missingScopes).toEqual([{ id: 'c2', name: 'bravo', missing: ['tools'] }]);
  });

  it('needs no scope when the Access Point requires none', () => {
    expect(
      matchTokenSources(workloadIssuerSources(WORKLOAD_ISSUERS), RESOURCE, []).allowed
    ).toEqual([{ id: 'w1', name: 'Claude Managed Agents' }]);
    expect(matchTokenSources(workloadIssuerSources(WORKLOAD_ISSUERS), '', []).allowed).toEqual([]);
  });
});

describe('the palette', () => {
  const renderPalette = (protocol: string) => {
    render(<ElementPalette existingNodes={[]} protocol={protocol} variant="inline" />);
    fireEvent.change(screen.getByPlaceholderText('Filter elements…'), { target: { value: 'a' } });
  };

  it('offers Gateway Tokens on an MCP surface, whatever the WAG flag', () => {
    mockWagOn = false;
    renderPalette('mcp');
    expect(screen.getByTestId('palette-item-gateway-tokens')).toHaveTextContent(
      'Gateway Tokens (STS/WAG)'
    );
  });

  it('does not offer Gateway Tokens on an A2A surface', () => {
    renderPalette('a2a');
    expect(screen.queryByTestId('palette-item-gateway-tokens')).not.toBeInTheDocument();
  });
});

describe('the Gateway Tokens panel', () => {
  const Harness: React.FC<{
    initial: Record<string, unknown>;
    latest: { config?: Record<string, unknown> };
    meta?: Partial<SurfaceMetaValue>;
    hasAttemptedSave?: boolean;
  }> = ({ initial, latest, meta, hasAttemptedSave = false }) => {
    const [config, setConfig] = useState(initial);
    latest.config = config;
    const updateFields = (fields: Record<string, unknown>) =>
      setConfig(prev => ({ ...prev, ...fields }));
    const props: ConfigPanelProps = {
      node: node('gateway-tokens', config),
      config,
      updateField: (field, value) => updateFields({ [field]: value }),
      updateFields,
      protocol: 'mcp',
      allNodes: [accessPoint, node('gateway-tokens', config), target],
      hasAttemptedSave,
      replaceCommit: () => undefined,
    };
    const body = (
      <MemoryRouter>
        <GatewayTokensPanel {...props} />
      </MemoryRouter>
    );
    return meta ? (
      <SurfaceMetaProvider value={meta as SurfaceMetaValue}>{body}</SurfaceMetaProvider>
    ) : (
      body
    );
  };

  const open = (
    props: Omit<React.ComponentProps<typeof Harness>, 'latest'> = {
      initial: { resource: RESOURCE, scopes: [] },
    }
  ) => {
    const latest: { config?: Record<string, unknown> } = {};
    render(<Harness {...props} latest={latest} />);
    return latest;
  };
  const row = (id: string) => screen.getByTestId(`gateway-tokens-source-${id}`);

  it('explains what it means for STS clients and for WAG agents in a call-out', () => {
    open();
    const callout = screen.getByTestId('gateway-tokens-context');
    expect(callout).toHaveTextContent('What this means for STS clients and WAG agents');
    fireEvent.click(screen.getByTestId('gateway-tokens-context-toggle'));
    expect(callout).toHaveTextContent('Allowed Audiences');
    expect(callout).toHaveTextContent('MCP Access Points');
  });

  it("shows the gateway's MCP issuer as ready", async () => {
    open();
    await waitFor(() =>
      expect(row('mcp-issuer')).toHaveTextContent('https://gateway.example/api/oauth2/mcp')
    );
    expect(screen.getByTestId('gateway-tokens-source-mcp-issuer-status')).toHaveAttribute(
      'aria-label',
      'Ready'
    );
  });

  it('warns when the gateway has no MCP issuer', async () => {
    mockRouting = { mcp_issuer: null };
    open();
    await waitFor(() =>
      expect(row('mcp-issuer')).toHaveTextContent('add sts.mcp_issuer to gateway.json and restart')
    );
    expect(screen.getByTestId('gateway-tokens-source-mcp-issuer-status')).toHaveAttribute(
      'aria-label',
      expect.stringContaining('Not set')
    );
  });

  it('names the STS clients that may get a token, and those that lack a required scope', async () => {
    open({ initial: { resource: RESOURCE, scopes: ['tools'] } });
    await waitFor(() => expect(row('sts-clients')).toHaveTextContent('1 may get a token: Alpha'));
    expect(row('sts-clients')).toHaveTextContent('bravo lists it without scope tools');
    expect(screen.getByTestId('gateway-tokens-source-sts-clients-configure-link')).toHaveAttribute(
      'href',
      '/credentials?tab=sts-clients'
    );
  });

  it('names the workload issuers whose agents may get a token', async () => {
    open();
    await waitFor(() =>
      expect(row('workload-issuers')).toHaveTextContent('1 may get a token: Claude Managed Agents')
    );
    const link = screen.getByTestId('gateway-tokens-source-workload-issuers-configure-link');
    expect(link).toHaveAttribute('href', '/credentials?tab=workload-issuers');
    expect(link).toHaveAttribute('target', '_blank');
  });

  it('says WAG is off, with a way to turn it on, while the flag is off', async () => {
    mockWagOn = false;
    open();
    await waitFor(() =>
      expect(row('workload-issuers')).toHaveTextContent(
        'Workload Authorization Grants are turned off'
      )
    );
    expect(
      screen.getByTestId('gateway-tokens-source-workload-issuers-turn-on-link')
    ).toHaveAttribute('href', '/settings?tab=admin');
    expect(apiClient.fetch).not.toHaveBeenCalledWith('/api/v1/sts/workload-issuers');
  });

  it("says when the user can't see a kind of source", async () => {
    mockPermissions = new Set(['workload_issuers.view']);
    open();
    await waitFor(() => expect(row('sts-clients')).toHaveTextContent("You can't view STS clients"));
    expect(apiClient.fetch).not.toHaveBeenCalledWith('/api/v1/sts/clients');
  });

  it('uses the sources the surface page read, without reading them again', async () => {
    open({
      initial: { resource: RESOURCE, scopes: [] },
      meta: { readOnly: false, tokenSources: known([], { state: 'off' }) },
    });
    expect(await screen.findByTestId('gateway-tokens-no-source-warning')).toBeInTheDocument();
    expect(apiClient.fetch).not.toHaveBeenCalled();
  });

  it('warns when nothing can get a token for this Access Point', async () => {
    stsClients = [];
    workloadIssuers = [];
    open();
    expect(await screen.findByTestId('gateway-tokens-no-source-warning')).toHaveTextContent(
      'Nothing can get a token for this Access Point yet'
    );
  });

  it('starts with the Entry point URL as the resource', () => {
    const latest = open({ initial: { resource: '', scopes: [] } });
    expect(screen.getByTestId('gateway-tokens-resource-input')).toHaveValue(RESOURCE);
    expect(latest.config?.resource).toBe(RESOURCE);
  });

  it('adds a required scope', () => {
    const latest = open();
    fireEvent.change(screen.getByTestId('gateway-tokens-scope-input'), {
      target: { value: 'tools' },
    });
    fireEvent.click(screen.getByTestId('gateway-tokens-add-scope-button'));
    expect(latest.config?.scopes).toEqual(['tools']);
  });

  it('offers the Entry point URL when the resource differs from it', () => {
    const latest = open({ initial: { resource: 'https://gateway.example/old', scopes: [] } });
    fireEvent.click(screen.getByTestId('gateway-tokens-use-entry-point-url-button'));
    expect(latest.config?.resource).toBe(RESOURCE);
  });

  it('shows a resource on another route as an error after a save attempt', () => {
    open({
      initial: { resource: 'https://gateway.example/mcp/other', scopes: [] },
      hasAttemptedSave: true,
    });
    expect(screen.getByTestId('gateway-tokens-resource-error')).toHaveTextContent(
      'The resource path must be the Access Point route: /mcp/news'
    );
  });

  it("is read-only in a variant view and matches sources on the variant's resource", async () => {
    stsClients = [
      {
        id: 'c9',
        client_id: 'beta',
        name: 'Beta',
        allowed_audiences: [`${RESOURCE}$beta`],
        allowed_scopes: [],
      },
    ];
    open({
      initial: { resource: RESOURCE, scopes: [] },
      meta: { activeVariantAlias: 'beta', readOnly: false },
    });
    expect(screen.getByTestId('gateway-tokens-resource-input')).toBeDisabled();
    expect(screen.getByTestId('gateway-tokens-scope-input')).toBeDisabled();
    expect(screen.getByTestId('gateway-tokens-variant-note')).toHaveTextContent(`${RESOURCE}$beta`);
    await waitFor(() => expect(row('sts-clients')).toHaveTextContent('1 may get a token: Beta'));
  });
});
