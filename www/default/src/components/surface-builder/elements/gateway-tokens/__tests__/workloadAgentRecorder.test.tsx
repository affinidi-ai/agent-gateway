import React, { useState } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import { registry } from '../../index';
import { nodesFromSurface } from '../../../nodesFromSurface';
import GatewayTokensPanel from '../GatewayTokensPanel';
import GatewayTokensRecorderFullscreenPanel from '../GatewayTokensRecorderFullscreenPanel';
import {
  RECORDER_NEEDS_JWT_CLAIM_IDENTITY,
  RECORDER_NEEDS_STABLE_CALLER_DIDS,
} from '../workloadAgentRecorder';
import { SurfaceMetaProvider, type SurfaceMetaValue } from '../../../SurfaceMetaContext';
import type { CanvasNode, ConfigPanelProps, SurfaceContext } from '../../types';
import type { AgentSurface } from '../../../../../api';
import { apiClient } from '../../../../../api';

let mockRouting: Record<string, unknown> | null = null;

jest.mock('../../../../../api', () => ({
  apiClient: {
    fetch: jest.fn(),
    listTrustRegistries: jest.fn(),
    listIssuers: jest.fn(),
    listAuthorities: jest.fn(),
  },
}));
jest.mock('../../../../../utils/featureFlags', () => ({
  useAgentPayFlag: () => ({ enabled: false, loaded: true }),
  useWorkloadGrantsFlag: () => ({ enabled: true, loaded: true }),
}));
jest.mock('../../../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({ loading: false, hasPermission: () => true }),
}));
jest.mock('../../access-point/defaults', () => ({
  ...jest.requireActual('../../access-point/defaults'),
  fetchRoutingConfig: () => Promise.resolve(mockRouting),
  getCachedRoutingConfig: () => mockRouting,
}));

const RESOURCE = 'https://gateway.example/mcp/news';
const ENTRY = {
  trust_registry_id: 'tr-1',
  issuer_did: 'did:web:issuer.example',
  authority_did: 'did:web:authority.example',
  authority_source: 'authority',
  include_owned_agent: true,
  custom_resources: [],
};
const SECOND_ENTRY = { ...ENTRY, trust_registry_id: 'tr-2' };

const json = (body: unknown, status = 200) =>
  ({ ok: status < 300, status, json: () => Promise.resolve(body) }) as Response;

beforeEach(() => {
  mockRouting = { mcp_issuer: 'https://gateway.example/api/oauth2/mcp', stable_caller_dids: true };
  (apiClient.fetch as jest.Mock).mockImplementation(() => Promise.resolve(json([])));
  (apiClient.listTrustRegistries as jest.Mock).mockResolvedValue([
    { id: 'tr-1', name: 'TR One', connection_status: 'connected' },
    { id: 'tr-2', name: 'TR Two', connection_status: 'connected' },
  ]);
  (apiClient.listIssuers as jest.Mock).mockResolvedValue([]);
  (apiClient.listAuthorities as jest.Mock).mockResolvedValue([]);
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
const tokensNode = (config: Record<string, unknown>): CanvasNode => ({
  id: 'gateway-tokens',
  type: 'gateway-tokens',
  label: '',
  configured: true,
  config,
  slotId: 'request:gateway-tokens',
});
const inboundIdentity = (config: Record<string, unknown>): CanvasNode => ({
  id: 'identity-inbound',
  type: 'identity',
  label: '',
  configured: true,
  config,
  slotId: 'request:identity-inbound',
});
const fromSub = inboundIdentity({ type: 'from_jwt_claim', claim: 'sub' });

const recording = (entries: unknown[] = [ENTRY]) => ({
  resource: RESOURCE,
  scopes: [],
  record_new_agents: true,
  agent_recorder_entries: entries,
});

const stored = (accessPointFields: Record<string, unknown> = {}, extra = {}) =>
  ({
    name: 's',
    status: 'active',
    tags: [],
    access_point: {
      listen_address: 'https://gateway.example',
      route: '/mcp/news',
      protocol: 'mcp',
      ...accessPointFields,
    },
    target: { endpoint: 'https://upstream.example/mcp' },
    mcp_http: { authorization: { resource: RESOURCE, scopes: [] } },
    ...extra,
  }) as unknown as AgentSurface;

const build = (nodes: CanvasNode[]) =>
  registry.buildPayload({
    protocol: 'mcp',
    surfaceMeta: { name: 's', tags: [], status: 'active' },
    allNodes: nodes,
    nodesOfType: type => nodes.filter(n => n.type === type),
    firstNodeOfType: type => nodes.find(n => n.type === type),
  });

const definition = () => registry.get('gateway-tokens')!;

const failingDependencies = (
  config: Record<string, unknown>,
  allNodes: CanvasNode[],
  base?: SurfaceContext['base']
) => {
  const ctx: SurfaceContext = {
    protocol: 'mcp',
    accessPoint: accessPoint.config,
    target: target.config,
    transitPoints: [],
    allNodes,
    ...(base ? { base } : {}),
  };
  return (definition().featureDependencies ?? [])
    .filter(rule => rule.condition(config, ctx) && !rule.check(config, ctx))
    .map(rule => (typeof rule.message === 'string' ? rule.message : rule.message(config, ctx)));
};

describe('recording new agents on the Gateway Tokens element', () => {
  it('loads a stored setting with the switch on and its entries', () => {
    const nodes = nodesFromSurface(stored({ workload_agent_recorder: { entries: [ENTRY] } }));
    expect(nodes.find(n => n.type === 'gateway-tokens')?.config).toMatchObject({
      resource: RESOURCE,
      record_new_agents: true,
      agent_recorder_entries: [ENTRY],
    });
  });

  it('loads the switch off when the surface stores none, whatever an older canvas holds', () => {
    const canvas = {
      version: 1,
      nodes: [
        {
          id: 'gateway-tokens',
          type: 'gateway-tokens',
          parentId: 'access-point',
          slotId: 'request:gateway-tokens',
          config: recording(),
        },
      ],
    };
    const nodes = nodesFromSurface(stored({}, { canvas }));
    expect(nodes.find(n => n.type === 'gateway-tokens')?.config).toMatchObject({
      record_new_agents: false,
      agent_recorder_entries: [],
    });
  });

  it('writes the entries to access_point.workload_agent_recorder while it is on', () => {
    const payload = build([accessPoint, tokensNode(recording()), target]);
    expect(payload.access_point.workload_agent_recorder).toEqual({ entries: [ENTRY] });
    expect(payload.access_point.route).toBe('/mcp/news');
    expect(payload.mcp_http.authorization).toEqual({ resource: RESOURCE, scopes: [] });
  });

  it('leaves access_point.workload_agent_recorder out while it is off', () => {
    const payload = build([
      accessPoint,
      tokensNode({ ...recording(), record_new_agents: false }),
      target,
    ]);
    expect(payload.access_point).not.toHaveProperty('workload_agent_recorder');
    expect(payload.mcp_http.authorization).toEqual({ resource: RESOURCE, scopes: [] });
  });

  it('keeps a stored setting the user did not touch through a save', () => {
    const recorder = { entries: [ENTRY, SECOND_ENTRY] };
    const nodes = nodesFromSurface(stored({ workload_agent_recorder: recorder })) as CanvasNode[];
    expect(build(nodes).access_point.workload_agent_recorder).toEqual(recorder);
  });

  it('is incomplete while on without a complete trust registry entry, and not while off', () => {
    const incomplete = definition().incompleteReason;
    expect(incomplete(recording([]))).toBe('Add a trust registry to record new agents in');
    expect(incomplete(recording([{ ...ENTRY, trust_registry_id: '' }]))).toBe(
      'Record new agents: Trust registry must be selected'
    );
    expect(incomplete(recording())).toBeNull();
    expect(incomplete({ ...recording([]), record_new_agents: false })).toBeNull();
  });

  it('blocks Save while the inbound Identity is not From JWT Claims', () => {
    const nodes = (identity?: CanvasNode) => [
      accessPoint,
      tokensNode(recording()),
      ...(identity ? [identity] : []),
      target,
    ];
    expect(failingDependencies(recording(), nodes())).toEqual([RECORDER_NEEDS_JWT_CLAIM_IDENTITY]);
    expect(
      failingDependencies(recording(), nodes(inboundIdentity({ type: 'from_payload' })))
    ).toEqual([RECORDER_NEEDS_JWT_CLAIM_IDENTITY]);
    expect(failingDependencies(recording(), nodes(fromSub))).toEqual([]);
    expect(
      failingDependencies(recording(), nodes(inboundIdentity({ type: 'from_jwt_claim' })))
    ).toEqual([]);
  });

  it('blocks Save while the gateway has no stable caller DIDs', () => {
    const nodes = [accessPoint, tokensNode(recording()), fromSub, target];
    mockRouting = { stable_caller_dids: false };
    expect(failingDependencies(recording(), nodes)).toEqual([RECORDER_NEEDS_STABLE_CALLER_DIDS]);
    mockRouting = { stable_caller_dids: true };
    expect(failingDependencies(recording(), nodes)).toEqual([]);
    mockRouting = null;
    expect(failingDependencies(recording(), nodes)).toEqual([]);
  });

  it('blocks nothing while it is off', () => {
    mockRouting = { stable_caller_dids: false };
    const off = { ...recording(), record_new_agents: false };
    expect(failingDependencies(off, [accessPoint, tokensNode(off), target])).toEqual([]);
  });

  it("leaves the Identity rule to the base view, where the base surface's setting is edited", () => {
    const nodes = [accessPoint, tokensNode(recording()), target];
    expect(failingDependencies(recording(), nodes, { targetEndpoint: '' })).toEqual([]);
  });
});

describe('the Record new agents section of the Gateway Tokens panel', () => {
  const Harness: React.FC<{
    initial: Record<string, unknown>;
    latest: { config?: Record<string, unknown>; opened?: number };
    others?: CanvasNode[];
    meta?: Partial<SurfaceMetaValue>;
  }> = ({ initial, latest, others = [], meta }) => {
    const [config, setConfig] = useState(initial);
    latest.config = config;
    const updateFields = (fields: Record<string, unknown>) =>
      setConfig(prev => ({ ...prev, ...fields }));
    const props: ConfigPanelProps = {
      node: tokensNode(config),
      config,
      updateField: (field, value) => updateFields({ [field]: value }),
      updateFields,
      protocol: 'mcp',
      allNodes: [accessPoint, tokensNode(config), ...others, target],
      replaceCommit: () => undefined,
      openFullscreenEditor: () => {
        latest.opened = (latest.opened ?? 0) + 1;
      },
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

  const open = (props: Omit<React.ComponentProps<typeof Harness>, 'latest'>) => {
    const latest: { config?: Record<string, unknown>; opened?: number } = {};
    render(<Harness {...props} latest={latest} />);
    return latest;
  };
  const off = { resource: RESOURCE, scopes: [] };

  it('is off by default, with its explanation behind the field help', () => {
    open({ initial: off, others: [fromSub] });
    expect(screen.getByTestId('gateway-tokens-recorder-switch')).not.toBeChecked();
    expect(screen.getByTestId('field-help-gateway-tokens-recorder')).toBeInTheDocument();
    expect(
      screen.queryByTestId('gateway-tokens-recorder-configure-button')
    ).not.toBeInTheDocument();
  });

  it('turns on, asks for a trust registry and opens the registry editor', () => {
    const latest = open({ initial: off, others: [fromSub] });
    fireEvent.click(screen.getByTestId('gateway-tokens-recorder-switch'));
    expect(latest.config?.record_new_agents).toBe(true);
    expect(screen.getByTestId('gateway-tokens-recorder-empty')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('gateway-tokens-recorder-configure-button'));
    expect(latest.opened).toBe(1);
  });

  it('lists the registries it records in', () => {
    open({ initial: recording([ENTRY, SECOND_ENTRY]), others: [fromSub] });
    const list = screen.getByTestId('gateway-tokens-recorder-list');
    expect(list).toHaveTextContent('2/10 registries');
    expect(list).toHaveTextContent('tr-2');
  });

  it('says to set the Identity to From JWT Claims with claim sub while it is not', () => {
    open({ initial: recording(), others: [inboundIdentity({ type: 'from_payload' })] });
    const warning = screen.getByTestId('gateway-tokens-recorder-identity-warning');
    expect(warning).toHaveTextContent('From JWT Claims');
    expect(warning).toHaveTextContent('Use sub');
  });

  it('says so too when the surface has no inbound Identity', () => {
    open({ initial: recording() });
    expect(screen.getByTestId('gateway-tokens-recorder-identity-warning')).toHaveTextContent(
      'Access Point → Managed Agent'
    );
  });

  it('says to read sub when From JWT Claims reads another claim, without blocking Save', () => {
    const identity = inboundIdentity({ type: 'from_jwt_claim', claim: 'oid' });
    open({ initial: recording(), others: [identity] });
    expect(screen.getByTestId('gateway-tokens-recorder-claim-warning')).toHaveTextContent('sub');
    expect(
      screen.queryByTestId('gateway-tokens-recorder-identity-warning')
    ).not.toBeInTheDocument();
    expect(
      failingDependencies(recording(), [accessPoint, tokensNode(recording()), identity, target])
    ).toEqual([]);
  });

  it('says AG_IDENTITY_HASH_PEPPER must be set while caller DIDs change on restart', async () => {
    mockRouting = { mcp_issuer: null, stable_caller_dids: false };
    open({ initial: recording(), others: [fromSub] });
    expect(await screen.findByTestId('gateway-tokens-recorder-pepper-warning')).toHaveTextContent(
      'AG_IDENTITY_HASH_PEPPER'
    );
  });

  const routingRead = (label: string) =>
    waitFor(() =>
      expect(screen.getByTestId('gateway-tokens-source-mcp-issuer-status')).toHaveAttribute(
        'aria-label',
        label
      )
    );

  it('shows no warning once the Identity reads sub and caller DIDs are stable', async () => {
    open({ initial: recording(), others: [fromSub] });
    await routingRead('Ready');
    expect(screen.queryByTestId('gateway-tokens-recorder-identity-warning')).toBeNull();
    expect(screen.queryByTestId('gateway-tokens-recorder-claim-warning')).toBeNull();
    expect(screen.queryByTestId('gateway-tokens-recorder-pepper-warning')).toBeNull();
  });

  it('shows no warning while it is off', async () => {
    mockRouting = { mcp_issuer: null, stable_caller_dids: false };
    open({ initial: off });
    await routingRead('Not set on this gateway');
    expect(screen.queryByTestId('gateway-tokens-recorder-identity-warning')).toBeNull();
    expect(screen.queryByTestId('gateway-tokens-recorder-pepper-warning')).toBeNull();
  });

  it("shows the base surface's setting read-only in a variant view", () => {
    open({
      initial: recording(),
      others: [fromSub],
      meta: { activeVariantAlias: 'beta', readOnly: false },
    });
    expect(screen.getByTestId('gateway-tokens-recorder-switch')).toBeChecked();
    expect(screen.getByTestId('gateway-tokens-recorder-switch')).toBeDisabled();
    expect(screen.getByTestId('gateway-tokens-recorder-configure-button')).toBeDisabled();
  });
});

describe('the Record new agents registry editor', () => {
  const show = (config: Record<string, unknown>) => {
    const updateField = jest.fn();
    const closeFullscreenEditor = jest.fn();
    render(
      <MemoryRouter>
        <GatewayTokensRecorderFullscreenPanel
          node={tokensNode(config)}
          config={config}
          updateField={updateField}
          updateFields={jest.fn()}
          closeFullscreenEditor={closeFullscreenEditor}
        />
      </MemoryRouter>
    );
    return { updateField, closeFullscreenEditor };
  };

  it("edits each entry with the Trust Recorder's entry form", async () => {
    show(recording());
    expect(await screen.findByTestId('gateway-tokens-recorder-entry-0-form')).toBeInTheDocument();
    expect(screen.getByTestId('gateway-tokens-recorder-entry-0-registry')).toBeInTheDocument();
    expect(screen.queryByTestId('trust-recorder-entry-0-form')).not.toBeInTheDocument();
  });

  it('starts with one blank entry when there is none', () => {
    show(recording([]));
    expect(screen.getByTestId('gateway-tokens-recorder-entry-0-form')).toBeInTheDocument();
  });

  it('saves the entries to the element and closes', async () => {
    const { updateField, closeFullscreenEditor } = show(recording([ENTRY, SECOND_ENTRY]));
    fireEvent.click(screen.getByTestId('gateway-tokens-recorder-entry-1-remove'));
    fireEvent.click(screen.getByTestId('gateway-tokens-recorder-save'));
    expect(updateField).toHaveBeenCalledWith('agent_recorder_entries', [ENTRY]);
    expect(closeFullscreenEditor).toHaveBeenCalled();
    await waitFor(() => expect(apiClient.listTrustRegistries).toHaveBeenCalled());
  });

  it('keeps an incomplete entry open instead of saving it', () => {
    const { updateField } = show(recording());
    fireEvent.click(screen.getByTestId('gateway-tokens-recorder-add-entry'));
    fireEvent.click(screen.getByTestId('gateway-tokens-recorder-save'));
    expect(updateField).not.toHaveBeenCalled();
  });
});
