import * as Cap from '../capabilities';
import type { NodeDefinition } from '../types';
import { resourceMissesRoute } from '../caller-auth/protectedResource';
import GatewayTokensPanel from './GatewayTokensPanel';
import { readGatewayTokens, gatewayTokensProblems } from './config';

/**
 * Gateway Tokens (STS/WAG): the MCP Access Point takes the access tokens this
 * gateway's MCP issuer issues for its resource, to STS clients (token
 * exchange, ID-JAG redemption) and to agents presenting a Workload
 * Authorization Grant. Writes `mcp_http.authorization`. It docks where Caller
 * Context does, and the arrow holds one or the other, as the gateway refuses
 * both settings together.
 */
export const gatewayTokensDefinition: NodeDefinition = {
  type: 'gateway-tokens',
  label: 'Gateway Tokens (STS/WAG)',
  description:
    "Accept access tokens from this gateway's MCP issuer: STS clients (token exchange, ID-JAG) and agents presenting Workload Authorization Grants (WAG)",
  icon: '\uf2c1', // fa-id-badge
  paletteIcon: 'fa-id-badge',
  color: '#6f42c1',
  shape: 'circle',
  defaultRadius: 14,
  resizable: true,
  resizeRange: { min: 16, max: 36 },
  draggable: true,
  containedInSurface: false,
  edgeConstrained: false,
  xWeight: 0.15,
  stage: 'middleware',
  cardinality: 'singleton',
  paletteCategory: 'policy',
  paletteOrder: 0.5,
  dropMode: 'edge',
  directionality: 'request',
  protocols: ['mcp'],
  provides: [Cap.PIPELINE_EDGE, Cap.CONFIGURABLE],
  requires: {
    dropOnEdge: [Cap.PIPELINE_SOURCE],
  },
  help: {
    title: 'Gateway Tokens (STS/WAG)',
    bodyHtml: `
      <p>The MCP Access Point accepts the access tokens this gateway's
      <strong>MCP issuer</strong> issues for it, instead of checking its callers
      itself. Two kinds of caller get those tokens:</p>
      <ul>
        <li><strong>STS clients</strong>, registered under Credentials › STS
        Clients with a client secret, exchange a user's token or redeem an
        ID-JAG. A client's Allowed Audiences must list this Access Point.</li>
        <li><strong>WAG agents</strong> present a Workload Authorization Grant
        their platform signed, with no secret. The platform is registered under
        Credentials › Workload Issuers and lists this Access Point; the
        <code>workload_authorization_grants</code> feature flag must be on.</li>
      </ul>
      <p>Drops on the Access Point → Managed Agent arrow, where Caller Context
      goes. The arrow holds one or the other.</p>
      <p>It needs <code>sts.mcp_issuer</code> in the gateway configuration;
      without it, callers get <code>503</code> and the element is drawn
      unconfigured.</p>
    `,
  },
  incompleteReason: c => (readGatewayTokens(c).resource ? null : 'Enter the resource URL'),
  validate: c => gatewayTokensProblems(c),
  featureDependencies: [
    {
      description: 'Gateway Tokens require an MCP Access Point',
      condition: () => true,
      check: (_c, ctx) => ctx.protocol === 'mcp',
      severity: 'error',
      message: 'Gateway Tokens need an MCP Access Point',
    },
    {
      description: 'The resource path is the Access Point route',
      condition: c => readGatewayTokens(c).resource !== '',
      check: (c, ctx) =>
        !resourceMissesRoute(readGatewayTokens(c).resource, ctx.accessPoint?.route),
      severity: 'error',
      message: "The resource URL's path must be the Access Point route exactly",
    },
    {
      description: 'Gateway Tokens and Caller Context exclude one another',
      condition: () => true,
      check: (_c, ctx) => !ctx.allNodes.some(n => n.type === 'caller-auth'),
      severity: 'error',
      message: "Gateway Tokens and Caller Context can't both be on the Access Point: remove one",
    },
  ],
  ConfigPanel: GatewayTokensPanel,
  baseViewOnly:
    'Gateway Tokens apply to the whole surface: switch to the base view to add or remove them',
  payloadPath: 'mcp_http.authorization',
  defaultConfig: () => ({ resource: '', scopes: [] }),
  summary: c => readGatewayTokens(c).resource || null,
  buildPayload: ctx => {
    const node = ctx.firstNodeOfType('gateway-tokens');
    if (!node) return undefined;
    const { resource, scopes } = readGatewayTokens(node.config);
    if (!resource) return undefined;
    return [{ path: 'mcp_http.authorization', value: { resource, scopes } }];
  },
  configFromPayload: slice => readGatewayTokens(slice),
  // A requirement removed outside the dashboard must not come back from the canvas data.
  payloadOwnsConfig: true,
  isBlobPlaceholder: c => !readGatewayTokens(c).resource,
};
