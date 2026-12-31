import type { CanvasNode } from '../../SurfaceCanvas';
import { getCachedRoutingConfig, type RoutingConfig } from '../access-point/defaults';
import { variantResource } from '../caller-auth/protectedResource';
import { readGatewayTokens } from './config';
import { noTokenSource, type TokenSources } from './useTokenSources';

export const NO_MCP_ISSUER_REASON = 'No MCP issuer on this gateway';
export const NO_TOKEN_SOURCE_REASON = 'Nothing can get a token yet';

/**
 * Why a Gateway Tokens node is drawn unconfigured: the gateway has no MCP
 * issuer (`sts.mcp_issuer`), so its Access Point answers every caller with
 * `503`; or nothing can get a token for its resource (the variant's own,
 * `<resource>$<alias>`, in a variant view). Null while either is not known, so
 * nothing is claimed before the gateway has said.
 */
export function gatewayTokensCanvasReason(
  node: Pick<CanvasNode, 'type'> & { config?: unknown },
  routing: RoutingConfig | null = getCachedRoutingConfig(),
  sources?: TokenSources,
  alias?: string
): string | null {
  if (node.type !== 'gateway-tokens') return null;
  if (routing?.mcp_issuer === null) return NO_MCP_ISSUER_REASON;
  if (!sources) return null;
  const { resource, scopes } = readGatewayTokens(node.config);
  const tokenResource = alias && resource ? variantResource(resource, alias) : resource;
  return noTokenSource(sources, tokenResource, scopes) ? NO_TOKEN_SOURCE_REASON : null;
}
