import { resourceProblem, scopeListProblem } from '../caller-auth/protectedResource';

/**
 * The Gateway Tokens element's config, the wire shape of `mcp_http.authorization`:
 * the Access Point's resource URL and the scopes every token must carry.
 */
export interface GatewayTokensConfig {
  resource: string;
  scopes: string[];
}

export function readGatewayTokens(config: unknown): GatewayTokensConfig {
  const c = config && typeof config === 'object' ? (config as Record<string, unknown>) : {};
  return {
    resource: typeof c.resource === 'string' ? c.resource : '',
    scopes: Array.isArray(c.scopes)
      ? c.scopes.filter((scope): scope is string => typeof scope === 'string')
      : [],
  };
}

/** The resource and scope problems the gateway would refuse the save for. */
export function gatewayTokensProblems(config: unknown): Array<{ field: string; message: string }> {
  const { resource, scopes } = readGatewayTokens(config);
  const problems: Array<{ field: string; message: string }> = [];
  const resourceError = resource ? resourceProblem(resource) : null;
  if (resourceError) problems.push({ field: 'resource', message: resourceError });
  const scopeError = scopeListProblem(scopes);
  if (scopeError) problems.push({ field: 'scopes', message: scopeError });
  return problems;
}
