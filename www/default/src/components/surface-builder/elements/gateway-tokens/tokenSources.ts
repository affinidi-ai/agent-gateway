/**
 * Who can get a token from the gateway's MCP issuer for an Access Point's
 * resource: the STS clients whose Allowed Audiences list it and the workload
 * issuers whose MCP Access Points list it, each allowing every scope the
 * Access Point requires.
 */
export interface TokenSource {
  id: string;
  name: string;
  resources: string[];
  scopes: string[];
}

export interface TokenSourceMatch {
  /** Sources that list the resource and allow every required scope. */
  allowed: Array<{ id: string; name: string }>;
  /** Sources that list the resource but not every required scope. */
  missingScopes: Array<{ id: string; name: string; missing: string[] }>;
}

const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];

const records = (list: unknown): Record<string, unknown>[] =>
  Array.isArray(list)
    ? list.filter((item): item is Record<string, unknown> => !!item && typeof item === 'object')
    : [];

export function stsClientSources(list: unknown): TokenSource[] {
  return records(list).map(client => ({
    id: String(client.id ?? ''),
    name: String(client.name || client.client_id || client.id || ''),
    resources: strings(client.allowed_audiences),
    scopes: strings(client.allowed_scopes),
  }));
}

export function workloadIssuerSources(list: unknown): TokenSource[] {
  return records(list).map(issuer => ({
    id: String(issuer.id ?? ''),
    name: String(issuer.name || issuer.issuer || issuer.id || ''),
    resources: strings(issuer.allowed_resources),
    scopes: strings(issuer.allowed_scopes),
  }));
}

export function matchTokenSources(
  sources: readonly TokenSource[],
  resource: string,
  requiredScopes: readonly string[]
): TokenSourceMatch {
  const match: TokenSourceMatch = { allowed: [], missingScopes: [] };
  if (!resource) return match;
  for (const source of sources) {
    if (!source.resources.includes(resource)) continue;
    const missing = requiredScopes.filter(scope => !source.scopes.includes(scope));
    if (missing.length === 0) match.allowed.push({ id: source.id, name: source.name });
    else match.missingScopes.push({ id: source.id, name: source.name, missing });
  }
  return match;
}
