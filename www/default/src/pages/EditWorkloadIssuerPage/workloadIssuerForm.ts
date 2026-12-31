import type { AgentSurface } from '../../api';
import type { JwksSourceType } from '../../components/shared/JwksSourceField';

/** A workload issuer as `GET /v1/sts/workload-issuers` returns it. */
export interface WorkloadIssuer {
  id: string;
  tenant_id?: string | null;
  name: string;
  issuer: string;
  jwks_source:
    | { type: 'remote'; jwks_uri: string }
    | { type: 'static'; jwks: Record<string, unknown>[] };
  required_claim?: { name: string; value: string } | null;
  accept_untyped_grants?: boolean;
  allowed_resources: string[];
  allowed_scopes: string[];
  max_ttl_secs?: number | null;
  created_at: string;
  updated_at: string;
}

/** The body of a workload issuer create or update. */
export type WorkloadIssuerBody = Pick<
  WorkloadIssuer,
  | 'name'
  | 'issuer'
  | 'jwks_source'
  | 'required_claim'
  | 'accept_untyped_grants'
  | 'allowed_resources'
  | 'allowed_scopes'
  | 'max_ttl_secs'
>;

export interface WorkloadIssuerForm {
  name: string;
  issuer: string;
  keySource: JwksSourceType;
  jwksUri: string;
  jwks: string;
  requireClaim: boolean;
  claimName: string;
  claimValue: string;
  acceptUntypedGrants: boolean;
  allowedResources: string[];
  /** One scope per line. */
  allowedScopes: string;
  /** Whole seconds, empty for the gateway default. */
  maxTtlSecs: string;
}

/** The STS's longest access token lifetime, which caps a workload issuer's own. */
export const MAX_TOKEN_LIFETIME_SECS = 900;

/** Claims the gateway refuses as a required claim. */
export const UNREQUIRABLE_CLAIMS = [
  'iss',
  'sub',
  'aud',
  'exp',
  'iat',
  'nbf',
  'jti',
  'scope',
  'nickname',
];

export const EMPTY_FORM: WorkloadIssuerForm = {
  name: '',
  issuer: '',
  keySource: 'remote',
  jwksUri: '',
  jwks: '',
  requireClaim: false,
  claimName: 'tenant',
  claimValue: '',
  acceptUntypedGrants: false,
  allowedResources: [],
  allowedScopes: '',
  maxTtlSecs: '',
};

export function formFromIssuer(issuer: WorkloadIssuer): WorkloadIssuerForm {
  const source = issuer.jwks_source;
  return {
    name: issuer.name,
    issuer: issuer.issuer,
    keySource: source.type,
    jwksUri: source.type === 'remote' ? source.jwks_uri : '',
    jwks: source.type === 'static' ? JSON.stringify(source.jwks, null, 2) : '',
    requireClaim: !!issuer.required_claim,
    claimName: issuer.required_claim?.name ?? EMPTY_FORM.claimName,
    claimValue: issuer.required_claim?.value ?? '',
    acceptUntypedGrants: !!issuer.accept_untyped_grants,
    allowedResources: [...issuer.allowed_resources],
    allowedScopes: issuer.allowed_scopes.join('\n'),
    maxTtlSecs: issuer.max_ttl_secs != null ? String(issuer.max_ttl_secs) : '',
  };
}

const isHttpsUrl = (value: string): boolean => {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !!url.hostname;
  } catch {
    return false;
  }
};

const lines = (value: string): string[] =>
  value
    .split('\n')
    .map(line => line.trim())
    .filter(line => line.length > 0);

/**
 * The request body for `form`, or why it cannot be saved. The gateway checks
 * everything again; these catch the common mistakes before a round trip.
 */
export function requestBody(
  form: WorkloadIssuerForm
): { body: WorkloadIssuerBody } | { error: string } {
  const name = form.name.trim();
  const issuer = form.issuer.trim();
  if (!name) return { error: 'Name is required.' };
  if (!isHttpsUrl(issuer)) return { error: 'Issuer URL must be an https URL.' };

  let jwksSource: WorkloadIssuerBody['jwks_source'];
  if (form.keySource === 'remote') {
    const jwksUri = form.jwksUri.trim();
    if (!isHttpsUrl(jwksUri)) return { error: 'JWKS URI must be an https URL.' };
    jwksSource = { type: 'remote', jwks_uri: jwksUri };
  } else {
    let keys: unknown;
    try {
      keys = JSON.parse(form.jwks || '[]');
    } catch (e: unknown) {
      return { error: `Invalid JWKS JSON: ${e instanceof Error ? e.message : String(e)}` };
    }
    if (
      !Array.isArray(keys) ||
      keys.length === 0 ||
      keys.some(key => typeof key !== 'object' || key === null || Array.isArray(key))
    ) {
      return { error: 'JWK Array must be a JSON array of at least one JWK object.' };
    }
    jwksSource = { type: 'static', jwks: keys as Record<string, unknown>[] };
  }

  let requiredClaim: WorkloadIssuerBody['required_claim'] = null;
  if (form.requireClaim) {
    const claimName = form.claimName.trim();
    const claimValue = form.claimValue.trim();
    if (!claimName || !claimValue) {
      return { error: 'Name the claim and the value every grant must carry.' };
    }
    if (UNREQUIRABLE_CLAIMS.includes(claimName)) {
      return { error: `The required claim cannot be ${claimName}.` };
    }
    requiredClaim = { name: claimName, value: claimValue };
  }

  if (form.allowedResources.length === 0) {
    return { error: 'Add at least one MCP Access Point its agents may get a token for.' };
  }

  const scopes = lines(form.allowedScopes);
  const spaced = scopes.find(scope => /\s/.test(scope));
  if (spaced) return { error: `Scope "${spaced}" has a space in it: put one scope per line.` };

  let maxTtl: number | null = null;
  if (form.maxTtlSecs.trim()) {
    const parsed = Number(form.maxTtlSecs.trim());
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_TOKEN_LIFETIME_SECS) {
      return {
        error: `Token lifetime must be a whole number of seconds from 1 to ${MAX_TOKEN_LIFETIME_SECS}.`,
      };
    }
    maxTtl = parsed;
  }

  return {
    body: {
      name,
      issuer,
      jwks_source: jwksSource,
      required_claim: requiredClaim,
      accept_untyped_grants: form.acceptUntypedGrants,
      allowed_resources: form.allowedResources,
      allowed_scopes: scopes,
      max_ttl_secs: maxTtl,
    },
  };
}

/** An MCP resource this gateway serves, and the endpoint that serves it. */
export interface ResourceOption {
  resource: string;
  label: string;
}

/**
 * The resources the surfaces' MCP Access Points and Transit Points declare in
 * `mcp_http.authorization`: the ones an issued token can be used at.
 */
export function resourceOptions(surfaces: AgentSurface[]): ResourceOption[] {
  const options = new Map<string, string>();
  for (const surface of surfaces) {
    const own = surface.mcp_http?.authorization?.resource;
    if (own && !options.has(own)) options.set(own, surface.name);
    for (const point of surface.transit?.points ?? []) {
      const resource = point.mcp_http?.authorization?.resource;
      if (resource && !options.has(resource)) {
        options.set(resource, `${surface.name}, Transit Point ${point.name}`);
      }
    }
  }
  return Array.from(options, ([resource, label]) => ({ resource, label })).sort((a, b) =>
    a.label.localeCompare(b.label)
  );
}
