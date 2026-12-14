import type { AgentSurface } from '../../../api';
import {
  EMPTY_FORM,
  WorkloadIssuer,
  WorkloadIssuerForm,
  formFromIssuer,
  requestBody,
  resourceOptions,
} from '../workloadIssuerForm';

const stored: WorkloadIssuer = {
  id: 'wi-1',
  name: 'Claude Tag',
  issuer: 'https://identity.anthropic.com/agents',
  jwks_source: { type: 'remote', jwks_uri: 'https://identity.anthropic.com/agents/jwks.json' },
  required_claim: { name: 'tenant', value: 'org_1' },
  accept_untyped_grants: true,
  allowed_resources: ['https://gateway.example/mcp/alpha'],
  allowed_scopes: ['tools:read', 'tools:write'],
  max_ttl_secs: 600,
  created_at: '2026-12-10T00:00:00Z',
  updated_at: '2026-12-10T00:00:00Z',
};

const valid: WorkloadIssuerForm = {
  ...EMPTY_FORM,
  name: 'Managed Agents',
  issuer: 'https://identity.anthropic.com/issuers/iss_abc',
  jwksUri: 'https://identity.anthropic.com/issuers/iss_abc/jwks.json',
  allowedResources: ['https://gateway.example/mcp/alpha'],
  allowedScopes: 'tools:read\n\n  tools:write  ',
};

const errorOf = (form: WorkloadIssuerForm) => {
  const built = requestBody(form);
  return 'error' in built ? built.error : null;
};

describe('workloadIssuerForm', () => {
  it('saves a stored workload issuer back as it was', () => {
    const built = requestBody(formFromIssuer(stored));
    expect(built).toEqual({
      body: {
        name: 'Claude Tag',
        issuer: 'https://identity.anthropic.com/agents',
        jwks_source: {
          type: 'remote',
          jwks_uri: 'https://identity.anthropic.com/agents/jwks.json',
        },
        required_claim: { name: 'tenant', value: 'org_1' },
        accept_untyped_grants: true,
        allowed_resources: ['https://gateway.example/mcp/alpha'],
        allowed_scopes: ['tools:read', 'tools:write'],
        max_ttl_secs: 600,
      },
    });
  });

  it('sends scopes one per line, no required claim when off, and the default lifetime when blank', () => {
    const built = requestBody(valid);
    expect('body' in built && built.body).toMatchObject({
      allowed_scopes: ['tools:read', 'tools:write'],
      required_claim: null,
      accept_untyped_grants: false,
      max_ttl_secs: null,
    });
  });

  it('sends static keys as a JWK array', () => {
    const built = requestBody({
      ...valid,
      keySource: 'static',
      jwks: '[{"kty":"EC","crv":"P-256"}]',
    });
    expect('body' in built && built.body.jwks_source).toEqual({
      type: 'static',
      jwks: [{ kty: 'EC', crv: 'P-256' }],
    });
  });

  it.each<[string, Partial<WorkloadIssuerForm>, RegExp]>([
    ['a blank name', { name: ' ' }, /name is required/i],
    ['an http issuer', { issuer: 'http://identity.example' }, /issuer url must be an https url/i],
    [
      'an http JWKS URI',
      { jwksUri: 'http://identity.example/jwks' },
      /jwks uri must be an https url/i,
    ],
    ['static keys that are not JSON', { keySource: 'static', jwks: '{' }, /invalid jwks json/i],
    ['an empty JWK array', { keySource: 'static', jwks: '[]' }, /at least one jwk/i],
    ['a required claim without a value', { requireClaim: true, claimValue: '' }, /name the claim/i],
    [
      'the nickname as the required claim',
      { requireClaim: true, claimName: 'nickname', claimValue: 'x' },
      /cannot be nickname/i,
    ],
    ['no resource', { allowedResources: [] }, /at least one mcp access point/i],
    ['two scopes on one line', { allowedScopes: 'tools:read tools:write' }, /one scope per line/i],
    ['a lifetime over the STS maximum', { maxTtlSecs: '901' }, /from 1 to 900/i],
    ['a fractional lifetime', { maxTtlSecs: '1.5' }, /whole number/i],
  ])('refuses %s', (_case, change, message) => {
    expect(errorOf({ ...valid, ...change })).toMatch(message);
  });

  it('offers the resources the Access Points and Transit Points declare, once each', () => {
    const surfaces = [
      {
        name: 'Tickets',
        mcp_http: { authorization: { resource: 'https://gateway.example/mcp/tickets' } },
        transit: {
          points: [
            {
              name: 'Search',
              mcp_http: { authorization: { resource: 'https://gateway.example/outbound/search' } },
            },
            { name: 'Open' },
          ],
        },
      },
      { name: 'Weather' },
      {
        name: 'Alpha',
        mcp_http: { authorization: { resource: 'https://gateway.example/mcp/tickets' } },
      },
    ] as unknown as AgentSurface[];

    expect(resourceOptions(surfaces)).toEqual([
      { resource: 'https://gateway.example/mcp/tickets', label: 'Tickets' },
      {
        resource: 'https://gateway.example/outbound/search',
        label: 'Tickets, Transit Point Search',
      },
    ]);
  });
});
