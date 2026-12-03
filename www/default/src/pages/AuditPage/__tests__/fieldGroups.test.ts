import { formatTimestamp } from '../auditHelpers';
import { fieldGroups } from '../fieldGroups';
import type { AuditEntry, PolicyDecisionData, TrustCheckData } from '../types';

const baseEntry = (extra: Partial<AuditEntry> = {}): AuditEntry => ({
  occurred_at: '2026-02-01T10:00:00Z',
  event: 'token_injected',
  ...extra,
});

function groupByLabel(entry: AuditEntry, pd: PolicyDecisionData | null, tc: TrustCheckData | null) {
  return Object.fromEntries(fieldGroups(entry, pd, tc).map(g => [g.label, g.items]));
}

describe('fieldGroups', () => {
  it('places caller identity fields under Identity and links the surface', () => {
    const entry = baseEntry({
      caller: { auth_method: 'jwt_bearer', did: 'did:web:example.com:agent' },
      channel_name: 'Weather Surface',
      surface_id: 'surface-1',
      protocol: 'a2a',
    });
    const groups = groupByLabel(entry, null, null);

    expect(groups['Identity']).toEqual(
      expect.arrayContaining([
        { term: 'Auth method', value: 'jwt_bearer' },
        { term: 'Caller DID', value: 'did:web:example.com:agent', mono: true },
      ])
    );
    const surface = groups['Surface & routing'].find(i => i.term === 'Agent surface');
    expect(surface).toEqual({
      term: 'Agent surface',
      value: 'Weather Surface',
      href: '/surfaces/surface-1',
    });
  });

  it('shows the principal a JWT strategy names beside the subject, only when there is one', () => {
    const named = groupByLabel(
      baseEntry({ caller: { auth_method: 'jwt_bearer', sub: 'abc-123', principal: 'alice' } }),
      null,
      null
    );
    expect(named['Identity']).toEqual(
      expect.arrayContaining([
        { term: 'Subject', value: 'abc-123', mono: true },
        { term: 'Principal', value: 'alice', mono: true },
      ])
    );
    const plain = groupByLabel(
      baseEntry({ caller: { auth_method: 'jwt_bearer', sub: 'abc-123' } }),
      null,
      null
    );
    expect(plain['Identity'].map(item => item.term)).not.toContain('Principal');
  });

  it('summarises a policy decision under Policy', () => {
    const pd: PolicyDecisionData = {
      scope: 'surface',
      policy_id: 'p',
      policy_name: 'My Policy',
      policy_definition_id: 'policy-def-1',
      policy_version: 3,
      policy_content_hash:
        'sha256:9f3c9ec7bf76e8617d7f7a2b11ac1990a748ee7445739836b3fd3cd188608f5c',
      decision: 'deny',
      deny_reason: 'blocked',
      http_method: 'POST',
      http_path: '/v1/message',
    };
    const groups = groupByLabel(baseEntry({ event: { policy_decision: pd } }), pd, null);

    expect(groups['Policy']).toEqual(
      expect.arrayContaining([
        { term: 'Policy', value: 'My Policy', mono: true },
        { term: 'Policy definition', value: 'policy-def-1', mono: true },
        { term: 'Policy version', value: 'v3' },
        {
          term: 'Policy SHA',
          value: 'sha256:9f3c9ec7bf76e8617d7f7a2b11ac1990a748ee7445739836b3fd3cd188608f5c',
          mono: true,
        },
        { term: 'Decision', value: 'deny' },
        { term: 'Deny reason', value: 'blocked' },
        { term: 'Request', value: 'POST /v1/message', mono: true },
      ])
    );
  });

  it('omits empty groups and never emits blank values', () => {
    const groups = fieldGroups(baseEntry(), null, null);
    for (const g of groups) {
      for (const item of g.items) {
        expect(item.value).not.toBe('');
      }
    }
    // With almost nothing set, Identity/Credentials collapse to empty.
    const byLabel = groupByLabel(baseEntry(), null, null);
    expect(byLabel['Identity']).toHaveLength(0);
    expect(byLabel['Credentials']).toHaveLength(0);
    // Routing always has the Via fabric row.
    expect(byLabel['Surface & routing']).toEqual([{ term: 'Via fabric', value: 'No' }]);
  });

  it('does not infer Caller DID from agent identity fields', () => {
    const groups = groupByLabel(
      baseEntry({
        event: 'vp_injected',
        agent_did: 'did:web:endpoint',
        agent_identity_did: 'did:web:holder',
      }),
      null,
      null
    );

    expect(groups['Identity']).toEqual(
      expect.arrayContaining([{ term: 'Agent DID', value: 'did:web:endpoint', mono: true }])
    );
    expect(groups['Identity']).toEqual(
      expect.arrayContaining([{ term: 'Agent identity', value: 'did:web:holder', mono: true }])
    );
    expect(groups['Identity'].map(item => item.term)).not.toContain('Caller DID');
  });

  describe('forwarded requests', () => {
    const caller = {
      auth_method: 'jwt_bearer',
      iss: 'https://issuer.example',
      aud: 'orders',
      sub: 'abc-123',
      principal: 'alice',
      email: 'alice@example.com',
      name: 'Alice',
    };

    it('groups the caller of a forwarded request as for a policy decision', () => {
      const pd: PolicyDecisionData = {
        scope: 'surface',
        policy_id: 'p',
        decision: 'allow',
        caller_did: 'did:web:caller.example',
      };
      const decided = groupByLabel(baseEntry({ event: { policy_decision: pd }, caller }), pd, null);
      const forwarded = groupByLabel(
        baseEntry({
          event: {
            request_forwarded: { flow: 'access_point', caller_did: 'did:web:caller.example' },
          },
          caller,
        }),
        null,
        null
      );

      expect(forwarded['Identity']).toEqual(decided['Identity']);
    });

    it('lays out where an Access Point forwarded a request', () => {
      const groups = groupByLabel(
        baseEntry({
          event: { request_forwarded: { flow: 'access_point' } },
          channel_name: 'Orders',
          surface_id: 'orders',
          protocol: 'mcp',
          target_endpoint: 'https://agent.example/mcp',
          agent_identity_did: 'did:web:agent.example',
        }),
        null,
        null
      );

      expect(groups['Surface & routing']).toEqual([
        { term: 'Agent surface', value: 'Orders', href: '/surfaces/orders' },
        { term: 'Flow', value: 'Access Point' },
        { term: 'Target', value: 'https://agent.example/mcp', mono: true },
        { term: 'Protocol', value: 'mcp' },
        { term: 'Via fabric', value: 'No' },
      ]);
    });

    it('lays out the Transit Point that forwarded a request, with no caller', () => {
      const groups = groupByLabel(
        baseEntry({
          event: { transit_request_forwarded: { transit_point: 'tools' } },
          channel_name: 'Orders',
          surface_id: 'orders',
          protocol: 'mcp',
          target_endpoint: 'fabric://gw-2/tools',
          via_fabric: true,
          agent_identity_did: 'did:web:agent.example',
        }),
        null,
        null
      );

      expect(groups['Surface & routing']).toEqual([
        { term: 'Agent surface', value: 'Orders', href: '/surfaces/orders' },
        { term: 'Transit Point', value: 'tools', mono: true },
        { term: 'Target', value: 'fabric://gw-2/tools', mono: true },
        { term: 'Protocol', value: 'mcp' },
        { term: 'Via fabric', value: 'Yes (G2G)' },
      ]);
      expect(groups['Identity']).toEqual([
        { term: 'Agent identity', value: 'did:web:agent.example', mono: true },
      ]);
    });
  });

  describe('consent expiry', () => {
    it('lists when the consent ended under Credentials', () => {
      const groups = groupByLabel(
        baseEntry({
          event: 'consent_expired',
          occurred_at: '2026-11-24T10:00:00Z',
          expired_at: '2026-11-24T08:00:00Z',
          provider_id: 'github',
          provider_name: 'GitHub',
          token_id: 't1',
        }),
        null,
        null
      );

      expect(groups['Credentials']).toEqual([
        { term: 'Provider', value: 'GitHub', href: '/credential-providers/github' },
        { term: 'Token ID', value: 't1', mono: true },
        { term: 'Consent ended', value: formatTimestamp('2026-11-24T08:00:00Z') },
      ]);
    });

    it('shows no end for an expiry stored without one, nor for another record', () => {
      const stored = groupByLabel(
        baseEntry({ event: 'consent_expired', provider_id: 'github' }),
        null,
        null
      );
      const other = groupByLabel(baseEntry({ expired_at: '2026-11-24T08:00:00Z' }), null, null);

      for (const groups of [stored, other]) {
        expect(groups['Credentials'].map(item => item.term)).not.toContain('Consent ended');
      }
    });
  });

  describe('surface variants', () => {
    it('shows the variant of a surface request under Surface & routing', () => {
      const routing = (surface_variant?: string) =>
        groupByLabel(baseEntry({ channel_name: 'Orders', surface_variant }), null, null)[
          'Surface & routing'
        ].find(item => item.term === 'Variant');

      expect(routing('beta')).toEqual({ term: 'Variant', value: 'beta' });
      expect(routing('_base_')).toEqual({ term: 'Variant', value: 'Base surface' });
      expect(routing('_unknown_')).toEqual({ term: 'Variant', value: 'Unknown variant' });
      expect(routing(undefined)).toBeUndefined();
    });

    it('shows a gateway-scope decision as applying to every surface', () => {
      const pd: PolicyDecisionData = { scope: 'gateway', policy_id: 'g', decision: 'allow' };
      const groups = groupByLabel(
        baseEntry({ event: { policy_decision: pd }, surface_variant: 'beta' }),
        pd,
        null
      );

      expect(groups['Policy']).toEqual(
        expect.arrayContaining([{ term: 'Scope', value: 'Gateway (all surfaces)' }])
      );
    });

    it('names the gateway caller rule as the rule that decided, and no rule for allow', () => {
      const rule = (stage?: string) => {
        const pd: PolicyDecisionData = {
          scope: 'gateway',
          policy_id: 'g',
          decision: 'deny',
          stage,
        };
        return groupByLabel(baseEntry({ event: { policy_decision: pd } }), pd, null)['Policy'].find(
          item => item.term === 'Rule'
        );
      };

      expect(rule('caller')).toEqual({ term: 'Rule', value: 'Caller rule' });
      expect(rule(undefined)).toBeUndefined();
    });

    it('lays out a refusal with what the caller got and the variant asked for', () => {
      const unknown = groupByLabel(
        baseEntry({
          event: {
            request_rejected: {
              stage: 'routing',
              reason: 'unknown_variant',
              http_status: 404,
              rpc_error_code: -32603,
              requested_variant: 'typo',
            },
          },
          surface_variant: '_unknown_',
        }),
        null,
        null
      );
      expect(unknown['Refusal']).toEqual([
        { term: 'Stage', value: 'routing' },
        { term: 'Reason', value: 'unknown variant' },
        { term: 'HTTP status', value: '404' },
        { term: 'JSON-RPC error', value: '-32603' },
        { term: 'Requested variant', value: 'typo', mono: true },
      ]);

      const fabric = groupByLabel(
        baseEntry({
          event: { request_rejected: { stage: 'routing', reason: 'misconfigured_default' } },
          via_fabric: true,
        }),
        null,
        null
      );
      expect(fabric['Refusal']).toEqual([
        { term: 'Stage', value: 'routing' },
        { term: 'Reason', value: 'misconfigured default' },
      ]);
    });

    it('lists the outcome and the Target status of a credential the Target refused', () => {
      const groups = groupByLabel(
        baseEntry({
          event: {
            request_rejected: {
              stage: 'forward',
              reason: 'target_auth_failed',
              http_status: 500,
              target_auth: { outcome: 'refused_by_target', upstream_status: 401 },
            },
          },
        }),
        null,
        null
      );
      expect(groups['Refusal']).toEqual([
        { term: 'Stage', value: 'forward' },
        { term: 'Reason', value: 'target auth failed' },
        { term: 'HTTP status', value: '500' },
        { term: 'Credential outcome', value: 'refused by target' },
        { term: 'Target status', value: '401' },
      ]);
    });

    it('lists the Transit Point whose credential failed', () => {
      const groups = groupByLabel(
        baseEntry({
          event: {
            request_rejected: {
              stage: 'forward',
              reason: 'target_auth_failed',
              target_auth: { outcome: 'passthrough', transit_point: 'partner' },
            },
          },
        }),
        null,
        null
      );
      expect(groups['Refusal']).toEqual([
        { term: 'Stage', value: 'forward' },
        { term: 'Reason', value: 'target auth failed' },
        { term: 'Credential outcome', value: 'passthrough' },
        { term: 'Transit Point', value: 'partner' },
      ]);
    });

    it('lists the Target credential outcome and OAuth error of a target_auth_failed record', () => {
      const groups = groupByLabel(
        baseEntry({
          event: {
            request_rejected: {
              stage: 'forward',
              reason: 'target_auth_failed',
              http_status: 502,
              target_auth: { outcome: 'rejected', oauth_error: 'invalid_client' },
            },
          },
        }),
        null,
        null
      );
      expect(groups['Refusal']).toEqual([
        { term: 'Stage', value: 'forward' },
        { term: 'Reason', value: 'target auth failed' },
        { term: 'HTTP status', value: '502' },
        { term: 'Credential outcome', value: 'rejected' },
        { term: 'OAuth error', value: 'invalid_client', mono: true },
      ]);
    });
  });

  describe('policy changes', () => {
    it('shows a base slot change as the base surface', () => {
      const entry = baseEntry({
        event: {
          policy_attached: {
            policy_definition_id: 'deny-pii',
            target: { kind: 'surface', id: 's-1', name: 'Orders' },
            scope: 'surface',
            slot: 'target',
            surface_variant: '_base_',
            actor: { kind: 'user', id: 'u-1' },
            source: 'api',
          },
        },
      });
      const where = groupByLabel(entry, null, null)['Where'];
      expect(where).toEqual(expect.arrayContaining([{ term: 'Variant', value: 'Base surface' }]));
    });

    it('shows the variant of a change stored before the rename, which calls it variant', () => {
      const entry = baseEntry({
        event: {
          policy_attached: {
            policy_definition_id: 'deny-pii',
            target: { kind: 'surface', id: 's-1', name: 'Orders' },
            scope: 'surface',
            slot: 'inbound',
            variant: 'beta',
            actor: { kind: 'user', id: 'u-1' },
            source: 'api',
          },
        },
      });
      const where = groupByLabel(entry, null, null)['Where'];
      expect(where).toEqual(expect.arrayContaining([{ term: 'Variant', value: 'beta' }]));
    });

    it('lays out a policy change as Change, Policy and Where, with links', () => {
      const entry = baseEntry({
        event: {
          policy_attached: {
            policy_definition_id: 'deny-pii',
            policy_name: 'Deny PII',
            policy_type: 'agent_surface',
            policy_version: 3,
            policy_content_hash: 'sha256:abc',
            target: { kind: 'surface', id: 's-1', name: 'Orders' },
            scope: 'surface',
            slot: 'transit_point',
            transit_point: 'billing',
            surface_variant: 'beta',
            actor: { kind: 'pat', id: 'tok-1', user_id: 'u-1' },
            source: 'api',
          },
        },
        request_id: '0123456789abcdef',
        surface_id: 's-1',
        channel_name: 'Orders',
      });

      const groups = Object.fromEntries(
        fieldGroups(entry, null, null, id => (id === 'u-1' ? 'alice' : undefined)).map(g => [
          g.label,
          g.items,
        ])
      );

      expect(groups['Change']).toEqual([
        { term: 'Action', value: 'Policy attached' },
        { term: 'Actor', value: 'access token tok-1 of alice' },
        { term: 'Request', value: '0123456789abcdef', mono: true },
      ]);
      expect(groups['Policy']).toEqual([
        { term: 'Policy', value: 'Deny PII', href: '/policies?tab=agent_surface' },
        { term: 'Policy definition', value: 'deny-pii', mono: true },
        { term: 'Policy version', value: 'v3' },
        { term: 'Policy SHA', value: 'sha256:abc', mono: true },
      ]);
      expect(groups['Where']).toEqual([
        { term: 'Target', value: 'surface Orders', href: '/surfaces/s-1' },
        { term: 'Slot', value: 'transit point request policy' },
        { term: 'Scope', value: 'Surface' },
        { term: 'Variant', value: 'beta' },
        { term: 'Transit point', value: 'billing', mono: true },
      ]);
      expect(groups['Identity']).toEqual([]);
    });

    it('shows the before and after of an update and a refusal', () => {
      const updated = Object.fromEntries(
        fieldGroups(
          baseEntry({
            event: {
              policy_attachment_changed: {
                policy_definition_id: 'g',
                target: { kind: 'gateway', id: 'gw-1', name: 'Peer' },
                slot: 'target',
                enabled: false,
                previous_enabled: true,
                actor: { kind: 'user', id: 'u-1' },
                source: 'api',
              },
            },
          }),
          null,
          null
        ).map(g => [g.label, g.items])
      );
      expect(updated['Where']).toEqual(
        expect.arrayContaining([
          { term: 'Target', value: 'gateway Peer', href: '/gateways/gw-1' },
          { term: 'Enabled', value: 'Yes → No' },
        ])
      );

      const refused = Object.fromEntries(
        fieldGroups(
          baseEntry({
            event: {
              policy_change_refused: {
                policy_definition_id: 'p',
                action: 'policy_deleted',
                status: 403,
                reason: 'forbidden',
                actor: { kind: 'user', id: 'u-1' },
                source: 'api',
              },
            },
          }),
          null,
          null
        ).map(g => [g.label, g.items])
      );
      expect(refused['Refusal']).toEqual([
        { term: 'Attempted', value: 'Policy deleted' },
        { term: 'Status', value: '403' },
        { term: 'Reason', value: 'forbidden' },
      ]);
    });
  });

  describe('trust check rows', () => {
    it('emits Authority and Entity as monospace rows when the wire carries both', () => {
      const tc: TrustCheckData = {
        leg: 'caller',
        authority_id: 'did:a',
        entity_id: 'did:e',
        ok: true,
      };
      const groups = groupByLabel(baseEntry({ event: { trust_check: tc } }), null, tc);
      expect(groups['Policy']).toEqual(
        expect.arrayContaining([
          { term: 'Trust leg', value: 'caller' },
          { term: 'Authority', value: 'did:a', mono: true },
          { term: 'Entity', value: 'did:e', mono: true },
          { term: 'Result', value: 'Passed' },
        ])
      );
    });

    it('omits Authority and Entity when the wire does not carry them (unavailable paths)', () => {
      const tc: TrustCheckData = {
        leg: 'target',
        ok: false,
        error_code: 'AGENT_CARD_UNAVAILABLE',
      };
      const groups = groupByLabel(baseEntry({ event: { trust_check: tc } }), null, tc);
      const terms = groups['Policy'].map(item => item.term);
      expect(terms).not.toContain('Authority');
      expect(terms).not.toContain('Entity');
      expect(terms).toEqual(expect.arrayContaining(['Trust leg', 'Result', 'Failure']));
      const result = groups['Policy'].find(item => item.term === 'Result');
      expect(result?.value).toBe('Failed');
    });
  });

  describe('Target authentication changes', () => {
    const entry = (body: Record<string, unknown>) =>
      baseEntry({
        event: {
          target_auth_changed: {
            actor: { kind: 'user', id: 'u-1' },
            surface_variant: 'beta',
            leg: 'transit_point',
            transit_point: 'billing',
            previous_method: 'static_secret',
            method: 'credential_provider',
            previous_provider_id: null,
            provider_id: 'prov-1',
            changed: ['method', 'secret_id', 'provider_id'],
            ...body,
          },
        } as AuditEntry['event'],
        channel_name: 'Orders',
        surface_id: 's-1',
      });

    it('names the surface, Transit Point, methods and provider, linking surface and provider', () => {
      const groups = groupByLabel(entry({}), null, null);
      expect(Object.keys(groups)).toEqual(['Change', 'Where', 'Authentication']);
      expect(groups['Change']).toEqual([
        { term: 'Action', value: 'Target authentication changed' },
        { term: 'Actor', value: 'user u-1' },
      ]);
      expect(groups['Where']).toEqual([
        { term: 'Agent surface', value: 'Orders', href: '/surfaces/s-1' },
        { term: 'Variant', value: 'beta' },
        { term: 'Leg', value: 'Transit Point' },
        { term: 'Transit point', value: 'billing', mono: true },
      ]);
      expect(groups['Authentication']).toEqual([
        { term: 'Method', value: 'a static secret → a credential provider' },
        { term: 'Provider', value: 'prov-1', mono: true, href: '/credential-providers/prov-1' },
        { term: 'Changed', value: 'method, secret, provider' },
      ]);
    });

    it('leaves out rows for fields the record omits and shows a removed provider', () => {
      const groups = groupByLabel(
        entry({
          leg: 'target',
          transit_point: undefined,
          surface_variant: undefined,
          previous_method: 'credential_provider',
          method: 'none',
          previous_provider_id: 'prov-1',
          provider_id: undefined,
          changed: undefined,
        }),
        null,
        null
      );
      expect(groups['Where']).toEqual([
        { term: 'Agent surface', value: 'Orders', href: '/surfaces/s-1' },
        { term: 'Leg', value: 'Target' },
      ]);
      expect(groups['Authentication']).toEqual([
        { term: 'Method', value: 'a credential provider → no authentication' },
        {
          term: 'Provider',
          value: 'prov-1 → none',
          mono: true,
          href: '/credential-providers/prov-1',
        },
      ]);
    });
  });

  describe('secret force deletes', () => {
    const entry = (referrers?: { kind: string; id: string }[]) =>
      baseEntry({
        event: {
          secret_force_deleted: {
            actor: { kind: 'user', id: 'u-1' },
            secret_id: 'sec-9',
            force: true,
            referrers,
          },
        } as AuditEntry['event'],
      });

    it('lists the secret by id and each record that still used it by kind', () => {
      const groups = groupByLabel(
        entry([
          { kind: 'surface', id: 's-1' },
          { kind: 'credential_provider', id: 'p-1' },
        ]),
        null,
        null
      );
      expect(groups['Change']).toEqual([
        { term: 'Action', value: 'Secret force-deleted' },
        { term: 'Actor', value: 'user u-1' },
        { term: 'Secret', value: 'sec-9', mono: true },
      ]);
      expect(groups['Records still using it']).toEqual([
        { term: 'surface', value: 's-1', mono: true },
        { term: 'credential provider', value: 'p-1', mono: true },
      ]);
    });

    it('has no referrer rows when none are recorded', () => {
      expect(groupByLabel(entry(), null, null)['Records still using it']).toEqual([]);
    });
  });
});
