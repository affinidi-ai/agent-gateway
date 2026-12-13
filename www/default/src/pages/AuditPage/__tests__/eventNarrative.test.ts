import { describeEntry, eventTone } from '../eventNarrative';
import type { AuditEntry } from '../types';
import { formatDateTime } from '../../../utils/stringUtils';

const at = (event: AuditEntry['event'], extra: Partial<AuditEntry> = {}): AuditEntry => ({
  occurred_at: '2026-02-01T10:00:00Z',
  event,
  ...extra,
});

describe('eventNarrative', () => {
  it('describes an allow policy decision with a green tone and HTTP target', () => {
    const n = describeEntry(
      at(
        {
          policy_decision: {
            scope: 'surface',
            flow: 'access_point',
            policy_id: 'p',
            policy_name: 'My Policy',
            decision: 'allow',
            http_method: 'POST',
            http_path: '/v1/message',
            policy_version: 7,
            policy_content_hash:
              'sha256:9f3c9ec7bf76e8617d7f7a2b11ac1990a748ee7445739836b3fd3cd188608f5c',
          },
        },
        { channel_name: 'Weather Surface', protocol: 'a2a' }
      )
    );
    expect(n.tone).toBe('allow');
    expect(n.title).toBe('Allowed POST /v1/message');
    expect(n.summary).toContain('Surface policy');
    expect(n.summary).toContain('Access Point');
  });

  it('describes a deny policy decision with a red tone and the deny reason in the detail', () => {
    const n = describeEntry(
      at({
        policy_decision: {
          scope: 'gateway',
          policy_id: 'g',
          decision: 'deny',
          deny_reason: 'blocked by policy',
          http_method: 'POST',
          http_path: '/v1/message',
        },
      })
    );
    expect(n.tone).toBe('deny');
    expect(n.title).toBe('Denied POST /v1/message');
    expect(n.detail).toContain('blocked by policy');
  });

  it('describes trust checks by outcome', () => {
    const ok = describeEntry(
      at({ trust_check: { leg: 'caller', authority_id: 'auth', entity_id: 'ent', ok: true } })
    );
    expect(ok.tone).toBe('allow');
    expect(ok.title).toBe('Trust check passed');

    const bad = describeEntry(
      at({
        trust_check: {
          leg: 'target',
          authority_id: 'auth',
          entity_id: 'ent',
          ok: false,
          error_code: 'QUERY_TIMEOUT',
        },
      })
    );
    expect(bad.tone).toBe('deny');
    expect(bad.title).toBe('Trust check failed');
    expect(bad.detail).toContain('timed out');
  });

  it('names the managed agent leg of a self recognition check in words', () => {
    const n = describeEntry(
      at({
        trust_check: {
          leg: 'managed_agent',
          authority_id: 'did:web:authority',
          entity_id: 'did:web:agent',
          ok: false,
          error_code: 'NOT_RECOGNIZED',
        },
      })
    );
    expect(n.title).toBe('Trust check failed');
    expect(n.summary).toBe(
      'The managed agent leg verified did:web:agent against did:web:authority.'
    );
  });

  it('describes a target-leg trust check that could not be evaluated', () => {
    const n = describeEntry(
      at({
        trust_check: {
          leg: 'target',
          ok: false,
          error_code: 'TRUST_REGISTRY_METADATA_UNAVAILABLE',
        },
      })
    );
    expect(n.tone).toBe('deny');
    expect(n.title).toBe('Trust check failed');
    expect(n.summary).toBe('The target leg trust check could not be evaluated.');
    expect(n.detail).toBe(
      "Failed because the target's agent card is missing the trust registry metadata extension."
    );
  });

  it('describes a Trust Check whose Authority was deleted', () => {
    const n = describeEntry(
      at({
        trust_check: {
          leg: 'caller',
          authority_id: 'did:web:deleted-authority.example',
          ok: false,
          error_code: 'AUTHORITY_NOT_FOUND',
        },
      })
    );
    expect(n.tone).toBe('deny');
    expect(n.detail).toBe('Failed because the Authority this Trust Check uses no longer exists.');
  });

  it('describes a caller-leg TRUST_REGISTRY_METADATA_UNAVAILABLE with caller-payload wording', () => {
    const n = describeEntry(
      at({
        trust_check: {
          leg: 'caller',
          ok: false,
          error_code: 'TRUST_REGISTRY_METADATA_UNAVAILABLE',
        },
      })
    );
    expect(n.detail).toBe(
      "Failed because the caller's request payload is missing the trust registry metadata extension."
    );
  });

  describe('surface variants', () => {
    it('names the variant a surface decision applied to', () => {
      const decision = (surface_variant: string) =>
        describeEntry(
          at(
            {
              policy_decision: {
                scope: 'surface',
                flow: 'access_point',
                policy_id: 'p',
                policy_name: 'My Policy',
                decision: 'allow',
              },
            },
            { channel_name: 'Orders', surface_variant }
          )
        ).summary;

      expect(decision('beta')).toBe(
        'Surface policy “My Policy” on the Access Point leg, on variant beta.'
      );
      expect(decision('_base_')).toBe(
        'Surface policy “My Policy” on the Access Point leg, on the base surface.'
      );
    });

    it('reads a gateway-scope decision as global, applied to a surface and variant', () => {
      const n = describeEntry(
        at(
          {
            policy_decision: {
              scope: 'gateway',
              policy_id: 'g',
              policy_name: 'X',
              decision: 'deny',
            },
          },
          { channel_name: 'Orders', surface_variant: 'beta' }
        )
      );
      expect(n.summary).toBe('Gateway-wide policy “X”, applied to Orders, variant beta.');
    });

    it('reads a gateway caller rule decision as the caller rule of the gateway-wide policy', () => {
      const n = describeEntry(
        at(
          {
            policy_decision: {
              scope: 'gateway',
              stage: 'caller',
              policy_id: 'g',
              policy_name: 'X',
              decision: 'deny',
              deny_reason: 'caller identity not proven',
            },
          },
          { channel_name: 'Orders' }
        )
      );
      expect(n.summary).toBe('Caller rule of gateway-wide policy “X”, applied to Orders.');
      expect(n.detail).toContain('caller identity not proven');
    });

    it('describes a refusal for an unknown variant with the alias that was asked for', () => {
      const n = describeEntry(
        at(
          {
            request_rejected: {
              stage: 'routing',
              reason: 'unknown_variant',
              http_status: 404,
              requested_variant: 'typo',
            },
          },
          { channel_name: 'Orders', surface_variant: '_unknown_' }
        )
      );
      expect(n.tone).toBe('deny');
      expect(n.title).toBe('Request refused');
      expect(n.summary).toBe(
        'Refused at routing on Orders, on an unknown variant (“typo” was asked for): unknown variant.'
      );
      expect(n.detail).toBe('The caller got HTTP 404.');
    });

    it('describes a Target credential failure that was refused or forwarded without it', () => {
      const refused = describeEntry(
        at(
          {
            request_rejected: {
              stage: 'forward',
              reason: 'target_auth_failed',
              http_status: 502,
              target_auth: { outcome: 'rejected', oauth_error: 'invalid_client' },
            },
          },
          { channel_name: 'Orders' }
        )
      );
      expect(refused.tone).toBe('deny');
      expect(refused.title).toBe('Request refused');
      expect(refused.summary).toBe('Refused at forward on Orders: target auth failed.');

      const forwarded = describeEntry(
        at(
          {
            request_rejected: {
              stage: 'forward',
              reason: 'target_auth_failed',
              target_auth: { outcome: 'passthrough' },
            },
          },
          { channel_name: 'Orders' }
        )
      );
      expect(forwarded.tone).toBe('warn');
      expect(forwarded.title).toBe('Forwarded without Target credential');
      expect(forwarded.summary).toBe(
        'Forwarded on Orders without the Target credential: target auth failed, and the fallback is passthrough.'
      );
    });

    it('describes a credential the Target refused, with the status it answered', () => {
      const refused = describeEntry(
        at(
          {
            request_rejected: {
              stage: 'forward',
              reason: 'target_auth_failed',
              http_status: 500,
              target_auth: { outcome: 'refused_by_target', upstream_status: 401 },
            },
          },
          { channel_name: 'Orders' }
        )
      );
      expect(refused.tone).toBe('deny');
      expect(refused.title).toBe('Target refused the credential');
      expect(refused.summary).toBe(
        "The Target on Orders refused the gateway's credential with 401."
      );
      expect(refused.detail).toBe('The caller got HTTP 500.');

      const noStatus = describeEntry(
        at(
          {
            request_rejected: {
              stage: 'forward',
              reason: 'target_auth_failed',
              target_auth: { outcome: 'refused_by_target' },
            },
          },
          { channel_name: 'Orders' }
        )
      );
      expect(noStatus.summary).toBe("The Target on Orders refused the gateway's credential.");
    });

    it('names the Transit Point whose credential failed, and the Target when there is none', () => {
      const failure = (target_auth: Record<string, unknown>) =>
        describeEntry(
          at(
            { request_rejected: { stage: 'forward', reason: 'target_auth_failed', target_auth } },
            { channel_name: 'Orders' }
          )
        ).summary;

      expect(failure({ outcome: 'passthrough', transit_point: 'partner' })).toBe(
        'Forwarded on Orders without the credential of Transit Point partner: target auth failed, and the fallback is passthrough.'
      );
      expect(
        failure({ outcome: 'refused_by_target', transit_point: 'partner', upstream_status: 403 })
      ).toBe("Transit Point partner on Orders refused the gateway's credential with 403.");
      expect(failure({ outcome: 'refused_by_target', transit_point: null })).toBe(
        "The Target on Orders refused the gateway's credential."
      );
    });

    it('describes a disabled variant, a modern MCP refusal and a Fabric refusal', () => {
      const disabled = describeEntry(
        at(
          {
            request_rejected: {
              stage: 'routing',
              reason: 'variant_disabled',
              http_status: 404,
              rpc_error_code: -32603,
            },
          },
          { channel_name: 'Orders', surface_variant: 'off' }
        )
      );
      expect(disabled.summary).toBe(
        'Refused at routing on Orders, on variant off: variant disabled.'
      );
      expect(disabled.detail).toBe('The caller got HTTP 404 with JSON-RPC error -32603.');

      const fabric = describeEntry(
        at(
          { request_rejected: { stage: 'routing', reason: 'misconfigured_default' } },
          { channel_name: 'Orders', via_fabric: true }
        )
      );
      expect(fabric.summary).toBe('Refused at routing on Orders: misconfigured default.');
      expect(fabric.detail).toBe('Refused over Fabric, so no HTTP status was recorded.');
    });
  });

  describe('forwarded requests', () => {
    it('says which surface forwarded a request to which target, and its caller', () => {
      const n = describeEntry(
        at(
          { request_forwarded: { flow: 'access_point', caller_did: 'did:web:caller.example' } },
          {
            channel_name: 'Orders',
            surface_variant: 'beta',
            protocol: 'mcp',
            target_endpoint: 'https://agent.example/mcp?key=<redacted>',
          }
        )
      );
      expect(n).toEqual({
        title: 'Request forwarded',
        tone: 'neutral',
        summary:
          'The Access Point of Orders forwarded the request to https://agent.example/mcp?key=<redacted>, on variant beta.',
        detail: 'Caller did:web:caller.example (mcp).',
      });
    });

    it('says a forwarded request had no verified caller, and when it went over Fabric', () => {
      const n = describeEntry(
        at(
          { request_forwarded: { flow: 'access_point' } },
          { channel_name: 'Orders', target_endpoint: 'fabric://gw-2/orders', via_fabric: true }
        )
      );
      expect(n.summary).toBe(
        'The Access Point of Orders forwarded the request to fabric://gw-2/orders over Fabric.'
      );
      expect(n.detail).toBe('No verified caller.');
    });

    it('names the Transit Point that forwarded a request, and no caller', () => {
      const n = describeEntry(
        at(
          { transit_request_forwarded: { transit_point: 'tools' } },
          { channel_name: 'Orders', protocol: 'mcp', target_endpoint: 'https://tools.example/mcp' }
        )
      );
      expect(n).toEqual({
        title: 'Transit request forwarded',
        tone: 'neutral',
        summary:
          'Transit Point tools of Orders forwarded the request to https://tools.example/mcp.',
        detail:
          'The original caller is on the Access Point’s Request Forwarded record of the same trace.',
      });
    });
  });

  it('tones unit events semantically', () => {
    expect(eventTone(at('token_injected'))).toBe('allow');
    expect(eventTone(at('consent_required'))).toBe('warn');
    expect(eventTone(at('consent_expired'))).toBe('warn');
    expect(eventTone(at('consent_limited'))).toBe('warn');
    expect(eventTone(at('refresh_failed'))).toBe('deny');
    expect(eventTone(at('something_unknown'))).toBe('neutral');
  });

  it('says an operator made a consent end sooner, and when, apart from a revocation', () => {
    const limited = describeEntry(
      at('consent_limited', {
        provider_name: 'GitHub',
        detail:
          'consent_granted_at:2026-11-17T10:00:00Z,consent_expires_at:2026-11-17T12:00:00Z,previous_end:2026-11-17T16:00:00Z',
      })
    );
    expect(limited.title).toBe('Consent limited');
    expect(limited.summary).toBe('An operator made the consent for GitHub end sooner.');
    expect(limited.detail).toBe(
      `It now ends ${formatDateTime('2026-11-17T12:00:00Z', true)}, not ${formatDateTime('2026-11-17T16:00:00Z', true)}. The credential is used until then. It was not revoked.`
    );
  });

  it('names only the new end of a limited consent that had no end before', () => {
    const limited = describeEntry(
      at('consent_limited', {
        detail: 'consent_granted_at:2026-11-17T10:00:00Z,consent_expires_at:2026-11-17T12:00:00Z',
      })
    );
    expect(limited.summary).toBe('An operator made a consent end sooner.');
    expect(limited.detail).toBe(
      `It now ends ${formatDateTime('2026-11-17T12:00:00Z', true)}. The credential is used until then. It was not revoked.`
    );
  });

  it.each([undefined, '', 'consent_expires_at:not-a-time', 'previous_end:2026-11-17T16:00:00Z'])(
    'names no end of a limited consent whose record gives none it can read (%p)',
    detail => {
      expect(describeEntry(at('consent_limited', { detail })).detail).toBe(
        'The credential is used until its new end. It was not revoked.'
      );
    }
  );

  it('says when a consent granted under a time limit ends, and nothing more without one', () => {
    const ends = `It ends ${formatDateTime('2026-11-17T12:00:00Z', true)}.`;

    expect(
      describeEntry(
        at('consent_granted', {
          provider_name: 'GitHub',
          detail: 'consent_expires_at:2026-11-17T12:00:00Z',
        })
      )
    ).toMatchObject({ summary: 'The user granted consent for GitHub.', detail: ends });
    expect(
      describeEntry(
        at('consent_granted', {
          detail: 'grant_by_binding:external_consent,consent_expires_at:2026-11-17T12:00:00Z',
        })
      ).detail
    ).toBe(ends);
    for (const detail of [undefined, 'grant_by_binding:external_consent']) {
      expect(describeEntry(at('consent_granted', { detail })).detail).toBeUndefined();
    }
  });

  it('says a consent reached its time limit, apart from a revocation', () => {
    const expired = describeEntry(at('consent_expired', { provider_name: 'GitHub' }));
    expect(expired.title).toBe('Consent expired');
    expect(expired.summary).toBe(
      'The consent for GitHub reached its time limit, so the stored credential was removed.'
    );
    expect(expired.detail).toBe(
      'The person is asked to consent again the next time the agent needs it.'
    );
    expect(describeEntry(at('consent_expired')).summary).toBe(
      'A consent reached its time limit, so the stored credential was removed.'
    );
    expect(describeEntry(at('token_revoked', { provider_name: 'GitHub' })).title).toBe(
      'Token revoked'
    );
  });

  describe('policy changes', () => {
    const user = { kind: 'user' as const, id: 'u-1' };
    const surface = { kind: 'surface' as const, id: 's-1', name: 'Orders' };

    it('says which policy was attached where, by whom', () => {
      const n = describeEntry(
        at({
          policy_attached: {
            policy_definition_id: 'deny-pii',
            policy_name: 'Deny PII',
            policy_version: 3,
            target: surface,
            scope: 'surface',
            slot: 'inbound',
            surface_variant: 'beta',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.title).toBe('Policy attached');
      expect(n.tone).toBe('neutral');
      expect(n.summary).toBe(
        '“Deny PII” v3 was added to surface Orders as its inbound policy, on variant beta.'
      );
      expect(n.detail).toBe('By user u-1.');
    });

    it('says a change to a base slot is on the base surface and the variants inheriting it', () => {
      const n = describeEntry(
        at({
          policy_detached: {
            policy_definition_id: 'deny-pii',
            policy_name: 'Deny PII',
            target: surface,
            scope: 'surface',
            slot: 'target',
            surface_variant: '_base_',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.summary).toBe(
        '“Deny PII” was removed from surface Orders as its request policy, on the base surface and the variants that inherit it.'
      );
    });

    it('names the variant of a change stored before the rename, which calls it variant', () => {
      const n = describeEntry(
        at({
          policy_attached: {
            policy_definition_id: 'deny-pii',
            policy_name: 'Deny PII',
            target: surface,
            scope: 'surface',
            slot: 'inbound',
            variant: 'beta',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.summary).toBe(
        '“Deny PII” was added to surface Orders as its inbound policy, on variant beta.'
      );
    });

    it('names the actor by username when the resolver knows it', () => {
      const n = describeEntry(
        at({
          policy_created: {
            policy_definition_id: 'deny-pii',
            policy_name: 'Deny PII',
            policy_version: 1,
            actor: { kind: 'pat', id: 'tok-1', user_id: 'u-1' },
            source: 'api',
          },
        }),
        id => (id === 'u-1' ? 'alice' : undefined)
      );
      expect(n.title).toBe('Policy created');
      expect(n.summary).toBe('Policy definition “Deny PII” v1 was created.');
      expect(n.detail).toBe('By access token tok-1 of alice.');
    });

    it('lists the parts an update changed and the versions', () => {
      const n = describeEntry(
        at({
          policy_updated: {
            policy_definition_id: 'deny-pii',
            policy_name: 'Deny PII',
            policy_version: 3,
            previous_policy_version: 2,
            changed: ['rego', 'name'],
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.title).toBe('Policy updated');
      expect(n.summary).toBe('“Deny PII” changed from v2 to v3: Rego, name.');
    });

    it('marks a detach as a warning and names a pruned assignment as such', () => {
      const n = describeEntry(
        at({
          policy_detached: {
            policy_definition_id: 'deny-pii',
            target: { kind: 'appliance' },
            scope: 'gateway',
            slot: 'plane',
            plane: 'gateway',
            mode: 'enforced',
            actor: user,
            source: 'definition_deleted',
          },
        })
      );
      expect(n.tone).toBe('warn');
      expect(n.summary).toBe('“deny-pii” was removed from the appliance-wide gateway plane.');
      expect(n.detail).toBe('By user u-1, because the policy definition was deleted.');
    });

    it('says what a switch between enforced and monitor-only changed', () => {
      const n = describeEntry(
        at({
          policy_attachment_changed: {
            policy_definition_id: 'deny-pii',
            target: { kind: 'appliance' },
            slot: 'plane',
            plane: 'agent_surface',
            mode: 'monitor_only',
            previous_mode: 'enforced',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.title).toBe('Policy attachment changed');
      expect(n.summary).toBe(
        '“deny-pii” on the appliance-wide agent surface plane switched from enforced to monitor-only.'
      );
    });

    it('describes a refusal as a denial with its status and reason', () => {
      const n = describeEntry(
        at({
          policy_change_refused: {
            policy_definition_id: 'deny-pii',
            action: 'policy_updated',
            status: 403,
            reason: 'forbidden',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.title).toBe('Policy change refused');
      expect(n.tone).toBe('deny');
      expect(n.summary).toBe('Updating “deny-pii” was refused (403, forbidden).');
    });

    it('names a gateway inline policy and a refusal with no policy by their target', () => {
      const inline = describeEntry(
        at({
          policy_updated: {
            policy_name: 'Gateway policy',
            target: { kind: 'gateway', id: 'gw-1', name: 'Peer' },
            changed: ['rego'],
            actor: user,
            source: 'api',
          },
        })
      );
      expect(inline.summary).toBe('“Gateway policy” on gateway Peer changed: Rego.');

      const refused = describeEntry(
        at({
          policy_change_refused: {
            target: { kind: 'gateway', id: 'gw-1' },
            action: 'policy_attached',
            status: 404,
            reason: 'not_found',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(refused.summary).toBe(
        'Attaching a policy to gateway gw-1 was refused (404, not found).'
      );
    });

    it('leaves out the versions of an update that kept the version', () => {
      const n = describeEntry(
        at({
          policy_updated: {
            policy_definition_id: 'deny-pii',
            policy_name: 'Deny PII',
            policy_version: 2,
            previous_policy_version: 2,
            changed: ['owner'],
            actor: user,
            source: 'ownership',
          },
        })
      );
      expect(n.summary).toBe('“Deny PII” changed: owner.');
    });

    it('names the appliance when a refused change names no plane', () => {
      const n = describeEntry(
        at({
          policy_change_refused: {
            target: { kind: 'appliance' },
            action: 'policy_attached',
            status: 403,
            reason: 'forbidden',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.summary).toBe('Attaching a policy to the appliance was refused (403, forbidden).');
    });

    it('places a gate condition on its transit point', () => {
      const n = describeEntry(
        at({
          policy_attached: {
            policy_definition_id: 'office-hours',
            target: surface,
            scope: 'mcp_tool',
            slot: 'mcp_tool_gate',
            transit_point: 'billing',
            gate: 'Office hours',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.summary).toBe(
        '“office-hours” was added to surface Orders as the condition of MCP tool gate Office hours on transit point billing.'
      );
    });

    it('says when an attached policy is monitor-only or disabled', () => {
      const attached = (extra: Record<string, unknown>) =>
        describeEntry(
          at({
            policy_attached: {
              policy_definition_id: 'deny-pii',
              actor: user,
              source: 'api',
              ...extra,
            },
          })
        ).summary;

      expect(
        attached({
          target: { kind: 'appliance' },
          slot: 'plane',
          plane: 'gateway',
          mode: 'monitor_only',
        })
      ).toBe('“deny-pii” was added to the appliance-wide gateway plane, monitor-only.');
      expect(
        attached({
          target: { kind: 'gateway', id: 'gw-1', name: 'Peer' },
          slot: 'target',
          enabled: false,
        })
      ).toBe('“deny-pii” was added to gateway Peer, disabled.');
    });

    it('describes a refusal of an unknown action as a change', () => {
      const n = describeEntry(
        at({
          policy_change_refused: {
            policy_definition_id: 'deny-pii',
            action: 'policy_renamed',
            status: 403,
            reason: 'forbidden',
            actor: user,
            source: 'api',
          },
        })
      );
      expect(n.summary).toBe('Changing “deny-pii” was refused (403, forbidden).');
    });

    it('names the gateway only for a system actor, and an unknown actor by kind and id', () => {
      const created = (actor: unknown) =>
        describeEntry(
          at({ policy_created: { policy_definition_id: 'deny-pii', actor, source: 'api' } })
        ).detail;

      expect(created({ kind: 'system', id: 'gateway' })).toBe('By the gateway.');
      expect(created({ kind: 'service', id: 'svc-1' })).toBe('By service svc-1.');
    });

    it('names a user actor by username when the resolver knows it, else by id', () => {
      const created = (actor: { kind: 'user'; id: string }) =>
        at({
          policy_created: { policy_definition_id: 'deny-pii', actor, source: 'api' },
        });
      const userName = (id: string) => (id === 'u-1' ? 'alice' : undefined);

      expect(describeEntry(created(user), userName).detail).toBe('By user alice.');
      expect(describeEntry(created({ kind: 'user', id: 'u-2' }), userName).detail).toBe(
        'By user u-2.'
      );
    });
  });

  it('names token injection with the provider', () => {
    const n = describeEntry(at('token_injected', { provider_name: 'GitHub', inject_as: 'header' }));
    expect(n.title).toBe('Access token injected');
    expect(n.summary).toContain('GitHub');
    expect(n.summary).toContain('as header');
  });

  describe('Target authentication changes', () => {
    const user = { kind: 'user' as const, id: 'u-1' };
    const change = (body: Record<string, unknown>, extra: Partial<AuditEntry> = {}) =>
      at(
        {
          target_auth_changed: {
            actor: user,
            surface_variant: '_base_',
            leg: 'target',
            previous_method: 'none',
            method: 'none',
            ...body,
          },
        } as AuditEntry['event'],
        { channel_name: 'Orders', surface_id: 's-1', ...extra }
      );

    it('says a credential provider was added to the Target, naming the provider and actor', () => {
      const n = describeEntry(change({ method: 'credential_provider', provider_id: 'prov-1' }));
      expect(n.title).toBe('Target authentication changed');
      expect(n.tone).toBe('neutral');
      expect(n.summary).toBe(
        'Target authentication was added to the Target of Orders: it now uses a credential provider (provider prov-1).'
      );
      expect(n.detail).toBe('By user u-1.');
    });

    it('says the credential was removed from a Transit Point on a variant', () => {
      const n = describeEntry(
        change({
          leg: 'transit_point',
          transit_point: 'billing',
          transit_point_id: 'tp-1',
          surface_variant: 'beta',
          previous_method: 'static_secret',
          method: 'none',
        })
      );
      expect(n.summary).toBe(
        'Target authentication was removed from Transit Point billing of Orders, on variant beta: it no longer sends a credential.'
      );
    });

    it('says which method replaced which', () => {
      const n = describeEntry(
        change({ previous_method: 'static_secret', method: 'credential_lookup' })
      );
      expect(n.summary).toBe(
        'Target authentication of the Target of Orders changed from a static secret to a credential lookup.'
      );
    });

    it('lists the changed parts when the method stayed, and copes with none recorded', () => {
      const same = { previous_method: 'static_secret', method: 'static_secret' };
      expect(describeEntry(change({ ...same, changed: ['header_name', 'scopes'] })).summary).toBe(
        'Target authentication of the Target of Orders changed: header name, scopes.'
      );
      expect(describeEntry(change(same)).summary).toBe(
        'Target authentication of the Target of Orders changed.'
      );
    });

    it('falls back to the surface id, and to no surface at all, when no name is recorded', () => {
      const body = { method: 'static_secret' };
      expect(describeEntry(change(body, { channel_name: null })).summary).toContain('of s-1');
      const bare = describeEntry(change(body, { channel_name: null, surface_id: null }));
      expect(bare.summary).toBe(
        'Target authentication was added to the Target: it now uses a static secret.'
      );
    });

    it('never shows a secret id', () => {
      const n = describeEntry(
        change({
          previous_method: 'static_secret',
          method: 'static_secret',
          changed: ['secret_id'],
        })
      );
      expect(JSON.stringify(n)).not.toContain('sec-');
    });
  });

  describe('workload grant redemptions', () => {
    it('names the agent, its platform, the resource, the grant and the token', () => {
      const entry = at({
        workload_grant_redeemed: {
          workload_issuer_id: 'wi-1',
          grant_issuer: 'https://identity.platform.example/agents',
          grant_subject: 'agent-7',
          grant_jti: 'grant-1',
          grant_expires_at: 1800000045,
          grant_fingerprint: 'sha256:ab',
          resource: 'https://gateway.example/mcp/news',
          token_subject: 'urn:affinidi:mcp:subject:cd',
          token_jti: 'token-1',
          token_expires_at: 1800000300,
          scopes: ['tools:read'],
        },
      } as AuditEntry['event']);
      const n = describeEntry(entry);
      expect(eventTone(entry)).toBe('allow');
      expect(n.title).toBe('Workload grant redeemed');
      expect(n.summary).toBe(
        'Agent agent-7 of https://identity.platform.example/agents got an access token for https://gateway.example/mcp/news.'
      );
      expect(n.detail).toBe('Grant grant-1 was used up; token token-1 was issued for it.');
    });
  });

  describe('secret force deletes', () => {
    const forced = (body: Record<string, unknown>) =>
      at({
        secret_force_deleted: {
          actor: { kind: 'pat', id: 'tok-1', user_id: 'u-2' },
          secret_id: 'sec-9',
          force: true,
          ...body,
        },
      } as AuditEntry['event']);

    it('warns, naming the secret, the referrer count and the actor', () => {
      const entry = forced({
        referrers: [
          { kind: 'surface', id: 's-1' },
          { kind: 'credential_provider', id: 'p-1' },
        ],
      });
      const n = describeEntry(entry);
      expect(eventTone(entry)).toBe('warn');
      expect(n.title).toBe('Secret force-deleted');
      expect(n.summary).toBe('Secret sec-9 was deleted while 2 records still used it.');
      expect(n.detail).toBe('By access token tok-1 of user u-2.');
    });

    it('reads a single referrer in the singular and none as a plain forced delete', () => {
      expect(describeEntry(forced({ referrers: [{ kind: 'surface', id: 's-1' }] })).summary).toBe(
        'Secret sec-9 was deleted while 1 record still used it.'
      );
      expect(describeEntry(forced({ referrers: [] })).summary).toBe(
        'Secret sec-9 was deleted with force.'
      );
      expect(describeEntry(forced({})).summary).toBe('Secret sec-9 was deleted with force.');
    });
  });
});
