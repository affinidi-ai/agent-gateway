import { registry } from '../index';
import { identityConfigToWire } from '../identity/definition';

const slot = { id: 'identity-tp-1-request', slotId: 'request:identity-managed_identity' };

describe('Agent Identity from a transit token', () => {
  it('writes the fixed fields under fields and nothing else', () => {
    expect(
      identityConfigToWire({
        type: 'from_transit_token',
        transit_fields: [
          ['name', 'Agent MCP Client'],
          ['version', '1.0.0'],
        ],
        fields: [],
        meta_field: 'agentIdentity',
        json_schema: { type: 'object' },
      })
    ).toEqual({
      type: 'from_transit_token',
      fields: { name: 'Agent MCP Client', version: '1.0.0' },
    });
  });

  it('writes field names without surrounding whitespace', () => {
    expect(
      identityConfigToWire({ type: 'from_transit_token', transit_fields: [[' name ', ' agent ']] })
    ).toEqual({ type: 'from_transit_token', fields: { name: ' agent ' } });
  });

  it('reads a stored identity back into the panel fields', () => {
    const def = registry.get('identity');
    expect(
      def?.configFromPayload?.({ type: 'from_transit_token', fields: { name: 'agent' } })
    ).toEqual({ type: 'from_transit_token', transit_fields: [['name', 'agent']] });
  });

  it('round-trips through the wire format', () => {
    const def = registry.get('identity');
    const stored = { type: 'from_transit_token', fields: { name: 'agent', version: '2' } };
    expect(identityConfigToWire(def?.configFromPayload?.(stored))).toEqual(stored);
  });

  it.each([
    ['no fields', [], 'Add at least one identity field'],
    ['an unnamed field', [['', 'x']], 'Name every identity field'],
    [
      'two fields with one name',
      [
        ['name', 'a'],
        [' name', 'b'],
      ],
      'Give every identity field its own name',
    ],
    [
      'the reserved field',
      [['credential_type', 'api_key']],
      'credential_type is reserved; name the field otherwise',
    ],
  ])('is incomplete with %s', (_name, transit_fields, reason) => {
    expect(
      registry.getIncompleteReason('identity', { type: 'from_transit_token', transit_fields }, slot)
    ).toBe(reason);
  });

  it('is complete with a named field', () => {
    expect(
      registry.getIncompleteReason(
        'identity',
        { type: 'from_transit_token', transit_fields: [['name', 'agent']] },
        slot
      )
    ).toBeNull();
  });
});
