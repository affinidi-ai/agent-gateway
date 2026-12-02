import { ApiError } from '../../../api';
import {
  createTrustRegistryBody,
  emptyTrustRegistryDetails,
  failedTrustRegistryId,
  listRecordsMessage,
  registryDidOf,
  registryForDid,
  registryServesTenant,
} from '../registryDetails';
import type { TrustRegistry } from '../../../types';

const refused = (status: number, body: string | null) =>
  new ApiError(`Refused (${status})`, status, undefined, body);

describe('failedTrustRegistryId', () => {
  it('reads the stored registry id from a refused create', () => {
    expect(
      failedTrustRegistryId(
        refused(
          502,
          JSON.stringify({ error: 'Trust registry connection failed', trust_registry_id: 'tr-9' })
        )
      )
    ).toBe('tr-9');
    expect(
      failedTrustRegistryId(
        refused(
          500,
          JSON.stringify({ error: 'Failed to update trust registry', trust_registry_id: 'tr-9' })
        )
      )
    ).toBe('tr-9');
  });

  it('finds no id when the create stored nothing or the body says none', () => {
    expect(failedTrustRegistryId(refused(502, 'Trust registry connection failed'))).toBeNull();
    expect(failedTrustRegistryId(refused(502, JSON.stringify({ error: 'x' })))).toBeNull();
    expect(
      failedTrustRegistryId(refused(502, JSON.stringify({ trust_registry_id: 7 })))
    ).toBeNull();
    expect(
      failedTrustRegistryId(refused(502, JSON.stringify({ trust_registry_id: ' ' })))
    ).toBeNull();
    expect(failedTrustRegistryId(refused(502, null))).toBeNull();
    expect(
      failedTrustRegistryId(refused(400, JSON.stringify({ trust_registry_id: 'tr-9' })))
    ).toBeNull();
    expect(
      failedTrustRegistryId(refused(503, JSON.stringify({ trust_registry_id: 'tr-9' })))
    ).toBeNull();
    expect(failedTrustRegistryId(new Error('Session expired'))).toBeNull();
  });
});

describe('listRecordsMessage', () => {
  const listing = (count: number, truncated: boolean) => ({
    count,
    records: [],
    round_trip_ms: 12,
    truncated,
  });

  it('says how many records the registry listed', () => {
    expect(listRecordsMessage('OSS registry', listing(5, false))).toBe(
      'Ping to "OSS registry" successful (12ms): 5 records listed.'
    );
    expect(listRecordsMessage('OSS registry', listing(1, false))).toBe(
      'Ping to "OSS registry" successful (12ms): 1 record listed.'
    );
  });

  it('says when the registry holds more than one listing reads', () => {
    expect(listRecordsMessage('OSS registry', listing(100, true))).toBe(
      'Ping to "OSS registry" successful (12ms): 100 records listed; the registry holds more than one listing reads.'
    );
  });
});

describe('createTrustRegistryBody', () => {
  it('sends only the OOB URL for a connection point', () => {
    expect(
      createTrustRegistryBody({
        ...emptyTrustRegistryDetails,
        name: 'R',
        oobUrl: 'https://r.example/oob',
        registryDid: 'did:web:left-over',
      })
    ).toEqual({
      name: 'R',
      description: '',
      did_method: 'web',
      transport: 'connection_point',
      oob_url: 'https://r.example/oob',
    });
  });
});

describe('registryDidOf', () => {
  const registry = (over: Partial<TrustRegistry>) =>
    ({ id: 'tr', transport: 'admin_did', ...over }) as TrustRegistry;

  it('names a registry by its main DID, else its registry DID', () => {
    expect(registryDidOf(registry({ main_did: 'did:web:main', registry_did: 'did:web:r' }))).toBe(
      'did:web:main'
    );
    expect(registryDidOf(registry({ registry_did: 'did:web:r' }))).toBe('did:web:r');
    expect(registryDidOf(registry({}))).toBe('');
  });
});

describe('registryForDid', () => {
  const registry = (over: Partial<TrustRegistry>) =>
    ({ registry_did: 'did:web:r', transport: 'admin_did', ...over }) as TrustRegistry;

  it('picks a Connected registry of those the DID names, else the first', () => {
    const failed = registry({ id: 'failed', connection_status: 'failed' });
    const connected = registry({ id: 'connected', connection_status: 'connected' });
    const other = registry({
      id: 'other',
      registry_did: 'did:web:o',
      connection_status: 'connected',
    });

    expect(registryForDid([other, failed, connected], 'did:web:r')?.id).toBe('connected');
    expect(registryForDid([other, failed], 'did:web:r')?.id).toBe('failed');
    expect(registryForDid([other], 'did:web:r')).toBeUndefined();
  });

  it("picks the issuer's own tenant's registry, else an appliance-wide one, never another tenant's", () => {
    const own = registry({ id: 'own', tenant_id: 't1', connection_status: 'failed' });
    const shared = registry({ id: 'shared', connection_status: 'connected' });
    const others = registry({ id: 'others', tenant_id: 't2', connection_status: 'connected' });

    expect(registryForDid([others, shared, own], 'did:web:r', 't1')?.id).toBe('own');
    expect(registryForDid([others, shared], 'did:web:r', 't1')?.id).toBe('shared');
    expect(registryForDid([others, own, shared], 'did:web:r')?.id).toBe('shared');
    expect(registryForDid([others], 'did:web:r')).toBeUndefined();
  });
});

describe('registryServesTenant', () => {
  const registry = (tenant_id?: string) => ({ id: 'r', tenant_id }) as TrustRegistry;

  it("lets a resource use its own tenant's registry or an appliance-wide one", () => {
    expect(registryServesTenant(registry(), undefined)).toBe(true);
    expect(registryServesTenant(registry(), 't1')).toBe(true);
    expect(registryServesTenant(registry('t1'), 't1')).toBe(true);
    expect(registryServesTenant(registry('t1'), undefined)).toBe(false);
    expect(registryServesTenant(registry('t1'), 't2')).toBe(false);
  });
});
