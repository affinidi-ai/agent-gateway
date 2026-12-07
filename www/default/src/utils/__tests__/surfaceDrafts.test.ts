import type { AgentSurface } from '../../api';
import {
  deleteAllDrafts,
  deleteDraft,
  listDrafts,
  readDraft,
  savedSurfaceFingerprint,
  type SurfaceDraft,
  writeDraft,
} from '../surfaceDrafts';

const draft = (overrides: Partial<SurfaceDraft> = {}): SurfaceDraft => ({
  surfaceId: 'billing',
  name: 'Billing',
  snapshot: '{"payload":{}}',
  savedFingerprint: 'abc',
  changeCount: 2,
  keptAt: '2026-12-07T10:00:00.000Z',
  ...overrides,
});

const onlyKey = (): string => {
  const keys = Object.keys(localStorage);
  expect(keys).toHaveLength(1);
  return keys[0];
};

beforeEach(() => localStorage.clear());

describe('surface drafts', () => {
  it('reads back the draft a user kept for a surface', () => {
    expect(writeDraft('alice', draft())).toBe(true);

    expect(readDraft('alice', 'billing')).toEqual(draft());
  });

  it('reads back the draft of a surface that was never saved', () => {
    writeDraft('alice', draft({ surfaceId: 'f3b1', savedFingerprint: null }));

    expect(readDraft('alice', 'f3b1')?.savedFingerprint).toBeNull();
  });

  it('keeps the drafts of one user out of reach of another user', () => {
    writeDraft('alice', draft());

    expect(readDraft('bob', 'billing')).toBeNull();
    expect(listDrafts('bob')).toEqual([]);
  });

  it('replaces the draft of a surface when it is kept again', () => {
    writeDraft('alice', draft({ changeCount: 1 }));
    writeDraft('alice', draft({ changeCount: 4 }));

    expect(readDraft('alice', 'billing')?.changeCount).toBe(4);
    expect(listDrafts('alice')).toHaveLength(1);
  });

  it('deletes the draft of a surface', () => {
    writeDraft('alice', draft());

    deleteDraft('alice', 'billing');

    expect(readDraft('alice', 'billing')).toBeNull();
  });

  it('lists the drafts of a user, the most recently kept first', () => {
    writeDraft('alice', draft({ surfaceId: 'old', keptAt: '2026-12-01T00:00:00.000Z' }));
    writeDraft(
      'alice',
      draft({ surfaceId: 'new-1', savedFingerprint: null, keptAt: '2026-12-05T00:00:00.000Z' })
    );
    writeDraft('bob', draft({ surfaceId: 'other' }));

    expect(listDrafts('alice').map(d => d.surfaceId)).toEqual(['new-1', 'old']);
  });

  it('deletes every draft of one user and says how many', () => {
    writeDraft('alice', draft({ surfaceId: 'a' }));
    writeDraft('alice', draft({ surfaceId: 'b' }));
    writeDraft('bob', draft({ surfaceId: 'c' }));

    expect(deleteAllDrafts('alice')).toBe(2);
    expect(listDrafts('alice')).toEqual([]);
    expect(listDrafts('bob').map(d => d.surfaceId)).toEqual(['c']);
  });

  it('ignores and removes a stored entry that is not a draft', () => {
    writeDraft('alice', draft());
    const key = onlyKey();
    localStorage.setItem(key, '{"surfaceId":"billing","snapshot":42}');

    expect(readDraft('alice', 'billing')).toBeNull();
    expect(localStorage.getItem(key)).toBeNull();
  });

  it('ignores and removes a stored entry that is not JSON', () => {
    writeDraft('alice', draft());
    const key = onlyKey();
    localStorage.setItem(key, 'not json');

    expect(listDrafts('alice')).toEqual([]);
    expect(localStorage.getItem(key)).toBeNull();
  });

  it('ignores a draft stored under the key of another surface', () => {
    writeDraft('alice', draft());
    const key = onlyKey();
    localStorage.setItem(key, JSON.stringify(draft({ surfaceId: 'payroll' })));

    expect(readDraft('alice', 'billing')).toBeNull();
    expect(listDrafts('alice')).toEqual([]);
  });

  it('keeps only the known fields of a draft', () => {
    writeDraft('alice', { ...draft(), extra: 'x' } as SurfaceDraft);

    expect(JSON.parse(localStorage.getItem(onlyKey()) ?? '{}')).not.toHaveProperty('extra');
  });

  it('does not throw when the browser refuses storage', () => {
    const setItem = jest.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });
    const getItem = jest.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('SecurityError');
    });
    const removeItem = jest.spyOn(Storage.prototype, 'removeItem').mockImplementation(() => {
      throw new Error('SecurityError');
    });
    try {
      expect(writeDraft('alice', draft())).toBe(false);
      expect(readDraft('alice', 'billing')).toBeNull();
      expect(() => deleteDraft('alice', 'billing')).not.toThrow();
    } finally {
      setItem.mockRestore();
      getItem.mockRestore();
      removeItem.mockRestore();
    }
  });

  it('keeps a user and a surface apart when a name holds the separator', () => {
    writeDraft('a:b', draft({ surfaceId: 'c' }));

    expect(readDraft('a', 'b:c')).toBeNull();
    expect(listDrafts('a')).toEqual([]);
    expect(readDraft('a:b', 'c')?.surfaceId).toBe('c');
  });
});

describe('savedSurfaceFingerprint', () => {
  const surface = {
    surface_id: 'billing',
    name: 'Billing',
    status: 'active',
    access_point: { protocol: 'mcp', route: '/billing' },
    target: { endpoint: 'https://billing.example.com' },
  } as unknown as AgentSurface;

  it('is the same for the same saved settings in any key order', () => {
    const reordered = {
      target: { endpoint: 'https://billing.example.com' },
      access_point: { route: '/billing', protocol: 'mcp' },
      status: 'active',
      name: 'Billing',
      surface_id: 'billing',
    } as unknown as AgentSurface;

    expect(savedSurfaceFingerprint(reordered)).toBe(savedSurfaceFingerprint(surface));
  });

  it('ignores what the gateway reports about a surface without a save', () => {
    const reported = {
      ...surface,
      last_activity: '2026-12-07T09:00:00Z',
      access_point_status: 'not_ready',
      serving_status: 'not_serving',
      warnings: ['Access Point is not ready'],
    } as unknown as AgentSurface;

    expect(savedSurfaceFingerprint(reported)).toBe(savedSurfaceFingerprint(surface));
  });

  it('changes when a saved setting changes', () => {
    const changed = {
      ...surface,
      target: { endpoint: 'https://billing-v2.example.com' },
    } as unknown as AgentSurface;

    expect(savedSurfaceFingerprint(changed)).not.toBe(savedSurfaceFingerprint(surface));
  });

  it('changes when the order of a list changes', () => {
    const tagged = { ...surface, tags: ['a', 'b'] } as unknown as AgentSurface;
    const reordered = { ...surface, tags: ['b', 'a'] } as unknown as AgentSurface;

    expect(savedSurfaceFingerprint(reordered)).not.toBe(savedSurfaceFingerprint(tagged));
  });
});
