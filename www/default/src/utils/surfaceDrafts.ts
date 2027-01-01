/**
 * Surface editor drafts kept in this browser (`localStorage`), one per user and surface, so a
 * reload, a closed tab or another page loses no change. A draft is never sent to the gateway:
 * the gateway serves the last saved version until the draft is saved.
 *
 * The key holds the signed-in user id, so another user who signs in on the same browser does
 * not see the drafts. This only keeps drafts apart in the dashboard. It is not a security
 * boundary, since anyone who uses this browser profile can read `localStorage`. A draft holds
 * the editor state as the saved surface would: a field that picks a secret holds its id, and a
 * value typed into a field that takes a literal (a Metadata Injection value) is kept as typed.
 *
 * Every read is checked, because anything in the browser can change `localStorage`. An entry
 * that is not a draft is removed. Every access is wrapped, because the browser can refuse
 * storage (private mode, quota, disabled site data). Callers then carry on without a draft.
 */
import { type AgentSurface, stripServerWrittenFields } from '../api';

export interface SurfaceDraft {
  surfaceId: string;
  /** Surface name shown in the Surfaces list. */
  name: string;
  /** The editor state, as the editor's snapshot serializes it: a JSON object with a `payload`. */
  snapshot: string;
  /**
   * `savedSurfaceFingerprint` of the saved surface when the draft started, to tell whether it
   * was saved again since. `null` for a surface that was never saved.
   */
  savedFingerprint: string | null;
  /** Number of changed elements (added, removed or edited). */
  changeCount: number;
  /** When the last change was kept, as an ISO 8601 time. */
  keptAt: string;
}

const KEY_PREFIX = 'surface-builder-draft:v1:';

function userPrefix(user: string): string {
  return `${KEY_PREFIX}${encodeURIComponent(user)}:`;
}

function draftKey(user: string, surfaceId: string): string {
  return `${userPrefix(user)}${encodeURIComponent(surfaceId)}`;
}

function storage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function removeKey(key: string): void {
  try {
    storage()?.removeItem(key);
  } catch {
    // Nothing to do: the entry stays and is checked again on the next read.
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function isSnapshot(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    const snapshot: unknown = JSON.parse(value);
    return isObject(snapshot) && isObject(snapshot.payload);
  } catch {
    return false;
  }
}

/** Adds the Config view's text that does not parse yet to a snapshot, so a reload keeps it. */
export function withConfigText(snapshot: string, configText: string | null): string {
  if (configText === null || !isSnapshot(snapshot)) return snapshot;
  return JSON.stringify({ ...JSON.parse(snapshot), configText });
}

/** The Config view's text kept in a snapshot by `withConfigText`, if any. */
export function configTextOf(snapshot: string): string | null {
  try {
    const parsed: unknown = JSON.parse(snapshot);
    return isObject(parsed) && typeof parsed.configText === 'string' ? parsed.configText : null;
  } catch {
    return null;
  }
}

function asDraft(value: unknown): SurfaceDraft | null {
  if (!isObject(value)) return null;
  const v = value;
  const valid =
    typeof v.surfaceId === 'string' &&
    v.surfaceId !== '' &&
    typeof v.name === 'string' &&
    isSnapshot(v.snapshot) &&
    (v.savedFingerprint === null || typeof v.savedFingerprint === 'string') &&
    typeof v.changeCount === 'number' &&
    Number.isInteger(v.changeCount) &&
    v.changeCount >= 0 &&
    typeof v.keptAt === 'string' &&
    !Number.isNaN(Date.parse(v.keptAt));
  if (!valid) return null;
  return {
    surfaceId: v.surfaceId as string,
    name: v.name as string,
    snapshot: v.snapshot as string,
    savedFingerprint: v.savedFingerprint as string | null,
    changeCount: v.changeCount as number,
    keptAt: v.keptAt as string,
  };
}

/** Reads the entry at `key`, removing it when it is not a draft stored under that key. */
function readKey(user: string, key: string): SurfaceDraft | null {
  let raw: string | null;
  try {
    raw = storage()?.getItem(key) ?? null;
  } catch {
    return null;
  }
  if (raw === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    parsed = null;
  }
  const draft = asDraft(parsed);
  if (!draft || draftKey(user, draft.surfaceId) !== key) {
    removeKey(key);
    return null;
  }
  return draft;
}

function userKeys(user: string): string[] {
  const store = storage();
  if (!store) return [];
  const prefix = userPrefix(user);
  const keys: string[] = [];
  try {
    for (let i = 0; i < store.length; i += 1) {
      const key = store.key(i);
      if (key?.startsWith(prefix)) keys.push(key);
    }
  } catch {
    return [];
  }
  return keys;
}

/** Keeps `draft` for `user`, replacing that surface's previous draft. False when the browser refused. */
export function writeDraft(user: string, draft: SurfaceDraft): boolean {
  const record: SurfaceDraft = {
    surfaceId: draft.surfaceId,
    name: draft.name,
    snapshot: draft.snapshot,
    savedFingerprint: draft.savedFingerprint,
    changeCount: draft.changeCount,
    keptAt: draft.keptAt,
  };
  try {
    const store = storage();
    if (!store) return false;
    store.setItem(draftKey(user, draft.surfaceId), JSON.stringify(record));
    return true;
  } catch {
    return false;
  }
}

/** The draft `user` keeps for `surfaceId`, or null. */
export function readDraft(user: string, surfaceId: string): SurfaceDraft | null {
  return readKey(user, draftKey(user, surfaceId));
}

export function deleteDraft(user: string, surfaceId: string): void {
  removeKey(draftKey(user, surfaceId));
}

/**
 * Whether a `storage` event, which the browser sends to the other tabs of this origin when one
 * changes `localStorage`, wrote or removed the draft `user` keeps for `surfaceId`, or cleared
 * the whole storage. Only the key is read: the event's values are not trusted.
 */
export function changesDraft(event: StorageEvent, user: string, surfaceId: string): boolean {
  if (event.storageArea === null || event.storageArea !== storage()) return false;
  return event.key === null || event.key === draftKey(user, surfaceId);
}

/** Every draft `user` keeps, the most recently kept first. */
export function listDrafts(user: string): SurfaceDraft[] {
  return userKeys(user)
    .map(key => readKey(user, key))
    .filter((draft): draft is SurfaceDraft => draft !== null)
    .sort((a, b) => Date.parse(b.keptAt) - Date.parse(a.keptAt));
}

/**
 * The protocol of a never-saved surface's draft, read from the snapshot the new surface page
 * keeps (`{ payload, customName }`), or null when the snapshot does not name one.
 */
export function newDraftProtocol(draft: SurfaceDraft): string | null {
  try {
    const kept = JSON.parse(draft.snapshot) as {
      payload?: { access_point?: { protocol?: unknown } };
    } | null;
    const protocol = kept?.payload?.access_point?.protocol;
    return typeof protocol === 'string' ? protocol : null;
  } catch {
    return null;
  }
}

/** Deletes every draft `user` keeps (on Sign Out) and returns how many entries it removed. */
export function deleteAllDrafts(user: string): number {
  const keys = userKeys(user);
  keys.forEach(removeKey);
  return keys.length;
}

function withSortedKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withSortedKeys);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(record)
        .sort()
        .map(key => [key, withSortedKeys(record[key])])
    );
  }
  return value;
}

/**
 * cyrb53, a fast 53-bit string hash. It only tells whether a saved surface changed; it is not
 * a security control.
 */
function cyrb53(text: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507);
  h1 ^= Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507);
  h2 ^= Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}

/**
 * A fingerprint of what was saved for `surface`, as the gateway returns it. It ignores what the
 * gateway reports without a save (status, warnings, last activity) and the order of keys, so it
 * changes only when someone saves the surface again.
 */
export function savedSurfaceFingerprint(surface: AgentSurface): string {
  const { last_activity: _lastActivity, ...saved } = stripServerWrittenFields(surface);
  return cyrb53(JSON.stringify(withSortedKeys(saved)));
}
