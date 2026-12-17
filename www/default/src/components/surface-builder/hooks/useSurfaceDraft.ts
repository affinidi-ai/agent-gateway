import { useCallback, useEffect, useRef, useState } from 'react';
import type { AgentSurface } from '../../../api';
import { setNavGuard } from '../../../utils/navGuard';
import {
  changesDraft,
  deleteDraft as removeStoredDraft,
  readDraft,
  savedSurfaceFingerprint,
  writeDraft,
} from '../../../utils/surfaceDrafts';

export interface UseSurfaceDraftOptions {
  /** Whose drafts (`useDraftOwner`); null keeps none. */
  owner: string | null;
  surfaceId: string | undefined;
  /**
   * A surface that was never saved: its draft is looked up when the page opens, has no saved
   * version, and stays until the surface is created or the draft is discarded.
   */
  isNew?: boolean;
  /** The saved surface the editor shows; null for a new surface. */
  saved: AgentSurface | null;
  /** True while the saved surface loads; false for a new surface. */
  loading: boolean;
  /** True while a save or a delete runs: the draft is then neither kept nor deleted. */
  busy: boolean;
  /** The editor state; any change of it may be a change to keep. */
  signature: string;
  /** Whether the editor differs from the saved surface, read when the draft is kept. */
  hasChanges: () => boolean;
  /** The editor state as a snapshot to keep. */
  capture: () => string;
  /**
   * True while the editor holds a setting a draft cannot carry yet. No new draft is kept, the
   * earlier one stays, and the changes count as not kept until it ends.
   */
  holdBack?: boolean;
  /** Puts a kept snapshot back into the editor. */
  restore: (snapshot: string) => void;
  name: string;
  /** How many changes the draft holds, kept with it for the Surfaces list. */
  changeCount?: number;
  /** Called after each change is kept. */
  onKept?: () => void;
  /**
   * Called instead of following a sidebar link while the changes are not kept, so the page can
   * ask before leaving: `to` is where the link goes, `anchor` the link clicked.
   */
  onLeaveUnkept?: (to: string, anchor: HTMLElement) => void;
}

export interface UseSurfaceDraftResult {
  /** When the draft this surface opened with was kept, until it is saved or discarded. */
  restoredFrom: string | null;
  /** The draft this surface opened with started on a save that is no longer the latest. */
  changedSinceStart: boolean;
  /** Fingerprint of the saved surface the kept draft started on; null without one. */
  startedOn: () => string | null;
  /**
   * False when the changes are not kept (refused by the browser, `holdBack`, or the draft
   * replaced by another tab), so leaving loses them.
   */
  kept: boolean;
  /** True while a draft of the surface is kept in this browser. */
  hasDraft: boolean;
  /**
   * Deletes the draft of the surface: after a save, a discard or a delete. A draft another tab
   * wrote since this tab last kept its changes is left alone, unless `evenIfReplaced`.
   */
  deleteDraft: (options?: DeleteDraftOptions) => void;
}

export interface DeleteDraftOptions {
  /** Deletes the draft even when another tab wrote it: the surface was deleted or created. */
  evenIfReplaced?: boolean;
}

/**
 * Keeps the changes of a saved surface as a draft in this browser (`utils/surfaceDrafts.ts`).
 *
 * After the surface first loads (and the page has captured what was saved), a draft kept for
 * it is put back into the editor. From then on every change that makes the editor differ from
 * the saved surface is kept, and the draft is deleted when nothing differs any more. Restoring
 * does not keep the draft again, so its time stays the time of the last change.
 *
 * A new surface (`isNew`) looks its draft up when the page opens. Its first change starts the
 * draft, which then keeps every change until the surface is created or the draft is discarded,
 * even when the changes are undone.
 *
 * When the browser refuses the draft, or while `holdBack` is set, `kept` is false: closing the tab
 * asks first, and a sidebar link goes to `onLeaveUnkept`, as the changes are kept nowhere else.
 *
 * Tabs of one browser share the draft of a surface. When another tab writes or deletes it, this
 * tab's changes are no longer what it holds, so `kept` is false until this tab's next change is
 * kept, and this tab no longer deletes the draft when its own changes are undone, saved or
 * discarded. Deleting or creating the surface still deletes it (`evenIfReplaced`).
 */
export function useSurfaceDraft(options: UseSurfaceDraftOptions): UseSurfaceDraftResult {
  const { owner, surfaceId, saved, loading, busy, signature } = options;
  const isNew = options.isNew === true;
  const holdBack = options.holdBack === true;
  const latest = useRef(options);
  latest.current = options;

  // The surface the page last started loading, and the one whose draft was last looked up.
  const loadingForRef = useRef<string | undefined>(undefined);
  const decidedForRef = useRef<string | undefined>(undefined);
  // The surface whose changes are kept, set once the restored editor state has settled.
  const activeForRef = useRef<string | undefined>(undefined);
  // Editor signature of the stored draft; null when none is stored.
  const keptSignatureRef = useRef<string | null>(null);
  // Fingerprint of the saved surface the stored draft started on.
  const startedOnRef = useRef<string | null>(null);
  const restoredRef = useRef(false);
  const signatureRef = useRef(signature);
  signatureRef.current = signature;

  const [settled, setSettled] = useState(0);
  const [restoredFrom, setRestoredFrom] = useState<{
    surfaceId: string;
    keptAt: string;
    changedSinceStart: boolean;
  } | null>(null);
  const [writeFailed, setWriteFailed] = useState(false);
  const [storedFor, setStoredFor] = useState<string | null>(null);
  const replacedRef = useRef(false);
  const [replaced, setReplacedState] = useState(false);
  const setReplaced = useCallback((value: boolean) => {
    replacedRef.current = value;
    setReplacedState(value);
  }, []);

  const forget = useCallback(() => {
    keptSignatureRef.current = null;
    startedOnRef.current = null;
    setRestoredFrom(null);
    setWriteFailed(false);
    setStoredFor(null);
    setReplaced(false);
  }, [setReplaced]);

  // Once per surface, when a new one opens or after a saved one first loads: put back its draft.
  useEffect(() => {
    if (!isNew) {
      if (loading) {
        loadingForRef.current = surfaceId;
        return;
      }
      if (loadingForRef.current !== surfaceId) return;
      if (!saved || saved.surface_id !== surfaceId) return;
    }
    if (!surfaceId || decidedForRef.current === surfaceId) return;
    decidedForRef.current = surfaceId;
    activeForRef.current = undefined;
    forget();
    const draft = owner === null ? null : readDraft(owner, surfaceId);
    restoredRef.current = draft !== null;
    if (draft) {
      latest.current.restore(draft.snapshot);
      startedOnRef.current = draft.savedFingerprint;
      setRestoredFrom({
        surfaceId,
        keptAt: draft.keptAt,
        changedSinceStart:
          draft.savedFingerprint !== null &&
          saved !== null &&
          draft.savedFingerprint !== savedSurfaceFingerprint(saved),
      });
      setStoredFor(surfaceId);
    }
    setSettled(n => n + 1);
  }, [isNew, loading, surfaceId, saved, owner, forget]);

  // The render after the lookup shows the restored state: that is what the draft holds.
  useEffect(() => {
    if (settled === 0) return;
    activeForRef.current = decidedForRef.current;
    keptSignatureRef.current = restoredRef.current ? signatureRef.current : null;
  }, [settled]);

  // Keep every change. A saved surface's draft is deleted once nothing differs from what was
  // saved; a new surface's draft stays once started.
  useEffect(() => {
    const current = latest.current;
    if (!surfaceId || activeForRef.current !== surfaceId || current.loading || current.busy) {
      return;
    }
    const stored = keptSignatureRef.current !== null;
    if (!current.hasChanges() && !(isNew && stored)) {
      if (stored && owner !== null && !replacedRef.current) removeStoredDraft(owner, surfaceId);
      forget();
      return;
    }
    if (owner === null || holdBack || signature === keptSignatureRef.current) return;
    const snapshot = current.capture();
    if (!snapshot) return;
    if (startedOnRef.current === null && current.saved) {
      startedOnRef.current = savedSurfaceFingerprint(current.saved);
    }
    const written = writeDraft(owner, {
      surfaceId,
      name: current.name,
      snapshot,
      savedFingerprint: startedOnRef.current,
      changeCount: current.changeCount ?? 0,
      keptAt: new Date().toISOString(),
    });
    // A refused write leaves the earlier draft stored, so it is still removed once clean.
    if (written) {
      keptSignatureRef.current = signature;
      setReplaced(false);
    }
    setWriteFailed(!written);
    setStoredFor(written ? surfaceId : null);
    if (written) current.onKept?.();
  }, [isNew, owner, surfaceId, signature, loading, busy, settled, holdBack, forget, setReplaced]);

  // Another tab wrote or deleted this surface's draft. This tab does not write again until its
  // next change: two tabs answering each other's writes would never stop.
  useEffect(() => {
    if (owner === null || !surfaceId) return;
    const handler = (event: StorageEvent) => {
      if (activeForRef.current !== surfaceId || !changesDraft(event, owner, surfaceId)) return;
      setReplaced(true);
    };
    window.addEventListener('storage', handler);
    return () => window.removeEventListener('storage', handler);
  }, [owner, surfaceId, setReplaced]);

  const kept = owner !== null && !writeFailed && !holdBack && !replaced;

  // Changes kept nowhere: closing the tab asks first, as before drafts, and a sidebar link asks
  // the page.
  useEffect(() => {
    if (kept) return;
    const handler = (event: BeforeUnloadEvent) => {
      if (!latest.current.hasChanges()) return;
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    setNavGuard(({ to, anchor }) => {
      const { hasChanges, onLeaveUnkept } = latest.current;
      if (!onLeaveUnkept || !hasChanges()) return true;
      onLeaveUnkept(to, anchor);
      return false;
    });
    return () => {
      window.removeEventListener('beforeunload', handler);
      setNavGuard(null);
    };
  }, [kept]);

  const deleteDraft = useCallback(
    (deleteOptions?: DeleteDraftOptions) => {
      const current = latest.current;
      const theirs = replacedRef.current && deleteOptions?.evenIfReplaced !== true;
      if (current.owner !== null && current.surfaceId && !theirs) {
        removeStoredDraft(current.owner, current.surfaceId);
      }
      forget();
    },
    [forget]
  );

  const startedOn = useCallback(() => startedOnRef.current, []);
  const restoredHere = restoredFrom && restoredFrom.surfaceId === surfaceId ? restoredFrom : null;

  return {
    restoredFrom: restoredHere ? restoredHere.keptAt : null,
    changedSinceStart: restoredHere ? restoredHere.changedSinceStart : false,
    startedOn,
    kept,
    hasDraft: storedFor !== null && storedFor === surfaceId,
    deleteDraft,
  };
}
