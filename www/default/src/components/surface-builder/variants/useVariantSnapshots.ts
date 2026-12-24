import { useCallback, useMemo, useRef, useState } from 'react';
import {
  ACCESS_POINT_CANVAS_IDENTIFIER_FIELDS,
  ACCESS_POINT_IDENTIFIER_FIELDS,
  computeOverridesFromPayload,
  resolveVariant,
  type VariantEntryWire,
  type SurfaceOverrides,
} from './resolve';
import type { BaseSurfaceView } from '../elements/types';
import { storedA2aProxyVersions } from '../elements/access-point/a2aSettings';
import { isTransitPointType } from '../elements/edges/archetypes';

/**
 * Synthetic id used for the always-present "base" pseudo-variant. The
 * base represents the surface as it stands with no variant overlay
 * applied — when it is the active variant the canvas reflects the
 * unmodified surface; when it is the default (i.e. the surface has
 * `default_variant_id = null`) the runtime resolves alias-less URLs
 * to the bare surface.
 *
 * Never appears in the wire `variants[]` catalog — it's a UI-only
 * affordance. The snapshot map always carries an entry under this id
 * so switching to/from base is symmetric with named variants.
 */
export const BASE_VARIANT_ID = '__base__';

export interface VariantMeta {
  id: string;
  alias: string;
  name: string;
  description?: string;
  enabled?: boolean;
}

/**
 * Shallow value-equality on the variant catalog. Used to short-circuit
 * `setCatalog` when the upstream node-config mirror effect re-fires
 * with the same data — without this, every render of the page would
 * re-trigger `setVariants` and pump-loop the effect.
 */
function variantsEqual(a: VariantMeta[], b: VariantMeta[]): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    const y = b[i];
    if (
      x.id !== y.id ||
      x.alias !== y.alias ||
      x.name !== y.name ||
      x.description !== y.description ||
      (x.enabled !== false) !== (y.enabled !== false)
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Overlay `identifiers` onto the `access-point` node's `config` within a
 * canvas blob, returning a new blob (same reference when nothing merges).
 *
 * The canvas blob is persisted verbatim, so an `access-point` node can
 * hold stale route fields after `resolveVariant` has already refreshed
 * the top-level `access_point` from base. Merging only the identifier
 * fields realigns the route editor with the surface URL while leaving
 * variant-owned Access Point settings and node layout metadata intact.
 */
export function patchAccessPointCanvasNode(
  canvas: any,
  identifiers: Record<string, unknown>,
  cleared: readonly string[] = []
): any {
  if (!canvas || typeof canvas !== 'object' || !Array.isArray(canvas.nodes)) return canvas;
  let changed = false;
  const nodes = canvas.nodes.map((n: any) => {
    if (n?.id !== 'access-point' || !n.config || typeof n.config !== 'object') return n;
    changed = true;
    return { ...n, config: withoutFields({ ...n.config, ...identifiers }, cleared) };
  });
  return changed ? { ...canvas, nodes } : canvas;
}

/**
 * Identifier fields whose absence is a setting, mirrored like a value: an
 * Access Point stored without `public` (legacy) whose Public access switch is
 * off. Without this a `public: true` mirrored earlier would survive in the
 * other snapshots and be saved while the switch shows off.
 */
const CLEARABLE_IDENTIFIER_FIELDS = ['public'] as const;

function withoutFields<T extends Record<string, unknown>>(record: T, fields: readonly string[]): T {
  if (fields.length === 0) return record;
  const out: Record<string, unknown> = { ...record };
  for (const f of fields) delete out[f];
  return out as T;
}

function clearedFields(source: unknown): string[] {
  if (!source || typeof source !== 'object') return [];
  return CLEARABLE_IDENTIFIER_FIELDS.filter(
    f => (source as Record<string, unknown>)[f] === undefined
  );
}

/**
 * Mirror the access point URL identifier fields (`listen_address`,
 * `route`, `protocol`, `name`) from `source` into every snapshot.
 *
 * These fields are surface-level: editing them on any one variant is
 * really editing the surface, so no variant may diverge from base on
 * them. Whenever the active variant's canvas is snapshotted we copy its
 * identifiers into every other snapshot (base included). Without this an
 * identifier edited on one variant would (a) fail to appear on the
 * others in the live canvas and (b) be silently dropped on save:
 * `computeOverridesFromPayload` strips identifiers from per-variant
 * overrides, so the only surviving copy is the base snapshot, which
 * would still hold the pre-edit value.
 *
 * The same identifiers (plus the UI-only route-composition fields
 * `route_prefix` / `route_suffix`) are also mirrored into the
 * access-point node of each snapshot's canvas blob. The blob is captured
 * verbatim on save and its access-point config is merged back onto the
 * rebuilt node, so a stale blob would otherwise leave the route editor
 * showing a prefix/suffix that disagrees with the base-synced route and
 * let a later edit recompose `route` from the stale suffix.
 */
/**
 * The `a2a` block to sync onto a snapshot. A block without versions (an A2A
 * proxy base Target's, which carries only the validation level) keeps the
 * snapshot's own versions, so the stored fixed versions survive a switch.
 */
function a2aKeepingVersions(existing: any, incoming: unknown): { a2a?: unknown } {
  if (!incoming || typeof incoming !== 'object') return {};
  if (Array.isArray((incoming as any).accepted_versions)) return {};
  if (!Array.isArray(existing?.accepted_versions)) return {};
  return { a2a: { ...incoming, accepted_versions: existing.accepted_versions } };
}

export function syncAccessPointIdentifiers(
  snapshots: Record<string, any>,
  source: any
): Record<string, any> {
  const srcAp = source?.access_point;
  const identifiers: Record<string, unknown> = {};
  if (srcAp && typeof srcAp === 'object') {
    for (const f of ACCESS_POINT_IDENTIFIER_FIELDS) {
      if (srcAp[f] !== undefined) identifiers[f] = srcAp[f];
    }
  }
  // Canvas-blob copy of the access-point node config. Superset of the
  // wire identifiers — includes the UI-only route-composition fields
  // (`route_prefix` / `route_suffix`) that never reach the wire slice.
  const srcCanvasNodes = source?.canvas?.nodes;
  const srcCanvasAp = Array.isArray(srcCanvasNodes)
    ? srcCanvasNodes.find((n: any) => n?.id === 'access-point')
    : undefined;
  const canvasIdentifiers: Record<string, unknown> = {};
  if (srcCanvasAp?.config && typeof srcCanvasAp.config === 'object') {
    for (const f of ACCESS_POINT_CANVAS_IDENTIFIER_FIELDS) {
      if (srcCanvasAp.config[f] !== undefined) canvasIdentifiers[f] = srcCanvasAp.config[f];
    }
  }
  const cleared = clearedFields(srcAp);
  const canvasCleared = clearedFields(srcCanvasAp?.config);
  const hasSlice = Object.keys(identifiers).length > 0 || cleared.length > 0;
  const hasCanvas = Object.keys(canvasIdentifiers).length > 0 || canvasCleared.length > 0;
  if (!hasSlice && !hasCanvas) return snapshots;
  const out: Record<string, any> = {};
  for (const [id, snap] of Object.entries(snapshots)) {
    if (!snap || typeof snap !== 'object') {
      out[id] = snap;
      continue;
    }
    let next = snap;
    if (hasSlice && snap.access_point && typeof snap.access_point === 'object') {
      next = {
        ...next,
        access_point: withoutFields(
          {
            ...snap.access_point,
            ...identifiers,
            ...a2aKeepingVersions(snap.access_point.a2a, identifiers.a2a),
          },
          cleared
        ),
      };
    }
    if (hasCanvas) {
      const patchedCanvas = patchAccessPointCanvasNode(
        next.canvas,
        canvasIdentifiers,
        canvasCleared
      );
      if (patchedCanvas !== next.canvas) {
        next = { ...next, canvas: patchedCanvas };
      }
    }
    out[id] = next;
  }
  return out;
}

const BASE_ONLY_NODE_TYPE = 'gateway-tokens';

/** `variant`'s canvas holding the base canvas's Gateway Tokens node, or none when base has none. */
function withBaseAuthorizationNode(variant: unknown, base: unknown): unknown[] | undefined {
  const nodes = canvasNodesOf(variant) as any[] | undefined;
  const baseNodes = (canvasNodesOf(base) ?? []) as any[];
  if (!nodes) return undefined;
  const own = nodes.find(n => n?.type === BASE_ONLY_NODE_TYPE);
  const fromBase = baseNodes.find(n => n?.type === BASE_ONLY_NODE_TYPE);
  if (!own && !fromBase) return nodes;
  if (!fromBase) {
    return nodes
      .filter(n => n !== own)
      .map(n => (n?.parentId === own.id ? { ...n, parentId: own.parentId } : n));
  }
  if (own) return nodes.map(n => (n === own ? fromBase : n));
  const children = new Set(baseNodes.filter(n => n?.parentId === fromBase.id).map(n => n.id));
  return [
    ...nodes.map(n =>
      children.has(n?.id) && n.parentId === fromBase.parentId ? { ...n, parentId: fromBase.id } : n
    ),
    fromBase,
  ];
}

/**
 * The resource authorization protects the whole surface and only the base view
 * edits it, so every variant snapshot takes base's setting and canvas node.
 */
export function syncResourceAuthorization(snapshots: Record<string, any>): Record<string, any> {
  const base = snapshots[BASE_VARIANT_ID];
  if (!base) return snapshots;
  const authorization = base.mcp_http?.authorization;
  const out: Record<string, any> = {};
  for (const [id, snap] of Object.entries(snapshots)) {
    out[id] = snap;
    if (id === BASE_VARIANT_ID || !snap) continue;
    let next = snap;
    if (JSON.stringify(snap.mcp_http?.authorization) !== JSON.stringify(authorization)) {
      const { authorization: _own, ...http } = snap.mcp_http ?? {};
      next = { ...next, mcp_http: authorization ? { ...http, authorization } : http };
    }
    const nodes = withBaseAuthorizationNode(snap, base);
    if (nodes && JSON.stringify(nodes) !== JSON.stringify(canvasNodesOf(snap))) {
      next = { ...next, canvas: { ...next.canvas, nodes } };
    }
    out[id] = next;
  }
  return out;
}

const LISTEN_PATH_CANVAS_FIELDS = ['listen_path', 'route_prefix', 'route_suffix'] as const;

/** `value` as a plain object whose fields may be read, or `undefined`. */
function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** A snapshot payload's `transit.points`, each entry still to be narrowed, or none. */
function transitPointsOf(payload: unknown): unknown[] {
  const points = asRecord(asRecord(payload)?.transit)?.points;
  return Array.isArray(points) ? points : [];
}

/** A snapshot payload's `canvas.nodes`, each entry still to be narrowed, or `undefined`. */
function canvasNodesOf(payload: unknown): unknown[] | undefined {
  const nodes = asRecord(asRecord(payload)?.canvas)?.nodes;
  return Array.isArray(nodes) ? nodes : undefined;
}

/**
 * Whether canvas node `node` is the one for Transit Point `point`: by the point's
 * id, which a node keeps while its alias may be derived, else by alias.
 */
function isCanvasNodeOf(node: unknown, point: unknown): boolean {
  const n = asRecord(node);
  if (typeof n?.type !== 'string' || !isTransitPointType(n.type)) return false;
  const config = asRecord(n.config);
  if (!config) return false;
  const p = asRecord(point);
  if (typeof p?.id === 'string' && p.id && config.id === p.id) return true;
  return typeof config.alias === 'string' && config.alias === p?.alias;
}

function transitPointCanvasConfig(
  payload: unknown,
  point: unknown
): Record<string, unknown> | undefined {
  const node = canvasNodesOf(payload)?.find(n => isCanvasNodeOf(n, point));
  return asRecord(asRecord(node)?.config);
}

function withFieldsFrom(
  record: Record<string, unknown>,
  source: Record<string, unknown> | undefined,
  fields: readonly string[]
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...record };
  for (const f of fields) {
    if (source?.[f] === undefined) delete out[f];
    else out[f] = source[f];
  }
  return out;
}

/**
 * Carry a base Transit Point's `listen_path` edit into every variant snapshot
 * that still holds the base's previous path for that alias.
 *
 * The gateway registers a variant's routes from the base point's path, so a
 * variant path that differs from its base point's is never served
 * (`listen_path_variant_unserved` on a save that introduces it). A variant
 * snapshot frozen from the base before the edit keeps the base's old path, and
 * its stored config would disagree with where it answers, so the copy follows
 * the base path. A variant whose
 * path already differed from the base's keeps it. The Listen Path picker's
 * `route_prefix` / `route_suffix` in the variant's canvas blob follow the
 * base's too, so the panel shows the path that is saved.
 */
export function propagateBaseListenPaths<S extends Record<string, unknown>>(
  snapshots: S,
  previousBase: unknown,
  nextBase: unknown
): S {
  const previous = transitPointsOf(previousBase).map(asRecord);
  const changes = transitPointsOf(nextBase).flatMap(entry => {
    const point = asRecord(entry);
    const alias = point?.alias;
    if (!point || typeof alias !== 'string') return [];
    const before = previous.find(p => p?.alias === alias);
    if (!before || before.listen_path === point.listen_path) return [];
    return [
      {
        alias,
        from: before.listen_path,
        to: point.listen_path,
        canvas: transitPointCanvasConfig(nextBase, point),
      },
    ];
  });
  if (changes.length === 0) return snapshots;
  const out: Record<string, unknown> = {};
  for (const [id, snap] of Object.entries(snapshots)) {
    const record = asRecord(snap);
    if (id === BASE_VARIANT_ID || !record) {
      out[id] = snap;
      continue;
    }
    let next: Record<string, unknown> = record;
    for (const change of changes) {
      const points = transitPointsOf(next);
      const index = points.findIndex(entry => {
        const p = asRecord(entry);
        return p?.alias === change.alias && p.listen_path === change.from;
      });
      if (index < 0) continue;
      const moved = asRecord(points[index]) ?? {};
      const nextPoints = [...points];
      nextPoints[index] = withFieldsFrom(moved, { listen_path: change.to }, ['listen_path']);
      next = { ...next, transit: { ...asRecord(next.transit), points: nextPoints } };
      const nodes = canvasNodesOf(next);
      if (nodes) {
        const canvasSource = change.canvas ?? { listen_path: change.to };
        next = {
          ...next,
          canvas: {
            ...asRecord(next.canvas),
            nodes: nodes.map(n => {
              const node = asRecord(n);
              return node && isCanvasNodeOf(node, moved)
                ? {
                    ...node,
                    config: withFieldsFrom(
                      asRecord(node.config) ?? {},
                      canvasSource,
                      LISTEN_PATH_CANVAS_FIELDS
                    ),
                  }
                : n;
            }),
          },
        };
      }
    }
    out[id] = next;
  }
  // Every entry is the caller's own snapshot, or that snapshot with its Listen Path fields
  // rewritten, so the map keeps the caller's type.
  return out as S;
}

/**
 * Build the `target-variant` canvas-node config from the catalog. The
 * node is an identity-only mirror of `AgentSurface.variants[]` /
 * `default_variant_id`, so it carries the same shape the loader writes
 * in `nodesFromSurface` (see registry hydrate).
 */
function buildTargetVariantConfig(
  variants: VariantMeta[],
  defaultVariantId: string | null
): Record<string, unknown> {
  return {
    variants: variants.map(v => ({
      id: v.id,
      alias: v.alias,
      name: v.name,
      enabled: v.enabled !== false,
      ...(v.description ? { description: v.description } : {}),
    })),
    ...(defaultVariantId ? { default_variant_id: defaultVariantId } : {}),
  };
}

/**
 * Rewrite a snapshot's `target-variant` canvas node so its mirror
 * reflects the current catalog. Returns the snapshot unchanged (same
 * reference) when it has no such node, so unrelated snapshots keep
 * their identity. Keeps every snapshot's embedded catalog mirror in
 * sync with the real `variants[]` — otherwise non-active snapshots
 * (notably base) persist a stale copy (e.g. a pre-rename alias).
 */
function syncSnapshotCatalog(snapshot: any, tvConfig: Record<string, unknown>): any {
  const canvas = snapshot?.canvas;
  if (!canvas || typeof canvas !== 'object' || !Array.isArray(canvas.nodes)) {
    return snapshot;
  }
  let changed = false;
  const nodes = canvas.nodes.map((n: any) => {
    if (n?.id === 'target-variant') {
      changed = true;
      return { ...n, config: tvConfig };
    }
    return n;
  });
  if (!changed) return snapshot;
  return { ...snapshot, canvas: { ...canvas, nodes } };
}

export interface UseVariantSnapshotsResult {
  /** Ordered list of variants currently known to the page. */
  variants: VariantMeta[];
  /** Currently active variant id (the one rendered on the canvas). */
  activeVariantId: string | null;
  /** Default variant id — the one addressed by the unmarked URL. */
  defaultVariantId: string | null;
  /** True iff there is at least one variant registered. */
  hasVariants: boolean;
  /**
   * Hydrate the snapshots map from a freshly-loaded surface payload.
   * Resolves each variant's overrides against the payload's base shape
   * and stores the result keyed by variant id.
   *
   * `opts.preserveActiveId` keeps the supplied id active when it still
   * resolves to a known variant (or to base) in the new payload. This
   * is what the page passes after a successful save so the canvas
   * stays on the user's current variant instead of snapping back to
   * the default. When omitted (or unresolvable), the active id falls
   * back to the surface's named default, then to base.
   */
  hydrateFromPayload: (
    payload: any,
    opts?: { preserveActiveId?: string | null }
  ) => { activePayload: any; activeId: string | null };
  /**
   * Snapshot the current active variant's payload (computed from the
   * canvas) and switch the active variant. Returns the payload that the
   * caller should use to rehydrate the canvas.
   */
  switchVariant: (newId: string, currentPayload: any) => any;
  /**
   * Replace the in-memory snapshot for a variant. Called by the page
   * whenever the active variant's canvas state changes (typically right
   * before save, or when the user manually re-snapshots).
   */
  setSnapshot: (variantId: string, payload: any) => void;
  /**
   * Promote the supplied list to be the canonical variant catalog
   * (e.g. user added/removed/renamed variants in the editor panel).
   * The default variant id is also updated.
   */
  setCatalog: (next: { variants: VariantMeta[]; defaultVariantId: string | null }) => void;
  /**
   * Build the wire-shape `variants[]` slice for save:
   *   - Default variant: identity-only entry with empty overrides.
   *   - Other variants: identity + `overrides` derived from their
   *     snapshot via `computeOverridesFromPayload`.
   *
   * `currentPayload` is treated as the active variant's latest state
   * (so the caller doesn't have to call `setSnapshot` first). The
   * returned `basePayload` is the default variant's snapshot — the
   * caller should use this as the base AgentSurface fields and merge
   * the returned `variants[]` + `defaultVariantId` on top.
   */
  buildVariantsWireSlice: (activePayload: any) => {
    variants: VariantEntryWire[];
    defaultVariantId: string | null;
    basePayload: any;
  };
  /**
   * Stable serialisable signature of all snapshots + catalog — used for
   * dirty tracking. Excludes `activeVariantId` because switching the
   * active variant must not, by itself, mark the form as dirty. Pass
   * `activeLivePayload` to splice the live (unsnapshotted) active
   * variant state into the map under its id, so in-progress edits on
   * the active variant register as dirty.
   */
  signature: (activeLivePayload?: any) => string;
  /**
   * Read the in-memory snapshot for a variant id. Used by the page to
   * re-render the canvas when `activeVariantId` is reassigned by
   * `setCatalog` (e.g. the user deleted the active variant in the
   * editor panel) — the page can't intercept that reassignment, so it
   * needs a way to fetch the new active variant's payload after the
   * fact and feed it back into `nodesFromSurface`.
   */
  getSnapshot: (variantId: string) => any | undefined;
  /**
   * The base surface while a named variant is active, read from the base
   * snapshot; `undefined` while the base is active, when the canvas is the base.
   */
  getBaseSurface: () => BaseSurfaceView | undefined;
}

/** The base Target endpoint and Access Point canvas config of a base snapshot. */
export function baseSurfaceFromSnapshot(snapshot: any): BaseSurfaceView {
  const nodes = snapshot?.canvas?.nodes;
  const accessPoint = Array.isArray(nodes)
    ? nodes.find((n: any) => n?.id === 'access-point')
    : undefined;
  const blobConfig =
    accessPoint?.config && typeof accessPoint.config === 'object' ? accessPoint.config : undefined;
  const locked = storedA2aProxyVersions(snapshot);
  const accessPointConfig = locked
    ? { ...(blobConfig ?? {}), a2a_locked_versions: locked }
    : blobConfig;
  return {
    targetEndpoint: snapshot?.target?.endpoint,
    ...(accessPointConfig ? { accessPointConfig } : {}),
  };
}

/**
 * Per-variant canvas snapshot manager. Each variant has a complete
 * resolved-payload snapshot in memory; switching variants swaps the
 * canvas state by handing the page a fresh payload to feed into
 * `nodesFromSurface` / `setState`.
 *
 * The page keeps `activeVariantId` and the snapshots map in sync with
 * the variants editor (target-variant panel) — when the user adds or
 * removes a variant there, `setCatalog` is called to register/drop
 * snapshots.
 */
/**
 * A stored variant without its own `outbound_credentials` keeps the base
 * surface's bindings. While it still shows none and the base has none, the
 * save leaves the list out so the variant keeps inheriting instead of
 * pinning an empty list the operator never chose.
 */
function withoutUnchangedInheritedOutbound(
  overrides: SurfaceOverrides,
  inherits: boolean,
  basePayload: any
): SurfaceOverrides {
  const own = overrides.outbound_credentials ?? [];
  const base = Array.isArray(basePayload?.outbound_credentials)
    ? basePayload.outbound_credentials
    : [];
  if (!inherits || own.length > 0 || base.length > 0) return overrides;
  const { outbound_credentials: _omitted, ...rest } = overrides;
  return rest;
}

export function useVariantSnapshots(): UseVariantSnapshotsResult {
  const [variants, setVariants] = useState<VariantMeta[]>([]);
  const [defaultVariantId, setDefaultVariantId] = useState<string | null>(null);
  const [activeVariantId, setActiveVariantId] = useState<string | null>(null);
  const snapshotsRef = useRef<Record<string, any>>({});
  const inheritsOutboundRef = useRef<Set<string>>(new Set());

  const hydrateFromPayload = useCallback(
    (
      payload: any,
      opts?: { preserveActiveId?: string | null }
    ): { activePayload: any; activeId: string | null } => {
      const list: VariantEntryWire[] = Array.isArray(payload?.variants) ? payload.variants : [];
      // Snapshot map: each variant's resolved payload, plus an
      // always-present base snapshot derived from the bare surface
      // (variants/default stripped). The base snapshot is what the
      // canvas shows when the user picks the "base" entry from the
      // widget; its contents are also what the wire `basePayload`
      // sends back on save.
      const snapshots: Record<string, any> = {};
      snapshots[BASE_VARIANT_ID] = resolveVariant(payload, {});
      const meta: VariantMeta[] = list.map(v => ({
        id: v.id,
        alias: v.alias,
        name: v.name,
        description: typeof v.description === 'string' ? v.description : undefined,
        enabled: v.enabled !== false,
      }));
      for (const v of list) {
        snapshots[v.id] = resolveVariant(payload, (v.overrides ?? {}) as SurfaceOverrides);
      }
      inheritsOutboundRef.current = new Set(
        list.filter(v => v.overrides?.outbound_credentials === undefined).map(v => v.id)
      );
      // Default variant id: the named one if the wire pins it, else
      // null (which means "base is the default").
      const namedDefault =
        typeof payload?.default_variant_id === 'string' &&
        list.some(v => v.id === payload.default_variant_id)
          ? payload.default_variant_id
          : null;
      // Active id: prefer the caller-supplied `preserveActiveId` when
      // it still resolves to a known variant in the new payload
      // (this is how a post-save re-hydrate keeps the user on their
      // current variant). Fall back to the named default, then to
      // base.
      const preserve = opts?.preserveActiveId;
      const preserved =
        preserve === BASE_VARIANT_ID || (preserve && list.some(v => v.id === preserve))
          ? preserve
          : null;
      const activeId = preserved ?? namedDefault ?? BASE_VARIANT_ID;
      // Access point URL identifiers are surface-level, but a variant's
      // stored `overrides.canvas` blob can carry a stale copy of them
      // (e.g. an old `route_prefix` / `route_suffix`) written before the
      // base route changed. `resolveVariant` refreshes the top-level
      // `access_point` slice from base, but not the per-variant canvas
      // blob — so the route editor, which prefers the blob's
      // prefix/suffix, would render the stale Custom Path / Channel
      // Prefix on load. Re-sync every snapshot from the base snapshot's
      // identifiers so the loaded canvas matches base from the start.
      const synced = syncResourceAuthorization(
        syncAccessPointIdentifiers(snapshots, snapshots[BASE_VARIANT_ID])
      );
      snapshotsRef.current = synced;
      setVariants(meta);
      setDefaultVariantId(namedDefault);
      setActiveVariantId(activeId);
      const activePayload = synced[activeId];
      return { activePayload, activeId };
    },
    []
  );

  const switchVariant = useCallback(
    (newId: string, currentPayload: any): any => {
      if (!activeVariantId || newId === activeVariantId) {
        return snapshotsRef.current[newId] ?? currentPayload;
      }
      // Snapshot what's on the canvas right now under the OLD active id.
      // Strip surface-level catalog fields (`variants[]` /
      // `default_variant_id`) before storing — those belong to the
      // surface, not to a variant snapshot. Keeping them would let a
      // stale catalog leak back into the canvas the next time we
      // rebuild from this snapshot (e.g. resurrecting a variant the
      // user just deleted).
      const snapshotted = resolveVariant(currentPayload, {});
      const previous = snapshotsRef.current;
      const stored = {
        ...(activeVariantId === BASE_VARIANT_ID
          ? propagateBaseListenPaths(previous, previous[BASE_VARIANT_ID], snapshotted)
          : previous),
        [activeVariantId]: snapshotted,
      };
      // The access point URL is surface-level: propagate the just-edited
      // canvas's identifier fields into every snapshot so the variant we
      // switch to (and base) reflect the change instead of showing a
      // stale URL.
      snapshotsRef.current = syncResourceAuthorization(
        syncAccessPointIdentifiers(stored, currentPayload)
      );
      setActiveVariantId(newId);
      // A variant the user just added has no snapshot yet. Show the
      // BASE snapshot for it, never `currentPayload` — that would be
      // the variant we are switching AWAY from, so the new variant
      // would adopt the previous variant's config (identified by its
      // alias) instead of inheriting base. Base is the canonical
      // inheritance source for every new variant (see
      // `buildVariantsWireSlice`).
      return snapshotsRef.current[newId] ?? snapshotsRef.current[BASE_VARIANT_ID] ?? currentPayload;
    },
    [activeVariantId]
  );

  const setSnapshot = useCallback((variantId: string, payload: any) => {
    const snapshotted = resolveVariant(payload, {});
    const previous = snapshotsRef.current;
    snapshotsRef.current = {
      ...(variantId === BASE_VARIANT_ID
        ? propagateBaseListenPaths(previous, previous[BASE_VARIANT_ID], snapshotted)
        : previous),
      [variantId]: snapshotted,
    };
  }, []);

  const getSnapshot = useCallback((variantId: string): any | undefined => {
    return snapshotsRef.current[variantId];
  }, []);

  const getBaseSurface = useCallback((): BaseSurfaceView | undefined => {
    if (!activeVariantId || activeVariantId === BASE_VARIANT_ID) return undefined;
    const base = snapshotsRef.current[BASE_VARIANT_ID];
    return base ? baseSurfaceFromSnapshot(base) : undefined;
  }, [activeVariantId]);

  const setCatalog = useCallback(
    (next: { variants: VariantMeta[]; defaultVariantId: string | null }) => {
      // Drop snapshots for variants no longer in the catalog. The
      // base snapshot is always preserved — it is not a member of
      // `next.variants` (base is implicit, never named) but it must
      // survive every catalog edit.
      const ids = new Set(next.variants.map(v => v.id));
      ids.add(BASE_VARIANT_ID);
      // Rebuild the identity-only catalog mirror once, then write it
      // into every surviving snapshot's `target-variant` canvas node.
      // This keeps the base (and any inactive variant) snapshot's
      // embedded mirror current with the real catalog after a
      // rename/reorder/default change — only the active variant's live
      // canvas is kept in sync elsewhere, so without this the other
      // snapshots persist a stale alias.
      const tvConfig = buildTargetVariantConfig(next.variants, next.defaultVariantId);
      const filtered: Record<string, any> = {};
      for (const [k, v] of Object.entries(snapshotsRef.current)) {
        if (ids.has(k)) filtered[k] = syncSnapshotCatalog(v, tvConfig);
      }
      snapshotsRef.current = filtered;
      // Bail when nothing actually changed — otherwise React still
      // schedules a no-op re-render which re-runs any effect that
      // depends on `variants` / `activeVariantId` and causes a
      // pump-loop with the page's catalog-mirror useEffect.
      setVariants(prev => (variantsEqual(prev, next.variants) ? prev : next.variants));
      setDefaultVariantId(prev => (prev === next.defaultVariantId ? prev : next.defaultVariantId));
      setActiveVariantId(prev => {
        // Keep the current selection if it's still valid (named
        // variants live in `ids`; base is always valid). Fall back
        // to the new default, or to base when no named default is
        // marked — base is the implicit default in that case.
        if (prev && ids.has(prev)) return prev;
        return next.defaultVariantId ?? BASE_VARIANT_ID;
      });
    },
    []
  );

  const buildVariantsWireSlice = useCallback(
    (
      activePayload: any
    ): {
      variants: VariantEntryWire[];
      defaultVariantId: string | null;
      basePayload: any;
    } => {
      // Always re-snapshot the active variant from the live canvas
      // payload so the wire output reflects the latest edits.
      const previous = snapshotsRef.current;
      const spliced: Record<string, any> =
        activeVariantId !== null
          ? {
              ...(activeVariantId === BASE_VARIANT_ID
                ? propagateBaseListenPaths(previous, previous[BASE_VARIANT_ID], activePayload)
                : previous),
              [activeVariantId]: activePayload,
            }
          : previous;
      // Access point URL identifiers are surface-level. The active canvas
      // may carry a freshly-edited URL that must land on the wire base
      // payload even when the active variant is a named one — per-variant
      // overrides strip identifiers, so base is the only place the URL
      // survives. Mirror the active payload's identifiers across every
      // snapshot (base included) before projecting.
      const snapshots = syncResourceAuthorization(
        syncAccessPointIdentifiers(spliced, activePayload)
      );
      // Base payload for the wire surface = the always-present base
      // snapshot. The named default variant (if any) is resolved on
      // top of this base by the backend at request time. Falls back
      // to the active payload only as a defence-in-depth when the
      // base snapshot is somehow missing.
      const basePayload = snapshots[BASE_VARIANT_ID] ?? activePayload;
      // Every named variant — including the default — projects its
      // snapshot as a full overrides delta on top of the bare base
      // payload. The default gets no special "identity-only" treatment;
      // it is built exactly like every other variant.
      //
      // A variant the user added but never switched the canvas to has
      // no snapshot of its own. Freeze it from the BASE snapshot rather
      // than emitting empty `overrides` — an empty override makes the
      // backend resolver inherit base at request time, so the variant
      // would silently track every later base edit with no record of
      // its own config. Pre-populating from base captures the surface's
      // current config as the variant's frozen, complete snapshot, so
      // it runs the config the operator saw at create time and base
      // edits no longer leak into it.
      const wire: VariantEntryWire[] = variants.map(v => {
        const snapshot = snapshots[v.id] ?? basePayload;
        return {
          id: v.id,
          alias: v.alias,
          name: v.name,
          ...(v.description ? { description: v.description } : {}),
          enabled: v.enabled !== false,
          overrides: withoutUnchangedInheritedOutbound(
            computeOverridesFromPayload(snapshot),
            inheritsOutboundRef.current.has(v.id),
            basePayload
          ),
        };
      });
      // Backend allows `default_variant_id = null` even when variants[]
      // is non-empty — semantics: alias-less URLs resolve to the bare
      // base surface (no overrides applied). Only validate that, when
      // set, the id matches an existing variant; drop a stale id
      // rather than picking an arbitrary fallback (which would silently
      // apply that variant's overrides to base traffic).
      const effectiveDefault =
        defaultVariantId && wire.some(v => v.id === defaultVariantId) ? defaultVariantId : null;
      return { variants: wire, defaultVariantId: effectiveDefault, basePayload };
    },
    [variants, activeVariantId, defaultVariantId]
  );

  const signature = useCallback(
    (activeLivePayload?: any): string => {
      // Splice the live active payload into the snapshot map so
      // unsaved edits on the active variant flip dirty state. Without
      // this, edits between switches would go undetected because
      // `snapshotsRef.current[active]` only refreshes on switch/save.
      const snapshots =
        activeVariantId && activeLivePayload !== undefined
          ? { ...snapshotsRef.current, [activeVariantId]: activeLivePayload }
          : snapshotsRef.current;
      // The `target-variant` canvas node is a UI-only mirror of
      // `target.config.variants`. Per-variant `overrides.canvas`
      // blobs capture its state at snapshot time and go stale when
      // the user later renames/reorders variants — but the live
      // canvas keeps it in sync via the catalog mirror, so the stale
      // copy in the snapshot would flip dirty on every save+reload.
      // Strip it from every snapshot's canvas so the signature only
      // tracks data that is actually a source of truth.
      //
      // Also strip top-level `variants`, `default_variant_id`, and
      // `surface_id`: `switchVariant` stores snapshots via
      // `resolveVariant(payload, {})` which deletes the first two,
      // and the live splice's `buildPayload` omits `surface_id` (the
      // page adds it only at save time). The catalog identity is
      // already tracked separately via the signature's top-level
      // `v` (variants) and `d` (defaultVariantId) fields, so dropping
      // them from each snapshot entry removes a purely cosmetic
      // asymmetry between freshly-loaded and switch-rewritten slots.
      const normalize = (snap: any): any => {
        if (!snap || typeof snap !== 'object') return snap;
        const out: any = { ...snap };
        delete out.variants;
        delete out.default_variant_id;
        delete out.surface_id;
        const canvas = out.canvas;
        if (canvas && Array.isArray(canvas.nodes)) {
          const nodes = canvas.nodes.filter((n: any) => n?.id !== 'target-variant');
          if (nodes.length !== canvas.nodes.length) {
            out.canvas = { ...canvas, nodes };
          }
        }
        return out;
      };
      // Sort keys so insertion order (which differs between hydrate
      // and live-splice) doesn't produce false-positive dirty flips.
      const sortedSnapshots: Record<string, any> = {};
      for (const k of Object.keys(snapshots).sort()) {
        sortedSnapshots[k] = normalize(snapshots[k]);
      }
      // NOTE: `activeVariantId` is intentionally NOT in the signature
      // — switching variants alone must not mark the form dirty.
      return JSON.stringify({
        d: defaultVariantId,
        v: variants,
        s: sortedSnapshots,
      });
    },
    [variants, activeVariantId, defaultVariantId]
  );

  return useMemo(
    () => ({
      variants,
      activeVariantId,
      defaultVariantId,
      hasVariants: variants.length > 0,
      hydrateFromPayload,
      switchVariant,
      setSnapshot,
      setCatalog,
      buildVariantsWireSlice,
      signature,
      getSnapshot,
      getBaseSurface,
    }),
    [
      variants,
      activeVariantId,
      defaultVariantId,
      hydrateFromPayload,
      switchVariant,
      setSnapshot,
      setCatalog,
      buildVariantsWireSlice,
      signature,
      getSnapshot,
      getBaseSurface,
    ]
  );
}
