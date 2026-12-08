import type { AgentSurface } from '../../api';
import { registry } from './elements';
import { EDGE_ARCHETYPES } from './elements/edges/archetypes';
import { nodesFromSurface } from './nodesFromSurface';

type Json = Record<string, unknown>;

const isRecord = (v: unknown): v is Json =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * Settings of the surface page's dirty signature that no canvas element holds. Protocol,
 * Publish to DID document, Terminate trace id and did:webvh are written into the Access Point,
 * so they count as a change of that element.
 */
const SETTINGS_OFF_CANVAS = [
  'name',
  'description',
  'tagsCsv',
  'status',
  'issuerId',
  'signing',
  'jsonOverride',
] as const;

const TRANSIT_POINT_PATH = 'transit.points[{owner}].';

interface ChildSlices {
  accessPoint: Set<string>;
  target: Set<string>;
  transitPoint: Set<string>;
}

let childSlices: ChildSlices | null = null;

/**
 * The keys of the Access Point, the Target and each Transit Point that other elements own
 * (Caller Context, Rate Limit, Policy, Trust Check and so on). They are left out when an anchor
 * element is compared, so a change counts once, on the element that holds it.
 */
function slicesOwnedByChildren(): ChildSlices {
  if (childSlices) return childSlices;
  const paths: string[] = [];
  for (const def of registry.all()) {
    if (def.payloadPath) paths.push(def.payloadPath);
    if (def.responsePayloadPath) paths.push(def.responsePayloadPath);
  }
  for (const archetype of EDGE_ARCHETYPES) {
    for (const slot of archetype.slots) {
      if (slot.payloadPathTemplate) paths.push(slot.payloadPathTemplate);
    }
  }
  const slices: ChildSlices = {
    accessPoint: new Set(),
    target: new Set(),
    // A Transit Point's Rate Limit element holds its per-caller limit too.
    transitPoint: new Set(['per_caller_rate_limit']),
  };
  const firstKey = (rest: string) => rest.split('.')[0];
  for (const path of paths) {
    if (path.startsWith('access_point.')) {
      slices.accessPoint.add(firstKey(path.slice('access_point.'.length)));
    } else if (path.startsWith('target.')) {
      slices.target.add(firstKey(path.slice('target.'.length)));
    } else if (path.startsWith(TRANSIT_POINT_PATH)) {
      slices.transitPoint.add(firstKey(path.slice(TRANSIT_POINT_PATH.length)));
    }
  }
  childSlices = slices;
  return slices;
}

function stableStringify(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  if (isRecord(value)) {
    const entries = Object.keys(value)
      .filter(key => value[key] !== undefined)
      .sort()
      .map(key => `${JSON.stringify(key)}:${stableStringify(value[key])}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/**
 * Each element of a payload snapshot by id, as what an edit of it changes. `parentId` is left
 * out: it is the element's place in the chain, so adding an element would also change the
 * next one. `slotId` says where the element is.
 */
function elementsOf(snapshot: unknown): Map<string, string> {
  const elements = new Map<string, string>();
  if (!isRecord(snapshot)) return elements;
  const slices = slicesOwnedByChildren();
  for (const node of nodesFromSurface(snapshot as unknown as AgentSurface)) {
    if (node.type === 'target-variant') continue;
    const owned =
      node.id === 'access-point'
        ? slices.accessPoint
        : node.id === 'target'
          ? slices.target
          : registry.isTransitPointType(node.type)
            ? slices.transitPoint
            : null;
    const config: Json = isRecord(node.config) ? { ...node.config } : {};
    if (owned) for (const key of owned) delete config[key];
    elements.set(
      node.id,
      stableStringify({
        type: node.type,
        label: node.label,
        slotId: node.slotId,
        direction: node.direction,
        description: node.description,
        config,
      })
    );
  }
  return elements;
}

function parse(signature: string): Json | null {
  try {
    const outer: unknown = JSON.parse(signature);
    if (!isRecord(outer) || typeof outer.variantsSig !== 'string') return null;
    const variants: unknown = JSON.parse(outer.variantsSig);
    if (!isRecord(variants) || !isRecord(variants.s)) return null;
    return { ...outer, variantsSig: variants };
  } catch {
    return null;
  }
}

export interface SurfaceChanges {
  /** Elements added, removed or edited, each once, plus each setting outside the canvas. */
  count: number;
  /** Ids of the elements added or edited, by variant id. */
  changedElementIds: Record<string, string[]>;
}

/**
 * What differs between two of the surface page's dirty signatures: the one captured when the
 * surface was loaded or saved, and the current one. Where things sit on the canvas is not a
 * change. An element changed in several variants counts once; adding, removing or renaming
 * variants counts as one change.
 */
export function surfaceChanges(baseline: string, current: string): SurfaceChanges {
  const before = parse(baseline);
  const after = parse(current);
  if (!before || !after) return { count: 0, changedElementIds: {} };

  let settings = 0;
  for (const key of SETTINGS_OFF_CANVAS) {
    if (stableStringify(before[key]) !== stableStringify(after[key])) settings += 1;
  }

  const beforeVariants = before.variantsSig as Json;
  const afterVariants = after.variantsSig as Json;
  const beforeSnapshots = beforeVariants.s as Json;
  const afterSnapshots = afterVariants.s as Json;
  const variantIds = (snapshots: Json) => Object.keys(snapshots).sort().join('\n');
  if (
    stableStringify(beforeVariants.v) !== stableStringify(afterVariants.v) ||
    stableStringify(beforeVariants.d) !== stableStringify(afterVariants.d) ||
    variantIds(beforeSnapshots) !== variantIds(afterSnapshots)
  ) {
    settings += 1;
  }

  const counted = new Set<string>();
  const changedElementIds: Record<string, string[]> = {};
  for (const variantId of Object.keys(afterSnapshots)) {
    if (!(variantId in beforeSnapshots)) continue;
    const was = beforeSnapshots[variantId];
    const is = afterSnapshots[variantId];
    if (stableStringify(was) === stableStringify(is)) continue;
    const wasElements = elementsOf(was);
    const isElements = elementsOf(is);
    const changed: string[] = [];
    for (const [id, element] of isElements) {
      if (wasElements.get(id) !== element) {
        changed.push(id);
        counted.add(id);
      }
    }
    for (const id of wasElements.keys()) {
      if (!isElements.has(id)) counted.add(id);
    }
    if (changed.length > 0) changedElementIds[variantId] = changed;
  }

  return { count: counted.size + settings, changedElementIds };
}
