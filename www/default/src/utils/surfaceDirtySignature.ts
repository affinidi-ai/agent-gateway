type Json = Record<string, unknown>;

const isRecord = (v: unknown): v is Json =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * Drops where a canvas node sits, how large it is drawn, and the Listen Path picker's
 * `route_prefix` and `route_suffix`: they are read from the route the node holds, the gateway
 * never receives them, and the picker fills them in when its panel first opens.
 */
function withoutNodeLayout(node: unknown): void {
  if (!isRecord(node)) return;
  delete node.position;
  delete node.radius;
  if (isRecord(node.config)) {
    delete node.config.route_prefix;
    delete node.config.route_suffix;
  }
}

/**
 * The surface page's dirty signature without the canvas layout: node positions and sizes, the
 * canvas size and the pan/zoom view. A surface that was never saved from the dashboard gets its
 * layout fitted after it loads, which changes those values without any edit to the surface.
 * The Listen Path picker's route parts are left out too (`withoutNodeLayout`).
 */
export function withoutCanvasLayout(signature: string): string {
  try {
    const outer: unknown = JSON.parse(signature);
    if (!isRecord(outer) || typeof outer.variantsSig !== 'string') return signature;
    const variants: unknown = JSON.parse(outer.variantsSig);
    if (!isRecord(variants) || !isRecord(variants.s)) return signature;
    for (const snapshot of Object.values(variants.s)) {
      const canvas = isRecord(snapshot) ? snapshot.canvas : undefined;
      if (!isRecord(canvas)) continue;
      delete canvas.view;
      delete canvas.surface;
      if (Array.isArray(canvas.nodes)) canvas.nodes.forEach(withoutNodeLayout);
    }
    return JSON.stringify({ ...outer, variantsSig: JSON.stringify(variants) });
  } catch {
    return signature;
  }
}

/**
 * The new surface page's dirty signature (`{ nodes, ... }`) without node positions and sizes and
 * the Listen Path picker's route parts, so moving or resizing a node, or opening its panel, is
 * not a change to keep, as on a saved surface (`withoutCanvasLayout`).
 */
export function withoutNodePositions(signature: string): string {
  try {
    const outer: unknown = JSON.parse(signature);
    if (!isRecord(outer) || !Array.isArray(outer.nodes)) return signature;
    outer.nodes.forEach(withoutNodeLayout);
    return JSON.stringify(outer);
  } catch {
    return signature;
  }
}
