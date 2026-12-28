import { registry } from '../registry';
import type { SurfaceNodeType } from '../../nodeTypes';

/**
 * Whether the arrow between an external node and its parent is drawn the same whatever its
 * Arrow Direction. A Transit Point's arrow is double-headed. An Endpoint on the Managed Agent
 * keeps the request and response arrows, which other elements are dropped on.
 */
export function hasFixedArrow(type: SurfaceNodeType, parentType?: SurfaceNodeType): boolean {
  return (
    registry.isTransitPointType(parentType) || (type === 'npc-endpoint' && parentType === 'target')
  );
}
