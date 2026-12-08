import type { AgentSurface } from '../../api';
import { savedAccessPointStatus } from './elements/access-point/readiness';

/** What the saved surface is: changes not saved yet are shown apart from it. */
export type SurfaceState = 'Ready' | 'Draft' | 'Disabled';

/**
 * The state of a saved surface, or `Draft` for one never saved. Disabled replaces Ready or
 * Draft; Draft is a surface whose Access Point is not ready for external access.
 */
export function surfaceState(saved: AgentSurface | null): SurfaceState {
  if (!saved) return 'Draft';
  if (saved.status === 'disabled') return 'Disabled';
  return savedAccessPointStatus(saved, null) === 'not_ready' ? 'Draft' : 'Ready';
}
