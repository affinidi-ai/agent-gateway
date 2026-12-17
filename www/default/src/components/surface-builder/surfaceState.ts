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

/** "3 unsaved changes", or "1 unsaved change". */
export function unsavedChangesText(count: number): string {
  return `${count} unsaved ${count === 1 ? 'change' : 'changes'}`;
}

export const KEPT_IN_THIS_BROWSER = 'Kept in this browser only';
/** Shown instead while the changes are kept nowhere, so leaving loses them. */
export const LOST_IF_YOU_LEAVE = 'Lost if you leave';

/** The buttons that discard a draft; the Discard question's confirm button repeats the one pressed. */
export const DISCARD_CHANGES = 'Discard changes';
export const DISCARD_MY_CHANGES = 'Discard my changes';
