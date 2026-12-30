/**
 * Cross-component navigation guard for in-app (SPA) link clicks.
 *
 * React Router 6 in BrowserRouter mode does not expose `useBlocker`,
 * and we only need to gate a handful of explicit nav surfaces
 * (sidebar, header, brand button). Pages that own unsaved state
 * register a predicate via `setNavGuard`; nav surfaces ask
 * `runNavGuard()` from their click handlers and `preventDefault` /
 * skip `navigate(...)` when it returns false.
 */

/** Where a guarded link goes, and the control that was clicked, for a question anchored to it. */
export interface NavRequest {
  to: string;
  anchor: HTMLElement;
}

export type NavGuard = (request: NavRequest) => boolean;

let activeGuard: NavGuard | null = null;

export function setNavGuard(guard: NavGuard | null): void {
  activeGuard = guard;
}

/** Returns true when navigation may proceed, false to cancel. */
export function runNavGuard(request: NavRequest): boolean {
  if (!activeGuard) return true;
  try {
    return activeGuard(request);
  } catch {
    return true;
  }
}
