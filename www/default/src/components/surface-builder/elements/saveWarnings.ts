import {
  closeKeptToast,
  showKeepOpenWarningToast,
  showSuccessCountdownToast,
} from '../../../utils/toaster';
import { validateSurfacePayload } from './validateSurface';

/**
 * The gateway's Access Point `Warning` headers (`access_point_warnings`): public,
 * open and not ready. A save shows none of them.
 */
const ACCESS_POINT_WARNINGS: ReadonlySet<string> = new Set([
  'This Access Point is public. Anyone who can reach it can call your agent without credentials.',
  'This Access Point is neither closed nor public, and it admits callers without credentials. Add source authentication, or set access_point.public to false to close it or to true to keep it open.',
  'This Access Point is not ready for external access. Add source authentication (a caller_authentication method), or set access_point.public to true to allow callers without credentials.',
]);

/** A variant's not-ready warning is prefixed `variant '<alias>': `. */
const VARIANT_PREFIX = /^variant '[^']*': /;

/** The save's `Warning` headers a save shows: all but the Access Point's. */
export function shownSaveWarnings(headerWarnings: readonly string[]): string[] {
  return headerWarnings.filter(w => !ACCESS_POINT_WARNINGS.has(w.replace(VARIANT_PREFIX, '')));
}

export interface SurfaceSaveToastOptions {
  /** Messages of the save response's `Warning` headers. */
  headerWarnings?: readonly string[];
  /**
   * What the save changed against the surface as it was stored, which `payload`, the
   * saved surface, can no longer show, such as a Listen Path it cleared
   * (`clearedListenPathWarnings`).
   */
  changeWarnings?: readonly string[];
}

/**
 * Shows a save in one toast, since a later toast replaces an earlier one:
 * `saved` alone, or with the save's warnings, the gateway's first (its
 * `Warning` headers but the Access Point's), then what the save changed, then the
 * dashboard's non-blocking issues, each once and in full. Both are laid out as the undo
 * toast, with its countdown bar; one with warnings closes after 10 seconds unless Keep open
 * is pressed. A kept toast from an earlier save closes, since this save's toast now says
 * what holds.
 */
export function showSurfaceSaveToast(
  saved: string,
  payload: unknown,
  { headerWarnings = [], changeWarnings = [] }: SurfaceSaveToastOptions = {}
): void {
  closeKeptToast();
  const fromDashboard = validateSurfacePayload(payload)
    .filter(i => i.severity === 'warning')
    .map(i => i.message);
  const all = Array.from(
    new Set([...shownSaveWarnings(headerWarnings), ...changeWarnings, ...fromDashboard])
  );
  if (all.length === 0) {
    showSuccessCountdownToast(saved);
    return;
  }
  showKeepOpenWarningToast(`${saved}, with warnings:\n${all.join('\n')}`);
}
