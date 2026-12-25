import { createContext, useContext } from 'react';

/**
 * Owner for surface editor drafts when the gateway runs without sign-in. Every person who uses
 * this browser then shares the drafts. A user id is always a UUID, so it never equals this value.
 */
export const DRAFTS_WITHOUT_SIGN_IN = 'no-sign-in';

/**
 * Whose surface editor drafts the dashboard keeps and shows (`utils/surfaceDrafts.ts`): the
 * `user_id` of the signed-in user, or `DRAFTS_WITHOUT_SIGN_IN`. Null when the signed-in user is
 * not known; then no draft is kept or shown.
 *
 * Drafts are keyed by user id, not username: single sign-on can rename a user at sign-in, and
 * the name of a deleted user can be taken by someone else.
 */
const DraftOwnerContext = createContext<string | null>(null);
DraftOwnerContext.displayName = 'DraftOwnerContext';

export const DraftOwnerProvider = DraftOwnerContext.Provider;

export function useDraftOwner(): string | null {
  return useContext(DraftOwnerContext);
}
