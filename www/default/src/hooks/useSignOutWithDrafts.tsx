import React, { useCallback, useState } from 'react';
import ConfirmPopover from '../components/shared/ConfirmPopover';
import { useDraftOwner } from '../context/DraftOwnerContext';
import { deleteAllDrafts, listDrafts } from '../utils/surfaceDrafts';

/**
 * An explicit sign-out that first warns when the signed-in user keeps surface editor drafts in
 * this browser. The warning, anchored to `anchor`, says how many drafts are deleted; confirming
 * deletes them, then calls `signOut`. Without drafts it signs out at once. A session that ends
 * any other way keeps the drafts.
 */
export function useSignOutWithDrafts(signOut: () => void, confirmLabel: string) {
  const owner = useDraftOwner();
  const [pending, setPending] = useState<{ anchor: HTMLElement; count: number } | null>(null);

  const requestSignOut = useCallback(
    (anchor: HTMLElement) => {
      const count = owner === null ? 0 : listDrafts(owner).length;
      if (count === 0) {
        signOut();
        return;
      }
      setPending({ anchor, count });
    },
    [owner, signOut]
  );

  const cancel = useCallback(() => setPending(null), []);

  const confirm = pending ? (
    <ConfirmPopover
      anchor={pending.anchor}
      testId="sign-out-drafts-confirm"
      icon="fa-triangle-exclamation"
      title={`${pending.count} unsaved ${pending.count === 1 ? 'draft' : 'drafts'} will be deleted`}
      confirmLabel={confirmLabel}
      confirmVariant="danger"
      onConfirm={() => {
        setPending(null);
        if (owner !== null) deleteAllDrafts(owner);
        signOut();
      }}
      onCancel={cancel}
    />
  ) : null;

  return { requestSignOut, confirm };
}
