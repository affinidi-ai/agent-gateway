import React, { useState } from 'react';
import { useOptionalPermissions } from '../../../../context/PermissionsContext';
import { NewSecretDialog } from '../../../shared/NewSecretDialog';
import { useOptionalSurfaceMeta } from '../../SurfaceMetaContext';

interface AddSecretActionProps {
  /** Test id of the button; the dialog is `<testId>-dialog`. */
  testId: string;
  /** The secret type the new secret starts with. */
  secretType?: string;
  /** Receives the new secret's `secret_id`, so the picker can select it. */
  onCreated: (secretId: string) => void;
}

/** The secret type a target authentication header's secret starts with. */
export function secretTypeForAuthType(authType: unknown): string {
  if (authType === 'bearer') return 'Token';
  if (authType === 'api_key') return 'ApiKey';
  return 'General';
}

/**
 * **Add secret** for a Surface Builder secret picker: opens `NewSecretDialog` in place, creates
 * the secret in the surface's tenant and hands its id back. Without `secrets.edit` it says who
 * can add one instead.
 */
const AddSecretAction: React.FC<AddSecretActionProps> = ({ testId, secretType, onCreated }) => {
  const canCreate = useOptionalPermissions()?.hasPermission('secrets.edit') ?? false;
  const tenantId = useOptionalSurfaceMeta()?.tenantId;
  const [open, setOpen] = useState(false);

  if (!canCreate) {
    return <span data-testid={`${testId}-denied`}>Ask an administrator to add one.</span>;
  }

  return (
    <>
      <button
        type="button"
        className="btn btn-link p-0 align-baseline border-0"
        style={{ fontSize: 'inherit' }}
        onClick={() => setOpen(true)}
        data-testid={testId}
      >
        Add secret
      </button>
      {open && (
        <NewSecretDialog
          testId={`${testId}-dialog`}
          secretType={secretType}
          tenantId={tenantId}
          onCreated={secret => onCreated(secret.secret_id)}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
};

export default AddSecretAction;
