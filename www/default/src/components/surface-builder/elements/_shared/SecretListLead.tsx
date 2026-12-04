import React from 'react';
import type { SecretListStatus } from '../../../shared/useSecretList';

interface SecretListLeadProps {
  status: SecretListStatus;
  /** How many secrets the picker offers. */
  count: number;
  onRetry: () => void;
  /** Whether a read is running, which disables Try again. */
  refreshing: boolean;
  /** Prefix of the `-load-error`, `-retry` and `-denied` test ids. */
  testId: string;
}

/**
 * The words in front of **Add secret** under a secret picker: that the list is loading, that no
 * secret exists yet, or that the list could not be read (with Try again) or was refused. A
 * failed or refused list is never reported as empty.
 */
const SecretListLead: React.FC<SecretListLeadProps> = ({
  status,
  count,
  onRetry,
  refreshing,
  testId,
}) => {
  if (status === 'loading') return <>Loading secrets… </>;
  if (status === 'ready') {
    return <>{count === 0 ? 'No secrets configured yet. ' : 'Don’t see the one you need? '}</>;
  }
  if (status === 'failed') {
    return (
      <span data-testid={`${testId}-load-error`}>
        Couldn’t load secrets.{' '}
        <button
          type="button"
          className="btn btn-link p-0 align-baseline border-0"
          style={{ fontSize: 'inherit' }}
          onClick={onRetry}
          disabled={refreshing}
          data-testid={`${testId}-retry`}
        >
          Try again
        </button>{' '}
      </span>
    );
  }
  if (status === 'denied') {
    return <span data-testid={`${testId}-denied`}>You don’t have access to secrets. </span>;
  }
  return null;
};

export default SecretListLead;
