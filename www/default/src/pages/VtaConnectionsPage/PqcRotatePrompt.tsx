import React from 'react';
import { AppButton } from '../../components/shared/AppButton';

interface PqcRotatePromptProps {
  onRotate: () => void;
  disabled?: boolean;
  label?: string;
  'data-testid': string;
}

/** A warning line asking to move a classical key to a post-quantum one, which opens a confirmation. */
export const PqcRotatePrompt: React.FC<PqcRotatePromptProps> = ({
  onRotate,
  disabled = false,
  label = 'Rotate key to be PQC safe',
  'data-testid': testId,
}) => (
  <div className="small mt-1">
    <AppButton
      variant="link"
      size="sm"
      className="p-0 small text-warning text-decoration-none"
      disabled={disabled}
      onClick={event => {
        event.stopPropagation();
        onRotate();
      }}
      data-testid={testId}
    >
      <i className="fas fa-triangle-exclamation me-1" aria-hidden="true" />
      {label}
    </AppButton>
  </div>
);
