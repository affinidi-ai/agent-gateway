import React from 'react';
import { Badge } from '../shared/Badge';
import type { SurfaceState } from './surfaceState';

const STATE_TONE: Record<SurfaceState, 'success' | 'secondary' | 'warning'> = {
  Ready: 'success',
  Draft: 'secondary',
  Disabled: 'warning',
};

export interface SurfaceEditorHeaderProps {
  name: string;
  state: SurfaceState;
  /** Changes not saved yet; shown while above zero. */
  changeCount: number;
  /** A draft of the surface is kept in this browser. */
  kept: boolean;
  /** Shows Discard changes, which passes its button to anchor the confirmation. */
  onDiscard?: (anchor: HTMLElement) => void;
  /** Shows Save and apply. */
  save?: {
    testId: string;
    onClick: () => void;
    disabled: boolean;
    saving: boolean;
    title?: string;
  };
  /** True while a save or a delete runs. */
  busy: boolean;
}

/** The bar above the canvas: the surface name, its state, its unsaved changes and Save. */
const SurfaceEditorHeader: React.FC<SurfaceEditorHeaderProps> = ({
  name,
  state,
  changeCount,
  kept,
  onDiscard,
  save,
  busy,
}) => (
  <div className="surface-editor-header" data-testid="surface-editor-header">
    <div className="surface-editor-header__title">
      <span className="surface-editor-header__name" title={name}>
        {name}
      </span>
      <Badge value={state} tone={STATE_TONE[state]} size="sm" data-testid="surface-editor-state" />
    </div>
    <div className="surface-editor-header__changes">
      {changeCount > 0 && (
        <span data-testid="surface-editor-change-count">
          {changeCount} unsaved {changeCount === 1 ? 'change' : 'changes'}
        </span>
      )}
      {changeCount > 0 && kept && <span aria-hidden="true">·</span>}
      {kept && <span data-testid="surface-editor-kept">Kept in this browser only</span>}
    </div>
    <div className="surface-editor-header__actions">
      {onDiscard && (
        <button
          type="button"
          className="btn btn-outline-secondary btn-sm"
          data-testid="surface-editor-discard-button"
          disabled={busy}
          onClick={e => onDiscard(e.currentTarget)}
        >
          Discard changes
        </button>
      )}
      {save && (
        <button
          type="button"
          className="btn btn-primary btn-sm"
          data-testid={save.testId}
          disabled={save.disabled}
          title={save.title}
          onClick={save.onClick}
        >
          <i
            className={`fas ${save.saving ? 'fa-spinner fa-spin' : 'fa-save'} me-1`}
            aria-hidden="true"
          />
          Save and apply
        </button>
      )}
    </div>
  </div>
);

export default SurfaceEditorHeader;
