import React from 'react';
import SurfaceStateBadge from './SurfaceStateBadge';
import {
  DISCARD_CHANGES,
  KEPT_IN_THIS_BROWSER,
  LOST_IF_YOU_LEAVE,
  type SurfaceState,
  unsavedChangesText,
} from './surfaceState';

/** The icon on the left of every Save button of the surface editor, a spinner while saving. */
export const SaveIcon: React.FC<{ saving: boolean }> = ({ saving }) => (
  <i className={`fas ${saving ? 'fa-spinner fa-spin' : 'fa-save'} me-1`} aria-hidden="true" />
);

export interface SurfaceEditorHeaderProps {
  name: string;
  state: SurfaceState;
  /** Changes not saved yet; shown while above zero. */
  changeCount: number;
  /** A draft of the surface is kept in this browser. */
  kept: boolean;
  /** The changes are kept nowhere, so leaving loses them. */
  lost?: boolean;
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
  lost = false,
  onDiscard,
  save,
  busy,
}) => (
  <div className="surface-editor-header" data-testid="surface-editor-header">
    <div className="surface-editor-header__title">
      <span className="surface-editor-header__name" title={name}>
        {name}
      </span>
      <SurfaceStateBadge state={state} data-testid="surface-editor-state" />
    </div>
    <div className="surface-editor-header__changes">
      {changeCount > 0 && (
        <span data-testid="surface-editor-change-count">{unsavedChangesText(changeCount)}</span>
      )}
      {changeCount > 0 && (kept || lost) && <span aria-hidden="true">·</span>}
      {kept && <span data-testid="surface-editor-kept">{KEPT_IN_THIS_BROWSER}</span>}
      {lost && (
        <span className="surface-editor-header__lost" data-testid="surface-editor-lost">
          {LOST_IF_YOU_LEAVE}
        </span>
      )}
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
          {DISCARD_CHANGES}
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
          <SaveIcon saving={save.saving} />
          Save and apply
        </button>
      )}
    </div>
  </div>
);

export default SurfaceEditorHeader;
