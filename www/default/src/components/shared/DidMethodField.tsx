import React from 'react';
import {
  DidMethodSupport,
  localDidHostReason,
  needsReachableDidHost,
  webDidsBlocked,
} from '../../utils/didMethods';

interface DidMethodFieldProps {
  id?: string;
  value: string;
  onChange: (method: string) => void;
  /** Where this gateway's DIDs live; `null` when unknown. */
  support: DidMethodSupport | null;
  /** Whether the mediator is on a local host; `undefined` while it isn't known. */
  mediatorIsLocal?: boolean;
  /**
   * Whether another mediator that must also fetch the DID is still unknown (the
   * inviter's, when accepting a link). The reason then shows while Web or WebVH is
   * selected, even for a local `mediatorIsLocal`.
   */
  otherMediatorUnknown?: boolean;
  help: string;
  labelClassName?: string;
  testId?: string;
}

/**
 * The DID method select. On a gateway whose DIDs live on a local host it disables
 * did:web and did:webvh for a mediator known to be hosted, and explains why; while the
 * mediator (or another one it depends on) isn't known it explains why when one of them
 * is selected.
 */
const DidMethodField: React.FC<DidMethodFieldProps> = ({
  id = 'didMethod',
  value,
  onChange,
  support,
  mediatorIsLocal,
  otherMediatorUnknown = false,
  help,
  labelClassName,
  testId,
}) => {
  const blocked = webDidsBlocked(support, mediatorIsLocal);
  const showReason =
    Boolean(support?.did_host_is_local) &&
    (blocked ||
      ((mediatorIsLocal === undefined || otherMediatorUnknown) && needsReachableDidHost(value)));
  const helpId = `${id}-help`;
  const reasonId = `${id}-local-host-reason`;

  return (
    <div className="mb-3">
      <label htmlFor={id} className={labelClassName}>
        DID Method
      </label>
      <select
        className="form-select"
        id={id}
        value={value}
        onChange={e => onChange(e.target.value)}
        aria-describedby={showReason ? `${helpId} ${reasonId}` : helpId}
        data-testid={testId}
      >
        <option value="web" disabled={blocked}>
          Web (did:web)
        </option>
        <option value="webvh" disabled={blocked}>
          WebVH (did:webvh)
        </option>
        <option value="peer">Peer (did:peer)</option>
      </select>
      <small id={helpId} className="form-text text-muted d-block">
        {help}
      </small>
      {showReason && support && (
        <small
          id={reasonId}
          className="form-text text-muted d-block"
          data-testid="did-method-local-host-reason"
        >
          <i className="fas fa-info-circle me-1" aria-hidden="true"></i>
          {localDidHostReason(support.did_host)}
        </small>
      )}
    </div>
  );
};

export default DidMethodField;
