import React from 'react';
import {
  DidMethodSupport,
  didHostReason,
  needsReachableDidHost,
  webDidsBlocked,
} from '../../utils/didMethods';

interface DidMethodFieldProps {
  id?: string;
  value: string;
  onChange: (method: string) => void;
  /** Where this gateway's DIDs live; `null` when unknown. */
  support: DidMethodSupport | null;
  /**
   * The support is still loading. With no `value` yet, the select shows a placeholder
   * instead of committing a default.
   */
  loading?: boolean;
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
 * The DID method select. On a gateway whose DIDs live on a loopback host it disables
 * did:web and did:webvh for a mediator known to be hosted, and always explains why. On a
 * local host (loopback or private) it explains the risk while did:web or did:webvh is
 * selected and the mediator, or another one it depends on, isn't known to be local; a
 * private host gets the softer wording, since a mediator on the same network might reach it.
 */
const DidMethodField: React.FC<DidMethodFieldProps> = ({
  id = 'didMethod',
  value,
  onChange,
  support,
  loading = false,
  mediatorIsLocal,
  otherMediatorUnknown = false,
  help,
  labelClassName,
  testId,
}) => {
  const blocked = webDidsBlocked(support, mediatorIsLocal);
  // Whenever an option is disabled the reason shows, so a switch to Peer is never silent.
  const showReason =
    blocked ||
    (Boolean(support?.did_host_is_local) &&
      (mediatorIsLocal !== true || otherMediatorUnknown) &&
      needsReachableDidHost(value));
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
        aria-busy={loading || undefined}
        data-testid={testId}
      >
        {!value && (
          <option value="" disabled>
            {loading ? 'Checking which DID methods work here...' : 'Select a DID method'}
          </option>
        )}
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
          {didHostReason(support)}
        </small>
      )}
    </div>
  );
};

export default DidMethodField;
