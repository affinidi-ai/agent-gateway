import React, { useEffect, useState } from 'react';
import { apiClient } from '../../api';
import { AppButton } from '../shared/AppButton';
import { useOptionalPermissions } from '../../context/PermissionsContext';
import DidMethodField from '../shared/DidMethodField';
import { DidMethodSupport, effectiveDidMethod } from '../../utils/didMethods';

interface Mediator {
  id: string;
  name: string;
  registered?: boolean;
  status: 'active' | 'disabled';
  /** Whether the mediator's endpoint is on a local host; absent on older gateways. */
  endpoint_is_local?: boolean;
}

export interface DetailsStepWording {
  title: string;
  intro: string;
  nameLabel: string;
  namePlaceholder: string;
  nameRequired: string;
  mediatorDefaultOption: string;
  mediatorLoadError: string;
  mediatorHelp: string;
  didMethodHelp: string;
}

const DEFAULT_WORDING: DetailsStepWording = {
  title: 'Enter Gateway Details',
  intro:
    "Provide a name and description for the gateway you're connecting to. This will help you identify it in your connections list.",
  nameLabel: 'Gateway Name',
  namePlaceholder: 'e.g., Partner Gateway, Production Server, etc.',
  nameRequired: 'Gateway name is required',
  mediatorDefaultOption: "Use the inviter's mediator (default)",
  mediatorLoadError:
    "Your mediators could not be loaded, so only the inviter's mediator is offered.",
  mediatorHelp:
    "By default the permanent connection is homed on the inviter's mediator. Selecting one of your own active, registered mediators homes it there instead. Requests between gateways on different mediators arrive only when both mediators relay, which needs mediator v0.33.2 or later. Modern MCP requests are not relayed yet, so they reach only gateways on the same mediator.",
  didMethodHelp: 'The DID method used to generate the identity for this connection.',
};

interface EnterDetailsStepProps {
  onNext: (
    name: string,
    description: string,
    didMethod: string,
    acceptorMediatorId: string
  ) => void;
  onCancel: () => void;
  initialName?: string;
  initialDescription?: string;
  /** The DID method picked earlier; empty when none was, so the default applies. */
  initialDidMethod?: string;
  initialAcceptorMediatorId?: string;
  /** Where this gateway's DIDs live; `null` when unknown. */
  didMethodSupport?: DidMethodSupport | null;
  /** `didMethodSupport` is still loading: no default yet, and Next waits for it. */
  didMethodLoading?: boolean;
  wording?: Partial<DetailsStepWording>;
}

const EnterDetailsStep: React.FC<EnterDetailsStepProps> = ({
  onNext,
  onCancel,
  initialName = '',
  initialDescription = '',
  initialDidMethod = '',
  initialAcceptorMediatorId = '',
  didMethodSupport = null,
  didMethodLoading = false,
  wording: wordingOverrides,
}) => {
  const wording = { ...DEFAULT_WORDING, ...wordingOverrides };
  const [name, setName] = useState(initialName);
  const [description, setDescription] = useState(initialDescription);
  const [pickedDidMethod, setPickedDidMethod] = useState(initialDidMethod);
  const [acceptorMediatorId, setAcceptorMediatorId] = useState(initialAcceptorMediatorId);
  const [mediators, setMediators] = useState<Mediator[]>([]);
  const [mediatorsLoadFailed, setMediatorsLoadFailed] = useState(false);
  const [error, setError] = useState('');
  const canViewMediators = useOptionalPermissions()?.hasPermission('mediators.view') ?? false;

  useEffect(() => {
    if (!canViewMediators) return;
    apiClient
      .get('/mediators')
      .then(response => {
        setMediators(Array.isArray(response.data) ? response.data : []);
        setMediatorsLoadFailed(false);
      })
      .catch(() => {
        setMediators([]);
        setMediatorsLoadFailed(true);
      });
  }, [canViewMediators]);

  const registeredMediators = mediators.filter(m => m.registered && m.status === 'active');
  // The inviter's mediator (the default) isn't known until the link is accepted.
  const acceptorMediator = canViewMediators
    ? registeredMediators.find(m => m.id === acceptorMediatorId)
    : undefined;
  const mediatorIsLocal = acceptorMediator
    ? acceptorMediator.endpoint_is_local === true
    : undefined;
  const didMethod = effectiveDidMethod(
    pickedDidMethod,
    didMethodSupport,
    mediatorIsLocal,
    didMethodLoading
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();

    // Next waits for the DID method support, so a default is never sent before the
    // recommendation arrives; Enter must not get past that either.
    if (didMethodLoading) return;

    if (!name.trim()) {
      setError(wording.nameRequired);
      return;
    }

    // Send only a choice the picker shows: after Back the saved id can name a mediator the
    // list no longer offers (still loading, failed to load, or since disabled).
    const shownMediatorId =
      canViewMediators && registeredMediators.some(m => m.id === acceptorMediatorId)
        ? acceptorMediatorId
        : '';
    onNext(name.trim(), description.trim(), didMethod, shownMediatorId);
  };

  return (
    <div className="card shadow" data-testid="wizard-step-details">
      <div className="card-header py-3">
        <h6 className="m-0 font-weight-bold text-primary">
          <i className="fas fa-info-circle me-2"></i> {wording.title}
        </h6>
      </div>
      <div className="card-body">
        <p className="text-muted">{wording.intro}</p>

        {error && (
          <div
            className="alert alert-danger alert-dismissible fade show"
            role="alert"
            data-testid="wizard-oob-details-error"
          >
            {error}
            <button
              type="button"
              className="btn-close"
              onClick={() => setError('')}
              aria-label="Close"
            />
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="mb-3">
            <label htmlFor="gatewayName">
              {wording.nameLabel} <span className="text-danger">*</span>
            </label>
            <input
              type="text"
              className="form-control"
              id="gatewayName"
              placeholder={wording.namePlaceholder}
              value={name}
              onChange={e => setName(e.target.value)}
              required
              data-testid="wizard-oob-name-input"
            />
            <small className="form-text text-muted">
              Choose a descriptive name to easily identify this Agent Gateway Connection Point
            </small>
          </div>

          <div className="mb-3">
            <label htmlFor="gatewayDescription">Description (Optional)</label>
            <input
              className="form-control"
              id="gatewayDescription"
              placeholder="e.g., Connection to partner organization's Agent Gateway"
              value={description}
              onChange={e => setDescription(e.target.value)}
              data-testid="wizard-oob-description-input"
            />
            <small className="form-text text-muted">
              Add any additional details about this Agent Gateway Connection Point
            </small>
          </div>

          <DidMethodField
            value={didMethod}
            onChange={setPickedDidMethod}
            support={didMethodSupport}
            loading={didMethodLoading}
            mediatorIsLocal={mediatorIsLocal}
            // The inviter's mediator also has to fetch the DID, and it isn't known yet.
            otherMediatorUnknown
            help={wording.didMethodHelp}
            testId="wizard-oob-did-method-select"
          />

          {canViewMediators && (
            <div className="mb-3">
              <label htmlFor="acceptorMediatorId">Mediator for this connection (Optional)</label>
              <select
                className="form-select"
                id="acceptorMediatorId"
                data-testid="wizard-oob-acceptor-mediator"
                value={acceptorMediatorId}
                onChange={e => setAcceptorMediatorId(e.target.value)}
              >
                <option value="">{wording.mediatorDefaultOption}</option>
                {registeredMediators.map(m => (
                  <option key={m.id} value={m.id}>
                    {m.name}
                  </option>
                ))}
              </select>
              {mediatorsLoadFailed ? (
                <small
                  className="form-text text-danger d-block"
                  data-testid="wizard-oob-acceptor-mediator-load-error"
                >
                  {wording.mediatorLoadError}
                </small>
              ) : (
                registeredMediators.length === 0 && (
                  <small
                    className="form-text text-muted d-block"
                    data-testid="wizard-oob-acceptor-mediator-empty"
                  >
                    You have no active, registered mediator to select.
                  </small>
                )
              )}
              <small className="form-text text-muted d-block">{wording.mediatorHelp}</small>
            </div>
          )}

          <div className="d-flex justify-content-between">
            <AppButton
              type="button"
              variant="secondary"
              size="md"
              data-testid="wizard-cancel"
              onClick={onCancel}
              iconStart={<i className="fas fa-times"></i>}
              data-testid="wizard-cancel"
            >
              Cancel
            </AppButton>
            <AppButton
              data-testid="wizard-next"
              type="submit"
              variant="primary"
              size="md"
              disabled={didMethodLoading}
              iconEnd={<i className="fas fa-arrow-right"></i>}
              data-testid="wizard-next"
            >
              Next
            </AppButton>
          </div>
        </form>
      </div>
    </div>
  );
};

export default EnterDetailsStep;
