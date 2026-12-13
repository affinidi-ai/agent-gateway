import React from 'react';
import { Form } from 'react-bootstrap';
import { AppButton } from '../../../shared/AppButton';
import AddResourceLink from '../../../shared/AddResourceLink';
import InfoBanner from '../../../shared/InfoBanner';
import type { ConfigPanelProps } from '../types';
import { deepLinks } from '../../../../utils/deepLinks';
import TrustRecorderLastOutcome from '../../../trust-recorder/TrustRecorderLastOutcome';
import { useOptionalSurfaceMeta } from '../../SurfaceMetaContext';
import MissingAuthorityWarning from '../_shared/MissingAuthorityWarning';
import {
  isTransitPointTrustRecorder,
  missingTrustRecorderAuthorities,
  readEntries,
  usesSurfaceIssuer,
} from './definition';
import NoSurfaceIssuerWarning, { useSurfaceIssuerProblem } from './NoSurfaceIssuerWarning';
import TrustRecorderEntriesSummary from './TrustRecorderEntriesSummary';
import TrustRecorderLeg from './TrustRecorderLeg';

interface TrustRecorderContext {
  title: string;
  summary: string;
  where: string;
  when: string;
  example: string;
}

function describeContext(onTransitPoint: boolean): TrustRecorderContext {
  return {
    title:
      'How does Trust Recorder make your managed agents discoverable for recognition and authorization?',
    summary:
      'Write agent-registration records into one or more Trust Registries so the agent becomes discoverable and verifiable by future callers.',
    where: onTransitPoint
      ? 'Managed Agent → Transit Point (request leg), for the DID the managed agent calls out under, so this Transit Point’s Trust Check can recognise it.'
      : 'Managed Agent → Access Point (response leg).',
    when: 'When a managed agent should be announced to a trust registry — e.g. publish the agent as an `ownedAgent` of its provider so partner ecosystems can recognise it on later requests.',
    example: `Built-in triple: authority = authority DID, entity = agent DID (auto-filled from the ${
      onTransitPoint ? 'outbound call' : 'response'
    }), action = \`is\`, resource = \`ownedAgent\`. Set the Authority to the surface's Issuer (option: "Use surface Issuer") to have records match the downstream Trust Check \`authority = verified identity credential issuer\` query.`,
  };
}

const TrustRecorderPanel: React.FC<ConfigPanelProps> = ({ node, config, openFullscreenEditor }) => {
  const entries = readEntries(config);
  const surfaceIssuerProblem = useSurfaceIssuerProblem();
  const authorityDids = useOptionalSurfaceMeta()?.authorityDids;
  const missingAuthorities = missingTrustRecorderAuthorities(config, authorityDids);
  const context = describeContext(isTransitPointTrustRecorder(node));
  const renderEmptyState = () => (
    <div className="py-2 text-center" data-testid="trust-recorder-panel-empty-state">
      <div className="fw-semibold small mb-2" style={{ fontSize: '12px' }}>
        <i
          className="fas fa-pen-to-square me-2 text-muted"
          style={{ opacity: 0.6 }}
          aria-hidden="true"
        />
        No registries yet
      </div>
      <Form.Text className="d-block text-muted mb-2 mx-4 text-center" style={{ fontSize: '11px' }}>
        Configure at least one Trust Registry to have the gateway record the agent&apos;s identity.{' '}
        <AddResourceLink
          to={deepLinks.trustRegistry}
          testid="trust-recorder-panel-add-registry-link"
        >
          Add Trust Registry
        </AddResourceLink>
      </Form.Text>
    </div>
  );

  const renderEntriesList = () => (
    <div data-testid="trust-recorder-panel-list">
      <TrustRecorderEntriesSummary entries={entries} />
      {surfaceIssuerProblem && entries.some(usesSurfaceIssuer) && (
        <NoSurfaceIssuerWarning
          testid="trust-recorder-panel-no-surface-issuer-warning"
          problem={surfaceIssuerProblem}
        >
          Entries that use the surface Issuer as their Authority are skipped, so no records are
          written.
        </NoSurfaceIssuerWarning>
      )}
      <MissingAuthorityWarning
        testid="trust-recorder-panel-authority-missing"
        element="trust-recorder"
        missing={missingAuthorities}
        itemLabel={entries.length > 1 ? 'Entry' : undefined}
      />
    </div>
  );

  return (
    <>
      <div className="config-section">
        <Form.Text
          className="text-muted d-block"
          style={{ fontSize: '11px' }}
          data-testid="trust-recorder-panel-results-ref"
        >
          <TrustRecorderLeg node={node} />
        </Form.Text>
      </div>

      <InfoBanner
        title={context.title}
        icon="fa-pen-to-square"
        testIdPrefix="trust-recorder-panel"
        summary={context.summary}
      >
        <dl>
          <dt>Where</dt>
          <dd>{context.where}</dd>
          <dt>When</dt>
          <dd>{context.when}</dd>
          <dt>Example</dt>
          <dd style={{ fontStyle: 'italic' }}>{context.example}</dd>
        </dl>
      </InfoBanner>

      <TrustRecorderLastOutcome className="config-section" />

      <div className="config-section">
        {entries.length === 0 ? renderEmptyState() : renderEntriesList()}

        <AppButton
          variant="primary"
          size="sm"
          className="w-100 mt-2"
          onClick={() => openFullscreenEditor?.()}
          disabled={!openFullscreenEditor}
          iconStart={<i className="fas fa-pen-to-square me-1" aria-hidden="true" />}
          data-testid="trust-recorder-panel-configure"
        >
          Configure Trust Recorder…
        </AppButton>
      </div>
    </>
  );
};

export default TrustRecorderPanel;
