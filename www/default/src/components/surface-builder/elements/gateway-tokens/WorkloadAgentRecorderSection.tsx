import React, { useEffect, useState } from 'react';
import { Form } from 'react-bootstrap';
import { AppButton } from '../../../shared/AppButton';
import FieldHelp from '../../../shared/FieldHelp';
import type { CanvasNode } from '../types';
import { fetchRoutingConfig, getCachedRoutingConfig } from '../access-point/defaults';
import TrustRecorderEntriesSummary from '../trust-recorder/TrustRecorderEntriesSummary';
import {
  inboundIdentityNode,
  readWorkloadAgentRecorder,
  RECORD_NEW_AGENTS,
} from './workloadAgentRecorder';

const TEST_ID = 'gateway-tokens-recorder';

interface WorkloadAgentRecorderSectionProps {
  config: unknown;
  allNodes?: CanvasNode[];
  /** True in a variant view or for a read-only user: the switch and the editor are disabled. */
  locked: boolean;
  /** True in a variant view, whose Identity is the variant's own, not the base surface's. */
  inVariant: boolean;
  updateFields: (fields: Record<string, unknown>) => void;
  openFullscreenEditor?: () => void;
}

const Warning: React.FC<{ slug: string; children: React.ReactNode }> = ({ slug, children }) => (
  <div
    className="alert alert-warning py-2 px-3 mb-2 small"
    role="status"
    data-testid={`${TEST_ID}-${slug}-warning`}
  >
    {children}
  </div>
);

/** What stops the Access Point's Identity giving each WAG agent a DID of its own, if anything. */
function identityWarning(identity: CanvasNode | undefined): React.ReactNode {
  if (!identity) {
    return (
      <Warning slug="identity">
        Each agent is recorded under the DID the Access Point&apos;s Identity gives it, and this
        surface has none. Drop an Identity on the Access Point → Managed Agent arrow, set it to{' '}
        <strong>From JWT Claims</strong> and press <strong>Use sub</strong>, so each WAG agent gets
        a DID of its own.
      </Warning>
    );
  }
  if (identity.config?.type !== 'from_jwt_claim') {
    return (
      <Warning slug="identity">
        Each agent is recorded under the DID the Access Point&apos;s Identity gives it. Set that
        Identity to <strong>From JWT Claims</strong> and press <strong>Use sub</strong>, so each WAG
        agent gets a DID of its own.
      </Warning>
    );
  }
  const claim = String(identity.config?.claim ?? '').trim() || 'oid';
  if (claim === 'sub') return null;
  return (
    <Warning slug="claim">
      The Access Point&apos;s Identity reads the claim <code>{claim}</code>. The MCP issuer&apos;s
      tokens name each WAG agent in <code>sub</code>: press <strong>Use sub</strong> in the Identity
      panel, so each agent gets a DID of its own.
    </Warning>
  );
}

/**
 * Gateway Tokens' Record new agents: a switch, the trust registries each new
 * WAG agent's DID is recorded in (edited in the element's fullscreen editor),
 * and what the gateway needs before it records anything.
 */
const WorkloadAgentRecorderSection: React.FC<WorkloadAgentRecorderSectionProps> = ({
  config,
  allNodes,
  locked,
  inVariant,
  updateFields,
  openFullscreenEditor,
}) => {
  const { on, entries } = readWorkloadAgentRecorder(config);
  const [stableCallerDids, setStableCallerDids] = useState<boolean | undefined>(
    () => getCachedRoutingConfig()?.stable_caller_dids
  );

  useEffect(() => {
    let alive = true;
    void fetchRoutingConfig().then(routing => {
      if (alive) setStableCallerDids(routing?.stable_caller_dids);
    });
    return () => {
      alive = false;
    };
  }, []);

  return (
    <div className="config-section" data-testid={`${TEST_ID}-section`}>
      <Form.Check
        type="switch"
        id={`${TEST_ID}-switch`}
        data-testid={`${TEST_ID}-switch`}
        checked={on}
        disabled={locked}
        onChange={e => updateFields({ [RECORD_NEW_AGENTS]: e.target.checked })}
        label={
          <span className="d-flex align-items-center gap-1">
            Record new agents in a trust registry
            <FieldHelp testId={`field-help-${TEST_ID}`} ariaLabel="About recording new agents">
              <p>
                Each new WAG agent&apos;s DID is recorded in these trust registries once, in the
                background, when the MCP issuer issues its first token, so a peer gateway&apos;s
                Trust Check can recognise the agent. STS callers, who act for people, are never
                recorded.
              </p>
              <p className="mb-0">
                The DID is the one the Access Point&apos;s Identity (From JWT Claims, claim{' '}
                <code>sub</code>) gives the agent, and <code>AG_IDENTITY_HASH_PEPPER</code> keeps it
                the same across restarts. Variants use the base surface&apos;s setting.
              </p>
            </FieldHelp>
          </span>
        }
      />
      {on && (
        <div className="mt-2">
          {entries.length === 0 ? (
            <Form.Text
              className="d-block text-muted mb-2"
              style={{ fontSize: '11px' }}
              data-testid={`${TEST_ID}-empty`}
            >
              No trust registry yet. Configure one to record new agents in.
            </Form.Text>
          ) : (
            <div data-testid={`${TEST_ID}-list`}>
              <TrustRecorderEntriesSummary entries={entries} />
            </div>
          )}
          {!inVariant && identityWarning(inboundIdentityNode(allNodes))}
          {stableCallerDids === false && (
            <Warning slug="pepper">
              This gateway has no <code>AG_IDENTITY_HASH_PEPPER</code>, so the DIDs it derives from
              callers&apos; credentials change when it restarts. Set{' '}
              <code>AG_IDENTITY_HASH_PEPPER</code> on the gateway and restart it to record agents.
            </Warning>
          )}
          <AppButton
            variant="primary"
            size="sm"
            className="w-100"
            onClick={() => openFullscreenEditor?.()}
            disabled={locked || !openFullscreenEditor}
            iconStart={<i className="fas fa-pen-to-square me-1" aria-hidden="true" />}
            data-testid={`${TEST_ID}-configure-button`}
          >
            Configure registries…
          </AppButton>
        </div>
      )}
    </div>
  );
};

export default WorkloadAgentRecorderSection;
