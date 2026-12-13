import React from 'react';
import type { ConfigPanelProps } from '../types';
import { TRUST_RECORDER_ENTRIES_MAX } from '../trust-recorder/definition';
import TrustRecorderEntriesEditor from '../trust-recorder/TrustRecorderEntriesEditor';
import { AGENT_RECORDER_ENTRIES, readWorkloadAgentRecorder } from './workloadAgentRecorder';

/** The trust registries Gateway Tokens records each new WAG agent in, edited like a Trust Recorder's. */
const GatewayTokensRecorderFullscreenPanel: React.FC<ConfigPanelProps> = ({
  config,
  updateField,
  closeFullscreenEditor,
}) => (
  <div className="container-fluid py-4">
    <div className="mb-4">
      <h4 className="mb-1">
        <i className="fas fa-id-badge me-2" style={{ color: '#6f42c1' }} aria-hidden="true" />
        Record new agents in a trust registry
      </h4>
      <div className="text-muted small">
        Gateway Tokens (STS/WAG): each new WAG agent&apos;s DID is recorded once, when its first
        token is issued. STS callers are never recorded.
      </div>
      <div className="text-muted small mt-1">
        <strong>Only a maximum of {TRUST_RECORDER_ENTRIES_MAX} records allowed.</strong>
      </div>
    </div>

    <TrustRecorderEntriesEditor
      entries={readWorkloadAgentRecorder(config).entries}
      onSave={entries => updateField(AGENT_RECORDER_ENTRIES, entries)}
      onClose={closeFullscreenEditor}
      testIdPrefix="gateway-tokens-recorder"
    />
  </div>
);

export default GatewayTokensRecorderFullscreenPanel;
