import React from 'react';
import type { ConfigPanelProps } from '../types';
import { readEntries, TRUST_RECORDER_ENTRIES_MAX } from './definition';
import TrustRecorderLastOutcome from '../../../trust-recorder/TrustRecorderLastOutcome';
import TrustRecorderEntriesEditor from './TrustRecorderEntriesEditor';
import TrustRecorderLeg from './TrustRecorderLeg';

const TrustRecorderFullscreenPanel: React.FC<ConfigPanelProps> = ({
  node,
  config,
  updateField,
  closeFullscreenEditor,
}) => (
  <div className="container-fluid py-4">
    <div className="mb-4">
      <h4 className="mb-1">
        <i className="fas fa-pen-to-square me-2" style={{ color: '#8e44ad' }} />
        Trust Recorder
      </h4>
      <div className="text-muted small">
        <TrustRecorderLeg node={node} />
      </div>
      <div className="text-muted small mt-1">
        <strong>
          Only a maximum of {TRUST_RECORDER_ENTRIES_MAX} records allowed per Trust Recorder.
        </strong>
      </div>
      <TrustRecorderLastOutcome className="mt-3" />
    </div>

    <TrustRecorderEntriesEditor
      entries={readEntries(config)}
      onSave={entries => updateField('entries', entries)}
      onClose={closeFullscreenEditor}
    />
  </div>
);

export default TrustRecorderFullscreenPanel;
