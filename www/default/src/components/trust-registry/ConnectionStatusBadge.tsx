import React from 'react';
import type { TrustRegistryConnectionStatus } from '../../types';

const BADGES: Record<TrustRegistryConnectionStatus, { tone: string; label: string }> = {
  connected: { tone: 'success', label: 'CONNECTED' },
  connecting: { tone: 'warning', label: 'CONNECTING' },
  awaiting_approval: { tone: 'info', label: 'AWAITING APPROVAL' },
  disconnected: { tone: 'secondary', label: 'DISCONNECTED' },
  failed: { tone: 'danger', label: 'FAILED' },
};

interface ConnectionStatusBadgeProps {
  status: TrustRegistryConnectionStatus;
  testId?: string;
}

/** A trust registry's connection status, as every trust registry view shows it. */
const ConnectionStatusBadge: React.FC<ConnectionStatusBadgeProps> = ({ status, testId }) => {
  const badge = BADGES[status] ?? { tone: 'secondary', label: String(status ?? '').toUpperCase() };
  return (
    <span className={`badge text-bg-${badge.tone}`} data-testid={testId}>
      {badge.label}
    </span>
  );
};

export default ConnectionStatusBadge;
