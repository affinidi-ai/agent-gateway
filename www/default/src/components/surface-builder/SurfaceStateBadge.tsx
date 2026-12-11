import React from 'react';
import { Badge } from '../shared/Badge';
import type { SurfaceState } from './surfaceState';

const STATE_TONE: Record<SurfaceState, 'success' | 'secondary' | 'warning'> = {
  Ready: 'success',
  Draft: 'secondary',
  Disabled: 'warning',
};

/** The state of a saved surface, the same in the editor header and on the Surfaces list. */
const SurfaceStateBadge: React.FC<{ state: SurfaceState; 'data-testid'?: string }> = ({
  state,
  'data-testid': testId,
}) => <Badge value={state} tone={STATE_TONE[state]} size="sm" data-testid={testId} />;

export default SurfaceStateBadge;
