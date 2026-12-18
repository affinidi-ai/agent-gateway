import { screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { syncChangeMark } from '../changeMark';

const MARK = 'surface-node-change-mark';

const nodeGroup = () => {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
  svg.appendChild(g);
  document.body.appendChild(svg);
  return { svg, g };
};

describe('syncChangeMark', () => {
  it('draws one mark at the top-left of a changed node, hidden from assistive technology', () => {
    const { svg, g } = nodeGroup();

    syncChangeMark(g, true, 20);
    syncChangeMark(g, true, 20);

    expect(screen.getAllByTestId(MARK)).toHaveLength(1);
    expect(screen.getByTestId(MARK)).toHaveAttribute('transform', 'translate(-15, -15)');
    expect(screen.getByTestId(MARK)).toHaveAttribute('aria-hidden', 'true');
    svg.remove();
  });

  it('follows the node radius and is removed once the node no longer differs', () => {
    const { svg, g } = nodeGroup();
    syncChangeMark(g, true, 20);

    syncChangeMark(g, true, 40);
    expect(screen.getByTestId(MARK)).toHaveAttribute('transform', 'translate(-30, -30)');

    syncChangeMark(g, false, 40);
    expect(screen.queryByTestId(MARK)).toBeNull();
    svg.remove();
  });

  it('does nothing without a node group', () => {
    expect(() => syncChangeMark(null, true, 20)).not.toThrow();
  });
});
