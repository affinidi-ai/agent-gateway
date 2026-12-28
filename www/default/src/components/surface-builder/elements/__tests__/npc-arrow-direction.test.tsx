import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '../index';
import NpcPanel from '../npc/NpcPanel';
import type { ConfigPanelProps } from '../types';

function showPanel(type: string, parentType: string) {
  const updateField = jest.fn();
  const parent = { id: 'parent', type: parentType, label: '', configured: true, config: {} };
  const node = { id: 'npc', type, label: '', configured: true, config: {}, parentId: parent.id };
  const props = {
    node,
    config: node.config,
    updateField,
    updateFields: jest.fn(),
    allNodes: [parent, node],
  } as unknown as ConfigPanelProps;
  render(<NpcPanel {...props} />);
  return updateField;
}

describe('NpcPanel Arrow Direction', () => {
  it.each([
    ['npc-agent', 'access-point'],
    ['npc-actor', 'access-point'],
    ['npc-endpoint', 'access-point'],
    ['npc-agent', 'target'],
  ])('is offered for %s on %s', (type, parentType) => {
    const updateField = showPanel(type, parentType);

    fireEvent.change(screen.getByTestId('npc-arrow-direction'), { target: { value: 'inbound' } });
    expect(updateField).toHaveBeenCalledWith('connection_direction', 'inbound');
  });

  it.each([
    ['npc-endpoint', 'target'],
    ['npc-endpoint', 'transit-point-mcp'],
    ['npc-agent', 'transit-point-a2a'],
  ])('is not offered for %s on %s, whose arrow never changes', (type, parentType) => {
    showPanel(type, parentType);

    expect(screen.queryByTestId('npc-arrow-direction')).not.toBeInTheDocument();
    expect(screen.queryByText('Arrow Direction')).not.toBeInTheDocument();
    expect(screen.getByText('Connected To')).toBeInTheDocument();
  });
});
