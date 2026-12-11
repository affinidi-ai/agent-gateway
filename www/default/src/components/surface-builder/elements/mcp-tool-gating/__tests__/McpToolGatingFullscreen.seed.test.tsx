import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { apiClient } from '../../../../../api';
import McpToolGatingFullscreen from '../McpToolGatingFullscreen';
import type { CanvasNode } from '../../types';

jest.mock('../../../../../api', () => ({
  apiClient: { fetch: jest.fn() },
}));

beforeEach(() => {
  (apiClient.fetch as jest.Mock).mockResolvedValue({ ok: true, json: () => Promise.resolve([]) });
});

const NAME_PLACEHOLDER = 'e.g. Hide admin tools for external callers';
const node = { id: 'mcp-tool-gating-1', type: 'mcp-tool-gating' } as unknown as CanvasNode;

const renderEditor = (config: Record<string, unknown>, protocol: 'mcp' | 'a2a' = 'mcp') => {
  const updateFields = jest.fn();
  render(
    <McpToolGatingFullscreen
      node={node}
      config={config}
      updateField={jest.fn()}
      updateFields={updateFields}
      protocol={protocol}
    />
  );
  return { updateFields };
};

describe('McpToolGatingFullscreen first open', () => {
  it('shows one empty gate without writing it into the surface', async () => {
    const { updateFields } = renderEditor({});

    expect(await screen.findAllByPlaceholderText(NAME_PLACEHOLDER)).toHaveLength(1);
    expect(screen.queryByText(/No tool gates yet/)).not.toBeInTheDocument();
    expect(updateFields).not.toHaveBeenCalled();
  });

  it('writes the empty gate once it is edited', async () => {
    const { updateFields } = renderEditor({});

    fireEvent.change(await screen.findByPlaceholderText(NAME_PLACEHOLDER), {
      target: { value: 'Hide admin tools' },
    });

    expect(updateFields).toHaveBeenCalledTimes(1);
    const { gates } = updateFields.mock.calls[0][0];
    expect(gates).toHaveLength(1);
    expect(gates[0]).toMatchObject({
      name: 'Hide admin tools',
      action: { effect: 'deny', patterns: [''] },
    });
  });

  it('removes the empty gate without writing anything, and does not bring it back', async () => {
    const { updateFields } = renderEditor({});

    fireEvent.click(await screen.findByTestId('mcp-tool-gating-remove-gate-0'));

    expect(updateFields).not.toHaveBeenCalled();
    expect(screen.queryByPlaceholderText(NAME_PLACEHOLDER)).not.toBeInTheDocument();
    expect(screen.getByText(/No tool gates yet/)).toBeInTheDocument();
  });

  it('does not bring the empty gate back after the edited one is removed', async () => {
    const updateFields = jest.fn();
    const Editor = () => {
      const [config, setConfig] = React.useState<Record<string, unknown>>({});
      return (
        <McpToolGatingFullscreen
          node={node}
          config={config}
          updateField={jest.fn()}
          updateFields={(fields: Record<string, unknown>) => {
            updateFields(fields);
            setConfig(current => ({ ...current, ...fields }));
          }}
          protocol="mcp"
        />
      );
    };
    render(<Editor />);

    fireEvent.change(await screen.findByPlaceholderText(NAME_PLACEHOLDER), {
      target: { value: 'Hide admin tools' },
    });
    fireEvent.click(screen.getByTestId('mcp-tool-gating-remove-gate-0'));

    expect(screen.queryByPlaceholderText(NAME_PLACEHOLDER)).not.toBeInTheDocument();
    expect(screen.getByText(/No tool gates yet/)).toBeInTheDocument();
    expect(updateFields).toHaveBeenLastCalledWith(expect.objectContaining({ gates: [] }));
  });

  it('shows the stored gates and no empty one when the surface has gates', async () => {
    const { updateFields } = renderEditor({
      gates: [{ id: 'g1', name: 'Stored gate', action: { effect: 'deny', patterns: ['^admin_'] } }],
    });

    expect(await screen.findAllByPlaceholderText(NAME_PLACEHOLDER)).toHaveLength(1);
    expect(screen.getByDisplayValue('Stored gate')).toBeInTheDocument();
    expect(updateFields).not.toHaveBeenCalled();
  });

  it('shows no empty gate on a surface that is not MCP', async () => {
    const { updateFields } = renderEditor({}, 'a2a');

    expect(await screen.findByText(/No tool gates yet/)).toBeInTheDocument();
    expect(screen.queryByPlaceholderText(NAME_PLACEHOLDER)).not.toBeInTheDocument();
    expect(updateFields).not.toHaveBeenCalled();
  });
});
