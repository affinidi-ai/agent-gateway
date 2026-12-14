import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import IdentityPanel from '../identity/IdentityPanel';
import type { CanvasNode } from '../types';

jest.mock('../../../../api', () => ({ apiClient: { fetch: jest.fn() } }));

const tokens = {
  id: 'gateway-tokens',
  type: 'gateway-tokens',
  label: '',
  configured: true,
  config: { resource: 'https://gw.example/mcp/news', scopes: [] },
} as CanvasNode;

function showInbound(config: Record<string, unknown>, allNodes: CanvasNode[]) {
  const updateField = jest.fn();
  render(
    <IdentityPanel
      {...({
        node: {
          id: 'identity-inbound',
          type: 'identity',
          slotId: 'request:identity-inbound',
          label: '',
          configured: true,
          config,
        },
        config,
        updateField,
        updateFields: jest.fn(),
        protocol: 'mcp',
        allNodes,
      } as any)}
    />
  );
  return { updateField };
}

describe('Identity From JWT Claims beside Gateway Tokens', () => {
  it("says the MCP issuer's tokens name the caller in sub, and sets the claim to it", () => {
    const { updateField } = showInbound({ type: 'from_jwt_claim', claim: 'oid' }, [tokens]);
    expect(screen.getByTestId('identity-panel-gateway-tokens-claim-hint')).toHaveTextContent('sub');
    fireEvent.click(screen.getByTestId('identity-panel-gateway-tokens-use-sub-button'));
    expect(updateField).toHaveBeenCalledWith('claim', 'sub');
  });

  it('offers no button once the claim is sub', () => {
    showInbound({ type: 'from_jwt_claim', claim: 'sub' }, [tokens]);
    expect(screen.getByTestId('identity-panel-gateway-tokens-claim-hint')).toBeInTheDocument();
    expect(
      screen.queryByTestId('identity-panel-gateway-tokens-use-sub-button')
    ).not.toBeInTheDocument();
  });

  it('shows no hint without Gateway Tokens', () => {
    showInbound({ type: 'from_jwt_claim', claim: 'oid' }, []);
    expect(
      screen.queryByTestId('identity-panel-gateway-tokens-claim-hint')
    ).not.toBeInTheDocument();
  });
});
