import { act, renderHook } from '@testing-library/react';
import '../../elements';
import { showToast } from '../../../../utils/toaster';
import { useSurfaceBuilder } from '../useSurfaceBuilder';

jest.mock('../../../../utils/toaster', () => ({ showToast: jest.fn() }));

const nodes = [
  { id: 'access-point', type: 'access-point', label: 'AP', configured: true, config: {} },
  { id: 'target', type: 'target', label: 'Target', configured: true, config: {} },
  {
    id: 'gateway-tokens',
    type: 'gateway-tokens',
    label: 'Gateway Tokens',
    configured: true,
    config: { resource: 'https://gw.example/mcp/a', scopes: [] },
    parentId: 'access-point',
  },
];

const builder = (inVariantView: boolean, initialNodes: typeof nodes) =>
  renderHook(() =>
    useSurfaceBuilder(
      { nodes: initialNodes as any, selectedNodeId: null },
      {
        getBaseSurface: () => (inVariantView ? ({} as any) : undefined),
      }
    )
  );

const types = (result: { current: { state: { nodes: { type: string }[] } } }) =>
  result.current.state.nodes.map(n => n.type);

const dropOnRequestArrow = {
  edgeSourceId: 'access-point',
  edgeTargetId: 'target',
  edgeDirection: 'request' as const,
};

describe('a surface-wide element in a variant view', () => {
  beforeEach(() => jest.clearAllMocks());

  it('cannot be removed', () => {
    const { result } = builder(true, nodes);
    act(() => result.current.handleNodeRemove('gateway-tokens'));
    expect(types(result)).toContain('gateway-tokens');
    expect(showToast).toHaveBeenCalledWith('error', expect.stringContaining('base view'));
  });

  it('cannot be added', () => {
    const { result } = builder(true, nodes.slice(0, 2));
    act(() => result.current.handleDrop('gateway-tokens', dropOnRequestArrow));
    expect(types(result)).not.toContain('gateway-tokens');
    expect(showToast).toHaveBeenCalledWith('error', expect.stringContaining('base view'));
  });

  it('can be added and removed in the base view', () => {
    const { result } = builder(false, nodes.slice(0, 2));
    act(() => result.current.handleDrop('gateway-tokens', dropOnRequestArrow));
    const added = result.current.state.nodes.find(n => n.type === 'gateway-tokens');
    expect(added).toBeDefined();
    act(() => result.current.handleNodeRemove(added!.id));
    expect(types(result)).not.toContain('gateway-tokens');
  });
});
