import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import PolicySimulatePanel from '../PolicySimulatePanel';
import { simulatePolicy } from '../simulatePolicy';

jest.mock('../simulatePolicy', () => ({
  simulatePolicy: jest.fn(),
}));

const mockedSimulate = simulatePolicy as jest.MockedFunction<typeof simulatePolicy>;

const BASE = {
  policy_type: 'gateway',
  content_hash: 'sha256:abc',
  query: 'data.gateway.policy.allow',
};

const renderPanel = () =>
  render(
    <PolicySimulatePanel
      policyId="p-1"
      policyType="gateway"
      draftPolicy="package gateway.policy"
      sampleInput="{}"
      onSampleInputChange={() => undefined}
      policyValid
    />
  );

describe('PolicySimulatePanel caller rule', () => {
  afterEach(() => mockedSimulate.mockReset());

  it('shows the caller rule denying beside the allow result', async () => {
    mockedSimulate.mockResolvedValue({
      ...BASE,
      allow: true,
      caller_rule: { allow: false, reason: 'caller identity not proven' },
    });
    renderPanel();

    fireEvent.click(screen.getByTestId('policy-simulate-run'));

    const callerRule = await screen.findByTestId('policy-simulate-caller-rule');
    expect(screen.getByTestId('policy-simulate-result')).toHaveTextContent('ALLOW');
    expect(callerRule).toHaveTextContent('Caller rule');
    expect(callerRule).toHaveTextContent('DENY');
    expect(callerRule).toHaveTextContent('caller identity not proven');
  });

  it('shows the caller rule allowing', async () => {
    mockedSimulate.mockResolvedValue({ ...BASE, allow: true, caller_rule: { allow: true } });
    renderPanel();

    fireEvent.click(screen.getByTestId('policy-simulate-run'));

    expect(await screen.findByTestId('policy-simulate-caller-rule')).toHaveTextContent('ALLOW');
  });

  it('shows only the allow result for a policy without a caller rule', async () => {
    mockedSimulate.mockResolvedValue({ ...BASE, allow: false, reason: 'no' });
    renderPanel();

    fireEvent.click(screen.getByTestId('policy-simulate-run'));

    expect(await screen.findByTestId('policy-simulate-result')).toHaveTextContent('DENY');
    expect(screen.queryByTestId('policy-simulate-caller-rule')).toBeNull();
  });
});
