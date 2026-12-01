import React from 'react';
import { render, screen } from '@testing-library/react';
import TemplateExamplesCheck from '../TemplateExamplesCheck';
import { simulatePolicy } from '../../simulatePolicy';
import type { PolicyTemplate } from '../types';

jest.mock('../../simulatePolicy', () => ({
  simulatePolicy: jest.fn(),
}));

const mockedSimulate = simulatePolicy as jest.MockedFunction<typeof simulatePolicy>;

const TEMPLATE: PolicyTemplate = {
  id: 'proven-callers-only:gateway',
  name: 'Proven callers only',
  summary: '',
  description: '',
  category: 'authentication',
  policy_type: 'gateway',
  rego: 'package gateway.policy',
  parameters: [],
  reads: [],
  examples: [{ name: 'Unproven caller', input: {}, expected: 'deny' }],
};

describe('TemplateExamplesCheck with a gateway caller rule', () => {
  afterEach(() => mockedSimulate.mockReset());

  const renderCheck = () =>
    render(
      <TemplateExamplesCheck
        policyId="p-1"
        policyType="gateway"
        draftPolicy="package gateway.policy"
        template={TEMPLATE}
        usesDefaultSettings
        onDismiss={() => undefined}
      />
    );

  it('counts a request the caller rule refuses as denied, though allow holds', async () => {
    mockedSimulate.mockResolvedValue({
      allow: true,
      policy_type: 'gateway',
      content_hash: 'sha256:abc',
      query: 'data.gateway.policy.allow',
      caller_rule: { allow: false, reason: 'caller identity not proven' },
    });
    renderCheck();

    const row = screen.getByTestId('policy-template-example-row-0');
    expect(await screen.findByText('Matches')).toBeInTheDocument();
    expect(row).toHaveTextContent('DENY');
  });

  it('counts a request allow and the caller rule both admit as allowed', async () => {
    mockedSimulate.mockResolvedValue({
      allow: true,
      policy_type: 'gateway',
      content_hash: 'sha256:abc',
      query: 'data.gateway.policy.allow',
      caller_rule: { allow: true },
    });
    renderCheck();

    expect(await screen.findByText('Differs')).toBeInTheDocument();
  });
});
