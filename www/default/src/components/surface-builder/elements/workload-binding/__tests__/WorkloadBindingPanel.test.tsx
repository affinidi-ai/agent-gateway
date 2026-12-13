import React from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import WorkloadBindingPanel from '../WorkloadBindingPanel';
import type { WorkloadBindingFormConfig } from '../config';
import type { ConfigPanelProps } from '../../types';

const binding = (provenance?: string): WorkloadBindingFormConfig => ({
  enabled: true,
  caller_source: 'authorization_bearer_jwt',
  caller_context_fields: [],
  chain_caller_credentials: false,
  provenance,
});

function show(config: WorkloadBindingFormConfig, parentId: string) {
  const updateField = jest.fn();
  const props: ConfigPanelProps = {
    node: {
      id: `workload-binding-${parentId}`,
      type: 'workload-binding',
      label: '',
      configured: true,
      config,
      parentId,
      slotId: 'request:workload-binding',
    },
    config,
    updateField,
    updateFields: jest.fn(),
  };
  render(<WorkloadBindingPanel {...props} />);
  return { updateField };
}

describe('the Workload Binding Provenance select', () => {
  it('offers Off, Method, Platform, Commitment and Full on the Target leg, Off by default', () => {
    show(binding(), 'target');
    const select = screen.getByTestId('workload-binding-provenance-select');
    expect(select).toHaveValue('');
    expect(
      within(select)
        .getAllByRole('option')
        .map(option => option.textContent)
    ).toEqual(['Off', 'Method', 'Platform', 'Commitment', 'Full']);
    expect(screen.getByTestId('workload-binding-provenance-description')).toHaveTextContent(
      'nothing'
    );
    expect(screen.getByTestId('field-help-workload-binding-provenance')).toBeInTheDocument();
  });

  it('says what the receiving side learns at the chosen level', () => {
    show(binding('commitment'), 'target');
    expect(screen.getByTestId('workload-binding-provenance-select')).toHaveValue('commitment');
    expect(screen.getByTestId('workload-binding-provenance-description')).toHaveTextContent(
      'without disclosing'
    );
  });

  it('writes the chosen level, and nothing for Off', () => {
    const { updateField } = show(binding('method'), 'target');
    const select = screen.getByTestId('workload-binding-provenance-select');
    fireEvent.change(select, { target: { value: 'full' } });
    expect(updateField).toHaveBeenLastCalledWith('provenance', 'full');
    fireEvent.change(select, { target: { value: '' } });
    expect(updateField).toHaveBeenLastCalledWith('provenance', undefined);
  });

  it('shows a stored value it does not know, so it can be changed', () => {
    show(binding('everything'), 'target');
    expect(screen.getByTestId('workload-binding-provenance-select')).toHaveValue('everything');
  });

  it("is not offered on a Transit Point's binding", () => {
    show({ ...binding('full'), caller_source: 'transit_token' }, 'tp-1');
    expect(screen.queryByTestId('workload-binding-provenance-select')).not.toBeInTheDocument();
  });

  it('is hidden while the binding is off', () => {
    show({ ...binding(), enabled: false }, 'target');
    expect(screen.queryByTestId('workload-binding-provenance-select')).not.toBeInTheDocument();
  });
});
