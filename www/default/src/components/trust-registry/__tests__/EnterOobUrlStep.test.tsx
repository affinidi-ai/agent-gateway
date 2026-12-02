import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import EnterOobUrlStep from '../EnterOobUrlStep';

const fill = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

describe('EnterOobUrlStep', () => {
  it('asks for the OOB URL of a connection point', () => {
    const onNext = jest.fn();
    render(<EnterOobUrlStep onNext={onNext} onCancel={jest.fn()} />);

    fill('Name *', 'Registry');
    fireEvent.click(screen.getByTestId('wizard-next'));

    expect(screen.getByTestId('trust-registry-details-error')).toHaveTextContent(
      'OOB URL is required'
    );
    expect(screen.queryByTestId('trust-registry-registry-did-input')).not.toBeInTheDocument();
    expect(onNext).not.toHaveBeenCalled();
  });

  it('asks for the registry and mediator DIDs instead of an OOB URL for an admin DID', () => {
    const onNext = jest.fn();
    render(<EnterOobUrlStep onNext={onNext} onCancel={jest.fn()} />);

    fill('Name *', 'Registry');
    fireEvent.change(screen.getByTestId('trust-registry-transport-select'), {
      target: { value: 'admin_did' },
    });
    expect(screen.queryByLabelText('OOB Invitation URL *')).not.toBeInTheDocument();

    fill('Registry DID *', 'https://registry.example');
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(screen.getByTestId('trust-registry-details-error')).toHaveTextContent(
      'Registry DID must be a DID'
    );

    fill('Registry DID *', ' did:web:registry.example ');
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(screen.getByTestId('trust-registry-details-error')).toHaveTextContent(
      'Mediator DID is required'
    );
    expect(onNext).not.toHaveBeenCalled();

    fill('Mediator DID *', 'did:web:mediator.example');
    fireEvent.click(screen.getByTestId('wizard-next'));

    expect(onNext).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'Registry',
        transport: 'admin_did',
        registryDid: 'did:web:registry.example',
        mediatorDid: 'did:web:mediator.example',
      })
    );
  });
});
