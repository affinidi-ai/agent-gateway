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
      'Registry DID must be a did:web, did:webvh or did:peer'
    );

    fill('Registry DID *', 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK');
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(screen.getByTestId('trust-registry-details-error')).toHaveTextContent(
      'Registry DID must be a did:web, did:webvh or did:peer'
    );

    fill('Registry DID *', ' did:web:registry.example ');
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(screen.getByTestId('trust-registry-details-error')).toHaveTextContent(
      'Mediator DID is required'
    );
    expect(onNext).not.toHaveBeenCalled();

    fill('Mediator DID *', 'did:example:mediator');
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(screen.getByTestId('trust-registry-details-error')).toHaveTextContent(
      'Mediator DID must be a did:web, did:webvh or did:peer'
    );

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

  it('accepts a did:webvh registry and mediator for an admin DID', () => {
    const onNext = jest.fn();
    render(<EnterOobUrlStep onNext={onNext} onCancel={jest.fn()} />);

    fill('Name *', 'Registry');
    fireEvent.change(screen.getByTestId('trust-registry-transport-select'), {
      target: { value: 'admin_did' },
    });
    fill(
      'Registry DID *',
      'did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:registry.example'
    );
    fill(
      'Mediator DID *',
      'did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:mediator.example'
    );
    fireEvent.click(screen.getByTestId('wizard-next'));

    expect(screen.queryByTestId('trust-registry-details-error')).not.toBeInTheDocument();
    expect(onNext).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: 'admin_did',
        registryDid: 'did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:registry.example',
        mediatorDid: 'did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:mediator.example',
      })
    );
  });

  it('asks for the Connection Method after Name and Description, then its fields, then DID Method', () => {
    render(<EnterOobUrlStep onNext={jest.fn()} onCancel={jest.fn()} />);
    const order = (labels: string[]) =>
      labels
        .map(label => screen.getByLabelText(label))
        .every((field, i, fields) => {
          if (i === 0) return true;
          return fields[i - 1].compareDocumentPosition(field) & Node.DOCUMENT_POSITION_FOLLOWING;
        });

    expect(
      order(['Name *', 'Description', 'Connection Method', 'OOB Invitation URL *', 'DID Method'])
    ).toBe(true);

    fireEvent.change(screen.getByTestId('trust-registry-transport-select'), {
      target: { value: 'admin_did' },
    });
    expect(
      order([
        'Name *',
        'Description',
        'Connection Method',
        'Registry DID *',
        'Mediator DID *',
        'DID Method',
      ])
    ).toBe(true);
    expect(order(['DID Method', 'Connection Method'])).toBe(false);
  });

  it('keeps a pasted DID on one line in the DID fields', () => {
    render(<EnterOobUrlStep onNext={jest.fn()} onCancel={jest.fn()} />);
    fireEvent.change(screen.getByTestId('trust-registry-transport-select'), {
      target: { value: 'admin_did' },
    });

    fill('Registry DID *', 'did:web:registry\n.example');
    fill('Mediator DID *', 'did:peer:2.Ez6LS\r\nmediator');

    expect(screen.getByTestId('trust-registry-registry-did-input')).toHaveValue(
      'did:web:registry.example'
    );
    expect(screen.getByTestId('trust-registry-mediator-did-input')).toHaveValue(
      'did:peer:2.Ez6LSmediator'
    );
    expect(screen.getByTestId('trust-registry-registry-did-input').tagName).toBe('TEXTAREA');
  });

  it('keeps the OOB URL required for a connection point', () => {
    render(<EnterOobUrlStep onNext={jest.fn()} onCancel={jest.fn()} />);

    expect(screen.getByLabelText('OOB Invitation URL *')).toBeRequired();
  });
});
