import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import CompleteStep from '../CompleteStep';
import type { TrustRegistry } from '../../../types';

const ADMIN_DID = 'did:peer:2.Ez6LSgatewayadmindidforthisregistry';

const registry = (over: Partial<TrustRegistry>): TrustRegistry => ({
  id: 'tr-1',
  name: 'OSS registry',
  description: '',
  transport: 'admin_did',
  oob_url: '',
  our_did: ADMIN_DID,
  registry_did: 'did:web:registry.example',
  mediator_did: 'did:web:mediator.example',
  connection_status: 'awaiting_approval',
  status: 'active',
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z',
  ...over,
});

const renderStep = (trustRegistry: TrustRegistry) => {
  const handlers = { onFinish: jest.fn(), onViewTrustRegistry: jest.fn() };
  render(<CompleteStep trustRegistry={trustRegistry} {...handlers} />);
  return handlers;
};

describe('CompleteStep', () => {
  it('says an admin DID registry waits for its operator, not that it was added successfully', () => {
    renderStep(registry({}));

    expect(screen.getByTestId('trust-registry-complete-heading')).toHaveTextContent(
      'Registry added — waiting for its operator'
    );
    expect(screen.queryByText('Trust Registry Added Successfully!')).not.toBeInTheDocument();
    expect(screen.getByTestId('trust-registry-complete-icon')).toHaveClass('info');
    expect(screen.getByTestId('trust-registry-complete-icon')).not.toHaveClass('success');
    expect(screen.getByTestId('trust-registry-complete-status')).toHaveTextContent(
      'AWAITING APPROVAL'
    );
  });

  it('shows the operator steps with the admin DID printed once', () => {
    renderStep(registry({}));

    expect(screen.getByTestId('trust-registry-admin-did-setup')).toHaveTextContent('Check access');
    expect(screen.getAllByText(ADMIN_DID)).toHaveLength(1);
    expect(screen.queryByText('Our DID:')).not.toBeInTheDocument();
    expect(screen.getByText('did:web:mediator.example')).toBeInTheDocument();
  });

  it('opens the registry page, where Check access lives, from its primary button', () => {
    const { onViewTrustRegistry, onFinish } = renderStep(registry({}));

    const open = screen.getByTestId('trust-registry-complete-open-button');
    expect(open).toHaveClass('btn-primary');
    fireEvent.click(open);

    expect(onViewTrustRegistry).toHaveBeenCalledTimes(1);
    expect(onFinish).not.toHaveBeenCalled();
  });

  it('says a connected registry was added successfully, with no operator steps', () => {
    renderStep(
      registry({
        transport: 'connection_point',
        oob_url: 'https://registry.example/oob',
        our_did: 'did:peer:2.cp',
        connection_status: 'connected',
      })
    );

    expect(screen.getByTestId('trust-registry-complete-heading')).toHaveTextContent(
      'Trust Registry Added Successfully!'
    );
    expect(screen.getByTestId('trust-registry-complete-icon')).toHaveClass('success');
    expect(screen.queryByTestId('trust-registry-admin-did-setup')).not.toBeInTheDocument();
    expect(screen.getByText('Our DID:')).toBeInTheDocument();
  });

  it('says a connection point registry awaiting approval waits for its operator too', () => {
    renderStep(
      registry({
        transport: 'connection_point',
        our_did: 'did:peer:2.cp',
        connection_status: 'connecting',
      })
    );

    expect(screen.getByTestId('trust-registry-complete-heading')).toHaveTextContent(
      'Registry added — waiting for its operator'
    );
    expect(screen.queryByTestId('trust-registry-admin-did-setup')).not.toBeInTheDocument();
  });
});
