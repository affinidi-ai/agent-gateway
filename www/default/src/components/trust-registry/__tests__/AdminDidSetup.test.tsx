import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import AdminDidSetup from '../AdminDidSetup';

const ADMIN_DID = 'did:peer:2.Ez6LSgatewayadmindidforthisregistry';

describe('AdminDidSetup', () => {
  it('prints the DID once and asks to append it to ADMIN_DIDS, keeping the DIDs listed', () => {
    render(<AdminDidSetup adminDid={ADMIN_DID} />);

    expect(screen.getByTestId('trust-registry-admin-did')).toHaveTextContent(ADMIN_DID);
    expect(screen.getAllByText(ADMIN_DID)).toHaveLength(1);
    expect(screen.getByTestId('trust-registry-admin-did-setup')).toHaveTextContent(
      'keep the DIDs already listed'
    );
    expect(screen.getByTestId('trust-registry-admin-dids-example')).toHaveTextContent(
      'ADMIN_DIDS=<existing DIDs>,<this DID>'
    );
    expect(screen.queryByText(`ADMIN_DIDS=${ADMIN_DID}`)).not.toBeInTheDocument();
  });

  it('gives a concrete ADMIN_AUTHORITIES example and the mediator step', () => {
    render(<AdminDidSetup adminDid={ADMIN_DID} />);

    expect(screen.getByTestId('trust-registry-admin-authorities-example')).toHaveTextContent(
      'ADMIN_AUTHORITIES={"<this DID>":["did:web:authority.example"]}'
    );
    expect(screen.getByTestId('trust-registry-admin-did-mediator')).toHaveTextContent(
      'Explicit Allow'
    );
  });

  it('copies the DID', async () => {
    const writeText = jest.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(<AdminDidSetup adminDid={ADMIN_DID} />);

    fireEvent.click(screen.getByTestId('trust-registry-admin-did-copy-button'));

    await waitFor(() => expect(writeText).toHaveBeenCalledWith(ADMIN_DID));
  });

  it('shows what to do next only when given', () => {
    const { rerender } = render(<AdminDidSetup adminDid={ADMIN_DID} />);
    expect(screen.queryByText('Next: check access.')).not.toBeInTheDocument();

    rerender(<AdminDidSetup adminDid={ADMIN_DID}>Next: check access.</AdminDidSetup>);
    expect(screen.getByText('Next: check access.')).toBeInTheDocument();
  });
});
