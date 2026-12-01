import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import EnterDetailsStep from '../EnterDetailsStep';
import { apiClient } from '../../../api';
import { useOptionalPermissions } from '../../../context/PermissionsContext';

jest.mock('../../../context/PermissionsContext', () => ({
  useOptionalPermissions: jest.fn(),
}));

jest.mock('../../../api', () => ({
  apiClient: {
    get: jest.fn(),
  },
}));

const mockedGet = apiClient.get as jest.Mock;
const mockedPermissions = useOptionalPermissions as jest.Mock;

const withMediatorView = (allowed: boolean) =>
  mockedPermissions.mockReturnValue({
    hasPermission: (feature: string) => allowed && feature === 'mediators.view',
  });

const renderStep = (onNext = jest.fn()) =>
  render(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} />);

describe('EnterDetailsStep mediator picker', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    withMediatorView(true);
  });

  it('is hidden and loads no mediators without the mediators.view permission', () => {
    withMediatorView(false);
    renderStep();

    expect(screen.queryByTestId('wizard-oob-acceptor-mediator')).not.toBeInTheDocument();
    expect(mockedGet).not.toHaveBeenCalled();
  });

  it('lists only active, registered mediators', async () => {
    mockedGet.mockResolvedValue({
      data: [
        { id: 'm-ok', name: 'Own mediator', status: 'active', registered: true },
        { id: 'm-disabled', name: 'Disabled mediator', status: 'disabled', registered: true },
        {
          id: 'm-unregistered',
          name: 'Unregistered mediator',
          status: 'active',
          registered: false,
        },
      ],
    });
    renderStep();

    expect(await screen.findByRole('option', { name: 'Own mediator' })).toBeInTheDocument();
    expect(mockedGet).toHaveBeenCalledWith('/mediators');
    expect(screen.queryByRole('option', { name: 'Disabled mediator' })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Unregistered mediator' })).not.toBeInTheDocument();
    expect(screen.queryByTestId('wizard-oob-acceptor-mediator-empty')).not.toBeInTheDocument();
  });

  it('says so when no mediator can be selected', async () => {
    mockedGet.mockResolvedValue({ data: [] });
    renderStep();

    expect(await screen.findByTestId('wizard-oob-acceptor-mediator-empty')).toBeInTheDocument();
  });

  it('says so when the mediators cannot be loaded', async () => {
    mockedGet.mockRejectedValue(new Error('forbidden'));
    renderStep();

    expect(
      await screen.findByTestId('wizard-oob-acceptor-mediator-load-error')
    ).toBeInTheDocument();
    expect(screen.queryByTestId('wizard-oob-acceptor-mediator-empty')).not.toBeInTheDocument();
  });

  it('ignores a response that is not a list', async () => {
    mockedGet.mockResolvedValue({ data: { error: 'unexpected' } });
    renderStep();

    expect(await screen.findByTestId('wizard-oob-acceptor-mediator-empty')).toBeInTheDocument();
  });

  it('passes the selected mediator id on', async () => {
    mockedGet.mockResolvedValue({
      data: [{ id: 'm-ok', name: 'Own mediator', status: 'active', registered: true }],
    });
    const onNext = jest.fn();
    renderStep(onNext);
    await screen.findByRole('option', { name: 'Own mediator' });

    fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
    fireEvent.change(screen.getByTestId('wizard-oob-acceptor-mediator'), {
      target: { value: 'm-ok' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));

    await waitFor(() => expect(onNext).toHaveBeenCalledWith('Partner', '', 'web', 'm-ok'));
  });

  it('sends no mediator when the saved choice is no longer offered', async () => {
    mockedGet.mockRejectedValue(new Error('forbidden'));
    const onNext = jest.fn();
    render(
      <EnterDetailsStep onNext={onNext} onCancel={jest.fn()} initialAcceptorMediatorId="m-saved" />
    );
    await screen.findByTestId('wizard-oob-acceptor-mediator-load-error');

    fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));

    await waitFor(() => expect(onNext).toHaveBeenCalledWith('Partner', '', 'web', ''));
  });

  it('keeps a saved choice that the list still offers', async () => {
    mockedGet.mockResolvedValue({
      data: [{ id: 'm-saved', name: 'Saved mediator', status: 'active', registered: true }],
    });
    const onNext = jest.fn();
    render(
      <EnterDetailsStep onNext={onNext} onCancel={jest.fn()} initialAcceptorMediatorId="m-saved" />
    );
    await screen.findByRole('option', { name: 'Saved mediator' });

    fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));

    await waitFor(() => expect(onNext).toHaveBeenCalledWith('Partner', '', 'web', 'm-saved'));
  });
});

describe('EnterDetailsStep mediator permission change', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    withMediatorView(true);
  });

  it('does not pass a mediator chosen before the permission was lost', async () => {
    mockedGet.mockResolvedValue({
      data: [{ id: 'm-ok', name: 'Own mediator', status: 'active', registered: true }],
    });
    const onNext = jest.fn();
    const { rerender } = render(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} />);
    await screen.findByRole('option', { name: 'Own mediator' });
    fireEvent.change(screen.getByTestId('wizard-oob-acceptor-mediator'), {
      target: { value: 'm-ok' },
    });

    withMediatorView(false);
    rerender(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} />);
    fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));

    await waitFor(() => expect(onNext).toHaveBeenCalledWith('Partner', '', 'web', ''));
  });
});

describe('EnterDetailsStep wording', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    withMediatorView(true);
    mockedGet.mockResolvedValue({ data: [] });
  });

  it('keeps the gateway wording by default', () => {
    renderStep();

    expect(screen.getByText('Enter Gateway Details')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(screen.getByTestId('wizard-oob-details-error')).toHaveTextContent(
      'Gateway name is required'
    );
  });

  it('uses the wording it is given and still refuses an empty name', () => {
    const onNext = jest.fn();
    render(
      <EnterDetailsStep
        onNext={onNext}
        onCancel={jest.fn()}
        wording={{
          title: 'Enter Payment Gateway Details',
          nameLabel: 'Payment Gateway Name',
          nameRequired: 'Payment gateway name is required',
        }}
      />
    );

    expect(screen.getByText('Enter Payment Gateway Details')).toBeInTheDocument();
    expect(screen.getByLabelText(/Payment Gateway Name/)).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(screen.getByTestId('wizard-oob-details-error')).toHaveTextContent(
      'Payment gateway name is required'
    );
    expect(onNext).not.toHaveBeenCalled();
  });
});
