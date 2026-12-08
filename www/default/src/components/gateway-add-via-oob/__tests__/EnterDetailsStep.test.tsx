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

describe('EnterDetailsStep DID method', () => {
  const localHost = {
    did_host: 'localhost:8976',
    did_host_is_local: true,
    did_host_is_loopback: true,
    recommended: 'peer' as const,
  };
  const privateHost = {
    did_host: '192.168.1.20:8976',
    did_host_is_local: true,
    did_host_is_loopback: false,
    recommended: 'peer' as const,
  };
  const reason =
    "This gateway runs on localhost:8976, so a hosted mediator can't fetch a did:web or did:webvh from it. Use did:peer, or run the gateway on a public domain.";
  const softReason =
    "This gateway's DIDs are on 192.168.1.20:8976, a local-network address a hosted mediator usually can't reach. Use did:peer unless the mediator is on the same network.";
  const option = (name: RegExp) => screen.getByRole('option', { name }) as HTMLOptionElement;

  beforeEach(() => {
    jest.clearAllMocks();
    withMediatorView(true);
    mockedGet.mockResolvedValue({
      data: [
        {
          id: 'm-hosted',
          name: 'Hosted mediator',
          status: 'active',
          registered: true,
          endpoint_is_local: false,
        },
        {
          id: 'm-local',
          name: 'Local mediator',
          status: 'active',
          registered: true,
          endpoint_is_local: true,
        },
      ],
    });
  });

  it('starts with Web when the gateway cannot say where its DIDs live', async () => {
    const onNext = jest.fn();
    render(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} didMethodSupport={null} />);
    await screen.findByRole('option', { name: 'Hosted mediator' });

    expect(screen.getByTestId('wizard-oob-did-method-select')).toHaveValue('web');
    expect(option(/did:web\)/).disabled).toBe(false);
    expect(screen.queryByTestId('did-method-local-host-reason')).not.toBeInTheDocument();
  });

  it("starts with Peer on a local gateway, and explains Web when picked for the inviter's mediator", async () => {
    const onNext = jest.fn();
    render(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} didMethodSupport={localHost} />);
    await screen.findByRole('option', { name: 'Hosted mediator' });
    const select = screen.getByTestId('wizard-oob-did-method-select');

    expect(select).toHaveValue('peer');
    expect(screen.queryByTestId('did-method-local-host-reason')).not.toBeInTheDocument();

    fireEvent.change(select, { target: { value: 'web' } });
    expect(select).toHaveValue('web');
    expect(option(/did:web\)/).disabled).toBe(false);
    const hint = screen.getByTestId('did-method-local-host-reason');
    expect(hint).toHaveTextContent(reason);
    expect(select.getAttribute('aria-describedby')?.split(' ')).toContain(hint.id);

    fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));
    await waitFor(() => expect(onNext).toHaveBeenCalledWith('Partner', '', 'web', ''));
  });

  it("disables Web and WebVH for a hosted acceptor mediator, and keeps them with the hint for a local one, since the inviter's is still unknown", async () => {
    const onNext = jest.fn();
    render(
      <EnterDetailsStep
        onNext={onNext}
        onCancel={jest.fn()}
        didMethodSupport={localHost}
        initialDidMethod="webvh"
      />
    );
    await screen.findByRole('option', { name: 'Hosted mediator' });
    const select = screen.getByTestId('wizard-oob-did-method-select');
    expect(select).toHaveValue('webvh');

    fireEvent.change(screen.getByTestId('wizard-oob-acceptor-mediator'), {
      target: { value: 'm-hosted' },
    });
    expect(select).toHaveValue('peer');
    expect(option(/did:web\)/).disabled).toBe(true);
    expect(option(/did:webvh/).disabled).toBe(true);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(reason);

    fireEvent.change(screen.getByTestId('wizard-oob-acceptor-mediator'), {
      target: { value: 'm-local' },
    });
    expect(select).toHaveValue('webvh');
    expect(option(/did:web\)/).disabled).toBe(false);
    expect(option(/did:webvh/).disabled).toBe(false);
    const hint = screen.getByTestId('did-method-local-host-reason');
    expect(hint).toHaveTextContent(reason);
    expect(select.getAttribute('aria-describedby')?.split(' ')).toContain(hint.id);

    fireEvent.change(select, { target: { value: 'web' } });
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(reason);

    fireEvent.change(select, { target: { value: 'peer' } });
    expect(screen.queryByTestId('did-method-local-host-reason')).not.toBeInTheDocument();
  });

  it('says why when a picked Web turns to Peer for a hosted acceptor mediator, and restores it', async () => {
    const onNext = jest.fn();
    render(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} didMethodSupport={localHost} />);
    await screen.findByRole('option', { name: 'Hosted mediator' });
    const select = screen.getByTestId('wizard-oob-did-method-select');
    const mediator = screen.getByTestId('wizard-oob-acceptor-mediator');

    fireEvent.change(select, { target: { value: 'web' } });
    fireEvent.change(mediator, { target: { value: 'm-hosted' } });
    expect(select).toHaveValue('peer');
    const hint = screen.getByTestId('did-method-local-host-reason');
    expect(hint).toHaveTextContent(reason);
    expect(select.getAttribute('aria-describedby')?.split(' ')).toContain(hint.id);

    fireEvent.change(mediator, { target: { value: '' } });
    expect(select).toHaveValue('web');
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(reason);
  });

  it('keeps Web and WebVH on a private host even for a hosted acceptor mediator, with the softer hint', async () => {
    const onNext = jest.fn();
    render(
      <EnterDetailsStep onNext={onNext} onCancel={jest.fn()} didMethodSupport={privateHost} />
    );
    await screen.findByRole('option', { name: 'Hosted mediator' });
    const select = screen.getByTestId('wizard-oob-did-method-select');
    expect(select).toHaveValue('peer');
    expect(screen.queryByTestId('did-method-local-host-reason')).not.toBeInTheDocument();

    fireEvent.change(screen.getByTestId('wizard-oob-acceptor-mediator'), {
      target: { value: 'm-hosted' },
    });
    fireEvent.change(select, { target: { value: 'webvh' } });
    expect(select).toHaveValue('webvh');
    expect(option(/did:web\)/).disabled).toBe(false);
    expect(option(/did:webvh/).disabled).toBe(false);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(softReason);

    // The inviter's mediator is still unknown, so a local one of one's own keeps the hint.
    fireEvent.change(screen.getByTestId('wizard-oob-acceptor-mediator'), {
      target: { value: 'm-local' },
    });
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(softReason);

    fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));
    await waitFor(() => expect(onNext).toHaveBeenCalledWith('Partner', '', 'webvh', 'm-local'));
  });

  it('keeps the existing help text', () => {
    renderStep();
    expect(
      screen.getByText('The DID method used to generate the identity for this connection.')
    ).toBeInTheDocument();
  });

  describe('while the DID methods load', () => {
    const select = () => screen.getByTestId('wizard-oob-did-method-select');

    it('commits no default and keeps Next disabled', async () => {
      const onNext = jest.fn();
      render(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} didMethodLoading />);
      await screen.findByRole('option', { name: 'Hosted mediator' });

      expect(select()).toHaveValue('');
      expect(screen.getByTestId('wizard-next')).toBeDisabled();
      fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
      fireEvent.click(screen.getByTestId('wizard-next'));
      expect(onNext).not.toHaveBeenCalled();
    });

    it('starts with Peer when the recommendation arrives after render', async () => {
      const onNext = jest.fn();
      const { rerender } = render(
        <EnterDetailsStep onNext={onNext} onCancel={jest.fn()} didMethodLoading />
      );
      await screen.findByRole('option', { name: 'Hosted mediator' });

      rerender(
        <EnterDetailsStep
          onNext={onNext}
          onCancel={jest.fn()}
          didMethodSupport={localHost}
          didMethodLoading={false}
        />
      );

      expect(select()).toHaveValue('peer');
      fireEvent.change(screen.getByLabelText(/Gateway Name/), { target: { value: 'Partner' } });
      fireEvent.click(screen.getByTestId('wizard-next'));
      await waitFor(() => expect(onNext).toHaveBeenCalledWith('Partner', '', 'peer', ''));
    });

    it('falls back to Web once the request failed', async () => {
      const { rerender } = render(
        <EnterDetailsStep onNext={jest.fn()} onCancel={jest.fn()} didMethodLoading />
      );
      await screen.findByRole('option', { name: 'Hosted mediator' });

      rerender(
        <EnterDetailsStep
          onNext={jest.fn()}
          onCancel={jest.fn()}
          didMethodSupport={null}
          didMethodLoading={false}
        />
      );

      expect(select()).toHaveValue('web');
      expect(screen.getByTestId('wizard-next')).toBeEnabled();
    });

    it('keeps a method picked while loading once the recommendation arrives', async () => {
      const onNext = jest.fn();
      const { rerender } = render(
        <EnterDetailsStep onNext={onNext} onCancel={jest.fn()} didMethodLoading />
      );
      await screen.findByRole('option', { name: 'Hosted mediator' });
      fireEvent.change(select(), { target: { value: 'webvh' } });
      expect(select()).toHaveValue('webvh');
      expect(screen.getByTestId('wizard-next')).toBeDisabled();

      rerender(
        <EnterDetailsStep
          onNext={onNext}
          onCancel={jest.fn()}
          didMethodSupport={localHost}
          didMethodLoading={false}
        />
      );

      expect(select()).toHaveValue('webvh');
      expect(screen.getByTestId('wizard-next')).toBeEnabled();
    });
  });
});
