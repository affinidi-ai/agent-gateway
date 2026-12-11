import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import EnterDetailsStep from './EnterDetailsStep';
import { apiClient } from '../../api';
import type { DidMethodSupport } from '../../utils/didMethods';

jest.mock('../../api', () => ({
  apiClient: { get: jest.fn() },
}));

const get = apiClient.get as jest.Mock;

if (typeof globalThis.crypto?.randomUUID !== 'function') {
  Object.defineProperty(globalThis, 'crypto', {
    value: { randomUUID: () => '00000000-0000-4000-8000-000000000000' },
    configurable: true,
  });
}

const localHost: DidMethodSupport = {
  did_host: 'localhost:8976',
  did_host_is_local: true,
  did_host_is_loopback: true,
  recommended: 'peer',
};
const privateHost: DidMethodSupport = {
  did_host: '192.168.1.20:8976',
  did_host_is_local: true,
  did_host_is_loopback: false,
  recommended: 'peer',
};
const publicHost: DidMethodSupport = {
  did_host: 'gateway.example.com',
  did_host_is_local: false,
  did_host_is_loopback: false,
  recommended: 'web',
};

const REASON =
  "This gateway runs on localhost:8976, so a hosted mediator can't fetch a did:web or did:webvh from it. Use did:peer, or run the gateway on a public domain.";
const SOFT_REASON =
  "This gateway's DIDs are on 192.168.1.20:8976, a local-network address a hosted mediator usually can't reach. Use did:peer unless the mediator is on the same network.";

type Props = Partial<React.ComponentProps<typeof EnterDetailsStep>>;

const renderStep = (props: Props = {}) =>
  render(
    <EnterDetailsStep onCreate={jest.fn()} onBack={jest.fn()} onCancel={jest.fn()} {...props} />
  );

const didMethodSelect = async () =>
  (await screen.findByTestId('connection-point-did-method-select')) as HTMLSelectElement;

const option = (name: RegExp) => screen.getByRole('option', { name }) as HTMLOptionElement;

describe('EnterDetailsStep DID method', () => {
  beforeEach(() => {
    get.mockReset().mockResolvedValue({
      data: [{ id: 'gw-1', name: 'This gateway', gateway_type: 'self' }],
    });
  });

  it('starts with Web when the gateway cannot say where its DIDs live', async () => {
    renderStep();

    expect(await didMethodSelect()).toHaveValue('web');
    expect(option(/did:web\)/).disabled).toBe(false);
    expect(screen.queryByTestId('did-method-local-host-reason')).not.toBeInTheDocument();
    expect(
      screen.getByText('The DID method used to generate the identity for this connection point.')
    ).toBeInTheDocument();
  });

  it('starts with Web on a gateway with public DIDs', async () => {
    renderStep({ didMethodSupport: publicHost, mediatorEndpointIsLocal: false });

    expect(await didMethodSelect()).toHaveValue('web');
    expect(option(/did:webvh/).disabled).toBe(false);
  });

  it('starts with Peer and disables Web and WebVH, saying why, for a hosted mediator', async () => {
    renderStep({ didMethodSupport: localHost, mediatorEndpointIsLocal: false });

    const select = await didMethodSelect();
    expect(select).toHaveValue('peer');
    expect(option(/did:web\)/).disabled).toBe(true);
    expect(option(/did:webvh/).disabled).toBe(true);
    expect(option(/did:peer/).disabled).toBe(false);
    const reason = screen.getByTestId('did-method-local-host-reason');
    expect(reason).toHaveTextContent(REASON);
    expect(select.getAttribute('aria-describedby')?.split(' ')).toContain(reason.id);
  });

  it('starts with Peer on a private host but keeps Web and WebVH, with the softer hint, for a hosted mediator', async () => {
    renderStep({ didMethodSupport: privateHost, mediatorEndpointIsLocal: false });

    const select = await didMethodSelect();
    expect(select).toHaveValue('peer');
    expect(option(/did:web\)/).disabled).toBe(false);
    expect(option(/did:webvh/).disabled).toBe(false);
    expect(screen.queryByTestId('did-method-local-host-reason')).not.toBeInTheDocument();

    fireEvent.change(select, { target: { value: 'web' } });
    expect(select).toHaveValue('web');
    const reason = screen.getByTestId('did-method-local-host-reason');
    expect(reason).toHaveTextContent(SOFT_REASON);
    expect(select.getAttribute('aria-describedby')?.split(' ')).toContain(reason.id);
  });

  it('keeps a method picked earlier on a private host with a hosted mediator', async () => {
    renderStep({
      didMethodSupport: privateHost,
      mediatorEndpointIsLocal: false,
      initialDidMethod: 'webvh',
    });

    expect(await didMethodSelect()).toHaveValue('webvh');
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(SOFT_REASON);
  });

  it('starts with Peer but keeps Web and WebVH for a local mediator', async () => {
    renderStep({ didMethodSupport: localHost, mediatorEndpointIsLocal: true });

    const select = await didMethodSelect();
    expect(select).toHaveValue('peer');
    expect(option(/did:web\)/).disabled).toBe(false);
    expect(option(/did:webvh/).disabled).toBe(false);

    fireEvent.change(select, { target: { value: 'webvh' } });
    expect(select).toHaveValue('webvh');
    expect(screen.queryByTestId('did-method-local-host-reason')).not.toBeInTheDocument();
  });

  it('disables only Web on a localhost name for a local mediator, saying why', async () => {
    renderStep({
      didMethodSupport: { ...localHost, did_web_unresolvable: true },
      mediatorEndpointIsLocal: true,
      initialDidMethod: 'web',
    });

    const select = await didMethodSelect();
    expect(select).toHaveValue('peer');
    expect(option(/did:web\)/).disabled).toBe(true);
    expect(option(/did:webvh/).disabled).toBe(false);
    const reason = screen.getByTestId('did-method-web-reason');
    expect(reason).toHaveTextContent('a did:web is always fetched over HTTPS');
    expect(select.getAttribute('aria-describedby')?.split(' ')).toContain(reason.id);

    fireEvent.change(select, { target: { value: 'webvh' } });
    expect(select).toHaveValue('webvh');
  });

  it('shows only the hosted-mediator reason on a localhost name with a hosted mediator', async () => {
    renderStep({
      didMethodSupport: { ...localHost, did_web_unresolvable: true },
      mediatorEndpointIsLocal: false,
    });

    await didMethodSelect();
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(REASON);
    expect(screen.queryByTestId('did-method-web-reason')).not.toBeInTheDocument();
  });

  it('keeps a method picked earlier over the default', async () => {
    renderStep({
      didMethodSupport: localHost,
      mediatorEndpointIsLocal: true,
      initialDidMethod: 'web',
    });

    expect(await didMethodSelect()).toHaveValue('web');
  });

  it('turns a method picked earlier to Peer once the mediator is hosted, and says why', async () => {
    renderStep({
      didMethodSupport: localHost,
      mediatorEndpointIsLocal: false,
      initialDidMethod: 'webvh',
    });

    expect(await didMethodSelect()).toHaveValue('peer');
    expect(option(/did:webvh/).disabled).toBe(true);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(REASON);
  });

  it('creates with the method it shows', async () => {
    const onCreate = jest.fn();
    renderStep({ onCreate, didMethodSupport: localHost, mediatorEndpointIsLocal: false });
    await didMethodSelect();

    fireEvent.change(screen.getByLabelText(/Connection Point Name/), {
      target: { value: 'Partner link' },
    });
    fireEvent.click(screen.getByTestId('wizard-next'));

    await waitFor(() => expect(onCreate).toHaveBeenCalled());
    expect(onCreate.mock.calls[0][5]).toBe('peer');
  });

  describe('while the DID methods load', () => {
    const fillName = () =>
      fireEvent.change(screen.getByLabelText(/Connection Point Name/), {
        target: { value: 'Partner link' },
      });

    it('commits no default and keeps Next disabled', async () => {
      const onCreate = jest.fn();
      renderStep({ onCreate, didMethodLoading: true, mediatorEndpointIsLocal: false });

      const select = await didMethodSelect();
      expect(select).toHaveValue('');
      expect(select).toHaveAttribute('aria-busy', 'true');
      expect(screen.getByRole('option', { name: /Checking which DID methods/ })).toBeDisabled();
      expect(screen.getByTestId('wizard-next')).toBeDisabled();

      fillName();
      fireEvent.click(screen.getByTestId('wizard-next'));
      expect(onCreate).not.toHaveBeenCalled();
    });

    it('starts with Peer when the recommendation arrives after render', async () => {
      const onCreate = jest.fn();
      const { rerender } = renderStep({ onCreate, didMethodLoading: true });
      await didMethodSelect();

      rerender(
        <EnterDetailsStep
          onCreate={onCreate}
          onBack={jest.fn()}
          onCancel={jest.fn()}
          didMethodSupport={localHost}
          didMethodLoading={false}
          mediatorEndpointIsLocal={false}
        />
      );

      const select = await didMethodSelect();
      expect(select).toHaveValue('peer');
      expect(screen.queryByRole('option', { name: /Checking which DID methods/ })).toBeNull();
      expect(screen.getByTestId('wizard-next')).toBeEnabled();
      fillName();
      fireEvent.click(screen.getByTestId('wizard-next'));
      await waitFor(() => expect(onCreate).toHaveBeenCalled());
      expect(onCreate.mock.calls[0][5]).toBe('peer');
    });

    it('falls back to Web once the request failed', async () => {
      const { rerender } = renderStep({ didMethodLoading: true });
      await didMethodSelect();

      rerender(
        <EnterDetailsStep
          onCreate={jest.fn()}
          onBack={jest.fn()}
          onCancel={jest.fn()}
          didMethodSupport={null}
          didMethodLoading={false}
        />
      );

      expect(await didMethodSelect()).toHaveValue('web');
      expect(screen.getByTestId('wizard-next')).toBeEnabled();
    });

    it('keeps a method picked earlier, and still waits before Next', async () => {
      renderStep({ didMethodLoading: true, initialDidMethod: 'webvh' });

      expect(await didMethodSelect()).toHaveValue('webvh');
      expect(screen.getByTestId('wizard-next')).toBeDisabled();
    });
  });
});
