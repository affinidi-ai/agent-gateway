import React from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import TargetAuthSecretField from '../TargetAuthSecretField';
import { CREATE_TIMEOUT_MS } from '../../../../shared/NewSecretDialog';
import { SurfaceMetaProvider, type SurfaceMetaValue } from '../../../SurfaceMetaContext';
import { ApiError, apiClient } from '../../../../../api';
import { showUndoToast } from '../../../../../utils/toaster';

jest.mock('../../../../../api', () => {
  class MockApiError extends Error {
    readonly status: number;
    constructor(message: string, status: number) {
      super(message);
      this.status = status;
    }
  }
  return { apiClient: { get: jest.fn(), post: jest.fn() }, ApiError: MockApiError };
});

let mockCanEditSecrets = true;
jest.mock('../../../../../context/PermissionsContext', () => ({
  useOptionalPermissions: () => ({
    hasPermission: (feature: string) => feature === 'secrets.edit' && mockCanEditSecrets,
  }),
}));

const get = apiClient.get as jest.Mock;
const post = apiClient.post as jest.Mock;

const secrets = [
  {
    id: '1',
    name: 'Choose mission MCP key',
    secret_id: 'choose_mission_mcp_key',
    tenant_id: 'acme',
  },
  { id: '2', name: 'Partner billing token', secret_id: 'partner_billing_token', tenant_id: 'acme' },
  { id: '3', name: 'Wide key', secret_id: 'wide_key' },
  { id: '4', name: 'Other key', secret_id: 'other_key', tenant_id: 'other' },
];

function setupField(
  props: { value?: string; error?: string; secretType?: string } = {},
  tenantId: string | null = 'acme'
) {
  const onChange = jest.fn();
  render(
    <SurfaceMetaProvider value={{ tenantId } as unknown as SurfaceMetaValue}>
      <TargetAuthSecretField
        value={props.value ?? ''}
        onChange={onChange}
        error={props.error}
        secretType={props.secretType}
      />
    </SurfaceMetaProvider>
  );
  return onChange;
}

const optionTexts = () =>
  within(screen.getByTestId('transit-point-target-auth-secret'))
    .getAllByRole('option')
    .map(option => option.textContent);

beforeEach(() => {
  get.mockReset();
  post.mockReset();
  mockCanEditSecrets = true;
});

describe('TargetAuthSecretField', () => {
  it('lists the surface tenant secrets by name and id and saves the secret id', async () => {
    get.mockResolvedValue({ data: secrets });
    const onChange = setupField();
    await screen.findByText('Choose mission MCP key (choose_mission_mcp_key)');
    expect(get).toHaveBeenCalledWith('/secrets/');
    expect(optionTexts()).toEqual([
      '-- Select a secret --',
      'Choose mission MCP key (choose_mission_mcp_key)',
      'Partner billing token (partner_billing_token)',
    ]);
    fireEvent.change(screen.getByTestId('transit-point-target-auth-secret'), {
      target: { value: 'partner_billing_token' },
    });
    expect(onChange).toHaveBeenCalledWith('partner_billing_token');
    expect(screen.getByText(/Don’t see the one you need\?/)).toBeInTheDocument();
    expect(screen.getByTestId('transit-point-target-auth-secret-add-button')).toHaveTextContent(
      'Add secret'
    );
  });

  it('shows the loading state until the list arrives', async () => {
    let resolve: (value: { data: typeof secrets }) => void = () => {};
    get.mockReturnValue(new Promise(r => (resolve = r)));
    setupField();
    const select = screen.getByTestId('transit-point-target-auth-secret');
    expect(select).toBeDisabled();
    expect(optionTexts()).toEqual(['-- Loading secrets... --']);
    expect(screen.queryByTestId('transit-point-target-auth-secret-refresh')).toBeNull();
    resolve({ data: secrets });
    await waitFor(() => expect(select).not.toBeDisabled());
  });

  it('offers Add secret when no secrets exist yet', async () => {
    get.mockResolvedValue({ data: [] });
    setupField();
    expect(await screen.findByText(/No secrets configured yet\./)).toBeInTheDocument();
    expect(screen.getByTestId('transit-point-target-auth-secret-add-button')).toHaveTextContent(
      'Add secret'
    );
    expect(screen.getByTestId('transit-point-target-auth-secret-refresh')).toBeInTheDocument();
  });

  it('reloads the list when refreshed, keeping the field usable', async () => {
    get.mockResolvedValueOnce({ data: secrets.slice(1) });
    setupField();
    const refresh = await screen.findByTestId('transit-point-target-auth-secret-refresh');
    expect(optionTexts()).not.toContain('Choose mission MCP key (choose_mission_mcp_key)');
    get.mockResolvedValueOnce({ data: secrets });
    fireEvent.click(refresh);
    expect(
      await screen.findByText('Choose mission MCP key (choose_mission_mcp_key)')
    ).toBeInTheDocument();
    expect(get).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId('transit-point-target-auth-secret')).not.toBeDisabled();
  });

  it('keeps a deleted stored secret visible as not found, with a warning', async () => {
    get.mockResolvedValue({ data: secrets.slice(1) });
    setupField({ value: 'choose_mission_mcp_key' });
    expect(await screen.findByText('choose_mission_mcp_key (not found)')).toBeInTheDocument();
    expect(screen.getByTestId('transit-point-target-auth-secret')).toHaveValue(
      'choose_mission_mcp_key'
    );
    expect(screen.getByTestId('transit-point-target-auth-secret-missing')).toHaveTextContent(
      'This secret no longer exists. Pick another one; saving will fail until you do.'
    );
  });

  it('labels a stored appliance-wide secret and explains it in full below the field', async () => {
    get.mockResolvedValue({ data: secrets });
    setupField({ value: 'wide_key' });
    expect(
      await screen.findByText('Wide key (wide_key, appliance-wide, stops working when enforced)')
    ).toBeInTheDocument();
    expect(screen.getByTestId('transit-point-target-auth-secret-outside-tenant')).toHaveTextContent(
      'This secret is appliance-wide. It stops working when tenant isolation is enforced; pick one from this surface’s tenant.'
    );
    expect(screen.queryByTestId('transit-point-target-auth-secret-missing')).toBeNull();
  });

  it('explains a stored secret from another tenant', async () => {
    get.mockResolvedValue({ data: secrets });
    setupField({ value: 'other_key' });
    expect(
      await screen.findByTestId('transit-point-target-auth-secret-outside-tenant')
    ).toHaveTextContent('This secret belongs to another tenant, so the gateway refuses it.');
  });

  it('says the list failed to load and lets the user try again', async () => {
    get.mockRejectedValueOnce(new ApiError('Server error', 500));
    setupField({ value: 'choose_mission_mcp_key' });
    expect(
      await screen.findByTestId('transit-point-target-auth-secret-load-error')
    ).toHaveTextContent('Couldn’t load secrets.');
    expect(screen.getByTestId('transit-point-target-auth-secret')).toHaveValue(
      'choose_mission_mcp_key'
    );
    expect(screen.queryByTestId('transit-point-target-auth-secret-refresh')).toBeNull();
    expect(screen.queryByText(/No secrets configured yet/)).toBeNull();
    expect(screen.getByTestId('transit-point-target-auth-secret-add-button')).toBeInTheDocument();
    get.mockResolvedValueOnce({ data: secrets });
    fireEvent.click(screen.getByTestId('transit-point-target-auth-secret-retry'));
    expect(
      await screen.findByTestId('transit-point-target-auth-secret-refresh')
    ).toBeInTheDocument();
    expect(screen.queryByTestId('transit-point-target-auth-secret-load-error')).toBeNull();
  });

  it('says who can help when the user may not view secrets', async () => {
    get.mockRejectedValue(new ApiError('Forbidden', 403));
    setupField({ value: 'choose_mission_mcp_key' });
    expect(await screen.findByTestId('transit-point-target-auth-secret-denied')).toHaveTextContent(
      'You don’t have access to secrets. Ask an administrator.'
    );
    expect(screen.getByTestId('transit-point-target-auth-secret')).toHaveValue(
      'choose_mission_mcp_key'
    );
    expect(screen.queryByTestId('transit-point-target-auth-secret-refresh')).toBeNull();
    expect(screen.queryByTestId('transit-point-target-auth-secret-retry')).toBeNull();
    expect(screen.getByTestId('transit-point-target-auth-secret-add-button')).toBeInTheDocument();
  });

  it('says only once to ask an administrator when the user may neither view nor add secrets', async () => {
    mockCanEditSecrets = false;
    get.mockRejectedValue(new ApiError('Forbidden', 403));
    setupField();
    expect(await screen.findByTestId('transit-point-target-auth-secret-denied')).toHaveTextContent(
      'You don’t have access to secrets. Ask an administrator.'
    );
    expect(screen.queryByTestId('transit-point-target-auth-secret-add-button-denied')).toBeNull();
    expect(screen.getAllByText(/Ask an administrator/)).toHaveLength(1);
  });

  it('shows the save error it is given', async () => {
    get.mockResolvedValue({ data: secrets });
    setupField({ error: 'Pick the secret whose value authenticates this Transit Point.' });
    expect(await screen.findByTestId('transit-point-target-auth-secret-error')).toHaveTextContent(
      'Pick the secret whose value authenticates this Transit Point.'
    );
    expect(screen.getByTestId('transit-point-target-auth-secret')).toHaveClass('is-invalid');
  });

  describe('Add secret', () => {
    const dialog = 'transit-point-target-auth-secret-add-button-dialog';

    async function openDialog(props: { secretType?: string } = {}) {
      get.mockResolvedValue({ data: secrets });
      const onChange = setupField(props);
      fireEvent.click(await screen.findByTestId('transit-point-target-auth-secret-add-button'));
      await screen.findByTestId(dialog);
      return onChange;
    }

    it('creates the secret in place, in the surface tenant with the preset type, and selects it', async () => {
      const onChange = await openDialog({ secretType: 'Token' });
      await waitFor(() => expect(screen.getByTestId(`${dialog}-type`)).toHaveValue('Token'));
      fireEvent.change(screen.getByTestId(`${dialog}-name`), {
        target: { value: 'Billing token' },
      });
      expect(screen.getByTestId(`${dialog}-id`)).toHaveValue('billing_token');
      fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 's3cret' } });
      expect(screen.getByTestId(`${dialog}-value`)).toHaveAttribute('type', 'password');
      const created = {
        id: '5',
        name: 'Billing token',
        secret_id: 'billing_token',
        tenant_id: 'acme',
      };
      post.mockResolvedValue({ data: created });
      get.mockResolvedValue({ data: [...secrets, created] });
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));

      await waitFor(() => expect(onChange).toHaveBeenCalledWith('billing_token'));
      expect(post).toHaveBeenCalledWith('/secrets/new', {
        name: 'Billing token',
        secret_id: 'billing_token',
        value: 's3cret',
        secret_type: 'Token',
        tags: [],
        tenant_id: 'acme',
      });
      await waitFor(() => expect(screen.queryByTestId(dialog)).toBeNull());
      expect(await screen.findByText('Billing token (billing_token)')).toBeInTheDocument();
    });

    it('lists the created secret at once, never as not found, while the list is read again', async () => {
      const onChange = jest.fn();
      get.mockResolvedValue({ data: secrets });
      function Picker() {
        const [value, setValue] = React.useState('');
        return (
          <SurfaceMetaProvider value={{ tenantId: 'acme' } as unknown as SurfaceMetaValue}>
            <TargetAuthSecretField
              value={value}
              onChange={next => {
                onChange(next);
                setValue(next);
              }}
            />
          </SurfaceMetaProvider>
        );
      }
      render(<Picker />);
      fireEvent.click(await screen.findByTestId('transit-point-target-auth-secret-add-button'));
      fireEvent.change(await screen.findByTestId(`${dialog}-name`), {
        target: { value: 'Billing token' },
      });
      fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'v' } });
      post.mockResolvedValue({
        data: { id: '5', name: 'Billing token', secret_id: 'billing_token', tenant_id: 'acme' },
      });
      get.mockReturnValue(new Promise(() => undefined));
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));

      await waitFor(() =>
        expect(screen.getByTestId('transit-point-target-auth-secret')).toHaveValue('billing_token')
      );
      expect(onChange).toHaveBeenCalledWith('billing_token');
      expect(screen.getByText('Billing token (billing_token)')).toBeInTheDocument();
      expect(screen.queryByTestId('transit-point-target-auth-secret-missing')).toBeNull();
    });

    it('keeps the dialog open with the gateway message when creation is refused', async () => {
      const onChange = await openDialog();
      fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: 'Wide key' } });
      fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'v' } });
      post.mockRejectedValue(new Error("A secret with secret_id 'wide_key' already exists"));
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));

      expect(await screen.findByTestId(`${dialog}-error`)).toHaveTextContent(
        "A secret with secret_id 'wide_key' already exists"
      );
      expect(screen.getByTestId(dialog)).toBeInTheDocument();
      expect(onChange).not.toHaveBeenCalled();
    });

    it('keeps the line breaks of a value pasted while it is shown', async () => {
      await openDialog();
      fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: 'Partner CA' } });
      fireEvent.click(screen.getByTestId(`${dialog}-reveal-checkbox`));
      const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
      expect(screen.getByTestId(`${dialog}-value`).tagName).toBe('TEXTAREA');
      fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: pem } });
      post.mockResolvedValue({ data: { id: '6', name: 'Partner CA', secret_id: 'partner_ca' } });
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));

      await waitFor(() =>
        expect(post).toHaveBeenCalledWith('/secrets/new', expect.objectContaining({ value: pem }))
      );
    });

    it('lets the user leave when the gateway does not answer, and rereads the list', async () => {
      const onChange = await openDialog();
      fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: 'Slow key' } });
      fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'v' } });
      post.mockReturnValue(new Promise(() => undefined));
      const reads = get.mock.calls.length;
      jest.useFakeTimers();
      try {
        fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
        expect(screen.getByTestId(`${dialog}-cancel-button`)).toBeDisabled();
        expect(screen.getByTestId(`${dialog}-name`)).toBeDisabled();
        expect(screen.getByTestId(`${dialog}-value`)).toBeDisabled();
        await act(async () => {
          jest.advanceTimersByTime(CREATE_TIMEOUT_MS);
        });
      } finally {
        jest.useRealTimers();
      }

      expect(await screen.findByTestId(`${dialog}-error`)).toHaveTextContent(
        'The gateway didn’t answer in time. The secret may still be created'
      );
      expect(screen.getByTestId(`${dialog}-cancel-button`)).not.toBeDisabled();
      expect(screen.getByTestId(`${dialog}-create-button`)).toBeDisabled();
      expect(screen.getByTestId(`${dialog}-name`)).not.toBeDisabled();
      expect(get.mock.calls.length).toBeGreaterThan(reads);
      expect(onChange).not.toHaveBeenCalled();
    });

    async function timeOut(answer: Promise<unknown>) {
      fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: 'Slow key' } });
      fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'v' } });
      post.mockReturnValue(answer);
      jest.useFakeTimers();
      try {
        fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
        await act(async () => {
          jest.advanceTimersByTime(CREATE_TIMEOUT_MS);
        });
      } finally {
        jest.useRealTimers();
      }
      await screen.findByText(/didn’t answer in time/);
    }

    it('sends no second create until the first one answers, then allows a retry if it failed', async () => {
      await openDialog();
      let fail: (error: Error) => void = () => undefined;
      await timeOut(new Promise((_, reject) => (fail = reject)));
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
      fireEvent.keyDown(screen.getByTestId(`${dialog}-name`), { key: 's', metaKey: true });
      expect(post).toHaveBeenCalledTimes(1);

      await act(async () => fail(new Error('Gateway unavailable')));
      expect(screen.getByTestId(`${dialog}-error`)).toHaveTextContent('Gateway unavailable');
      expect(screen.getByTestId(`${dialog}-create-button`)).not.toBeDisabled();
    });

    it('says when a create that timed out has gone through, and selects nothing', async () => {
      const onChange = await openDialog();
      let succeed: (value: unknown) => void = () => undefined;
      await timeOut(new Promise(resolve => (succeed = resolve)));
      const created = { id: '7', name: 'Slow key', secret_id: 'slow_key', tenant_id: 'acme' };
      get.mockResolvedValue({ data: [...secrets, created] });
      await act(async () => succeed({ data: created }));

      expect(screen.getByTestId(`${dialog}-created`)).toHaveTextContent(
        'The gateway has now created "Slow key". Close this dialog and pick it from the list.'
      );
      expect(screen.queryByTestId(`${dialog}-error`)).toBeNull();
      expect(screen.getByTestId(`${dialog}-create-button`)).toBeDisabled();
      expect(screen.getByText('Slow key (slow_key)')).toBeInTheDocument();
      expect(onChange).not.toHaveBeenCalled();
    });

    describe('after the list failed to load', () => {
      async function openDialogAfterFailure() {
        get.mockRejectedValueOnce(new ApiError('Server error', 500));
        const onChange = setupField();
        fireEvent.click(await screen.findByTestId('transit-point-target-auth-secret-add-button'));
        fireEvent.change(await screen.findByTestId(`${dialog}-name`), {
          target: { value: 'Partner key' },
        });
        return onChange;
      }

      it('keeps the dialog and what was typed when the window regains focus', async () => {
        await openDialogAfterFailure();
        let resolve: (value: { data: typeof secrets }) => void = () => {};
        get.mockReturnValue(new Promise(r => (resolve = r)));
        fireEvent.focus(window);
        await waitFor(() =>
          expect(screen.getByTestId('transit-point-target-auth-secret-retry')).toBeDisabled()
        );
        expect(screen.getByTestId(`${dialog}-name`)).toHaveValue('Partner key');

        await act(async () => resolve({ data: secrets }));
        expect(screen.getByTestId(`${dialog}-name`)).toHaveValue('Partner key');
        expect(
          screen.getByText('Choose mission MCP key (choose_mission_mcp_key)')
        ).toBeInTheDocument();
      });

      it('keeps the timeout warning on screen while the list is read again', async () => {
        await openDialogAfterFailure();
        fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'v' } });
        post.mockReturnValue(new Promise(() => undefined));
        get.mockReturnValue(new Promise(() => undefined));
        jest.useFakeTimers();
        try {
          fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
          await act(async () => {
            jest.advanceTimersByTime(CREATE_TIMEOUT_MS);
          });
        } finally {
          jest.useRealTimers();
        }

        expect(await screen.findByTestId(`${dialog}-error`)).toHaveTextContent(
          'The gateway didn’t answer in time. The secret may still be created'
        );
        expect(get.mock.calls.length).toBeGreaterThan(1);
      });
    });

    it('sends nothing until a name and a value are entered', async () => {
      await openDialog();
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
      expect(await screen.findByTestId(`${dialog}-error`)).toHaveTextContent(
        'Enter a name for the secret.'
      );
      fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: 'Key' } });
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
      expect(await screen.findByTestId(`${dialog}-error`)).toHaveTextContent(
        'Enter the secret value.'
      );
      expect(post).not.toHaveBeenCalled();
    });

    it('keeps the page shortcuts from acting while the dialog is open', async () => {
      await openDialog();
      const pageKeys = jest.fn();
      window.addEventListener('keydown', pageKeys);
      fireEvent.keyDown(screen.getByTestId(`${dialog}-name`), { key: 's', metaKey: true });
      fireEvent.keyDown(screen.getByTestId(`${dialog}-name`), { key: 'z', metaKey: true });
      window.removeEventListener('keydown', pageKeys);
      expect(pageKeys).not.toHaveBeenCalled();
    });

    it('keeps the undo toast’s U from acting behind it, and still closes on Escape', async () => {
      await openDialog();
      const onUndo = jest.fn();
      const dismissToast = showUndoToast({ onUndo, duration: 60000 });
      try {
        const cancel = screen.getByTestId(`${dialog}-cancel-button`);
        act(() => cancel.focus());
        expect(cancel).toHaveFocus();
        fireEvent.keyDown(cancel, { key: 'u' });
        expect(onUndo).not.toHaveBeenCalled();
        fireEvent.keyDown(cancel, {
          key: 'Escape',
          keyCode: 27,
        });
        await waitFor(() => expect(screen.queryByTestId(dialog)).toBeNull());
      } finally {
        dismissToast();
      }
    });

    it('closes from its × button, which is hidden while a create is sent', async () => {
      await openDialog();
      fireEvent.change(screen.getByTestId(`${dialog}-name`), { target: { value: 'Key' } });
      fireEvent.change(screen.getByTestId(`${dialog}-value`), { target: { value: 'v' } });
      post.mockReturnValue(new Promise(() => undefined));
      fireEvent.click(screen.getByTestId(`${dialog}-create-button`));
      expect(screen.queryByTestId(`${dialog}-close-button`)).toBeNull();
      cleanup();

      await openDialog();
      fireEvent.click(screen.getByTestId(`${dialog}-close-button`));
      await waitFor(() => expect(screen.queryByTestId(dialog)).toBeNull());
      expect(post).toHaveBeenCalledTimes(1);
    });

    it('says who can add a secret when the user may not create one', async () => {
      mockCanEditSecrets = false;
      get.mockResolvedValue({ data: secrets });
      setupField();
      expect(
        await screen.findByTestId('transit-point-target-auth-secret-add-button-denied')
      ).toHaveTextContent('Ask an administrator to add one.');
      expect(screen.queryByTestId('transit-point-target-auth-secret-add-button')).toBeNull();
    });
  });

  it('lists a secret created in another tab when the window regains focus', async () => {
    get.mockResolvedValueOnce({ data: secrets.slice(1) });
    setupField();
    await screen.findByText('Partner billing token (partner_billing_token)');
    expect(optionTexts()).not.toContain('Choose mission MCP key (choose_mission_mcp_key)');
    get.mockResolvedValueOnce({ data: secrets });
    fireEvent.focus(window);
    expect(
      await screen.findByText('Choose mission MCP key (choose_mission_mcp_key)')
    ).toBeInTheDocument();
  });

  it('keeps the list when a read on focus fails', async () => {
    get.mockResolvedValueOnce({ data: secrets });
    setupField();
    await screen.findByText('Partner billing token (partner_billing_token)');
    get.mockRejectedValueOnce(new ApiError('Server error', 500));
    fireEvent.focus(window);
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.getByTestId('transit-point-target-auth-secret-refresh')).not.toBeDisabled()
    );
    expect(screen.queryByTestId('transit-point-target-auth-secret-load-error')).toBeNull();
    expect(optionTexts()).toContain('Partner billing token (partner_billing_token)');
  });
});
