import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { DidcommPqcPrompt, NEEDS_WEBVH_DOMAIN_MESSAGE, formatPeerWait } from '../DidcommPqcPrompt';
import { apiClient } from '../../../api';
import { showToast } from '../../../utils/toaster';

jest.mock('../../../api', () => ({ apiClient: { fetch: jest.fn() } }));
jest.mock('../../../utils/toaster', () => ({ showToast: jest.fn() }));

const mockFetch = apiClient.fetch as jest.Mock;
const toast = showToast as jest.Mock;

const answer = (status: number, body: unknown) =>
  Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    text: () => Promise.resolve(typeof body === 'string' ? body : JSON.stringify(body)),
    json: () => Promise.resolve(body),
  });

beforeEach(() => {
  mockFetch.mockReset();
  toast.mockReset();
});

describe('DidcommPqcPrompt', () => {
  it('shows nothing once the gateway publishes ML-KEM-1024, or to a user who cannot edit', () => {
    const { container, rerender } = render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'post_quantum' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );
    expect(container).toBeEmptyDOMElement();

    rerender(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit={false}
        onUpgraded={jest.fn()}
      />
    );
    expect(container).toBeEmptyDOMElement();
  });

  it('says ML-KEM is not yet supported for did:peer and did:key, with no prompt', () => {
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'needs_webvh_domain' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    expect(screen.getByTestId('gateway-didcomm-needs-webvh-gw-1')).toHaveTextContent(
      NEEDS_WEBVH_DOMAIN_MESSAGE
    );
    expect(screen.queryByTestId('gateway-didcomm-pqc-gw-1')).not.toBeInTheDocument();
  });

  it('does not open the row when its warning is clicked', async () => {
    const onRowClick = jest.fn();
    render(
      <div onClick={onRowClick}>
        <DidcommPqcPrompt
          gateway={{ id: 'gw-1', didcomm_key_agreement: 'needs_webvh_domain' }}
          canEdit
          onUpgraded={jest.fn()}
        />
      </div>
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-needs-webvh-gw-1'));

    expect(onRowClick).not.toHaveBeenCalled();
  });

  it('confirms with the cache delays, then adds the keys and reloads', async () => {
    const onUpgraded = jest.fn();
    mockFetch.mockReturnValue(
      answer(200, {
        gateway_id: 'gw-1',
        connection_points: [{ connection_point_id: 'cp-1', outcome: 'upgraded' }],
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={onUpgraded}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    expect(screen.getByTestId('gateway-didcomm-pqc-confirm-text-gw-1')).toHaveTextContent(
      /within a day, or longer if it caches DID documents longer, a mediator within 5 minutes/
    );
    expect(mockFetch).not.toHaveBeenCalled();

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() => expect(onUpgraded).toHaveBeenCalled());
    expect(mockFetch).toHaveBeenCalledWith('/api/v1/gateways/gw-1/didcomm/ml-kem', {
      method: 'POST',
    });
    expect(toast).toHaveBeenCalledWith('success', expect.stringContaining('DIDComm keys updated'));
  });

  it('formats the peer cache wait in hours, then days', () => {
    expect(formatPeerWait(300)).toBe('1 hour');
    expect(formatPeerWait(86400)).toBe('24 hours');
    expect(formatPeerWait(172800)).toBe('48 hours');
    expect(formatPeerWait(172801)).toBe('3 days');
    expect(formatPeerWait(604800)).toBe('7 days');
  });

  it('tells the operator how long peers may take, from the answer', async () => {
    mockFetch.mockReturnValue(
      answer(200, {
        connection_points: [{ connection_point_id: 'cp-1', outcome: 'upgraded' }],
        peer_cache_seconds: 259200,
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        'success',
        'DIDComm keys updated. Peers see them once their caches refresh, within 3 days.'
      )
    );
  });

  it('reads the per-point errors of a 500 answer and reloads', async () => {
    const onUpgraded = jest.fn();
    mockFetch.mockReturnValue(
      answer(500, {
        connection_points: [
          { connection_point_id: 'cp-1', error: 'the ML-KEM keys could not be added' },
        ],
        peer_cache_seconds: 86400,
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={onUpgraded}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith('error', 'cp-1: the ML-KEM keys could not be added')
    );
    expect(toast).not.toHaveBeenCalledWith('success', expect.anything());
  });

  it('says when the downgrade grace start was not recorded', async () => {
    mockFetch.mockReturnValue(
      answer(200, {
        connection_points: [
          {
            connection_point_id: 'cp-1',
            outcome: 'upgraded',
            grace_error: 'the downgrade grace start was not recorded',
          },
        ],
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        'error',
        expect.stringMatching(/cp-1: the downgrade grace start was not recorded, so peers/)
      )
    );
  });

  it('names each connection point that could not be updated', async () => {
    mockFetch.mockReturnValue(
      answer(200, {
        connection_points: [
          { connection_point_id: 'cp-1', outcome: 'upgraded' },
          { connection_point_id: 'cp-2', error: 'the ML-KEM keys could not be added' },
        ],
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith('error', 'cp-2: the ML-KEM keys could not be added')
    );
  });

  it('says when a connection point was updated but its listener did not restart', async () => {
    mockFetch.mockReturnValue(
      answer(200, {
        connection_points: [
          {
            connection_point_id: 'cp-1',
            outcome: 'upgraded',
            restart_error: 'the listener did not restart',
          },
        ],
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        'error',
        expect.stringMatching(/cp-1: .*did not restart\. Restart the gateway/)
      )
    );
    expect(toast).not.toHaveBeenCalledWith('success', expect.anything());
  });

  it('says when a connection point was updated but its DID copies were not all published', async () => {
    mockFetch.mockReturnValue(
      answer(200, {
        connection_points: [
          {
            connection_point_id: 'cp-1',
            outcome: 'upgraded',
            publish_error: 'the did:web form was not refreshed',
          },
        ],
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        'error',
        expect.stringMatching(
          /cp-1: .*not every copy.*\(the did:web form was not refreshed\)\. Send the update again \(POST \/v1\/gateways\/[^/]+\/didcomm\/ml-kem\) to republish them/
        )
      )
    );
    expect(toast).not.toHaveBeenCalledWith('success', expect.anything());
  });

  it('shows success, with a note, when a did:peer point was skipped beside an upgraded one', async () => {
    mockFetch.mockReturnValue(
      answer(200, {
        connection_points: [
          { connection_point_id: 'cp-1', outcome: 'upgraded' },
          { connection_point_id: 'cp-2', outcome: 'unsupported' },
        ],
      })
    );
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        'success',
        expect.stringMatching(
          /DIDComm keys updated\..* Skipped cp-2: ML-KEM is not yet supported for did:peer and did:key connection points\./
        )
      )
    );
    expect(toast).not.toHaveBeenCalledWith('error', expect.anything());
  });

  it('shows the refusal and keeps the confirmation open', async () => {
    mockFetch.mockReturnValue(answer(503, 'A Standby node does not change DID documents'));
    render(
      <DidcommPqcPrompt
        gateway={{ id: 'gw-1', didcomm_key_agreement: 'classical' }}
        canEdit
        onUpgraded={jest.fn()}
      />
    );

    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-gw-1'));
    await userEvent.click(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith('error', 'A Standby node does not change DID documents')
    );
    expect(screen.getByTestId('gateway-didcomm-pqc-confirm-gw-1')).toBeInTheDocument();
  });
});
