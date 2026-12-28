import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import ProfilePage from '../ProfilePage';
import { apiClient } from '../../api';

jest.mock('../../api', () => ({
  apiClient: {
    get: jest.fn(),
    put: jest.fn(),
    fetch: jest.fn(),
  },
}));

const mockedApi = apiClient as unknown as {
  get: jest.Mock;
  put: jest.Mock;
  fetch: jest.Mock;
};

const profile = {
  username: 'ada',
  user_id: 'user-1',
  role: 'user',
  status: 'approved',
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z',
};

function imageFile(name: string, type: string, size: number): File {
  return new File([new Uint8Array(size)], name, { type });
}

async function openProfilePage() {
  render(
    <MemoryRouter>
      <ProfilePage />
    </MemoryRouter>
  );
  return (await screen.findByLabelText('Upload Avatar')) as HTMLInputElement;
}

/** The headers of a refusal, as `Response.headers` gives them. */
function textHeaders(contentType: string) {
  return { get: (name: string) => (name.toLowerCase() === 'content-type' ? contentType : null) };
}

function avatarUploads(): unknown[][] {
  return mockedApi.fetch.mock.calls.filter(([url]) => url === '/api/v1/profile/avatar');
}

describe('ProfilePage avatar upload', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockedApi.get.mockResolvedValue({ data: profile });
    mockedApi.fetch.mockResolvedValue({ ok: true });
  });

  it('offers only the image types the gateway stores', async () => {
    const input = await openProfilePage();

    expect(input).toHaveAttribute('accept', 'image/png,image/jpeg,image/gif,image/webp');
    expect(screen.getByText('Max size: 2 MB. Formats: PNG, JPEG, GIF, WebP')).toBeInTheDocument();
  });

  it('refuses an SVG before uploading it', async () => {
    const input = await openProfilePage();

    await userEvent.upload(input, imageFile('logo.svg', 'image/svg+xml', 100), {
      applyAccept: false,
    });

    expect(
      await screen.findByText('Please select a PNG, JPEG, GIF or WebP image')
    ).toBeInTheDocument();
    expect(avatarUploads()).toHaveLength(0);
  });

  it('refuses an image over 2 MB before uploading it', async () => {
    const input = await openProfilePage();

    await userEvent.upload(input, imageFile('big.png', 'image/png', 2 * 1024 * 1024 + 1));

    expect(await screen.findByText('Image size must be 2 MB or less')).toBeInTheDocument();
    expect(avatarUploads()).toHaveLength(0);
  });

  it('uploads a PNG of up to 2 MB', async () => {
    const input = await openProfilePage();

    await userEvent.upload(input, imageFile('me.png', 'image/png', 2 * 1024 * 1024));

    await waitFor(() => expect(avatarUploads()).toHaveLength(1));
  });

  it.each([
    [400, 'Avatar must be a PNG, JPEG, GIF or WebP image'],
    [413, 'Avatar must be 2 MiB or smaller'],
  ])('shows why the gateway refused the upload with %i', async (status, reason) => {
    mockedApi.fetch.mockResolvedValue({
      ok: false,
      status,
      headers: textHeaders('text/plain; charset=utf-8'),
      text: async () => reason,
    });
    const input = await openProfilePage();

    await userEvent.upload(input, imageFile('me.png', 'image/png', 100));

    expect(await screen.findByText(reason)).toBeInTheDocument();
  });

  it('shows the size limit, not the page a proxy sent, when a proxy refuses the upload as too large', async () => {
    mockedApi.fetch.mockResolvedValue({
      ok: false,
      status: 413,
      headers: textHeaders('text/html'),
      text: async () => '<html><body><h1>413 Request Entity Too Large</h1></body></html>',
    });
    const input = await openProfilePage();

    await userEvent.upload(input, imageFile('me.png', 'image/png', 100));

    expect(await screen.findByText('Image size must be 2 MB or less')).toBeInTheDocument();
    expect(screen.queryByText(/Request Entity Too Large/)).not.toBeInTheDocument();
  });

  it('gives the generic message for a refusal whose body is not plain text', async () => {
    mockedApi.fetch.mockResolvedValue({
      ok: false,
      status: 400,
      headers: textHeaders('text/html'),
      text: async () => '<html><body>Bad Request</body></html>',
    });
    const input = await openProfilePage();

    await userEvent.upload(input, imageFile('me.png', 'image/png', 100));

    expect(await screen.findByText('Failed to upload avatar')).toBeInTheDocument();
    expect(screen.queryByText(/Bad Request/)).not.toBeInTheDocument();
  });

  it('gives no reason it was not sent for another refusal', async () => {
    mockedApi.fetch.mockResolvedValue({
      ok: false,
      status: 500,
      headers: textHeaders('text/plain; charset=utf-8'),
      text: async () => 'internal detail',
    });
    const input = await openProfilePage();

    await userEvent.upload(input, imageFile('me.png', 'image/png', 100));

    expect(await screen.findByText('Failed to upload avatar')).toBeInTheDocument();
    expect(screen.queryByText('internal detail')).not.toBeInTheDocument();
  });
});
