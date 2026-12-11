import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { acceptTerms, loadTermsStatus } from '../../termsApi';
import { DraftOwnerProvider } from '../../context/DraftOwnerContext';
import { listDrafts, writeDraft } from '../../utils/surfaceDrafts';
import TermsConsentPage from '.';

jest.mock('../../termsApi', () => ({
  ...jest.requireActual('../../termsApi'),
  acceptTerms: jest.fn(),
  loadTermsStatus: jest.fn(),
}));

const requirement = {
  terms_type: 'affinidi' as const,
  document_id: 'affinidi-terms',
  version_id: 'v1',
  version: '1',
  title: 'Affinidi Terms',
  url: 'https://example.com/terms',
};

beforeEach(() => {
  jest.resetAllMocks();
  (loadTermsStatus as jest.Mock).mockResolvedValue({
    consent_required: true,
    required_terms: [requirement],
  });
  (acceptTerms as jest.Mock).mockResolvedValue({ accepted: true });
});

test('requires every displayed term before recording acceptance', async () => {
  const onAccepted = jest.fn();
  render(<TermsConsentPage onAccepted={onAccepted} onLogout={jest.fn()} />);

  const checkbox = await screen.findByTestId('terms-consent-affinidi');
  const submit = screen.getByTestId('terms-consent-submit-button');
  expect(submit).toBeDisabled();

  fireEvent.click(checkbox);
  expect(submit).toBeEnabled();
  fireEvent.click(submit);

  await waitFor(() => expect(acceptTerms).toHaveBeenCalledWith([requirement]));
  await waitFor(() => expect(onAccepted).toHaveBeenCalledTimes(1));
});

test('signs out at once without drafts', async () => {
  const onLogout = jest.fn();
  render(
    <DraftOwnerProvider value="user-1">
      <TermsConsentPage onAccepted={jest.fn()} onLogout={onLogout} />
    </DraftOwnerProvider>
  );

  fireEvent.click(await screen.findByTestId('terms-consent-logout-button'));

  expect(onLogout).toHaveBeenCalledTimes(1);
  expect(screen.queryByTestId('sign-out-drafts-confirm')).not.toBeInTheDocument();
});

test('warns before Sign out deletes the drafts kept in this browser', async () => {
  localStorage.clear();
  writeDraft('user-1', {
    surfaceId: 'surface-1',
    name: 'Billing',
    snapshot: '{"payload":{}}',
    savedFingerprint: 'fingerprint',
    changeCount: 2,
    keptAt: '2026-12-11T06:00:00.000Z',
  });
  const onLogout = jest.fn();
  render(
    <DraftOwnerProvider value="user-1">
      <TermsConsentPage onAccepted={jest.fn()} onLogout={onLogout} />
    </DraftOwnerProvider>
  );

  fireEvent.click(await screen.findByTestId('terms-consent-logout-button'));

  expect(await screen.findByTestId('sign-out-drafts-confirm')).toHaveTextContent(
    '1 unsaved draft will be deleted'
  );
  expect(onLogout).not.toHaveBeenCalled();

  fireEvent.click(screen.getByTestId('sign-out-drafts-confirm-confirm'));

  expect(onLogout).toHaveBeenCalledTimes(1);
  expect(listDrafts('user-1')).toEqual([]);
});
