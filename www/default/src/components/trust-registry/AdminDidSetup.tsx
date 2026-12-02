import React from 'react';
import { CopyButton } from '../shared/CopyButton';
import { adminDidsLine } from './registryDetails';

interface AdminDidSetupProps {
  ourDid: string;
}

/**
 * What a registry operator does so the registry accepts this gateway's DID as
 * one of its admin DIDs: the `ADMIN_DIDS` entry to add, and when
 * `ADMIN_AUTHORITIES` is needed too.
 */
const AdminDidSetup: React.FC<AdminDidSetupProps> = ({ ourDid }) => (
  <div
    className="alert alert-info text-start mb-0"
    role="note"
    data-testid="trust-registry-admin-did-setup"
  >
    <strong>
      <i className="fas fa-user-shield me-2" aria-hidden="true"></i>
      For the registry operator
    </strong>
    <ol className="mb-2 mt-2 ps-3">
      <li>
        Add this gateway&apos;s DID to <code>ADMIN_DIDS</code> (a comma-separated list) in the
        registry&apos;s environment:
        <div className="d-flex align-items-center mt-1">
          <code className="text-break" data-testid="trust-registry-admin-dids-line">
            {adminDidsLine(ourDid)}
          </code>
          <CopyButton
            text={ourDid}
            title="Copy this gateway's DID"
            data-testid="trust-registry-admin-did-copy-button"
          />
        </div>
      </li>
      <li>
        If this gateway records under authorities other than its own DID, list them for this DID in{' '}
        <code>ADMIN_AUTHORITIES</code>, a JSON object of admin DID to authority DIDs.
      </li>
      <li>Restart the registry, which reads both only when it starts.</li>
    </ol>
    <div className="small">
      Then use <strong>Check access</strong> on the registry&apos;s page to confirm the registry
      lists this DID.
    </div>
  </div>
);

export default AdminDidSetup;
