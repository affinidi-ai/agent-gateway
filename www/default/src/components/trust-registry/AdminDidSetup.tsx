import React from 'react';
import { CopyButton } from '../shared/CopyButton';

interface AdminDidSetupProps {
  adminDid: string;
  /** What to do once the operator is done, shown under the steps. */
  children?: React.ReactNode;
}

const ADMIN_DIDS_EXAMPLE = 'ADMIN_DIDS=<existing DIDs>,<this DID>';
const ADMIN_AUTHORITIES_EXAMPLE = 'ADMIN_AUTHORITIES={"<this DID>":["did:web:authority.example"]}';

/**
 * What a registry operator, and its mediator's administrator, do so the registry accepts this
 * gateway's admin DID. The DID is printed here once; the examples refer to it as `<this DID>`.
 */
const AdminDidSetup: React.FC<AdminDidSetupProps> = ({ adminDid, children }) => (
  <div
    className="alert alert-info text-start mb-0"
    role="note"
    data-testid="trust-registry-admin-did-setup"
  >
    <strong>
      <i className="fas fa-user-shield me-2" aria-hidden="true"></i>
      For the registry operator
    </strong>
    <div className="small mt-2">Gateway admin DID</div>
    <div className="d-flex align-items-start justify-content-between gap-2 border rounded px-2 py-1 mt-1">
      <code className="text-break" data-testid="trust-registry-admin-did">
        {adminDid}
      </code>
      <CopyButton
        text={adminDid}
        title="Copy this gateway's admin DID"
        aria-label="Copy this gateway's admin DID"
        data-testid="trust-registry-admin-did-copy-button"
      />
    </div>
    <ol className="mb-2 mt-2 ps-3">
      <li>
        Append this DID to <code>ADMIN_DIDS</code> (comma-separated) in the registry&apos;s
        environment; keep the DIDs already listed, for example{' '}
        <code className="text-break" data-testid="trust-registry-admin-dids-example">
          {ADMIN_DIDS_EXAMPLE}
        </code>
        .
      </li>
      <li>
        The registry accepts records only under this DID as their authority. If this gateway records
        under other authorities, such as an issuer whose Authority DID is another DID, list them for
        this DID in <code>ADMIN_AUTHORITIES</code>, a JSON object of admin DID to authority DIDs,
        for example{' '}
        <code className="text-break" data-testid="trust-registry-admin-authorities-example">
          {ADMIN_AUTHORITIES_EXAMPLE}
        </code>
        .
      </li>
      <li>Restart the registry, which reads both only when it starts.</li>
      <li data-testid="trust-registry-admin-did-mediator">
        The registry&apos;s mediator must admit this DID too: if it uses Explicit Allow, its
        administrator adds it.
      </li>
    </ol>
    {children && <div className="small">{children}</div>}
  </div>
);

export default AdminDidSetup;
