import React, { useEffect } from 'react';
import { Form } from 'react-bootstrap';
import FieldHelp from '../../../shared/FieldHelp';
import InfoBanner from '../../../shared/InfoBanner';
import { useOptionalSurfaceMeta } from '../../SurfaceMetaContext';
import ValueListField from '../_shared/ValueListField';
import type { ConfigPanelProps } from '../types';
import {
  resourceMissesRoute,
  resourceProblem,
  scopeListProblem,
  scopeProblem,
  suggestedResource,
  variantResource,
} from '../caller-auth/protectedResource';
import { readGatewayTokens } from './config';
import { matchTokenSources } from './tokenSources';
import { noTokenSource, useTokenSources, type SourceLoad } from './useTokenSources';
import WorkloadAgentRecorderSection from './WorkloadAgentRecorderSection';

const TEST_ID = 'gateway-tokens';
const STS_CLIENTS_PATH = '/credentials?tab=sts-clients';
const WORKLOAD_ISSUERS_PATH = '/credentials?tab=workload-issuers';
const FEATURE_FLAGS_PATH = '/settings?tab=admin';

type RowStatus = 'ready' | 'warning' | 'off';

const STATUS_ICON: Record<RowStatus, string> = {
  ready: 'fa-circle-check text-success',
  warning: 'fa-circle-exclamation text-warning',
  off: 'fa-circle-minus text-muted',
};

interface SourceRowProps {
  slug: string;
  title: string;
  status: RowStatus;
  statusLabel: string;
  message: React.ReactNode;
  action?: { label: string; href: string; slug: string };
}

/** One row of the token sources list, laid out like a Caller Context method row. */
const SourceRow: React.FC<SourceRowProps> = ({
  slug,
  title,
  status,
  statusLabel,
  message,
  action,
}) => {
  const rowId = `${TEST_ID}-source-${slug}`;
  return (
    <li className="list-group-item d-flex align-items-center gap-2" data-testid={rowId}>
      <i
        className={`fas ${STATUS_ICON[status]} fa-lg`}
        title={statusLabel}
        aria-label={statusLabel}
        data-testid={`${rowId}-status`}
      />
      <div className="flex-grow-1" style={{ minWidth: 0 }}>
        <div className="fw-bold">{title}</div>
        <small className="text-muted d-block text-break">{message}</small>
      </div>
      {action && (
        <a
          className="btn btn-sm btn-outline-primary rounded-pill text-nowrap"
          href={action.href}
          target="_blank"
          rel="noopener noreferrer"
          data-testid={`${rowId}-${action.slug}-link`}
        >
          {action.label} <span aria-hidden="true">↗</span>
        </a>
      )}
    </li>
  );
};

const names = (list: Array<{ name: string }>) => list.map(item => item.name).join(', ');

/** The status, label and message of one kind of token source for this resource. */
function sourceRow(
  load: SourceLoad,
  resource: string,
  scopes: readonly string[],
  kind: { noun: string; nobody: string }
): Pick<SourceRowProps, 'status' | 'statusLabel' | 'message'> {
  switch (load.state) {
    case 'loading':
      return { status: 'off', statusLabel: 'Loading', message: 'Loading…' };
    case 'denied':
      return {
        status: 'off',
        statusLabel: 'Not shown',
        message: `You can't view ${kind.noun}`,
      };
    case 'off':
      return {
        status: 'off',
        statusLabel: 'Off',
        message: 'Workload Authorization Grants are turned off',
      };
    case 'error':
      return {
        status: 'warning',
        statusLabel: 'Could not load',
        message: `Could not load the ${kind.noun}`,
      };
    case 'ready': {
      const match = matchTokenSources(load.sources, resource, scopes);
      const lacking = match.missingScopes.map(
        source => `${source.name} lists it without scope ${source.missing.join(', ')}`
      );
      const found =
        match.allowed.length > 0
          ? `${match.allowed.length} may get a token: ${names(match.allowed)}`
          : kind.nobody;
      return {
        status: match.allowed.length > 0 ? 'ready' : 'warning',
        statusLabel: match.allowed.length > 0 ? 'Ready' : 'None yet',
        message: [found, ...lacking].join('. '),
      };
    }
  }
}

/**
 * The Gateway Tokens panel: what the element means for STS clients and WAG
 * agents, whether the gateway has an MCP issuer and who can get a token for
 * this resource, each with a way to fix it, then the resource URL, which
 * starts as the Entry point URL, the scopes every token must carry, and
 * whether each new WAG agent is recorded in a trust registry. A variant view
 * shows the surface's setting read-only, since a variant takes tokens for its
 * own resource, the surface resource with `$<alias>`.
 */
const GatewayTokensPanel: React.FC<ConfigPanelProps> = ({
  config,
  updateFields,
  allNodes,
  hasAttemptedSave,
  replaceCommit,
  openFullscreenEditor,
}) => {
  const meta = useOptionalSurfaceMeta();
  const { resource, scopes } = readGatewayTokens(config);
  const accessPoint = allNodes?.find(n => n.type === 'access-point')?.config ?? {};
  const route: unknown = accessPoint.route;
  const suggested = suggestedResource(accessPoint.listen_address, route);
  const alias = meta?.activeVariantAlias;
  const locked = !!alias || !!meta?.readOnly;
  const tokenResource = alias && resource ? variantResource(resource, alias) : resource;
  const ownSources = useTokenSources(!meta?.tokenSources);
  const sources = meta?.tokenSources ?? ownSources;
  const { mcpIssuer, stsClients, workloadIssuers } = sources;

  useEffect(() => {
    if (resource || !suggested || locked) return;
    updateFields({ resource: suggested });
    replaceCommit?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const resourceErrors: string[] = [];
  if (hasAttemptedSave) {
    const problem = resource ? resourceProblem(resource) : 'Enter the resource URL';
    if (problem) resourceErrors.push(problem);
    else if (resourceMissesRoute(resource, route)) {
      resourceErrors.push(`The resource path must be the Access Point route: ${String(route)}`);
    }
  }
  const scopeError = hasAttemptedSave ? scopeListProblem(scopes) : null;

  const sts = sourceRow(stsClients, tokenResource, scopes, {
    noun: 'STS clients',
    nobody: 'None lists this resource in its Allowed Audiences',
  });
  const wag = sourceRow(workloadIssuers, tokenResource, scopes, {
    noun: 'workload issuers',
    nobody: 'None lists this resource among its MCP Access Points',
  });
  const nobody = noTokenSource(sources, tokenResource, scopes);

  return (
    <div data-testid={`${TEST_ID}-panel`}>
      <Form.Text className="text-muted d-block mb-1" style={{ fontSize: '10px' }}>
        Accepts the access tokens this gateway&apos;s MCP issuer issues for this Access Point,
        instead of checking callers itself. A request without a valid token is refused with{' '}
        <code>401</code>, or <code>403</code> when it lacks a required scope.
      </Form.Text>
      <InfoBanner
        title="What this means for STS clients and WAG agents"
        icon="fa-circle-info"
        testIdPrefix={TEST_ID}
        summary={
          <>
            <p>
              <strong>STS clients</strong> are apps and agents registered under Credentials › STS
              Clients, each with a client secret. A client exchanges a user&apos;s token (token
              exchange) or redeems an ID-JAG at the MCP issuer, and gets a token for this Access
              Point naming the user and the client acting for them. Its{' '}
              <strong>Allowed Audiences</strong> must list this Access Point&apos;s resource.
            </p>
            <p>
              <strong>WAG agents</strong> belong to an agent platform registered under Credentials ›
              Workload Issuers, such as Claude Managed Agents. An agent presents a Workload
              Authorization Grant its platform signed, with no secret, and gets a token naming the
              agent. The platform must list this resource among its{' '}
              <strong>MCP Access Points</strong>, and the <code>workload_authorization_grants</code>{' '}
              feature flag must be on.
            </p>
            <p className="mb-0">
              Either way the token is issued for this resource alone, must carry the required
              scopes, lasts minutes, and is removed before the request reaches the managed agent.
              Policy sees the verified caller.
            </p>
          </>
        }
      />
      <div className="config-section">
        <label>Who can get a token</label>
        <ul className="list-group mb-2" data-testid={`${TEST_ID}-sources`}>
          <SourceRow
            slug="mcp-issuer"
            title="MCP issuer"
            status={
              mcpIssuer === undefined ? 'off' : typeof mcpIssuer === 'string' ? 'ready' : 'warning'
            }
            statusLabel={
              mcpIssuer === undefined
                ? 'Not known'
                : typeof mcpIssuer === 'string'
                  ? 'Ready'
                  : 'Not set on this gateway'
            }
            message={
              mcpIssuer === undefined
                ? "The gateway's settings could not be read"
                : typeof mcpIssuer === 'string'
                  ? mcpIssuer
                  : 'Not set on this gateway: add sts.mcp_issuer to gateway.json and restart. Until then callers get 503.'
            }
          />
          <SourceRow
            slug="sts-clients"
            title="STS clients"
            {...sts}
            action={{ label: 'Configure', href: STS_CLIENTS_PATH, slug: 'configure' }}
          />
          <SourceRow
            slug="workload-issuers"
            title="Workload issuers (WAG)"
            {...wag}
            action={
              workloadIssuers.state === 'off'
                ? { label: 'Turn on', href: FEATURE_FLAGS_PATH, slug: 'turn-on' }
                : { label: 'Configure', href: WORKLOAD_ISSUERS_PATH, slug: 'configure' }
            }
          />
        </ul>
        {nobody && (
          <div
            className="alert alert-warning py-2 px-3 mb-2 small"
            role="status"
            data-testid={`${TEST_ID}-no-source-warning`}
          >
            Nothing can get a token for this Access Point yet. Add its resource to an STS
            client&apos;s Allowed Audiences, or to a workload issuer&apos;s MCP Access Points.
          </div>
        )}
      </div>
      {alias && (
        <div className="alert alert-info py-2 px-3 mb-3" data-testid={`${TEST_ID}-variant-note`}>
          Set on the base surface. This variant accepts tokens issued for{' '}
          <code className="text-break">{variantResource(resource || '<resource>', alias)}</code>.
        </div>
      )}
      <div className="mb-3">
        <div className="d-flex align-items-center gap-1 mb-1">
          <label htmlFor={`${TEST_ID}-resource-input`} className="form-label fw-bold mb-0">
            Resource URL <span className="text-danger">*</span>
          </label>
          <FieldHelp testId={`field-help-${TEST_ID}-resource`} ariaLabel="About Resource URL">
            The canonical https URL of this Access Point: a public URL of its listener followed by
            its route exactly, for example <code>https://gateway.example/mcp/news</code>. List the
            same URL in an STS client&apos;s Allowed Audiences or a workload issuer&apos;s MCP
            Access Points. The gateway refuses a resource another surface or MCP Proxy already
            serves.
          </FieldHelp>
        </div>
        <div className="input-group">
          <input
            id={`${TEST_ID}-resource-input`}
            type="text"
            className={`form-control${resourceErrors.length > 0 ? ' is-invalid' : ''}`}
            placeholder={suggested || 'https://gateway.example/mcp/route'}
            value={resource}
            disabled={locked}
            data-testid={`${TEST_ID}-resource-input`}
            onChange={e => updateFields({ resource: e.target.value.trim() })}
          />
          {!locked && suggested && suggested !== resource && (
            <button
              type="button"
              className="btn btn-outline-secondary"
              data-testid={`${TEST_ID}-use-entry-point-url-button`}
              onClick={() => updateFields({ resource: suggested })}
            >
              Use Entry point URL
            </button>
          )}
        </div>
        {resourceErrors.map(message => (
          <div
            key={message}
            className="invalid-feedback d-block"
            data-testid={`${TEST_ID}-resource-error`}
          >
            {message}
          </div>
        ))}
        <small className="form-text text-muted">Callers ask for a token for this URL.</small>
      </div>
      <ValueListField
        testIdPrefix={TEST_ID}
        slug="scope"
        noun="scope"
        label="Required scopes"
        disabled={locked}
        help={
          <>
            Every token must carry these scopes. An STS client&apos;s or workload issuer&apos;s
            Allowed Scopes must include them, or its tokens are refused here.
          </>
        }
        hint="Optional. Leave empty to require none. Press Enter to add."
        placeholder="tools"
        values={scopes}
        problemOf={scopeProblem}
        errors={scopeError ? [scopeError] : []}
        onChange={next => updateFields({ scopes: next })}
      />
      <WorkloadAgentRecorderSection
        config={config}
        allNodes={allNodes}
        locked={locked}
        inVariant={!!alias}
        updateFields={updateFields}
        openFullscreenEditor={openFullscreenEditor}
      />
    </div>
  );
};

export default GatewayTokensPanel;
