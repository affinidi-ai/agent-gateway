import { useCallback, useEffect, useMemo, useState } from 'react';
import { apiClient } from '../../../../api';
import { useOptionalPermissions } from '../../../../context/PermissionsContext';
import { useWorkloadGrantsFlag } from '../../../../utils/featureFlags';
import { fetchRoutingConfig } from '../access-point/defaults';
import {
  matchTokenSources,
  stsClientSources,
  workloadIssuerSources,
  type TokenSource,
} from './tokenSources';

/** One kind of token source as the panel can show it. */
export type SourceLoad =
  | { state: 'loading' }
  | { state: 'denied' }
  | { state: 'off' }
  | { state: 'error' }
  | { state: 'ready'; sources: TokenSource[] };

export interface TokenSources {
  /** The gateway's MCP issuer, `null` when it has none, `undefined` until known. */
  mcpIssuer: string | null | undefined;
  /** True while the gateway's settings are still being read. */
  mcpIssuerLoading?: boolean;
  stsClients: SourceLoad;
  workloadIssuers: SourceLoad;
}

/** How many sources of one kind may get a token for `resource`, or null when it isn't known. */
function allowedCount(
  load: SourceLoad,
  resource: string,
  scopes: readonly string[]
): number | null {
  if (load.state === 'off') return 0;
  if (load.state !== 'ready') return null;
  return matchTokenSources(load.sources, resource, scopes).allowed.length;
}

/**
 * True when the gateway has an MCP issuer and nothing can get a token from it for `resource`:
 * no STS client and no workload issuer allows it, or grants are off. False whenever a list
 * could not be read or the user may not view it, so nothing is claimed that is not known.
 */
export function noTokenSource(
  sources: TokenSources,
  resource: string,
  scopes: readonly string[]
): boolean {
  return (
    typeof sources.mcpIssuer === 'string' &&
    allowedCount(sources.stsClients, resource, scopes) === 0 &&
    allowedCount(sources.workloadIssuers, resource, scopes) === 0
  );
}

async function load(url: string, read: (list: unknown) => TokenSource[]): Promise<SourceLoad> {
  try {
    const response = await apiClient.fetch(url);
    if (!response.ok) return { state: 'error' };
    return { state: 'ready', sources: read(await response.json()) };
  } catch {
    return { state: 'error' };
  }
}

/**
 * The gateway's MCP issuer and the STS clients and workload issuers the user
 * may view, read again when the window regains focus, so a source added in
 * another tab shows without a reload. Workload issuers are not read while
 * Workload Authorization Grants are off, and nothing is read while `enabled`
 * is false.
 */
export function useTokenSources(enabled = true): TokenSources {
  const permissions = useOptionalPermissions();
  const { enabled: grantsOn, loaded: flagLoaded } = useWorkloadGrantsFlag();
  const permissionsLoading = permissions?.loading ?? false;
  const canViewClients = !!permissions?.hasPermission('sts_clients.view');
  const canViewIssuers = !!permissions?.hasPermission('workload_issuers.view');

  const [mcpIssuer, setMcpIssuer] = useState<string | null | undefined>(undefined);
  const [mcpIssuerLoading, setMcpIssuerLoading] = useState(true);
  const [stsClients, setStsClients] = useState<SourceLoad>({ state: 'loading' });
  const [workloadIssuers, setWorkloadIssuers] = useState<SourceLoad>({ state: 'loading' });

  useEffect(() => {
    if (!enabled) return undefined;
    let alive = true;
    void fetchRoutingConfig().then(routing => {
      if (!alive) return;
      setMcpIssuer(routing ? routing.mcp_issuer : undefined);
      setMcpIssuerLoading(false);
    });
    return () => {
      alive = false;
    };
  }, [enabled]);

  const refresh = useCallback(() => {
    if (!enabled || permissionsLoading || !flagLoaded) return;
    if (canViewClients) {
      void load('/api/v1/sts/clients', stsClientSources).then(setStsClients);
    } else {
      setStsClients({ state: 'denied' });
    }
    if (!grantsOn) {
      setWorkloadIssuers({ state: 'off' });
    } else if (canViewIssuers) {
      void load('/api/v1/sts/workload-issuers', workloadIssuerSources).then(setWorkloadIssuers);
    } else {
      setWorkloadIssuers({ state: 'denied' });
    }
  }, [enabled, permissionsLoading, flagLoaded, canViewClients, canViewIssuers, grantsOn]);

  useEffect(() => {
    if (!enabled) return undefined;
    refresh();
    const onVisible = () => {
      if (document.visibilityState === 'visible') refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', refresh);
    return () => {
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', refresh);
    };
  }, [enabled, refresh]);

  return useMemo(
    () => ({ mcpIssuer, mcpIssuerLoading, stsClients, workloadIssuers }),
    [mcpIssuer, mcpIssuerLoading, stsClients, workloadIssuers]
  );
}
