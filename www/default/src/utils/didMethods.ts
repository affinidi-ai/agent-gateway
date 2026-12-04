import { useEffect, useState } from 'react';
import { apiClient } from '../api';

/** The DID methods a connection point or pairing can be created with. */
export type DidMethod = 'web' | 'webvh' | 'peer';

/** Where this gateway's DIDs live, as `GET /connection-points/did-methods` returns it. */
export interface DidMethodSupport {
  did_host: string;
  /** Loopback, or a private, link-local, CGNAT or `*.local` domain. */
  did_host_is_local: boolean;
  /** `localhost`, `*.localhost`, `127/8`, `::1` or the unspecified `0.0.0.0` and `::`: only a mediator on the same machine can reach it. */
  did_host_is_loopback: boolean;
  /**
   * `localhost` or a `*.localhost` name: the gateway serves its DIDs there over plain HTTP,
   * and a did:web is always fetched over HTTPS, so did:web can't work with any mediator.
   * Absent from older gateways.
   */
  did_web_unresolvable?: boolean;
  /** The method the gateway recommends: `peer` for a local DID host, else `web`. */
  recommended: 'peer' | 'web';
}

function asDidMethodSupport(value: unknown): DidMethodSupport | null {
  if (!value || typeof value !== 'object') return null;
  const data = value as Record<string, unknown>;
  if (
    typeof data.did_host !== 'string' ||
    typeof data.did_host_is_local !== 'boolean' ||
    typeof data.did_host_is_loopback !== 'boolean'
  ) {
    return null;
  }
  return {
    did_host: data.did_host,
    did_host_is_local: data.did_host_is_local,
    did_host_is_loopback: data.did_host_is_loopback,
    did_web_unresolvable: data.did_web_unresolvable === true,
    recommended: data.recommended === 'peer' ? 'peer' : 'web',
  };
}

/** Where the gateway wizards read their DID method support. */
export const CONNECTION_POINT_DID_METHODS = '/connection-points/did-methods';
/** The same answer for the payment wizard, under the payment gateways view permission. */
export const PAYMENT_GATEWAY_DID_METHODS = '/payment-gateways/did-methods';
/** How long a wizard waits for the answer before it falls back to Web. */
export const DID_METHODS_TIMEOUT_MS = 10_000;

/** What a wizard knows about its DID methods. */
export interface DidMethodSupportState {
  /** Where this gateway's DIDs live; `null` while loading, or when the gateway can't say. */
  support: DidMethodSupport | null;
  /**
   * The request hasn't answered yet. The step then commits no default and can't move on,
   * so a fast Next never saves Web before the recommendation arrives.
   */
  loading: boolean;
}

/**
 * Loads where this gateway's DIDs live, once per mount, from `endpoint`. When the gateway
 * can't say (an older gateway, no access, a timeout or another shape), `support` stays
 * `null` and `loading` turns false: the wizards then start on Web, as before.
 */
export function useDidMethodSupport(
  endpoint: string = CONNECTION_POINT_DID_METHODS
): DidMethodSupportState {
  const [state, setState] = useState<DidMethodSupportState>({ support: null, loading: true });
  useEffect(() => {
    let current = true;
    setState({ support: null, loading: true });
    const load = async () => {
      let support: DidMethodSupport | null = null;
      try {
        const response = await apiClient.get(endpoint, { timeout: DID_METHODS_TIMEOUT_MS });
        support = asDidMethodSupport(response?.data);
      } catch {
        support = null;
      }
      if (current) setState({ support, loading: false });
    };
    load();
    return () => {
      current = false;
    };
  }, [endpoint]);
  return state;
}

/** The method a wizard starts with: the one the gateway recommends, else Web. */
export function defaultDidMethod(support: DidMethodSupport | null): DidMethod {
  return support?.recommended ?? 'web';
}

/** Whether a mediator must fetch the DID document from this gateway's host. */
export function needsReachableDidHost(method: string): boolean {
  return method === 'web' || method === 'webvh';
}

/**
 * Whether did:web and did:webvh can't work: this gateway's DIDs live on a loopback host
 * and the mediator is known to be hosted elsewhere. `mediatorIsLocal` is `undefined`
 * when the mediator isn't known yet. A private (not loopback) host is never blocked: a
 * mediator on the same network might reach it.
 */
export function webDidsBlocked(
  support: DidMethodSupport | null,
  mediatorIsLocal: boolean | undefined
): boolean {
  return Boolean(support?.did_host_is_loopback) && mediatorIsLocal === false;
}

/** Whether did:web can't work with any mediator: this gateway's DIDs live on a `localhost` name. */
export function webDidBlocked(support: DidMethodSupport | null): boolean {
  return Boolean(support?.did_web_unresolvable);
}

/** Whether `method` can't work here, so its option is disabled. */
export function didMethodBlocked(
  method: string,
  support: DidMethodSupport | null,
  mediatorIsLocal: boolean | undefined
): boolean {
  return (
    (webDidsBlocked(support, mediatorIsLocal) && needsReachableDidHost(method)) ||
    (method === 'web' && webDidBlocked(support))
  );
}

/** Why did:web can't work from a `localhost` DID host, whatever the mediator. */
export function webDidReason(didHost: string): string {
  return `This gateway serves its DIDs on ${didHost} over plain HTTP, but a did:web is always fetched over HTTPS, so no mediator can resolve it. Use did:peer or did:webvh.`;
}

/** Why did:web and did:webvh can't work from a loopback DID host. */
export function loopbackDidHostReason(didHost: string): string {
  return `This gateway runs on ${didHost}, so a hosted mediator can't fetch a did:web or did:webvh from it. Use did:peer, or run the gateway on a public domain.`;
}

/** Why did:web and did:webvh likely won't work from a private DID host. */
export function privateDidHostReason(didHost: string): string {
  return `This gateway's DIDs are on ${didHost}, a local-network address a hosted mediator usually can't reach. Use did:peer unless the mediator is on the same network.`;
}

/** The reason that matches where this gateway's DIDs live: certain for loopback, else soft. */
export function didHostReason(support: DidMethodSupport): string {
  return support.did_host_is_loopback
    ? loopbackDidHostReason(support.did_host)
    : privateDidHostReason(support.did_host);
}

/**
 * The method a wizard step shows and submits: the one the user picked (or a resumed
 * wizard state), else the default; Peer when the picked one can't work (the option is
 * then disabled and the field shows why, so the switch is never silent). Empty while
 * the support is `loading` and nothing was picked: no default is committed yet.
 */
export function effectiveDidMethod(
  picked: string,
  support: DidMethodSupport | null,
  mediatorIsLocal: boolean | undefined,
  loading = false
): string {
  if (!picked && loading) return '';
  const chosen = picked || defaultDidMethod(support);
  return didMethodBlocked(chosen, support, mediatorIsLocal) ? 'peer' : chosen;
}
