import { useEffect, useState } from 'react';
import { apiClient } from '../api';

/** The DID methods a connection point or pairing can be created with. */
export type DidMethod = 'web' | 'webvh' | 'peer';

/** Where this gateway's DIDs live, as `GET /connection-points/did-methods` returns it. */
export interface DidMethodSupport {
  did_host: string;
  did_host_is_local: boolean;
  recommended: 'peer' | 'web';
}

function asDidMethodSupport(value: unknown): DidMethodSupport | null {
  if (!value || typeof value !== 'object') return null;
  const data = value as Record<string, unknown>;
  if (typeof data.did_host !== 'string' || typeof data.did_host_is_local !== 'boolean') {
    return null;
  }
  return {
    did_host: data.did_host,
    did_host_is_local: data.did_host_is_local,
    recommended: data.recommended === 'peer' ? 'peer' : 'web',
  };
}

/**
 * Loads where this gateway's DIDs live, once per mount. `null` while loading, or when
 * the gateway can't say (an older gateway, or a failed request): the wizards then keep
 * their usual behaviour.
 */
export function useDidMethodSupport(): DidMethodSupport | null {
  const [support, setSupport] = useState<DidMethodSupport | null>(null);
  useEffect(() => {
    let current = true;
    const load = async () => {
      try {
        const response = await apiClient.get('/connection-points/did-methods');
        if (current) setSupport(asDidMethodSupport(response?.data));
      } catch {
        if (current) setSupport(null);
      }
    };
    load();
    return () => {
      current = false;
    };
  }, []);
  return support;
}

/** The method a wizard starts with: Peer when this gateway's DIDs live on a local host. */
export function defaultDidMethod(support: DidMethodSupport | null): DidMethod {
  return support?.did_host_is_local ? 'peer' : 'web';
}

/** Whether a mediator must fetch the DID document from this gateway's host. */
export function needsReachableDidHost(method: string): boolean {
  return method === 'web' || method === 'webvh';
}

/**
 * Whether did:web and did:webvh can't work: this gateway's DIDs live on a local host
 * and the mediator is known to be hosted elsewhere. `mediatorIsLocal` is `undefined`
 * when the mediator isn't known yet.
 */
export function webDidsBlocked(
  support: DidMethodSupport | null,
  mediatorIsLocal: boolean | undefined
): boolean {
  return Boolean(support?.did_host_is_local) && mediatorIsLocal === false;
}

/** Why did:web and did:webvh can't work from this gateway's host. */
export function localDidHostReason(didHost: string): string {
  return `This gateway runs on ${didHost}, so a hosted mediator can't fetch a did:web or did:webvh from it. Use did:peer, or run the gateway on a public domain.`;
}

/**
 * The method a wizard step shows and submits: the one the user picked (or a resumed
 * wizard state), else the default; Peer when the picked one can't work.
 */
export function effectiveDidMethod(
  picked: string,
  support: DidMethodSupport | null,
  mediatorIsLocal: boolean | undefined
): string {
  const chosen = picked || defaultDidMethod(support);
  return webDidsBlocked(support, mediatorIsLocal) && needsReachableDidHost(chosen)
    ? 'peer'
    : chosen;
}
