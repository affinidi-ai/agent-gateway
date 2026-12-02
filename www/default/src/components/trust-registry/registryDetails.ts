import { ApiError } from '../../api';
import type {
  CreateTrustRegistryRequest,
  TrustRegistry,
  TrustRegistryRecordsListing,
  TrustRegistryTransport,
} from '../../types';

export interface TrustRegistryDetails {
  name: string;
  description: string;
  didMethod: string;
  transport: TrustRegistryTransport;
  oobUrl: string;
  registryDid: string;
  mediatorDid: string;
}

export const emptyTrustRegistryDetails: TrustRegistryDetails = {
  name: '',
  description: '',
  didMethod: 'web',
  transport: 'connection_point',
  oobUrl: '',
  registryDid: '',
  mediatorDid: '',
};

export const TRUST_REGISTRY_TRANSPORT_LABELS: Record<TrustRegistryTransport, string> = {
  connection_point: 'Connection point invitation (OOB URL)',
  admin_did: 'Admin DID',
};

/** The `POST /trust-registries` body for `details`: only the fields its transport uses. */
export const createTrustRegistryBody = (
  details: TrustRegistryDetails
): CreateTrustRegistryRequest => {
  const common = {
    name: details.name,
    description: details.description,
    did_method: details.didMethod,
  };
  return details.transport === 'admin_did'
    ? {
        ...common,
        transport: 'admin_did',
        registry_did: details.registryDid,
        mediator_did: details.mediatorDid,
      }
    : { ...common, transport: 'connection_point', oob_url: details.oobUrl };
};

/** The statuses of a create that failed after storing the registry. */
const STORED_REGISTRY_STATUSES = [500, 502];

/**
 * The id of the registry a refused create still stored, from the `trust_registry_id` of its
 * `502` (the connection failed) or `500` (it could not be saved connected) body, or `null` when
 * the create stored nothing.
 */
export const failedTrustRegistryId = (error: unknown): string | null => {
  if (
    !(error instanceof ApiError) ||
    !STORED_REGISTRY_STATUSES.includes(error.status) ||
    !error.body
  )
    return null;
  try {
    const body: unknown = JSON.parse(error.body);
    if (body && typeof body === 'object' && 'trust_registry_id' in body) {
      const id = (body as { trust_registry_id: unknown }).trust_registry_id;
      return typeof id === 'string' && id.trim() ? id : null;
    }
  } catch {
    return null;
  }
  return null;
};

/** The DID an issuer names a registry by: its main DID, else its registry DID. */
export const registryDidOf = (registry: TrustRegistry): string =>
  registry.main_did ?? registry.registry_did ?? '';

/**
 * The registry an issuer naming `did` writes its records to, of `registries`: a Connected one
 * first, as the gateway picks among the registries it may use under one DID.
 */
export const registryForDid = (
  registries: TrustRegistry[],
  did: string
): TrustRegistry | undefined => {
  const named = registries.filter(registry => registryDidOf(registry) === did);
  return named.find(registry => registry.connection_status === 'connected') ?? named[0];
};

/** What a `list-records` answer says: the round trip and how many records the registry holds. */
export const listRecordsMessage = (name: string, listing: TrustRegistryRecordsListing): string => {
  const records = `${listing.count} ${listing.count === 1 ? 'record' : 'records'} listed`;
  const more = listing.truncated ? '; the registry holds more than one listing reads' : '';
  return `Ping to "${name}" successful (${listing.round_trip_ms}ms): ${records}${more}.`;
};
