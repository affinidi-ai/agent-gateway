import type { TrustRegistryTransport } from '../../types';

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

const DID_PATTERN = /^did:[a-z0-9]+:\S+$/;

export const isDid = (value: string): boolean => DID_PATTERN.test(value);

/** The `POST /trust-registries` body for `details`: only the fields its transport uses. */
export const createTrustRegistryBody = (details: TrustRegistryDetails) => {
  const common = {
    name: details.name,
    description: details.description,
    did_method: details.didMethod,
    transport: details.transport,
  };
  return details.transport === 'admin_did'
    ? { ...common, registry_did: details.registryDid, mediator_did: details.mediatorDid }
    : { ...common, oob_url: details.oobUrl };
};

/** The `ADMIN_DIDS` line a registry operator adds for `ourDid`. */
export const adminDidsLine = (ourDid: string): string => `ADMIN_DIDS=${ourDid}`;
