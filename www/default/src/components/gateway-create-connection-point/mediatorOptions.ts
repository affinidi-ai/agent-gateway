import { isUnstoredDirectoryMediator } from '../../utils/mediators';

export interface MediatorOption {
  id: string;
  name?: string;
  description?: string;
  did: string;
  provided?: boolean;
  /** Whether the mediator's endpoint is on a local host; absent on older gateways. */
  endpoint_is_local?: boolean;
}

/**
 * The mediator pre-selected when the step opens: an explicit initial choice
 * that is still among the options,
 * else the first `directory:` entry of the mediator directory (a stored record
 * created from an entry is never pre-selected), else the only mediator when
 * there is exactly one and it is not a stored provided record, else none.
 */
export function initialMediatorSelection(
  mediators: MediatorOption[],
  initialMediatorId: string | null
): string {
  if (initialMediatorId && mediators.some(mediator => mediator.id === initialMediatorId)) {
    return initialMediatorId;
  }
  const offered = mediators.find(isUnstoredDirectoryMediator);
  if (offered) return offered.id;
  if (mediators.length === 1 && mediators[0].provided !== true) return mediators[0].id;
  return '';
}
