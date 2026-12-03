const DID_PATTERN = /^did:[a-z0-9]+:\S+$/;

/** Whether `value` has the shape of a DID: `did:<method>:<method-specific id>`, no spaces. */
export const isDid = (value: string): boolean => DID_PATTERN.test(value);
