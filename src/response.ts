/** A decision point or AARP service that doesn't answer in this long fails,
 *  instead of holding every evaluation. */
export const DEFAULT_POLICY_TIMEOUT_MS = 10_000;

/** A failed response's error, carrying its status for health checks. */
export const policyResponseError = (message: string, status: number) =>
  Object.assign(new Error(message), { status });
