import { assertProfile, type Profile } from '@pqc-sdk/core';

/**
 * Reads `PQC_PROFILE`. Only an unset variable means no profile. Any set value, an empty one
 * included, must name a profile the SDK defines, or this throws and the server refuses to
 * start rather than run with a restriction silently dropped (a template that leaves
 * `PQC_PROFILE=` blank must not turn the restriction off).
 *
 * @example
 * ```ts
 * import { profileFromEnv } from './profile-config.js';
 *
 * profileFromEnv({ PQC_PROFILE: 'cnsa2' }); // 'cnsa2'
 * profileFromEnv({}); // undefined
 * profileFromEnv({ PQC_PROFILE: '' }); // throws
 * profileFromEnv({ PQC_PROFILE: 'cnsa3' }); // throws
 * ```
 */
export function profileFromEnv(
  env: Readonly<Record<string, string | undefined>>,
): Profile | undefined {
  const value = env['PQC_PROFILE'];
  if (value === undefined) {
    return undefined;
  }
  assertProfile(value);
  return value;
}
