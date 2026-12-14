import { PqcError, assertProfile, requireProfileAlgorithm, type Profile } from '@pqc-sdk/core';

import { UsageError } from './errors.js';

/** The `--profile` option shared by the commands that choose or use an algorithm. */
export const PROFILE_ARG = {
  type: 'string',
  description:
    'Usage profile. cnsa2 allows only ml-kem-1024 (encryption) and ml-dsa-87 (signatures) and ' +
    'refuses every other algorithm. Default: none (the usual algorithms)',
} as const;

/** Parses `--profile`: `undefined` when absent, a clear error for anything but a known profile. */
export function resolveProfile(value: unknown): Profile | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new UsageError('--profile takes exactly one value.');
  }
  try {
    assertProfile(value);
  } catch (cause) {
    throw new UsageError(cause instanceof PqcError ? cause.message : '--profile is not valid.');
  }
  return value;
}

/** Throws a {@link UsageError} naming the profile and the algorithm when the profile refuses it. */
export function requireAllowedByProfile(profile: Profile | undefined, algorithm: string): void {
  if (profile === undefined) {
    return;
  }
  try {
    requireProfileAlgorithm(profile, algorithm);
  } catch (cause) {
    throw new UsageError(
      cause instanceof PqcError ? cause.message : `${algorithm} is not allowed.`,
    );
  }
}
