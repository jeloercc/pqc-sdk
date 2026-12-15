/** Error codes the SDK can emit. */
export type PqcErrorCode =
  | 'UNSUPPORTED_ALGORITHM'
  | 'WRONG_ALGORITHM'
  | 'WRONG_KEY_USE'
  | 'INVALID_KEY'
  | 'INVALID_SERIALIZED_KEY'
  | 'INVALID_CONTEXT'
  | 'INVALID_AAD'
  | 'INVALID_CIPHERTEXT'
  | 'DECRYPTION_FAILED'
  | 'INVALID_CHUNK_SIZE'
  | 'STREAM_OVERFLOW'
  // A usage profile (`pqc.profile('cnsa2')`) refused an algorithm outside its allowed set.
  | 'PROFILE_VIOLATION'
  // The profile name is not one this SDK defines.
  | 'UNSUPPORTED_PROFILE'
  // The platform random bit generator failed while an operation was sampling its own
  // randomness. Distinct from INVALID_KEY: the inputs were fine, the host's entropy
  // source was not. FIPS 203 Algorithm 20 steps 2-4 define this as its own outcome.
  | 'RBG_FAILURE';

/**
 * Typed SDK error. Every expected failure exposes a stable `code` so it can
 * be handled programmatically without parsing messages.
 *
 * @example
 * ```ts
 * import { PqcError, pqc } from '@pqc-sdk/core';
 *
 * try {
 *   await pqc.decrypt(ciphertext, secretKey);
 * } catch (error) {
 *   if (error instanceof PqcError && error.code === 'DECRYPTION_FAILED') {
 *     // tampered ciphertext or wrong key
 *   }
 * }
 * ```
 */
export class PqcError extends Error {
  readonly code: PqcErrorCode;

  constructor(code: PqcErrorCode, message: string) {
    super(message);
    this.name = 'PqcError';
    this.code = code;
  }
}

/**
 * Bounds a value taken from untrusted input (a serialized-key segment, an
 * algorithm name from a file) before echoing it in an error message, so a
 * malformed input cannot inject unbounded content into errors that end up in
 * logs. Internal — not part of the public API.
 *
 * @example
 * ```ts
 * import { truncateForError } from './errors.js';
 *
 * truncateForError('ml-kem-768'); // 'ml-kem-768'
 * truncateForError('x'.repeat(100)); // first 32 chars followed by '…'
 * truncateForError(42); // '42' — non-strings are coerced, never thrown on
 * ```
 */
export function truncateForError(value: unknown, maxLength = 32): string {
  // Callers pass untrusted runtime values (a hand-built key's algorithm field
  // can be anything), so coerce instead of assuming a string.
  let text: string;
  try {
    text = String(value);
  } catch {
    // Object.create(null), or an object whose toString throws, cannot be coerced.
    text = '[unprintable]';
  }
  return text.length <= maxLength ? text : `${text.slice(0, maxLength)}…`;
}
