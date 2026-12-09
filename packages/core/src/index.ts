import { encrypt, decrypt } from './encrypt.js';
import { deserialize, generate, serialize } from './keys.js';
import { sign, verify } from './sign.js';
import { decryptWebStream, encryptWebStream } from './stream-web.js';
import { collectDecryptStream, decryptStream, encryptStream } from './stream.js';

export { PqcError, type PqcErrorCode } from './errors.js';
export { KEM_NAMES } from './encrypt.js';
export type { ExpectedKey, GenerateOptions } from './keys.js';
export type { StreamOptions } from './stream.js';
export type {
  Algorithm,
  DecryptOptions,
  EncryptOptions,
  KemAlgorithm,
  KeyPair,
  KeyUse,
  PqcKey,
  PublicKey,
  SecretKey,
  SignatureAlgorithm,
  SignatureOptions,
} from './types.js';
export {
  encrypt,
  decrypt,
  sign,
  verify,
  generate,
  serialize,
  deserialize,
  encryptStream,
  decryptStream,
  collectDecryptStream,
  encryptWebStream,
  decryptWebStream,
};

// Injected at build time from package.json (`define` in tsup.config.ts and vitest.config.ts).
declare const __PQC_CORE_VERSION__: string;

/**
 * SDK version.
 *
 * @example
 * ```ts
 * import { version } from '@pqc-sdk/core';
 *
 * console.log(version); // e.g. "0.1.0"
 * ```
 */
export const version = __PQC_CORE_VERSION__;

/**
 * Implemented PQC algorithms (FIPS 203, FIPS 204, and the X-Wing hybrid KEM
 * from draft-connolly-cfrg-xwing-kem-10).
 *
 * @example
 * ```ts
 * import { SUPPORTED_ALGORITHMS } from '@pqc-sdk/core';
 *
 * SUPPORTED_ALGORITHMS.includes('ml-kem-768'); // true
 * SUPPORTED_ALGORITHMS.includes('x-wing'); // true
 * ```
 */
export const SUPPORTED_ALGORITHMS = [
  'ml-kem-512',
  'ml-kem-768',
  'ml-kem-1024',
  'ml-dsa-44',
  'ml-dsa-65',
  'ml-dsa-87',
  'slh-dsa-sha2-128s',
  'mldsa65-ed25519',
  'x-wing',
] as const;

export type SupportedAlgorithm = (typeof SUPPORTED_ALGORITHMS)[number];

/**
 * Algorithms standardized by NIST (FIPS 203 and FIPS 204). These are the
 * only entries that may be cited as FIPS-conformant in compliance claims.
 *
 * `slh-dsa-sha2-128s` is a FIPS 205 parameter set, but it is **not** listed
 * here: its FIPS 205 conformance matrix rows are not yet evaluated (see
 * `docs/compliance/FIPS-205-MATRIX.md`), so it carries no conformance claim.
 *
 * `x-wing` (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-10) is a
 * CFRG Internet-Draft construction, **not** a FIPS 203 algorithm. It is not
 * listed here. Including ML-KEM-768 as one of its components does not give
 * X-Wing FIPS 203 status — see FIPS 203 §3.3 and row F203-03 of
 * `docs/compliance/FIPS-203-MATRIX.md` (historical: §3.2 as of 8c135fa,
 * https://github.com/jeloercc/pqc-sdk/blob/8c135fa31e1efd2e8faeabea23d2cb833e55092f/docs/compliance/FIPS-203-MATRIX.md#L161).
 *
 * @example
 * ```ts
 * import { FIPS_ALGORITHMS } from '@pqc-sdk/core';
 *
 * FIPS_ALGORITHMS.includes('ml-kem-768'); // true
 * FIPS_ALGORITHMS.includes('x-wing');    // false — draft algorithm
 * ```
 */
export const FIPS_ALGORITHMS = [
  'ml-kem-512',
  'ml-kem-768',
  'ml-kem-1024',
  'ml-dsa-44',
  'ml-dsa-65',
  'ml-dsa-87',
] as const;

export type FipsAlgorithm = (typeof FIPS_ALGORITHMS)[number];

/**
 * The ML-KEM and ML-DSA parameter sets that CNSA 2.0 (NSA) specifies for key
 * establishment and general-purpose signatures: ML-KEM-1024 and ML-DSA-87.
 *
 * This list **selects parameters; it is not a CNSA 2.0 compliance claim**. The
 * SDK is not a validated cryptographic module, CNSA 2.0 also covers symmetric,
 * hash and firmware-signing algorithms, and the list restricts nothing:
 * `pqc.keys.generate()` still defaults to `x-wing`, so pass the algorithm
 * explicitly. Compliance of a system is for its owner to assess.
 *
 * @example
 * ```ts
 * import { CNSA2_ALGORITHMS, pqc } from '@pqc-sdk/core';
 *
 * const [kem, signature] = CNSA2_ALGORITHMS;
 * const recipient = await pqc.keys.generate({ algorithm: kem }); // ml-kem-1024
 * const signer = await pqc.keys.generate({ algorithm: signature }); // ml-dsa-87
 * ```
 */
export const CNSA2_ALGORITHMS = [
  'ml-kem-1024',
  'ml-dsa-87',
] as const satisfies readonly FipsAlgorithm[];

export type Cnsa2Algorithm = (typeof CNSA2_ALGORITHMS)[number];

/**
 * SDK entry point: post-quantum hybrid encryption and digital signatures
 * with safe defaults, zero configuration.
 *
 * `keys.generate()` with no arguments returns `x-wing`, the X25519 +
 * ML-KEM-768 hybrid (`pqcenc.v2` envelope). For standalone ML-KEM-768
 * (`pqcenc.v1`), pass `{ algorithm: 'ml-kem-768' }` explicitly.
 *
 * @example
 * ```ts
 * import { pqc } from '@pqc-sdk/core';
 *
 * // Default hybrid encryption (X-Wing: X25519 + ML-KEM-768 + AES-256-GCM)
 * const pair = await pqc.keys.generate();
 * const ciphertext = await pqc.encrypt('hello', pair.publicKey);
 * const plaintext = await pqc.decrypt(ciphertext, pair.secretKey);
 *
 * // Standalone encryption (ML-KEM-768 + AES-256-GCM)
 * const standalone = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
 * const standaloneCiphertext = await pqc.encrypt('hello', standalone.publicKey);
 * const standalonePlaintext = await pqc.decrypt(standaloneCiphertext, standalone.secretKey);
 *
 * // Signatures (ML-DSA-65)
 * const signer = await pqc.keys.generate({ algorithm: 'ml-dsa-65' });
 * const signature = await pqc.sign('document', signer.secretKey);
 * await pqc.verify('document', signature, signer.publicKey); // true
 * ```
 *
 * For payloads too large to hold in memory at once, see
 * {@link encryptStream}/{@link decryptStream} (or the Web Streams
 * adapters, {@link encryptWebStream}/{@link decryptWebStream}) — read
 * {@link decryptStream}'s documentation first, it has an incremental-release
 * property one-shot `decrypt` does not.
 */
export const pqc = {
  keys: { generate, serialize, deserialize },
  encrypt,
  decrypt,
  encryptStream,
  decryptStream,
  /** @see {@link collectDecryptStream} for the safe buffering variant. */
  collectDecryptStream,
  encryptWebStream,
  decryptWebStream,
  sign,
  verify,
} as const;
