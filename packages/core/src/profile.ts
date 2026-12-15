import { ALGORITHMS, requireKeyShape } from './algorithms.js';
import { decrypt, encrypt } from './encrypt.js';
import { PqcError, truncateForError } from './errors.js';
import type { FipsAlgorithm } from './index.js';
import { deserialize, generate, serialize, type ExpectedKey } from './keys.js';
import { sign, verify } from './sign.js';
import { decryptWebStream, encryptWebStream } from './stream-web.js';
import {
  collectDecryptStream,
  decryptStream,
  encryptStream,
  type StreamOptions,
} from './stream.js';
import type {
  Algorithm,
  DecryptOptions,
  EncryptOptions,
  KeyPair,
  KeyUse,
  PqcKey,
  PublicKey,
  SecretKey,
  SignatureOptions,
} from './types.js';

/**
 * The ML-KEM and ML-DSA parameter sets that CNSA 2.0 (NSA) specifies for key
 * establishment and general-purpose signatures: ML-KEM-1024 and ML-DSA-87.
 *
 * Selecting them yourself is one way to use them. `pqc.profile('cnsa2')` is the
 * other: it returns the same API with every other algorithm refused.
 *
 * Neither is a compliance claim. The SDK is not a validated cryptographic module;
 * see `docs/compliance/CNSA-2.0-MATRIX.md` for what the profile covers and what it
 * does not.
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

/** Usage profiles, selected with `pqc.profile(name)`. */
export const PROFILES = ['cnsa2'] as const;

export type Profile = (typeof PROFILES)[number];

const ALLOWED: Readonly<Record<Profile, readonly Algorithm[]>> = { cnsa2: CNSA2_ALGORITHMS };

/** What each profile's rejection message says its algorithms are for. */
const ALLOWED_DESCRIPTION: Readonly<Record<Profile, string>> = {
  cnsa2: 'ml-kem-1024 (key establishment), ml-dsa-87 (signatures)',
};

/**
 * Throws `UNSUPPORTED_PROFILE` unless `profile` is a profile this SDK defines.
 *
 * @example
 * ```ts
 * import { assertProfile } from '@pqc-sdk/core';
 *
 * assertProfile('cnsa2'); // returns
 * assertProfile('cnsa3'); // throws PqcError[UNSUPPORTED_PROFILE]
 * ```
 */
export function assertProfile(profile: unknown): asserts profile is Profile {
  if (typeof profile !== 'string' || !Object.hasOwn(ALLOWED, profile)) {
    throw new PqcError(
      'UNSUPPORTED_PROFILE',
      `Unsupported profile: ${truncateForError(profile)} (supported: ${PROFILES.join(', ')})`,
    );
  }
}

/**
 * Throws `PROFILE_VIOLATION` unless `algorithm` is one the profile allows. The
 * message names the profile, the refused algorithm and the allowed set.
 *
 * @example
 * ```ts
 * import { requireProfileAlgorithm } from '@pqc-sdk/core';
 *
 * requireProfileAlgorithm('cnsa2', 'ml-kem-1024'); // returns
 * requireProfileAlgorithm('cnsa2', 'x-wing'); // throws PqcError[PROFILE_VIOLATION]
 * ```
 */
export function requireProfileAlgorithm(profile: unknown, algorithm: unknown): void {
  assertProfile(profile);
  if (typeof algorithm !== 'string' || !ALLOWED[profile].includes(algorithm as Algorithm)) {
    throw new PqcError(
      'PROFILE_VIOLATION',
      `Profile ${profile} does not allow ${truncateForError(algorithm)}; ` +
        `allowed: ${ALLOWED_DESCRIPTION[profile]}`,
    );
  }
}

/**
 * Checks the shape and the algorithm of a key once, and returns a snapshot of it.
 * Callers pass the snapshot on, so a key whose `algorithm` is a getter cannot show
 * one value to the check and another to the operation.
 */
function checkedKey(profile: Profile, input: unknown, operation: string): PqcKey {
  if (typeof input !== 'object' || input === null) {
    requireKeyShape(input, operation);
  }
  const { algorithm, use, bytes } = input as Record<string, unknown>;
  const snapshot = { algorithm, use, bytes };
  requireKeyShape(snapshot, operation);
  requireProfileAlgorithm(profile, snapshot.algorithm);
  return snapshot;
}

/** The profile's rule for a token: refused algorithms first, before the payload is parsed. */
function checkedToken(profile: Profile, token: string, expected: ExpectedKey | undefined): void {
  if (expected !== undefined) {
    requireProfileAlgorithm(profile, expected.algorithm);
  }
  const parts = typeof token === 'string' ? token.split('.') : [];
  const named = parts[1];
  if (parts.length === 4 && parts[0] === 'pqcv1' && named !== undefined) {
    // An unknown name is the format's error to report; only a known, refused one is ours.
    if (Object.hasOwn(ALGORITHMS, named)) {
      requireProfileAlgorithm(profile, named);
    }
  }
}

type KemPublic = PublicKey<'ml-kem-1024'>;
type KemSecret = SecretKey<'ml-kem-1024'>;

/**
 * The SDK API restricted to one profile's algorithms. Same operations as `pqc`; a key
 * or algorithm outside the profile is refused with `PROFILE_VIOLATION`, at runtime and
 * (for typed callers) at compile time.
 */
export interface ProfileApi {
  readonly keys: {
    /** Generates a key pair. Default: `ml-kem-1024`. */
    generate(): Promise<KeyPair<'ml-kem-1024'>>;
    generate<A extends Cnsa2Algorithm>(options: {
      readonly algorithm?: A | undefined;
    }): Promise<KeyPair<A>>;
    serialize(key: PqcKey<Cnsa2Algorithm>): string;
    deserialize(serialized: string): PqcKey<Cnsa2Algorithm>;
    deserialize<A extends Cnsa2Algorithm, U extends KeyUse>(
      serialized: string,
      expected: ExpectedKey<A, U>,
    ): PqcKey<A, U>;
  };
  encrypt(
    data: Uint8Array | string,
    publicKey: KemPublic,
    options?: EncryptOptions,
  ): Promise<Uint8Array>;
  decrypt(
    ciphertext: Uint8Array,
    secretKey: KemSecret,
    options?: DecryptOptions,
  ): Promise<Uint8Array>;
  encryptStream(
    publicKey: KemPublic,
    plaintext: AsyncIterable<Uint8Array>,
    options?: StreamOptions,
  ): AsyncGenerator<Uint8Array>;
  decryptStream(
    secretKey: KemSecret,
    ciphertext: AsyncIterable<Uint8Array>,
  ): AsyncGenerator<Uint8Array>;
  collectDecryptStream(
    secretKey: KemSecret,
    ciphertext: AsyncIterable<Uint8Array>,
  ): Promise<Uint8Array>;
  encryptWebStream(
    publicKey: KemPublic,
    options?: StreamOptions,
  ): TransformStream<Uint8Array, Uint8Array>;
  decryptWebStream(secretKey: KemSecret): TransformStream<Uint8Array, Uint8Array>;
  sign(
    data: Uint8Array | string,
    secretKey: SecretKey<'ml-dsa-87'>,
    options?: SignatureOptions,
  ): Promise<Uint8Array>;
  verify(
    data: Uint8Array | string,
    signature: Uint8Array,
    publicKey: PublicKey<'ml-dsa-87'>,
    options?: SignatureOptions,
  ): Promise<boolean>;
}

/**
 * Returns the SDK API restricted to a usage profile. Choose it once; every operation then
 * refuses keys and algorithms outside the profile with `PROFILE_VIOLATION`.
 *
 * `'cnsa2'` allows ML-KEM-1024 (encryption, AES-256-GCM) and ML-DSA-87 (signatures) and
 * nothing else. Formats do not change: its ciphertexts and signatures are the ones the
 * unprofiled API produces for those keys, and read back through either. Defaults of the
 * unprofiled API are untouched.
 *
 * @example
 * ```ts
 * import { pqc } from '@pqc-sdk/core';
 *
 * const cnsa2 = pqc.profile('cnsa2');
 * const recipient = await cnsa2.keys.generate(); // ml-kem-1024
 * const ciphertext = await cnsa2.encrypt('secret', recipient.publicKey);
 * const signer = await cnsa2.keys.generate({ algorithm: 'ml-dsa-87' });
 * const signature = await cnsa2.sign('document', signer.secretKey);
 * await cnsa2.keys.generate({ algorithm: 'x-wing' as never }); // PqcError[PROFILE_VIOLATION]
 * ```
 */
export function createProfileApi(profile: Profile): ProfileApi {
  assertProfile(profile);
  const key = (input: unknown, operation: string) => checkedKey(profile, input, operation);

  const keys = {
    generate: (async (options?: { algorithm?: unknown }) => {
      const algorithm = options?.algorithm === undefined ? 'ml-kem-1024' : options.algorithm;
      requireProfileAlgorithm(profile, algorithm);
      return await generate({ algorithm } as { algorithm: Algorithm });
    }) as ProfileApi['keys']['generate'],
    serialize: (input: PqcKey<Cnsa2Algorithm>) => serialize(key(input, 'serialize')),
    deserialize: ((token: string, expected?: ExpectedKey) => {
      checkedToken(profile, token, expected);
      const parsed = expected === undefined ? deserialize(token) : deserialize(token, expected);
      requireProfileAlgorithm(profile, parsed.algorithm);
      return parsed;
    }) as ProfileApi['keys']['deserialize'],
  };

  // Plain functions, not generators: a refused key throws at the call, before any
  // input is read.
  return Object.freeze({
    keys: Object.freeze(keys),
    encrypt: async (data, publicKey, options) =>
      await encrypt(data, key(publicKey, 'encrypt') as KemPublic, options),
    decrypt: async (ciphertext, secretKey, options) =>
      await decrypt(ciphertext, key(secretKey, 'decrypt') as KemSecret, options),
    encryptStream: (publicKey, plaintext, options) =>
      encryptStream(key(publicKey, 'encryptStream') as KemPublic, plaintext, options),
    decryptStream: (secretKey, ciphertext) =>
      decryptStream(key(secretKey, 'decryptStream') as KemSecret, ciphertext),
    collectDecryptStream: async (secretKey, ciphertext) =>
      await collectDecryptStream(key(secretKey, 'collectDecryptStream') as KemSecret, ciphertext),
    encryptWebStream: (publicKey, options) =>
      encryptWebStream(key(publicKey, 'encryptWebStream') as KemPublic, options),
    decryptWebStream: (secretKey) =>
      decryptWebStream(key(secretKey, 'decryptWebStream') as KemSecret),
    sign: async (data, secretKey, options) =>
      await sign(data, key(secretKey, 'sign') as SecretKey<'ml-dsa-87'>, options),
    verify: async (data, signature, publicKey, options) =>
      await verify(data, signature, key(publicKey, 'verify') as PublicKey<'ml-dsa-87'>, options),
  } satisfies ProfileApi);
}
