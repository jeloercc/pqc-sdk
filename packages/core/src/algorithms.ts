import { isBytes } from '@noble/hashes/utils.js';

import { mldsa65_ed25519 } from './composite.js';
import { PqcError, truncateForError } from './errors.js';
// ML-KEM and ML-DSA resolve to vendored copies of @noble/post-quantum 0.7.1, not to the npm
// package. Four FIPS corrections live inside the primitives, and the published `dist`
// imports @noble/post-quantum as an external runtime import — consumers execute their own
// registry copy, so a patch or override here would never reach them. Vendoring into `src/`
// is the only mechanism by which those corrections ship.
//
//   ML-KEM  — F203-19 (floating-point Compress_d), F203-11 (RBG failure attribution),
//             F203-18 (branch-free implicit-reject selection).
//   ML-DSA  — F204-13 (floating-point Decompose/Power2Round), F204-10 (zeroization on the
//             verification path).
//
// X-Wing's embedded ML-KEM-768 gets the same two corrections via `./x-wing.ts`, which
// reconstructs @noble/post-quantum/hybrid.js's own `ml_kem768_x25519` preset with the
// vendored `ml_kem768` substituted for its npm-internal one — see that file for why the
// combiner itself (`combineKEMS`/`expandSeedXof`/`_ecdhKem`) did not need vendoring.
// SLH-DSA (opt-in `slh-dsa-sha2-128s`) resolves to a vendored copy of the 0.8.0
// `slh-dsa.ts` (`./vendor/slh-dsa/`), for two FIPS 205 corrections the npm package cannot
// carry to consumers: F205-03 (it left the PRFmsg tail, the Hmsg output and verify's
// local copies unwiped) and F205-06 (six constants computed with floating-point division).
// It is still not in FIPS_ALGORITHMS: other FIPS 205 rows remain open. See
// packages/core/src/vendor/slh-dsa/NOTICE.md, docs/compliance/FIPS-205-MATRIX.md §3.12, and
// packages/core/src/vendor/ml-kem/NOTICE.md for provenance and the re-vendoring procedure,
// and docs/compliance/FIPS-203-MATRIX.md §1.3 / FIPS-204-MATRIX.md §1.3 for why it matters.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from './vendor/ml-dsa/ml-dsa.js';
import { ml_kem512, ml_kem768, ml_kem1024, RbgFailureError } from './vendor/ml-kem/ml-kem.js';
import { slh_dsa_sha2_128s } from './vendor/slh-dsa/slh-dsa.js';
import { ml_kem768_x25519 } from './x-wing.js';
import type { Algorithm, KemAlgorithm, KeyUse, PqcKey, SignatureAlgorithm } from './types.js';

interface AlgorithmSpec {
  readonly seedLength: number;
  readonly publicKeyLength: number;
  readonly secretKeyLength: number;
}

/**
 * Structural KEM surface shared by `@noble` implementations (`ml_kem768`,
 * `ml_kem768_x25519`). The optional second argument of `encapsulate` is the
 * derandomization seed used only by deterministic test vectors.
 */
export interface NobleKem {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(
    publicKey: Uint8Array,
    seed?: Uint8Array,
  ): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

export interface KemSpec extends AlgorithmSpec {
  readonly kind: 'kem';
  /** Envelope format version byte this KEM produces (docs/serialization-format.md §2). */
  readonly envelopeVersion: number;
  readonly headerId: number;
  readonly ciphertextLength: number;
  readonly kem: NobleKem;
}

/**
 * Structural signer surface shared by `@noble` ML-DSA implementations
 * (`ml_dsa44`, `ml_dsa65`, `ml_dsa87`) and SLH-DSA (`slh_dsa_sha2_128s`).
 * Mirrors {@link NobleKem}'s role on the
 * KEM side — declares only the methods the SDK actually calls.
 */
export interface NobleSigner {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts?: { context?: Uint8Array; extraEntropy?: Uint8Array },
  ): Uint8Array;
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array,
    opts?: { context?: Uint8Array },
  ): boolean;
}

export interface SignerSpec extends AlgorithmSpec {
  readonly kind: 'signer';
  readonly signatureLength: number;
  /**
   * Bytes of fresh randomness `sign` draws per signature for hedged signing:
   * `rnd` (32 bytes, FIPS 204 Algorithm 2) for ML-DSA, `addrnd` (n bytes,
   * FIPS 205 Algorithm 22) for SLH-DSA.
   */
  readonly signingRandomnessLength: number;
  readonly signer: NobleSigner;
}

export const KEM_ALGORITHMS: Record<KemAlgorithm, KemSpec> = {
  // ML-KEM-512: FIPS 203 security category 1 (≈ AES-128, RBG strength ≥ 128 bits).
  // envelopeVersion 3 / headerId 3 (docs/serialization-format.md §2.3).
  'ml-kem-512': {
    kind: 'kem',
    envelopeVersion: 3,
    headerId: 3,
    kem: ml_kem512,
    seedLength: 64,
    publicKeyLength: 800,
    secretKeyLength: 1632,
    ciphertextLength: 768,
  },
  'ml-kem-768': {
    kind: 'kem',
    envelopeVersion: 1,
    headerId: 1,
    kem: ml_kem768,
    seedLength: 64,
    publicKeyLength: 1184,
    secretKeyLength: 2400,
    ciphertextLength: 1088,
  },
  // ML-KEM-1024: FIPS 203 security category 5 (≈ AES-256, RBG strength ≥ 256 bits).
  // envelopeVersion 4 / headerId 4 (docs/serialization-format.md §2.4).
  'ml-kem-1024': {
    kind: 'kem',
    envelopeVersion: 4,
    headerId: 4,
    kem: ml_kem1024,
    seedLength: 64,
    publicKeyLength: 1568,
    secretKeyLength: 3168,
    ciphertextLength: 1568,
  },
  // X-Wing (draft-connolly-cfrg-xwing-kem-10): X25519 + ML-KEM-768 hybrid.
  // The secret key is the 32-byte seed (draft §5.2); the public key is
  // pk_M(1184)‖pk_X(32) and the ciphertext ct_M(1088)‖ct_X(32) (draft §5.4),
  // both opaque spec-defined units. x-wing keys produce/open the pqcenc.v2
  // envelope (version byte 0x02, headerId 0x02 — docs/serialization-format.md §2.2).
  'x-wing': {
    kind: 'kem',
    envelopeVersion: 2,
    headerId: 2,
    kem: ml_kem768_x25519,
    seedLength: 32,
    publicKeyLength: 1216,
    secretKeyLength: 32,
    ciphertextLength: 1120,
  },
};

export const SIGNATURE_ALGORITHMS: Record<SignatureAlgorithm, SignerSpec> = {
  'ml-dsa-44': {
    kind: 'signer',
    signer: ml_dsa44,
    seedLength: 32,
    publicKeyLength: 1312,
    secretKeyLength: 2560,
    signatureLength: 2420,
    signingRandomnessLength: 32,
  },
  'ml-dsa-65': {
    kind: 'signer',
    signer: ml_dsa65,
    seedLength: 32,
    publicKeyLength: 1952,
    secretKeyLength: 4032,
    signatureLength: 3309,
    signingRandomnessLength: 32,
  },
  'ml-dsa-87': {
    kind: 'signer',
    signer: ml_dsa87,
    seedLength: 32,
    publicKeyLength: 2592,
    secretKeyLength: 4896,
    signatureLength: 4627,
    signingRandomnessLength: 32,
  },
  // SLH-DSA-SHA2-128s: FIPS 205 Table 2 (n = 16, security category 1). Opt-in only, never
  // a default. The seed is SK.seed || SK.prf || PK.seed (3n bytes, FIPS 205 Algorithm 21);
  // the secret key embeds the public key (SK.seed || SK.prf || PK.seed || PK.root).
  'slh-dsa-sha2-128s': {
    kind: 'signer',
    signer: slh_dsa_sha2_128s,
    seedLength: 48,
    publicKeyLength: 32,
    secretKeyLength: 64,
    signatureLength: 7856,
    signingRandomnessLength: 16,
  },
  // Composite ML-DSA-65 + Ed25519 (RFC 10073, id-MLDSA65-Ed25519-SHA512): both halves must
  // verify. Seed and secret key are mldsaSeed(32) || edSK(32); the randomness is ML-DSA's.
  'mldsa65-ed25519': {
    kind: 'signer',
    signer: mldsa65_ed25519,
    seedLength: 64,
    publicKeyLength: 1984,
    secretKeyLength: 64,
    signatureLength: 3373,
    signingRandomnessLength: 32,
  },
};

export const ALGORITHMS: Record<Algorithm, KemSpec | SignerSpec> = {
  ...KEM_ALGORITHMS,
  ...SIGNATURE_ALGORITHMS,
};

export function getAlgorithm(algorithm: string): KemSpec | SignerSpec {
  const spec = Object.hasOwn(ALGORITHMS, algorithm)
    ? (ALGORITHMS as Record<string, KemSpec | SignerSpec>)[algorithm]
    : undefined;
  if (!spec) {
    // The name can come from an untrusted serialized key: bound the echo.
    throw new PqcError(
      'UNSUPPORTED_ALGORITHM',
      `Unsupported algorithm: ${truncateForError(algorithm)}`,
    );
  }
  return spec;
}

export function keyLengthFor(spec: KemSpec | SignerSpec, use: KeyUse): number {
  return use === 'public' ? spec.publicKeyLength : spec.secretKeyLength;
}

/**
 * Whether `value` has the runtime shape of a {@link PqcKey}: an object with a
 * string `algorithm`, a string `use` and `Uint8Array` `bytes`. The types
 * already require this, but plain JavaScript callers and hand-built keys reach
 * the runtime without that guarantee.
 *
 * `bytes` is checked with `@noble/hashes`' `isBytes`, not `instanceof
 * Uint8Array`: a Uint8Array from another realm (node:vm, iframes, Jest with
 * jsdom) fails `instanceof` but is a valid key buffer, and the primitives
 * accept it.
 */
export function isKeyShaped(value: unknown): value is PqcKey {
  if (typeof value !== 'object' || value === null) return false;
  const key = value as Record<string, unknown>;
  return (
    typeof key['algorithm'] === 'string' && typeof key['use'] === 'string' && isBytes(key['bytes'])
  );
}

/**
 * Throws `INVALID_KEY` unless `value` is shaped like a key, so a malformed
 * argument fails with a documented error instead of a raw `TypeError`.
 */
export function requireKeyShape(value: unknown, operation: string): asserts value is PqcKey {
  if (!isKeyShaped(value)) {
    throw new PqcError(
      'INVALID_KEY',
      `${operation} requires a key object with algorithm, use and bytes (Uint8Array)`,
    );
  }
}

/** Validates a key's shape, algorithm, use and length before operating with it. */
export function requireKey<K extends 'kem' | 'signer'>(
  key: PqcKey,
  kind: K,
  use: KeyUse,
  operation: string,
): K extends 'kem' ? KemSpec : SignerSpec {
  requireKeyShape(key, operation);
  const spec = getAlgorithm(key.algorithm);
  if (spec.kind !== kind) {
    throw new PqcError(
      'WRONG_ALGORITHM',
      `${operation} requires an ${kind === 'kem' ? 'ML-KEM' : 'ML-DSA'} key, got ${key.algorithm}`,
    );
  }
  if (key.use !== use) {
    throw new PqcError('WRONG_KEY_USE', `${operation} requires the ${use} key, got ${key.use}`);
  }
  if (key.bytes.length !== keyLengthFor(spec, use)) {
    throw new PqcError(
      'INVALID_KEY',
      `${key.algorithm} ${use} key has invalid length: ${key.bytes.length}`,
    );
  }
  return spec as K extends 'kem' ? KemSpec : SignerSpec;
}

/**
 * Encapsulates to a public key, mapping any upstream `@noble` throw to a
 * documented `PqcError`.
 *
 * Length validation happens in {@link requireKey}, but a key can be the right
 * length and still be cryptographically unusable: X-Wing's `pk_X` half is an
 * X25519 element, and `@noble/curves` throws for the small-order points
 * (`0`, `1`, both order-8 points, `p-1`) because they drive the shared secret
 * to all-zero. That is fail-closed and correct, but the raw error must not
 * reach callers — errors carry only lengths, algorithm names and key use.
 *
 * @example
 * ```ts
 * import { KEM_ALGORITHMS, encapsulateTo } from '@pqc-sdk/core';
 *
 * const spec = KEM_ALGORITHMS['x-wing'];
 * const { publicKey } = spec.kem.keygen();
 * const { cipherText, sharedSecret } = encapsulateTo(spec, publicKey, 'x-wing');
 * console.log(cipherText.length, sharedSecret.length); // 1120 32
 * ```
 */
export function encapsulateTo(
  spec: KemSpec,
  publicKey: Uint8Array,
  algorithm: KemAlgorithm,
): { cipherText: Uint8Array; sharedSecret: Uint8Array } {
  try {
    return spec.kem.encapsulate(publicKey);
  } catch (cause) {
    if (cause instanceof PqcError) {
      throw cause;
    }
    // Order matters: the specific case first. FIPS 203 Algorithm 20 (steps 2-4) separates
    // "the RBG failed" from an input-check failure, so the two must not collapse into one
    // code — an entropy outage would otherwise send an operator to debug key distribution.
    // Reachable for both ml-kem-768 (the vendored primitive's own sampleRandomness) and
    // x-wing (x-wing.ts wraps its composed encapsulate to sample via the same
    // sampleRandomness before combineKEMS's own unpatched default parameter ever runs —
    // see x-wing.ts's module doc comment and FIPS-203-MATRIX.md §3.4 and §3.11 as of
    // 8c135fa: https://github.com/jeloercc/pqc-sdk/blob/8c135fa31e1efd2e8faeabea23d2cb833e55092f/docs/compliance/FIPS-203-MATRIX.md#L254,
    // https://github.com/jeloercc/pqc-sdk/blob/8c135fa31e1efd2e8faeabea23d2cb833e55092f/docs/compliance/FIPS-203-MATRIX.md#L682).
    if (cause instanceof RbgFailureError) {
      throw new PqcError(
        'RBG_FAILURE',
        `${algorithm} encapsulation aborted: the platform RBG failed to produce randomness`,
      );
    }
    throw new PqcError('INVALID_KEY', `${algorithm} public key is not a valid encapsulation key`);
  }
}
