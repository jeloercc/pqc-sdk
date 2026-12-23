import { isKeyShaped, requireKey, SIGNATURE_ALGORITHMS, type SignerSpec } from './algorithms.js';
import { PqcError } from './errors.js';
import type {
  PqcKey,
  PublicKey,
  SecretKey,
  SignatureAlgorithm,
  SignatureOptions,
} from './types.js';
import { RbgFailureError, sampleRandomness } from './vendor/ml-kem/ml-kem.js';

/** FIPS 204 §5.2 caps the signing context string at 255 bytes. */
const MAX_CONTEXT_LENGTH = 255;

const utf8 = new TextEncoder();

function toBytes(data: Uint8Array | string): Uint8Array {
  return typeof data === 'string' ? utf8.encode(data) : data;
}

function toNobleOptions(options?: SignatureOptions): { context: Uint8Array } | undefined {
  if (!options?.context) {
    return undefined;
  }
  if (options.context.length > MAX_CONTEXT_LENGTH) {
    throw new PqcError(
      'INVALID_CONTEXT',
      `Signature context must be at most ${MAX_CONTEXT_LENGTH} bytes, got ${options.context.length}`,
    );
  }
  return { context: options.context };
}

/**
 * Detects the one condition FIPS 204 §3.6.2 singles out for `verify`: a public key
 * whose length differs from the parameter set's.
 *
 * > "If an implementation of ML-DSA can accept inputs for σ or pk of any other length,
 * > it shall return false whenever the lengths of either of these inputs differ from
 * > their lengths specified in this standard."
 *
 * The signature half of that sentence is satisfied by `verify`'s catch. Both vendored
 * verifiers throw for a wrong-length σ (upstream 0.8.0 behaviour: kept for SLH-DSA and
 * ported onto the vendored ML-DSA), so the catch is load-bearing: removing it would let
 * the throw escape.
 * The public-key half was not: `requireKey` throws `INVALID_KEY` on a length mismatch, and
 * it runs before the try block, so the rejection never reached the catch.
 *
 * This check is deliberately narrow and lives here rather than in `requireKey`.
 * Throwing `INVALID_KEY` for a malformed key is the right convention everywhere else in
 * the SDK — `encrypt`, `decrypt`, `sign`, the streaming entry points — because there a
 * bad key is an operator error with no meaningful "no" to return. `verify` is the one
 * operation whose contract is a boolean, and the one the standard names.
 *
 * Only the length is treated this way. An unknown algorithm, a KEM key, or a secret key
 * passed as public still throws through `requireKey` unchanged: none of those is a
 * length mismatch, and §3.6.2 does not speak to them.
 *
 * @returns `true` only when the key is a well-formed ML-DSA public key reference whose
 * byte length is wrong — the case that must verify to `false` instead of throwing.
 */
function hasWrongVerificationKeyLength(publicKey: PqcKey): boolean {
  // Widened on purpose: `publicKey.algorithm` is typed, but a hand-built or deserialized
  // object can carry anything at runtime, and an unknown algorithm is requireKey's to
  // report — not a length mismatch to swallow. A malformed object is likewise
  // left to requireKey, which reports it as INVALID_KEY.
  if (!isKeyShaped(publicKey)) {
    return false;
  }
  const spec = (SIGNATURE_ALGORITHMS as Record<string, SignerSpec | undefined>)[
    publicKey.algorithm
  ];
  if (spec === undefined || publicKey.use !== 'public') {
    return false;
  }
  return publicKey.bytes.length !== spec.publicKeyLength;
}

/**
 * Signs data with ML-DSA (FIPS 204) or, opt-in, SLH-DSA-SHA2-128s (FIPS 205) or the
 * ML-DSA-65 + Ed25519 hybrid `mldsa65-ed25519` (RFC 10073),
 * in hedged mode (randomized signing, both standards' default). Returns the
 * signature, whose length depends on the key's parameter set (2420 bytes for
 * ML-DSA-44, 3309 for ML-DSA-65, 4627 for ML-DSA-87, 7856 for
 * SLH-DSA-SHA2-128s, 3373 for mldsa65-ed25519). SLH-DSA-SHA2-128s signing is slow in JavaScript — on
 * the order of seconds per signature — and blocks the thread while it runs.
 *
 * @example
 * ```ts
 * import { pqc } from '@pqc-sdk/core';
 *
 * const pair = await pqc.keys.generate({ algorithm: 'ml-dsa-65' });
 * const signature = await pqc.sign(document, pair.secretKey);
 * ```
 */
export async function sign<A extends SignatureAlgorithm>(
  data: Uint8Array | string,
  secretKey: SecretKey<A>,
  options?: SignatureOptions,
): Promise<Uint8Array> {
  const spec = requireKey(secretKey, 'signer', 'secret', 'sign');
  const nobleOptions = toNobleOptions(options);
  // F204-07 (consistency with F203-11): FIPS 204 §5.2 Alg.2 step 7 requires an error
  // indication when rnd cannot be drawn. The vendored signer would call randomBytes
  // itself and leak whatever the host threw, so the SDK draws rnd here through the same
  // RBG boundary as ML-KEM encapsulation and key generation (`sampleRandomness`), which
  // maps every failure mode — throw, missing API, short buffer — to RbgFailureError.
  // Classifying the upstream error by its message instead would miss hosts whose
  // wording differs. Signing stays hedged: rnd is fresh per call and never
  // caller-supplied (F204-14/F204-15 unchanged).
  let rnd: Uint8Array;
  try {
    // 32 bytes for ML-DSA (FIPS 204 Alg. 2 step 5), n bytes of addrnd for SLH-DSA
    // (FIPS 205 Alg. 22 / §9.2); the provider rejects any other length.
    rnd = sampleRandomness(spec.signingRandomnessLength);
  } catch (cause) {
    if (cause instanceof RbgFailureError) {
      throw new PqcError(
        'RBG_FAILURE',
        `${secretKey.algorithm} signing aborted: the platform RBG failed to produce randomness`,
      );
    }
    throw cause;
  }
  const message = toBytes(data);
  try {
    return Promise.resolve(
      spec.signer.sign(message, secretKey.bytes, { ...nobleOptions, extraEntropy: rnd }),
    );
  } finally {
    // Neither signer wipes entropy the caller passed in (F204-09; SLH-DSA since 0.8.0).
    rnd.fill(0);
    // A string message was encoded by the SDK, which owns that copy; a caller's
    // Uint8Array is theirs and is left alone.
    if (typeof data === 'string') {
      message.fill(0);
    }
  }
}

/**
 * Verifies an ML-DSA, SLH-DSA-SHA2-128s or mldsa65-ed25519 signature. Returns `false` for
 * invalid or malformed signatures, for a public key of the wrong length (FIPS 204
 * §3.6.2, applied to every family), and for a context string longer than 255 bytes
 * (FIPS 205 Algorithms 24 and 25, step 1, applied to every family). It never throws
 * because of a corrupted signature, a mis-sized key or an oversized context; it throws
 * only when the key is not a signature public key at all (wrong algorithm, wrong use,
 * unknown algorithm).
 *
 * `sign` still rejects a context over 255 bytes with `PqcError('INVALID_CONTEXT')`, so
 * no signature can exist over one and `false` is the only correct answer here. Versions
 * before 0.14.0 threw `INVALID_CONTEXT` from `verify` in that case too.
 *
 * @throws {PqcError} `WRONG_ALGORITHM`, `WRONG_KEY_USE` or `UNSUPPORTED_ALGORITHM` when
 * `publicKey` is not a signature public key.
 *
 * @example
 * ```ts
 * import { pqc } from '@pqc-sdk/core';
 *
 * const valid = await pqc.verify(document, signature, pair.publicKey);
 * if (!valid) throw new Error('invalid signature');
 * ```
 */
export async function verify<A extends SignatureAlgorithm>(
  data: Uint8Array | string,
  signature: Uint8Array,
  publicKey: PublicKey<A>,
  options?: SignatureOptions,
): Promise<boolean> {
  // FIPS 204 §3.6.2: a wrong-length public key must verify to `false`, not throw.
  // Checked before requireKey, which would otherwise throw INVALID_KEY for it.
  if (hasWrongVerificationKeyLength(publicKey)) {
    return false;
  }
  const spec = requireKey(publicKey, 'signer', 'public', 'verify');
  // FIPS 205 Algorithms 24/25, step 1: "if |ctx| > 255 then return false". Decided here,
  // before any signer runs, for every algorithm: the composite encodes |ctx| in one byte
  // and must never see a longer context, and `sign` refuses one, so no signature exists.
  // Falsy contexts (`undefined`, and `null` from untyped callers) mean "no context", as in
  // `toNobleOptions`.
  if (options?.context && options.context.length > MAX_CONTEXT_LENGTH) {
    return false;
  }
  const nobleOptions = toNobleOptions(options);
  const message = toBytes(data);
  try {
    return Promise.resolve(spec.signer.verify(signature, message, publicKey.bytes, nobleOptions));
  } catch {
    return false;
  } finally {
    // FIPS 205 §3.1 "local copies of the inputs": as in `sign`, the SDK's own encoding of a
    // string message is wiped; a caller's Uint8Array is left alone.
    if (typeof data === 'string') {
      message.fill(0);
    }
  }
}
