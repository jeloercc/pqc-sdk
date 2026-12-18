import { gcm } from '@noble/ciphers/aes.js';
import { isBytes } from '@noble/hashes/utils.js';

import { KEM_ALGORITHMS, encapsulateTo, requireKey } from './algorithms.js';
import { PqcError } from './errors.js';
import type {
  DecryptOptions,
  EncryptOptions,
  KemAlgorithm,
  PublicKey,
  SecretKey,
} from './types.js';
import { RbgFailureError, sampleRandomness } from './vendor/ml-kem/ml-kem.js';

const NONCE_LENGTH = 12;
const GCM_TAG_LENGTH = 16;

const utf8 = new TextEncoder();

function toBytes(data: Uint8Array | string): Uint8Array {
  return typeof data === 'string' ? utf8.encode(data) : data;
}

/**
 * Validates the caller's `aad` and returns the bytes AES-GCM authenticates:
 * the 2-byte envelope header followed by the caller's AAD. The header has a
 * fixed length, so `header ‖ aad` is unambiguous. With no AAD (absent or empty)
 * this is the header alone, which is exactly what `encrypt` authenticated
 * before the option existed.
 */
function authenticatedData(header: Uint8Array, aad: Uint8Array | undefined): Uint8Array {
  if (aad === undefined || aad.length === 0) {
    return header;
  }
  const out = new Uint8Array(header.length + aad.length);
  out.set(header, 0);
  out.set(aad, header.length);
  return out;
}

/**
 * Validates `options` and returns a private copy of its `aad`. Everything here is a caller
 * bug rather than an attack, and each case would otherwise leave a ciphertext silently
 * unbound: the AAD passed as the options argument itself, a detached view (its length
 * reads 0), or an object that only looks like a `Uint8Array`.
 */
function requireAadBytes(options: unknown): Uint8Array | undefined {
  if (options === undefined) {
    return undefined;
  }
  if (
    typeof options !== 'object' ||
    options === null ||
    ArrayBuffer.isView(options) ||
    Array.isArray(options)
  ) {
    throw new PqcError('INVALID_AAD', 'options must be an object such as { aad }');
  }
  const aad = (options as { readonly aad?: unknown }).aad;
  if (aad === undefined) {
    return undefined;
  }
  if (isBytes(aad)) {
    try {
      // Copies the real contents, ignoring an overridden `length`, and throws on a
      // detached or out-of-bounds view and on a Proxy.
      return new Uint8Array(aad);
    } catch {
      // Reported below as INVALID_AAD.
    }
  }
  throw new PqcError('INVALID_AAD', 'aad must be a Uint8Array');
}

/**
 * Hybrid encryption: encapsulates a secret with the public key's KEM and
 * encrypts the data with AES-256-GCM using that secret. The result is a
 * single self-contained `Uint8Array` that only {@link decrypt} can open.
 *
 * The key chooses the envelope (docs/serialization-format.md §2): an
 * `ml-kem-768` key (FIPS 203) produces a v1 envelope, an `x-wing` key
 * (X25519 + ML-KEM-768 hybrid, draft-connolly-cfrg-xwing-kem-10) a v2 one.
 *
 * `options.aad` binds application context (a record id, a recipient id, a schema
 * version) to the ciphertext. It is authenticated, not encrypted, and not stored:
 * pass the same bytes to {@link decrypt}, rebuilt from where you read the
 * ciphertext, never from the ciphertext. Changing the value later makes existing
 * ciphertexts undecryptable. Without it the output is unchanged.
 *
 * @throws {PqcError} `INVALID_AAD` when `options` is not an object, or `options.aad` is
 * not a usable `Uint8Array`.
 *
 * @example
 * ```ts
 * import { pqc } from '@pqc-sdk/core';
 *
 * const pair = await pqc.keys.generate();
 * const ciphertext = await pqc.encrypt('sensitive data', pair.publicKey);
 *
 * const hybrid = await pqc.keys.generate({ algorithm: 'x-wing' });
 * const v2Ciphertext = await pqc.encrypt('sensitive data', hybrid.publicKey);
 *
 * const aad = new TextEncoder().encode('tenant-42/record-1234');
 * const bound = await pqc.encrypt('sensitive data', pair.publicKey, { aad });
 * ```
 */
export async function encrypt(
  data: Uint8Array | string,
  publicKey: PublicKey<KemAlgorithm>,
  options?: EncryptOptions,
): Promise<Uint8Array> {
  // Validated first: a caller bug is reported before any key, randomness or KEM work.
  const aad = requireAadBytes(options);
  const spec = requireKey(publicKey, 'kem', 'public', 'encrypt');
  const plaintext = toBytes(data);

  // The KEM shared secret is the AES-256 key, verbatim, for both envelopes.
  // v1: the raw ML-KEM-768 shared secret (uniform per FIPS 203, no KDF).
  // v2: X-Wing's shared secret IS its §5.3 combiner output,
  // SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel) — a spec-defined
  // derivation with a fixed domain-separation label and binding to the
  // recipient public key (draft-connolly-cfrg-xwing-kem-10 §5.3). Adding
  // another KDF on top would be exactly the home-grown secret-mixing the
  // never-invent rule forbids; the combiner is the derivation.
  //
  // NONCE SAFETY INVARIANT: a fresh encapsulation is called on every
  // encrypt() invocation, producing a fresh, ephemeral shared secret each
  // time. Because the AES-256 key is never reused across messages, a random
  // 12-byte nonce is safe regardless of message volume — the (key, nonce)
  // pair is unique by the key being unique, not by the nonce alone.
  // This invariant MUST be preserved: do not cache or reuse sharedSecret
  // across calls.
  const { cipherText, sharedSecret } = encapsulateTo(spec, publicKey.bytes, publicKey.algorithm);
  // Consistency with F203-11 / F204-06: draw the nonce through sampleRandomness so an
  // RBG failure here surfaces as PqcError('RBG_FAILURE'), like key generation,
  // encapsulation and signing, instead of the host's raw error. Same single 12-byte
  // draw at the same point, after encapsulation, so the envelope bytes are unchanged.
  let nonce: Uint8Array;
  try {
    nonce = sampleRandomness(NONCE_LENGTH);
  } catch (cause) {
    if (cause instanceof RbgFailureError) {
      throw new PqcError(
        'RBG_FAILURE',
        `${publicKey.algorithm} encryption aborted: the platform RBG failed to produce randomness`,
      );
    }
    throw cause;
  }

  // Bind the 2-byte header (envelopeVersion, headerId), then the caller's aad if any,
  // as AES-GCM additional authenticated data so both are covered by the GCM tag
  // (see decrypt). The aad is never written to the envelope.
  const header = new Uint8Array([spec.envelopeVersion, spec.headerId]);
  const sealed = gcm(sharedSecret, nonce, authenticatedData(header, aad)).encrypt(plaintext);

  const out = new Uint8Array(2 + cipherText.length + nonce.length + sealed.length);
  out.set(header, 0);
  out.set(cipherText, 2);
  out.set(nonce, 2 + cipherText.length);
  out.set(sealed, 2 + cipherText.length + nonce.length);
  return Promise.resolve(out);
}

/**
 * Decrypts a ciphertext produced by {@link encrypt}, discriminating the
 * envelope on its leading version byte (`0x01` = ml-kem-768, `0x02` = x-wing,
 * `0x03` = ml-kem-512, `0x04` = ml-kem-1024; unknown versions fail with
 * `INVALID_CIPHERTEXT`). If the
 * ciphertext was tampered with or the key does not match, it throws
 * {@link PqcError} with code `DECRYPTION_FAILED` — it never returns
 * corrupted data.
 *
 * If the ciphertext was encrypted with `options.aad`, pass the same bytes here.
 * A different, missing or extra `aad` fails with `DECRYPTION_FAILED`, the same
 * error as a tampered ciphertext, so it does not reveal which value would work.
 *
 * @throws {PqcError} `INVALID_AAD` when `options` is not an object, or `options.aad` is
 * not a usable `Uint8Array`.
 *
 * @example
 * ```ts
 * import { pqc } from '@pqc-sdk/core';
 *
 * const plaintext = await pqc.decrypt(ciphertext, pair.secretKey);
 * new TextDecoder().decode(plaintext);
 *
 * // Ciphertext produced with { aad }: the same bytes are required.
 * const opened = await pqc.decrypt(bound, pair.secretKey, { aad });
 * ```
 */
export async function decrypt(
  ciphertext: Uint8Array,
  secretKey: SecretKey<KemAlgorithm>,
  options?: DecryptOptions,
): Promise<Uint8Array> {
  const aad = requireAadBytes(options);
  const spec = requireKey(secretKey, 'kem', 'secret', 'decrypt');

  if (ciphertext.length < 2) {
    throw new PqcError(
      'INVALID_CIPHERTEXT',
      'Ciphertext is truncated or was not produced by pqc.encrypt',
    );
  }
  // This equality check is fail-fast input validation: it discriminates the
  // version and algorithm with a clear INVALID_CIPHERTEXT error before any
  // cryptographic work — covering unknown versions AND cross-version key
  // confusion (a v1 envelope offered to an x-wing key, or v2 to ml-kem-768).
  // The AAD binding below is the *cryptographic* integrity of the header —
  // a tampered-but-known header passing this check still fails the GCM tag.
  // Do not remove either guard in a refactor.
  if (ciphertext[0] !== spec.envelopeVersion || ciphertext[1] !== spec.headerId) {
    throw new PqcError(
      'INVALID_CIPHERTEXT',
      'Unknown header: the ciphertext does not match this version or algorithm',
    );
  }

  const minLength = 2 + spec.ciphertextLength + NONCE_LENGTH + GCM_TAG_LENGTH;
  if (ciphertext.length < minLength) {
    throw new PqcError(
      'INVALID_CIPHERTEXT',
      'Ciphertext is truncated or was not produced by pqc.encrypt',
    );
  }

  // Reconstruct the AAD from the header bytes actually present in the message
  // so AES-GCM authenticates them as part of the tag.
  const header = ciphertext.subarray(0, 2);
  const kemCiphertext = ciphertext.subarray(2, 2 + spec.ciphertextLength);
  const nonce = ciphertext.subarray(
    2 + spec.ciphertextLength,
    2 + spec.ciphertextLength + NONCE_LENGTH,
  );
  const sealed = ciphertext.subarray(2 + spec.ciphertextLength + NONCE_LENGTH);

  // decapsulate stays inside the try: ML-KEM and X-Wing use implicit rejection
  // and do not throw for a valid-length secret key, but any edge case where
  // they (or GCM) throw must still surface as the documented
  // DECRYPTION_FAILED, never a raw upstream error.
  try {
    const sharedSecret = spec.kem.decapsulate(kemCiphertext, secretKey.bytes);
    return Promise.resolve(
      gcm(sharedSecret, nonce, authenticatedData(header, aad)).decrypt(sealed),
    );
  } catch (cause) {
    if (cause instanceof PqcError) {
      throw cause;
    }
    throw new PqcError(
      'DECRYPTION_FAILED',
      'Decryption failed: tampered ciphertext or wrong secret key',
    );
  }
}

/**
 * Names of the KEM algorithms `pqc.encrypt`/`pqc.decrypt` accept, for
 * introspection — e.g. validating a key file holds an encryption key rather
 * than a signing key, without hardcoding the list.
 *
 * @example
 * ```ts
 * import { KEM_NAMES } from '@pqc-sdk/core';
 *
 * KEM_NAMES.includes('x-wing'); // true
 * ```
 */
export const KEM_NAMES = Object.keys(KEM_ALGORITHMS);
