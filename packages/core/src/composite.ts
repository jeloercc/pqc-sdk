import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';

import { ml_dsa65 } from './vendor/ml-dsa/ml-dsa.js';

// Composite ML-DSA, id-MLDSA65-Ed25519-SHA512 (RFC 10073). A signature is valid only if
// both the ML-DSA-65 and the Ed25519 half verify over the same message representative
//
//   M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//
// ML-DSA also takes Label as its own context string, so neither half verifies as a plain
// signature over M. Serializations are the RFC's plain concatenations (§4):
// public key mldsaPK || edPK, secret key mldsaSeed || edSK, signature mldsaSig || edSig.

const utf8 = new TextEncoder();
const PREFIX = utf8.encode('CompositeAlgorithmSignatures2025');
const LABEL = utf8.encode('COMPSIG-MLDSA65-Ed25519-SHA512');

const SEED_PART = 32;
const SECRET_KEY_LENGTH = 2 * SEED_PART;
const ML_DSA_PUBLIC_KEY = 1952;
const PUBLIC_KEY_LENGTH = ML_DSA_PUBLIC_KEY + 32;
const ML_DSA_SIGNATURE = 3309;
const SIGNATURE_LENGTH = ML_DSA_SIGNATURE + 64;

function messageRepresentative(
  message: Uint8Array,
  context: Uint8Array = new Uint8Array(0),
): Uint8Array {
  // The caller (sign.ts) has already bounded the context to 255 bytes: `sign` throws and
  // `verify` returns false. Checked again here because |ctx| is encoded in one byte below.
  if (context.length > 255) throw new RangeError('context must be at most 255 bytes');
  return concatBytes(PREFIX, LABEL, Uint8Array.of(context.length), context, sha512(message));
}

/** Expands the ML-DSA seed, hands the key pair to `use`, then wipes the expanded secret. */
function withMlDsaKeys<T>(
  seed: Uint8Array,
  use: (keys: { publicKey: Uint8Array; secretKey: Uint8Array }) => T,
): T {
  const keys = ml_dsa65.keygen(seed);
  try {
    return use(keys);
  } finally {
    keys.secretKey.fill(0);
  }
}

export const mldsa65_ed25519 = {
  /** The secret key is the 64-byte seed itself, copied. */
  keygen(seed: Uint8Array = new Uint8Array(0)): { publicKey: Uint8Array; secretKey: Uint8Array } {
    if (seed.length !== SECRET_KEY_LENGTH) {
      throw new Error('mldsa65-ed25519: seed must be 64 bytes');
    }
    const publicKey = withMlDsaKeys(seed.subarray(0, SEED_PART), (mlDsa) =>
      concatBytes(mlDsa.publicKey, ed25519.getPublicKey(seed.subarray(SEED_PART))),
    );
    return { publicKey, secretKey: Uint8Array.from(seed) };
  },

  sign(
    message: Uint8Array,
    secretKey: Uint8Array,
    opts: { context?: Uint8Array; extraEntropy?: Uint8Array } = {},
  ): Uint8Array {
    const representative = messageRepresentative(message, opts.context);
    const mlDsaSignature = withMlDsaKeys(secretKey.subarray(0, SEED_PART), (mlDsa) =>
      ml_dsa65.sign(representative, mlDsa.secretKey, {
        context: LABEL,
        ...(opts.extraEntropy && { extraEntropy: opts.extraEntropy }),
      }),
    );
    return concatBytes(mlDsaSignature, ed25519.sign(representative, secretKey.subarray(SEED_PART)));
  },

  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    opts: { context?: Uint8Array } = {},
  ): boolean {
    // Exact lengths: subarray would otherwise accept trailing bytes.
    if (signature.length !== SIGNATURE_LENGTH || publicKey.length !== PUBLIC_KEY_LENGTH) {
      return false;
    }
    const representative = messageRepresentative(message, opts.context);
    const mlDsaValid = ml_dsa65.verify(
      signature.subarray(0, ML_DSA_SIGNATURE),
      representative,
      publicKey.subarray(0, ML_DSA_PUBLIC_KEY),
      { context: LABEL },
    );
    // Strict mode: noble's ZIP-215 default accepts non-canonical encodings and small-order
    // public keys.
    const edValid = ed25519.verify(
      signature.subarray(ML_DSA_SIGNATURE),
      representative,
      publicKey.subarray(ML_DSA_PUBLIC_KEY),
      { zip215: false },
    );
    return mlDsaValid && edValid;
  },
};
