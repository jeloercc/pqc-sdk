import { getAlgorithm, requireKeyShape } from './algorithms.js';
import { PqcError } from './errors.js';
import type { PqcKey, PublicKey, SecretKey } from './types.js';
import { slh_dsa_sha2_128s } from './vendor/slh-dsa/slh-dsa.js';
import { equalBytes } from './vendor/slh-dsa/utils.js';

// SLH-DSA-SHA2-128s: n = 16. The private key is SK.seed || SK.prf || PK.seed || PK.root
// (FIPS 205 §9.1, 4n bytes); the public key is PK.seed || PK.root (2n bytes).
const N = 16;
const SECRET_KEY_LENGTH = 4 * N;
const PUBLIC_KEY_LENGTH = 2 * N;
const OPERATION = 'checkSecretKey';

/**
 * Checks possession of an SLH-DSA-SHA2-128s private key by regeneration, as FIPS 205
 * §3.1 describes for the key owner: the secret key must be 4n = 64 bytes, and PK.root
 * recomputed from SK.seed and PK.seed must equal the PK.root stored in the key. When a
 * public key is passed, the recomputed public key must equal it too.
 *
 * Opt-in: `sign` and `verify` do not call it. Regeneration rebuilds the top XMSS tree,
 * which costs about as much as key generation.
 *
 * The comparisons run in constant time. The regeneration seed and the regenerated key
 * pair are wiped before the function returns. SK.prf does not enter PK.root, so this
 * check cannot detect a change to it.
 *
 * Resolves to `false` when a length or a comparison fails. Throws {@link PqcError} for
 * a malformed argument (`INVALID_KEY`), a key of another algorithm
 * (`UNSUPPORTED_ALGORITHM`, or `WRONG_ALGORITHM` for the public key), or a key of the
 * wrong use (`WRONG_KEY_USE`).
 *
 * @example
 * ```ts
 * import { pqc } from '@pqc-sdk/core';
 *
 * const pair = await pqc.keys.generate({ algorithm: 'slh-dsa-sha2-128s' });
 * await pqc.keys.checkSecretKey(pair.secretKey); // true
 * await pqc.keys.checkSecretKey(pair.secretKey, pair.publicKey); // true
 * ```
 */
export async function checkSecretKey(
  secretKey: SecretKey<'slh-dsa-sha2-128s'>,
  publicKey?: PublicKey<'slh-dsa-sha2-128s'>,
): Promise<boolean> {
  return Promise.resolve(checkPossession(secretKey, publicKey));
}

// The checks run on plain `PqcKey`s: callers outside TypeScript can pass any key.
function checkPossession(secretKey: PqcKey, publicKey: PqcKey | undefined): boolean {
  requireKeyShape(secretKey, OPERATION);
  getAlgorithm(secretKey.algorithm);
  if (secretKey.algorithm !== 'slh-dsa-sha2-128s') {
    throw new PqcError(
      'UNSUPPORTED_ALGORITHM',
      `${OPERATION} supports slh-dsa-sha2-128s only, got ${secretKey.algorithm}`,
    );
  }
  if (secretKey.use !== 'secret') {
    throw new PqcError(
      'WRONG_KEY_USE',
      `${OPERATION} requires the secret key, got ${secretKey.use}`,
    );
  }
  if (publicKey !== undefined) {
    requireKeyShape(publicKey, OPERATION);
    getAlgorithm(publicKey.algorithm);
    if (publicKey.use !== 'public') {
      throw new PqcError(
        'WRONG_KEY_USE',
        `${OPERATION} requires the public key as its second argument, got ${publicKey.use}`,
      );
    }
    if (publicKey.algorithm !== secretKey.algorithm) {
      throw new PqcError(
        'WRONG_ALGORITHM',
        `${OPERATION} requires a ${secretKey.algorithm} public key, got ${publicKey.algorithm}`,
      );
    }
  }

  const sk = secretKey.bytes;
  if (sk.length !== SECRET_KEY_LENGTH) return false;
  if (publicKey !== undefined && publicKey.bytes.length !== PUBLIC_KEY_LENGTH) return false;

  // keygen_internal(SK.seed, SK.prf, PK.seed) in the vendored keygen, which takes the
  // three n-byte values concatenated (FIPS 205 Algorithm 18).
  const seed = new Uint8Array(3 * N);
  let regenerated: { publicKey: Uint8Array; secretKey: Uint8Array } | undefined;
  try {
    seed.set(sk.subarray(0, 3 * N));
    regenerated = slh_dsa_sha2_128s.keygen(seed);
    // Both comparisons always run; `&` does not short-circuit.
    const rootMatches = equalBytes(regenerated.publicKey.subarray(N), sk.subarray(3 * N));
    const publicMatches =
      publicKey === undefined || equalBytes(regenerated.publicKey, publicKey.bytes);
    return (Number(rootMatches) & Number(publicMatches)) === 1;
  } finally {
    // FIPS 205 §3.1: local copies of the inputs are destroyed once no longer needed.
    seed.fill(0);
    if (regenerated !== undefined) {
      regenerated.secretKey.fill(0);
      regenerated.publicKey.fill(0);
    }
  }
}
