import { beforeAll, describe, expect, it } from 'vitest';

import { pqc } from './index.js';
import type { KeyPair } from './types.js';
import { ml_dsa65 } from './vendor/ml-dsa/ml-dsa.js';
import { slh_dsa_sha2_128s } from './vendor/slh-dsa/slh-dsa.js';

// `pqc.verify` returns `false`, never throws, for a signature of the wrong length. Since
// @noble/post-quantum 0.8.0 the provider throws in that case instead of returning `false`,
// so for the algorithms it serves the SDK's own handling is what keeps the contract.

const message = new TextEncoder().encode('firmware image v1.2.3');

// SLH-DSA key generation and signing take seconds, and longer under a loaded test run.
const SLOW_MS = 180_000;

const CASES = [
  { algorithm: 'ml-dsa-65', length: 3309 },
  { algorithm: 'slh-dsa-sha2-128s', length: 7856 },
] as const;

describe.each(CASES)(
  'verify with a wrong-length signature ($algorithm)',
  ({ algorithm, length }) => {
    let pair: KeyPair<typeof algorithm>;
    let signature: Uint8Array;

    beforeAll(async () => {
      pair = await pqc.keys.generate({ algorithm });
      signature = await pqc.sign(message, pair.secretKey);
    }, SLOW_MS);

    it('accepts the real signature at its exact length', async () => {
      expect(signature.length).toBe(length);
      await expect(pqc.verify(message, signature, pair.publicKey)).resolves.toBe(true);
    });

    it.each([
      ['empty', () => new Uint8Array(0)],
      ['one byte', () => new Uint8Array(1)],
      ['one byte short', () => signature.slice(0, length - 1)],
      ['one byte long', () => new Uint8Array([...signature, 0])],
      ['doubled', () => new Uint8Array([...signature, ...signature])],
    ])('returns false for a signature that is %s', async (_label, make) => {
      await expect(pqc.verify(message, make(), pair.publicKey)).resolves.toBe(false);
    });
  },
);

describe('provider tripwire: what the SDK is shielding callers from', () => {
  it('the vendored ML-DSA verify (ported from upstream 0.8.0) throws on a wrong-length signature', () => {
    const { publicKey } = ml_dsa65.keygen();

    expect(() => ml_dsa65.verify(new Uint8Array(1), message, publicKey)).toThrow(/signature/);
    expect(() => ml_dsa65.verify(new Uint8Array(3310), message, publicKey)).toThrow(/signature/);
  });

  it(
    'the vendored SLH-DSA verify (upstream 0.8.0 behaviour) throws on a wrong-length signature',
    () => {
      const { publicKey } = slh_dsa_sha2_128s.keygen();

      expect(() => slh_dsa_sha2_128s.verify(new Uint8Array(1), message, publicKey)).toThrow(
        /signature/,
      );
    },
    SLOW_MS,
  );
});
