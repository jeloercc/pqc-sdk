import { afterEach, describe, expect, it, vi } from 'vitest';

import { ml_kem1024, ml_kem512, ml_kem768 } from '../ml-kem.js';

// Two ML-KEM hardening changes from @noble/post-quantum 0.8.0, ported into the vendored
// copy: a prepared key refuses to be used after clean(), and decapsulation works from one
// snapshot of the ciphertext.

// Runs between K-PKE.Decrypt and the re-encryption comparison: G = SHA3-512 is called there.
const hooks = vi.hoisted(() => ({
  beforeG: undefined as (() => void) | undefined,
  wiped: [] as unknown[],
}));

vi.mock('../utils.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../utils.js')>();
  return {
    ...original,
    cleanBytes: (...targets: Parameters<typeof original.cleanBytes>) => {
      hooks.wiped.push(...targets);
      original.cleanBytes(...targets);
    },
  };
});

vi.mock('@noble/hashes/sha3.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('@noble/hashes/sha3.js')>();
  const sha3_512 = Object.assign(
    (message: Uint8Array) => original.sha3_512(message),
    original.sha3_512,
    {
      create: () => {
        hooks.beforeG?.();
        return original.sha3_512.create();
      },
    },
  );
  return { ...original, sha3_512 };
});

afterEach(() => {
  hooks.beforeG = undefined;
});

const SETS = [
  ['ml-kem-512', ml_kem512],
  ['ml-kem-768', ml_kem768],
  ['ml-kem-1024', ml_kem1024],
] as const;

describe.each(SETS)('%s: prepared key after clean()', (_name, kem) => {
  it('works before clean() and refuses both operations after it', () => {
    const { publicKey, secretKey } = kem.keygen();
    const prepared = kem.prepare(publicKey);
    const { cipherText, sharedSecret } = prepared.encapsulate();
    expect(prepared.decapsulate(cipherText, secretKey)).toEqual(sharedSecret);

    prepared.clean();

    expect(() => prepared.encapsulate()).toThrow(/after clean\(\)/);
    expect(() => prepared.decapsulate(cipherText, secretKey)).toThrow(/after clean\(\)/);
  });

  it('wipes the cached public matrix and vector on clean()', () => {
    const prepared = kem.prepare(kem.keygen().publicKey);
    hooks.wiped.length = 0;

    prepared.clean();

    // t-hat and A-hat: two lists of polynomials, zeroed in place.
    const lists = hooks.wiped.filter(Array.isArray) as Uint16Array[][];
    expect(lists).toHaveLength(2);
    expect(lists.flat().every((poly) => poly.every((c) => c === 0))).toBe(true);
  });

  it('allows clean() to be called twice', () => {
    const prepared = kem.prepare(kem.keygen().publicKey);

    prepared.clean();

    expect(() => prepared.clean()).not.toThrow();
  });
});

describe.each(SETS)('%s: decapsulation uses one snapshot of the ciphertext', (_name, kem) => {
  it.each(['one-shot', 'prepared'] as const)(
    'returns the right secret if the caller buffer changes mid-operation (%s)',
    (path) => {
      const { publicKey, secretKey } = kem.keygen();
      const prepared = kem.prepare(publicKey);
      const { cipherText, sharedSecret } = kem.encapsulate(publicKey);
      const buffer = Uint8Array.from(cipherText);
      let calls = 0;
      hooks.beforeG = () => {
        calls++;
        buffer.fill(0);
      };

      const recovered =
        path === 'one-shot'
          ? kem.decapsulate(buffer, secretKey)
          : prepared.decapsulate(buffer, secretKey);

      // The hook must have fired, or this test proves nothing.
      expect(calls).toBeGreaterThan(0);
      expect(buffer.every((byte) => byte === 0)).toBe(true);
      expect(recovered).toEqual(sharedSecret);
    },
  );

  it.each(['one-shot', 'prepared'] as const)(
    'derives the implicit-rejection key from the same snapshot (%s)',
    (path) => {
      const { publicKey, secretKey } = kem.keygen();
      const prepared = kem.prepare(publicKey);
      const tampered = Uint8Array.from(kem.encapsulate(publicKey).cipherText);
      tampered[0] = (tampered[0] ?? 0) ^ 1;
      const expected = kem.decapsulate(Uint8Array.from(tampered), secretKey);
      const buffer = Uint8Array.from(tampered);
      hooks.beforeG = () => {
        buffer.fill(0);
      };

      const recovered =
        path === 'one-shot'
          ? kem.decapsulate(buffer, secretKey)
          : prepared.decapsulate(buffer, secretKey);

      expect(buffer.every((byte) => byte === 0)).toBe(true);
      expect(recovered).toEqual(expected);
    },
  );
});
