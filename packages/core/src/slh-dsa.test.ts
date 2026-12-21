import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { SIGNATURE_ALGORITHMS } from './algorithms.js';
import { pqc } from './index.js';
import type { KeyPair } from './types.js';

// SLH-DSA-SHA2-128s signing takes seconds in pure JavaScript, so this file signs as few
// times as it can: one shared signature, plus the cases that must observe a fresh call.
// Key generation and signing slow down several-fold when the test run shares the CPU
// with other packages' builds and tests, hence a generous per-test and hook timeout.
const SLH_DSA_TIMEOUT_MS = 180_000;

const ALGORITHM = 'slh-dsa-sha2-128s';
const SIGNATURE_LENGTH = 7856;
const ADDRND_LENGTH = 16;

const utf8 = new TextEncoder();
const message = utf8.encode('firmware image v1.2.3');
const context = utf8.encode('release-signing');

describe('SLH-DSA-SHA2-128s (FIPS 205, opt-in)', { timeout: SLH_DSA_TIMEOUT_MS }, () => {
  let pair: KeyPair<typeof ALGORITHM>;
  let signature: Uint8Array;

  beforeAll(async () => {
    pair = await pqc.keys.generate({ algorithm: ALGORITHM });
    signature = await pqc.sign(message, pair.secretKey, { context });
  }, SLH_DSA_TIMEOUT_MS);

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('is opt-in: the default key pair is still x-wing', async () => {
    const defaultPair = await pqc.keys.generate();

    expect(defaultPair.algorithm).toBe('x-wing');
  });

  it('generates keys with the FIPS 205 Table 2 sizes', () => {
    expect(pair.algorithm).toBe(ALGORITHM);
    expect(pair.publicKey.bytes.length).toBe(32);
    expect(pair.secretKey.bytes.length).toBe(64);
    // The secret key embeds the public key: SK.seed || SK.prf || PK.seed || PK.root.
    expect(pair.secretKey.bytes.subarray(32)).toEqual(pair.publicKey.bytes);
  });

  it('produces a 7856-byte signature that verifies with the same context', async () => {
    expect(signature.length).toBe(SIGNATURE_LENGTH);
    await expect(pqc.verify(message, signature, pair.publicKey, { context })).resolves.toBe(true);
  });

  it('returns false for a different context, message, key or a tampered signature', async () => {
    const other = await pqc.keys.generate({ algorithm: ALGORITHM });
    const tampered = Uint8Array.from(signature);
    tampered[100] = (tampered[100] ?? 0) ^ 0x01;

    await expect(pqc.verify(message, signature, pair.publicKey)).resolves.toBe(false);
    await expect(
      pqc.verify(utf8.encode('firmware image v1.2.4'), signature, pair.publicKey, { context }),
    ).resolves.toBe(false);
    await expect(pqc.verify(message, signature, other.publicKey, { context })).resolves.toBe(false);
    await expect(pqc.verify(message, tampered, pair.publicKey, { context })).resolves.toBe(false);
  });

  it('returns false (never throws) for a signature or public key of the wrong length', async () => {
    const shortKey = { ...pair.publicKey, bytes: pair.publicKey.bytes.subarray(0, 31) };

    await expect(
      pqc.verify(message, signature.subarray(0, SIGNATURE_LENGTH - 1), pair.publicKey, {
        context,
      }),
    ).resolves.toBe(false);
    await expect(pqc.verify(message, new Uint8Array(3309), pair.publicKey)).resolves.toBe(false);
    await expect(pqc.verify(message, signature, shortKey, { context })).resolves.toBe(false);
  });

  // F205-14: FIPS 205 Algorithms 24/25, step 1: "if |ctx| > 255 then return false".
  it('verify returns false, without throwing, for a context over 255 bytes', async () => {
    for (const length of [256, 300]) {
      await expect(
        pqc.verify(message, signature, pair.publicKey, { context: new Uint8Array(length) }),
      ).resolves.toBe(false);
    }
    // The same signature still verifies under its real context.
    await expect(pqc.verify(message, signature, pair.publicKey, { context })).resolves.toBe(true);
  });

  it('rejects an oversized context with INVALID_CONTEXT from sign, before any randomness is drawn', async () => {
    const getRandomValues = vi.fn(<T extends ArrayBufferView>(target: T) => target);
    vi.stubGlobal('crypto', { subtle: globalThis.crypto.subtle, getRandomValues });

    await expect(
      pqc.sign(message, pair.secretKey, { context: new Uint8Array(256) }),
    ).rejects.toMatchObject({ code: 'INVALID_CONTEXT' });
    expect(getRandomValues).not.toHaveBeenCalled();
  });

  it.each(['throw', 'absent', 'short'] as const)(
    'reports RBG_FAILURE and yields no key when the RBG fails during key generation (%s)',
    async (mode) => {
      const real = globalThis.crypto;
      vi.stubGlobal(
        'crypto',
        mode === 'absent'
          ? {}
          : {
              subtle: real.subtle,
              getRandomValues: (target: Uint8Array) => {
                if (mode === 'throw') throw new Error('Synthetic private host message');
                return target.subarray(0, 0);
              },
            },
      );

      await expect(pqc.keys.generate({ algorithm: ALGORITHM })).rejects.toMatchObject({
        code: 'RBG_FAILURE',
      });
    },
  );

  it('does not accept an ML-DSA signature or key in place of an SLH-DSA one', async () => {
    const mlDsa = await pqc.keys.generate({ algorithm: 'ml-dsa-65' });
    const mlDsaSignature = await pqc.sign(message, mlDsa.secretKey);

    await expect(pqc.verify(message, mlDsaSignature, pair.publicKey)).resolves.toBe(false);
    await expect(pqc.verify(message, signature, mlDsa.publicKey, { context })).resolves.toBe(false);
  });

  it('roundtrips both keys through the pqcv1 token format', () => {
    const publicToken = pqc.keys.serialize(pair.publicKey);
    const secretToken = pqc.keys.serialize(pair.secretKey);

    expect(publicToken.startsWith(`pqcv1.${ALGORITHM}.public.`)).toBe(true);
    expect(secretToken.startsWith(`pqcv1.${ALGORITHM}.secret.`)).toBe(true);
    expect(
      pqc.keys.deserialize(publicToken, { algorithm: ALGORITHM, use: 'public' }).bytes,
    ).toEqual(pair.publicKey.bytes);
    expect(
      pqc.keys.deserialize(secretToken, { algorithm: ALGORITHM, use: 'secret' }).bytes,
    ).toEqual(pair.secretKey.bytes);
  });

  it('signs hedged: draws exactly n = 16 fresh bytes per call, wipes them, and differs per call', async () => {
    const drawn: Uint8Array[] = [];
    const real = globalThis.crypto;
    vi.stubGlobal('crypto', {
      subtle: real.subtle,
      getRandomValues: (target: Uint8Array<ArrayBuffer>) => {
        real.getRandomValues(target);
        drawn.push(target);
        return target;
      },
    });

    const second = await pqc.sign(message, pair.secretKey, { context });
    vi.unstubAllGlobals();

    expect(drawn.map((buffer) => buffer.length)).toEqual([ADDRND_LENGTH]);
    expect(drawn[0]).toEqual(new Uint8Array(ADDRND_LENGTH));
    expect(second).not.toEqual(signature);
    await expect(pqc.verify(message, second, pair.publicKey, { context })).resolves.toBe(true);
  });

  it.each(['throw', 'absent', 'short'] as const)(
    'reports RBG_FAILURE when the RBG fails during hedged signing (%s)',
    async (mode) => {
      const real = globalThis.crypto;
      vi.stubGlobal(
        'crypto',
        mode === 'absent'
          ? {}
          : {
              subtle: real.subtle,
              getRandomValues: (target: Uint8Array) => {
                if (mode === 'throw') throw new Error('Synthetic private host message');
                return target.subarray(0, 0);
              },
            },
      );

      await expect(pqc.sign(message, pair.secretKey)).rejects.toMatchObject({
        code: 'RBG_FAILURE',
      });
    },
  );

  it('registers the parameter set with the randomness length the provider requires', () => {
    const spec = SIGNATURE_ALGORITHMS[ALGORITHM];

    expect(spec.signingRandomnessLength).toBe(ADDRND_LENGTH);
    expect(spec.seedLength).toBe(48);
    expect(spec.signatureLength).toBe(SIGNATURE_LENGTH);
  });
});
