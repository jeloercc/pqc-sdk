import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { fromBase64Url } from './base64url.js';
import { FIPS_ALGORITHMS, pqc } from './index.js';
import { generateKeyPairFromSeed } from './keys.js';
import type { KeyPair, PublicKey, SecretKey } from './types.js';
import vector from './vectors/rfc10073-mldsa65-ed25519.json' with { type: 'json' };
import { ml_dsa65 } from './vendor/ml-dsa/ml-dsa.js';

// ml_dsa65 is frozen, so calls are observed by wrapping the module rather than spying.
const calls = vi.hoisted(() => ({
  secretKeys: [] as Uint8Array[],
  entropy: [] as (Uint8Array | undefined)[],
}));

vi.mock('./vendor/ml-dsa/ml-dsa.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('./vendor/ml-dsa/ml-dsa.js')>();
  const { keygen, sign } = original.ml_dsa65;
  return {
    ...original,
    ml_dsa65: {
      ...original.ml_dsa65,
      keygen: (...args: Parameters<typeof keygen>) => {
        const keys = keygen(...args);
        calls.secretKeys.push(keys.secretKey);
        return keys;
      },
      sign: (...args: Parameters<typeof sign>) => {
        calls.entropy.push(args[2]?.extraEntropy as Uint8Array | undefined);
        return sign(...args);
      },
    },
  };
});

const ALGORITHM = 'mldsa65-ed25519';
const ML_DSA_SIG = 3309;
const SIG = ML_DSA_SIG + 64;
const ML_DSA_PK = 1952;
const PK = ML_DSA_PK + 32;

const utf8 = new TextEncoder();
const message = utf8.encode('firmware image v1.2.3');
const context = utf8.encode('release-signing');
const LABEL = utf8.encode('COMPSIG-MLDSA65-Ed25519-SHA512');

const fromBase64 = (text: string): Uint8Array =>
  fromBase64Url(text.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''));

// RFC 10073 §2.2, written out here independently of the implementation.
const representative = (m: Uint8Array, ctx = new Uint8Array(0)): Uint8Array =>
  concatBytes(
    utf8.encode('CompositeAlgorithmSignatures2025'),
    LABEL,
    Uint8Array.of(ctx.length),
    ctx,
    sha512(m),
  );

const flip = (bytes: Uint8Array, index: number): Uint8Array => {
  const copy = Uint8Array.from(bytes);
  copy[index] = (copy[index] ?? 0) ^ 0x01;
  return copy;
};

const withBytes = (key: PublicKey<typeof ALGORITHM>, bytes: Uint8Array) => ({ ...key, bytes });

describe('RFC 10073 test vector (id-MLDSA65-Ed25519-SHA512)', () => {
  const m = fromBase64(vector.m);
  const ctx = fromBase64(vector.ctx);
  const pk = fromBase64(vector.pk);
  const sk = fromBase64(vector.sk);
  const s = fromBase64(vector.s);
  const sWithContext = fromBase64(vector.sWithContext);
  const publicKey: PublicKey<typeof ALGORITHM> = { algorithm: ALGORITHM, use: 'public', bytes: pk };
  const secretKey: SecretKey<typeof ALGORITHM> = { algorithm: ALGORITHM, use: 'secret', bytes: sk };

  it('derives the RFC public key from the 64-byte secret key', () => {
    const pair = generateKeyPairFromSeed(ALGORITHM, sk);

    expect(pair.publicKey.bytes).toEqual(pk);
    expect(pair.secretKey.bytes).toEqual(sk);
  });

  it('verifies the RFC signatures with and without context', async () => {
    await expect(pqc.verify(m, s, publicKey)).resolves.toBe(true);
    await expect(pqc.verify(m, sWithContext, publicKey, { context: ctx })).resolves.toBe(true);
  });

  it('does not accept an RFC signature under the other context', async () => {
    await expect(pqc.verify(m, s, publicKey, { context: ctx })).resolves.toBe(false);
    await expect(pqc.verify(m, sWithContext, publicKey)).resolves.toBe(false);
  });

  // The ML-DSA half is hedged; the Ed25519 half is deterministic and pins M' when signing.
  it('reproduces the Ed25519 half of both RFC signatures', async () => {
    const plain = await pqc.sign(m, secretKey);
    const bound = await pqc.sign(m, secretKey, { context: ctx });

    expect(plain.subarray(ML_DSA_SIG)).toEqual(s.subarray(ML_DSA_SIG));
    expect(bound.subarray(ML_DSA_SIG)).toEqual(sWithContext.subarray(ML_DSA_SIG));
    await expect(pqc.verify(m, plain, publicKey)).resolves.toBe(true);
    await expect(pqc.verify(m, bound, publicKey, { context: ctx })).resolves.toBe(true);
  });
});

describe('mldsa65-ed25519 composite signatures', () => {
  let pair: KeyPair<typeof ALGORITHM>;
  let signature: Uint8Array;

  beforeAll(async () => {
    pair = await pqc.keys.generate({ algorithm: ALGORITHM });
    signature = await pqc.sign(message, pair.secretKey, { context });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const verify = (sig: Uint8Array, key = pair.publicKey, m = message, ctx = context) =>
    pqc.verify(m, sig, key, { context: ctx });

  it('generates 1984-byte public and 64-byte secret keys and a 3373-byte signature', async () => {
    expect(pair.publicKey.bytes.length).toBe(PK);
    expect(pair.secretKey.bytes.length).toBe(64);
    expect(signature.length).toBe(SIG);
    await expect(verify(signature)).resolves.toBe(true);
  });

  it("signs M' with the label as ML-DSA context and with pure Ed25519", () => {
    const mPrime = representative(message, context);
    const mlDsaPk = pair.publicKey.bytes.subarray(0, ML_DSA_PK);
    const edPk = pair.publicKey.bytes.subarray(ML_DSA_PK);

    expect(
      ml_dsa65.verify(signature.subarray(0, ML_DSA_SIG), mPrime, mlDsaPk, { context: LABEL }),
    ).toBe(true);
    expect(ed25519.verify(signature.subarray(ML_DSA_SIG), mPrime, edPk, { zip215: false })).toBe(
      true,
    );
  });

  it('copies the seed into the secret key', () => {
    const seed = new Uint8Array(64).fill(7);
    const { secretKey } = generateKeyPairFromSeed(ALGORITHM, seed);
    seed.fill(0);

    expect(secretKey.bytes).toEqual(new Uint8Array(64).fill(7));
  });

  it.each([32, 63, 65])('rejects a %i-byte seed', (length) => {
    expect(() => generateKeyPairFromSeed(ALGORITHM, new Uint8Array(length))).toThrow(
      expect.objectContaining({ code: 'INVALID_KEY' }),
    );
  });

  it('round-trips both keys through pqcv1 tokens', () => {
    for (const key of [pair.publicKey, pair.secretKey]) {
      const token = pqc.keys.serialize(key);

      expect(token.startsWith(`pqcv1.${ALGORITHM}.${key.use}.`)).toBe(true);
      expect(pqc.keys.deserialize(token).bytes).toEqual(key.bytes);
    }
  });

  it.each([
    ['ML-DSA', 100],
    ['Ed25519 R', ML_DSA_SIG],
    ['Ed25519 S', ML_DSA_SIG + 32],
  ])('rejects a signature whose %s half is altered', async (_half, index) => {
    await expect(verify(flip(signature, index))).resolves.toBe(false);
  });

  it('rejects halves taken from signatures of two different messages', async () => {
    const other = utf8.encode('firmware image v1.2.4');
    const second = await pqc.sign(other, pair.secretKey, { context });
    const spliced = concatBytes(signature.subarray(0, ML_DSA_SIG), second.subarray(ML_DSA_SIG));

    await expect(verify(spliced)).resolves.toBe(false);
    await expect(verify(spliced, pair.publicKey, other)).resolves.toBe(false);
  });

  it('returns false for another message, context or key', async () => {
    const other = await pqc.keys.generate({ algorithm: ALGORITHM });

    await expect(verify(signature, pair.publicKey, utf8.encode('x'))).resolves.toBe(false);
    await expect(verify(signature, pair.publicKey, message, utf8.encode('x'))).resolves.toBe(false);
    await expect(verify(signature, other.publicKey)).resolves.toBe(false);
  });

  it.each([0, 64, ML_DSA_SIG, SIG - 1, SIG + 1])(
    'returns false for a %i-byte signature',
    async (length) => {
      const resized = new Uint8Array(length);
      resized.set(signature.subarray(0, length));

      await expect(verify(resized)).resolves.toBe(false);
    },
  );

  it.each([32, ML_DSA_PK, PK - 1, PK + 1])(
    'returns false for a %i-byte public key',
    async (length) => {
      const resized = new Uint8Array(length);
      resized.set(pair.publicKey.bytes.subarray(0, length));

      await expect(verify(signature, withBytes(pair.publicKey, resized))).resolves.toBe(false);
    },
  );

  // R = identity, S = 0 satisfies the Ed25519 equation for an identity public key under
  // ZIP-215; strict RFC 8032 verification refuses the small-order key.
  it('rejects a small-order Ed25519 public key', async () => {
    const identity = new Uint8Array(32);
    identity[0] = 1;
    const forgedEd = concatBytes(identity, new Uint8Array(32));
    expect(ed25519.verify(forgedEd, representative(message, context), identity)).toBe(true);

    const key = concatBytes(pair.publicKey.bytes.subarray(0, ML_DSA_PK), identity);
    const forged = concatBytes(signature.subarray(0, ML_DSA_SIG), forgedEd);

    await expect(verify(forged, withBytes(pair.publicKey, key))).resolves.toBe(false);
  });

  it('returns false, without throwing, for an undecodable Ed25519 key half', async () => {
    const key = concatBytes(
      pair.publicKey.bytes.subarray(0, ML_DSA_PK),
      new Uint8Array(32).fill(0xff),
    );

    await expect(verify(signature, withBytes(pair.publicKey, key))).resolves.toBe(false);
  });

  it('accepts a 255-byte context; over 255, sign throws and verify returns false', async () => {
    const longest = new Uint8Array(255).fill(1);
    const tooLong = new Uint8Array(256);
    const bound = await pqc.sign(message, pair.secretKey, { context: longest });
    const invalid: unknown = expect.objectContaining({ code: 'INVALID_CONTEXT' });

    await expect(verify(bound, pair.publicKey, message, longest)).resolves.toBe(true);
    await expect(pqc.sign(message, pair.secretKey, { context: tooLong })).rejects.toEqual(invalid);
    // The representative encodes |ctx| in one byte, so a longer context must never reach it.
    await expect(verify(bound, pair.publicKey, message, tooLong)).resolves.toBe(false);
  });

  it('hedges the ML-DSA half and wipes the randomness it drew', async () => {
    calls.entropy.length = 0;
    const again = await pqc.sign(message, pair.secretKey, { context });

    expect(again.subarray(0, ML_DSA_SIG)).not.toEqual(signature.subarray(0, ML_DSA_SIG));
    expect(again.subarray(ML_DSA_SIG)).toEqual(signature.subarray(ML_DSA_SIG));
    expect(calls.entropy).toEqual([new Uint8Array(32)]);
  });

  it('wipes the expanded ML-DSA secret key after signing and key generation', async () => {
    calls.secretKeys.length = 0;

    await pqc.sign(message, pair.secretKey);
    await pqc.keys.generate({ algorithm: ALGORITHM });

    expect(calls.secretKeys).toHaveLength(2);
    for (const secretKey of calls.secretKeys) {
      expect(secretKey.every((byte) => byte === 0)).toBe(true);
    }
  });

  it('reports RBG_FAILURE from signing and key generation', async () => {
    vi.stubGlobal('crypto', undefined);
    const failure: unknown = expect.objectContaining({ code: 'RBG_FAILURE' });

    await expect(pqc.sign(message, pair.secretKey)).rejects.toEqual(failure);
    await expect(pqc.keys.generate({ algorithm: ALGORITHM })).rejects.toEqual(failure);
  });

  it('carries no FIPS claim', () => {
    expect(FIPS_ALGORITHMS as readonly string[]).not.toContain(ALGORITHM);
  });
});
