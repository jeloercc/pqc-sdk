import { describe, expect, it, vi } from 'vitest';

import { PqcError, checkSecretKey, pqc } from './index.js';
import type { PublicKey, SecretKey } from './types.js';
import keygenVectors from './vectors/slhdsa-sha2-128s-keygen.json';

// FIPS 205 §3.1 (matrix row F205-05): when assurance of private-key possession is obtained
// by regeneration, the owner checks that the private key is 4n bytes long, recomputes
// PK.root from SK.seed and PK.seed, and compares it with the PK.root in the private key.

// The vendored keygen is wrapped so the wipe test can see the seed it is handed and the
// key pair it returns. Every call still goes to the real function.
const keygenCalls: { seed: Uint8Array; out: { publicKey: Uint8Array; secretKey: Uint8Array } }[] =
  [];
vi.mock('./vendor/slh-dsa/slh-dsa.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('./vendor/slh-dsa/slh-dsa.js')>();
  const signer = real.slh_dsa_sha2_128s;
  return {
    ...real,
    slh_dsa_sha2_128s: {
      ...signer,
      keygen: (seed?: Uint8Array) => {
        const out = signer.keygen(seed);
        if (seed !== undefined) keygenCalls.push({ seed, out });
        return out;
      },
    },
  };
});

const ALGORITHM = 'slh-dsa-sha2-128s';
// Regenerating PK.root builds the top XMSS tree (2^9 WOTS+ leaves); slow on small hosts and
// when the test run shares the CPU with other packages.
const TIMEOUT_MS = 120_000;

const hex = (value: string): Uint8Array => Uint8Array.from(Buffer.from(value, 'hex'));
const secretKey = (bytes: Uint8Array): SecretKey<typeof ALGORITHM> => ({
  algorithm: ALGORITHM,
  use: 'secret',
  bytes,
});
const publicKey = (bytes: Uint8Array): PublicKey<typeof ALGORITHM> => ({
  algorithm: ALGORITHM,
  use: 'public',
  bytes,
});
const flipBit = (bytes: Uint8Array, index: number): Uint8Array => {
  const copy = Uint8Array.from(bytes);
  copy[index]! ^= 0x01;
  return copy;
};

const cases = keygenVectors.cases;
const first = cases[0]!;
const second = cases[1]!;

describe('checkSecretKey (FIPS 205 §3.1, F205-05)', { timeout: TIMEOUT_MS }, () => {
  it('is part of pqc.keys', () => {
    expect(pqc.keys.checkSecretKey).toBe(checkSecretKey);
  });

  it.each(cases.map((c) => [c.tcId, c] as const))(
    'accepts the NIST ACVP keyGen secret key, tcId %i, alone and with its public key',
    async (_tcId, c) => {
      await expect(checkSecretKey(secretKey(hex(c.sk)))).resolves.toBe(true);
      await expect(checkSecretKey(secretKey(hex(c.sk)), publicKey(hex(c.pk)))).resolves.toBe(true);
    },
  );

  it('accepts a key pair from pqc.keys.generate', async () => {
    const pair = await pqc.keys.generate({ algorithm: ALGORITHM });
    await expect(checkSecretKey(pair.secretKey, pair.publicKey)).resolves.toBe(true);
  });

  // SK.seed || SK.prf || PK.seed || PK.root, n = 16 bytes each.
  it.each([
    ['SK.seed', 0],
    ['SK.seed', 15],
    ['PK.seed', 32],
    ['PK.seed', 47],
    ['PK.root', 48],
    ['PK.root', 63],
  ])('rejects a secret key with one bit flipped in %s (byte %i)', async (_part, index) => {
    await expect(checkSecretKey(secretKey(flipBit(hex(first.sk), index)))).resolves.toBe(false);
  });

  // SK.prf does not enter PK.root, so the §3.1 regeneration check cannot see it. This test
  // records that limit; it is not a property the check is meant to have.
  it('does not detect a change in SK.prf, which PK.root does not depend on', async () => {
    await expect(checkSecretKey(secretKey(flipBit(hex(first.sk), 16)))).resolves.toBe(true);
  });

  it.each([0, 48, 63, 65, 96])('rejects a secret key of %i bytes', async (length) => {
    const bytes = new Uint8Array(length);
    bytes.set(hex(first.sk).subarray(0, Math.min(length, 64)));
    await expect(checkSecretKey(secretKey(bytes))).resolves.toBe(false);
  });

  it('rejects a public key that belongs to another key pair', async () => {
    await expect(checkSecretKey(secretKey(hex(first.sk)), publicKey(hex(second.pk)))).resolves.toBe(
      false,
    );
  });

  it.each([
    ['PK.seed', 0],
    ['PK.root', 31],
  ])('rejects the matching public key with one bit flipped in %s', async (_part, index) => {
    const pk = publicKey(flipBit(hex(first.pk), index));
    await expect(checkSecretKey(secretKey(hex(first.sk)), pk)).resolves.toBe(false);
  });

  it('rejects a public key of the wrong length', async () => {
    const pk = publicKey(hex(first.pk).subarray(0, 31));
    await expect(checkSecretKey(secretKey(hex(first.sk)), pk)).resolves.toBe(false);
  });

  it('leaves the caller keys unchanged', async () => {
    const sk = hex(first.sk);
    const pk = hex(first.pk);
    await checkSecretKey(secretKey(sk), publicKey(pk));
    expect(sk).toEqual(hex(first.sk));
    expect(pk).toEqual(hex(first.pk));
  });

  // FIPS 205 §3.1, as for F205-03: the regeneration seed (SK.seed || SK.prf || PK.seed) and
  // the regenerated key pair are local copies of the inputs and are destroyed after use.
  it('wipes the regeneration seed and the regenerated key pair', async () => {
    keygenCalls.length = 0;
    await expect(checkSecretKey(secretKey(hex(first.sk)), publicKey(hex(first.pk)))).resolves.toBe(
      true,
    );
    await expect(checkSecretKey(secretKey(flipBit(hex(first.sk), 63)))).resolves.toBe(false);

    expect(keygenCalls).toHaveLength(2);
    for (const { seed, out } of keygenCalls) {
      expect(seed).toHaveLength(48);
      expect(seed).toEqual(new Uint8Array(48));
      expect(out.secretKey).toEqual(new Uint8Array(64));
      expect(out.publicKey).toEqual(new Uint8Array(32));
    }
  });

  it('throws for keys it cannot check', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-dsa-65' });
    await expect(checkSecretKey(pair.secretKey as never)).rejects.toMatchObject({
      code: 'UNSUPPORTED_ALGORITHM',
    });
    await expect(
      checkSecretKey({ algorithm: ALGORITHM, use: 'public', bytes: hex(first.pk) } as never),
    ).rejects.toMatchObject({ code: 'WRONG_KEY_USE' });
    await expect(
      checkSecretKey(secretKey(hex(first.sk)), secretKey(hex(first.sk)) as never),
    ).rejects.toMatchObject({ code: 'WRONG_KEY_USE' });
    await expect(
      checkSecretKey(secretKey(hex(first.sk)), pair.publicKey as never),
    ).rejects.toMatchObject({ code: 'WRONG_ALGORITHM' });
    await expect(checkSecretKey({ bytes: 'x' } as never)).rejects.toBeInstanceOf(PqcError);
  });
});
