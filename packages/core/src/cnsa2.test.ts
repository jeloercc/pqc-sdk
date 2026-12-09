import { describe, expect, expectTypeOf, it } from 'vitest';

import { CNSA2_ALGORITHMS, FIPS_ALGORITHMS, pqc } from './index.js';
import type { Cnsa2Algorithm, FipsAlgorithm } from './index.js';

describe('CNSA2_ALGORITHMS', () => {
  it('lists exactly ml-kem-1024 then ml-dsa-87', () => {
    expect(CNSA2_ALGORITHMS).toStrictEqual(['ml-kem-1024', 'ml-dsa-87']);
  });

  it('is a subset of FIPS_ALGORITHMS', () => {
    expect(FIPS_ALGORITHMS).toEqual(expect.arrayContaining([...CNSA2_ALGORITHMS]));
  });

  // Enforced by `tsc --noEmit` (the lint script), not by `vitest run`.
  it('has the exact literal types', () => {
    expectTypeOf(CNSA2_ALGORITHMS).toEqualTypeOf<readonly ['ml-kem-1024', 'ml-dsa-87']>();
    expectTypeOf<Cnsa2Algorithm>().toEqualTypeOf<'ml-kem-1024' | 'ml-dsa-87'>();
    expectTypeOf<Cnsa2Algorithm>().toExtend<FipsAlgorithm>();
  });

  it('encrypts and decrypts with the listed KEM', async () => {
    const pair = await pqc.keys.generate({ algorithm: CNSA2_ALGORITHMS[0] });

    const ciphertext = await pqc.encrypt('cnsa 2.0', pair.publicKey);
    const plaintext = await pqc.decrypt(ciphertext, pair.secretKey);

    expect(pair.publicKey.algorithm).toBe('ml-kem-1024');
    expect(new TextDecoder().decode(plaintext)).toBe('cnsa 2.0');
  });

  it('signs and verifies with the listed signature algorithm', async () => {
    const pair = await pqc.keys.generate({ algorithm: CNSA2_ALGORITHMS[1] });

    const signature = await pqc.sign('cnsa 2.0', pair.secretKey);

    expect(pair.publicKey.algorithm).toBe('ml-dsa-87');
    await expect(pqc.verify('cnsa 2.0', signature, pair.publicKey)).resolves.toBe(true);
    await expect(pqc.verify('tampered', signature, pair.publicKey)).resolves.toBe(false);
  });
});
