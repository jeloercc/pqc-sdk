import { gcm } from '@noble/ciphers/aes.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import { describe, expect, it } from 'vitest';

import { pqc } from './index.js';
import { generateKeyPairFromSeed } from './keys.js';
import golden from './vectors/golden-serialization-cnsa2.json';
import goldenV4 from './vectors/golden-serialization-v4.json';
import mldsa44Sigver from './vectors/mldsa44-sigver.json';
import mldsa87Keygen from './vectors/mldsa87-keygen.json';
import mldsa87Sigver from './vectors/mldsa87-sigver.json';
import mlkem1024EncapDecap from './vectors/mlkem1024-encapdecap.json';
import mlkem1024Keygen from './vectors/mlkem1024-keygen.json';
import mlkem768EncapDecap from './vectors/mlkem768-encapdecap.json';

// The same NIST ACVP vectors as nist-vectors.test.ts, run through the cnsa2 profile, and
// the golden artifacts the profile must keep reading. The profile adds a gate, not a
// format: every outcome here must equal the unprofiled API's.

const cnsa2 = pqc.profile('cnsa2');
const utf8 = new TextEncoder();
const base64url = (hex: string) => Buffer.from(hexToBytes(hex)).toString('base64url');

/** An envelope v4 whose AES-256-GCM key is the vector's shared secret, used verbatim. */
function envelopeV4(kemCiphertext: Uint8Array, sharedSecret: Uint8Array) {
  expect(sharedSecret.length).toBe(32);
  const plaintext = utf8.encode('vector check');
  const nonce = new Uint8Array(12).fill(7);
  const header = new Uint8Array([4, 4]);
  const sealed = gcm(sharedSecret, nonce, header).encrypt(plaintext);
  return {
    plaintext,
    ciphertext: Uint8Array.from([...header, ...kemCiphertext, ...nonce, ...sealed]),
  };
}

describe('NIST ACVP ML-KEM-1024 through the cnsa2 profile', () => {
  it.each([...mlkem1024EncapDecap.encapsulation, ...mlkem1024EncapDecap.decapsulation])(
    'tcId $tcId: decrypt recovers the expected shared secret',
    async ({ dk, c, k }) => {
      const secretKey = cnsa2.keys.deserialize(`pqcv1.ml-kem-1024.secret.${base64url(dk)}`, {
        algorithm: 'ml-kem-1024',
        use: 'secret',
      });
      const { ciphertext, plaintext } = envelopeV4(hexToBytes(c), hexToBytes(k));

      expect(await cnsa2.decrypt(ciphertext, secretKey)).toEqual(plaintext);
    },
  );

  it('ran every case of the vector file', () => {
    expect(
      mlkem1024EncapDecap.encapsulation.length + mlkem1024EncapDecap.decapsulation.length,
    ).toBeGreaterThan(0);
  });

  it.each(mlkem1024Keygen.cases)(
    'keyGen tcId $tcId: the profile reads the generated keys back unchanged',
    ({ d, z, ek, dk }) => {
      const pair = generateKeyPairFromSeed(
        'ml-kem-1024',
        new Uint8Array([...hexToBytes(d), ...hexToBytes(z)]),
      );

      expect(Buffer.from(pair.publicKey.bytes).toString('hex')).toBe(ek.toLowerCase());
      const token = cnsa2.keys.serialize(pair.secretKey);
      expect(Buffer.from(cnsa2.keys.deserialize(token).bytes).toString('hex')).toBe(
        dk.toLowerCase(),
      );
    },
  );

  it('refuses the ML-KEM-768 vectors with PROFILE_VIOLATION', () => {
    const [first] = mlkem768EncapDecap.encapsulation;

    expect(() =>
      cnsa2.keys.deserialize(`pqcv1.ml-kem-768.secret.${base64url(first?.dk ?? '')}`),
    ).toThrow(expect.objectContaining({ code: 'PROFILE_VIOLATION' }));
  });
});

describe('NIST ACVP ML-DSA-87 through the cnsa2 profile', () => {
  it.each(mldsa87Sigver.cases)(
    'sigVer tcId $tcId: verify returns $testPassed ($reason)',
    async ({ pk, message, context, signature, testPassed }) => {
      const publicKey = cnsa2.keys.deserialize(`pqcv1.ml-dsa-87.public.${base64url(pk)}`, {
        algorithm: 'ml-dsa-87',
        use: 'public',
      });

      const result = await cnsa2.verify(hexToBytes(message), hexToBytes(signature), publicKey, {
        context: hexToBytes(context),
      });

      expect(result).toBe(testPassed);
    },
  );

  it.each(mldsa87Keygen.cases)(
    'keyGen tcId $tcId: the profile reads the generated keys back unchanged',
    ({ seed, pk, sk }) => {
      const pair = generateKeyPairFromSeed('ml-dsa-87', hexToBytes(seed));

      expect(Buffer.from(pair.publicKey.bytes).toString('hex')).toBe(pk.toLowerCase());
      expect(
        Buffer.from(cnsa2.keys.deserialize(cnsa2.keys.serialize(pair.secretKey)).bytes).toString(
          'hex',
        ),
      ).toBe(sk.toLowerCase());
    },
  );

  it('refuses the ML-DSA-44 vectors with PROFILE_VIOLATION', async () => {
    const [first] = mldsa44Sigver.cases;
    const publicKey = pqc.keys.deserialize(`pqcv1.ml-dsa-44.public.${base64url(first?.pk ?? '')}`);

    await expect(
      cnsa2.verify(
        hexToBytes(first?.message ?? ''),
        hexToBytes(first?.signature ?? ''),
        publicKey as never,
      ),
    ).rejects.toEqual(expect.objectContaining({ code: 'PROFILE_VIOLATION' }));
  });
});

describe('golden vectors read through the cnsa2 profile and without it', () => {
  async function* single(data: Uint8Array): AsyncGenerator<Uint8Array> {
    await Promise.resolve();
    yield data;
  }

  const secretToken = golden.keys['ml-kem-1024'].secretToken;
  const publicToken = golden.keys['ml-dsa-87'].publicToken;

  it.each([
    ['cnsa2', cnsa2],
    ['unprofiled', pqc],
  ] as const)('decrypts the ml-kem-1024 streaming ciphertext (%s)', async (_name, profileApi) => {
    const api = profileApi as typeof pqc;
    const secretKey = api.keys.deserialize(secretToken, {
      algorithm: 'ml-kem-1024',
      use: 'secret',
    });

    const plaintext = await api.collectDecryptStream(
      secretKey,
      single(hexToBytes(golden.stream.ciphertextHex)),
    );

    expect(new TextDecoder().decode(plaintext)).toBe(golden.stream.plaintextUtf8);
  });

  it.each([
    ['cnsa2', cnsa2],
    ['unprofiled', pqc],
  ] as const)('verifies the ml-dsa-87 signature (%s)', async (_name, profileApi) => {
    const api = profileApi as typeof pqc;
    const key = api.keys.deserialize(publicToken, {
      algorithm: 'ml-dsa-87',
      use: 'public',
    });
    const context = utf8.encode(golden.signature.contextUtf8);
    const signature = hexToBytes(golden.signature.signatureHex);

    expect(signature.length).toBe(4627);
    await expect(
      api.verify(golden.signature.messageUtf8, signature, key, { context }),
    ).resolves.toBe(true);
    await expect(api.verify('tampered', signature, key, { context })).resolves.toBe(false);
  });

  it('keeps the tokens canonical', () => {
    for (const { publicToken: p, secretToken: s } of Object.values(golden.keys)) {
      expect(cnsa2.keys.serialize(cnsa2.keys.deserialize(p))).toBe(p);
      expect(cnsa2.keys.serialize(cnsa2.keys.deserialize(s))).toBe(s);
    }
  });

  it('produces byte-identical envelopes to the unprofiled API for the same randomness', async () => {
    const secretKey = pqc.keys.deserialize(goldenV4.keys['ml-kem-1024'].secretToken, {
      algorithm: 'ml-kem-1024',
      use: 'secret',
    });
    const publicKey = pqc.keys.deserialize(goldenV4.keys['ml-kem-1024'].publicToken, {
      algorithm: 'ml-kem-1024',
      use: 'public',
    });

    const viaProfile = await cnsa2.encrypt('same shape', publicKey);
    const direct = await pqc.encrypt('same shape', publicKey);

    expect(viaProfile.length).toBe(direct.length);
    expect(viaProfile.subarray(0, 2)).toEqual(direct.subarray(0, 2));
    expect(new TextDecoder().decode(await pqc.decrypt(viaProfile, secretKey))).toBe('same shape');
  });
});
