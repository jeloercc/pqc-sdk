import { hexToBytes } from '@noble/hashes/utils.js';
import { describe, expect, expectTypeOf, it } from 'vitest';

import type { Algorithm, ProfileApi, PublicKey } from './index.js';
import {
  CNSA2_ALGORITHMS,
  FIPS_ALGORITHMS,
  PqcError,
  SUPPORTED_ALGORITHMS,
  assertProfile,
  pqc,
  requireProfileAlgorithm,
} from './index.js';
import { generateKeyPairFromSeed } from './keys.js';
import goldenStreaming from './vectors/golden-serialization-streaming.json';
import goldenV1 from './vectors/golden-serialization-v1.json';
import goldenV4 from './vectors/golden-serialization-v4.json';

const cnsa2 = pqc.profile('cnsa2');
const utf8 = new TextEncoder();
const REJECTED = [
  'ml-kem-512',
  'ml-kem-768',
  'x-wing',
  'ml-dsa-44',
  'ml-dsa-65',
  'slh-dsa-sha2-128s',
  'mldsa65-ed25519',
] as const;
const KEM_REJECTED = ['ml-kem-512', 'ml-kem-768', 'x-wing'] as const;
const SIGNER_REJECTED = ['ml-dsa-44', 'ml-dsa-65', 'slh-dsa-sha2-128s', 'mldsa65-ed25519'] as const;

const key = (algorithm: string, use: 'public' | 'secret') => ({
  algorithm,
  use,
  bytes: new Uint8Array(32),
});

const violation: unknown = expect.objectContaining({ code: 'PROFILE_VIOLATION' });
const unsupported: unknown = expect.objectContaining({ code: 'UNSUPPORTED_PROFILE' });

async function* chunks(...parts: string[]): AsyncGenerator<Uint8Array> {
  for (const part of parts) {
    await Promise.resolve();
    yield utf8.encode(part);
  }
}

async function drain(source: AsyncIterable<Uint8Array>): Promise<Uint8Array[]> {
  const out: Uint8Array[] = [];
  for await (const chunk of source) out.push(chunk);
  return out;
}

describe('pqc.profile: selection', () => {
  it('accepts cnsa2 and exposes the same operations as pqc', () => {
    expect(Object.keys(cnsa2).sort()).toEqual(
      Object.keys(pqc)
        .filter((name) => name !== 'profile')
        .sort(),
    );
    expect(Object.keys(cnsa2.keys).sort()).toEqual(['deserialize', 'generate', 'serialize']);
  });

  it.each(['cnsa3', '', 'CNSA2', 'cnsa2 ', undefined, null, 42, {}, '__proto__', 'constructor'])(
    'rejects the profile name %j with UNSUPPORTED_PROFILE',
    (name) => {
      expect(() => pqc.profile(name as never)).toThrow(unsupported);
      expect(() => assertProfile(name)).toThrow(unsupported);
    },
  );

  it('keeps pqc, SUPPORTED_ALGORITHMS and FIPS_ALGORITHMS as they were', () => {
    expect(Object.keys(pqc).sort()).toEqual(
      [
        'collectDecryptStream',
        'decrypt',
        'decryptStream',
        'decryptWebStream',
        'encrypt',
        'encryptStream',
        'encryptWebStream',
        'keys',
        'profile',
        'sign',
        'verify',
      ].sort(),
    );
    expect(SUPPORTED_ALGORITHMS).toContain('x-wing');
    expect(FIPS_ALGORITHMS).toStrictEqual([
      'ml-kem-512',
      'ml-kem-768',
      'ml-kem-1024',
      'ml-dsa-44',
      'ml-dsa-65',
      'ml-dsa-87',
    ]);
  });

  it('does not change the unprofiled default, even after a profile exists', async () => {
    pqc.profile('cnsa2');

    expect((await pqc.keys.generate()).algorithm).toBe('x-wing');
    expect((await pqc.keys.generate({ algorithm: 'ml-kem-768' })).algorithm).toBe('ml-kem-768');
  });

  it('is typed so that only the profile algorithms compile', () => {
    expectTypeOf<ProfileApi['encrypt']>().parameter(1).toEqualTypeOf<PublicKey<'ml-kem-1024'>>();
    // @ts-expect-error ml-kem-768 is not a cnsa2 algorithm
    void cnsa2.keys.generate({ algorithm: 'ml-kem-768' }).catch(() => undefined);
    // @ts-expect-error x-wing is not a cnsa2 algorithm
    void cnsa2.keys.generate({ algorithm: 'x-wing' }).catch(() => undefined);
  });
});

describe('cnsa2 profile: allowed algorithms', () => {
  it('defaults key generation to ml-kem-1024 with the FIPS 203 sizes', async () => {
    const pair = await cnsa2.keys.generate();

    expect(pair.algorithm).toBe('ml-kem-1024');
    expect(pair.publicKey.bytes.length).toBe(1568);
    expect(pair.secretKey.bytes.length).toBe(3168);
    expect((await cnsa2.keys.generate({ algorithm: undefined })).algorithm).toBe('ml-kem-1024');
  });

  it('generates ml-dsa-87 keys with the FIPS 204 sizes', async () => {
    const pair = await cnsa2.keys.generate({ algorithm: 'ml-dsa-87' });

    expect(pair.publicKey.bytes.length).toBe(2592);
    expect(pair.secretKey.bytes.length).toBe(4896);
  });

  it('round-trips encrypt/decrypt as a v4 envelope readable without the profile', async () => {
    const pair = await cnsa2.keys.generate();

    const ciphertext = await cnsa2.encrypt('cnsa 2.0', pair.publicKey);

    expect([ciphertext[0], ciphertext[1]]).toEqual([4, 4]);
    expect(new TextDecoder().decode(await cnsa2.decrypt(ciphertext, pair.secretKey))).toBe(
      'cnsa 2.0',
    );
    expect(new TextDecoder().decode(await pqc.decrypt(ciphertext, pair.secretKey))).toBe(
      'cnsa 2.0',
    );
    const plain = await pqc.encrypt('plain api', pair.publicKey);
    expect(new TextDecoder().decode(await cnsa2.decrypt(plain, pair.secretKey))).toBe('plain api');
  });

  it('signs and verifies with and without a context; a tampered message gives false', async () => {
    const pair = await cnsa2.keys.generate({ algorithm: 'ml-dsa-87' });
    const context = utf8.encode('ctx');

    const signature = await cnsa2.sign('doc', pair.secretKey, { context });

    expect(signature.length).toBe(4627);
    await expect(cnsa2.verify('doc', signature, pair.publicKey, { context })).resolves.toBe(true);
    await expect(pqc.verify('doc', signature, pair.publicKey, { context })).resolves.toBe(true);
    await expect(cnsa2.verify('doc', signature, pair.publicKey)).resolves.toBe(false);
    await expect(cnsa2.verify('other', signature, pair.publicKey, { context })).resolves.toBe(
      false,
    );
  });

  it('streams (async iterables and web streams) and reads the same format', async () => {
    const pair = await cnsa2.keys.generate();
    const encrypted = await drain(
      cnsa2.encryptStream(pair.publicKey, chunks('hello ', 'stream'), { chunkSize: 4 }),
    );

    expect([encrypted[0]?.[0], encrypted[0]?.[1]]).toEqual([6, 4]);
    const joined = (parts: Uint8Array[]) => new TextDecoder().decode(Buffer.concat(parts));
    const replay = async function* () {
      await Promise.resolve();
      yield* encrypted;
    };
    expect(joined(await drain(pqc.decryptStream(pair.secretKey, replay())))).toBe('hello stream');
    expect(joined(await drain(cnsa2.decryptStream(pair.secretKey, replay())))).toBe('hello stream');
    expect(
      new TextDecoder().decode(await cnsa2.collectDecryptStream(pair.secretKey, replay())),
    ).toBe('hello stream');

    const web = new Blob([utf8.encode('web stream')])
      .stream()
      .pipeThrough(cnsa2.encryptWebStream(pair.publicKey))
      .pipeThrough(cnsa2.decryptWebStream(pair.secretKey));
    expect(new TextDecoder().decode(await new Response(web).arrayBuffer())).toBe('web stream');
  });

  it('serializes and deserializes tokens byte for byte', async () => {
    const pair = await cnsa2.keys.generate();
    const token = cnsa2.keys.serialize(pair.publicKey);

    expect(token.startsWith('pqcv1.ml-kem-1024.public.')).toBe(true);
    expect(cnsa2.keys.serialize(cnsa2.keys.deserialize(token))).toBe(token);
    expect(
      cnsa2.keys.deserialize(token, { algorithm: 'ml-kem-1024', use: 'public' }).bytes,
    ).toEqual(pair.publicKey.bytes);
  });

  it('exposes exactly the CNSA2_ALGORITHMS to requireProfileAlgorithm', () => {
    for (const algorithm of CNSA2_ALGORITHMS) {
      expect(() => requireProfileAlgorithm('cnsa2', algorithm)).not.toThrow();
    }
    expect(() => requireProfileAlgorithm('nope', 'ml-kem-1024')).toThrow(unsupported);
  });
});

describe.each(REJECTED)('cnsa2 profile rejects %s', (algorithm) => {
  const isKem = (KEM_REJECTED as readonly string[]).includes(algorithm);

  it('in key generation, before any randomness is drawn', async () => {
    await expect(cnsa2.keys.generate({ algorithm } as never)).rejects.toEqual(violation);
  });

  it('in serialize and in deserialize, with and without an expectation', () => {
    const token = `pqcv1.${algorithm}.public.!!!`;

    expect(() => cnsa2.keys.serialize(key(algorithm, 'public') as never)).toThrow(violation);
    expect(() => cnsa2.keys.deserialize(token)).toThrow(violation);
    expect(() => cnsa2.keys.deserialize(token, { algorithm, use: 'public' } as never)).toThrow(
      violation,
    );
    expect(() =>
      cnsa2.keys.deserialize('pqcv1.ml-kem-1024.public.x', { algorithm, use: 'public' } as never),
    ).toThrow(violation);
  });

  it('names the profile, the algorithm and the allowed set in the message', () => {
    expect.assertions(4);
    try {
      requireProfileAlgorithm('cnsa2', algorithm);
    } catch (error) {
      const { message } = error as PqcError;
      expect(message).toContain('cnsa2');
      expect(message).toContain(algorithm);
      expect(message).toContain('ml-kem-1024');
      expect(message).toContain('ml-dsa-87');
    }
  });

  it.each(['public', 'secret'] as const)('whatever the key use (%s)', async (use) => {
    const k = key(algorithm, use) as never;
    const operations: Promise<unknown>[] = [
      cnsa2.encrypt('x', k),
      cnsa2.decrypt(new Uint8Array(4), k),
      cnsa2.sign('x', k),
      cnsa2.verify('x', new Uint8Array(4), k),
      cnsa2.collectDecryptStream(k, chunks('x')),
    ];
    for (const operation of operations) {
      await expect(operation).rejects.toEqual(violation);
    }
  });

  it('when streaming: at call time, without reading the source', () => {
    let read = false;
    const source = (async function* () {
      read = true;
      await Promise.resolve();
      yield new Uint8Array(1);
    })();

    expect(() => cnsa2.encryptStream(key(algorithm, 'public') as never, source)).toThrow(violation);
    expect(() => cnsa2.decryptStream(key(algorithm, 'secret') as never, source)).toThrow(violation);
    expect(() => cnsa2.encryptWebStream(key(algorithm, 'public') as never)).toThrow(violation);
    expect(() => cnsa2.decryptWebStream(key(algorithm, 'secret') as never)).toThrow(violation);
    expect(read).toBe(false);
  });

  it(`for ${isKem ? 'verify' : 'encrypt'} as well: the violation wins over the wrong kind`, async () => {
    const wrongKind = isKem
      ? cnsa2.verify('x', new Uint8Array(1), key(algorithm, 'public') as never)
      : cnsa2.encrypt('x', key(algorithm, 'public') as never);

    await expect(wrongKind).rejects.toEqual(violation);
  });
});

describe('cnsa2 profile: verify throws instead of returning false for a violation', () => {
  it.each(SIGNER_REJECTED)('%s', async (algorithm) => {
    const result = cnsa2.verify('x', new Uint8Array(3309), key(algorithm, 'public') as never);

    await expect(result).rejects.toEqual(violation);
  });
});

describe('cnsa2 profile: malformed input from JavaScript callers', () => {
  const OPERATIONS: [string, (input: never) => unknown][] = [
    ['encrypt', (k) => cnsa2.encrypt('x', k)],
    ['decrypt', (k) => cnsa2.decrypt(new Uint8Array(4), k)],
    ['sign', (k) => cnsa2.sign('x', k)],
    ['verify', (k) => cnsa2.verify('x', new Uint8Array(4), k)],
    ['collectDecryptStream', (k) => cnsa2.collectDecryptStream(k, chunks('x'))],
  ];
  const BAD = [null, undefined, {}, [], 'ml-kem-1024', 42, { algorithm: 'ml-kem-1024' }];

  it.each(OPERATIONS)('%s fails with a PqcError for non-keys', async (_name, run) => {
    for (const value of BAD) {
      let outcome: unknown;
      try {
        await run(value as never);
      } catch (error) {
        outcome = error;
      }
      expect(outcome).toBeInstanceOf(PqcError);
    }
  });

  it('verify keeps the core rule for a wrong-length public key: false, never a profile bypass', async () => {
    const signer = await cnsa2.keys.generate({ algorithm: 'ml-dsa-87' });
    const signature = await cnsa2.sign('x', signer.secretKey);
    const lying = {
      algorithm: 'ml-dsa-87',
      use: 'public',
      bytes: new Uint8Array(1952),
    };

    expect(await cnsa2.verify('x', signature, lying as never)).toBe(false);
  });

  it('reports a value that cannot be printed as a PqcError, not a TypeError', async () => {
    const unprintable = Object.create(null) as never;

    await expect(cnsa2.keys.generate({ algorithm: unprintable })).rejects.toBeInstanceOf(PqcError);
    expect(() => assertProfile(unprintable)).toThrow(PqcError);
  });

  it('does not trust the label: a 768 key labelled ml-kem-1024 is INVALID_KEY', async () => {
    const lying = { ...generateKeyPairFromSeed('ml-kem-768', new Uint8Array(64)).publicKey };
    lying.algorithm = 'ml-kem-1024' as never;

    await expect(cnsa2.encrypt('x', lying as never)).rejects.toEqual(
      expect.objectContaining({ code: 'INVALID_KEY' }),
    );
  });

  it('reads the algorithm once, so a key cannot change label between check and use', async () => {
    const pair = generateKeyPairFromSeed('ml-kem-768', new Uint8Array(64));
    let reads = 0;
    const shifty = {
      get algorithm() {
        reads += 1;
        return reads === 1 ? 'ml-kem-1024' : 'ml-kem-768';
      },
      use: 'public',
      bytes: pair.publicKey.bytes,
    };

    await expect(cnsa2.encrypt('x', shifty as never)).rejects.toBeInstanceOf(PqcError);
    expect(reads).toBe(1);
  });

  it.each(['ML-KEM-1024', ' ml-kem-1024', 'ml-kem-1024\0', null, 42])(
    'rejects the algorithm name %j',
    async (algorithm) => {
      await expect(cnsa2.keys.generate({ algorithm } as never)).rejects.toEqual(violation);
    },
  );

  it.each(['__proto__', 'toString', 'constructor', undefined, 42, {}])(
    'requireProfileAlgorithm rejects %j',
    (algorithm) => {
      expect(() => requireProfileAlgorithm('cnsa2', algorithm)).toThrow(violation);
    },
  );

  it('tells an unknown algorithm in a token apart from a rejected one', () => {
    expect(() => cnsa2.keys.deserialize('pqcv1.rsa-2048.public.AAAA')).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_ALGORITHM' }),
    );
    expect(() => cnsa2.keys.deserialize('pqcv1.ML-KEM-768.public.AAAA')).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_ALGORITHM' }),
    );
    expect(() => cnsa2.keys.deserialize('pqcv2.ml-kem-768.public.AAAA')).toThrow(
      expect.objectContaining({ code: 'INVALID_SERIALIZED_KEY' }),
    );
  });

  it('keeps the use and expectation errors for allowed algorithms', async () => {
    const pair = await cnsa2.keys.generate();

    await expect(cnsa2.encrypt('x', pair.secretKey as never)).rejects.toEqual(
      expect.objectContaining({ code: 'WRONG_KEY_USE' }),
    );
    await expect(cnsa2.sign('x', pair.publicKey as never)).rejects.toEqual(
      expect.objectContaining({ code: 'WRONG_ALGORITHM' }),
    );
    expect(() =>
      cnsa2.keys.deserialize(cnsa2.keys.serialize(pair.publicKey), {
        algorithm: 'ml-kem-1024',
        use: 'secret',
      }),
    ).toThrow(expect.objectContaining({ code: 'WRONG_KEY_USE' }));
  });
});

describe('cnsa2 profile is a gate, not a format', () => {
  const secret = goldenV4.keys['ml-kem-1024'].secretToken;
  const publicToken = goldenV4.keys['ml-kem-1024'].publicToken;

  it('opens the golden v4 ciphertext and re-serializes its tokens identically', async () => {
    const secretKey = cnsa2.keys.deserialize(secret, { algorithm: 'ml-kem-1024', use: 'secret' });

    const plaintext = await cnsa2.decrypt(hexToBytes(goldenV4.encryption.ciphertextHex), secretKey);

    expect(new TextDecoder().decode(plaintext)).toBe(goldenV4.encryption.plaintextUtf8);
    expect(cnsa2.keys.serialize(secretKey)).toBe(secret);
    expect(cnsa2.keys.serialize(cnsa2.keys.deserialize(publicToken))).toBe(publicToken);
  });

  it('refuses the golden v1 and streaming tokens of other algorithms', () => {
    expect(() => cnsa2.keys.deserialize(goldenV1.keys['ml-kem-768'].secretToken)).toThrow(
      violation,
    );
    expect(() => cnsa2.keys.deserialize(goldenStreaming.keys['ml-kem-768'].secretToken)).toThrow(
      violation,
    );
  });

  it('refuses a key of another algorithm obtained from the unprofiled API', async () => {
    const old = pqc.keys.deserialize(goldenV1.keys['ml-kem-768'].secretToken);

    await expect(
      cnsa2.decrypt(hexToBytes(goldenV1.encryption.ciphertextHex), old as never),
    ).rejects.toEqual(violation);
  });

  it('does not accept a v1 envelope for an ml-kem-1024 key', async () => {
    const secretKey = cnsa2.keys.deserialize(secret, { algorithm: 'ml-kem-1024', use: 'secret' });

    await expect(
      cnsa2.decrypt(hexToBytes(goldenV1.encryption.ciphertextHex), secretKey),
    ).rejects.toBeInstanceOf(PqcError);
  });

  it('allows every algorithm outside the profile on the unprofiled API', () => {
    const all: Algorithm[] = [...SUPPORTED_ALGORITHMS];

    expect(all.filter((a) => !(CNSA2_ALGORITHMS as readonly string[]).includes(a))).toHaveLength(
      REJECTED.length,
    );
  });
});

describe('cnsa2 profile: associated data', () => {
  it('passes aad through encrypt and decrypt, and refuses the wrong aad', async () => {
    const recipient = await cnsa2.keys.generate();
    const aad = utf8.encode('record-42');

    const ciphertext = await cnsa2.encrypt('secret', recipient.publicKey, { aad });

    expect(
      new TextDecoder().decode(await cnsa2.decrypt(ciphertext, recipient.secretKey, { aad })),
    ).toBe('secret');
    await expect(
      cnsa2.decrypt(ciphertext, recipient.secretKey, { aad: utf8.encode('record-43') }),
    ).rejects.toBeInstanceOf(PqcError);
    await expect(cnsa2.decrypt(ciphertext, recipient.secretKey)).rejects.toBeInstanceOf(PqcError);
  });
});
