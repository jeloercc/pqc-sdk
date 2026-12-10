import { gcm } from '@noble/ciphers/aes.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import fc from 'fast-check';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { KEM_ALGORITHMS } from './algorithms.js';
import { PqcError } from './errors.js';
import { pqc } from './index.js';
import golden1 from './vectors/golden-serialization-v1.json';
import golden2 from './vectors/golden-serialization-v2.json';
import golden3 from './vectors/golden-serialization-v3.json';
import golden4 from './vectors/golden-serialization-v4.json';
import type { KemAlgorithm } from './types.js';

// Caller-supplied associated data (AAD) on the one-shot envelope. The contract under
// test (docs/serialization-format.md §2.5): AES-GCM authenticates `header ‖ aad`; the AAD
// is never stored in the envelope; an empty or absent AAD reproduces today's exact bytes.

const utf8 = new TextEncoder();
const ALGORITHMS: readonly KemAlgorithm[] = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'x-wing'];
const aad = utf8.encode('tenant-42/record-1234/schema-v3');

async function rejectsWith(promise: Promise<unknown>, code: string): Promise<void> {
  await expect(promise).rejects.toBeInstanceOf(PqcError);
  await expect(promise).rejects.toMatchObject({ code });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe.each(ALGORITHMS)('encrypt/decrypt with aad (%s)', (algorithm) => {
  it('roundtrips with the same aad', async () => {
    const pair = await pqc.keys.generate({ algorithm });

    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad });
    const plaintext = await pqc.decrypt(ciphertext, pair.secretKey, { aad });

    expect(new TextDecoder().decode(plaintext)).toBe('payload');
  });

  it('does not store the aad in the envelope: length is the same with and without it', async () => {
    const pair = await pqc.keys.generate({ algorithm });

    const plain = await pqc.encrypt('payload', pair.publicKey);
    const bound = await pqc.encrypt('payload', pair.publicKey, { aad });

    expect(bound.length).toBe(plain.length);
  });

  it('fails with DECRYPTION_FAILED for a different, truncated, extended or bit-flipped aad', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad });
    const flipped = Uint8Array.from(aad);
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;
    const wrong = [
      utf8.encode('tenant-43/record-1234/schema-v3'),
      aad.subarray(0, aad.length - 1),
      new Uint8Array([...aad, 0]),
      flipped,
    ];

    for (const candidate of wrong) {
      await rejectsWith(
        pqc.decrypt(ciphertext, pair.secretKey, { aad: candidate }),
        'DECRYPTION_FAILED',
      );
    }
  });

  it('fails with DECRYPTION_FAILED when the aad is missing or empty at decrypt', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad });

    await rejectsWith(pqc.decrypt(ciphertext, pair.secretKey), 'DECRYPTION_FAILED');
    await rejectsWith(
      pqc.decrypt(ciphertext, pair.secretKey, { aad: new Uint8Array(0) }),
      'DECRYPTION_FAILED',
    );
  });

  it('fails with DECRYPTION_FAILED when an aad is supplied at decrypt but none at encrypt', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const ciphertext = await pqc.encrypt('payload', pair.publicKey);

    await rejectsWith(pqc.decrypt(ciphertext, pair.secretKey, { aad }), 'DECRYPTION_FAILED');
  });

  it('treats an empty aad exactly like an absent one, in both directions', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const empty = new Uint8Array(0);

    const withEmpty = await pqc.encrypt('payload', pair.publicKey, { aad: empty });
    const withUndefined = await pqc.encrypt('payload', pair.publicKey, { aad: undefined });
    const without = await pqc.encrypt('payload', pair.publicKey);

    for (const ciphertext of [withEmpty, withUndefined, without]) {
      expect(await pqc.decrypt(ciphertext, pair.secretKey)).toEqual(utf8.encode('payload'));
      expect(await pqc.decrypt(ciphertext, pair.secretKey, { aad: empty })).toEqual(
        utf8.encode('payload'),
      );
      expect(await pqc.decrypt(ciphertext, pair.secretKey, { aad: undefined })).toEqual(
        utf8.encode('payload'),
      );
    }
  });

  it('produces byte-identical output with an empty aad, an undefined aad and no options', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const outputs: Uint8Array[] = [];

    for (const options of [undefined, {}, { aad: undefined }, { aad: new Uint8Array(0) }]) {
      // A fixed, repeatable byte stream replaces the platform RBG, so every random draw
      // (encapsulation and nonce) is the same across the four calls.
      let counter = 0;
      vi.stubGlobal('crypto', {
        subtle: globalThis.crypto.subtle,
        getRandomValues: <T extends ArrayBufferView>(target: T): T => {
          const view = new Uint8Array(target.buffer, target.byteOffset, target.byteLength);
          for (let i = 0; i < view.length; i++) view[i] = (counter++ * 31 + 7) & 0xff;
          return target;
        },
      });
      outputs.push(await pqc.encrypt('payload', pair.publicKey, options));
      vi.unstubAllGlobals();
    }

    expect(outputs[0]?.length).toBeGreaterThan(700);
    for (const output of outputs) expect(output).toEqual(outputs[0]);
  });

  it('cannot re-file a ciphertext under another context: each one opens only with its own aad', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const first = await pqc.encrypt('first', pair.publicKey, { aad: utf8.encode('doc-1') });
    const second = await pqc.encrypt('second', pair.publicKey, { aad: utf8.encode('doc-2') });

    // Re-filing: each ciphertext opens only under its own context.
    await rejectsWith(
      pqc.decrypt(first, pair.secretKey, { aad: utf8.encode('doc-2') }),
      'DECRYPTION_FAILED',
    );
    await rejectsWith(
      pqc.decrypt(second, pair.secretKey, { aad: utf8.encode('doc-1') }),
      'DECRYPTION_FAILED',
    );
  });

  it('still rejects a tampered header with the aad present', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad });
    const tampered = Uint8Array.from(ciphertext);
    tampered[1] = (tampered[1] ?? 0) ^ 0x40;

    await rejectsWith(pqc.decrypt(tampered, pair.secretKey, { aad }), 'INVALID_CIPHERTEXT');
  });

  it('does not let the aad shift the boundary with the header', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const header = (await pqc.encrypt('x', pair.publicKey)).subarray(0, 2);
    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad });

    // The header is fixed-length (2 bytes), so `header ‖ aad` is unambiguous: an aad that
    // begins with the header bytes is a different input from the same aad without them.
    await rejectsWith(
      pqc.decrypt(ciphertext, pair.secretKey, { aad: new Uint8Array([...header, ...aad]) }),
      'DECRYPTION_FAILED',
    );
  });
});

describe.each(ALGORITHMS)('aad wire layout, checked independently of the SDK (%s)', (algorithm) => {
  // Opens the envelope with AES-GCM directly, using the KEM shared secret as the key and
  // `header ‖ aad` as the additional data. A wrong layout (reordered, length-prefixed,
  // hashed, header dropped) would still roundtrip through the SDK; it cannot pass this.
  function open(
    ciphertext: Uint8Array,
    secretKey: { bytes: Uint8Array },
    additionalData: Uint8Array,
  ): Uint8Array {
    const spec = KEM_ALGORITHMS[algorithm];
    const kemCiphertext = ciphertext.subarray(2, 2 + spec.ciphertextLength);
    const nonce = ciphertext.subarray(2 + spec.ciphertextLength, 2 + spec.ciphertextLength + 12);
    const sealed = ciphertext.subarray(2 + spec.ciphertextLength + 12);
    const sharedSecret = spec.kem.decapsulate(kemCiphertext, secretKey.bytes);
    return gcm(sharedSecret, nonce, additionalData).decrypt(sealed);
  }

  const concat = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]));

  it('authenticates exactly header ‖ aad', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad });
    const header = ciphertext.slice(0, 2);

    expect(open(ciphertext, pair.secretKey, concat(header, aad))).toEqual(utf8.encode('payload'));
    for (const wrong of [
      aad,
      concat(aad, header),
      concat(header, new Uint8Array([aad.length]), aad),
      header,
    ]) {
      expect(() => open(ciphertext, pair.secretKey, wrong)).toThrow();
    }
  });

  it('authenticates exactly the header when the aad is empty or absent', async () => {
    const pair = await pqc.keys.generate({ algorithm });

    for (const options of [undefined, { aad: new Uint8Array(0) }]) {
      const ciphertext = await pqc.encrypt('payload', pair.publicKey, options);

      expect(open(ciphertext, pair.secretKey, ciphertext.slice(0, 2))).toEqual(
        utf8.encode('payload'),
      );
    }
  });

  it('keeps the aad out of the envelope and the structure the same as without it', async () => {
    const pair = await pqc.keys.generate({ algorithm });
    const plain = await pqc.encrypt('payload', pair.publicKey);
    const bound = await pqc.encrypt('payload', pair.publicKey, { aad });

    expect(Buffer.from(bound).includes(Buffer.from(aad))).toBe(false);
    expect(bound.slice(0, 2)).toEqual(plain.slice(0, 2));
    expect(bound.length).toBe(plain.length);
  });
});

describe('aad on the golden envelopes (v1 to v4)', () => {
  const cases = [
    { name: 'v1 ml-kem-768', golden: golden1, key: 'ml-kem-768' },
    { name: 'v2 x-wing', golden: golden2, key: 'x-wing' },
    { name: 'v3 ml-kem-512', golden: golden3, key: 'ml-kem-512' },
    { name: 'v4 ml-kem-1024', golden: golden4, key: 'ml-kem-1024' },
  ] as const;

  it.each(cases)(
    '$name still decrypts, with no aad and with an empty aad',
    async ({ golden, key }) => {
      const entry = (golden.keys as Record<string, { secretToken: string }>)[key];
      if (entry === undefined) throw new Error(`fixture has no ${key} key`);
      const secretKey = pqc.keys.deserialize(entry.secretToken);
      const ciphertext = hexToBytes(golden.encryption.ciphertextHex);

      for (const options of [undefined, { aad: new Uint8Array(0) }]) {
        const plaintext = await pqc.decrypt(ciphertext, secretKey as never, options);
        expect(new TextDecoder().decode(plaintext)).toBe(golden.encryption.plaintextUtf8);
      }
    },
  );

  it.each(cases)('$name is not opened by a non-empty aad', async ({ golden, key }) => {
    const entry = (golden.keys as Record<string, { secretToken: string }>)[key];
    if (entry === undefined) throw new Error(`fixture has no ${key} key`);
    const secretKey = pqc.keys.deserialize(entry.secretToken);

    await rejectsWith(
      pqc.decrypt(hexToBytes(golden.encryption.ciphertextHex), secretKey as never, { aad }),
      'DECRYPTION_FAILED',
    );
  });
});

describe('aad input validation', () => {
  const notBytes: [string, unknown][] = [
    ['a string', 'context'],
    ['null', null],
    ['a plain array', [1, 2, 3]],
    ['a number', 7],
    ['an object', {}],
    ['an ArrayBuffer', new ArrayBuffer(4)],
    ['a DataView', new DataView(new ArrayBuffer(4))],
    ['a Uint16Array', new Uint16Array(2)],
    ['an Int8Array', new Int8Array(4)],
    ['an array-like', { length: 1, 0: 1 }],
  ];

  describe.each(ALGORITHMS)('%s', (algorithm) => {
    it.each(notBytes)(
      'rejects %s as the aad with INVALID_AAD, on both sides',
      async (_label, bad) => {
        const pair = await pqc.keys.generate({ algorithm });
        const ciphertext = await pqc.encrypt('payload', pair.publicKey);
        const options = { aad: bad } as never;

        await rejectsWith(pqc.encrypt('payload', pair.publicKey, options), 'INVALID_AAD');
        await rejectsWith(pqc.decrypt(ciphertext, pair.secretKey, options), 'INVALID_AAD');
      },
    );
  });

  it('validates the aad on encrypt before any randomness is drawn', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    const getRandomValues = vi.fn(<T extends ArrayBufferView>(target: T) => target);
    vi.stubGlobal('crypto', { subtle: globalThis.crypto.subtle, getRandomValues });

    await rejectsWith(pqc.encrypt('payload', pair.publicKey, { aad: 'x' as never }), 'INVALID_AAD');
    expect(getRandomValues).not.toHaveBeenCalled();
  });

  it('reports INVALID_AAD, not a ciphertext error, when both are wrong: the caller bug comes first', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });

    await rejectsWith(
      pqc.decrypt(new Uint8Array(3), pair.secretKey, { aad: 'x' as never }),
      'INVALID_AAD',
    );
  });

  it('accepts a Buffer and a Uint8Array subclass', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    class Tagged extends Uint8Array {}

    for (const bound of [Buffer.from(aad), Tagged.from(aad)]) {
      const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad: bound });
      await expect(pqc.decrypt(ciphertext, pair.secretKey, { aad })).resolves.toEqual(
        utf8.encode('payload'),
      );
    }
  });

  it('roundtrips a large aad (1 MiB) without truncating it', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    const big = new Uint8Array(1024 * 1024).map((_, i) => i % 251);
    const nearlyBig = Uint8Array.from(big);
    nearlyBig[nearlyBig.length - 1] = (nearlyBig[nearlyBig.length - 1] ?? 0) ^ 0x01;

    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad: big });

    await expect(pqc.decrypt(ciphertext, pair.secretKey, { aad: big })).resolves.toEqual(
      utf8.encode('payload'),
    );
    await rejectsWith(
      pqc.decrypt(ciphertext, pair.secretKey, { aad: nearlyBig }),
      'DECRYPTION_FAILED',
    );
  }, 30_000);

  // Each of these would otherwise drop the context silently: the caller believes the
  // ciphertext is bound and it is not.
  it('rejects a detached aad (its length reads 0) instead of encrypting without it', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    const detached = Uint8Array.from(aad);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    expect(detached.length).toBe(0);

    await rejectsWith(pqc.encrypt('payload', pair.publicKey, { aad: detached }), 'INVALID_AAD');
  });

  it.each([
    ['the aad passed as the options argument', aad],
    ['a string', 'context'],
    ['null', null],
    ['a number', 7],
    ['an array', [aad]],
  ])('rejects options given as %s with INVALID_AAD', async (_label, bad) => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    const ciphertext = await pqc.encrypt('payload', pair.publicKey);

    await rejectsWith(pqc.encrypt('payload', pair.publicKey, bad as never), 'INVALID_AAD');
    await rejectsWith(pqc.decrypt(ciphertext, pair.secretKey, bad as never), 'INVALID_AAD');
  });

  it.each([
    ['a Proxy around a Uint8Array', () => new Proxy(Uint8Array.from(aad), {})],
    [
      'an object that only inherits the prototype',
      () => Object.create(Uint8Array.prototype) as unknown,
    ],
  ])('rejects %s with INVALID_AAD, never a raw TypeError', async (_label, make) => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    const ciphertext = await pqc.encrypt('payload', pair.publicKey);
    const options = { aad: make() } as never;

    await rejectsWith(pqc.encrypt('payload', pair.publicKey, options), 'INVALID_AAD');
    await rejectsWith(pqc.decrypt(ciphertext, pair.secretKey, options), 'INVALID_AAD');
  });

  it('binds the real bytes even if a subclass lies about its length', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    class Liar extends Uint8Array {
      override get length(): number {
        return 0;
      }
    }

    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad: new Liar(aad) });

    await expect(pqc.decrypt(ciphertext, pair.secretKey, { aad })).resolves.toEqual(
      utf8.encode('payload'),
    );
    await rejectsWith(pqc.decrypt(ciphertext, pair.secretKey), 'DECRYPTION_FAILED');
  });

  it('is not affected by changing the aad after encrypt returns', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
    const mutable = Uint8Array.from(aad);

    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad: mutable });
    mutable.fill(0);

    await expect(pqc.decrypt(ciphertext, pair.secretKey, { aad })).resolves.toEqual(
      utf8.encode('payload'),
    );
  });

  it('accepts a Uint8Array view over a larger buffer and uses only its bytes', async () => {
    const pair = await pqc.keys.generate();
    const backing = new Uint8Array([9, 9, ...aad, 9, 9]);
    const view = backing.subarray(2, 2 + aad.length);

    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad: view });

    await expect(pqc.decrypt(ciphertext, pair.secretKey, { aad })).resolves.toEqual(
      utf8.encode('payload'),
    );
  });

  it('does not modify the caller-supplied aad', async () => {
    const pair = await pqc.keys.generate();
    const input = Uint8Array.from(aad);

    const ciphertext = await pqc.encrypt('payload', pair.publicKey, { aad: input });
    await pqc.decrypt(ciphertext, pair.secretKey, { aad: input });

    expect(input).toEqual(aad);
  });
});

describe('property: aad binding', () => {
  it('decrypts with the same aad and fails for any different one', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });

    await fc.assert(
      fc.asyncProperty(
        fc.uint8Array({ maxLength: 64 }),
        fc.uint8Array({ maxLength: 64 }),
        fc.uint8Array({ maxLength: 128 }),
        async (data, bound, other) => {
          fc.pre(Buffer.from(bound).compare(Buffer.from(other)) !== 0);
          const ciphertext = await pqc.encrypt(data, pair.publicKey, { aad: bound });

          expect(await pqc.decrypt(ciphertext, pair.secretKey, { aad: bound })).toEqual(data);
          await expect(
            pqc.decrypt(ciphertext, pair.secretKey, { aad: other }),
          ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });
        },
      ),
      { seed: 0x5eed_1234, numRuns: 30 },
    );
  }, 60_000);
});
