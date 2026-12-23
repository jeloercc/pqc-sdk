import { readFileSync } from 'node:fs';

import { sha256 } from '@noble/hashes/sha2.js';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { XOF128 } from '../_crystals.js';
import { ml_kem1024, ml_kem512, ml_kem768 } from '../ml-kem.js';
import {
  checkOptKeys,
  getMessagePrehash,
  splitCoder,
  validateSigOpts,
  validateVerOpts,
  vecCoder,
} from '../utils.js';

// Security fixes from @noble/post-quantum 0.8.0 (upstream commit 2937219), ported into the
// vendored 0.7.1 copy: ML-KEM encapsulation works from one owned copy of the public key and
// wipes all of `kr`; XOF128/XOF256 reject blockLen 0; the shared option and coder helpers
// in utils.ts validate their inputs as 0.8.0 does.

const hooks = vi.hoisted(() => ({
  onHash256: undefined as ((input: Uint8Array) => void) | undefined,
  digests512: [] as Uint8Array[],
}));

// H = SHA3-256 runs after the public-key copy is taken and before K-PKE.Encrypt, so a hook
// here can change the caller's buffer in the middle of the call.
vi.mock('@noble/hashes/sha3.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('@noble/hashes/sha3.js')>();
  const sha3_256 = Object.assign((message: Uint8Array) => {
    hooks.onHash256?.(message);
    return original.sha3_256(message);
  }, original.sha3_256);
  // kr = G(m || H(ek)) comes from HASH512.create()...digest(); record each such digest so a
  // test can check, after the call, that every byte of it was wiped.
  const sha3_512 = Object.assign(
    (message: Uint8Array) => original.sha3_512(message),
    original.sha3_512,
    {
      create: () => {
        const h = original.sha3_512.create();
        const digest = h.digest.bind(h);
        h.digest = () => {
          const out = digest();
          hooks.digests512.push(out);
          return out;
        };
        return h;
      },
    },
  );
  return { ...original, sha3_256, sha3_512 };
});

afterEach(() => {
  hooks.onHash256 = undefined;
  hooks.digests512 = [];
});

const SETS = [
  ['ML-KEM-512', ml_kem512],
  ['ML-KEM-768', ml_kem768],
  ['ML-KEM-1024', ml_kem1024],
] as const;

const fixedMsg = () => new Uint8Array(32).fill(7);

describe.each(SETS)('%s: encapsulate uses one owned copy of the public key', (_name, kem) => {
  it('is unaffected by the caller changing the public key mid-call', () => {
    const { publicKey, secretKey } = kem.keygen();
    const expected = kem.encapsulate(publicKey, fixedMsg());

    const caller = Uint8Array.from(publicKey);
    hooks.onHash256 = () => {
      caller.fill(0);
    };
    const got = kem.encapsulate(caller, fixedMsg());
    hooks.onHash256 = undefined;

    expect(caller.every((b) => b === 0)).toBe(true);
    expect(got.cipherText).toEqual(expected.cipherText);
    expect(got.sharedSecret).toEqual(expected.sharedSecret);
    expect(kem.decapsulate(got.cipherText, secretKey)).toEqual(got.sharedSecret);
  });

  it('returns the shared secret in its own buffer and wipes all of kr', () => {
    const { publicKey, secretKey } = kem.keygen();
    hooks.digests512 = [];
    const { cipherText, sharedSecret } = kem.encapsulate(publicKey);
    const digests = hooks.digests512.slice();

    expect(sharedSecret.length).toBe(32);
    expect(sharedSecret.byteOffset).toBe(0);
    expect(sharedSecret.buffer.byteLength).toBe(32);
    expect(sharedSecret.some((b) => b !== 0)).toBe(true);
    expect(kem.decapsulate(cipherText, secretKey)).toEqual(sharedSecret);

    // kr = G(m || H(ek)) is 64 bytes: K and the encryption coins r. All of it is wiped.
    expect(digests.length).toBe(1);
    const kr = digests[0]!;
    expect(kr.length).toBe(64);
    expect(kr.every((b) => b === 0)).toBe(true);
    expect(kr.buffer).not.toBe(sharedSecret.buffer);
  });

  it('prepared encapsulate also returns an owned shared secret and wipes all of kr', () => {
    const { publicKey, secretKey } = kem.keygen();
    const prepared = kem.prepare(publicKey);
    hooks.digests512 = [];
    const { cipherText, sharedSecret } = prepared.encapsulate();
    const digests = hooks.digests512.slice();

    expect(sharedSecret.buffer.byteLength).toBe(32);
    expect(kem.decapsulate(cipherText, secretKey)).toEqual(sharedSecret);
    expect(digests.length).toBe(1);
    expect(digests[0]!.every((b) => b === 0)).toBe(true);
    prepared.clean();
  });
});

describe.each(SETS)('%s: prepare works on its detached copy', (_name, kem) => {
  it('caches the bytes it validated, whatever the caller does to its buffer', () => {
    const { publicKey, secretKey } = kem.keygen();
    const caller = Uint8Array.from(publicKey);
    hooks.onHash256 = () => {
      caller.fill(0xff);
    };
    const prepared = kem.prepare(caller);
    hooks.onHash256 = undefined;

    expect(prepared.publicKey).toEqual(publicKey);
    expect(prepared.publicKey.buffer).not.toBe(caller.buffer);
    const { cipherText, sharedSecret } = prepared.encapsulate(fixedMsg());
    expect(kem.encapsulate(publicKey, fixedMsg()).sharedSecret).toEqual(sharedSecret);
    expect(kem.decapsulate(cipherText, secretKey)).toEqual(sharedSecret);
    prepared.clean();
  });

  it('still rejects a public key that fails the modulus check', () => {
    const bad = Uint8Array.from(kem.keygen().publicKey);
    bad[0] = 0xff;
    bad[1] = 0xff;
    expect(() => kem.prepare(bad)).toThrow(/modulus/);
    expect(() => kem.encapsulate(bad)).toThrow(/modulus/);
  });
});

describe('ml-kem.ts source: validate, hash and encrypt the same bytes', () => {
  // The ordering inside prepare() cannot be observed from outside (the modulus check runs
  // before any hook point), so it is asserted on the source.
  const file = readFileSync(new URL('../ml-kem.ts', import.meta.url), 'utf8');

  it('prepare() validates the detached copy', () => {
    const body = file.slice(
      file.indexOf('    prepare: (publicKey: TArg<Uint8Array>): TRet<KEMPrepared>'),
    );
    const copy = body.indexOf('const ek = copyBytes(publicKey)');
    const check = body.indexOf("validateModulus(ek, 'prepare')");
    expect(copy).toBeGreaterThan(-1);
    expect(check).toBeGreaterThan(copy);
    expect(body).not.toContain("validateModulus(publicKey, 'prepare')");
  });

  it('encapsulate() validates, hashes and encrypts the owned copy', () => {
    expect(file).toContain(
      "const pk = copyBytes(abytes(publicKey, lengths.publicKey, 'publicKey'))",
    );
    expect(file).toContain("validateModulus(pk, 'encapsulate')");
    expect(file).toContain('HASH256(pk)');
    expect(file).toContain('KPKE.encrypt(pk, m, kr.subarray(32, 64))');
    expect(file).not.toContain("validateModulus(publicKey, 'encapsulate')");
  });
});

describe('_crystals.ts: XOF block length', () => {
  const seed = new Uint8Array(34).fill(1);

  it('rejects blockLen 0', () => {
    expect(() => XOF128(seed, 0)).toThrow(/blockLen/);
  });

  it('rejects a non-integer or negative blockLen', () => {
    expect(() => XOF128(seed, 1.5)).toThrow(/blockLen/);
    expect(() => XOF128(seed, -1)).toThrow(/blockLen/);
  });

  it('defaults to the SHAKE block length when blockLen is omitted', () => {
    const reader = XOF128(seed);
    expect(reader.get(0, 0)().length).toBeGreaterThan(0);
    reader.clean();
  });
});

describe('utils.ts: option bags', () => {
  it('rejects every ArrayBuffer view as an options bag', () => {
    for (const view of [
      new DataView(new ArrayBuffer(4)),
      new Uint16Array(2),
      new Int8Array(2),
      new Float64Array(1),
    ]) {
      expect(() => validateVerOpts(view as never)).toThrow(/ArrayBuffer view|Uint8Array/);
      expect(() => validateSigOpts(view as never)).toThrow(/ArrayBuffer view|Uint8Array/);
    }
  });

  it('ignores an option injected through Object.prototype', () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto['context'] = new Uint8Array([1, 2, 3]);
    try {
      const opts = checkOptKeys({}, ['context']) as Record<string, unknown>;
      expect(opts['context']).toBeUndefined();
      expect(Object.getPrototypeOf(opts)).toBeNull();
      expect(Object.isFrozen(opts)).toBe(true);
    } finally {
      delete proto['context'];
    }
  });

  it('refuses an option inherited from any other prototype', () => {
    const parent = { context: new Uint8Array([1]) };
    expect(() => checkOptKeys(Object.create(parent) as object, ['context'])).toThrow(TypeError);
  });

  it('still reads own options and accepts a null-prototype bag', () => {
    const context = new Uint8Array([9]);
    expect((checkOptKeys({ context }, ['context']) as { context: Uint8Array }).context).toBe(
      context,
    );
    const bare = Object.assign(Object.create(null) as object, { context });
    expect((checkOptKeys(bare, ['context']) as { context: Uint8Array }).context).toBe(context);
  });

  it('still rejects unknown keys and treats an undefined value as omission', () => {
    expect(() => checkOptKeys({ ctx: new Uint8Array() }, ['context'])).toThrow(/unexpected option/);
    expect(checkOptKeys({ ctx: undefined }, ['context'])).toEqual({});
  });
});

describe('utils.ts: coder lengths', () => {
  const byteCoder = {
    bytesLen: 2,
    encode: (x: Uint8Array) => x,
    decode: (x: Uint8Array) => x,
  };

  it('splitCoder rejects a segment length that is not a non-negative integer', () => {
    expect(() => splitCoder('x', 1.5)).toThrow(/lengths\[0\]/);
    expect(() => splitCoder('x', 4, -1)).toThrow(/lengths\[1\]/);
    expect(() => splitCoder('x', 4, { ...byteCoder, bytesLen: Number.NaN })).toThrow(
      /lengths\[1\]/,
    );
    expect(splitCoder('x', 4, byteCoder).bytesLen).toBe(6);
  });

  it('vecCoder rejects a vector length or element length that is not an integer', () => {
    expect(() => vecCoder(byteCoder, 2.5)).toThrow(/vecLen/);
    expect(() => vecCoder(byteCoder, -1)).toThrow(/vecLen/);
    expect(() => vecCoder({ ...byteCoder, bytesLen: 0.5 }, 2)).toThrow(/bytesLen/);
    expect(vecCoder(byteCoder, 3).bytesLen).toBe(6);
  });
});

describe('utils.ts: getMessagePrehash checks the digest length', () => {
  it('rejects a hash whose output is not outputLen bytes', () => {
    const short = Object.assign((m: Uint8Array) => sha256(m).subarray(0, 31), sha256);
    const long = Object.assign((m: Uint8Array) => new Uint8Array([...sha256(m), 0]), sha256);
    expect(() => getMessagePrehash(short, new Uint8Array([1]))).toThrow(/hash\(msg\)/);
    expect(() => getMessagePrehash(long, new Uint8Array([1]))).toThrow(/hash\(msg\)/);
  });

  it('still builds 1 || len(ctx) || ctx || OID || PH(M) for a conforming hash', () => {
    const ctx = new Uint8Array([5, 6]);
    const out = getMessagePrehash(sha256, new Uint8Array([1]), ctx);
    const oid = sha256.oid!;
    expect(out.length).toBe(2 + ctx.length + oid.length + 32);
    expect(Array.from(out.subarray(0, 4))).toEqual([1, 2, 5, 6]);
    expect(out.subarray(4 + oid.length)).toEqual(sha256(new Uint8Array([1])));
  });
});
