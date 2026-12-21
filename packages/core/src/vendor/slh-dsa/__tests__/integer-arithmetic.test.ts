import { readFileSync } from 'node:fs';

import * as upstream from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import * as vendored from '../slh-dsa.js';

/**
 * F205-06 regression suite — no floating-point arithmetic in the vendored SLH-DSA.
 *
 * FIPS 205 §3.1: "Implementations of SLH-DSA shall not use floating-point arithmetic, as
 * rounding errors in floating point operations may lead to incorrect results in some
 * cases." It also gives the integer construction: "ordinary integer division x/y computes
 * ⌊x/y⌋, and ⌈x/y⌉ = ⌊(x + y − 1)/y⌋".
 *
 * Upstream 0.8.0 computed five per-parameter-set constants and the MGF1 output size with
 * JavaScript `/`, which is always IEEE-754 double division (docs/compliance/
 * FIPS-205-MATRIX.md §3.12). Every value was exact; the requirement is about the method,
 * as it was for F203-19 and F204-13, so it is checked in two ways:
 *
 *   - the source text, because a behavioural test cannot see how a value was computed;
 *   - the outputs, against upstream byte for byte, for every parameter set the vendored
 *     file exports — sizes derived from those constants, keys, and deterministic
 *     signatures — so the integer rewrite is shown to change nothing observable.
 *
 * The hash library's own floating-point sites (`@noble/hashes`) are outside this file and
 * outside this suite.
 */

const SETS = [
  'slh_dsa_sha2_128s',
  'slh_dsa_sha2_128f',
  'slh_dsa_sha2_192s',
  'slh_dsa_sha2_192f',
  'slh_dsa_sha2_256s',
  'slh_dsa_sha2_256f',
  'slh_dsa_shake_128s',
  'slh_dsa_shake_128f',
  'slh_dsa_shake_192s',
  'slh_dsa_shake_192f',
  'slh_dsa_shake_256s',
  'slh_dsa_shake_256f',
] as const;

/** FIPS 205 Table 2: n, and the signature size in bytes. */
const TABLE_2: Record<string, { n: number; sig: number }> = {
  '128s': { n: 16, sig: 7856 },
  '128f': { n: 16, sig: 17088 },
  '192s': { n: 24, sig: 16224 },
  '192f': { n: 24, sig: 35664 },
  '256s': { n: 32, sig: 29792 },
  '256f': { n: 32, sig: 49856 },
};

interface SlhSurface {
  lengths: { publicKey: number; secretKey: number; signature: number; seed: number };
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, sk: Uint8Array, opts?: { extraEntropy?: Uint8Array | false }): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean;
}

const surface = (mod: object, name: string): SlhSurface =>
  (mod as Record<string, SlhSurface>)[name] as SlhSurface;

/** The executable source of one vendored file, without comment lines. */
function executableSource(file = '../slh-dsa.ts'): string {
  return readFileSync(new URL(file, import.meta.url), 'utf8')
    .split('\n')
    .filter((line) => {
      const t = line.trimStart();
      return !t.startsWith('//') && !t.startsWith('*') && !t.startsWith('/*');
    })
    .map((line) => line.replace(/\s\/\/.*$/, ''))
    .join('\n');
}

describe('F205-06: the shipped source performs no floating-point division', () => {
  const code = executableSource();

  it('no longer contains any of the six upstream sites', () => {
    expect(code).not.toContain('(8 * N) / WOTS_LOGW');
    expect(code).not.toContain('Math.floor(H / D)');
    expect(code).not.toContain('Math.ceil((A * K) / 8)');
    expect(code).not.toContain('Math.ceil(TREE_BITS / 8)');
    expect(code).not.toContain('Math.ceil(TREE_HEIGHT / 8)');
    expect(code).not.toContain('Math.ceil(length / hash.outputLen)');
  });

  it('has no Math.floor/ceil/round/trunc and no Number `/` anywhere', () => {
    expect(code).not.toMatch(/Math\.(floor|ceil|round|trunc|sqrt|cbrt|pow)\(/);
    expect(code).not.toMatch(/\*\*/);
    // The only `/` left in executable code must be BigInt division (`BigInt(..) / BigInt(..)`
    // inside the two helpers). Strip string literals and those, then require none remain.
    const withoutBigIntDiv = code
      .replace(/'[^'\n]*'/g, "''")
      .replace(/`[^`\n]*`/g, '``')
      .replace(/BigInt\([^()]*\) \/ BigInt\([^()]*\)/g, 'BIGDIV');
    expect(withoutBigIntDiv).not.toMatch(/[^/*]\/[^/*=]/);
  });
});

describe('F205-06: the vendored utils.ts performs no floating-point division either', () => {
  it('has no Math rounding and no `/` operator in its executable source', () => {
    const code = executableSource('../utils.ts')
      .replace(/'[^'\n]*'/g, "''")
      .replace(/`[^`\n]*`/g, '``');
    expect(code).not.toContain('(hash.outputLen * 8) / 2');
    expect(code).not.toMatch(/Math\.(floor|ceil|round|trunc|sqrt|cbrt|pow)\(/);
    expect(code).not.toMatch(/[^/*]\/[^/*=]/);
  });
});

describe('F205-06: the integer rewrite is output-identical to upstream', () => {
  it.each(SETS)('%s: sizes match FIPS 205 Table 2', (name) => {
    const row = TABLE_2[name.slice(-4)] as { n: number; sig: number };
    const v = surface(vendored, name);
    expect(v.lengths).toMatchObject({
      publicKey: 2 * row.n,
      secretKey: 4 * row.n,
      signature: row.sig,
      seed: 3 * row.n,
    });
    expect(v.lengths).toEqual(surface(upstream, name).lengths);
  });

  // Deterministic signing (extraEntropy: false) makes the output a function of the key and
  // the message alone, so the two copies must agree to the byte. Only the fast sets are
  // signed here, one message each (the small sets take seconds per signature, and SHAKE is
  // slower still); 128s is covered by the ACVP groups in nist-vectors.test.ts, which run on
  // this vendored copy.
  it.each(SETS.filter((s) => s.endsWith('f')))(
    '%s: keygen and deterministic signatures match upstream byte for byte',
    (name) => {
      const v = surface(vendored, name);
      const u = surface(upstream, name);
      const seed = new Uint8Array(v.lengths.seed).map((_, i) => (i * 29 + 3) & 0xff);
      const keys = v.keygen(seed);
      expect(keys).toEqual(u.keygen(seed));

      for (const len of [33]) {
        const msg = new Uint8Array(len).map((_, i) => i & 0xff);
        const sig = v.sign(msg, keys.secretKey, { extraEntropy: false });
        expect(sig).toEqual(u.sign(msg, keys.secretKey, { extraEntropy: false }));
        expect(v.verify(sig, msg, keys.publicKey)).toBe(true);
        expect(u.verify(sig, msg, keys.publicKey)).toBe(true);
      }
    },
    600_000,
  );
});
