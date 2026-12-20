import { beforeEach, describe, expect, it, vi } from 'vitest';

// SLH-DSA-SHA2-128s signing takes seconds in pure JS, and far longer on a loaded runner.
vi.setConfig({ testTimeout: 180_000 });

/**
 * F205-03 regression suite — destruction of local copies and sensitive intermediates.
 *
 * FIPS 205 §3.1: "implementations of SLH-DSA shall ensure that any local copies of the
 * inputs and any potentially sensitive intermediate data are destroyed as soon as they are
 * no longer needed."
 *
 * Upstream 0.8.0 already cleans up most of the SHA2-128s signing path in `finally` blocks.
 * What it left behind, and what this suite pins (docs/compliance/FIPS-205-MATRIX.md §3.12):
 *
 *   1. `PRFmsg` returned a 16-byte view into a 32-byte HMAC-SHA-256 output. `sign` wiped
 *      the view (R), never the other 16 bytes, which are derived from SK.prf.
 *   2. `Hmsg` built an MGF1 seed (R || PK.seed || SHA-256(R || PK || M)) and returned the
 *      MGF1 output; `sign` and `verify` kept `md` as a view of it and wiped none of the
 *      three.
 *   3. The public `verify` handed `getMessage`'s copy of the message (M' = 0 || |ctx| ||
 *      ctx || M) to `internal.verify` and never wiped it; `sign` does.
 *
 * How the buffers are observed. The hashes are wrapped at the module boundary: every
 * `sha256.create()` and `hmac.create()` instance records what it was fed and what it
 * produced, by reference. After the call returns, those references must read as zero.
 * This observes buffers the implementation allocated and then dropped, which JavaScript
 * otherwise hides. It does not observe copies the engine itself may have made, and says
 * nothing about physical erasure.
 *
 * Not observed here: the address, root, FORS and WOTS+ buffers that `internal.verify` now
 * wipes in its `finally`, and the hash state `mgf1` destroys. They are allocated inside
 * closures this suite cannot reach; those wipes are established by reading the source.
 *
 * The suite also pins the opposite hazard: the caller's message, signature and keys must
 * never be wiped, because several of the buffers above are views into them.
 */

type Bytes = Uint8Array;

interface Recorded {
  /** Each `update(...)` argument, by reference, in call order. */
  updates: Bytes[];
  /** The array returned by `digest()`, or passed to `digestInto(...)`. */
  outputs: Bytes[];
  via: 'digest' | 'digestInto' | null;
}

const log = vi.hoisted(() => ({
  sha256: [] as Recorded[],
  hmac: [] as Bytes[],
}));

vi.mock('@noble/hashes/sha2.js', async (importOriginal) => {
  const mod = await importOriginal<typeof import('@noble/hashes/sha2.js')>();
  const real = mod.sha256;
  const create = (...args: Parameters<typeof real.create>) => {
    const inst = real.create(...args);
    const rec: Recorded = { updates: [], outputs: [], via: null };
    let inDigest = false;
    log.sha256.push(rec);
    const update = inst.update.bind(inst);
    const digest = inst.digest.bind(inst);
    const digestInto = inst.digestInto.bind(inst);
    Object.assign(inst, {
      update(buf: Bytes) {
        rec.updates.push(buf);
        update(buf);
        return inst;
      },
      digest() {
        // `digest()` calls `this.digestInto(internalBuffer)` and returns a fresh slice of it;
        // only that slice is the caller's, so the nested call must not be recorded.
        inDigest = true;
        try {
          const out = digest();
          rec.outputs.push(out);
          rec.via = 'digest';
          return out;
        } finally {
          inDigest = false;
        }
      },
      digestInto(out: Bytes) {
        digestInto(out);
        if (inDigest) return;
        rec.outputs.push(out);
        rec.via = 'digestInto';
      },
    });
    return inst;
  };
  const sha256 = Object.assign((msg: Bytes) => real(msg), real, { create });
  return { ...mod, sha256 };
});

vi.mock('@noble/hashes/hmac.js', async (importOriginal) => {
  const mod = await importOriginal<typeof import('@noble/hashes/hmac.js')>();
  const real = mod.hmac;
  const create = (...args: Parameters<typeof real.create>) => {
    const inst = real.create(...args);
    const digest = inst.digest.bind(inst);
    Object.assign(inst, {
      digest() {
        const out = digest();
        log.hmac.push(out);
        return out;
      },
    });
    return inst;
  };
  const hmac = Object.assign((...args: Parameters<typeof real>) => real(...args), real, { create });
  return { ...mod, hmac };
});

const { slh_dsa_sha2_128s: slh } = await import('../slh-dsa.js');

const N = 16;
const utf8 = new TextEncoder();
const isZero = (b: Bytes): boolean => b.every((x) => x === 0);

/** `Hmsg`'s inner hash: SHA-256(R || PK.seed || PK.root || M), one-shot via `digest()`. */
const innerHashes = (): Recorded[] =>
  log.sha256.filter((r) => r.via === 'digest' && r.updates[0]?.length === N);

/** `mgf1`'s blocks: SHA-256(seed || counter), written with `digestInto`. */
const mgf1Blocks = (): Recorded[] =>
  log.sha256.filter(
    (r) => r.via === 'digestInto' && r.updates.length === 2 && r.updates[1]?.length === 4,
  );

function keyPair(): { publicKey: Bytes; secretKey: Bytes } {
  const seed = new Uint8Array(3 * N);
  for (let i = 0; i < seed.length; i++) seed[i] = (i * 37 + 11) & 0xff;
  return slh.keygen(seed);
}

beforeEach(() => {
  log.sha256.length = 0;
  log.hmac.length = 0;
});

describe('F205-03: signing destroys PRFmsg and Hmsg intermediates', () => {
  it('wipes the whole HMAC output behind R, not only the 16 bytes returned', () => {
    const { secretKey } = keyPair();
    slh.sign(utf8.encode('message'), secretKey);

    expect(log.hmac).toHaveLength(1);
    const [full] = log.hmac as [Bytes];
    expect(full.length).toBe(32);
    expect(isZero(full)).toBe(true);
  });

  it('wipes the Hmsg inner hash, the MGF1 seed and the MGF1 output (md)', () => {
    const { secretKey } = keyPair();
    slh.sign(utf8.encode('message'), secretKey);

    const inner = innerHashes();
    const blocks = mgf1Blocks();
    expect(inner).toHaveLength(1);
    expect(blocks).toHaveLength(1);
    for (const r of inner) expect(isZero(r.outputs[0] as Bytes)).toBe(true);
    for (const r of blocks) {
      expect(isZero(r.updates[0] as Bytes), 'MGF1 seed').toBe(true);
      expect(isZero(r.outputs[0] as Bytes), 'MGF1 output').toBe(true);
    }
  });

  it('wipes them when signing through the internal surface as well', () => {
    const { secretKey } = keyPair();
    slh.internal.sign(utf8.encode('M prime'), secretKey);

    expect(log.hmac).toHaveLength(1);
    expect(log.hmac.every(isZero)).toBe(true);
    expect(mgf1Blocks()).toHaveLength(1);
    expect(innerHashes()).toHaveLength(1);
    for (const r of mgf1Blocks()) expect(isZero(r.outputs[0] as Bytes)).toBe(true);
    for (const r of innerHashes()) expect(isZero(r.outputs[0] as Bytes)).toBe(true);
  });
});

describe('F205-03: verification destroys its local copy of the message and Hmsg output', () => {
  it('wipes the formatted message M′ that the public verify builds', () => {
    const { publicKey, secretKey } = keyPair();
    const msg = utf8.encode('bearer token');
    const ctx = utf8.encode('ctx');
    const sig = slh.sign(msg, secretKey, { context: ctx });
    log.sha256.length = 0;

    expect(slh.verify(sig, msg, publicKey, { context: ctx })).toBe(true);

    const inner = innerHashes();
    expect(inner).toHaveLength(1);
    // updates: R, PK, M′ — the last one is the copy getMessage() made.
    const mPrime = (inner[0] as Recorded).updates[2] as Bytes;
    expect(mPrime.length).toBe(2 + ctx.length + msg.length);
    expect(isZero(mPrime)).toBe(true);
  });

  it('wipes the Hmsg inner hash, MGF1 seed and MGF1 output on a valid signature', () => {
    const { publicKey, secretKey } = keyPair();
    const msg = utf8.encode('m');
    const sig = slh.sign(msg, secretKey);
    log.sha256.length = 0;

    expect(slh.verify(sig, msg, publicKey)).toBe(true);
    expect(innerHashes()).toHaveLength(1);
    expect(mgf1Blocks()).toHaveLength(1);
    for (const r of innerHashes()) expect(isZero(r.outputs[0] as Bytes)).toBe(true);
    for (const r of mgf1Blocks()) {
      expect(isZero(r.updates[0] as Bytes)).toBe(true);
      expect(isZero(r.outputs[0] as Bytes)).toBe(true);
    }
  });

  it('wipes them on a rejected signature too', () => {
    const { publicKey, secretKey } = keyPair();
    const msg = utf8.encode('m');
    const sig = slh.sign(msg, secretKey);
    log.sha256.length = 0;

    expect(slh.verify(sig, utf8.encode('other'), publicKey)).toBe(false);
    const inner = innerHashes();
    expect(inner).toHaveLength(1);
    expect(isZero((inner[0] as Recorded).updates[2] as Bytes)).toBe(true);
    expect(mgf1Blocks()).toHaveLength(1);
    for (const r of mgf1Blocks()) expect(isZero(r.outputs[0] as Bytes)).toBe(true);
  });
});

describe('F205-03: the wipes never reach caller-owned memory', () => {
  it('leaves the message, signature and public key intact after verify', () => {
    const { publicKey, secretKey } = keyPair();
    const msg = utf8.encode('caller owned');
    const sig = slh.sign(msg, secretKey);
    const [m0, s0, p0] = [msg.slice(), sig.slice(), publicKey.slice()];

    expect(slh.verify(sig, msg, publicKey)).toBe(true);
    expect(slh.internal.verify(sig, msg, publicKey)).toBe(false);
    expect(msg).toEqual(m0);
    expect(sig).toEqual(s0);
    expect(publicKey).toEqual(p0);
  });

  it('leaves the message and secret key intact after sign, on both surfaces', () => {
    const { secretKey } = keyPair();
    const msg = utf8.encode('caller owned');
    const [m0, k0] = [msg.slice(), secretKey.slice()];

    slh.sign(msg, secretKey);
    slh.internal.sign(msg, secretKey);
    expect(msg).toEqual(m0);
    expect(secretKey).toEqual(k0);
  });

  it('leaves a caller-supplied extraEntropy intact (the SDK wipes its own copy)', () => {
    const { secretKey } = keyPair();
    const rnd = new Uint8Array(N).fill(0xa5);
    slh.sign(utf8.encode('m'), secretKey, { extraEntropy: rnd });
    expect(rnd).toEqual(new Uint8Array(N).fill(0xa5));
  });

  it('returns a signature whose R prefix survives the wipe of the PRFmsg output', () => {
    const { publicKey, secretKey } = keyPair();
    const msg = utf8.encode('m');
    const sig = slh.sign(msg, secretKey);
    expect(isZero(sig.subarray(0, N))).toBe(false);
    expect(slh.verify(sig, msg, publicKey)).toBe(true);
  });
});
