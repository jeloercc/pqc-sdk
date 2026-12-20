import { afterEach, describe, expect, it, vi } from 'vitest';

import { pqc } from './index.js';

// The SDK owns copies the signers never see freed: the seed that `keys.generate` draws,
// and the UTF-8 encoding of a string message passed to `sign` or `verify`. Each is wiped
// once the call is done (FIPS 204 §3.3 / FIPS 205 §3.2 "destruction of
// sensitive data" are matrix rows F204-09 and F205-03).
describe('SDK-owned copies are wiped', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('keys.generate wipes the seed it drew', async () => {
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

    const pair = await pqc.keys.generate({ algorithm: 'ml-dsa-65' });
    vi.unstubAllGlobals();

    expect(pair.secretKey.bytes.some((byte) => byte !== 0)).toBe(true);
    expect(drawn).toHaveLength(1);
    expect(drawn[0]).toEqual(new Uint8Array(drawn[0]!.length));
  });

  it('sign wipes the encoding of a string message and leaves a caller buffer alone', async () => {
    const pair = await pqc.keys.generate({ algorithm: 'ml-dsa-65' });
    const spy = vi.spyOn(TextEncoder.prototype, 'encode');

    const signature = await pqc.sign('attack at dawn', pair.secretKey);
    const encoded = spy.mock.results.map((result) => result.value as Uint8Array);
    spy.mockRestore();

    expect(encoded).toHaveLength(1);
    expect(encoded[0]).toEqual(new Uint8Array(encoded[0]!.length));
    await expect(pqc.verify('attack at dawn', signature, pair.publicKey)).resolves.toBe(true);

    const callerOwned = new TextEncoder().encode('attack at dawn');
    const second = await pqc.sign(callerOwned, pair.secretKey);
    expect(new TextDecoder().decode(callerOwned)).toBe('attack at dawn');
    await expect(pqc.verify(callerOwned, second, pair.publicKey)).resolves.toBe(true);
  });

  // FIPS 205 §3.1 reaches "any local copies of the inputs", on verification too. The
  // message is public data there, but the copy is the SDK's, so it is wiped the same way.
  it.each(['ml-dsa-65', 'slh-dsa-sha2-128s'] as const)(
    'verify (%s) wipes the encoding of a string message, on acceptance and on rejection',
    async (algorithm) => {
      const pair = await pqc.keys.generate({ algorithm });
      const signature = await pqc.sign('attack at dawn', pair.secretKey);
      const spy = vi.spyOn(TextEncoder.prototype, 'encode');

      await expect(pqc.verify('attack at dawn', signature, pair.publicKey)).resolves.toBe(true);
      await expect(pqc.verify('attack at dusk', signature, pair.publicKey)).resolves.toBe(false);
      const encoded = spy.mock.results.map((result) => result.value as Uint8Array);
      spy.mockRestore();

      expect(encoded).toHaveLength(2);
      for (const bytes of encoded) expect(bytes).toEqual(new Uint8Array(bytes.length));

      const callerOwned = new TextEncoder().encode('attack at dawn');
      await expect(pqc.verify(callerOwned, signature, pair.publicKey)).resolves.toBe(true);
      expect(new TextDecoder().decode(callerOwned)).toBe('attack at dawn');
    },
    120_000,
  );
});
