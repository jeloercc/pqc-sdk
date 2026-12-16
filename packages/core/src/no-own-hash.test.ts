import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

// CNSA 2.0 names SHA-384 and SHA-512 for the hashing it covers. The SDK performs no
// hashing of its own: AES-256-GCM is keyed with the KEM shared secret verbatim (no KDF)
// and every digest lives inside the primitives (SHA-3/SHAKE in FIPS 203/204, SHA-512 in
// Ed25519), which the vendored ML-KEM/ML-DSA code and `@noble` own. This test keeps it
// that way: a hash call added to the SDK's own sources must be a visible decision.

const FORBIDDEN =
  /@noble\/hashes\/(?!utils)|createHash|createHmac|\bhkdf\b|pbkdf2|scrypt|subtle\s*\.\s*(digest|deriveBits|deriveKey)|\bsha-?(1|224|256|384|512)\b|\bsha3\b|\bshake\d*\b|\bblake\w*\b|\bmd5\b/i;

/** Files that may name a hash, with why. Adding one needs a reason here. */
const ALLOWED: Record<string, string> = {
  'x-wing.ts': 'X-Wing combiner (draft-connolly-cfrg-xwing-kem): SHA3-256/SHAKE256 by the spec',
  'composite.ts':
    'mldsa65-ed25519 prehash (RFC 10073): SHA-512 by the spec; the profile refuses it',
};

function stripComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '')
    .replace(/\s\/\/.*$/gm, '');
}

function sourceFiles(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      return ['vendor', 'vectors', '__tests__', 'node_modules', 'dist'].includes(entry.name)
        ? []
        : sourceFiles(path);
    }
    return /\.(ts|mjs)$/.test(entry.name) && !/\.(test|bench)\.ts$/.test(entry.name) ? [path] : [];
  });
}

const PACKAGES = ['core', 'cli', 'mcp-server', 'langchain'];

function hashUses(): { checked: number; found: string[] } {
  const found: string[] = [];
  let checked = 0;
  for (const name of PACKAGES) {
    const root = join(__dirname, '..', '..', name, 'src');
    for (const file of sourceFiles(root)) {
      checked += 1;
      const base = file.split('/').pop() ?? file;
      if (name === 'core' && Object.hasOwn(ALLOWED, base)) continue;
      if (FORBIDDEN.test(stripComments(readFileSync(file, 'utf8')))) found.push(`${name}/${base}`);
    }
  }
  return { checked, found };
}

describe('the SDK adds no hash function of its own', () => {
  it('finds no hash use in the production sources of core, cli, mcp-server and langchain', () => {
    const { checked, found } = hashUses();

    expect(checked).toBeGreaterThan(20);
    expect(found).toEqual([]);
  });

  it('would notice one (canary)', () => {
    expect(FORBIDDEN.test("import { sha256 } from '@noble/hashes/sha2.js';")).toBe(true);
    expect(FORBIDDEN.test("createHash('sha256')")).toBe(true);
    expect(FORBIDDEN.test("import { bytesToHex } from '@noble/hashes/utils.js';")).toBe(false);
    expect(FORBIDDEN.test(stripComments('// uses SHA-256 here'))).toBe(false);
  });

  it('keeps the allowlist to files that exist', () => {
    const core = sourceFiles(join(__dirname));
    for (const name of Object.keys(ALLOWED)) {
      expect(core.some((file) => file.endsWith(`/${name}`))).toBe(true);
    }
  });
});
