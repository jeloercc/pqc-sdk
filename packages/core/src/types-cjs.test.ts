/**
 * Consumer-side type check of the published declarations from a CommonJS
 * module. `require()` must resolve to `index.d.cts`: under `module: node16`
 * the ESM declarations make such an import a type error (TS1479). Reads dist/:
 * turbo runs this package's `build` before `test` (see turbo.json).
 */

import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const PACKAGE_ROOT = fileURLToPath(new URL('..', import.meta.url));
const TSC = createRequire(import.meta.url).resolve('typescript/lib/tsc.js');

const CONSUMER = `
import { type PublicKey, pqc } from '@pqc-sdk/core';

// A broken declaration import would turn these into any without failing.
type IsAny<T> = 0 extends 1 & T ? true : false;
const encryptIsTyped: IsAny<typeof pqc.encrypt> = false;
const keyIsTyped: IsAny<PublicKey> = false;
export = { encryptIsTyped, keyIsTyped };
`;

let consumer: string;

beforeAll(async () => {
  consumer = await mkdtemp(join(tmpdir(), 'pqc-core-cjs-types-'));
  const scope = join(consumer, 'node_modules', '@pqc-sdk');
  await mkdir(scope, { recursive: true });
  await symlink(PACKAGE_ROOT, join(scope, 'core'), 'dir');
  await writeFile(join(consumer, 'package.json'), JSON.stringify({ type: 'commonjs' }));
  await writeFile(join(consumer, 'consumer.ts'), CONSUMER);
  await writeFile(
    join(consumer, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        strict: true,
        module: 'node16',
        moduleResolution: 'node16',
        target: 'es2022',
        noEmit: true,
        skipLibCheck: false,
        types: [],
      },
      files: ['consumer.ts'],
    }),
  );
});

afterAll(async () => {
  await rm(consumer, { recursive: true, force: true });
});

describe('published type declarations for require()', () => {
  it('type-check a CommonJS consumer against the .d.cts declarations', () => {
    let output: string;
    try {
      output = execFileSync(process.execPath, [TSC, '-p', consumer, '--listFiles'], {
        encoding: 'utf8',
      });
    } catch (cause) {
      output = String((cause as { stdout?: unknown }).stdout || cause);
    }
    expect(output).not.toMatch(/error TS/);
    expect(output).toMatch(/dist[\\/]index\.d\.cts/);
  }, 60_000);
});
