import { Buffer } from 'node:buffer';
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { URL, fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import {
  PACKAGE,
  evaluateDrift,
  recordedVersionFromNotice,
  sha256,
} from '../check-vendor-drift.mjs';

/**
 * Builds a minimal packages/core-shaped fixture: a package.json pinning
 * PACKAGE, an ml-kem/NOTICE.md carrying the ml-kem.ts/_crystals.ts/utils.ts
 * pristine digests, an ml-dsa.ts carrying its own digest in its header
 * comment, and a slh-dsa/NOTICE.md carrying the slh-dsa.ts/utils.ts digests —
 * mirroring the real files' format closely enough for the regexes in
 * check-vendor-drift.mjs to parse them the same way. Neither NOTICE.md has a
 * "Version vendored" row unless a test appends one, so both default to the pin.
 *
 * Upstream content is keyed by basename; `slh-dsa/utils.ts` is fetched as the
 * same `src/utils.ts`, so it shares `utils.ts`'s content unless a test gives a
 * version-specific entry (`<version>:utils.ts`).
 */
function makeFixture(pin) {
  const coreDir = mkdtempSync(join(tmpdir(), 'vendor-drift-fixture-'));
  const kemDir = join(coreDir, 'src/vendor/ml-kem');
  const dsaDir = join(coreDir, 'src/vendor/ml-dsa');
  const slhDir = join(coreDir, 'src/vendor/slh-dsa');
  mkdirSync(kemDir, { recursive: true });
  mkdirSync(dsaDir, { recursive: true });
  mkdirSync(slhDir, { recursive: true });

  writeFileSync(
    join(coreDir, 'package.json'),
    JSON.stringify({ dependencies: { [PACKAGE]: pin } }),
  );

  const upstream = {
    'ml-kem.ts': 'fixture upstream ml-kem content',
    '_crystals.ts': 'fixture upstream _crystals content',
    'utils.ts': 'fixture upstream utils content',
    'ml-dsa.ts': 'fixture upstream ml-dsa content',
    'slh-dsa.ts': 'fixture upstream slh-dsa content',
  };
  const digests = Object.fromEntries(
    Object.entries(upstream).map(([name, content]) => [name, sha256(Buffer.from(content))]),
  );

  writeFileSync(
    join(kemDir, 'NOTICE.md'),
    [
      '# Third-party notice — vendored ML-KEM',
      '',
      '| File | Upstream path | sha256 of the pristine copy, before local edits |',
      '| --- | --- | --- |',
      `| \`ml-kem.ts\` | \`src/ml-kem.ts\` | \`${digests['ml-kem.ts']}\` |`,
      `| \`_crystals.ts\` | \`src/_crystals.ts\` | \`${digests['_crystals.ts']}\` |`,
      `| \`utils.ts\` | \`src/utils.ts\` | \`${digests['utils.ts']}\` |`,
      '',
    ].join('\n'),
  );

  for (const name of ['ml-kem.ts', '_crystals.ts', 'utils.ts']) {
    writeFileSync(join(kemDir, name), `// vendored fixture copy of ${name}\n`);
  }

  writeFileSync(
    join(dsaDir, 'ml-dsa.ts'),
    [
      '/*',
      ' * VENDORED — do not edit to "improve" it.',
      ' * sha256 of the pristine copy, before local edits:',
      ` *   ${digests['ml-dsa.ts']}`,
      ' */',
      '',
    ].join('\n'),
  );

  writeFileSync(
    join(slhDir, 'NOTICE.md'),
    [
      '# Third-party notice — vendored SLH-DSA',
      '',
      '| File | Upstream path | sha256 of the pristine copy, before local edits |',
      '| --- | --- | --- |',
      `| \`slh-dsa.ts\` | \`src/slh-dsa.ts\` | \`${digests['slh-dsa.ts']}\` |`,
      `| \`utils.ts\` | \`src/utils.ts\` | \`${digests['utils.ts']}\` |`,
      '',
    ].join('\n'),
  );
  for (const name of ['slh-dsa.ts', 'utils.ts']) {
    writeFileSync(join(slhDir, name), `// vendored fixture copy of ${name}\n`);
  }

  return { coreDir, upstream, digests };
}

/**
 * A fetchPristineSource stub keyed by the upstream file's basename, or by
 * `<version>:<basename>` when a test needs two versions of one file. No network.
 */
function stubFetcherFor(contentByName) {
  return (version, upstreamRelPath) => {
    const name = upstreamRelPath.split('/').pop();
    const content = contentByName[`${version}:${name}`] ?? contentByName[name];
    if (content === undefined) {
      throw new Error(`stub has no fixture content for ${upstreamRelPath}`);
    }
    return Buffer.from(content);
  };
}

describe('check-vendor-drift: evaluateDrift', () => {
  const fixtureDirs = [];

  afterEach(() => {
    while (fixtureDirs.length > 0) {
      const dir = fixtureDirs.pop();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reports no drift when the pin matches latest and every digest matches upstream', () => {
    const pin = '0.7.1';
    const { coreDir, upstream } = makeFixture(pin);
    fixtureDirs.push(coreDir);

    const result = evaluateDrift({
      coreDir,
      pin,
      fetchLatestVersion: () => pin,
      fetchPristineSource: stubFetcherFor(upstream),
      repo: 'jeloercc/pqc-sdk',
    });

    expect(result.hasDrift).toBe(false);
    expect(result.versionDrift).toBe(false);
    expect(result.baselineMismatches).toEqual([]);
    expect(result.reportBody).toContain('(a) No newer version.');
    expect(result.reportBody).toContain('(b) No baseline drift.');
  });

  it('flags drift and names the newer version when a newer release exists on npm', () => {
    const pin = '0.7.1';
    const { coreDir, upstream } = makeFixture(pin);
    fixtureDirs.push(coreDir);

    const result = evaluateDrift({
      coreDir,
      pin,
      fetchLatestVersion: () => '0.8.0',
      fetchPristineSource: stubFetcherFor(upstream),
      repo: 'jeloercc/pqc-sdk',
    });

    expect(result.hasDrift).toBe(true);
    expect(result.versionDrift).toBe(true);
    expect(result.baselineMismatches).toEqual([]);
    expect(result.issueTitle).toBe(`Vendoring drift: ${PACKAGE}`);
    expect(result.reportBody).toContain('(a) A newer version is published.');
    expect(result.reportBody).toContain('Pinned: `0.7.1`');
    expect(result.reportBody).toContain('Latest on npm: `0.8.0`');
    expect(result.reportBody).toContain('(b) No baseline drift.');
  });

  it('flags baseline drift and names the file when a fresh fetch no longer matches the recorded digest', () => {
    const pin = '0.7.1';
    const { coreDir, upstream } = makeFixture(pin);
    fixtureDirs.push(coreDir);

    const tampered = { ...upstream, 'ml-kem.ts': 'unexpected hand-edited upstream content' };

    const result = evaluateDrift({
      coreDir,
      pin,
      fetchLatestVersion: () => pin,
      fetchPristineSource: stubFetcherFor(tampered),
      repo: 'jeloercc/pqc-sdk',
    });

    expect(result.hasDrift).toBe(true);
    expect(result.versionDrift).toBe(false);
    expect(result.baselineMismatches).toHaveLength(1);
    expect(result.baselineMismatches[0].file).toBe('ml-kem/ml-kem.ts');
    expect(result.baselineMismatches[0].recorded).not.toBe(result.baselineMismatches[0].fresh);
    expect(result.reportBody).toContain('(a) No newer version.');
    expect(result.reportBody).toContain('needs a human look');
    expect(result.reportBody).toContain('`ml-kem/ml-kem.ts`: recorded');
    // The other five files' digests were untouched, so they must not be reported.
    expect(result.reportBody).not.toContain('`ml-kem/_crystals.ts`: recorded');
    expect(result.reportBody).not.toContain('utils.ts`: recorded');
    expect(result.reportBody).not.toContain('`ml-dsa/ml-dsa.ts`: recorded');
    expect(result.reportBody).not.toContain('slh-dsa.ts`: recorded');
  });

  it('checks the vendored SLH-DSA files against their own NOTICE.md', () => {
    const pin = '0.8.0';
    const { coreDir, upstream } = makeFixture(pin);
    fixtureDirs.push(coreDir);

    const tampered = { ...upstream, 'slh-dsa.ts': 'unexpected hand-edited upstream content' };

    const result = evaluateDrift({
      coreDir,
      pin,
      fetchLatestVersion: () => pin,
      fetchPristineSource: stubFetcherFor(tampered),
      repo: 'jeloercc/pqc-sdk',
    });

    expect(result.baselineMismatches.map((m) => m.file)).toEqual(['slh-dsa/slh-dsa.ts']);
    expect(result.reportBody).toContain('`slh-dsa/slh-dsa.ts`: recorded');
    expect(result.reportBody).toContain('packages/core/src/vendor/slh-dsa/NOTICE.md');
  });

  it('reports a missing SLH-DSA digest instead of skipping the file', () => {
    const pin = '0.8.0';
    const { coreDir, upstream } = makeFixture(pin);
    fixtureDirs.push(coreDir);
    writeFileSync(join(coreDir, 'src/vendor/slh-dsa/NOTICE.md'), '# no table\n');

    const result = evaluateDrift({
      coreDir,
      pin,
      fetchLatestVersion: () => pin,
      fetchPristineSource: stubFetcherFor(upstream),
      repo: 'jeloercc/pqc-sdk',
    });

    expect(result.hasDrift).toBe(true);
    expect(result.baselineMismatches.map((m) => m.file)).toEqual([
      'slh-dsa/slh-dsa.ts',
      'slh-dsa/utils.ts',
    ]);
    expect(result.baselineMismatches[0].reason).toMatch(/no recorded pristine digest/);
  });

  it('checks each file against the version its own NOTICE.md records, not the newer pin', () => {
    const { coreDir, upstream, digests } = makeFixture('0.9.0');
    fixtureDirs.push(coreDir);
    appendFileSync(
      join(coreDir, 'src/vendor/ml-kem/NOTICE.md'),
      '| Version vendored    | **0.7.1** (exact) |\n',
    );
    // SLH-DSA was copied from 0.8.0, whose utils.ts differs from 0.7.1's.
    const slhUtils = 'fixture upstream utils content, 0.8.0';
    const slhNotice = join(coreDir, 'src/vendor/slh-dsa/NOTICE.md');
    writeFileSync(
      slhNotice,
      [
        '| Version vendored    | **0.8.0** (exact) |',
        `| \`slh-dsa.ts\` | \`src/slh-dsa.ts\` | \`${digests['slh-dsa.ts']}\` |`,
        `| \`utils.ts\` | \`src/utils.ts\` | \`${sha256(Buffer.from(slhUtils))}\` |`,
        '',
      ].join('\n'),
    );

    const fetched = [];
    const result = evaluateDrift({
      coreDir,
      pin: '0.9.0',
      fetchLatestVersion: () => '0.9.0',
      fetchPristineSource: (version, path, ...rest) => {
        fetched.push(`${version}:${path}`);
        return stubFetcherFor({ ...upstream, '0.8.0:utils.ts': slhUtils })(version, path, ...rest);
      },
      repo: 'jeloercc/pqc-sdk',
    });

    expect(fetched).toEqual([
      '0.7.1:src/ml-kem.ts',
      '0.7.1:src/_crystals.ts',
      '0.7.1:src/utils.ts',
      '0.7.1:src/ml-dsa.ts',
      '0.8.0:src/slh-dsa.ts',
      '0.8.0:src/utils.ts',
    ]);
    expect(result.hasDrift).toBe(false);
    expect(result.vendored).toMatchObject({
      'ml-kem/ml-kem.ts': '0.7.1',
      'ml-dsa/ml-dsa.ts': '0.7.1',
      'slh-dsa/slh-dsa.ts': '0.8.0',
    });
    expect(result.reportBody).toContain('Vendored sources behind the pin (`0.9.0`)');
    expect(result.reportBody).toContain('`ml-kem/utils.ts` at `0.7.1`');
    expect(result.reportBody).toContain('`slh-dsa/utils.ts` at `0.8.0`');
  });

  it('reads the vendored versions from the real NOTICE.md files', () => {
    const kem = new URL('../../src/vendor/ml-kem/NOTICE.md', import.meta.url);
    const slh = new URL('../../src/vendor/slh-dsa/NOTICE.md', import.meta.url);

    expect(recordedVersionFromNotice(kem)).toBe('0.7.1');
    expect(recordedVersionFromNotice(slh)).toBe('0.8.0');
  });

  it('finds every recorded digest in the real repository files', () => {
    const coreDir = fileURLToPath(new URL('../..', import.meta.url));
    const fetched = [];
    const result = evaluateDrift({
      coreDir,
      pin: '0.8.0',
      fetchLatestVersion: () => '0.8.0',
      // Content is irrelevant here: every file must have a digest to compare against.
      fetchPristineSource: (version, path) => {
        fetched.push(`${version}:${path}`);
        return Buffer.from('');
      },
      repo: 'jeloercc/pqc-sdk',
    });

    expect(result.baselineMismatches.filter((m) => m.reason)).toEqual([]);
    expect(fetched).toContain('0.8.0:src/slh-dsa.ts');
    expect(fetched).toContain('0.8.0:src/utils.ts');
  });

  it('never invokes the real npm-hitting fetchers when stubs are supplied', () => {
    const pin = '0.7.1';
    const { coreDir, upstream } = makeFixture(pin);
    fixtureDirs.push(coreDir);

    let latestCalls = 0;
    let pristineCalls = 0;

    evaluateDrift({
      coreDir,
      pin,
      fetchLatestVersion: () => {
        latestCalls += 1;
        return pin;
      },
      fetchPristineSource: (...args) => {
        pristineCalls += 1;
        return stubFetcherFor(upstream)(...args);
      },
      repo: 'jeloercc/pqc-sdk',
    });

    expect(latestCalls).toBe(1);
    expect(pristineCalls).toBe(6); // ml-kem/{ml-kem,_crystals,utils}, ml-dsa, slh-dsa/{slh-dsa,utils}
  });
});
