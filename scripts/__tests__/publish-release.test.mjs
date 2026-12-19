import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  assertPackedFiles,
  command,
  createIo,
  publishRelease,
  publishedManifest,
  readPackages,
  releaseNotes,
  sortByDependencies,
  stagePackage,
} from '../publish-release.mjs';

const script = fileURLToPath(new URL('../publish-release.mjs', import.meta.url));
const PACKED = ['package.json', 'README.md', 'LICENSE', 'dist/index.js'];

// A small workspace on disk: cli depends on core, plus a private package.
function workspace() {
  const root = mkdtempSync(join(tmpdir(), 'pqc-publish-test-'));
  writeFileSync(join(root, 'LICENSE'), 'root license');
  mkdirSync(join(root, 'packages'));
  const add = (entry, manifest) => {
    const dir = join(root, 'packages', entry);
    mkdirSync(join(dir, 'dist'), { recursive: true });
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ version: '1.0.0', files: ['dist'], ...manifest }),
    );
    writeFileSync(join(dir, 'README.md'), entry);
    writeFileSync(join(dir, 'dist', 'index.js'), entry);
  };
  add('cli', { name: '@pqc-sdk/cli', dependencies: { '@pqc-sdk/core': 'workspace:*' } });
  add('core', { name: '@pqc-sdk/core' });
  add('internal', { name: '@pqc-sdk/internal', private: true });
  return {
    root,
    packages: readPackages(root),
    directory: join(root, 'packages'),
    staging: mkdtempSync(join(tmpdir(), 'pqc-publish-stage-')),
  };
}

function fakeIo({ published = [], releases = [], failPublish, packed = PACKED } = {}) {
  const calls = [];
  return {
    calls,
    isPublished: async ({ name }) => published.includes(name),
    packFiles: () => packed,
    publish: (stage) => {
      calls.push(`publish ${basename(stage)}`);
      if (basename(stage) === failPublish) throw new Error('npm publish failed');
    },
    releaseExists: (tag) => releases.includes(tag),
    createRelease: (tag) => calls.push(`release ${tag}`),
    releaseNotes: () => '',
  };
}

test('publishes dependencies first and releases each published package', async () => {
  const io = fakeIo();
  const released = await publishRelease({ ...workspace(), io });
  assert.deepEqual(
    released.map((entry) => entry.name),
    ['@pqc-sdk/core', '@pqc-sdk/cli'],
  );
  assert.deepEqual(io.calls, [
    'publish core',
    'release @pqc-sdk/core@1.0.0',
    'publish cli',
    'release @pqc-sdk/cli@1.0.0',
  ]);
});

test('skips published versions that have a release, on a first run and on a re-run', async () => {
  const published = ['@pqc-sdk/core', '@pqc-sdk/cli'];
  const releases = ['@pqc-sdk/core@1.0.0', '@pqc-sdk/cli@1.0.0'];
  const first = fakeIo({ published, releases });
  assert.deepEqual(await publishRelease({ ...workspace(), io: first }), []);
  assert.deepEqual(first.calls, []);

  const again = fakeIo({ published, releases });
  const released = await publishRelease({ ...workspace(), io: again, rerun: true });
  assert.equal(released.length, 2);
  assert.deepEqual(again.calls, []);
});

test('a published version with no release gets one only on a re-run', async () => {
  const published = ['@pqc-sdk/core', '@pqc-sdk/cli'];
  const releases = ['@pqc-sdk/cli@1.0.0'];
  const first = fakeIo({ published, releases });
  assert.deepEqual(await publishRelease({ ...workspace(), io: first }), []);
  assert.deepEqual(first.calls, []);

  const again = fakeIo({ published, releases });
  const all = await publishRelease({ ...workspace(), io: again, rerun: true });
  assert.equal(all.length, 2);
  assert.deepEqual(again.calls, ['release @pqc-sdk/core@1.0.0']);
});

test('a publish that fails midway leaves the earlier package done; a re-run finishes', async () => {
  const space = workspace();
  const broken = fakeIo({ failPublish: 'cli' });
  await assert.rejects(publishRelease({ ...space, io: broken }), /npm publish failed/);
  assert.deepEqual(broken.calls, ['publish core', 'release @pqc-sdk/core@1.0.0', 'publish cli']);

  const again = fakeIo({ published: ['@pqc-sdk/core'], releases: ['@pqc-sdk/core@1.0.0'] });
  const released = await publishRelease({ ...workspace(), io: again, rerun: true });
  assert.deepEqual(again.calls, ['publish cli', 'release @pqc-sdk/cli@1.0.0']);
  assert.deepEqual(
    released.map((entry) => entry.name),
    ['@pqc-sdk/core', '@pqc-sdk/cli'],
  );
});

test('stages the checkout manifest and only the dist of the build', () => {
  const { packages, directory, staging } = workspace();
  const cli = packages.find((pkg) => pkg.name === '@pqc-sdk/cli');
  writeFileSync(join(directory, 'cli', 'binding.gyp'), 'not copied');
  const stage = stagePackage(cli, packages, join(directory, 'cli', 'dist'), join(staging, 'cli'));
  const manifest = JSON.parse(readFileSync(join(stage, 'package.json'), 'utf8'));
  assert.equal(manifest.dependencies['@pqc-sdk/core'], '1.0.0');
  assert.equal(readFileSync(join(stage, 'LICENSE'), 'utf8'), 'root license');
  assert.equal(readFileSync(join(stage, 'dist', 'index.js'), 'utf8'), 'cli');
  assert.equal(existsSync(join(stage, 'binding.gyp')), false);
  assert.equal(cli.manifest.dependencies['@pqc-sdk/core'], 'workspace:*');
});

test('a symlink in one dist stops the run before anything is published', async () => {
  const space = workspace();
  symlinkSync('/etc/hostname', join(space.directory, 'cli', 'dist', 'link'));
  const io = fakeIo();
  await assert.rejects(publishRelease({ ...space, io }), /not a regular file/);
  assert.deepEqual(io.calls, []);
});

test('rejects an unsupported workspace range and other "files" entries', () => {
  const { packages, directory, staging } = workspace();
  const [core, cli] = packages;
  cli.manifest.dependencies['@pqc-sdk/core'] = 'workspace:^';
  assert.throws(() => publishedManifest(cli, packages), /unsupported range/);
  core.manifest.files = ['dist', 'src'];
  assert.throws(
    () => stagePackage(core, packages, join(directory, 'core', 'dist'), join(staging, 'core')),
    /only "files"/,
  );
});

test('a dry run assembles every package and publishes nothing', async () => {
  const space = workspace();
  const io = fakeIo({ published: ['@pqc-sdk/core'] });
  assert.deepEqual(await publishRelease({ ...space, io, dryRun: true }), []);
  assert.deepEqual(io.calls, []);
  assert.ok(existsSync(join(space.staging, 'core', 'package.json')));
});

test('a real run and a dry run fail when a tarball would hold or lack the wrong files', async () => {
  for (const [packed, message] of [
    [[...PACKED, 'src/index.ts'], /would hold src\/index\.ts/],
    [['package.json', 'README.md', 'dist/index.js'], /would lack LICENSE/],
    [['package.json', 'README.md', 'LICENSE'], /no built files/],
  ]) {
    for (const dryRun of [true, false]) {
      const io = fakeIo({ packed });
      await assert.rejects(publishRelease({ ...workspace(), io, dryRun }), message);
      assert.deepEqual(io.calls, []);
    }
  }
});

test('the packed files include every target of "bin"', () => {
  const pkg = { name: '@pqc-sdk/cli', manifest: { bin: { pqc: './dist/cli.js' } } };
  assert.throws(() => assertPackedFiles(pkg, PACKED), /would lack dist\/cli\.js/);
  assertPackedFiles(pkg, [...PACKED, 'dist/cli.js']);
  const single = { name: '@pqc-sdk/cli', manifest: { bin: 'dist/cli.js' } };
  assertPackedFiles(single, [...PACKED, 'dist/cli.js']);
});

test('reads only our own plain releases', () => {
  for (const manifest of [
    { name: 'left-pad', version: '1.0.0' },
    { name: '@pqc-sdk/x y', version: '1.0.0' },
    { name: '@pqc-sdk/x', version: '1.0.0-beta.1' },
    { name: '@pqc-sdk/x', version: '1.0.0+build' },
    { name: '@pqc-sdk/x' },
  ]) {
    const root = mkdtempSync(join(tmpdir(), 'pqc-publish-test-'));
    mkdirSync(join(root, 'packages', 'x'), { recursive: true });
    writeFileSync(join(root, 'packages', 'x', 'package.json'), JSON.stringify(manifest));
    assert.throws(() => readPackages(root), /unsupported/, JSON.stringify(manifest));
  }
});

test('a dependency cycle is an error', () => {
  const pkg = (name, dependency) => ({
    name,
    manifest: { dependencies: { [dependency]: '1.0.0' } },
  });
  assert.throws(() => sortByDependencies([pkg('a', 'b'), pkg('b', 'a')]), /dependency cycle/);
});

test('staging fails on a missing README, a missing dist and an empty dist', () => {
  const { packages, directory, staging } = workspace();
  const core = packages.find((pkg) => pkg.name === '@pqc-sdk/core');
  const dist = join(directory, 'core', 'dist');
  assert.throws(
    () => stagePackage(core, packages, join(directory, 'nope'), join(staging, 'a')),
    /ENOENT/,
  );
  mkdirSync(join(directory, 'empty'));
  assert.throws(
    () => stagePackage(core, packages, join(directory, 'empty'), join(staging, 'b')),
    /dist is empty/,
  );
  writeFileSync(join(directory, 'core', 'LICENSE'), 'package license');
  const stage = stagePackage(core, packages, dist, join(staging, 'c'));
  assert.equal(readFileSync(join(stage, 'LICENSE'), 'utf8'), 'package license');
  rmSync(join(directory, 'core', 'README.md'));
  assert.throws(() => stagePackage(core, packages, dist, join(staging, 'd')), /ENOENT/);
});

test('asks the registry for the exact version, with the scope separator encoded', async () => {
  const urls = [];
  const fetchImpl = async (url) => {
    urls.push(url);
    return { status: 200 };
  };
  await createIo({ fetchImpl }).isPublished({ name: '@pqc-sdk/core', version: '1.0.0' });
  assert.deepEqual(urls, ['https://registry.npmjs.org/@pqc-sdk%2Fcore/1.0.0']);
});

test('only a 404 means unpublished', async () => {
  const answer = (status) =>
    createIo({ fetchImpl: async () => ({ status }) }).isPublished({
      name: '@pqc-sdk/core',
      version: '1.0.0',
    });
  assert.equal(await answer(200), true);
  assert.equal(await answer(404), false);
  await assert.rejects(answer(503), /503/);
});

test('only "release not found" means a release is missing', () => {
  const io = (stderr) =>
    createIo({
      env: {},
      run: () => {
        throw Object.assign(new Error('gh failed'), { stderr });
      },
    });
  assert.equal(io('release not found').releaseExists('x'), false);
  assert.throws(() => io('HTTP 502').releaseExists('x'), /gh failed/);
});

test('takes the notes of one version from a changelog', () => {
  const changelog = '# x\n\n## 1.1.0\n\n- new\n\n## 1.0.0\n\n- first\n';
  assert.equal(releaseNotes(changelog, '1.1.0'), '- new');
  assert.equal(releaseNotes(changelog, '1.0.0'), '- first');
  assert.equal(releaseNotes(changelog, '2.0.0'), '');
});

test('npm publish gets the staged directory, provenance and no install scripts', () => {
  const calls = [];
  const io = createIo({ env: {}, run: (file, args) => (calls.push([file, ...args]), '') });
  const write = process.stdout.write;
  process.stdout.write = () => true;
  try {
    io.publish('stage/core');
  } finally {
    process.stdout.write = write;
  }
  assert.equal(calls.length, 1);
  const [file, verb, dir, ...flags] = calls[0];
  assert.deepEqual([file, verb], ['npm', 'publish']);
  assert.ok(dir.endsWith('stage/core') && dir.startsWith('/'));
  assert.deepEqual(flags, [
    '--access',
    'public',
    '--provenance',
    '--ignore-scripts',
    '--registry',
    'https://registry.npmjs.org/',
  ]);
});

test('the GitHub release is created for the released commit with the notes on stdin', () => {
  const calls = [];
  const env = { GITHUB_REPOSITORY: 'o/r', GITHUB_SHA: 'abc123' };
  const io = createIo({ env, run: (...call) => (calls.push(call), '') });
  io.createRelease('@pqc-sdk/core@1.0.0', 'notes');
  io.releaseExists('@pqc-sdk/core@1.0.0');
  assert.deepEqual(calls[0], [
    'gh',
    [
      'release',
      'create',
      '@pqc-sdk/core@1.0.0',
      '--repo',
      'o/r',
      '--target',
      'abc123',
      '--title',
      '@pqc-sdk/core@1.0.0',
      '--notes-file',
      '-',
    ],
    'notes',
  ]);
  assert.deepEqual(calls[1].slice(0, 2), [
    'gh',
    ['release', 'view', '@pqc-sdk/core@1.0.0', '--repo', 'o/r', '--json', 'tagName'],
  ]);
});

test('lists the files npm would pack for a staged directory', () => {
  const calls = [];
  const report = JSON.stringify([{ files: [{ path: 'package.json' }, { path: 'dist/a.js' }] }]);
  const io = createIo({ env: {}, run: (file, args) => (calls.push([file, ...args]), report) });
  assert.deepEqual(io.packFiles('stage/core'), ['package.json', 'dist/a.js']);
  assert.deepEqual(calls[0].slice(0, 4), ['npm', 'pack', '--dry-run', '--json']);
});

test('a successful command passes its stderr on; a failing one keeps it on the error', () => {
  const written = [];
  const write = process.stderr.write;
  process.stderr.write = (chunk) => (written.push(String(chunk)), true);
  try {
    const out = command(process.execPath, [
      '-e',
      'console.log("out"); console.error("provenance")',
    ]);
    assert.equal(out, 'out\n');
  } finally {
    process.stderr.write = write;
  }
  assert.deepEqual(written, ['provenance\n']);
  assert.throws(
    () => command(process.execPath, ['-e', 'console.error("denied"); process.exit(3)']),
    (error) => error.status === 3 && error.stderr === 'denied\n' && /denied/.test(error.message),
  );
});

test('the script needs a directory argument', () => {
  const result = spawnSync(process.execPath, [script], { encoding: 'utf8' });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /usage: publish-release\.mjs/);
});
