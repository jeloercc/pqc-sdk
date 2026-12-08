import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { test } from 'node:test';
import {
  createIo,
  publishRelease,
  publishedManifest,
  readPackages,
  releaseNotes,
  stagePackage,
} from '../publish-release.mjs';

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

function fakeIo({ published = [], releases = [] } = {}) {
  const calls = [];
  return {
    calls,
    isPublished: async ({ name }) => published.includes(name),
    publish: (stage) => calls.push(`publish ${basename(stage)}`),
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

test('skips published versions; a re-run restores a missing release', async () => {
  const published = ['@pqc-sdk/core', '@pqc-sdk/cli'];
  const releases = ['@pqc-sdk/cli@1.0.0'];
  const first = fakeIo({ published, releases });
  assert.deepEqual(await publishRelease({ ...workspace(), io: first }), []);
  assert.deepEqual(first.calls, []);

  const again = fakeIo({ published, releases });
  const released = await publishRelease({ ...workspace(), io: again, rerun: true });
  assert.equal(released.length, 2);
  assert.deepEqual(again.calls, ['release @pqc-sdk/core@1.0.0']);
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
