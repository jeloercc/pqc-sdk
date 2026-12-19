import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  bumpingCommits,
  checkReleaseRange,
  versionCommitProblems,
} from '../check-version-commit.mjs';

const script = fileURLToPath(new URL('../check-version-commit.mjs', import.meta.url));
const bump = '@@ -3 +3 @@\n-  "version": "0.12.2",\n+  "version": "0.13.0",\n';
const ok = [
  { status: 'D', path: '.changeset/some-change.md' },
  { status: 'M', path: 'packages/core/CHANGELOG.md' },
  { status: 'M', path: 'packages/core/package.json', patch: bump },
];

test('accepts what a version bump changes', () => {
  assert.deepEqual(versionCommitProblems(ok), []);
});

test('rejects workflow, script, lockfile and root manifest changes', () => {
  for (const path of [
    '.github/workflows/release.yml',
    'scripts/publish-release.mjs',
    'scripts/check-version-commit.mjs',
    'pnpm-lock.yaml',
    'package.json',
    '.changeset/config.json',
    'packages/core/src/index.ts',
    'packages/core/nested/package.json',
  ]) {
    assert.equal(versionCommitProblems([{ status: 'M', path }]).length, 1, path);
  }
});

test('a manifest may change exactly its version line', () => {
  const manifest = (patch, status = 'M') => [{ status, path: 'packages/core/package.json', patch }];
  const bad = {
    'another line': `${bump}-  "scripts": {},\n+  "scripts": { "prepack": "x" },\n`,
    'two version lines added':
      '@@ -3 +3,2 @@\n-  "version": "0.12.2",\n+  "version": "0.13.0",\n+  "version": "9.9.9",\n',
    'two hunks': `${bump}@@ -9 +9 @@\n-  "version": "1",\n+  "version": "2",\n`,
    'a prerelease': bump.replace('0.13.0', '0.13.0-beta.1'),
    'an addition only': '@@ -3,0 +4 @@\n+  "version": "0.13.0",\n',
    'no patch': '',
    'a deleted manifest': bump,
  };
  for (const [label, patch] of Object.entries(bad)) {
    const status = label === 'a deleted manifest' ? 'D' : 'M';
    assert.equal(versionCommitProblems(manifest(patch, status)).length, 1, label);
  }
  assert.deepEqual(versionCommitProblems(manifest(bump.replaceAll('\n', '\r\n'))), []);
});

test('a version commit only deletes changesets and does not add or edit them', () => {
  for (const status of ['A', 'M']) {
    assert.equal(versionCommitProblems([{ status, path: '.changeset/new.md' }]).length, 1, status);
  }
  assert.equal(versionCommitProblems([{ status: 'M', path: '.changeset/README.md' }]).length, 1);
});

// --- against a real repository ---------------------------------------------

function repo() {
  const dir = mkdtempSync(join(tmpdir(), 'pqc-version-check-'));
  const run = (...args) =>
    execFileSync(
      'git',
      [
        '-c',
        'user.name=t',
        '-c',
        'user.email=t@example.com',
        '-c',
        'commit.gpgsign=false',
        ...args,
      ],
      { cwd: dir, encoding: 'utf8' },
    );
  const write = (path, text) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  };
  const manifest = (version) =>
    `{\n  "name": "@pqc-sdk/core",\n  "version": "${version}",\n  "x": 1\n}\n`;
  run('init', '-q', '-b', 'main');
  write('packages/core/package.json', manifest('0.1.0'));
  write('scripts/publish-release.mjs', 'v1');
  write('.changeset/a.md', 'a');
  run('add', '.');
  run('commit', '-q', '-m', 'initial');
  run('tag', '@pqc-sdk/core@0.1.0');
  return {
    dir,
    run,
    write,
    manifest,
    commit: (message) => (
      run('add', '.'),
      run('commit', '-q', '-m', message),
      run('rev-parse', 'HEAD').trim()
    ),
  };
}

test('finds bumping commits since the last release tag and ignores other commits', () => {
  const r = repo();
  try {
    r.write('scripts/publish-release.mjs', 'v2');
    r.commit('feat: unrelated');
    assert.deepEqual(
      execFileSync('git', ['log', '-1', '--format=%s'], { cwd: r.dir, encoding: 'utf8' }).trim(),
      'feat: unrelated',
    );
    const run = (args) => execFileSync('git', args, { cwd: r.dir, encoding: 'utf8' });
    assert.deepEqual(bumpingCommits(run), []);
    r.write('packages/core/package.json', r.manifest('0.2.0'));
    r.run('rm', '-q', '.changeset/a.md');
    const bumped = r.commit('chore: version packages');
    assert.deepEqual(bumpingCommits(run), [bumped]);
    assert.deepEqual(checkReleaseRange(run).problems, []);
  } finally {
    rmSync(r.dir, { recursive: true, force: true });
  }
});

test('catches a bump that also edits the publisher, whatever its subject, and a later push does not hide it', () => {
  const r = repo();
  try {
    r.write('packages/core/package.json', r.manifest('0.2.0'));
    r.write('scripts/publish-release.mjs', 'weakened');
    r.commit('Merge pull request #9 from owner/changeset-release/main');
    r.write('docs/x.md', 'later push');
    r.commit('docs: later');
    const run = (args) => execFileSync('git', args, { cwd: r.dir, encoding: 'utf8' });
    const { commits, problems } = checkReleaseRange(run);
    assert.equal(commits.length, 1);
    assert.match(
      problems.join('\n'),
      /scripts\/publish-release\.mjs: not a file a version bump changes/,
    );
  } finally {
    rmSync(r.dir, { recursive: true, force: true });
  }
});

test('a bump that is already released is not checked again', () => {
  const r = repo();
  try {
    r.write('packages/core/package.json', r.manifest('0.2.0'));
    r.write('scripts/publish-release.mjs', 'weakened');
    r.commit('chore: old bump');
    r.run('tag', '@pqc-sdk/core@0.2.0');
    const run = (args) => execFileSync('git', args, { cwd: r.dir, encoding: 'utf8' });
    assert.deepEqual(checkReleaseRange(run), { commits: [], problems: [] });
  } finally {
    rmSync(r.dir, { recursive: true, force: true });
  }
});

test('the command exits 1 with an annotation when a bump changes something else', () => {
  const r = repo();
  try {
    r.write('packages/core/package.json', r.manifest('0.2.0'));
    r.write('.github/workflows/release.yml', 'x');
    r.commit('chore: version packages');
    const result = spawnSync(process.execPath, [script], { cwd: r.dir, encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /::error::[0-9a-f]{12}: \.github\/workflows\/release\.yml/);
    const clean = repo();
    try {
      const fine = spawnSync(process.execPath, [script], { cwd: clean.dir, encoding: 'utf8' });
      assert.equal(fine.status, 0);
      assert.match(fine.stdout, /nothing to check/);
    } finally {
      rmSync(clean.dir, { recursive: true, force: true });
    }
  } finally {
    rmSync(r.dir, { recursive: true, force: true });
  }
});
