#!/usr/bin/env node
/**
 * Publishes the packages under packages/ and creates a GitHub release
 * `<name>@<version>` for each one.
 *
 * It runs in the only job that can request an OIDC token, so it uses Node
 * built-ins, `npm` and `gh`, and nothing installed from the registry. The only
 * input from the build job, which did run dependency code, is each package's
 * dist/ directory: the manifest, README and LICENSE come from the checkout,
 * and only regular files are copied. The built files themselves are not, and
 * cannot be, verified here.
 *
 * Usage: node scripts/publish-release.mjs <directory with <package>/dist>
 *
 * A version already in the registry is skipped. On a re-run of the workflow
 * (GITHUB_RUN_ATTEMPT > 1) a published version with no GitHub release gets one,
 * and every current version is reported so missing SBOMs are attached. A new
 * push only warns about such a version: it would create the tag at the new
 * commit, which is not the one that was published.
 *
 * PUBLISH_DRY_RUN=1 only assembles every package and checks, with
 * `npm pack --dry-run`, the files each tarball would hold; `<directory>` can
 * then be packages/ itself. Writes `publishedPackages` (JSON array of
 * { name, version }) to GITHUB_OUTPUT.
 */

import { spawnSync } from 'node:child_process';
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const REGISTRY = 'https://registry.npmjs.org/';
// Plain releases of our own scope only: a prerelease would need a dist-tag, and
// the name and version end up in registry URLs, git tags and file names.
const PACKAGE_NAME = /^@pqc-sdk\/[a-z0-9-]+$/;
const PLAIN_VERSION = /^\d+\.\d+\.\d+$/;
const DEPENDENCY_FIELDS = [
  'dependencies',
  'devDependencies',
  'peerDependencies',
  'optionalDependencies',
];

export function readPackages(root) {
  const packages = [];
  for (const entry of readdirSync(join(root, 'packages'))) {
    const dir = join(root, 'packages', entry);
    if (!existsSync(join(dir, 'package.json'))) continue;
    const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
    if (manifest.private) continue;
    if (!PACKAGE_NAME.test(manifest.name ?? '')) {
      throw new Error(`${entry}: unsupported package name ${JSON.stringify(manifest.name)}`);
    }
    if (!PLAIN_VERSION.test(manifest.version ?? '')) {
      throw new Error(`${manifest.name}: unsupported version ${JSON.stringify(manifest.version)}`);
    }
    packages.push({ root, dir, manifest, name: manifest.name, version: manifest.version });
  }
  return sortByDependencies(packages);
}

// A package is published after the sibling packages it depends on.
export function sortByDependencies(packages) {
  const byName = new Map(packages.map((pkg) => [pkg.name, pkg]));
  const sorted = [];
  const visiting = new Set();
  const visit = (pkg) => {
    if (sorted.includes(pkg)) return;
    if (visiting.has(pkg.name)) throw new Error(`dependency cycle at ${pkg.name}`);
    visiting.add(pkg.name);
    // Development dependencies do not constrain the publish order.
    for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies']) {
      for (const name of Object.keys(pkg.manifest[field] ?? {})) {
        if (byName.has(name)) visit(byName.get(name));
      }
    }
    sorted.push(pkg);
  };
  [...packages].sort((a, b) => a.name.localeCompare(b.name)).forEach(visit);
  return sorted;
}

// The manifest as `pnpm publish` would send it: `workspace:*` becomes the
// sibling's exact version.
export function publishedManifest(pkg, packages) {
  const siblings = new Map(packages.map((other) => [other.name, other.version]));
  const manifest = structuredClone(pkg.manifest);
  for (const field of DEPENDENCY_FIELDS) {
    for (const [name, range] of Object.entries(manifest[field] ?? {})) {
      if (!range.startsWith('workspace:')) continue;
      if (range !== 'workspace:*' || !siblings.has(name)) {
        throw new Error(`${pkg.name}: unsupported range ${range} for ${name}`);
      }
      manifest[field][name] = siblings.get(name);
    }
  }
  return manifest;
}

function copyRegularFiles(from, to) {
  const stats = lstatSync(from);
  if (stats.isFile()) {
    copyFileSync(from, to);
    return 1;
  }
  if (!stats.isDirectory()) throw new Error(`not a regular file or directory: ${from}`);
  mkdirSync(to);
  return readdirSync(from).reduce(
    (count, entry) => count + copyRegularFiles(join(from, entry), join(to, entry)),
    0,
  );
}

export function stagePackage(pkg, packages, dist, stage) {
  if (!isDeepStrictEqual(pkg.manifest.files, ['dist'])) {
    throw new Error(`${pkg.name}: only "files": ["dist"] is supported`);
  }
  mkdirSync(stage);
  writeFileSync(
    join(stage, 'package.json'),
    `${JSON.stringify(publishedManifest(pkg, packages), null, 2)}\n`,
  );
  copyFileSync(join(pkg.dir, 'README.md'), join(stage, 'README.md'));
  const license = join(pkg.dir, 'LICENSE');
  copyFileSync(existsSync(license) ? license : join(pkg.root, 'LICENSE'), join(stage, 'LICENSE'));
  if (copyRegularFiles(dist, join(stage, 'dist')) === 0) {
    throw new Error(`${pkg.name}: dist is empty`);
  }
  return stage;
}

// What `npm pack` reports for a staged package must be exactly what was staged:
// the three checked-in files, the built files and the targets of `bin`.
export function assertPackedFiles(pkg, files) {
  const allowed = new Set(['package.json', 'README.md', 'LICENSE']);
  const unexpected = files.filter((file) => !allowed.has(file) && !file.startsWith('dist/'));
  if (unexpected.length > 0) {
    throw new Error(`${pkg.name}: the tarball would hold ${unexpected.join(', ')}`);
  }
  const bins = Object.values(
    typeof pkg.manifest.bin === 'string' ? { bin: pkg.manifest.bin } : (pkg.manifest.bin ?? {}),
  ).map((target) => target.replace(/^\.\//, ''));
  const missing = [...allowed, ...bins].filter((file) => !files.includes(file));
  if (missing.length > 0) {
    throw new Error(`${pkg.name}: the tarball would lack ${missing.join(', ')}`);
  }
  if (!files.some((file) => file.startsWith('dist/'))) {
    throw new Error(`${pkg.name}: the tarball would hold no built files`);
  }
}

export function releaseNotes(changelog, version) {
  const lines = changelog.split('\n');
  const start = lines.indexOf(`## ${version}`);
  if (start < 0) return '';
  const end = lines.findIndex((line, index) => index > start && line.startsWith('## '));
  return lines
    .slice(start + 1, end < 0 ? undefined : end)
    .join('\n')
    .trim();
}

export async function publishRelease({ packages, directory, staging, io, rerun, dryRun }) {
  // Assemble everything first, so a bad input stops the run before any publish.
  const plan = [];
  for (const pkg of packages) {
    const published = !dryRun && (await io.isPublished(pkg));
    const entry = basename(pkg.dir);
    const stage = published
      ? undefined
      : stagePackage(pkg, packages, join(directory, entry, 'dist'), join(staging, entry));
    // What `npm pack` would put in the tarball is checked on the real run too: the
    // built files here are the ones that ship, not the ones CI saw.
    if (stage) assertPackedFiles(pkg, io.packFiles(stage));
    plan.push({ pkg, stage, published });
  }
  if (dryRun) return [];

  const released = [];
  for (const { pkg, stage, published } of plan) {
    const tag = `${pkg.name}@${pkg.version}`;
    if (!published) {
      io.publish(stage);
    } else if (!rerun) {
      if (!io.releaseExists(tag)) {
        console.log(`::warning::${tag} is on npm but has no GitHub release; re-run the jobs`);
      }
      continue;
    }
    if (!io.releaseExists(tag)) io.createRelease(tag, io.releaseNotes(pkg));
    released.push({ name: pkg.name, version: pkg.version });
  }
  return released;
}

// Returns stdout. What the command wrote to stderr is passed on when it succeeds
// (npm reports the provenance statement there) and kept on the error when it fails.
export function command(file, args, input) {
  const result = spawnSync(file, args, {
    input,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const error = new Error(`${file} ${args[0]} exited with ${result.status}: ${result.stderr}`);
    error.status = result.status;
    error.stderr = result.stderr;
    throw error;
  }
  if (result.stderr) process.stderr.write(result.stderr);
  return result.stdout;
}

export function createIo({ env = process.env, run = command, fetchImpl = globalThis.fetch } = {}) {
  return {
    async isPublished({ name, version }) {
      const url = `${REGISTRY}${name.replaceAll('/', '%2F')}/${version}`;
      const response = await fetchImpl(url, { signal: AbortSignal.timeout(30_000) });
      if (response.status === 200) return true;
      if (response.status === 404) return false;
      throw new Error(`registry answered ${response.status} for ${name}@${version}`);
    },
    publish(stage) {
      process.stdout.write(
        run('npm', [
          'publish',
          resolve(stage),
          '--access',
          'public',
          '--provenance',
          '--ignore-scripts',
          '--registry',
          REGISTRY,
        ]),
      );
    },
    packFiles(stage) {
      const [report] = JSON.parse(
        run('npm', ['pack', '--dry-run', '--json', '--ignore-scripts', resolve(stage)]),
      );
      return report.files.map((file) => file.path);
    },
    releaseExists(tag) {
      try {
        run('gh', ['release', 'view', tag, '--repo', env.GITHUB_REPOSITORY, '--json', 'tagName']);
        return true;
      } catch (error) {
        if (String(error.stderr).includes('release not found')) return false;
        throw error;
      }
    },
    createRelease(tag, notes) {
      run(
        'gh',
        [
          'release',
          'create',
          tag,
          '--repo',
          env.GITHUB_REPOSITORY,
          '--target',
          env.GITHUB_SHA,
          '--title',
          tag,
          '--notes-file',
          '-',
        ],
        notes,
      );
    },
    releaseNotes({ dir, version }) {
      const file = join(dir, 'CHANGELOG.md');
      return existsSync(file) ? releaseNotes(readFileSync(file, 'utf8'), version) : '';
    },
  };
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const directory = process.argv[2];
  if (!directory) throw new Error('usage: publish-release.mjs <directory>');
  const dryRun = process.env.PUBLISH_DRY_RUN === '1';
  const released = await publishRelease({
    packages: readPackages(fileURLToPath(new URL('..', import.meta.url))),
    directory: resolve(directory),
    staging: mkdtempSync(join(tmpdir(), 'pqc-publish-')),
    io: createIo(),
    rerun: Number(process.env.GITHUB_RUN_ATTEMPT) > 1,
    dryRun,
  });
  const output = `publishedPackages=${JSON.stringify(released)}`;
  console.log(dryRun ? 'dry run: every package can be assembled' : output);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${output}\n`);
}
