#!/usr/bin/env node
/**
 * Fails when a commit that bumps a package version changes anything a
 * Changesets version bump does not: the single `version` line of a package
 * manifest, a package CHANGELOG.md, and consumed .changeset/*.md files.
 *
 * The job that opens the version PR runs dependency code with a token that can
 * push the version branch, so a compromised dependency could shape that PR (for
 * example edit the publish script). A maintainer reviews the PR; this is a
 * second, mechanical look that runs before anything is published.
 *
 * A bumping commit is recognised by what it changes, not by its subject, and
 * every such commit since the last release tags is checked, so it makes no
 * difference how the PR was merged or whether a later push got there first.
 *
 * The release workflow runs this file as it was at the last released commit
 * (the copy in the tree being released is used only when that commit has none),
 * so a version PR cannot weaken the check that looks at it.
 *
 * Usage: node check-version-commit.mjs   (run from the repository root)
 */
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const TAG_PATTERN = '@pqc-sdk/*';
const MANIFEST = /^packages\/[^/]+\/package\.json$/;
const VERSION_LINE = /^[+-]\s*"version":\s*"\d+\.\d+\.\d+",?$/;

// The changed lines of a patch: everything after the first hunk header, minus
// the markers of a hunk that is only context.
function changedLines(patch) {
  const lines = patch.replaceAll('\r', '').split('\n');
  const start = lines.findIndex((line) => line.startsWith('@@'));
  return start < 0 ? [] : lines.slice(start).filter((line) => /^[+-]/.test(line));
}

/**
 * @param {{ status: string, path: string, patch?: string }[]} changes
 * @returns {string[]} one message per change that a version bump does not make
 */
export function versionCommitProblems(changes) {
  const problems = [];
  for (const { status, path, patch = '' } of changes) {
    if (/^\.changeset\/(?!README\.md$)[^/]+\.md$/.test(path)) {
      if (status !== 'D') problems.push(`${path}: a version commit may only delete changesets`);
    } else if (/^packages\/[^/]+\/CHANGELOG\.md$/.test(path)) {
      if (status !== 'M' && status !== 'A') problems.push(`${path}: unexpected status ${status}`);
    } else if (MANIFEST.test(path)) {
      const edited = changedLines(patch);
      const hunks = patch.split('\n').filter((line) => line.startsWith('@@')).length;
      const onlyVersion =
        status === 'M' &&
        hunks === 1 &&
        edited.length === 2 &&
        edited[0].startsWith('-') &&
        edited[1].startsWith('+') &&
        edited.every((line) => VERSION_LINE.test(line));
      if (!onlyVersion) problems.push(`${path}: exactly the "version" line may change`);
    } else {
      problems.push(`${path}: not a file a version bump changes`);
    }
  }
  return problems;
}

function git(args) {
  return execFileSync('git', args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
}

// Commits reachable from HEAD but from no release tag, that change a `version`
// line of a package manifest.
export function bumpingCommits(run = git) {
  const tags = run(['tag', '--list', TAG_PATTERN, '--merged', 'HEAD']).split('\n').filter(Boolean);
  const exclude = tags.map((tag) => `^refs/tags/${tag}`);
  return run([
    'log',
    '--format=%H',
    '-G^[[:space:]]*"version"[[:space:]]*:',
    'HEAD',
    ...exclude,
    '--',
    'packages/*/package.json',
  ])
    .split('\n')
    .filter(Boolean);
}

export function readChanges(commit, run = git) {
  const changes = run(['diff', '--name-status', '--no-renames', '-z', `${commit}^`, commit])
    .split('\0')
    .filter(Boolean)
    .reduce((pairs, token, index, tokens) => {
      if (index % 2 === 0) pairs.push({ status: token, path: tokens[index + 1] });
      return pairs;
    }, []);
  for (const change of changes) {
    if (MANIFEST.test(change.path)) {
      change.patch = run(['diff', '-U0', `${commit}^`, commit, '--', change.path]);
    }
  }
  return changes;
}

export function checkReleaseRange(run = git) {
  const problems = [];
  const commits = bumpingCommits(run);
  for (const commit of commits) {
    for (const problem of versionCommitProblems(readChanges(commit, run))) {
      problems.push(`${commit.slice(0, 12)}: ${problem}`);
    }
  }
  return { commits, problems };
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const { commits, problems } = checkReleaseRange();
  if (problems.length > 0) {
    for (const problem of problems) console.error(`::error::${problem}`);
    process.exit(1);
  }
  console.log(
    commits.length === 0
      ? 'no version bump since the last release; nothing to check'
      : `${commits.length} version commit(s) change only versions, changelogs and changesets`,
  );
}
