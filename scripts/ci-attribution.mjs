import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  createGitHubClient,
  inspectPullRequest,
  PolicyError,
  reportAttribution,
  requirePolicy,
  validatePolicy,
} from './check-contributor-policy.mjs';

const verifierPath = '.github/workflows/ci-attribution.yml';
const ciPath = '.github/workflows/ci.yml';
const sha = /^[0-9a-f]{40}$/;
const validId = (value) => Number.isSafeInteger(value) && value > 0;
export const trialContext = (policy) => policy.context + '-trial';

async function bindCiRun(api, policy, { id, attempt, repositoryId, base }) {
  requirePolicy(
    validId(id) && validId(attempt) && validId(repositoryId) && sha.test(base),
    'INVALID_CI_RUN',
  );
  const prefix = `repos/${policy.repository}/actions`;
  const workflow = await api(prefix + '/workflows/ci.yml');
  // The latest run must still be the completed attempt that triggered this verifier.
  const run = await api(`${prefix}/runs/${id}`);
  requirePolicy(
    run.id === id &&
      run.run_attempt === attempt &&
      run.status === 'completed' &&
      run.event === 'pull_request' &&
      run.path === ciPath &&
      workflow.path === ciPath &&
      validId(workflow.id) &&
      run.workflow_id === workflow.id &&
      [run.repository, run.head_repository].every(
        (repo) => repo?.id === repositoryId && repo.full_name === policy.repository,
      ),
    'INVALID_CI_RUN',
  );
  requirePolicy(Array.isArray(run.pull_requests) && run.pull_requests.length === 1, 'AMBIGUOUS_PR');
  const [pr] = run.pull_requests;
  requirePolicy(
    validId(pr?.number) &&
      pr.base?.repo?.id === repositoryId &&
      pr.head?.repo?.id === repositoryId &&
      pr.base.ref === policy.baseBranch &&
      pr.base.sha === base &&
      sha.test(run.head_sha) &&
      pr.head.sha === run.head_sha &&
      typeof run.head_branch === 'string' &&
      run.head_branch.length > 0 &&
      pr.head.ref === run.head_branch,
    'CI_PR_MISMATCH',
  );
  return { number: pr.number, head: pr.head.sha, base, branch: pr.head.ref };
}

// A commit status is shared by all PRs at that SHA, including PRs from other branches.
async function requireUniqueHead(api, policy, expected) {
  let found = false;
  for (let page = 1; page <= 10; page++) {
    const prs = await api(`repos/${policy.repository}/pulls?state=open&per_page=100&page=${page}`);
    requirePolicy(Array.isArray(prs) && prs.length <= 100, 'INCOMPLETE_PR_LIST');
    for (const pr of prs) {
      requirePolicy(validId(pr?.number) && sha.test(pr.head?.sha), 'INCOMPLETE_PR_LIST');
      if (pr.head.sha === expected.head) {
        requirePolicy(!found && pr.number === expected.number, 'AMBIGUOUS_PR');
        requirePolicy(
          pr.base?.sha === expected.base && pr.base.ref === policy.baseBranch,
          'BASE_CHANGED',
        );
        requirePolicy(pr.state === 'open' && pr.draft === false, 'PR_NOT_READY');
        found = true;
      }
    }
    if (prs.length < 100) {
      requirePolicy(found, 'AMBIGUOUS_PR');
      return;
    }
  }
  throw new PolicyError('INCOMPLETE_PR_LIST');
}

async function inspectCiAttribution(api, policy, ci, expected) {
  const snapshot = await inspectPullRequest(api, policy, expected);
  const current = await bindCiRun(api, policy, ci);
  requirePolicy(
    current.number === expected.number &&
      current.head === expected.head &&
      current.branch === snapshot.pr.head.ref,
    'CI_PR_MISMATCH',
  );
  await requireUniqueHead(api, policy, expected);
  requirePolicy(
    (await api(`repos/${policy.repository}/git/ref/heads/${policy.baseBranch}`)).object?.sha ===
      expected.base,
    'BASE_CHANGED',
  );
  return snapshot;
}

export async function reportCiTrial(api, policy, event, env) {
  validatePolicy(policy);
  const ref = `refs/heads/${policy.baseBranch}`;
  requirePolicy(
    env.GITHUB_EVENT_NAME === 'workflow_run' &&
      env.GITHUB_REF === ref &&
      env.GITHUB_REPOSITORY === policy.repository &&
      env.GITHUB_WORKFLOW_REF === `${policy.repository}/${verifierPath}@${ref}` &&
      env.GITHUB_WORKFLOW_SHA === env.GITHUB_SHA &&
      /^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID) &&
      /^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT) &&
      event?.action === 'completed' &&
      event.repository?.full_name === policy.repository &&
      String(event.repository.id) === env.GITHUB_REPOSITORY_ID,
    'UNTRUSTED_CONTEXT',
  );
  const run = event.workflow_run;
  const ci = {
    id: run?.id,
    attempt: run?.run_attempt,
    repositoryId: event.repository.id,
    base: env.GITHUB_SHA,
  };
  const expected = await bindCiRun(api, policy, ci);
  requirePolicy(expected.head === run.head_sha, 'CI_PR_MISMATCH');
  return reportAttribution(api, policy, {
    head: expected.head,
    context: trialContext(policy),
    target: `https://github.com/${policy.repository}/actions/runs/${env.GITHUB_RUN_ID}/attempts/${env.GITHUB_RUN_ATTEMPT}`,
    inspect: () => inspectCiAttribution(api, policy, ci, expected),
  });
}

export async function inspectTrialIssuer(api, policy, target, expected) {
  const prefix = `https://github.com/${policy.repository}/actions/runs/`;
  const address =
    typeof target === 'string' &&
    target.startsWith(prefix) &&
    /^([1-9][0-9]*)\/attempts\/([1-9][0-9]*)$/.exec(target.slice(prefix.length));
  requirePolicy(address, 'UNTRUSTED_POLICY_STATUS');
  const actions = `repos/${policy.repository}/actions`;
  const verifier = await api(`${actions}/runs/${address[1]}`);
  const workflow = await api(actions + '/workflows/ci-attribution.yml');
  requirePolicy(
    String(verifier.id) === address[1] &&
      String(verifier.run_attempt) === address[2] &&
      verifier.path === verifierPath &&
      workflow.path === verifierPath &&
      validId(workflow.id) &&
      verifier.workflow_id === workflow.id &&
      verifier.event === 'workflow_run' &&
      verifier.status === 'completed' &&
      verifier.conclusion === 'success' &&
      verifier.repository?.full_name === policy.repository &&
      verifier.head_repository?.id === verifier.repository.id &&
      verifier.head_branch === policy.baseBranch &&
      verifier.head_sha === expected.base,
    'UNTRUSTED_POLICY_STATUS',
  );
  const upstream = /^Owner attribution from CI ([1-9][0-9]*) attempt ([1-9][0-9]*)$/.exec(
    verifier.display_title,
  );
  requirePolicy(upstream, 'UNTRUSTED_POLICY_STATUS');
  return inspectCiAttribution(
    api,
    policy,
    {
      id: Number(upstream[1]),
      attempt: Number(upstream[2]),
      repositoryId: verifier.repository.id,
      base: expected.base,
    },
    expected,
  );
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    const policy = JSON.parse(
      readFileSync(new URL('./contributor-policy.json', import.meta.url), 'utf8'),
    );
    const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
    const api = createGitHubClient({ token: process.env.GITHUB_TOKEN });
    console.log(JSON.stringify(await reportCiTrial(api, policy, event, process.env)));
  } catch (error) {
    console.error(
      JSON.stringify({
        state: 'failure',
        code: error instanceof PolicyError ? error.code : 'POLICY_ERROR',
      }),
    );
    process.exitCode = 1;
  }
}
