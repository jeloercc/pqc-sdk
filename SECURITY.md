# Security policy

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting:

1. Go to [Security → Report a vulnerability](https://github.com/jeloercc/pqc-sdk/security/advisories/new).
2. Describe the problem: affected version, impact, and steps or a PoC to
   reproduce it.

What to expect:

- **Acknowledgment within 72 hours.**
- Assessment and a fix plan (or a justified dismissal) within 14 days.
- Coordinated disclosure: we publish the advisory and credit the reporter
  (if you want it) together with the patched version.

## Supported versions

| Version      | Support                         |
| ------------ | ------------------------------- |
| Latest `0.x` | ✅ Security fixes               |
| Older        | ❌ Update to the latest version |

While the project is on `0.x`, security fixes land only on the latest
published version of each package: `@pqc-sdk/core`, `@pqc-sdk/cli`,
`@pqc-sdk/mcp-server` and `@pqc-sdk/langchain`.

## Scope

**In scope:** the code in this repo — the `@pqc-sdk/core` API (hybrid
encryption, signatures, key serialization), the CLI, the agent packages
(`@pqc-sdk/mcp-server`, `@pqc-sdk/langchain`), and any incorrect use we make of
the primitives (nonces, derivation, handling of sensitive material).

**The ML-KEM, ML-DSA and SLH-DSA implementations are in scope.** They are copies of
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (0.7.1 for
ML-KEM and ML-DSA, 0.8.0 for SLH-DSA) vendored into `packages/core/src/vendor/` and
**modified** with documented FIPS 203/204/205 corrections (listed in each file's header
and in the `NOTICE.md` of `vendor/ml-kem/` and `vendor/slh-dsa/`); that copy — not the
npm package — is what `@pqc-sdk/core` executes. Report problems in it here, even if you
believe the defect is upstream: we check whether it lies in our modifications
and coordinate with the upstream maintainer when it does not.

**Out of scope (report upstream):** the dependencies we use unmodified —
AES-256-GCM from [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers),
X25519 and Ed25519 from `@noble/curves` and hashing from `@noble/hashes` (all used as
published). Vulnerabilities in those should be reported to their maintainers.

**SLH-DSA (FIPS 205): one parameter set, opt-in only.** SLH-DSA-SHA2-128s
(`slh-dsa-sha2-128s`) is available when a caller asks for it by name; no
default changes, and the other 11 FIPS 205 parameter sets are not
implemented. It gives signatures a hash-based alternative to ML-DSA: every
signature this SDK produced before depended on ML-DSA alone, while the
2026-12-02 ONCD/NSA/CISA joint statement calls for an expedited post-quantum
transition, the 2026-12-30 follow-up statement (ODNI, ONCD, NSA, CISA and NIST; it
does not mention SLH-DSA) strongly encourages migration to NIST's PQC standards
when securing sensitive information or systems, and public
reports describe a theoretical quantum algorithm against
structured-lattice problems (no practical effect today; not assessed in this
repository). The primitive is `slh_dsa_sha2_128s` from `@noble/post-quantum`
0.8.0, **vendored and modified** since 2026-12-20 to close FIPS 205 findings
F205-03 (zeroization) and F205-06 (floating-point arithmetic in its own code) —
so it is in scope here, together with how this SDK wraps it (key handling,
hedged `addrnd` sampling, context checks, error mapping). Costs: a 7,856-byte signature versus 3,309 bytes
for ML-DSA-65, and signing that takes seconds in pure JS; verification is in
the same order of magnitude as ML-DSA-65. It is **not** in `FIPS_ALGORITHMS`:
the rows of
[`docs/compliance/FIPS-205-MATRIX.md`](./docs/compliance/FIPS-205-MATRIX.md)
that bear on it include 1 `NONCONFORMING` finding, so no FIPS 205 conformance is claimed;
§1.3 there records the history of the scope decision.
**ML-DSA-65 remains the recommended signature algorithm**, and a consumer with
a regulatory SLH-DSA requirement likely needs a CMVP-validated module rather
than a self-assessed JS library — see the threat model below for what
"self-assessed" means in this repo.

## Threat model: known limits

So you can assess whether the SDK fits your case:

- `@noble/post-quantum` has no independent audit yet. Its most recent
  self-audit (Apr 2026) covered 0.6.1; we now pin 0.8.1, the vendored
  ML-KEM and ML-DSA copies are 0.7.1, and the vendored SLH-DSA copy is 0.8.0.
  All post-date that self-audit.
- As with any JavaScript implementation, there are no strict constant-time
  execution guarantees; local side-channel attacks are outside the threat
  model.
- **Partial memory zeroization only.** The vendored ML-KEM, ML-DSA and SLH-DSA
  code zeroizes its internal intermediates: upstream's own cleanup plus our
  corrections — both implicit-rejection candidates in ML-KEM decapsulation
  (F203-18), the ML-DSA verify path (F204-10) and the SLH-DSA PRFmsg, Hmsg and
  verify buffers (F205-03) — 59 `cleanBytes` call sites in
  `packages/core/src/vendor/` (23 in `ml-dsa.ts`, 30 in `ml-kem.ts`, 1 in
  `_crystals.ts`, 5 in `slh-dsa.ts`, which mostly wipes with `fill(0)` instead). To recount from the repository
  root (excludes the function definition and comment lines, counts every
  call even when a line has several):

  ```bash
  git grep -hE "cleanBytes\(" -- "packages/core/src/vendor/**/*.ts" ":!**/__tests__/**" \
    | grep -vE "^\s*(\*|//)|function cleanBytes\(" | grep -oE "cleanBytes\(" | wc -l
  ```

  Outside the vendored code, the SDK wipes only the per-signature randomness
  in `sign`, the seed `keys.generate` draws, its UTF-8 encoding of a string
  message in `sign` and `verify`, and the ML-DSA secret key that
  `mldsa65-ed25519` expands from its seed. The values returned to you or held by the envelope layer — the shared secret (the
  AES-256 key), decrypted plaintext, and secret-key bytes — are **not** wiped.
  JavaScript offers no reliable zeroization primitive for them — a moving
  garbage collector may relocate a `Uint8Array` and leave copies that a later
  `fill(0)` cannot reach — so this is an ecosystem limitation, not something
  the SDK can fully close.

- **X-Wing reports an RNG failure during X25519 scalar blinding with the
  wrong error.** `@noble/curves` (2.3.0 and later; we pin 2.5.2) blinds every
  X25519 base-point multiplication with 16 fresh random bytes. If the
  platform RNG fails at that draw, X-Wing `pqc.keys.generate` throws the
  host's raw error, `pqc.encrypt` / `pqc.encryptStream` report
  `INVALID_KEY`, and `pqc.decrypt` / `pqc.collectDecryptStream` report
  `DECRYPTION_FAILED` (decryption draws too: the X-Wing secret key is a seed,
  and decapsulation re-derives the X25519 public key). Every path **fails
  closed** — no key, ciphertext or plaintext is returned — but the error
  points at a bad key or a tampered ciphertext instead of the RNG, and on key
  generation it passes host error text through. ML-KEM keys are not
  affected. The failure is closed, but its cause is not consistently reported.
  **Decision:** documented here for now; the fix is to be requested upstream
  in `@noble/curves` — a way to supply `randomBytes` to x25519's base-point
  multiplication, or an identifiable RNG error — so the SDK can attribute the
  failure exactly. Re-checking the RNG inside the SDK after a failure was
  rejected: it misattributes the error whenever the RNG fails once and
  recovers before the check, which was demonstrated.
- **`mldsa65-ed25519` has the same RNG limitation.** `@noble/curves` blinds
  Ed25519 base-point multiplications too. If the platform RNG fails at that
  draw, `pqc.sign` and `pqc.keys.generate` throw the host's raw error instead of
  `RBG_FAILURE`. Nothing is returned.
- **Private-key possession is checked only on request, and only for SLH-DSA.**
  `sign` and `verify` do not verify that a secret key matches a public key or
  that its holder possesses it. For SLH-DSA, FIPS 205 §3.1 (via SP 800-89)
  asks the key owner who relies on regeneration for that assurance to
  recompute PK.root from SK.seed and PK.seed and compare it with the stored
  value. `pqc.keys.checkSecretKey(secretKey, publicKey?)` does that for
  `slh-dsa-sha2-128s`: it checks the 64-byte length, recomputes PK.root and
  compares it in constant time (and the public key, if you pass one). Call it
  yourself; nothing calls it for you. It cannot detect a change to SK.prf,
  which PK.root does not depend on. For ML-DSA, `sign` does not check the
  secret key against any public key you hold, and the SDK offers no check; the
  `mldsa65-ed25519` secret key is a seed from which both halves are derived.
  For those algorithms, if you need assurance of possession, obtain it outside
  the SDK, for example by signing a fresh challenge and verifying it against
  the public key you hold (`FIPS-205-MATRIX.md`, F205-05).
- The keys generated by `pqc init` are development keys and the CLI warns
  about it: do not use them in production.

## Randomness source

FIPS 203 §3.3 requires that the randomness consumed by ML-KEM.KeyGen and ML-KEM.Encaps
"shall be generated using an approved RBG, as prescribed in SP 800-90A, SP 800-90B, and
SP 800-90C", with a security strength of at least 192 bits for ML-KEM-768.

**That requirement lands on the deployment, not on this SDK, and we do not claim to
satisfy it.** What the SDK controls, it does: randomness is drawn fresh for every
invocation, sampled inside the module rather than accepted from callers on any production
path, and a failure of the platform generator now surfaces as a distinct `RBG_FAILURE`
error instead of being reported as an invalid key. What the SDK does not control is the
generator behind `crypto.getRandomValues`, which belongs to the host runtime:

| Runtime                          | Randomness API resolved at run time                                                |
| -------------------------------- | ---------------------------------------------------------------------------------- |
| Node 22.12+                      | `globalThis.crypto.getRandomValues` (Web Crypto, backed by OpenSSL's `RAND_bytes`) |
| Deno                             | `globalThis.crypto.getRandomValues`                                                |
| Cloudflare Workers               | `globalThis.crypto.getRandomValues` (workerd)                                      |
| Hermes standalone (example only) | **`Math.random`** — see below                                                      |

This table documents where the bytes come from. It makes **no claim about the SP 800-90
approval status of any of them**; establishing that is the responsibility of whoever
deploys the complete module, and it is exactly the delegation FIPS 203 makes on its own
cover page, point 13: "conformance to this standard does not ensure that a particular
implementation is secure… The responsible authority in each agency or department shall
ensure that an overall implementation provides an acceptable level of security."

⚠️ The `examples/hermes-standalone` shim fills bytes from `Math.random`, which is **not
cryptographically secure**. That example exists solely to validate that the Hermes engine
can execute the SDK; it is not a usable configuration.

If your deployment must demonstrate FIPS 203 §3.3 compliance, the RBG — not this
library — is what has to be validated. See `docs/compliance/FIPS-203-MATRIX.md` row
F203-12.

## Dependency policy

The cryptographic dependencies (`@noble/post-quantum`, `@noble/ciphers`) are
pinned to **exact versions** in `@pqc-sdk/core`, not caret ranges. A downstream
`npm install` therefore resolves the exact primitive build that shipped and
passed the NIST vectors; bumps are made deliberately behind the vector tests.

Dependabot (`.github/dependabot.yml`) proposes updates weekly for GitHub
Actions and for the pnpm workspace. Its pull requests are not merged as they
are: a maintainer reproduces each accepted update in their own pull request,
where CI runs again. `@noble/*` updates get a pull request of their own,
never grouped with other dependencies; CI runs the NIST vector suites on
it, and the pin changes only when a maintainer merges the update.
Dependabot security updates for `@noble/*` are not suppressed: they arrive as
separate pull requests and go through the same CI. Dependabot is told to
skip new majors of a few development tools, each of which has to be migrated
by hand:

- `vitest` and `@vitest/*`: vitest 5 is a breaking major (the packages
  require Node >= 22.12, so its Node floor is no longer the obstacle).
- `@changesets/cli` and `changesets/action`: each new major needs the other,
  so they move together with `release.yml`.
- `@babel/*`: the Hermes example's build needs every Babel package on the
  same major.

Dependabot applies `ignore` to security updates too, so a fix released only
in one of those new majors would have to be picked up by hand. None of them
is a runtime dependency of a published package.

### Release pipeline

`.github/workflows/release.yml` is split so that code installed from
dependencies never runs where an OIDC token can be requested. Two jobs have
`id-token: write`. `publish` publishes to npm with provenance; it installs
nothing and runs only checked-in Node code (`scripts/publish-release.mjs`) with
the `npm` and `gh` already on the runner. `attest-sbom` signs the SBOMs; it
runs only `gh`, `curl`, `jq` and `openssl` from the runner and
`actions/attest` (pinned by commit), and its other permissions are
`attestations: write` and read access. Jobs that install dependencies and run
their code (`version-pr`, `build`, `sbom`) cannot request an OIDC token. The
manual `attest-published-release.yml` (below) follows the same split: only its
`attest` job has `id-token: write`, and it installs nothing.

Two limits remain, and are stated here rather than assumed away:

- **Built files.** `dist/` is produced by `build`, which runs the build tools
  from the lockfile. The publisher copies those files as they are and cannot
  verify them, so provenance links a package to the workflow run that published it,
  not to a reproducible build. A compromised build tool could change what is
  shipped.
- **The version PR.** `version-pr` runs dependency code with a token that can
  push the version branch and open the PR, so a compromised dependency could
  shape that PR, for example by editing `scripts/`. GitHub does not let
  `GITHUB_TOKEN` push changes to workflow files, but other files are in reach.
  Two things stand in the way. A maintainer reviews the PR before merging it.
  And before anything is published, `publish` runs
  `scripts/check-version-commit.mjs` over every commit since the last release
  tags that changes a `version` line of a package manifest: such a commit may
  change only that one line, package changelogs and consumed changesets, and
  any other file makes the release fail. The check goes by what a commit
  changes, not by its subject or merge method, and runs the copy of itself from
  the last released commit (the copy in the tree being released only when that
  commit has none, as for the first release after it was added). It does not
  read changelog text, and it does not replace the maintainer's review.

### Verifying a release

Each npm package is published with npm provenance (SLSA v1), and `npm audit
signatures` checks it for an installed tree.

Each GitHub release also carries the package's CycloneDX SBOM
(`<package>-<version>.cdx.json`) and, from the first release after this was
added, a Sigstore bundle for it (`<package>-<version>.cdx.json.sigstore.json`).
The release job signs each SBOM with a keyless attestation from its own GitHub
OIDC identity; no long-lived key exists. The attestation's subject is the
package tarball exactly as npm serves it (checked against npm's integrity hash
before signing), and its predicate is the SBOM. To verify, for example
`@pqc-sdk/core@0.15.0`:

```bash
npm pack @pqc-sdk/core@0.15.0            # pqc-sdk-core-0.15.0.tgz, byte-identical to npm's
gh attestation verify pqc-sdk-core-0.15.0.tgz \
  --repo jeloercc/pqc-sdk \
  --signer-workflow jeloercc/pqc-sdk/.github/workflows/release.yml \
  --predicate-type https://cyclonedx.org/bom
```

`gh attestation verify` checks the Sigstore signature, that the signing
certificate was issued to `release.yml` in this repository, and that the
tarball's SHA-256 is the attested subject. To check offline, against the bundle
attached to the release instead of the GitHub attestations API, add
`--bundle pqc-sdk-core-0.15.0.cdx.json.sigstore.json`. Add `--format json` to read
the signed SBOM (`verificationResult.statement.predicate`) and compare it with
the `.cdx.json` asset.

#### Signing a release that is already published

The 0.15.0 releases (`core` and `cli` 0.15.0, `langchain` 0.6.0, `mcp-server`
0.7.0) were published without a signature. Their SBOMs had no `serialNumber`,
which `actions/attest` requires. Release SBOMs now get a deterministic one
(`scripts/sbom-serial.mjs`: a UUIDv5 of `pkg:npm/<name>@<version>`), so the
same package and version always get the same SBOM.

A maintainer can sign a release like these later with
`.github/workflows/attest-published-release.yml`. Run it from `main`, under
Actions, "Attest published release", "Run workflow". Give either `package` and
`version`, for example `@pqc-sdk/core` and `0.15.0`, or `tag`, for example
`@pqc-sdk/core@0.15.0`; one run signs one release. With the GitHub CLI:

```bash
gh workflow run attest-published-release.yml --repo jeloercc/pqc-sdk --ref main \
  -f package=@pqc-sdk/core -f version=0.15.0
```

The run never publishes to npm and never creates, moves or deletes a tag. It
runs four jobs:

1. **`resolve`** checks that the input is an `@pqc-sdk/*` tag with a semver
   version, that the GitHub release exists and is not a draft, and that npm has
   the version. If the release already has a `<package>-<version>.cdx.json`, a
   workflow must have uploaded it (`github-actions[bot]`). An SBOM uploaded by a
   person is not signed.
2. **`sbom`** downloads that SBOM and checks it against the asset's SHA-256
   digest, then adds the deterministic `serialNumber` and changes nothing else.
   If the release has no SBOM, it generates one from the release tag with that
   tag's `scripts/release-sbom.mjs`, as `release.yml` does. This is the only job
   that may install dependencies, and it is read-only.
3. **`attest`** downloads the tarball from npm, checks it against npm's
   integrity hash and signs it with `actions/attest` (pinned by commit), using
   the SBOM as the predicate. It is the only job with `id-token: write`, and it
   installs nothing.
4. **`attach`** replaces the release's `.cdx.json` with the completed SBOM and
   attaches `<package>-<version>.cdx.json.sigstore.json` next to it. It then
   checks that the uploaded assets match the files that were signed.

Verify the result as above, naming this workflow as the signer:

```bash
npm pack @pqc-sdk/core@0.15.0
gh attestation verify pqc-sdk-core-0.15.0.tgz \
  --repo jeloercc/pqc-sdk \
  --signer-workflow jeloercc/pqc-sdk/.github/workflows/attest-published-release.yml \
  --source-ref refs/heads/main \
  --predicate-type https://cyclonedx.org/bom
```

The bundle (`--bundle pqc-sdk-core-0.15.0.cdx.json.sigstore.json`) and
`--format json` work the same way. The signed SBOM must be identical to the
release's `.cdx.json` asset after the run. Apart from `serialNumber`, it must
also be identical to the asset that was attached at release time.

Published tarballs include source maps (`*.js.map` / `*.cjs.map`) — expected for
this MIT project, noted here so it is a conscious choice.

## Independent audit status

This project has not undergone an independent third-party security audit.
