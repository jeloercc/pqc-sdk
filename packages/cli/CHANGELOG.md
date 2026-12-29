# @pqc-sdk/cli

## 0.15.0

### Minor Changes

- 029659c: Require Node.js 22.12 or later (`engines.node` is now `>=22.12.0`). Node 20 reached end of life and is no longer tested.

### Patch Changes

- Updated dependencies [5ca95c9]
- Updated dependencies [029659c]
  - @pqc-sdk/core@0.15.0

## 0.14.2

### Patch Changes

- Updated dependencies [85cde1b]
  - @pqc-sdk/core@0.14.2

## 0.14.1

### Patch Changes

- Updated dependencies [bb841c5]
  - @pqc-sdk/core@0.14.1

## 0.14.0

### Patch Changes

- Updated dependencies [dd408aa]
- Updated dependencies [2842701]
- Updated dependencies [7a746cc]
  - @pqc-sdk/core@0.14.0

## 0.13.0

### Minor Changes

- c09fc59: Add an opt-in `cnsa2` profile that allows only ML-KEM-1024 and ML-DSA-87 and
  refuses every other algorithm with `PROFILE_VIOLATION`.

  - core: `pqc.profile('cnsa2')`, plus `CNSA2_ALGORITHMS`, `assertProfile` and
    `requireProfileAlgorithm`; new error codes `PROFILE_VIOLATION` and
    `UNSUPPORTED_PROFILE`.
  - cli: `--profile cnsa2` on `keygen`, `encrypt` and `decrypt`.
  - mcp-server: `PQC_PROFILE=cnsa2`.
  - langchain: `createPqcTools({ profile: 'cnsa2' })`.

  Defaults, formats and existing vectors are unchanged, and the profile adds no
  format byte. It restricts algorithm choice; it is not a certification or a CMVP
  validation. See `docs/compliance/CNSA-2.0-MATRIX.md`.

- f7830f7: Add SLH-DSA-SHA2-128s (FIPS 205) as an opt-in signature algorithm, `slh-dsa-sha2-128s`. It is a hash-based signature whose security rests on SHA-256 rather than on lattice assumptions, for callers who want a signature that does not depend on ML-DSA. Nothing changes by default: `pqc.keys.generate()` still returns an X-Wing pair, and `ml-dsa-65` remains the recommended signature algorithm. The cost is a 7856-byte signature and signing on the order of seconds in JavaScript; verification stays in milliseconds. Keys use the existing `pqcv1` token format (32-byte public key, 64-byte secret key), and signing stays hedged, drawing a fresh 16-byte `addrnd` per signature and reporting `RBG_FAILURE` if the platform RBG fails. Known-answer tests come from pinned NIST ACVP public samples. The algorithm is not listed in `FIPS_ALGORITHMS` and carries no conformance claim: `docs/compliance/FIPS-205-MATRIX.md` marks the 18 rows that bear on it as `NOT EVALUATED` (the 3 HashSLH-DSA rows stay `NOT APPLICABLE`, as only the pure variant is exposed). README, `SECURITY.md` and the documentation site now describe SLH-DSA-SHA2-128s as an opt-in instead of an unimplemented algorithm.

### Patch Changes

- aef3aed: Add the `mldsa65-ed25519` hybrid signature algorithm (RFC 10073, `id-MLDSA65-Ed25519-SHA512`):
  ML-DSA-65 and Ed25519 sign the same message and verification requires both. Opt-in;
  `ml-dsa-65` stays the recommended default.
- 98e73d7: Declare the Node versions that already work: `^20.19.0 || >=22.12.0` instead of
  `>=20`. The `@noble/*` dependencies require Node 20.19 or later and are ESM-only,
  so the CommonJS build needs `require()` of ES modules without a flag.
- Updated dependencies [c09fc59]
- Updated dependencies [aef3aed]
- Updated dependencies [5673aab]
- Updated dependencies [7a9b549]
- Updated dependencies [71cea0a]
- Updated dependencies [98e73d7]
- Updated dependencies [f7830f7]
- Updated dependencies [71432c1]
- Updated dependencies [44e4bec]
  - @pqc-sdk/core@0.13.0

## 0.12.2

### Patch Changes

- d9b0fd5: Update development tooling used to build and verify the packages. Runtime dependencies and public APIs are unchanged.
- Updated dependencies [d9b0fd5]
  - @pqc-sdk/core@0.12.2

## 0.12.1

### Patch Changes

- Updated dependencies [f4e1b91]
  - @pqc-sdk/core@0.12.1

## 0.12.0

### Minor Changes

- 4f3bd09: Write output through the initially opened temporary file and reject overwriting existing key files, including with `keygen --force`.
  On POSIX, refuse private output if the filesystem does not apply mode 0600.

### Patch Changes

- 4f3bd09: Dispatch CLI decryption using both envelope header bytes so one-shot and streaming ML-KEM-512/1024 ciphertexts reach the correct parser without changing their serialized format.
- Updated dependencies [4f3bd09]
  - @pqc-sdk/core@0.12.0

## 0.11.4

### Patch Changes

- Updated dependencies [6e94dbd]
- Updated dependencies [6e94dbd]
  - @pqc-sdk/core@0.11.4

## 0.11.3

### Patch Changes

- Updated dependencies [f3f1d28]
  - @pqc-sdk/core@0.11.3

## 0.11.2

### Patch Changes

- 1f8b98a: Document the release supply chain in the README: packages are published only from the `release.yml` GitHub Actions workflow, through npm trusted publishing (OIDC) from this version on, and every version carries an npm provenance attestation that `npm audit signatures` verifies.
- Updated dependencies [1f8b98a]
  - @pqc-sdk/core@0.11.2

## 0.11.1

### Patch Changes

- Updated dependencies [5e4707a]
  - @pqc-sdk/core@0.11.1

## 0.11.0

### Patch Changes

- Updated dependencies [976651a]
  - @pqc-sdk/core@0.11.0

## 0.10.0

### Patch Changes

- Updated dependencies [a5d00d9]
  - @pqc-sdk/core@0.10.0

## 0.9.2

### Patch Changes

- Updated dependencies [273ae36]
- Updated dependencies [ff9d895]
- Updated dependencies [2a355a8]
  - @pqc-sdk/core@0.9.2

## 0.9.1

### Patch Changes

- Updated dependencies [c582138]
- Updated dependencies [b3359ba]
  - @pqc-sdk/core@0.9.1

## 0.9.0

### Patch Changes

- Updated dependencies [cefdd68]
- Updated dependencies [f8b4a23]
- Updated dependencies [f8b4a23]
- Updated dependencies [f8b4a23]
- Updated dependencies [f8b4a23]
- Updated dependencies [f8b4a23]
- Updated dependencies [f8b4a23]
  - @pqc-sdk/core@0.9.0

## 0.8.4

[This release was published to npm on 2026-09-04 (tags `@pqc-sdk/core@0.8.4` /
`@pqc-sdk/cli@0.8.4`, commit `0aa0e69`), but its version commit was lost when
`main` was force-pushed on 2026-09-06. Entries below are restored verbatim
from the tagged commit.]

### Patch Changes

- Updated dependencies [b2d0498]
  - @pqc-sdk/core@0.8.4

## 0.8.3

### Patch Changes

- Updated dependencies [eb02367]
  - @pqc-sdk/core@0.8.3

## 0.8.2

### Patch Changes

- Updated dependencies [ce038b6]
  - @pqc-sdk/core@0.8.2

## 0.8.1

### Patch Changes

- a318274: Accuracy pass over the project's public claims, plus better placement for the evidence behind them.

  **Corrected overclaims.** `Bun` and `Browsers` were marked ✅ in the core README's compatibility table with no roundtrip ever executed on either — the same class of inaccuracy as audit finding M2. Both are now ⏳ with the reason stated. The Cloudflare Workers bundle figure said 78 KiB / 20 KiB gzip, measured in July before X-Wing and streaming landed; re-measured with `wrangler deploy --dry-run` it is 161 KiB / 43 KiB gzip, and the docs now say so, note what changed, and tell size-sensitive readers to measure rather than quote. The React Native row now states that streaming needs a `Symbol.asyncIterator` alias and that the Web Streams adapters do not work on Hermes. The npm package descriptions omitted X-Wing, which has been the default KEM since 0.8.0.

  **Evidence moved up front.** The README's "How this is verified" section now precedes the quickstart and opens with the strongest signals: NIST ACVP vectors running in CI, five runtimes validated by actual execution (including a physical Android device), parser fuzzing, property tests, golden wire-format vectors and the streaming mutation matrix.

  No code or behaviour changes.

- Updated dependencies [a318274]
  - @pqc-sdk/core@0.8.1

## 0.8.0

### Minor Changes

- 0242754: **BREAKING: `pqc.keys.generate()` with no arguments now returns an X-Wing hybrid pair (X25519 + ML-KEM-768), not pure ML-KEM-768.** The TypeScript overload changed from `Promise<KeyPair<'ml-kem-768'>>` to `Promise<KeyPair<'x-wing'>>`. **JavaScript consumers get no compile-time signal at all** — code calling `generate()` silently starts producing X-Wing keys, with different key sizes and a `pqcenc.v2` envelope. Anyone persisting keys from `generate()` must now decide deliberately. To keep the previous behaviour: `pqc.keys.generate({ algorithm: 'ml-kem-768' })`. Read [docs/MIGRATION-0.8.md](https://github.com/jeloercc/pqc-sdk/blob/main/docs/MIGRATION-0.8.md) before upgrading.

  The CLI moves with it: `pqc keygen` with no `--algorithm` and `pqc init` development keys are now `x-wing`, so default key files are named `x-wing.public.pqc` / `x-wing.secret.pqc` rather than `ml-kem-768.*`. An SDK defaulting to hybrid while the CLI defaulted to pure would be worse than either consistent posture.

  Why: a hybrid KEM survives the failure of either half, and ML-KEM-768 is young enough that a cryptanalytic result would leave a pure-PQ ciphertext with nothing to fall back on. This is the current consensus for new protocols — TLS 1.3's `X25519MLKEM768`, Signal's PQXDH, Apple's PQ3, and BSI and ANSSI recommendations. The flip was previously announced for v1.0; at 0.x the break is cheap and expected, and shipping the weaker default for longer was the worse trade.

  **Pure ML-KEM-768 remains a first-class choice, not a legacy mode**, and is the right call in two cases: FIPS certification scope (X-Wing is a CFRG draft, not covered by FIPS 203, so a compliance regime requiring a certified KEM needs the pure one), and size or speed (32 bytes less per envelope; keygen 0.65 ms vs 1.56 ms, encrypt 1 KiB 0.80 ms vs 3.31 ms, decrypt 1 KiB 1.04 ms vs 3.38 ms on this repo's CI runner).

  No serialized layout changed. `pqcenc.v1` and `pqcenc.v2` have coexisted since 0.5.0, `decrypt` dispatches on the version byte, and the golden vectors are untouched — every artifact produced by 0.7.x stays valid and decryptable. Mixed fleets: a peer on ≤0.4.x cannot read a `pqcenc.v2` envelope, so upgrade readers before writers, or pin writers to `ml-kem-768` until you can.

### Patch Changes

- fab1693: `pqc audit` now states its limits wherever it speaks. The help text, the runtime banner, and both READMEs describe it as a heuristic, non-exhaustive regex scan — a starting point for a migration review, not a substitute for one. A clean run says so explicitly ("not a clean bill of health: it means the patterns above did not match, not that none exists") rather than leaving "No pre-quantum crypto detected" to be read as a guarantee, and findings are framed as candidates to confirm rather than a finished migration list. The scan itself is unchanged; only its framing is.

  Documentation: a new **How this is verified** section in the root README maps the SDK's envelope format, key serialization, nonce derivation and fail-closed parsing to their tests and specifications. It also discloses the lack of an independent third-party audit and the absence of memory zeroization.

- Updated dependencies [fab1693]
- Updated dependencies [0242754]
  - @pqc-sdk/core@0.8.0

## 0.7.1

### Patch Changes

- Updated dependencies [a337529]
  - @pqc-sdk/core@0.7.1

## 0.7.0

### Minor Changes

- 170db4e: `pqc encrypt`/`pqc decrypt` accept `--max-size` to raise or lower the 1 TiB operational size guard (a byte count or a binary-unit size such as `2TiB`, `500GiB`, `64MiB`). The default is unchanged at 1 TiB.

  That guard is a sanity check against accidental inputs — pointing the CLI at a mounted block device, say — and never a cryptographic limit: the streaming envelope has no practical size bound of its own (`docs/serialization-format.md` §9.5). The help text and the refusal message both say so, and the refusal now names the flag that lifts it.

  Bypassing the guard is explicit and loud: when `--max-size` admits a file the 1 TiB default would have refused, the CLI prints a warning naming the file size, the default, and the raised ceiling, rather than proceeding silently. Passing `--max-size` without actually crossing the default stays quiet.

  Closes the deviation tracked in #54: the streaming CLI size ceiling is now overridable as documented in the CLI help.

## 0.6.0

### Minor Changes

- 944a70c: `pqc encrypt`/`pqc decrypt` now stream automatically for large files instead of refusing them: the old hard 1 GiB in-memory cap is gone, replaced by an 8 MiB cutover (at or below: the existing one-shot path; above: streaming, bounded memory regardless of file size) and a 1 TiB operational ceiling (a sanity check against accidental inputs, not a cryptographic limit). `pqc encrypt` picks the path from input size; `pqc decrypt` dispatches on the ciphertext's own envelope version byte, so a small streaming envelope still decrypts correctly regardless of file size. On a failed streamed decrypt (tampered or truncated ciphertext), the partially-written output file is deleted rather than left on disk as a misleading result — the incremental-release property of `decryptStream` applied concretely.

### Patch Changes

- Updated dependencies [87866c6]
- Updated dependencies [ad64c52]
- Updated dependencies [944a70c]
  - @pqc-sdk/core@0.6.0

## 0.5.0

### Minor Changes

- ce2fa4c: X-Wing is now a fully supported algorithm across the public API and CLI: `SUPPORTED_ALGORITHMS` includes `'x-wing'`, and `KEM_NAMES` is exported for introspection. `pqc keygen --algorithm x-wing` generates a hybrid key pair, and `pqc encrypt`/`pqc decrypt` accept either KEM key (`ml-kem-768` or `x-wing`) and write/read the matching envelope version automatically — `readKeyFile`'s expectation loosened from "exactly ml-kem-768" to "any KEM key," reporting the algorithm actually found on a mismatch. `pqc audit` migration hints now mention x-wing for long-term data. `pqc.keys.generate()` with no arguments is unchanged (`ml-kem-768`); the default flips to `x-wing` at v1.0 as previously announced.

### Patch Changes

- Updated dependencies [ce2fa4c]
- Updated dependencies [7340a0d]
- Updated dependencies [79d4565]
  - @pqc-sdk/core@0.5.0

## 0.4.1

### Patch Changes

- 4198e0b: `pqc encrypt` and `pqc decrypt` now refuse inputs above 1 GiB with a clear message instead of an opaque out-of-memory crash or Node's raw 2 GiB `readFile` error — the CLI loads the whole file into memory (streaming is a future core-API project), and the limit is documented in the command help. The redundant full-buffer copy before encryption was also dropped, halving peak memory overhead for large files.
- 4198e0b: Expected failures (missing input, refusing to overwrite without `--force`, invalid or mismatched keys) now print a single clean message on stderr and exit with code 1 instead of dumping a stack trace. The input file is validated before the output collision check, and output files are created with the `wx` flag when `--force` is absent, so a file appearing between the check and the write is never clobbered.
- 4198e0b: Key hygiene on read and on write: `pqc decrypt` (and any command reading a `.secret.pqc` file) now warns — ssh-style, without refusing — when the secret key is group- or other-readable, and recovered plaintext is written with owner-only permissions (0600), including when `--force` overwrites a file that had wider permissions.
- Updated dependencies [4198e0b]
  - @pqc-sdk/core@0.4.1

## 0.4.0

### Minor Changes

- 97abb43: Add `pqc encrypt` and `pqc decrypt` commands: file encryption for the holder of an ML-KEM-768 key pair, fully interoperable with envelopes produced by `@pqc-sdk/core`'s `encrypt()`. Both commands refuse to overwrite existing output files unless `--force` is passed.

## 0.3.9

### Patch Changes

- Updated dependencies [459b64f]
  - @pqc-sdk/core@0.3.9

## 0.3.8

### Patch Changes

- Updated dependencies [184516d]
  - @pqc-sdk/core@0.3.8

## 0.3.7

### Patch Changes

- Updated dependencies [b429873]
  - @pqc-sdk/core@0.3.7

## 0.3.6

### Patch Changes

- Updated dependencies [bd18bea]
  - @pqc-sdk/core@0.3.6

## 0.3.5

### Patch Changes

- Updated dependencies [273cefe]
- Updated dependencies [273cefe]
  - @pqc-sdk/core@0.3.5

## 0.3.4

### Patch Changes

- Updated dependencies [914b654]
  - @pqc-sdk/core@0.3.4

## 0.3.3

### Patch Changes

- Updated dependencies [744d59e]
  - @pqc-sdk/core@0.3.3

## 0.3.2

### Patch Changes

- Updated dependencies [04bc7b4]
  - @pqc-sdk/core@0.3.2

## 0.3.1

### Patch Changes

- Updated dependencies [6fcd7a4]
- Updated dependencies [6fcd7a4]
- Updated dependencies [6fcd7a4]
  - @pqc-sdk/core@0.3.1

## 0.3.0

### Patch Changes

- a900943: Protect generated secret keys from accidental commits. `init` and `keygen` now
  ensure the project `.gitignore` excludes `keys/` and `*.secret.pqc` (creating or
  appending idempotently) and report what they added. `init` also no longer
  overwrites an existing `example.ts`.
- Updated dependencies [499b31f]
  - @pqc-sdk/core@0.3.0

## 0.2.0

### Minor Changes

- 1374059: Add a `keygen --name` flag and harden `audit`.

  - **`keygen --name <name>`**: override the base file name for the generated key
    pair. The default is unchanged (the algorithm, e.g. `ml-kem-768`). The name is
    validated and rejected if it is empty, contains a path separator (`/` or `\`),
    or contains `..`, so keys cannot be written outside the output directory.
  - **`audit` is now explicitly heuristic**: a best-effort regex scan that can
    produce false positives and false negatives. The output and docs say so, and
    each run prints a one-line caveat.
  - **`audit` bounds the scan**: source files larger than 1 MiB are `stat`ed and
    skipped before reading, and any skipped files are listed in the output.

### Patch Changes

- Updated dependencies [156cfee]
  - @pqc-sdk/core@0.2.0

## 0.1.2

### Patch Changes

- 82bbac3: Translate all user-facing text to English: CLI command and flag descriptions,
  CLI output (success messages, warnings, audit report, errors), files generated
  by `pqc init`, every typed error message in core, the full public API JSDoc
  (including examples, which feed the generated API reference), package
  descriptions, and both READMEs. Error `code` values are unchanged, so programs
  handling `PqcError` by code are unaffected.
- Updated dependencies [82bbac3]
  - @pqc-sdk/core@0.1.2

## 0.1.1

### Patch Changes

- 8b51922: Fix: la versión que muestra el CLI (`pqc --version` y el header de `--help`)
  ahora se inyecta en build time desde el `package.json` del propio CLI, en vez
  de estar hardcodeada. Los bumps de changesets se reflejan solos.
- Updated dependencies [c2dbf93]
  - @pqc-sdk/core@0.1.1

## 0.1.0

### Minor Changes

- aac9044: Primera release pública: API de cifrado híbrido ML-KEM-768 + AES-256-GCM,
  firmas ML-DSA-65 con context strings, serialización de keys a base64url, y CLI
  con `init`, `keygen` y `audit`.

### Patch Changes

- Updated dependencies [aac9044]
  - @pqc-sdk/core@0.1.0
