# @pqc-sdk/langchain

## 0.6.0

### Minor Changes

- 029659c: Require Node.js 22.12 or later (`engines.node` is now `>=22.12.0`). Node 20 reached end of life and is no longer tested.

### Patch Changes

- Updated dependencies [5ca95c9]
- Updated dependencies [029659c]
  - @pqc-sdk/core@0.15.0

## 0.5.3

### Patch Changes

- Updated dependencies [85cde1b]
  - @pqc-sdk/core@0.14.2

## 0.5.2

### Patch Changes

- Updated dependencies [bb841c5]
  - @pqc-sdk/core@0.14.1

## 0.5.1

### Patch Changes

- dd408aa: Update `@noble/ciphers`, `@noble/curves` and `@noble/hashes` to 2.5.0 (exact in
  core, `^2.5.0` in langchain and mcp-server). They are now the same copies that
  `@noble/post-quantum` 0.8.0 pins, so a consumer's tree carries one version of
  each instead of two.
- Updated dependencies [dd408aa]
- Updated dependencies [2842701]
- Updated dependencies [7a746cc]
  - @pqc-sdk/core@0.14.0

## 0.5.0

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

## 0.4.3

### Patch Changes

- e4f2426: Refresh the LangChain integration's dependency baseline for Core 1.5.1.

## 0.4.2

### Patch Changes

- d9b0fd5: Update development tooling used to build and verify the packages. Runtime dependencies and public APIs are unchanged.
- Updated dependencies [d9b0fd5]
  - @pqc-sdk/core@0.12.2

## 0.4.1

### Patch Changes

- Updated dependencies [f4e1b91]
  - @pqc-sdk/core@0.12.1

## 0.4.0

### Minor Changes

- 4f3bd09: Limit individual tool string arguments to 2,097,152 UTF-16 code units before decoding or resolving keys.
  The MCP stdio transport also caps its unparsed input buffer at 10 MiB.
  LangChain hosts can supply an authorization callback for decrypt and sign operations.
  MCP hosts can restrict decrypt and sign to separate key ID allowlists.

### Patch Changes

- 4f3bd09: Keep the Zod security minimum at 4.6.6 while limiting the peer range to the reviewed 4.x compatibility API.
- 4f3bd09: Prevent secret key storage callback errors and their causes from leaking into tool errors.
- Updated dependencies [4f3bd09]
  - @pqc-sdk/core@0.12.0

## 0.3.5

### Patch Changes

- 4feed8a: Narrow the `zod` peer range from `>=3.0.0` to `^3.25.1 || ^4.0.0`. The package imports `zod/v3`, which does not load before zod 3.25.1: zod 3.0–3.24 has no such entry point (`ERR_PACKAGE_PATH_NOT_EXPORTED`), and zod 3.25.0 declares it but ships without the file (`ERR_MODULE_NOT_FOUND`). npm installed the package next to those versions without a warning. The versions the new range excludes never worked, so nothing that worked before stops working.

## 0.3.4

### Patch Changes

- 6e94dbd: Built with tsup 9. The runtime JavaScript is byte-identical to the tsup 8 build. The type declarations now list type-only exports in a separate `export type { … }` clause; the exported names are unchanged.
- Updated dependencies [6e94dbd]
- Updated dependencies [6e94dbd]
  - @pqc-sdk/core@0.11.4

## 0.3.3

### Patch Changes

- Updated dependencies [f3f1d28]
  - @pqc-sdk/core@0.11.3

## 0.3.2

### Patch Changes

- 1f8b98a: Document the release supply chain in the README: packages are published only from the `release.yml` GitHub Actions workflow, through npm trusted publishing (OIDC) from this version on, and every version carries an npm provenance attestation that `npm audit signatures` verifies.
- Updated dependencies [1f8b98a]
  - @pqc-sdk/core@0.11.2

## 0.3.1

### Patch Changes

- 5e4707a: README: the usage example now warns that an in-memory `Map` loses every key
  when the process restarts, and that anything encrypted to those keys can then
  never be decrypted; use durable storage in real deployments.
- Updated dependencies [5e4707a]
  - @pqc-sdk/core@0.11.1

## 0.3.0

### Minor Changes

- dd0d98b: Secret keys no longer pass through the model context. **Breaking change** to
  the exports and tool contract.

  - New `createPqcTools({ resolveSecretKey, onSecretKey?, enableSign? })`
    factory. Tools refer to secret keys by `keyId`; keys move only through the
    application's callbacks. The package performs no I/O.
  - `pqc_keygen` returns `{ keyId, algorithm, publicToken }` and hands the secret
    key to `onSecretKey`. `pqc_decrypt` and `pqc_sign` take a `keyId`.
  - `pqc_sign` is excluded unless `enableSign: true`.
  - Removed exports: `pqcKeygenTool`, `pqcDecryptTool`, `pqcSignTool` and
    `pqcTools`. `pqcEncryptTool`, `pqcVerifyTool` and `pqcAlgorithmsTool` remain.
  - `pqc_decrypt` no longer alters plaintext that is not valid UTF-8: it returns
    `{ encoding: "utf8", plaintext }` or `{ encoding: "base64", plaintextBase64 }`.
    `pqc_encrypt` accepts `plaintextBase64` for binary data.
  - The package now ships TypeScript declarations (`dist/index.d.ts`). 0.2.0
    pointed `types` at a file that was not published, which failed to compile
    under `strict`.

  See the package README for the migration table from 0.2.x. Keys generated with
  0.2.x were returned to the model as tool output; consider rotating them.

## 0.2.0

### Minor Changes

- 976651a: Initial release of `@pqc-sdk/langchain` (0.1.0).

  [LangChain](https://www.langchain.com/) / [LangGraph](https://www.langchain.com/langgraph)
  `StructuredTool` wrappers for all post-quantum cryptographic operations. Drop
  the full suite into any agent in one line, or import tools individually.

  **Six tools, matching the MCP server interface exactly:**

  - `pqcAlgorithmsTool` — list all supported algorithms and the FIPS-only subset
  - `pqcKeygenTool` — generate a key pair for a given algorithm
  - `pqcEncryptTool` — encrypt a plaintext string for a public key
  - `pqcDecryptTool` — decrypt a ciphertext with a secret key
  - `pqcSignTool` — sign a message with an ML-DSA secret key
  - `pqcVerifyTool` — verify a signature against a public key

  Also exports `pqcTools` — an array of all six tools for passing directly to
  `createReactAgent` or any other multi-tool agent constructor.

  **Usage:**

  ```ts
  import { pqcTools } from '@pqc-sdk/langchain';
  import { createReactAgent } from '@langchain/langgraph/prebuilt';

  const agent = createReactAgent({ llm: model, tools: pqcTools });
  ```

  Compatible with `@langchain/core >= 0.3.0` and `zod >= 3.0.0` (peer
  dependencies). Uses the `zod/v3` compatibility subpath internally so it works
  correctly whether the host project uses Zod v3 or v4.

### Patch Changes

- Updated dependencies [976651a]
  - @pqc-sdk/core@0.11.0
