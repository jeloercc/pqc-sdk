# @pqc-sdk/mcp-server

## 0.7.0

### Minor Changes

- 029659c: Require Node.js 22.12 or later (`engines.node` is now `>=22.12.0`). Node 20 reached end of life and is no longer tested.

### Patch Changes

- Updated dependencies [5ca95c9]
- Updated dependencies [029659c]
  - @pqc-sdk/core@0.15.0

## 0.6.3

### Patch Changes

- 85cde1b: Update `@noble/hashes` to 2.5.1, `@noble/curves` to 2.5.2 and `@noble/post-quantum`
  to 0.8.1 (exact in core, `^2.5.1` for `@noble/hashes` in mcp-server). They are the
  copies that `@noble/post-quantum` 0.8.1 pins, so a consumer's tree still carries one
  version of each. The vendored ML-KEM, ML-DSA and SLH-DSA code is unchanged, and keys,
  ciphertexts, signatures and the known-answer vectors are identical.
- Updated dependencies [85cde1b]
  - @pqc-sdk/core@0.14.2

## 0.6.2

### Patch Changes

- Updated dependencies [bb841c5]
  - @pqc-sdk/core@0.14.1

## 0.6.1

### Patch Changes

- dd408aa: Update `@noble/ciphers`, `@noble/curves` and `@noble/hashes` to 2.5.0 (exact in
  core, `^2.5.0` in langchain and mcp-server). They are now the same copies that
  `@noble/post-quantum` 0.8.0 pins, so a consumer's tree carries one version of
  each instead of two.
- Updated dependencies [dd408aa]
- Updated dependencies [2842701]
- Updated dependencies [7a746cc]
  - @pqc-sdk/core@0.14.0

## 0.6.0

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

## 0.5.2

### Patch Changes

- d9b0fd5: Update development tooling used to build and verify the packages. Runtime dependencies and public APIs are unchanged.
- Updated dependencies [d9b0fd5]
  - @pqc-sdk/core@0.12.2

## 0.5.1

### Patch Changes

- Updated dependencies [f4e1b91]
  - @pqc-sdk/core@0.12.1

## 0.5.0

### Minor Changes

- 4f3bd09: Limit individual tool string arguments to 2,097,152 UTF-16 code units before decoding or resolving keys.
  The MCP stdio transport also caps its unparsed input buffer at 10 MiB.
  LangChain hosts can supply an authorization callback for decrypt and sign operations.
  MCP hosts can restrict decrypt and sign to separate key ID allowlists.

### Patch Changes

- 4f3bd09: Avoid logging unexpected tool error details or echoing unknown tool names, which may contain sensitive input.
- 4f3bd09: Refresh the workspace's tested MCP SDK HTTP dependencies to patched Hono builds. The server continues using stdio; consumers should refresh and audit their own dependency lockfiles.
- Updated dependencies [4f3bd09]
  - @pqc-sdk/core@0.12.0

## 0.4.4

### Patch Changes

- 6e94dbd: Update `@noble/hashes` from `^1.8.0` to `^2.4.0`, the version `@pqc-sdk/core` already uses, so a single copy is installed. The server only uses `bytesToHex`, `hexToBytes` and `randomBytes` from `@noble/hashes/utils.js`; the test suite passes unchanged.
- Updated dependencies [6e94dbd]
- Updated dependencies [6e94dbd]
  - @pqc-sdk/core@0.11.4

## 0.4.3

### Patch Changes

- 0fbc284: Raise the minimum `@modelcontextprotocol/sdk` version from `^1.12.3` to `^1.32.0`, so the package can no longer resolve an SDK release affected by GHSA-6qxp-vccf-f47h, GHSA-22jm-h49p-29qw, GHSA-6prh-2h8m-c8cw, GHSA-46jr-4wx8-v453 or GHSA-rvq5-wwqv-78pq. The vulnerabilities are in dependencies, not in this package's code. In an application without zod 3 in its tree, a fresh npm install of the previous release already resolved fixed versions (SDK 1.32.2 with zod 4.6.7, and no `npm audit` findings). In an application that also depends on zod 3, the SDK resolves to that zod 3.25.76 — with the previous release and with this one — which is affected by GHSA-mrhx-c7xc-m3w5 and has no fixed 3.x release. The README now explains how to check for that case and how to override it.

## 0.4.2

### Patch Changes

- Updated dependencies [f3f1d28]
  - @pqc-sdk/core@0.11.3

## 0.4.1

### Patch Changes

- 1f8b98a: Document the release supply chain in the README: packages are published only from the `release.yml` GitHub Actions workflow, through npm trusted publishing (OIDC) from this version on, and every version carries an npm provenance attestation that `npm audit signatures` verifies.
- Updated dependencies [1f8b98a]
  - @pqc-sdk/core@0.11.2

## 0.4.0

### Minor Changes

- 6ec4ffc: Stricter keystore checks, a key limit, and no orphaned secret files.

  > **0.4.0 may refuse a keystore that 0.3.0 accepted.** On macOS and Linux the
  > server now also refuses a `PQC_KEYSTORE_DIR` that is a symlink, a keystore
  > directory not owned by the server's user, and any parent directory (up to
  > `/`) that is owned by another user or writable by group/others without the
  > sticky bit. A public key file that is a symlink, owned by another user or
  > writable by group/others is now skipped by `pqc_list_keys`. Errors name no
  > paths; the offending path is written to stderr. See "Upgrading from 0.3.x"
  > in the package README.
  - New `PQC_MCP_MAX_KEYS` setting (default `100`): once the keystore holds that
    many secret key files (CLI-imported keys included), `pqc_keygen` fails with
    the new `KEYSTORE_FULL` error. Key generation is serialized so the limit
    holds under concurrent calls. A value that is not a positive integer stops
    the server at startup.
  - Sticky world-writable parents such as `/tmp` (`1777`) remain accepted: other
    users cannot rename entries there, and a keystore directory they pre-create
    is refused because it must be owned by the server's user.
  - If writing a new key's public file fails, its secret file is removed instead
    of being left behind unlisted; `pqc_list_keys` warns on stderr about any
    secret file that has no public file.

### Patch Changes

- Updated dependencies [5e4707a]
  - @pqc-sdk/core@0.11.1

## 0.3.0

### Minor Changes

- dd0d98b: Secret keys no longer pass through the model context. **Breaking change** to
  the tool contract.

  - Secret keys now live in an on-disk keystore: `PQC_KEYSTORE_DIR`, or a
    dedicated per-user default (`~/.local/share/pqc-sdk/agent-keys`). Files use
    the `pqc keygen` format, are written `0600` in a `0700` directory, and are
    read on every call, so keys survive server restarts. Keys created with the
    CLI in that directory are usable without passing through the model.
  - `pqc_keygen` returns `{ keyId, algorithm, publicToken }`; it no longer
    returns the secret key. `pqc_decrypt` and `pqc_sign` take a `keyId` instead
    of a secret token.
  - New `pqc_list_keys` tool.
  - `pqc_sign` is disabled by default and hidden from the tool list; enable it
    with `PQC_MCP_ENABLE_SIGN=1`.
  - `pqc_decrypt` no longer alters plaintext that is not valid UTF-8: it returns
    `{ encoding: "utf8", plaintext }` or `{ encoding: "base64", plaintextBase64 }`.
    `pqc_encrypt` accepts `plaintextBase64` for binary data.
  - Missing or malformed arguments now return `INVALID_ARGUMENT`, a non-hex
    ciphertext returns `INVALID_CIPHERTEXT`, and a non-hex signature verifies as
    `false`, instead of `INTERNAL_ERROR`.

  See the package README for configuration and the migration table from 0.2.x.
  Keys generated with 0.2.x were returned to the model as tool output; consider
  rotating them.

## 0.2.0

### Minor Changes

- 976651a: Initial release of `@pqc-sdk/mcp-server` (0.1.0).

  A ready-to-run [Model Context Protocol](https://modelcontextprotocol.io/) stdio
  server that exposes all post-quantum cryptographic operations as native agent
  tool calls. Any MCP-compatible host (Claude Desktop, Cursor, Continue, custom
  orchestrators) can call PQC operations without any additional wiring.

  **Six tools exposed:**

  - `pqc_algorithms` — list all supported algorithms and the FIPS-only subset
  - `pqc_keygen` — generate a key pair for a given algorithm
  - `pqc_encrypt` — encrypt a plaintext string for a public key
  - `pqc_decrypt` — decrypt a ciphertext with a secret key
  - `pqc_sign` — sign a message with an ML-DSA secret key
  - `pqc_verify` — verify a signature against a public key

  **Usage (Claude Desktop):**

  ```json
  {
    "mcpServers": {
      "pqc": { "command": "pqc-mcp" }
    }
  }
  ```

  All tool handlers are exported as `handleToolForTest()` for unit-testing
  without starting the stdio transport.

### Patch Changes

- Updated dependencies [976651a]
  - @pqc-sdk/core@0.11.0
