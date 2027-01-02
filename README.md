# PQC SDK

[![CI](https://github.com/jeloercc/pqc-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/jeloercc/pqc-sdk/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40pqc-sdk%2Fcore)](https://www.npmjs.com/package/@pqc-sdk/core)
[![docs](https://img.shields.io/badge/docs-jeloercc.github.io%2Fpqc--sdk-blue)](https://jeloercc.github.io/pqc-sdk/)
[![license](https://img.shields.io/npm/l/%40pqc-sdk%2Fcore)](./LICENSE)

> Post-quantum cryptography for JS/TS — hybrid encryption, digital signatures,
> streaming, and **native AI-agent tool support** via MCP and LangChain.
> Implements ML-KEM (FIPS 203) and ML-DSA (FIPS 204), tested against NIST ACVP
> vectors. **Not FIPS 140-3 / CMVP validated** — conformance is a published
> self-assessment. Safe defaults. Zero configuration.

---

## What is post-quantum cryptography, and why now?

Classical public-key cryptography (RSA, ECDH, ECDSA) is broken in polynomial
time by a sufficiently large quantum computer running Shor's algorithm. One
does not exist yet — but **harvest-now, decrypt-later** attacks are already
occurring: adversaries store encrypted traffic today to decrypt it once a
capable quantum computer exists. For any data that needs to stay secret for
more than a few years, the migration window is now, not when the threat
materialises.

NIST finalised three post-quantum standards in 2024:

| Standard     | Algorithm family                  | What it replaces          |
| ------------ | --------------------------------- | ------------------------- |
| **FIPS 203** | ML-KEM (lattice-based KEM)        | RSA / ECDH key exchange   |
| **FIPS 204** | ML-DSA (lattice-based signatures) | ECDSA / RSA signatures    |
| **FIPS 205** | SLH-DSA (hash-based signatures)   | Long-lived roots of trust |

This SDK implements FIPS 203 and FIPS 204 in pure TypeScript, with a
clause-by-clause self-assessment against both standards, 6 closed
`NONCONFORMING` findings, independent pinned NIST ACVP public samples for every
ML-KEM parameter set, and the existing ML-DSA vector suite. **SLH-DSA-SHA2-128s
(FIPS 205) is available as an explicit opt-in**, with no default change and no
conformance claim yet — see [SLH-DSA (FIPS 205)](#slh-dsa-fips-205-opt-in-slh-dsa-sha2-128s).

---

## Architecture overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                         AI Agent Layer                              │
│                                                                     │
│  ┌──────────────────────┐       ┌──────────────────────────────┐   │
│  │  @pqc-sdk/mcp-server │       │     @pqc-sdk/langchain       │   │
│  │  (MCP stdio server)  │       │  (LangChain StructuredTools) │   │
│  │                      │       │                              │   │
│  │  Claude Desktop      │       │  LangGraph agents            │   │
│  │  Cursor / Continue   │       │  OpenAI tool-calling         │   │
│  │  Custom MCP hosts    │       │  Anthropic tool-use          │   │
│  └──────────┬───────────┘       └─────────────┬────────────────┘   │
└─────────────│─────────────────────────────────│────────────────────┘
              │                                 │
              └──────────────┬──────────────────┘
                             │  calls
┌────────────────────────────▼────────────────────────────────────────┐
│                       @pqc-sdk/core                                 │
│                                                                     │
│  pqc.keys.generate()    pqc.encrypt()    pqc.sign()                │
│  pqc.keys.serialize()   pqc.decrypt()    pqc.verify()              │
│  encryptStream()        collectDecryptStream()                      │
│                                                                     │
│  ┌────────────────────┐  ┌───────────────────┐                     │
│  │  ML-KEM-512/768/   │  │  ML-DSA-44/65/87  │                     │
│  │  1024  (FIPS 203)  │  │  (FIPS 204)       │                     │
│  │  + X-Wing hybrid   │  │                   │                     │
│  └────────────────────┘  └───────────────────┘                     │
│                                                                     │
│  Primitives: vendored @noble/post-quantum 0.7.1 + @noble/ciphers   │
└────────────────────────────────────────────────────────────────────┘
              │
┌─────────────▼─────────────────┐
│        @pqc-sdk/cli           │
│  pqc init / keygen /          │
│  encrypt / decrypt / audit    │
└───────────────────────────────┘
```

---

## AI agent integration — start here if you use LLMs

This SDK ships first-class support for AI agents. Both integrations expose the
same operations: list algorithms, generate keys, encrypt, decrypt, sign,
verify.

**Key-management tools do not return stored secret keys.** The model refers
to those keys by `keyId`; keys stay in a keystore (MCP) or in your own storage
(LangChain). Decrypted plaintext is returned to the model and may itself
contain secrets, so only provide keys for data the model is allowed to read.
Signing is off unless you enable it.

### Option A — MCP server (Claude, Cursor, Continue, any MCP host)

The [Model Context Protocol](https://modelcontextprotocol.io/) lets any
compatible AI host call PQC operations as native tool calls — no custom wiring,
no API server, just a local stdio process.

```bash
npm install -g @pqc-sdk/mcp-server
```

**Claude Desktop** — add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "pqc": {
      "command": "pqc-mcp",
      "env": { "PQC_KEYSTORE_DIR": "/Users/me/.local/share/my-agent/pqc-keys" }
    }
  }
}
```

**Cursor / Continue** — add the same block to your editor's MCP config.

`PQC_KEYSTORE_DIR` must be a directory dedicated to the agent: the model can
use every key in it. Details, permissions and key import:
[`packages/mcp-server`](./packages/mcp-server/README.md).

Once connected, the model can call:

```
Tool call: pqc_keygen { "algorithm": "x-wing" }
→ { "keyId": "x-wing-3f9a1c2b7d4e", "algorithm": "x-wing", "publicToken": "pqcv1.x-wing.public.…" }

Tool call: pqc_encrypt { "publicToken": "pqcv1.x-wing.public.…", "plaintext": "hello" }
→ { "ciphertextHex": "0202…" }

Tool call: pqc_decrypt { "keyId": "x-wing-3f9a1c2b7d4e", "ciphertextHex": "0202…" }
→ { "encoding": "utf8", "plaintext": "hello" }

Tool call: pqc_verify { "message": "doc", "signatureHex": "b9e1…", "publicToken": "pqcv1.ml-dsa-65.public.…" }
→ { "verified": true }
```

**Tool inventory:**

| Tool             | Input                                                          | Output                                                                         |
| ---------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `pqc_algorithms` | _(none)_                                                       | `{ supported[], fips[] }`                                                      |
| `pqc_keygen`     | `algorithm` (optional, default `x-wing`)                       | `{ keyId, algorithm, publicToken }`                                            |
| `pqc_list_keys`  | _(none)_ — MCP only                                            | `{ keys[] }` — `keyId`, `algorithm`, `publicToken` each                        |
| `pqc_encrypt`    | `publicToken` + exactly one of `plaintext` / `plaintextBase64` | `{ ciphertextHex }`                                                            |
| `pqc_decrypt`    | `keyId`, `ciphertextHex`                                       | `{ encoding: "utf8", plaintext }` or `{ encoding: "base64", plaintextBase64 }` |
| `pqc_sign`       | `keyId`, `message` — only when signing is enabled              | `{ signatureHex }`                                                             |
| `pqc_verify`     | `message`, `signatureHex`, `publicToken`                       | `{ verified }`                                                                 |

`pqc_decrypt` returns plaintext to the model: whatever it decrypts, it reads.
Give the agent only keys whose data it may see.

### Option B — LangChain / LangGraph tools

```bash
npm install @pqc-sdk/langchain @pqc-sdk/core
```

```ts
import { createReactAgent } from '@langchain/langgraph/prebuilt';
import type { SecretKey } from '@pqc-sdk/core';
import { createPqcTools } from '@pqc-sdk/langchain';

// Demo only: an in-memory Map loses every key when the process restarts, and
// anything encrypted to those keys can then never be decrypted. Use durable
// storage (a secrets manager, a KMS-wrapped database) in real deployments.
const vault = new Map<string, SecretKey>();

const tools = createPqcTools({
  resolveSecretKey: async (keyId) => {
    const key = vault.get(keyId);
    if (!key) throw new Error(`unknown key ${keyId}`);
    return key;
  },
  onSecretKey: (keyId, secretKey) => {
    vault.set(keyId, secretKey);
  },
});

const agent = createReactAgent({ llm: model, tools });
```

The tools carry the same names and contracts as the MCP server above; the
package performs no I/O, so key storage stays under your control — and so does
durability: keys kept only in memory are gone after a restart, along with the
ability to decrypt anything encrypted to them. Details:
[`packages/langchain`](./packages/langchain/README.md).

### Agent-to-Agent secure channel (A2A)

The [`MPC/a2a-protocol.md`](./MPC/a2a-protocol.md) specification describes a
protocol for two AI agents to establish a post-quantum-secured communication
channel using ML-KEM (key encapsulation) and ML-DSA (identity attestation).
The full set of design documents is in [`MPC/`](./MPC/).

---

## SDK quickstart (humans)

```bash
npm install @pqc-sdk/core
```

```ts
import { createReadStream } from 'node:fs';

import { pqc } from '@pqc-sdk/core';

// ── Hybrid encryption (X-Wing default) ────────────────────────────────────
const pair = await pqc.keys.generate(); // X-Wing by default
const ciphertext = await pqc.encrypt('secret', pair.publicKey);
const plaintext = await pqc.decrypt(ciphertext, pair.secretKey);

// ── Digital signatures (ML-DSA-65) ────────────────────────────────────────
const signer = await pqc.keys.generate({ algorithm: 'ml-dsa-65' });
const signature = await pqc.sign('document', signer.secretKey);
const valid = await pqc.verify('document', signature, signer.publicKey);

// ── Pure FIPS 203 (ML-KEM-768), when FIPS scope dominates ─────────────────
const fipsPair = await pqc.keys.generate({ algorithm: 'ml-kem-768' });

// ── Streaming encryption (large files) — key first, then the source ───────
const encrypted = pqc.encryptStream(pair.publicKey, createReadStream('large-file.bin'));
// collectDecryptStream buffers the whole plaintext and throws on any tampering;
// see the streaming guide for incremental decryptStream on huge payloads.
const decrypted = await pqc.collectDecryptStream(pair.secretKey, encrypted);
```

Or bootstrap a whole project with the CLI:

```bash
npx @pqc-sdk/cli init
# Creates config, dev keys, .gitignore, and example.ts in ~5 seconds
```

**Full documentation → [jeloercc.github.io/pqc-sdk](https://jeloercc.github.io/pqc-sdk/)**

---

## Packages

| Package                                                        | What it does                                                                               |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| [`@pqc-sdk/core`](https://www.npmjs.com/package/@pqc-sdk/core) | The SDK — encryption, signatures, key handling, streaming. Node 22.12+, Deno, Workers, RN. |
| [`@pqc-sdk/cli`](https://www.npmjs.com/package/@pqc-sdk/cli)   | `pqc init / keygen / encrypt / decrypt / audit` — dev scaffolding and file-level crypto.   |
| [`@pqc-sdk/mcp-server`](./packages/mcp-server/)                | MCP stdio server — PQC tools for any MCP host; secret keys stay in a local keystore.       |
| [`@pqc-sdk/langchain`](./packages/langchain/)                  | LangChain / LangGraph tools via `createPqcTools`; keys stay in your own storage.           |

**All passing in CI · 90 %+ coverage on core**

---

## Supported algorithms

```
Encryption / Key Exchange
─────────────────────────────────────────────────────────────────
  x-wing          X25519 + ML-KEM-768 + AES-256-GCM   ← default
  ml-kem-512      FIPS 203 §4 (security category 1)
  ml-kem-768      FIPS 203 §4 (security category 3)   ← FIPS-only
  ml-kem-1024     FIPS 203 §4 (security category 5)

Signatures
─────────────────────────────────────────────────────────────────
  ml-dsa-44       FIPS 204 §5 (security category 2)
  ml-dsa-65       FIPS 204 §5 (security category 3)   ← recommended
  ml-dsa-87       FIPS 204 §5 (security category 5)
  slh-dsa-sha2-128s  FIPS 205 (security category 1)  ← opt-in, hash-based
  mldsa65-ed25519    RFC 10073                       ← ML-DSA-65 + Ed25519 hybrid
```

**Why X-Wing by default?** A break in either the classical (X25519) or
post-quantum (ML-KEM-768) component still leaves the other standing — the same
reasoning behind TLS `X25519MLKEM768`, Signal's PQXDH, and the BSI/ANSSI
hybrid recommendations. Use `ml-kem-768` when FIPS certification scope or
binary size dominate.

**The post-quantum half does the post-quantum work.** In `x-wing` the
post-quantum security rests on ML-KEM-768; the X25519 half is classical, so
it adds no post-quantum security. It only helps if ML-KEM-768 is
broken, which is the point made above. The
[USG Follow-Up Joint Statement on Post Quantum Cryptography](https://www.cisa.gov/news-events/news/usg-follow-up-joint-statement-post-quantum-cryptography)
(30 December 2026, from ODNI, ONCD, NSA, CISA and NIST) lists, among the
things to migrate on an accelerated timeline, "Cryptography based on Prime Field
Elliptic Curves other than P-384 or P-521 (such as EC DH P-256, EC DSA P-256, or
Ed25519)". The statement does not name X25519. In our own reading, X25519 is the
same kind of elliptic-curve cryptography, and the same concern applies to it.

The statement does not mention hybrids; what follows is our own recommendation.
For sensitive data, prefer a pure post-quantum choice: the `cnsa2` profile
below (ML-KEM-1024 and ML-DSA-87), or `ml-kem-768` / `ml-dsa-65` or higher used
alone. Only the `cnsa2` profile selects the CNSA 2.0 parameter sets;
`ml-kem-768` and `ml-dsa-65` are not CNSA 2.0 parameter sets. The statement says
that national security systems owners should migrate to CNSA 2.0 (or to CNSA 1.0
until that is possible in their environment). This changes no default: `x-wing`
remains the default for the reasons above, and the recommendation is for
sensitive data, not a claim that the default is unsuitable in general. The
statement names no deadline. This SDK imposes no requirement of its own; whether
the statement applies to your system is for the system owner to decide.

**CNSA 2.0 profile.** The defaults are not CNSA 2.0 choices. One option selects
the parameter sets CNSA 2.0 specifies (ML-KEM-1024 for key establishment,
ML-DSA-87 for signatures) and refuses everything else:

```ts
import { pqc } from '@pqc-sdk/core';

const cnsa2 = pqc.profile('cnsa2');

const recipient = await cnsa2.keys.generate(); // ml-kem-1024
const ciphertext = await cnsa2.encrypt('hello', recipient.publicKey);
const plaintext = await cnsa2.decrypt(ciphertext, recipient.secretKey);

const signer = await cnsa2.keys.generate({ algorithm: 'ml-dsa-87' });
const signature = await cnsa2.sign('hello', signer.secretKey);
const verified = await cnsa2.verify('hello', signature, signer.publicKey);

// await cnsa2.keys.generate({ algorithm: 'x-wing' });
// → PqcError[PROFILE_VIOLATION]: Profile cnsa2 does not allow x-wing; allowed: ml-kem-1024 (key establishment), ml-dsa-87 (signatures)
```

The same option exists everywhere: `--profile cnsa2` in the CLI,
`PQC_PROFILE=cnsa2` for the MCP server, `createPqcTools({ profile: 'cnsa2' })`
for LangChain. A key, token or ciphertext of any other algorithm fails with
`PROFILE_VIOLATION`, including on `verify` (it throws rather than answering
`false`). Defaults, formats and existing vectors are unchanged: the profile
adds no format byte. A runnable version is in `examples/node/cnsa2.js`, and
`CNSA2_ALGORITHMS` lists the two algorithms.

The profile restricts algorithm choice; it is not a certification. This SDK is
not a validated cryptographic module (no CMVP), and CNSA 2.0 also covers
protocols, firmware signing and other layers outside an SDK. See
[`docs/compliance/CNSA-2.0-MATRIX.md`](docs/compliance/CNSA-2.0-MATRIX.md) for each
requirement, its evidence, and what is out of scope.

---

## How this is verified

> Read this before evaluating whether to trust this SDK.

We never implement cryptographic primitives from scratch. ML-KEM and ML-DSA
are [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
0.7.1, vendored into `packages/core/src/vendor/` with documented FIPS 203/204
corrections (each listed in the file header and tested by its own regression
suite); AES-GCM is [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers),
used as published. The risk we carry is those corrections plus the layer
_around_ the primitives: envelope format, key serialization, nonce derivation,
fail-closed parsing.

| Layer                 | How it is verified                                                                                                                                                                                                                 |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Primitive correctness | **240 pinned official ML-KEM public sample cases**, including direct Encaps assertions — [`acvp-oracle.test.ts`](./packages/core/src/vendor/ml-kem/__tests__/acvp-oracle.test.ts); existing ML-DSA and X-Wing vector suites remain |
| Wire format stability | **Golden vectors** for every envelope version (v1, v2, streaming) — regenerated only behind an acknowledged breaking change — [`golden-vectors.test.ts`](./packages/core/src/golden-vectors.test.ts)                               |
| Parser hostility      | **Fuzzing** of `keys.deserialize` against arbitrary and hostile input — always fails closed — [`deserialize-fuzz.test.ts`](./packages/core/src/deserialize-fuzz.test.ts)                                                           |
| Roundtrip + tamper    | **Property-based tests** (`fast-check`): decrypt(encrypt(x)) === x, any single-byte tamper fails closed — [`properties.test.ts`](./packages/core/src/properties.test.ts)                                                           |
| Streaming envelope    | **Mutation matrix** tampering every region independently — truncation, reorder, duplication, cross-stream splice — [`stream-mutations.test.ts`](./packages/core/src/stream-mutations.test.ts)                                      |
| Format specification  | Normative byte layout — [`docs/serialization-format.md`](./docs/serialization-format.md)                                                                                                                                           |
| Security policy       | Reporting and known limitations — [`SECURITY.md`](./SECURITY.md)                                                                                                                                                                   |
| Runtime claims        | Node, Deno, Workers and standalone Hermes — ✅ only after the real roundtrip ran — [`docs/compatibility.md`](./docs/compatibility.md)                                                                                              |
| Interop               | CIRCL (Go) cross-check for ML-DSA and X-Wing shared secrets — [`interop-circl.test.ts`](./packages/core/src/interop-circl.test.ts)                                                                                                 |

**Audit status and limitations.** This SDK has not undergone an independent
third-party cryptographic audit. JavaScript provides no constant-time
guarantees or reliable memory zeroization for secrets. See
[SECURITY.md](./SECURITY.md).

---

## FIPS 203/204/205 conformance self-assessment

`docs/compliance/` carries a clause-by-clause self-assessment against all
three PQC standards. Each matrix quotes normative text verbatim, assigns a
status from a closed vocabulary (`CONFORMING`, `NONCONFORMING`, `INDETERMINATE`,
`NOT APPLICABLE`), and cites a named, executed test as evidence — never a
narrative claim alone.

- [`FIPS-203-MATRIX.md`](./docs/compliance/FIPS-203-MATRIX.md) — 21 requirements, ML-KEM-512/768/1024
- [`FIPS-204-MATRIX.md`](./docs/compliance/FIPS-204-MATRIX.md) — 22 requirements, ML-DSA-44/65/87
- [`FIPS-205-MATRIX.md`](./docs/compliance/FIPS-205-MATRIX.md) — 21 requirements; for the opt-in SLH-DSA-SHA2-128s, 1 `NONCONFORMING`, 3 `INDETERMINATE`, 14 conforming, 3 `NOT APPLICABLE` (HashSLH-DSA)

### Six NONCONFORMING findings closed

| ID          | Finding                                                                         | Fix                                                                                 |
| ----------- | ------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| **F203-19** | Floating-point in `Compress_d` — JS `/` is IEEE-754 double; FIPS 203 forbids it | Integer-only bit-shift arithmetic, verified bit-exact over all 36,619 `(q,d)` pairs |
| **F204-13** | Floating-point in `Decompose` / `Power2Round` / `HINT_M`                        | Integer-only BigInt/bit-shift, verified over all 8,380,417 values of Z_q            |
| **F203-18** | Branch-based implicit-reject — secret flag visible in control flow              | Byte-wise arithmetic mask; both candidate secrets computed unconditionally          |
| **F204-10** | Missing zeroization on ML-DSA verify path — 9 intermediates leaked              | `try`/`finally` with `cleanBytes` on every exit path                                |
| **F203-11** | RBG failure misattributed as `INVALID_KEY`                                      | Dedicated `RBG_FAILURE` error code, checked before the generic handler              |
| **F204-08** | Wrong-length public key throws instead of returning `false`                     | Length check moved inside the `try` block                                           |

Three of these (F203-11/18/19) were first closed for `ml-kem-768`, then found
still open on the `x-wing` path — different scope, caught and fixed separately.

**Not claimed:** This is self-assessment, not CMVP validation. ACVP vectors
passing is assurance evidence, not proof of every clause — the floating-point
findings above passed KATs the entire time the requirement was breached.

---

## SLH-DSA (FIPS 205): opt-in SLH-DSA-SHA2-128s

ML-DSA-65 is the recommended signature algorithm. For signatures that should
not depend on ML-DSA alone, one FIPS 205 parameter set is available as an
explicit opt-in — nothing changes unless you ask for it by name:

```ts
import { pqc } from '@pqc-sdk/core';

const signer = await pqc.keys.generate({ algorithm: 'slh-dsa-sha2-128s' });
const signature = await pqc.sign('firmware.bin digest', signer.secretKey); // slow: seconds
const valid = await pqc.verify('firmware.bin digest', signature, signer.publicKey); // fast
```

- **Why:** its security rests on SHA-256, not on lattice assumptions. Given the
  December 2026 calls for an expedited post-quantum transition, it gives
  signatures a structurally independent alternative to ML-DSA
- **Size:** 7,856-byte signatures vs ML-DSA-65's 3,309 bytes; 32-byte public
  key, 64-byte secret key, same `pqcv1` token format
- **Speed:** in pure JS, signing takes seconds; verification is comparable to
  ML-DSA-65. Best where signing is rare and verification frequent
- **Assurance:** hedged signing (fresh 16-byte `addrnd`, `RBG_FAILURE` on RNG
  failure) and pinned NIST ACVP known-answer tests. It is **not** in
  `FIPS_ALGORITHMS`: the rows of
  [`FIPS-205-MATRIX.md`](./docs/compliance/FIPS-205-MATRIX.md) that bear on it
  include 1 `NONCONFORMING` finding, so no FIPS 205 conformance is claimed. The
  primitive is a vendored, corrected copy of `@noble/post-quantum` 0.8.0's SLH-DSA
  (F205-03 zeroization, F205-06 integer arithmetic). §1.3 there records the history of
  the scope decision

The other 11 FIPS 205 parameter sets are not implemented. If you need SLH-DSA
for a regulatory mandate, you likely need a CMVP-validated module. Open an
issue if you have a concrete use case.

---

## Hybrid signatures: ML-DSA-65 + Ed25519

`mldsa65-ed25519` is the composite signature of
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) (`id-MLDSA65-Ed25519-SHA512`):
every signature carries an ML-DSA-65 and an Ed25519 half over the same message,
and verification requires both, so forging a signature on a **new** message takes
a break of both schemes.

It is **not** strongly unforgeable: if one half is broken, an attacker can replace
it and obtain a second valid signature for a message that was already signed. Do
not use it where a signature must be unique for its message (RFC 10073 §9.2.2),
and do not reuse either half of a key outside this algorithm.

```ts
import { pqc } from '@pqc-sdk/core';

const signer = await pqc.keys.generate({ algorithm: 'mldsa65-ed25519' });
const signature = await pqc.sign('release v1.2.3', signer.secretKey); // 3373 bytes
await pqc.verify('release v1.2.3', signature, signer.publicKey); // true
```

It is opt-in, `ml-dsa-65` stays the recommended default, and it carries no FIPS
conformance claim.

The Ed25519 half is classical: against a quantum adversary, the post-quantum
security of `mldsa65-ed25519` rests on its ML-DSA-65 half alone (the "break
of both schemes" above holds against a classical attacker). The 30 December 2026
statement lists Ed25519 among the things to migrate (see the paragraph "The
post-quantum half does the post-quantum work" under Supported algorithms). For
signatures over sensitive material, prefer `ml-dsa-87` (the `cnsa2` profile's
signature algorithm) or `ml-dsa-65` used alone. This changes no default. Byte layouts are in
[`docs/serialization-format.md` §1.1](./docs/serialization-format.md). X.509
encodings from the RFC are not implemented.

## Monorepo structure

```
packages/
  core/          @pqc-sdk/core        — crypto SDK  (ESM + CJS, TypeScript)
  cli/           @pqc-sdk/cli         — CLI tool
  mcp-server/    @pqc-sdk/mcp-server  — MCP stdio server for AI agents
  langchain/     @pqc-sdk/langchain   — LangChain/LangGraph tool wrappers
apps/
  docs/          @pqc-sdk/docs        — VitePress documentation site
examples/        node · deno · cloudflare-workers · hermes-standalone
docs/            serialization format · compliance matrices · audit reports
MPC/             agent integration specs (MCP, LangChain, A2A, tool schemas)
```

Build order (Turborepo): `core` → `cli` / `mcp-server` / `langchain` (parallel) → `docs`

See [CONTRIBUTING.md](./CONTRIBUTING.md) to run the repo locally.

> **Breaking in 0.8.0:** `pqc.keys.generate()` with no arguments now returns
> an **X-Wing** hybrid pair, not pure ML-KEM-768. Read
> [migrating to 0.8.0](https://github.com/jeloercc/pqc-sdk/blob/main/docs/MIGRATION-0.8.md)
> before upgrading if you depend on the old default.

---

## License

[MIT](./LICENSE)
