# Serialization format specification (normative)

This document is the normative spec for every serialized format
`@pqc-sdk/core` and `@pqc-sdk/cli` produce. **Stability guarantee: any key or
ciphertext produced by any published version must deserialize correctly in
every future version.** Any change to an existing layout is a breaking change
requiring a major version bump, an update to this document, and regenerated
golden vectors in the same PR (see "Golden vectors" below). Adding a _new_
version byte or algorithm id alongside the existing ones — leaving every
published layout byte-identical and still accepted — is additive and ships as
a minor release.

> **Interoperability boundary.** The `pqcv1` key token and the `pqcenc`
> ciphertext/streaming envelopes (§1, §2, §9) are this SDK's own encodings,
> not a wire-interop protocol — nothing outside this SDK's own versions
> parses a `pqcv1.` token or a `0x01`–`0x04` envelope header, and none of
> them is expected to. What _is_ interoperable is the standard-defined
> payload each layer carries: the raw ML-KEM/ML-DSA/X-Wing key, ciphertext
> and signature bytes underneath the SDK's own framing (§1's key bytes are
> exactly the FIPS 203/204 or draft-connolly-cfrg-xwing-kem-10 encoding, and
> §3's signature has no SDK framing at all — "the format is owned by the
> standard"). Cross-implementation interop tests
> (`packages/core/src/interop-circl.test.ts`, cross-checked at generation
> time against Cloudflare's CIRCL — see
> `packages/core/scripts/interop/generate-circl-vectors.mts`) test exactly
> that payload layer, never the token or envelope framing — there is nothing
> on the other side that could "interoperate" with framing only this SDK
> speaks, and no test should be written to pretend otherwise.

> **Profiles add no format.** The opt-in `cnsa2` profile only restricts which
> algorithms the API accepts. It adds no version byte, algorithm id or field, and every
> key, token and ciphertext is byte-identical with and without it
> (`packages/core/src/cnsa2-vectors.test.ts`, `golden-serialization-cnsa2.json`).

## 1. Key token (string)

```
pqcv1.<algorithm>.<use>.<base64url>
```

Four segments joined by `.` (exactly 3 dots — the base64url alphabet cannot
contain `.`):

| Segment   | Values                                                                                                                                             | Notes                                     |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| version   | `pqcv1`                                                                                                                                            | Literal prefix; the format's namespace    |
| algorithm | `ml-kem-512` \| `ml-kem-768` \| `ml-kem-1024` \| `ml-dsa-44` \| `ml-dsa-65` \| `ml-dsa-87` \| `slh-dsa-sha2-128s` \| `mldsa65-ed25519` \| `x-wing` | FIPS 203 / 204 / 205 / RFC 10073 / X-Wing |
| use       | `public` \| `secret`                                                                                                                               |                                           |
| key bytes | base64url (see §5)                                                                                                                                 | Raw key bytes, no framing                 |

The `pqcv1` prefix names the _token_ format, not the envelope version — an
`x-wing` key serializes as a `pqcv1` token and produces v2 envelopes.

Exact decoded byte lengths (also enforced on deserialize):

| Algorithm           | public | secret |
| ------------------- | ------ | ------ |
| `ml-kem-512`        | 800    | 1632   |
| `ml-kem-768`        | 1184   | 2400   |
| `ml-kem-1024`       | 1568   | 3168   |
| `ml-dsa-44`         | 1312   | 2560   |
| `ml-dsa-65`         | 1952   | 4032   |
| `ml-dsa-87`         | 2592   | 4896   |
| `slh-dsa-sha2-128s` | 32     | 64     |
| `mldsa65-ed25519`   | 1984   | 64     |
| `x-wing`            | 1216   | 32     |

Key bytes are the FIPS 203/204 encodings as produced by `@noble/post-quantum`
(`ek`/`dk` for ML-KEM, `pk`/`sk` for ML-DSA and SLH-DSA). The SLH-DSA secret
key is `SK.seed‖SK.prf‖PK.seed‖PK.root` (FIPS 205 §9.1), so it embeds the
public key. `serialize(deserialize(t)) === t`
holds for every valid token (canonical encoding, locked by the golden tests).

X-Wing keys (draft-connolly-cfrg-xwing-kem-10 §5.2) are the draft encodings:
public = `pk_M(1184) ‖ pk_X(32)`, secret = the 32-byte seed that _is_ the
decapsulation key.

### 1.1 Composite signature `mldsa65-ed25519` (RFC 10073)

`id-MLDSA65-Ed25519-SHA512`. Keys and signatures are the RFC's plain
concatenations, split at fixed offsets, with no framing:

| Value      | Layout                                  | Bytes            |
| ---------- | --------------------------------------- | ---------------- |
| public key | ML-DSA-65 public key ‖ Ed25519 key      | 1952 + 32 = 1984 |
| secret key | ML-DSA-65 seed ξ ‖ Ed25519 private key  | 32 + 32 = 64     |
| signature  | ML-DSA-65 signature ‖ Ed25519 signature | 3309 + 64 = 3373 |

Unlike the `ml-dsa-*` keys, the ML-DSA half of the secret key is the 32-byte
seed, not the expanded `sk`. Both halves sign the same message representative:

```
M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA65-Ed25519-SHA512"
     ‖ len(ctx) (1 byte) ‖ ctx ‖ SHA-512(M)
```

ML-DSA-65 signs `M'` with the label `COMPSIG-MLDSA65-Ed25519-SHA512` as its
context string; Ed25519 (RFC 8032, pure) signs `M'`. A signature is valid only
if both halves verify. Ed25519 verification is strict (non-canonical encodings
and small-order public keys are rejected).

The composite is not strongly unforgeable (RFC 10073 §9.2.2): breaking one half
allows a second valid signature for an already signed message. Neither half of
the key may be used outside this algorithm.

## 2. Hybrid ciphertext (binary)

Output of `pqc.encrypt`, a single `Uint8Array`. The envelope version is
selected by the public key's algorithm (`ml-kem-768` → v1, `x-wing` → v2,
`ml-kem-512` → v3, `ml-kem-1024` → v4); `pqc.decrypt` discriminates on the
leading version byte. The streaming envelope (§9) reuses some of these version
byte values — see §7 for how the two formats are told apart. **v1 remains valid
forever** — v2 does not replace it, and both versions are produced and
accepted side by side.

### 2.1 Envelope v1 (`0x01`, ml-kem-768)

| Offset | Length         | Field                                                     |
| ------ | -------------- | --------------------------------------------------------- |
| 0      | 1              | Format version byte, `0x01`                               |
| 1      | 1              | Algorithm header id (`ml-kem-768` = `0x01`)               |
| 2      | 1088           | ML-KEM-768 ciphertext (FIPS 203 encapsulation)            |
| 1090   | 12             | AES-GCM nonce (random per message)                        |
| 1102   | plaintext + 16 | AES-256-GCM sealed payload (ciphertext ‖ 16-byte GCM tag) |

- Total length = **1118 + plaintext length**; anything shorter than 1118 is
  rejected as truncated.
- The AES-256 key is the ML-KEM shared secret used directly (uniform per
  FIPS 203, no KDF), fresh per message.

### 2.2 Envelope v2 (`0x02`, x-wing)

| Offset | Length         | Field                                                     |
| ------ | -------------- | --------------------------------------------------------- |
| 0      | 1              | Format version byte, `0x02`                               |
| 1      | 1              | Algorithm header id (`x-wing` = `0x02`)                   |
| 2      | 1120           | X-Wing ciphertext = `ct_M(1088) ‖ ct_X(32)` (draft §5.4)  |
| 1122   | 12             | AES-GCM nonce (random per message)                        |
| 1134   | plaintext + 16 | AES-256-GCM sealed payload (ciphertext ‖ 16-byte GCM tag) |

- Total length = **1150 + plaintext length**; anything shorter than 1150 is
  rejected as truncated.
- The X-Wing ciphertext is stored as the opaque unit
  draft-connolly-cfrg-xwing-kem-10 §5.4 defines — `ct_M` (ML-KEM-768) first,
  then `ct_X` (X25519 ephemeral share) — never re-ordered or re-framed.
- The AES-256 key is the X-Wing shared secret used **verbatim**: the draft
  §5.3 combiner `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)` already
  is the key derivation, with a fixed domain-separation label and binding to
  the recipient public key. No additional KDF layer is applied on top.

### 2.3 Common to both versions

- The 2-byte header `(version, headerId)` is bound as AES-GCM additional
  authenticated data: tampering with it fails the GCM tag even if the values
  are individually valid. A caller may bind more context after it (§2.5).
- Header id values are reserved per algorithm; `0x01` = ml-kem-768,
  `0x02` = x-wing, `0x03` = ml-kem-512, `0x04` = ml-kem-1024. New
  algorithms take new ids; ids are never reused.

### 2.3 Envelope v3 (`0x03`, ml-kem-512)

| Offset | Length         | Field                                                     |
| ------ | -------------- | --------------------------------------------------------- |
| 0      | 1              | Format version byte, `0x03`                               |
| 1      | 1              | Algorithm header id (`ml-kem-512` = `0x03`)               |
| 2      | 768            | ML-KEM-512 ciphertext (FIPS 203 encapsulation)            |
| 770    | 12             | AES-GCM nonce (random per message)                        |
| 782    | plaintext + 16 | AES-256-GCM sealed payload (ciphertext ‖ 16-byte GCM tag) |

- Total length = **798 + plaintext length**; anything shorter than 798 is
  rejected as truncated.
- The AES-256 key is the ML-KEM-512 shared secret used directly (uniform
  per FIPS 203, no KDF), fresh per message.

### 2.4 Envelope v4 (`0x04`, ml-kem-1024)

| Offset | Length         | Field                                                     |
| ------ | -------------- | --------------------------------------------------------- |
| 0      | 1              | Format version byte, `0x04`                               |
| 1      | 1              | Algorithm header id (`ml-kem-1024` = `0x04`)              |
| 2      | 1568           | ML-KEM-1024 ciphertext (FIPS 203 encapsulation)           |
| 1570   | 12             | AES-GCM nonce (random per message)                        |
| 1582   | plaintext + 16 | AES-256-GCM sealed payload (ciphertext ‖ 16-byte GCM tag) |

- Total length = **1598 + plaintext length**; anything shorter than 1598 is
  rejected as truncated.
- The AES-256 key is the ML-KEM-1024 shared secret used directly (uniform
  per FIPS 203, no KDF), fresh per message.

### 2.5 Caller-supplied associated data (all one-shot versions)

`pqc.encrypt` and `pqc.decrypt` accept an optional `aad` byte string. It changes
**no field and no length** of any envelope above:

- The AES-GCM additional authenticated data is the 2-byte header followed by the
  caller's bytes: `version ‖ headerId ‖ aad`. No length prefix or separator is
  needed, because the header has a fixed length.
- **The `aad` is never stored in the envelope.** The decrypting side must supply
  the same bytes, rebuilt from its own context (record id, recipient id, schema
  version), never read from the ciphertext.
- An absent or empty `aad` makes the additional data the header alone, so the
  output is byte-for-byte what was produced before the option existed. Every
  golden vector (§8) is of this form.
- A different, missing or unexpected `aad` fails the GCM tag and is reported as
  `DECRYPTION_FAILED`, indistinguishable from tampering. An envelope does not
  say whether it was sealed with an `aad`.
- `aad` is authenticated, not encrypted: it protects the association between a
  ciphertext and its context, not the secrecy of that context. The SDK sets no
  length limit; a service that takes it from a request should bound it.

The streaming envelope (§9) does not accept an `aad`.

## 3. Signature (binary)

Output of `pqc.sign`: the raw signature exactly as the standard encodes it
(hedged/randomized signing) — for ML-DSA (FIPS 204), 2420 bytes for
ML-DSA-44, **3309 bytes** for ML-DSA-65, 4627 bytes for ML-DSA-87; for the
opt-in SLH-DSA-SHA2-128s (FIPS 205), 7856 bytes; for `mldsa65-ed25519`
(RFC 10073, §1.1), 3373 bytes. No SDK framing, no version byte — the
format is owned by the standard, not by this SDK. The optional signing
context (≤ 255 bytes) is _not_ embedded; callers transport it alongside the
message.

## 4. CLI files on disk

- `<name>.public.pqc` / `<name>.secret.pqc`: the §1 key token followed by a
  single `\n`, UTF-8. Secret files are written with mode `0600`.
- `pqc.config.json`: `{ "defaultAlgorithm": "ml-kem-768", "keysDir": "keys" }`
  — tool configuration, not cryptographic material; not covered by the
  stability guarantee beyond ordinary semver.

## 5. base64url encoding

Unpadded base64url (RFC 4648 §5, alphabet `A–Z a–z 0–9 - _`, no `=`). The
decoder is strict: it rejects invalid characters, impossible lengths
(`length % 4 === 1`), and **non-canonical trailing bits** (the unused bits of
the final group must be zero), so every byte sequence has exactly one valid
encoding.

## 6. Error contract (fail closed)

What today's parsers do with malformed or unknown input. This is normative
behavior. The key-token rows and the ciphertext rows for `ml-kem-768` and
`x-wing` are locked by tests (`encrypt.test.ts`, `encrypt-v2.test.ts`,
`golden-vectors*.test.ts`, `stream-mutations.test.ts`); the `ml-kem-512` and
`ml-kem-1024` ciphertext rows follow from the same code path but have no
dedicated header or cross-algorithm test yet:

| Input                                                                                                                                                                  | `PqcError` code          |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| Token without 4 segments or prefix ≠ `pqcv1`                                                                                                                           | `INVALID_SERIALIZED_KEY` |
| Token with unknown version prefix (e.g. `pqcv2`)                                                                                                                       | `INVALID_SERIALIZED_KEY` |
| Token with unknown algorithm segment                                                                                                                                   | `UNSUPPORTED_ALGORITHM`  |
| Token with unknown use segment                                                                                                                                         | `INVALID_SERIALIZED_KEY` |
| Token with invalid/non-canonical base64url                                                                                                                             | `INVALID_SERIALIZED_KEY` |
| Token with wrong decoded key length                                                                                                                                    | `INVALID_KEY`            |
| One-shot ciphertext shorter than its version's minimum (§2)                                                                                                            | `INVALID_CIPHERTEXT`     |
| One-shot ciphertext whose `(version, header id)` is not one of `(0x01, 0x01)` ml-kem-768, `(0x02, 0x02)` x-wing, `(0x03, 0x03)` ml-kem-512, `(0x04, 0x04)` ml-kem-1024 | `INVALID_CIPHERTEXT`     |
| One-shot ciphertext whose `(version, header id)` is valid but belongs to another algorithm than the decrypting key                                                     | `INVALID_CIPHERTEXT`     |
| Stream header shorter than `3 + KEM ciphertext` bytes (§9.2)                                                                                                           | `INVALID_CIPHERTEXT`     |
| Stream whose `(version, header id)` is not one of `(0x03, 0x01)` ml-kem-768, `(0x04, 0x02)` x-wing, `(0x05, 0x03)` ml-kem-512, `(0x06, 0x04)` ml-kem-1024              | `INVALID_CIPHERTEXT`     |
| Stream whose `(version, header id)` is valid but belongs to another algorithm than the decrypting key                                                                  | `INVALID_CIPHERTEXT`     |
| Stream chunk-size exponent `e` outside `0..=24` (§9.2)                                                                                                                 | `INVALID_CIPHERTEXT`     |
| `aad` that is not a usable `Uint8Array`, or `options` that is not an object, on one-shot `encrypt`/`decrypt` (§2.5)                                                    | `INVALID_AAD`            |
| Wrong, missing or unexpected `aad` on one-shot `decrypt` (GCM tag failure)                                                                                             | `DECRYPTION_FAILED`      |
| Tampered ciphertext / wrong key (GCM tag failure), one-shot or any stream chunk                                                                                        | `DECRYPTION_FAILED`      |
| Stream truncated (ends without a chunk that authenticates as final) or with trailing bytes after the final chunk (§9.3)                                                | `DECRYPTION_FAILED`      |

The header check is relative to the secret key in use: decryption accepts
only the one pair registered for the key's algorithm (one-shot:
`packages/core/src/algorithms.ts`, `envelopeVersion` / `headerId`; streaming:
`STREAM_ENVELOPE_VERSION` in `packages/core/src/stream.ts` plus the same
`headerId`). A v1 envelope offered to an `x-wing` key, or a v2 envelope
offered to an `ml-kem-768` key, fails fast with `INVALID_CIPHERTEXT`
(cross-version key confusion never reaches the KEM). Body tampering in any
version — KEM ciphertext (`ct_M` or `ct_X`), nonce, or sealed payload —
surfaces as `DECRYPTION_FAILED`, never a raw upstream error and never wrong
plaintext.

## 7. Forward compatibility

`pqcv1` tokens, the one-shot envelope versions `0x01`–`0x04` (§2) and the
streaming envelope versions `0x03`–`0x06` (§9) are the only formats this
parser understands.

**The one-shot and streaming version-byte ranges overlap**: `0x03` and `0x04`
each denote one one-shot and one streaming format. The **first two bytes —
version and header id — together identify the format**; the pair is unique
across all eight formats, while the version byte alone is not:

| Format    | KEM           | Byte 0 (version) | Byte 1 (header id) |
| --------- | ------------- | ---------------- | ------------------ |
| One-shot  | `ml-kem-768`  | `0x01`           | `0x01`             |
| One-shot  | `x-wing`      | `0x02`           | `0x02`             |
| One-shot  | `ml-kem-512`  | `0x03`           | `0x03`             |
| One-shot  | `ml-kem-1024` | `0x04`           | `0x04`             |
| Streaming | `ml-kem-768`  | `0x03`           | `0x01`             |
| Streaming | `x-wing`      | `0x04`           | `0x02`             |
| Streaming | `ml-kem-512`  | `0x05`           | `0x03`             |
| Streaming | `ml-kem-1024` | `0x06`           | `0x04`             |

`pqc.decrypt` and `pqc.decryptStream` each accept only their own format and
reject the other fail-closed with `INVALID_CIPHERTEXT`. An independent parser
that accepts both MUST dispatch on the (version, header id) pair — or know in
advance which format it is reading — never on the version byte alone.

The contract, already exercised once by the v1 → v2 addition:

- **v1 artifacts remain valid forever.** The v2-capable parser keeps
  accepting every v1 envelope and token (the golden vectors enforce this
  mechanically); `decrypt` discriminates on the leading version byte.
- A parser MUST reject unknown version markers with the exact codes above —
  it must never misparse newer data. Parsers that predate v2 (≤ 0.4.x)
  already reject v2 envelopes and `x-wing` tokens fail-closed this way;
  mixed-version fleets must upgrade readers before writers.
- Any future version MUST follow the same pattern: keep accepting every
  older artifact, reject unknown versions fail-closed.
- The `pqcv` string prefix and the leading version byte are the negotiation
  points; nothing else in either layout may be repurposed to signal versions.

## 8. Golden vectors

Three fixture files, each locking the layouts that existed when it was
generated:

- `packages/core/src/vectors/golden-serialization-v1.json` — key tokens for
  `ml-kem-768` and `ml-dsa-65`, a complete v1 ciphertext with its expected
  plaintext, and a signature with its message — all generated by the
  **published** `@pqc-sdk/core@0.3.8`. Exercised by
  `src/golden-vectors.test.ts`. Regenerator:
  `scripts/generate-golden-vectors.mjs`.
- `packages/core/src/vectors/golden-serialization-v2.json` — `x-wing` key
  tokens and a complete v2 ciphertext with its expected plaintext, generated
  by the `@pqc-sdk/core` build that introduced envelope v2 (0.4.x + the v2
  changeset). Exercised by `src/golden-vectors-v2.test.ts`. Regenerator:
  `scripts/generate-golden-vectors-v2.mjs`.
- `packages/core/src/vectors/golden-serialization-streaming.json` — key
  tokens and a complete streaming ciphertext (§9) for **both** KEMs
  (`ml-kem-768` version `0x03`, `x-wing` version `0x04`), generated by the
  `@pqc-sdk/core` build that introduced the streaming envelope. Uses a small `chunkSize` (8
  bytes) so the fixture stays compact while still exercising multiple
  chunks. Exercised by `src/golden-vectors-streaming.test.ts`. Regenerator:
  `scripts/generate-golden-vectors-streaming.mjs` (imports
  `dist/stream.js` directly — see the script's own comment for why).

In all three files the key material derives from the fixed seeds recorded
in the file; ciphertext/signature bytes are inherently non-reproducible and
are themselves the committed artifact. The tests deserialize and _use_ them
on every CI run.

To regenerate after a deliberate format change:
`pnpm --filter @pqc-sdk/core build && node scripts/generate-golden-vectors.mjs`
(and/or `generate-golden-vectors-v2.mjs` / `generate-golden-vectors-streaming.mjs`)
from `packages/core`. Regenerating an **existing** fixture is only
legitimate alongside a major version bump acknowledged in the PR
description; **adding** a new fixture file for a new additive version (as
v2 and streaming both did) leaves the older files byte-identical and ships
as a minor.

## 9. Streaming envelope (binary)

Output of `pqc.encryptStream`: an
`AsyncIterable<Uint8Array>` whose concatenated bytes form the layout below.
Multi-GB payloads can be processed without holding them fully in memory.
**Independent of
§2's one-shot envelopes**: `pqc.encrypt`/`pqc.decrypt` neither produce nor
accept these bytes, and vice versa; v1/v2 stay byte-identical forever.

### 9.1 Version bytes

One version byte per KEM. These values are **not disjoint from §2's**:
`0x03` and `0x04` are also the one-shot versions of `ml-kem-512` and
`ml-kem-1024`. Formats are distinguished by the first two bytes (version,
header id), which are unique across all eight formats — see §7 for the full
table.

| Version byte | KEM           | Header id |
| ------------ | ------------- | --------- |
| `0x03`       | `ml-kem-768`  | `0x01`    |
| `0x04`       | `x-wing`      | `0x02`    |
| `0x05`       | `ml-kem-512`  | `0x03`    |
| `0x06`       | `ml-kem-1024` | `0x04`    |

**Recorded consequence of this choice** (2026-07-22 proposal review): coupling
envelope-shape to KEM means every future KEM costs **two** version bytes, not
one — a one-shot id and a streaming id. That's fine at KEM count 2. If the
number of supported KEMs ever grows past a handful, a future format revision
may need to decouple envelope-shape from KEM (e.g. a single "streaming"
version byte with the KEM carried only in the header id, as the header id
already does today for one-shot). Documented now as a recorded decision with
a known scaling limit, not something a future contributor rediscovers by
accident.

**Known limit — overlapping version bytes** (recorded 2026-09-28): when
`ml-kem-512` and `ml-kem-1024` were added, their one-shot versions took
`0x03`/`0x04`, which streaming already used. The bytes are frozen by the
golden vectors, so the overlap stays; the (version, header id) pair remains
unique, and that pair — not the version byte alone — is the format
discriminator (§7).

### 9.2 Header (fixed, once per stream)

| Offset | Length                   | Field                                                                                                   |
| ------ | ------------------------ | ------------------------------------------------------------------------------------------------------- |
| 0      | 1                        | Version byte: `0x03`–`0x06` (§9.1)                                                                      |
| 1      | 1                        | Algorithm header id: `0x01`–`0x04`, same values as §2 and §9.1                                          |
| 2      | 1                        | Chunk-size exponent `e`: chunk size = 2^e plaintext bytes                                               |
| 3      | 768 / 1088 / 1568 / 1120 | KEM ciphertext (ml-kem-512 / ml-kem-768 / ml-kem-1024 / x-wing), same encoding as the one-shot envelope |

`e` MUST be in `0..=24` inclusive (1 byte..16 MiB plaintext per chunk); `e`
outside that range is rejected as `INVALID_CIPHERTEXT` before any
cryptographic work. There is no floor beyond `0` — unlike the ceiling, a
minimum chunk size is not a cryptographic requirement (the nonce scheme in
§9.3 is sound at any positive chunk size), only a usability guardrail, and
one that would conflict with using a small `e` for compact golden-vector
fixtures (§8). The default `e` used by `pqc.encryptStream` is `16`
(64 KiB, matching age's STREAM default) — "safe defaults always" is
satisfied by the default, not by restricting the advanced option. No random
nonce field is stored
here (unlike §2's one-shot envelope) — chunk nonces are fully deterministic
from position (§9.3), and the KEM shared secret is fresh per stream
(a new `encapsulate()` per `encryptStream` call), so there is no reuse risk
for header randomness to defend against.

### 9.3 Chunk framing

For chunk index `i` (0-based, `bigint`, starting at 0) with plaintext `P_i`:

- **Nonce** (12 bytes): `BE88(i) ‖ flag` — an 11-byte big-endian encoding of
  `i`, followed by a 1-byte flag: `0x00` for every chunk except the last,
  which gets `0x01`. This is age's STREAM nonce
  (`github.com/C2SP/C2SP/blob/main/age.md`, "Payload"), adopted verbatim.
- **AAD**: the 3-byte header (`version ‖ headerId ‖ e`, §9.2) — identical on
  every chunk, so tampering with the declared parameters breaks
  authentication on chunk 0 immediately.
- **Ciphertext**: `AES-256-GCM(key = KEM shared secret, nonce, aad).seal(P_i)`
  → `len(P_i) + 16` bytes (16-byte GCM tag).

Non-final chunks MUST be exactly `2^e` plaintext bytes on the wire
(`2^e + 16` bytes); the final chunk is `0` to `2^e` plaintext bytes
(`16` to `2^e + 16` wire bytes). There is no explicit chunk-count or length
field — a decoder infers chunk boundaries from how many bytes a read
returns (Tink's "non-final segments are max length" rule).

**Decoding is not simply "trust the flag."** The flag is never transmitted
separately — it only exists inside a nonce a decoder must itself choose
before attempting decryption, so a decoder reading exactly `2^e + 16` bytes
with no more input immediately following cannot tell, from length alone,
whether it has a genuine full-size final chunk or a truncated non-final one
(both produce the same byte count). The normative decode algorithm resolves
this the only safe way — by attempting decryption, not by guessing from
length:

1. Read up to `2^e + 16` bytes. If the source is exhausted before that many
   bytes are available, this is unambiguously the final chunk (nothing else
   could still be missing): decrypt with `flag = 0x01`. Failure at this step
   is `DECRYPTION_FAILED` — the stream is truncated or tampered.
2. If exactly `2^e + 16` bytes were read, first attempt decryption with
   `flag = 0x00` (the common case: this chunk is non-final).
   - **Success** → yield the plaintext, advance to chunk `i+1`, and repeat
     from step 1. If step 1 later finds the source _already_ exhausted
     (zero further bytes) despite the most recent chunk having decrypted as
     non-final, that is truncation: `DECRYPTION_FAILED` — a stream may only
     end after a chunk that authenticated with `flag = 0x01`.
   - **Failure** → attempt decryption of the _same_ `2^e + 16` bytes with
     `flag = 0x01` (this chunk may genuinely be a full-size final chunk).
     Success → yield the plaintext, then read one more byte to confirm the
     source is truly exhausted; any further byte is trailing data appended
     after a legitimate stream end and is rejected as `DECRYPTION_FAILED`
     (an extension attack). Failure of both attempts → `DECRYPTION_FAILED`.

Every failure path above surfaces as `DECRYPTION_FAILED`, never a raw
upstream error; callers receive the documented `DECRYPTION_FAILED` code.

**Incremental-release property.** `pqc.decryptStream` yields each plaintext
chunk as soon as that specific chunk authenticates — each yielded chunk is
genuinely authentic on its own, but "the whole plaintext is authentic and
complete" is signaled only by the async iterable finishing without
throwing, never by any individual yield. A truncated stream can yield one or
more genuine prefix chunks before the iterable throws (see the decode
algorithm above: a chunk that authenticates with `flag = 0x00` is real
output, emitted before its successor is even read). Consumers writing
decrypted output anywhere observable (a file, a socket) must treat that
output as provisional until the iterable completes cleanly. This is
structural to streaming/online AEAD, not a shortcut specific to this
implementation — age has the same property.

### 9.4 Overhead

- Per chunk: 16 bytes (GCM tag) — ≈0.024% at the 64 KiB default.
- Per stream (once): 3-byte header + KEM ciphertext (1088 B `ml-kem-768`,
  1120 B `x-wing`).

### 9.5 Maximum stream size

Not bounded by the cryptography in any practical sense: the 11-byte counter
gives a `2^88` chunk-index space, and — unlike constructions with a
long-lived master key — the AES-256-GCM key here is never reused across
streams (a fresh KEM `encapsulate()` per `encryptStream` call), so there is
no "total bytes under one key" ceiling to manage. `pqc.encryptStream` throws
`STREAM_OVERFLOW` if the chunk index would exceed `2^88 - 1`, a purely
defensive bound never reachable by any realistic input. Operational ceilings
(e.g. the CLI's) are a CLI-level sanity check against operator mistakes, not a
cryptographic requirement of this format.
