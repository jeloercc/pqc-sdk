# FIPS 205 (SLH-DSA) — Conformance Matrix

**Object of assessment:** `@pqc-sdk/core` @ `0.12.2`, commit `c09fc59`, branch `main`
**Normative document:** FIPS 205, _Stateless Hash-Based Digital Signature Standard_
(NIST, 13 August 2024)
**Primitive provider:** `@noble/post-quantum@0.8.1` (exact pin since 2026-12-24; provider line references below are to `0.8.0`) — exports all 12 parameter
sets; the SDK registers **one**, `slh_dsa_sha2_128s`. Since 2026-12-20 that set resolves to
a copy of the provider's `slh-dsa.ts` vendored into `packages/core/src/vendor/slh-dsa/` with
two FIPS 205 corrections (§1.3, §3.14); until then it was imported unmodified. Hashing runs on
`@noble/hashes@2.5.1`, which the provider pins exactly and `@pqc-sdk/core` now pins too
(§3.13; `2.5.0` until 2026-12-24)
**Assessment dates:** 2026-09-08 (registry pass — Phase 1); 2026-09-09 (scope-decision
recording — see §1.3, §4.3); 2026-12-03 (rationale re-check against `@pqc-sdk/core` @
`0.12.2`, commit `105ba27` — decision reopened, see §1.3, §4.3); 2026-12-05 (applicability
update for the opt-in registration of `slh-dsa-sha2-128s`, commit `46596b5` — see §1.3, §4.3);
2026-12-08 (determination pass over the 18 applicable rows against `@noble/post-quantum@0.7.1`
— superseded, see §3.12); 2026-12-17 (re-assessment of the same 18 rows against
`@noble/post-quantum@0.8.0` — see §3.12, §3.13, §4.3); 2026-12-20 (vendoring of
`slh-dsa.ts` and correction of F205-03 and F205-06 — see §3.14; `verify` returns `false`
for an oversized context, F205-14 — see §3.15, §4.3); 2026-12-28 (opt-in private-key
possession check, F205-05 — see §3.16, §4.3)
**Method:** requirements were extracted from the standard and mapped to the code surface that
governs them (registry pass). On 2026-12-17 each of the 18 rows that bear on the opt-in
SLH-DSA-SHA2-128s was re-read against the SDK and against the whole of `slh-dsa.js` in the
pinned provider (all 1,225 lines, SHA2 and SHAKE paths and the helper classes), because the
provider moved from 0.7.1 to 0.8.0 (#225), rewriting most of that file: every provider line
reference in this document is to 0.8.0. The `@noble/hashes` code the SHA2 path runs through
was read at the line level only for the sites named in §3.12. Result: 10 `CONFORMING`,
1 `CONFORMING (delegated)`, 4 `INDETERMINATE`, 3 `NONCONFORMING` (§4) — the same counts as
the 2026-12-08 pass, with the evidence behind F205-03 and F205-06 changed (§3.12). The 3
HashSLH-DSA rows stay `NOT APPLICABLE` because the SDK exposes the pure variant only.
**Since 2026-12-20** (§3.14) `slh-dsa.ts` is vendored and corrected: F205-03 is
`CONFORMING`, and F205-06 stays `NONCONFORMING` only for the floating-point sites in
`@noble/hashes`. The same day `verify` started returning `false` for an oversized context, so
F205-14 is `CONFORMING` (§3.15). **Since 2026-12-28** an opt-in regeneration check makes
F205-05 `CONFORMING` (§3.16). Counts now: 13 `CONFORMING`, 1 `CONFORMING (delegated)`,
3 `INDETERMINATE`, 1 `NONCONFORMING`. **This is a self-assessment; it is not a claim of FIPS
205 conformance** — one row is `NONCONFORMING`, three are `INDETERMINATE`, and the set stays
out of `FIPS_ALGORITHMS`.

---

## 1. Scope and reading instructions

This matrix registers the normative content of FIPS 205 that would bear on an SLH-DSA
surface in `packages/core`. It is the FIPS 205 counterpart of
`docs/compliance/FIPS-203-MATRIX.md` and `FIPS-204-MATRIX.md`, and uses the same eight
columns, the same status vocabulary, and the same evidence discipline. Row identifiers use
the `F205-` prefix.

> **Read this before the table.** Until 2026-12-05 there was no SLH-DSA implementation to
> assess and no row had a conformity state. Since then one parameter set, SLH-DSA-SHA2-128s,
> is registered as an explicit opt-in, and on 2026-12-08 the 18 rows that bear on it were
> assessed (§3.12). Since the corrections of 2026-12-20 and 2026-12-28 (§3.14–§3.16) **one is
> `NONCONFORMING`** (F205-06, for the hash library's sites only) and three are `INDETERMINATE`,
> so nothing in this document is a claim of FIPS 205 conformance. Passing
> NIST ACVP known-answer tests is not a determination under this matrix. The scope decision
> recorded on 2026-09-09 and reopened on 2026-12-03 is kept in §1.3 for its history.

Quotations are copied verbatim from the standard. Where a requirement is too long to quote
whole, the operative fragment — the `shall`/`should` and its immediate context — is quoted
and the remainder referenced by section number. No requirement is paraphrased into the
Quote column.

### 1.1 Keyword semantics

FIPS 205 §2.1 defines `shall` and `should` identically to FIPS 203 and FIPS 204:

> `shall` — Used to indicate a requirement of this standard.
> `should` — Used to indicate a strong recommendation but not a requirement of this
> standard. Ignoring the recommendation could lead to undesirable results.

`must` is **not** defined by FIPS 205, yet appears in normative-sounding positions — §3.2
("Care must be taken to protect implementations against attacks") and §10.2 ("the hash or
XOF of the content to be signed must be computed within a FIPS 140-validated cryptographic
module"). Statements resting solely on an undefined `must` carry `MUST (undefined)` in the
_Normative Force_ column and are **not** treated as discharged or as breached. Same Class M
treatment as the other two matrices.

### 1.2 Status vocabulary

Identical to `FIPS-204-MATRIX.md` §1.2:

| Status                     | Meaning                                                                                                                         |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| **CONFORMING**             | Requirement is applicable, satisfied, and supported by objective evidence in this repository.                                   |
| **CONFORMING (delegated)** | Requirement is satisfied by the pinned provider, verified by source inspection, but not guarded by any test in this repository. |
| **PARTIALLY CONFORMING**   | Satisfied for part of the declared scope only.                                                                                  |
| **NONCONFORMING**          | Applicable requirement demonstrably not satisfied.                                                                              |
| **INDETERMINATE**          | Applicability or satisfaction cannot be settled from the evidence available in this pass.                                       |
| **NOT EVALUATED**          | Applicable, but no determination has been attempted yet.                                                                        |
| **NOT APPLICABLE**         | Requirement addresses a construct this SDK does not implement or expose.                                                        |

Until 2026-12-05 every row here was `NOT APPLICABLE`, on the last definition. Since the
opt-in registration of SLH-DSA-SHA2-128s, the 18 rows that bear on that parameter set were
`NOT EVALUATED` until the 2026-12-08 pass (§3.12) gave each a state. The 3 HashSLH-DSA rows (F205-16 … F205-18) stay `NOT APPLICABLE`, the same
treatment given to the HashML-DSA rows in `FIPS-204-MATRIX.md` §3.9: the SDK exposes the
pure variant only.

`NOT EVALUATED` means "applicable, and no determination has been attempted yet", **not**
"conforming"; no row carries it after 2026-12-08. Passing the NIST ACVP known-answer tests does not settle any row: the
floating-point findings in the other two matrices passed their KATs the entire time.

### 1.3 Boundary of responsibility — one opt-in parameter set

Verified against the code, not assumed (re-checked 2026-12-17 at commit `c09fc59`):

| Surface                                      | State                                                                                                                                                                                                            |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SignatureAlgorithm` (`types.ts:26`)         | `'ml-dsa-44' \| 'ml-dsa-65' \| 'ml-dsa-87' \| 'slh-dsa-sha2-128s' \| 'mldsa65-ed25519'`                                                                                                                          |
| `SIGNATURE_ALGORITHMS` (`algorithms.ts:144`) | five entries; `slh-dsa-sha2-128s` at `algorithms.ts:175`                                                                                                                                                         |
| `SUPPORTED_ALGORITHMS` (`index.ts:70`)       | includes `slh-dsa-sha2-128s` (`index.ts:77`)                                                                                                                                                                     |
| `FIPS_ALGORITHMS` (`index.ts:108`)           | ML-KEM and ML-DSA only — `slh-dsa-sha2-128s` deliberately **not** listed (one row `NONCONFORMING`, three `INDETERMINATE`; §3.14–§3.16)                                                                           |
| Import of SLH-DSA                            | `slh_dsa_sha2_128s` only, from the vendored `./vendor/slh-dsa/slh-dsa.js` (`algorithms.ts:30`) since 2026-12-20, previously `@noble/post-quantum/slh-dsa.js` unmodified; no other parameter set, no `.prehash()` |
| Default algorithm                            | unchanged — `pqc.keys.generate()` returns X-Wing; `ml-dsa-65` remains the recommended signing algorithm                                                                                                          |

The SDK exposes SLH-DSA-SHA2-128s only when a caller asks for it by name. Provider
availability alone still does not make any of the other 11 parameter sets part of the
SDK's supported surface.

**The provider, by contrast, implements SLH-DSA completely** — all 12 parameter sets of
Table 2, plus `.prehash()` on each (§3.9). That asymmetry is the single most important fact
in this document, and it cuts the way the other matrices already record: **availability in
the provider is availability only, never conformance.** Registering a parameter set would
require its own row-by-row determination against this matrix, exactly as
`FIPS-204-MATRIX.md` §3.1 requires for ML-DSA-44 and ML-DSA-87.

**Since 2026-12-20 this boundary has moved** (§3.14): the provider's `slh-dsa.ts`, with its
0.8.0 `utils.ts`, is vendored into `packages/core/src/vendor/slh-dsa/` and modified, so the
SLH-DSA code is in **repository scope** and correctable here, like ML-KEM and ML-DSA.
`@noble/hashes`, which it calls, is not vendored and stays Provider-scope.
`algorithms.ts:21-27` records why, and `vendor/slh-dsa/NOTICE.md` the provenance and the
modifications. The rest of this paragraph records the boundary as it stood before.

Until 2026-12-20 SLH-DSA-SHA2-128s was registered straight from the npm package, so it was **Provider-scope**:
`dist` imports `@noble/post-quantum` as an external runtime import, consumers execute their
own registry-resolved copy, and no patch in this repository would reach it. That differs
from the other two algorithm families — both ML-KEM (`packages/core/src/vendor/ml-kem/`) and
ML-DSA (`packages/core/src/vendor/ml-dsa/`) are vendored and modified, as `SECURITY.md`
states. The choice is recorded at `algorithms.ts:21-22`: no FIPS 205 correction has been
identified that would require vendoring (a statement that predates the findings in §3.12). If evaluating a row finds one, vendoring becomes
the way to make it correctable here (§4.2 item 6).

**Scope decision, recorded 2026-09-09.** Everything above establishes that SLH-DSA is
absent from the code; this paragraph and the two after it record _why it stays that way_,
so the absence reads as a decision rather than an unexamined gap. Three factors, in the
order that matters for a consumer deciding whether this SDK fits their case:

1. **Signature size.** Per FIPS 205 Table 2 (§3.11 below, re-verified against the published
   PDF for this entry rather than carried over from memory): SLH-DSA signatures range from
   7,856 bytes (SLH-DSA-128s, security category 1) to 49,856 bytes (SLH-DSA-256f, category 5) — 2.4× to 15× the 3,309-byte ML-DSA-65 signature registered in
   `FIPS-204-MATRIX.md` §3.1.
2. **Pure-JS signing cost** (corrected 2026-12-03). SLH-DSA is built on SPHINCS+: WOTS+
   one-time-signature chains, a FORS few-time-signature forest, and a hypertree of Merkle
   trees, all constructed from repeated hash-function calls, with no native acceleration in
   this SDK or in `@noble/post-quantum`. The cost falls on **signing**: the 2026-09-09
   wording ("per signing or verification operation") overstated verification, which is in
   the same order of magnitude as ML-DSA-65. Indicative single-run timings with the pinned
   provider as it was on 2026-12-03 (`@noble/post-quantum@0.7.1`, Node 26.13, Intel Core i7-7700HQ,
   1 KiB message; not re-measured against 0.8.0, which rewrote the signing code):

   | Algorithm         | Sign (ms) | Verify (ms) |
   | ----------------- | --------- | ----------- |
   | ML-DSA-65         | ≈ 7.5     | ≈ 1.9       |
   | SLH-DSA-SHA2-128s | ≈ 2,360   | ≈ 2.7       |
   | SLH-DSA-SHA2-128f | ≈ 113     | ≈ 7.2       |
   | SLH-DSA-SHA2-192s | ≈ 4,840   | ≈ 4.4       |
   | SLH-DSA-SHA2-256f | ≈ 556     | ≈ 12.0      |

   The SHAKE parameter sets measured about 6× slower than their SHA2 counterparts with this
   provider. These are not CI benchmark results and were not measured on Workers, Deno or
   Hermes; a multi-second synchronous sign is the constraint to cost on those runtimes.

3. **Use-case fit** (revised 2026-12-03). SLH-DSA's security rests on hash-function
   properties alone, making it a structurally independent hedge against a cryptanalytic
   break in the lattice assumptions ML-KEM and ML-DSA both rely on. That is exactly why NIST
   standardized it alongside, not instead of, the lattice schemes. The 2026-09-09 entry
   treated that hedge as relevant only to firmware signing and long-lived roots of trust.
   That premise no longer holds as written: on 2026-12-02 the ONCD, NSA and CISA issued a
   joint statement calling for an expedited transition to post-quantum cryptography, and
   public reports the same week describe a theoretical quantum algorithm against
   structured-lattice problems of the kind ML-KEM and ML-DSA rely on. Those reports state no
   practical effect today, and this repository has not assessed the underlying work.
   What they do expose is an asymmetry in this SDK: encryption defaults to the X-Wing hybrid,
   but **every signature this SDK produces depends on ML-DSA alone** — there is no
   hash-based or classical alternative to fall back on. (A classical component would not
   hedge a _quantum_ lattice attack in any case: an adversary able to run one can also
   break X25519/Ed25519 with Shor's algorithm. Only a hash-based scheme hedges that case.)

**ML-DSA-65 is the recommended signature algorithm in this SDK.** A consumer with a
genuine SLH-DSA requirement — a long-lived root of trust, or a regulatory mandate naming
it specifically — likely needs a CMVP-validated cryptographic module rather than a
self-assessed pure-JS library; see `README.md`'s "How this is verified" section and
`SECURITY.md` for exactly what "self-assessed" means for this project. Recorded in
`README.md` and `SECURITY.md` as of this same date, with the same reasoning.

**This decision is reopenable, not permanent, and the registry below is what makes that
credible.** All 21 rows stay `NOT APPLICABLE` — this is a scope decision about _why_ the
absence continues, not a change to any row's status, and not a conformity claim of any
kind. If a consumer presents a concrete use case this positioning doesn't fit, the entry
conditions in §4.2 are the complete, unchanged starting point for reopening it: this
matrix's applicability registry was built precisely so that adding SLH-DSA later starts
from a complete list rather than from scratch, and today's decision does not shorten that
list or make it stale.

**Reopened, 2026-12-03.** Factor 1 (size) stands. Factor 2 is corrected above: the
performance cost is a signing cost, not a verification cost. Factor 3 no longer supports
indefinite exclusion. The decision is therefore reopened rather than reaffirmed. The
direction under consideration is a narrow, explicit opt-in — a single SHA2 small-signature
set (SLH-DSA-SHA2-128s) for signatures that must stay verifiable for years, where signing is
rare and verification frequent — with ML-DSA-65 remaining the recommended general-purpose
signature algorithm and no change to any default. Until a parameter set is registered,
nothing in this matrix changes status: all 21 rows remain `NOT APPLICABLE`, and §4.2 is the
work any registration must complete first.

**Registered as an opt-in, 2026-12-05.** SLH-DSA-SHA2-128s is now registered
(`slh-dsa-sha2-128s`, commit `46596b5`) exactly in the direction above: an explicit opt-in,
no default change, `ml-dsa-65` still the recommended signature algorithm. Signing is hedged —
a fresh 16-byte `addrnd` per signature, drawn through the same RBG boundary that reports
`RBG_FAILURE` (`sign.ts:114`). Known-answer tests use one SHA2-128s group each from the pinned
NIST ACVP-Server keyGen, sigVer and hedged sigGen public samples. That is assurance evidence,
not a determination: the 18 rows bearing on this set move from `NOT APPLICABLE` to
`NOT EVALUATED`, and the set is kept out of `FIPS_ALGORITHMS` until they are assessed. §4.2
items 2–6 are the remaining work.

### 1.4 Structural differences from FIPS 203 and FIPS 204

Registered so a later phase does not force a mapping onto the other two matrices:

| Area                            | FIPS 203              | FIPS 204                     | FIPS 205                                                            |
| ------------------------------- | --------------------- | ---------------------------- | ------------------------------------------------------------------- |
| Additional-requirements section | §3.3                  | §3.6 (4 subsections)         | **§3.1**, with §3.2 as explicitly non-normative considerations      |
| Random values per keygen        | one seed              | one seed 𝜉                   | **three**: SK.seed, SK.prf, PK.seed (F205-01)                       |
| RBG strength                    | fixed per param set   | fixed, plus a dual threshold | **parametric: 8𝑛 bits**, 𝑛 ∈ {16, 24, 32} (F205-02)                 |
| Destruction duty                | intermediates         | + verification intermediates | + **"local copies of the inputs"** (F205-03)                        |
| Key checks                      | §7.2/§7.3 input check | `shall return false`         | **SP 800-89 assurance**: 2𝑛-byte pk, 4𝑛-byte sk + PK.root recompute |
| Component reuse                 | K-PKE `shall not`     | —                            | WOTS+/XMSS/FORS/hypertree **`should not`** be exposed (F205-08)     |
| Verify context check            | —                     | not separately stated        | Alg. 24/25 **`return false`**, vs `⊥` in Alg. 22/23 (F205-13/14)    |
| Parameter sets                  | 3                     | 3                            | **12** (SHA2/SHAKE × 128/192/256 × s/f)                             |

---

## 2. Compliance matrix

| Req ID      | FIPS 205 Quote                                                                                                                                                                                                                               | Section               | Normative Force      | Applicability                                                                                    | SDK Component                                                                           | Evidence Required                                                                                        | Current Status                                        |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------- | -------------------- | ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| **F205-01** | "For each invocation of key generation, each of these values shall be a fresh (i.e., not previously used) random value generated using an approved random bit generator (RBG), as prescribed in SP 800-90A, SP 800-90B, and SP 800-90C"      | §3.1                  | SHALL                | Applicable — `slh-dsa-sha2-128s` key generation                                                  | `keys.ts` (`generate`) + provider `slh_dsa_sha2_128s.keygen`                            | Three fresh values per invocation (SK.seed, SK.prf, PK.seed), from an RBG validated under SP 800-90A/B/C | **INDETERMINATE** — see §3.12                         |
| **F205-02** | "Moreover, the RBG used shall have a security strength of at least 8𝑛 bits."                                                                                                                                                                 | §3.1                  | SHALL                | Applicable — 𝑛 = 16 for SHA2-128s, so at least 128 bits                                          | Host RBG — outside repository control                                                   | Documented host security strength ≥ 128/192/256 bits for 𝑛 = 16/24/32                                    | **INDETERMINATE** — see §3.12                         |
| **F205-03** | "implementations of SLH-DSA shall ensure that any local copies of the inputs and any potentially sensitive intermediate data are destroyed as soon as they are no longer needed."                                                            | §3.1                  | SHALL                | Applicable — SHA2-128s keygen, signing and verification paths                                    | Vendored `slh-dsa.ts` + SDK-held inputs (`sign.ts`)                                     | Zeroization on keygen, signing **and verification**, covering local copies of message/signature/pk       | **CONFORMING** — see §3.14                            |
| **F205-04** | "In the case of SLH-DSA, where public-key validation is required, implementations shall verify that the public key is 2𝑛 bytes in length."                                                                                                   | §3.1                  | SHALL                | Applicable — SHA2-128s public keys (2𝑛 = 32 bytes)                                               | `algorithms.ts` (`requireKey`), `sign.ts` (`verify`)                                    | Public key length checked as exactly 2𝑛 bytes for the parameter set                                      | **CONFORMING** — see §3.12                            |
| **F205-05** | "the owner of the private key shall check that the private key is 4𝑛 bytes in length and shall use SK.seed and PK.seed to recompute PK.root and compare the newly generated value with the value in the private key"                         | §3.1                  | SHALL                | Applicable to SHA2-128s secret keys (4𝑛 = 64 bytes); conditional on regeneration-based assurance | `checkSecretKey` (`check-secret-key.ts`), opt-in, also `pqc.keys.checkSecretKey`        | A regeneration check: 4𝑛-byte length, PK.root recomputed and compared                                    | **CONFORMING** — opt-in regeneration check, see §3.16 |
| **F205-06** | "Implementations of SLH-DSA shall not use floating-point arithmetic, as rounding errors in floating point operations may lead to incorrect results in some cases."                                                                           | §3.1                  | SHALL                | Applicable — SHA2-128s code path (vendored SLH-DSA and `@noble/hashes`)                          | Vendored `slh-dsa.ts`; `@noble/hashes` (provider)                                       | Integer-only implementation throughout, including `gen_len2` (Algorithm 1)                               | **NONCONFORMING** (hash library only) — see §3.14     |
| **F205-07** | "it is recommended that this value be precomputed. For all parameter sets in this standard, 𝑙𝑒𝑛2 is 3."                                                                                                                                      | §3.1                  | Recommendation       | Applicable — SHA2-128s code path in the provider                                                 | Vendored `slh-dsa.ts:322` (unchanged from upstream; `slh-dsa.js:116` before 2026-12-20) | `len2` precomputed rather than derived at runtime by Algorithm 1                                         | **CONFORMING (delegated)** — see §3.12                |
| **F205-08** | "As WOTS+, XMSS, FORS, and hypertree signature schemes are not approved for use as stand-alone signature schemes, cryptographic modules should not make interfaces to these components available to applications."                           | §3.2                  | SHOULD NOT           | Applicable — SHA2-128s is exposed through `@pqc-sdk/core`                                        | `index.ts` export map                                                                   | No WOTS+/XMSS/FORS/hypertree entry point reachable from `@pqc-sdk/core`                                  | **CONFORMING** — see §3.12                            |
| **F205-09** | "Care must be taken to protect implementations against attacks, such as side-channel attacks or fault attacks"                                                                                                                               | §3.2                  | MUST (undefined)     | Applicable — SHA2-128s code path in the provider                                                 | Provider internals                                                                      | Interpretation of the undefined keyword is open; §3.2 is explicitly non-normative                        | **INDETERMINATE** — see §3.12                         |
| **F205-10** | "Other than for testing purposes, the interfaces for key generation and signature generation specified in this section should not be made available to applications, as any random values … shall be generated by the cryptographic module." | §9 (preamble)         | SHOULD NOT + SHALL   | Applicable — SHA2-128s keygen and signing are exposed                                            | `index.ts` export map; cf. `keys.ts:112` for the ML-DSA analogue                        | Derandomized `slh_keygen_internal` / `slh_sign_internal` absent from the package export map              | **CONFORMING** — see §3.12                            |
| **F205-11** | "4: if SK.seed = NULL or SK.prf = NULL or PK.seed = NULL then / 5: return ⊥ ▷ return an error indication if random bit generation failed"                                                                                                    | §10.1, Alg. 21        | Definitional         | Applicable — SHA2-128s key generation                                                            | `keys.ts` (`generate`)                                                                  | RBG failure during key generation produces an error indication and yields no key                         | **CONFORMING** — see §3.12                            |
| **F205-12** | "5: if 𝑎𝑑𝑑𝑟𝑛𝑑 = NULL then / 6: return ⊥ ▷ return an error indication if random bit generation failed"                                                                                                                                        | §10.2, Alg. 22 & 23   | Definitional         | Applicable — SHA2-128s signing                                                                   | `sign.ts` (`sign`, `sampleRandomness`)                                                  | RBG failure during signing produces an error indication and yields no signature                          | **CONFORMING** — see §3.12                            |
| **F205-13** | "1: if \|𝑐𝑡𝑥\| > 255 then / 2: return ⊥ ▷ return an error indication if the context string is too long"                                                                                                                                      | §10.2, Alg. 22 & 23   | Definitional         | Applicable — SHA2-128s signing                                                                   | `sign.ts:13` (`MAX_CONTEXT_LENGTH`), shared with ML-DSA                                 | Contexts over 255 bytes refused on signing with a documented `PqcError`                                  | **CONFORMING** — see §3.12                            |
| **F205-14** | "1: if \|𝑐𝑡𝑥\| > 255 then / 2: return false"                                                                                                                                                                                                 | §10.3, Alg. 24 & 25   | Definitional         | Applicable — SHA2-128s verification                                                              | `sign.ts` (`verify`)                                                                    | Oversized context on **verify** returns `false`, not an error — asymmetric with Alg. 22/23               | **CONFORMING** — see §3.15                            |
| **F205-15** | "If the default hedged variant of slh_sign_internal is used, the 𝑛-byte random value 𝑎𝑑𝑑𝑟𝑛𝑑 shall be generated by the cryptographic module that runs slh_sign_internal."                                                                     | §10.2                 | SHALL                | Applicable — SHA2-128s hedged signing                                                            | `sign.ts:105-130` + provider `sign`                                                     | `addrnd` sampled inside the module, never accepted from callers on a production path                     | **CONFORMING** — see §3.12                            |
| **F205-16** | "In the case of hash_slh_sign, the hash or XOF of the content to be signed must be computed within a FIPS 140-validated cryptographic module"                                                                                                | §10.2                 | MUST (undefined)     | Not applicable — no HashSLH-DSA surface                                                          | Provider `.prehash()` — present, unreferenced by this SDK                               | —                                                                                                        | **NOT APPLICABLE** — see §3.9                         |
| **F205-17** | "the digest that is signed needs to be generated using an approved hash function or XOF … that provides at least 8𝑛 bits of classical security strength against both collision and second preimage attacks"                                  | §10.2                 | Undefined ("needs")  | Not applicable — no HashSLH-DSA surface                                                          | Provider `.prehash(hash)` — caller-selected hash                                        | —                                                                                                        | **NOT APPLICABLE** — see §3.9                         |
| **F205-18** | "a single key pair may be used for both pure and pre-hash signatures, it is recommended that each key pair only be used for one version or the other."                                                                                       | §10.2                 | MAY + Recommendation | Not applicable — SDK exposes the pure variant only                                               | `keys.ts` (`generate`)                                                                  | —                                                                                                        | **NOT APPLICABLE** — see §3.9                         |
| **F205-19** | "In general, the pure version is preferred."                                                                                                                                                                                                 | §10.2                 | Recommendation       | Applicable — the pure variant is the only one exposed                                            | `sign.ts`                                                                               | If both variants are offered, the pure one is the default                                                | **CONFORMING** — see §3.12                            |
| **F205-20** | "2: 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ← 𝑎𝑑𝑑𝑟𝑛𝑑 ▷ substitute 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ← PK.seed for the deterministic variant" + "skip lines 4 through 7 for the deterministic variant"                                                                                                | §9.2 Alg. 19; Alg. 22 | Definitional         | Applicable — SHA2-128s signing                                                                   | `types.ts` (`SignatureOptions`) + `sign.ts`                                             | Which variant(s) the public API can reach, and whether a caller can select the deterministic one         | **CONFORMING** — see §3.12                            |
| **F205-21** | "The 12 parameter sets included in Table 2 were designed to meet certain security strength categories defined by NIST in its original Call for Proposals"                                                                                    | §11, Table 2          | Definitional         | Applicable — 1 of 12 registered (SLH-DSA-SHA2-128s)                                              | `types.ts:26`, `algorithms.ts:175` (`SIGNATURE_ALGORITHMS`)                             | Registry entry, exported type member, Table 2 pk/sig byte lengths, ACVP round-trip per set               | **CONFORMING** — see §3.12                            |

---

## 3. Registry notes

§3.1–§3.11 are the registry notes of 2026-09-08 to 2026-12-05. They record what was **read from
the standard** and what the code surface **is**, and keep their original wording, including
statements that a path is unexamined or that a row is not yet evaluated. **§3.12 supersedes
them** with the determinations of 2026-12-08.

### 3.1 F205-01, F205-02 — Randomness generation

Structurally different from both other standards, in two ways worth keeping separate.

**Three values, not one.** ML-KEM draws one 32-byte `m` per encapsulation; ML-DSA draws one
32-byte seed 𝜉 per keygen. SLH-DSA keygen draws **three** 𝑛-byte values — PK.seed, SK.seed
and SK.prf — and the `shall` on freshness and approval attaches to each of them individually
("each of these values shall be a fresh … random value").

**The strength threshold is parametric.** FIPS 203 and FIPS 204 state fixed bit counts per
parameter set. FIPS 205 states "at least 8𝑛 bits", with 𝑛 ∈ {16, 24, 32} per Table 2 — that
is, 128, 192 or 256 bits. A row for this requirement cannot be written without first fixing
which parameter sets are registered.

With SLH-DSA-SHA2-128s registered, 𝑛 = 16 and the threshold is 128 bits. Both rows are
expected to become `INDETERMINATE` rather than `CONFORMING` once evaluated, for the same
reason F203-12 and F204-02 are: the requirement constrains the _source_ of the
randomness, which is a property of the host runtime and not visible to this assessment.
`SECURITY.md` § "Randomness source" documents the per-runtime picture.

### 3.2 F205-03 — Destruction of sensitive data

**Broader than the FIPS 204 equivalent, which is itself broader than FIPS 203's.** The
progression is worth recording because it is easy to flatten:

- FIPS 203 §3.3 — intermediates of KeyGen/Encaps/Decaps.
- FIPS 204 §3.6.3 — the same, **plus** verification-side intermediates.
- FIPS 205 §3.1 — the same, **plus** "any local copies of **the inputs**".

That last clause reaches further than intermediates: the message, the signature and the
public key held by the caller-facing layer are themselves in scope on the verification path.
FIPS 205 gives the same rationale as FIPS 204 — bearer-token signatures, signatures over
confidential plaintext.

Note for a later phase: `FIPS-204-MATRIX.md` §3.5 records F204-10 as **NONCONFORMING
(provider-scope)** because `internal.verify` in `ml-dsa.js` contains zero `cleanBytes` calls.
The corresponding question for `slh-dsa.js` has **not** been asked here and must not be
assumed to have the same answer. (Asked and answered since: §3.12, §3.14.)

### 3.3 F205-04, F205-05 — Key checks

These derive from SP 800-89 rather than from the algorithm specification, and have no
counterpart in the other two matrices.

F205-04 (public key is 2𝑛 bytes) is the closest FIPS 205 analogue to FIPS 204 §3.6.2 — but
note it is **not** the same requirement. FIPS 204 prescribes the _manner_ of the response
("shall return false"); FIPS 205 §3.1 says only that the implementation "shall verify" the
length, leaving the response unspecified. A later phase must not import the `return false`
reading from F204-08 onto this row without re-reading §3.1.

F205-05 is an obligation on the **key owner**, not on the verifier, and it is conditional
("When the assurance of private key possession is obtained via regeneration"). It requires
two things: a 4𝑛-byte length check, and recomputing PK.root from SK.seed and PK.seed and
comparing it to the stored value. Until 2026-12-28 nothing in the SDK offered a
private-key-possession assurance surface; `checkSecretKey` now does (§3.16).

### 3.4 F205-06, F205-07 — Floating-point arithmetic

F205-06 is textually near-identical to FIPS 203 §3.3 and FIPS 204 §3.6.4, and §3.1 supplies
the same integer-only construction: "ordinary integer division 𝑥/𝑦 computes ⌊𝑥/𝑦⌋, and
⌈𝑥/𝑦⌉ = ⌊(𝑥 + 𝑦 − 1)/𝑦⌋".

⚠️ Two cautions carried forward, both of which cost a retraction or a correction in the
earlier matrices:

1. **Grepping for `Math.` is not a test for this requirement.** In JavaScript `/` alone is
   double division. The ML-KEM defect (F203-19) was `((i << d) + Q / 2) / Q`, containing no
   `Math.` call; the ML-DSA finding (F204-13) was `Math.floor(x / y)`, where the `Math.floor`
   is not what makes it floating-point.
2. **Do not declare a finding before reading the provider's code.** `slh-dsa.js` has not
   been examined for this pass, and this document records no view on whether it complies.
   (Examined since: §3.12, §3.14.)

F205-07 is the only _recommendation_ in §3.1 and is registered separately because it is
adjacent to F205-06 but carries no requirement force: `len2` may be computed by Algorithm 1
without floating point, and the standard merely recommends precomputing it, noting the value
is 3 for every parameter set.

### 3.5 F205-08, F205-09 — §3.2 implementation considerations

**§3.2 is explicitly non-normative.** §3.1 opens by saying so: "Section 3.2 discusses issues
that implementers of cryptographic modules should take into consideration but that are not
requirements." Both rows are registered with that framing rather than as obligations.

F205-08 is nonetheless the closest FIPS 205 has to FIPS 203's K-PKE clause, with a weaker
force: FIPS 203 §3.3 says K-PKE "shall not be used as a stand-alone cryptographic scheme",
whereas FIPS 205 §3.2 says modules "should not make interfaces to these components available
to applications". A `should not` in a section the standard states is not a requirement.

F205-09 rests on an undefined `must` and is recorded Class M (§1.1).

### 3.6 F205-10 — Internal interfaces

> **Discrepancy from the work order.** The instruction placed this statement in the "§10
> preamble". It is in the **§9 preamble** (immediately before §9.1, under "9 SLH-DSA Internal
> Functions"). The §10 preamble says something different and non-normative: "This section
> provides guidance on the key generation, signature generation, and signature verification
> functions that should be provided for use by applications."
>
> The substance of the instruction was right: §9 does carry both a `should not` and a
> `shall`, quoted verbatim in the row. Only the section number differs, and it is corrected
> here rather than reconciled silently.

The ML-DSA analogue is F204-11 / F204-15, where `generateKeyPairFromSeed` (`keys.ts:112`) is
kept out of `index.ts`'s export block and the package declares a single `"."` export. The
same pattern would apply to `slh_keygen_internal` and `slh_sign_internal`.

### 3.7 F205-11, F205-12 — RBG failure indication

The `⊥`-on-RBG-failure pattern appears at two points, verified in the PDF:

- **Algorithm 21** (`slh_keygen`), steps 4–6 — a single guard covering all three values:
  `if SK.seed = NULL or SK.prf = NULL or PK.seed = NULL`.
- **Algorithms 22 and 23** (`slh_sign`, `hash_slh_sign`), steps 5–7 — on `addrnd`, with the
  marginal note "skip lines 4 through 7 for the deterministic variant".

⚠️ **Checked against the ML-KEM work, as instructed: it does not transfer.** The
`RbgFailureError` type lives in `packages/core/src/vendor/ml-kem/ml-kem.ts` and the
`RBG_FAILURE` mapping is in `encapsulateTo` (`algorithms.ts`). Both reach the ML-KEM path
only. `FIPS-204-MATRIX.md` §3.3 already records the probe showing ML-DSA keygen and signing
leak a raw upstream `Error` instead. For SLH-DSA-SHA2-128s, recorded without evaluation:
signing draws its 16-byte `addrnd` through `sampleRandomness` (`sign.ts:114`), the same
boundary that reports `RBG_FAILURE` for ML-DSA signing, and the provider is then called with
that value as `extraEntropy`. Whether that discharges F205-12, and how key generation
behaves on RBG failure (F205-11), has not been determined — both rows are `NOT EVALUATED`.

Note the step numbers differ slightly from the work order, which cited "Algorithm 22/23 steps
4-7". Line 4 is the sampling itself (`addrnd ← 𝔹ⁿ`); the NULL guard is lines 5–7. Recorded
as 5–7 in the row.

### 3.8 F205-13, F205-14 — Context string

The 255-byte cap matches FIPS 204 (F204-16), but **FIPS 205 splits it into two rows with
different prescribed responses**, and that asymmetry is the reason both are registered:

- **Algorithms 22 and 23** (signing): `return ⊥` — "an error indication".
- **Algorithms 24 and 25** (verification): `return false` — a boolean, not an error.

FIPS 204's Algorithm 2 states only the signing side; its verification algorithms do not carry
an equivalent explicit context guard. A later phase must not collapse F205-13 and F205-14
into a single row by analogy with F204-16.

What `sign.ts` does for SLH-DSA-SHA2-128s, recorded without evaluation: the
`MAX_CONTEXT_LENGTH = 255` check (`sign.ts:13`) is shared by both families. `sign` throws
`INVALID_CONTEXT` for a longer context. `verify` validates the context **before** its `try`
block, so it also throws `INVALID_CONTEXT` rather than returning `false`. That is a
deliberate choice for ML-DSA, and FIPS 205 Algorithms 24/25 prescribe `return false`. Whether
that is a nonconformity for F205-14 is precisely the determination that has not been made;
it must be settled before the row is assigned a state. (Settled 2026-12-08 as
`NONCONFORMING`, §3.12; closed 2026-12-20, when `verify` started returning `false`, §3.15.)

### 3.9 F205-15 … F205-19 — Pure vs. pre-hash (HashSLH-DSA)

**Verified before writing these rows, as the same discipline required for HashML-DSA in
`FIPS-204-MATRIX.md` §3.9.**

- The provider implements pre-hash: `slh-dsa.js:607-623` builds it and `slh-dsa.d.ts:96` declares
  `prehash: (hash: CHash) => Signer`, and every one of the 12 exported parameter
  sets carries it ("Also exposes `.prehash(...)`" in each JSDoc block).
- Since 2026-12-05 the SDK imports `slh_dsa_sha2_128s` from `@noble/post-quantum/slh-dsa.js`
  (`algorithms.ts:2`) and calls only its pure `sign`/`verify`. Nothing in `packages/core/src`
  or `packages/cli/src` references `.prehash()`.

So, as with ML-DSA, the pure variant is exposed and the pre-hash variant is not. F205-15 and
F205-19 bear on the pure, hedged path and are `NOT EVALUATED`. F205-16 … F205-18 address
HashSLH-DSA only and stay `NOT APPLICABLE`, the same treatment as the HashML-DSA rows in
`FIPS-204-MATRIX.md` §3.9.

F205-16 rests on an undefined `must` and would, if ever activated, be unsatisfiable by this
library alone: FIPS 140 validation is a property of a module, not of a package.

### 3.10 F205-20 — Hedged vs. deterministic signing

Same shape as ML-DSA's §3.4 split, with a different mechanism: FIPS 205 Algorithm 19 line 2
substitutes `opt_rand ← PK.seed` for the deterministic variant, rather than zeroing a random
value as ML-DSA does.

What the provider **is**, recorded without evaluation: `slh-dsa.js:404` maps
`extraEntropy === false` to `random = pkSeed` — precisely the standard's substitution — and
`extraEntropy === undefined` to `randomBytes(N)`, the hedged default; any other value must be
`N` bytes (`abytes(extraEntropy, N)`).

`FIPS-204-MATRIX.md` §3.7 settled the equivalent ML-DSA question by finding that
`toNobleOptions` (`sign.ts:21-32`) constructs a fresh options object and discards
`extraEntropy`, making the deterministic variant unreachable. **That finding is about
`sign.ts`'s ML-DSA path.** For SLH-DSA-SHA2-128s, recorded without evaluation: `sign.ts`
always passes a freshly sampled `extraEntropy` (`sign.ts:114`, `:126`), never `false`, so the
provider's `pkSeed` branch is not reached through the public API. That
observation is not a determination for F205-20.

### 3.11 F205-21 — Parameter sets

FIPS 205 Table 2 defines 12 parameter sets: SHA2 and SHAKE, at 128/192/256, in `s` (small
signature) and `f` (fast) variants.

| Parameter set family | 𝑛   | Category | pk bytes | sig bytes |
| -------------------- | --- | -------- | -------- | --------- |
| SHA2/SHAKE-128s      | 16  | 1        | 32       | 7 856     |
| SHA2/SHAKE-128f      | 16  | 1        | 32       | 17 088    |
| SHA2/SHAKE-192s      | 24  | 3        | 48       | 16 224    |
| SHA2/SHAKE-192f      | 24  | 3        | 48       | 35 664    |
| SHA2/SHAKE-256s      | 32  | 5        | 64       | 29 792    |
| SHA2/SHAKE-256f      | 32  | 5        | 64       | 49 856    |

**Provider vs. SDK exposure — one opt-in set registered:**

|                       | Exported by `@noble/post-quantum@0.8.0`                    | Registered in the SDK                          |
| --------------------- | ---------------------------------------------------------- | ---------------------------------------------- |
| SHAKE family (6 sets) | `slh_dsa_shake_{128,192,256}{s,f}` — `slh-dsa.js:791-821`  | **none**                                       |
| SHA2 family (6 sets)  | `slh_dsa_sha2_{128,192,256}{s,f}` — `slh-dsa.js:1183-1213` | `slh-dsa-sha2-128s` only (`algorithms.ts:175`) |

The provider covers Table 2 **exactly** — 12 of 12, with no extras and no omissions.
The SDK registers **1 of 12**: SLH-DSA-SHA2-128s (𝑛 = 16, category 1, 32-byte public key,
64-byte secret key, 7,856-byte signature), opt-in only.

The two structural blockers this section recorded on 2026-09-08 were removed by the
ML-DSA-44/87 work (re-checked 2026-12-03), which is what let the 2026-12-05 registration
proceed without a type refactor:

- `types.ts:26` now declares `SignatureAlgorithm` as an open multi-member union, which
  includes `'slh-dsa-sha2-128s'` since 2026-12-05.
- `SignerSpec.signer` (`algorithms.ts:89`) is now typed by the structural `NobleSigner`
  interface (`algorithms.ts:65`), the signature-side counterpart of `NobleKem`, rather than
  the concrete `typeof ml_dsa65`. Registering an SLH-DSA set no longer requires a type
  refactor first; it requires the provider's `sign`/`verify` to satisfy that interface.

The signature sizes are also an integration consideration rather than a conformance one, and
are noted so a later phase costs them deliberately: at 7 856–49 856 bytes, SLH-DSA signatures
are 2.4× to 15× the 3 309-byte ML-DSA-65 signature.

---

### 3.12 Determinations, re-made 2026-12-17 against `@noble/post-quantum@0.8.0`

> **Superseded for F205-03 and F205-06 by §3.14, and for F205-14 by §3.15 (2026-12-20).**
> This section records the state before those changes; its provider line numbers refer to
> the npm copy.

**Why this section was redone.** The 2026-12-08 determinations read `slh-dsa.js` at 0.7.1
(814 lines). The dependency moved to 0.8.0 (#225), whose `slh-dsa.js` has 1,225 lines and
differs from 0.7.1 in about 1,280 changed lines: new hash-context classes, a rewritten
address layer, a rewritten message-to-index path, and `try`/`finally` cleanup that 0.7.1 did
not have. Every provider line reference of that pass was discarded, and each row was
re-derived by reading the file from the first line to the last, not by carrying the old
state over. Provider line numbers below refer to 0.8.0 (`gen()` is `:108`, the `internal`
object `:340`, the public wrappers `:586-623`, the SHAKE contexts `:634-790`, the SHA2
contexts `:835-1150`).

Method: each applicable row was read against `packages/core/src` (commit `c09fc59`) and
against `slh-dsa.js` 0.8.0; the code that the SHA2-128s path runs through in
`@noble/hashes@2.5.0` — the version the provider pins and resolves (§3.13) — was read for the
sites named below. The provider is imported unmodified, so findings in it are
**Provider-scope** (§1.3): "not fixable by a patch here", not "unfixable" — vendoring
`slh-dsa.js`, as was done for ML-KEM and ML-DSA, would make them correctable (§4.2 item 7).
The tests that evidence rows were run on this commit: `slh-dsa.test.ts` and the SLH-DSA
groups of `nist-vectors.test.ts` (51 tests passed).

**Outcome.** The states are unchanged: 10 `CONFORMING`, 1 `CONFORMING (delegated)`,
4 `INDETERMINATE`, 3 `NONCONFORMING`. What changed is the evidence. F205-03 shrank on the
provider side and is unchanged on the SDK side; F205-06 lost one per-signature site and
gained a hash-library finding (§3.13); F205-07, F205-08 and F205-14 gained facts; every
citation moved.

| Row     | State                  | Scope      | Basis                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------- | ---------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| F205-01 | INDETERMINATE          | Host       | `keys.ts` draws one fresh 48-byte seed per call through `sampleRandomness` (`keys.ts:92-104`, length `algorithms.ts:178`), which the provider splits into SK.seed, SK.prf and PK.seed (`slh-dsa.js:353-356`). The SDK half is satisfied; whether the host RBG is approved under SP 800-90A/B/C is not observable here (same reasoning as F203-12, F204-02).                                                                                                                   |
| F205-02 | INDETERMINATE          | Host       | Required strength is 128 bits (n = 16). The strength of `crypto.getRandomValues` is a property of the runtime (`SECURITY.md` § "Randomness source").                                                                                                                                                                                                                                                                                                                          |
| F205-03 | NONCONFORMING          | Provider   | See "F205-03" below.                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| F205-04 | CONFORMING             | SDK        | `verify` returns `false` for a public key that is not 32 bytes (`sign.ts:61-76` `hasWrongVerificationKeyLength`, called at `sign.ts:167`) before the provider can throw (`abytes(publicKey, PK_LEN)`, `slh-dsa.js:497`); `requireKey` and `deserialize` throw `INVALID_KEY`. Tested in `slh-dsa.test.ts:66` ("returns false (never throws) for a signature or public key of the wrong length").                                                                               |
| F205-05 | INDETERMINATE          | SDK design | A duty of the key owner, conditional on regeneration-based assurance. `requireKey` checks the 64-byte length when signing (`algorithms.ts:180`), but nothing recomputes PK.root from SK.seed and PK.seed: the provider's `getPublicKey` only copies the embedded half (`slh-dsa.js:391-394`, documented at `:104-106`), and the SDK offers no such surface. Whether to add one is an owner decision.                                                                          |
| F205-06 | NONCONFORMING          | Provider   | See "F205-06" below.                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| F205-07 | CONFORMING (delegated) | Provider   | `slh-dsa.js:116`: `WOTS_LEN2 = 3`, a constant ("For W = 16 and N in {16, 24, 32}"), with `W !== 16` rejected at `:112`; Algorithm 1 is not evaluated at run time. In 0.7.1 this was a selection expression (`:108`); it is now a literal, and the checksum is emitted as exactly three nibbles (`:167-180`, integer shifts). Not guarded by a dedicated test; a wrong `len2` would break every ACVP group.                                                                    |
| F205-08 | CONFORMING             | SDK        | `package.json` declares only the `"."` export, and `index.ts` exports no WOTS+, XMSS, FORS or hypertree interface; `SIGNATURE_ALGORITHMS` is not exported. In the provider these are closures inside `gen()` (`:108-338`). The provider object also carries an `internal` surface (`:340-585`) and a test-only `__tests` export (`:1216`); the SDK imports only `slh_dsa_sha2_128s` (`algorithms.ts:2`) and exposes neither. By inspection, as for F204-11.                   |
| F205-09 | INDETERMINATE          | Provider   | Rests on an undefined `must` in a section the standard calls non-normative (§1.1, Class M). The 0.8.0 code branches on secret-derived values in places (`slh-dsa.js:223`, `:270`, `:286`: `(i ^ l) === 1` and `k === wotsK` in the FORS and Merkle walks) and compares the recomputed root with an accumulating `equalBytes` (`:579`, `utils.js:80-88`). Nothing was measured; JavaScript offers no constant-time guarantee (`SECURITY.md`). Neither discharged nor breached. |
| F205-10 | CONFORMING             | SDK        | `generateKeyPairFromSeed` (`keys.ts:112`) is not exported from `index.ts`, and `toNobleOptions` (`sign.ts:21-32`) forwards only `context`, so a caller cannot supply `extraEntropy` or select a deterministic variant. The provider's `internal` surface (`slh-dsa.js:340-585`) is unreachable through the SDK. By inspection.                                                                                                                                                |
| F205-11 | CONFORMING             | SDK        | An RBG failure during key generation (throw, missing API, short buffer) becomes `PqcError('RBG_FAILURE')` and no key is produced (`keys.ts:92-104`). Tested for SLH-DSA in `slh-dsa.test.ts:94-115`.                                                                                                                                                                                                                                                                          |
| F205-12 | CONFORMING             | SDK        | Same boundary on signing (`sign.ts:105-124`); tested in `slh-dsa.test.ts:160-180` ("reports RBG_FAILURE when the RBG fails during hedged signing").                                                                                                                                                                                                                                                                                                                           |
| F205-13 | CONFORMING             | SDK        | `sign` throws `INVALID_CONTEXT` for a context over 255 bytes (`sign.ts:13`, `:21-32`), before any randomness is drawn. Tested for SLH-DSA in `slh-dsa.test.ts:84-91`. The standard's `⊥` is an error indication; a typed error satisfies it. (The provider would also throw, `utils.js:450-451`, but is never reached.)                                                                                                                                                       |
| F205-14 | NONCONFORMING          | SDK        | See "F205-14" below.                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| F205-15 | CONFORMING             | SDK        | `addrnd` (16 bytes) is sampled in `sign.ts:114`, passed as `extraEntropy` (`:126`), accepted by the provider only as an `N`-byte value (`slh-dsa.js:404`), never caller-supplied, and wiped by the SDK afterwards (`sign.ts:130`). Tested: exactly one 16-byte draw per signature, wiped ("signs hedged", `slh-dsa.test.ts:139`).                                                                                                                                             |
| F205-19 | CONFORMING             | SDK        | Only the pure variant is exposed, so it is the one in use; the provider's `.prehash()` (`slh-dsa.js:607-623`) is not referenced by `packages/core/src` or `packages/cli/src`.                                                                                                                                                                                                                                                                                                 |
| F205-20 | CONFORMING             | SDK        | The deterministic variant (`extraEntropy === false` → `opt_rand ← PK.seed`, `slh-dsa.js:404`) is unreachable through the public API: `sign` always passes a freshly sampled value, never `false` (`sign.ts:126`). Unlike F204-14, which concerns a `should not` on the deterministic variant, this row asks which variants are reachable, as F204-15 does.                                                                                                                    |
| F205-21 | CONFORMING             | SDK        | Registry entry (`algorithms.ts:175-183`), exported type member (`types.ts:26`), Table 2 sizes (32-byte public key, 64-byte secret key, 7,856-byte signature) asserted in `slh-dsa.test.ts:40`, the provider's `128s` row (`slh-dsa.js:52`: n = 16, h = 63, d = 7, k = 14, a = 12) equal to Table 2, and the pinned ACVP keyGen, sigVer and hedged sigGen groups in `nist-vectors.test.ts:172-`. One of 12 sets; the rest remain unregistered.                                 |

**F205-03 — destruction of sensitive data (NONCONFORMING).** §3.1 requires that "any local
copies of the inputs and any potentially sensitive intermediate data are destroyed as soon as
they are no longer needed." Observed on the SHA2-128s path with 0.8.0:

- _Provider, improved since 0.7.1._ Key generation and signing now clean up in a `finally`
  that also runs on a throw: `internal.keygen` wipes the hash context and its address and
  tree buffers (`slh-dsa.js:378-389`) and, when it generated the seed itself, that seed;
  `internal.sign` wipes the context, R, its own randomness, the FORS indices and every
  address, stack and WOTS+ buffer (`:468-489`); the public `sign` wipes the formatted
  message (`:595-599`); `internal.verify` calls `context.clean()` in a `finally`
  (`:581-583`). The hash context wipes its state, schedule and key-derived blocks
  (`FastSHA256.clean`, `:996-1003`; `genSha` `clean`, `:1141-1149`), and an HMAC is
  destroyed by `digest()` (`@noble/hashes@2.5.0` `hmac.js:79-81`). The 0.7.1 findings "no
  `try`/`finally`" and "no wipe in verify's context" no longer hold, and are withdrawn.
- _Provider, still open._ (1) `PRFmsg` returns the first `N` bytes of a 32-byte HMAC-SHA-256
  output (`:1101-1108`); `sign` wipes `R` (`:468-489`) but the other 16 bytes of that output,
  derived from SK.prf, are never wiped. (2) `Hmsg` builds a seed from R, PK.seed and a hash
  of the message (`:1109-1113`) and returns the MGF1 output (`mgf1`, `:1077-1092`, which wipes
  only the bytes beyond the requested length); `hashMessage` (`:193-199`) keeps `md` as a view
  of it and `sign` never wipes it. (3) The public `verify` passes `getMessage(...)`'s copy of
  the message and context to `internal.verify` without wiping it (`:603-604`; compare `sign`
  at `:595-599`), and `internal.verify` leaves its address, root and WOTS+ buffers unwiped.
  (3) holds no secret — verification inputs are public — but the sentence in §3.1 says "local
  copies of the inputs", and it is recorded against the letter of the requirement.
- _SDK, closed 2026-12-17._ `generate` now wipes the 48-byte seed it draws, which holds
  SK.seed and SK.prf (`keys.ts`, `finally` after `generateKeyPairFromSeed`); the provider
  copies it (`slh-dsa.js:354-356` are views, the keys are copied into new arrays at
  `:369-375`), so wiping it in the SDK is safe. `sign` now wipes the UTF-8 copy it makes of a
  string message (`sign.ts`); a caller's `Uint8Array` is not touched. Two tests in
  `sdk-copies-wipe.test.ts` pin both. Still open in the SDK, by design: `generateKeyPairFromSeed`
  does not wipe a caller's seed (the caller owns it), and `verify` does not wipe the encoding
  of a string message (public data).

The SDK seed item was the weightiest (secret-key material, SK.seed and SK.prf) and was
**closable in this repository** without vendoring; it is now closed, and the row's remaining
items are all in the provider. No leak of key
material to a caller is claimed: the standard prescribes the method, and JavaScript gives no
guarantee about copies made by the engine. The remaining provider items concern PRF outputs
and public data, so they weigh less than the SDK ones, but they keep the row `NONCONFORMING`
under the reading used for F203-19 and F204-13 (a `shall` met in method, not merely in
outcome). **Open question for the other matrices:** the unwiped seed in `generate` is shared
with ML-KEM and ML-DSA key generation; this pass does not re-evaluate F203 or F204 rows, and
F204-09 and the FIPS 203 equivalent should be re-read with it in mind.

**F205-06 — floating-point arithmetic (NONCONFORMING).** The standard's `shall not` concerns
the method, and §3.1 supplies the integer construction ⌈x/y⌉ = ⌊(x + y − 1)/y⌋. In JavaScript
`/` is always double division. Sites in `slh-dsa.js` 0.8.0 on the SHA2-128s path:

| Line | Expression                                                     | Value | Non-integer intermediate | Runs                       |
| ---- | -------------------------------------------------------------- | ----- | ------------------------ | -------------------------- |
| 115  | `(8 * N) / WOTS_LOGW`                                          | 32    | no                       | once per parameter set     |
| 117  | `Math.floor(H / D)`                                            | 9     | no                       | once per parameter set     |
| 184  | `Math.ceil((A * K) / 8)`                                       | 21    | no                       | once per parameter set     |
| 185  | `Math.ceil(TREE_BITS / 8)` (`TREE_BITS` = 54)                  | 7     | 6.75                     | once per parameter set     |
| 186  | `Math.ceil(TREE_HEIGHT / 8)`                                   | 2     | 1.125                    | once per parameter set     |
| 1078 | `Math.ceil(length / hash.outputLen) * hash.outputLen` (`mgf1`) | 32    | 0.9375                   | every signature and verify |

Compared with 0.7.1, the per-signature site on the `len2` byte count (old `:196`) is gone —
`chainLengthsInto` (`:167-180`) uses shifts and masks — and the four sites that remain at
construction time are exact. One site runs on every signing and verification: `mgf1`, reached
from `Hmsg` (`:1109-1113`) for every message hash. The hash library adds more, in
`@noble/hashes@2.5.0` (§3.13): `_md.js:159` (`len / 4`, per SHA-256 finalization) and, new
relative to 2.4.0, the SHA-256 initial state and round constants **derived at import time in
floating point** — `_primeRoots` uses `Math.sqrt` and `Math.cbrt` and keeps the fractional
bits via `(fn(p) % 1) * 2 ** 32` (`_md.js:232`, called at `_md.js:244-245` and `sha2.js:15-16`),
guarded by a checksum that makes the module throw if the derived words are wrong
(`_md.js:237-238`). The 64-bit carries `(n / 2 ** 32) | 0` (`_u64.js:35`, `:68`, `:74`, `:78`,
`:82`) and the SHA-512 constants (`sha2.js:230`, `Math.ceil(Math.cbrt(p) * 2 ** 40)`) are on
the SHA-512 path, not the SHA2-128s one. Every value above is exact in a double and the ACVP
samples pass: **no wrong output is claimed.** This is the same reading as F203-19 and F204-13,
where exact `Math.floor(x / y)` expressions were `NONCONFORMING` and were closed by changing the
method. The finding is recorded against `slh-dsa.js`; vendoring it would correct the six sites
above, not the hash library's, which are recorded as an observation.

**F205-14 — verification with an oversized context (NONCONFORMING, SDK-scope, closable here; superseded, closed in §3.15).**
Algorithms 24 and 25 `return false` for `|ctx| > 255`. `verify` validates the context before its
`try` and throws `PqcError('INVALID_CONTEXT')` instead (`sign.ts:173`, thrown at `:25-30`;
asserted for SLH-DSA in `slh-dsa.test.ts:78-83`; documented behaviour, `sign.ts:142-149`).
Re-checked against 0.8.0 as asked: the provider's own public `verify` throws too — `getMessage`
raises `RangeError('context should be 255 bytes or less')` (`utils.js:450-451`, reached from
`slh-dsa.js:604`) — so the standard's `return false` is met by neither layer. The two layers
differ in one respect that matters: **without the SDK's early check, the SDK's `catch`
(`sign.ts:178-180`) would turn the provider's `RangeError` into `false`**, which is the
conforming result; the throw is therefore the SDK's deliberate choice, not a provider
limitation. It matches how ML-DSA is handled, where FIPS 204 states no verification-side guard
(F204-16 is `CONFORMING`), and it is a public contract (#221 documents it). Whether to change
it for SLH-DSA is an owner decision: returning `false` for SLH-DSA only would conform, would
be a behaviour change that hides a caller error, and would make `verify` treat the same
oversized context differently per algorithm. Row state unchanged.

**Not changed by this pass.** `slh-dsa-sha2-128s` stays out of `FIPS_ALGORITHMS`, and
`ml-dsa-65` stays the recommended signature algorithm. `algorithms.ts:21-22` still says no FIPS
205 correction requiring vendoring has been identified; that comment predates F205-03 and
F205-06 and is left for the owner's vendoring decision (§4.2 item 6).

### 3.13 The duplicated `@noble/hashes` (2.4.0 and 2.5.0)

The store holds two copies of `@noble/hashes` and of `@noble/curves`
(`pnpm-lock.yaml`: `@noble/hashes@2.4.0` and `@noble/hashes@2.5.0`; `@noble/curves@2.4.0`
and `2.5.0`):

| Consumer                                                                | Resolves                              |
| ----------------------------------------------------------------------- | ------------------------------------- |
| `@pqc-sdk/core` (`package.json`: `@noble/ciphers`, `curves`, `hashes`)  | `2.4.0` (exact pins)                  |
| `@pqc-sdk/langchain`, `@pqc-sdk/mcp-server` (`@noble/hashes`)           | `2.4.0` (`^2.4.0`)                    |
| `@noble/post-quantum@0.8.0` (`dependencies`: `@noble/curves`, `hashes`) | `2.5.0` (**exact**), via its own copy |

What runs on which copy, for this matrix:

- **SLH-DSA-SHA2-128s runs entirely on `2.5.0`**: `slh-dsa.js` imports `@noble/hashes`
  (`:30-33`) from the provider's own dependency tree, and `FastSHA256` extends `_SHA256` and
  calls its non-public members (`process`, `roundClean`, `S`, `destroy`; `:835-1003`). Those
  members are not part of `@noble/hashes`' public contract, which is why the provider pins an
  exact version. X-Wing's combiner also comes from the provider, so it is on `2.5.0` too.
- **The vendored ML-KEM and ML-DSA and the SDK's own `@noble/ciphers`/`curves` imports run on
  `2.4.0`**, because they resolve from `@pqc-sdk/core`.
- Consequence for this document: the hashing under F205-03 and F205-06 is `2.5.0`. The
  2026-12-08 text named `2.4.0` and its `_md.js:146`; that reference is superseded. `2.5.0`
  differs from `2.4.0` in every file read here (`sha2.js`, `_md.js`, `_u64.js`, `hmac.js`,
  `sha3.js`, `utils.js`), including the import-time derivation of the SHA-256 constants noted
  under F205-06.
- **Risk of the duplication, not of either copy.** Two copies of SHA-2 and SHA-3 ship in a
  consumer's tree and in a bundle; two versions of the same primitive must each be assessed;
  and a later provider bump that pins another exact `@noble/hashes` re-opens the split. A
  bump that makes `@pqc-sdk/core` resolve the provider's version removes the first two. Open
  PR #231 ("bump the noble group") moves `@pqc-sdk/core` to `2.5.0` for all three noble
  packages, and `langchain` and `mcp-server` to `^2.5.0`; this matrix does not review that
  change, but it would make F205-06's hash-library sites and the vendored ML-KEM/ML-DSA
  copies read the same `@noble/hashes`. It would also change what the FIPS 203/204 matrices
  assess (they name `2.4.0`), so it should land with those references updated.

**Resolved 2026-12-20.** `@pqc-sdk/core` now pins
`@noble/ciphers`, `curves` and `hashes` at `2.5.0` exactly, and `langchain` and `mcp-server`
require `^2.5.0`. Each package resolves to one `2.5.0` copy shared with
`@noble/post-quantum@0.8.0`, so the vendored ML-KEM and ML-DSA, the SDK's own imports and
SLH-DSA (vendored since §3.14) all read the same `@noble/hashes`. The table above records the state
before that change. A later provider bump that pins another exact version would re-open the
split.

**Kept 2026-12-24.** `@noble/post-quantum@0.8.1` pins `@noble/curves` `2.5.2` and
`@noble/hashes` `2.5.1`; `@pqc-sdk/core` pins the same versions and `langchain` and `mcp-server` require
`^2.5.1`, so the lockfile still holds one copy of each. The `@noble/hashes` files cited in §3.12
(`sha2.js`, `_md.js`, `_u64.js`, `hmac.js`) are byte-identical in `2.5.0` and
`2.5.1`, so those line references hold. `sha3.js` changed: the bit-interleaved Keccak
permutation now takes its scratch buffer from the caller; SHAKE and SHA3 outputs are unchanged
and the vendored code's `keccakP` import is still exported.

No claim is made that the duplication was a defect in either package: it was the pinning
policy working as designed. It is recorded because it decides which source a reader must open
to check a hashing claim in this document.

### 3.14 Corrections, 2026-12-20: `slh-dsa.ts` vendored

**What changed.** The provider's `src/slh-dsa.ts` and `src/utils.ts` (0.8.0, sha256 recorded in
`packages/core/src/vendor/slh-dsa/NOTICE.md`) were copied into
`packages/core/src/vendor/slh-dsa/`, modified as listed in the header of `slh-dsa.ts`, and
`slh-dsa-sha2-128s` was wired to that copy (`algorithms.ts:30`). This is the owner decision of
§4.2 item 7(a), taken for `slh-dsa.js`; the `@noble/hashes` part of it stays open. Line
numbers below refer to the vendored `slh-dsa.ts` (TypeScript source), not to the npm
`slh-dsa.js` cited in §3.12. The SLH-DSA ACVP groups in `nist-vectors.test.ts` and the
SLH-DSA tests in `slh-dsa.test.ts` run on the vendored copy and pass; the other two families
are untouched.

| Row     | State         | Scope                      | Basis                                                                                                                                                                                                                                            |
| ------- | ------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| F205-03 | CONFORMING    | SDK (vendored)             | Every item §3.12 left open is closed, below. Tested in `vendor/slh-dsa/__tests__/zeroization.test.ts` (written failing first against the pristine copy: 6 of 10 failed) and `sdk-copies-wipe.test.ts`.                                           |
| F205-06 | NONCONFORMING | Provider (`@noble/hashes`) | The six `slh-dsa.js` sites are integer-only now; the hash library's sites remain. Tested in `vendor/slh-dsa/__tests__/integer-arithmetic.test.ts` (source text failing first, then output equality with upstream for all twelve parameter sets). |

**F205-03 — closed.** Each item of §3.12 "still open", and the SDK item it kept by design:

- _PRFmsg tail._ SHA2 `PRFmsg` (`slh-dsa.ts:1481-1488`) copies `R` out of the HMAC output
  and wipes the whole 32-byte output; upstream returned a 16-byte view and the other 16
  bytes, derived from SK.prf, outlived the call.
- _Hmsg output and its inputs._ `hashMessage` (`:401-408`) returns the `Hmsg` output with
  `md`, and `internal.sign` and `internal.verify` wipe it in their `finally` (`:758`,
  `:893-911`). SHA2 `Hmsg` (`:1489-1499`) wipes its inner digest and MGF1 seed, and `mgf1`
  (`:1454-1471`) destroys each block's hash state, which `digestInto` alone left holding
  the seed.
- _Verify._ The public `verify` and the prehash `verify` wipe their copy of the formatted
  message M′ (`:930-939`, `:956-963`), as `sign` already did; `internal.verify` wipes its
  address, root, FORS and WOTS+ buffers and the FORS indices (`:893-911`). Views into the
  caller's signature and public key (`R`, `PK.seed`, `PK.root`) are left alone, and a test
  pins that the caller's message, signature, keys and `extraEntropy` are unchanged.
- _SDK._ `verify` now wipes its UTF-8 encoding of a string message, as `sign` does
  (`sign.ts:180-191`); the item §3.12 left open "by design" is closed for every signature
  algorithm.

Limits, stated as for the other matrices: the tests observe buffers the implementation
allocated and dropped, not copies the engine may make, and JavaScript gives no guarantee of
physical erasure. They observe the HMAC output, the `Hmsg` inner digest, the MGF1 seed and
output, and M′; the `internal.verify` buffers and the `mgf1` hash state live in closures the
tests cannot reach, so those wipes are established by reading the source. That is the same
evidence standard F204-10 was closed on. `idx_tree` and `idx_leaf` are a `bigint` and a `number`, which cannot be
overwritten in JavaScript. The SHAKE contexts were not modified, the SDK registering a SHA2
set only; that is out of the registered scope, not a claim about them.

**F205-06 — narrowed to the hash library.** The six sites of §3.12 now use `floorDiv` /
`ceilDiv` (`slh-dsa.ts:282-283`), BigInt division with §3.1's
⌈x/y⌉ = ⌊(x + y − 1)/y⌋: `WOTS_LEN1` (`:321`), `TREE_HEIGHT` (`:323`), `MD_BYTES`,
`TREE_BYTES`, `LEAF_BYTES` (`:391-393`) and the MGF1 output size (`:1456`); the MGF1 bound
`2 ** 32` is a literal. The vendored `utils.ts` had one more Number division, outside the
registered path: `checkHash` (`utils.ts:796`, reached only from `.prehash()`) computed
`(outputLen * 8) / 2`, now `outputLen * 4`. Source-text tests assert that no Number `/`,
`Math.floor`, `Math.ceil` or `**` remains in the executable code of either vendored file
(the `utils.ts` one was added after its fix, so it was not seen failing), and an equivalence test
shows the change is output-identical to upstream for every parameter set the file exports
(sizes for all twelve; keys and deterministic signatures for the six fast sets; 128s through
the ACVP groups). What remains is in `@noble/hashes@2.5.0`, which is not vendored: `_md.js:159`
(`len / 4`, every SHA-256 finalization) and the SHA-256 constants derived at import time with
`Math.sqrt` / `Math.cbrt` (`_md.js:232`, `:244-245`, `sha2.js:15-16`), all on the SHA2-128s
path. The row therefore stays `NONCONFORMING`, Provider-scope, under the same method reading
as F203-19 and F204-13; every value is exact and no wrong output is claimed. Closing it means
vendoring or replacing the SHA-256 that SLH-DSA uses, which is a separate owner decision.

F205-07's `WOTS_LEN2 = 3` is now in the vendored file (`slh-dsa.ts:322`), unchanged; the
row stays `CONFORMING (delegated)` because no test pins it beyond the ACVP groups.

**Not changed by this correction.** F205-14 (verify threw on an oversized context; see
§3.15 for its later correction) and F205-05 (no private-key-possession check) are unchanged. `slh-dsa-sha2-128s` stays out of
`FIPS_ALGORITHMS`, and `ml-dsa-65` stays the recommended signature algorithm. The comment at
`algorithms.ts:21-27` now records that SLH-DSA is vendored and why.

### 3.15 Corrections, 2026-12-20: verify context, private-key possession

| Row     | State         | Scope      | Basis                                                               |
| ------- | ------------- | ---------- | ------------------------------------------------------------------- |
| F205-14 | CONFORMING    | SDK        | See "F205-14" below.                                                |
| F205-05 | INDETERMINATE | SDK design | See "F205-05" below. State unchanged; the decision is now recorded. |

**F205-14 — closed.** `verify` returns `false` for a context over 255 bytes (`sign.ts:181`),
as Algorithms 24 and 25 prescribe in step 1, for every signature algorithm and not only
SLH-DSA, so one oversized context gets one answer whatever the key. The check runs after the
wrong-length public key check (`sign.ts:172`) and after `requireKey`, so a key that is not a
signature public key still throws, and before any signer runs, so the composite
`mldsa65-ed25519`, which encodes |ctx| in a single byte, never sees a longer context. `sign`
still throws `INVALID_CONTEXT` (F205-13 unchanged), so no signature over such a context can
exist. This is a public behaviour change: until this change `verify` threw `INVALID_CONTEXT`
(#221 had documented that), and it ships as a minor version. Tests: `slh-dsa.test.ts:79`
("verify returns false, without throwing, for a context over 255 bytes"); in `sign.test.ts`,
the same for ML-DSA-44/65/87 (`:110`), for the CNSA 2.0 profile (`:128`), and that a
non-signature key still throws (`:147`); `composite.test.ts` for the composite. All failed
against the previous behaviour first. The question §3.12 left open — whether to treat the
same oversized context differently per algorithm — does not arise: the answer is `false` for
all of them, which FIPS 204 permits, since it states no verification-side guard (F204-16).

**F205-05 — decision recorded.** The SDK does not check private-key possession and offers no
regeneration surface: `requireKey` checks the 64-byte length when signing, but nothing
recomputes PK.root from SK.seed and PK.seed, and `getPublicKey` only copies the embedded half.
This is now documented in `SECURITY.md` ("Private-key possession is not checked"). The
requirement binds the key owner, conditionally on regeneration-based assurance, so the
row stays `INDETERMINATE`: a key owner who needs SP 800-89 assurance of possession must obtain
it by other means. Adding a check would be a new public API and is not part of this change.
_Superseded by §3.16 (2026-12-28): the check was added as an opt-in public API._

### 3.16 Correction, 2026-12-28: private-key possession by regeneration

| Row     | State      | Scope        | Basis                |
| ------- | ---------- | ------------ | -------------------- |
| F205-05 | CONFORMING | SDK (opt-in) | See "F205-05" below. |

**F205-05 — closed.** `checkSecretKey(secretKey, publicKey?)` (`check-secret-key.ts`, exported
from `index.ts` and as `pqc.keys.checkSecretKey`) performs the check §3.1 describes for a key
owner who obtains assurance of possession by regeneration:

- it resolves to `false` unless the secret key is 4𝑛 = 64 bytes (and the public key, when
  one is passed, 2𝑛 = 32 bytes);
- it copies SK.seed ‖ SK.prf ‖ PK.seed into an owned 48-byte buffer and runs the vendored
  keygen on it (`slh_dsa_sha2_128s.keygen`, the deterministic `slh_keygen_internal` of
  Algorithm 18), which recomputes PK.root;
- it compares the recomputed PK.root with the PK.root stored in the secret key and, when a
  public key is passed, the recomputed public key with it. Both comparisons use the vendored
  `equalBytes` (`vendor/slh-dsa/utils.ts`), which accumulates the XOR of every byte and has
  no early exit for inputs of equal length. Both always run, and their results are combined
  without short-circuiting;
- it wipes the 48-byte seed and the regenerated key pair in a `finally`, so that local copies
  of the inputs are destroyed as F205-03 requires. The vendored keygen already wipes its own
  intermediates (§3.14).

It uses only the vendored SLH-DSA code and `@noble/hashes` through it, and adds no
cryptography of its own. `sign` and `verify` are unchanged and do not call it.

Evidence: `packages/core/src/check-secret-key.test.ts`, written first and run against the
code without the function: 30 of its 31 tests failed. The one that passed compared two
`undefined` values. The tests check the following:

- all 10 NIST ACVP keyGen cases (`vectors/slhdsa-sha2-128s-keygen.json`) are accepted, alone
  and with their public key, and so is a pair from `pqc.keys.generate`;
- one flipped bit in SK.seed (bytes 0 and 15), PK.seed (32 and 47) or PK.root (48 and 63)
  gives `false`;
- secret keys of 0, 48, 63, 65 and 96 bytes give `false`;
- a public key from another ACVP case, the matching public key with a flipped bit in PK.seed
  or PK.root, and a 31-byte public key all give `false`;
- the caller's buffers are unchanged after the call;
- the seed handed to the keygen and the key pair it returns are all-zero after the call, both
  on acceptance and on rejection;
- a key of another algorithm or the wrong use throws a documented `PqcError`.

All of them pass.

**Limits.** The requirement binds the key owner and applies only when the owner relies on
regeneration. `CONFORMING` here means that the SDK offers that check as §3.1 specifies, with
executed evidence; it does not mean that a deployment calls it. SK.prf does not enter
PK.root, so the check cannot see a change to it. A test records this as a property of the
§3.1 method, not as something the check guarantees. The constant-time claim rests on the
source only: nothing was measured (§4.1). The CNSA 2.0 profile refuses SLH-DSA and does not
expose the function. The CLI, the MCP server and the LangChain tools do not expose it either.

---

## 4. Summary

Determination pass, made 2026-12-08 against `@noble/post-quantum@0.7.1` and re-made 2026-12-17
against `0.8.0` (same counts), over the 18 rows that bear on SLH-DSA-SHA2-128s; F205-03 and
F205-06 re-determined on 2026-12-20 after vendoring `slh-dsa.ts` (§3.14), and F205-14 the
same day after the verify change (§3.15); F205-05 re-determined on 2026-12-28 after the
opt-in regeneration check was added (§3.16).

| Status                 | Count  | Req IDs                                                             |
| ---------------------- | ------ | ------------------------------------------------------------------- |
| CONFORMING             | 13     | F205-03, -04, -05, -08, -10, -11, -12, -13, -14, -15, -19, -20, -21 |
| CONFORMING (delegated) | 1      | F205-07                                                             |
| INDETERMINATE          | 3      | F205-01, -02, -09                                                   |
| NONCONFORMING          | 1      | F205-06 (`@noble/hashes`)                                           |
| NOT APPLICABLE         | 3      | F205-16 … F205-18 (HashSLH-DSA)                                     |
| **Total**              | **21** |                                                                     |

Until 2026-12-05 every row was `NOT APPLICABLE` because SLH-DSA was not implemented (§1.3).
Registering SLH-DSA-SHA2-128s as an explicit opt-in made 18 rows applicable; this pass gave
each a state, re-derived on 2026-12-17 against the provider now pinned. The 3 HashSLH-DSA rows stay `NOT APPLICABLE` because only the pure variant is
exposed. **With one `NONCONFORMING` row this document does not support a FIPS 205
conformance claim**, and `slh-dsa-sha2-128s` stays out of `FIPS_ALGORITHMS`. ML-DSA-65 remains
the recommended signature algorithm.

Aggregate-score caution, as in `FIPS-204-MATRIX.md` §4.1: 12 of 18 applicable rows being
conforming says nothing about the 6 that are not, and the remaining finding is about method
(floating-point arithmetic in the hash library), not about wrong output; the ACVP samples
pass.

### 4.1 What this document does not say

- It does not claim FIPS 205 conformance, in whole or in part, including for the registered
  SLH-DSA-SHA2-128s set. One row is `NONCONFORMING` (§3.14) and three are `INDETERMINATE`.
- It makes no claim about the other 11 parameter sets, which are not registered.
- It is a self-assessment by the maintainers, by source inspection and the tests named in
  §3.12. `slh-dsa.js` 0.8.0 was read from its first line to its last, but assessed for the
  code paths of the registered set only: its arithmetic, zeroization and RBG behaviour as
  recorded in §3.12, not its other parameter sets or its pre-hash variant. `@noble/hashes`
  was read only at the sites named in §3.12 and §3.13. Nothing was measured on side channels.
- It makes no claim of FIPS validation. Nothing in this repository has been submitted to, or
  evaluated under, the NIST CMVP or CAVP.
- It assigns no status from ACVP evidence alone. Since 2026-12-05 the repository carries pinned
  NIST ACVP-Server public samples for SLH-DSA-SHA2-128s (one group each of keyGen, sigVer
  and hedged sigGen, `packages/core/src/vectors/slhdsa-sha2-128s-*.json`). They are
  assurance evidence for that set's known-answer behaviour; the two rows about method
  (F205-03, F205-06) passed them throughout, before and after the 2026-12-20 corrections.

### 4.2 Entry conditions for an implementation phase

Recording the scope decision in §1.3 (2026-09-09) changed nothing below: this remains the
complete, unchanged technical starting point for an implementation phase, and it is what a
consumer's concrete use case would trigger working through — reopening the decision does
not skip these steps or shorten this list.

1. ~~Refactor `SignerSpec.signer` from `typeof ml_dsa65` to a structural interface before
   registering any SLH-DSA parameter set (§3.11).~~ **Done** — `NobleSigner`
   (`algorithms.ts:65`), re-checked 2026-12-17. Confirm the provider's SLH-DSA
   `sign`/`verify` options (`context`, `extraEntropy`) satisfy it before registering a set.
2. ~~Decide which of the 12 sets to expose.~~ **Decided** — SLH-DSA-SHA2-128s only, as an
   explicit opt-in (2026-12-05). Availability in the provider is not conformance; this set
   still needs its own pass over this matrix, and any further set needs one of its own.
3. ~~Read `slh-dsa.js` before assigning any status.~~ **Done** 2026-12-08 (§3.12): the ML-KEM
   and ML-DSA findings did not transfer by assumption, and the SLH-DSA ones were found by
   reading.
4. ~~Treat F205-13 and F205-14 as separate rows.~~ **Done** — F205-13 `CONFORMING`, F205-14
   `NONCONFORMING` (§3.12).
5. ~~Do not assume the `RBG_FAILURE` work covers SLH-DSA.~~ **Done** — both paths are tested
   for SLH-DSA (F205-11, F205-12).
6. Decide the §1.3 boundary explicitly and carry it into every conclusion: imported
   unmodified from the npm package, SLH-DSA is **Provider-scope**; vendored into
   `packages/core/src/vendor/` like `ml-kem.ts` and `ml-dsa.ts`, it is in repository scope and
   correctable here. (Corrected 2026-12-03: this item previously stated that `ml-dsa.js` was
   not vendored; it now is.) As of 2026-12-05 SLH-DSA-SHA2-128s is imported unmodified, so
   it is Provider-scope (§1.3); revisit this if evaluating a row finds a defect in
   `slh-dsa.js`. **Done 2026-12-20:** `slh-dsa.ts` is vendored, so SLH-DSA is in repository
   scope; `@noble/hashes` stays Provider-scope (§3.14).
7. **Open, owner decisions:** (a) vendor `slh-dsa.js` (and decide about the `@noble/hashes`
   sites, §3.13) to close the provider part of F205-03 and F205-06, as was done for ML-DSA —
   **done for `slh-dsa.js` 2026-12-20** (F205-03 closed; F205-06 open for the hash library,
   §3.14);
   (b) wipe the keygen seed and string-message copies in the SDK — **done** (2026-12-18,
   `verify` 2026-12-20); (c) keep or change F205-14's throw — **changed 2026-12-20**,
   `verify` returns `false` (§3.15); (d) add a private-key-possession check for F205-05, or
   document its absence — **absence documented 2026-12-20** (§3.15, `SECURITY.md`), **check added 2026-12-28**
   (`checkSecretKey`, opt-in, §3.16); (e) decide whether `@pqc-sdk/core` should resolve the same `@noble/hashes` as the
   provider (§3.13, #231) — **done 2026-12-20**, all three pinned at `2.5.0`; (f) re-assess this matrix on every provider bump, because a version
   change invalidates its provider line references.

### 4.3 Change log

| Date       | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2026-09-08 | Registry pass (Phase 1). 21 rows registered from FIPS 205; all NOT APPLICABLE, SLH-DSA being unimplemented. Provider exports all 12 Table 2 parameter sets; the SDK registers none. No code changed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| 2026-09-09 | Scope-decision recording (documentation only, no code changed, no row status changed). §1.3 now records SLH-DSA's absence as a deliberate decision — signature size (7,856–49,856 bytes per Table 2 vs. 3,309 bytes for ML-DSA-65, re-verified against the published PDF), pure-JS performance cost (SPHINCS+'s tens-of-thousands-of-hash-invocations path, no native acceleration available), and use-case fit (a hedge against a lattice cryptanalytic break, aimed at firmware signing and long-lived roots of trust, not this SDK's request/response and file-level target) — rather than an unexamined gap. ML-DSA-65 recorded as the recommended signature algorithm; consumers with a genuine SLH-DSA requirement pointed toward a CMVP-validated module. Same reasoning added to `README.md` and `SECURITY.md`. Explicitly reopenable: §4.2's entry conditions are unchanged and are what a concrete use case would trigger working through. All 21 rows remain NOT APPLICABLE.                                |
| 2026-12-03 | Rationale re-check and reopening (documentation only, no code changed, no row status changed), against `0.12.2` @ `105ba27`. §1.3 surface table refreshed (three ML-DSA sets registered; `SUPPORTED_ALGORITHMS` and comment line numbers updated). §1.3 scope boundary corrected: ML-DSA is now vendored, so SLH-DSA's Provider-scope status is a choice, not a given. Factor 2 corrected: the cost is in signing, not verification; indicative timings added. Factor 3 revised in light of the 2026-12-02 ONCD/NSA/CISA joint statement and public reports of a theoretical quantum algorithm against structured-lattice problems, and of the SDK's signature-only lack of a non-lattice alternative. Decision reopened; direction under consideration is an explicit opt-in SLH-DSA-SHA2-128s with no default change. §3.11 blockers marked resolved (`NobleSigner`, multi-member `SignatureAlgorithm`); size ratio corrected to 2.4×. §4.2 item 1 marked done; item 6 corrected. All 21 rows remain NOT APPLICABLE. |
| 2026-12-05 | Applicability update for the opt-in registration of SLH-DSA-SHA2-128s (`slh-dsa-sha2-128s`, commit `46596b5`); no conformity determination made. §1.3 surface table refreshed (four signature sets; `FIPS_ALGORITHMS` unchanged) and the scope boundary recorded as Provider-scope (imported unmodified). The 18 rows that bear on the registered set move from NOT APPLICABLE to NOT EVALUATED; F205-16 … F205-18 (HashSLH-DSA) stay NOT APPLICABLE, the pure variant being the only one exposed. §3.7, §3.8 and §3.10 record the observed code paths without evaluating them, including that `verify` throws `INVALID_CONTEXT` for contexts over 255 bytes where Algorithms 24/25 prescribe `false`. §3.11 and §4 counts updated; §4.1 notes the pinned ACVP samples; §4.2 item 2 marked decided, item 6 updated.                                                                                                                                                                                                    |
| 2026-12-08 | Determination pass over the 18 applicable rows (source inspection of the SDK and of `slh-dsa.js` in `@noble/post-quantum@0.7.1`, plus two new tests: key-generation RBG failure and signing with an oversized context). 10 CONFORMING, 1 CONFORMING (delegated), 4 INDETERMINATE (F205-01, -02, -05, -09), 3 NONCONFORMING (F205-03 zeroization, F205-06 floating-point arithmetic in the provider, F205-14 verify throws on an oversized context). `FIPS_ALGORITHMS` unchanged; no code changed other than tests. Details in §3.12.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| 2026-12-17 | Re-assessment against `@noble/post-quantum@0.8.0` (documentation only, no row status changed). The provider's `slh-dsa.js` grew from 814 to 1,225 lines, so the 2026-12-08 line references were re-derived by reading the whole file. Same counts (10 CONFORMING, 1 CONFORMING (delegated), 4 INDETERMINATE, 3 NONCONFORMING). F205-03 narrowed on the provider side (cleanup in `finally` blocks) and kept on the SDK side (seed and string copies); F205-06 sites re-listed; F205-07 now a literal; F205-14 re-checked. New §3.13 on the duplicated `@noble/hashes` (2.4.0 and 2.5.0). Header, §1.3 and §3 citations updated. The 2026-12-08 row above describes the 0.7.1 pass and is kept as history.                                                                                                                                                                                                                                                                                                              |
| 2026-12-18 | SDK closes the SDK part of F205-03: `keys.generate` wipes the seed it draws and `sign` wipes the encoding of a string message (`sdk-copies-wipe.test.ts`). F205-03 stays `NONCONFORMING`, now `Provider` only (`PRFmsg` tail, `Hmsg` output, verify buffers); counts unchanged. The same seed wipe benefits ML-KEM and ML-DSA key generation, whose matrices were not re-read.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 2026-12-20 | `slh-dsa.ts` and its `utils.ts` vendored from `@noble/post-quantum@0.8.0` into `packages/core/src/vendor/slh-dsa/` (NOTICE with pristine sha256) and `slh-dsa-sha2-128s` wired to the copy. F205-03 closed: PRFmsg tail, Hmsg output, inner digest and MGF1 seed, verify's M′ and buffers wiped in the vendored code, and `verify` wipes its encoding of a string message in the SDK → `CONFORMING`. F205-06: the six `slh-dsa.js` sites made integer-only; stays `NONCONFORMING`, now only for `@noble/hashes`. Tests failing first, then passing; ACVP groups pass on the vendored copy. Counts: 11 CONFORMING, 1 CONFORMING (delegated), 4 INDETERMINATE, 2 NONCONFORMING. New §3.14; §3.12 marked superseded for the two rows. `FIPS_ALGORITHMS` unchanged.                                                                                                                                                                                                                                                        |
| 2026-12-20 | `verify` returns `false` for a context over 255 bytes, for every signature algorithm (FIPS 205 Algorithms 24/25 step 1); `sign` still throws `INVALID_CONTEXT`. F205-14 → `CONFORMING`. F205-05: the absence of a private-key-possession check is documented in `SECURITY.md`; row stays `INDETERMINATE`. Tests failing first, then passing. Counts: 12 CONFORMING, 1 CONFORMING (delegated), 4 INDETERMINATE, 1 NONCONFORMING (F205-06, `@noble/hashes`). New §3.15. `FIPS_ALGORITHMS` unchanged.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| 2026-12-24 | Dependency update, no row status changed: `@pqc-sdk/core` now pins `@noble/post-quantum` `0.8.1`, `@noble/curves` `2.5.2` and `@noble/hashes` `2.5.1`. SLH-DSA-SHA2-128s runs on the vendored copy, which is unchanged; the `@noble/hashes` files cited in §3.12 are byte-identical in 2.5.1 (§3.13). The ACVP vectors and the byte-for-byte comparison with the provider's SLH-DSA (now 0.8.1) pass.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| 2026-12-28 | F205-05 → `CONFORMING`: `checkSecretKey` (opt-in, also `pqc.keys.checkSecretKey`) checks the 64-byte length, recomputes PK.root with the vendored deterministic keygen from SK.seed ‖ SK.prf ‖ PK.seed, and compares it, and an optional public key, in constant time; it wipes the seed and the regenerated pair. `sign` and `verify` unchanged. `check-secret-key.test.ts`, written failing first (30 of 31 failed), uses the ACVP keyGen cases, one-bit flips, wrong lengths and a mismatched public key (§3.16). `SECURITY.md` updated. Counts: 13 CONFORMING, 1 CONFORMING (delegated), 3 INDETERMINATE, 1 NONCONFORMING. `FIPS_ALGORITHMS` citation → `index.ts:108`, `SUPPORTED_ALGORITHMS` → `:70`/`:77`.                                                                                                                                                                                                                                                                                                      |
