# FIPS 205 (SLH-DSA) — Conformance Matrix

**Object of assessment:** `@pqc-sdk/core` @ `0.8.3`, commit `3d76be9`, branch `main`
**Normative document:** FIPS 205, _Stateless Hash-Based Digital Signature Standard_
(NIST, 13 August 2024)
**Primitive provider:** `@noble/post-quantum@0.7.1` (exact pin) — exports all 12 parameter
sets; the SDK registers **one**, `slh_dsa_sha2_128s`, imported unmodified (see §1.3)
**Assessment date:** 2026-09-08 (registry pass — Phase 1); 2026-09-09 (scope-decision
recording — see §1.3, §4.3); 2026-12-03 (rationale re-check against `@pqc-sdk/core` @
`0.12.2`, commit `105ba27` — decision reopened, see §1.3, §4.3); 2026-12-05 (applicability
update for the opt-in registration of `slh-dsa-sha2-128s`, commit `46596b5` — see §1.3, §4.3)

> The dependency pin moved to 0.8.0 on 2026-12-10, which rewrote `slh-dsa`. This document
> describes 0.7.1, including its line references; none of it was re-checked against 0.8.0.

**Method:** normative registry only. Requirements were extracted from the standard and
mapped to the code surface that governs them. **No conformity determination was made.**
Since 2026-12-05 one parameter set, SLH-DSA-SHA2-128s, is registered as an explicit opt-in.
The 18 rows that bear on it are `NOT EVALUATED`: applicable, with no determination attempted
yet. The 3 HashSLH-DSA rows stay `NOT APPLICABLE` because the SDK exposes the pure variant
only. Both are _applicability_ findings, verified against the code, not conformity ones.

---

## 1. Scope and reading instructions

This matrix registers the normative content of FIPS 205 that would bear on an SLH-DSA
surface in `packages/core`. It is the FIPS 205 counterpart of
`docs/compliance/FIPS-203-MATRIX.md` and `FIPS-204-MATRIX.md`, and uses the same eight
columns, the same status vocabulary, and the same evidence discipline. Row identifiers use
the `F205-` prefix.

> **Read this before the table.** Unlike the ML-KEM and ML-DSA matrices, **no row here has a
> conformity state.** Until 2026-12-05 there was no SLH-DSA implementation to assess; since
> then one parameter set, SLH-DSA-SHA2-128s, is registered as an explicit opt-in, and the
> rows that bear on it are `NOT EVALUATED` — applicable, not yet assessed. Passing NIST ACVP
> known-answer tests is not a determination under this matrix. Nothing in this document
> should be read as a claim of FIPS 205 conformance, in either direction. The scope decision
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
opt-in registration of SLH-DSA-SHA2-128s, the 18 rows that bear on that parameter set are
`NOT EVALUATED`. The 3 HashSLH-DSA rows (F205-16 … F205-18) stay `NOT APPLICABLE`, the same
treatment given to the HashML-DSA rows in `FIPS-204-MATRIX.md` §3.9: the SDK exposes the
pure variant only.

`NOT EVALUATED` here means "applicable, and no determination has been attempted yet", **not**
"conforming". Passing the NIST ACVP known-answer tests does not settle any row: the
floating-point findings in the other two matrices passed their KATs the entire time.

### 1.3 Boundary of responsibility — one opt-in parameter set

Verified against the code, not assumed (re-checked 2026-12-05 at commit `46596b5`):

| Surface                                    | State                                                                                                   |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| `SignatureAlgorithm` (`types.ts:22`)       | `'ml-dsa-44' \| 'ml-dsa-65' \| 'ml-dsa-87' \| 'slh-dsa-sha2-128s'`                                      |
| `SIGNATURE_ALGORITHMS` (`algorithms.ts`)   | four entries; `slh-dsa-sha2-128s` at `algorithms.ts:174`                                                |
| `SUPPORTED_ALGORITHMS` (`index.ts:64`)     | includes `slh-dsa-sha2-128s` (`index.ts:71`)                                                            |
| `FIPS_ALGORITHMS` (`index.ts:100`)         | ML-KEM and ML-DSA only — `slh-dsa-sha2-128s` deliberately **not** listed (rows not evaluated)           |
| Import of `@noble/post-quantum/slh-dsa.js` | `slh_dsa_sha2_128s` only, unmodified (`algorithms.ts:2`); no other parameter set, no `.prehash()`       |
| Default algorithm                          | unchanged — `pqc.keys.generate()` returns X-Wing; `ml-dsa-65` remains the recommended signing algorithm |

The SDK exposes SLH-DSA-SHA2-128s only when a caller asks for it by name. Provider
availability alone still does not make any of the other 11 parameter sets part of the
SDK's supported surface.

**The provider, by contrast, implements SLH-DSA completely** — all 12 parameter sets of
Table 2, plus `.prehash()` on each (§3.9). That asymmetry is the single most important fact
in this document, and it cuts the way the other matrices already record: **availability in
the provider is availability only, never conformance.** Registering a parameter set would
require its own row-by-row determination against this matrix, exactly as
`FIPS-204-MATRIX.md` §3.1 requires for ML-DSA-44 and ML-DSA-87.

SLH-DSA-SHA2-128s is registered straight from the npm package, so it is **Provider-scope**:
`dist` imports `@noble/post-quantum` as an external runtime import, consumers execute their
own registry-resolved copy, and no patch in this repository would reach it. That differs
from the other two algorithm families — both ML-KEM (`packages/core/src/vendor/ml-kem/`) and
ML-DSA (`packages/core/src/vendor/ml-dsa/`) are vendored and modified, as `SECURITY.md`
states. The choice is recorded at `algorithms.ts:20`: no FIPS 205 correction has been
identified that would require vendoring. If evaluating a row finds one, vendoring becomes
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
   provider (`@noble/post-quantum@0.7.1`, Node 26.13, Intel Core i7-7700HQ, 1 KiB message):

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
`RBG_FAILURE` (`sign.ts:112`). Known-answer tests use one SHA2-128s group each from the pinned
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

| Req ID      | FIPS 205 Quote                                                                                                                                                                                                                               | Section               | Normative Force      | Applicability                                                                                    | SDK Component                                                   | Evidence Required                                                                                        | Current Status                |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------- | -------------------- | ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- | ----------------------------- |
| **F205-01** | "For each invocation of key generation, each of these values shall be a fresh (i.e., not previously used) random value generated using an approved random bit generator (RBG), as prescribed in SP 800-90A, SP 800-90B, and SP 800-90C"      | §3.1                  | SHALL                | Applicable — `slh-dsa-sha2-128s` key generation                                                  | `keys.ts` (`generate`) + provider `slh_dsa_sha2_128s.keygen`    | Three fresh values per invocation (SK.seed, SK.prf, PK.seed), from an RBG validated under SP 800-90A/B/C | **NOT EVALUATED** — see §3.1  |
| **F205-02** | "Moreover, the RBG used shall have a security strength of at least 8𝑛 bits."                                                                                                                                                                 | §3.1                  | SHALL                | Applicable — 𝑛 = 16 for SHA2-128s, so at least 128 bits                                          | Host RBG — outside repository control                           | Documented host security strength ≥ 128/192/256 bits for 𝑛 = 16/24/32                                    | **NOT EVALUATED** — see §3.1  |
| **F205-03** | "implementations of SLH-DSA shall ensure that any local copies of the inputs and any potentially sensitive intermediate data are destroyed as soon as they are no longer needed."                                                            | §3.1                  | SHALL                | Applicable — SHA2-128s keygen, signing and verification paths                                    | Provider internals + SDK-held inputs (`sign.ts`)                | Zeroization on keygen, signing **and verification**, covering local copies of message/signature/pk       | **NOT EVALUATED** — see §3.2  |
| **F205-04** | "In the case of SLH-DSA, where public-key validation is required, implementations shall verify that the public key is 2𝑛 bytes in length."                                                                                                   | §3.1                  | SHALL                | Applicable — SHA2-128s public keys (2𝑛 = 32 bytes)                                               | `algorithms.ts` (`requireKey`), `sign.ts` (`verify`)            | Public key length checked as exactly 2𝑛 bytes for the parameter set                                      | **NOT EVALUATED** — see §3.3  |
| **F205-05** | "the owner of the private key shall check that the private key is 4𝑛 bytes in length and shall use SK.seed and PK.seed to recompute PK.root and compare the newly generated value with the value in the private key"                         | §3.1                  | SHALL                | Applicable to SHA2-128s secret keys (4𝑛 = 64 bytes); conditional on regeneration-based assurance | No dedicated entry point; would be a new `keys.ts` function     | A regeneration check: 4𝑛-byte length, PK.root recomputed and compared                                    | **NOT EVALUATED** — see §3.3  |
| **F205-06** | "Implementations of SLH-DSA shall not use floating-point arithmetic, as rounding errors in floating point operations may lead to incorrect results in some cases."                                                                           | §3.1                  | SHALL                | Applicable — SHA2-128s code path in the provider                                                 | Provider `slh-dsa.js` (unmodified)                              | Integer-only implementation throughout, including `gen_len2` (Algorithm 1)                               | **NOT EVALUATED** — see §3.4  |
| **F205-07** | "it is recommended that this value be precomputed. For all parameter sets in this standard, 𝑙𝑒𝑛2 is 3."                                                                                                                                      | §3.1                  | Recommendation       | Applicable — SHA2-128s code path in the provider                                                 | Provider `slh-dsa.js` (unmodified)                              | `len2` precomputed rather than derived at runtime by Algorithm 1                                         | **NOT EVALUATED** — see §3.4  |
| **F205-08** | "As WOTS+, XMSS, FORS, and hypertree signature schemes are not approved for use as stand-alone signature schemes, cryptographic modules should not make interfaces to these components available to applications."                           | §3.2                  | SHOULD NOT           | Applicable — SHA2-128s is exposed through `@pqc-sdk/core`                                        | `index.ts` export map                                           | No WOTS+/XMSS/FORS/hypertree entry point reachable from `@pqc-sdk/core`                                  | **NOT EVALUATED** — see §3.5  |
| **F205-09** | "Care must be taken to protect implementations against attacks, such as side-channel attacks or fault attacks"                                                                                                                               | §3.2                  | MUST (undefined)     | Applicable — SHA2-128s code path in the provider                                                 | Provider internals                                              | Interpretation of the undefined keyword is open; §3.2 is explicitly non-normative                        | **NOT EVALUATED** — see §3.5  |
| **F205-10** | "Other than for testing purposes, the interfaces for key generation and signature generation specified in this section should not be made available to applications, as any random values … shall be generated by the cryptographic module." | §9 (preamble)         | SHOULD NOT + SHALL   | Applicable — SHA2-128s keygen and signing are exposed                                            | `index.ts` export map; cf. `keys.ts:60` for the ML-DSA analogue | Derandomized `slh_keygen_internal` / `slh_sign_internal` absent from the package export map              | **NOT EVALUATED** — see §3.6  |
| **F205-11** | "4: if SK.seed = NULL or SK.prf = NULL or PK.seed = NULL then / 5: return ⊥ ▷ return an error indication if random bit generation failed"                                                                                                    | §10.1, Alg. 21        | Definitional         | Applicable — SHA2-128s key generation                                                            | `keys.ts` (`generate`)                                          | RBG failure during key generation produces an error indication and yields no key                         | **NOT EVALUATED** — see §3.7  |
| **F205-12** | "5: if 𝑎𝑑𝑑𝑟𝑛𝑑 = NULL then / 6: return ⊥ ▷ return an error indication if random bit generation failed"                                                                                                                                        | §10.2, Alg. 22 & 23   | Definitional         | Applicable — SHA2-128s signing                                                                   | `sign.ts` (`sign`, `sampleRandomness`)                          | RBG failure during signing produces an error indication and yields no signature                          | **NOT EVALUATED** — see §3.7  |
| **F205-13** | "1: if \|𝑐𝑡𝑥\| > 255 then / 2: return ⊥ ▷ return an error indication if the context string is too long"                                                                                                                                      | §10.2, Alg. 22 & 23   | Definitional         | Applicable — SHA2-128s signing                                                                   | `sign.ts:13` (`MAX_CONTEXT_LENGTH`), shared with ML-DSA         | Contexts over 255 bytes refused on signing with a documented `PqcError`                                  | **NOT EVALUATED** — see §3.8  |
| **F205-14** | "1: if \|𝑐𝑡𝑥\| > 255 then / 2: return false"                                                                                                                                                                                                 | §10.3, Alg. 24 & 25   | Definitional         | Applicable — SHA2-128s verification                                                              | `sign.ts` (`verify`)                                            | Oversized context on **verify** returns `false`, not an error — asymmetric with Alg. 22/23               | **NOT EVALUATED** — see §3.8  |
| **F205-15** | "If the default hedged variant of slh_sign_internal is used, the 𝑛-byte random value 𝑎𝑑𝑑𝑟𝑛𝑑 shall be generated by the cryptographic module that runs slh_sign_internal."                                                                     | §10.2                 | SHALL                | Applicable — SHA2-128s hedged signing                                                            | `sign.ts:112-124` + provider `sign`                             | `addrnd` sampled inside the module, never accepted from callers on a production path                     | **NOT EVALUATED** — see §3.9  |
| **F205-16** | "In the case of hash_slh_sign, the hash or XOF of the content to be signed must be computed within a FIPS 140-validated cryptographic module"                                                                                                | §10.2                 | MUST (undefined)     | Not applicable — no HashSLH-DSA surface                                                          | Provider `.prehash()` — present, unreferenced by this SDK       | —                                                                                                        | **NOT APPLICABLE** — see §3.9 |
| **F205-17** | "the digest that is signed needs to be generated using an approved hash function or XOF … that provides at least 8𝑛 bits of classical security strength against both collision and second preimage attacks"                                  | §10.2                 | Undefined ("needs")  | Not applicable — no HashSLH-DSA surface                                                          | Provider `.prehash(hash)` — caller-selected hash                | —                                                                                                        | **NOT APPLICABLE** — see §3.9 |
| **F205-18** | "a single key pair may be used for both pure and pre-hash signatures, it is recommended that each key pair only be used for one version or the other."                                                                                       | §10.2                 | MAY + Recommendation | Not applicable — SDK exposes the pure variant only                                               | `keys.ts` (`generate`)                                          | —                                                                                                        | **NOT APPLICABLE** — see §3.9 |
| **F205-19** | "In general, the pure version is preferred."                                                                                                                                                                                                 | §10.2                 | Recommendation       | Applicable — the pure variant is the only one exposed                                            | `sign.ts`                                                       | If both variants are offered, the pure one is the default                                                | **NOT EVALUATED** — see §3.9  |
| **F205-20** | "2: 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ← 𝑎𝑑𝑑𝑟𝑛𝑑 ▷ substitute 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ← PK.seed for the deterministic variant" + "skip lines 4 through 7 for the deterministic variant"                                                                                                | §9.2 Alg. 19; Alg. 22 | Definitional         | Applicable — SHA2-128s signing                                                                   | `types.ts` (`SignatureOptions`) + `sign.ts`                     | Which variant(s) the public API can reach, and whether a caller can select the deterministic one         | **NOT EVALUATED** — see §3.10 |
| **F205-21** | "The 12 parameter sets included in Table 2 were designed to meet certain security strength categories defined by NIST in its original Call for Proposals"                                                                                    | §11, Table 2          | Definitional         | Applicable — 1 of 12 registered (SLH-DSA-SHA2-128s)                                              | `types.ts:22`, `algorithms.ts:174` (`SIGNATURE_ALGORITHMS`)     | Registry entry, exported type member, Table 2 pk/sig byte lengths, ACVP round-trip per set               | **NOT EVALUATED** — see §3.11 |

---

## 3. Registry notes

These notes record what was **read from the standard** and what the code surface **is**. They
contain no conformity determinations.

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
assumed to have the same answer.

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
comparing it to the stored value. Nothing in the SDK offers a private-key-possession
assurance surface today.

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

The ML-DSA analogue is F204-11 / F204-15, where `generateKeyPairFromSeed` (`keys.ts:60`) is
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
signing draws its 16-byte `addrnd` through `sampleRandomness` (`sign.ts:112`), the same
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
it must be settled before the row is assigned a state.

### 3.9 F205-15 … F205-19 — Pure vs. pre-hash (HashSLH-DSA)

**Verified before writing these rows, as the same discipline required for HashML-DSA in
`FIPS-204-MATRIX.md` §3.9.**

- The provider implements pre-hash: `slh-dsa.d.ts:96` declares
  `prehash: (hash: TArg<CHash>) => TRet<Signer>`, and every one of the 12 exported parameter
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

What the provider **is**, recorded without evaluation: `slh-dsa.js:385-388` maps
`extraEntropy === false` to `random = copyBytes(pkSeed)` — precisely the standard's
substitution — and `extraEntropy === undefined` to `randomBytes(N)`, the hedged default.

`FIPS-204-MATRIX.md` §3.7 settled the equivalent ML-DSA question by finding that
`toNobleOptions` (`sign.ts:14-25`) constructs a fresh options object and discards
`extraEntropy`, making the deterministic variant unreachable. **That finding is about
`sign.ts`'s ML-DSA path.** For SLH-DSA-SHA2-128s, recorded without evaluation: `sign.ts`
always passes a freshly sampled `extraEntropy` (`sign.ts:112-124`), never `false`, so the
provider's `copyBytes(pkSeed)` branch is not reached through the public API. That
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

|                       | Exported by `@noble/post-quantum@0.7.1`                   | Registered in the SDK                          |
| --------------------- | --------------------------------------------------------- | ---------------------------------------------- |
| SHAKE family (6 sets) | `slh_dsa_shake_{128,192,256}{s,f}` — `slh-dsa.js:622-652` | **none**                                       |
| SHA2 family (6 sets)  | `slh_dsa_sha2_{128,192,256}{s,f}` — `slh-dsa.js:784-814`  | `slh-dsa-sha2-128s` only (`algorithms.ts:174`) |

The provider covers Table 2 **exactly** — 12 of 12, with no extras and no omissions.
The SDK registers **1 of 12**: SLH-DSA-SHA2-128s (𝑛 = 16, category 1, 32-byte public key,
64-byte secret key, 7,856-byte signature), opt-in only.

The two structural blockers this section recorded on 2026-09-08 were removed by the
ML-DSA-44/87 work (re-checked 2026-12-03), which is what let the 2026-12-05 registration
proceed without a type refactor:

- `types.ts:22` now declares `SignatureAlgorithm` as an open multi-member union, which
  includes `'slh-dsa-sha2-128s'` since 2026-12-05.
- `SignerSpec.signer` (`algorithms.ts:79`) is now typed by the structural `NobleSigner`
  interface (`algorithms.ts:61`), the signature-side counterpart of `NobleKem`, rather than
  the concrete `typeof ml_dsa65`. Registering an SLH-DSA set no longer requires a type
  refactor first; it requires the provider's `sign`/`verify` to satisfy that interface.

The signature sizes are also an integration consideration rather than a conformance one, and
are noted so a later phase costs them deliberately: at 7 856–49 856 bytes, SLH-DSA signatures
are 2.4× to 15× the 3 309-byte ML-DSA-65 signature.

---

## 4. Summary

Registry pass — **no conformity determinations were made**.

| Status         | Count  | Req IDs                              |
| -------------- | ------ | ------------------------------------ |
| NOT EVALUATED  | 18     | F205-01 … F205-15, F205-19 … F205-21 |
| NOT APPLICABLE | 3      | F205-16 … F205-18 (HashSLH-DSA)      |
| **Total**      | **21** |                                      |

Until 2026-12-05 every row was `NOT APPLICABLE` because SLH-DSA was not implemented: first
as an unexamined gap, from 2026-09-09 as a recorded scope decision (signature size, pure-JS
performance cost, use-case fit), reopened on 2026-12-03 (§1.3). Since SLH-DSA-SHA2-128s is
registered as an explicit opt-in, the 18 rows that bear on it are `NOT EVALUATED`, and the
3 HashSLH-DSA rows stay `NOT APPLICABLE` because only the pure variant is exposed. These are
applicability findings verified against the code, not conformity judgements. ML-DSA-65
remains the recommended signature algorithm, and `slh-dsa-sha2-128s` is kept out of
`FIPS_ALGORITHMS` until its rows are evaluated. §4.2 governs that work.

### 4.1 What this document does not say

- It does not claim FIPS 205 conformance, in whole or in part, including for the registered
  SLH-DSA-SHA2-128s set.
- It does not claim any requirement is breached. The observations recorded in §3.7, §3.8
  and §3.10 are inputs to an evaluation, not findings.
- It makes no claim about the provider's SLH-DSA implementation. `slh-dsa.js` was inspected
  only for its **export surface** and for the two facts recorded in §3.9 and §3.10. Its
  arithmetic, zeroization and RBG behaviour are unexamined.
- It makes no claim of FIPS validation. Nothing in this repository has been submitted to, or
  evaluated under, the NIST CMVP or CAVP.
- It assigns no status from ACVP evidence. Since 2026-12-05 the repository carries pinned
  NIST ACVP-Server public samples for SLH-DSA-SHA2-128s (one group each of keyGen, sigVer
  and hedged sigGen, `packages/core/src/vectors/slhdsa-sha2-128s-*.json`). They are
  assurance evidence for that set's known-answer behaviour, not a determination of any row.

### 4.2 Entry conditions for an implementation phase

Recording the scope decision in §1.3 (2026-09-09) changed nothing below: this remains the
complete, unchanged technical starting point for an implementation phase, and it is what a
consumer's concrete use case would trigger working through — reopening the decision does
not skip these steps or shorten this list.

1. ~~Refactor `SignerSpec.signer` from `typeof ml_dsa65` to a structural interface before
   registering any SLH-DSA parameter set (§3.11).~~ **Done** — `NobleSigner`
   (`algorithms.ts:61`), re-checked 2026-12-03. Confirm the provider's SLH-DSA
   `sign`/`verify` options (`context`, `extraEntropy`) satisfy it before registering a set.
2. ~~Decide which of the 12 sets to expose.~~ **Decided** — SLH-DSA-SHA2-128s only, as an
   explicit opt-in (2026-12-05). Availability in the provider is not conformance; this set
   still needs its own pass over this matrix, and any further set needs one of its own.
3. Read `slh-dsa.js` before assigning any status — especially F205-06 (§3.4) and F205-03
   (§3.2). Neither the ML-KEM nor the ML-DSA finding transfers.
4. Treat F205-13 and F205-14 as separate rows: signing returns `⊥`, verification returns
   `false` (§3.8).
5. Do not assume the `RBG_FAILURE` work covers SLH-DSA keygen or signing (§3.7).
6. Decide the §1.3 boundary explicitly and carry it into every conclusion: imported
   unmodified from the npm package, SLH-DSA is **Provider-scope**; vendored into
   `packages/core/src/vendor/` like `ml-kem.ts` and `ml-dsa.ts`, it is in repository scope and
   correctable here. (Corrected 2026-12-03: this item previously stated that `ml-dsa.js` was
   not vendored; it now is.) As of 2026-12-05 SLH-DSA-SHA2-128s is imported unmodified, so
   it is Provider-scope (§1.3); revisit this if evaluating a row finds a defect in
   `slh-dsa.js`.

### 4.3 Change log

| Date       | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2026-09-08 | Registry pass (Phase 1). 21 rows registered from FIPS 205; all NOT APPLICABLE, SLH-DSA being unimplemented. Provider exports all 12 Table 2 parameter sets; the SDK registers none. No code changed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| 2026-09-09 | Scope-decision recording (documentation only, no code changed, no row status changed). §1.3 now records SLH-DSA's absence as a deliberate decision — signature size (7,856–49,856 bytes per Table 2 vs. 3,309 bytes for ML-DSA-65, re-verified against the published PDF), pure-JS performance cost (SPHINCS+'s tens-of-thousands-of-hash-invocations path, no native acceleration available), and use-case fit (a hedge against a lattice cryptanalytic break, aimed at firmware signing and long-lived roots of trust, not this SDK's request/response and file-level target) — rather than an unexamined gap. ML-DSA-65 recorded as the recommended signature algorithm; consumers with a genuine SLH-DSA requirement pointed toward a CMVP-validated module. Same reasoning added to `README.md` and `SECURITY.md`. Explicitly reopenable: §4.2's entry conditions are unchanged and are what a concrete use case would trigger working through. All 21 rows remain NOT APPLICABLE.                                |
| 2026-12-03 | Rationale re-check and reopening (documentation only, no code changed, no row status changed), against `0.12.2` @ `105ba27`. §1.3 surface table refreshed (three ML-DSA sets registered; `SUPPORTED_ALGORITHMS` and comment line numbers updated). §1.3 scope boundary corrected: ML-DSA is now vendored, so SLH-DSA's Provider-scope status is a choice, not a given. Factor 2 corrected: the cost is in signing, not verification; indicative timings added. Factor 3 revised in light of the 2026-12-02 ONCD/NSA/CISA joint statement and public reports of a theoretical quantum algorithm against structured-lattice problems, and of the SDK's signature-only lack of a non-lattice alternative. Decision reopened; direction under consideration is an explicit opt-in SLH-DSA-SHA2-128s with no default change. §3.11 blockers marked resolved (`NobleSigner`, multi-member `SignatureAlgorithm`); size ratio corrected to 2.4×. §4.2 item 1 marked done; item 6 corrected. All 21 rows remain NOT APPLICABLE. |
| 2026-12-05 | Applicability update for the opt-in registration of SLH-DSA-SHA2-128s (`slh-dsa-sha2-128s`, commit `46596b5`); no conformity determination made. §1.3 surface table refreshed (four signature sets; `FIPS_ALGORITHMS` unchanged) and the scope boundary recorded as Provider-scope (imported unmodified). The 18 rows that bear on the registered set move from NOT APPLICABLE to NOT EVALUATED; F205-16 … F205-18 (HashSLH-DSA) stay NOT APPLICABLE, the pure variant being the only one exposed. §3.7, §3.8 and §3.10 record the observed code paths without evaluating them, including that `verify` throws `INVALID_CONTEXT` for contexts over 255 bytes where Algorithms 24/25 prescribe `false`. §3.11 and §4 counts updated; §4.1 notes the pinned ACVP samples; §4.2 item 2 marked decided, item 6 updated.                                                                                                                                                                                                    |
