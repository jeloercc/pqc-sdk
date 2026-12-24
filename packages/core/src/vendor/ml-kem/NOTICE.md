# Third-party notice — vendored ML-KEM

This directory contains source code copied from a third-party package. It is **not**
original work of the `pqc-sdk` authors, and the license and copyright notice below apply
to it in full.

## Provenance

| Field               | Value                                           |
| ------------------- | ----------------------------------------------- |
| Source package      | `@noble/post-quantum`                           |
| Version vendored    | **0.7.1** (exact)                               |
| Upstream repository | https://github.com/paulmillr/noble-post-quantum |
| Upstream author     | Paul Miller (https://paulmillr.com)             |
| License             | MIT                                             |
| Date vendored       | 2026-09-07                                      |

### Files copied

Copied verbatim from the package's `src/` directory, then modified as recorded in each
file's header comment:

| File           | Upstream path      | sha256 of the pristine copy, before local edits                    |
| -------------- | ------------------ | ------------------------------------------------------------------ |
| `ml-kem.ts`    | `src/ml-kem.ts`    | `774c5e295b0fc82ceb3999f1f8a37a845fb0a48326a4648c5224b9ea49f0823b` |
| `_crystals.ts` | `src/_crystals.ts` | `6fd3e3340618c4da1d1bcde76893beed5ea642274f874e8b25dfea4af13660ec` |
| `utils.ts`     | `src/utils.ts`     | `4d257a3f99c8ac0d6e74116086021e125de7d012a827e68af1f0a91b57034a02` |

Those digests let a reviewer reproduce the starting point exactly:

```sh
shasum -a 256 node_modules/@noble/post-quantum/src/{ml-kem,_crystals,utils}.ts
```

`ml-dsa.ts` is vendored separately, into `../ml-dsa/ml-dsa.ts` (same version and license;
provenance and modifications in that file's header). `slh-dsa.ts` is vendored separately
too, from **0.8.0** with its own 0.8.0 `utils.ts`, into `../slh-dsa/` (provenance in
`../slh-dsa/NOTICE.md`). `falcon.ts`, `hybrid.ts`, `webcrypto.ts` and `index.ts` are
**not** vendored. `@noble/hashes` and `@noble/curves` are **not** vendored either; they
remain ordinary external dependencies.

## Why this code is vendored

The published `dist` of `@pqc-sdk/core` imports `@noble/post-quantum` as an _external
runtime import_ rather than inlining it. Consumers therefore execute their own
registry-resolved copy of the package, and no local patch, `overrides` entry, or
`pnpm patchedDependencies` entry in this repository can reach them.

Two FIPS 203 findings recorded in `docs/compliance/FIPS-203-MATRIX.md` are located in the
provider's ML-KEM code:

- **F203-19** — `Compress_d` used IEEE-754 floating-point division, which FIPS 203 §3.3
  and §4.2.1 prohibit outright ("Implementations of ML-KEM shall not use floating-point
  arithmetic").
- **F203-11** — a random-bit-generation failure inside `Encaps` was indistinguishable
  from an invalid encapsulation key, whereas FIPS 203 Algorithm 20 steps 2–4 define it as
  a separate error condition.

Vendoring the minimal ML-KEM surface into `src/` is the only mechanism by which those
corrections actually ship to consumers of this SDK. Each modification is annotated inline
and covered by a regression test under `packages/core/src/vendor/ml-kem/__tests__/`.

`@noble/post-quantum` remains a dependency of this package. As of 2026-09-09 it no longer
provides X-Wing: `x-wing`'s embedded ML-KEM-768 ran the two defects above on every
encapsulation and decapsulation until then (see `docs/compliance/FIPS-203-MATRIX.md`
§3.10), because `@noble/post-quantum/hybrid.js` builds its `ml_kem768_x25519` preset from
that package's own unpatched `ml-kem.ts`, not from this vendored copy.
`packages/core/src/x-wing.ts` closes that gap by reconstructing the same preset from
`hybrid.js`'s public `combineKEMS`, `expandSeedXof` and `_ecdhKem` exports — generic
seed-expansion/composition glue with no ML-KEM arithmetic in it, so it did not need
vendoring — substituting this directory's `ml_kem768` for the npm-internal one.

What `@noble/post-quantum` still provides to this package: that combiner glue for
X-Wing, plus Falcon (not implemented by this SDK). ML-DSA is vendored separately, under
`packages/core/src/vendor/ml-dsa/`, and SLH-DSA under `packages/core/src/vendor/slh-dsa/`
(2026-12-20), for the same reason as ML-KEM. Only
the ML-KEM entry points in `packages/core/src/algorithms.ts`, plus `x-wing.ts`'s
reconstructed preset, resolve to this vendored copy.

## Maintenance

### Owned-buffer cleanup follow-up (2026-11-21)

Local changes in `ml-kem.ts` clear PRF sampling bytes, polynomial products and
partially initialized helper scratch; both decapsulation paths clear assigned
intermediates in `finally`, and failed encapsulation clears its unreturned
candidate. Borrowed inputs, returned outputs and reusable public caches retain
their ownership contracts. `utils.ts` clears owned nested encodings and partial
aggregate outputs if encoding fails; it does not erase borrowed raw fields.
The shared helpers are also used by vendored ML-DSA and retain its regression
coverage. `_crystals.ts` arithmetic is unchanged.

`cleanup.test.ts` invokes process-isolated observation with staged faults and
uninstrumented controls. Such observation establishes visible buffer contents;
it does not guarantee physical erasure or compiled constant-time execution.
The existing license, upstream version and pristine-file digests above are
unchanged. A local patch must never replace a pristine digest with a patched one.

When upgrading `@noble/post-quantum`, re-vendor rather than hand-merge:

1. Copy the three files again from the new version's `src/`.
2. Re-apply the modifications listed in each file header (they are small and localised).
3. Update the version, date and digests in this file.
4. Confirm `@noble/post-quantum/hybrid.js` still exports `combineKEMS`, `expandSeedXof`
   and `_ecdhKem` with the shapes `packages/core/src/x-wing.ts` relies on.
   `_ecdhKem`'s leading underscore is Noble's own convention for an internal API (its
   README says so explicitly), so the package does not owe these a semver guarantee — a
   removed or reshaped export is a real upgrade hazard, not a hypothetical one.
5. Run the full `packages/core` test suite. The equivalence and ACVP vector tests are the
   tripwire — do not adjust them to match new output. `x-wing.test.ts` is the tripwire
   specific to step 4: it fails if `hybrid.js`'s own `ml_kem768_x25519` preset ever
   diverges from `x-wing.ts`'s reconstruction of it.

### Upstream 0.8.0 fixes carried onto 0.7.1 (2026-12-10)

The npm dependency moved to 0.8.0; the vendored sources did not. Two ML-KEM changes
from upstream 0.8.0 are re-implemented in `ml-kem.ts` (items 7 and 8 of its header):
prepared keys throw after `clean()`, and both decapsulation paths work from one copy
of the ciphertext. `__tests__/upstream-0.8-fixes.test.ts` covers them. The version and
digests above still describe the 0.7.1 starting point.

### Upstream 0.8.0 security fixes carried onto 0.7.1 (2026-12-22)

The remaining security fixes from upstream commit 2937219 (released in 0.8.0) are
re-implemented in the vendored files. Each change is marked `LOCAL MODIFICATION
(upstream 0.8.0)` in the code and listed in the file's header.

- `ml-kem.ts` (item 9): `encapsulate()` validates, hashes and encrypts one owned copy of
  the public key. `prepare()` runs the modulus check on its detached copy, not on the
  caller's buffer. Both encapsulation paths return the shared secret as its own copy
  and wipe all 64 bytes of `kr`.
- `../ml-dsa/ml-dsa.ts` (item 5): `verify` decodes σ from one owned copy, and a signature
  of the wrong length throws a `RangeError`. In 0.7.1 it returned `false`. The SDK's
  `verify` still returns `false` for it, through its catch in `sign.ts`.
- `_crystals.ts` (item 3): `XOF128`/`XOF256` reject a `blockLen` of 0.
- `utils.ts` (item 3):
  - `checkOptKeys` reads accepted options only through own properties (`getOwnOption`).
  - `validateOpts` rejects every ArrayBuffer view.
  - `splitCoder` and `vecCoder` check their lengths with `anumber`.
  - `getMessagePrehash` checks that `hash(msg)` is `hash.outputLen` bytes.

Two parts of upstream 0.8.0 are left out on purpose:

- **The plain-object check stays.** 0.8.0 dropped the 0.7.1 check in `validateOpts`
  that rejects option bags with a custom prototype. That is a relaxation, not a fix, so
  the vendored copy keeps the check.
- **The `aobject` brand check is not ported.** It falls outside the 2937219 fix list
  carried here.

Not taken either: the speed rewrites (upstream 22dfa0a and 657afad) and anything from
0.8.1. `__tests__/upstream-0.8-security-fixes.test.ts`,
`../ml-dsa/__tests__/verify-zeroization.test.ts` and `../../signature-length.test.ts`
cover the fixes. The version and digests above still describe the 0.7.1 starting point.

### Upstream 0.8.1 reviewed: no applicable security fixes (2026-12-23)

`@noble/post-quantum` 0.8.1 was compared with 0.8.0 for the files this notice covers:
`ml-kem.ts`, `_crystals.ts`, `utils.ts` and `../ml-dsa/ml-dsa.ts`. The source was taken
from `npm pack`. None of the security changes applies to the vendored copies, so nothing
was ported and no file changed.

| File           | Speed changes in 0.8.1                                                                                       | Hardening in 0.8.1                                                                                                                                           | Applies here                                    |
| -------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------- |
| `ml-kem.ts`    | Bit-interleaved Keccak sponge (new `_hashes.ts`), one scratch slab per operation, a shared `decapsCore`      | Validation and wiping as in 0.8.0. Only addition: `H(ek)`, which is public, is wiped, in buffers that exist only in the rewrite                              | No                                              |
| `ml-dsa.ts`    | The same sponge, one scratch slab, fused norm checks, helpers split per parameter set. `verify` is unchanged | None. The ETA/GAMMA parameter checks in `getDilithium` are removed, which relaxes validation. A new comment states that the NTT and matrix paths use float64 | No. The vendored copy is integer-only (F204-13) |
| `_crystals.ts` | —                                                                                                            | No change                                                                                                                                                    | —                                               |
| `utils.ts`     | —                                                                                                            | Documentation only, and `cleanBytes` now ignores `undefined` entries                                                                                         | No                                              |

The version and digests above still describe the 0.7.1 starting point. The 0.8.0 fixes
carried onto it are listed in the section above.

## License

The following applies to `ml-kem.ts`, `_crystals.ts` and `utils.ts` in this directory.

```
The MIT License (MIT)

Copyright (c) 2024 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```
