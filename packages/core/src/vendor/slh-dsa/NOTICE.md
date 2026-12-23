# Third-party notice — vendored SLH-DSA

This directory contains source code copied from a third-party package. It is **not**
original work of the `pqc-sdk` authors, and the license and copyright notice below apply
to it in full.

## Provenance

| Field               | Value                                           |
| ------------------- | ----------------------------------------------- |
| Source package      | `@noble/post-quantum`                           |
| Version vendored    | **0.8.0** (exact)                               |
| Upstream repository | https://github.com/paulmillr/noble-post-quantum |
| Upstream author     | Paul Miller (https://paulmillr.com)             |
| License             | MIT                                             |
| Date vendored       | 2026-12-20                                      |

### Files copied

Copied verbatim from the package's `src/` directory, then modified as recorded in each
file's header comment:

| File         | Upstream path    | sha256 of the pristine copy, before local edits                    |
| ------------ | ---------------- | ------------------------------------------------------------------ |
| `slh-dsa.ts` | `src/slh-dsa.ts` | `5741dc27c742c2dd8acc4a82e880fdc659593512d9026adf336a0d131f6b4e0e` |
| `utils.ts`   | `src/utils.ts`   | `44e3616df9959f3b6ef7d4ae5c440199439692b26ab0fba29a7130c66e0fac20` |

Those digests let a reviewer reproduce the starting point exactly:

```sh
shasum -a 256 node_modules/@noble/post-quantum/src/{slh-dsa,utils}.ts
```

`utils.ts` is the 0.8.0 copy of upstream's shared helpers. It is vendored here rather than
reused from `../ml-kem/utils.ts`, which is the 0.7.1 copy and lacks helpers `slh-dsa.ts`
imports. It is used by `slh-dsa.ts` only. `@noble/hashes` is **not** vendored; it remains
an ordinary external dependency.

## Why this code is vendored

The published `dist` of `@pqc-sdk/core` imports `@noble/post-quantum` as an _external
runtime import_ rather than inlining it. Consumers therefore execute their own
registry-resolved copy of the package, and no local patch, `overrides` entry, or
`pnpm patchedDependencies` entry in this repository can reach them.

Two FIPS 205 findings recorded in `docs/compliance/FIPS-205-MATRIX.md` §3.12 are located
in the provider's SLH-DSA code:

- **F205-03** — `PRFmsg` left the tail of its HMAC output unwiped, `Hmsg`'s output (`md`),
  inner digest and MGF1 seed were never wiped, and `verify` left its copy of the formatted
  message and its own buffers unwiped. FIPS 205 §3.1 requires "any local copies of the
  inputs and any potentially sensitive intermediate data" to be destroyed.
- **F205-06** — five per-parameter-set constants and the MGF1 output size were computed
  with floating-point division in `slh-dsa.ts`, as was the prehash-only collision-strength
  check in `utils.ts`. FIPS 205 §3.1: "Implementations of SLH-DSA shall not use
  floating-point arithmetic".

Each modification is annotated inline (`[pqc-sdk F205-..]`) and covered by
`__tests__/zeroization.test.ts` and `__tests__/integer-arithmetic.test.ts`. The SLH-DSA
ACVP groups in `packages/core/src/nist-vectors.test.ts` run on this copy.

Only `slh-dsa-sha2-128s` in `packages/core/src/algorithms.ts` resolves to this copy. The
other eleven parameter sets and `.prehash()` are present because upstream exports them,
but the SDK does not register them. Vendoring does not add SLH-DSA to `FIPS_ALGORITHMS`.

## Maintenance

When upgrading `@noble/post-quantum`, re-vendor rather than hand-merge:

1. Copy `src/slh-dsa.ts` and `src/utils.ts` again from the new version.
2. Re-apply the modifications listed in each file's header (they are small and localised).
3. Update the version, date and digests in this file and in each header. A local patch
   must never replace a pristine digest with a patched one.
4. Run the full `packages/core` test suite. The equivalence tests in
   `__tests__/integer-arithmetic.test.ts` and the ACVP groups are the tripwire — do not
   adjust them to match new output.
5. Re-assess `docs/compliance/FIPS-205-MATRIX.md`: a version change invalidates its
   provider line references.

`packages/core/scripts/check-vendor-drift.mjs` checks the digests above against a fresh
copy of upstream at the version in this file.

### Upstream 0.8.1 reviewed: no applicable security fixes (2026-12-23)

`@noble/post-quantum` 0.8.1 was compared with 0.8.0 for `slh-dsa.ts` and `utils.ts`. The
source was taken from `npm pack`. None of the security changes applies to the vendored
copies, so nothing was ported and no file changed. The vendored ML-DSA copy is covered in
`../ml-kem/NOTICE.md`.

| File         | Speed changes in 0.8.1                                                                               | Hardening in 0.8.1                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | Applies here |
| ------------ | ---------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------ |
| `slh-dsa.ts` | Bit-interleaved Keccak and a self-contained SHA-256 engine, a shared `signCore`, top-layer shortcuts | Output-length checks and `aobject`/`checkOptKeys` belong to the new `createSlhDsa` API for custom hash instantiations, which is not vendored. The `1 <= b <= 25` bound in `base2b`, W = 4/8 and the 22-bit key pair address serve the experimental SP 800-230 parameter sets; with FIPS 205 parameters `b` never exceeds 14. `Object.freeze` is applied to constants that are not exported. The 0.8.0 `clean()` paths already wipe all of their state; the new wipes cover buffers that exist only in the rewrite | No           |
| `utils.ts`   | —                                                                                                    | Documentation only, and `cleanBytes` now ignores `undefined` entries                                                                                                                                                                                                                                                                                                                                                                                                                                              | No           |

The SP 800-230 parameter sets were deliberately left out. The version and digests above
still describe the 0.8.0 copy.

## License

The following applies to `slh-dsa.ts` and `utils.ts` in this directory.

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
