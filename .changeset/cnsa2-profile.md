---
'@pqc-sdk/core': minor
'@pqc-sdk/cli': minor
'@pqc-sdk/mcp-server': minor
'@pqc-sdk/langchain': minor
---

Add an opt-in `cnsa2` profile that allows only ML-KEM-1024 and ML-DSA-87 and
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
