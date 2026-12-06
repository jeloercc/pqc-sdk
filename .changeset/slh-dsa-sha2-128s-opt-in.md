---
'@pqc-sdk/core': minor
'@pqc-sdk/cli': minor
'@pqc-sdk/mcp-server': minor
'@pqc-sdk/langchain': minor
---

Add SLH-DSA-SHA2-128s (FIPS 205) as an opt-in signature algorithm, `slh-dsa-sha2-128s`. It is a hash-based signature whose security rests on SHA-256 rather than on lattice assumptions, for callers who want a signature that does not depend on ML-DSA. Nothing changes by default: `pqc.keys.generate()` still returns an X-Wing pair, and `ml-dsa-65` remains the recommended signature algorithm. The cost is a 7856-byte signature and signing on the order of seconds in JavaScript; verification stays in milliseconds. Keys use the existing `pqcv1` token format (32-byte public key, 64-byte secret key), and signing stays hedged, drawing a fresh 16-byte `addrnd` per signature and reporting `RBG_FAILURE` if the platform RBG fails. Known-answer tests come from pinned NIST ACVP public samples. The algorithm is not listed in `FIPS_ALGORITHMS` and carries no conformance claim: `docs/compliance/FIPS-205-MATRIX.md` marks the 18 rows that bear on it as `NOT EVALUATED` (the 3 HashSLH-DSA rows stay `NOT APPLICABLE`, as only the pure variant is exposed). README, `SECURITY.md` and the documentation site now describe SLH-DSA-SHA2-128s as an opt-in instead of an unimplemented algorithm.
