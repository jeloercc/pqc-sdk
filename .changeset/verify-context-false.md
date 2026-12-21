---
'@pqc-sdk/core': minor
---

`pqc.verify` now returns `false` for a context string longer than 255 bytes, for every signature algorithm (ML-DSA, SLH-DSA-SHA2-128s, `mldsa65-ed25519` and the CNSA 2.0 profile), as FIPS 205 Algorithms 24 and 25 prescribe. It used to throw `PqcError('INVALID_CONTEXT')`. `pqc.sign` still throws `INVALID_CONTEXT` for such a context, so no valid signature over one can exist. Code that caught the error from `verify` to treat it as a rejection now receives `false` instead; a key that is not a signature public key still throws. `SECURITY.md` now states that the SDK does not check private-key possession (FIPS 205 F205-05).
