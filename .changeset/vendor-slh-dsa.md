---
'@pqc-sdk/core': patch
---

SLH-DSA-SHA2-128s now runs on a vendored copy of `@noble/post-quantum` 0.8.0's `slh-dsa.ts`, with two FIPS 205 corrections. Zeroization (F205-03): the PRFmsg output tail, the Hmsg output with its inner digest and MGF1 seed, and verification's copy of the message and its buffers are now wiped. Integer arithmetic (F205-06): the six sites that used floating-point division are now integer-only. `pqc.verify` also wipes its UTF-8 encoding of a string message, as `pqc.sign` already did. Keys, signatures and verification results are unchanged; the NIST ACVP vectors pass on the vendored copy. SLH-DSA is still not in `FIPS_ALGORITHMS`.
