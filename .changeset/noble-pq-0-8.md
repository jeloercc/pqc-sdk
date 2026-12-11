---
'@pqc-sdk/core': patch
---

Update `@noble/post-quantum` to 0.8.0 (SLH-DSA and the X-Wing combiner). `pqc.verify` still
returns `false` for a wrong-length signature. The vendored ML-KEM copy picks up two upstream
0.8.0 fixes: a prepared key throws after `clean()`, and decapsulation works from one copy of
the ciphertext.
