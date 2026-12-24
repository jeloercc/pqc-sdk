---
'@pqc-sdk/core': patch
---

The vendored ML-KEM and ML-DSA code now carries the security fixes from `@noble/post-quantum` 0.8.0, with every FIPS correction kept. In ML-KEM, encapsulation validates, hashes and encrypts one private copy of the public key. A prepared key validates its own copy, not the caller's buffer. Both encapsulation paths return the shared secret in its own buffer and wipe all of the intermediate `K || r`. In ML-DSA, verification decodes the signature from a private copy. The shared helpers also check their inputs more strictly: option bags are read from own properties only and may not be typed arrays, coder lengths must be integers, the pre-hash digest length is checked, and an XOF block length of 0 is rejected. `pqc.verify` still returns `false` for a signature of the wrong length. Keys, ciphertexts, shared secrets, signatures and verification results are unchanged.
