---
'@pqc-sdk/core': minor
---

Add `checkSecretKey(secretKey, publicKey?)`, also available as `pqc.keys.checkSecretKey`: an opt-in check of SLH-DSA-SHA2-128s private-key possession by regeneration (FIPS 205 §3.1, matrix row F205-05). It resolves to `false` unless the secret key is 64 bytes. It then recomputes PK.root from SK.seed and PK.seed with the vendored deterministic keygen and compares it in constant time with the PK.root stored in the key, and with the public key when one is passed. The regeneration seed and the regenerated key pair are wiped afterwards. `sign` and `verify` do not call it and are unchanged. The check cannot detect a change to SK.prf, which PK.root does not depend on.
