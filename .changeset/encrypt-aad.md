---
'@pqc-sdk/core': minor
---

`pqc.encrypt` and `pqc.decrypt` accept optional associated data
(`{ aad: Uint8Array }`), authenticated with the envelope header and never stored
in it, to bind a ciphertext to its context. A wrong or missing `aad` fails with
`DECRYPTION_FAILED`; invalid input fails with the new `INVALID_AAD` code. Without
`aad` the output is unchanged.
