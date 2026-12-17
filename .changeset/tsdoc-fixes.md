---
'@pqc-sdk/core': patch
---

Fix TSDoc examples and notes: the `keys.deserialize` example no longer throws
`WRONG_ALGORITHM`, the `FIPS_ALGORITHMS` example type-checks, `decrypt` lists
all four envelope version bytes, and `SUPPORTED_ALGORITHMS` names every family.
Documentation only; no behaviour change.
