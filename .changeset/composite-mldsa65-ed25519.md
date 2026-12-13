---
'@pqc-sdk/core': minor
'@pqc-sdk/cli': patch
'@pqc-sdk/mcp-server': patch
'@pqc-sdk/langchain': patch
---

Add the `mldsa65-ed25519` hybrid signature algorithm (RFC 10073, `id-MLDSA65-Ed25519-SHA512`):
ML-DSA-65 and Ed25519 sign the same message and verification requires both. Opt-in;
`ml-dsa-65` stays the recommended default.
