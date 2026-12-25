---
'@pqc-sdk/core': patch
'@pqc-sdk/mcp-server': patch
---

Update `@noble/hashes` to 2.5.1, `@noble/curves` to 2.5.2 and `@noble/post-quantum`
to 0.8.1 (exact in core, `^2.5.1` for `@noble/hashes` in mcp-server). They are the
copies that `@noble/post-quantum` 0.8.1 pins, so a consumer's tree still carries one
version of each. The vendored ML-KEM, ML-DSA and SLH-DSA code is unchanged, and keys,
ciphertexts, signatures and the known-answer vectors are identical.
