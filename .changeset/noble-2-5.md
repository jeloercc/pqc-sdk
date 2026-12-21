---
'@pqc-sdk/core': patch
'@pqc-sdk/langchain': patch
'@pqc-sdk/mcp-server': patch
---

Update `@noble/ciphers`, `@noble/curves` and `@noble/hashes` to 2.5.0 (exact in
core, `^2.5.0` in langchain and mcp-server). They are now the same copies that
`@noble/post-quantum` 0.8.0 pins, so a consumer's tree carries one version of
each instead of two.
