---
'@pqc-sdk/core': patch
'@pqc-sdk/cli': patch
---

Declare the Node versions that already work: `^20.19.0 || >=22.12.0` instead of
`>=20`. The `@noble/*` dependencies require Node 20.19 or later and are ESM-only,
so the CommonJS build needs `require()` of ES modules without a flag.
