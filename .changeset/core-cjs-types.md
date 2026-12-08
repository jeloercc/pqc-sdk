---
'@pqc-sdk/core': patch
---

Type declarations for `require()` now resolve to `index.d.cts`. TypeScript CommonJS
projects using `module: node16` no longer get error TS1479 when importing the package.
