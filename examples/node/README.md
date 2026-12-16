# Example: plain Node

Generate → encrypt → decrypt roundtrip with `@pqc-sdk/core` on Node 20.19+ / 22.12+.

```bash
pnpm install   # from the monorepo root
pnpm --filter @pqc-sdk/example-node start
```

## CNSA 2.0 profile

Encrypt, decrypt, sign and verify under the opt-in `cnsa2` profile
(ML-KEM-1024 and ML-DSA-87 only; anything else is refused):

```bash
pnpm --filter @pqc-sdk/example-node cnsa2
```
