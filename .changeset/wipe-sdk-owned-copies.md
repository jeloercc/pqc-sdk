---
'@pqc-sdk/core': patch
---

Wipe the key-generation seed that `keys.generate` draws, and the UTF-8 encoding
that `sign` makes of a string message, once each call is done. Output, formats
and signatures are unchanged.
