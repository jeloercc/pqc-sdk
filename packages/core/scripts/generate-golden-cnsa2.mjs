#!/usr/bin/env node
/**
 * Generates the cnsa2-profile golden vectors (src/vectors/golden-serialization-cnsa2.json):
 * an ml-kem-1024 streaming ciphertext and an ml-dsa-87 signature, with their key tokens.
 *
 * The profile does not change any format, so these are ordinary streaming-envelope and
 * ML-DSA artifacts. They exist because the other golden files hold no ml-kem-1024 stream
 * and no ml-dsa-87 signature, and the profile's streaming and signing paths need a pinned
 * artifact that both the profiled and the unprofiled API must keep reading.
 *
 * ONLY regenerate after a deliberate, acknowledged format change — see
 * docs/serialization-format.md. Build first (`pnpm --filter @pqc-sdk/core build`).
 *
 * Usage: node scripts/generate-golden-cnsa2.mjs [--out <file>]
 */

import { Buffer } from 'node:buffer';
import { TextDecoder, TextEncoder } from 'node:util';
import console from 'node:console';
import { writeFileSync } from 'node:fs';
import process from 'node:process';
import { URL } from 'node:url';

import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { pqc, version } from '@pqc-sdk/core';

const OUT = (() => {
  const flagIndex = process.argv.indexOf('--out');
  return flagIndex === -1
    ? new URL('../src/vectors/golden-serialization-cnsa2.json', import.meta.url)
    : process.argv[flagIndex + 1];
})();

const toHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
const utf8 = new TextEncoder();

// Fixed, obviously synthetic seeds (test fixtures only — never real keys).
const KEM_SEED = new Uint8Array(64).map((_, i) => i);
const DSA_SEED = new Uint8Array(32).map((_, i) => 255 - i);
const CHUNK_SIZE = 8;
const PLAINTEXT = 'cnsa2 streaming gold'; // 20 bytes: chunks of 8, 8, 4
const MESSAGE = 'cnsa2 golden message';
const CONTEXT = 'golden-context';

const token = (algorithm, use, bytes) =>
  `pqcv1.${algorithm}.${use}.${Buffer.from(bytes).toString('base64url')}`;

async function* single(data) {
  await Promise.resolve();
  yield data;
}

async function collect(chunks) {
  const parts = [];
  for await (const chunk of chunks) parts.push(chunk);
  return Buffer.concat(parts);
}

const kem = ml_kem1024.keygen(KEM_SEED);
const dsa = ml_dsa87.keygen(DSA_SEED);
const kemPublic = pqc.keys.deserialize(token('ml-kem-1024', 'public', kem.publicKey));
const kemSecret = pqc.keys.deserialize(token('ml-kem-1024', 'secret', kem.secretKey));
const dsaSecret = pqc.keys.deserialize(token('ml-dsa-87', 'secret', dsa.secretKey));
const dsaPublic = pqc.keys.deserialize(token('ml-dsa-87', 'public', dsa.publicKey));

const cnsa2 = pqc.profile('cnsa2');
const stream = await collect(
  cnsa2.encryptStream(kemPublic, single(utf8.encode(PLAINTEXT)), { chunkSize: CHUNK_SIZE }),
);
const roundtrip = await collect(cnsa2.decryptStream(kemSecret, single(stream)));
if (new TextDecoder().decode(roundtrip) !== PLAINTEXT) {
  console.error('generate-golden-cnsa2: stream round trip failed.');
  process.exit(1);
}
const signature = await cnsa2.sign(MESSAGE, dsaSecret, { context: utf8.encode(CONTEXT) });
if (!(await cnsa2.verify(MESSAGE, signature, dsaPublic, { context: utf8.encode(CONTEXT) }))) {
  console.error('generate-golden-cnsa2: signature did not verify.');
  process.exit(1);
}

const golden = {
  meta: {
    generatedWith: `@pqc-sdk/core@${version}`,
    seeds: { 'ml-kem-1024': toHex(KEM_SEED), 'ml-dsa-87': toHex(DSA_SEED) },
    chunkSize: CHUNK_SIZE,
    note: 'Golden vectors for the cnsa2 profile: an ml-kem-1024 streaming ciphertext (docs/serialization-format.md §9) and an ml-dsa-87 signature. The profile adds no format; regenerating these is a breaking format change.',
  },
  keys: {
    'ml-kem-1024': {
      publicToken: pqc.keys.serialize(kemPublic),
      secretToken: pqc.keys.serialize(kemSecret),
    },
    'ml-dsa-87': {
      publicToken: pqc.keys.serialize(dsaPublic),
      secretToken: pqc.keys.serialize(dsaSecret),
    },
  },
  stream: { plaintextUtf8: PLAINTEXT, ciphertextHex: toHex(stream) },
  signature: { messageUtf8: MESSAGE, contextUtf8: CONTEXT, signatureHex: toHex(signature) },
};

writeFileSync(OUT, JSON.stringify(golden, null, 2) + '\n');
console.log(`wrote ${String(OUT)}`);
