import assert from 'node:assert/strict';

import { PqcError, pqc } from '@pqc-sdk/core';

// One option selects the CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87).
// Everything else (encrypt, decrypt, sign, verify) is the same API.
const cnsa2 = pqc.profile('cnsa2');

const message = 'encrypted and signed under the cnsa2 profile';

// Encrypt and decrypt: the default key under the profile is ml-kem-1024.
const recipient = await cnsa2.keys.generate();
const ciphertext = await cnsa2.encrypt(message, recipient.publicKey);
const plaintext = await cnsa2.decrypt(ciphertext, recipient.secretKey);
assert.equal(new TextDecoder().decode(plaintext), message);
console.log(`✅ cnsa2: encrypt → decrypt OK (${recipient.algorithm}, ${ciphertext.length} bytes)`);

// Sign and verify with ml-dsa-87.
const signer = await cnsa2.keys.generate({ algorithm: 'ml-dsa-87' });
const signature = await cnsa2.sign(message, signer.secretKey);
assert.equal(await cnsa2.verify(message, signature, signer.publicKey), true);
assert.equal(await cnsa2.verify('another message', signature, signer.publicKey), false);
console.log(`✅ cnsa2: sign → verify OK (${signer.algorithm}, ${signature.length} bytes)`);

// Anything outside the profile is refused with a clear error, never downgraded.
const outside = await pqc.keys.generate({ algorithm: 'ml-kem-768' });
try {
  await cnsa2.encrypt(message, outside.publicKey);
  assert.fail('the profile must refuse ml-kem-768');
} catch (error) {
  assert.ok(error instanceof PqcError);
  assert.equal(error.code, 'PROFILE_VIOLATION');
  console.log(`✅ cnsa2: ml-kem-768 refused (${error.code})`);
  console.log(`   ${error.message}`);
}
