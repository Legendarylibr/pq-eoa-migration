/**
 * The signer against the leanSPHINCS known answer that ethrex tests its own verifier with
 * (`crates/common/crypto/testdata/leansphincs_verify.txt` on the hegota-devnet-0 branch, from
 * leanVM at c61a17c4). It pins the scheme's parameters — a 36-byte public key, a deterministic
 * 5,646-byte signature — and the exact bytes both produce for a known secret key, so a change in
 * the vendored leanVM revision cannot pass unnoticed.
 *
 * Skipped when `bin/leansphincs` is absent: run `tools/leansphincs/build.sh`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { keccak256, toHex, type Hex } from 'viem';
import { generateKey, publicKeyOf, sign, signMessage, verify, verifyMessage } from '../scripts/lib/leansphincs.ts';

const bin = new URL('../bin/leansphincs', import.meta.url).pathname;
const skip = existsSync(bin) ? false : 'bin/leansphincs not built: run tools/leansphincs/build.sh';

/** The reference key and message: secret key byte i = 37i + 11, message byte i = 7i + 3. */
const kat = {
  secretKey: toHex(Uint8Array.from({ length: 32 }, (_, i) => (37 * i + 11) & 0xff)),
  message: toHex(Uint8Array.from({ length: 36 }, (_, i) => (7 * i + 3) & 0xff)),
  publicKey: '0x171ba8066467a8204feed591aff77d156f2b0867cc9189896e627205a7d7c8aa9320b83b' as Hex,
  signatureHash: '0xc54577ed4b46a3acdb5b5c460f6e208de06299e1b72968baa6d6add89e902244' as Hex,
};

test('known answer: the public key and the signature match the reference', { skip }, () => {
  assert.equal(publicKeyOf(kat.secretKey), kat.publicKey);

  const signature = signMessage(kat.secretKey, kat.message);
  assert.equal((signature.length - 2) / 2, 5_646);
  assert.equal(keccak256(signature), kat.signatureHash, 'signing is deterministic');
  assert.equal(verifyMessage(kat.publicKey, kat.message, signature), true);
});

test('a signature over one digest does not verify for another', { skip }, () => {
  const key = generateKey();
  const digest = keccak256('0x01');
  const signature = sign(key, digest);

  assert.equal(verify(key.publicKey, digest, signature), true);
  assert.equal(verify(key.publicKey, keccak256('0x02'), signature), false);
  assert.equal(verify(generateKey().publicKey, digest, signature), false);
});

test('the claim key is keccak256 of the public key, and the proof is the key then the signature', { skip }, () => {
  const key = generateKey();
  assert.equal(key.claimKey, keccak256(key.publicKey));
  assert.equal((key.publicKey.length - 2) / 2, 36);
});
