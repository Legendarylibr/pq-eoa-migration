/**
 * The claim codec: the bytes a PROOF frame carries, and what `HASCLAIM` compares.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Hex } from 'viem';
import { claimLength, encodeClaim, Mode, type Frame } from '../scripts/lib/frametx.ts';
import { hasClaim, k1Claim, pqClaim, resolveClaim, ZERO_MSG_32, ZERO_MSG_40 } from '../scripts/lib/claims.ts';

const sender = '0x1111111111111111111111111111111111111111' as Hex;
const pk = `0x${'ab'.repeat(40)}` as Hex;
const sigHash40 = `0x${'5c'.repeat(40)}` as Hex;

test('the k1 claim is 0x2020 || leftpad32(address) || <32 zero bytes>', () => {
  const claim = k1Claim(sender);
  assert.equal((claim.length - 2) / 2, 66);
  assert.equal(claim.slice(0, 6), '0x2020');
  assert.equal(claim.slice(6, 70), sender.slice(2).padStart(64, '0'));
  assert.equal(claim.slice(70), ZERO_MSG_32.slice(2));
  assert.equal(claimLength(claim), 66);
});

test('the pq claim is 0x2828 || pk || <40 zero bytes>', () => {
  const claim = pqClaim(pk);
  assert.equal((claim.length - 2) / 2, 82);
  assert.equal(claim.slice(0, 6), '0x2828');
  assert.equal(claim.slice(6, 86), pk.slice(2));
  assert.equal(claim.slice(86), ZERO_MSG_40.slice(2));
  assert.equal(claimLength(claim), 82);
});

test('a zero msg resolves to the signature hash of the same length, a literal msg does not', () => {
  assert.equal(resolveClaim(k1Claim(sender), sigHash40), `${k1Claim(sender).slice(0, 70)}${sigHash40.slice(2, 66)}`);
  assert.equal(resolveClaim(pqClaim(pk), sigHash40), `${pqClaim(pk).slice(0, 86)}${sigHash40.slice(2)}`);

  const literal = encodeClaim(pk, `0x${'01'.repeat(40)}`);
  assert.equal(resolveClaim(literal, sigHash40), literal);

  // The rule is about the msg's own length, not the key's: a 32-byte zero msg resolves to the
  // 32-byte signature hash even when the key is 40 bytes.
  const odd = encodeClaim(pk, ZERO_MSG_32);
  assert.equal(resolveClaim(odd, sigHash40), `${odd.slice(0, 86)}${sigHash40.slice(2, 66)}`);
});

test('HASCLAIM matches a claim the transaction proves, and nothing else', () => {
  const frame = (data: Hex): Frame => ({ mode: Mode.PROOF, flags: 0, target: '0x00000000000000000000000000000000000081a3', gas: 0n, stateGas: 0n, value: 0n, data });
  const frames = [frame(`${pqClaim(pk)}${'22'.repeat(100)}` as Hex)];

  assert.equal(hasClaim(frames, '0x00000000000000000000000000000000000081a3', pqClaim(pk), sigHash40), true);
  // A different key, a different verifier, and a claim whose msg is literal rather than the hash.
  assert.equal(hasClaim(frames, '0x00000000000000000000000000000000000081a3', pqClaim(`0x${'cd'.repeat(40)}`), sigHash40), false);
  assert.equal(hasClaim(frames, '0x00000000000000000000000000000000000081a1', pqClaim(pk), sigHash40), false);
  assert.equal(hasClaim(frames, '0x00000000000000000000000000000000000081a3', encodeClaim(pk, `0x${'01'.repeat(40)}`), sigHash40), false);
});

test('claim_length rejects malformed claims', () => {
  assert.throws(() => claimLength('0x20'), /shorter than its two length bytes/);
  assert.throws(() => claimLength(`0x14${'20'}${'ab'.repeat(20)}${'00'.repeat(32)}`), /key length 20/);
  assert.throws(() => claimLength(`0x28${'14'}${'ab'.repeat(40)}${'00'.repeat(20)}`), /msg length 20/);
  assert.throws(() => claimLength('0x2020'), /shorter than key/);
  assert.throws(() => claimLength(`0x28${'28'}${'00'.repeat(40)}${'00'.repeat(40)}`), /key is all zero/);
});
