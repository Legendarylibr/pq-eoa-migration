/**
 * The claim codec in both revisions: the bytes a PROOF frame carries, and what `HASCLAIM` compares.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keccak256, pad, type Hex } from 'viem';
import { claimLength, Mode, type Frame } from '../scripts/lib/frametx.ts';
import { hasClaim, resolveClaim, ZERO_MSG_32, ZERO_MSG_40 } from '../scripts/lib/claims.ts';
import { devnet, draft, LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER } from '../scripts/lib/revision.ts';

const sender = '0x1111111111111111111111111111111111111111' as Hex;
const pk36 = `0x${'ab'.repeat(36)}` as Hex;
const pk40 = `0x${'ab'.repeat(40)}` as Hex;
const sigHash = `0x${'5c'.repeat(40)}` as Hex;

test('devnet: the k1 claim is leftpad32(address) || <32 zero bytes>', () => {
  const claim = devnet.k1Claim(sender);
  assert.equal((claim.length - 2) / 2, 64);
  assert.equal(claim.slice(2, 66), sender.slice(2).padStart(64, '0'));
  assert.equal(claim.slice(66), ZERO_MSG_32.slice(2));
});

test('devnet: the pq claim is keccak256(pk) || <32 zero bytes>', () => {
  const claim = devnet.pqClaim(devnet.storedKey(pk36));
  assert.equal((claim.length - 2) / 2, 64);
  assert.equal(claim.slice(2, 66), keccak256(pk36).slice(2));
  assert.equal(claim.slice(66), ZERO_MSG_32.slice(2));
  assert.equal(devnet.pkBytes, 36);
});

test('devnet: the pq proof carries the public key, the draft proof does not', () => {
  const proof = `0x${'22'.repeat(100)}` as Hex;
  const devnetFrame = devnet.pqProofFrame(pk36, proof);
  assert.equal(devnetFrame.data.slice(2, 66), keccak256(pk36).slice(2));
  assert.equal(devnetFrame.data.slice(66, 130), ZERO_MSG_32.slice(2));
  assert.equal(devnetFrame.data.slice(130, 130 + 72), pk36.slice(2));
  assert.equal(devnetFrame.data.slice(130 + 72), proof.slice(2));

  const draftFrame = draft.pqProofFrame(pk40, proof);
  assert.equal(draftFrame.data, `${draft.pqClaim(pk40)}${proof.slice(2)}`);
});

test('draft: the k1 claim is 0x2020 || leftpad32(address) || <32 zero bytes>', () => {
  const claim = draft.k1Claim(sender);
  assert.equal((claim.length - 2) / 2, 66);
  assert.equal(claim.slice(0, 6), '0x2020');
  assert.equal(claim.slice(6, 70), sender.slice(2).padStart(64, '0'));
  assert.equal(claim.slice(70), ZERO_MSG_32.slice(2));
  assert.equal(claimLength(claim), 66);
});

test('draft: the pq claim is 0x2828 || pk || <40 zero bytes>', () => {
  const claim = draft.pqClaim(pk40);
  assert.equal((claim.length - 2) / 2, 82);
  assert.equal(claim.slice(0, 6), '0x2828');
  assert.equal(claim.slice(6, 86), pk40.slice(2));
  assert.equal(claim.slice(86), ZERO_MSG_40.slice(2));
  assert.equal(claimLength(claim), 82);
});

test('a zero msg resolves to the signature hash, a literal msg does not', () => {
  // Devnet: the msg is the last 32 bytes of a fixed 64-byte claim.
  const devnetClaim = devnet.k1Claim(sender);
  assert.equal(resolveClaim(devnetClaim, sigHash, 'fixed64'), `${devnetClaim.slice(0, 66)}${sigHash.slice(2, 66)}`);
  const literal32 = `${devnetClaim.slice(0, 66)}${'01'.repeat(32)}` as Hex;
  assert.equal(resolveClaim(literal32, sigHash, 'fixed64'), literal32);

  // Draft: the msg's own length decides, not the key's.
  const draftClaim = draft.k1Claim(sender);
  assert.equal(resolveClaim(draftClaim, sigHash), `${draftClaim.slice(0, 70)}${sigHash.slice(2, 66)}`);
  const literal40 = draft.pqClaim(pk40).replace(ZERO_MSG_40.slice(2), '01'.repeat(40)) as Hex;
  assert.equal(resolveClaim(literal40, sigHash), literal40);
  const odd = `0x28${'20'}${pk40.slice(2)}${'00'.repeat(32)}` as Hex;
  assert.equal(resolveClaim(odd, sigHash), `${odd.slice(0, 86)}${sigHash.slice(2, 66)}`);
});

test('HASCLAIM matches a claim the transaction proves, and nothing else', () => {
  const proofFrame = (target: Hex, data: Hex): Frame => ({ mode: Mode.PROOF, flags: 0, target, gas: 0n, stateGas: 0n, value: 0n, data });

  const devnetFrames = [devnet.pqProofFrame(pk36, `0x${'22'.repeat(100)}`)];
  assert.equal(hasClaim(devnetFrames, LEANSPHINCS_VERIFIER, devnet.pqClaim(devnet.storedKey(pk36)), sigHash, 'fixed64'), true);
  assert.equal(hasClaim(devnetFrames, LEANSPHINCS_VERIFIER, devnet.pqClaim(keccak256(pk40)), sigHash, 'fixed64'), false);
  assert.equal(hasClaim(devnetFrames, SECP256K1_VERIFIER, devnet.pqClaim(devnet.storedKey(pk36)), sigHash, 'fixed64'), false);

  const draftFrames = [proofFrame(LEANSPHINCS_VERIFIER, `${draft.pqClaim(pk40)}${'22'.repeat(100)}` as Hex)];
  assert.equal(hasClaim(draftFrames, LEANSPHINCS_VERIFIER, draft.pqClaim(pk40), sigHash), true);
  assert.equal(hasClaim(draftFrames, LEANSPHINCS_VERIFIER, draft.pqClaim(pad(pk36, { size: 40 })), sigHash), false);
  assert.equal(hasClaim(draftFrames, SECP256K1_VERIFIER, draft.pqClaim(pk40), sigHash), false);
});

test('claim_length rejects malformed claims', () => {
  assert.throws(() => claimLength('0x20'), /shorter than its two length bytes/);
  assert.throws(() => claimLength(`0x14${'20'}${'ab'.repeat(20)}${'00'.repeat(32)}`), /key length 20/);
  assert.throws(() => claimLength(`0x28${'14'}${'ab'.repeat(40)}${'00'.repeat(20)}`), /msg length 20/);
  assert.throws(() => claimLength('0x2020'), /shorter than key/);
  assert.throws(() => claimLength(`0x28${'28'}${'00'.repeat(40)}${'00'.repeat(40)}`), /key is all zero/);
});
