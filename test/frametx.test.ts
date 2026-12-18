/**
 * The encoder against the EIP's own test vectors, and the two properties the signature hash has:
 * it ignores the proof bytes but commits to their length, and it is Keccak-256 on the devnet
 * revision and SHAKE256-40 on the draft one.
 *
 * The vectors are EIP-8141 at 4ac9c0fd — the devnet revision — so they check the encoder's RLP and
 * proof-elision rules byte for byte, and the devnet revision's signature hash with them.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { keccak256, type Hex } from 'viem';
import {
  decodeFrameTx,
  encodeFrameTx,
  Mode,
  proofOf,
  signingPreimage,
  txHash,
  witnessHash,
  type FrameTx,
} from '../scripts/lib/frametx.ts';
import { sigHash32, sigHash40 } from '../scripts/lib/sighash.ts';
import { devnet, draft } from '../scripts/lib/revision.ts';
import { buildHybridTx } from '../scripts/lib/hybrid.ts';

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/eip8141-tx-hash-4ac9c0fd.json', import.meta.url), 'utf8'),
) as {
  name: string;
  rawTransaction: Hex;
  sigHash: Hex;
  proofDigests: Hex[];
  witnessHash: Hex;
  txHash: Hex;
  partial?: { signingPreimage: Hex };
}[];

for (const v of vectors) {
  test(`vector ${v.name}: the raw transaction round-trips`, () => {
    const tx = decodeFrameTx(v.rawTransaction);
    assert.equal(encodeFrameTx(tx, 'fixed64'), v.rawTransaction);
  });

  test(`vector ${v.name}: signature hash, witness hash and transaction hash`, () => {
    const tx = decodeFrameTx(v.rawTransaction);
    assert.equal(devnet.sigHash(tx), v.sigHash);
    assert.equal(keccak256(signingPreimage(tx, 'fixed64')), v.sigHash);
    assert.equal(witnessHash(tx, 'fixed64'), v.witnessHash);
    assert.equal(txHash(tx, v.sigHash, 'fixed64'), v.txHash);
  });

  test(`vector ${v.name}: the signing preimage elides each proof`, () => {
    const tx = decodeFrameTx(v.rawTransaction);
    const digests = tx.frames.filter((f) => f.mode === Mode.PROOF).map((f) => keccak256(proofOf(f, 'fixed64')));
    assert.deepEqual(digests, v.proofDigests);
    if (v.partial) assert.equal(signingPreimage(tx, 'fixed64'), v.partial.signingPreimage);
  });
}

const base: FrameTx = buildHybridTx({
  revision: draft,
  chainId: 1n,
  nonce: 0n,
  sender: '0x1111111111111111111111111111111111111111',
  pk: `0x${'ab'.repeat(40)}`,
  k1Proof: `0x${'11'.repeat(65)}`,
  pqSignature: `0x${'22'.repeat(100)}`,
  calls: [],
  fees: { maxFee: 10n ** 18n, maxPriorityFee: 10n ** 9n },
});

test('the signature hash ignores proof bytes but commits to their length', () => {
  const other = structuredClone(base);
  other.frames[1].data = `${base.frames[1].data.slice(0, -200)}${'33'.repeat(100)}` as Hex;
  assert.equal(draft.sigHash(other), draft.sigHash(base));

  const longer = structuredClone(base);
  longer.frames[1].data = `${base.frames[1].data}00` as Hex;
  assert.notEqual(draft.sigHash(longer), draft.sigHash(base));
});

test('the draft signature hash is SHAKE256-40, not Keccak-256', () => {
  const h40 = sigHash40(base);
  assert.equal(h40.length, 82);
  assert.equal(sigHash32(base), `0x${h40.slice(2, 66)}`);
  assert.notEqual(sigHash32(base), keccak256(signingPreimage(base)));
  assert.notEqual(draft.sigHash(base), devnet.sigHash(base));
});
