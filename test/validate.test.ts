/**
 * The static constraints, and the invariants of the two transactions this repo builds, on both
 * revisions. Every case here is decidable from the transaction alone, which is the point: a builder
 * can check a transaction before anything signs it.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Hex } from 'viem';
import { ATOMIC_BATCH_FLAG, Mode, Scope, type FrameTx } from '../scripts/lib/frametx.ts';
import { validateFrameTx, validateHybrid, validateMigration } from '../scripts/lib/validate.ts';
import { buildMigrationTx } from '../scripts/lib/migrate.ts';
import { buildHybridTx } from '../scripts/lib/hybrid.ts';
import { devnet, draft, type Revision } from '../scripts/lib/revision.ts';

const sender = '0x1111111111111111111111111111111111111111' as Hex;
const hybrid = '0x2222222222222222222222222222222222222222' as Hex;
const fees = { maxFee: 10n ** 18n, maxPriorityFee: 10n ** 9n };

for (const revision of [devnet, draft] as Revision[]) {
  const pk = `0x${'ab'.repeat(revision.pkBytes)}` as Hex;
  const opts = { revision, delegate: hybrid, pk };
  const migration = (): FrameTx =>
    buildMigrationTx({
      revision,
      chainId: 1n,
      nonce: 7n,
      sender,
      delegate: hybrid,
      pk,
      k1Proof: `0x${'11'.repeat(65)}`,
      pqSignature: `0x${'22'.repeat(100)}`,
      fees,
    });
  const tampered = (change: (tx: FrameTx) => void): string[] => {
    const tx = migration();
    change(tx);
    return validateMigration(tx, opts);
  };

  test(`[${revision.name}] a well-formed migration transaction has no violations`, () => {
    assert.deepEqual(validateMigration(migration(), opts), []);
  });

  test(`[${revision.name}] the set-delegate frame must be atomic with the register frame`, () => {
    assert.match(tampered((tx) => (tx.frames[3].flags = 0)).join('\n'), /ATOMIC_BATCH_FLAG/);
    assert.match(tampered((tx) => (tx.frames[4].flags = ATOMIC_BATCH_FLAG)).join('\n'), /ATOMIC_BATCH_FLAG needs a following frame/);
    assert.match(tampered((tx) => (tx.frames[4].flags = Scope.EXECUTION)).join('\n'), /may not carry an approval scope/);
    assert.match(tampered((tx) => (tx.frames[4].mode = Mode.VERIFY)).join('\n'), /a batch never contains a VERIFY frame/);
  });

  test(`[${revision.name}] the frames must be in the order the scheme requires`, () => {
    assert.match(tampered((tx) => ([tx.frames[3], tx.frames[4]] = [tx.frames[4], tx.frames[3]])).join('\n'), /set-delegate/);
    assert.match(tampered((tx) => ([tx.frames[1], tx.frames[2]] = [tx.frames[2], tx.frames[1]])).join('\n'), /PROOF frames must lead/);
    assert.match(tampered((tx) => (tx.frames[2].data = '0x01')).join('\n'), /non-empty VERIFY data/);
    assert.match(tampered((tx) => (tx.frames[2].flags = Scope.EXECUTION)).join('\n'), /must allow execution and payment/);
  });

  test(`[${revision.name}] the set-delegate frame must name the delegate in exactly 24 bytes`, () => {
    assert.match(tampered((tx) => (tx.frames[3].data = tx.frames[3].data.slice(0, -2))).join('\n'), /24 bytes/);
    assert.match(tampered((tx) => (tx.frames[3].data = `0xca5eb5e1${'00'.repeat(20)}`)).join('\n'), /must name the delegate/);
    assert.match(tampered((tx) => (tx.frames[3].data = `0xdeadbeef${hybrid.slice(2)}`)).join('\n'), /selector/);
  });

  test(`[${revision.name}] the claims must name the account and the new key`, () => {
    const other = `0x${'cd'.repeat(revision.pkBytes)}` as Hex;
    assert.match(tampered((tx) => (tx.frames[1].data = revision.pqProofFrame(other, `0x${'22'.repeat(100)}`).data)).join('\n'), /pq claim must name the new key/);
    assert.match(tampered((tx) => (tx.frames[0].data = revision.k1ProofFrame(hybrid, `0x${'11'.repeat(65)}`).data)).join('\n'), /k1 claim must name tx.sender/);
  });

  test(`[${revision.name}] the EIP constraints hold on the frames themselves`, () => {
    assert.match(tampered((tx) => (tx.frames[0].flags = 1)).join('\n'), /flags must be zero/);
    assert.match(tampered((tx) => (tx.frames[0].stateGas = 1n)).join('\n'), /limits.state must be zero/);
    assert.match(tampered((tx) => (tx.frames[2].flags = 0x08)).join('\n'), /reserved flag bits/);
    assert.match(tampered((tx) => (tx.frames[2].value = 1n)).join('\n'), /only SENDER frames may carry value/);
    assert.match(tampered((tx) => (tx.frames[1].data = '0x2020')).join('\n'), /must carry a claim/);
    assert.match(tampered((tx) => tx.frames.push({ ...tx.frames[4] })).join('\n'), /expected 5 frames/);
    assert.deepEqual(validateFrameTx({ ...migration(), nonceKeys: [1n] }, revision), ['nonce_keys must be empty']);
  });

  test(`[${revision.name}] a well-formed hybrid transaction has no violations, with or without the k1 half`, () => {
    const hybridTx = (k1Proof?: Hex): FrameTx =>
      buildHybridTx({ revision, chainId: 1n, nonce: 1n, sender, pk, k1Proof, pqSignature: `0x${'22'.repeat(100)}`, calls: [{ target: sender, data: '0x' }], fees });
    assert.deepEqual(validateHybrid(hybridTx(`0x${'11'.repeat(65)}`), { revision, pk, calls: 1 }), []);
    assert.deepEqual(validateHybrid(hybridTx(), { revision, pk, calls: 1 }), []);
  });
}
