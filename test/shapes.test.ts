/**
 * The two transactions against the semantics they are supposed to have, on both revisions: the
 * migration commits the delegation and the key together or not at all, the hybrid account needs both
 * claims, and the secp256k1 half can be dropped afterwards but never restored.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Hex } from 'viem';
import { Mode, type FrameTx } from '../scripts/lib/frametx.ts';
import { buildMigrationTx } from '../scripts/lib/migrate.ts';
import { buildDropK1Tx, buildHybridTx, setDelegateCalldata } from '../scripts/lib/hybrid.ts';
import { simulate, type Account } from '../scripts/lib/model.ts';
import { devnet, draft, type Revision } from '../scripts/lib/revision.ts';

const sender = '0x1111111111111111111111111111111111111111' as Hex;
const hybrid = '0x2222222222222222222222222222222222222222' as Hex;
const pqOnly = '0x3333333333333333333333333333333333333333' as Hex;
const token = '0x4444444444444444444444444444444444444444' as Hex;
const fees = { maxFee: 10n ** 18n, maxPriorityFee: 10n ** 9n };
const impls = { hybrid, pqOnly };
const k1Proof = `0x${'11'.repeat(65)}` as Hex;
const pqSignature = `0x${'22'.repeat(100)}` as Hex;

for (const revision of [devnet, draft] as Revision[]) {
  const pk = `0x${'ab'.repeat(revision.pkBytes)}` as Hex;
  const stored = revision.storedKey(pk);
  const fresh: Account = { address: sender, code: null, key: null };
  const migrated: Account = { address: sender, code: `0xef0101${hybrid.slice(2)}` as Hex, key: stored };
  const migrationTx = (change?: (tx: FrameTx) => void) => {
    const tx = buildMigrationTx({ revision, chainId: 1n, nonce: 7n, sender, delegate: hybrid, pk, k1Proof, pqSignature, fees });
    change?.(tx);
    return tx;
  };

  test(`[${revision.name}] the migration switches the account to the delegate and registers the key`, () => {
    const tx = migrationTx();
    const sim = simulate(tx, fresh, impls, revision);
    assert.equal(sim.ok, true);
    assert.equal(sim.account.code, `0xef0101${hybrid.slice(2)}`);
    assert.equal(sim.account.key, stored);
    assert.equal(sim.approved, 3);
    assert.deepEqual(sim.skipped, []);
  });

  test(`[${revision.name}] a failed batch leaves the ECDSA authority intact`, () => {
    // The register frame names a key the transaction does not prove possession of.
    const other = `0x${'cd'.repeat(revision.pkBytes)}` as Hex;
    const tx = migrationTx((t) => (t.frames[4].data = revision.registerCalldata(other)));
    const sim = simulate(tx, fresh, impls, revision);
    assert.equal(sim.ok, true, 'the transaction itself is still valid: only the batch reverts');
    assert.equal(sim.account.code, null);
    assert.equal(sim.account.key, null);
    assert.deepEqual(sim.skipped, [4]);
    assert.match(sim.trace.join('\n'), /batch reverted: .*no leanSPHINCS claim/);
  });

  test(`[${revision.name}] register is unreachable from a transaction the account did not send`, () => {
    const attacker = '0x9999999999999999999999999999999999999999' as Hex;
    const tx: FrameTx = {
      chainId: 1n,
      nonceKeys: [],
      nonce: 0n,
      sender: attacker,
      frames: [
        { mode: Mode.SENDER, flags: 0, target: sender, gas: 60_000n, stateGas: 100_000n, value: 0n, data: revision.registerCalldata(pk) },
      ],
      maxFee: 10n ** 18n,
      maxPriorityFee: 10n ** 9n,
      blobHashes: [],
    };
    const sim = simulate(tx, migrated, impls, revision);
    assert.equal(sim.account.key, stored, 'the key is unchanged');
    assert.match(sim.trace.join('\n'), /must execute as the account/);
  });

  test(`[${revision.name}] the default code needs a secp256k1 claim naming the account`, () => {
    const tx = migrationTx((t) => (t.frames[0].data = revision.k1ProofFrame(token, k1Proof).data));
    const sim = simulate(tx, fresh, impls, revision);
    assert.equal(sim.ok, false);
    assert.match(sim.error ?? '', /no secp256k1 claim/);
  });

  test(`[${revision.name}] a migrated account needs both claims before it approves anything`, () => {
    const hybridTx = (k1?: Hex, signature = pqSignature) =>
      buildHybridTx({ revision, chainId: 1n, nonce: 1n, sender, pk, k1Proof: k1, pqSignature: signature, calls: [{ target: token, data: '0xa9059cbb' }], fees });

    const both = hybridTx(k1Proof);
    const sim = simulate(both, migrated, impls, revision);
    assert.equal(sim.ok, true);
    assert.equal(sim.approved, 3);

    const withoutK1 = hybridTx();
    const noK1 = simulate(withoutK1, migrated, impls, revision);
    assert.equal(noK1.ok, false);
    assert.match(noK1.error ?? '', /no secp256k1 claim/);

    const withoutPq = hybridTx(k1Proof);
    withoutPq.frames.splice(1, 1);
    const noPq = simulate(withoutPq, migrated, impls, revision);
    assert.equal(noPq.ok, false);
    assert.match(noPq.error ?? '', /no leanSPHINCS claim/);

    // A claim for a different key does not help either.
    const wrongKey = hybridTx(k1Proof);
    wrongKey.frames[1].data = revision.pqProofFrame(`0x${'cd'.repeat(revision.pkBytes)}` as Hex, pqSignature).data;
    const noMatch = simulate(wrongKey, migrated, impls, revision);
    assert.equal(noMatch.ok, false);
  });

  test(`[${revision.name}] the secp256k1 half can be dropped, and then the account runs on leanSPHINCS alone`, () => {
    const drop = buildDropK1Tx({ revision, chainId: 1n, nonce: 2n, sender, pk, k1Proof, pqSignature, newImpl: pqOnly, fees });
    assert.equal(drop.frames[3].data, setDelegateCalldata(pqOnly));

    const dropped = simulate(drop, migrated, impls, revision);
    assert.equal(dropped.ok, true);
    const account: Account = { ...dropped.account };
    assert.equal(account.code, `0xef0101${pqOnly.slice(2)}`);
    assert.equal(account.key, stored);

    const after = buildHybridTx({ revision, chainId: 1n, nonce: 3n, sender, pk, pqSignature, calls: [{ target: token, data: '0xa9059cbb' }], fees });
    const sim = simulate(after, account, impls, revision);
    assert.equal(sim.ok, true);
    assert.equal(sim.approved, 3);
    assert.equal(after.frames.filter((f) => f.mode === Mode.PROOF).length, 1);
  });
}
