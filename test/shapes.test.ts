/**
 * The two transactions against the semantics they are supposed to have: the migration commits the
 * delegation and the key together or not at all, the hybrid account needs both claims, and the
 * secp256k1 half can be dropped afterwards but never restored.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Hex } from 'viem';
import { Mode, type FrameTx } from '../scripts/lib/frametx.ts';
import { buildMigrationTx, registerCalldata } from '../scripts/lib/migrate.ts';
import { buildDropK1Tx, buildHybridTx, setDelegateCalldata } from '../scripts/lib/hybrid.ts';
import { simulate, type Account } from '../scripts/lib/model.ts';
import { sigHash40 } from '../scripts/lib/sighash.ts';
import { pqClaim } from '../scripts/lib/claims.ts';

const sender = '0x1111111111111111111111111111111111111111' as Hex;
const hybrid = '0x2222222222222222222222222222222222222222' as Hex;
const pqOnly = '0x3333333333333333333333333333333333333333' as Hex;
const token = '0x4444444444444444444444444444444444444444' as Hex;
const pk = `0x${'ab'.repeat(40)}` as Hex;
const fees = { maxFee: 10n ** 18n, maxPriorityFee: 10n ** 9n };
const impls = { hybrid, pqOnly };

const fresh: Account = { address: sender, code: null, pk: null };
const migrated: Account = { address: sender, code: `0xef0101${hybrid.slice(2)}` as Hex, pk };

const migrationTx = (change?: (tx: FrameTx) => void) => {
  const tx = buildMigrationTx({
    chainId: 1n,
    nonce: 7n,
    sender,
    delegate: hybrid,
    pk,
    k1Proof: `0x${'11'.repeat(65)}`,
    pqProof: `0x${'22'.repeat(100)}`,
    fees,
  });
  change?.(tx);
  return tx;
};

test('the migration switches the account to the delegate and registers the key', () => {
  const tx = migrationTx();
  const sim = simulate(tx, fresh, impls, sigHash40(tx));
  assert.equal(sim.ok, true);
  assert.equal(sim.account.code, `0xef0101${hybrid.slice(2)}`);
  assert.equal(sim.account.pk, pk);
  assert.equal(sim.approved, 3);
  assert.deepEqual(sim.skipped, []);
});

test('a failed batch leaves the ECDSA authority intact', () => {
  // The register frame names a key the transaction does not prove possession of.
  const tx = migrationTx((t) => (t.frames[4].data = `0x${t.frames[4].data.slice(2, 10)}${'cd'.repeat(40)}`));
  const sim = simulate(tx, fresh, impls, sigHash40(tx));
  assert.equal(sim.ok, true, 'the transaction itself is still valid: only the batch reverts');
  assert.equal(sim.account.code, null);
  assert.equal(sim.account.pk, null);
  assert.deepEqual(sim.skipped, [4]);
  assert.match(sim.trace.join('\n'), /batch reverted: .*no leanSPHINCS claim/);
});

test('register is unreachable from a transaction the account did not send', () => {
  const attacker = '0x9999999999999999999999999999999999999999' as Hex;
  const tx: FrameTx = {
    chainId: 1n,
    nonceKeys: [],
    nonce: 0n,
    sender: attacker,
    frames: [
      { mode: Mode.SENDER, flags: 0, target: sender, gas: 60_000n, stateGas: 100_000n, value: 0n, data: registerCalldata(pk) },
    ],
    maxFee: 10n ** 18n,
    maxPriorityFee: 10n ** 9n,
    blobHashes: [],
  };
  const sim = simulate(tx, migrated, impls, sigHash40(tx));
  assert.equal(sim.account.pk, pk, 'the key is unchanged');
  assert.match(sim.trace.join('\n'), /must execute as the account/);
});

test('the default code needs a secp256k1 claim naming the account', () => {
  const tx = migrationTx((t) => (t.frames[0].data = `0x2020${'00'.repeat(31)}02${'00'.repeat(32)}`));
  const sim = simulate(tx, fresh, impls, sigHash40(tx));
  assert.equal(sim.ok, false);
  assert.match(sim.error ?? '', /no secp256k1 claim/);
});

test('a migrated account needs both claims before it approves anything', () => {
  const hybridTx = (k1Proof?: Hex, pqProof = `0x${'22'.repeat(100)}`) =>
    buildHybridTx({ chainId: 1n, nonce: 1n, sender, pk, k1Proof, pqProof, calls: [{ target: token, data: '0xa9059cbb' }], fees });

  const both = hybridTx(`0x${'11'.repeat(65)}`);
  const sim = simulate(both, migrated, impls, sigHash40(both));
  assert.equal(sim.ok, true);
  assert.equal(sim.approved, 3);

  const withoutK1 = hybridTx();
  const noK1 = simulate(withoutK1, migrated, impls, sigHash40(withoutK1));
  assert.equal(noK1.ok, false);
  assert.match(noK1.error ?? '', /no secp256k1 claim/);

  const withoutPq = hybridTx(`0x${'11'.repeat(65)}`);
  withoutPq.frames.splice(1, 1);
  const noPq = simulate(withoutPq, migrated, impls, sigHash40(withoutPq));
  assert.equal(noPq.ok, false);
  assert.match(noPq.error ?? '', /no leanSPHINCS claim/);

  // A claim for a different key does not help either.
  const wrongKey = hybridTx(`0x${'11'.repeat(65)}`);
  wrongKey.frames[1].data = `${pqClaim(`0x${'cd'.repeat(40)}`)}${'22'.repeat(100)}` as Hex;
  const noMatch = simulate(wrongKey, migrated, impls, sigHash40(wrongKey));
  assert.equal(noMatch.ok, false);
});

test('the secp256k1 half can be dropped, and then the account runs on leanSPHINCS alone', () => {
  const drop = buildDropK1Tx({
    chainId: 1n,
    nonce: 2n,
    sender,
    pk,
    k1Proof: `0x${'11'.repeat(65)}`,
    pqProof: `0x${'22'.repeat(100)}`,
    newImpl: pqOnly,
    fees,
  });
  assert.equal(drop.frames[3].data, setDelegateCalldata(pqOnly));

  const dropped = simulate(drop, migrated, impls, sigHash40(drop));
  assert.equal(dropped.ok, true);
  const account: Account = { ...dropped.account };
  assert.equal(account.code, `0xef0101${pqOnly.slice(2)}`);
  assert.equal(account.pk, pk);

  const after = buildHybridTx({ chainId: 1n, nonce: 3n, sender, pk, pqProof: `0x${'22'.repeat(100)}`, calls: [{ target: token, data: '0xa9059cbb' }], fees });
  const sim = simulate(after, account, impls, sigHash40(after));
  assert.equal(sim.ok, true);
  assert.equal(sim.approved, 3);
  assert.equal(after.frames.filter((f) => f.mode === Mode.PROOF).length, 1);
});
