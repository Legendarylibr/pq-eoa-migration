/**
 * The static validity constraints of EIP-8141, plus the invariants this scheme's two transactions
 * must satisfy. Everything here is decidable from the transaction alone, so a builder can check a
 * transaction before it signs it.
 *
 * The constraints are the same in both revisions; only the claim layout and the signature hash
 * differ, and both come from the `Revision`.
 */
import { concat, type Hex } from 'viem';
import {
  ATOMIC_BATCH_FLAG,
  claimLength,
  claimOf,
  Mode,
  Scope,
  SET_DELEGATE_DATA_LENGTH,
  SET_DELEGATE_SELECTOR,
  type Frame,
  type FrameTx,
} from './frametx.ts';
import { Selector } from './claims.ts';
import type { Revision } from './revision.ts';

const MAX_FRAMES = 64;
const APPROVE_SCOPE_MASK = 0x03;
const byteLength = (h: Hex): number => (h.length - 2) / 2;
const same = (a: Hex | null, b: Hex | null): boolean => (a ?? '').toLowerCase() === (b ?? '').toLowerCase();

/** A frame's claim, or null when its data is not a claim at all. `validateFrameTx` reports the latter. */
const claimOrNull = (f: Frame | undefined, revision: Revision): Hex | null => {
  if (!f || f.mode !== Mode.PROOF) return null;
  try {
    return claimOf(f, revision.claimFormat);
  } catch {
    return null;
  }
};

/** The EIP's static constraints. Returns every violation, in frame order. */
export function validateFrameTx(tx: FrameTx, revision: Revision): string[] {
  const errors: string[] = [];
  const push = (e: string) => errors.push(e);

  if (tx.chainId >= 2n ** 256n) push('chain_id must be < 2**256');
  if (tx.nonceKeys.length !== 0) push('nonce_keys must be empty');
  if (tx.nonce >= 2n ** 64n - 1n) push('nonce must be < 2**64 - 1');
  if (tx.maxFee >= 2n ** 256n) push('max_fee must be < 2**256');
  if (tx.maxPriorityFee >= 2n ** 256n) push('max_priority_fee must be < 2**256');
  if (byteLength(tx.sender) !== 20) push('sender must be 20 bytes');
  if (tx.frames.length === 0 || tx.frames.length > MAX_FRAMES) push(`frames must number 1..${MAX_FRAMES}`);
  for (const h of tx.blobHashes) {
    if (byteLength(h) !== 32 || !h.startsWith('0x01')) push('blob versioned hash must be 32 bytes starting 0x01');
  }

  let totalFrameGas = 0n;
  tx.frames.forEach((f, i) => {
    const at = `frame ${i}`;
    if (![Mode.DEFAULT, Mode.VERIFY, Mode.SENDER, Mode.PROOF].includes(f.mode as 0 | 1 | 2 | 3)) push(`${at}: invalid mode ${f.mode}`);
    if (f.target !== null && byteLength(f.target) !== 20) push(`${at}: target must be 20 bytes or null`);
    if (f.value >= 2n ** 256n) push(`${at}: value must be < 2**256`);
    if (f.mode !== Mode.SENDER && f.value !== 0n) push(`${at}: only SENDER frames may carry value`);
    totalFrameGas += f.gas + f.stateGas;

    if (f.mode === Mode.PROOF) {
      if (i !== 0 && tx.frames[i - 1].mode !== Mode.PROOF) push(`${at}: PROOF frames must lead the frame list`);
      if (f.flags !== 0) push(`${at}: a PROOF frame's flags must be zero`);
      if (f.stateGas !== 0n) push(`${at}: a PROOF frame's limits.state must be zero`);
      if (byteLength(f.data) < 64) push(`${at}: a PROOF frame's data must carry a claim`);
      else if (revision.claimFormat === 'length-prefixed') {
        try {
          claimLength(f.data);
        } catch (e) {
          push(`${at}: ${(e as Error).message}`);
        }
      }
    } else {
      if (f.flags & ~(APPROVE_SCOPE_MASK | ATOMIC_BATCH_FLAG)) push(`${at}: reserved flag bits set`);
      if (f.flags & Scope.EXECUTION && f.target !== null && !same(f.target, tx.sender)) {
        push(`${at}: APPROVE_EXECUTION requires target null or tx.sender`);
      }
      if (f.flags & ATOMIC_BATCH_FLAG) {
        if (f.mode === Mode.VERIFY) push(`${at}: ATOMIC_BATCH_FLAG is not valid on a VERIFY frame`);
        if (i + 1 >= tx.frames.length) push(`${at}: ATOMIC_BATCH_FLAG needs a following frame`);
        else if (tx.frames[i + 1].mode === Mode.VERIFY) push(`${at}: a batch never contains a VERIFY frame`);
      }
      const batched = (f.flags & ATOMIC_BATCH_FLAG) !== 0 || (i > 0 && (tx.frames[i - 1].flags & ATOMIC_BATCH_FLAG) !== 0);
      if (batched && (f.flags & APPROVE_SCOPE_MASK) !== 0) push(`${at}: a frame in a batch may not carry an approval scope`);
    }
  });
  if (totalFrameGas >= 2n ** 64n) push('sum of frame gas limits must be < 2**64');
  return errors;
}

/** What the migration transaction must contain, beyond the static constraints. */
export function validateMigration(tx: FrameTx, opts: { revision: Revision; delegate: Hex; pk: Hex }): string[] {
  const { revision } = opts;
  const errors = validateFrameTx(tx, revision);
  const [p0, p1, verify, setDelegate, register] = tx.frames;
  const pqClaim = revision.pqClaim(revision.storedKey(opts.pk));

  if (tx.frames.length !== 5) errors.push(`migration: expected 5 frames, got ${tx.frames.length}`);
  if (p0?.mode !== Mode.PROOF || !same(p0.target, '0x00000000000000000000000000000000000081a1')) errors.push('migration: frame 0 must be the secp256k1 PROOF frame');
  if (p1?.mode !== Mode.PROOF || !same(p1.target, '0x00000000000000000000000000000000000081a3')) errors.push('migration: frame 1 must be the leanSPHINCS PROOF frame');
  if (claimOrNull(p0, revision)?.toLowerCase() !== revision.k1Claim(tx.sender).toLowerCase()) errors.push('migration: the k1 claim must name tx.sender');
  if (claimOrNull(p1, revision)?.toLowerCase() !== pqClaim.toLowerCase()) errors.push('migration: the pq claim must name the new key');
  if (/^0x0*$/.test(opts.delegate)) errors.push('migration: the delegate must not be the zero address');

  if (verify?.mode !== Mode.VERIFY) errors.push('migration: frame 2 must be the VERIFY frame');
  else {
    if ((verify.flags & 0x03) !== Scope.EXECUTION_AND_PAYMENT) errors.push('migration: the VERIFY frame must allow execution and payment');
    if (verify.data !== '0x') errors.push('migration: the default code reverts on non-empty VERIFY data');
    if (verify.target !== null && !same(verify.target, tx.sender)) errors.push('migration: the VERIFY frame must resolve to tx.sender');
  }

  if (setDelegate?.mode !== Mode.SENDER) errors.push('migration: frame 3 must be the set-delegate SENDER frame');
  else {
    if (!same(setDelegate.target, tx.sender)) errors.push('migration: the set-delegate frame must target tx.sender');
    if (byteLength(setDelegate.data) !== SET_DELEGATE_DATA_LENGTH) errors.push(`migration: set-delegate data must be ${SET_DELEGATE_DATA_LENGTH} bytes`);
    if (!setDelegate.data.toLowerCase().startsWith(SET_DELEGATE_SELECTOR)) errors.push('migration: set-delegate data must start with the selector');
    if (setDelegate.data.slice(10).toLowerCase() !== opts.delegate.slice(2).toLowerCase()) errors.push('migration: set-delegate must name the delegate');
    if ((setDelegate.flags & ATOMIC_BATCH_FLAG) === 0) errors.push('migration: the set-delegate frame must carry ATOMIC_BATCH_FLAG');
  }

  if (register?.mode !== Mode.SENDER) errors.push('migration: frame 4 must be the register SENDER frame');
  else {
    if (!same(register.target, tx.sender)) errors.push('migration: the register frame must target tx.sender');
    if (register.data.toLowerCase() !== revision.registerCalldata(opts.pk).toLowerCase()) errors.push('migration: the register frame must call register with the new key');
    if (register.flags !== 0) errors.push('migration: the register frame carries no flags of its own');
  }
  return errors;
}

/**
 * What the hybrid transaction must contain, beyond the static constraints. The secp256k1 PROOF
 * frame is optional: an account that has re-delegated to a leanSPHINCS-only implementation runs on
 * one claim, and a transaction that still carries the k1 frame would simply be ignored by it.
 */
export function validateHybrid(tx: FrameTx, opts: { revision: Revision; pk: Hex; calls: number }): string[] {
  const { revision } = opts;
  const errors = validateFrameTx(tx, revision);
  const proofs = tx.frames.filter((f) => f.mode === Mode.PROOF);
  const rest = tx.frames.slice(proofs.length);
  const pqClaim = revision.pqClaim(revision.storedKey(opts.pk));

  if (proofs.length < 1 || proofs.length > 2) errors.push(`hybrid: expected 1 or 2 PROOF frames, got ${proofs.length}`);
  if (claimOrNull(proofs[proofs.length - 1], revision)?.toLowerCase() !== pqClaim.toLowerCase()) {
    errors.push('hybrid: the last PROOF frame must claim the registered key');
  }
  if (proofs.length === 2 && claimOrNull(proofs[0], revision)?.toLowerCase() !== revision.k1Claim(tx.sender).toLowerCase()) {
    errors.push('hybrid: the first PROOF frame must claim the account');
  }
  if (rest.length !== opts.calls + 1) errors.push(`hybrid: expected ${opts.calls + 1} frames after the proofs, got ${rest.length}`);
  if (rest[0]?.mode !== Mode.VERIFY) errors.push('hybrid: the frame after the proofs must be the VERIFY frame');
  else {
    if ((rest[0].flags & 0x03) !== Scope.EXECUTION_AND_PAYMENT) errors.push('hybrid: the VERIFY frame must allow execution and payment');
    if (!same(rest[0].target, tx.sender)) errors.push('hybrid: the VERIFY frame must target the account');
    if (rest[0].data.toLowerCase() !== Selector.verify.toLowerCase()) errors.push('hybrid: the VERIFY frame must call verify()');
  }
  if (rest.slice(1).some((f) => f.mode !== Mode.SENDER)) errors.push('hybrid: every frame after VERIFY must be a SENDER frame');
  return errors;
}

/** Every claim a transaction proves, as `verifier -> [claim]`. */
export function claimsOf(tx: FrameTx, revision: Revision): Map<string, Hex[]> {
  const out = new Map<string, Hex[]>();
  for (const f of tx.frames) {
    if (f.mode !== Mode.PROOF) continue;
    const list = out.get((f.target ?? '').toLowerCase()) ?? [];
    list.push(claimOf(f, revision.claimFormat));
    out.set((f.target ?? '').toLowerCase(), list);
  }
  return out;
}

/** The calldata of a call, for the tests that build frames by hand. */
export const calldata = (selector: Hex, arg: Hex): Hex => concat([selector, arg]);
