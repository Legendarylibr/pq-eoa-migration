/**
 * A reference interpreter for the two transactions this repo builds.
 *
 * It is not an EVM. It models exactly what the EIP specifies about the frames in play — the default
 * code, the set-delegate operation, the delegated account's VERIFY path and its self-calls — so that
 * a built transaction can be checked against the semantics it is supposed to have, and so that the
 * negative cases (a wrong key, a missing claim, a non-atomic batch) can be shown to fail.
 *
 * Signatures are taken as given: the protocol checks every claim before any other frame runs, and
 * this interpreter starts from that point.
 */
import type { Hex } from 'viem';
import {
  ATOMIC_BATCH_FLAG,
  Mode,
  Scope,
  SET_DELEGATE_DATA_LENGTH,
  SET_DELEGATE_SELECTOR,
  type Frame,
  type FrameTx,
} from './frametx.ts';
import { hasClaim, Selector } from './claims.ts';
import { LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER, type Revision } from './revision.ts';

export type Account = {
  address: Hex;
  /** Raw account code: null for an account without code, or `0xef0101 || implementation`. */
  code: Hex | null;
  /** What the account stored: the claim key (devnet) or the public key (draft). */
  key: Hex | null;
};

export type Impls = { hybrid: Hex; pqOnly: Hex };

export type Sim = {
  ok: boolean;
  error?: string;
  account: Account;
  /** The scope the transaction ended up approved for. */
  approved: number;
  payer: Hex | null;
  nonce: bigint;
  /** Frames skipped because an earlier frame of their atomic batch failed. */
  skipped: number[];
  trace: string[];
};

class FrameError extends Error {}

const lower = (h: Hex | null): string => (h ?? '').toLowerCase();

/** The implementation an account's code delegates to, if it is an ECDSA-disabled delegation. */
function implOf(code: Hex | null): Hex | null {
  if (!code || !code.toLowerCase().startsWith('0xef0101')) return null;
  return `0x${code.slice(-40)}`;
}

export function simulate(tx: FrameTx, account: Account, impls: Impls, revision: Revision): Sim {
  const sigHash = revision.sigHash(tx);
  const format = revision.claimFormat;
  const state: Sim = {
    ok: true,
    account: { ...account },
    approved: Scope.NONE,
    payer: null,
    nonce: tx.nonce,
    skipped: [],
    trace: [],
  };
  const sender = lower(tx.sender);
  const self = lower(account.address);
  const registerSelectors = [Selector.register, Selector.register32].map((s) => s.toLowerCase());

  const fail = (msg: string): never => {
    throw new FrameError(msg);
  };

  /** Run one frame against `state`, leaving any deferred code write in `pending`. */
  const runFrame = (f: Frame, i: number, pending: { code: Hex | null }): void => {
    const resolved = lower(f.target ?? tx.sender);
    const code = resolved === self ? state.account.code : null;
    const impl = implOf(code);
    const at = `frame ${i} (mode ${f.mode})`;

    if (f.mode === Mode.PROOF) {
      state.trace.push(`${at}: claim already proven`);
      return;
    }

    if (f.mode === Mode.VERIFY) {
      const allowed = f.flags & 0x03;
      if (allowed === Scope.NONE) fail(`${at}: VERIFY frame allows no scope`);
      if (impl === null) {
        // Default code: an account without code, or without a delegation.
        if (f.data !== '0x') fail(`${at}: default code reverts on non-empty VERIFY data`);
        if (!hasClaim(tx.frames, SECP256K1_VERIFIER, revision.k1Claim(resolved as Hex), sigHash, format)) {
          fail(`${at}: default code found no secp256k1 claim for ${resolved}`);
        }
        state.approved |= allowed;
        state.trace.push(`${at}: default code approved scope ${allowed}`);
        return;
      }
      if (f.data.toLowerCase() !== Selector.verify.toLowerCase()) fail(`${at}: the account's VERIFY frame must call verify()`);
      if (lower(impl) === lower(impls.hybrid)) {
        if (!hasClaim(tx.frames, SECP256K1_VERIFIER, revision.k1Claim(account.address), sigHash, format)) {
          fail(`${at}: hybrid account found no secp256k1 claim for itself`);
        }
        if (state.account.key === null) fail(`${at}: hybrid account has no registered key`);
        if (!hasClaim(tx.frames, LEANSPHINCS_VERIFIER, revision.pqClaim(state.account.key), sigHash, format)) {
          fail(`${at}: hybrid account found no leanSPHINCS claim for its key`);
        }
        state.approved |= allowed;
        state.trace.push(`${at}: hybrid account approved scope ${allowed} (k1 AND leanSPHINCS)`);
        return;
      }
      if (lower(impl) === lower(impls.pqOnly)) {
        if (state.account.key === null) fail(`${at}: account has no registered key`);
        if (!hasClaim(tx.frames, LEANSPHINCS_VERIFIER, revision.pqClaim(state.account.key), sigHash, format)) {
          fail(`${at}: account found no leanSPHINCS claim for its key`);
        }
        state.approved |= allowed;
        state.trace.push(`${at}: leanSPHINCS-only account approved scope ${allowed}`);
        return;
      }
      fail(`${at}: unknown implementation ${impl}`);
    }

    // SENDER and DEFAULT frames.
    if (impl === null && code === null && resolved === self && f.data.toLowerCase().startsWith(SET_DELEGATE_SELECTOR)) {
      if (f.data.length - 2 !== SET_DELEGATE_DATA_LENGTH * 2) fail(`${at}: set-delegate data must be ${SET_DELEGATE_DATA_LENGTH} bytes`);
      const delegate = `0x${f.data.slice(10)}` as Hex;
      if (/^0x0*$/.test(delegate)) fail(`${at}: set-delegate to the zero address`);
      if (!hasClaim(tx.frames, SECP256K1_VERIFIER, revision.k1Claim(tx.sender), sigHash, format)) {
        fail(`${at}: set-delegate found no secp256k1 claim for tx.sender`);
      }
      pending.code = `0xef0101${delegate.slice(2)}` as Hex;
      state.trace.push(`${at}: set-delegate recorded ${pending.code}`);
      return;
    }

    if (impl !== null) {
      if (resolved !== sender) fail(`${at}: a delegated account's frames must execute as the account`);
      const selector = f.data.slice(0, 10).toLowerCase();
      if (registerSelectors.includes(selector)) {
        if (resolved !== self) fail(`${at}: register is callable only by the account itself`);
        if (state.account.key !== null) fail(`${at}: the key is already registered`);
        const stored = `0x${f.data.slice(10)}` as Hex;
        if (!hasClaim(tx.frames, LEANSPHINCS_VERIFIER, revision.pqClaim(stored), sigHash, format)) {
          fail(`${at}: register found no leanSPHINCS claim for the key it was given`);
        }
        state.account.key = stored;
        state.trace.push(`${at}: registered ${stored}`);
        return;
      }
      if (selector === Selector.setDelegate.toLowerCase()) {
        if (resolved !== self) fail(`${at}: setDelegate is callable only by the account itself`);
        if (state.account.key === null) fail(`${at}: setDelegate before the key is registered`);
        if (!hasClaim(tx.frames, LEANSPHINCS_VERIFIER, revision.pqClaim(state.account.key), sigHash, format)) {
          fail(`${at}: setDelegate found no leanSPHINCS claim for the account's key`);
        }
        const next = `0x${f.data.slice(-40)}` as Hex;
        if (/^0x0*$/.test(next)) fail(`${at}: setDelegate to the zero address`);
        pending.code = `0xef0101${next.slice(2)}` as Hex;
        state.trace.push(`${at}: setDelegate recorded ${pending.code}`);
        return;
      }
      if (selector === Selector.verify.toLowerCase()) fail(`${at}: verify runs only in a VERIFY frame`);
      fail(`${at}: the implementation reverts on selector ${selector}`);
    }

    state.trace.push(`${at}: call to ${resolved} (not modelled)`);
  };

  let i = 0;
  while (i < tx.frames.length) {
    const f = tx.frames[i];
    const batched = (f.flags & ATOMIC_BATCH_FLAG) !== 0;
    const snapshot = { account: { ...state.account }, approved: state.approved, payer: state.payer, nonce: state.nonce };
    const pending = { code: null as Hex | null };

    if (!batched) {
      try {
        runFrame(f, i, pending);
        if (pending.code) state.account.code = pending.code;
      } catch (e) {
        if (f.mode === Mode.VERIFY) {
          state.ok = false;
          state.error = (e as Error).message;
          return state;
        }
        state.trace.push(`${i}: reverted: ${(e as Error).message}`);
      }
      i += 1;
      continue;
    }

    // An atomic batch: this frame and the next succeed together or revert together.
    const next = tx.frames[i + 1];
    try {
      runFrame(f, i, pending);
      const carried = pending.code;
      pending.code = null;
      if (carried) state.account.code = carried;
      runFrame(next, i + 1, pending);
      if (pending.code) state.account.code = pending.code;
      state.trace.push(`${i}-${i + 1}: batch committed`);
    } catch (e) {
      state.account = snapshot.account;
      state.approved = snapshot.approved;
      state.payer = snapshot.payer;
      state.nonce = snapshot.nonce;
      state.skipped.push(i + 1);
      state.trace.push(`${i}-${i + 1}: batch reverted: ${(e as Error).message}`);
    }
    i += 2;
  }
  return state;
}
