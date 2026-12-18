/**
 * The hybrid transaction: an account that is already delegated to PQAccountLogic sends a transaction
 * that requires both a secp256k1 claim and a leanSPHINCS claim before it approves anything.
 *
 *   frame 0  PROOF  SECP256K1_VERIFIER    k1 claim for the account (address)  + v || r || s
 *   frame 1  PROOF  LEANSPHINCS_VERIFIER  pq claim for the registered key     + the proof
 *   frame 2  VERIFY the account           empty data, scope 3
 *   frame 3+ SENDER the calls
 *
 * The account's VERIFY frame requires both claims (AND). k1 is a hedge against a classical break of
 * leanSPHINCS, not a fallback: forging k1 alone gains an attacker nothing, because the pq claim is
 * still required. `buildDropK1Tx` re-delegates to a leanSPHINCS-only implementation, after which k1
 * is gone for good; leanSPHINCS can never be dropped.
 */
import { concat, type Hex } from 'viem';
import { Mode, Scope, type Frame, type FrameTx } from './frametx.ts';
import { Selector } from './claims.ts';
import type { Revision } from './revision.ts';
import type { Fees } from './migrate.ts';

export type Call = { target: Hex; value?: bigint; data: Hex };

export type HybridParams = {
  revision: Revision;
  chainId: bigint;
  nonce: bigint;
  /** The account. It sends the transaction, pays for it and holds the assets. */
  sender: Hex;
  /** The leanSPHINCS public key the account registered. */
  pk: Hex;
  /** `v || r || s` by the old ECDSA key. Omit after the account has dropped the secp256k1 half. */
  k1Proof?: Hex;
  pqSignature: Hex;
  calls: Call[];
  fees: Fees;
  limits?: { verify?: bigint; call?: bigint; state?: bigint };
};

export function buildHybridTx(p: HybridParams): FrameTx {
  const verify = p.limits?.verify ?? 60_000n;
  const call = p.limits?.call ?? 200_000n;
  const state = p.limits?.state ?? 400_000n;
  const senderFrames: Frame[] = p.calls.map((c) => ({
    mode: Mode.SENDER,
    flags: 0,
    target: c.target,
    gas: call,
    stateGas: state,
    value: c.value ?? 0n,
    data: c.data,
  }));
  return {
    chainId: p.chainId,
    nonceKeys: [],
    nonce: p.nonce,
    sender: p.sender,
    frames: [
      ...(p.k1Proof ? [p.revision.k1ProofFrame(p.sender, p.k1Proof)] : []),
      p.revision.pqProofFrame(p.pk, p.pqSignature),
      // The account has code, so its VERIFY frame calls it. Empty data would reach the default
      // code, which is for an account without code — and would never run `verify()`.
      { mode: Mode.VERIFY, flags: Scope.EXECUTION_AND_PAYMENT, target: p.sender, gas: verify, stateGas: state, value: 0n, data: Selector.verify },
      ...senderFrames,
    ],
    maxFee: p.fees.maxFee,
    maxPriorityFee: p.fees.maxPriorityFee,
    blobHashes: [],
  };
}

/** The account's `setDelegate(address)`, which runs `SETSELFDELEGATE` from its own delegated code. */
export function setDelegateCalldata(impl: Hex): Hex {
  return concat([Selector.setDelegate, `0x${'00'.repeat(12)}`, impl]);
}

/**
 * Drop the secp256k1 half: one hybrid transaction whose only call re-delegates the account to a
 * leanSPHINCS-only implementation. It still needs both claims, because the account requires both
 * until the moment it is replaced.
 */
export function buildDropK1Tx(p: Omit<HybridParams, 'calls'> & { newImpl: Hex }): FrameTx {
  return buildHybridTx({ ...p, calls: [{ target: p.sender, data: setDelegateCalldata(p.newImpl) }] });
}
