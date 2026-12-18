/**
 * The migration transaction: an existing ECDSA account becomes an ECDSA-disabled delegated account,
 * in place, in one frame transaction signed by the old key for the last time.
 *
 *   frame 0  PROOF  SECP256K1_VERIFIER    k1 claim for tx.sender      + v || r || s
 *   frame 1  PROOF  LEANSPHINCS_VERIFIER  pq claim for the new key    + leanSPHINCS signature
 *   frame 2  VERIFY default code          empty data, scope 3         approves execution + payment
 *   frame 3  SENDER set-delegate          ATOMIC_BATCH_FLAG           writes 0xef0101 || delegate
 *   frame 4  SENDER register(pk)          the account calls itself    stores pk in the account
 *
 * Frames 3 and 4 are one atomic batch. The delegation write lands when frame 3 ends, so frame 4
 * already runs the delegate's code. If either frame fails, both revert and the account keeps its
 * ECDSA authority. The nonce is bumped and gas is paid outside the batch, so a failed attempt costs
 * gas and can be retried.
 */
import { concat, type Hex } from 'viem';
import {
  ATOMIC_BATCH_FLAG,
  Mode,
  Scope,
  SET_DELEGATE_SELECTOR,
  type FrameTx,
} from './frametx.ts';
import { k1ProofFrame, pqProofFrame, Selector } from './claims.ts';

export type Fees = { maxFee: bigint; maxPriorityFee: bigint };

export type Limits = {
  verify: bigint;
  setDelegate: bigint;
  register: bigint;
  state: bigint;
};

export const DEFAULT_LIMITS: Limits = {
  verify: 10_000n,
  setDelegate: 30_000n,
  register: 60_000n,
  state: 100_000n,
};

export type MigrationParams = {
  chainId: bigint;
  nonce: bigint;
  /** The existing account, and the only address that ever holds the assets. */
  sender: Hex;
  /** The implementation the account delegates to: PQAccountLogic. */
  delegate: Hex;
  /** The new leanSPHINCS public key, 40 bytes. */
  pk: Hex;
  /** `v || r || s` over the 32-byte signature hash, by the old ECDSA key. */
  k1Proof: Hex;
  /** The leanSPHINCS signature over the 40-byte signature hash, by the new key. */
  pqProof: Hex;
  fees: Fees;
  limits?: Partial<Limits>;
};

/** The calldata of the account's one-shot `register(bytes pk)`. */
export function registerCalldata(pk: Hex): Hex {
  return concat([Selector.register, pk]);
}

export function buildMigrationTx(p: MigrationParams): FrameTx {
  const limits = { ...DEFAULT_LIMITS, ...p.limits };
  return {
    chainId: p.chainId,
    nonceKeys: [],
    nonce: p.nonce,
    sender: p.sender,
    frames: [
      k1ProofFrame(p.sender, p.k1Proof),
      pqProofFrame(p.pk, p.pqProof),
      {
        mode: Mode.VERIFY,
        flags: Scope.EXECUTION_AND_PAYMENT,
        target: p.sender,
        gas: limits.verify,
        stateGas: limits.state,
        value: 0n,
        data: '0x',
      },
      {
        mode: Mode.SENDER,
        flags: ATOMIC_BATCH_FLAG,
        target: p.sender,
        gas: limits.setDelegate,
        stateGas: limits.state,
        value: 0n,
        data: concat([SET_DELEGATE_SELECTOR, p.delegate]),
      },
      {
        mode: Mode.SENDER,
        flags: 0,
        target: p.sender,
        gas: limits.register,
        stateGas: limits.state,
        value: 0n,
        data: registerCalldata(p.pk),
      },
    ],
    maxFee: p.fees.maxFee,
    maxPriorityFee: p.fees.maxPriorityFee,
    blobHashes: [],
  };
}
