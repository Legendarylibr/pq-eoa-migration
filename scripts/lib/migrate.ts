/**
 * The migration transaction: an existing ECDSA account becomes an ECDSA-disabled delegated account,
 * in place, in one frame transaction signed by the old key for the last time.
 *
 *   frame 0  PROOF  SECP256K1_VERIFIER    k1 claim for tx.sender      + v || r || s
 *   frame 1  PROOF  LEANSPHINCS_VERIFIER  pq claim for the new key    + the proof
 *   frame 2  VERIFY default code          empty data, scope 3         approves execution + payment
 *   frame 3  SENDER set-delegate          ATOMIC_BATCH_FLAG           writes 0xef0101 || delegate
 *   frame 4  SENDER register(pk)          the account calls itself    stores the key in the account
 *
 * Frames 3 and 4 are one atomic batch. The delegation write lands when frame 3 ends, so frame 4
 * already runs the delegate's code. If either frame fails, both revert and the account keeps its
 * ECDSA authority. The nonce is bumped and gas is paid outside the batch, so a failed attempt costs
 * gas and can be retried.
 *
 * The claim layout and the proof that carries the public key depend on the revision: see
 * `revision.ts`. The frame list is the same for both.
 */
import { concat, type Hex } from 'viem';
import { ATOMIC_BATCH_FLAG, Mode, Scope, SET_DELEGATE_SELECTOR, type FrameTx } from './frametx.ts';
import type { Revision } from './revision.ts';

export type Fees = { maxFee: bigint; maxPriorityFee: bigint };

export type Limits = {
  verify: bigint;
  setDelegate: bigint;
  register: bigint;
  state: bigint;
};

/**
 * Frame gas limits. State gas is 1,530 per new state byte: 64 bytes for a new storage slot (97,920),
 * 120 bytes for a new account (183,600). The register frame writes one slot, and a SENDER frame that
 * creates an account pays for it, so the state limits leave room for both.
 */
export const DEFAULT_LIMITS: Limits = {
  verify: 10_000n,
  setDelegate: 30_000n,
  register: 60_000n,
  state: 200_000n,
};

export type MigrationParams = {
  revision: Revision;
  chainId: bigint;
  nonce: bigint;
  /** The existing account, and the only address that ever holds the assets. */
  sender: Hex;
  /** The implementation the account delegates to: PQAccountLogic. */
  delegate: Hex;
  /** The new leanSPHINCS public key. */
  pk: Hex;
  /** `v || r || s` over the signature hash, by the old ECDSA key. */
  k1Proof: Hex;
  /** The leanSPHINCS signature over the signature hash, by the new key. */
  pqSignature: Hex;
  fees: Fees;
  limits?: Partial<Limits>;
};

export function buildMigrationTx(p: MigrationParams): FrameTx {
  const limits = { ...DEFAULT_LIMITS, ...p.limits };
  return {
    chainId: p.chainId,
    nonceKeys: [],
    nonce: p.nonce,
    sender: p.sender,
    frames: [
      p.revision.k1ProofFrame(p.sender, p.k1Proof),
      p.revision.pqProofFrame(p.pk, p.pqSignature),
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
        data: p.revision.registerCalldata(p.pk),
      },
    ],
    maxFee: p.fees.maxFee,
    maxPriorityFee: p.fees.maxPriorityFee,
    blobHashes: [],
  };
}
