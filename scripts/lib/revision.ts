/**
 * The two revisions of EIP-8141 this repo targets, and everything that differs between them.
 *
 *   devnet  EIP-8141 at 4ac9c0fd, what hegota-devnet-0 runs. A claim is a fixed 32-byte key
 *           followed by a 32-byte msg, `HASCLAIM(verifier, key, msg)` takes both as stack words, the
 *           signature hash is Keccak-256, and leanSPHINCS uses a 36-byte public key whose claim key
 *           is `keccak256(pk)`, with the public key riding in the proof. This is the revision that
 *           can be compiled (solc/ builds the fork) and run.
 *
 *   draft   the current EIP text. A claim is `k || m || key || msg` with 32 <= k, m <= 64,
 *           `HASCLAIM(verifier, offset, length)` takes a memory slice, the signature hash is
 *           SHAKE256(preimage, 40), and leanSPHINCS uses a 40-byte public key that is the claim key
 *           itself (EIP-12932). No released compiler implements this revision.
 */
import { concat, keccak256, pad, type Hex } from 'viem';
import { Mode, signingPreimage, type ClaimFormat, type Frame, type FrameTx } from './frametx.ts';
import { sigHash40 } from './sighash.ts';
import { Selector, ZERO_MSG_32, ZERO_MSG_40 } from './claims.ts';

export const ENTRY_POINT: Hex = '0x00000000000000000000000000000000000000aa';
export const SECP256K1_VERIFIER: Hex = '0x00000000000000000000000000000000000081a1';
export const LEANSPHINCS_VERIFIER: Hex = '0x00000000000000000000000000000000000081a3';

export type Revision = {
  name: 'devnet' | 'draft';
  /** How a PROOF frame encodes its claim. */
  claimFormat: ClaimFormat;
  /** The signature hash every signer signs. */
  sigHash: (tx: FrameTx) => Hex;
  /** The claim every ECDSA-authority check tests for: the default code, and the hybrid account. */
  k1Claim: (address: Hex) => Hex;
  /** The claim naming the leanSPHINCS key, built from what the account stores. */
  pqClaim: (storedKey: Hex) => Hex;
  /** What the account stores: the claim key (devnet) or the public key itself (draft). */
  storedKey: (pk: Hex) => Hex;
  /** The account's one-shot registration call. */
  registerCalldata: (pk: Hex) => Hex;
  /** A PROOF frame for the ECDSA key. `proof` is `v || r || s`. */
  k1ProofFrame: (address: Hex, proof: Hex) => Frame;
  /** A PROOF frame for the leanSPHINCS key. `signature` is the scheme's signature alone. */
  pqProofFrame: (pk: Hex, signature: Hex) => Frame;
  /** leanSPHINCS parameters, for the size checks in the tests. */
  pkBytes: number;
  sigBytes: number;
};

/**
 * A proof frame's `limits.execution` must cover the verifier's own cost plus the frame's warm
 * access to it: 3,000 + 100 for secp256k1, 21,200 + 100 for leanSPHINCS. A frame that declares less
 * has its claim rejected before the verifier even runs.
 */
export const K1_PROOF_GAS = 3_100n;
export const PQ_PROOF_GAS = 21_300n;

const proofFrame = (verifier: Hex, data: Hex, gas: bigint): Frame => ({
  mode: Mode.PROOF,
  flags: 0,
  target: verifier,
  gas,
  stateGas: 0n,
  value: 0n,
  data,
});

/** EIP-8141 at 4ac9c0fd: hegota-devnet-0. */
export const devnet: Revision = {
  name: 'devnet',
  claimFormat: 'fixed64',
  sigHash: (tx) => keccak256(signingPreimage(tx, 'fixed64')),
  k1Claim: (address) => concat([pad(address, { size: 32 }), ZERO_MSG_32]),
  pqClaim: (storedKey) => concat([storedKey, ZERO_MSG_32]),
  storedKey: (pk) => keccak256(pk),
  registerCalldata: (pk) => concat([Selector.register32, keccak256(pk)]),
  k1ProofFrame: (address, proof) => proofFrame(SECP256K1_VERIFIER, concat([pad(address, { size: 32 }), ZERO_MSG_32, proof]), K1_PROOF_GAS),
  pqProofFrame: (pk, signature) => proofFrame(LEANSPHINCS_VERIFIER, concat([keccak256(pk), ZERO_MSG_32, pk, signature]), PQ_PROOF_GAS),
  pkBytes: 36,
  sigBytes: 5_646,
};

/** The current EIP text, with the EIP-12932 leanSPHINCS parameters. */
export const draft: Revision = {
  name: 'draft',
  claimFormat: 'length-prefixed',
  sigHash: (tx) => sigHash40(tx),
  k1Claim: (address) => concat(['0x2020', pad(address, { size: 32 }), ZERO_MSG_32]),
  pqClaim: (pk) => concat(['0x2828', pk, ZERO_MSG_40]),
  storedKey: (pk) => pk,
  registerCalldata: (pk) => concat([Selector.register, pk]),
  k1ProofFrame: (address, proof) => proofFrame(SECP256K1_VERIFIER, concat([concat(['0x2020', pad(address, { size: 32 }), ZERO_MSG_32]), proof]), K1_PROOF_GAS),
  pqProofFrame: (pk, signature) => proofFrame(LEANSPHINCS_VERIFIER, concat([concat(['0x2828', pk, ZERO_MSG_40]), signature]), PQ_PROOF_GAS),
  pkBytes: 40,
  sigBytes: 6_772,
};

export const revisions = { devnet, draft } as const;
