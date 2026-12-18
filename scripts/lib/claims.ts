/**
 * The two claims this scheme uses, and the on-chain `HASCLAIM` test.
 *
 *   k1  (secp256k1)   0x2020 || leftpad32(address) || <32-byte signature hash>
 *   pq  (leanSPHINCS) 0x2828 || pk (40 bytes)     || <40-byte signature hash>
 *
 * Both end in a zero `msg`, which the protocol resolves to the transaction's own signature hash of
 * the same length. That is what lets a signer sign before the transaction is final: the hash covers
 * the claims themselves, and a claim does not depend on the hash.
 */
import { concat, keccak256, pad, toHex, type Hex } from 'viem';
import {
  claimOf,
  encodeClaim,
  encodeProofFrame,
  Mode,
  LEANSPHINCS_VERIFIER,
  SECP256K1_VERIFIER,
  type Frame,
} from './frametx.ts';

export const ZERO_MSG_32: Hex = `0x${'00'.repeat(32)}`;
export const ZERO_MSG_40: Hex = `0x${'00'.repeat(40)}`;

/** The 66-byte claim the default code, the hybrid account and the canonical paymaster test for ECDSA authority. */
export function k1Claim(address: Hex): Hex {
  return encodeClaim(pad(address, { size: 32 }), ZERO_MSG_32);
}

/** The 82-byte claim naming the leanSPHINCS public key that authorizes the transaction. */
export function pqClaim(pk: Hex): Hex {
  return encodeClaim(pk, ZERO_MSG_40);
}

/** A PROOF frame for `SECP256K1_VERIFIER`. The proof is `v (1) || r (32) || s (32)`. */
export function k1ProofFrame(address: Hex, proof: Hex): Frame {
  return { mode: Mode.PROOF, flags: 0, target: SECP256K1_VERIFIER, gas: 3_000n, stateGas: 0n, value: 0n, data: encodeProofFrame(pad(address, { size: 32 }), ZERO_MSG_32, proof) };
}

/** A PROOF frame for `LEANSPHINCS_VERIFIER`. The proof is the signature; the key is in the claim. */
export function pqProofFrame(pk: Hex, proof: Hex): Frame {
  return { mode: Mode.PROOF, flags: 0, target: LEANSPHINCS_VERIFIER, gas: 25_000n, stateGas: 0n, value: 0n, data: encodeProofFrame(pk, ZERO_MSG_40, proof) };
}

/** Whether a hex string without its `0x` prefix is all zero bytes. */
const allZero = (hex: string): boolean => /^0*$/.test(hex);

/**
 * A claim with its zero `msg` replaced by the signature hash of the same length, as the protocol does
 * before comparing a PROOF frame's claim with a `HASCLAIM` slice. Every other message stays literal.
 */
export function resolveClaim(claim: Hex, sigHash40: Hex): Hex {
  const k = parseInt(claim.slice(2, 4), 16);
  const m = parseInt(claim.slice(4, 6), 16);
  const body = claim.slice(6 + k * 2);
  if ((m === 32 || m === 40) && allZero(body)) {
    return concat([claim.slice(0, 6 + k * 2), sigHash40.slice(0, 2 + m * 2)]);
  }
  return claim;
}

/**
 * `HASCLAIM(verifier, slice)` as the EVM instruction evaluates it: does a PROOF frame of this
 * transaction prove exactly this claim under this verifier? The slice must be a whole claim,
 * including its two length bytes.
 */
export function hasClaim(frames: Frame[], verifier: Hex, slice: Hex, sigHash40: Hex): boolean {
  const want = resolveClaim(slice, sigHash40);
  return frames.some((f) => {
    if (f.mode !== Mode.PROOF) return false;
    if (pad((f.target ?? '0x0') as Hex, { size: 32 }) !== pad(verifier, { size: 32 })) return false;
    return resolveClaim(claimOf(f), sigHash40) === want;
  });
}

/** `keccak256("register(bytes)")` and friends, as the account contracts expose them. */
export const Selector = {
  register: keccak256(toHex('register(bytes)')).slice(0, 10) as Hex,
  setDelegate: keccak256(toHex('setDelegate(address)')).slice(0, 10) as Hex,
  verify: keccak256(toHex('verify()')).slice(0, 10) as Hex,
} as const;
