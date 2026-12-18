/**
 * Claim primitives, shared by both revisions.
 *
 * A PROOF frame asserts a claim `(verifier, key, msg)`. How the claim is laid out in the frame's
 * data differs between the two revisions this repo targets — see `revision.ts` — but the rules that
 * matter are the same: a zero `msg` of the signature hash's length stands for the signature hash
 * itself, and `HASCLAIM` compares a claim byte for byte.
 */
import { concat, keccak256, pad, toHex, type Hex } from 'viem';
import type { ClaimFormat, Frame } from './frametx.ts';

export const ZERO_MSG_32: Hex = `0x${'00'.repeat(32)}`;
export const ZERO_MSG_40: Hex = `0x${'00'.repeat(40)}`;

/** Whether a hex string without its `0x` prefix is all zero bytes. */
const allZero = (hex: string): boolean => /^0*$/.test(hex);

/**
 * A claim with its zero `msg` replaced by the signature hash, as the protocol does before comparing
 * a PROOF frame's claim with a `HASCLAIM` argument. Every other message stays literal.
 */
export function resolveClaim(claim: Hex, sigHash: Hex, format: ClaimFormat = 'length-prefixed'): Hex {
  if (format === 'fixed64') {
    const msg = claim.slice(66);
    return allZero(msg) ? `${claim.slice(0, 66)}${sigHash.slice(2, 66)}` : claim;
  }
  const k = parseInt(claim.slice(2, 4), 16);
  const m = parseInt(claim.slice(4, 6), 16);
  const body = claim.slice(6 + k * 2);
  if ((m === 32 || m === 40) && allZero(body)) {
    return concat([claim.slice(0, 6 + k * 2), sigHash.slice(0, 2 + m * 2)]);
  }
  return claim;
}

/**
 * `HASCLAIM(verifier, claim)` as the EVM instruction evaluates it: does a PROOF frame of this
 * transaction prove exactly this claim under this verifier?
 */
export function hasClaim(
  frames: Frame[],
  verifier: Hex,
  claim: Hex,
  sigHash: Hex,
  format: ClaimFormat = 'length-prefixed',
): boolean {
  const want = resolveClaim(claim, sigHash, format);
  return frames.some((f) => {
    if (f.mode !== 3) return false;
    if (pad(f.target ?? '0x0', { size: 32 }) !== pad(verifier, { size: 32 })) return false;
    // The claim's end, as an index into the hex string: 2 for `0x`, plus 4 for the two length
    // bytes on the draft revision, plus the key and the message.
    const end =
      format === 'fixed64'
        ? 2 + Math.min(64, (f.data.length - 2) / 2) * 2
        : 6 + parseInt(f.data.slice(2, 4), 16) * 2 + parseInt(f.data.slice(4, 6), 16) * 2;
    return resolveClaim(`0x${f.data.slice(2, end)}`, sigHash, format) === want;
  });
}

/** The account functions this repo calls, as selectors. */
export const Selector = {
  register: keccak256(toHex('register(bytes)')).slice(0, 10) as Hex,
  register32: keccak256(toHex('register(bytes32)')).slice(0, 10) as Hex,
  setDelegate: keccak256(toHex('setDelegate(address)')).slice(0, 10) as Hex,
  verify: keccak256(toHex('verify()')).slice(0, 10) as Hex,
} as const;
