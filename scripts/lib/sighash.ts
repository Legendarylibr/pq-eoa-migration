/**
 * The canonical signature hash of an EIP-8141 frame transaction.
 *
 * It is SHAKE256 (FIPS 202) over the signing preimage, at 40 bytes. The 32-byte hash is its first
 * 32 bytes, and the two are not independent: padding or rehashing a 32-byte digest would preserve
 * every collision in it. The 40-byte output targets 160 bits of classical collision resistance.
 *
 * SHAKE256 is not Keccak-256. `keccak256(signingPreimage)` is a different value.
 */
import { createHash } from 'node:crypto';
import type { Hex } from 'viem';
import { signingPreimage, type ClaimFormat, type FrameTx } from './frametx.ts';

/** SHAKE256(preimage, outLen). */
export function shake256(preimage: Uint8Array, outLen: number): Uint8Array {
  return new Uint8Array(createHash('shake256', { outputLength: outLen }).update(preimage).digest());
}

/** The 40-byte signature hash every signer signs. */
export function sigHash40(tx: FrameTx, format: ClaimFormat = 'length-prefixed'): Hex {
  const preimage = Buffer.from(signingPreimage(tx, format).slice(2), 'hex');
  return `0x${Buffer.from(shake256(preimage, 40)).toString('hex')}`;
}

/** The 32-byte signature hash: the first 32 bytes of the 40-byte one. */
export function sigHash32(tx: FrameTx, format: ClaimFormat = 'length-prefixed'): Hex {
  return `0x${sigHash40(tx, format).slice(2, 66)}`;
}
