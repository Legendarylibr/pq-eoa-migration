/**
 * EIP-8141 frame transactions, as the current draft (and the EIP-12932 verifier update) specify them.
 *
 *   tx    = 0x06 || rlp([chain_id, nonce_keys, nonce, sender, frames, [max_fee, max_priority_fee], blob_hashes])
 *   frame = [mode, flags, target, [gas, state_gas], value, data]
 *
 * PROOF frames lead the frame list. Each asserts a claim `(verifier, key, msg)`:
 *
 *   data = k (1 byte) || m (1 byte) || key (k bytes) || msg (m bytes) || proof
 *
 * with 32 <= k, m <= 64. A `msg` of exactly 32 or 40 zero bytes stands for the signature hash of
 * that length, so a signer never has to know the hash before signing.
 *
 * The signature hash is SHAKE256(preimage, 40) over the transaction with every PROOF frame's proof
 * replaced by its length. The 32-byte hash is its first 32 bytes. This module computes the 40-byte
 * hash; the 32-byte one is `sigHash(tx).slice(0, 34)`.
 *
 * The two protocol verifiers this repo uses:
 *   SECP256K1_VERIFIER   0x81a1  proof `v (1) || r (32) || s (32)`, key = signer address
 *   LEANSPHINCS_VERIFIER 0x81a3  proof `pk (40) || signature (6772)`, key = keccak256(pk),
 *                                message = msg || 0x00000000 (the scheme signs 40-byte messages)
 */
import { concat, fromRlp, keccak256, toRlp, type Hex } from 'viem';

export const FRAME_TX_TYPE: Hex = '0x06';

/** Frame modes. */
export const Mode = { DEFAULT: 0, VERIFY: 1, SENDER: 2, PROOF: 3 } as const;

/** Approval scopes: bits 0-1 of a frame's flags, and the operand of APPROVE. */
export const Scope = { NONE: 0, PAYMENT: 1, EXECUTION: 2, EXECUTION_AND_PAYMENT: 3 } as const;

/** Flag bit 2: this frame and the next succeed together or revert together. */
export const ATOMIC_BATCH_FLAG = 0x04;

/** Protocol verifier addresses (provisional devnet assignments). */
export const SECP256K1_VERIFIER: Hex = '0x00000000000000000000000000000000000081a1';
export const LEANSPHINCS_VERIFIER: Hex = '0x00000000000000000000000000000000000081a3';

/** Default-code set-delegate operation: selector || 20-byte delegate. */
export const SET_DELEGATE_SELECTOR: Hex = '0xca5eb5e1';
export const SET_DELEGATE_DATA_LENGTH = 24;

/** leanSPHINCS parameters of the current draft (EIP-12932): 40-byte public key, 6772-byte signature. */
export const LEANSPHINCS_PK_BYTES = 40;
export const LEANSPHINCS_SIG_BYTES = 6772;

/** A zero `msg` of this length stands for the signature hash of the same length. */
export const SIG_HASH_LEN_40 = 40;
export const SIG_HASH_LEN_32 = 32;

/**
 * Claim layout. `length-prefixed` is the current draft: `k || m || key || msg`. `fixed64` is what
 * hegota-devnet-0 runs (EIP-8141 at 4ac9c0fd): a fixed 32-byte key followed by a 32-byte msg, with
 * no length bytes. It exists here to check this encoder against the EIP's published test vectors.
 */
export type ClaimFormat = 'length-prefixed' | 'fixed64';
export const PROOF_CLAIM_LENGTH = 64;

export type Frame = {
  mode: number;
  flags: number;
  /** null resolves to the transaction's sender. */
  target: Hex | null;
  /** limits.execution */
  gas: bigint;
  /** limits.state (EIP-8037 state gas) */
  stateGas: bigint;
  value: bigint;
  data: Hex;
};

export type FrameTx = {
  chainId: bigint;
  /** Reserved for keyed nonces; must be empty. */
  nonceKeys: bigint[];
  nonce: bigint;
  sender: Hex;
  frames: Frame[];
  /** Total fee budget in wei for execution, state and blob gas together. */
  maxFee: bigint;
  maxPriorityFee: bigint;
  blobHashes: Hex[];
};

/** Build a frame with the fields a PROOF, VERIFY or SENDER frame needs. */
export function frame(f: Partial<Frame> & { mode: number; data: Hex }): Frame {
  return {
    flags: 0,
    target: null,
    gas: 0n,
    stateGas: 0n,
    value: 0n,
    ...f,
  };
}

// ---- byte helpers ----

const byteLength = (h: Hex): number => (h.length - 2) / 2;

const sliceBytes = (h: Hex, start: number, end?: number): Hex =>
  `0x${h.slice(2 + start * 2, end === undefined ? undefined : 2 + end * 2)}`;

/** RLP scalar: minimal big-endian bytes; zero is the empty string. */
function int(n: bigint | number): Hex {
  const v = BigInt(n);
  if (v < 0n) throw new Error(`negative integer ${v}`);
  if (v === 0n) return '0x';
  const h = v.toString(16);
  return `0x${h.length % 2 ? '0' : ''}${h}`;
}

function toInt(h: unknown, what: string): bigint {
  if (typeof h !== 'string') throw new Error(`${what}: expected a byte string`);
  if (h === '0x') return 0n;
  if (h.startsWith('0x00')) throw new Error(`${what}: integer has a leading zero byte`);
  return BigInt(h);
}

function toBytes(h: unknown, what: string): Hex {
  if (typeof h !== 'string') throw new Error(`${what}: expected a byte string`);
  return h as Hex;
}

function toList(h: unknown, what: string): unknown[] {
  if (!Array.isArray(h)) throw new Error(`${what}: expected a list`);
  return h;
}

// ---- claims ----

/** A claim as it appears in a PROOF frame's data: length bytes, key, msg. */
export function encodeClaim(key: Hex, msg: Hex): Hex {
  const k = byteLength(key);
  const m = byteLength(msg);
  if (k < 32 || k > 64) throw new Error(`claim key must be 32..64 bytes, got ${k}`);
  if (m < 32 || m > 64) throw new Error(`claim msg must be 32..64 bytes, got ${m}`);
  return concat([`0x${k.toString(16).padStart(2, '0')}`, `0x${m.toString(16).padStart(2, '0')}`, key, msg]);
}

/** A PROOF frame's data: claim || proof. */
export function encodeProofFrame(key: Hex, msg: Hex, proof: Hex): Hex {
  return concat([encodeClaim(key, msg), proof]);
}

/** The EIP's `claim_length`: the claim's length in bytes, or a throw if the data is not a claim. */
export function claimLength(data: Hex): number {
  if (byteLength(data) < 2) throw new Error('claim: data shorter than its two length bytes');
  const k = parseInt(data.slice(2, 4), 16);
  const m = parseInt(data.slice(4, 6), 16);
  if (k < 32 || k > 64) throw new Error(`claim: key length ${k} outside 32..64`);
  if (m < 32 || m > 64) throw new Error(`claim: msg length ${m} outside 32..64`);
  if (byteLength(data) < 2 + k + m) throw new Error('claim: data shorter than key || msg');
  if (/^0*$/.test(data.slice(6, 6 + k * 2))) throw new Error('claim: key is all zero bytes');
  return 2 + k + m;
}

/** The claim a PROOF frame opens with, i.e. its data without the proof. */
export function claimOf(f: Frame, format: ClaimFormat = 'length-prefixed'): Hex {
  if (format === 'fixed64') return sliceBytes(f.data, 0, Math.min(PROOF_CLAIM_LENGTH, byteLength(f.data)));
  return sliceBytes(f.data, 0, claimLength(f.data));
}

/** The proof: everything after the claim. */
export function proofOf(f: Frame, format: ClaimFormat = 'length-prefixed'): Hex {
  return sliceBytes(f.data, byteLength(claimOf(f, format)));
}

// ---- encoding ----

function frameFields(f: Frame, elideProof: boolean, format: ClaimFormat): unknown[] {
  const data = elideProof && f.mode === Mode.PROOF ? [claimOf(f, format), int(byteLength(proofOf(f, format)))] : f.data;
  return [int(f.mode), int(f.flags), f.target ?? '0x', [int(f.gas), int(f.stateGas)], int(f.value), data];
}

function payload(tx: FrameTx, elideProofs: boolean, format: ClaimFormat): unknown[] {
  return [
    int(tx.chainId),
    tx.nonceKeys.map(int),
    int(tx.nonce),
    tx.sender,
    tx.frames.map((f) => frameFields(f, elideProofs, format)),
    [int(tx.maxFee), int(tx.maxPriorityFee)],
    tx.blobHashes,
  ];
}

/** The raw transaction for eth_sendRawTransaction. */
export function encodeFrameTx(tx: FrameTx, format: ClaimFormat = 'length-prefixed'): Hex {
  return concat([FRAME_TX_TYPE, toRlp(payload(tx, false, format) as never)]);
}

/** What the signature hash hashes: every PROOF frame's data becomes [claim, len(proof)]. */
export function signingPreimage(tx: FrameTx, format: ClaimFormat = 'length-prefixed'): Hex {
  return concat([FRAME_TX_TYPE, toRlp(payload(tx, true, format) as never)]);
}

/** keccak256 of the concatenated keccak256 digests of every proof, in frame order. */
export function witnessHash(tx: FrameTx, format: ClaimFormat = 'length-prefixed'): Hex {
  const digests = tx.frames.filter((f) => f.mode === Mode.PROOF).map((f) => keccak256(proofOf(f, format)));
  return keccak256(digests.length ? concat(digests) : '0x');
}

/** The identifying transaction hash: binds the signature hash to the proof bytes. */
export function txHash(tx: FrameTx, sigHash: Hex, format: ClaimFormat = 'length-prefixed'): Hex {
  return keccak256(concat([FRAME_TX_TYPE, toRlp([sigHash, witnessHash(tx, format)])]));
}

// ---- decoding ----

export function decodeFrameTx(raw: Hex): FrameTx {
  if (!raw.toLowerCase().startsWith(FRAME_TX_TYPE)) throw new Error('not a frame transaction (type 0x06)');
  const top = toList(fromRlp(sliceBytes(raw, 1), 'hex'), 'transaction');
  if (top.length !== 7) throw new Error(`transaction: expected 7 fields, got ${top.length}`);
  const [chainId, nonceKeys, nonce, sender, frames, fees, blobHashes] = top;
  const feeList = toList(fees, 'fees');
  if (feeList.length !== 2) throw new Error('fees: expected [max_fee, max_priority_fee]');
  return {
    chainId: toInt(chainId, 'chain_id'),
    nonceKeys: toList(nonceKeys, 'nonce_keys').map((k) => toInt(k, 'nonce key')),
    nonce: toInt(nonce, 'nonce'),
    sender: toBytes(sender, 'sender'),
    frames: toList(frames, 'frames').map((f, i) => decodeFrame(f, i)),
    maxFee: toInt(feeList[0], 'max_fee'),
    maxPriorityFee: toInt(feeList[1], 'max_priority_fee'),
    blobHashes: toList(blobHashes, 'blob hashes').map((h) => toBytes(h, 'blob hash')),
  };
}

function decodeFrame(raw: unknown, i: number): Frame {
  const f = toList(raw, `frame ${i}`);
  if (f.length !== 6) throw new Error(`frame ${i}: expected 6 fields, got ${f.length}`);
  const [mode, flags, target, limits, value, data] = f;
  const lim = toList(limits, `frame ${i} limits`);
  if (lim.length !== 2) throw new Error(`frame ${i}: expected [gas, state_gas]`);
  const t = toBytes(target, `frame ${i} target`);
  if (t !== '0x' && byteLength(t) !== 20) throw new Error(`frame ${i}: target must be 20 bytes or empty`);
  return {
    mode: Number(toInt(mode, `frame ${i} mode`)),
    flags: Number(toInt(flags, `frame ${i} flags`)),
    target: t === '0x' ? null : t,
    gas: toInt(lim[0], `frame ${i} gas`),
    stateGas: toInt(lim[1], `frame ${i} state gas`),
    value: toInt(value, `frame ${i} value`),
    data: toBytes(data, `frame ${i} data`),
  };
}

// ---- gas ----

const dataCost = (h: Hex): bigint => {
  let cost = 0n;
  for (let i = 2; i < h.length; i += 2) cost += h.slice(i, i + 2) === '00' ? 4n : 16n;
  return cost;
};

/**
 * The most gas a frame transaction can use. The payer escrows max_gas * base fee (plus the tip) when
 * it approves payment. Formula from the draft:
 *
 *   I = 12000 + 475 * frames + 6000 * value frames to others + data cost (every proof byte at 16)
 *   F = 12000 + 64 * encoded frame bytes      (the calldata floor)
 *   max_gas = max(I + sum(gas) + sum(state_gas), F + sum(state_gas))
 */
export function maxGas(tx: FrameTx, format: ClaimFormat = 'length-prefixed'): bigint {
  const sender = tx.sender.toLowerCase();
  const valueFrames = tx.frames.filter((f) => f.value > 0n && f.target !== null && f.target.toLowerCase() !== sender);
  let intrinsic = 12_000n + 475n * BigInt(tx.frames.length) + 6_000n * BigInt(valueFrames.length);
  let contentBytes = 0n;
  let gas = 0n;
  let stateGas = 0n;
  for (const f of tx.frames) {
    intrinsic += f.mode === Mode.PROOF
      ? dataCost(claimOf(f, format)) + 16n * BigInt(byteLength(proofOf(f, format)))
      : dataCost(f.data);
    contentBytes += BigInt(byteLength(toRlp(frameFields(f, false, format) as never)));
    gas += f.gas;
    stateGas += f.stateGas;
  }
  const floor = 12_000n + 64n * contentBytes;
  const standard = intrinsic + gas + stateGas;
  return standard > floor + stateGas ? standard : floor + stateGas;
}
