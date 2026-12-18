/**
 * leanSPHINCS, the scheme behind `LEANSPHINCS_VERIFIER` (0x81a3), through `bin/leansphincs` — built by
 * `tools/leansphincs/build.sh` from the leanVM code the devnet's clients link.
 *
 * This is the devnet's parameter set: a 36-byte public key, a 5,646-byte signature, a claim key of
 * `keccak256(publicKey)`, a proof of `publicKey || signature`, and a signature over the 36-byte
 * message `msg || 0x00000000`. It is what the `devnet` revision in `revision.ts` describes.
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { concat, keccak256, toHex, type Hex } from 'viem';

export const SIGNATURE_BYTES = 5_646;

const bin = new URL('../../bin/leansphincs', import.meta.url).pathname;

function run(args: string[], stdin?: string): string {
  if (!existsSync(bin)) throw new Error(`${bin} not found: run tools/leansphincs/build.sh`);
  return execFileSync(bin, args, { input: stdin, encoding: 'utf8' }).trim();
}

export type LeanKey = {
  /** 32 random bytes. */
  secretKey: Hex;
  /** 36 bytes. */
  publicKey: Hex;
  /** What PROOF frames and HASCLAIM name the signer by. */
  claimKey: Hex;
};

/** The 36-byte public key a secret key derives, `PK.seed || PK.root`. */
export function publicKeyOf(secretKey: Hex): Hex {
  return run(['pubkey'], secretKey) as Hex;
}

/** Signs a 36-byte message. `sign` wraps this for the 32-byte digests transactions use. */
export function signMessage(secretKey: Hex, message: Hex): Hex {
  return run(['sign', message], secretKey) as Hex;
}

export function verifyMessage(publicKey: Hex, message: Hex, signature: Hex): boolean {
  try {
    return run(['verify', publicKey, message, signature]) === 'true';
  } catch {
    return false;
  }
}

export function generateKey(): LeanKey {
  const secretKey = toHex(randomBytes(32));
  const publicKey = publicKeyOf(secretKey);
  return { secretKey, publicKey, claimKey: keccak256(publicKey) };
}

/** Signs a 32-byte digest. The scheme signs 36 bytes, so the digest is padded with four zero bytes. */
export function sign(key: LeanKey, digest: Hex): Hex {
  return signMessage(key.secretKey, concat([digest, '0x00000000']));
}

export function verify(publicKey: Hex, digest: Hex, signature: Hex): boolean {
  return verifyMessage(publicKey, concat([digest, '0x00000000']), signature);
}
