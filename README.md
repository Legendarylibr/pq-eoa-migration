# pq-eoa-migration

Migrating an **existing** Ethereum account to post-quantum authorization, in place: same address,
same assets, no asset transfers, no new key type at the address level.

The account keeps its 20 bytes. What changes is who can authorize spending them:

1. **Migration.** One EIP-8141 frame transaction, signed by the old secp256k1 key for the last time,
   switches the account to an ECDSA-disabled delegation (`0xef0101 || PQAccountLogic`, EIP-7851) and
   registers the new leanSPHINCS public key. Atomic: if either step fails, both roll back and the
   account keeps its ECDSA authority.
2. **Hybrid authorization.** From then on every transaction needs a secp256k1 claim **and** a
   leanSPHINCS claim before the account approves anything. k1 is a hedge against a classical break of
   leanSPHINCS, not a fallback: forging k1 alone gains an attacker nothing. It can be dropped later by
   re-delegating to a leanSPHINCS-only implementation; leanSPHINCS can never be dropped.

## The migration transaction

| # | mode | target | flags | data |
|---|---|---|---|---|
| 0 | `PROOF` | `SECP256K1_VERIFIER` `0x81a1` | 0 | `0x2020 \|\| leftpad32(sender) \|\| <32 zero> \|\| v \|\| r \|\| s` |
| 1 | `PROOF` | `LEANSPHINCS_VERIFIER` `0x81a3` | 0 | `0x2828 \|\| pk (40) \|\| <40 zero> \|\| signature` |
| 2 | `VERIFY` | `sender` | `3` (execution + payment) | empty |
| 3 | `SENDER` | `sender` | `ATOMIC_BATCH_FLAG` | `0xca5eb5e1 \|\| PQAccountLogic` |
| 4 | `SENDER` | `sender` | 0 | `register(pk)` |

- Frame 2 is the **default code**: the account has no code yet, so the protocol itself tests the
  66-byte secp256k1 claim naming the sender and approves execution and payment.
- Frame 3 is the **set-delegate operation**. It writes `0xef0101 || delegate` when the frame ends, so
  frame 4 already runs the delegate's code — that is why the two steps cannot be one frame.
- Frames 3 and 4 are one **atomic batch**. A failure rolls both back, and the account keeps its ECDSA
  authority. The nonce and the gas payment sit outside the batch, so a failed attempt costs gas and
  can be retried.
- Frame 4 calls the account from itself (`msg.sender == address(this)`), which is the only way
  `register` can be reached, and only once.

## The hybrid transaction

| # | mode | target | flags | data |
|---|---|---|---|---|
| 0 | `PROOF` | `SECP256K1_VERIFIER` | 0 | `0x2020 \|\| leftpad32(account) \|\| <32 zero> \|\| v \|\| r \|\| s` |
| 1 | `PROOF` | `LEANSPHINCS_VERIFIER` | 0 | `0x2828 \|\| pk (40) \|\| <40 zero> \|\| signature` |
| 2 | `VERIFY` | the account | `3` | empty |
| 3+ | `SENDER` | the calls | 0 | the calls |

`PQAccountLogic.verify()` requires both claims and then approves the scope the frame allows. Dropping
k1 is one more hybrid transaction whose only call is `setDelegate(PQOnlyAccountLogic)`.

## What the claims are

A PROOF frame's data is `k (1) || m (1) || key (k) || msg (m) || proof`, with `32 <= k, m <= 64`. A
`msg` of exactly 32 or 40 zero bytes stands for the transaction's signature hash of that length, so a
signer signs before the transaction is final: the hash covers the claims, and a claim does not depend
on the hash.

- k1: `0x2020 || leftpad32(address) || <32 zero>` — 66 bytes, under `SECP256K1_VERIFIER`.
- pq: `0x2828 || pk || <40 zero>` — 82 bytes, under `LEANSPHINCS_VERIFIER`.

The signature hash is `SHAKE256(preimage, 40)`, and the 32-byte hash is its first 32 bytes. Every
PROOF frame's proof is elided from the preimage and replaced by its length, so all signers sign the
same hash and the proofs attach afterwards.

## Layout

| Path | What |
|---|---|
| `scripts/lib/frametx.ts` | frame transaction encoding, claims, `maxGas`, decoding |
| `scripts/lib/sighash.ts` | SHAKE256-40 signature hash |
| `scripts/lib/claims.ts` | the two claims, `resolveClaim`, the `HASCLAIM` test |
| `scripts/lib/validate.ts` | the EIP's static constraints, and each transaction's invariants |
| `scripts/lib/model.ts` | a reference interpreter: default code, set-delegate, the account's VERIFY path and self-calls |
| `scripts/lib/migrate.ts` | the migration transaction |
| `scripts/lib/hybrid.ts` | the hybrid transaction, and the k1-drop one |
| `contracts/` | `Frame.sol`, `PQAccountLogic.sol`, `PQOnlyAccountLogic.sol` |
| `test/` | encoder vs the EIP's vectors, claim codec, constraints, transaction semantics |

## Run

```sh
npm install
npm test          # 35 tests
forge fmt --check contracts/    # the contracts parse
```

`npm test` checks the encoder against the EIP's published test vectors (raw transaction, signature
hash, witness hash, transaction hash, signing preimage), the claim codec, every static constraint and
each transaction's invariants, and then runs both transactions through the reference interpreter:
the happy paths, a failed batch that leaves ECDSA authority intact, a hybrid account with only one of
the two claims, `register` from a transaction the account did not send, and the k1 drop.

## What is verified, and what is not

Verified here:

- Encoding, claim layout, signature hash, and the elision rule, byte for byte against the EIP's own
  vectors.
- The static constraints and the scheme's invariants, on both transactions and on tampered copies.
- The semantics of the frames in play, through the reference interpreter.

Not verified here:

- **The Solidity cannot be compiled or run.** No released compiler implements the revision this
  scheme targets (length-prefixed claims, `HASCLAIM(verifier, offset, length)`); `forge build` reports
  the five frame instructions as unknown Yul builtins and nothing else, which is the strongest check
  available today. The hegota-devnet-0 solc fork implements the *earlier* layout (fixed 32-byte key
  followed by a 32-byte msg, `HASCLAIM(verifier, key, message)`, Keccak-256 signature hash), so it
  cannot compile these contracts either. `contracts/` is the reference implementation to review.
- **No chain runs this.** hegota-devnet-0 runs EIP-8141 at `4ac9c0fd`, whose claim layout and
  signature hash differ from the current text; the vectors in `test/vectors/` are from that revision
  and are used with the `fixed64` claim format for exactly that reason.
- Signature verification itself. The interpreter starts from the point where the protocol has checked
  every claim; the signers (leanSPHINCS, secp256k1) are out of scope.

## Divergences worth knowing

- **leanSPHINCS parameters.** The published EIP text still says a 36-byte public key and a 5,646-byte
  signature. [EIP-12932](https://github.com/ethereum/EIPs/pull/12932) moves the verifier to a 40-byte
  public key and a 40-byte message with a 6,772-byte signature, which is what this repo implements.
- **EIP-8288 does not fit.** Its scheme identifier is not a verifier address, and its 32-byte key
  field cannot hold a 40-byte public key.
- **EIP-8151.** `ecRecover` returns empty for a `0xef0101` account unless the account vouches for the
  exact `(hash, v, r, s)`. A vouch is only usable from a `SENDER` frame, never in the static `VERIFY`
  frame, and must be written after PQ authorization covering the account address and the full input,
  and consumed in the same frame. Nothing in this repo does that yet.

## Caveats the EIP itself raises

- `HASCLAIM` does not look at the account's code. A contract that tests a secp256k1 claim for this
  account — a canonical paymaster instance it owns, for example — keeps accepting the old key after
  the migration. Withdraw from such a contract before migrating.
- A batch that commits the delegation but fails to register the key leaves the account ECDSA-disabled
  with no key: bricked. That is the failure mode the atomic batch exists to prevent, and it is why
  `register` must be in the same batch as the set-delegate frame.
- leanSPHINCS keys are specified for a limited number of signatures (340,000 in the standard profile).
  The protocol does not count them; a high-volume signer has to.

## License

MIT. `scripts/lib/frametx.ts` is adapted from [pq-frames](https://github.com/rahul-kothari/pq-frames)
(MIT), whose encoder is checked against the same vectors.
