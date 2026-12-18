# pq-eoa-migration

Migrating an **existing** Ethereum account to post-quantum authorization, in place: same address,
same assets, no asset transfers, no new key type at the address level.

The account keeps its 20 bytes. What changes is who can authorize spending them:

1. **Migration.** One EIP-8141 frame transaction, signed by the old secp256k1 key for the last time,
   switches the account to an ECDSA-disabled delegation (`0xef0101 || PQAccountLogic`, EIP-7851) and
   registers the new leanSPHINCS key. Atomic: if either step fails, both roll back and the account
   keeps its ECDSA authority.
2. **Hybrid authorization.** From then on every transaction needs a secp256k1 claim **and** a
   leanSPHINCS claim before the account approves anything. k1 is a hedge against a classical break of
   leanSPHINCS, not a fallback: forging k1 alone gains an attacker nothing. It can be dropped later by
   re-delegating to a leanSPHINCS-only implementation; leanSPHINCS can never be dropped.

## Two revisions

The same frame list, in the format each revision defines. `revision.ts` holds the differences; the
builders, the validator and the interpreter take a revision.

| | `devnet` | `draft` |
|---|---|---|
| Spec | EIP-8141 at `4ac9c0fd`, what hegota-devnet-0 runs | the current EIP text |
| Claim | fixed `key (32) ‖ msg (32)` | `k (1) ‖ m (1) ‖ key ‖ msg`, 32 ≤ k, m ≤ 64 |
| `HASCLAIM` | `(verifier, key, msg)` as stack words | `(verifier, offset, length)` over a memory slice |
| Signature hash | `keccak256(preimage)` | `SHAKE256(preimage, 40)`, first 32 bytes for the 32-byte hash |
| k1 claim | `leftpad32(address) ‖ 0x00…00` | `0x2020 ‖ leftpad32(address) ‖ 0x00…00` |
| pq claim | `keccak256(pk) ‖ 0x00…00` | `0x2828 ‖ pk ‖ 0x00…00` |
| pq proof | `pk ‖ signature` | `signature` |
| leanSPHINCS | 36-byte pk, 5,646-byte signature | 40-byte pk, 6,772-byte signature (EIP-12932) |
| Account stores | the claim key, `keccak256(pk)` | the public key |
| Compiles | yes, with `solc/build.sh` | no released compiler implements it |

The devnet revision is the one that can be built and run. On it a claim key is a single word, so a
40-byte public key cannot be the key — the public key rides in the proof instead, and the account
stores `keccak256(pk)`.

## The migration transaction

| # | mode | target | flags | data |
|---|---|---|---|---|
| 0 | `PROOF` | `SECP256K1_VERIFIER` `0x81a1` | 0 | k1 claim ‖ `v ‖ r ‖ s` |
| 1 | `PROOF` | `LEANSPHINCS_VERIFIER` `0x81a3` | 0 | pq claim ‖ proof |
| 2 | `VERIFY` | `sender` | `3` (execution + payment) | empty |
| 3 | `SENDER` | `sender` | `ATOMIC_BATCH_FLAG` | `0xca5eb5e1 ‖ PQAccountLogic` |
| 4 | `SENDER` | `sender` | 0 | `register(key)` |

- Frame 2 is the **default code**: the account has no code yet, so the protocol itself tests the
  secp256k1 claim naming the sender and approves execution and payment.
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
| 0 | `PROOF` | `SECP256K1_VERIFIER` | 0 | k1 claim for the account ‖ `v ‖ r ‖ s` |
| 1 | `PROOF` | `LEANSPHINCS_VERIFIER` | 0 | pq claim for the registered key ‖ proof |
| 2 | `VERIFY` | the account | `3` | empty |
| 3+ | `SENDER` | the calls | 0 | the calls |

`PQAccountLogic.verify()` requires both claims and then approves the scope the frame allows. Dropping
k1 is one more hybrid transaction whose only call is `setDelegate(PQOnlyAccountLogic)`.

## Layout

| Path | What |
|---|---|
| `scripts/lib/frametx.ts` | frame transaction encoding, claims, `maxGas`, decoding |
| `scripts/lib/sighash.ts` | the SHAKE256-40 signature hash |
| `scripts/lib/claims.ts` | claim primitives: `resolveClaim`, the `HASCLAIM` test |
| `scripts/lib/revision.ts` | the two revisions, and everything that differs |
| `scripts/lib/validate.ts` | the EIP's static constraints, and each transaction's invariants |
| `scripts/lib/model.ts` | a reference interpreter: default code, set-delegate, the account's VERIFY path and self-calls |
| `scripts/lib/migrate.ts` | the migration transaction |
| `scripts/lib/hybrid.ts` | the hybrid transaction, and the k1-drop one |
| `contracts/devnet/` | `Frame.sol`, `PQAccountLogic.sol`, `PQOnlyAccountLogic.sol` — compile with the fork |
| `contracts/draft/` | the same three, for the current text |
| `solc/` | the build script and patch for the EIP-8141 solc fork |
| `test/` | 51 tests, both revisions |

## Run

```sh
npm install
npm test                        # 51 tests, both revisions

./solc/build.sh                 # the EIP-8141 solc fork + hegota.patch -> bin/solc (~15 min)
npm run compile:devnet          # compiles both devnet contracts
forge fmt --check contracts/    # both revisions parse
```

`solc/build.sh` needs cmake, a C++20 compiler and Boost ≥ 1.83. On macOS it also patches the
vendored range-v3, which predates the current libc++.

## What is verified, and what is not

Verified here:

- The encoder against the EIP's published vectors (raw transaction, signature hash, witness hash,
  transaction hash, signing preimage), byte for byte, plus the elision rule in both revisions.
- The claim codec in both revisions, including the zero-`msg` rule.
- The static constraints and the scheme's invariants, on both transactions and on tampered copies.
- The semantics of the frames in play, through the reference interpreter, in both revisions: the
  happy paths, a failed batch that leaves ECDSA authority intact, a hybrid account with only one of
  the two claims, `register` from a transaction the account did not send, and the k1 drop.
- **The devnet contracts compile** with the fork built by `solc/build.sh`
  (`--evm-version osaka+eip8141+eip7851`).

Not verified here:

- **Nothing has been run on a chain.** No node, no devnet, no transaction sent. The interpreter is a
  model of the frames, not an EVM.
- **The draft contracts cannot be compiled** by any released compiler; `forge build` reports the five
  frame instructions as unknown Yul builtins and nothing else.
- Signature verification itself. The interpreter starts from the point where the protocol has checked
  every claim; the signers (leanSPHINCS, secp256k1) are out of scope.
- Whether hegota-devnet-0's default code implements the set-delegate operation. The revision it runs
  specifies it (`4ac9c0fd`, "Set-delegate operation"), and the fork's `hegota.patch` provides the
  opcodes, but nothing here has exercised it on the node.

## Divergences worth knowing

- **leanSPHINCS parameters.** The published EIP text still says a 36-byte public key and a 5,646-byte
  signature. [EIP-12932](https://github.com/ethereum/EIPs/pull/12932) moves the verifier to a 40-byte
  public key and a 40-byte message with a 6,772-byte signature, which is what the `draft` revision
  implements.
- **EIP-8288 does not fit.** Its scheme identifier is not a verifier address, and its 32-byte key
  field cannot hold a leanSPHINCS public key.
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
(MIT), whose encoder is checked against the same vectors; `solc/build.sh` and `solc/hegota.patch` come
from the same repo, and the patch is GPL-3.0 like Solidity.
