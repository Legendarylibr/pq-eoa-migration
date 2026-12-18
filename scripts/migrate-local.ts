/**
 * End to end on a local chain: an existing EOA migrates itself to `PQAccountLogic`, runs a hybrid
 * transaction, then drops the secp256k1 half — plus the three failure modes that matter.
 *
 *   scripts/local-node.sh          start ethrex (hegota-devnet-0 rules) on 127.0.0.1:8545
 *   node scripts/migrate-local.ts  run this
 *
 * Nothing here is simulated: the node validates every claim, the default code performs the
 * set-delegate operation, and the account's code and storage are read back from the chain.
 */
import { formatEther, keccak256, parseEther, recoverAddress, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts';
import { encodeFrameTx, maxGas, Mode, Scope, type FrameTx } from './lib/frametx.ts';
import { devnet } from './lib/revision.ts';
import { buildMigrationTx } from './lib/migrate.ts';
import { buildDropK1Tx, buildHybridTx } from './lib/hybrid.ts';
import { generateKey, SIGNATURE_BYTES, sign as signLean, verify as verifyLean, type LeanKey } from './lib/leansphincs.ts';
import { compile, connect, DEV_KEYS, deploy, sendRaw, waitForReceipt, type Net } from './lib/localnet.ts';

const PRIORITY_FEE = 1_000_000_000n;
const step = (n: number, title: string) => console.log(`\n${n}. ${title}`);
const ok = (what: string, detail = '') => console.log(`   ok: ${what}${detail ? ` — ${detail}` : ''}`);
const check = (condition: boolean, what: string) => {
  if (!condition) throw new Error(`expected: ${what}`);
  ok(what);
};

/** `v || r || s`, with the recovery id as EIP-2718 typed transactions use it (0 or 1). */
async function signK1(privateKey: Hex, hash: Hex): Promise<Hex> {
  const sig = await sign({ hash, privateKey, to: 'hex' });
  const v = Number.parseInt(sig.slice(130, 132), 16) - 27;
  // v is one byte, not one hex digit: the proof is v || r || s, 65 bytes.
  return `0x0${v.toString(16)}${sig.slice(2, 130)}` as Hex;
}

/**
 * Signs a frame transaction's claims and returns the raw transaction. `lean` is null for a
 * transaction that carries no leanSPHINCS proof, such as an attacker's.
 */
async function signClaims(tx: FrameTx, k1Key: Hex, lean: LeanKey | null, withK1: boolean): Promise<{ raw: Hex; hash: Hex }> {
  // The fee budget is part of the transaction, so it must be set before the signature hash is
  // computed. `maxGas` reads the proofs' lengths, which the placeholders already have.
  const baseFee = (await net.client.getBlock()).baseFeePerGas ?? 0n;
  tx.maxFee = maxGas(tx, 'fixed64') * (2n * baseFee + tx.maxPriorityFee);

  const hash = devnet.sigHash(tx);
  if (withK1) {
    const k1Proof = await signK1(k1Key, hash);
    const recovered = await recoverAddress({ hash, signature: `0x${k1Proof.slice(4)}${k1Proof.slice(2, 4)}` });
    if (recovered.toLowerCase() !== tx.sender.toLowerCase()) throw new Error(`k1 proof recovers ${recovered}, not ${tx.sender}`);
    tx.frames[0] = devnet.k1ProofFrame(tx.sender, k1Proof);
  }
  if (lean) {
    const signature = signLean(lean, hash);
    if (!verifyLean(lean.publicKey, hash, signature)) throw new Error('the leanSPHINCS signature does not verify over the signature hash');
    tx.frames[withK1 ? 1 : 0] = devnet.pqProofFrame(lean.publicKey, signature);
  }
  if (devnet.sigHash(tx) !== hash) throw new Error('attaching a proof changed the signature hash');
  return { raw: encodeFrameTx(tx, 'fixed64'), hash };
}

let net: Net;

/** Sends a raw transaction and reports the receipt, whatever its status. */
async function sendRawAndWait(raw: Hex, what: string): Promise<Record<string, unknown>> {
  if (process.env.DEBUG) console.log(`   raw: ${raw}`);
  const hash = await sendRaw(net.client, raw);
  const receipt = await waitForReceipt(net.client, hash);
  const status = BigInt(receipt.status as string) === 1n ? 'success' : 'failed';
  console.log(`   ${what}: ${status}, gas used ${BigInt(receipt.gasUsed as string)}, payer ${receipt.payer}`);
  for (const [i, fr] of (receipt.frameReceipts as { status: string; executionGasUsed: string }[]).entries()) {
    console.log(`     frame ${i}: status ${BigInt(fr.status)}, execution gas ${BigInt(fr.executionGasUsed)}`);
  }
  return receipt;
}

async function send(raw: Hex, what: string): Promise<Record<string, unknown>> {
  const receipt = await sendRawAndWait(raw, what);
  if (BigInt(receipt.status as string) !== 1n) throw new Error(`${what} failed`);
  return receipt;
}

/** A migration transaction with placeholder proofs, ready to be signed. */
function migrationFor(sender: Hex, delegate: Hex, pk: Hex, nonce: bigint): FrameTx {
  return buildMigrationTx({
    revision: devnet,
    chainId: BigInt(net.chainId),
    nonce,
    sender,
    delegate,
    pk,
    k1Proof: `0x${'00'.repeat(65)}`,
    pqSignature: `0x${'00'.repeat(SIGNATURE_BYTES)}`,
    fees: { maxFee: 0n, maxPriorityFee: PRIORITY_FEE },
  });
}

const nonceOf = async (address: Hex) => BigInt(await net.client.getTransactionCount({ address }));
const codeOf = (address: Hex) => net.client.getCode({ address });
const ownerKeyOf = (address: Hex, abi: unknown) =>
  net.client.readContract({ address, abi: abi as never, functionName: 'ownerKey' }) as Promise<Hex>;

/** Whether the account's own ECDSA key can still originate an ordinary transaction. */
async function ecdsaStillWorks(key: Hex, to: Hex): Promise<boolean> {
  try {
    const account = privateKeyToAccount(key);
    const hash = await net.funder.sendTransaction({ to, value: 1n, gas: 21_000n, account, chain: net.funder.chain });
    const receipt = await net.client.waitForTransactionReceipt({ hash });
    return receipt.status === 'success';
  } catch {
    return false;
  }
}

async function main() {
  net = await connect();
  const { client, funder } = net;
  const block = await client.getBlock();
  console.log(`local chain, chain id ${net.chainId}, block ${block.number}, base fee ${block.baseFeePerGas} wei`);

  step(1, 'Compile and deploy the implementations');
  const artifacts = compile();
  const logic = await deploy(net, artifacts.PQAccountLogic);
  const pqOnly = await deploy(net, artifacts.PQOnlyAccountLogic);
  ok('PQAccountLogic', logic);
  ok('PQOnlyAccountLogic', pqOnly);

  step(2, 'An existing EOA, and the new leanSPHINCS key');
  // Dev keys the genesis already funds: the accounts exist, hold assets and have no code, which is
  // the account this whole exercise is about.
  const eoaKey = DEV_KEYS[1];
  const eoa = privateKeyToAccount(eoaKey);
  const lean = generateKey();
  const payee = privateKeyToAccount(DEV_KEYS[3]).address;
  ok('EOA', `${eoa.address}, ${formatEther(await client.getBalance({ address: eoa.address }))} ETH, no code: ${(await codeOf(eoa.address)) === undefined}`);
  ok('leanSPHINCS public key', `${lean.publicKey} (36 bytes), claim key ${lean.claimKey}`);

  step(3, 'A migration whose batch fails leaves the ECDSA key in charge');
  {
    // The register frame names a key the transaction does not prove possession of, so it reverts
    // and the batch rolls back — the delegation must not survive it.
    const other = generateKey();
    const nonce = await nonceOf(eoa.address);
    const tx = migrationFor(eoa.address, logic, lean.publicKey, nonce);
    tx.frames[4].data = devnet.registerCalldata(other.publicKey);
    // The transaction is included and pays for itself; the batch inside it is what fails.
    await sendRawAndWait((await signClaims(tx, eoaKey, lean, true)).raw, 'doomed migration');
    check((await codeOf(eoa.address)) === undefined, 'the account still has no code');
    // Read the nonce before sending anything else: the check below sends a transaction of its own.
    const bumped = await nonceOf(eoa.address);
    check(bumped === nonce + 1n, `the attempt cost gas: the nonce moved ${nonce} -> ${bumped}`);
    check(await ecdsaStillWorks(eoaKey, payee), 'the ECDSA key can still send a transaction');
  }

  step(4, 'The migration: one frame transaction, signed by the old key for the last time');
  {
    const tx = migrationFor(eoa.address, logic, lean.publicKey, await nonceOf(eoa.address));
    const signed = await signClaims(tx, eoaKey, lean, true);
    ok('signature hash', signed.hash);
    await send(signed.raw, 'migration');

    const code = await codeOf(eoa.address);
    if (code?.toLowerCase() !== `0xef0101${logic.slice(2)}`.toLowerCase()) throw new Error(`account code is ${code}`);
    ok('account code', `${code} — ECDSA authority disabled, delegated to PQAccountLogic`);
    const ownerKey = await ownerKeyOf(eoa.address, artifacts.PQAccountLogic.abi);
    check(ownerKey.toLowerCase() === keccak256(lean.publicKey).toLowerCase(), 'registered key');
    check(!(await ecdsaStillWorks(eoaKey, payee)), 'the ECDSA key can no longer originate a transaction');
  }

  step(5, 'A hybrid transaction: both claims, or nothing');
  const hybrid = (withK1: boolean, to: Hex, value: bigint, data: Hex = '0x', nonce = 0n) =>
    buildHybridTx({
      revision: devnet,
      chainId: BigInt(net.chainId),
      nonce,
      sender: eoa.address,
      pk: lean.publicKey,
      k1Proof: withK1 ? `0x${'00'.repeat(65)}` : undefined,
      pqSignature: `0x${'00'.repeat(SIGNATURE_BYTES)}`,
      calls: [{ target: to, value, data }],
      fees: { maxFee: 0n, maxPriorityFee: PRIORITY_FEE },
    });
  {
    const before = await client.getBalance({ address: payee });
    const tx = hybrid(true, payee, parseEther('0.001'), '0x', await nonceOf(eoa.address));
    await send((await signClaims(tx, eoaKey, lean, true)).raw, 'hybrid transfer');
    const paid = (await client.getBalance({ address: payee })) - before;
    check(paid === parseEther('0.001'), `payee received ${formatEther(paid)} ETH`);
  }

  step(6, 'Without the secp256k1 claim the transaction is invalid');
  {
    const tx = hybrid(false, payee, 0n, '0x', await nonceOf(eoa.address));
    const signed = await signClaims(tx, eoaKey, lean, false);
    let rejected = false;
    try {
      await sendRaw(client, signed.raw);
    } catch {
      rejected = true;
    }
    check(rejected, 'the node rejected it');
  }

  step(7, 'register is unreachable from a transaction the account did not send');
  {
    // The attacker sends a frame transaction of their own that calls the victim's account with
    // register(attackerKey). SENDER frames execute as tx.sender, so the call arrives with the
    // attacker as msg.sender and the account's guard reverts it.
    const attackerKey = DEV_KEYS[0];
    const attacker = privateKeyToAccount(attackerKey);
    const attackerPk = generateKey().publicKey;
    const tx: FrameTx = {
      chainId: BigInt(net.chainId),
      nonceKeys: [],
      nonce: await nonceOf(attacker.address),
      sender: attacker.address,
      frames: [
        devnet.k1ProofFrame(attacker.address, `0x${'00'.repeat(65)}`),
        { mode: Mode.VERIFY, flags: Scope.EXECUTION_AND_PAYMENT, target: attacker.address, gas: 10_000n, stateGas: 200_000n, value: 0n, data: '0x' },
        { mode: Mode.SENDER, flags: 0, target: eoa.address, gas: 60_000n, stateGas: 200_000n, value: 0n, data: devnet.registerCalldata(attackerPk) },
      ],
      maxFee: 0n,
      maxPriorityFee: PRIORITY_FEE,
      blobHashes: [],
    };
    // The attacker's own transaction is valid; the frame that called the victim's account is not.
    const receipt = await sendRawAndWait((await signClaims(tx, attackerKey, null, true)).raw, "attacker's call to register");
    const statuses = (receipt.frameReceipts as { status: string }[]).map((f) => BigInt(f.status));
    check(statuses[2] === 0n, `the register frame reverted (status ${statuses[2]})`);
    const ownerKey = await ownerKeyOf(eoa.address, artifacts.PQAccountLogic.abi);
    check(ownerKey.toLowerCase() === keccak256(lean.publicKey).toLowerCase(), 'the registered key is unchanged');
  }

  step(8, 'Drop the secp256k1 half: re-delegate to PQOnlyAccountLogic');
  {
    const tx = buildDropK1Tx({
      revision: devnet,
      chainId: BigInt(net.chainId),
      nonce: await nonceOf(eoa.address),
      sender: eoa.address,
      pk: lean.publicKey,
      k1Proof: `0x${'00'.repeat(65)}`,
      pqSignature: `0x${'00'.repeat(SIGNATURE_BYTES)}`,
      newImpl: pqOnly,
      fees: { maxFee: 0n, maxPriorityFee: PRIORITY_FEE },
    });
    await send((await signClaims(tx, eoaKey, lean, true)).raw, 'drop k1');
    const code = await codeOf(eoa.address);
    if (code?.toLowerCase() !== `0xef0101${pqOnly.slice(2)}`.toLowerCase()) throw new Error(`account code is ${code}`);
    ok('account code', `${code} — leanSPHINCS only`);
  }

  step(9, 'A leanSPHINCS-only transaction, with no secp256k1 claim at all');
  {
    const before = await client.getBalance({ address: payee });
    const tx = hybrid(false, payee, parseEther('0.001'), '0x', await nonceOf(eoa.address));
    await send((await signClaims(tx, eoaKey, lean, false)).raw, 'pq-only transfer');
    const paid = (await client.getBalance({ address: payee })) - before;
    check(paid === parseEther('0.001'), `payee received another ${formatEther(paid)} ETH`);
  }

  step(10, 'A migration to a delegate with no code bricks the account');
  {
    // The batch is atomic, but it only rolls back a *failure*. A delegate that holds no code makes
    // the register frame succeed against empty code, so the batch commits: the account is
    // ECDSA-disabled with no key. This is the failure mode the EIP warns about, and the reason the
    // delegate must be deployed and checked before the transaction is built.
    const victimKey = DEV_KEYS[2];
    const victim = privateKeyToAccount(victimKey);
    const victimLean = generateKey();
    // A fresh address: no code, so the delegation resolves to nothing.
    const empty = privateKeyToAccount(generatePrivateKey()).address;
    const tx = migrationFor(victim.address, empty, victimLean.publicKey, await nonceOf(victim.address));
    await send((await signClaims(tx, victimKey, victimLean, true)).raw, 'migration to an empty delegate');

    const code = await codeOf(victim.address);
    check(code?.toLowerCase() === `0xef0101${empty.slice(2)}`.toLowerCase(), `the delegation was written (${code})`);
    // The delegation resolves to an address with no code, so the account can neither run nor be read.
    let readable = true;
    try {
      await ownerKeyOf(victim.address, artifacts.PQAccountLogic.abi);
    } catch {
      readable = false;
    }
    check(!readable, 'the account has no code to run: ownerKey() cannot even be read');
    check(!(await ecdsaStillWorks(victimKey, payee)), 'the ECDSA key can no longer originate a transaction');
    ok('bricked', 'the batch committed: the account is ECDSA-disabled with no key');
  }

  step(11, 'The signature is a real leanSPHINCS signature over the signature hash');
  {
    const tx = hybrid(false, payee, 0n, '0x', await nonceOf(eoa.address));
    const hash = devnet.sigHash(tx);
    const signature = signLean(lean, hash);
    check(verifyLean(lean.publicKey, hash, signature), 'the leanSPHINCS verifier accepts it');
  }

  console.log('\nall steps passed');
}

main().catch((e) => {
  console.error(`\nFAILED: ${e instanceof Error ? e.message : e}`);
  if (e instanceof Error && process.env.DEBUG) console.error(e.stack);
  process.exitCode = 1;
});
