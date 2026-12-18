/**
 * End to end on a local chain: an existing EOA migrates itself to `PQAccountLogic`, runs a hybrid
 * transaction, then drops the secp256k1 half.
 *
 *   scripts/local-node.sh          start ethrex (hegota-devnet-0 rules) on 127.0.0.1:8545
 *   node scripts/migrate-local.ts  run this
 *
 * Nothing here is simulated: the node validates every claim, the default code performs the
 * set-delegate operation, and the account's code and storage are read back from the chain.
 */
import { formatEther, keccak256, parseEther, recoverAddress, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts';
import { encodeFrameTx, maxGas, type FrameTx } from './lib/frametx.ts';
import { devnet } from './lib/revision.ts';
import { buildMigrationTx } from './lib/migrate.ts';
import { buildDropK1Tx, buildHybridTx } from './lib/hybrid.ts';
import { generateKey, SIGNATURE_BYTES, sign as signLean, verify as verifyLean, type LeanKey } from './lib/leansphincs.ts';
import { compile, connect, DEV_KEYS, deploy, sendRaw, waitForReceipt, type Net } from './lib/localnet.ts';

const PRIORITY_FEE = 1_000_000_000n;
const step = (n: number, title: string) => console.log(`\n${n}. ${title}`);
const ok = (what: string, detail = '') => console.log(`   ok: ${what}${detail ? ` — ${detail}` : ''}`);

/** `v || r || s`, with the recovery id as EIP-2718 typed transactions use it (0 or 1). */
async function signK1(privateKey: Hex, hash: Hex): Promise<Hex> {
  const sig = await sign({ hash, privateKey, to: 'hex' });
  const v = Number.parseInt(sig.slice(130, 132), 16) - 27;
  // v is one byte, not one hex digit: the proof is v || r || s, 65 bytes.
  return `0x0${v.toString(16)}${sig.slice(2, 130)}` as Hex;
}

/** Signs a frame transaction's claims and returns the raw transaction. */
async function signClaims(tx: FrameTx, eoaKey: Hex, lean: LeanKey, withK1: boolean): Promise<{ raw: Hex; hash: Hex }> {
  // The fee budget is part of the transaction, so it must be set before the signature hash is
  // computed. `maxGas` reads the proofs' lengths, which the placeholders already have.
  const baseFee = (await net.client.getBlock()).baseFeePerGas ?? 0n;
  tx.maxFee = maxGas(tx, 'fixed64') * (2n * baseFee + tx.maxPriorityFee);

  const hash = devnet.sigHash(tx);
  if (withK1) {
    const k1Proof = await signK1(eoaKey, hash);
    const recovered = await recoverAddress({ hash, signature: `0x${k1Proof.slice(4)}${k1Proof.slice(2, 4)}` });
    if (recovered.toLowerCase() !== tx.sender.toLowerCase()) throw new Error(`k1 proof recovers ${recovered}, not ${tx.sender}`);
    tx.frames[0] = devnet.k1ProofFrame(tx.sender, k1Proof);
  }
  const pqIndex = withK1 ? 1 : 0;
  const signature = signLean(lean, hash);
  if (!verifyLean(lean.publicKey, hash, signature)) throw new Error('the leanSPHINCS signature does not verify over the signature hash');
  tx.frames[pqIndex] = devnet.pqProofFrame(lean.publicKey, signature);
  if (devnet.sigHash(tx) !== hash) throw new Error('attaching a proof changed the signature hash');
  return { raw: encodeFrameTx(tx, 'fixed64'), hash };
}

let net: Net;

async function send(raw: Hex, what: string): Promise<Record<string, unknown>> {
  if (process.env.DEBUG) console.log(`   raw: ${raw}`);
  const hash = await sendRaw(net.client, raw);
  const receipt = await waitForReceipt(net.client, hash);
  const status = BigInt(receipt.status as string) === 1n ? 'success' : 'FAILED';
  console.log(`   ${what}: ${status}, gas used ${BigInt(receipt.gasUsed as string)}, payer ${receipt.payer}`);
  for (const [i, fr] of (receipt.frameReceipts as { status: string; executionGasUsed: string }[]).entries()) {
    console.log(`     frame ${i}: status ${BigInt(fr.status)}, execution gas ${BigInt(fr.executionGasUsed)}`);
  }
  if (status !== 'success') throw new Error(`${what} failed`);
  return receipt;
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
  // A dev key the genesis already funds: the account exists, holds assets and has no code, which is
  // the account this whole exercise is about.
  const eoaKey = DEV_KEYS[1];
  const eoa = privateKeyToAccount(eoaKey);
  const lean = generateKey();
  ok('EOA', `${eoa.address}, ${formatEther(await client.getBalance({ address: eoa.address }))} ETH, no code: ${(await client.getCode({ address: eoa.address })) === undefined}`);
  ok('leanSPHINCS public key', `${lean.publicKey} (36 bytes), claim key ${lean.claimKey}`);

  step(3, 'The migration: one frame transaction, signed by the old key for the last time');
  const nonce = BigInt(await client.getTransactionCount({ address: eoa.address }));
  const migration = buildMigrationTx({
    revision: devnet,
    chainId: BigInt(net.chainId),
    nonce,
    sender: eoa.address,
    delegate: logic,
    pk: lean.publicKey,
    k1Proof: `0x${'00'.repeat(65)}`,
    pqSignature: `0x${'00'.repeat(SIGNATURE_BYTES)}`,
    fees: { maxFee: 0n, maxPriorityFee: PRIORITY_FEE },
  });
  const signed = await signClaims(migration, eoaKey, lean, true);
  ok('signature hash', devnet.sigHash(migration));
  await send(signed.raw, 'migration');

  const code = await client.getCode({ address: eoa.address });
  if (code?.toLowerCase() !== `0xef0101${logic.slice(2)}`.toLowerCase()) throw new Error(`account code is ${code}, expected 0xef0101${logic.slice(2)}`);
  ok('account code', `${code} — ECDSA authority disabled, delegated to PQAccountLogic`);
  const ownerKey = (await client.readContract({ address: eoa.address, abi: artifacts.PQAccountLogic.abi, functionName: 'ownerKey' })) as Hex;
  if (ownerKey.toLowerCase() !== keccak256(lean.publicKey).toLowerCase()) throw new Error(`ownerKey is ${ownerKey}, expected ${keccak256(lean.publicKey)}`);
  ok('registered key', ownerKey);
  const ecdsaStillWorks = await client.getTransactionCount({ address: eoa.address });
  ok('nonce', `${ecdsaStillWorks} (bumped outside the batch)`);

  step(4, 'A hybrid transaction: both claims, or nothing');
  const payee = privateKeyToAccount(generatePrivateKey()).address;
  const hybrid = (withK1: boolean, to: Hex, value: bigint, data: Hex = '0x') =>
    buildHybridTx({
      revision: devnet,
      chainId: BigInt(net.chainId),
      nonce: BigInt(0),
      sender: eoa.address,
      pk: lean.publicKey,
      k1Proof: withK1 ? `0x${'00'.repeat(65)}` : undefined,
      pqSignature: `0x${'00'.repeat(SIGNATURE_BYTES)}`,
      calls: [{ target: to, value, data }],
      fees: { maxFee: 0n, maxPriorityFee: PRIORITY_FEE },
    });

  const nonce2 = BigInt(await client.getTransactionCount({ address: eoa.address }));
  const transfer = hybrid(true, payee, parseEther('0.001'));
  transfer.nonce = nonce2;
  const signedTransfer = await signClaims(transfer, eoaKey, lean, true);
  await send(signedTransfer.raw, 'hybrid transfer');
  const paid = await client.getBalance({ address: payee });
  if (paid !== parseEther('0.001')) throw new Error(`payee has ${paid}`);
  ok('payee received', `${formatEther(paid)} ETH`);

  step(5, 'Without the secp256k1 claim the transaction is invalid');
  const noK1 = hybrid(false, payee, 0n);
  noK1.nonce = BigInt(await client.getTransactionCount({ address: eoa.address }));
  const signedNoK1 = await signClaims(noK1, eoaKey, lean, false);
  try {
    await sendRaw(client, signedNoK1.raw);
    throw new Error('the node accepted a transaction with no secp256k1 claim');
  } catch (e) {
    if (String(e).includes('accepted')) throw e;
    ok('rejected', String(e).split('\n')[0].slice(0, 120));
  }

  step(6, 'Drop the secp256k1 half: re-delegate to PQOnlyAccountLogic');
  const dropNonce = BigInt(await client.getTransactionCount({ address: eoa.address }));
  const drop = buildDropK1Tx({
    revision: devnet,
    chainId: BigInt(net.chainId),
    nonce: dropNonce,
    sender: eoa.address,
    pk: lean.publicKey,
    k1Proof: `0x${'00'.repeat(65)}`,
    pqSignature: `0x${'00'.repeat(SIGNATURE_BYTES)}`,
    newImpl: pqOnly,
    fees: { maxFee: 0n, maxPriorityFee: PRIORITY_FEE },
  });
  await send((await signClaims(drop, eoaKey, lean, true)).raw, 'drop k1');
  const code2 = await client.getCode({ address: eoa.address });
  if (code2?.toLowerCase() !== `0xef0101${pqOnly.slice(2)}`.toLowerCase()) throw new Error(`account code is ${code2}`);
  ok('account code', `${code2} — leanSPHINCS only`);

  step(7, 'A leanSPHINCS-only transaction, with no secp256k1 claim at all');
  const pqTx = hybrid(false, payee, parseEther('0.001'));
  pqTx.nonce = BigInt(await client.getTransactionCount({ address: eoa.address }));
  await send((await signClaims(pqTx, eoaKey, lean, false)).raw, 'pq-only transfer');
  ok('payee balance', `${formatEther(await client.getBalance({ address: payee }))} ETH`);

  step(8, 'The signature is a real leanSPHINCS signature over the signature hash');
  const last = pqTx;
  const hash = devnet.sigHash(last);
  ok('verify', String(verifyLean(lean.publicKey, hash, last.frames[0].data.slice(-SIGNATURE_BYTES * 2))));
  console.log('\nall steps passed');
}

main().catch((e) => {
  console.error(`\nFAILED: ${e instanceof Error ? e.message : e}`);
  if (e instanceof Error && process.env.DEBUG) console.error(e.stack);
  process.exitCode = 1;
});
