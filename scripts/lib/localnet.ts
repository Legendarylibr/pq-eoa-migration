/**
 * A local chain for the end-to-end test: ethrex at the hegota-devnet-0 branch, in dev mode, over the
 * devnet's genesis. Start it with `scripts/local-node.sh`; this module talks to it over JSON-RPC.
 *
 * The setup account is an ordinary ECDSA account from ethrex's dev genesis. The accounts under test
 * sign only with the claims.
 */
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createPublicClient, createWalletClient, defineChain, http, type Abi, type Hex, type PublicClient, type WalletClient } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

/**
 * The first four of ethrex's public test keys (`fixtures/keys/private_keys_l1.txt`). The dev genesis
 * funds each with 1,000,000 ETH, which matters: the node's mempool simulation reads the state at the
 * canonical head, and an account funded by a transaction a moment earlier is not always visible to
 * it yet. [0] pays for the setup, [1] is the account that migrates, [2] is the one that gets
 * bricked, [3] is a payee and the empty delegate.
 */
export const DEV_KEYS: [Hex, Hex, Hex, Hex] = [
  '0x941e103320615d394a55708be13e45994c7d93b932b064dbcb2b511fe3254e2e',
  '0xbcdf20249abf0ed6d944c0288fad489e33f66b3960d9e6229c1cd214ed3bbe31',
  '0x39725efee3fb28614de3bacaffe4cc4bd8c436257e2c8bb887c4b5c4be45e76d',
  '0x53321db7c1e331d93a11a41d16f004d7ff63972ec8ec7c25db329728ceeb1710',
];
const DEV_KEY: Hex = DEV_KEYS[0];
const EVM_VERSION = 'osaka+eip8141+eip7851';

const root = new URL('../../', import.meta.url).pathname;
const solc = `${root}bin/solc`;

export type Artifact = { abi: Abi; bytecode: Hex };

/** Compiles the devnet contracts with the fork built by solc/build.sh. */
export function compile(files = ['contracts/devnet/PQAccountLogic.sol', 'contracts/devnet/PQOnlyAccountLogic.sol']): Record<string, Artifact> {
  if (!existsSync(solc)) throw new Error(`${solc} not found: run solc/build.sh`);
  const json = execFileSync(
    solc,
    ['--evm-version', EVM_VERSION, '--optimize', '--combined-json', 'abi,bin', '--base-path', '.', ...files],
    { cwd: root, encoding: 'utf8', maxBuffer: 64 << 20 },
  );
  const out: Record<string, Artifact> = {};
  for (const [id, c] of Object.entries(JSON.parse(json).contracts as Record<string, { abi: Abi; bin: string }>)) {
    if (c.bin) out[id.split(':')[1]] = { abi: c.abi, bytecode: `0x${c.bin}` };
  }
  return out;
}

export type Net = { client: PublicClient; funder: WalletClient; chainId: number };

export async function connect(rpcUrl = process.env.RPC_URL ?? 'http://127.0.0.1:8545'): Promise<Net> {
  const transport = http(rpcUrl, { timeout: 60_000 });
  const chainId = await createPublicClient({ transport }).getChainId();
  const chain = defineChain({
    id: chainId,
    name: 'local',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  return {
    chainId,
    client: createPublicClient({ chain, transport }),
    funder: createWalletClient({ account: privateKeyToAccount(DEV_KEY), chain, transport }),
  };
}

export async function deploy(net: Net, artifact: Artifact, args: unknown[] = [], value = 0n): Promise<Hex> {
  // An explicit limit: the node's estimateGas under-reports the EIP-7976 calldata floor.
  const hash = await net.funder.deployContract({
    abi: artifact.abi,
    bytecode: artifact.bytecode,
    args,
    value,
    gas: 3_000_000n,
    account: net.funder.account!,
    chain: net.funder.chain,
  });
  const receipt = await net.client.waitForTransactionReceipt({ hash });
  if (receipt.status !== 'success' || !receipt.contractAddress) throw new Error(`deploy failed: ${hash}`);
  return receipt.contractAddress;
}

export async function sendRaw(client: PublicClient, raw: Hex): Promise<Hex> {
  return (await client.request({ method: 'eth_sendRawTransaction', params: [raw] } as never)) as Hex;
}

/** Frame transactions have no type-2 receipt; the node reports per-frame statuses. */
export async function waitForReceipt(client: PublicClient, hash: Hex, timeoutMs = 120_000): Promise<Record<string, unknown>> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const receipt = (await client.request({ method: 'eth_getTransactionReceipt', params: [hash] } as never)) as Record<string, unknown> | null;
    if (receipt) return receipt;
    const { promise, resolve } = Promise.withResolvers<void>();
    setTimeout(resolve, 500);
    await promise;
  }
  throw new Error(`no receipt for ${hash} after ${timeoutMs / 1000}s`);
}
