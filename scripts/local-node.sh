#!/usr/bin/env bash
# Runs a one-node local chain with a client that hegota-devnet-0 runs: ethrex at its
# hegota-devnet-0 branch, in dev mode (it produces its own blocks), over the devnet's genesis
# (chain id 9, every fork through Hegota active from block 0).
#
#   scripts/local-node.sh          start (RPC on http://127.0.0.1:8545, or $PORT)
#   scripts/local-node.sh stop     stop it
#   scripts/local-node.sh logs     follow its output
#
# Build the client once, from a checkout of the branch:
#   git clone --depth 1 -b hegota-devnet-0 https://github.com/lambdaclass/ethrex
#   cargo build --release -p ethrex
# Then point ETHREX_BIN at it (default: ../ethrex/target/release/ethrex next to this repo).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
dir=$root/.local-node
ethrex_commit=df3370366b7f593e914e5805b511837f57c3e2e0
ethrex=${ETHREX_BIN:-$(cd "$root/.." && pwd)/ethrex/target/release/ethrex}
port=${PORT:-8545}
# The engine API port defaults to 8551, which a second node on the same machine would already hold.
authrpc_port=${AUTHRPC_PORT:-$((port + 1))}
pidfile=$dir/ethrex.pid

case "${1:-start}" in
  stop)
    [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null && rm -f "$pidfile" && echo "stopped"
    exit 0
    ;;
  logs) exec tail -f "$dir/ethrex.log" ;;
  start) ;;
  *) echo "usage: $0 [start|stop|logs]" >&2; exit 2 ;;
esac

[ -x "$ethrex" ] || { echo "error: no ethrex binary at $ethrex; set ETHREX_BIN" >&2; exit 1; }

mkdir -p "$dir"
if [ ! -f "$dir/genesis.json" ]; then
  curl -fsSL -o "$dir/genesis.json" \
    "https://raw.githubusercontent.com/lambdaclass/ethrex/$ethrex_commit/fixtures/genesis/l1-hegota.json"
fi

[ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null || true
rm -rf "$dir/data"
nohup "$ethrex" --dev --network "$dir/genesis.json" \
  --http.addr 127.0.0.1 --http.port "$port" \
  --authrpc.addr 127.0.0.1 --authrpc.port "$authrpc_port" \
  --datadir "$dir/data" >"$dir/ethrex.log" 2>&1 &
echo $! > "$pidfile"

for _ in $(seq 60); do
  if curl -fs -X POST -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "http://127.0.0.1:$port" >/dev/null 2>&1; then
    echo "local node up: http://127.0.0.1:$port ($("$ethrex" --version 2>/dev/null | head -1))"
    exit 0
  fi
  sleep 1
done
echo "error: the node did not answer within 60s; see $dir/ethrex.log" >&2
tail -20 "$dir/ethrex.log" >&2
exit 1
