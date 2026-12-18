#!/usr/bin/env bash
# Builds bin/leansphincs. Fetches only the two leanVM crates it needs (lean_sphincs and keccak256) at the commit
# ethrex links for hegota-devnet-0, then builds with cargo. Needs git and a Rust toolchain (rustup.rs).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
leanvm=$here/.work/leanVM
commit=c61a17c4349fc810cb3715cf6d7ae71a871da365
out=$here/../../bin/leansphincs

if [ "$(git -C "$leanvm" rev-parse HEAD 2>/dev/null)" != "$commit" ]; then
  rm -rf "$leanvm"
  git init -q "$leanvm"
  git -C "$leanvm" remote add origin https://github.com/leanEthereum/leanVM.git
  git -C "$leanvm" sparse-checkout set --no-cone /Cargo.toml /crates/lean_sphincs/ /crates/keccak256/
  git -C "$leanvm" fetch -q --depth 1 --filter=blob:none origin "$commit"
  git -C "$leanvm" checkout -q FETCH_HEAD
fi

cargo build --release --manifest-path "$here/Cargo.toml"
mkdir -p "$(dirname "$out")"
cp "$here/target/release/leansphincs" "$out"
echo "built $out"
