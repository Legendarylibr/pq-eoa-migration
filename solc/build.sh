#!/usr/bin/env bash
# Builds the solc this repo uses: the EIP-8141 solc fork (chiranjeev13/solidity, tag v0.8.38-eip7906.0) plus
# hegota.patch, which moves its EIP-8141 opcodes to the EIP text hegota-devnet-0 runs and adds EIP-7851.
#
# Output: bin/solc (git-ignored). Needs git, cmake >= 3.21, a C++20 compiler and Boost >= 1.83
# (filesystem, program_options, unit_test_framework):
#   Ubuntu: sudo apt-get install build-essential cmake libboost-filesystem-dev \
#             libboost-program-options-dev libboost-test-dev
#   macOS:  brew install cmake boost
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=${SOLC_WORK_DIR:-$here/.work}
src=$work/solidity
fork_url=${SOLC_FORK_URL:-https://github.com/chiranjeev13/solidity.git}
fork_tag=v0.8.38-eip7906.0
fork_commit=70a8eb29709f20288e1338a97df276befee8c262
out=$here/../bin/solc

# Build parallelism. `nproc` is coreutils and absent on macOS, where `sysctl` answers instead.
if [ -z "${JOBS:-}" ]; then
  if command -v nproc >/dev/null 2>&1; then
    JOBS=$(nproc)
  elif command -v sysctl >/dev/null 2>&1; then
    JOBS=$(sysctl -n hw.ncpu)
  else
    JOBS=4
  fi
fi
jobs=$JOBS

if [ ! -d "$src/.git" ]; then
  mkdir -p "$work"
  git clone --depth 1 --branch "$fork_tag" "$fork_url" "$src"
fi
cd "$src"
[ "$(git rev-parse HEAD)" = "$fork_commit" ] || { echo "error: $src is not at $fork_tag ($fork_commit)" >&2; exit 1; }

if git apply --check "$here/hegota.patch" 2>/dev/null; then
  git apply "$here/hegota.patch"
elif git apply --reverse --check "$here/hegota.patch" 2>/dev/null; then
  echo "hegota.patch is already applied"
else
  echo "error: hegota.patch does not apply to $src" >&2; exit 1
fi

# The fork vendors its dependencies as submodules, and solc's cmake initializes them during
# configure. range-v3 has to be there before that, because the patch below edits it.
git submodule update --init --depth 1 deps/range-v3 deps/fmtlib deps/nlohmann-json

# The vendored range-v3 predates the current libc++, which no longer defines
# _LIBCPP_TEMPLATE_VIS, so meta/meta_fwd.hpp fails to compile with it (macOS ships libc++).
# That macro is only used in range-v3's libc++ branch, so patching it is inert under libstdc++.
# `sed -i` takes a suffix argument on BSD and an attached one on GNU: write a backup, drop it.
# Idempotent: after the first run the pattern no longer matches.
sed -i.bak 's|^#define META_TEMPLATE_VIS _LIBCPP_TEMPLATE_VIS$|#define META_TEMPLATE_VIS|' \
  deps/range-v3/include/meta/meta_fwd.hpp
rm -f deps/range-v3/include/meta/meta_fwd.hpp.bak

# An empty prerelease.txt makes solc report a release version (0.8.38), not a nightly one.
[ -f prerelease.txt ] || : > prerelease.txt
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DTESTS=OFF -DTOOLS=OFF -DUSE_Z3=OFF -DUSE_CVC4=OFF \
  -DPEDANTIC=OFF \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build build --target solc -j "$jobs"

mkdir -p "$(dirname "$out")"
cp build/solc/solc "$out"
"$out" --version
