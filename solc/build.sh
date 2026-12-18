#!/usr/bin/env bash
# Builds the solc this repo uses: the EIP-8141 solc fork (chiranjeev13/solidity, tag v0.8.38-eip7906.0) plus
# hegota.patch, which moves its EIP-8141 opcodes to the EIP text hegota-devnet-0 runs and adds EIP-7851.
#
# Output: bin/solc (git-ignored). Needs git, cmake >= 3.21, a C++20 compiler and Boost >= 1.83
# (filesystem, program_options, unit_test_framework). On Ubuntu:
#   sudo apt-get install build-essential cmake libboost-filesystem-dev libboost-program-options-dev libboost-test-dev
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=${SOLC_WORK_DIR:-$here/.work}
src=$work/solidity
fork_url=${SOLC_FORK_URL:-https://github.com/chiranjeev13/solidity.git}
fork_tag=v0.8.38-eip7906.0
fork_commit=70a8eb29709f20288e1338a97df276befee8c262
out=$here/../bin/solc
jobs=${JOBS:-$(nproc)}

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

# macOS: the vendored range-v3 predates the current libc++, which no longer defines
# _LIBCPP_TEMPLATE_VIS, so meta/meta_fwd.hpp fails to compile. Make the macro empty there.
# Idempotent: after the first run the pattern no longer matches.
if [ "$(uname)" = Darwin ]; then
  sed -i '' 's|^#define META_TEMPLATE_VIS _LIBCPP_TEMPLATE_VIS$|#define META_TEMPLATE_VIS|' \
    deps/range-v3/include/meta/meta_fwd.hpp
fi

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
