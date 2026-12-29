#!/bin/sh
# Builds the program. Needs cargo-build-sbf 4.5 (platform tools v1.57) and cargo on PATH.
#   build.sh                  for Devnet, into target/deploy
#   build.sh <genesis hash> <output folder>   for another cluster, such as a local validator
set -e
cd -P "$(dirname "$0")"
out=${2:-$PWD/target/deploy}
if [ -n "$1" ]; then export GUARD_GENESIS_HASH="$1"; else unset GUARD_GENESIS_HASH; fi
# The verifier's assembly uses global_asm!, which is still a nightly feature for this target.
export RUSTC_BOOTSTRAP=1
# Keep local paths out of the binary, so that the same source gives the same file in every folder. rustc uses the last rule that matches,
# so this folder comes last: it may be inside the other one.
CARGO_ENCODED_RUSTFLAGS=$(printf -- '--remap-path-prefix=%s=cargo\037--remap-path-prefix=%s=guard' "${CARGO_HOME:-$HOME/.cargo}" "$(cd .. && pwd -P)")
export CARGO_ENCODED_RUSTFLAGS
cargo-build-sbf --sbf-out-dir "$out" -- --locked -j3
# cargo-build-sbf also makes a throwaway program key. Nothing here uses it.
rm -f "$out/pq_guard-keypair.json"
shasum -a 256 "$out/pq_guard.so" 2>/dev/null || sha256sum "$out/pq_guard.so"
