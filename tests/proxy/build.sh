#!/bin/sh
# Builds the attacker's program that the tests in attack.rs call ours through.
set -e
cd "$(dirname "$0")"
cargo-build-sbf --sbf-out-dir "$PWD/out" -- -j3
rm -f out/proxy-keypair.json
