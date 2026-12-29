# pq402-falcon512

Falcon-512 signature verification for Solana programs. `no_std`, no dependencies, no heap. **Unaudited.**

| | |
|---|---|
| `prepare_key(&[u8; 897], &mut [u8; 5120]) -> bool` | false for an invalid key, and then the output is untouched |
| `verify(&[u8; 666], &[u8; 32], &[u8; 5120]) -> bool` | signature, digest, prepared key |

## What the caller must do

- **Never accept a prepared key from an untrusted account.** Someone who chooses those 5,120 bytes can sign for them.
- Bind the digest to what it authorises, and to something that stops replays. `verify` only says that the key signed these 32 bytes.
- `prepare_key` checks the encoding of a key. It cannot tell whether the key was made properly.

## What it accepts

- **Public key**, 897 bytes: header `0x09`, then 512 coefficients of 14 bits, big-endian, each below 12289.
- **Signature**, 666 bytes, the padded format: header `0x39`, a 40-byte salt, then 625 bytes with s2 in Falcon's compressed form and zero bits to the end.
  Only the canonical encoding.
- **Message**: exactly the 32 bytes of `digest`. The message point is SHAKE256(salt || digest), without prefix, context or public key hash.
- Norm bound: |s1|^2 + |s2|^2 <= 34034726.

This matches `falcon512padded` of `@noble/post-quantum` 0.7.1 and of PQClean, both the round 3 submission of Falcon. **No claim of conformance to a standard:**
NIST's FN-DSA (FIPS 206) was not final when this was written, in December 2026, and may differ.

## How it works

On Solana the verifier is assembly, `src/verify.s`: 38,000 lines, written by a generator script. **The generator and its own tests are not in this repository,**
so here you can read the output and test it, but not make it again. Other targets use the plain Rust version (`portable.rs`, `keccak.rs`).

- It reads only its three arguments, needs no alignment and writes only into its own stack frame.
- It is not constant time. Signatures, digests and public keys are public. Never give it secrets.
- The most compute units that we measured for `verify` are 117,716, for signatures made to be slow. That is not a proven maximum.

`cargo test` in this folder compares `keccak.rs` with the `sha3` crate and checks one signature with the plain Rust version. The tests in `../tests` run the assembly, inside the built program.

MIT, see `LICENSE`. Where the code comes from: `PROVENANCE.md`.
