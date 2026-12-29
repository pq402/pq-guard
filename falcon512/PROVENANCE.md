# Where the Falcon-512 code comes from

`src/` was written for the pq402-core project on 28 December 2026. This code was written by an AI coding agent.

| File | Origin |
|---|---|
| `src/key.rs` | Our own, from our entry to a Solana quantum readiness challenge, with small changes |
| `src/verify.s` | Output of our own generator script, which also began in that entry |
| `src/lib.rs`, `sbf.rs`, `portable.rs`, `keccak.rs` | Our own, from the public descriptions of Falcon and FIPS 202 |
| `vectors/doc.txt` | One public key, digest and signature, made with `@noble/post-quantum` 0.7.1 (MIT). A test vector, no secret key |

The challenge entry was built on starter code for which we found no license. None of the starter code is here.

## What the author had read

Shortly before, the author read the source of two public projects, both by Blueshift and both under the MIT license: **`solana-falcon512`** (0.2.1), a Falcon-512
verifier for Solana, and **`solana-shake`** (0.1.1), SHAKE for Solana. We thank both. They may have influenced this code. The likeliest place is `decode` in
`src/key.rs`, about 20 lines, most of which the key format dictates.

On 29 December 2026 the library was compared with about 4,700 public source files, including these two. No copied code was found. A comparison of text cannot
find a translated or restructured copy, and cannot prove that nothing was copied. The closest match in design was the signature table of `svm-vec`, for which we found no
license. We found no sign that the author had seen it.

## Algorithms

Falcon: Fouque, Hoffstein, Kirchner, Lyubashevsky, Pornin, Prest, Ricosset, Seiler, Whyte, Zhang, "Falcon: Fast-Fourier Lattice-based Compact Signatures over
NTRU", the round 3 specification submitted to NIST. Keccak and SHAKE256: FIPS 202.

## Not checked

Patents. The Falcon submission to NIST has statements about them. Read those before you rely on this code.
