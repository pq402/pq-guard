//! Falcon-512 signature verification for Solana programs.
//!
//! **This code is unaudited.**
//!
//! ```
//! use pq402_falcon512::{prepare_key, verify, PREPARED_KEY_LEN};
//! # let line = include_str!("../vectors/doc.txt");
//! # let hex = |i: usize| -> Vec<u8> { let s = line.split_whitespace().nth(i).unwrap(); (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() };
//! # let (public_key, digest, signature): ([u8; 897], [u8; 32], [u8; 666]) = (hex(0).try_into().unwrap(), hex(1).try_into().unwrap(), hex(2).try_into().unwrap());
//! // Once per key. Keep the result in an account that only your program can write.
//! let mut prepared = [0; PREPARED_KEY_LEN];
//! assert!(prepare_key(&public_key, &mut prepared));
//! // For every signature.
//! assert!(verify(&signature, &digest, &prepared));
//! ```
//!
//! # Rules for callers
//!
//! * **Never accept a prepared key from an untrusted account.** `verify` cannot tell where the table came from. An
//!   attacker who chooses the prepared key can sign for it. Only use bytes that [`prepare_key`] wrote, in an account
//!   your program owns and has checked, for a public key you have checked.
//! * `verify` says that the key signed the digest. Replay protection, domain separation and what the digest stands
//!   for are up to you.
//! * On chain, 5120 bytes do not fit in a stack frame. Prepare the key directly into account data.
#![no_std]
#![deny(missing_docs)]
#![cfg_attr(all(target_os = "solana", feature = "asm"), feature(asm_experimental_arch))]

#[cfg(not(all(target_os = "solana", feature = "asm")))]
mod keccak;
mod key;
#[cfg(not(all(target_os = "solana", feature = "asm")))]
mod portable;
#[cfg(all(target_os = "solana", feature = "asm"))]
mod sbf;

#[cfg(not(all(target_os = "solana", feature = "asm")))]
use portable as path;
#[cfg(all(target_os = "solana", feature = "asm"))]
use sbf as path;

/// Bytes of an encoded Falcon-512 public key: header 0x09, then 512 big-endian 14-bit coefficients.
pub const PUBLIC_KEY_LEN: usize = 897;
/// Bytes of a padded Falcon-512 signature: header 0x39, a 40-byte salt, then 625 bytes of compressed s2.
pub const SIGNATURE_LEN: usize = 666;
/// Bytes of a prepared key.
pub const PREPARED_KEY_LEN: usize = 5120;

/// Checks a public key's encoding and writes the form of it that [`verify`] needs.
///
/// Returns false, and leaves `out` as it was, if the header is not 0x09 or a coefficient is not below 12289.
/// It cannot tell whether the key was made honestly. `out` needs no alignment.
#[must_use = "false means the key is invalid and `out` was not written"]
pub fn prepare_key(public_key: &[u8; PUBLIC_KEY_LEN], out: &mut [u8; PREPARED_KEY_LEN]) -> bool {
    key::prepare(public_key, out)
}

/// True if `signature` is a valid, canonically encoded, padded Falcon-512 signature of the 32 bytes in `digest`,
/// under the key that `prepared_key` was made from.
///
/// The 32 bytes are the whole Falcon message: the point is SHAKE256(salt || digest), with no prefix or context.
///
/// `prepared_key` must come from [`prepare_key`]. **Never accept it from an untrusted account.** Any bytes are
/// memory-safe, but the answer then means nothing. No argument needs any alignment.
// Not #[inline]: see `verify` in sbf.rs.
#[must_use]
pub fn verify(signature: &[u8; SIGNATURE_LEN], digest: &[u8; 32], prepared_key: &[u8; PREPARED_KEY_LEN]) -> bool {
    path::verify(signature, digest, prepared_key)
}
