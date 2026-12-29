//! Verification in plain Rust, for hosts and for Solana builds without the `asm` feature.
//! It gives the same answer as the assembly for every input, including prepared keys that `prepare_key` never made.

use crate::{
    keccak::Words,
    key::{leaf, transform, Q, ROOTS},
    PREPARED_KEY_LEN, SIGNATURE_LEN,
};

/// Largest accepted |s1|^2 + |s2|^2.
const BOUND: u64 = 34_034_726;

pub fn verify(signature: &[u8; SIGNATURE_LEN], digest: &[u8; 32], prepared_key: &[u8; PREPARED_KEY_LEN]) -> bool {
    let mut s = [0u32; 512];
    let Some(norm) = decode(signature, &mut s) else {
        return false;
    };
    transform(&mut s);
    multiply(&mut s, prepared_key);
    inverse(&mut s);
    norm + distance(&s, &signature[1..41], digest) <= BOUND
}

/// Header 0x39, a 40-byte salt, then 512 coefficients as sign, 7 low bits, and the rest in unary (zeros ended by a
/// one), then zero bits. Writes the coefficients mod q and returns the sum of their squares.
#[inline(never)]
fn decode(signature: &[u8; SIGNATURE_LEN], s: &mut [u32; 512]) -> Option<u64> {
    if signature[0] != 0x39 {
        return None;
    }
    let body = &signature[41..];
    let mut at = 0;
    let mut bit = || {
        let b = *body.get(at / 8)? >> (7 - at % 8) & 1;
        at += 1;
        Some(b as u32)
    };
    let mut norm = 0;
    for c in s.iter_mut() {
        let negative = bit()? == 1;
        let mut v = 0;
        for _ in 0..7 {
            v = v << 1 | bit()?;
        }
        while bit()? == 0 {
            v += 128;
            if v >= 2048 {
                return None;
            }
        }
        if negative && v == 0 {
            return None; // zero has one encoding, with sign 0
        }
        norm += (v * v) as u64;
        *c = if negative { Q as u32 - v } else { v };
    }
    while let Some(b) = bit() {
        if b != 0 {
            return None;
        }
    }
    Some(norm)
}

/// The product with the key in each factor x^4 - t. Same words and same wrapping as `pass_leaf` in asm/ring.py, so
/// that both paths agree even on tables with words out of range.
#[inline(never)]
fn multiply(s: &mut [u32; 512], prepared_key: &[u8; PREPARED_KEY_LEN]) {
    for (p, words) in prepared_key.chunks_exact(40).enumerate() {
        let (at, _) = leaf(p);
        let mut k = [0u64; 5];
        for (k, w) in k.iter_mut().zip(words.chunks_exact(8)) {
            for (i, &b) in w.iter().enumerate() {
                *k |= (b as u64) << (8 * i);
            }
        }
        let a = &mut s[at..at + 4];
        let (low, high) = (a[0] as u64 | (a[1] as u64) << 32, a[2] as u64 | (a[3] as u64) << 32);
        let add = u64::wrapping_add;
        let mul = u64::wrapping_mul;
        let side = add(mul(a[1] as u64, k[3]), mul(a[3] as u64, k[4]));
        let c01 = add(add(mul(low, k[0]), mul(high, k[2])), side & 0xffff_ffff);
        let c23 = add(add(mul(high, k[0]), mul(low, k[1])), side >> 32);
        for (o, v) in a.iter_mut().zip([c01 & 0xffff_ffff, c01 >> 32, c23 & 0xffff_ffff, c23 >> 32]) {
            *o = (v % Q) as u32;
        }
    }
}

/// Undoes `transform`, except for a factor of 128 that the prepared key already has divided out.
#[inline(never)]
fn inverse(s: &mut [u32; 512]) {
    let (mut len, mut k) = (1, 64);
    while len < 128 {
        for (block, group) in s.chunks_exact_mut(8 * len).enumerate() {
            // The mirror image of a root within its level is minus its inverse.
            let z = ROOTS[2 * k - 1 - block] as u64;
            let (lo, hi) = group.split_at_mut(4 * len);
            for (a, b) in lo.iter_mut().zip(hi) {
                let (x, y) = (*a as u64, *b as u64);
                *a = ((x + y) % Q) as u32;
                *b = ((y + Q - x) * z % Q) as u32;
            }
        }
        len *= 2;
        k /= 2;
    }
}

/// The sum of squares of c - s2 h, each coefficient taken between -q/2 and q/2, where c is the message point:
/// 16-bit big-endian words of SHAKE256(salt || digest), those below 5q, mod q.
#[inline(never)]
fn distance(product: &[u32; 512], salt: &[u8], digest: &[u8; 32]) -> u64 {
    let mut words = Words::new(salt, digest);
    let mut norm = 0;
    for &p in product {
        let c = loop {
            let w = words.next();
            if w < 5 * Q as u32 {
                break w % Q as u32;
            }
        };
        let d = (c + Q as u32 - p) % Q as u32;
        let d = d.min(Q as u32 - d) as u64;
        norm += d * d;
    }
    norm
}
