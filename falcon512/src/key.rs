//! Turns a Falcon-512 public key into the table `verify` multiplies by.
//!
//! With y = x^4, x^512 + 1 = y^128 + 1 splits into 128 factors x^4 - t. For each t the table holds five words,
//! each a pair (low half, high half), made of the four coefficients H of h mod (x^4 - t), scaled by 1/128:
//! (H0, H1), (H2, H3), t (H2, H3), (t H3, H1), (t H1, t H3), stored little-endian.
//! The order of the factors is the order in which the assembly meets them (`leaf`).

use crate::{PREPARED_KEY_LEN, PUBLIC_KEY_LEN};

pub const Q: u64 = 12289;

pub const fn pow(mut b: u64, mut e: u64) -> u64 {
    let mut r = 1;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q;
        }
        b = b * b % Q;
        e >>= 1;
    }
    r
}

/// The smallest primitive 256th root of unity, as in asm/ring.py.
pub const PSI: u64 = {
    let mut g = 2;
    while pow(g, 128) != Q - 1 {
        g += 1;
    }
    g
};

const fn reverse7(i: usize) -> usize {
    (i as u8).reverse_bits() as usize >> 1
}

/// ROOTS[i] = PSI^(bit-reversed i).
pub static ROOTS: [u16; 128] = {
    let mut r = [0; 128];
    let mut i = 0;
    while i < 128 {
        r[i] = pow(PSI, reverse7(i) as u64) as u16;
        i += 1;
    }
    r
};

/// Header byte 0x09, then 512 big-endian 14-bit coefficients below q. They fill the 896 bytes exactly.
#[inline(never)]
fn decode(public_key: &[u8; PUBLIC_KEY_LEN], h: &mut [u32; 512]) -> bool {
    if public_key[0] != 9 {
        return false;
    }
    let (mut acc, mut bits, mut n) = (0u64, 0u32, 0usize);
    for &b in &public_key[1..] {
        acc = (acc << 8 | b as u64) & 0x3f_ffff;
        bits += 8;
        if bits >= 14 {
            bits -= 14;
            let v = acc >> bits & 0x3fff;
            if v >= Q {
                return false;
            }
            h[n & 511] = v as u32;
            n += 1;
        }
    }
    n == 512
}

/// The factor at position `p` of the table: the index of its first coefficient after `transform`, and its t.
pub fn leaf(p: usize) -> (usize, u64) {
    let e = (p >> 4) + 8 * (p & 15);
    (4 * reverse7(e & 127), pow(PSI, 2 * e as u64 + 1))
}

/// In place: h[4m + j] over m becomes the values at y = PSI^(2 * reverse7(m) + 1).
#[inline(never)]
pub fn transform(h: &mut [u32; 512]) {
    let (mut len, mut k) = (64, 1);
    while len > 0 {
        let mut start = 0;
        while start < 128 {
            let z = ROOTS[k & 127] as u64;
            k += 1;
            let mut i = 4 * start;
            while i < 4 * (start + len) {
                let (lo, hi) = (i & 511, (i + 4 * len) & 511);
                let (a, t) = (h[lo] as u64, h[hi] as u64 * z % Q);
                h[lo] = ((a + t) % Q) as u32;
                h[hi] = ((a + Q - t) % Q) as u32;
                i += 1;
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// Writes the table. False, with `table` untouched, if the key is not a canonical Falcon-512 public key.
#[inline(never)]
pub fn prepare(public_key: &[u8; PUBLIC_KEY_LEN], table: &mut [u8; PREPARED_KEY_LEN]) -> bool {
    const SCALE: u64 = pow(128, Q - 2);
    let mut h = [0u32; 512];
    if !decode(public_key, &mut h) {
        return false;
    }
    transform(&mut h);
    for (p, words) in table.chunks_exact_mut(40).enumerate() {
        let (at, t) = leaf(p);
        let [mut v, mut w] = [[0u64; 4]; 2]; // H and t H
        for j in 0..4 {
            v[j] = h[(at + j) & 511] as u64 * SCALE % Q;
            w[j] = v[j] * t % Q;
        }
        let pairs = [(v[0], v[1]), (v[2], v[3]), (w[2], w[3]), (w[3], v[1]), (w[1], w[3])];
        for (word, (lo, hi)) in words.chunks_exact_mut(8).zip(pairs) {
            word.copy_from_slice(&(lo | hi << 32).to_le_bytes());
        }
    }
    true
}
