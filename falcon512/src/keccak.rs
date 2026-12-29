//! SHAKE256 for the portable path, written from FIPS 202. One absorbed block, which is all the verifier needs.

const RATE: usize = 136;

/// Round constants, from the shift register of FIPS 202 section 3.2.5.
const RC: [u64; 24] = {
    let mut rc = [0; 24];
    let (mut round, mut lfsr) = (0, 1u16);
    while round < 24 {
        let mut j = 0;
        while j < 7 {
            if lfsr & 1 == 1 {
                rc[round] |= 1 << ((1u32 << j) - 1);
            }
            lfsr <<= 1;
            if lfsr & 0x100 != 0 {
                lfsr ^= 0x171;
            }
            j += 1;
        }
        round += 1;
    }
    rc
};

/// rho and pi as one walk over 24 lanes: (lane written, rotation). Sections 3.2.2 and 3.2.3.
const WALK: [(usize, u32); 24] = {
    let mut w = [(0, 0); 24];
    let (mut x, mut y, mut t) = (1, 0, 0);
    while t < 24 {
        let next = (2 * x + 3 * y) % 5;
        x = y;
        y = next;
        w[t] = (x + 5 * y, ((t + 1) * (t + 2) / 2 % 64) as u32);
        t += 1;
    }
    w
};

#[inline(never)]
fn permute(a: &mut [u64; 25]) {
    for rc in RC {
        let mut c = [0u64; 5];
        for (i, lane) in a.iter().enumerate() {
            c[i % 5] ^= lane;
        }
        for (i, lane) in a.iter_mut().enumerate() {
            *lane ^= c[(i % 5 + 4) % 5] ^ c[(i % 5 + 1) % 5].rotate_left(1);
        }
        let mut carried = a[1];
        for (lane, by) in WALK {
            let next = a[lane];
            a[lane] = carried.rotate_left(by);
            carried = next;
        }
        for row in a.chunks_exact_mut(5) {
            let b = [row[0], row[1], row[2], row[3], row[4]];
            for (x, lane) in row.iter_mut().enumerate() {
                *lane = b[x] ^ (!b[(x + 1) % 5] & b[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

/// The output of SHAKE256(first || second), read as big-endian 16-bit words.
pub struct Words {
    state: [u64; 25],
    at: usize,
}

impl Words {
    /// The two parts together must be shorter than one block (136 bytes).
    pub fn new(first: &[u8], second: &[u8]) -> Self {
        assert!(first.len() + second.len() < RATE);
        let mut state = [0u64; 25];
        let end = [0x1f];
        for (n, b) in first.iter().chain(second).chain(&end).enumerate() {
            state[n / 8] ^= (*b as u64) << (8 * (n % 8));
        }
        state[RATE / 8 - 1] ^= 1 << 63;
        Words { state, at: RATE }
    }

    pub fn next(&mut self) -> u32 {
        if self.at == RATE {
            permute(&mut self.state);
            self.at = 0;
        }
        let word = (self.state[self.at / 8] >> (8 * (self.at % 8))) as u16;
        self.at += 2;
        word.swap_bytes() as u32
    }
}

#[cfg(test)]
mod tests {
    use super::Words;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    #[test]
    fn agrees_with_sha3() {
        let message: [u8; 135] = core::array::from_fn(|i| (i * 73 + 5) as u8);
        for n in 0..=135 {
            let (mut ours, mut h) = (Words::new(&message[..n / 3], &message[n / 3..n]), sha3::Shake256::default());
            h.update(&message[..n]);
            let mut theirs = h.finalize_xof();
            for _ in 0..200 {
                let mut b = [0; 2];
                theirs.read(&mut b);
                assert_eq!(ours.next(), u16::from_be_bytes(b) as u32);
            }
        }
    }
}
