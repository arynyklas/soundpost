//! Seeded randomness. Cores never draw ambient randomness; they are handed a [`Rng`], which in a simulation is a
//! [`SimRng`] and in production a generator seeded from the operating system by the driver.

use crate::seed::{Seed, mix64};

/// A source of random 64-bit words.
pub trait Rng {
    fn next_u64(&mut self) -> u64;

    /// A uniform value in `0..n`. `n` must not be zero.
    fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "below(0) has no value");
        // Reject the tail of the range that would bias the remainder.
        let zone = (u64::MAX / n) * n;
        loop {
            let x = self.next_u64();
            if x < zone {
                return x % n;
            }
        }
    }

    /// A uniform value in `lo..=hi`.
    fn between(&mut self, lo: u64, hi: u64) -> u64 {
        assert!(lo <= hi, "between({lo}, {hi}) is empty");
        match (hi - lo).checked_add(1) {
            Some(span) => lo + self.below(span),
            None => self.next_u64(),
        }
    }

    /// `true` with probability `ppm` per million. Always consumes one draw, so the stream does not depend on the
    /// configured rate.
    fn chance_ppm(&mut self, ppm: u32) -> bool {
        self.below(1_000_000) < u64::from(ppm)
    }

    /// Fills `buf` with random bytes.
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

/// SplitMix64: one `u64` of state, period 2^64, passes the usual statistical batteries and is fully specified, so a
/// seed means the same run on every platform and release. Not for cryptography.
#[derive(Clone, Debug)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    pub fn new(seed: Seed) -> SimRng {
        SimRng { state: seed.0 }
    }
}

impl Rng for SimRng {
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix64(self.state)
    }
}
