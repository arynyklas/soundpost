//! Seeds: every simulated run is a pure function of one `u64`, and every component draws from a stream forked from it
//! by name, so adding a draw in one component does not move the streams of the others.

use crate::rng::SimRng;

/// The seed of a run, or of one component of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seed(pub u64);

/// The SplitMix64 output function: a bijection on `u64` with good avalanche.
pub(crate) fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// FNV-1a over bytes: a fixed, documented hash (the standard library's hashers may change between releases).
pub(crate) fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xCBF2_9CE4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

impl Seed {
    /// The seed of the stream named `label`: stable, different for every label and every parent seed.
    pub fn fork(self, label: &str) -> Seed {
        Seed(mix64(
            self.0
                .wrapping_add(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(mix64(fnv1a(label.as_bytes()))),
        ))
    }

    /// A generator that starts at this seed.
    pub fn rng(self) -> SimRng {
        SimRng::new(self)
    }
}
