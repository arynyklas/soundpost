//! SHA-256 (FIPS 180-4) from the `sha2` crate, which uses the CPU's SHA extensions where present. The batch hash is
//! SHA-256 of the canonical bytes (`docs/protocol/ingestion-v1.md`); the tests check this function against the FIPS
//! vectors and the block boundaries.

use sha2::{Digest, Sha256};

/// The SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
