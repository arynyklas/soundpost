//! Opaque identifiers: 128-bit IDs and 64-bit span IDs. Wire form is lowercase hex (32 and 16 digits); the all-zero value
//! is never generated and is refused on parse (contract C01, design section 4).

use core::fmt;
use core::str::FromStr;

use sp_sim::Rng;

use crate::fault::{Cause, Fault, InvalidReason};

fn invalid(reason: InvalidReason) -> Fault {
    Fault::from(Cause::Invalid(reason))
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// `2 * N` lowercase hex digits as `N` bytes, nonzero.
fn parse_hex<const N: usize>(text: &str, reason: InvalidReason) -> Result<[u8; N], Fault> {
    let digits = text.as_bytes();
    if digits.len() != 2 * N {
        return Err(invalid(reason));
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        match (nibble(pair[0]), nibble(pair[1])) {
            (Some(hi), Some(lo)) => *byte = (hi << 4) | lo,
            _ => return Err(invalid(reason)),
        }
    }
    if out == [0u8; N] {
        return Err(invalid(reason));
    }
    Ok(out)
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// A 128-bit opaque identifier, never all zero.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id([u8; 16]);

impl Id {
    /// An ID from its bytes; all zero is refused.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Id, Fault> {
        if bytes == [0u8; 16] {
            return Err(invalid(InvalidReason::Id));
        }
        Ok(Id(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// A random ID from the injected source: two 64-bit words, big endian; an all-zero draw is discarded.
    pub fn random(rng: &mut dyn Rng) -> Id {
        loop {
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&rng.next_u64().to_be_bytes());
            bytes[8..].copy_from_slice(&rng.next_u64().to_be_bytes());
            if bytes != [0u8; 16] {
                return Id(bytes);
            }
        }
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Id(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

impl FromStr for Id {
    type Err = Fault;

    fn from_str(text: &str) -> Result<Id, Fault> {
        parse_hex::<16>(text, InvalidReason::Id).map(Id)
    }
}

/// A 64-bit span ID, never all zero.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SpanId([u8; 8]);

impl SpanId {
    /// A span ID from its bytes; all zero is refused.
    pub fn from_bytes(bytes: [u8; 8]) -> Result<SpanId, Fault> {
        if bytes == [0u8; 8] {
            return Err(invalid(InvalidReason::SpanId));
        }
        Ok(SpanId(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// A random span ID from the injected source: one 64-bit word, big endian; zero is discarded.
    pub fn random(rng: &mut dyn Rng) -> SpanId {
        loop {
            let word = rng.next_u64();
            if word != 0 {
                return SpanId(word.to_be_bytes());
            }
        }
    }
}

impl fmt::Display for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Debug for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpanId(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

impl FromStr for SpanId {
    type Err = Fault;

    fn from_str(text: &str) -> Result<SpanId, Fault> {
        parse_hex::<8>(text, InvalidReason::SpanId).map(SpanId)
    }
}
