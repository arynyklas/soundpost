//! Label lists (contract C01): a sorted list of unique names, not a map. At storage level a list that is missing is
//! distinct from a list that is present and empty, so a stored list is a [`LabelSet`].

use crate::fault::{Cause, Fault, InvalidReason};

fn invalid() -> Fault {
    Fault::from(Cause::Invalid(InvalidReason::Labels))
}

/// One label.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Label {
    pub name: String,
    pub value: String,
}

/// Labels sorted by the UTF-8 bytes of their names, each name once.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Labels(Vec<Label>);

impl Labels {
    /// The list `labels`, which must already be sorted with unique names (strictly increasing by the bytes of the name).
    pub fn new(labels: Vec<Label>) -> Result<Labels, Fault> {
        if labels.windows(2).all(|pair| pair[0].name < pair[1].name) {
            Ok(Labels(labels))
        } else {
            Err(invalid())
        }
    }

    /// The list of a set of labels given in any order; a repeated name is refused.
    pub fn from_unsorted(mut labels: Vec<Label>) -> Result<Labels, Fault> {
        labels.sort_by(|a, b| a.name.cmp(&b.name));
        Labels::new(labels)
    }

    pub fn as_slice(&self) -> &[Label] {
        &self.0
    }
}

/// A label list as stored: missing, or present (possibly empty).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum LabelSet {
    Missing,
    Present(Labels),
}

const TAG_MISSING: u8 = 0;
const TAG_PRESENT: u8 = 1;

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    // a string longer than u32::MAX cannot come from a record bounded at 256 KiB (the length saturates there)
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Fault> {
        if self.0.len() < n {
            return Err(invalid());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u32(&mut self) -> Result<usize, Fault> {
        let b = self.take(4)?;
        usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| invalid())
    }

    fn string(&mut self) -> Result<String, Fault> {
        let len = self.u32()?;
        let bytes = self.take(len)?;
        core::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| invalid())
    }
}

impl LabelSet {
    /// The stored form: a tag byte (0 missing, 1 present); for a present list a big-endian `u32` count, then per label
    /// its name and its value, each a big-endian `u32` length and that many bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            LabelSet::Missing => vec![TAG_MISSING],
            LabelSet::Present(labels) => {
                let mut out = vec![TAG_PRESENT];
                out.extend_from_slice(
                    &u32::try_from(labels.0.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                for label in &labels.0 {
                    put_bytes(&mut out, label.name.as_bytes());
                    put_bytes(&mut out, label.value.as_bytes());
                }
                out
            }
        }
    }

    /// The label set of stored bytes; anything that is not exactly one well-formed set, sorted with unique names, is
    /// refused.
    pub fn decode(raw: &[u8]) -> Result<LabelSet, Fault> {
        let mut r = Reader(raw);
        let set = match r.take(1)?[0] {
            TAG_MISSING => LabelSet::Missing,
            TAG_PRESENT => {
                let count = r.u32()?;
                // every label takes at least eight bytes: a count the input cannot hold is refused before it allocates
                if count > r.0.len() / 8 {
                    return Err(invalid());
                }
                let mut labels = Vec::with_capacity(count);
                for _ in 0..count {
                    let name = r.string()?;
                    let value = r.string()?;
                    labels.push(Label { name, value });
                }
                LabelSet::Present(Labels::new(labels)?)
            }
            _ => return Err(invalid()),
        };
        if r.0.is_empty() {
            Ok(set)
        } else {
            Err(invalid())
        }
    }
}
