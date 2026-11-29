//! SHA-256 for the tool, from the `sha2` crate (`docs/support/rust-dependencies.md`): the tool binds jars, model files,
//! build outputs and the source tree by digest. `sp-model` uses the same crate for the batch hash, so there is one
//! implementation. This wrapper keeps the streaming `update`/`finish` shape the callers use.

use sha2::Digest;

/// An incremental SHA-256: `update` any number of times, then `finish`.
#[derive(Default)]
pub struct Sha256(sha2::Sha256);

impl Sha256 {
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// Lowercase hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The SHA-256 of `data`.
pub fn digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::default();
    hasher.update(data);
    hasher.finish()
}

/// The SHA-256 of `data` as 64 lowercase hex digits.
pub fn hex(data: &[u8]) -> String {
    to_hex(&digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    // obligation: I-model-9
    #[test]
    fn sha256_matches_the_published_vectors() {
        assert_eq!(
            hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    // obligation: I-digest-1
    #[test]
    fn a_stream_split_anywhere_hashes_like_the_whole_message() {
        // FIPS 180-4 long vector: one million `a`.
        let million = vec![b'a'; 1_000_000];
        let whole = hex(&million);
        assert_eq!(
            whole,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        // lengths around the padding boundaries (55, 56, 63, 64, 65) and every split point of one message
        for len in [0usize, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 128, 200] {
            let message: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let want = hex(&message);
            for split in 0..=len {
                let mut hasher = Sha256::default();
                hasher.update(&message[..split]);
                hasher.update(&message[split..]);
                assert_eq!(to_hex(&hasher.finish()), want, "len {len} split {split}");
            }
        }
    }
}
