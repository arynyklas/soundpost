//! Generation-layer documents (`CURRENT`, the root, a manifest segment, the verified-set record) over arbitrary bytes.
//!
//! Input: one flag byte, then bytes. Bits 0-1 pick the document; bit 2 puts the SHA-256 trailer on the bytes so the
//! field decoders run (without it a mutation is stopped by the trailer, which is the other path this target covers).
//! Properties: no panic, and a document that decodes is the canonical encoding of the fields it decoded to.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_durablefs::raw::{Document, decode_then_encode, seal};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let document = [
        Document::Current,
        Document::Root,
        Document::Manifest,
        Document::Verified,
    ][usize::from(flags & 3)];
    let bytes = if flags & 4 != 0 {
        seal(rest)
    } else {
        rest.to_vec()
    };
    if let Some(again) = decode_then_encode(document, &bytes) {
        assert_eq!(
            again, bytes,
            "{document:?} that decodes is its canonical encoding"
        );
    }
});
