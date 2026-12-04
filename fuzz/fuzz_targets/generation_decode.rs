//! Generation-layer documents (`CURRENT`, the root, a manifest segment, the verified-set record) over arbitrary bytes.
//!
//! Input: one flag byte, then bytes. Bits 0-1 pick the document; bit 2 puts the SHA-256 trailer on the bytes so the
//! field decoders run (without it a mutation is stopped by the trailer, which is the other path this target covers);
//! bit 3 builds a manifest segment from the input (lists of short paths from a three-letter alphabet, so that unordered
//! and repeated entries are common) and checks the decoder against its oracle: the lists of a manifest are strictly
//! ascending by path, and a segment decodes exactly when both are.
//! Properties: no panic, and a document that decodes is the canonical encoding of the fields it decoded to.
#![no_main]

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use sp_durablefs::raw::{Document, decode_then_encode, manifest, seal};

fn path(u: &mut Unstructured<'_>) -> String {
    let len = u.int_in_range(0..=3usize).unwrap_or(0);
    (0..len)
        .map(|_| char::from(b'a' + u.int_in_range(0..=2u8).unwrap_or(0)))
        .collect()
}

fn built(u: &mut Unstructured<'_>) {
    let adds: Vec<(String, u64, [u8; 32])> = (0..u.int_in_range(0..=4u8).unwrap_or(0))
        .map(|_| {
            (
                path(u),
                u.arbitrary().unwrap_or(0),
                u.arbitrary().unwrap_or([0; 32]),
            )
        })
        .collect();
    let tombs: Vec<String> = (0..u.int_in_range(0..=4u8).unwrap_or(0))
        .map(|_| path(u))
        .collect();
    let bytes = manifest(&adds, &tombs);
    let ascending =
        adds.windows(2).all(|w| w[0].0 < w[1].0) && tombs.windows(2).all(|w| w[0] < w[1]);
    let decoded = decode_then_encode(Document::Manifest, &bytes);
    assert_eq!(
        decoded.is_some(),
        ascending,
        "a manifest segment decodes exactly when its lists are strictly ascending: adds {adds:?}, removals {tombs:?}"
    );
    if let Some(again) = decoded {
        assert_eq!(
            again, bytes,
            "a manifest that decodes is its canonical encoding"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    if flags & 8 != 0 {
        built(&mut Unstructured::new(rest));
        return;
    }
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
