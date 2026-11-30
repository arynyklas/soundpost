//! The raw codecs of the generation layer (`generation::raw`, the surface of the fuzz target `generation_decode`):
//! every document is its canonical encoding, a document that does not decode never panics the decoder, and the fixtures
//! below are written by hand from the layout in `generation.rs` (magic, format version 1, little-endian fields, strings
//! and blobs prefixed by a `u32` length, then the SHA-256 of everything before the trailer).

use sp_durablefs::raw::{Document, decode_then_encode, manifest, seal};

fn le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn le64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    le32(out, u32::try_from(bytes.len()).expect("short"));
    out.extend_from_slice(bytes);
}

fn head(magic: &[u8; 4]) -> Vec<u8> {
    let mut out = magic.to_vec();
    le32(&mut out, 1);
    out
}

fn current_body(generation: u64, root_digest: [u8; 32], domain: &str) -> Vec<u8> {
    let mut out = head(b"SPGC");
    le64(&mut out, generation);
    out.extend_from_slice(&root_digest);
    blob(&mut out, domain.as_bytes());
    out
}

fn root_body(parent: Option<[u8; 32]>) -> Vec<u8> {
    let mut out = head(b"SPGR");
    blob(&mut out, b"dom");
    le64(&mut out, 7);
    match parent {
        Some(digest) => {
            out.push(1);
            out.extend_from_slice(&digest);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0; 32]);
        }
    }
    le64(&mut out, 40); // cut
    le64(&mut out, 2); // deny generation
    le32(&mut out, 1); // one manifest segment
    le64(&mut out, 7); // its generation
    le32(&mut out, 0); // level
    le32(&mut out, 2); // entries
    le64(&mut out, 96); // length
    out.extend_from_slice(&[9; 32]); // digest
    le32(&mut out, 1); // one mutable file
    blob(&mut out, b"frontier");
    out.extend_from_slice(&5u128.to_le_bytes());
    le32(&mut out, 1);
    blob(&mut out, b"seed");
    out
}

fn manifest_body(adds: &[&str], tombs: &[&str]) -> Vec<u8> {
    let mut out = head(b"SPGM");
    le32(&mut out, u32::try_from(adds.len()).expect("short"));
    for path in adds {
        blob(&mut out, path.as_bytes());
        le64(&mut out, 100);
        out.extend_from_slice(&[3; 32]);
    }
    le32(&mut out, u32::try_from(tombs.len()).expect("short"));
    for path in tombs {
        blob(&mut out, path.as_bytes());
    }
    out
}

fn verified_body() -> Vec<u8> {
    let mut out = head(b"SPVR");
    blob(&mut out, b"dom");
    out.extend_from_slice(&[4; 32]);
    le64(&mut out, 40);
    le64(&mut out, 1_800_000_000_000);
    le32(&mut out, 2);
    out.extend_from_slice(&[5; 32]);
    out.extend_from_slice(&[6; 32]);
    out
}

fn assert_canonical(document: Document, body: &[u8]) {
    let bytes = seal(body);
    assert_eq!(
        decode_then_encode(document, &bytes),
        Some(bytes),
        "{document:?} decodes and encodes to the same bytes"
    );
}

// obligation: I-fuzz-1
#[test]
fn every_document_of_the_layer_is_its_canonical_encoding() {
    assert_canonical(Document::Current, &current_body(7, [8; 32], "dom"));
    assert_canonical(Document::Root, &root_body(None));
    assert_canonical(Document::Root, &root_body(Some([1; 32])));
    assert_canonical(Document::Manifest, &manifest_body(&[], &[]));
    assert_canonical(
        Document::Manifest,
        &manifest_body(&["gen-1/a", "gen-1/b"], &["gen-0/x", "gen-0/y"]),
    );
    assert_canonical(Document::Verified, &verified_body());
}

// obligation: I-fuzz-2
#[test]
fn a_document_that_is_not_exactly_one_canonical_encoding_does_not_decode() {
    // a document of another kind, a trailing byte inside the checksummed body, a missing trailer, an unordered manifest
    // and a root whose "no parent" flag carries a digest
    let mut padded = current_body(7, [8; 32], "dom");
    padded.push(0);
    let mut flagged = root_body(None);
    let flag_at = head(b"SPGR").len() + 4 + 3 + 8;
    assert_eq!(flagged[flag_at], 0, "the offset of the parent flag");
    flagged[flag_at + 1] = 1;
    let bad = [
        (Document::Root, seal(&current_body(7, [8; 32], "dom"))),
        (Document::Current, seal(&padded)),
        (Document::Current, current_body(7, [8; 32], "dom")),
        (
            Document::Manifest,
            seal(&manifest_body(&["gen-1/b", "gen-1/a"], &[])),
        ),
        (
            Document::Manifest,
            seal(&manifest_body(&["gen-1/a", "gen-1/a"], &[])),
        ),
        (
            Document::Manifest,
            seal(&manifest_body(&[], &["gen-0/y", "gen-0/x"])),
        ),
        (Document::Root, seal(&flagged)),
        (Document::Verified, seal(&verified_body()[..40])),
    ];
    for (document, bytes) in bad {
        assert_eq!(decode_then_encode(document, &bytes), None, "{document:?}");
    }
}

// obligation: I-fuzz-2
#[test]
fn a_foreign_format_version_and_a_damaged_trailer_are_refused() {
    let mut foreign = current_body(7, [8; 32], "dom");
    foreign[4..8].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        decode_then_encode(Document::Current, &seal(&foreign)),
        None,
        "a format version this build does not know"
    );
    let mut bytes = seal(&root_body(None));
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert_eq!(decode_then_encode(Document::Root, &bytes), None);
}

// obligation: I-fuzz-3
#[test]
fn hostile_counts_and_lengths_are_refused_without_allocating_for_them() {
    // a count of 2^32-1 files with no bytes behind it, a blob longer than the document, a string that is not UTF-8
    let mut many = head(b"SPGM");
    le32(&mut many, u32::MAX);
    let mut long_blob = head(b"SPGC");
    le64(&mut long_blob, 1);
    long_blob.extend_from_slice(&[0; 32]);
    le32(&mut long_blob, u32::MAX);
    let mut not_utf8 = head(b"SPGC");
    le64(&mut not_utf8, 1);
    not_utf8.extend_from_slice(&[0; 32]);
    blob(&mut not_utf8, &[0xff, 0xfe]);
    for (document, body) in [
        (Document::Manifest, many),
        (Document::Current, long_blob),
        (Document::Current, not_utf8),
    ] {
        assert_eq!(
            decode_then_encode(document, &seal(&body)),
            None,
            "{document:?}"
        );
    }
}

// obligation: I-fuzz-3
#[test]
fn damaged_documents_never_panic_the_decoders() {
    // every prefix and every single-byte change of each valid document, with the trailer repaired and not repaired
    let valid = [
        (Document::Current, current_body(7, [8; 32], "dom")),
        (Document::Root, root_body(Some([1; 32]))),
        (
            Document::Manifest,
            manifest_body(&["gen-1/a"], &["gen-0/x"]),
        ),
        (Document::Verified, verified_body()),
    ];
    for (document, body) in valid {
        let sealed = seal(&body);
        for cut in 0..sealed.len() {
            let _ = decode_then_encode(document, &sealed[..cut]);
            let _ = decode_then_encode(document, &seal(&body[..cut.min(body.len())]));
        }
        for at in 0..body.len() {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut changed = body.clone();
                changed[at] ^= flip;
                let _ = decode_then_encode(document, &seal(&changed));
                let mut broken = sealed.clone();
                broken[at] ^= flip;
                let _ = decode_then_encode(document, &broken);
            }
        }
    }
}

// obligation: I-fuzz-2
#[test]
fn the_manifest_the_fuzz_target_builds_is_the_hand_written_layout_and_decodes_exactly_when_ascending()
 {
    let add = |path: &str| (path.to_owned(), 100u64, [3u8; 32]);
    let tomb = |path: &str| path.to_owned();
    let built = |adds: &[&str], tombs: &[&str]| {
        let adds: Vec<_> = adds.iter().map(|p| add(p)).collect();
        let tombs: Vec<_> = tombs.iter().map(|p| tomb(p)).collect();
        manifest(&adds, &tombs)
    };
    // the builder writes the layout of `manifest_body`, sealed
    assert_eq!(
        built(&["a", "b"], &["c"]),
        seal(&manifest_body(&["a", "b"], &["c"]))
    );
    for (adds, tombs, ascending) in [
        (vec![], vec![], true),
        (vec!["a", "b", "c"], vec!["a", "b"], true),
        (vec!["b", "a"], vec![], false),
        (vec!["a", "a"], vec![], false),
        (vec![], vec!["b", "a"], false),
        (vec![], vec!["a", "a"], false),
        (vec!["a", "b"], vec!["c", "b"], false),
    ] {
        let bytes = built(&adds, &tombs);
        assert_eq!(
            decode_then_encode(Document::Manifest, &bytes).is_some(),
            ascending,
            "adds {adds:?}, removals {tombs:?}"
        );
    }
}
