//! The raw document codecs of the generation layer: `CURRENT`, the root, a manifest segment and the verified-set record,
//! for the fuzz targets and their regression tests (feature `testing`, never a product edge).
//!
//! Every document ends with the SHA-256 of everything before it, so a fuzzer that mutates a body is stopped by the
//! trailer before the field decoders run. [`seal`] puts the trailer on, and [`decode_then_encode`] decodes and encodes
//! again, so a target can assert the two properties of a sound codec: a decode never panics, and a document that
//! decodes is the canonical encoding of what it decoded to (no second byte string decodes to the same fields).

use super::{
    ManifestBody, RootBody, SealedFile, VerifiedSet, decode_current, decode_manifest, decode_root,
    encode_current, encode_manifest, encode_root, sha,
};

/// The documents of the layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Document {
    /// `CURRENT`: the live generation, the digest of its root and the domain.
    Current,
    /// `root-<n>`: the generation root.
    Root,
    /// `gen-<n>/MANIFEST`: a manifest segment.
    Manifest,
    /// `VERIFIED`: the verified-set record.
    Verified,
}

/// `body` followed by the SHA-256 of `body`, the trailer every document carries.
pub fn seal(body: &[u8]) -> Vec<u8> {
    let mut out = body.to_vec();
    out.extend_from_slice(&sha(body));
    out
}

/// Decodes `bytes` as `document`: `None` when it does not decode, and when it does the bytes of the document encoded
/// again from the fields it decoded to.
pub fn decode_then_encode(document: Document, bytes: &[u8]) -> Option<Vec<u8>> {
    match document {
        Document::Current => {
            let (generation, digest, domain) = decode_current(bytes).ok()?;
            Some(encode_current(generation, &digest, &domain))
        }
        Document::Root => {
            let root: RootBody = decode_root(bytes)?;
            Some(encode_root(&root))
        }
        Document::Manifest => {
            let ManifestBody { adds, tombs } = decode_manifest(bytes)?;
            Some(encode_manifest(&adds, &tombs))
        }
        Document::Verified => Some(VerifiedSet::decode(bytes).ok()?.encode()),
    }
}

/// The bytes of a manifest segment that adds `adds` (path, length, digest) and removes `tombs`, in the order given: not
/// sorted, not made unique, so a target can build the documents a decoder must refuse (the lists of a manifest are
/// strictly ascending by path).
pub fn manifest(adds: &[(String, u64, [u8; 32])], tombs: &[String]) -> Vec<u8> {
    let adds: Vec<SealedFile> = adds
        .iter()
        .map(|(path, len, digest)| SealedFile {
            path: path.clone(),
            len: *len,
            digest: *digest,
        })
        .collect();
    encode_manifest(&adds, tombs)
}
