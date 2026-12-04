//! Typed sealed page codecs (design §7.3; Task 2.20; obligation `D7.3-2`).
//!
//! A sealed page (`SPPG`, format version 1) encodes a batch of [`crate::segment::SegRow`]s of one
//! segment key as typed columns:
//!
//! * [`dict`]: deterministic dictionary-coded safe byte strings (`owner_key`, `batch`/`source` IDs,
//!   and optionally repeated non-metric bodies);
//! * [`delta`]: overflow-safe zigzag delta / delta-of-delta + block bit-packed signed timestamps
//!   (`i64`), unsigned counters/indexes (`u64`), and bit-exact IEEE-754 floats (`u64` bits via XOR
//!   block bit-packing, preserving every NaN payload, `-0.0` vs `+0.0`, and the Prometheus stale
//!   marker `0x7ff0_0000_0000_0002`);
//! * [`zstd`]: optional RFC 8878 Zstandard compression/decompression (`ruzstd`, pure Rust, MIT)
//!   applied after typed column encoding, with strict window and decoded-size bounds against
//!   decompression bombs;
//! * [`page`]: full typed page envelope (`SPPG` v1) covering every [`sp_model::Signal`],
//!   [`sp_model::Payload`], [`sp_model::Value`], and integer/float [`sp_model::NativeHistogram`]
//!   flavor without narrowing precision.

pub mod delta;
pub mod dict;
pub mod page;
pub mod zstd;

pub use page::{
    DEFAULT_PAGE_ROWS, MAX_PAGE_ROWS, PAGE_HEADER_LEN, PAGE_MAGIC, PAGE_VERSION, PageCompression,
    PageHeader, decode_page, decode_page_header, encode_page,
};
