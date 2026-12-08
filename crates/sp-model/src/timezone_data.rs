// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Embedded bytes of the pinned Go 1.24.5 `zoneinfo.zip` archive (`O68-1`).
//!
//! This file holds only the immutable static byte slice and contains zero executable logic.
//! It is the sole exempt file of `sp-model` in `xtask/src/lint_seams.rs` so that
//! `crates/sp-model/src/timezone.rs` stays 100% scanned for ambient I/O seams.

pub(crate) const ZONEINFO_ZIP: &[u8] =
    include_bytes!("../../../third_party/timezone/go124/zoneinfo.zip");
