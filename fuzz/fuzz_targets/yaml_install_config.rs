// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Phase 3 fuzz target (`I-g3-1`): strict `serde-saphyr` YAML installation config parser,
//! schema validator, redaction guarantees, and `NodeConfig` renderer (`O111-1`).
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_auth::config::{Endpoint, InstallConfig, SecretRef};

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let text = String::from_utf8_lossy(data);

    // 1. Strict YAML installation config parse + validate + render (must never panic).
    if let Ok(cfg) = InstallConfig::parse_yaml(&text) {
        let _ = cfg.summary();
        let _ = format!("{cfg:?}");
        if cfg.validate().is_ok() {
            let _ = cfg.render_node_configs();
        }
    }

    // 2. Redacted SecretRef & Endpoint helpers over arbitrary strings.
    let sr = SecretRef::new(text.as_ref());
    let _ = sr.is_valid();
    let _ = sr.file_path();
    let _ = format!("{sr:?}");
    let ep = Endpoint::new(text.as_ref());
    let _ = ep.redacted();
    let _ = format!("{ep:?}");
});
