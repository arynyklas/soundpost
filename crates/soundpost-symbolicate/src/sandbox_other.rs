// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed sandbox stub for non-Linux targets.

use sp_artifacts::symbolicate::ProbeKind;

pub fn install_sandbox() -> Result<(), String> {
    Err("linux seccomp sandbox unavailable on this platform".to_owned())
}

pub fn probe_operation(_kind: ProbeKind) -> bool {
    false
}

pub fn stage_exec(_probe: bool) -> i32 {
    71
}
