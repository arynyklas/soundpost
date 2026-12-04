// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for the Soundpost production runtime (`sp-app`).

use core::fmt;

use sp_control::store::ControlStoreError;
use sp_httpapi::TlsError;
use sp_model::Fault;

/// Current control-state schema version written to `<data-dir>/SCHEMA_VERSION`.
pub const SCHEMA_VERSION_CURRENT: u8 = 1;
/// Minimum control-state schema version supported by this binary.
pub const SCHEMA_VERSION_MIN: u8 = 1;

/// Errors returned while configuring, opening, or running [`crate::AppCore`].
#[derive(Debug)]
pub enum AppError {
    /// Data directory or TLS private key permissions are accessible to other users.
    InsecureMode,
    /// Data directory is `data/` beside an earlier volume-root layout (`control.db` or `raft/`).
    LegacyVolumeLayout,
    /// Data directory was written by a newer schema format.
    SchemaNewer { observed: u8 },
    /// Data directory uses an older unsupported schema format.
    SchemaOld { observed: u8 },
    /// Configuration or CLI argument validation failure.
    InvalidConfig(String),
    /// TLS configuration or certificate error.
    Tls(TlsError),
    /// Control-plane storage error.
    Control(ControlStoreError),
    /// Core domain/storage fault.
    Fault(Fault),
    /// Filesystem or network I/O error.
    Io(std::io::Error),
    /// Membership socket or cluster step error.
    Membership(String),
}

impl AppError {
    /// Returns the closed `/readyz` reason code if this error is a schema refusal.
    pub fn schema_reason(&self) -> Option<&'static str> {
        match self {
            AppError::SchemaNewer { .. } => Some("schema_newer"),
            AppError::SchemaOld { .. } => Some("schema_old"),
            _ => None,
        }
    }

    /// Returns a bounded safe reason code for single-line operator errors.
    pub fn reason_code(&self) -> &'static str {
        match self {
            AppError::InsecureMode => "insecure_permissions",
            AppError::LegacyVolumeLayout => "legacy_volume_layout",
            AppError::SchemaNewer { .. } => "schema_newer",
            AppError::SchemaOld { .. } => "schema_old",
            AppError::InvalidConfig(_) => "invalid_config",
            AppError::Tls(_) => "tls_error",
            AppError::Control(_) => "control_error",
            AppError::Fault(f) => f.code().as_str(),
            AppError::Io(_) => "io_error",
            AppError::Membership(_) => "membership_error",
        }
    }

    /// Returns a safe single-line operator message that never leaks secrets or raw paths.
    pub fn safe_operator_line(&self) -> String {
        match self {
            AppError::InsecureMode => {
                "soundpost: the data directory or TLS private key is accessible to other users; it must be mode 0700 and the key 0600".to_owned()
            }
            AppError::LegacyVolumeLayout => {
                "soundpost: legacy_volume_layout: the volume root next to this data directory still holds a data directory of the earlier layout; nothing was opened or changed".to_owned()
            }
            AppError::SchemaNewer { observed } => format!(
                "soundpost: schema_newer: the control-state format marker ({observed}) is newer than supported ({SCHEMA_VERSION_MIN}..={SCHEMA_VERSION_CURRENT}); nothing is served and /readyz stays unready"
            ),
            AppError::SchemaOld { observed } => format!(
                "soundpost: schema_old: the control-state format marker ({observed}) is older than supported ({SCHEMA_VERSION_MIN}..={SCHEMA_VERSION_CURRENT}); nothing is served and /readyz stays unready"
            ),
            AppError::InvalidConfig(msg) => format!("soundpost: invalid configuration: {msg}"),
            AppError::Tls(_) => "soundpost: TLS configuration failed".to_owned(),
            AppError::Control(e) => format!("soundpost: control store error: {e}"),
            AppError::Fault(f) => format!("soundpost: storage fault ({})", f.code().as_str()),
            AppError::Io(_) => "soundpost: startup or service I/O failed".to_owned(),
            AppError::Membership(msg) => format!("soundpost: membership failed: {msg}"),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.safe_operator_line())
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        AppError::Io(err)
    }
}

impl From<TlsError> for AppError {
    fn from(err: TlsError) -> Self {
        AppError::Tls(err)
    }
}

impl From<ControlStoreError> for AppError {
    fn from(err: ControlStoreError) -> Self {
        AppError::Control(err)
    }
}

impl From<Fault> for AppError {
    fn from(err: Fault) -> Self {
        AppError::Fault(err)
    }
}
