//! Which rows a scope may read (design section 4; row `C05-12`; controller ruling R-28).
//!
//! A row is read under the permission that names its signal, on the row's project:
//!
//! * a profile chunk needs `profiles.read`, a replay chunk `replay.read`;
//! * a row of a `restricted_raw` source ([`sp_model::SourceClass::RestrictedRaw`]) of any other signal needs
//!   `telemetry.read` **and** `raw.read` **and** the reader grant of its named source: restricted raw read permission is
//!   additional to telemetry read (design section 5), and each of the three missing hides the row;
//! * every other row needs `telemetry.read`.
//!
//! No permission implies another. The source is identified by its source ID (the storage seam names it by the lower-case
//! hex of the ID until the source policy registry of Phase 3 supplies names). Everything a read hands out or counts (rows,
//! progress, lag, gaps, watermarks) is judged here, so that a scope never sees a trace of what it may not read.

use sp_auth::{Permission, Scope, SourceName};
use sp_model::{Id, Signal, SourceClass};

/// The permissions of one reader, asked row by row.
#[derive(Clone, Debug)]
pub(crate) struct Reader {
    scope: Scope,
}

impl Reader {
    pub(crate) fn new(scope: &Scope) -> Reader {
        Reader {
            scope: scope.clone(),
        }
    }

    /// Whether some row of `signal` of `project` may be readable by the scope: every row of a signal needs the permission
    /// that names it (`telemetry.read` also for a restricted-raw row).
    pub(crate) fn may_read_any(&self, project: Id, signal: Signal) -> bool {
        self.scope.allows(project, naming(signal))
    }

    /// Whether the scope may read this row: of `signal`, of `project`, of a batch of the source class code `source_class`
    /// from `source`.
    pub(crate) fn may_read(
        &self,
        project: Id,
        signal: Signal,
        source_class: u8,
        source: Id,
    ) -> bool {
        if !self.scope.allows(project, naming(signal)) {
            return false;
        }
        let restricted = !matches!(signal, Signal::ProfileChunk | Signal::ReplayChunk)
            && SourceClass::from_code(source_class) == Some(SourceClass::RestrictedRaw);
        !restricted
            || SourceName::new(&source.to_string())
                .is_ok_and(|name| self.scope.allows_source(project, &name))
    }
}

/// The permission that names a signal.
fn naming(signal: Signal) -> Permission {
    match signal {
        Signal::ProfileChunk => Permission::ProfilesRead,
        Signal::ReplayChunk => Permission::ReplayRead,
        _ => Permission::TelemetryRead,
    }
}
