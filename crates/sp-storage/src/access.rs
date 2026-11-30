//! Which rows a scope may read (design section 4; row `C05-12`; controller ruling R-28).
//!
//! A row is read under the permission that names its signal, on the row's project:
//!
//! * a profile chunk needs `profiles.read`, a replay chunk `replay.read`;
//! * a row of the restricted-raw source class ([`sp_model::SOURCE_CLASS_RESTRICTED_RAW`]) of any other signal needs
//!   `raw.read` together with the reader grant of its named source, and `telemetry.read` opens none of them;
//! * every other row needs `telemetry.read`.
//!
//! No permission implies another. The storage seam names a restricted source by the lower-case hex of its source ID until
//! the source policy registry of Phase 3 supplies names. Everything a read hands out or counts (rows, progress, lag,
//! gaps, watermarks) is judged here, so that a scope never sees a trace of what it may not read.

use sp_auth::{Permission, Scope, SourceName};
use sp_model::{Id, SOURCE_CLASS_RESTRICTED_RAW, Signal};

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

    /// Whether some row of `signal` of `project` may be readable by the scope: the permission that names the signal, or,
    /// for the signals a restricted-raw source can write, a reader grant of some restricted source.
    pub(crate) fn may_read_any(&self, project: Id, signal: Signal) -> bool {
        match signal {
            Signal::ProfileChunk => self.scope.allows(project, Permission::ProfilesRead),
            Signal::ReplayChunk => self.scope.allows(project, Permission::ReplayRead),
            _ => {
                self.scope.allows(project, Permission::TelemetryRead)
                    || self.scope.allows_any_source(project)
            }
        }
    }

    /// Whether the scope may read this row: of `signal`, of `project`, of a batch of the source class `source_class` from
    /// `source`.
    pub(crate) fn may_read(
        &self,
        project: Id,
        signal: Signal,
        source_class: u8,
        source: Id,
    ) -> bool {
        match signal {
            Signal::ProfileChunk => self.scope.allows(project, Permission::ProfilesRead),
            Signal::ReplayChunk => self.scope.allows(project, Permission::ReplayRead),
            _ if source_class == SOURCE_CLASS_RESTRICTED_RAW => {
                SourceName::new(&source.to_string())
                    .is_ok_and(|name| self.scope.allows_source(project, &name))
            }
            _ => self.scope.allows(project, Permission::TelemetryRead),
        }
    }
}
