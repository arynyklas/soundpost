//! The guard of an erasure's physical removal (design section 12, "legal holds"; row `O110-4`).
//!
//! An erasure makes the deny logical at once and replaces the files that held the erased rows; the superseded files are
//! then removed. The caller owns the policy that can say *not yet* (a legal hold, a backup that is being taken from the
//! files, a drill): it passes an [`EraseGuard`], which is asked about every superseded file before the file is removed.
//! A veto keeps the file's bytes where they are and the report names the file as held, with the reason; the next
//! erasure (or reclamation) asks again.

use crate::residual::FileClass;

/// Decides whether a superseded file may be removed now.
pub trait EraseGuard: Send + Sync {
    /// `Some(reason)` keeps `path` (relative to the write domain's directory, of class `class`) where it is and reports
    /// it held; `None` lets the removal go on.
    fn veto(&self, path: &str, class: FileClass) -> Option<String>;
}

/// The guard that never vetoes.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoGuard;

impl EraseGuard for NoGuard {
    fn veto(&self, _path: &str, _class: FileClass) -> Option<String> {
        None
    }
}
