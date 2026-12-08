//! Applied views: the immutable state readers see (plan, Review Focus 5: "readers get immutable applied views, never a
//! lock guard").
//!
//! A [`View`] is the window and the sealed segments as of one applied cut. The owner publishes a new one into the
//! [`ViewCell`] after every apply cohort (`ViewPublished`) and after every cut; a reader takes an `Arc` of the current
//! one and keeps it as long as it likes, so a publish never waits for a reader and a reader never sees half of a
//! cohort. Records are fetched through a [`RecordSource`] (the owner's worker pool, never the owner loop).
//!
//! The only way to read a view in a production build is a scan or a live feed ([`crate::scan`], [`crate::live`]): both
//! hand data and progress over through [`crate::handoff::deliver`] and take their cursors from the scope's own receipts
//! and fences. The per-series [`ViewHandle`] of the early engine tests (feature `testing`) delivers through the same
//! path; it is not part of the production API, and neither is the wait for a raw group cursor that hands it out.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};

use sp_model::{Cause, Fault, Id};

use crate::live::FeedWake;
use crate::segment::SegmentSet;
use crate::wal::Locator;
use crate::window::Window;

/// The applied state of one group at one cut.
#[derive(Clone, Debug)]
pub struct View {
    pub group: Id,
    /// The index of the last entry the view covers.
    pub cut: u64,
    pub window: Window,
    pub segments: Arc<SegmentSet>,
    /// The file generation of the files the view's rows are read from (the WAL's and the metadata's: an erasure starts
    /// the next one). A read of a view whose era is not the source's is the retryable `stale`, never an old file.
    pub era: u64,
}

/// The published view of a group.
pub struct ViewCell {
    current: Mutex<Arc<View>>,
    changed: Condvar,
    /// The live feeds to wake when a view is published, with the position of this group in each.
    feeds: Mutex<Vec<(Weak<FeedWake>, usize)>>,
}

impl ViewCell {
    pub fn new(view: View) -> ViewCell {
        ViewCell {
            current: Mutex::new(Arc::new(view)),
            changed: Condvar::new(),
            feeds: Mutex::new(Vec::new()),
        }
    }

    /// Publishes `view`: readers that ask from now on see it, and the live feeds are woken (the owner's step: a feed's
    /// lock is taken for a few instructions and nothing waits).
    pub fn publish(&self, view: View) {
        let cut = view.cut;
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(view);
        self.changed.notify_all();
        self.feeds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(feed, ix)| match feed.upgrade() {
                Some(feed) => {
                    feed.notify(*ix, cut);
                    true
                }
                None => false,
            });
    }

    /// Registers a live feed (its group `ix`) and returns the cut it starts from. A publish after the registration
    /// wakes the feed; one before it is in the cut returned.
    pub(crate) fn subscribe(&self, feed: &Arc<FeedWake>, ix: usize) -> u64 {
        let mut feeds = self.feeds.lock().unwrap_or_else(PoisonError::into_inner);
        let cut = self.current().cut;
        feeds.push((Arc::downgrade(feed), ix));
        cut
    }

    /// The published view.
    pub fn current(&self) -> Arc<View> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The published view once it covers entry `min`, waiting up to `timeout`; `None` if it never did in time.
    pub fn wait_for(&self, min: u64, timeout: Duration) -> Option<Arc<View>> {
        let guard = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, timeout, |view| view.cut < min)
            .unwrap_or_else(PoisonError::into_inner);
        (guard.cut >= min).then(|| guard.clone())
    }
}

/// PR-5 applied-watermark identity of the control group's published authority view (`D4-8`).
/// Carries no wall-clock or heartbeat contact time: freshness is strictly `(control_group, term, applied_index)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityWatermark {
    pub control_group: Id,
    pub term: u64,
    pub applied_index: u64,
}

/// Immutable snapshot of the control group's applied authority view (PR-5).
/// Published by control apply into [`AuthorityCell`] and consulted by data-group release checks
/// in the same owner step as reply release without waiting on any disk or network I/O.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityView {
    pub watermark: AuthorityWatermark,
    /// Monotonic per-organization published policy epochs.
    pub org_epochs: BTreeMap<Id, u64>,
    /// Organizations closing or retired in control.
    pub closing_orgs: BTreeSet<Id>,
    /// `(org, project)` pairs closing or retired in control.
    pub closing_projects: BTreeSet<(Id, Id)>,
}

/// Shared cell holding the control group's latest published [`AuthorityView`] (PR-5).
///
/// Starts empty (`None`) after a restart or snapshot install until the first control publication,
/// refusing release checks with retryable `stale` ([`Cause::ReadBehind`]).
#[derive(Debug, Default)]
pub struct AuthorityCell {
    current: Mutex<Option<Arc<AuthorityView>>>,
}

impl AuthorityCell {
    /// Creates an unpublished cell (the required startup / post-snapshot-install state, PR-5).
    pub fn empty() -> AuthorityCell {
        AuthorityCell {
            current: Mutex::new(None),
        }
    }

    /// Creates a cell pre-seeded with `view`.
    pub fn with_view(view: AuthorityView) -> AuthorityCell {
        AuthorityCell {
            current: Mutex::new(Some(Arc::new(view))),
        }
    }

    /// Publishes an immutable [`AuthorityView`] snapshot.
    pub fn publish(&self, view: AuthorityView) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(view));
    }

    /// Clears the cell back to unpublished (used on restart or snapshot install).
    pub fn clear(&self) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Reads the currently published authority view without touching disk.
    pub fn current(&self) -> Option<Arc<AuthorityView>> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// PR-5 release check in the owner step: compares the cell's applied watermark against
    /// `required_control_index`, checks closing/retired scopes, and verifies `scope_policy_epoch`.
    /// Returns retryable `stale` ([`Cause::ReadBehind`]) when unpublished or behind the required
    /// control index, and [`Cause::Forbidden`] when the org/project is closing or the epoch is stale.
    pub fn check_release(
        &self,
        required_control_index: u64,
        org: Id,
        project: Id,
        scope_policy_epoch: u64,
    ) -> Result<(), Cause> {
        let Some(view) = self.current() else {
            return Err(Cause::ReadBehind);
        };
        if view.watermark.applied_index < required_control_index {
            return Err(Cause::ReadBehind);
        }
        if view.closing_orgs.contains(&org) || view.closing_projects.contains(&(org, project)) {
            return Err(Cause::Forbidden);
        }
        if view
            .org_epochs
            .get(&org)
            .is_some_and(|&epoch| scope_policy_epoch < epoch)
        {
            return Err(Cause::Forbidden);
        }
        Ok(())
    }
}

/// Where the bytes behind a row come from: the frame of a WAL by locator, or a row of a sealed segment file. An
/// implementation reads off the owner loop (a worker pool) and verifies what it reads.
pub trait RecordSource: Send + Sync {
    /// `Ok` while the domain the records live in serves: not latched, not acknowledged since the source was opened.
    /// Read without the domain's disk mutex (ruling R-21).
    fn gate(&self) -> Result<(), Fault>;
    /// The payload of the WAL frame `at` names.
    fn frame(&self, at: &Locator) -> Result<Vec<u8>, Fault>;
    /// `len` bytes at `offset` of the sealed segment file `path`.
    fn segment_bytes(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>, Fault>;
    /// The file generation the source reads now (an erasure installs the next): a view of another era is read no more.
    fn era(&self) -> u64;
}

#[cfg(feature = "testing")]
pub use legacy::{StoredRecord, ViewHandle};

/// The per-series read of the early engine tests (feature `testing`): a view with the scope of its reader.
#[cfg(feature = "testing")]
mod legacy {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use sp_auth::Scope;
    use sp_model::{Cause, Cursor, Fault, Id, NormalizedBatch, Record, Signal};
    use sp_sim::Clock;

    use super::{RecordSource, View};
    use crate::access::Reader;
    use crate::codec::decode_page;
    use crate::deny::DenyEpoch;
    use crate::entry::decode_batch;
    use crate::segment::{SegRow, decode_row, index_key, is_paged_encoding};
    use crate::wal::Locator;

    /// A record as a read returns it, with the cursor of the entry it was applied at.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StoredRecord {
        pub cursor: Cursor,
        pub batch: Id,
        pub record: Record,
    }

    /// A view with the scope of its reader.
    pub struct ViewHandle {
        view: Arc<View>,
        scope: Scope,
        source: Arc<dyn RecordSource>,
        clock: Arc<dyn Clock + Send + Sync>,
        /// The published deny epoch of **every** open group: the scope and the epoch are judged against all of them, as
        /// a scan does, not only against the group the view is of.
        epochs: Arc<Vec<Arc<DenyEpoch>>>,
    }

    impl ViewHandle {
        pub(crate) fn new(
            view: Arc<View>,
            scope: Scope,
            source: Arc<dyn RecordSource>,
            clock: Arc<dyn Clock + Send + Sync>,
            epochs: Arc<Vec<Arc<DenyEpoch>>>,
        ) -> ViewHandle {
            ViewHandle {
                view,
                scope,
                source,
                clock,
                epochs,
            }
        }

        /// The immutable view this handle holds: its window and its sealed segments, as of its cut (the raw view is not a
        /// read path: it exists for the tests).
        pub fn view(&self) -> &View {
            &self.view
        }

        /// The cursor the view covers (for the tests: a cursor of a whole group is not something a scope is shown).
        pub fn cut(&self) -> Cursor {
            Cursor {
                group: self.view.group,
                index: self.view.cut,
            }
        }

        /// The records of one series of `project` (of the scope's org) of `kind`, oldest entry first, delivered through
        /// the one delivery path ([`crate::handoff::deliver`]): the scope's policy epoch and the published deny epoch of
        /// every group are checked against one snapshot, the rows a denied range hides and the records past their
        /// retention deadline (row `D12-11`) are dropped, and the snapshot is verified still current before anything is
        /// returned. A project the scope may not read as telemetry is not there: the answer is empty, as for a project
        /// that holds nothing; a project retired by a deny is a typed `forbidden`.
        pub fn records(
            &self,
            project: Id,
            kind: Signal,
            owner_key: &[u8],
        ) -> Result<Vec<StoredRecord>, Fault> {
            if !Reader::new(&self.scope).may_read_any(project, kind) {
                self.source.gate()?;
                return Ok(Vec::new());
            }
            let built = self.read(project, kind, owner_key)?;
            let org = self.scope.org();
            let binding = crate::scan::Binding::of(&self.scope);
            crate::handoff::deliver(
                &self.epochs,
                &binding,
                &[project],
                &|| self.source.gate(),
                &|| {
                    if self.source.era() == self.view.era {
                        Ok(())
                    } else {
                        Err(Fault::from(Cause::ReadBehind))
                    }
                },
                &|| {},
                &mut |sets| {
                    let now = self.clock.now_wall().as_nanos();
                    Ok(built
                        .iter()
                        .filter(|r| {
                            r.record.retain_until_ns > now
                                && !sets
                                    .iter()
                                    .any(|s| s.hides(org, project, kind, r.record.time_ns))
                        })
                        .cloned()
                        .collect())
                },
            )
        }

        /// The records of one series as the view holds them, before the delivery path has judged them.
        fn read(
            &self,
            project: Id,
            kind: Signal,
            owner_key: &[u8],
        ) -> Result<Vec<StoredRecord>, Fault> {
            // ruling R-21: the latch and the epoch are checked before the positional reads, which run outside the
            // domain's mutex, and again before anything is returned: a read whose domain latched meanwhile returns nothing
            self.source.gate()?;
            // a view of the files an erasure replaced is not read: the answer is a read on a newer view (`stale`)
            if self.source.era() != self.view.era {
                return Err(Fault::from(Cause::ReadBehind));
            }
            let org = self.scope.org();
            let reader = Reader::new(&self.scope);
            if !reader.may_read_any(project, kind) {
                return Ok(Vec::new());
            }
            let group = self.view.group;
            let mut out: Vec<(u16, StoredRecord)> = Vec::new();

            // The sealed segments: every key of their index begins with the org and the project.
            let wanted = index_key(&org, &project, kind, owner_key, 0);
            let prefix = &wanted[..wanted.len() - 8];
            let mut pages: BTreeMap<(usize, u64), Vec<SegRow>> = BTreeMap::new();
            for (seg_ix, segment) in self.view.segments.segments.iter().enumerate() {
                if segment.header.org != org
                    || segment.header.project != project
                    || segment.header.kind != kind
                {
                    continue;
                }
                for entry in &segment.index {
                    if entry.key.len() != prefix.len() + 8
                        || !entry.key.starts_with(prefix)
                        || !reader.may_read(
                            project,
                            kind,
                            segment.header.source_class,
                            entry.source,
                        )
                    {
                        continue;
                    }
                    let row = if is_paged_encoding(segment.header.encoding) {
                        let page_key = (seg_ix, entry.offset);
                        if let std::collections::btree_map::Entry::Vacant(slot) =
                            pages.entry(page_key)
                        {
                            let bytes = self.source.segment_bytes(
                                &segment.path,
                                entry.offset,
                                entry.len,
                            )?;
                            let (ph, decoded) = decode_page(&bytes)?;
                            if ph.kind != segment.header.kind {
                                return Err(Fault::from(Cause::Corrupt));
                            }
                            slot.insert(decoded);
                        }
                        pages[&page_key]
                            .get(entry.row_in_page as usize)
                            .ok_or_else(|| Fault::from(Cause::Corrupt))?
                            .clone()
                    } else {
                        let bytes =
                            self.source
                                .segment_bytes(&segment.path, entry.offset, entry.len)?;
                        decode_row(&bytes)?
                    };
                    out.push((
                        row.record_no,
                        StoredRecord {
                            cursor: Cursor {
                                group,
                                index: row.index,
                            },
                            batch: row.batch,
                            record: row.record,
                        },
                    ));
                }
            }

            // The window: rows reference WAL frames by locator, read here and not on the owner loop.
            let mut frames: BTreeMap<Locator, NormalizedBatch> = BTreeMap::new();
            for row in self.view.window.rows() {
                if row.org != org
                    || row.project != project
                    || row.kind != kind
                    || *row.owner_key != *owner_key
                    || !reader.may_read(row.project, row.kind, row.source_class, row.source)
                {
                    continue;
                }
                if let std::collections::btree_map::Entry::Vacant(slot) = frames.entry(row.locator)
                {
                    let payload = self.source.frame(&row.locator)?;
                    slot.insert(decode_batch(&payload)?);
                }
                let batch = &frames[&row.locator];
                let record = batch
                    .records
                    .get(usize::from(row.record))
                    .ok_or_else(|| Fault::from(Cause::Corrupt))?;
                out.push((
                    row.record,
                    StoredRecord {
                        cursor: Cursor {
                            group,
                            index: row.index,
                        },
                        batch: row.batch,
                        record: record.clone(),
                    },
                ));
            }

            // Oldest entry first, then record ordinal within an entry (invariant across uncompacted
            // and compacted time-sorted segments).
            out.sort_by_key(|(ord, r)| (r.cursor.index, *ord));
            Ok(out.into_iter().map(|(_, r)| r).collect())
        }
    }
}
