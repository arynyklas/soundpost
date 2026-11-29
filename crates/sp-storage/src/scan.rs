//! Scans on pinned immutable views (contract C05; rows `C05-1`, `C05-2`, `C05-4`, `C05-8`, `D7.3-3`, `D4-6`,
//! `O109-9`).
//!
//! A [`Scan`] pins the applied view of every open group (an `Arc` of an immutable [`crate::view::View`], never a lock
//! guard), selects what the scope may read, and hands out column [`Page`]s that borrow from the scan until the next
//! call. Every page is checked against the published deny epoch and the scope's policy epoch at the moment of its
//! handoff, after it was built.

use core::time::Duration;

use sp_auth::{PolicyEpoch, VisibilityFingerprint};
use sp_model::{Cause, Ctx, Cursor, Fault, Id, Signal, Value};

/// The bounds of the read side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadLimits {
    /// The scan slot pool (`MaxConcurrent x MaxProjects`, ruling R-9).
    pub scan_slots: usize,
    /// The live-subscription slot pool.
    pub live_slots: usize,
    /// How long a scan may keep its pin before the next page is a typed fault.
    pub pin_max_age: Duration,
    /// How many bytes a scan may read through its pin (and charge for the rows it selected).
    pub pin_max_bytes: u64,
    /// Rows in a page.
    pub page_rows: usize,
    /// A live subscriber more than this many commits behind a group skips to the tail with an announced gap.
    pub lag_commits: u64,
    /// A live subscriber behind for longer than this skips to the tail with an announced gap.
    pub lag_age: Duration,
}

impl Default for ReadLimits {
    fn default() -> ReadLimits {
        ReadLimits {
            scan_slots: crate::slots::SCAN_SLOTS,
            live_slots: crate::slots::LIVE_SLOTS,
            pin_max_age: Duration::from_secs(60),
            pin_max_bytes: 256 << 20,
            page_rows: 1024,
            lag_commits: 4096,
            lag_age: Duration::from_secs(30),
        }
    }
}

/// Where a test may stop a read (feature `testing`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadSite {
    /// A scan decodes a frame or a segment row.
    Decode { scan: u64 },
    /// A scan built a page and has not handed it over yet.
    BeforeHandoff { scan: u64 },
    /// A feed built a page and has not handed it over yet.
    FeedBeforeHandoff { feed: u64 },
    /// A receipt lookup read the receipt and has not answered yet.
    ReceiptRead { slot: u16 },
}

/// A hook called at a [`ReadSite`] on the thread of the read.
pub type ReadHook = std::sync::Arc<dyn Fn(ReadSite) + Send + Sync>;

/// Which rows of the projects a request selects: by the owner key of the record. A row is selected when any selector
/// matches it; no selector selects every row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    OwnerKey(Vec<u8>),
    OwnerKeyPrefix(Vec<u8>),
}

/// The cursors a read must reach before it starts (read-your-ACK).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadFence {
    pub min: Vec<Cursor>,
    /// Serve what the view holds when a cursor is not reached in time, with the watermarks saying where it stands.
    pub allow_partial: bool,
}

/// A raw scan of `[start_ns, end_ns)` of one signal in some projects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanRequest {
    pub projects: Vec<Id>,
    pub signal: Signal,
    pub start_ns: i64,
    pub end_ns: i64,
    pub selectors: Vec<Selector>,
    pub fence: ReadFence,
}

/// The identity of a row: the cursor of its entry and its ordinal in the batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RowId {
    pub cursor: Cursor,
    pub ordinal: u16,
}

/// What the organization, the visibility and the policy epoch of a scope were when a reusable state was made for it
/// (a pinned scan, a feed): every handoff checks the current policy epoch against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub org: Id,
    pub fingerprint: VisibilityFingerprint,
    pub policy_epoch: PolicyEpoch,
}

/// What a page could not carry: rows past their retention deadline that were not delivered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Loss {
    pub expired_rows: u32,
}

/// The bodies of a page of a signal other than metrics, in row order.
#[derive(Clone, Copy, Debug)]
pub struct Bodies<'a> {
    ends: &'a [usize],
    bytes: &'a [u8],
}

impl<'a> Bodies<'a> {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The body of row `i`.
    pub fn get(&self, i: usize) -> Option<&'a [u8]> {
        let end = *self.ends.get(i)?;
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        self.bytes.get(start..end)
    }
}

/// The value column of a page.
#[derive(Clone, Copy, Debug)]
pub enum ColumnValues<'a> {
    Samples(&'a [Value]),
    Bodies(Bodies<'a>),
}

/// An immutable column page: row IDs, times, values and loss metadata, borrowed from the scan that built it until the
/// next call on that scan.
#[derive(Clone, Copy, Debug)]
pub struct Page<'a> {
    row_ids: &'a [RowId],
    times: &'a [i64],
    values: ColumnValues<'a>,
    loss: Loss,
}

impl<'a> Page<'a> {
    pub fn len(&self) -> usize {
        self.row_ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.row_ids.is_empty()
    }

    pub fn row_ids(&self) -> &'a [RowId] {
        self.row_ids
    }

    pub fn times(&self) -> &'a [i64] {
        self.times
    }

    pub fn values(&self) -> ColumnValues<'a> {
        self.values
    }

    pub fn loss(&self) -> Loss {
        self.loss
    }
}

/// A scan: a pin on the applied views of the groups and the rows it selected.
pub struct Scan {
    id: u64,
    binding: Binding,
    watermarks: Vec<Cursor>,
}

impl Scan {
    /// The number the read hooks name this scan by.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The organization, visibility fingerprint and policy epoch this scan is bound to.
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The cursors the pinned views cover, restricted to what the scope may read: none for a scope that holds no grant
    /// on any selected project.
    pub fn watermarks(&self) -> &[Cursor] {
        &self.watermarks
    }

    /// Whether the scan still holds its pin (it lets go at the end of the rows, on a fault and when dropped).
    pub fn is_pinned(&self) -> bool {
        false
    }

    /// The next page, `None` at the exhaustion of the rows. A page is never empty.
    pub fn next_page(&mut self, ctx: &Ctx) -> Result<Option<Page<'_>>, Fault> {
        let _ = ctx;
        Err(Fault::from(Cause::Unsupported))
    }
}
