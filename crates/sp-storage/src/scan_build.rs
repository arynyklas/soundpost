//! Building the rows of a read from pinned views: which rows match (from the window and the indexes of the sealed
//! segments, without touching a record), and the column pages of the rows picked (a read by locator or by segment row,
//! off the owner loop, verified, decoded).
//!
//! Shared by the scan ([`crate::scan`]) and the live feed ([`crate::live`]); neither holds a lock while it reads or
//! decodes: a [`PinnedGroup`] is an `Arc` of an immutable [`View`] and the [`RecordSource`] of its group.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sp_model::{Cause, Cursor, Fault, Id, Payload, Record, Signal, Value};

use crate::access::Reader;
use crate::codec::decode_page;
use crate::deny::DenySet;
use crate::entry::decode_batch;
use crate::scan::{Bodies, ColumnValues, Loss, Page, ReadEnv, RowId, Selector};
use crate::segment::{SegRow, decode_row, is_paged_encoding};
use crate::view::{RecordSource, View};
use crate::wal::Locator;

/// The most rows one read selects before it reads any: more is a request that is too large by itself (`too_large`).
pub const MAX_CANDIDATES: usize = 1 << 19;

/// The most selectors a request carries.
pub const MAX_SELECTORS: usize = 64;

/// One group's applied view, pinned for a read.
pub(crate) struct PinnedGroup {
    /// The group's place in the engine's list of open groups.
    pub read_ix: usize,
    pub view: Arc<View>,
}

/// What a read selects.
pub(crate) struct Query {
    pub org: Id,
    /// The projects of the request the reader may read rows of the signal in.
    pub projects: BTreeSet<Id>,
    pub reader: Reader,
    pub signal: Signal,
    /// The `[start, end)` range of the row's time (`None`: every time).
    pub time: Option<(i64, i64)>,
    pub selectors: Vec<Selector>,
}

impl Query {
    fn in_time(&self, time_ns: i64) -> bool {
        self.time
            .is_none_or(|(start, end)| start <= time_ns && time_ns < end)
    }

    fn matches(&self, owner_key: &[u8]) -> bool {
        self.selectors.is_empty()
            || self.selectors.iter().any(|s| match s {
                Selector::OwnerKey(key) => owner_key == key.as_slice(),
                Selector::OwnerKeyPrefix(prefix) => owner_key.starts_with(prefix),
            })
    }
}

/// Where the record of a selected row is.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Src {
    /// A row of a sealed segment: the segment and the entry of its index.
    Segment { segment: u32, entry: u32 },
    /// A record of the batch in a WAL frame.
    Window { locator: Locator },
}

/// A row a read selected: enough to order it and to find its record, never the record itself.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Candidate {
    pub time_ns: i64,
    /// The pinned group the row is in (an index into the read's [`PinnedGroup`]s).
    pub pin: u16,
    pub index: u64,
    pub ordinal: u16,
    pub project: Id,
    pub src: Src,
}

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

fn too_large() -> Fault {
    Fault::from(Cause::TooLarge)
}

/// The rows of `pins` that `query` selects with an entry index in `(after, through]` (`None`: every entry), unordered,
/// appended to `out`. Only metadata is looked at: the window rows and the indexes of the sealed segments.
pub(crate) fn select(
    pins: &[PinnedGroup],
    pin_range: std::ops::Range<usize>,
    query: &Query,
    entries: Option<(u64, u64)>,
    out: &mut Vec<Candidate>,
) -> Result<(), Fault> {
    let in_entries =
        |index: u64| entries.is_none_or(|(after, through)| after < index && index <= through);
    for pin_ix in pin_range {
        let view = &pins[pin_ix].view;
        let pin = u16::try_from(pin_ix).map_err(|_| too_large())?;
        for (segment_ix, segment) in view.segments.segments.iter().enumerate() {
            let h = &segment.header;
            if h.org != query.org
                || !query.projects.contains(&h.project)
                || h.kind != query.signal
                || entries.is_some_and(|(after, through)| {
                    h.last_index <= after || h.first_index > through
                })
                || query
                    .time
                    .is_some_and(|(start, end)| h.max_time_ns < start || h.min_time_ns >= end)
            {
                continue;
            }
            for (entry_ix, entry) in segment.index.iter().enumerate() {
                // the key is the org, the project, the kind, the owner key and the time (eight bytes, big endian)
                let key = &entry.key;
                if key.len() < 41
                    || !in_entries(entry.index)
                    || !query
                        .reader
                        .may_read(h.project, h.kind, h.source_class, entry.source)
                {
                    continue;
                }
                let split = key.len() - 8;
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&key[split..]);
                let time_ns = i64::from_be_bytes(raw);
                if !query.in_time(time_ns) || !query.matches(&key[33..split]) {
                    continue;
                }
                out.push(Candidate {
                    time_ns,
                    pin,
                    index: entry.index,
                    ordinal: entry.record_no,
                    project: h.project,
                    src: Src::Segment {
                        segment: u32::try_from(segment_ix).map_err(|_| too_large())?,
                        entry: u32::try_from(entry_ix).map_err(|_| too_large())?,
                    },
                });
                if out.len() > MAX_CANDIDATES {
                    return Err(too_large());
                }
            }
        }
        for row in view.window.rows() {
            if row.org != query.org
                || row.kind != query.signal
                || !query.projects.contains(&row.project)
                || !query
                    .reader
                    .may_read(row.project, row.kind, row.source_class, row.source)
                || !in_entries(row.index)
                || !query.in_time(row.time_ns)
                || !query.matches(&row.owner_key)
            {
                continue;
            }
            out.push(Candidate {
                time_ns: row.time_ns,
                pin,
                index: row.index,
                ordinal: row.record,
                project: row.project,
                src: Src::Window {
                    locator: row.locator,
                },
            });
            if out.len() > MAX_CANDIDATES {
                return Err(too_large());
            }
        }
    }
    Ok(())
}

/// The order of a scan: by time, then by group, entry and ordinal (the order of apply within a group).
pub(crate) fn order(candidates: &mut [Candidate]) {
    candidates.sort_unstable_by_key(|c| (c.time_ns, c.pin, c.index, c.ordinal));
}

/// The columns of one page, reused from page to page: a page borrows them until the next call.
#[derive(Default)]
pub(crate) struct PageBuf {
    ids: Vec<RowId>,
    times: Vec<i64>,
    projects: Vec<Id>,
    retain: Vec<u64>,
    samples: Vec<Value>,
    ends: Vec<usize>,
    bytes: Vec<u8>,
    bodies: bool,
    expired: u32,
}

impl PageBuf {
    pub fn clear(&mut self) {
        self.ids.clear();
        self.times.clear();
        self.projects.clear();
        self.retain.clear();
        self.samples.clear();
        self.ends.clear();
        self.bytes.clear();
        self.expired = 0;
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn first(&self) -> Option<Cursor> {
        self.ids.first().map(|id| id.cursor)
    }

    pub fn last(&self) -> Option<Cursor> {
        self.ids.last().map(|id| id.cursor)
    }
    /// Keeps the rows `kept` names, in order, and records how many rows were dropped for retention.
    pub fn apply_mask(&mut self, kept: &[bool], lost: u32) {
        self.expired = lost;
        if kept.iter().all(|k| *k) {
            return;
        }
        fn keep<T>(column: &mut Vec<T>, kept: &[bool]) {
            let mut at = 0;
            column.retain(|_| {
                at += 1;
                kept[at - 1]
            });
        }
        keep(&mut self.ids, kept);
        keep(&mut self.times, kept);
        keep(&mut self.projects, kept);
        keep(&mut self.retain, kept);
        if self.bodies {
            let (mut bytes, mut ends) = (Vec::new(), Vec::new());
            let mut start = 0;
            for (i, end) in self.ends.iter().enumerate() {
                if kept[i] {
                    bytes.extend_from_slice(&self.bytes[start..*end]);
                    ends.push(bytes.len());
                }
                start = *end;
            }
            self.bytes = bytes;
            self.ends = ends;
        } else {
            keep(&mut self.samples, kept);
        }
    }
    /// Which rows of the page may be handed over, judged against `sets` (the deny sets of one snapshot) and `now_ns`
    /// (the wall clock of the handoff), and how many were dropped for retention. A row a deny set hides is dropped and
    /// never counted; a row past its retention deadline that nothing hides is counted as lost.
    pub fn mask(
        &self,
        sets: &[Arc<DenySet>],
        org: Id,
        signal: Signal,
        now_ns: u64,
    ) -> (Vec<bool>, u32) {
        let mut lost = 0u32;
        let kept = (0..self.ids.len())
            .map(|i| {
                if sets
                    .iter()
                    .any(|s| s.hides(org, self.projects[i], signal, self.times[i]))
                {
                    false
                } else if self.retain[i] <= now_ns {
                    lost += 1;
                    false
                } else {
                    true
                }
            })
            .collect();
        (kept, lost)
    }

    /// The page the columns make.
    pub fn page(&self) -> Page<'_> {
        Page::new(
            &self.ids,
            &self.times,
            if self.bodies {
                ColumnValues::Bodies(Bodies::new(&self.ends, &self.bytes))
            } else {
                ColumnValues::Samples(&self.samples)
            },
            Loss {
                expired_rows: self.expired,
            },
        )
    }

    fn push(&mut self, candidate: &Candidate, group: Id, record: &Record) -> Result<(), Fault> {
        match &record.payload {
            Payload::Sample(value) => {
                if self.bodies {
                    return Err(corrupt());
                }
                self.samples.push(value.clone());
            }
            Payload::Body(body) => {
                if !self.bodies {
                    return Err(corrupt());
                }
                self.bytes.extend_from_slice(body);
                self.ends.push(self.bytes.len());
            }
        }
        self.ids.push(RowId {
            cursor: Cursor {
                group,
                index: candidate.index,
            },
            ordinal: candidate.ordinal,
        });
        self.times.push(record.time_ns);
        self.projects.push(candidate.project);
        self.retain.push(record.retain_until_ns);
        Ok(())
    }

    /// A buffer for a read of `signal`: metric pages hold samples, the others bodies.
    pub fn for_signal(signal: Signal) -> PageBuf {
        PageBuf {
            bodies: signal != Signal::Metric,
            ..PageBuf::default()
        }
    }
}

/// A read of a view whose files an erasure replaced is the retryable `stale`, whatever the files answered (a file the
/// erasure removed is not corruption, and one it kept is not read through an old view).
fn judged<T>(source: &dyn RecordSource, view: &View, read: Result<T, Fault>) -> Result<T, Fault> {
    if source.era() != view.era {
        return Err(Fault::from(Cause::ReadBehind));
    }
    read
}

/// Reads and decodes the records of `picks` into `buf` (cleared first), charging the bytes read to `bytes`. Nothing is
/// filtered here: retention and the deny sets are judged at the handoff ([`PageBuf::mask`]). A frame, a row or a record
/// that is missing, does not verify or does not say what the view's index says is `corrupt`, never an empty page.
pub(crate) fn fill(
    env: &ReadEnv,
    reader: u64,
    pins: &[PinnedGroup],
    picks: &[Candidate],
    buf: &mut PageBuf,
    bytes: &mut u64,
) -> Result<(), Fault> {
    buf.clear();
    let mut frames: BTreeMap<(u16, Locator), sp_model::NormalizedBatch> = BTreeMap::new();
    let mut pages: BTreeMap<(u16, u32, u64), Vec<SegRow>> = BTreeMap::new();
    for pick in picks {
        let pinned = &pins[usize::from(pick.pin)];
        let group = pinned.view.group;
        let source: &dyn RecordSource = &*env.groups[pinned.read_ix].source;
        match pick.src {
            Src::Window { locator } => {
                let key = (pick.pin, locator);
                if let std::collections::btree_map::Entry::Vacant(slot) = frames.entry(key) {
                    let payload = judged(source, &pinned.view, source.frame(&locator))?;
                    *bytes += payload.len() as u64;
                    env.hooks
                        .fire(crate::scan::ReadSite::Decode { scan: reader });
                    slot.insert(decode_batch(&payload)?);
                }
                let record = frames[&key]
                    .records
                    .get(usize::from(pick.ordinal))
                    .ok_or_else(corrupt)?;
                if record.time_ns != pick.time_ns {
                    return Err(corrupt());
                }
                buf.push(pick, group, record)?;
            }
            Src::Segment { segment, entry } => {
                let seg_idx = segment;
                let segment = pinned
                    .view
                    .segments
                    .segments
                    .get(segment as usize)
                    .ok_or_else(corrupt)?;
                let index = segment.index.get(entry as usize).ok_or_else(corrupt)?;
                if is_paged_encoding(segment.header.encoding) {
                    let page_key = (pick.pin, seg_idx, index.offset);
                    if let std::collections::btree_map::Entry::Vacant(slot) = pages.entry(page_key)
                    {
                        let raw = judged(
                            source,
                            &pinned.view,
                            source.segment_bytes(&segment.path, index.offset, index.len),
                        )?;
                        *bytes += raw.len() as u64;
                        env.hooks
                            .fire(crate::scan::ReadSite::Decode { scan: reader });
                        let (ph, decoded) = decode_page(&raw)?;
                        if ph.kind != segment.header.kind {
                            return Err(corrupt());
                        }
                        slot.insert(decoded);
                    }
                    let row = pages[&page_key]
                        .get(index.row_in_page as usize)
                        .ok_or_else(corrupt)?;
                    if row.index != pick.index
                        || row.record_no != pick.ordinal
                        || row.record.time_ns != pick.time_ns
                    {
                        return Err(corrupt());
                    }
                    buf.push(pick, group, &row.record)?;
                } else {
                    let raw = judged(
                        source,
                        &pinned.view,
                        source.segment_bytes(&segment.path, index.offset, index.len),
                    )?;
                    *bytes += raw.len() as u64;
                    env.hooks
                        .fire(crate::scan::ReadSite::Decode { scan: reader });
                    let row = decode_row(&raw)?;
                    if row.index != pick.index
                        || row.record_no != pick.ordinal
                        || row.record.time_ns != pick.time_ns
                    {
                        return Err(corrupt());
                    }
                    buf.push(pick, group, &row.record)?;
                }
            }
        }
    }
    Ok(())
}

/// What a scope may read of the entries of one view, judged against the deny sets of one snapshot: the entries (the
/// commits) that hold a row of a project it may read that no deny hides. Progress, gaps and lag are made of these and
/// of nothing else; the physical traversal of a group is a separate, internal cursor.
pub(crate) struct Survey {
    /// The visible commits above `after`, in order.
    pub above: BTreeSet<u64>,
    /// The newest visible commit in `(floor, after]` (`None`: there is none).
    pub below: Option<u64>,
}

/// Calls `note` with the entry index of every row of `view` that the reader of `query` may read (the permission that
/// names its signal, ruling R-28) among the projects of `query`, that no set of `sets` hides, among the entries above
/// `above` (a row is `hidden` by a denied project or range, row `D12-3`). With `narrow` only the rows the query itself
/// selects count: those of its signal that its selectors match (row `C05-13`).
fn for_each_visible(
    view: &View,
    query: &Query,
    narrow: bool,
    sets: &[Arc<DenySet>],
    above: u64,
    mut note: impl FnMut(u64),
) {
    let org = query.org;
    let hidden = |project: Id, kind: Signal, time_ns: i64| {
        sets.iter().any(|s| s.hides(org, project, kind, time_ns))
    };
    let counts = |kind: Signal, owner_key: &[u8]| {
        !narrow || (kind == query.signal && query.matches(owner_key))
    };
    for segment in &view.segments.segments {
        let h = &segment.header;
        if h.org != org || !query.projects.contains(&h.project) || h.last_index <= above {
            continue;
        }
        for entry in &segment.index {
            let key = &entry.key;
            if key.len() < 41
                || entry.index <= above
                || !query
                    .reader
                    .may_read(h.project, h.kind, h.source_class, entry.source)
                || !counts(h.kind, &key[33..key.len() - 8])
            {
                continue;
            }
            // the key ends with the time of the row (eight bytes, big endian)
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&key[key.len() - 8..]);
            if !hidden(h.project, h.kind, i64::from_be_bytes(raw)) {
                note(entry.index);
            }
        }
    }
    for row in view.window.rows() {
        if row.org == org
            && row.index > above
            && query.projects.contains(&row.project)
            && query
                .reader
                .may_read(row.project, row.kind, row.source_class, row.source)
            && counts(row.kind, &row.owner_key)
            && !hidden(row.project, row.kind, row.time_ns)
        {
            note(row.index);
        }
    }
}

/// The last entry of `view` that holds a row of a project of `query` that its reader may read (of any signal it may
/// read) and no set hides, or `None`: the progress of what a scope may read, never of the traffic it may not (what
/// watermarks are made of).
pub(crate) fn visible_last(view: &View, query: &Query, sets: &[Arc<DenySet>]) -> Option<u64> {
    let mut last = None;
    for_each_visible(view, query, false, sets, 0, |index| {
        last = last.max(Some(index));
    });
    last
}

/// The visible commits of `view` above `after`, and the newest one in `(floor, after]` (what a live feed's progress, lag
/// and gaps are made of). A query with selectors counts only the rows it selects.
pub(crate) fn survey(
    view: &View,
    query: &Query,
    sets: &[Arc<DenySet>],
    floor: u64,
    after: u64,
) -> Survey {
    let mut out = Survey {
        above: BTreeSet::new(),
        below: None,
    };
    for_each_visible(
        view,
        query,
        !query.selectors.is_empty(),
        sets,
        floor,
        |index| {
            if index > after {
                out.above.insert(index);
            } else {
                out.below = out.below.max(Some(index));
            }
        },
    );
    out
}
