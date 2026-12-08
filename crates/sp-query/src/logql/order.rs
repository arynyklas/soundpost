// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Bounded O(limit) k-way log ordering and merge (`O22-1`, `D8-4`, `R00-3`).

use std::cmp::Ordering;

use sp_model::{Cause, Cursor, Fault};

use crate::logql::ast::PipelineResult;
use crate::logql::labels::{entry_bytes, label_string, metric_stream_hash_bytes, metric_xxh64};
use crate::syntax::QueryError;
use crate::value::{Account, EvalResult, inherit_metadata};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogOrder {
    Forward,
    Backward,
}

/// Iterator over pipelined log entries with watermark/partial metadata and explicit memory ownership.
pub trait EntryIterator {
    fn next_entry(&mut self) -> Result<Option<PipelineResult>, QueryError>;
    fn watermarks(&self) -> Vec<Cursor>;
    fn partial(&self) -> bool;
    fn close(&mut self) -> Result<(), QueryError>;
}

#[derive(Clone)]
pub(crate) struct OrderedLog {
    pub result: PipelineResult,
    pub stream_hash: u64,
    pub labels: String,
    pub index: i64,
    pub seq: u64,
}

pub struct OrderedLogs<'a> {
    pub(crate) rows: Vec<OrderedLog>,
    at: usize,
    metadata: EvalResult,
    account: &'a dyn Account,
    index_bytes: i64,
    closed: bool,
    pub(crate) truncated: bool,
}

impl<'a> OrderedLogs<'a> {
    fn discard(&mut self, row: OrderedLog) {
        self.account.release(row.result.bytes + row.index);
        self.index_bytes -= row.index;
        self.truncated = true;
    }
}

impl<'a> Drop for OrderedLogs<'a> {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl<'a> EntryIterator for OrderedLogs<'a> {
    fn next_entry(&mut self) -> Result<Option<PipelineResult>, QueryError> {
        if let Err(e) = self.account.check() {
            let _ = self.close();
            return Err(QueryError::Fault(e));
        }
        if self.closed || self.at >= self.rows.len() {
            let _ = self.close();
            return Ok(None);
        }
        let r = std::mem::take(&mut self.rows[self.at].result);
        self.at += 1;
        Ok(Some(r))
    }

    fn watermarks(&self) -> Vec<Cursor> {
        self.metadata.watermarks.clone()
    }

    fn partial(&self) -> bool {
        self.metadata.partial
    }

    fn close(&mut self) -> Result<(), QueryError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        for j in self.at..self.rows.len() {
            self.account.release(self.rows[j].result.bytes);
        }
        self.account.release(self.index_bytes);
        self.index_bytes = 0;
        self.rows.clear();
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LogBound {
    pub units: u64,
    pub per_row: bool,
}

impl LogBound {
    fn bounded(self) -> bool {
        self.units != u64::MAX
    }

    fn cost(self, r: &PipelineResult) -> u64 {
        if self.per_row {
            1
        } else {
            r.entry.multiplicity
        }
    }
}

/// Merges unsorted entry iterators into the first `limit` entries (counting multiplicity),
/// bounding retained memory to O(limit) via a binary max-heap (`O22-1`).
pub fn merge_logs<'a>(
    inputs: &mut [Box<dyn EntryIterator + 'a>],
    order: LogOrder,
    limit: u64,
    account: &'a dyn Account,
) -> Result<OrderedLogs<'a>, QueryError> {
    merge_bounded(
        inputs,
        order,
        LogBound {
            units: limit,
            per_row: false,
        },
        account,
        true,
    )
}

pub(crate) fn ordered_before(order: LogOrder, left: &OrderedLog, right: &OrderedLog) -> bool {
    let lt = left.result.entry.timestamp;
    let rt = right.result.entry.timestamp;
    if lt != rt {
        return match order {
            LogOrder::Backward => lt > rt,
            LogOrder::Forward => lt < rt,
        };
    }
    if left.stream_hash != 0 && right.stream_hash != 0 {
        if left.stream_hash != right.stream_hash {
            return left.stream_hash < right.stream_hash;
        }
        let d = match order {
            LogOrder::Backward => right.labels.cmp(&left.labels),
            LogOrder::Forward => left.labels.cmp(&right.labels),
        };
        if d != Ordering::Equal {
            return d == Ordering::Less;
        }
    } else {
        let d = left.labels.cmp(&right.labels);
        if d != Ordering::Equal {
            return d == Ordering::Less;
        }
    }
    let c = compare_log_encounter(&left.result, &right.result);
    if c != Ordering::Equal {
        return c == Ordering::Less;
    }
    left.seq < right.seq
}

fn compare_log_encounter(a: &PipelineResult, b: &PipelineResult) -> Ordering {
    a.entry
        .id
        .as_bytes()
        .cmp(b.entry.id.as_bytes())
        .then_with(|| a.entry.source.as_bytes().cmp(b.entry.source.as_bytes()))
        .then_with(|| a.entry.line.cmp(&b.entry.line))
}

/// Binary max-heap where root is the latest row in `order` (cheapest to evict).
fn heap_push(rows: &mut Vec<OrderedLog>, order: LogOrder, row: OrderedLog) {
    rows.push(row);
    let mut i = rows.len() - 1;
    while i > 0 {
        let p = (i - 1) / 2;
        if !ordered_before(order, &rows[p], &rows[i]) {
            break;
        }
        rows.swap(p, i);
        i = p;
    }
}

fn heap_pop_latest(rows: &mut Vec<OrderedLog>, order: LogOrder) -> OrderedLog {
    let latest = rows.swap_remove(0);
    let mut i = 0;
    loop {
        let mut c = 2 * i + 1;
        if c >= rows.len() {
            break;
        }
        if c + 1 < rows.len() && ordered_before(order, &rows[c], &rows[c + 1]) {
            c += 1;
        }
        if !ordered_before(order, &rows[i], &rows[c]) {
            break;
        }
        rows.swap(i, c);
        i = c;
    }
    latest
}

pub(crate) fn merge_bounded<'a>(
    inputs: &mut [Box<dyn EntryIterator + 'a>],
    order: LogOrder,
    bound: LogBound,
    account: &'a dyn Account,
    stream_hash: bool,
) -> Result<OrderedLogs<'a>, QueryError> {
    let mut m = OrderedLogs {
        rows: Vec::new(),
        at: 0,
        metadata: EvalResult::default(),
        account,
        index_bytes: 0,
        closed: false,
        truncated: false,
    };

    let res: Result<(), QueryError> = (|| {
        let mut hash_buf = Vec::new();
        let mut kept: u64 = 0;
        let mut seq: u64 = 0;
        for input in inputs.iter_mut() {
            loop {
                account.check()?;
                let Some(mut r) = input.next_entry()? else {
                    break;
                };
                if !r.retained {
                    account.release(r.bytes);
                    continue;
                }
                if r.entry.multiplicity == 0 {
                    account.release(r.bytes);
                    return Err(QueryError::Fault(Fault::from(Cause::Corrupt)));
                }
                if bound.units == 0 {
                    account.release(r.bytes);
                    m.truncated = true;
                    continue;
                }
                if r.bytes == 0 {
                    r.bytes = entry_bytes(&r.entry) + (r.labels.len() as i64) * 64 + 128;
                    account.reserve(r.bytes)?;
                }
                let labels = label_string(&r.labels);
                let mut scratch = 1024i64 + labels.len() as i64;
                for l in &r.original_stream_labels {
                    scratch += (l.name.len() + l.value.len() + 2) as i64;
                }
                if let Err(e) = account.reserve(scratch) {
                    account.release(r.bytes);
                    return Err(QueryError::Fault(e));
                }
                m.index_bytes += scratch;
                let hash = if stream_hash && !r.original_stream_labels.is_empty() {
                    metric_stream_hash_bytes(&mut hash_buf, &r.original_stream_labels);
                    metric_xxh64(&hash_buf)
                } else {
                    0
                };
                let cost_units = bound.cost(&r);
                let row = OrderedLog {
                    result: r,
                    stream_hash: hash,
                    labels,
                    index: scratch,
                    seq,
                };
                seq += 1;

                if !bound.bounded() {
                    m.rows.push(row);
                    continue;
                }
                if !m.rows.is_empty()
                    && kept >= bound.units
                    && !ordered_before(order, &row, &m.rows[0])
                {
                    m.discard(row);
                    continue;
                }
                heap_push(&mut m.rows, order, row);
                kept = kept.saturating_add(cost_units);
                while !m.rows.is_empty() {
                    let c = bound.cost(&m.rows[0].result);
                    if kept < c || kept - c < bound.units {
                        break;
                    }
                    let latest = heap_pop_latest(&mut m.rows, order);
                    kept -= c;
                    m.discard(latest);
                }
            }
            let meta = EvalResult {
                watermarks: input.watermarks(),
                partial: input.partial(),
                ..EvalResult::default()
            };
            inherit_metadata(&mut m.metadata, &[&meta]);
        }

        m.rows.sort_by(|a, b| {
            if ordered_before(order, a, b) {
                Ordering::Less
            } else if ordered_before(order, b, a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        account.check()?;

        if !bound.per_row {
            let mut left = bound.units;
            let mut keep = 0usize;
            while keep < m.rows.len() && left > 0 {
                let r = &mut m.rows[keep].result;
                let n = r.entry.multiplicity;
                if n > left {
                    r.entry.multiplicity = left;
                    left = 0;
                } else {
                    left -= n;
                }
                keep += 1;
            }
            for j in keep..m.rows.len() {
                account.release(m.rows[j].result.bytes);
                m.index_bytes -= m.rows[j].index;
                account.release(m.rows[j].index);
                m.truncated = true;
            }
            m.rows.truncate(keep);
        }
        Ok(())
    })();

    let mut close_err = None;
    for input in inputs.iter_mut() {
        if let Err(e) = input.close()
            && close_err.is_none()
        {
            close_err = Some(e);
        }
    }
    if let Err(e) = res {
        let _ = m.close();
        return Err(e);
    }
    if let Some(e) = close_err {
        let _ = m.close();
        return Err(e);
    }
    Ok(m)
}
