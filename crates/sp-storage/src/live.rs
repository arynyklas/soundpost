//! Live subscriptions: a real apply subscription of committed rows (contract C05; rows `C05-3`, `C05-9`, `O97-1`,
//! `O99-1`, `D12-3`).
//!
//! A [`Feed`] is woken by the owner when it publishes a view, reads the committed rows it has not delivered from the
//! published view (the window or the sealed segments, whichever holds them now) and hands them out in pages. Rows, gaps,
//! freshness faults and revocation are different items; end of stream is the absence of an item.

use core::time::Duration;

use sp_model::{Cause, Ctx, Cursor, Fault, Id, Signal};

use crate::scan::{Binding, Page, Selector};

/// What a subscription follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscribeRequest {
    pub projects: Vec<Id>,
    pub signal: Signal,
    pub selectors: Vec<Selector>,
    /// Where to resume in each group (a group with no cursor starts at its tail).
    pub after: Vec<Cursor>,
}

/// How far a subscriber is behind the tail of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub group: Id,
    /// The last commit the subscriber is through.
    pub delivered: u64,
    /// The last commit of the group.
    pub tail: u64,
    pub lag_commits: u64,
    pub lag_age: Duration,
}

/// A range of commits the subscriber skipped: `from..=to` of `group`, exactly, announced before the stream goes on at
/// the live tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    pub group: Id,
    pub from: u64,
    pub to: u64,
    pub progress: Progress,
}

/// A page of the rows of committed entries, with the cursors that say which commits it covers.
#[derive(Clone, Copy, Debug)]
pub struct ChangePage<'a> {
    pub page: Page<'a>,
    /// The cursor of the first and of the last row of the page.
    pub first: Cursor,
    pub last: Cursor,
    /// Every row of the group up to and including this commit has been delivered once this page is.
    pub through: Cursor,
    pub progress: Progress,
}

/// What a feed hands out.
#[derive(Debug)]
pub enum FeedItem<'a> {
    Rows(ChangePage<'a>),
    Gap(Gap),
    /// A group cannot be read fresh (it latched): rows may be missing until it serves again.
    Stale(Fault),
    /// The scope's visibility ended (a project it follows was denied, or its policy epoch is behind): final.
    Revoked,
}

/// A live subscription.
pub struct Feed {
    id: u64,
    binding: Binding,
}

impl Feed {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The next item, waiting for one as long as `ctx` allows; `None` is the end of the stream.
    pub fn next_item(&mut self, ctx: &Ctx) -> Result<Option<FeedItem<'_>>, Fault> {
        let _ = ctx;
        Err(Fault::from(Cause::Unsupported))
    }
}
