//! The window: the rows of the commands applied since the last cut, as an immutable, persistent chain (design section
//! 7.1; decision D110: "segments are built at apply": the window is the apply product).
//!
//! A [`Row`] holds the small fields an index needs and the **locator** of the WAL frame that carries the batch, never
//! the record itself: a read goes to the frame (off the owner loop) and a cut reads the frames of the new commands.
//! [`Window::push`] makes a new window that shares everything with the old one, so publishing a view costs the size of
//! the new rows, not of the window, and a reader holding an older window sees exactly what it saw.

use std::sync::Arc;

use sp_model::{Id, Signal};

use crate::wal::Locator;

/// One record of an applied batch, as the window indexes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub org: Id,
    pub project: Id,
    pub kind: Signal,
    pub owner_key: Arc<[u8]>,
    pub time_ns: i64,
    /// The index of the entry: the cursor the receipt names.
    pub index: u64,
    pub batch: Id,
    /// The source of the batch and its source class (what a reader's permission for the row is judged against, ruling
    /// R-28).
    pub source: Id,
    pub source_class: u8,
    /// The WAL frame that holds the batch.
    pub locator: Locator,
    /// The ordinal of the record within the batch.
    pub record: u16,
}

/// An immutable chain of chunks of rows, oldest first.
#[derive(Clone, Debug, Default)]
pub struct Window {
    chain: Option<Arc<Link>>,
    len: usize,
}

#[derive(Debug)]
struct Link {
    rows: Vec<Row>,
    prev: Option<Arc<Link>>,
}

impl Drop for Link {
    /// Drops the chain behind this link without recursion: a window of many cohorts must not overflow the stack.
    fn drop(&mut self) {
        let mut next = self.prev.take();
        while let Some(link) = next {
            match Arc::try_unwrap(link) {
                Ok(mut owned) => next = owned.prev.take(),
                // Another window still holds the rest of the chain.
                Err(_) => break,
            }
        }
    }
}

impl Window {
    /// A window with no row.
    pub fn empty() -> Window {
        Window::default()
    }

    /// This window with `rows` (of one cohort) after its own; the old window is unchanged.
    #[must_use]
    pub fn push(&self, rows: Vec<Row>) -> Window {
        if rows.is_empty() {
            return self.clone();
        }
        let len = self.len + rows.len();
        Window {
            chain: Some(Arc::new(Link {
                rows,
                prev: self.chain.clone(),
            })),
            len,
        }
    }

    /// The number of rows.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Every row, oldest first.
    pub fn rows(&self) -> Vec<&Row> {
        let mut links = Vec::new();
        let mut at = self.chain.as_deref();
        while let Some(link) = at {
            links.push(link);
            at = link.prev.as_deref();
        }
        links.reverse();
        links
            .into_iter()
            .flat_map(|link| link.rows.iter())
            .collect()
    }

    /// The window without the rows of the entries up to and including `cut`: what is left after a cut sealed them.
    #[must_use]
    pub fn after(&self, cut: u64) -> Window {
        let kept: Vec<Row> = self
            .rows()
            .into_iter()
            .filter(|row| row.index > cut)
            .cloned()
            .collect();
        Window::empty().push(kept)
    }
}
