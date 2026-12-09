use super::flush::SpillFlush;
use crate::error::{CoreError, CoreResult};

/// Durable overflow store for critical ingest items, consumed strictly in FIFO order.
///
/// Implementors map their own failures to [`CoreError::CriticalSpillFailed`].
pub trait CriticalSpill<T> {
    /// Append `item` at the back.
    fn append(&mut self, item: &T) -> CoreResult<()>;
    /// Append `items` at the back in order; returns the refused items by index.
    ///
    /// Each refused item is skipped with its cause, as [`Self::append`] would refuse it;
    /// the others keep their relative order. An implementor that can defer its sync
    /// writes every accepted item with one write and leaves the sync owed by its sync
    /// policy to [`Self::take_flush`]. The default appends one item at a time with
    /// [`Self::append`].
    fn append_batch(&mut self, items: &[T]) -> Vec<(usize, CoreError)> {
        items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| self.append(item).err().map(|e| (index, e)))
            .collect()
    }
    /// Take the sync owed for frames written but not yet flushed, if any.
    ///
    /// Run the returned [`SpillFlush`] after releasing any lock guarding the spill. The
    /// default returns `None`: every write is already durable when it returns.
    fn take_flush(&mut self) -> Option<SpillFlush> {
        None
    }
    /// Return a copy of the front item without removing it.
    fn peek_front(&mut self) -> CoreResult<Option<T>>;
    /// Return copies of up to `max` front items in FIFO order without removing them.
    ///
    /// The default returns at most the front item; override it to let a batch claim read
    /// deeper into the spill.
    fn peek_front_n(&mut self, max: usize) -> CoreResult<Vec<T>> {
        if max == 0 {
            return Ok(Vec::new());
        }
        Ok(self.peek_front()?.into_iter().collect())
    }
    /// Store `items` ahead of every stored item, keeping their order; all or nothing.
    ///
    /// On success the spill replays `items` first, then the items it held before. On error
    /// the spill is unchanged. The default accepts only an empty `items`; a spill that can
    /// replace its contents atomically overrides it.
    fn prepend_batch(&mut self, items: &[T]) -> CoreResult<()> {
        if items.is_empty() {
            return Ok(());
        }
        Err(CoreError::CriticalSpillFailed {
            reason: "spill cannot store items ahead of its contents".to_owned(),
        })
    }
    /// Remove the front item after it was consumed.
    fn ack_front(&mut self) -> CoreResult<()>;
    /// Number of stored items.
    fn len(&self) -> usize;
    /// True when no items are stored.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Spill that stores nothing: every append is refused loudly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoSpill;

impl<T> CriticalSpill<T> for NoSpill {
    fn append(&mut self, _item: &T) -> CoreResult<()> {
        Err(CoreError::CriticalSpillFailed {
            reason: "no critical spill configured".to_owned(),
        })
    }

    fn peek_front(&mut self) -> CoreResult<Option<T>> {
        Ok(None)
    }

    fn ack_front(&mut self) -> CoreResult<()> {
        Ok(())
    }

    fn len(&self) -> usize {
        0
    }
}
