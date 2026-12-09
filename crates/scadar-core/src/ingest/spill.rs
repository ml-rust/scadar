use crate::error::{CoreError, CoreResult};

/// Durable overflow store for critical ingest items, consumed strictly in FIFO order.
///
/// Implementors map their own failures to [`CoreError::CriticalSpillFailed`].
pub trait CriticalSpill<T> {
    /// Append `item` at the back.
    fn append(&mut self, item: &T) -> CoreResult<()>;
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
