use crate::error::{CoreError, CoreResult};

/// Durable overflow store for critical ingest items, consumed strictly in FIFO order.
///
/// Implementors map their own failures to [`CoreError::CriticalSpillFailed`].
pub trait CriticalSpill<T> {
    /// Append `item` at the back.
    fn append(&mut self, item: &T) -> CoreResult<()>;
    /// Return a copy of the front item without removing it.
    fn peek_front(&mut self) -> CoreResult<Option<T>>;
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
