use std::fmt;

use crate::error::CoreResult;

/// Deferred sync of data a spill has written but not yet flushed to stable storage.
///
/// Returned by [`super::CriticalSpill::take_flush`] so the caller can run the slow sync
/// after releasing any lock that guards the spill. Run it before treating the written
/// items as durable.
#[must_use = "run the flush before treating the written items as durable"]
pub struct SpillFlush {
    run: Box<dyn FnOnce() -> CoreResult<()> + Send>,
}

impl SpillFlush {
    /// Wrap the sync work.
    pub fn new(run: impl FnOnce() -> CoreResult<()> + Send + 'static) -> Self {
        Self { run: Box::new(run) }
    }

    /// Flush the written data; may block for as long as the disk takes.
    ///
    /// # Errors
    ///
    /// The spill's sync failure, as [`crate::CoreError::CriticalSpillFailed`].
    pub fn run(self) -> CoreResult<()> {
        (self.run)()
    }
}

impl fmt::Debug for SpillFlush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpillFlush").finish_non_exhaustive()
    }
}
