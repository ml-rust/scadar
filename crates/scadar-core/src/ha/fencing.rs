use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Monotonic fencing-term guard protecting southbound PLC write paths against stale leaders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FencingGuard {
    highest_seen_term: u64,
}

impl FencingGuard {
    /// Create a new [`FencingGuard`] initialized with `highest_seen_term = 0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest_seen_term: 0,
        }
    }

    /// Return the highest monotonic leadership term observed so far.
    #[must_use]
    pub const fn highest_seen_term(&self) -> u64 {
        self.highest_seen_term
    }

    /// Record an observed leadership term, advancing `highest_seen_term` monotonically.
    pub fn observe_term(&mut self, term: u64) {
        self.highest_seen_term = self.highest_seen_term.max(term);
    }

    /// Validate a write tagged with `token_term`, rejecting terms `< highest_seen_term`
    /// with [`CoreError::StaleFencingToken`] and advancing `highest_seen_term` on valid writes.
    pub fn validate_write(&mut self, token_term: u64) -> CoreResult<()> {
        self.check_write(token_term)?;
        self.highest_seen_term = token_term;
        Ok(())
    }

    /// Check a write tagged with `token_term` without advancing `highest_seen_term`.
    ///
    /// Same rule as [`FencingGuard::validate_write`].
    pub fn check_write(&self, token_term: u64) -> CoreResult<()> {
        if token_term < self.highest_seen_term {
            return Err(CoreError::StaleFencingToken {
                token_term,
                highest_seen_term: self.highest_seen_term,
            });
        }
        Ok(())
    }
}
