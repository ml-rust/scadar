//! Link state shared between a push driver's background thread and its `poll`, and the
//! grace and loss bookkeeping `poll` derives from it.

use std::sync::{Arc, Mutex, PoisonError};

/// Session or link state shared with the driver.
#[derive(Debug, Default)]
pub(crate) struct Link {
    /// Link active and receiving.
    pub up: bool,
    /// Links lost since start; a change between polls is a loss even if already back up.
    pub losses: u64,
    /// Last failure text.
    pub reason: String,
}

/// Shared link handle.
pub(crate) type SharedLink = Arc<Mutex<Link>>;

/// Update the link under its lock, recovering a poisoned lock.
pub(crate) fn with_link<R>(link: &SharedLink, f: impl FnOnce(&mut Link) -> R) -> R {
    let mut guard = link.lock().unwrap_or_else(PoisonError::into_inner);
    f(&mut guard)
}

/// Mark the link down with `reason`, counting a loss when it was up.
pub(crate) fn mark_down(link: &SharedLink, reason: String) {
    with_link(link, |l| {
        if l.up {
            l.losses = l.losses.saturating_add(1);
        }
        l.up = false;
        l.reason = reason;
    });
}

/// What `poll` should report for the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkView {
    /// Up with no loss since the last poll: apply received values.
    Up,
    /// Not up yet, within the start grace: report nothing.
    Grace,
    /// Down, or lost and restored since the last poll: report comm loss.
    Down {
        /// The link is up again after a loss between polls.
        restored: bool,
        /// Last failure text.
        reason: String,
    },
}

/// Poll-side bookkeeping of a [`SharedLink`]: the start grace and losses already seen.
#[derive(Debug)]
pub(crate) struct LinkWatch {
    grace_ms: u64,
    started_ms: Option<u64>,
    ever_up: bool,
    seen_losses: u64,
}

impl LinkWatch {
    /// Watch with `grace_ms` of silence allowed before the first link comes up.
    pub(crate) const fn new(grace_ms: u64) -> Self {
        Self {
            grace_ms,
            started_ms: None,
            ever_up: false,
            seen_losses: 0,
        }
    }

    /// Read the link at `now_ms`.
    pub(crate) fn observe(&mut self, link: &SharedLink, now_ms: u64) -> LinkView {
        let started = *self.started_ms.get_or_insert(now_ms);
        let (up, losses, reason) = with_link(link, |l| (l.up, l.losses, l.reason.clone()));
        let lost_between = losses != self.seen_losses;
        self.seen_losses = losses;
        if up && !lost_between {
            self.ever_up = true;
            return LinkView::Up;
        }
        if !self.ever_up && !lost_between && now_ms.saturating_sub(started) < self.grace_ms {
            return LinkView::Grace;
        }
        LinkView::Down {
            restored: up,
            reason,
        }
    }
}
