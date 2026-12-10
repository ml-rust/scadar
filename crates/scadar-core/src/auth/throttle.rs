//! Remote login backoff: the schedule shared by local accounts and the bounded failure
//! table of directory users, who have no [`UserRecord`](super::UserRecord) to hold it.

use std::collections::BTreeMap;

use super::config::AuthConfig;
use crate::error::{CoreError, CoreResult};

/// Largest doubling applied to the base backoff.
const MAX_BACKOFF_SHIFT: u32 = 30;

/// Directory users tracked at once by [`DirectoryThrottle::default`].
pub const DEFAULT_DIRECTORY_THROTTLE_CAPACITY: usize = 4_096;

/// End of the lockout after `failures` consecutive failed remote logins at `now_ms`, or
/// `None` while the grace attempts of `config` are not spent. Each further failure doubles
/// the base backoff, up to its maximum.
pub(super) fn backoff_until(failures: u32, config: &AuthConfig, now_ms: i64) -> Option<i64> {
    if failures <= config.remote_grace_attempts {
        return None;
    }
    let shift = failures
        .saturating_sub(config.remote_grace_attempts)
        .saturating_sub(1)
        .min(MAX_BACKOFF_SHIFT);
    let factor = 1_i64 << shift;
    let backoff_ms = config
        .remote_base_backoff_ms
        .saturating_mul(factor)
        .min(config.remote_max_backoff_ms);
    Some(now_ms.saturating_add(backoff_ms))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    failures: u32,
    locked_until_ms: Option<i64>,
    last_ms: i64,
}

/// Remote login backoff of directory users (`ldap:<username>`), keyed by actor, with the
/// same schedule as local accounts.
///
/// Holds at most `capacity` users. A failure for a new user when full evicts, among users
/// not locked out, the one with the fewest failures (the oldest on a tie); a locked user
/// goes only when every user is locked, the one whose lockout ends first. A flood of
/// invented names can neither grow the table, nor reset a user close to lockout while
/// single-failure names remain, nor free a user still serving a lockout.
///
/// [`reserve`](Self::reserve) charges an attempt before the directory is contacted, so
/// parallel attempts cannot overrun the grace attempts; [`release`](Self::release) undoes
/// it when the attempt turns out not to be a guess, and [`confirm`](Self::confirm) restarts
/// the lockout from the moment a slow attempt is known to have failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryThrottle {
    entries: BTreeMap<String, Entry>,
    capacity: usize,
}

impl Default for DirectoryThrottle {
    fn default() -> Self {
        Self::new(DEFAULT_DIRECTORY_THROTTLE_CAPACITY)
    }
}

impl DirectoryThrottle {
    /// Empty table holding at most `capacity` users, at least one.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity: capacity.max(1),
        }
    }

    /// Users currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no user is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Failures counted for `actor`, reservations in flight included; 0 when untracked.
    #[must_use]
    pub fn failures(&self, actor: &str) -> u32 {
        self.entries.get(actor).map_or(0, |e| e.failures)
    }

    /// Check that `actor` may try a remote login at `now_ms`.
    ///
    /// # Errors
    ///
    /// [`CoreError::RemoteAccountLocked`] while its lockout runs; callers facing the network
    /// must answer it like [`CoreError::InvalidCredentials`].
    pub fn check(&self, actor: &str, now_ms: i64) -> CoreResult<()> {
        match self.entries.get(actor).and_then(|e| e.locked_until_ms) {
            Some(until) if now_ms < until => Err(CoreError::RemoteAccountLocked {
                username: actor.to_owned(),
                locked_until_ms: until,
                retry_after_ms: until.saturating_sub(now_ms),
            }),
            _ => Ok(()),
        }
    }

    /// Count one failed remote login of `actor` at `now_ms` under the backoff of `config`.
    pub fn note_failure(&mut self, actor: &str, config: &AuthConfig, now_ms: i64) {
        if !self.entries.contains_key(actor) && self.entries.len() >= self.capacity {
            self.evict(now_ms);
        }
        let entry = self.entries.entry(actor.to_owned()).or_insert(Entry {
            failures: 0,
            locked_until_ms: None,
            last_ms: now_ms,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_ms = now_ms;
        if let Some(until) = backoff_until(entry.failures, config, now_ms) {
            entry.locked_until_ms = Some(until);
        }
    }

    /// Check `actor` at `now_ms` and, when allowed, charge one failed attempt at once: an
    /// attempt in flight counts as failed until [`release`](Self::release) or
    /// [`note_success`](Self::note_success).
    ///
    /// # Errors
    ///
    /// [`CoreError::RemoteAccountLocked`] while its lockout runs; nothing is charged.
    pub fn reserve(&mut self, actor: &str, config: &AuthConfig, now_ms: i64) -> CoreResult<()> {
        self.check(actor, now_ms)?;
        self.note_failure(actor, config, now_ms);
        Ok(())
    }

    /// Confirm at `now_ms` that a [`reserve`](Self::reserve)d attempt of `actor` was a failed
    /// guess: the lockout its failures earn under `config` runs from `now_ms`, never ending
    /// earlier than already set, so a directory exchange slower than the backoff cannot let
    /// the lockout expire before the failure is known.
    pub fn confirm(&mut self, actor: &str, config: &AuthConfig, now_ms: i64) {
        let Some(entry) = self.entries.get_mut(actor) else {
            return;
        };
        entry.last_ms = entry.last_ms.max(now_ms);
        if let Some(until) = backoff_until(entry.failures, config, now_ms) {
            entry.locked_until_ms = Some(entry.locked_until_ms.map_or(until, |u| u.max(until)));
        }
    }

    /// Undo one [`reserve`](Self::reserve) of `actor` whose attempt was not a guess at the
    /// credentials. A lockout started by that reservation is lifted once the failures are
    /// back within the grace attempts of `config`.
    pub fn release(&mut self, actor: &str, config: &AuthConfig) {
        let Some(entry) = self.entries.get_mut(actor) else {
            return;
        };
        entry.failures = entry.failures.saturating_sub(1);
        if entry.failures == 0 {
            self.entries.remove(actor);
        } else if entry.failures <= config.remote_grace_attempts {
            entry.locked_until_ms = None;
        }
    }

    /// Forget the failures of `actor` after a successful login.
    pub fn note_success(&mut self, actor: &str) {
        self.entries.remove(actor);
    }

    /// Drop one user to make room: among users not locked out, the fewest failures, then
    /// the oldest; when all are locked, the lockout that ends first.
    fn evict(&mut self, now_ms: i64) {
        let unlocked = self
            .entries
            .iter()
            .filter(|(_, e)| e.locked_until_ms.is_none_or(|until| until <= now_ms))
            .min_by_key(|(_, e)| (e.failures, e.last_ms))
            .map(|(k, _)| k.clone());
        let victim = unlocked.or_else(|| {
            self.entries
                .iter()
                .min_by_key(|(_, e)| e.locked_until_ms.unwrap_or(i64::MIN))
                .map(|(k, _)| k.clone())
        });
        if let Some(victim) = victim {
            self.entries.remove(&victim);
        }
    }
}
