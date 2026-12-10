//! Live HTTP sessions keyed by a keyed hash of their random token.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use scadar_core::{AuthSession, hmac_sha256};
use zeroize::Zeroizing;

use super::error::HostError;
use crate::http::{ApiError, SessionToken};

/// Random bytes in a session token.
const TOKEN_BYTES: usize = 32;
/// Longest session lifetime, one shift, in milliseconds; inactivity alone only downgrades
/// the session to viewer as the core session rules require.
pub(super) const SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1_000;

/// Fill `buf` from the operating system random source.
pub(super) fn os_random(buf: &mut [u8]) -> Result<(), HostError> {
    getrandom::fill(buf).map_err(|e| HostError::Random(e.to_string()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            if let Some(d) = DIGITS.get(usize::from(nibble)) {
                out.push(char::from(*d));
            }
        }
    }
    out
}

/// One live session: its fixed creation time readable without the session lock, and the
/// session itself behind a per-session lock that serializes operator calls.
struct Entry {
    created_at_ms: i64,
    session: Mutex<AuthSession>,
}

impl Entry {
    fn expired(&self, now: i64) -> bool {
        now.saturating_sub(self.created_at_ms) >= SESSION_TTL_MS
    }

    fn lock(&self) -> MutexGuard<'_, AuthSession> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Bounded table of live sessions; raw tokens are never stored.
///
/// The table lock is held only to find, add, or prune entries; a session's own lock is
/// taken after it is released, so a long engine round-trip on one session never blocks
/// logins or other sessions.
pub(super) struct SessionTable {
    key: Zeroizing<[u8; 32]>,
    sessions: Mutex<BTreeMap<[u8; 32], Arc<Entry>>>,
    max: usize,
}

impl SessionTable {
    /// Empty table holding at most `max` sessions, keyed with a fresh random key.
    pub(super) fn new(max: usize) -> Result<Self, HostError> {
        let mut key = Zeroizing::new([0_u8; 32]);
        os_random(key.as_mut_slice())?;
        Ok(Self {
            key,
            sessions: Mutex::new(BTreeMap::new()),
            max,
        })
    }

    fn id(&self, token: &str) -> [u8; 32] {
        hmac_sha256(self.key.as_slice(), token.as_bytes())
    }

    fn table(&self) -> MutexGuard<'_, BTreeMap<[u8; 32], Arc<Entry>>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Store `session` under a new random token.
    pub(super) fn open(&self, session: AuthSession, now: i64) -> Result<SessionToken, ApiError> {
        let mut raw = Zeroizing::new([0_u8; TOKEN_BYTES]);
        os_random(raw.as_mut_slice()).map_err(|e| ApiError::Unavailable(e.to_string()))?;
        let token = SessionToken::new(hex(raw.as_slice()))?;
        let id = self.id(token.as_str());
        let entry = Arc::new(Entry {
            created_at_ms: session.created_at_ms(),
            session: Mutex::new(session),
        });
        let mut map = self.table();
        map.retain(|_, e| !e.expired(now));
        if map.len() >= self.max {
            return Err(ApiError::Unavailable("session limit reached".into()));
        }
        map.insert(id, entry);
        Ok(token)
    }

    /// Live entry for `token`; an expired one is removed.
    fn entry(&self, token: &SessionToken, now: i64) -> Option<Arc<Entry>> {
        let id = self.id(token.as_str());
        let mut map = self.table();
        let entry = map.get(&id)?;
        if entry.expired(now) {
            map.remove(&id);
            return None;
        }
        Some(Arc::clone(entry))
    }

    /// Live session for `token`, with its idle and break-glass timers advanced to `now`.
    ///
    /// Waits while an operator call on the same session is in flight.
    pub(super) fn get(&self, token: &SessionToken, now: i64) -> Option<AuthSession> {
        let entry = self.entry(token, now)?;
        let mut session = entry.lock();
        // A clock step backwards keeps the session as it was.
        let _ = session.tick(now);
        Some(session.clone())
    }

    /// Run `f` on the live session for `token` while holding that session's lock alone.
    ///
    /// The timers are advanced to `now()`, read once the lock is held; whatever `f` leaves
    /// in the session is kept. `None` when the token is unknown or expired.
    pub(super) fn exclusive<T>(
        &self,
        token: &SessionToken,
        now: impl Fn() -> i64,
        f: impl FnOnce(&mut AuthSession) -> T,
    ) -> Option<T> {
        let entry = self.entry(token, now())?;
        let mut session = entry.lock();
        let _ = session.tick(now());
        Some(f(&mut session))
    }

    /// Revoke the session behind `token`; true when one was live.
    pub(super) fn remove(&self, token: &SessionToken) -> bool {
        let id = self.id(token.as_str());
        self.table().remove(&id).is_some()
    }

    /// Sessions currently held, expired ones included until the next login prunes them.
    pub(super) fn len(&self) -> usize {
        self.table().len()
    }
}
