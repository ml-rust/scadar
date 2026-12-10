//! Sign-ins in progress: the nonce and PKCE verifier of each authorization request, kept
//! server-side under its `state`, bounded per peer and in total, expiring, and taken at most
//! once.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use zeroize::Zeroizing;

use super::error::OidcError;

/// How long a sign-in may take between redirect and callback, in milliseconds.
pub(crate) const PENDING_TTL_MS: i64 = 5 * 60 * 1_000;
/// Most sign-ins in progress at once; a new one past this evicts the oldest.
pub(crate) const MAX_PENDING: usize = 256;
/// Most sign-ins in progress from one peer address.
pub(crate) const MAX_PENDING_PER_PEER: usize = 8;

/// Secrets of one authorization request.
#[derive(Debug)]
pub(crate) struct Pending {
    /// Nonce the ID token must echo.
    pub(crate) nonce: String,
    /// PKCE code verifier sent with the token request.
    pub(crate) verifier: Zeroizing<String>,
    peer: String,
    created_ms: i64,
}

impl Pending {
    /// Request started by `peer` (its IP address) at `now_ms`.
    pub(crate) fn new(nonce: String, verifier: Zeroizing<String>, peer: &str, now_ms: i64) -> Self {
        Self {
            nonce,
            verifier,
            peer: peer.to_owned(),
            created_ms: now_ms,
        }
    }

    fn expired(&self, now_ms: i64) -> bool {
        now_ms.saturating_sub(self.created_ms) >= PENDING_TTL_MS || now_ms < self.created_ms
    }
}

/// Bounded table of sign-ins in progress keyed by `state`.
#[derive(Debug)]
pub(crate) struct PendingTable {
    entries: Mutex<BTreeMap<String, Pending>>,
    max: usize,
    per_peer: usize,
}

impl PendingTable {
    /// Empty table holding at most `max` entries, at most `per_peer` of them from one peer.
    pub(crate) fn new(max: usize, per_peer: usize) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            max,
            per_peer,
        }
    }

    /// Store `pending` under `state`, dropping expired entries first; a full table evicts
    /// its oldest entries to make room.
    ///
    /// # Errors
    ///
    /// [`OidcError::Busy`] when the peer of `pending` already has its share of live entries.
    pub(crate) fn insert(
        &self,
        state: String,
        pending: Pending,
        now_ms: i64,
    ) -> Result<(), OidcError> {
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, p| !p.expired(now_ms));
        if map.values().filter(|p| p.peer == pending.peer).count() >= self.per_peer {
            return Err(OidcError::Busy);
        }
        while map.len() >= self.max.max(1) {
            let oldest = map
                .iter()
                .min_by_key(|(_, p)| p.created_ms)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(key) => map.remove(&key),
                None => break,
            };
        }
        map.insert(state, pending);
        Ok(())
    }

    /// Remove and return the live entry for `state`; a second call finds nothing.
    ///
    /// # Errors
    ///
    /// [`OidcError::State`] when `state` is unknown, already used, or expired.
    pub(crate) fn take(&self, state: &str, now_ms: i64) -> Result<Pending, OidcError> {
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(state)
            .filter(|p| !p.expired(now_ms))
            .ok_or(OidcError::State)
    }

    /// Entries held, expired ones included until the next insert.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}
