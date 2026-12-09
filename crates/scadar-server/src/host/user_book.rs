//! The loaded user store, shared by every login front end (web API and OPC UA server) so
//! lockout and backoff state is one per account.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use scadar_core::{AuthOutcome, CoreResult, CredentialStore, LoginChannel};

use super::users::{encode_store, write_store};

/// User store with its file path; a login that rewrites a hash saves the store.
pub(super) struct UserBook {
    store: Mutex<CredentialStore>,
    path: PathBuf,
    /// Serializes store writes; the only lock held across file I/O.
    persist: Mutex<()>,
}

impl UserBook {
    /// Book over `store`, saved to `path`.
    pub(super) fn new(store: CredentialStore, path: PathBuf) -> Self {
        Self {
            store: Mutex::new(store),
            path,
            persist: Mutex::new(()),
        }
    }

    /// Check a remote login at `now_ms`; a rehashed credential is saved before returning.
    pub(super) fn authenticate(
        &self,
        user: &str,
        password: &str,
        now_ms: i64,
    ) -> CoreResult<AuthOutcome> {
        let outcome = self
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .authenticate_with_outcome(user, password, LoginChannel::Remote, now_ms)?;
        if outcome.rehashed {
            self.persist();
        }
        Ok(outcome)
    }

    /// Persist the store after a login rewrote a hash. The persist mutex orders whole
    /// snapshot-and-write cycles, so a later snapshot is never overwritten by an earlier
    /// one; the store lock is held only while serializing. A failed write keeps the old
    /// hash on disk until the next rehash and is reported on stderr.
    fn persist(&self) {
        let _order = self.persist.lock().unwrap_or_else(PoisonError::into_inner);
        let json = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            encode_store(&store, &self.path)
        };
        if let Err(e) = json.and_then(|json| write_store(&self.path, &json)) {
            eprintln!("scadar: user store not saved after a password rehash: {e}");
        }
    }
}
