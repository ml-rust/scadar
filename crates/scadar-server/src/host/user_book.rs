//! The loaded user store, shared by every login front end (web API and OPC UA server) so
//! lockout and backoff state is one per account.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use scadar_core::{
    AuthOutcome, CoreResult, CredentialStore, DirectoryThrottle, LoginChannel, Role, SecondFactor,
};

use super::mfa::MfaGate;
use super::users::{encode_store, write_store};

/// User store with its file path; a login that rewrites a hash saves the store.
pub(super) struct UserBook {
    store: Mutex<CredentialStore>,
    path: PathBuf,
    /// Serializes store writes; the only lock held across file I/O.
    persist: Mutex<()>,
    /// Second-factor policy.
    mfa: MfaGate,
    /// Remote backoff of directory users, who have no store record.
    directory: Mutex<DirectoryThrottle>,
}

/// Second-factor verdict for a directory user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectoryFactor {
    /// As for a local account.
    Checked(SecondFactor),
    /// The role needs a second factor and the user has no TOTP secret: refused.
    NotEnrolled,
}

impl UserBook {
    /// Book over `store`, saved to `path`, with the second-factor policy `mfa`.
    pub(super) fn new(store: CredentialStore, path: PathBuf, mfa: MfaGate) -> Self {
        Self {
            store: Mutex::new(store),
            path,
            persist: Mutex::new(()),
            mfa,
            directory: Mutex::new(DirectoryThrottle::default()),
        }
    }

    /// Check a remote login at `now_ms` with the one-time `code`, if any; a rehashed
    /// credential is saved before returning.
    ///
    /// An account needing a second factor fails with
    /// [`CoreError::SecondFactorRequired`](scadar_core::CoreError::SecondFactorRequired)
    /// without a code and with
    /// [`CoreError::SecondFactorRejected`](scadar_core::CoreError::SecondFactorRejected)
    /// for a wrong or reused one, which counts toward lockout.
    pub(super) fn authenticate(
        &self,
        user: &str,
        password: &str,
        code: Option<&str>,
        now_ms: i64,
    ) -> CoreResult<AuthOutcome> {
        let outcome = self
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .authenticate_with_factor(user, password, LoginChannel::Remote, now_ms, |record| {
                self.mfa.check(record, code, now_ms)
            })?;
        if outcome.rehashed {
            self.persist();
        }
        Ok(outcome)
    }

    /// True when `user` is an account of the store, enabled or not: it always signs in
    /// locally, never through a directory.
    pub(super) fn is_local(&self, user: &str) -> bool {
        self.store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .user(user)
            .is_some()
    }

    /// Check that the directory key `actor` is not locked out at `now_ms` and charge one
    /// attempt in flight at once, so parallel attempts cannot overrun the grace attempts.
    pub(super) fn directory_reserve(&self, actor: &str, now_ms: i64) -> CoreResult<()> {
        let config = *self
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .config();
        self.directory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reserve(actor, &config, now_ms)
    }

    /// Undo one [`directory_reserve`](Self::directory_reserve) of `actor` whose attempt was
    /// not a guess at the credentials.
    pub(super) fn directory_release(&self, actor: &str) {
        let config = *self
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .config();
        self.directory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .release(actor, &config);
    }

    /// Confirm at `now_ms` that a reserved attempt of the directory key `actor` was a failed
    /// guess: its lockout runs from `now_ms`, however long the directory took to answer.
    pub(super) fn directory_confirm(&self, actor: &str, now_ms: i64) {
        let config = *self
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .config();
        self.directory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .confirm(actor, &config, now_ms);
    }

    /// Forget the failures of the directory user `actor`.
    pub(super) fn directory_passed(&self, actor: &str) {
        self.directory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .note_success(actor);
    }

    /// Second factor of the directory user `actor` holding `role`: a role that needs one
    /// is refused unless `auth.users."<actor>".totp` is set; a user with a secret always
    /// needs the code.
    pub(super) fn directory_factor(
        &self,
        actor: &str,
        role: Role,
        code: Option<&str>,
        now_ms: i64,
    ) -> DirectoryFactor {
        if self.mfa.requires(role) && !self.mfa.has_secret(actor) {
            return DirectoryFactor::NotEnrolled;
        }
        DirectoryFactor::Checked(self.mfa.check_named(actor, role, code, now_ms))
    }

    /// Inactivity window of sessions, from `auth.config.idle_timeout_ms`.
    pub(super) fn idle_timeout_ms(&self) -> i64 {
        self.store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .config()
            .idle_timeout_ms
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
