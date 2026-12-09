use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::error::HostError;

/// Poll step of [`join_bounded`].
const JOIN_POLL: Duration = Duration::from_millis(5);

#[derive(Debug, Default)]
struct Inner {
    requested: AtomicBool,
    lock: Mutex<()>,
    wake: Condvar,
}

/// Cloneable stop request shared between the host and whatever decides to stop it.
#[derive(Debug, Clone, Default)]
pub struct ShutdownHandle {
    inner: Arc<Inner>,
}

impl ShutdownHandle {
    /// New handle with no stop requested.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request an orderly stop; wakes every waiter.
    pub fn request(&self) {
        let _guard = self
            .inner
            .lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.inner.requested.store(true, Ordering::Release);
        self.inner.wake.notify_all();
    }

    /// True once a stop was requested.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.inner.requested.load(Ordering::Acquire)
    }

    /// Block up to `timeout` for a stop request; returns [`Self::is_requested`].
    #[must_use]
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let guard = self
            .inner
            .lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.is_requested() {
            return true;
        }
        let _ = self
            .inner
            .wake
            .wait_timeout(guard, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        self.is_requested()
    }

    /// Request a stop when `path` appears; the file is removed when seen.
    ///
    /// The watcher checks every `poll` and exits once any stop is requested.
    ///
    /// # Errors
    ///
    /// [`HostError::Thread`] when the watcher cannot start.
    pub fn watch_stop_file(
        &self,
        path: PathBuf,
        poll: Duration,
    ) -> Result<JoinHandle<()>, HostError> {
        let handle = self.clone();
        spawn("stop-file", move || {
            while !handle.wait_timeout(poll) {
                if path.exists() {
                    let _ = std::fs::remove_file(&path);
                    handle.request();
                }
            }
        })
    }

    /// Request a stop when standard input reaches end of file or fails.
    ///
    /// The watcher blocks on standard input; leave it detached.
    ///
    /// # Errors
    ///
    /// [`HostError::Thread`] when the watcher cannot start.
    pub fn watch_stdin_eof(&self) -> Result<JoinHandle<()>, HostError> {
        let handle = self.clone();
        spawn("stdin-eof", move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0_u8; 256];
            while matches!(stdin.read(&mut buf), Ok(n) if n > 0) {}
            handle.request();
        })
    }
}

/// Spawn a named host thread.
pub(super) fn spawn<T: Send + 'static>(
    name: &str,
    body: impl FnOnce() -> T + Send + 'static,
) -> Result<JoinHandle<T>, HostError> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(body)
        .map_err(|e| HostError::Thread {
            name: name.to_owned(),
            reason: e.to_string(),
        })
}

/// Join `handle` if it finishes within `timeout`; otherwise leave it detached.
///
/// `None` when the thread did not finish in time or ended abnormally.
pub(super) fn join_bounded<T>(handle: JoinHandle<T>, timeout: Duration) -> Option<T> {
    let deadline = Instant::now().checked_add(timeout);
    while !handle.is_finished() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return None;
        }
        thread::sleep(JOIN_POLL);
    }
    handle.join().ok()
}
