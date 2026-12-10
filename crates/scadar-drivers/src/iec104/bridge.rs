//! The link thread handle: bounded queues of received objects and commands, and the shared
//! link state.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use super::asdu::Command;
use super::config::Settings;
use super::monitor::Object;
use super::session::run;
use crate::error::DriverError;
use crate::link_state::{Link, SharedLink};

/// Bounded depth of the queue from the link thread to `poll`.
pub(super) const UPDATE_CAPACITY: usize = 8_192;

/// Bounded depth of the command queue into the link thread.
const COMMAND_CAPACITY: usize = 8;

/// One received object for a configured point.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Update {
    /// Index into the configured points.
    pub index: usize,
    /// Decoded object.
    pub object: Object,
}

/// One control command handed to the link thread.
pub(super) struct CommandJob {
    /// Command object; `select` set for Select-Before-Operate.
    pub command: Command,
    /// Reply slot, capacity one.
    pub reply: SyncSender<Result<(), DriverError>>,
}

impl CommandJob {
    /// Answer the job; the caller may have timed out and gone.
    pub(super) fn answer(self, result: Result<(), DriverError>) {
        let _ = self.reply.try_send(result);
    }
}

/// Link-thread ends of the shared state.
pub(super) struct Ctx {
    /// Received objects.
    pub updates: SyncSender<Update>,
    /// Link state.
    pub link: SharedLink,
    /// Objects dropped on a full queue.
    pub dropped: Arc<AtomicU64>,
    /// Set when the driver is dropped.
    pub stop: Arc<AtomicBool>,
}

impl Ctx {
    /// Queue an update without blocking; counts a drop when the queue is full.
    pub(super) fn push(&self, update: Update) {
        if self.updates.try_send(update).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// True once the driver is dropped.
    pub(super) fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

/// Handle to the link thread; dropping it stops the thread.
pub(super) struct Bridge {
    pub(super) updates: Receiver<Update>,
    pub(super) link: SharedLink,
    pub(super) dropped: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    commands: SyncSender<CommandJob>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

impl Bridge {
    /// Start the link thread `scadar-iec104-<id>`.
    pub(super) fn spawn(settings: Settings) -> Result<Self, DriverError> {
        let (tx, updates) = sync_channel(UPDATE_CAPACITY);
        let (commands, jobs) = sync_channel(COMMAND_CAPACITY);
        let link: SharedLink = Arc::new(Mutex::new(Link {
            reason: "connecting".to_owned(),
            ..Link::default()
        }));
        let dropped = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let ctx = Ctx {
            updates: tx,
            link: Arc::clone(&link),
            dropped: Arc::clone(&dropped),
            stop: Arc::clone(&stop),
        };
        let name = format!("scadar-iec104-{}", settings.driver_id.replace('\0', ""));
        let thread = thread::Builder::new()
            .name(name)
            .spawn(move || run(&settings, &ctx, &jobs))
            .map_err(|e| DriverError::Thread(e.to_string()))?;
        Ok(Self {
            updates,
            link,
            dropped,
            stop,
            commands,
            thread: Some(thread),
        })
    }

    /// Queue a command; fails at once when the queue is full or the thread is gone.
    pub(super) fn submit(&self, job: CommandJob) -> Result<(), DriverError> {
        self.commands
            .try_send(job)
            .map_err(|e| DriverError::Iec104 {
                op: "command",
                message: match e {
                    TrySendError::Full(_) => "command queue full",
                    TrySendError::Disconnected(_) => "link thread stopped",
                }
                .to_owned(),
            })
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // The thread checks the flag at least every read slice and on every backoff step.
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
