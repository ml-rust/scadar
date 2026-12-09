use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use scadar_core::TagValue;
use tokio::sync::mpsc;

use super::config::BridgeConfig;
use super::session::{Exit, run_session};
use crate::driver::error::DriverError;
use crate::driver::modbus::backoff_delay_ms;

/// Bounded depth of the sample queue from the subscription to `poll`.
pub(super) const SAMPLE_CAPACITY: usize = 4_096;

/// Bounded depth of the write queue into the bridge.
const WRITE_CAPACITY: usize = 8;

/// First reconnect delay of the bridge's own connect loop, in milliseconds.
const RETRY_BASE_MS: u64 = 1_000;

/// One data change from a monitored item.
pub(super) struct Sample {
    /// Index into the configured items.
    pub index: usize,
    /// Value, status, and timestamps.
    pub value: opcua::types::DataValue,
}

/// Session state shared with the driver.
#[derive(Debug, Default)]
pub(super) struct Link {
    /// Session active and subscribed.
    pub up: bool,
    /// Sessions lost since start; a change between polls is a loss even if already back up.
    pub losses: u64,
    /// Last failure text.
    pub reason: String,
}

/// Shared link handle.
pub(super) type SharedLink = Arc<Mutex<Link>>;

/// Update the link under its lock, recovering a poisoned lock.
pub(super) fn with_link<R>(link: &SharedLink, f: impl FnOnce(&mut Link) -> R) -> R {
    let mut guard = link.lock().unwrap_or_else(PoisonError::into_inner);
    f(&mut guard)
}

/// Mark the link down with `reason`, counting a loss when it was up.
pub(super) fn mark_down(link: &SharedLink, reason: String) {
    with_link(link, |l| {
        if l.up {
            l.losses = l.losses.saturating_add(1);
        }
        l.up = false;
        l.reason = reason;
    });
}

/// One control write handed to the bridge.
pub(super) struct WriteJob {
    /// Index into the configured items.
    pub index: usize,
    /// Engineering value.
    pub value: TagValue,
    /// Reply slot, capacity one.
    pub reply: SyncSender<Result<(), DriverError>>,
}

impl WriteJob {
    /// Answer the job; the caller may have timed out and gone.
    pub(super) fn answer(self, result: Result<(), DriverError>) {
        let _ = self.reply.try_send(result);
    }
}

/// Handle to the bridge thread; dropping it stops the thread.
pub(super) struct Bridge {
    pub(super) samples: Receiver<Sample>,
    pub(super) link: SharedLink,
    pub(super) dropped: Arc<AtomicU64>,
    writes: Option<mpsc::Sender<WriteJob>>,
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
    /// Start the bridge thread `scadar-opcua-<id>` with its own single-threaded runtime.
    pub(super) fn spawn(cfg: BridgeConfig) -> Result<Self, DriverError> {
        let (tx, samples) = sync_channel(SAMPLE_CAPACITY);
        let (writes, jobs) = mpsc::channel(WRITE_CAPACITY);
        let link: SharedLink = Arc::new(Mutex::new(Link {
            reason: "connecting".to_owned(),
            ..Link::default()
        }));
        let dropped = Arc::new(AtomicU64::new(0));
        let ctx = Ctx {
            samples: tx,
            link: Arc::clone(&link),
            dropped: Arc::clone(&dropped),
        };
        let name = format!("scadar-opcua-{}", cfg.driver_id.replace('\0', ""));
        let thread = thread::Builder::new()
            .name(name)
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(run(cfg, ctx, jobs)),
                    Err(e) => mark_down(&ctx.link, format!("runtime: {e}")),
                }
            })
            .map_err(|e| DriverError::Thread(e.to_string()))?;
        Ok(Self {
            samples,
            link,
            dropped,
            writes: Some(writes),
            thread: Some(thread),
        })
    }

    /// Queue a write; fails at once when the queue is full or the bridge is gone.
    pub(super) fn submit(&self, job: WriteJob) -> Result<(), DriverError> {
        let busy = |what: &str| DriverError::OpcUa {
            op: "write",
            message: what.to_owned(),
        };
        match &self.writes {
            Some(w) => w.try_send(job).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => busy("write queue full"),
                mpsc::error::TrySendError::Closed(_) => busy("bridge stopped"),
            }),
            None => Err(busy("bridge stopped")),
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // Closing the write queue ends the bridge loop; its disconnect is bounded by the
        // request timeout.
        self.writes = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Bridge-side ends of the shared state.
#[derive(Clone)]
pub(super) struct Ctx {
    pub samples: SyncSender<Sample>,
    pub link: SharedLink,
    pub dropped: Arc<AtomicU64>,
}

impl Ctx {
    /// Queue a sample without blocking; counts a drop when the queue is full.
    pub(super) fn push(&self, sample: Sample) {
        if self.samples.try_send(sample).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Wait `ms`, refusing writes meanwhile; false when the driver is gone.
async fn idle(ms: u64, jobs: &mut mpsc::Receiver<WriteJob>) -> bool {
    let sleep = tokio::time::sleep(std::time::Duration::from_millis(ms));
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = &mut sleep => return true,
            job = jobs.recv() => match job {
                Some(job) => job.answer(Err(DriverError::OpcUa {
                    op: "write",
                    message: "not connected".to_owned(),
                })),
                None => return false,
            },
        }
    }
}

/// Connect, subscribe, and serve writes until the driver is dropped; reconnect with capped
/// backoff after a failure.
async fn run(cfg: BridgeConfig, ctx: Ctx, mut jobs: mpsc::Receiver<WriteJob>) {
    let mut failures: u32 = 0;
    loop {
        match run_session(&cfg, &ctx, &mut jobs).await {
            Exit::Closed => return,
            Exit::Failed { reason, was_up } => {
                mark_down(&ctx.link, reason);
                failures = if was_up {
                    1
                } else {
                    failures.saturating_add(1)
                };
                if !idle(backoff_delay_ms(RETRY_BASE_MS, failures), &mut jobs).await {
                    return;
                }
            }
        }
    }
}

/// Wrap a sync sender for tests that need a [`Ctx`] without a thread.
#[cfg(test)]
pub(super) fn test_ctx(capacity: usize) -> (Ctx, Receiver<Sample>) {
    let (tx, rx) = sync_channel(capacity);
    (
        Ctx {
            samples: tx,
            link: Arc::new(Mutex::new(Link::default())),
            dropped: Arc::new(AtomicU64::new(0)),
        },
        rx,
    )
}
