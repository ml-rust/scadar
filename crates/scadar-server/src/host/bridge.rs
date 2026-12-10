//! Channels between the HTTP API threads and the engine thread.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use scadar_core::VtqSample;

use crate::engine::{EngineInput, OperatorReply, ReloadOutcome};
use crate::http::ApiError;
use scadar_drivers::DriverRunner;

/// First pause while an engine queue is full; doubles up to [`MAX_BACKOFF`].
const MIN_BACKOFF: Duration = Duration::from_millis(1);
/// Longest pause between attempts on a full engine queue.
const MAX_BACKOFF: Duration = Duration::from_millis(50);

/// Batches buffered per WebSocket subscriber before it is dropped as too slow.
pub(super) const SUBSCRIBER_DEPTH: usize = 64;

/// One input from the API for the engine's next step, with an optional reply slot.
pub(super) struct ApiCall {
    /// Input applied in the next step.
    pub(super) input: EngineInput,
    /// Receives the [`OperatorReply`] of an [`EngineInput::Operator`] input.
    pub(super) reply: Option<SyncSender<OperatorReply>>,
    /// Reply slot and new driver runners of an [`EngineInput::ConfigSwap`] input.
    pub(super) reload: Option<ReloadSlot>,
}

/// Where the engine thread answers a configuration swap, and the driver runners started
/// for it, owned by the engine thread from then on: they replace the old ones only when
/// the swap holds, and stop otherwise.
pub(super) struct ReloadSlot {
    /// Receives the engine's [`ReloadOutcome`].
    pub(super) reply: SyncSender<ReloadOutcome>,
    /// Runners of the restarted drivers.
    pub(super) runners: Vec<DriverRunner>,
}

/// Queue `item` on `tx`, waiting at most `wait` for room with a doubling backoff.
///
/// # Errors
///
/// [`ApiError::Unavailable`] when the engine has stopped or the queue stays full.
pub(super) fn send_within<T>(
    tx: &SyncSender<T>,
    mut item: T,
    wait: Duration,
) -> Result<(), ApiError> {
    let start = Instant::now();
    let mut pause = MIN_BACKOFF;
    loop {
        match tx.try_send(item) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Disconnected(_)) => {
                return Err(ApiError::Unavailable("engine stopped".into()));
            }
            Err(TrySendError::Full(back)) => {
                let left = wait.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return Err(ApiError::Unavailable("engine busy".into()));
                }
                item = back;
                thread::sleep(pause.min(left));
                pause = pause.saturating_mul(2).min(MAX_BACKOFF);
            }
        }
    }
}

/// Bounded fan-out of each step's CVT changes to WebSocket subscribers.
///
/// The engine publishes with `try_send` only: a subscriber whose buffer is full is dropped,
/// which closes its socket, and the engine never waits.
#[derive(Debug)]
pub(super) struct Fanout {
    subscribers: Mutex<Vec<SyncSender<Vec<VtqSample>>>>,
    max: usize,
    dropped: AtomicU64,
}

impl Fanout {
    /// Fan-out admitting at most `max` subscribers.
    pub(super) fn new(max: usize) -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
            max,
            dropped: AtomicU64::new(0),
        }
    }

    /// New subscriber, or `None` at the limit after pruning closed subscribers.
    pub(super) fn subscribe(&self) -> Option<Receiver<Vec<VtqSample>>> {
        let mut subs = self
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if subs.len() >= self.max {
            // An empty batch encodes to nothing on the socket, so it only probes liveness.
            subs.retain(|tx| {
                !matches!(tx.try_send(Vec::new()), Err(TrySendError::Disconnected(_)))
            });
        }
        if subs.len() >= self.max {
            return None;
        }
        let (tx, rx) = sync_channel(SUBSCRIBER_DEPTH);
        subs.push(tx);
        Some(rx)
    }

    /// Send `batch` to every subscriber without blocking; full or closed ones are dropped.
    pub(super) fn publish(&self, batch: &[VtqSample]) {
        if batch.is_empty() {
            return;
        }
        let mut subs = self
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        subs.retain(|tx| match tx.try_send(batch.to_vec()) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::AcqRel);
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        });
    }

    /// Subscribers currently registered.
    pub(super) fn len(&self) -> usize {
        self.subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Subscribers dropped for falling behind.
    pub(super) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }
}
