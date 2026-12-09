use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use scadar_core::{TagId, TagValue};

use super::clock::Clock;
use super::error::DriverError;
use super::plan::PollPlan;
use super::traits::{FieldDriver, PointReading, WriteAck, WriteCommand};
use crate::config::DriverSpec;

/// Longest single wait, bounding write latency and stop response.
const WAIT_SLICE_MS: u64 = 10;

/// Attempts, 1 ms apart, to queue each refusal of a retired runner on a full event channel.
const RETIRE_SEND_ATTEMPTS: u32 = 1_000;

/// Event from a driver runner to the engine.
#[derive(Debug, Clone, PartialEq)]
pub enum DriverEvent {
    /// Good readings from one poll.
    Readings {
        /// Driver id.
        driver_id: String,
        /// One reading per point.
        readings: Vec<PointReading>,
    },
    /// First failed poll after a good one (or at start); points are BadCommFailure.
    CommLost {
        /// Driver id.
        driver_id: String,
        /// Failure that caused the loss.
        error: DriverError,
        /// Last known value per point with BadCommFailure quality.
        readings: Vec<PointReading>,
    },
    /// First good poll after a loss; a `Readings` event follows.
    CommRestored {
        /// Driver id.
        driver_id: String,
    },
    /// Outcome of one [`WriteCommand`].
    WriteResult {
        /// Driver id.
        driver_id: String,
        /// Correlation id from the command.
        request_id: u64,
        /// Ack or failure.
        result: Result<WriteAck, DriverError>,
    },
}

/// Runner timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunnerConfig {
    /// Poll period in milliseconds.
    pub poll_ms: u64,
    /// Watchdog timeout in milliseconds.
    pub watchdog_timeout_ms: u64,
    /// Bounded write command queue depth.
    pub command_capacity: usize,
}

impl RunnerConfig {
    /// Timing from a driver config with a 16-command queue.
    #[must_use]
    pub const fn from_spec(spec: &DriverSpec) -> Self {
        Self {
            poll_ms: spec.poll_ms,
            watchdog_timeout_ms: spec.watchdog_timeout_ms,
            command_capacity: 16,
        }
    }
}

/// Comm-state edge tracker; each loss and restore is reported once.
#[derive(Debug, Default)]
pub(super) struct CommTracker {
    lost: bool,
    last: BTreeMap<TagId, TagValue>,
}

impl CommTracker {
    pub(super) fn on_poll(
        &mut self,
        driver_id: &str,
        plan: &PollPlan,
        result: Result<Vec<PointReading>, DriverError>,
        now_ms: u64,
    ) -> Vec<DriverEvent> {
        let mut out = Vec::new();
        match result {
            Ok(readings) => {
                if self.lost {
                    self.lost = false;
                    out.push(DriverEvent::CommRestored {
                        driver_id: driver_id.to_owned(),
                    });
                }
                for r in &readings {
                    self.last.insert(r.tag_id, r.vtq.value.clone());
                }
                out.push(DriverEvent::Readings {
                    driver_id: driver_id.to_owned(),
                    readings,
                });
            }
            Err(error) => {
                if !self.lost {
                    self.lost = true;
                    out.push(DriverEvent::CommLost {
                        driver_id: driver_id.to_owned(),
                        error,
                        readings: plan.bad_readings(now_ms, &self.last).unwrap_or_default(),
                    });
                }
            }
        }
        out
    }
}

struct Worker {
    driver: Box<dyn FieldDriver>,
    clock: Arc<dyn Clock>,
    events: SyncSender<DriverEvent>,
    commands: Receiver<WriteCommand>,
    stop: Arc<AtomicBool>,
    retired: Arc<AtomicBool>,
    last_ok_ms: Arc<AtomicU64>,
    poll_ms: u64,
    comm: CommTracker,
}

impl Worker {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Send, retrying while full; false when the engine is gone or stop is set.
    fn emit(&self, mut event: DriverEvent) -> bool {
        loop {
            match self.events.try_send(event) {
                Ok(()) => return true,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(back)) => {
                    if self.stopped() {
                        return false;
                    }
                    event = back;
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    fn drain_commands(&mut self) -> bool {
        loop {
            match self.commands.try_recv() {
                Ok(cmd) => {
                    let request_id = cmd.request_id;
                    let result = self.driver.write(cmd);
                    let event = DriverEvent::WriteResult {
                        driver_id: self.driver.id().to_owned(),
                        request_id,
                        result,
                    };
                    if !self.emit(event) {
                        return false;
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return true,
            }
        }
    }

    /// Answer every queued write with [`DriverError::Reconfigured`] instead of running it.
    fn refuse_queued(&self) {
        let driver_id = self.driver.id().to_owned();
        while let Ok(cmd) = self.commands.try_recv() {
            let mut event = DriverEvent::WriteResult {
                driver_id: driver_id.clone(),
                request_id: cmd.request_id,
                result: Err(DriverError::Reconfigured),
            };
            let mut attempts = 0_u32;
            loop {
                match self.events.try_send(event) {
                    Ok(()) => break,
                    Err(TrySendError::Disconnected(_)) => return,
                    Err(TrySendError::Full(back)) => {
                        attempts = attempts.saturating_add(1);
                        if attempts >= RETIRE_SEND_ATTEMPTS {
                            return;
                        }
                        event = back;
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        }
    }

    fn run(mut self) {
        self.poll_loop();
        if self.retired.load(Ordering::Acquire) {
            self.refuse_queued();
        }
    }

    fn poll_loop(&mut self) {
        let mut next_poll = self.clock.now_ms();
        while !self.stopped() {
            if !self.drain_commands() {
                return;
            }
            let now = self.clock.now_ms();
            if now < next_poll {
                self.clock
                    .sleep_ms(next_poll.saturating_sub(now).min(WAIT_SLICE_MS));
                continue;
            }
            let result = self.driver.poll(now);
            if result.is_ok() {
                self.last_ok_ms.store(now, Ordering::Release);
            }
            let id = self.driver.id().to_owned();
            let events = self.comm.on_poll(&id, self.driver.plan(), result, now);
            for event in events {
                if !self.emit(event) {
                    return;
                }
            }
            next_poll = next_poll.saturating_add(self.poll_ms);
            if next_poll <= now {
                next_poll = now.saturating_add(self.poll_ms);
            }
        }
    }
}

/// Handle to one driver's poll thread.
///
/// The thread polls at `poll_ms`, applies queued writes between polls, and exits when
/// stopped or when the event receiver is dropped.
#[derive(Debug)]
pub struct DriverRunner {
    driver_id: String,
    stop: Arc<AtomicBool>,
    retired: Arc<AtomicBool>,
    last_ok_ms: Arc<AtomicU64>,
    watchdog_timeout_ms: u64,
    commands: SyncSender<WriteCommand>,
    thread: Option<JoinHandle<()>>,
}

impl DriverRunner {
    /// Start the poll thread. The watchdog starts from the spawn time.
    ///
    /// # Errors
    ///
    /// [`DriverError::Thread`] when the thread cannot start.
    pub fn spawn(
        driver: Box<dyn FieldDriver>,
        config: RunnerConfig,
        clock: Arc<dyn Clock>,
        events: SyncSender<DriverEvent>,
    ) -> Result<Self, DriverError> {
        let driver_id = driver.id().to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let retired = Arc::new(AtomicBool::new(false));
        let last_ok_ms = Arc::new(AtomicU64::new(clock.now_ms()));
        let (tx, rx) = sync_channel(config.command_capacity.max(1));
        let worker = Worker {
            driver,
            clock,
            events,
            commands: rx,
            stop: Arc::clone(&stop),
            retired: Arc::clone(&retired),
            last_ok_ms: Arc::clone(&last_ok_ms),
            poll_ms: config.poll_ms.max(1),
            comm: CommTracker::default(),
        };
        let thread = thread::Builder::new()
            .name(format!("driver-{}", driver_id.replace('\0', "")))
            .spawn(move || worker.run())
            .map_err(|e| DriverError::Thread(e.to_string()))?;
        Ok(Self {
            driver_id,
            stop,
            retired,
            last_ok_ms,
            watchdog_timeout_ms: config.watchdog_timeout_ms,
            commands: tx,
            thread: Some(thread),
        })
    }

    /// Driver id.
    #[must_use]
    pub fn driver_id(&self) -> &str {
        &self.driver_id
    }

    /// Sender for write commands; results arrive as [`DriverEvent::WriteResult`].
    #[must_use]
    pub fn commands(&self) -> SyncSender<WriteCommand> {
        self.commands.clone()
    }

    /// Clock time of the last good poll, or the spawn time before one.
    #[must_use]
    pub fn last_ok_ms(&self) -> u64 {
        self.last_ok_ms.load(Ordering::Acquire)
    }

    /// True when no good poll happened within `watchdog_timeout_ms` of `now_ms`.
    #[must_use]
    pub fn watchdog_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_ok_ms()) > self.watchdog_timeout_ms
    }

    /// True once the poll thread has ended.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Ask the thread to stop after its current step.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Stop because a configuration reload replaced this driver: writes still queued are
    /// answered with [`DriverError::Reconfigured`] instead of running.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.stop();
    }

    /// Stop and wait for the thread.
    ///
    /// # Errors
    ///
    /// [`DriverError::Thread`] when the thread ended abnormally.
    pub fn join(mut self) -> Result<(), DriverError> {
        self.stop();
        match self.thread.take() {
            Some(t) => t.join().map_err(|_| {
                DriverError::Thread(format!("driver '{}' ended abnormally", self.driver_id))
            }),
            None => Ok(()),
        }
    }
}

impl Drop for DriverRunner {
    fn drop(&mut self) {
        self.stop();
    }
}
