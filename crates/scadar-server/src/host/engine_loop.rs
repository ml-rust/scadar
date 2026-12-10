use std::collections::BTreeMap;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use scadar_core::{HaRole, IngestTier, TagId, VtqSample};
use scadar_store::IngestItem;

use super::bridge::{ApiCall, Fanout};
use super::health::{CommState, DriverCell, HealthState, add, add_usize};
use super::options::EngineSummary;
use super::reload_drivers::SharedRunners;
use super::reload_handoff::SwapHandoff;
use super::siem::SiemWriter;
use super::storage::{SharedQueue, lock};
use crate::engine::{DriverWrite, Engine, EngineInput, OperatorReply, Outputs, ReloadOutcome};
use scadar_drivers::{Clock, DriverEvent, WriteCommand};

/// Latest CVT value per tag id, published by the engine thread after every step.
pub type CvtSnapshot = Arc<RwLock<BTreeMap<u32, VtqSample>>>;

/// Most driver events folded into one step; the rest wait in the bounded channel.
const MAX_EVENTS_PER_STEP: usize = 4096;

/// Most API inputs of each queue folded into one step; the rest wait in their channel.
const MAX_API_PER_STEP: usize = 256;

/// Steps between alarm list refreshes when no alarm changed.
const ALARM_REFRESH_STEPS: u64 = 10;

/// Reason recorded in the `server.stop` audit record.
const STOP_REASON: &str = "host shutdown";

/// Sole owner of the [`Engine`]: collects driver events for one tick, steps, and routes
/// the outputs.
pub(super) struct EngineWorker {
    pub(super) engine: Engine,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) tick_ms: u64,
    pub(super) events: Receiver<DriverEvent>,
    pub(super) commands: BTreeMap<String, SyncSender<WriteCommand>>,
    pub(super) queue: SharedQueue,
    pub(super) wake: SyncSender<()>,
    pub(super) siem: SiemWriter,
    pub(super) cvt: CvtSnapshot,
    pub(super) state: Arc<HealthState>,
    pub(super) stop: Arc<AtomicBool>,
    /// Operator and export inputs from the HTTP API.
    pub(super) api: Receiver<ApiCall>,
    /// Login audit inputs from the HTTP API, queued apart so a login flood cannot crowd
    /// out operator calls.
    pub(super) auth: Receiver<EngineInput>,
    /// HA peer poll results; disconnected on a standalone node.
    pub(super) peer: Receiver<EngineInput>,
    /// WebSocket delta fan-out fed with each step's CVT changes.
    pub(super) fanout: Arc<Fanout>,
    /// Driver runners of the host; a held configuration swap replaces some of them.
    pub(super) runners: SharedRunners,
}

struct Loop {
    w: EngineWorker,
    /// Inputs produced outside a driver event (write refusals, storage conditions).
    carry: Vec<EngineInput>,
    steps: u64,
    /// Reply slots of operator inputs, by correlation id.
    waiting: BTreeMap<u64, SyncSender<OperatorReply>>,
    /// Configuration swaps awaiting their outcome, with the runners they start.
    handoff: SwapHandoff,
}

impl EngineWorker {
    /// Run until stopped, then run one final step over the events still queued.
    ///
    /// The first step seals `server.start`; the final step seals `server.stop` last and
    /// withdraws its writes instead of dispatching them.
    pub(super) fn run(self) -> EngineSummary {
        let state = Arc::clone(&self.state);
        let _alive = super::health::AliveGuard::new(&state.engine_alive);
        let handoff = SwapHandoff::new(Arc::clone(&self.runners));
        let mut l = Loop {
            w: self,
            carry: vec![EngineInput::Startup],
            steps: 0,
            waiting: BTreeMap::new(),
            handoff,
        };
        let tick = l.w.tick_ms.max(1);
        let mut next_tick = l.w.clock.now_ms();
        while !l.stopped() {
            let inputs = l.collect_until(next_tick);
            let now = l.w.clock.now_ms();
            next_tick = next_tick.saturating_add(tick);
            if next_tick <= now {
                next_tick = now.saturating_add(tick);
            }
            l.step(now, inputs, true);
        }
        let inputs = l.drain_now();
        let now = l.w.clock.now_ms();
        let writes_abandoned = l.step(now, inputs, false);
        l.handoff.close();
        EngineSummary {
            steps: l.steps,
            audit_next_sequence: l.w.engine.audit_head().next_sequence(),
            writes_abandoned,
        }
    }
}

impl Loop {
    fn stopped(&self) -> bool {
        self.w.stop.load(Ordering::Acquire)
    }

    /// Gather driver events until the clock reaches `deadline`, stop, or the step cap.
    fn collect_until(&mut self, deadline: u64) -> Vec<EngineInput> {
        let mut inputs = mem::take(&mut self.carry);
        while inputs.len() < MAX_EVENTS_PER_STEP && !self.stopped() {
            let now = self.w.clock.now_ms();
            if now >= deadline {
                break;
            }
            let left = deadline.saturating_sub(now).min(self.w.tick_ms.max(1));
            match self.w.events.recv_timeout(Duration::from_millis(left)) {
                Ok(event) => self.adapt(event, &mut inputs),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.w.clock.sleep_ms(left);
                    break;
                }
            }
        }
        self.take_api(&mut inputs);
        inputs
    }

    /// Take queued API inputs without waiting, remembering where operator replies go.
    ///
    /// Login and operator queues each yield up to [`MAX_API_PER_STEP`] inputs per step.
    fn take_api(&mut self, inputs: &mut Vec<EngineInput>) {
        inputs.extend(self.w.peer.try_iter().take(MAX_API_PER_STEP));
        for _ in 0..MAX_API_PER_STEP {
            let Ok(input) = self.w.auth.try_recv() else {
                break;
            };
            inputs.push(input);
        }
        for _ in 0..MAX_API_PER_STEP {
            let Ok(call) = self.w.api.try_recv() else {
                break;
            };
            if let (EngineInput::Operator(cmd), Some(reply)) = (&call.input, call.reply) {
                self.waiting.insert(cmd.correlation_id, reply);
            }
            if let (EngineInput::ConfigSwap(swap), Some(slot)) = (&call.input, call.reload) {
                self.handoff.hold(swap.correlation_id(), slot);
            }
            inputs.push(call.input);
        }
    }

    /// Take every queued event without waiting.
    fn drain_now(&mut self) -> Vec<EngineInput> {
        let mut inputs = mem::take(&mut self.carry);
        while inputs.len() < MAX_EVENTS_PER_STEP {
            match self.w.events.try_recv() {
                Ok(event) => self.adapt(event, &mut inputs),
                Err(_) => break,
            }
        }
        self.take_api(&mut inputs);
        inputs
    }

    fn cell(&self, driver_id: &str) -> Option<&DriverCell> {
        self.w.state.drivers.get(driver_id)
    }

    fn adapt(&self, event: DriverEvent, inputs: &mut Vec<EngineInput>) {
        match event {
            DriverEvent::Readings {
                driver_id,
                readings,
            } => {
                if let Some(c) = self.cell(&driver_id) {
                    c.set_comm(CommState::Up);
                }
                let readings = readings
                    .into_iter()
                    .map(|r| VtqSample {
                        tag_id: r.tag_id,
                        ..r.vtq
                    })
                    .collect();
                inputs.push(EngineInput::Readings {
                    driver_id,
                    readings,
                });
            }
            DriverEvent::CommLost {
                driver_id, error, ..
            } => {
                if let Some(c) = self.cell(&driver_id) {
                    c.set_comm(CommState::Down);
                    c.set_error(error.to_string());
                }
                inputs.push(EngineInput::CommLost { driver_id });
            }
            DriverEvent::CommRestored { driver_id } => {
                if let Some(c) = self.cell(&driver_id) {
                    c.set_comm(CommState::Up);
                }
                inputs.push(EngineInput::CommRestored { driver_id });
            }
            DriverEvent::WriteResult {
                request_id, result, ..
            } => {
                let (ok, detail) = match result {
                    Ok(ack) => (true, format!("acknowledged tag {}", ack.tag_id.0)),
                    Err(e) => (false, e.to_string()),
                };
                inputs.push(EngineInput::WriteResult {
                    request_id,
                    ok,
                    detail,
                });
            }
        }
    }

    /// One engine step at `now`; returns the writes left undispatched.
    ///
    /// Without `dispatch` this is the final step: it ends with [`EngineInput::Shutdown`].
    fn step(&mut self, now: u64, mut inputs: Vec<EngineInput>, dispatch: bool) -> usize {
        inputs.push(EngineInput::Tick);
        if !dispatch {
            inputs.push(EngineInput::Shutdown {
                reason: STOP_REASON.to_owned(),
            });
        }
        let out = self.w.engine.step(now, inputs);
        self.steps = self.steps.saturating_add(1);
        let Outputs {
            ingest,
            cvt_deltas,
            driver_writes,
            abandoned_writes,
            siem,
            conditions,
            faults,
            replies,
            reloads,
            alarm_state,
            annunciations,
            ..
        } = out;
        // Grant before write: the step's sealed grant records enter the ingest queue (FIFO
        // with the spill) before any write of the same step reaches a driver queue, so a
        // field write is never issued ahead of the audit record that authorized it.
        self.submit(ingest);
        self.finish_reloads(reloads);
        let abandoned = if dispatch {
            self.dispatch(driver_writes);
            abandoned_writes.len()
        } else {
            driver_writes.len().saturating_add(abandoned_writes.len())
        };
        let state = &self.w.state;
        if !annunciations.is_empty()
            || !alarm_state.is_empty()
            || self.steps % ALARM_REFRESH_STEPS == 1
        {
            let now_ms = i64::try_from(now).unwrap_or(i64::MAX);
            state.alarms.refresh(self.w.engine.alarm_views(), now_ms);
        }
        let view = self.w.engine.ha_view();
        state
            .replica
            .publish(alarm_state, view.role == HaRole::Active);
        state.replica.note_seq(self.w.engine.replication_seq());
        state.ha.publish(view);
        for event in &siem {
            let counter = if self.w.siem.emit(event) {
                &state.siem_sent
            } else {
                &state.siem_dropped
            };
            add(counter, 1);
        }
        for reply in replies {
            if let Some(slot) = self.waiting.remove(&reply.correlation_id) {
                // The caller may have timed out and gone; the reply is then dropped.
                let _ = slot.try_send(reply);
            }
        }
        self.w.fanout.publish(&cvt_deltas);
        if !cvt_deltas.is_empty() {
            let mut map = self.w.cvt.write().unwrap_or_else(PoisonError::into_inner);
            for sample in cvt_deltas {
                map.insert(sample.tag_id.0, sample);
            }
        }
        for c in conditions {
            state.set_condition(format!("{}:{}", c.code, c.subject), c.active);
        }
        add_usize(&state.engine_faults, faults.len());
        state.last_tick_ms.store(now, Ordering::Release);
        state.audit_next_sequence.store(
            self.w.engine.audit_head().next_sequence(),
            Ordering::Release,
        );
        add(&state.ticks, 1);
        abandoned
    }

    /// Queue the step's ingest items under one short lock, then make them durable.
    ///
    /// Critical items keep their order and reach the spill, when in use, with one write.
    /// The spill sync owed under `storage.spill.sync` runs once for the whole step after
    /// the lock is released, so the storage thread keeps draining during a slow sync; it
    /// still completes before this returns, ahead of the step's writes and replies.
    fn submit(&mut self, ingest: Vec<(IngestTier, IngestItem)>) {
        if ingest.is_empty() {
            return;
        }
        let state = &self.w.state;
        let mut critical = Vec::new();
        let flush = {
            let mut queue = lock(&self.w.queue);
            for (tier, item) in ingest {
                match (tier, item) {
                    (IngestTier::Telemetry, IngestItem::Sample(sample)) => {
                        queue.submit_telemetry(sample);
                    }
                    (_, item) => critical.push(item),
                }
            }
            let batch = queue.submit_critical_batch(critical);
            add_usize(&state.critical_rejected, batch.rejected.len());
            if let Some(condition) = queue.take_condition_change() {
                self.carry.push(EngineInput::Storage(condition));
            }
            state.record_stats(&queue.stats());
            batch.flush
        };
        let _ = self.w.wake.try_send(());
        if let Some(flush) = flush
            && flush.run().is_err()
        {
            let mut queue = lock(&self.w.queue);
            queue.record_flush_failure();
            if let Some(condition) = queue.take_condition_change() {
                self.carry.push(EngineInput::Storage(condition));
            }
            state.record_stats(&queue.stats());
        }
    }

    /// Act on each swap outcome and relay it to its caller; a held swap switches the
    /// restarted drivers' write queues before this step's writes go out.
    fn finish_reloads(&mut self, reloads: Vec<ReloadOutcome>) {
        for outcome in reloads {
            self.handoff.finish(outcome, &mut self.w.commands);
        }
        self.handoff.reap();
    }

    /// Hand writes to their driver queues; a refusal is fed back as a failed write result.
    fn dispatch(&mut self, writes: Vec<DriverWrite>) {
        for w in writes {
            let request_id = w.request_id;
            let command = WriteCommand {
                request_id,
                tag_id: TagId(w.tag_id),
                value: w.value,
                fencing_term: Some(w.fencing_term),
            };
            let sent = self
                .w
                .commands
                .get(&w.driver_id)
                .is_some_and(|tx| tx.try_send(command).is_ok());
            if sent {
                add(&self.w.state.writes_dispatched, 1);
            } else {
                add(&self.w.state.writes_refused, 1);
                self.carry.push(EngineInput::WriteResult {
                    request_id,
                    ok: false,
                    detail: format!("driver '{}' command queue full or stopped", w.driver_id),
                });
            }
        }
    }
}
