//! Single-threaded soak harness: a [`SimDriver`] polled on a [`VirtualClock`], the real
//! [`Engine`], and the real ingest queue, file spill, SDT writer, and SQLite stores, wired
//! the way the host's engine and storage threads wire them.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use scadar_core::{
    AuthConfig, AuthSession, CredentialStore, IngestStats, IngestTier, LoginChannel,
    MAX_CLAIM_BATCH, PasswordHasherPolicy, Role, TagId, TagValue, TwoTierIngestPolicy, VtqSample,
};
use scadar_store::{
    FileSpill, HistorianWriter, IngestItem, IngestQueue, IngestSink, SdtDefaults, SpillConfig,
    SqliteStore, SyncPolicy,
};
use scadar_worm::Ed25519SoftwareSigner;

use super::super::support::{FlakyStore, TempDir};
use super::ledger::Ledger;
use super::plant::{
    DRIVER, FLOW, HOUR_MS, LEVEL, Noise, OPERATOR, PASSWORD, PRESSURE, SETPOINT, START_MS, SboStep,
    Slot, TICK_MS, loaded, process_words, slot,
};
use crate::config::DriverArea;
use crate::driver::{
    Clock, CommTracker, DriverEvent, FieldDriver, SimDriver, VirtualClock, WriteCommand,
};
use crate::engine::{
    AuditSetup, Engine, EngineInput, OperatorAction, OperatorCommand, Outputs,
    SCADA_READBACK_MISMATCH,
};

type Store = FlakyStore;

/// Delay between an alarm activation and the operator's acknowledgement.
const ACK_DELAY_MS: u64 = 30_000;
/// Operator idle timeout; the half-hourly SBO commands keep the session active.
const IDLE_TIMEOUT_MS: i64 = 2 * 3_600_000;

/// Everything one virtual run owns.
pub(super) struct Harness {
    clock: VirtualClock,
    engine: Engine,
    sim: SimDriver,
    comm: CommTracker,
    queue: IngestQueue<FileSpill<IngestItem>>,
    sink: IngestSink<Store, Store>,
    fail: Arc<AtomicBool>,
    carry: Vec<EngineInput>,
    operator: AuthSession,
    noise: Noise,
    prev: Slot,
    ack_at: Option<u64>,
    next_correlation: u64,
    setpoint: u16,
    /// Evidence gathered while running.
    pub(super) ledger: Ledger,
}

fn operator_session() -> Result<AuthSession, Box<dyn Error>> {
    let mut store = CredentialStore::new(AuthConfig {
        hasher: PasswordHasherPolicy::argon2id(19_456, 2, 1)?,
        idle_timeout_ms: IDLE_TIMEOUT_MS,
        ..AuthConfig::default()
    })?;
    store.upsert_user(OPERATOR, Role::Operator, PASSWORD, b"soak-salt-012345")?;
    Ok(store.authenticate(
        OPERATOR,
        PASSWORD,
        LoginChannel::LocalConsole,
        i64::try_from(START_MS)?,
    )?)
}

impl Harness {
    /// Open the stores and spill under `dir` and build the engine and driver.
    pub(super) fn new(dir: &TempDir) -> Result<Self, Box<dyn Error>> {
        let loaded = loaded()?;
        let spec = loaded
            .config
            .drivers
            .first()
            .ok_or("no driver configured")?;
        let mut sim = SimDriver::new(spec, &loaded.catalog)?;
        sim.set(DriverArea::Holding, SETPOINT.1, 500);
        std::fs::create_dir_all(dir.0.join("data"))?;
        let fail = Arc::new(AtomicBool::new(false));
        let store = || -> Result<Store, Box<dyn Error>> {
            Ok(FlakyStore {
                inner: SqliteStore::open(dir.db())?,
                fail: Arc::clone(&fail),
            })
        };
        let spill = FileSpill::<IngestItem>::open(SpillConfig {
            path: dir.spill(),
            sync: SyncPolicy::EveryAppend,
            max_bytes: loaded.config.storage.spill.max_bytes,
        })?;
        let capacity = loaded.config.storage.memory_capacity;
        let queue = IngestQueue::new(TwoTierIngestPolicy::with_spill(capacity, capacity, spill)?);
        let sdt = &loaded.config.storage.sdt_defaults;
        let writer = HistorianWriter::from_catalog(
            &loaded.catalog,
            SdtDefaults::new(sdt.deviation, u64::try_from(sdt.max_interval_ms)?)?,
        )?;
        let sink = IngestSink::new(writer, store()?, store()?);
        let setup = AuditSetup {
            signer: Box::new(Ed25519SoftwareSigner::from_seed("soak", [9; 32])),
            epoch: 1,
            head: None,
        };
        Ok(Self {
            clock: VirtualClock::new(START_MS),
            engine: Engine::new(&loaded, setup)?,
            sim,
            comm: CommTracker::default(),
            queue,
            sink,
            fail,
            carry: vec![EngineInput::Startup],
            operator: operator_session()?,
            noise: Noise::new(0x5eed_50a4),
            prev: slot(0),
            ack_at: None,
            next_correlation: 1,
            setpoint: 500,
            ledger: Ledger::default(),
        })
    }

    /// Run `duration_ms` of virtual time, then stop the engine and drain storage.
    pub(super) fn run(&mut self, duration_ms: u64) -> Result<(), Box<dyn Error>> {
        let mut elapsed = 0;
        while elapsed < duration_ms {
            self.tick(elapsed)?;
            self.clock.advance(TICK_MS);
            elapsed = elapsed.saturating_add(TICK_MS);
            if elapsed % HOUR_MS == 0 {
                self.ledger.footprints.push(self.footprint());
            }
        }
        self.fail.store(false, Ordering::Release);
        let mut inputs = std::mem::take(&mut self.carry);
        inputs.push(EngineInput::Shutdown {
            reason: "soak end".to_owned(),
        });
        let now = self.clock.now_ms();
        let out = self.engine.step(now, inputs);
        self.route(now, out)?;
        self.pump();
        self.sink.flush_sdt()?;
        self.ledger.final_stats = Some(self.queue.stats());
        Ok(())
    }

    /// Engine and queue sizes.
    pub(super) fn footprint(&self) -> BTreeMap<&'static str, usize> {
        let mut map = self.engine.footprint();
        let stats = self.queue.stats();
        map.insert("queue_telemetry", stats.telemetry_len);
        map.insert("queue_critical", stats.critical_len);
        map.insert("queue_spill", stats.spill_len);
        map
    }

    fn operator(&mut self, action: OperatorAction) -> EngineInput {
        let correlation_id = self.next_correlation;
        self.next_correlation = self.next_correlation.saturating_add(1);
        EngineInput::Operator(OperatorCommand {
            correlation_id,
            session: self.operator.clone(),
            action,
        })
    }

    fn plant(&mut self, elapsed: u64, now: u64, s: Slot) -> Result<(), Box<dyn Error>> {
        let [level, flow, pressure] = process_words(elapsed, s.excursion, &mut self.noise)?;
        self.sim.set(DriverArea::Holding, LEVEL.1, level);
        self.sim.set(DriverArea::Holding, FLOW.1, flow);
        self.sim.set(DriverArea::Holding, PRESSURE.1, pressure);
        if s.comm_loss {
            self.sim.fail_next(1);
        }
        self.fail.store(s.storage_outage, Ordering::Release);
        let l = &mut self.ledger;
        if s.excursion && !self.prev.excursion {
            l.excursions = l.excursions.saturating_add(1);
            l.pending_excursion = Some(now);
        }
        if !s.excursion && self.prev.excursion && l.pending_excursion.take().is_some() {
            l.missed_alarms = l.missed_alarms.saturating_add(1);
        }
        if s.storage_outage && !self.prev.storage_outage {
            l.outages = l.outages.saturating_add(1);
        }
        if !s.storage_outage && self.prev.storage_outage {
            l.recovering_since = Some(now);
        }
        if s.comm_loss && !self.prev.comm_loss {
            l.comm_losses = l.comm_losses.saturating_add(1);
        }
        Ok(())
    }

    fn inputs(&mut self, now: u64, s: Slot) -> Vec<EngineInput> {
        let mut inputs = std::mem::take(&mut self.carry);
        let result = self.sim.poll(now);
        for event in self.comm.on_poll(DRIVER, self.sim.plan(), result, now) {
            inputs.push(match event {
                DriverEvent::Readings {
                    driver_id,
                    readings,
                } => EngineInput::Readings {
                    driver_id,
                    readings: readings
                        .into_iter()
                        .map(|r| VtqSample {
                            tag_id: r.tag_id,
                            ..r.vtq
                        })
                        .collect(),
                },
                DriverEvent::CommLost { driver_id, .. } => EngineInput::CommLost { driver_id },
                DriverEvent::CommRestored { driver_id } => EngineInput::CommRestored { driver_id },
                DriverEvent::WriteResult { request_id, .. } => EngineInput::WriteResult {
                    request_id,
                    ok: false,
                    detail: "unexpected poll write result".to_owned(),
                },
            });
        }
        if self.ack_at.is_some_and(|at| now >= at) {
            self.ack_at = None;
            inputs.push(self.operator(OperatorAction::Ack { tag_id: LEVEL.0 }));
        }
        let command_id = format!("sp-{}", now / 60_000);
        let value = TagValue::Float(f64::from(self.setpoint) / 10.0);
        match s.sbo {
            Some(SboStep::Select) => {
                self.setpoint = if self.setpoint == 500 { 650 } else { 500 };
                let value = TagValue::Float(f64::from(self.setpoint) / 10.0);
                inputs.push(self.operator(OperatorAction::Select {
                    tag_id: SETPOINT.0,
                    command_id,
                    value,
                    reason: "SOAK".to_owned(),
                }));
            }
            Some(SboStep::Operate) => {
                inputs.push(self.operator(OperatorAction::Operate {
                    tag_id: SETPOINT.0,
                    command_id,
                    value,
                    reason: "SOAK".to_owned(),
                }));
            }
            None => {}
        }
        if s.auth_failure {
            inputs.push(EngineInput::AuthFailure {
                actor: "mallory".to_owned(),
                peer: Some("192.0.2.7".to_owned()),
            });
        }
        inputs.push(EngineInput::Tick);
        inputs
    }

    fn tick(&mut self, elapsed: u64) -> Result<(), Box<dyn Error>> {
        let now = self.clock.now_ms();
        let s = slot(elapsed);
        self.plant(elapsed, now, s)?;
        let inputs = self.inputs(now, s);
        let started = Instant::now();
        let out = self.engine.step(now, inputs);
        let micros = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.ledger.step_ns.push(micros);
        self.route(now, out)?;
        self.pump();
        let stats = self.queue.stats();
        let l = &mut self.ledger;
        l.peak_spill = l.peak_spill.max(stats.spill_len);
        l.peak_cvt = l.peak_cvt.max(self.engine.cvt().len());
        if let Some(since) = l.recovering_since
            && stats.critical_len == 0
            && stats.spill_len == 0
        {
            l.recovering_since = None;
            l.recovery_ms.push(now.saturating_sub(since));
        }
        self.prev = s;
        Ok(())
    }

    /// Route one step's outputs as the host's engine thread does.
    fn route(&mut self, now: u64, out: Outputs) -> Result<(), Box<dyn Error>> {
        for reply in out.replies {
            if let Err(e) = &reply.result {
                self.ledger
                    .refused
                    .push(format!("{}: {e}", reply.correlation_id));
            }
            self.operator = reply.session;
        }
        self.ledger
            .faults
            .extend(out.faults.iter().map(ToString::to_string));
        for c in &out.conditions {
            if c.active && c.code == SCADA_READBACK_MISMATCH {
                self.ledger.readback_mismatches = self.ledger.readback_mismatches.saturating_add(1);
            }
        }
        for (tier, item) in out.ingest {
            self.ledger
                .note(now, tier, &item, &mut self.ack_at, ACK_DELAY_MS);
            match (tier, item) {
                (IngestTier::Telemetry, IngestItem::Sample(sample)) => {
                    self.queue.submit_telemetry(sample);
                }
                (_, item) => {
                    if self.queue.submit_critical(item).is_err() {
                        self.ledger.critical_rejected =
                            self.ledger.critical_rejected.saturating_add(1);
                    }
                }
            }
        }
        if let Some(condition) = self.queue.take_condition_change() {
            self.carry.push(EngineInput::Storage(condition));
        }
        for w in out.driver_writes {
            let request_id = w.request_id;
            let result = self.sim.write(WriteCommand {
                request_id,
                tag_id: TagId(w.tag_id),
                value: w.value,
                fencing_term: Some(w.fencing_term),
            });
            self.ledger.writes = self.ledger.writes.saturating_add(1);
            self.carry.push(EngineInput::WriteResult {
                request_id,
                ok: result.is_ok(),
                detail: result.map_or_else(|e| e.to_string(), |_| "acknowledged".to_owned()),
            });
        }
        Ok(())
    }

    /// Deliver until the queue is empty or a critical write fails, as the storage thread does.
    fn pump(&mut self) {
        loop {
            let mut batch = match self.queue.claim_batch(MAX_CLAIM_BATCH) {
                Ok(batch) => batch,
                Err(e) => {
                    self.ledger.faults.push(format!("claim: {e}"));
                    return;
                }
            };
            if batch.is_empty() {
                self.queue.requeue_batch(batch);
                return;
            }
            let report = self.sink.deliver(&batch);
            let rest = batch.split_off(report.settled);
            if let Err(e) = self.queue.ack_batch(batch) {
                self.ledger.faults.push(format!("ack: {e}"));
            }
            self.queue.requeue_batch(rest);
            self.ledger.store_failures = self
                .ledger
                .store_failures
                .saturating_add(u64::from(report.failure.is_some()));
            if report.failure.is_some() || report.settled == 0 {
                return;
            }
        }
    }

    /// Final queue statistics; `None` before [`Harness::run`] finished.
    pub(super) fn final_stats(&self) -> Option<IngestStats> {
        self.ledger.final_stats
    }
}
