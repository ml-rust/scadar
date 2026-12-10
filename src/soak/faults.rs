//! Fault slots: operator activity (level excursion with acknowledgement, SBO setpoint write,
//! WebSocket client churn) followed by one rotating disruption (simulator pause, external
//! SQLite write lock, connection reset plus freeze and thaw). Each records whether and how
//! fast the node recovered.

use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use super::ledger::{CVT_TIMEOUT, Ctx, FaultRecord, POLL};
use super::probe::parse_metrics;
use crate::fat::checks_audit::DbLock;
use crate::fat::config::{HR_LEVEL, LEVEL_HI, TAG_LEVEL, TAG_VSD_SP};
use crate::fat::node_api::{conditions, storage_u64};
use crate::fat::process::{Deadline, elapsed_ms, now_ms, wait_for};
use crate::fat::sim_link::SimLink;
use scadar_server::WsMessage;

/// Simulator pause that the node must ride through.
const PAUSE_MS: u64 = 3_000;
/// Longest wait for the node to return to normal after a disruption.
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest external write lock while waiting for the first failed delivery and spill.
const OUTAGE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for the spill and memory queue to drain after the lock is released.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
/// Simulator dynamics freeze length.
const FREEZE: Duration = Duration::from_secs(2);
/// WebSocket clients opened and closed per churn.
const WS_CLIENTS: usize = 4;
/// Longest wait for a WebSocket snapshot.
const WS_TIMEOUT: Duration = Duration::from_secs(3);
/// Normal wet well level register (2.00 m).
const LEVEL_NORMAL: u16 = 200;
/// Excursion level register (5.00 m).
const LEVEL_HIGH: u16 = 500;

/// Disruptions applied in rotation, one per slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Disruption {
    CommPause,
    StorageOutage,
    ResetFreeze,
}

/// Rotation order of [`Disruption`]s.
pub(super) const ROTATION: [Disruption; 3] = [
    Disruption::CommPause,
    Disruption::StorageOutage,
    Disruption::ResetFreeze,
];

/// Outcome detail and recovery time of a fault that recovered.
type Outcome = Result<(String, u64), String>;

/// Sends `pause 0` on drop so the simulator never stays paused.
struct Resume<'a>(&'a SimLink);

impl Drop for Resume<'_> {
    fn drop(&mut self) {
        let _ = self.0.command("pause 0");
        let _ = self.0.command("thaw");
    }
}

impl Ctx<'_> {
    fn record(&mut self, kind: &str, run: impl FnOnce(&mut Self) -> Outcome) {
        let t_ms = self.t_ms();
        let (recovered, recovery_ms, detail) = match run(self) {
            Ok((detail, ms)) => (true, Some(ms), detail),
            Err(e) => (false, None, e),
        };
        self.faults.push(FaultRecord {
            kind: kind.to_owned(),
            t_ms,
            recovered,
            recovery_ms,
            detail,
        });
    }

    /// Run slot `index`: the three operator activities, then the next disruption.
    pub(super) fn slot(&mut self, index: usize) {
        self.record("alarm_excursion", Self::excursion);
        self.record("sbo_write", Self::sbo_write);
        self.record("ws_churn", Self::ws_churn);
        match ROTATION.get(index % ROTATION.len()) {
            Some(Disruption::CommPause) => self.record("comm_pause", Self::comm_pause),
            Some(Disruption::StorageOutage) => self.record("storage_outage", Self::storage_outage),
            Some(Disruption::ResetFreeze) | None => {
                self.record("reset_freeze", Self::reset_freeze);
            }
        }
    }

    fn wait_level(&mut self, what: &str, accept: impl Fn(f64) -> bool) -> Result<(), String> {
        wait_for(Deadline::after(CVT_TIMEOUT), POLL, what, || {
            Ok(self
                .cvt_value(TAG_LEVEL.0)?
                .filter(|v| accept(*v))
                .map(|_| ()))
        })
    }

    fn excursion(&mut self) -> Outcome {
        let at = now_ms();
        self.link.step(HR_LEVEL, LEVEL_HIGH)?;
        self.excursions.push(at);
        let high = self.wait_level("level above the high limit", |v| v > LEVEL_HI);
        self.link.step(HR_LEVEL, LEVEL_NORMAL)?;
        high?;
        let start = Instant::now();
        self.wait_level("level back to normal", |v| v < LEVEL_HI - 1.0)?;
        let ms = elapsed_ms(start);
        self.control(&json!({ "action": "ack", "tag": TAG_LEVEL.1 }))
            .map_err(|e| format!("acknowledge: {e}"))?;
        Ok((
            format!("level 5.00 m forced and restored after {ms} ms; acknowledged"),
            ms,
        ))
    }

    fn sbo_write(&mut self) -> Outcome {
        self.setpoint_high = !self.setpoint_high;
        let value = if self.setpoint_high { 60.0 } else { 40.0 };
        let command_id = format!("soak-{}", now_ms());
        for action in ["select", "operate"] {
            let body = json!({
                "action": action,
                "tag": TAG_VSD_SP.1,
                "command_id": command_id,
                "value": value,
                "reason": "soak",
            });
            self.control(&body).map_err(|e| format!("{action}: {e}"))?;
        }
        let start = Instant::now();
        wait_for(
            Deadline::after(CVT_TIMEOUT),
            POLL,
            "setpoint readback",
            || {
                Ok(self
                    .cvt_value(TAG_VSD_SP.0)?
                    .filter(|v| (v - value).abs() < 0.05)
                    .map(|_| ()))
            },
        )?;
        let ms = elapsed_ms(start);
        Ok((
            format!(
                "select and operate {} to {value}; read back after {ms} ms",
                TAG_VSD_SP.1
            ),
            ms,
        ))
    }

    fn ws_subscribers(&self) -> Result<u64, String> {
        parse_metrics(&self.node.api.metrics()?)
            .get("scadar_ws_subscribers")
            .copied()
            .ok_or_else(|| "metrics have no scadar_ws_subscribers".to_owned())
    }

    fn ws_churn(&mut self) -> Outcome {
        let mut clients = Vec::new();
        for i in 0..WS_CLIENTS {
            let mut ws = self.node.api.ws(self.auditor())?;
            match ws.next_message(WS_TIMEOUT) {
                Ok(Some(WsMessage::Binary(_))) => clients.push(ws),
                other => return Err(format!("client {i} got no snapshot: {other:?}")),
            }
        }
        for ws in clients {
            ws.close();
        }
        let start = Instant::now();
        wait_for(
            Deadline::after(RECOVERY_TIMEOUT),
            POLL,
            "no WebSocket subscribers",
            || Ok((self.ws_subscribers()? == 0).then_some(())),
        )?;
        let ms = elapsed_ms(start);
        Ok((
            format!(
                "{WS_CLIENTS} clients received a snapshot and closed; subscribers back to 0 after {ms} ms"
            ),
            ms,
        ))
    }

    fn comm_pause(&mut self) -> Outcome {
        let link = self.link;
        let resume = Resume(link);
        link.command(&format!("pause {PAUSE_MS}"))?;
        let paused = Instant::now();
        wait_for(
            Deadline::after(Duration::from_millis(PAUSE_MS)),
            POLL,
            "comm loss",
            || {
                let lost = conditions(&self.node.api.health()?)
                    .iter()
                    .any(|c| c.starts_with("SCADA_COMM_LOSS"));
                Ok(lost.then_some(()))
            },
        )?;
        let lost_ms = elapsed_ms(paused);
        let left = Duration::from_millis(PAUSE_MS).saturating_sub(paused.elapsed());
        thread::sleep(left);
        drop(resume);
        let start = Instant::now();
        self.wait_comm_good(RECOVERY_TIMEOUT)?;
        let ms = elapsed_ms(start);
        Ok((
            format!(
                "sim paused {PAUSE_MS} ms: comm loss after {lost_ms} ms; all tags good {ms} ms after resume"
            ),
            ms,
        ))
    }

    fn storage_outage(&mut self) -> Outcome {
        let before = self.node.api.health()?;
        let failures0 = storage_u64(&before, "store_failures").unwrap_or(0);
        let mut lock = DbLock::acquire(&self.node.db_path())?;
        let locked = Instant::now();
        let deadline = Deadline::after(OUTAGE_TIMEOUT);
        let mut peak = 0;
        let outage = loop {
            if let Err(e) = self.write_tss() {
                break Err(e);
            }
            let detail = self.node.api.health()?;
            let spill = storage_u64(&detail, "spill_items").unwrap_or(0);
            peak = peak.max(spill);
            let failures = storage_u64(&detail, "store_failures").unwrap_or(0);
            if spill > 0 && failures > failures0 {
                break Ok(());
            }
            if deadline.passed() {
                break Err(format!(
                    "no spill and failed delivery within {OUTAGE_TIMEOUT:?}"
                ));
            }
            thread::sleep(Duration::from_millis(300));
        };
        let held = elapsed_ms(locked);
        let released = lock.release();
        outage?;
        released?;
        let start = Instant::now();
        wait_for(
            Deadline::after(DRAIN_TIMEOUT),
            Duration::from_millis(200),
            "spill and queue drained",
            || {
                let d = self.node.api.health()?;
                let drained = storage_u64(&d, "spill_items") == Some(0)
                    && storage_u64(&d, "queue_critical") == Some(0)
                    && d.get("storage")
                        .and_then(|s| s.get("store_ok"))
                        .and_then(serde_json::Value::as_bool)
                        == Some(true);
                Ok(drained.then_some(()))
            },
        )?;
        let ms = elapsed_ms(start);
        Ok((
            format!(
                "SQLite write lock held {held} ms: spill peaked at {peak} items; drained {ms} ms after release"
            ),
            ms,
        ))
    }

    fn reset_freeze(&mut self) -> Outcome {
        let link = self.link;
        let resume = Resume(link);
        link.command("rst")?;
        self.wait_comm_good(RECOVERY_TIMEOUT)
            .map_err(|e| format!("after rst: {e}"))?;
        link.command("freeze")?;
        thread::sleep(FREEZE);
        link.command("thaw")?;
        drop(resume);
        let start = Instant::now();
        self.wait_comm_good(RECOVERY_TIMEOUT)
            .map_err(|e| format!("after thaw: {e}"))?;
        let ms = elapsed_ms(start);
        Ok((
            format!(
                "connections reset, dynamics frozen {} ms and thawed; all tags good {ms} ms later",
                FREEZE.as_millis()
            ),
            ms,
        ))
    }
}
