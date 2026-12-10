//! Live context of a soak run: the bench, sessions that log in again when they lapse, and
//! the evidence (compliance writes, excursions, fault outcomes) judged at the end.

use std::time::{Duration, Instant};

use scadar_core::Quality;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fat::bench::{NodeProc, Secrets};
use crate::fat::config::{AUDITOR, HR_TSS, OPERATOR, TAG_TSS};
use crate::fat::node_api::conditions;
use crate::fat::process::{Deadline, now_ms, wait_for};
use crate::fat::sim_link::SimLink;

/// Longest wait for a value written at the simulator to reach the CVT.
pub(super) const CVT_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll period of every wait.
pub(super) const POLL: Duration = Duration::from_millis(100);
/// Condition code of a lost driver.
const COMM_LOSS: &str = "SCADA_COMM_LOSS";

/// One compliance-class value forced at the simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TssWrite {
    /// Register value (x10 mg/L).
    pub(super) register: u16,
    /// Wall-clock time of the write, Unix ms.
    pub(super) at_ms: i64,
    /// Whether the node's CVT showed it.
    pub(super) confirmed: bool,
}

/// Outcome of one fault or operator activity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultRecord {
    /// Fault kind.
    pub kind: String,
    /// Milliseconds since the run started.
    pub t_ms: u64,
    /// Whether the node returned to normal within the deadline.
    pub recovered: bool,
    /// Time from the end of the fault to normal, if recovered.
    pub recovery_ms: Option<u64>,
    /// What was done and observed.
    pub detail: String,
}

/// Bench handles, sessions, and evidence of one run.
pub(super) struct Ctx<'a> {
    pub(super) link: &'a SimLink,
    pub(super) node: &'a NodeProc,
    secrets: &'a Secrets,
    operator: String,
    auditor: String,
    pub(super) t0: Instant,
    tss_counter: u16,
    pub(super) setpoint_high: bool,
    /// Compliance values forced at the simulator.
    pub(super) tss: Vec<TssWrite>,
    /// Wall-clock times of level excursions, Unix ms.
    pub(super) excursions: Vec<i64>,
    /// Fault and activity outcomes.
    pub(super) faults: Vec<FaultRecord>,
}

fn lapsed(e: &str) -> bool {
    e.contains("answered 401") || e.contains("answered 403")
}

impl<'a> Ctx<'a> {
    pub(super) fn new(link: &'a SimLink, node: &'a NodeProc, secrets: &'a Secrets) -> Self {
        Self {
            link,
            node,
            secrets,
            operator: node.operator.clone(),
            auditor: node.auditor.clone(),
            t0: Instant::now(),
            tss_counter: 0,
            setpoint_high: false,
            tss: Vec::new(),
            excursions: Vec::new(),
            faults: Vec::new(),
        }
    }

    /// Milliseconds since the run started.
    pub(super) fn t_ms(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// `(value, quality)` of every CVT tag, logging the auditor in again if its session lapsed.
    pub(super) fn cvt(&mut self) -> Result<Vec<(u32, f64, Quality)>, String> {
        let samples = match self.node.api.cvt(&self.auditor) {
            Err(e) if lapsed(&e) => {
                self.auditor = self
                    .node
                    .api
                    .login(AUDITOR, &self.secrets.auditor_password)?;
                self.node.api.cvt(&self.auditor)?
            }
            other => other?,
        };
        Ok(samples
            .into_iter()
            .map(|s| (s.tag_id.0, s.value.as_f64(), s.quality))
            .collect())
    }

    /// Value of tag `id` in the CVT.
    pub(super) fn cvt_value(&mut self, id: u32) -> Result<Option<f64>, String> {
        Ok(self
            .cvt()?
            .into_iter()
            .find(|(t, _, _)| *t == id)
            .map(|(_, v, _)| v))
    }

    /// Post an operator action, logging the operator in again if its session lapsed.
    pub(super) fn control(&mut self, body: &Value) -> Result<Value, String> {
        match self.node.api.control(&self.operator, body) {
            Err(e) if lapsed(&e) => {
                self.operator = self
                    .node
                    .api
                    .login(OPERATOR, &self.secrets.operator_password)?;
                self.node.api.control(&self.operator, body)
            }
            other => other,
        }
    }

    /// Auditor session token.
    pub(super) fn auditor(&self) -> &str {
        &self.auditor
    }

    /// True when every CVT tag is good and no driver has lost communications.
    pub(super) fn comm_good(&mut self) -> Result<bool, String> {
        let all_good = self
            .cvt()
            .map(|c| !c.is_empty() && c.iter().all(|(_, _, q)| *q == Quality::Good))?;
        let lost = conditions(&self.node.api.health()?)
            .iter()
            .any(|c| c.starts_with(COMM_LOSS));
        Ok(all_good && !lost)
    }

    /// Wait until [`Ctx::comm_good`] holds.
    pub(super) fn wait_comm_good(&mut self, timeout: Duration) -> Result<(), String> {
        wait_for(
            Deadline::after(timeout),
            POLL,
            "all tags good and no comm loss",
            || Ok(self.comm_good()?.then_some(())),
        )
    }

    /// Force the next compliance value at the simulator and wait until the CVT shows it.
    pub(super) fn write_tss(&mut self) -> Result<(), String> {
        self.tss_counter = self.tss_counter.wrapping_add(1) % 800;
        let register = 100_u16.saturating_add(self.tss_counter);
        let at_ms = now_ms();
        self.link.step(HR_TSS, register)?;
        let want = f64::from(register) / 10.0;
        let seen = wait_for(
            Deadline::after(CVT_TIMEOUT),
            POLL,
            "compliance value in the CVT",
            || {
                Ok(self
                    .cvt_value(TAG_TSS.0)?
                    .filter(|v| (v - want).abs() < 0.05)
                    .map(|_| ()))
            },
        );
        self.tss.push(TssWrite {
            register,
            at_ms,
            confirmed: seen.is_ok(),
        });
        seen
    }
}
