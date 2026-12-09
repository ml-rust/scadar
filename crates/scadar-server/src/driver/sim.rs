use std::collections::BTreeMap;

use scadar_core::{FencingGuard, TagCatalogConfig};

use super::error::DriverError;
use super::plan::{BlockData, PollPlan, WireWrite};
use super::traits::{FieldDriver, PointReading, WriteAck, WriteCommand, write_sequence};
use crate::config::{DriverArea, DriverSpec};

/// In-process driver over a register image with scripted changes and injected faults.
///
/// Unset addresses read 0. Coils and discretes store 0 or 1. With a fence register, a write
/// whose term is below the highest term seen is refused with [`DriverError::Fenced`], as a
/// fencing PLC would.
#[derive(Debug, Clone)]
pub struct SimDriver {
    id: String,
    plan: PollPlan,
    image: BTreeMap<(DriverArea, u16), u16>,
    script: BTreeMap<u64, Vec<(DriverArea, u16, u16)>>,
    faults: BTreeMap<u64, u32>,
    fail_remaining: u32,
    polls: u64,
    guard: FencingGuard,
}

impl SimDriver {
    /// Build from config; the endpoint is ignored.
    ///
    /// # Errors
    ///
    /// [`DriverError::Plan`] when the points do not resolve against `catalog`.
    pub fn new(spec: &DriverSpec, catalog: &TagCatalogConfig) -> Result<Self, DriverError> {
        Ok(Self::from_plan(&spec.id, PollPlan::build(spec, catalog)?))
    }

    /// Build from a resolved plan.
    #[must_use]
    pub fn from_plan(id: &str, plan: PollPlan) -> Self {
        Self {
            id: id.to_owned(),
            plan,
            image: BTreeMap::new(),
            script: BTreeMap::new(),
            faults: BTreeMap::new(),
            fail_remaining: 0,
            polls: 0,
            guard: FencingGuard::new(),
        }
    }

    /// Set one image word.
    pub fn set(&mut self, area: DriverArea, address: u16, value: u16) {
        self.image.insert((area, address), value);
    }

    /// Read one image word.
    #[must_use]
    pub fn get(&self, area: DriverArea, address: u16) -> Option<u16> {
        self.image.get(&(area, address)).copied()
    }

    /// Set a word just before poll number `at_poll` (0-based).
    pub fn script(&mut self, at_poll: u64, area: DriverArea, address: u16, value: u16) {
        self.script
            .entry(at_poll)
            .or_default()
            .push((area, address, value));
    }

    /// Fail the next `polls` polls.
    pub fn fail_next(&mut self, polls: u32) {
        self.fail_remaining = self.fail_remaining.saturating_add(polls);
    }

    /// Fail `polls` polls starting at poll number `at_poll` (0-based).
    pub fn script_fault(&mut self, at_poll: u64, polls: u32) {
        let slot = self.faults.entry(at_poll).or_insert(0);
        *slot = slot.saturating_add(polls);
    }

    /// Polls attempted so far.
    #[must_use]
    pub const fn polls(&self) -> u64 {
        self.polls
    }

    /// Highest fencing term accepted.
    #[must_use]
    pub const fn highest_term(&self) -> u64 {
        self.guard.highest_seen_term()
    }

    fn word(&self, area: DriverArea, address: u32) -> u16 {
        u16::try_from(address)
            .ok()
            .and_then(|a| self.get(area, a))
            .unwrap_or(0)
    }

    fn apply(&mut self, write: &WireWrite) {
        match write {
            WireWrite::Coil { address, value } => {
                self.set(DriverArea::Coil, *address, u16::from(*value));
            }
            WireWrite::Register { address, value } => {
                self.set(DriverArea::Holding, *address, *value);
            }
            WireWrite::Registers { start, values } => {
                for (a, v) in (*start..=u16::MAX).zip(values) {
                    self.set(DriverArea::Holding, a, *v);
                }
            }
        }
    }
}

impl FieldDriver for SimDriver {
    fn id(&self) -> &str {
        &self.id
    }

    fn plan(&self) -> &PollPlan {
        &self.plan
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError> {
        let index = self.polls;
        self.polls = self.polls.saturating_add(1);
        for (area, address, value) in self.script.remove(&index).unwrap_or_default() {
            self.set(area, address, value);
        }
        if let Some(n) = self.faults.remove(&index) {
            self.fail_remaining = self.fail_remaining.saturating_add(n);
        }
        if self.fail_remaining > 0 {
            self.fail_remaining -= 1;
            return Err(DriverError::Injected);
        }
        let mut out = Vec::new();
        for req in self.plan.requests() {
            let addrs = u32::from(req.start)..u32::from(req.start) + u32::from(req.count);
            let data = if req.area.is_bit() {
                BlockData::Bits(addrs.map(|a| self.word(req.area, a) != 0).collect())
            } else {
                BlockData::Registers(addrs.map(|a| self.word(req.area, a)).collect())
            };
            out.extend(self.plan.decode(req, &data, now_ms)?);
        }
        Ok(out)
    }

    fn write(&mut self, command: WriteCommand) -> Result<WriteAck, DriverError> {
        let seq = write_sequence(&self.plan, &command)?;
        let fenced = self.plan.fence_register().is_some();
        let term = if fenced { command.fencing_term } else { None };
        if let Some(t) = term {
            self.guard.check_write(t).map_err(|_| DriverError::Fenced {
                term: t,
                highest: self.guard.highest_seen_term(),
            })?;
            self.guard.observe_term(t);
        }
        for w in &seq {
            self.apply(w);
        }
        Ok(WriteAck {
            request_id: command.request_id,
            tag_id: command.tag_id,
            fencing_term: term,
        })
    }
}
