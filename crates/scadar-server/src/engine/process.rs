use scadar_core::{
    AlarmPriority, Quality, SecurityEvent, SecurityEventKind, SecuritySeverity, TagDataType, TagId,
    TagValue, VtqSample,
};
use scadar_store::{HistorianSample, IngestItem};
use serde::Serialize;

use super::error::EngineError;
use super::io::{ConditionChange, Outputs, SCADA_COMM_LOSS};
use super::state::{Comm, Engine};

#[derive(Serialize)]
struct CommPayload<'a> {
    driver_id: &'a str,
    tags: usize,
}

const fn placeholder(data_type: Option<TagDataType>) -> TagValue {
    match data_type {
        Some(TagDataType::Int) => TagValue::Int(0),
        Some(TagDataType::Bool) => TagValue::Bool(false),
        Some(TagDataType::Float) | None => TagValue::Float(0.0),
    }
}

impl Engine {
    pub(super) fn on_readings(
        &mut self,
        now: i64,
        driver_id: &str,
        readings: Vec<VtqSample>,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.comm_up(now, driver_id, out)?;
        for sample in readings {
            if let Err(e) = self.apply_reading(now, driver_id, sample, out) {
                out.faults.push(e);
            }
        }
        Ok(())
    }

    fn apply_reading(
        &mut self,
        now: i64,
        driver_id: &str,
        sample: VtqSample,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        if self.tag_driver.get(&sample.tag_id).map(String::as_str) != Some(driver_id) {
            return Err(EngineError::ForeignTag {
                tag_id: sample.tag_id.0,
                driver_id: driver_id.to_owned(),
            });
        }
        if !self.cvt.update(sample.clone())? {
            return Ok(());
        }
        self.publish(&sample, sample.timestamp_ms, out);
        self.check_readback(now, &sample, out)?;
        self.evaluate_alarm(now, &sample, out)
    }

    /// Emit a CVT delta and a historian sample stamped `historian_ms`.
    fn publish(&self, sample: &VtqSample, historian_ms: i64, out: &mut Outputs) {
        out.cvt_deltas.push(sample.clone());
        let tier = self
            .classes
            .get(&sample.tag_id)
            .copied()
            .unwrap_or_default()
            .ingest_tier();
        out.ingest.push((
            tier,
            IngestItem::Sample(HistorianSample {
                tag_id: sample.tag_id,
                timestamp_ms: historian_ms,
                value: sample.value.as_f64(),
                quality: sample.quality,
            }),
        ));
    }

    pub(super) fn on_comm_lost(
        &mut self,
        now: i64,
        driver_id: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let link = self.link_mut(driver_id)?;
        if link.comm == Comm::Down {
            return Ok(());
        }
        link.comm = Comm::Down;
        let tags: Vec<TagId> = link.tags.iter().copied().collect();
        self.comm_change(now, driver_id, tags.len(), false, out)?;
        for tag in tags {
            if let Err(e) = self.mark_bad(now, tag, out) {
                out.faults.push(e);
            }
        }
        Ok(())
    }

    /// Mark the driver's communications up; a recovery from loss is audited.
    pub(super) fn comm_up(
        &mut self,
        now: i64,
        driver_id: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let link = self.link_mut(driver_id)?;
        let previous = link.comm;
        link.comm = Comm::Up;
        let tags = link.tags.len();
        if previous == Comm::Down {
            self.comm_change(now, driver_id, tags, true, out)?;
        }
        Ok(())
    }

    fn link_mut(&mut self, driver_id: &str) -> Result<&mut super::state::DriverLink, EngineError> {
        self.drivers
            .get_mut(driver_id)
            .ok_or_else(|| EngineError::UnknownDriver {
                driver_id: driver_id.to_owned(),
            })
    }

    fn comm_change(
        &mut self,
        now: i64,
        driver_id: &str,
        tags: usize,
        restored: bool,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let event_type = if restored {
            "comm.restored"
        } else {
            "comm.lost"
        };
        self.audit
            .seal(out, now, event_type, &CommPayload { driver_id, tags })?;
        out.conditions.push(ConditionChange {
            code: SCADA_COMM_LOSS,
            subject: driver_id.to_owned(),
            priority: AlarmPriority::High,
            active: !restored,
        });
        let (severity, message) = if restored {
            (
                SecuritySeverity::Notice,
                format!("driver {driver_id} communications restored"),
            )
        } else {
            (
                SecuritySeverity::Critical,
                format!("driver {driver_id} communications lost"),
            )
        };
        let event = SecurityEvent::new(
            SecurityEventKind::PlcCommsLoss,
            severity,
            now,
            self.node_id.clone(),
            self.options.app_name.clone(),
            driver_id,
            message,
        )
        .with_detail("plc_id", driver_id)
        .with_detail("state", if restored { "restored" } else { "lost" });
        self.emit_security(now, event, out)
    }

    fn mark_bad(&mut self, now: i64, tag: TagId, out: &mut Outputs) -> Result<(), EngineError> {
        let (value, ts) = match self.cvt.get(tag) {
            Some(s) if s.quality == Quality::BadCommFailure => return Ok(()),
            Some(s) => (s.value.clone(), s.timestamp_ms),
            None => (placeholder(self.data_types.get(&tag).copied()), now),
        };
        let sample = VtqSample::new(tag, value, ts, Quality::BadCommFailure);
        self.cvt.update(sample.clone())?;
        self.publish(&sample, now, out);
        self.evaluate_alarm(now, &sample, out)
    }

    /// Mark samples past their per-tag maximum age stale and re-evaluate their alarms.
    pub(super) fn mark_stale(&mut self, now: i64, out: &mut Outputs) -> Result<(), EngineError> {
        for tag in self.cvt.mark_stale(now, &self.max_age) {
            let Some(sample) = self.cvt.get(tag).cloned() else {
                continue;
            };
            self.publish(&sample, now, out);
            if let Err(e) = self.evaluate_alarm(now, &sample, out) {
                out.faults.push(e);
            }
        }
        Ok(())
    }
}
