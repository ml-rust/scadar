use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use scadar_core::{Quality, TagCatalogConfig, TagDataType, TagId, TagValue, VtqSample};

use super::bridge::{Bridge, Sample, WriteJob, with_link};
use super::config::BridgeConfig;
use super::convert::{quality_of, sample_ms, to_tag};
use crate::config::DriverSpec;
use crate::driver::error::{DriverError, PlanError};
use crate::driver::plan::PollPlan;
use crate::driver::traits::{FieldDriver, PointReading, WriteAck, WriteCommand};

/// Extra wait for a write reply beyond the read and write request timeouts.
const WRITE_REPLY_MARGIN: Duration = Duration::from_secs(1);

/// OPC UA client driver: one subscription per driver on a dedicated bridge thread.
///
/// `poll` drains queued data changes. While the session is down it fails, so the runner
/// reports comm loss as for Modbus. Writes read the node's current value to learn its data
/// type, then write the converted value. No fencing term is written: OPC UA has no fence
/// register.
#[derive(Debug)]
pub struct OpcUaDriver {
    id: String,
    plan: PollPlan,
    points: Vec<(TagId, TagDataType)>,
    by_tag: BTreeMap<TagId, usize>,
    last: BTreeMap<TagId, TagValue>,
    bridge: Bridge,
    grace_ms: u64,
    started_ms: Option<u64>,
    ever_up: bool,
    seen_losses: u64,
    floor_ms: i64,
    write_wait: Duration,
}

impl OpcUaDriver {
    /// Resolve the config, read the password secret, and start the bridge thread.
    ///
    /// # Errors
    ///
    /// [`DriverError::Plan`] for unknown tags; [`DriverError::Config`] for a missing
    /// `opcua` section, an unparsable node id, an unreadable password, or policy `none`
    /// without `allow_insecure`; [`DriverError::Thread`] when the thread cannot start.
    pub fn new(spec: &DriverSpec, catalog: &TagCatalogConfig) -> Result<Self, DriverError> {
        let cfg = BridgeConfig::resolve(spec, catalog)?;
        let tags: Vec<(TagId, String, TagDataType)> = cfg
            .items
            .iter()
            .map(|i| (i.tag_id, i.tag.clone(), i.tag_type))
            .collect();
        let points: Vec<(TagId, TagDataType)> = tags.iter().map(|(id, _, ty)| (*id, *ty)).collect();
        let mut by_tag = BTreeMap::new();
        for (i, (id, _)) in points.iter().enumerate() {
            by_tag.entry(*id).or_insert(i);
        }
        let write_wait = cfg
            .timeout
            .saturating_mul(2)
            .saturating_add(WRITE_REPLY_MARGIN);
        Ok(Self {
            id: spec.id.clone(),
            plan: PollPlan::tags_only(&tags),
            points,
            by_tag,
            last: BTreeMap::new(),
            bridge: Bridge::spawn(cfg)?,
            grace_ms: spec.timeout_ms,
            started_ms: None,
            ever_up: false,
            seen_losses: 0,
            floor_ms: 0,
            write_wait,
        })
    }

    /// Data changes dropped because the sample queue was full.
    #[must_use]
    pub fn dropped_samples(&self) -> u64 {
        self.bridge.dropped.load(Ordering::Relaxed)
    }

    fn reading(&mut self, sample: Sample, now_ms: i64) -> Option<PointReading> {
        let &(tag_id, ty) = self.points.get(sample.index)?;
        let dv = sample.value;
        let status_quality = dv.status.map_or(Quality::Good, quality_of);
        let converted = dv.value.as_ref().map(|v| to_tag(ty, v));
        let (value, quality) = match converted {
            Some(Ok(v)) => (Some(v), status_quality),
            Some(Err(_)) => (None, Quality::ConfigError),
            None if status_quality == Quality::Good => (None, Quality::ConfigError),
            None => (None, status_quality),
        };
        let value = match value {
            Some(v) => {
                self.last.insert(tag_id, v.clone());
                v
            }
            None => self.last.get(&tag_id).cloned().unwrap_or(match ty {
                TagDataType::Float => TagValue::Float(0.0),
                TagDataType::Int => TagValue::Int(0),
                TagDataType::Bool => TagValue::Bool(false),
            }),
        };
        let ts = sample_ms(&dv, now_ms).max(self.floor_ms);
        Some(PointReading {
            tag_id,
            vtq: VtqSample::new(tag_id, value, ts, quality),
        })
    }
}

impl FieldDriver for OpcUaDriver {
    fn id(&self) -> &str {
        &self.id
    }

    fn plan(&self) -> &PollPlan {
        &self.plan
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError> {
        let now = i64::try_from(now_ms).map_err(|_| PlanError::Timestamp(now_ms))?;
        let started = *self.started_ms.get_or_insert(now_ms);
        let (up, losses, reason) =
            with_link(&self.bridge.link, |l| (l.up, l.losses, l.reason.clone()));
        let samples: Vec<Sample> = self.bridge.samples.try_iter().collect();
        let lost_between = losses != self.seen_losses;
        self.seen_losses = losses;
        if up && !lost_between {
            self.ever_up = true;
            return Ok(samples
                .into_iter()
                .filter_map(|s| self.reading(s, now))
                .collect());
        }
        if !self.ever_up && !lost_between && now_ms.saturating_sub(started) < self.grace_ms {
            return Ok(Vec::new());
        }
        // Values queued before or across the loss are dropped; the server resends current
        // values when the subscription is restored. Later samples are never stamped before
        // this loss, so the CVT accepts them over the BadCommFailure readings.
        self.floor_ms = now;
        Err(DriverError::OpcUa {
            op: "session",
            message: if up {
                "session lost and restored".to_owned()
            } else {
                reason
            },
        })
    }

    fn write(&mut self, command: WriteCommand) -> Result<WriteAck, DriverError> {
        let index = *self
            .by_tag
            .get(&command.tag_id)
            .ok_or(PlanError::NotBound(command.tag_id))?;
        let (reply, answer) = sync_channel(1);
        self.bridge.submit(WriteJob {
            index,
            value: command.value,
            reply,
        })?;
        answer
            .recv_timeout(self.write_wait)
            .map_err(|_| DriverError::OpcUa {
                op: "write",
                message: "no reply from bridge".to_owned(),
            })??;
        Ok(WriteAck {
            request_id: command.request_id,
            tag_id: command.tag_id,
            fencing_term: None,
        })
    }
}
