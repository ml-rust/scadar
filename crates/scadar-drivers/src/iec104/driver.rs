use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use scadar_core::{TagCatalogConfig, TagDataType, TagId, TagValue, VtqSample};

use super::asdu::{Command, CommandValue};
use super::bridge::{Bridge, CommandJob, Update};
use super::config::{Point, resolve};
use super::convert::convert;
use crate::error::{DriverError, PlanError};
use crate::link_state::{LinkView, LinkWatch};
use crate::plan::PollPlan;
use crate::spec::{DriverSpec, Iec104Command};
use crate::traits::{FieldDriver, PointReading, WriteAck, WriteCommand};

/// Extra wait for a command reply beyond the confirmation timeouts.
const COMMAND_REPLY_MARGIN: Duration = Duration::from_secs(1);

/// IEC 60870-5-104 client (controlling station) on a dedicated link thread.
///
/// `poll` drains objects received since the last poll: interrogation replies, spontaneous,
/// and periodic data. While the link is down it fails, so the runner reports comm loss as
/// for Modbus. Writes send a single, double, or set point command; a tag whose write policy
/// is Select-Before-Operate is selected first, then executed. No fencing term is written:
/// IEC 104 has no fence register.
#[derive(Debug)]
pub struct Iec104Driver {
    id: String,
    plan: PollPlan,
    points: Vec<Point>,
    by_tag: BTreeMap<TagId, usize>,
    last: BTreeMap<TagId, TagValue>,
    bridge: Bridge,
    watch: LinkWatch,
    floor_ms: i64,
    command_wait: Duration,
}

impl Iec104Driver {
    /// Resolve the config, load TLS files, and start the link thread.
    ///
    /// # Errors
    ///
    /// [`DriverError::Config`] for a missing `iec104` section, a broken rule, or an unusable
    /// TLS file; [`DriverError::Thread`] when the thread cannot start.
    pub fn new(spec: &DriverSpec, catalog: &TagCatalogConfig) -> Result<Self, DriverError> {
        let (settings, points) = resolve(spec, catalog)?;
        let tags: Vec<(TagId, String, TagDataType)> = points
            .iter()
            .map(|p| (p.tag_id, p.tag.clone(), p.tag_type))
            .collect();
        let mut by_tag = BTreeMap::new();
        for (i, p) in points.iter().enumerate() {
            by_tag.entry(p.tag_id).or_insert(i);
        }
        // Select and execute confirmations plus termination, each within the timeout.
        let command_wait = settings
            .command_timeout
            .saturating_mul(3)
            .saturating_add(COMMAND_REPLY_MARGIN);
        Ok(Self {
            id: spec.id.clone(),
            plan: PollPlan::tags_only(&tags),
            points,
            by_tag,
            last: BTreeMap::new(),
            bridge: Bridge::spawn(settings)?,
            watch: LinkWatch::new(spec.timeout_ms),
            floor_ms: 0,
            command_wait,
        })
    }

    /// Received objects dropped because the queue was full.
    #[must_use]
    pub fn dropped_objects(&self) -> u64 {
        self.bridge.dropped.load(Ordering::Relaxed)
    }

    fn reading(&mut self, update: &Update, now_ms: i64) -> Option<PointReading> {
        let p = self.points.get(update.index)?;
        let c = convert(p, &update.object);
        let tag_id = p.tag_id;
        let value = match c.value {
            Some(v) => {
                self.last.insert(tag_id, v.clone());
                v
            }
            None => self.last.get(&tag_id).cloned().unwrap_or(match p.tag_type {
                TagDataType::Float => TagValue::Float(0.0),
                TagDataType::Int => TagValue::Int(0),
                TagDataType::Bool => TagValue::Bool(false),
            }),
        };
        let ts = c.source_ms.unwrap_or(now_ms).max(self.floor_ms);
        Some(PointReading {
            tag_id,
            vtq: VtqSample::new(tag_id, value, ts, c.quality),
        })
    }
}

/// Wire value of `value` for command `cmd` on point `p`.
fn command_value(
    p: &Point,
    cmd: Iec104Command,
    value: &TagValue,
) -> Result<CommandValue, PlanError> {
    let range = PlanError::ValueRange(p.tag_id);
    // Integers follow the readback: single 0 and 1, double 1 (OFF) and 2 (ON).
    let bit =
        match (value, cmd) {
            (TagValue::Bool(b), _) => Some(*b),
            (TagValue::Int(0), Iec104Command::Single)
            | (TagValue::Int(1), Iec104Command::Double) => Some(false),
            (TagValue::Int(1), Iec104Command::Single)
            | (TagValue::Int(2), Iec104Command::Double) => Some(true),
            _ => None,
        };
    Ok(match cmd {
        Iec104Command::Single => CommandValue::Single(bit.ok_or(range)?),
        Iec104Command::Double => CommandValue::Double(bit.ok_or(range)?),
        Iec104Command::SetpointFloat => {
            let eng = match value {
                TagValue::Float(f) => *f,
                TagValue::Int(i) => {
                    let i = i32::try_from(*i).map_err(|_| range.clone())?;
                    f64::from(i)
                }
                TagValue::Bool(_) => return Err(PlanError::ValueType(p.tag_id)),
            };
            let raw = (eng - p.offset) / p.scale;
            match fieldr_modbus::RegisterValue::from_f64(fieldr_modbus::RegisterType::F32, raw) {
                Ok(fieldr_modbus::RegisterValue::F32(x)) if x.is_finite() => {
                    CommandValue::SetpointFloat(x)
                }
                _ => return Err(range),
            }
        }
    })
}

impl FieldDriver for Iec104Driver {
    fn id(&self) -> &str {
        &self.id
    }

    fn plan(&self) -> &PollPlan {
        &self.plan
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError> {
        let now = i64::try_from(now_ms).map_err(|_| PlanError::Timestamp(now_ms))?;
        let view = self.watch.observe(&self.bridge.link, now_ms);
        let updates: Vec<Update> = self.bridge.updates.try_iter().collect();
        let (restored, reason) = match view {
            LinkView::Up => {
                return Ok(updates
                    .iter()
                    .filter_map(|u| self.reading(u, now))
                    .collect());
            }
            LinkView::Grace => return Ok(Vec::new()),
            LinkView::Down { restored, reason } => (restored, reason),
        };
        // Objects queued across the loss are dropped; the interrogation after STARTDT resends
        // current values. Later samples are never stamped before this loss, so the CVT
        // accepts them over the BadCommFailure readings.
        self.floor_ms = now;
        Err(DriverError::Iec104 {
            op: "link",
            message: if restored {
                "link lost and restored".to_owned()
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
        let p = self
            .points
            .get(index)
            .ok_or(PlanError::NotBound(command.tag_id))?;
        let (cmd, ioa) = p.command.ok_or(PlanError::NotWritable(command.tag_id))?;
        let wire = Command {
            ioa,
            value: command_value(p, cmd, &command.value)?,
            select: p.select,
        };
        let (reply, answer) = sync_channel(1);
        self.bridge.submit(CommandJob {
            command: wire,
            reply,
        })?;
        answer
            .recv_timeout(self.command_wait)
            .map_err(|_| DriverError::Iec104 {
                op: "command",
                message: "no reply from the link thread".to_owned(),
            })??;
        Ok(WriteAck {
            request_id: command.request_id,
            tag_id: command.tag_id,
            fencing_term: None,
        })
    }
}
