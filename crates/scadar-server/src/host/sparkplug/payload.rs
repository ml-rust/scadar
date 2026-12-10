//! Sparkplug B topics and the NBIRTH, NDATA, and NDEATH payloads built from catalog tags
//! and VTQ samples.

use std::collections::BTreeMap;

use prost::Message;
use scadar_core::{Quality, TagDataType, TagValue, VtqSample};

use super::proto::{
    DATATYPE_BOOLEAN, DATATYPE_DOUBLE, DATATYPE_INT64, DATATYPE_UINT64, Metric, Payload, Value,
};

/// Name of the birth/death sequence metric.
pub(super) const BD_SEQ: &str = "bdSeq";
/// Name of the node control a host application sets to ask for a new birth certificate.
pub(super) const REBIRTH: &str = "Node Control/Rebirth";
/// Sparkplug B topic namespace.
const NAMESPACE: &str = "spBv1.0";
/// Largest NCMD payload decoded. A rebirth request is a few dozen bytes; prost would turn
/// a 1 MiB packet of empty metrics into about half a million `Metric`s, tens of MiB.
pub(super) const MAX_COMMAND: usize = 64 * 1_024;

/// The four node-level topics of one edge node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Topics {
    /// `spBv1.0/<group>/NBIRTH/<edge>`.
    pub(super) birth: String,
    /// `spBv1.0/<group>/NDATA/<edge>`.
    pub(super) data: String,
    /// `spBv1.0/<group>/NDEATH/<edge>`.
    pub(super) death: String,
    /// `spBv1.0/<group>/NCMD/<edge>`.
    pub(super) command: String,
}

impl Topics {
    /// Topics of edge node `edge` in group `group`; both are validated topic levels.
    pub(super) fn new(group: &str, edge: &str) -> Self {
        let topic = |kind: &str| format!("{NAMESPACE}/{group}/{kind}/{edge}");
        Self {
            birth: topic("NBIRTH"),
            data: topic("NDATA"),
            death: topic("NDEATH"),
            command: topic("NCMD"),
        }
    }
}

/// One published catalog tag: its id is the metric alias, its name the metric name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BirthTag {
    /// Catalog tag id.
    pub(super) id: u32,
    /// Catalog tag name.
    pub(super) name: String,
    /// Catalog data type.
    pub(super) data_type: TagDataType,
}

/// Message sequence number: 0 in a birth certificate, then 1 to 255 and round to 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Seq(u8);

impl Seq {
    /// Restart at 0 for a birth certificate; returns 0.
    pub(super) fn reset(&mut self) -> u64 {
        self.0 = 0;
        0
    }

    /// The next number, wrapping from 255 to 0.
    pub(super) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(1);
        u64::from(self.0)
    }
}

const fn datatype(data_type: TagDataType) -> u32 {
    match data_type {
        TagDataType::Float => DATATYPE_DOUBLE,
        TagDataType::Int => DATATYPE_INT64,
        TagDataType::Bool => DATATYPE_BOOLEAN,
    }
}

/// True when a sample of `quality` carries a usable value. Sparkplug has no quality field,
/// so a bad or stale sample is published as a null metric.
const fn publishable(quality: Quality) -> bool {
    matches!(
        quality,
        Quality::Good | Quality::Uncertain | Quality::Substituted
    )
}

/// The metric value of `value` for a tag of `data_type`; `None` when it does not fit.
fn value(data_type: TagDataType, value: &TagValue) -> Option<Value> {
    match (data_type, value) {
        (TagDataType::Float, v) => Some(Value::Double(v.as_f64())),
        (TagDataType::Int, TagValue::Int(i)) => Some(Value::Long(i.cast_unsigned())),
        (TagDataType::Int, TagValue::Bool(b)) => Some(Value::Long(u64::from(*b))),
        (TagDataType::Bool, TagValue::Bool(b)) => Some(Value::Boolean(*b)),
        (TagDataType::Bool, TagValue::Int(i)) => Some(Value::Boolean(*i != 0)),
        (TagDataType::Int | TagDataType::Bool, TagValue::Float(_)) => None,
    }
}

/// Metric with `alias` for a tag of `data_type` holding `sample`, if any; a missing,
/// bad-quality, or mistyped sample is null.
fn tag_metric(
    name: Option<String>,
    alias: u32,
    data_type: TagDataType,
    sample: Option<&VtqSample>,
) -> Metric {
    let usable = sample.filter(|s| publishable(s.quality));
    let v = usable.and_then(|s| value(data_type, &s.value));
    Metric {
        name,
        alias: Some(u64::from(alias)),
        timestamp: sample.map(|s| u64::try_from(s.timestamp_ms).unwrap_or(0)),
        datatype: Some(datatype(data_type)),
        is_null: v.is_none().then_some(true),
        value: v,
    }
}

fn bd_seq_metric(bd_seq: u64, now_ms: u64) -> Metric {
    Metric {
        name: Some(BD_SEQ.to_owned()),
        alias: None,
        timestamp: Some(now_ms),
        datatype: Some(DATATYPE_UINT64),
        is_null: None,
        value: Some(Value::Long(bd_seq)),
    }
}

/// NBIRTH: `bdSeq`, the rebirth control, and every tag by name and alias with its
/// current value from `cvt`; `seq` is 0.
pub(super) fn birth(
    tags: &[BirthTag],
    cvt: &BTreeMap<u32, VtqSample>,
    bd_seq: u64,
    now_ms: u64,
) -> Vec<u8> {
    let mut metrics = Vec::with_capacity(tags.len().saturating_add(2));
    metrics.push(bd_seq_metric(bd_seq, now_ms));
    metrics.push(Metric {
        name: Some(REBIRTH.to_owned()),
        alias: None,
        timestamp: Some(now_ms),
        datatype: Some(DATATYPE_BOOLEAN),
        is_null: None,
        value: Some(Value::Boolean(false)),
    });
    metrics.extend(
        tags.iter()
            .map(|t| tag_metric(Some(t.name.clone()), t.id, t.data_type, cvt.get(&t.id))),
    );
    Payload {
        timestamp: Some(now_ms),
        metrics,
        seq: Some(0),
    }
    .encode_to_vec()
}

/// NDATA: each sample of a published tag by alias only, in tag id order.
pub(super) fn data(
    samples: &BTreeMap<u32, VtqSample>,
    types: &BTreeMap<u32, TagDataType>,
    seq: u64,
    now_ms: u64,
) -> Vec<u8> {
    let metrics = samples
        .iter()
        .filter_map(|(id, s)| types.get(id).map(|t| tag_metric(None, *id, *t, Some(s))))
        .collect();
    Payload {
        timestamp: Some(now_ms),
        metrics,
        seq: Some(seq),
    }
    .encode_to_vec()
}

/// NDEATH, also the MQTT will: only `bdSeq`, no `seq`.
pub(super) fn death(bd_seq: u64, now_ms: u64) -> Vec<u8> {
    Payload {
        timestamp: Some(now_ms),
        metrics: vec![bd_seq_metric(bd_seq, now_ms)],
        seq: None,
    }
    .encode_to_vec()
}

/// What an NCMD payload asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Command {
    /// `Node Control/Rebirth` set true.
    Rebirth,
    /// Anything else, such as a tag write; not supported.
    Ignored,
}

/// Classify an NCMD payload; an undecodable one, or one over [`MAX_COMMAND`] bytes, is
/// ignored.
pub(super) fn command(bytes: &[u8]) -> Command {
    if bytes.len() > MAX_COMMAND {
        return Command::Ignored;
    }
    let Ok(payload) = Payload::decode(bytes) else {
        return Command::Ignored;
    };
    let rebirth = payload.metrics.iter().any(|m| {
        m.name.as_deref() == Some(REBIRTH) && matches!(m.value, Some(Value::Boolean(true)))
    });
    if rebirth {
        Command::Rebirth
    } else {
        Command::Ignored
    }
}
