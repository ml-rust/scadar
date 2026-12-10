//! Sparkplug payloads decoded back with prost, topics, sequence numbers, and MQTT framing.

use std::collections::BTreeMap;

use prost::Message;
use scadar_core::{Quality, TagDataType, TagId, TagValue, VtqSample};

use super::mqtt::{self, Packet, Will, take_packet};
use super::payload::{self, BD_SEQ, BirthTag, Command, REBIRTH, Seq, Topics};
use super::proto::{
    DATATYPE_BOOLEAN, DATATYPE_DOUBLE, DATATYPE_INT64, DATATYPE_UINT64, Metric, Payload, Value,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample(id: u32, value: TagValue, quality: Quality) -> VtqSample {
    VtqSample::new(TagId(id), value, 1_000, quality)
}

fn tags() -> Vec<BirthTag> {
    [
        (1, "LEVEL", TagDataType::Float),
        (2, "COUNT", TagDataType::Int),
        (3, "RUN", TagDataType::Bool),
    ]
    .into_iter()
    .map(|(id, name, data_type)| BirthTag {
        id,
        name: name.to_owned(),
        data_type,
    })
    .collect()
}

fn named<'a>(p: &'a Payload, name: &str) -> Result<&'a Metric, String> {
    p.metrics
        .iter()
        .find(|m| m.name.as_deref() == Some(name))
        .ok_or_else(|| format!("no metric {name}"))
}

#[test]
fn topics_follow_the_namespace() {
    let t = Topics::new("plant1", "edge-a");
    assert_eq!(t.birth, "spBv1.0/plant1/NBIRTH/edge-a");
    assert_eq!(t.data, "spBv1.0/plant1/NDATA/edge-a");
    assert_eq!(t.death, "spBv1.0/plant1/NDEATH/edge-a");
    assert_eq!(t.command, "spBv1.0/plant1/NCMD/edge-a");
}

#[test]
fn birth_carries_every_tag_with_alias_type_and_value() -> TestResult {
    let cvt: BTreeMap<u32, VtqSample> = [
        (1, sample(1, TagValue::Float(2.5), Quality::Good)),
        (2, sample(2, TagValue::Int(-3), Quality::Uncertain)),
    ]
    .into_iter()
    .collect();
    let p = Payload::decode(payload::birth(&tags(), &cvt, 7, 5_000).as_slice())?;
    assert_eq!(p.seq, Some(0));
    assert_eq!(p.timestamp, Some(5_000));
    let bd = named(&p, BD_SEQ)?;
    assert_eq!(bd.datatype, Some(DATATYPE_UINT64));
    assert_eq!(bd.value, Some(Value::Long(7)));
    assert_eq!(named(&p, REBIRTH)?.value, Some(Value::Boolean(false)));
    let level = named(&p, "LEVEL")?;
    assert_eq!(level.alias, Some(1));
    assert_eq!(level.datatype, Some(DATATYPE_DOUBLE));
    assert_eq!(level.value, Some(Value::Double(2.5)));
    assert_eq!(level.timestamp, Some(1_000));
    let count = named(&p, "COUNT")?;
    assert_eq!(count.datatype, Some(DATATYPE_INT64));
    assert_eq!(count.value, Some(Value::Long((-3_i64).cast_unsigned())));
    let run = named(&p, "RUN")?;
    assert_eq!(run.datatype, Some(DATATYPE_BOOLEAN));
    assert_eq!((run.is_null, run.value.clone()), (Some(true), None));
    Ok(())
}

#[test]
fn data_uses_aliases_and_nulls_bad_quality() -> TestResult {
    let types: BTreeMap<u32, TagDataType> = tags().iter().map(|t| (t.id, t.data_type)).collect();
    let changes: BTreeMap<u32, VtqSample> = [
        (1, sample(1, TagValue::Float(1.0), Quality::BadCommFailure)),
        (3, sample(3, TagValue::Bool(true), Quality::Substituted)),
        (9, sample(9, TagValue::Bool(true), Quality::Good)),
    ]
    .into_iter()
    .collect();
    let p = Payload::decode(payload::data(&changes, &types, 12, 6_000).as_slice())?;
    assert_eq!(p.seq, Some(12));
    let [level, run] = p.metrics.as_slice() else {
        return Err(format!("expected two metrics, got {}", p.metrics.len()).into());
    };
    assert_eq!((level.name.as_deref(), level.alias), (None, Some(1)));
    assert_eq!((level.is_null, level.value.clone()), (Some(true), None));
    assert_eq!(run.alias, Some(3));
    assert_eq!(
        (run.is_null, run.value.clone()),
        (None, Some(Value::Boolean(true)))
    );
    for q in [
        Quality::Stale,
        Quality::ConfigError,
        Quality::BadSensorFailure,
    ] {
        let one = [(1, sample(1, TagValue::Float(1.0), q))]
            .into_iter()
            .collect();
        let p = Payload::decode(payload::data(&one, &types, 1, 0).as_slice())?;
        assert_eq!(
            p.metrics.first().and_then(|m| m.is_null),
            Some(true),
            "{q:?}"
        );
    }
    Ok(())
}

#[test]
fn death_carries_only_bd_seq() -> TestResult {
    let p = Payload::decode(payload::death(255, 1).as_slice())?;
    assert_eq!(p.seq, None);
    let [bd] = p.metrics.as_slice() else {
        return Err("expected one metric".into());
    };
    assert_eq!(bd.name.as_deref(), Some(BD_SEQ));
    assert_eq!(bd.value, Some(Value::Long(255)));
    Ok(())
}

#[test]
fn seq_wraps_after_255() {
    let mut seq = Seq::default();
    assert_eq!(seq.reset(), 0);
    let got: Vec<u64> = (0..256).map(|_| seq.next()).collect();
    assert_eq!(got.first(), Some(&1));
    assert_eq!(got.get(254), Some(&255));
    assert_eq!(got.get(255), Some(&0));
    assert_eq!(seq.next(), 1);
}

#[test]
fn only_a_true_rebirth_control_is_obeyed() {
    let command = |metric: Metric| {
        Payload {
            timestamp: Some(1),
            metrics: vec![metric],
            seq: None,
        }
        .encode_to_vec()
    };
    let control = |name: &str, v: bool| Metric {
        name: Some(name.to_owned()),
        value: Some(Value::Boolean(v)),
        ..Metric::default()
    };
    let rebirth = command(control(REBIRTH, true));
    assert_eq!(payload::command(&rebirth), Command::Rebirth);
    let off = command(control(REBIRTH, false));
    assert_eq!(payload::command(&off), Command::Ignored);
    let write = command(control("RUN", true));
    assert_eq!(payload::command(&write), Command::Ignored);
    assert_eq!(payload::command(&[0xFF, 0xFF]), Command::Ignored);
}

#[test]
fn connect_sets_clean_session_and_qos1_will() -> TestResult {
    let will = Will {
        topic: "t/NDEATH",
        payload: &[1, 2],
    };
    let packet = mqtt::connect("id", 30, &will, Some("u"), Some(b"p"))?;
    // Fixed header, remaining length, "MQTT", level 4, then the flags byte.
    assert_eq!(packet.first(), Some(&0x10));
    assert_eq!(packet.get(4..8), Some(b"MQTT".as_slice()));
    assert_eq!(packet.get(8), Some(&4));
    assert_eq!(packet.get(9), Some(&0b1100_1110));
    let anonymous = mqtt::connect("id", 30, &will, None, None)?;
    assert_eq!(anonymous.get(9), Some(&0b0000_1110));
    Ok(())
}

#[test]
fn packets_are_cut_from_partial_reads() -> TestResult {
    let big = vec![7_u8; 300];
    let mut wire = mqtt::publish("a/b", &big, Some(9))?;
    wire.extend_from_slice(&[0xD0, 0]);
    let mut buf = Vec::new();
    let mut got = Vec::new();
    for byte in wire {
        buf.push(byte);
        if let Some(p) = take_packet(&mut buf, 1_024)? {
            got.push(p);
        }
    }
    assert_eq!(
        got,
        vec![
            Packet::Publish {
                topic: "a/b".to_owned(),
                payload: big,
                packet_id: Some(9),
                qos: 1,
            },
            Packet::PingResp,
        ]
    );
    let mut huge = mqtt::publish("a", &[0; 2_000], None)?;
    assert!(take_packet(&mut huge, 1_024).is_err());
    Ok(())
}
