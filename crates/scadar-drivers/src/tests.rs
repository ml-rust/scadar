use std::collections::BTreeMap;

use fieldr_modbus::{RegisterValue, WordOrder as WireOrder, encode_registers};
use scadar_core::{Quality, TagCatalogConfig, TagId, TagValue};

use super::*;
use crate::spec::{DriverArea, DriverKind, DriverSpec, PointDataKind, PointSpec, WordOrder};

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) const CATALOG: &str = "schema_version: 1\ntags:\n\
  - { id: 1, name: F, data_type: float }\n\
  - { id: 2, name: I, data_type: int }\n\
  - { id: 3, name: B, data_type: bool }\n\
  - { id: 4, name: G, data_type: float }\n\
  - { id: 5, name: H, data_type: float }\n";

pub(super) fn catalog() -> Result<TagCatalogConfig, scadar_core::CoreError> {
    TagCatalogConfig::from_yaml_str(CATALOG)
}

pub(super) fn point(tag: &str, area: DriverArea, address: u16, data: PointDataKind) -> PointSpec {
    PointSpec {
        tag: tag.to_owned(),
        area,
        address,
        scale: 1.0,
        offset: 0.0,
        word_order: WordOrder::Big,
        data,
    }
}

pub(super) fn spec(kind: DriverKind, endpoint: &str, points: Vec<PointSpec>) -> DriverSpec {
    DriverSpec {
        id: "d1".to_owned(),
        kind,
        endpoint: endpoint.to_owned(),
        unit_id: Some(1),
        poll_ms: 100,
        timeout_ms: 1_000,
        watchdog_timeout_ms: 1_000,
        fence_register: None,
        points,
        opcua: None,
        iec104: None,
    }
}

fn plan(points: Vec<PointSpec>) -> Result<PollPlan, Box<dyn std::error::Error>> {
    Ok(PollPlan::build(
        &spec(DriverKind::Sim, "x", points),
        &catalog()?,
    )?)
}

fn spans(p: &PollPlan) -> Vec<(DriverArea, u16, u16)> {
    p.requests()
        .iter()
        .map(|r| (r.area, r.start, r.count))
        .collect()
}

#[test]
fn coalesces_within_gap_and_splits_past_it() -> TestResult {
    use DriverArea::Holding as H;
    let p = plan(vec![
        point("F", H, 0, PointDataKind::F32),
        point("G", H, 10, PointDataKind::U16),
        point("H", H, 19, PointDataKind::U16),
    ])?;
    // 0..2 and 10 have gap 8 (merged); 11..19 has gap 8 (merged).
    assert_eq!(spans(&p), vec![(H, 0, 20)]);
    let p = plan(vec![
        point("F", H, 0, PointDataKind::U16),
        point("G", H, 10, PointDataKind::U16),
    ])?;
    // Gap 9 splits.
    assert_eq!(spans(&p), vec![(H, 0, 1), (H, 10, 1)]);
    Ok(())
}

fn wide_plan(
    n: u16,
    area: DriverArea,
    stride: u16,
) -> Result<PollPlan, Box<dyn std::error::Error>> {
    let mut yaml = String::from("schema_version: 1\ntags:\n");
    for i in 0..n {
        yaml.push_str(&format!(
            "  - {{ id: {}, name: R{i}, data_type: float }}\n",
            u32::from(i) + 1
        ));
    }
    let points = (0..n)
        .map(|i| point(&format!("R{i}"), area, i * stride, PointDataKind::U16))
        .collect();
    let cat = TagCatalogConfig::from_yaml_str(&yaml)?;
    Ok(PollPlan::build(&spec(DriverKind::Sim, "x", points), &cat)?)
}

#[test]
fn respects_register_and_bit_limits_and_areas() -> TestResult {
    use DriverArea::{Coil, Holding, Input};
    // Gap 7 everywhere; only the 125-register limit splits.
    let p = wide_plan(20, Holding, 8)?;
    assert_eq!(spans(&p), vec![(Holding, 0, 121), (Holding, 128, 25)]);
    assert_eq!(p.requests().first().map(|r| r.points.len()), Some(16));
    // Only the 2000-bit limit splits.
    let p = wide_plan(260, Coil, 8)?;
    assert_eq!(spans(&p), vec![(Coil, 0, 1993), (Coil, 2000, 73)]);
    // Areas never merge.
    let p = plan(vec![
        point("F", Holding, 0, PointDataKind::U16),
        point("H", Input, 1, PointDataKind::U16),
    ])?;
    assert_eq!(spans(&p), vec![(Holding, 0, 1), (Input, 1, 1)]);
    Ok(())
}

#[test]
fn refuses_bad_bindings() -> TestResult {
    use DriverArea::Holding as H;
    assert!(matches!(
        plan(vec![point("Z", H, 0, PointDataKind::U16)]),
        Err(e) if e.to_string().contains("not in the catalog")
    ));
    assert!(plan(vec![point("I", H, 0, PointDataKind::F32)]).is_err());
    let mut scaled = point("I", H, 0, PointDataKind::U16);
    scaled.scale = 2.0;
    assert!(plan(vec![scaled]).is_err());
    assert!(plan(vec![point("F", H, 65_535, PointDataKind::U32)]).is_err());
    Ok(())
}

fn one_point_plan(
    data: PointDataKind,
    order: WordOrder,
) -> Result<PollPlan, Box<dyn std::error::Error>> {
    let mut p = point("F", DriverArea::Holding, 0, data);
    p.word_order = order;
    plan(vec![p])
}

fn decode_one(p: &PollPlan, words: &[u16]) -> Result<TagValue, Box<dyn std::error::Error>> {
    let req = p.requests().first().ok_or("no request")?;
    let out = p.decode(req, &BlockData::Registers(words.to_vec()), 1)?;
    Ok(out.first().ok_or("no reading")?.vtq.value.clone())
}

fn encode_one(p: &PollPlan, v: f64) -> Result<Vec<u16>, Box<dyn std::error::Error>> {
    let point = p.point(TagId(1)).ok_or("unbound")?;
    Ok(match point.encode_write(&TagValue::Float(v))? {
        WireWrite::Register { value, .. } => vec![value],
        WireWrite::Registers { values, .. } => values,
        WireWrite::Coil { .. } => return Err("unexpected coil".into()),
    })
}

#[test]
fn decodes_every_type_and_word_order() -> TestResult {
    use PointDataKind::{F32, I16, I32, U16, U32};
    use WordOrder::{Big, Little};
    // 1.5f32 = 0x3FC0_0000.
    let cases: [(PointDataKind, WordOrder, &[u16], f64); 10] = [
        (U16, Big, &[0xFFFF], 65_535.0),
        (I16, Big, &[0xFFFE], -2.0),
        (U32, Big, &[0x0001, 0x0002], 65_538.0),
        (U32, Little, &[0x0002, 0x0001], 65_538.0),
        (I32, Big, &[0xFFFF, 0xFFFD], -3.0),
        (I32, Little, &[0xFFFD, 0xFFFF], -3.0),
        (F32, Big, &[0x3FC0, 0], 1.5),
        (F32, Little, &[0, 0x3FC0], 1.5),
        (U16, Little, &[7], 7.0),
        (I16, Little, &[0xFFFF], -1.0),
    ];
    for (kind, order, words, want) in cases {
        let p = one_point_plan(kind, order)?;
        assert_eq!(
            decode_one(&p, words)?,
            TagValue::Float(want),
            "{kind:?} {order:?}"
        );
    }
    // A short block is refused.
    let p = one_point_plan(U32, Big)?;
    let req = p.requests().first().ok_or("no request")?;
    assert!(p.decode(req, &BlockData::Registers(vec![1]), 1).is_err());
    Ok(())
}

#[test]
fn encodes_round_trip_for_every_type() -> TestResult {
    use PointDataKind::{F32, I16, I32, U16, U32};
    for order in [WordOrder::Big, WordOrder::Little] {
        for (kind, v) in [
            (U16, 65_535.0),
            (I16, -2.0),
            (U32, 70_000.0),
            (I32, -70_000.0),
            (F32, -2.25),
        ] {
            let p = one_point_plan(kind, order)?;
            let words = encode_one(&p, v)?;
            assert_eq!(
                decode_one(&p, &words)?,
                TagValue::Float(v),
                "{kind:?} {order:?}"
            );
        }
        let p = one_point_plan(U16, order)?;
        assert!(encode_one(&p, 65_536.0).is_err());
        assert!(encode_one(&p, f64::NAN).is_err());
        assert!(encode_one(&one_point_plan(I16, order)?, -32_769.0).is_err());
        assert!(encode_one(&one_point_plan(F32, order)?, 1e300).is_err());
        // Integer wire types round half away from zero.
        assert_eq!(
            encode_one(&one_point_plan(I16, order)?, -2.5)?,
            vec![0xFFFD]
        );
        assert_eq!(encode_one(&p, 2.5)?, vec![3]);
    }
    // 0.1 rounds to the nearest f32.
    let p = one_point_plan(F32, WordOrder::Big)?;
    assert_eq!(encode_one(&p, 0.1)?, vec![0x3DCC, 0xCCCD]);
    assert_eq!(
        encode_registers(
            RegisterValue::U64(0x0001_0002_0003_0004),
            WireOrder::BigEndian
        ),
        vec![1, 2, 3, 4]
    );
    Ok(())
}

#[test]
fn applies_scale_offset_and_tag_types() -> TestResult {
    use DriverArea::{Coil, Holding};
    let mut f = point("F", Holding, 0, PointDataKind::I16);
    f.scale = 0.1;
    f.offset = -5.0;
    let p = plan(vec![
        f,
        point("I", Holding, 1, PointDataKind::I32),
        point("B", Coil, 0, PointDataKind::U16),
    ])?;
    let regs = p.requests().first().ok_or("no holding request")?;
    let out = p.decode(regs, &BlockData::Registers(vec![0xFF9C, 0xFFFF, 0xFFFF]), 7)?;
    let values: Vec<_> = out
        .iter()
        .map(|r| (r.tag_id, r.vtq.value.clone()))
        .collect();
    assert_eq!(
        values,
        vec![
            (TagId(1), TagValue::Float(-100.0 * 0.1 - 5.0)),
            (TagId(2), TagValue::Int(-1)),
        ]
    );
    assert!(
        out.iter()
            .all(|r| r.vtq.quality == Quality::Good && r.vtq.timestamp_ms == 7)
    );
    let bits = p.requests().get(1).ok_or("no coil request")?;
    let out = p.decode(bits, &BlockData::Bits(vec![true, false]), 7)?;
    assert_eq!(
        out.first().map(|r| r.vtq.value.clone()),
        Some(TagValue::Bool(true))
    );
    assert!(p.decode(regs, &BlockData::Registers(vec![1]), 7).is_err());
    assert!(p.decode(regs, &BlockData::Bits(vec![true; 3]), 7).is_err());
    Ok(())
}

#[test]
fn encodes_writes_and_fencing() -> TestResult {
    use DriverArea::{Coil, Holding, Input};
    let mut f = point("F", Holding, 4, PointDataKind::U16);
    f.scale = 0.1;
    let mut g = point("G", Holding, 6, PointDataKind::F32);
    g.word_order = WordOrder::Little;
    let mut s = spec(
        DriverKind::Sim,
        "x",
        vec![
            f,
            g,
            point("B", Coil, 0, PointDataKind::U16),
            point("H", Input, 0, PointDataKind::U16),
        ],
    );
    s.fence_register = Some(100);
    let p = PollPlan::build(&s, &catalog()?)?;
    let at = |id| p.point(TagId(id)).ok_or("unbound");
    assert_eq!(
        at(1)?.encode_write(&TagValue::Float(12.3))?,
        WireWrite::Register {
            address: 4,
            value: 123
        }
    );
    assert_eq!(
        at(4)?.encode_write(&TagValue::Float(1.5))?,
        WireWrite::Registers {
            start: 6,
            values: vec![0, 0x3FC0]
        }
    );
    assert_eq!(
        at(3)?.encode_write(&TagValue::Bool(true))?,
        WireWrite::Coil {
            address: 0,
            value: true
        }
    );
    assert_eq!(
        at(5)?.encode_write(&TagValue::Float(1.0)),
        Err(PlanError::NotWritable(TagId(5)))
    );
    assert_eq!(
        at(1)?.encode_write(&TagValue::Float(-1.0)),
        Err(PlanError::ValueRange(TagId(1)))
    );
    assert_eq!(
        at(1)?.encode_write(&TagValue::Bool(true)),
        Err(PlanError::ValueType(TagId(1)))
    );
    assert_eq!(
        p.fence_write(7)?,
        Some(WireWrite::Registers {
            start: 100,
            values: vec![0, 0, 0, 7]
        })
    );
    Ok(())
}

#[test]
fn bad_readings_keep_last_value() -> TestResult {
    let p = plan(vec![
        point("F", DriverArea::Holding, 0, PointDataKind::U16),
        point("B", DriverArea::Coil, 0, PointDataKind::U16),
    ])?;
    let last = BTreeMap::from([(TagId(1), TagValue::Float(4.0))]);
    let out = p.bad_readings(9, &last)?;
    let values: Vec<_> = out
        .iter()
        .map(|r| (r.vtq.value.clone(), r.vtq.quality))
        .collect();
    assert_eq!(
        values,
        vec![
            (TagValue::Float(4.0), Quality::BadCommFailure),
            (TagValue::Bool(false), Quality::BadCommFailure),
        ]
    );
    assert_eq!(backoff_delay_ms(100, 1), 100);
    assert_eq!(backoff_delay_ms(100, 4), 800);
    assert_eq!(backoff_delay_ms(100, 40), MAX_BACKOFF_MS);
    Ok(())
}
