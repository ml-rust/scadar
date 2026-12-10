use fieldr_iec104::{ApciFrame, Cp56Time2a, UFunction};
use scadar_core::{Quality, TagDataType, TagId, TagValue};

use super::asdu::{
    AsduError, C_CI_NA_1, C_CS_NA_1, C_IC_NA_1, Command, CommandValue, Header, QCC_GENERAL,
    QOI_STATION, decode_command, decode_system, encode_clock_sync, encode_command, encode_system,
};
use super::config::Point;
use super::conn::take_frame;
use super::convert::{convert, flags_quality};
use super::monitor::{Flags, Info, Object, decode_monitor, encode_monitor};
use crate::spec::Iec104PointType;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T0: i64 = 1_767_225_600_123; // 2026-01-01T00:00:00.123Z

fn obj(ioa: u32, info: Info, time: Option<Cp56Time2a>) -> Object {
    Object {
        ioa,
        info,
        flags: Flags::default(),
        time,
    }
}

fn roundtrip(objects: &[Object]) -> Result<Vec<Object>, Box<dyn std::error::Error>> {
    let wire = encode_monitor(Header::single(0, 3, 0, 7), objects)?;
    let (h, body) = Header::decode(&wire)?;
    assert_eq!((h.cot, h.ca, usize::from(h.count)), (3, 7, objects.len()));
    Ok(decode_monitor(&h, body)?.ok_or("type not mapped")?)
}

#[test]
fn every_monitor_type_round_trips_with_and_without_time() -> TestResult {
    let time = Cp56Time2a::from_utc_millis(T0)?;
    let infos = [
        Info::Single(true),
        Info::Double(2),
        Info::Normalized(-16_384),
        Info::Scaled(-1_234),
        Info::Float(42.5),
        Info::Counter(-7),
    ];
    for info in infos {
        for t in [None, Some(time)] {
            let mut o = obj(0x00AB_CDEF, info, t);
            o.flags = Flags {
                iv: true,
                ov: matches!(info, Info::Normalized(_) | Info::Counter(_)),
                ..Flags::default()
            };
            let back = roundtrip(&[o, obj(1, info, t)])?;
            assert_eq!(back, vec![o, obj(1, info, t)], "{info:?} {t:?}");
        }
    }
    Ok(())
}

#[test]
fn cp56time2a_round_trips_and_keeps_the_invalid_bit() -> TestResult {
    let mut t = Cp56Time2a::from_utc_millis(T0)?;
    assert_eq!(t.to_utc_millis()?, T0);
    t.invalid = true;
    let back = Cp56Time2a::decode(&t.encode()?)?;
    assert!(back.invalid);
    assert_eq!(back.to_utc_millis()?, T0);
    Ok(())
}

#[test]
fn commands_round_trip_with_select_bit() -> TestResult {
    for value in [
        CommandValue::Single(true),
        CommandValue::Double(false),
        CommandValue::Double(true),
        CommandValue::SetpointFloat(-3.25),
    ] {
        for select in [true, false] {
            let cmd = Command {
                ioa: 4_000,
                value,
                select,
            };
            let wire = encode_command(&cmd, 6, 9, 300)?;
            let (h, body) = Header::decode(&wire)?;
            assert_eq!(
                (h.type_id, h.cot, h.originator, h.ca),
                (value.type_id(), 6, 9, 300)
            );
            assert_eq!(decode_command(&h, body)?, cmd);
        }
    }
    Ok(())
}

#[test]
fn system_commands_round_trip() -> TestResult {
    for (ty, q) in [(C_IC_NA_1, QOI_STATION), (C_CI_NA_1, QCC_GENERAL)] {
        let wire = encode_system(ty, q, 6, 0, 1)?;
        let (h, body) = Header::decode(&wire)?;
        assert_eq!(decode_system(&h, body)?, (0, q));
    }
    let wire = encode_clock_sync(&Cp56Time2a::from_utc_millis(T0)?, 6, 0, 1)?;
    let (h, body) = Header::decode(&wire)?;
    assert_eq!(h.type_id, C_CS_NA_1);
    assert_eq!(decode_system(&h, body)?, (0, 0));
    Ok(())
}

#[test]
fn sequence_asdu_decodes_consecutive_ioas() -> TestResult {
    // M_ME_NB_1, SQ=1, three objects from IOA 100.
    let mut wire = vec![11, 0x83, 20, 0, 1, 0, 100, 0, 0];
    for v in [1i16, 2, 3] {
        wire.extend_from_slice(&v.to_le_bytes());
        wire.push(0);
    }
    let (h, body) = Header::decode(&wire)?;
    let objs = decode_monitor(&h, body)?.ok_or("unmapped")?;
    let ioas: Vec<u32> = objs.iter().map(|o| o.ioa).collect();
    assert_eq!(ioas, vec![100, 101, 102]);
    // A sequence that passes the largest IOA is refused.
    let mut wire = vec![1, 0x82, 3, 0, 1, 0, 0xFF, 0xFF, 0xFF, 1, 1];
    let (h, body) = Header::decode(&wire)?;
    assert_eq!(decode_monitor(&h, body), Err(AsduError::IoaOverflow));
    wire.truncate(3);
    assert!(Header::decode(&wire).is_err());
    Ok(())
}

#[test]
fn hostile_asdus_are_refused_without_panic() -> TestResult {
    let good = encode_monitor(
        Header::single(0, 3, 0, 1),
        &[obj(5, Info::Float(1.0), None)],
    )?;
    for cut in 0..good.len() {
        let bytes = good.get(..cut).ok_or("cut")?;
        if let Ok((h, body)) = Header::decode(bytes) {
            assert!(decode_monitor(&h, body).is_err(), "truncated at {cut}");
        }
    }
    let mut long = good.clone();
    long.push(0);
    let (h, body) = Header::decode(&long)?;
    assert!(matches!(
        decode_monitor(&h, body),
        Err(AsduError::Length { .. })
    ));
    // Unknown type ids are skipped, an empty object list is refused.
    let (h, body) = Header::decode(&[70, 1, 4, 0, 1, 0, 0, 0, 0, 0])?;
    assert_eq!(decode_monitor(&h, body)?, None);
    let (h, body) = Header::decode(&[13, 0, 3, 0, 1, 0])?;
    assert_eq!(decode_monitor(&h, body), Err(AsduError::Empty(13)));
    // A CP56Time2a with month 13 is refused.
    let mut timed = encode_monitor(
        Header::single(0, 3, 0, 1),
        &[obj(
            5,
            Info::Single(true),
            Some(Cp56Time2a::from_utc_millis(T0)?),
        )],
    )?;
    if let Some(m) = timed.get_mut(15) {
        *m = 13;
    }
    let (h, body) = Header::decode(&timed)?;
    assert!(decode_monitor(&h, body).is_err());
    // Pseudo-random bytes never panic any decoder.
    let mut x: u32 = 0x1234_5678;
    for _ in 0..20_000 {
        let mut bytes = Vec::new();
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let len = (x >> 24) % 40;
        for _ in 0..len {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            bytes.push(x.to_be_bytes().first().copied().unwrap_or_default());
        }
        if let Ok((h, body)) = Header::decode(&bytes) {
            let _ = decode_monitor(&h, body);
            let _ = decode_command(&h, body);
            let _ = decode_system(&h, body);
        }
        let mut framed = vec![0x68];
        framed.extend_from_slice(&bytes);
        while let Ok(Some(_)) = take_frame(&mut framed) {}
    }
    Ok(())
}

#[test]
fn apci_framing_checks_length_byte_bounds() -> TestResult {
    let mut buf = ApciFrame::U(UFunction::TestFrAct).encode()?;
    buf.extend_from_slice(&[0x68, 4]);
    assert_eq!(
        take_frame(&mut buf)?,
        Some(ApciFrame::U(UFunction::TestFrAct))
    );
    assert_eq!(take_frame(&mut buf)?, None, "incomplete frame waits");
    for bad in [
        vec![0x68, 3],
        vec![0x68, 254],
        vec![0x68, 255],
        vec![0x67, 4],
    ] {
        let mut b = bad;
        assert!(take_frame(&mut b).is_err());
    }
    // Malformed control bits in an otherwise well-sized frame.
    let mut b = vec![0x68, 4, 0x03, 0, 0, 0];
    assert!(take_frame(&mut b).is_err());
    Ok(())
}

fn point(kind: Iec104PointType, tag_type: TagDataType) -> Point {
    Point {
        tag_id: TagId(1),
        tag: "T".to_owned(),
        tag_type,
        kind,
        scale: 2.0,
        offset: 1.0,
        command: None,
        select: false,
    }
}

#[test]
fn quality_flags_map_worst_first() {
    let f = |iv, nt, sb, bl, ov| flags_quality(Flags { iv, nt, sb, bl, ov });
    assert_eq!(f(false, false, false, false, false), Quality::Good);
    assert_eq!(f(true, true, true, true, true), Quality::BadSensorFailure);
    assert_eq!(f(false, true, true, true, true), Quality::Stale);
    assert_eq!(f(false, false, true, true, false), Quality::Substituted);
    assert_eq!(f(false, false, false, true, false), Quality::Uncertain);
    assert_eq!(f(false, false, false, false, true), Quality::Uncertain);
}

#[test]
fn objects_convert_to_tag_values() -> TestResult {
    use Iec104PointType as P;
    use TagDataType as T;
    let time = Cp56Time2a::from_utc_millis(T0)?;
    let cases = [
        (
            P::Single,
            T::Bool,
            Info::Single(true),
            Some(TagValue::Bool(true)),
        ),
        (
            P::Single,
            T::Int,
            Info::Single(true),
            Some(TagValue::Int(1)),
        ),
        (
            P::Double,
            T::Bool,
            Info::Double(2),
            Some(TagValue::Bool(true)),
        ),
        (
            P::Double,
            T::Bool,
            Info::Double(1),
            Some(TagValue::Bool(false)),
        ),
        (P::Double, T::Int, Info::Double(3), Some(TagValue::Int(3))),
        (
            P::Normalized,
            T::Float,
            Info::Normalized(16_384),
            Some(TagValue::Float(2.0)),
        ),
        (
            P::Scaled,
            T::Float,
            Info::Scaled(10),
            Some(TagValue::Float(21.0)),
        ),
        (
            P::Scaled,
            T::Int,
            Info::Scaled(-10),
            Some(TagValue::Int(-10)),
        ),
        (
            P::Float,
            T::Float,
            Info::Float(1.5),
            Some(TagValue::Float(4.0)),
        ),
        (
            P::Counter,
            T::Int,
            Info::Counter(99),
            Some(TagValue::Int(99)),
        ),
    ];
    for (kind, ty, info, want) in cases {
        let c = convert(&point(kind, ty), &obj(1, info, Some(time)));
        assert_eq!(
            (c.value, c.quality, c.source_ms),
            (want, Quality::Good, Some(T0))
        );
    }
    let dp = point(P::Double, T::Bool);
    assert_eq!(
        convert(&dp, &obj(1, Info::Double(0), None)).quality,
        Quality::Uncertain
    );
    assert_eq!(
        convert(&dp, &obj(1, Info::Double(3), None)).quality,
        Quality::BadSensorFailure
    );
    let fp = point(P::Float, T::Float);
    let nan = convert(&fp, &obj(1, Info::Float(f32::NAN), None));
    assert_eq!((nan.value, nan.quality), (None, Quality::BadSensorFailure));
    // Wrong type for the point, and a time tag with IV set.
    assert_eq!(
        convert(&fp, &obj(1, Info::Single(true), None)).quality,
        Quality::ConfigError
    );
    let mut bad_time = time;
    bad_time.invalid = true;
    let c = convert(&fp, &obj(1, Info::Float(1.0), Some(bad_time)));
    assert_eq!((c.quality, c.source_ms), (Quality::Uncertain, None));
    let mut o = obj(1, Info::Float(1.0), None);
    o.flags.nt = true;
    assert_eq!(convert(&fp, &o).quality, Quality::Stale);
    Ok(())
}
