use opcua::types::{DataValue, DateTime, StatusCode, Variant};
use scadar_core::{Quality, TagDataType, TagValue};

use super::bridge::{Sample, test_ctx};
use super::convert::{ConvertError, quality_of, sample_ms, to_tag, to_variant};

#[test]
fn status_maps_to_quality() {
    assert_eq!(quality_of(StatusCode::Good), Quality::Good);
    assert_eq!(
        quality_of(StatusCode::UncertainLastUsableValue),
        Quality::Uncertain
    );
    assert_eq!(
        quality_of(StatusCode::BadNoCommunication),
        Quality::BadCommFailure
    );
    assert_eq!(
        quality_of(StatusCode::BadCommunicationError),
        Quality::BadCommFailure
    );
    assert_eq!(
        quality_of(StatusCode::BadNodeIdUnknown),
        Quality::ConfigError
    );
    assert_eq!(
        quality_of(StatusCode::BadUserAccessDenied),
        Quality::ConfigError
    );
    assert_eq!(
        quality_of(StatusCode::BadSensorFailure),
        Quality::BadSensorFailure
    );
    assert_eq!(
        quality_of(StatusCode::BadDeviceFailure),
        Quality::BadSensorFailure
    );
}

#[test]
fn variants_fill_tags() {
    assert_eq!(
        to_tag(TagDataType::Float, &Variant::Float(1.5)),
        Ok(TagValue::Float(1.5))
    );
    assert_eq!(
        to_tag(TagDataType::Float, &Variant::Int32(-7)),
        Ok(TagValue::Float(-7.0))
    );
    assert_eq!(
        to_tag(TagDataType::Float, &Variant::Int64(1 << 54)),
        Err(ConvertError::Range)
    );
    assert_eq!(
        to_tag(TagDataType::Float, &Variant::Double(f64::NAN)),
        Err(ConvertError::Range)
    );
    assert_eq!(
        to_tag(TagDataType::Int, &Variant::UInt16(65_535)),
        Ok(TagValue::Int(65_535))
    );
    assert_eq!(
        to_tag(TagDataType::Int, &Variant::UInt64(u64::MAX)),
        Err(ConvertError::Range)
    );
    assert_eq!(
        to_tag(TagDataType::Int, &Variant::Double(1.0)),
        Err(ConvertError::Type)
    );
    assert_eq!(
        to_tag(TagDataType::Bool, &Variant::Boolean(true)),
        Ok(TagValue::Bool(true))
    );
    assert_eq!(
        to_tag(TagDataType::Bool, &Variant::Byte(0)),
        Ok(TagValue::Bool(false))
    );
    assert_eq!(
        to_tag(TagDataType::Bool, &Variant::from("on")),
        Err(ConvertError::Type)
    );
}

#[test]
fn writes_keep_node_type() {
    assert_eq!(
        to_variant(&Variant::Float(0.0), &TagValue::Float(2.5)),
        Ok(Variant::Float(2.5))
    );
    assert_eq!(
        to_variant(&Variant::Float(0.0), &TagValue::Float(1e300)),
        Err(ConvertError::Range)
    );
    assert_eq!(
        to_variant(&Variant::Double(0.0), &TagValue::Int(3)),
        Ok(Variant::Double(3.0))
    );
    assert_eq!(
        to_variant(&Variant::Int16(0), &TagValue::Float(12.5)),
        Ok(Variant::Int16(13))
    );
    assert_eq!(
        to_variant(&Variant::Byte(0), &TagValue::Int(256)),
        Err(ConvertError::Range)
    );
    assert_eq!(
        to_variant(&Variant::UInt32(0), &TagValue::Int(-1)),
        Err(ConvertError::Range)
    );
    assert_eq!(
        to_variant(&Variant::Boolean(false), &TagValue::Bool(true)),
        Ok(Variant::Boolean(true))
    );
    assert_eq!(
        to_variant(&Variant::Boolean(false), &TagValue::Int(2)),
        Err(ConvertError::Range)
    );
    assert_eq!(
        to_variant(&Variant::from("x"), &TagValue::Int(1)),
        Err(ConvertError::Type)
    );
}

#[test]
fn timestamp_prefers_source_then_server() {
    let source = DateTime::ymd_hms(2026, 1, 2, 3, 4, 5);
    let server = DateTime::ymd_hms(2026, 1, 2, 3, 4, 6);
    let both = DataValue {
        source_timestamp: Some(source),
        server_timestamp: Some(server),
        ..DataValue::default()
    };
    let server_only = DataValue {
        server_timestamp: Some(server),
        ..DataValue::default()
    };
    assert_eq!(sample_ms(&both, 7), source.as_chrono().timestamp_millis());
    assert_eq!(
        sample_ms(&server_only, 7),
        server.as_chrono().timestamp_millis()
    );
    assert_eq!(sample_ms(&DataValue::default(), 7), 7);
    let null = DataValue {
        source_timestamp: Some(DateTime::null()),
        ..DataValue::default()
    };
    assert_eq!(sample_ms(&null, 9), 9);
}

#[test]
fn full_queue_counts_drops() {
    let (ctx, rx) = test_ctx(1);
    for index in 0..3 {
        ctx.push(Sample {
            index,
            value: DataValue::default(),
        });
    }
    assert_eq!(rx.try_iter().count(), 1);
    assert_eq!(ctx.dropped.load(std::sync::atomic::Ordering::Relaxed), 2);
}
