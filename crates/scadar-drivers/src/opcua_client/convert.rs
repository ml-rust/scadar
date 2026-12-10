use fieldr_modbus::{RegisterType, RegisterValue};
use opcua::types::{DataValue, DateTime, StatusCode, Variant};
use scadar_core::{Quality, TagDataType, TagValue};

/// Largest integer magnitude an `f64` holds exactly.
const F64_EXACT: u64 = 1 << 53;

/// Why a value cannot cross between a node and a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConvertError {
    /// Variant and tag types do not match.
    Type,
    /// Value is outside the target range or not finite.
    Range,
}

/// Quality for a status code: Good, Uncertain, communication-type Bad codes as
/// BadCommFailure, configuration-type Bad codes as ConfigError, other Bad as BadSensorFailure.
pub(super) fn quality_of(status: StatusCode) -> Quality {
    if status.is_good() {
        return Quality::Good;
    }
    if status.is_uncertain() {
        return Quality::Uncertain;
    }
    let comm = [
        StatusCode::BadCommunicationError,
        StatusCode::BadNoCommunication,
        StatusCode::BadConnectionClosed,
        StatusCode::BadServerNotConnected,
        StatusCode::BadNotConnected,
        StatusCode::BadTimeout,
        StatusCode::BadWaitingForInitialData,
        StatusCode::BadShutdown,
        StatusCode::BadServerHalted,
        StatusCode::BadSessionClosed,
        StatusCode::BadSessionIdInvalid,
        StatusCode::BadSecureChannelClosed,
    ];
    let config = [
        StatusCode::BadNodeIdUnknown,
        StatusCode::BadNodeIdInvalid,
        StatusCode::BadAttributeIdInvalid,
        StatusCode::BadNotReadable,
        StatusCode::BadUserAccessDenied,
        StatusCode::BadTypeMismatch,
        StatusCode::BadConfigurationError,
        StatusCode::BadDataEncodingInvalid,
        StatusCode::BadIndexRangeInvalid,
    ];
    let bare = |s: StatusCode| s.sub_code() == status.sub_code();
    if comm.into_iter().any(bare) {
        Quality::BadCommFailure
    } else if config.into_iter().any(bare) {
        Quality::ConfigError
    } else {
        Quality::BadSensorFailure
    }
}

/// Milliseconds since the Unix epoch; `None` for a null time.
pub(super) fn epoch_ms(t: &DateTime) -> Option<i64> {
    (!t.is_null()).then(|| t.as_chrono().timestamp_millis())
}

/// Sample timestamp: source time, else server time, else `now_ms`.
pub(super) fn sample_ms(dv: &DataValue, now_ms: i64) -> i64 {
    dv.source_timestamp
        .as_ref()
        .and_then(epoch_ms)
        .or_else(|| dv.server_timestamp.as_ref().and_then(epoch_ms))
        .unwrap_or(now_ms)
}

fn i64_to_f64(v: i64) -> Result<f64, ConvertError> {
    let m = v.unsigned_abs();
    if m > F64_EXACT {
        return Err(ConvertError::Range);
    }
    let hi = u32::try_from(m >> 32).map_err(|_| ConvertError::Range)?;
    let lo = u32::try_from(m & 0xFFFF_FFFF).map_err(|_| ConvertError::Range)?;
    let f = f64::from(hi) * 4_294_967_296.0 + f64::from(lo);
    Ok(if v < 0 { -f } else { f })
}

/// Integer view of an integer or boolean variant.
fn variant_int(v: &Variant) -> Result<Option<i64>, ConvertError> {
    Ok(Some(match v {
        Variant::Boolean(b) => i64::from(*b),
        Variant::SByte(x) => i64::from(*x),
        Variant::Byte(x) => i64::from(*x),
        Variant::Int16(x) => i64::from(*x),
        Variant::UInt16(x) => i64::from(*x),
        Variant::Int32(x) => i64::from(*x),
        Variant::UInt32(x) => i64::from(*x),
        Variant::Int64(x) => *x,
        Variant::UInt64(x) => i64::try_from(*x).map_err(|_| ConvertError::Range)?,
        _ => return Ok(None),
    }))
}

/// Tag value of `variant` for a tag of type `ty`. Integers and booleans fill any tag type;
/// floats fill only float tags.
pub(super) fn to_tag(ty: TagDataType, variant: &Variant) -> Result<TagValue, ConvertError> {
    let float = match variant {
        Variant::Float(f) => Some(f64::from(*f)),
        Variant::Double(f) => Some(*f),
        _ => None,
    };
    if let Some(f) = float {
        return match ty {
            TagDataType::Float if f.is_finite() => Ok(TagValue::Float(f)),
            TagDataType::Float => Err(ConvertError::Range),
            _ => Err(ConvertError::Type),
        };
    }
    let int = variant_int(variant)?.ok_or(ConvertError::Type)?;
    Ok(match ty {
        TagDataType::Float => TagValue::Float(i64_to_f64(int)?),
        TagDataType::Int => TagValue::Int(int),
        TagDataType::Bool => TagValue::Bool(int != 0),
    })
}

/// Round half away from zero to an integer, or refuse out-of-range or non-finite values.
fn float_to_int(f: f64) -> Result<i64, ConvertError> {
    match RegisterValue::from_f64(RegisterType::I64, f.round()) {
        Ok(RegisterValue::I64(i)) => Ok(i),
        _ => Err(ConvertError::Range),
    }
}

fn float_to_f32(f: f64) -> Result<f32, ConvertError> {
    match RegisterValue::from_f64(RegisterType::F32, f) {
        Ok(RegisterValue::F32(x)) if x.is_finite() => Ok(x),
        _ => Err(ConvertError::Range),
    }
}

/// Variant for writing `value` to a node whose current value is `template`, keeping the
/// node's data type.
pub(super) fn to_variant(template: &Variant, value: &TagValue) -> Result<Variant, ConvertError> {
    let as_float = || match value {
        TagValue::Float(f) if f.is_finite() => Ok(*f),
        TagValue::Float(_) => Err(ConvertError::Range),
        TagValue::Int(i) => i64_to_f64(*i),
        TagValue::Bool(b) => Ok(f64::from(u8::from(*b))),
    };
    let as_int = || match value {
        TagValue::Float(f) => float_to_int(*f),
        TagValue::Int(i) => Ok(*i),
        TagValue::Bool(b) => Ok(i64::from(*b)),
    };
    let range = |_| ConvertError::Range;
    Ok(match template {
        Variant::Boolean(_) => match as_int()? {
            0 => Variant::Boolean(false),
            1 => Variant::Boolean(true),
            _ => return Err(ConvertError::Range),
        },
        Variant::SByte(_) => Variant::SByte(i8::try_from(as_int()?).map_err(range)?),
        Variant::Byte(_) => Variant::Byte(u8::try_from(as_int()?).map_err(range)?),
        Variant::Int16(_) => Variant::Int16(i16::try_from(as_int()?).map_err(range)?),
        Variant::UInt16(_) => Variant::UInt16(u16::try_from(as_int()?).map_err(range)?),
        Variant::Int32(_) => Variant::Int32(i32::try_from(as_int()?).map_err(range)?),
        Variant::UInt32(_) => Variant::UInt32(u32::try_from(as_int()?).map_err(range)?),
        Variant::Int64(_) => Variant::Int64(as_int()?),
        Variant::UInt64(_) => Variant::UInt64(u64::try_from(as_int()?).map_err(range)?),
        Variant::Float(_) => Variant::Float(float_to_f32(as_float()?)?),
        Variant::Double(_) => Variant::Double(as_float()?),
        _ => return Err(ConvertError::Type),
    })
}
