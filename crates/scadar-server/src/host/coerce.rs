//! Commanded values converted to a tag's catalog data type.

use scadar_core::{TagDataType, TagValue};

use crate::http::ApiError;

/// Largest magnitude below 2^63 that an `f64` holds exactly as an integer.
const I64_FLOAT_LIMIT: f64 = 9_223_372_036_854_774_784.0;

fn bad(reason: &str) -> ApiError {
    ApiError::BadRequest(reason.to_owned())
}

/// `i64` to the nearest `f64`, exact up to 2^53.
fn int_to_float(i: i64) -> Result<f64, ApiError> {
    let hi = i32::try_from(i >> 32).map_err(|_| bad("value out of range"))?;
    let lo = u32::try_from(i & 0xffff_ffff).map_err(|_| bad("value out of range"))?;
    Ok(f64::from(hi).mul_add(4_294_967_296.0, f64::from(lo)))
}

/// Integral, in-range `f64` to `i64`.
fn float_to_int(f: f64) -> Result<i64, ApiError> {
    if !f.is_finite() || f.fract() != 0.0 || f.abs() > I64_FLOAT_LIMIT {
        return Err(bad("value must be an integer for an int tag"));
    }
    format!("{f:.0}")
        .parse::<i64>()
        .map_err(|_| bad("value must be an integer for an int tag"))
}

/// Convert `value` to `data_type`: ints widen to float, integral floats narrow to int,
/// 0 and 1 stand for bools; anything else is refused.
pub(super) fn coerce(value: TagValue, data_type: TagDataType) -> Result<TagValue, ApiError> {
    match (data_type, value) {
        (TagDataType::Float, TagValue::Float(f)) => Ok(TagValue::Float(f)),
        (TagDataType::Float, TagValue::Int(i)) => int_to_float(i).map(TagValue::Float),
        (TagDataType::Int, TagValue::Int(i)) => Ok(TagValue::Int(i)),
        (TagDataType::Int, TagValue::Float(f)) => float_to_int(f).map(TagValue::Int),
        (TagDataType::Bool, TagValue::Bool(b)) => Ok(TagValue::Bool(b)),
        (TagDataType::Bool, TagValue::Int(0)) => Ok(TagValue::Bool(false)),
        (TagDataType::Bool, TagValue::Int(1)) => Ok(TagValue::Bool(true)),
        (TagDataType::Bool, _) => Err(bad("value must be true, false, 0, or 1 for a bool tag")),
        (_, TagValue::Bool(_)) => Err(bad("value must be a number for a numeric tag")),
    }
}
