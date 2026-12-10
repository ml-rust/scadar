//! Monitor objects to tag values, qualities, and source times.

use scadar_core::{Quality, TagDataType, TagValue};

use super::config::Point;
use super::monitor::{Flags, Info, Object};

/// Normalized value full scale: raw / 32768.
const NORMALIZED_SCALE: f64 = 32_768.0;

/// One object converted for its point.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Converted {
    /// New value; `None` keeps the last known value.
    pub value: Option<TagValue>,
    /// Quality.
    pub quality: Quality,
    /// Source time from a valid time tag, Unix milliseconds.
    pub source_ms: Option<i64>,
}

/// Quality of the flags, the worst first: IV invalid is BadSensorFailure, NT not topical is
/// Stale, SB substituted is Substituted, BL blocked and OV overflow are Uncertain.
pub(super) const fn flags_quality(f: Flags) -> Quality {
    if f.iv {
        Quality::BadSensorFailure
    } else if f.nt {
        Quality::Stale
    } else if f.sb {
        Quality::Substituted
    } else if f.bl || f.ov {
        Quality::Uncertain
    } else {
        Quality::Good
    }
}

fn eng(p: &Point, raw: f64) -> TagValue {
    TagValue::Float(raw * p.scale + p.offset)
}

/// Value and value-derived quality of `info` for `p`; `None` value keeps the last one.
fn value_of(p: &Point, info: Info) -> (Option<TagValue>, Quality) {
    let good = |v| (Some(v), Quality::Good);
    match (info, p.tag_type) {
        (Info::Single(b), TagDataType::Bool) => good(TagValue::Bool(b)),
        (Info::Single(b), _) => good(TagValue::Int(i64::from(b))),
        (Info::Double(s), TagDataType::Bool) => match s {
            2 => good(TagValue::Bool(true)),
            1 => good(TagValue::Bool(false)),
            // Intermediate: the device is moving between states.
            0 => (None, Quality::Uncertain),
            _ => (None, Quality::BadSensorFailure),
        },
        (Info::Double(s), _) => good(TagValue::Int(i64::from(s))),
        (Info::Normalized(raw), _) => good(eng(p, f64::from(raw) / NORMALIZED_SCALE)),
        (Info::Scaled(raw), TagDataType::Int) => good(TagValue::Int(i64::from(raw))),
        (Info::Scaled(raw), _) => good(eng(p, f64::from(raw))),
        (Info::Float(v), _) if v.is_finite() => good(eng(p, f64::from(v))),
        (Info::Float(_), _) => (None, Quality::BadSensorFailure),
        (Info::Counter(v), TagDataType::Int) => good(TagValue::Int(i64::from(v))),
        (Info::Counter(v), _) => good(eng(p, f64::from(v))),
    }
}

/// Convert `obj` for point `p`. A type other than the configured one reads as ConfigError.
/// A time tag with its IV bit set is not used and makes a Good sample Uncertain.
pub(super) fn convert(p: &Point, obj: &Object) -> Converted {
    if obj.info.point_type() != p.kind {
        return Converted {
            value: None,
            quality: Quality::ConfigError,
            source_ms: None,
        };
    }
    let (value, value_quality) = value_of(p, obj.info);
    let mut quality = match flags_quality(obj.flags) {
        Quality::Good => value_quality,
        q => q,
    };
    let source_ms = match obj.time {
        Some(t) if t.invalid => {
            if quality == Quality::Good {
                quality = Quality::Uncertain;
            }
            None
        }
        Some(t) => t.to_utc_millis().ok(),
        None => None,
    };
    Converted {
        value,
        quality,
        source_ms,
    }
}
