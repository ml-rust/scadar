//! Register word to value conversion with configurable word order.

use crate::config::{PointDataKind, WordOrder};

/// Raw wire value before scaling.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Raw {
    Unsigned(u32),
    Signed(i32),
    Float(f32),
}

impl Raw {
    pub(super) fn to_f64(self) -> f64 {
        match self {
            Self::Unsigned(v) => f64::from(v),
            Self::Signed(v) => f64::from(v),
            Self::Float(v) => f64::from(v),
        }
    }

    /// Integer view; `None` for floats.
    pub(super) fn to_i64(self) -> Option<i64> {
        match self {
            Self::Unsigned(v) => Some(i64::from(v)),
            Self::Signed(v) => Some(i64::from(v)),
            Self::Float(_) => None,
        }
    }
}

fn join(order: WordOrder, a: u16, b: u16) -> u32 {
    let (hi, lo) = match order {
        WordOrder::Big => (a, b),
        WordOrder::Little => (b, a),
    };
    let [h0, h1] = hi.to_be_bytes();
    let [l0, l1] = lo.to_be_bytes();
    u32::from_be_bytes([h0, h1, l0, l1])
}

fn split(order: WordOrder, v: u32) -> Vec<u16> {
    let [b0, b1, b2, b3] = v.to_be_bytes();
    let hi = u16::from_be_bytes([b0, b1]);
    let lo = u16::from_be_bytes([b2, b3]);
    match order {
        WordOrder::Big => vec![hi, lo],
        WordOrder::Little => vec![lo, hi],
    }
}

/// Decode exactly `kind.registers()` words; `None` on a length mismatch.
pub(super) fn words_to_raw(kind: PointDataKind, order: WordOrder, words: &[u16]) -> Option<Raw> {
    match (kind, words) {
        (PointDataKind::U16, &[w]) => Some(Raw::Unsigned(u32::from(w))),
        (PointDataKind::I16, &[w]) => {
            Some(Raw::Signed(i32::from(i16::from_be_bytes(w.to_be_bytes()))))
        }
        (PointDataKind::U32, &[a, b]) => Some(Raw::Unsigned(join(order, a, b))),
        (PointDataKind::I32, &[a, b]) => Some(Raw::Signed(i32::from_be_bytes(
            join(order, a, b).to_be_bytes(),
        ))),
        (PointDataKind::F32, &[a, b]) => Some(Raw::Float(f32::from_bits(join(order, a, b)))),
        _ => None,
    }
}

/// Encode an integer into words; `None` when out of range or `kind` is `F32`.
pub(super) fn int_to_words(kind: PointDataKind, order: WordOrder, v: i64) -> Option<Vec<u16>> {
    match kind {
        PointDataKind::U16 => u16::try_from(v).ok().map(|w| vec![w]),
        PointDataKind::I16 => i16::try_from(v)
            .ok()
            .map(|w| vec![u16::from_be_bytes(w.to_be_bytes())]),
        PointDataKind::U32 => u32::try_from(v).ok().map(|w| split(order, w)),
        PointDataKind::I32 => i32::try_from(v)
            .ok()
            .map(|w| split(order, u32::from_be_bytes(w.to_be_bytes()))),
        PointDataKind::F32 => None,
    }
}

/// Encode an `f32` into two words.
pub(super) fn f32_to_words(order: WordOrder, v: f32) -> Vec<u16> {
    split(order, v.to_bits())
}

/// Encode a `u64` fencing term as four words, most significant first.
pub(super) fn u64_to_words(v: u64) -> Vec<u16> {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = v.to_be_bytes();
    vec![
        u16::from_be_bytes([b0, b1]),
        u16::from_be_bytes([b2, b3]),
        u16::from_be_bytes([b4, b5]),
        u16::from_be_bytes([b6, b7]),
    ]
}

/// Round half away from zero to `i64`; `None` when not finite or beyond ±2^53.
pub(super) fn f64_to_i64(v: f64) -> Option<i64> {
    const LIMIT: f64 = 9_007_199_254_740_992.0;
    let r = v.round();
    if !r.is_finite() || r.abs() > LIMIT {
        return None;
    }
    // Exact for integral values within ±2^53; avoids a narrowing cast.
    format!("{r:.0}").parse().ok()
}

/// Nearest `f32`; `None` when the result is not finite.
pub(super) fn f64_to_f32(v: f64) -> Option<f32> {
    // Shortest round-trip text of `v`, parsed with correct rounding; avoids a narrowing cast.
    let f: f32 = format!("{v:e}").parse().ok()?;
    f.is_finite().then_some(f)
}
