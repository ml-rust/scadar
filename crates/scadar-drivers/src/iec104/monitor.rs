//! Monitor-direction information objects: single and double points, normalized, scaled and
//! float measured values, and integrated totals, with or without a CP56Time2a time tag.

use fieldr_iec104::{CP56TIME2A_LEN, Cp56Time2a, IOA_LEN, MAX_IOA, decode_ioa, encode_ioa};

use super::asdu::{AsduError, Header, field};
use crate::spec::Iec104PointType;

/// Quality flags of an object: IV, NT, SB, BL, and OV (counter carry for totals).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Flags {
    /// Invalid.
    pub iv: bool,
    /// Not topical.
    pub nt: bool,
    /// Substituted.
    pub sb: bool,
    /// Blocked.
    pub bl: bool,
    /// Overflow, or counter carry for integrated totals.
    pub ov: bool,
}

impl Flags {
    const fn from_octet(b: u8) -> Self {
        Self {
            iv: b & 0x80 != 0,
            nt: b & 0x40 != 0,
            sb: b & 0x20 != 0,
            bl: b & 0x10 != 0,
            ov: b & 0x01 != 0,
        }
    }

    /// Flags as SIQ, DIQ, or QDS high bits plus the QDS overflow bit.
    #[cfg(test)]
    fn to_octet(self) -> u8 {
        (u8::from(self.iv) << 7)
            | (u8::from(self.nt) << 6)
            | (u8::from(self.sb) << 5)
            | (u8::from(self.bl) << 4)
            | u8::from(self.ov)
    }
}

/// Value of one monitor object.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Info {
    /// Single point state.
    Single(bool),
    /// Double point state 0 to 3: intermediate, OFF, ON, indeterminate.
    Double(u8),
    /// Normalized value as the raw 16-bit fraction.
    Normalized(i16),
    /// Scaled value.
    Scaled(i16),
    /// Short float.
    Float(f32),
    /// Integrated total.
    Counter(i32),
}

impl Info {
    /// Configured point type this value fills.
    pub(super) const fn point_type(self) -> Iec104PointType {
        match self {
            Self::Single(_) => Iec104PointType::Single,
            Self::Double(_) => Iec104PointType::Double,
            Self::Normalized(_) => Iec104PointType::Normalized,
            Self::Scaled(_) => Iec104PointType::Scaled,
            Self::Float(_) => Iec104PointType::Float,
            Self::Counter(_) => Iec104PointType::Counter,
        }
    }
}

/// One decoded monitor object.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Object {
    /// Information object address.
    pub ioa: u32,
    /// Value.
    pub info: Info,
    /// Quality flags.
    pub flags: Flags,
    /// Time tag, for the `T*` types.
    pub time: Option<Cp56Time2a>,
}

/// Element layout of a monitor type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Sp,
    Dp,
    Nva,
    NvaNoQds,
    Sva,
    Float,
    Bcr,
}

impl Kind {
    const fn len(self) -> usize {
        match self {
            Self::Sp | Self::Dp => 1,
            Self::NvaNoQds => 2,
            Self::Nva | Self::Sva => 3,
            Self::Float | Self::Bcr => 5,
        }
    }
}

/// Layout and time-tag presence of a monitor type id; `None` for other types.
const fn layout(type_id: u8) -> Option<(Kind, bool)> {
    Some(match type_id {
        1 => (Kind::Sp, false),
        3 => (Kind::Dp, false),
        9 => (Kind::Nva, false),
        11 => (Kind::Sva, false),
        13 => (Kind::Float, false),
        15 => (Kind::Bcr, false),
        21 => (Kind::NvaNoQds, false),
        30 => (Kind::Sp, true),
        31 => (Kind::Dp, true),
        34 => (Kind::Nva, true),
        35 => (Kind::Sva, true),
        36 => (Kind::Float, true),
        37 => (Kind::Bcr, true),
        _ => return None,
    })
}

fn element(kind: Kind, e: &[u8]) -> Option<(Info, Flags)> {
    Some(match kind {
        Kind::Sp => {
            let b = *e.first()?;
            (Info::Single(b & 1 != 0), Flags::from_octet(b & 0xF0))
        }
        Kind::Dp => {
            let b = *e.first()?;
            (Info::Double(b & 3), Flags::from_octet(b & 0xF0))
        }
        Kind::NvaNoQds => {
            let [a, b] = *e.first_chunk::<2>()?;
            (
                Info::Normalized(i16::from_le_bytes([a, b])),
                Flags::default(),
            )
        }
        Kind::Nva | Kind::Sva => {
            let [a, b, q] = *e.first_chunk::<3>()?;
            let raw = i16::from_le_bytes([a, b]);
            let info = if kind == Kind::Nva {
                Info::Normalized(raw)
            } else {
                Info::Scaled(raw)
            };
            (info, Flags::from_octet(q & 0xF1))
        }
        Kind::Float => {
            let [a, b, c, d, q] = *e.first_chunk::<5>()?;
            let v = f32::from_le_bytes([a, b, c, d]);
            (Info::Float(v), Flags::from_octet(q & 0xF1))
        }
        Kind::Bcr => {
            let [a, b, c, d, s] = *e.first_chunk::<5>()?;
            let flags = Flags {
                iv: s & 0x80 != 0,
                ov: s & 0x20 != 0,
                ..Flags::default()
            };
            (Info::Counter(i32::from_le_bytes([a, b, c, d])), flags)
        }
    })
}

/// Decode every object of a monitor ASDU; `Ok(None)` for a type this driver does not map.
pub(super) fn decode_monitor(h: &Header, body: &[u8]) -> Result<Option<Vec<Object>>, AsduError> {
    let Some((kind, timed)) = layout(h.type_id) else {
        return Ok(None);
    };
    if h.count == 0 {
        return Err(AsduError::Empty(h.type_id));
    }
    let n = usize::from(h.count);
    let elem = kind.len() + if timed { CP56TIME2A_LEN } else { 0 };
    let expected = if h.sq {
        IOA_LEN + n * elem
    } else {
        n * (IOA_LEN + elem)
    };
    if body.len() != expected {
        return Err(AsduError::Length {
            type_id: h.type_id,
            expected,
            actual: body.len(),
        });
    }
    let short = || AsduError::Short(body.len());
    let mut out = Vec::with_capacity(n);
    let mut rest = body;
    let mut base = None;
    for i in 0..h.count {
        let ioa = match base {
            Some(b) => {
                let ioa = u32::checked_add(b, u32::from(i)).ok_or(AsduError::IoaOverflow)?;
                if ioa > MAX_IOA {
                    return Err(AsduError::IoaOverflow);
                }
                ioa
            }
            None => {
                let (a, r) = rest.split_at_checked(IOA_LEN).ok_or_else(short)?;
                rest = r;
                let ioa = decode_ioa(a).map_err(field)?;
                if h.sq {
                    base = Some(ioa);
                }
                ioa
            }
        };
        let (e, r) = rest.split_at_checked(elem).ok_or_else(short)?;
        rest = r;
        let (value, time) = e.split_at_checked(kind.len()).ok_or_else(short)?;
        let (info, flags) = element(kind, value).ok_or_else(short)?;
        let time = if timed {
            Some(Cp56Time2a::decode(time).map_err(field)?)
        } else {
            None
        };
        out.push(Object {
            ioa,
            info,
            flags,
            time,
        });
    }
    Ok(Some(out))
}

/// Type id of `info` with or without a time tag; normalized values always carry a QDS.
#[cfg(test)]
pub(super) const fn monitor_type(info: Info, timed: bool) -> u8 {
    let (plain, tagged) = match info {
        Info::Single(_) => (1, 30),
        Info::Double(_) => (3, 31),
        Info::Normalized(_) => (9, 34),
        Info::Scaled(_) => (11, 35),
        Info::Float(_) => (13, 36),
        Info::Counter(_) => (15, 37),
    };
    if timed { tagged } else { plain }
}

/// Encode objects of one type as a non-sequence ASDU; mixed types are refused.
#[cfg(test)]
pub(super) fn encode_monitor(header: Header, objects: &[Object]) -> Result<Vec<u8>, AsduError> {
    let first = objects.first().ok_or(AsduError::Empty(header.type_id))?;
    let type_id = monitor_type(first.info, first.time.is_some());
    if objects
        .iter()
        .any(|o| monitor_type(o.info, o.time.is_some()) != type_id)
    {
        return Err(field("objects of one ASDU must share a type"));
    }
    let count = u8::try_from(objects.len()).map_err(|_| AsduError::IoaOverflow)?;
    let mut out = Header {
        type_id,
        sq: false,
        count,
        ..header
    }
    .encode()?
    .to_vec();
    for o in objects {
        out.extend_from_slice(&encode_ioa(o.ioa).map_err(field)?);
        let q = o.flags.to_octet();
        match o.info {
            Info::Single(on) => out.push((q & 0xF0) | u8::from(on)),
            Info::Double(s) => out.push((q & 0xF0) | (s & 3)),
            Info::Normalized(v) | Info::Scaled(v) => {
                out.extend_from_slice(&v.to_le_bytes());
                out.push(q);
            }
            Info::Float(v) => {
                out.extend_from_slice(&v.to_le_bytes());
                out.push(q);
            }
            Info::Counter(v) => {
                out.extend_from_slice(&v.to_le_bytes());
                out.push((u8::from(o.flags.iv) << 7) | (u8::from(o.flags.ov) << 5));
            }
        }
        if let Some(t) = o.time {
            out.extend_from_slice(&t.encode().map_err(field)?);
        }
    }
    Ok(out)
}
