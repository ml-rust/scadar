//! ASDU data unit identifier and control-direction objects with the standard 104 profile:
//! common address 2 octets, cause of transmission 2 octets, IOA 3 octets.

use fieldr_iec104::{CP56TIME2A_LEN, Cp56Time2a, IOA_LEN, decode_ioa, encode_ioa};
use thiserror::Error;

/// `C_SC_NA_1`: single command.
pub(super) const C_SC_NA_1: u8 = 45;
/// `C_DC_NA_1`: double command.
pub(super) const C_DC_NA_1: u8 = 46;
/// `C_SE_NC_1`: set point command, short float.
pub(super) const C_SE_NC_1: u8 = 50;
/// `C_IC_NA_1`: interrogation command.
pub(super) const C_IC_NA_1: u8 = 100;
/// `C_CI_NA_1`: counter interrogation command.
pub(super) const C_CI_NA_1: u8 = 101;
/// `C_CS_NA_1`: clock synchronization command.
pub(super) const C_CS_NA_1: u8 = 103;

/// Qualifier of interrogation: station interrogation.
pub(super) const QOI_STATION: u8 = 20;
/// Qualifier of counter interrogation: general request, read without freeze.
pub(super) const QCC_GENERAL: u8 = 5;

/// Length of the data unit identifier.
pub(super) const HEADER_LEN: usize = 6;

const MAX_COUNT: u8 = 0x7F;
const MAX_COT: u8 = 0x3F;

/// Why an ASDU does not decode or encode.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(super) enum AsduError {
    /// Fewer bytes than the data unit identifier.
    #[error("asdu of {0} bytes is shorter than its header")]
    Short(usize),
    /// Body length does not match type and object count.
    #[error("type {type_id}: body is {actual} bytes, expected {expected}")]
    Length {
        /// Type identification.
        type_id: u8,
        /// Bytes the header implies.
        expected: usize,
        /// Bytes present.
        actual: usize,
    },
    /// An ASDU with no information object.
    #[error("type {0}: no information object")]
    Empty(u8),
    /// A sequence of objects runs past the largest IOA.
    #[error("object sequence passes the largest ioa")]
    IoaOverflow,
    /// A field is out of range, for example a CP56Time2a date.
    #[error("{0}")]
    Field(String),
}

pub(super) fn field(e: impl std::fmt::Display) -> AsduError {
    AsduError::Field(e.to_string())
}

/// Data unit identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Header {
    /// Type identification.
    pub type_id: u8,
    /// Objects are a sequence from one base IOA.
    pub sq: bool,
    /// Number of objects, 0 to 127.
    pub count: u8,
    /// Cause of transmission, 0 to 63.
    pub cot: u8,
    /// Negative confirmation.
    pub negative: bool,
    /// Test flag.
    pub test: bool,
    /// Originator address.
    pub originator: u8,
    /// Common address of ASDU.
    pub ca: u16,
}

impl Header {
    /// Header of a single-object ASDU.
    pub(super) const fn single(type_id: u8, cot: u8, originator: u8, ca: u16) -> Self {
        Self {
            type_id,
            sq: false,
            count: 1,
            cot,
            negative: false,
            test: false,
            originator,
            ca,
        }
    }

    /// The six wire octets.
    pub(super) fn encode(&self) -> Result<[u8; HEADER_LEN], AsduError> {
        if self.count > MAX_COUNT || self.cot > MAX_COT {
            return Err(field("count or cause of transmission out of range"));
        }
        let ca = self.ca.to_le_bytes();
        Ok([
            self.type_id,
            (u8::from(self.sq) << 7) | self.count,
            (u8::from(self.test) << 7) | (u8::from(self.negative) << 6) | self.cot,
            self.originator,
            ca[0],
            ca[1],
        ])
    }

    /// Header and body of an ASDU; any type id is accepted.
    pub(super) fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), AsduError> {
        let Some(([t, vsq, cot, oa, c0, c1], body)) = bytes.split_first_chunk::<HEADER_LEN>()
        else {
            return Err(AsduError::Short(bytes.len()));
        };
        Ok((
            Self {
                type_id: *t,
                sq: vsq & 0x80 != 0,
                count: vsq & MAX_COUNT,
                cot: cot & MAX_COT,
                negative: cot & 0x40 != 0,
                test: cot & 0x80 != 0,
                originator: *oa,
                ca: u16::from_le_bytes([*c0, *c1]),
            },
            body,
        ))
    }
}

/// Value of a control-direction command.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum CommandValue {
    /// Single command state.
    Single(bool),
    /// Double command: `true` ON (2), `false` OFF (1).
    Double(bool),
    /// Set point, short float.
    SetpointFloat(f32),
}

impl CommandValue {
    /// Type identification of the command.
    pub(super) const fn type_id(self) -> u8 {
        match self {
            Self::Single(_) => C_SC_NA_1,
            Self::Double(_) => C_DC_NA_1,
            Self::SetpointFloat(_) => C_SE_NC_1,
        }
    }
}

/// One command object.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Command {
    /// Information object address.
    pub ioa: u32,
    /// Commanded value.
    pub value: CommandValue,
    /// Select (S/E = 1) rather than execute.
    pub select: bool,
}

fn ioa_bytes(ioa: u32) -> Result<[u8; IOA_LEN], AsduError> {
    encode_ioa(ioa).map_err(field)
}

fn exact(type_id: u8, body: &[u8], expected: usize) -> Result<(), AsduError> {
    if body.len() == expected {
        Ok(())
    } else {
        Err(AsduError::Length {
            type_id,
            expected,
            actual: body.len(),
        })
    }
}

/// Split one-object body into IOA and element of `len` octets.
fn one_object(h: &Header, body: &[u8], len: usize) -> Result<(u32, Vec<u8>), AsduError> {
    if h.count != 1 {
        return Err(AsduError::Length {
            type_id: h.type_id,
            expected: 1,
            actual: usize::from(h.count),
        });
    }
    exact(h.type_id, body, IOA_LEN + len)?;
    let (ioa, rest) = body
        .split_at_checked(IOA_LEN)
        .ok_or(AsduError::Short(body.len()))?;
    Ok((decode_ioa(ioa).map_err(field)?, rest.to_vec()))
}

/// Encode a command ASDU with cause `cot`.
pub(super) fn encode_command(
    cmd: &Command,
    cot: u8,
    originator: u8,
    ca: u16,
) -> Result<Vec<u8>, AsduError> {
    let mut out = Header::single(cmd.value.type_id(), cot, originator, ca)
        .encode()?
        .to_vec();
    out.extend_from_slice(&ioa_bytes(cmd.ioa)?);
    let se = u8::from(cmd.select) << 7;
    match cmd.value {
        CommandValue::Single(on) => out.push(se | u8::from(on)),
        CommandValue::Double(on) => out.push(se | if on { 2 } else { 1 }),
        CommandValue::SetpointFloat(v) => {
            out.extend_from_slice(&v.to_le_bytes());
            out.push(se);
        }
    }
    Ok(out)
}

/// Decode the single object of a command ASDU whose header is `h`.
pub(super) fn decode_command(h: &Header, body: &[u8]) -> Result<Command, AsduError> {
    let (len, build): (usize, fn(&[u8]) -> Option<(CommandValue, u8)>) = match h.type_id {
        C_SC_NA_1 => (1, |e| {
            let b = *e.first()?;
            Some((CommandValue::Single(b & 1 != 0), b))
        }),
        C_DC_NA_1 => (1, |e| {
            let b = *e.first()?;
            Some((CommandValue::Double(b & 3 == 2), b))
        }),
        C_SE_NC_1 => (5, |e| {
            let [a, b, c, d, q] = *e.first_chunk::<5>()?;
            Some((
                CommandValue::SetpointFloat(f32::from_le_bytes([a, b, c, d])),
                q,
            ))
        }),
        other => return Err(field(format!("type {other} is not a command"))),
    };
    let (ioa, element) = one_object(h, body, len)?;
    let (value, qualifier) = build(&element).ok_or(AsduError::Short(body.len()))?;
    Ok(Command {
        ioa,
        value,
        select: qualifier & 0x80 != 0,
    })
}

/// Encode a station interrogation (`C_IC_NA_1`) or counter interrogation (`C_CI_NA_1`)
/// with qualifier `qualifier` at IOA 0.
pub(super) fn encode_system(
    type_id: u8,
    qualifier: u8,
    cot: u8,
    originator: u8,
    ca: u16,
) -> Result<Vec<u8>, AsduError> {
    let mut out = Header::single(type_id, cot, originator, ca)
        .encode()?
        .to_vec();
    out.extend_from_slice(&ioa_bytes(0)?);
    out.push(qualifier);
    Ok(out)
}

/// Encode a clock synchronization (`C_CS_NA_1`) at IOA 0.
pub(super) fn encode_clock_sync(
    time: &Cp56Time2a,
    cot: u8,
    originator: u8,
    ca: u16,
) -> Result<Vec<u8>, AsduError> {
    let mut out = Header::single(C_CS_NA_1, cot, originator, ca)
        .encode()?
        .to_vec();
    out.extend_from_slice(&ioa_bytes(0)?);
    out.extend_from_slice(&time.encode().map_err(field)?);
    Ok(out)
}

/// IOA and qualifier octet of a `C_IC_NA_1` or `C_CI_NA_1`, or IOA of a `C_CS_NA_1`.
#[cfg(test)]
pub(super) fn decode_system(h: &Header, body: &[u8]) -> Result<(u32, u8), AsduError> {
    match h.type_id {
        C_IC_NA_1 | C_CI_NA_1 => {
            let (ioa, e) = one_object(h, body, 1)?;
            Ok((ioa, e.first().copied().unwrap_or_default()))
        }
        C_CS_NA_1 => {
            let (ioa, e) = one_object(h, body, CP56TIME2A_LEN)?;
            Cp56Time2a::decode(&e).map_err(field)?;
            Ok((ioa, 0))
        }
        other => Err(field(format!("type {other} is not a system command"))),
    }
}
