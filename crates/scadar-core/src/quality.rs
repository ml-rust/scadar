use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// OPC-UA / IEC 61850 style sample quality code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Quality {
    /// Measurement or state is valid and current.
    Good = 0,
    /// Value is usable with reduced confidence (for example, sensor drift or stale poll).
    Uncertain = 1,
    /// Value is invalid due to communications loss or device fault.
    Bad = 2,
    /// Value was manually substituted by an authorized operator.
    Substituted = 3,
    /// Tag configuration or scaling error prevents trustworthy evaluation.
    ConfigError = 4,
}

impl Quality {
    /// Convert quality to its canonical 1-byte wire representation.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decode a 1-byte wire quality code.
    pub const fn from_u8(code: u8) -> CoreResult<Self> {
        match code {
            0 => Ok(Self::Good),
            1 => Ok(Self::Uncertain),
            2 => Ok(Self::Bad),
            3 => Ok(Self::Substituted),
            4 => Ok(Self::ConfigError),
            _ => Err(CoreError::InvalidQualityCode { code }),
        }
    }
}
