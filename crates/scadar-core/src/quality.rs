use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// OPC-UA / IEC 61850 style sample quality code. Wire codes are stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Quality {
    /// Measurement or state is valid and current.
    Good = 0,
    /// Value is usable with reduced confidence (for example, sensor drift).
    Uncertain = 1,
    /// Value is invalid due to communications loss.
    #[serde(alias = "Bad")]
    BadCommFailure = 2,
    /// Value was manually substituted by an authorized operator.
    Substituted = 3,
    /// Tag configuration or scaling error prevents trustworthy evaluation.
    ConfigError = 4,
    /// Value is invalid due to a sensor or device fault.
    BadSensorFailure = 5,
    /// Value exceeded its maximum permitted age.
    Stale = 6,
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
            2 => Ok(Self::BadCommFailure),
            3 => Ok(Self::Substituted),
            4 => Ok(Self::ConfigError),
            5 => Ok(Self::BadSensorFailure),
            6 => Ok(Self::Stale),
            _ => Err(CoreError::InvalidQualityCode { code }),
        }
    }

    /// Return `true` for communications or sensor failure.
    #[must_use]
    pub const fn is_bad(self) -> bool {
        matches!(self, Self::BadCommFailure | Self::BadSensorFailure)
    }

    /// Return `true` when the sample exceeded its maximum age.
    #[must_use]
    pub const fn is_stale(self) -> bool {
        matches!(self, Self::Stale)
    }

    /// Return `true` when a process alarm may be raised or cleared from this sample.
    #[must_use]
    pub const fn allows_process_evaluation(self) -> bool {
        matches!(self, Self::Good | Self::Uncertain | Self::Substituted)
    }

    /// Return the static variant label for diagnostics and errors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "Good",
            Self::Uncertain => "Uncertain",
            Self::BadCommFailure => "BadCommFailure",
            Self::Substituted => "Substituted",
            Self::ConfigError => "ConfigError",
            Self::BadSensorFailure => "BadSensorFailure",
            Self::Stale => "Stale",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_codes_roundtrip_and_unknown_rejected() -> CoreResult<()> {
        for code in 0..=6u8 {
            assert_eq!(Quality::from_u8(code)?.to_u8(), code);
        }
        assert!(matches!(
            Quality::from_u8(7),
            Err(CoreError::InvalidQualityCode { code: 7 })
        ));
        Ok(())
    }

    #[test]
    fn legacy_bad_alias_deserializes() -> CoreResult<()> {
        let q: Quality =
            serde_json::from_str("\"Bad\"").map_err(|e| CoreError::ConfigParse(e.to_string()))?;
        assert_eq!(q, Quality::BadCommFailure);
        Ok(())
    }

    #[test]
    fn classification_helpers() {
        assert!(Quality::BadSensorFailure.is_bad());
        assert!(Quality::Stale.is_stale());
        assert!(!Quality::Stale.allows_process_evaluation());
        assert!(!Quality::ConfigError.allows_process_evaluation());
        assert!(Quality::Substituted.allows_process_evaluation());
    }
}
