use serde::{Deserialize, Serialize};

/// Per-tag control write policy declared in the tag catalog.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WritePolicy {
    /// Direct write with operator permission; no reservation.
    Single,
    /// Select-Before-Operate by one operator.
    #[default]
    Sbo,
    /// Select-Before-Operate plus approval by a second distinct operator.
    SboFourEyes,
}

impl WritePolicy {
    /// Return `true` when writes need an SBO reservation.
    #[must_use]
    pub const fn requires_sbo(self) -> bool {
        matches!(self, Self::Sbo | Self::SboFourEyes)
    }

    /// Return `true` when writes need a second distinct approver.
    #[must_use]
    pub const fn requires_second_approver(self) -> bool {
        matches!(self, Self::SboFourEyes)
    }

    /// Return the canonical snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Sbo => "sbo",
            Self::SboFourEyes => "sbo_four_eyes",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{CoreError, CoreResult};

    #[test]
    fn default_is_sbo_and_flags_match() {
        assert_eq!(WritePolicy::default(), WritePolicy::Sbo);
        assert!(!WritePolicy::Single.requires_sbo());
        assert!(WritePolicy::Sbo.requires_sbo());
        assert!(!WritePolicy::Sbo.requires_second_approver());
        assert!(WritePolicy::SboFourEyes.requires_sbo());
        assert!(WritePolicy::SboFourEyes.requires_second_approver());
    }

    #[test]
    fn serde_uses_snake_case_labels() -> CoreResult<()> {
        for policy in [
            WritePolicy::Single,
            WritePolicy::Sbo,
            WritePolicy::SboFourEyes,
        ] {
            let json = serde_json::to_string(&policy)
                .map_err(|e| CoreError::Serialization(e.to_string()))?;
            assert_eq!(json, format!("\"{}\"", policy.as_str()));
            let back: WritePolicy =
                serde_json::from_str(&json).map_err(|e| CoreError::ConfigParse(e.to_string()))?;
            assert_eq!(back, policy);
        }
        Ok(())
    }
}
