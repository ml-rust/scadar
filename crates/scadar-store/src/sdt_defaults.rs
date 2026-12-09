use crate::error::{StoreError, StoreResult};

/// Catalog-wide SDT defaults for telemetry tags without per-tag historian settings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SdtDefaults {
    /// Deviation band in engineering units (finite, `>= 0.0`).
    pub deviation: f64,
    /// Maximum time between archived points in milliseconds (`> 0`).
    pub max_interval_ms: u64,
}

impl SdtDefaults {
    /// Create validated defaults.
    pub fn new(deviation: f64, max_interval_ms: u64) -> StoreResult<Self> {
        if !deviation.is_finite() || deviation < 0.0 {
            return Err(StoreError::InvalidSdtConfig(
                "default deviation must be finite and >= 0.0".to_owned(),
            ));
        }
        if max_interval_ms == 0 {
            return Err(StoreError::InvalidSdtConfig(
                "default max_interval_ms must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            deviation,
            max_interval_ms,
        })
    }
}

impl Default for SdtDefaults {
    /// Lossless deviation with a 60 s heartbeat.
    fn default() -> Self {
        Self {
            deviation: 0.0,
            max_interval_ms: 60_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_inputs() -> StoreResult<()> {
        assert!(SdtDefaults::new(0.5, 1000).is_ok());
        assert!(SdtDefaults::new(-1.0, 1000).is_err());
        assert!(SdtDefaults::new(f64::NAN, 1000).is_err());
        assert!(SdtDefaults::new(0.5, 0).is_err());
        assert_eq!(SdtDefaults::default(), SdtDefaults::new(0.0, 60_000)?);
        Ok(())
    }
}
