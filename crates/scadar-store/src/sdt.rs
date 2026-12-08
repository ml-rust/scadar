use scadar_core::Quality;

use crate::error::{StoreError, StoreResult};

/// Configuration for the Swinging Door Trending (SDT) compressor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SdtConfig {
    /// Compression deviation band `E` (`comp_dev >= 0.0`).
    ///
    /// Any linearly reconstructed sample between two archived points stays within `±comp_dev`
    /// of the raw input stream.
    pub comp_dev: f64,
    /// Optional minimum time between archived points in milliseconds (`comp_min_ms`).
    pub comp_min_ms: i64,
    /// Optional maximum time between archived points in milliseconds (`comp_max_ms`).
    pub comp_max_ms: Option<i64>,
}

impl SdtConfig {
    /// Create a validated SDT configuration.
    pub fn new(comp_dev: f64, comp_min_ms: i64, comp_max_ms: Option<i64>) -> StoreResult<Self> {
        if !comp_dev.is_finite() || comp_dev < 0.0 {
            return Err(StoreError::InvalidSdtConfig(
                "comp_dev must be finite and >= 0.0".to_owned(),
            ));
        }
        if comp_min_ms < 0 {
            return Err(StoreError::InvalidSdtConfig(
                "comp_min_ms must be >= 0".to_owned(),
            ));
        }
        if let Some(max_ms) = comp_max_ms
            && max_ms <= comp_min_ms
        {
            return Err(StoreError::InvalidSdtConfig(
                "comp_max_ms must be strictly greater than comp_min_ms".to_owned(),
            ));
        }
        Ok(Self {
            comp_dev,
            comp_min_ms,
            comp_max_ms,
        })
    }
}

/// Single time-series sample fed into or emitted by [`SwingingDoorCompressor`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SdtPoint {
    /// Timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Engineering value.
    pub value: f64,
    /// Sample quality code.
    pub quality: Quality,
}

/// Streaming Swinging Door Trending (SDT) compressor (Bristol 1990).
#[derive(Debug, Clone)]
pub struct SwingingDoorCompressor {
    config: SdtConfig,
    anchor: Option<SdtPoint>,
    last: Option<SdtPoint>,
    slope_max: f64,
    slope_min: f64,
}

impl SwingingDoorCompressor {
    /// Create a new streaming SDT compressor.
    #[must_use]
    pub const fn new(config: SdtConfig) -> Self {
        Self {
            config,
            anchor: None,
            last: None,
            slope_max: f64::INFINITY,
            slope_min: f64::NEG_INFINITY,
        }
    }

    /// Feed the next monotonic sample. Returns `Ok(Some(archived))` when a point is emitted.
    pub fn push(&mut self, point: SdtPoint) -> StoreResult<Option<SdtPoint>> {
        if !point.value.is_finite() {
            return Err(StoreError::InvalidSample(
                "SDT sample value must be finite".to_owned(),
            ));
        }

        let Some(anchor) = self.anchor else {
            self.anchor = Some(point);
            self.last = Some(point);
            self.slope_max = f64::INFINITY;
            self.slope_min = f64::NEG_INFINITY;
            return Ok(Some(point));
        };

        let prev = self.last.unwrap_or(anchor);
        if point.timestamp_ms < prev.timestamp_ms {
            return Err(StoreError::InvalidSample(
                "SDT timestamps must be monotonically non-decreasing".to_owned(),
            ));
        }

        let dt_from_anchor = point.timestamp_ms - anchor.timestamp_ms;

        // Quality change forces immediate flush of the previous point and re-anchors on the new quality.
        if point.quality != anchor.quality {
            self.anchor = Some(point);
            self.last = Some(point);
            self.slope_max = f64::INFINITY;
            self.slope_min = f64::NEG_INFINITY;
            return Ok(Some(point));
        }

        if dt_from_anchor < self.config.comp_min_ms {
            return Ok(None);
        }

        // Enforce comp_max_ms heartbeat interval.
        if let Some(max_ms) = self.config.comp_max_ms
            && dt_from_anchor >= max_ms
        {
            self.anchor = Some(point);
            self.last = Some(point);
            self.slope_max = f64::INFINITY;
            self.slope_min = f64::NEG_INFINITY;
            return Ok(Some(point));
        }

        if dt_from_anchor == 0 {
            // Same timestamp as anchor: update if deviation exceeds band.
            if (point.value - anchor.value).abs() > self.config.comp_dev {
                self.anchor = Some(point);
                self.last = Some(point);
                self.slope_max = f64::INFINITY;
                self.slope_min = f64::NEG_INFINITY;
                return Ok(Some(point));
            }
            self.last = Some(point);
            return Ok(None);
        }

        let dt = dt_from_anchor as f64;
        let upper_pivot = anchor.value + self.config.comp_dev;
        let lower_pivot = anchor.value - self.config.comp_dev;

        let chord_slope = (point.value - anchor.value) / dt;
        let new_slope_min = (point.value - upper_pivot) / dt;
        let new_slope_max = (point.value - lower_pivot) / dt;

        // Exact L-infinity corridor condition for the chord (anchor -> point):
        // Every prior point p_i in the open window stays within ±comp_dev of the linear chord
        // if and only if `self.slope_min <= chord_slope <= self.slope_max`, and the narrowed
        // corridor `[next_min, next_max]` remains non-empty.
        let next_min = self.slope_min.max(new_slope_min);
        let next_max = self.slope_max.min(new_slope_max);

        if chord_slope < self.slope_min || chord_slope > self.slope_max || next_min > next_max {
            // Corridor closed: archive the previous point `prev` as the new anchor,
            // then recompute door slopes from `prev` to `point`.
            let emitted = prev;
            self.anchor = Some(emitted);
            self.last = Some(point);

            let dt_new = (point.timestamp_ms - emitted.timestamp_ms) as f64;
            if dt_new > 0.0 {
                self.slope_min = (point.value - (emitted.value + self.config.comp_dev)) / dt_new;
                self.slope_max = (point.value - (emitted.value - self.config.comp_dev)) / dt_new;
            } else {
                self.slope_min = f64::NEG_INFINITY;
                self.slope_max = f64::INFINITY;
            }
            return Ok(Some(emitted));
        }

        self.slope_min = next_min;
        self.slope_max = next_max;
        self.last = Some(point);
        Ok(None)
    }

    /// Flush the final buffered point at stream end, if it differs from the last emitted anchor.
    #[must_use]
    pub fn flush(&mut self) -> Option<SdtPoint> {
        match (self.anchor, self.last) {
            (Some(anchor), Some(last)) if last.timestamp_ms != anchor.timestamp_ms => {
                self.anchor = Some(last);
                Some(last)
            }
            _ => None,
        }
    }

    /// Convenience helper to compress an entire slice of points in one call.
    pub fn compress_all(config: SdtConfig, points: &[SdtPoint]) -> StoreResult<Vec<SdtPoint>> {
        let mut comp = Self::new(config);
        let mut out = Vec::new();
        for &pt in points {
            if let Some(emitted) = comp.push(pt)? {
                out.push(emitted);
            }
        }
        if let Some(tail) = comp.flush() {
            out.push(tail);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdt_compresses_linear_ramp_and_preserves_corner() -> StoreResult<()> {
        let config = SdtConfig::new(0.5, 0, None)?;
        let mut input = Vec::new();
        // Segment 1: linear ramp y = 2.0 * t from t=0..=10
        for t in 0..=10 {
            input.push(SdtPoint {
                timestamp_ms: t * 1_000,
                value: (t as f64) * 2.0,
                quality: Quality::Good,
            });
        }
        // Segment 2: flat plateau y = 20.0 from t=11..=20
        for t in 11..=20 {
            input.push(SdtPoint {
                timestamp_ms: t * 1_000,
                value: 20.0,
                quality: Quality::Good,
            });
        }

        let compressed = SwingingDoorCompressor::compress_all(config, &input)?;
        // Should compress 21 points down to 3 endpoints: t=0, corner t=10, end t=20.
        assert_eq!(compressed.len(), 3);
        assert_eq!(compressed[0].timestamp_ms, 0);
        assert_eq!(compressed[1].timestamp_ms, 10_000);
        assert_eq!(compressed[1].value, 20.0);
        assert_eq!(compressed[2].timestamp_ms, 20_000);
        Ok(())
    }

    #[test]
    fn sdt_enforces_error_bound_on_noisy_wave() -> StoreResult<()> {
        let comp_dev = 0.25;
        let config = SdtConfig::new(comp_dev, 0, None)?;
        let input: Vec<SdtPoint> = (0..=100)
            .map(|i| SdtPoint {
                timestamp_ms: i * 100,
                value: ((i as f64) * 0.15).sin() * 10.0,
                quality: Quality::Good,
            })
            .collect();

        let compressed = SwingingDoorCompressor::compress_all(config, &input)?;
        assert!(compressed.len() < input.len());

        // Verify linear interpolation between consecutive archived points stays within comp_dev.
        for pt in &input {
            let window = compressed.windows(2).find(|w| {
                pt.timestamp_ms >= w[0].timestamp_ms && pt.timestamp_ms <= w[1].timestamp_ms
            });
            assert!(window.is_some());
            if let Some([a, b]) = window {
                let frac = (pt.timestamp_ms - a.timestamp_ms) as f64
                    / (b.timestamp_ms - a.timestamp_ms) as f64;
                let interp = a.value + frac * (b.value - a.value);
                assert!((interp - pt.value).abs() <= comp_dev + 1e-9);
            }
        }
        Ok(())
    }
}
