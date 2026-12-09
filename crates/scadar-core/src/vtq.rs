use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;

/// Compact numeric tag identifier used across CVT, historian, and HMI binary deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TagId(pub u32);

/// Typed SCADA process value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum TagValue {
    /// 64-bit IEEE-754 engineering value.
    Float(f64),
    /// Signed 64-bit integer counter or status word.
    Int(i64),
    /// Boolean discrete input or coil state.
    Bool(bool),
}

impl TagValue {
    /// Convert the value to `f64` for analog trending and binary HMI deltas.
    #[must_use]
    pub fn as_f64(&self) -> f64 {
        match *self {
            Self::Float(v) => v,
            Self::Int(v) => v as f64,
            Self::Bool(v) => {
                if v {
                    1.0
                } else {
                    0.0
                }
            }
        }
    }
}

/// Deterministic Value-Timestamp-Quality (VTQ) process sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VtqSample {
    /// Numeric tag identifier.
    pub tag_id: TagId,
    /// Process value.
    pub value: TagValue,
    /// Source timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Sample quality classification.
    pub quality: Quality,
}

impl VtqSample {
    /// Create a new VTQ sample.
    #[must_use]
    pub const fn new(tag_id: TagId, value: TagValue, timestamp_ms: i64, quality: Quality) -> Self {
        Self {
            tag_id,
            value,
            timestamp_ms,
            quality,
        }
    }
}

/// Deterministic Current Value Table (CVT) storing the latest VTQ sample per [`TagId`].
///
/// Updates with an older timestamp than the currently stored sample are ignored to guarantee
/// monotonic state convergence under out-of-order telemetry delivery.
#[derive(Debug, Clone, Default)]
pub struct Cvt {
    entries: BTreeMap<TagId, VtqSample>,
}

impl Cvt {
    /// Create an empty Current Value Table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Update a tag entry if the sample is finite and not older than the stored timestamp.
    ///
    /// Returns `Ok(true)` if the table was updated, or `Ok(false)` if an older sample was ignored.
    pub fn update(&mut self, sample: VtqSample) -> CoreResult<bool> {
        if let TagValue::Float(v) = sample.value
            && !v.is_finite()
        {
            return Err(CoreError::NonFiniteValue {
                tag_id: sample.tag_id.0,
            });
        }

        if let Some(existing) = self.entries.get(&sample.tag_id)
            && sample.timestamp_ms < existing.timestamp_ms
        {
            return Ok(false);
        }

        self.entries.insert(sample.tag_id, sample);
        Ok(true)
    }

    /// Mark samples older than their per-tag maximum age as [`Quality::Stale`].
    ///
    /// A sample is stale when `now_ms - timestamp_ms` exceeds its limit. Only samples that allow
    /// process evaluation are changed; bad and config-error samples keep their quality. Returns
    /// the newly stale tags in [`TagId`] order.
    pub fn mark_stale(&mut self, now_ms: i64, max_age_ms: &BTreeMap<TagId, i64>) -> Vec<TagId> {
        let mut marked = Vec::new();
        for (tag, max_age) in max_age_ms {
            if let Some(sample) = self.entries.get_mut(tag)
                && sample.quality.allows_process_evaluation()
                && now_ms.saturating_sub(sample.timestamp_ms) > *max_age
            {
                sample.quality = Quality::Stale;
                marked.push(*tag);
            }
        }
        marked
    }

    /// Read the current VTQ sample for `tag_id`.
    #[must_use]
    pub fn get(&self, tag_id: TagId) -> Option<&VtqSample> {
        self.entries.get(&tag_id)
    }

    /// Return the number of tags currently tracked in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` when the table contains no tags.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over all current VTQ entries in deterministic [`TagId`] order.
    pub fn iter(&self) -> impl Iterator<Item = (&TagId, &VtqSample)> {
        self.entries.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvt_enforces_monotonic_timestamps_and_rejects_nan() -> CoreResult<()> {
        let mut cvt = Cvt::new();
        assert!(cvt.update(VtqSample::new(
            TagId(1),
            TagValue::Float(10.0),
            2_000,
            Quality::Good,
        ))?);

        // Older sample is ignored deterministically.
        assert!(!cvt.update(VtqSample::new(
            TagId(1),
            TagValue::Float(5.0),
            1_500,
            Quality::Good,
        ))?);
        assert_eq!(cvt.get(TagId(1)).map(|s| s.value.as_f64()), Some(10.0));

        // NaN is rejected with typed error.
        let err = cvt.update(VtqSample::new(
            TagId(1),
            TagValue::Float(f64::NAN),
            3_000,
            Quality::Good,
        ));
        assert!(matches!(err, Err(CoreError::NonFiniteValue { tag_id: 1 })));
        Ok(())
    }

    #[test]
    fn mark_stale_flags_only_expired_evaluable_samples() -> CoreResult<()> {
        let mut cvt = Cvt::new();
        let mk = |id, ts, q| VtqSample::new(TagId(id), TagValue::Float(1.0), ts, q);
        cvt.update(mk(1, 1_000, Quality::Good))?;
        cvt.update(mk(2, 1_000, Quality::Good))?;
        cvt.update(mk(3, 1_000, Quality::BadCommFailure))?;
        cvt.update(mk(4, 1_000, Quality::Good))?;
        let limits = BTreeMap::from([(TagId(1), 500), (TagId(2), 5_000), (TagId(3), 500)]);
        // Exactly at the limit is not stale; one millisecond later is.
        assert!(cvt.mark_stale(1_500, &limits).is_empty());
        assert_eq!(cvt.mark_stale(1_501, &limits), vec![TagId(1)]);
        assert_eq!(cvt.get(TagId(1)).map(|s| s.quality), Some(Quality::Stale));
        assert_eq!(cvt.get(TagId(2)).map(|s| s.quality), Some(Quality::Good));
        assert_eq!(
            cvt.get(TagId(3)).map(|s| s.quality),
            Some(Quality::BadCommFailure)
        );
        assert_eq!(cvt.get(TagId(4)).map(|s| s.quality), Some(Quality::Good));
        assert!(cvt.mark_stale(1_501, &limits).is_empty());
        Ok(())
    }

    #[test]
    fn json_round_trip_keeps_every_float_bit() -> Result<(), Box<dyn std::error::Error>> {
        // 2031 * 0.1 is one ULP above 203.1; a lossy parser returns 203.1.
        for value in [2_031.0 * 0.1, 373.0 * 0.1, 0.1 + 0.2, 1e-300, f64::MAX] {
            let sample = VtqSample::new(TagId(1), TagValue::Float(value), 5, Quality::Good);
            let back: VtqSample = serde_json::from_str(&serde_json::to_string(&sample)?)?;
            assert_eq!(back.value.as_f64().to_bits(), value.to_bits(), "{value}");
        }
        Ok(())
    }
}
