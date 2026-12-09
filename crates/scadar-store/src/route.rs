use std::collections::BTreeMap;

use scadar_core::{TagClass, TagId};

use crate::error::{StoreError, StoreResult};
use crate::sdt::{SdtPoint, SwingingDoorCompressor};
use crate::traits::HistorianSample;

/// Class-aware historian write path.
///
/// Telemetry tags with a registered compressor are SDT-compressed. Compliance and SOE tags,
/// and any tag without a compressor, are archived raw so statistics stay exact.
#[derive(Debug, Clone, Default)]
pub struct HistorianWriter {
    classes: BTreeMap<TagId, TagClass>,
    compressors: BTreeMap<TagId, SwingingDoorCompressor>,
}

impl HistorianWriter {
    /// Create a writer from per-tag classes; unlisted tags count as [`TagClass::Telemetry`].
    #[must_use]
    pub fn new(classes: BTreeMap<TagId, TagClass>) -> Self {
        Self {
            classes,
            compressors: BTreeMap::new(),
        }
    }

    /// Register an SDT compressor for `tag_id`; refused for tags that bypass SDT.
    pub fn register_compressor(
        &mut self,
        tag_id: TagId,
        compressor: SwingingDoorCompressor,
    ) -> StoreResult<()> {
        let class = self.class_of(tag_id);
        if class.bypasses_sdt() {
            return Err(StoreError::SdtNotAllowed {
                tag_id: tag_id.0,
                class,
            });
        }
        self.compressors.insert(tag_id, compressor);
        Ok(())
    }

    /// Route one sample; returns the sample to archive, if any.
    pub fn process(&mut self, sample: HistorianSample) -> StoreResult<Option<HistorianSample>> {
        if self.class_of(sample.tag_id).bypasses_sdt() {
            return Ok(Some(sample));
        }
        let Some(comp) = self.compressors.get_mut(&sample.tag_id) else {
            return Ok(Some(sample));
        };
        let emitted = comp.push(SdtPoint {
            timestamp_ms: sample.timestamp_ms,
            value: sample.value,
            quality: sample.quality,
        })?;
        Ok(emitted.map(|pt| point_to_sample(sample.tag_id, pt)))
    }

    /// Flush the buffered final point of every compressor, in tag order.
    pub fn flush(&mut self) -> StoreResult<Vec<HistorianSample>> {
        Ok(self
            .compressors
            .iter_mut()
            .filter_map(|(&tag_id, comp)| comp.flush().map(|pt| point_to_sample(tag_id, pt)))
            .collect())
    }

    fn class_of(&self, tag_id: TagId) -> TagClass {
        self.classes.get(&tag_id).copied().unwrap_or_default()
    }
}

fn point_to_sample(tag_id: TagId, pt: SdtPoint) -> HistorianSample {
    HistorianSample {
        tag_id,
        timestamp_ms: pt.timestamp_ms,
        value: pt.value,
        quality: pt.quality,
    }
}

#[cfg(test)]
mod tests {
    use scadar_core::Quality;

    use super::*;
    use crate::sdt::SdtConfig;

    fn sample(tag: u32, ts: i64, value: f64) -> HistorianSample {
        HistorianSample {
            tag_id: TagId(tag),
            timestamp_ms: ts,
            value,
            quality: Quality::Good,
        }
    }

    fn writer() -> StoreResult<HistorianWriter> {
        let classes = BTreeMap::from([
            (TagId(1), TagClass::Telemetry),
            (TagId(2), TagClass::Compliance),
            (TagId(3), TagClass::Soe),
        ]);
        let mut w = HistorianWriter::new(classes);
        w.register_compressor(
            TagId(1),
            SwingingDoorCompressor::new(SdtConfig::new(0.1, 0, None)?),
        )?;
        Ok(w)
    }

    #[test]
    fn compliance_soe_and_unknown_are_raw() -> StoreResult<()> {
        let mut w = writer()?;
        for tag in [2, 3, 99] {
            for i in 0..5 {
                let s = sample(tag, i * 1000, 5.0);
                assert_eq!(w.process(s)?, Some(s));
            }
        }
        Ok(())
    }

    #[test]
    fn telemetry_linear_signal_is_compressed() -> StoreResult<()> {
        let mut w = writer()?;
        let mut kept = 0;
        for i in 0..100_i32 {
            if w.process(sample(1, i64::from(i) * 1000, f64::from(i)))?
                .is_some()
            {
                kept += 1;
            }
        }
        assert!(kept < 10, "kept {kept}");
        let tail = w.flush()?;
        assert_eq!(tail.len(), 1);
        assert_eq!(tail.first().map(|s| s.timestamp_ms), Some(99_000));
        Ok(())
    }

    #[test]
    fn register_rejects_non_telemetry() -> StoreResult<()> {
        let mut w = writer()?;
        let comp = SwingingDoorCompressor::new(SdtConfig::new(0.1, 0, None)?);
        assert!(matches!(
            w.register_compressor(TagId(2), comp),
            Err(StoreError::SdtNotAllowed { tag_id: 2, .. })
        ));
        Ok(())
    }
}
