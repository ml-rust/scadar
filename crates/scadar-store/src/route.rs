use std::collections::BTreeMap;

use scadar_core::{TagCatalogConfig, TagClass, TagId};

use crate::error::{StoreError, StoreResult};
use crate::sdt::{SdtConfig, SdtPoint, SwingingDoorCompressor};
use crate::sdt_defaults::SdtDefaults;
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

    /// Build a writer from a tag catalog.
    ///
    /// Every telemetry tag gets a compressor from its `historian` settings, falling back to
    /// `defaults` for unset fields. A `sdt_deviation` of `0.0` is lossless: only samples that
    /// lie exactly on the line between archived points are dropped. Compliance and SOE tags
    /// get no compressor and are archived raw.
    pub fn from_catalog(catalog: &TagCatalogConfig, defaults: SdtDefaults) -> StoreResult<Self> {
        let mut writer = Self::new(catalog.class_map());
        for tag in &catalog.tags {
            if tag.class.bypasses_sdt() {
                continue;
            }
            let settings = tag.historian.unwrap_or_default();
            let deviation = settings.sdt_deviation.unwrap_or(defaults.deviation);
            let max_ms = settings.max_interval_ms.unwrap_or(defaults.max_interval_ms);
            let max_ms = i64::try_from(max_ms).map_err(|_| {
                StoreError::InvalidSdtConfig(format!(
                    "tag {} max_interval_ms {max_ms} exceeds i64::MAX",
                    tag.id
                ))
            })?;
            let config = SdtConfig::new(deviation, 0, Some(max_ms))?;
            writer.register_compressor(TagId(tag.id), SwingingDoorCompressor::new(config))?;
        }
        Ok(writer)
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
    use scadar_core::{HistorianSettings, Quality, TagDataType, TagDefinition, WritePolicy};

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
        assert!(w.flush()?.is_empty(), "a second flush emits nothing");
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

    fn tag(id: u32, class: TagClass, historian: Option<HistorianSettings>) -> TagDefinition {
        TagDefinition {
            id,
            name: format!("T{id}"),
            data_type: TagDataType::Float,
            unit: None,
            faceplate: None,
            max_age_ms: None,
            write_policy: WritePolicy::default(),
            class,
            historian,
        }
    }

    fn catalog() -> TagCatalogConfig {
        let dev = |d| {
            Some(HistorianSettings {
                sdt_deviation: Some(d),
                max_interval_ms: None,
            })
        };
        TagCatalogConfig {
            schema_version: 1,
            tags: vec![
                tag(1, TagClass::Telemetry, None),
                tag(2, TagClass::Telemetry, dev(100.0)),
                tag(3, TagClass::Compliance, None),
                tag(4, TagClass::Soe, None),
                tag(5, TagClass::Telemetry, dev(0.0)),
            ],
        }
    }

    #[test]
    fn from_catalog_registers_exactly_telemetry_tags() -> StoreResult<()> {
        let w = HistorianWriter::from_catalog(&catalog(), SdtDefaults::new(0.1, 60_000)?)?;
        let ids: Vec<u32> = w.compressors.keys().map(|t| t.0).collect();
        assert_eq!(ids, vec![1, 2, 5]);
        assert_eq!(w.classes.get(&TagId(3)), Some(&TagClass::Compliance));
        Ok(())
    }

    #[test]
    fn from_catalog_applies_overrides_and_defaults() -> StoreResult<()> {
        let mut w = HistorianWriter::from_catalog(&catalog(), SdtDefaults::new(0.1, 60_000)?)?;
        // Tag 1 uses the 0.1 default: a 1.0 step is kept. Tag 2 uses 100.0: it is dropped.
        for tag_id in [1, 2] {
            assert!(w.process(sample(tag_id, 0, 0.0))?.is_some());
            assert!(w.process(sample(tag_id, 1000, 0.0))?.is_none());
            let step = w.process(sample(tag_id, 2000, 1.0))?;
            assert_eq!(step.is_some(), tag_id == 1, "tag {tag_id}");
        }
        Ok(())
    }

    #[test]
    fn from_catalog_raw_classes_and_zero_deviation() -> StoreResult<()> {
        let mut w = HistorianWriter::from_catalog(&catalog(), SdtDefaults::new(0.1, 60_000)?)?;
        for tag_id in [3, 4] {
            for i in 0..4 {
                let s = sample(tag_id, i * 1000, 5.0);
                assert_eq!(w.process(s)?, Some(s));
            }
        }
        // Deviation 0.0 is lossless: constant runs collapse, any change is archived.
        assert!(w.process(sample(5, 0, 1.0))?.is_some());
        assert!(w.process(sample(5, 1000, 1.0))?.is_none());
        assert!(w.process(sample(5, 2000, 1.0))?.is_none());
        assert!(w.process(sample(5, 3000, 1.5))?.is_some());
        Ok(())
    }
}
