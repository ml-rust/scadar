//! Engine tables derived from a configuration, built apart from the engine so a reload can
//! build them on another thread and swap them in whole.

use std::collections::{BTreeMap, BTreeSet};

use scadar_core::{AlarmLimits, TagClass, TagDataType, TagId};

use super::error::EngineError;
use super::state::{AlarmBinding, WriteTarget};
use crate::config::{DriverArea, LoadedConfig};

/// Catalog, driver, write policy, and alarm tables of one configuration.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct RuntimeParts {
    pub(super) names: BTreeMap<TagId, String>,
    pub(super) max_age: BTreeMap<TagId, i64>,
    pub(super) classes: BTreeMap<TagId, TagClass>,
    pub(super) data_types: BTreeMap<TagId, TagDataType>,
    pub(super) drivers: BTreeMap<String, BTreeSet<TagId>>,
    pub(super) tag_driver: BTreeMap<TagId, String>,
    pub(super) write_targets: BTreeMap<TagId, WriteTarget>,
    pub(super) bindings: BTreeMap<TagId, AlarmBinding>,
}

fn tag_id(loaded: &LoadedConfig, name: &str) -> Result<TagId, EngineError> {
    loaded
        .catalog
        .find_by_name(name)
        .map(|t| TagId(t.id))
        .ok_or_else(|| EngineError::UnknownTagName {
            name: name.to_owned(),
        })
}

impl RuntimeParts {
    /// Build every table; fails on an unknown tag, a bad limit, or a duplicate alarm.
    pub(super) fn build(loaded: &LoadedConfig) -> Result<Self, EngineError> {
        let cfg = &loaded.config;
        let catalog = &loaded.catalog;
        let mut drivers = BTreeMap::new();
        let mut tag_driver = BTreeMap::new();
        let mut write_targets = BTreeMap::new();
        for spec in &cfg.drivers {
            let mut tags = BTreeSet::new();
            for point in &spec.points {
                let id = tag_id(loaded, &point.tag)?;
                tags.insert(id);
                tag_driver.entry(id).or_insert_with(|| spec.id.clone());
                if matches!(point.area, DriverArea::Holding | DriverArea::Coil) {
                    let policy = catalog
                        .find_by_id(id.0)
                        .map(|t| t.write_policy)
                        .unwrap_or_default();
                    write_targets.entry(id).or_insert_with(|| WriteTarget {
                        driver_id: spec.id.clone(),
                        policy,
                    });
                }
            }
            drivers.insert(spec.id.clone(), tags);
        }
        let mut bindings = BTreeMap::new();
        for spec in &cfg.alarms {
            let id = tag_id(loaded, &spec.tag)?;
            let limits = AlarmLimits {
                hi: spec.hi,
                lo: spec.lo,
                deadband: spec.deadband,
            };
            limits.validate()?;
            if bindings.contains_key(&id) {
                return Err(EngineError::DuplicateAlarm {
                    tag: spec.tag.clone(),
                });
            }
            bindings.insert(
                id,
                AlarmBinding {
                    limits,
                    priority: spec.priority,
                    flood_group: spec.flood_group.clone(),
                },
            );
        }
        Ok(Self {
            names: catalog
                .tags
                .iter()
                .map(|t| (TagId(t.id), t.name.clone()))
                .collect(),
            max_age: catalog.max_age_map(),
            classes: catalog.class_map(),
            data_types: catalog
                .tags
                .iter()
                .map(|t| (TagId(t.id), t.data_type))
                .collect(),
            drivers,
            tag_driver,
            write_targets,
            bindings,
        })
    }
}
