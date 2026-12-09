use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::historian_settings::HistorianSettings;
use crate::tag_class::TagClass;
use crate::vtq::TagId;
use crate::write_policy::WritePolicy;

/// Supported `schema_version` for [`TagCatalogConfig`].
pub const TAG_CATALOG_SCHEMA_VERSION: u32 = 1;

/// Engineering data type declared for a catalog tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TagDataType {
    /// IEEE-754 `f64` analog measurement.
    Float,
    /// Signed 64-bit integer register or counter.
    Int,
    /// Discrete boolean contact or coil.
    Bool,
}

/// Static metadata definition for a single SCADA tag.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TagDefinition {
    /// Unique numeric tag identifier.
    pub id: u32,
    /// Unique symbolic tag name (for example, `"PUMP_01.FLOW"`).
    pub name: String,
    /// Engineering data type.
    pub data_type: TagDataType,
    /// Optional engineering units string (for example, `"kPa"`, `"m3/h"`).
    #[serde(default)]
    pub unit: Option<String>,
    /// Optional faceplate template name associated with this tag.
    #[serde(default)]
    pub faceplate: Option<String>,
    /// Optional maximum sample age in milliseconds before the value is marked stale.
    #[serde(default)]
    pub max_age_ms: Option<i64>,
    /// Control write policy; defaults to [`WritePolicy::Sbo`].
    #[serde(default)]
    pub write_policy: WritePolicy,
    /// Data-handling class; defaults to [`TagClass::Telemetry`].
    #[serde(default)]
    pub class: TagClass,
    /// Optional per-tag historian compression overrides; absent means catalog defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historian: Option<HistorianSettings>,
}

/// Versioned tag catalog configuration loadable from YAML or JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TagCatalogConfig {
    /// Configuration schema version; must equal [`TAG_CATALOG_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Declared tags in this catalog.
    pub tags: Vec<TagDefinition>,
}

impl TagCatalogConfig {
    /// Parse and validate a tag catalog from JSON.
    pub fn from_json_str(input: &str) -> CoreResult<Self> {
        let cfg: Self =
            serde_json::from_str(input).map_err(|e| CoreError::ConfigParse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse and validate a tag catalog from YAML.
    pub fn from_yaml_str(input: &str) -> CoreResult<Self> {
        let cfg: Self =
            serde_saphyr::from_str(input).map_err(|e| CoreError::ConfigParse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate and serialize this tag catalog to canonical YAML (`schema_version = 1`).
    pub fn to_yaml_string(&self) -> CoreResult<String> {
        self.validate()?;
        serde_saphyr::to_string(self).map_err(|e| CoreError::ConfigParse(e.to_string()))
    }

    /// Validate schema version, tag name syntax, and id/name uniqueness.
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema_version != TAG_CATALOG_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedSchemaVersion {
                expected: TAG_CATALOG_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }

        let mut seen_ids = BTreeSet::new();
        let mut seen_names = BTreeSet::new();

        for tag in &self.tags {
            if tag.name.is_empty() || tag.name.chars().any(char::is_whitespace) {
                return Err(CoreError::InvalidTagName {
                    name: tag.name.clone(),
                });
            }
            if let Some(max_age_ms) = tag.max_age_ms
                && max_age_ms <= 0
            {
                return Err(CoreError::InvalidMaxAge {
                    tag_id: tag.id,
                    max_age_ms,
                });
            }
            if let Some(settings) = &tag.historian {
                settings.validate(tag.id, tag.class)?;
            }
            if !seen_ids.insert(tag.id) {
                return Err(CoreError::DuplicateTagId { id: tag.id });
            }
            if !seen_names.insert(tag.name.as_str()) {
                return Err(CoreError::DuplicateTagName {
                    name: tag.name.clone(),
                });
            }
        }
        Ok(())
    }

    /// Collect per-tag staleness limits for [`Cvt::mark_stale`](crate::vtq::Cvt::mark_stale).
    #[must_use]
    pub fn max_age_map(&self) -> BTreeMap<TagId, i64> {
        self.tags
            .iter()
            .filter_map(|t| t.max_age_ms.map(|m| (TagId(t.id), m)))
            .collect()
    }

    /// Collect per-tag data-handling classes.
    #[must_use]
    pub fn class_map(&self) -> BTreeMap<TagId, TagClass> {
        self.tags.iter().map(|t| (TagId(t.id), t.class)).collect()
    }

    /// Look up a tag definition by symbolic name.
    #[must_use]
    pub fn find_by_name(&self, name: &str) -> Option<&TagDefinition> {
        self.tags.iter().find(|t| t.name == name)
    }

    /// Look up a tag definition by numeric id.
    #[must_use]
    pub fn find_by_id(&self, id: u32) -> Option<&TagDefinition> {
        self.tags.iter().find(|t| t.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_and_json_tag_catalog_v1() -> CoreResult<()> {
        let yaml = r#"
schema_version: 1
tags:
  - id: 101
    name: PUMP_01.FLOW
    data_type: float
    unit: m3/h
    faceplate: pump-standard
  - id: 102
    name: VALVE_01.OPEN
    data_type: bool
"#;
        let from_yaml = TagCatalogConfig::from_yaml_str(yaml)?;
        assert_eq!(from_yaml.tags.len(), 2);
        assert_eq!(
            from_yaml.find_by_name("PUMP_01.FLOW").map(|t| t.id),
            Some(101)
        );

        let json =
            serde_json::to_string(&from_yaml).map_err(|e| CoreError::ConfigParse(e.to_string()))?;
        let from_json = TagCatalogConfig::from_json_str(&json)?;
        assert_eq!(from_yaml, from_json);
        Ok(())
    }

    #[test]
    fn max_age_is_optional_and_must_be_positive() -> CoreResult<()> {
        let ok = r#"{"schema_version":1,"tags":[
            {"id":1,"name":"A","data_type":"float","max_age_ms":2000},
            {"id":2,"name":"B","data_type":"float"}]}"#;
        let cfg = TagCatalogConfig::from_json_str(ok)?;
        assert_eq!(cfg.max_age_map().get(&TagId(1)), Some(&2000));
        assert_eq!(cfg.max_age_map().len(), 1);
        let bad = r#"{"schema_version":1,"tags":[
            {"id":1,"name":"A","data_type":"float","max_age_ms":0}]}"#;
        assert!(matches!(
            TagCatalogConfig::from_json_str(bad),
            Err(CoreError::InvalidMaxAge { tag_id: 1, .. })
        ));
        Ok(())
    }

    #[test]
    fn write_policy_defaults_to_sbo_and_parses_snake_case() -> CoreResult<()> {
        let yaml = r#"
schema_version: 1
tags:
  - id: 1
    name: PUMP_01.RUN
    data_type: bool
    write_policy: single
  - id: 2
    name: VALVE_01.OPEN
    data_type: bool
    write_policy: sbo_four_eyes
  - id: 3
    name: DOSE_01.SP
    data_type: float
"#;
        let cfg = TagCatalogConfig::from_yaml_str(yaml)?;
        let policy = |id| cfg.find_by_id(id).map(|t| t.write_policy);
        assert_eq!(policy(1), Some(WritePolicy::Single));
        assert_eq!(policy(2), Some(WritePolicy::SboFourEyes));
        assert_eq!(policy(3), Some(WritePolicy::Sbo));
        let back = TagCatalogConfig::from_yaml_str(&cfg.to_yaml_string()?)?;
        assert_eq!(back, cfg);
        Ok(())
    }

    #[test]
    fn rejects_wrong_schema_version_and_duplicates() {
        let bad_ver = r#"{"schema_version": 2, "tags": []}"#;
        assert!(matches!(
            TagCatalogConfig::from_json_str(bad_ver),
            Err(CoreError::UnsupportedSchemaVersion {
                expected: 1,
                found: 2
            })
        ));

        let dup_name = r#"{
            "schema_version": 1,
            "tags": [
                {"id": 1, "name": "T1", "data_type": "float"},
                {"id": 2, "name": "T1", "data_type": "float"}
            ]
        }"#;
        assert!(matches!(
            TagCatalogConfig::from_json_str(dup_name),
            Err(CoreError::DuplicateTagName { .. })
        ));
    }

    #[test]
    fn tag_class_defaults_roundtrips_and_maps() -> CoreResult<()> {
        let yaml = r#"
schema_version: 1
tags:
  - id: 1
    name: A.FLOW
    data_type: float
  - id: 2
    name: A.BOD
    data_type: float
    class: compliance
  - id: 3
    name: A.TRIP
    data_type: bool
    class: soe
"#;
        let cfg = TagCatalogConfig::from_yaml_str(yaml)?;
        let map = cfg.class_map();
        assert_eq!(map.get(&TagId(1)), Some(&TagClass::Telemetry));
        assert_eq!(map.get(&TagId(2)), Some(&TagClass::Compliance));
        assert_eq!(map.get(&TagId(3)), Some(&TagClass::Soe));

        let again = TagCatalogConfig::from_yaml_str(&cfg.to_yaml_string()?)?;
        assert_eq!(again, cfg);
        let json = serde_json::to_string(&TagClass::Soe)
            .map_err(|e| CoreError::Serialization(e.to_string()))?;
        assert_eq!(json, "\"soe\"");
        Ok(())
    }

    #[test]
    fn historian_settings_default_roundtrip_and_validate() -> CoreResult<()> {
        let old = r#"{"schema_version":1,"tags":[{"id":1,"name":"A","data_type":"float"}]}"#;
        let cfg = TagCatalogConfig::from_json_str(old)?;
        assert_eq!(cfg.tags.first().map(|t| t.historian), Some(None));
        assert!(!cfg.to_yaml_string()?.contains("historian"));

        let yaml = r#"
schema_version: 1
tags:
  - id: 1
    name: A
    data_type: float
    historian:
      sdt_deviation: 0.5
      max_interval_ms: 30000
  - id: 2
    name: B
    data_type: float
    class: compliance
    historian:
      max_interval_ms: 1000
"#;
        let cfg = TagCatalogConfig::from_yaml_str(yaml)?;
        assert_eq!(
            cfg.find_by_id(1).and_then(|t| t.historian),
            Some(HistorianSettings {
                sdt_deviation: Some(0.5),
                max_interval_ms: Some(30_000),
            })
        );
        assert_eq!(
            TagCatalogConfig::from_yaml_str(&cfg.to_yaml_string()?)?,
            cfg
        );

        let bad = |body: &str| {
            TagCatalogConfig::from_json_str(&format!(
                r#"{{"schema_version":1,"tags":[{{"id":7,"name":"A","data_type":"float",{body}}}]}}"#
            ))
        };
        assert!(matches!(
            bad(r#""historian":{"sdt_deviation":-0.1}"#),
            Err(CoreError::InvalidHistorianDeviation { tag_id: 7, .. })
        ));
        assert!(matches!(
            bad(r#""historian":{"max_interval_ms":0}"#),
            Err(CoreError::InvalidHistorianInterval { tag_id: 7 })
        ));
        assert!(matches!(
            bad(r#""class":"compliance","historian":{"sdt_deviation":0.1}"#),
            Err(CoreError::HistorianDeviationOnRawTag { tag_id: 7, .. })
        ));
        assert!(matches!(
            bad(r#""class":"soe","historian":{"sdt_deviation":0.0}"#),
            Err(CoreError::HistorianDeviationOnRawTag { tag_id: 7, .. })
        ));
        assert!(matches!(
            bad(r#""historian":{"bogus":1}"#),
            Err(CoreError::ConfigParse(_))
        ));
        Ok(())
    }
}
