use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// Versioned tag catalog configuration loadable from YAML or JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}
