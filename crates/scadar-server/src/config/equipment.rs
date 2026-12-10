//! Equipment templates: type packs and the instances declared from them.
//!
//! A type pack is a YAML file listed under `equipment_types`. Each type defines the tags,
//! alarm limits, and Modbus driver points of one kind of equipment with names relative to
//! the instance, and numeric fields that may reference the type's parameters. Each entry of
//! `equipment` names a type and expands at load into catalog tags `<id>.<tag>`, alarms,
//! and points on the named driver.

use std::collections::BTreeMap;

use scadar_core::{
    AlarmPriority, HistorianSettings, TagClass, TagDataType, TagDefinition, WritePolicy,
};
use scadar_drivers::spec::{DriverArea, PointDataKind};
use serde::{Deserialize, Deserializer};

/// Supported `schema_version` of an [`EquipmentTypePack`].
pub const EQUIPMENT_SCHEMA_VERSION: u32 = 1;

/// Longest equipment instance or type id in bytes.
pub const MAX_EQUIPMENT_ID_LEN: usize = 64;

/// A scalar in a type pack or instance: a number, or text.
///
/// In a numeric template field, text is a parameter reference `${name}` with an optional
/// integer offset, `${name} + 2`. In a parameter value or a text field it is plain text.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum TemplateValue {
    /// Whole number.
    Int(i64),
    /// Number with a fraction.
    Float(f64),
    /// Text or a `${name} [+ N]` reference.
    Text(String),
}

/// One parameter a type takes from its instances.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ParamSpec {
    /// What the parameter means, for engineers reading the pack.
    pub description: Option<String>,
    /// Value used when an instance does not set the parameter; without one the
    /// parameter is required.
    pub default: Option<TemplateValue>,
}

/// Alarm limits of one tag of a type.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmTemplate {
    /// Tag name relative to the instance, one of the type's `tags`.
    pub tag: String,
    /// High limit.
    #[serde(default)]
    pub hi: Option<TemplateValue>,
    /// Low limit.
    #[serde(default)]
    pub lo: Option<TemplateValue>,
    /// Deadband applied when clearing.
    pub deadband: TemplateValue,
    /// Alarm priority.
    pub priority: AlarmPriority,
    /// Flood suppression group: plain text, or `${name}` for a parameter.
    #[serde(default)]
    pub flood_group: Option<String>,
}

/// One Modbus point of a type.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointTemplate {
    /// Tag name relative to the instance, one of the type's `tags`.
    pub tag: String,
    /// Data area.
    pub area: DriverArea,
    /// Start address, usually `${base} + N`.
    pub address: TemplateValue,
    /// Engineering value = raw * scale + offset; default 1.
    #[serde(default)]
    pub scale: Option<TemplateValue>,
    /// Engineering offset; default 0.
    #[serde(default)]
    pub offset: Option<TemplateValue>,
    /// Word order for multi-register values: `big` (default), `little`, or `${name}` for
    /// a parameter, since it often depends on the device rather than the type.
    #[serde(default)]
    pub word_order: Option<String>,
    /// Wire data type.
    pub data: PointDataKind,
}

/// One equipment type.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EquipmentType {
    /// Type id named by instances, unique across every pack.
    pub id: String,
    /// What the type models.
    pub description: String,
    /// Parameters by name.
    #[serde(default)]
    pub params: BTreeMap<String, ParamSpec>,
    /// Catalog tags with `name` relative to the instance and `id` added to the
    /// instance's `tag_base`. Same fields as a catalog tag; an unknown field is an error.
    #[serde(deserialize_with = "tag_templates")]
    pub tags: Vec<TagDefinition>,
    /// Alarm limits.
    #[serde(default)]
    pub alarms: Vec<AlarmTemplate>,
    /// Modbus points on the instance's driver.
    #[serde(default)]
    pub points: Vec<PointTemplate>,
    /// Faceplate set on every tag that does not name its own.
    #[serde(default)]
    pub faceplate: Option<String>,
}

/// A catalog tag as written in a type pack: the fields of [`TagDefinition`], refusing
/// unknown ones so a misspelt key is a finding rather than a silently dropped setting.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TagTemplate {
    id: u32,
    name: String,
    data_type: TagDataType,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    faceplate: Option<String>,
    #[serde(default)]
    max_age_ms: Option<i64>,
    #[serde(default)]
    write_policy: WritePolicy,
    #[serde(default)]
    class: TagClass,
    #[serde(default)]
    historian: Option<HistorianSettings>,
}

impl From<TagTemplate> for TagDefinition {
    fn from(t: TagTemplate) -> Self {
        Self {
            id: t.id,
            name: t.name,
            data_type: t.data_type,
            unit: t.unit,
            faceplate: t.faceplate,
            max_age_ms: t.max_age_ms,
            write_policy: t.write_policy,
            class: t.class,
            historian: t.historian,
        }
    }
}

fn tag_templates<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<TagDefinition>, D::Error> {
    let tags = Vec::<TagTemplate>::deserialize(d)?;
    Ok(tags.into_iter().map(TagDefinition::from).collect())
}

/// A type pack file, `schema_version: 1`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EquipmentTypePack {
    /// Schema version; must equal [`EQUIPMENT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Types in this pack.
    pub types: Vec<EquipmentType>,
}

/// One piece of equipment declared from a type.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EquipmentSpec {
    /// Instance id and tag prefix: 1 to 64 ASCII letters, digits, `_`, or `-`.
    pub id: String,
    /// Type id.
    #[serde(rename = "type")]
    pub type_id: String,
    /// Driver that polls the type's points; required when the type has points.
    #[serde(default)]
    pub driver: Option<String>,
    /// First catalog tag id; each type tag's `id` is added to it.
    pub tag_base: u32,
    /// Parameter values by name.
    #[serde(default)]
    pub params: BTreeMap<String, TemplateValue>,
}

/// True for 1 to [`MAX_EQUIPMENT_ID_LEN`] ASCII letters, digits, `_`, or `-`.
#[must_use]
pub(super) fn equipment_id_is_valid(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_EQUIPMENT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// True for a relative tag name: ASCII letters, digits, `_`, `-`, or `.`, not starting or
/// ending with `.`.
#[must_use]
pub(super) fn relative_tag_is_valid(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
