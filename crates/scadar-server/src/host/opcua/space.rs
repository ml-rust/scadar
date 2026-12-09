//! Address space of the OPC UA server: a `Tags` folder under Objects with one read-only
//! Variable per catalog tag, and the VTQ to `DataValue` mapping.

use std::collections::BTreeMap;

use opcua::nodes::Variable;
use opcua::server::node_manager::memory::SimpleNodeManager;
use opcua::types::{DataTypeId, DataValue, DateTime, NodeId, ObjectId, StatusCode, Variant};
use scadar_core::{Quality, TagDataType, TagValue, VtqSample};

/// Numeric id of the `Tags` folder; tag nodes use string ids, so the two never collide.
const TAGS_FOLDER_ID: u32 = 1;

/// Milliseconds between 1601-01-01 (the OPC UA epoch) and 1970-01-01.
const EPOCH_OFFSET_MS: i64 = 11_644_473_600_000;

/// Latest Unix millisecond accepted as a timestamp (9999-12-31T23:59:59.999Z).
const MAX_UNIX_MS: i64 = 253_402_300_799_999;

/// One catalog tag exposed as a Variable.
#[derive(Debug, Clone)]
pub(super) struct TagEntry {
    /// Catalog tag id.
    pub(super) id: u32,
    /// Catalog tag name; also the string part of the node id.
    pub(super) name: String,
    /// Catalog data type.
    pub(super) data_type: TagDataType,
}

/// OPC UA status for a scadar quality.
pub(super) const fn status(quality: Quality) -> StatusCode {
    match quality {
        Quality::Good => StatusCode::Good,
        Quality::Uncertain => StatusCode::Uncertain,
        Quality::BadCommFailure => StatusCode::BadCommunicationError,
        Quality::Substituted => StatusCode::GoodLocalOverride,
        Quality::ConfigError => StatusCode::BadConfigurationError,
        Quality::BadSensorFailure => StatusCode::BadSensorFailure,
        Quality::Stale => StatusCode::UncertainLastUsableValue,
    }
}

const fn data_type_id(data_type: TagDataType) -> DataTypeId {
    match data_type {
        TagDataType::Float => DataTypeId::Double,
        TagDataType::Int => DataTypeId::Int64,
        TagDataType::Bool => DataTypeId::Boolean,
    }
}

/// Zero value of `data_type`, held until the first sample arrives.
const fn zero(data_type: TagDataType) -> Variant {
    match data_type {
        TagDataType::Float => Variant::Double(0.0),
        TagDataType::Int => Variant::Int64(0),
        TagDataType::Bool => Variant::Boolean(false),
    }
}

/// Variant of a tag value.
pub(super) const fn variant(value: &TagValue) -> Variant {
    match *value {
        TagValue::Float(v) => Variant::Double(v),
        TagValue::Int(v) => Variant::Int64(v),
        TagValue::Bool(v) => Variant::Boolean(v),
    }
}

/// OPC UA time of a Unix millisecond timestamp, clamped to years 1970..=9999.
pub(super) fn date_time(unix_ms: i64) -> DateTime {
    let ms = unix_ms
        .clamp(0, MAX_UNIX_MS)
        .saturating_add(EPOCH_OFFSET_MS);
    DateTime::from(ms.saturating_mul(10_000))
}

/// `DataValue` of a sample: its value and mapped status, source time from the sample, and
/// server time now.
pub(super) fn data_value(sample: &VtqSample) -> DataValue {
    DataValue {
        value: Some(variant(&sample.value)),
        status: Some(status(sample.quality)),
        source_timestamp: Some(date_time(sample.timestamp_ms)),
        server_timestamp: Some(DateTime::now()),
        ..DataValue::default()
    }
}

/// Node id of the `Tags` folder in namespace `ns`.
pub(super) fn folder_id(ns: u16) -> NodeId {
    NodeId::new(ns, TAGS_FOLDER_ID)
}

/// Add the `Tags` folder and one Variable per tag, each waiting for its first value.
///
/// Returns the node id of every tag by tag id.
pub(super) fn populate(
    manager: &SimpleNodeManager,
    ns: u16,
    tags: &[TagEntry],
) -> Result<BTreeMap<u32, NodeId>, String> {
    let folder = folder_id(ns);
    let mut space = manager.address_space().write();
    if !space.add_folder(&folder, "Tags", "Tags", &ObjectId::ObjectsFolder.into()) {
        return Err("cannot add the Tags folder".to_owned());
    }
    let mut nodes = BTreeMap::new();
    let mut variables = Vec::with_capacity(tags.len());
    for tag in tags {
        let node = NodeId::new(ns, tag.name.clone());
        let mut var = Variable::new_data_value(
            &node,
            tag.name.as_str(),
            tag.name.as_str(),
            data_type_id(tag.data_type),
            None,
            None,
            zero(tag.data_type),
        );
        var.set_data_value(DataValue {
            value: Some(zero(tag.data_type)),
            status: Some(StatusCode::BadWaitingForInitialData),
            server_timestamp: Some(DateTime::now()),
            ..DataValue::default()
        });
        variables.push(var);
        nodes.insert(tag.id, node);
    }
    let added = space.add_variables(variables, &folder);
    if added.iter().any(|ok| !ok) {
        return Err("cannot add every tag variable".to_owned());
    }
    Ok(nodes)
}
