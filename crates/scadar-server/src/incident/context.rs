//! Export-time facts taken from the loaded configuration; never the config text or secrets.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::config::{DriverKind, DriverSpec, LoadedConfig, RunMode};

/// One field-device driver in the asset register.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetEntry {
    /// Driver id.
    pub id: String,
    /// Transport: `modbus_tcp`, `sim`, or `opcua`.
    pub kind: String,
    /// Endpoint with any `user:password@` part, query, and fragment removed.
    pub endpoint: String,
    /// Modbus unit id.
    pub unit_id: Option<u8>,
    /// OPC UA namespace indexes the driver's node ids use.
    pub namespaces: Vec<u16>,
    /// Points the driver polls or subscribes.
    pub points: usize,
}

/// Node facts and limits an incident export needs; free of secrets and config text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentContext {
    /// Node id.
    pub node_id: String,
    /// Site name.
    pub site: String,
    /// Run mode: `full` or `shadow`.
    pub mode: String,
    /// SHA-256 of the configuration file bytes.
    pub config_sha256: String,
    /// SHA-256 of the tag catalog file bytes.
    pub catalog_sha256: String,
    /// Digest of the equipment type packs, as
    /// [`crate::config::ConfigSource::equipment_sha`]; `None` without packs.
    pub equipment_sha256: Option<String>,
    /// Tags in the catalog.
    pub tag_count: usize,
    /// Asset register.
    pub assets: Vec<AssetEntry>,
    /// Most records one bundle may hold.
    pub max_records: u64,
    /// Longest store read, in milliseconds.
    pub deadline_ms: u64,
}

/// Remove a `user:password@` part, the query, and the fragment from an endpoint URL or
/// address, keeping `scheme://host:port/path`.
///
/// Userinfo is cut at the last `@` before anything else, so a password holding `?` or `#`
/// never survives; an `@` inside a query can only remove more.
fn strip_userinfo(endpoint: &str) -> String {
    let (scheme, rest) = endpoint
        .split_once("://")
        .map_or(("", endpoint), |(s, r)| (s, r));
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let host = host.split(['?', '#']).next().unwrap_or(host);
    if scheme.is_empty() {
        host.to_owned()
    } else {
        format!("{scheme}://{host}")
    }
}

/// Namespace index of an OPC UA node id such as `ns=2;s=Tank1`; `0` without `ns=`.
fn namespace(node: &str) -> Option<u16> {
    match node.strip_prefix("ns=") {
        Some(rest) => rest.split(';').next().and_then(|n| n.parse().ok()),
        None => Some(0),
    }
}

fn asset(spec: &DriverSpec) -> AssetEntry {
    let kind = match spec.kind {
        DriverKind::ModbusTcp => "modbus_tcp",
        DriverKind::Sim => "sim",
        DriverKind::Opcua => "opcua",
    };
    let opcua_points = spec.opcua.as_ref().map_or(&[][..], |o| o.points.as_slice());
    let namespaces: BTreeSet<u16> = opcua_points
        .iter()
        .filter_map(|p| namespace(&p.node))
        .collect();
    AssetEntry {
        id: spec.id.clone(),
        kind: kind.to_owned(),
        endpoint: strip_userinfo(&spec.endpoint),
        unit_id: spec.unit_id,
        namespaces: namespaces.into_iter().collect(),
        points: spec.points.len().saturating_add(opcua_points.len()),
    }
}

impl IncidentContext {
    /// Facts from a loaded configuration.
    #[must_use]
    pub fn from_loaded(loaded: &LoadedConfig) -> Self {
        let cfg = &loaded.config;
        Self {
            node_id: cfg.node.id.clone(),
            site: cfg.node.site.clone(),
            mode: match cfg.mode {
                RunMode::Full => "full",
                RunMode::Shadow => "shadow",
            }
            .to_owned(),
            config_sha256: loaded.source.config_sha.clone(),
            catalog_sha256: loaded.source.catalog_sha.clone(),
            equipment_sha256: loaded.source.equipment_sha.clone(),
            tag_count: loaded.catalog.tags.len(),
            assets: cfg.drivers.iter().map(asset).collect(),
            max_records: cfg.incident.max_records,
            deadline_ms: cfg.incident.deadline_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_credentials_and_namespaces() {
        assert_eq!(
            strip_userinfo("opc.tcp://u:p@10.0.0.6:4840"),
            "opc.tcp://10.0.0.6:4840"
        );
        assert_eq!(strip_userinfo("10.0.0.5:502"), "10.0.0.5:502");
        assert_eq!(
            strip_userinfo("https://u:p?x#y@h.example:8443/ua/srv?token=abc&k=v#frag"),
            "https://h.example:8443/ua/srv"
        );
        assert_eq!(
            strip_userinfo("opc.tcp://10.0.0.6:4840/p?key=secret"),
            "opc.tcp://10.0.0.6:4840/p"
        );
        assert_eq!(strip_userinfo("10.0.0.5:502#f"), "10.0.0.5:502");
        assert_eq!(namespace("ns=3;i=1001"), Some(3));
        assert_eq!(namespace("i=85"), Some(0));
    }
}
