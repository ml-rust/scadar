use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;

use scadar_core::{FailureBurstDetector, TagCatalogConfig};
use scadar_store::SdtConfig;

use super::error::ConfigIssue;
use super::model::{AlarmSpec, EpochSource, HaMode, RunMode, ServerConfig, StorageConfig};
use super::validate_driver::validate_drivers;

/// Collector for validation findings.
#[derive(Default)]
pub(super) struct Issues(Vec<ConfigIssue>);

impl Issues {
    pub(super) fn add(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.0.push(ConfigIssue {
            path: path.into(),
            message: message.into(),
        });
    }

    pub(super) fn blank(&mut self, path: &str, value: &str) {
        if value.trim().is_empty() {
            self.add(path, "must not be empty");
        }
    }

    pub(super) fn blank_path(&mut self, path: &str, value: &Path) {
        if value.as_os_str().is_empty() {
            self.add(path, "must not be empty");
        }
    }
}

/// Cross-validate a parsed configuration against its tag catalog, returning every finding.
#[must_use]
pub fn validate(cfg: &ServerConfig, catalog: &TagCatalogConfig) -> Vec<ConfigIssue> {
    let tags: BTreeSet<&str> = catalog.tags.iter().map(|t| t.name.as_str()).collect();
    let mut out = Issues::default();
    out.blank("node.id", &cfg.node.id);
    out.blank("node.site", &cfg.node.site);
    validate_http(cfg, &mut out);
    for (i, alarm) in cfg.alarms.iter().enumerate() {
        validate_alarm(i, alarm, &tags, &mut out);
    }
    validate_drivers(cfg, &tags, &mut out);
    validate_storage(&cfg.storage, &mut out);
    validate_audit(cfg, &mut out);
    validate_ha(cfg, &mut out);
    validate_security(cfg, &mut out);
    if let Err(e) = cfg.sbo.validate() {
        out.add("sbo", e.to_string());
    }
    if let Err(e) = cfg.auth.config.validate() {
        out.add("auth.config", e.to_string());
    }
    out.blank_path("auth.store_path", &cfg.auth.store_path);
    out.blank_path("catalog", &cfg.catalog);
    out.0
}

fn validate_http(cfg: &ServerConfig, out: &mut Issues) {
    if cfg.http.bind.parse::<SocketAddr>().is_err() {
        out.add("http.bind", "must be a socket address such as 0.0.0.0:8080");
    }
    if cfg.http.max_clients == 0 {
        out.add("http.max_clients", "must be greater than zero");
    }
    if !(250..=500).contains(&cfg.http.tick_ms) {
        out.add("http.tick_ms", "must be within 250..=500");
    }
}

fn validate_alarm(i: usize, a: &AlarmSpec, tags: &BTreeSet<&str>, out: &mut Issues) {
    let p = format!("alarms[{i}]");
    if !tags.contains(a.tag.as_str()) {
        out.add(format!("{p}.tag"), format!("unknown tag '{}'", a.tag));
    }
    if a.hi.is_none() && a.lo.is_none() {
        out.add(&p, "needs at least one of hi or lo");
    }
    for (name, v) in [("hi", a.hi), ("lo", a.lo)] {
        if v.is_some_and(|x| !x.is_finite()) {
            out.add(format!("{p}.{name}"), "must be finite");
        }
    }
    if let (Some(hi), Some(lo)) = (a.hi, a.lo)
        && lo >= hi
    {
        out.add(format!("{p}.lo"), "must be less than hi");
    }
    if !a.deadband.is_finite() || a.deadband < 0.0 {
        out.add(format!("{p}.deadband"), "must be finite and at least zero");
    }
    if a.flood_group
        .as_deref()
        .is_some_and(|g| g.trim().is_empty())
    {
        out.add(format!("{p}.flood_group"), "must not be empty when set");
    }
}

fn validate_storage(s: &StorageConfig, out: &mut Issues) {
    out.blank_path("storage.db_path", &s.db_path);
    if s.spill.path.as_os_str().is_empty() {
        out.add("storage.spill.path", "must not be empty");
    } else if s.spill.path == s.db_path {
        out.add("storage.spill.path", "must differ from storage.db_path");
    }
    if s.spill.max_bytes == 0 {
        out.add("storage.spill.max_bytes", "must be greater than zero");
    }
    if s.spill.sync.to_policy().is_none() {
        out.add("storage.spill.sync", "every_n needs N of at least one");
    }
    if s.memory_capacity == 0 {
        out.add("storage.memory_capacity", "must be greater than zero");
    }
    if let Err(e) = SdtConfig::new(
        s.sdt_defaults.deviation,
        0,
        Some(s.sdt_defaults.max_interval_ms),
    ) {
        out.add("storage.sdt_defaults", e.to_string());
    }
}

fn validate_audit(cfg: &ServerConfig, out: &mut Issues) {
    out.blank("audit.signer.kid", &cfg.audit.signer.kid);
    if cfg.audit.epoch == EpochSource::Fixed(0) {
        out.add("audit.epoch", "must be at least 1");
    }
}

fn validate_ha(cfg: &ServerConfig, out: &mut Issues) {
    let ha = &cfg.ha;
    match (ha.mode, ha.peer_url.as_deref()) {
        (HaMode::Pair, None) => out.add("ha.peer_url", "required when mode is pair"),
        (HaMode::Pair, Some(u)) if u.trim().is_empty() => {
            out.add("ha.peer_url", "must not be empty");
        }
        (HaMode::Standalone, Some(_)) => {
            out.add("ha.peer_url", "only valid when mode is pair");
        }
        _ => {}
    }
    if cfg.mode == RunMode::Shadow && ha.mode == HaMode::Pair {
        out.add("ha.mode", "pair is not allowed when mode is shadow");
    }
    if let Err(e) = cfg.ha_config().validate() {
        out.add("ha.config", e.to_string());
    }
}

fn validate_security(cfg: &ServerConfig, out: &mut Issues) {
    let sec = &cfg.security;
    if let Err(e) = sec.aggregator.validate() {
        out.add("security.aggregator", e.to_string());
    }
    if let Err(e) = FailureBurstDetector::from_config(&sec.burst) {
        out.add("security.burst", e.to_string());
    }
    if let Err(e) = sec.timesync.validate() {
        out.add("security.timesync", e.to_string());
    }
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, c) in sec.certs.iter().enumerate() {
        out.blank(&format!("security.certs[{i}].id"), &c.id);
        out.blank_path(&format!("security.certs[{i}].path"), &c.path);
        if let Some(first) = seen.insert(c.id.as_str(), i) {
            out.add(
                format!("security.certs[{i}].id"),
                format!("duplicate of security.certs[{first}]"),
            );
        }
    }
}
