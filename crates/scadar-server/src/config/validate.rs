use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;

use rustls_pki_types::ServerName;
use scadar_core::{DIRECTORY_USER_PREFIX, FailureBurstDetector, TagCatalogConfig};
use scadar_store::SdtConfig;

use super::error::ConfigIssue;
use super::ha::{HaMode, HaSection, HaTransport};
use super::hmi::validate_hmi;
use super::ldap::validate_ldap;
use super::model::{AlarmSpec, EpochSource, RunMode, ServerConfig, StorageConfig};
use super::oidc::validate_oidc;
use super::opcua_server::validate_opcua_server;
use super::sparkplug::validate_sparkplug;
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

    /// Number of findings so far.
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    /// The findings, in the order they were added.
    pub(super) fn into_vec(self) -> Vec<ConfigIssue> {
        self.0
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
    let mut alarm_tags: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, alarm) in cfg.alarms.iter().enumerate() {
        validate_alarm(i, alarm, &tags, &mut out);
        if let Some(first) = alarm_tags.insert(alarm.tag.as_str(), i) {
            out.add(
                format!("alarms[{i}].tag"),
                format!("duplicate of alarms[{first}] ('{}')", alarm.tag),
            );
        }
    }
    validate_drivers(cfg, &tags, &mut out);
    validate_storage(&cfg.storage, &mut out);
    validate_audit(cfg, &mut out);
    validate_ha(cfg, &mut out);
    validate_security(cfg, &mut out);
    validate_opcua_server(cfg, &mut out);
    validate_sparkplug(cfg, &tags, &mut out);
    validate_oidc(cfg, &mut out);
    validate_ldap(cfg, &mut out);
    validate_hmi(cfg, &mut out);
    if let Err(e) = cfg.sbo.validate() {
        out.add("sbo", e.to_string());
    }
    if let Err(e) = cfg.auth.config.validate() {
        out.add("auth.config", e.to_string());
    }
    out.blank_path("auth.store_path", &cfg.auth.store_path);
    if cfg.auth.users.keys().any(String::is_empty) {
        out.add("auth.users", "a username must not be empty");
    }
    if cfg
        .auth
        .users
        .keys()
        .any(|u| u.starts_with(DIRECTORY_USER_PREFIX))
    {
        out.add(
            "auth.users",
            format!("the prefix '{DIRECTORY_USER_PREFIX}' is reserved for directory sign-in"),
        );
    }
    out.blank_path("catalog", &cfg.catalog);
    if cfg.incident.max_records == 0 {
        out.add("incident.max_records", "must be at least 1");
    }
    if cfg.incident.deadline_ms == 0 {
        out.add("incident.deadline_ms", "must be at least 1");
    }
    out.into_vec()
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
    if let Some(tls) = &cfg.http.tls {
        out.blank_path("http.tls.cert", &tls.cert);
        out.blank_path("http.tls.key", &tls.key);
        if cfg.ha.mode == HaMode::Pair && cfg.ha.transport == HaTransport::Hmac {
            out.add(
                "http.tls",
                "ha.transport hmac polls the peer's web API over plain HTTP; use ha.transport mtls",
            );
        }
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
    if cfg.mode == RunMode::Shadow && ha.mode == HaMode::Pair {
        out.add("ha.mode", "pair is not allowed when mode is shadow");
    }
    let ha_config = cfg.ha_config();
    if let Err(e) = ha_config.validate() {
        out.add("ha.config", e.to_string());
    }
    if ha.mode == HaMode::Pair {
        validate_pair(cfg, out);
    }
}

/// Pair rules; a standalone node ignores every peer field.
fn validate_pair(cfg: &ServerConfig, out: &mut Issues) {
    let ha = &cfg.ha;
    match ha.transport {
        HaTransport::Hmac => validate_hmac(ha, out),
        HaTransport::Mtls => validate_mtls(ha, out),
    }
    match ha.peer_id.as_deref() {
        None => out.add("ha.peer_id", "required when mode is pair"),
        Some(id) if id.trim().is_empty() => out.add("ha.peer_id", "must not be empty"),
        Some(id) if id == cfg.node.id => out.add("ha.peer_id", "must differ from node.id"),
        Some(_) => {}
    }
    if ha.poll_ms == 0 {
        out.add("ha.poll_ms", "must be greater than zero");
    }
    let ha_config = cfg.ha_config();
    let lease = u64::try_from(ha_config.lease_duration_ms).unwrap_or(0);
    if ha.poll_ms > 0 && lease < ha.poll_ms.saturating_mul(3) {
        out.add(
            "ha.config.lease_duration_ms",
            format!("must be at least 3 x ha.poll_ms ({})", ha.poll_ms),
        );
    }
    if ha_config.node_id != cfg.node.id {
        out.add("ha.config.node_id", "must equal node.id in pair mode");
    }
    if ha_config.require_witness {
        out.add(
            "ha.config.require_witness",
            "must be false in pair mode: no witness is polled",
        );
    }
}

fn validate_hmac(ha: &HaSection, out: &mut Issues) {
    match ha.peer_url.as_deref() {
        None => out.add("ha.peer_url", "required when mode is pair"),
        Some(url) if peer_authority(url).is_none() => {
            out.add("ha.peer_url", "must be http://HOST:PORT");
        }
        Some(_) => {}
    }
    if ha.peer_secret.is_none() {
        out.add("ha.peer_secret", "required when mode is pair");
    }
}

fn validate_mtls(ha: &HaSection, out: &mut Issues) {
    match ha.pair_bind.as_deref() {
        None => out.add("ha.pair_bind", "required when transport is mtls"),
        Some(bind) if !host_port(bind, true) => out.add("ha.pair_bind", "must be HOST:PORT"),
        Some(_) => {}
    }
    match ha.peer_addr.as_deref() {
        None => out.add("ha.peer_addr", "required when transport is mtls"),
        Some(addr) if !host_port(addr, false) => out.add("ha.peer_addr", "must be HOST:PORT"),
        Some(_) => {}
    }
    if ha.tls.is_none() {
        out.add(
            "ha.tls",
            "cert, key, and peer_ca are required when transport is mtls",
        );
    }
    if let Some(name) = ha.expected_peer_name()
        && !matches!(ServerName::try_from(name), Ok(ServerName::DnsName(_)))
    {
        out.add(
            "ha.peer_name",
            "must be a DNS name; set peer_name when peer_id is not one",
        );
    }
}

/// True for `HOST:PORT` with a non-empty host and a port; port 0 only when `allow_zero`.
#[must_use]
pub(crate) fn host_port(value: &str, allow_zero: bool) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !value.contains(['/', '?', '#', '@'])
        && !value.chars().any(char::is_whitespace)
        && port.parse::<u16>().is_ok_and(|p| allow_zero || p > 0)
}

/// `HOST:PORT` of an `http://HOST:PORT` URL with an optional trailing slash.
#[must_use]
pub(crate) fn peer_authority(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("http://")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = authority.rsplit_once(':')?;
    let valid = !host.is_empty()
        && !authority.contains(['/', '?', '#', '@'])
        && !authority.chars().any(char::is_whitespace)
        && port.parse::<u16>().is_ok_and(|p| p > 0);
    valid.then_some(authority)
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
