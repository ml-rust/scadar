//! `sparkplug`: Eclipse Sparkplug B edge node publishing live tag values to an MQTT broker,
//! and its validation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;

use scadar_drivers::spec::SecretSource;
use serde::Deserialize;

use super::ldap::{authority, host_port};
use super::model::ServerConfig;
use super::validate::Issues;

/// Shortest accepted `publish_ms`.
const MIN_PUBLISH_MS: u64 = 10;
/// Longest accepted `publish_ms` (one hour).
const MAX_PUBLISH_MS: u64 = 3_600_000;
/// Longest accepted `client_id`, in bytes.
const MAX_CLIENT_ID_LEN: usize = 256;

const fn default_publish_ms() -> u64 {
    1_000
}

/// Broker certificate trust and optional client certificate, all PEM.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparkplugTls {
    /// CA certificates trusted for the broker; default the operating system's roots.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// Client certificate chain, leaf first, for brokers that require one; set with `key`.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// Private key of `cert`; mode 0600 or tighter on unix.
    #[serde(default)]
    pub key: Option<PathBuf>,
}

/// Sparkplug B edge node, `sparkplug:` in the config; absent means off.
///
/// Needs a build with the `sparkplug` feature.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparkplugConfig {
    /// `mqtts://host[:8883]`; `mqtt://host[:1883]` only for a loopback host.
    pub broker: String,
    /// Sparkplug group id: the second topic level.
    pub group_id: String,
    /// Sparkplug edge node id: the fourth topic level.
    pub edge_node_id: String,
    /// MQTT client id; default `scadar-<group_id>-<edge_node_id>`.
    #[serde(default)]
    pub client_id: Option<String>,
    /// MQTT user name.
    #[serde(default)]
    pub username: Option<String>,
    /// Source of the MQTT password; needs `username`.
    #[serde(default)]
    pub password: Option<SecretSource>,
    /// TLS trust and client certificate for `mqtts://`.
    #[serde(default)]
    pub tls: Option<SparkplugTls>,
    /// Shortest time between two data messages, in milliseconds; changes in between are
    /// batched, the latest value per tag. Default 1000.
    #[serde(default = "default_publish_ms")]
    pub publish_ms: u64,
    /// Catalog tag names to publish; default every catalog tag.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

impl SparkplugConfig {
    /// MQTT client id: the configured one or `scadar-<group_id>-<edge_node_id>`.
    #[must_use]
    pub fn client_id(&self) -> String {
        self.client_id
            .clone()
            .unwrap_or_else(|| format!("scadar-{}-{}", self.group_id, self.edge_node_id))
    }
}

/// Parsed `sparkplug.broker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrokerUrl {
    /// True for `mqtts://`: TLS from the first byte.
    pub(crate) tls: bool,
    /// Host name or address, without brackets.
    pub(crate) host: String,
    /// TCP port.
    pub(crate) port: u16,
}

impl BrokerUrl {
    /// Parse `url`: `mqtts://` or `mqtt://`, a host, an optional port, and at most a `/`.
    ///
    /// # Errors
    ///
    /// A reason naming the malformed part.
    pub(crate) fn parse(url: &str) -> Result<Self, String> {
        let (tls, rest) = if let Some(rest) = url.strip_prefix("mqtts://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("mqtt://") {
            (false, rest)
        } else {
            return Err("must start with mqtts:// or mqtt://".to_owned());
        };
        let (host, port) = host_port(rest, if tls { 8883 } else { 1883 })?;
        Ok(Self { tls, host, port })
    }

    /// `host:port`, bracketing an IPv6 address, for resolution.
    #[cfg_attr(
        not(feature = "sparkplug"),
        allow(dead_code, reason = "the edge node connects only in sparkplug builds")
    )]
    pub(crate) fn authority(&self) -> String {
        authority(&self.host, self.port)
    }

    /// True for `localhost` or a loopback address.
    pub(crate) fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
}

/// True when `id` may be a Sparkplug topic level: not empty, and no `+`, `#`, or `/`.
pub(super) fn sparkplug_id_is_valid(id: &str) -> bool {
    !id.is_empty() && !id.contains(['+', '#', '/']) && !id.chars().any(char::is_control)
}

/// Rules for `sparkplug`; an absent section is not checked.
pub(super) fn validate_sparkplug(cfg: &ServerConfig, tags: &BTreeSet<&str>, out: &mut Issues) {
    let Some(s) = &cfg.sparkplug else {
        return;
    };
    if !cfg!(feature = "sparkplug") {
        out.add(
            "sparkplug",
            "this build has no Sparkplug support; rebuild with --features sparkplug or remove the section",
        );
    }
    match BrokerUrl::parse(&s.broker) {
        Ok(url) if !url.tls && !url.is_loopback() => out.add(
            "sparkplug.broker",
            "plain mqtt:// sends values and the password unencrypted; use mqtts:// (mqtt:// only for a loopback broker)",
        ),
        Ok(url) if !url.tls && s.tls.is_some() => {
            out.add("sparkplug.tls", "only with mqtts://");
        }
        Ok(_) => {}
        Err(reason) => out.add("sparkplug.broker", reason),
    }
    for (name, id) in [("group_id", &s.group_id), ("edge_node_id", &s.edge_node_id)] {
        if !sparkplug_id_is_valid(id) {
            out.add(
                format!("sparkplug.{name}"),
                "must not be empty or hold +, #, /, or control characters",
            );
        }
    }
    if let Some(id) = &s.client_id
        && (id.is_empty() || id.len() > MAX_CLIENT_ID_LEN || id.chars().any(char::is_control))
    {
        out.add(
            "sparkplug.client_id",
            "must be 1 to 256 bytes without control characters",
        );
    }
    if let Some(user) = &s.username {
        out.blank("sparkplug.username", user);
    }
    if s.password.is_some() && s.username.is_none() {
        out.add("sparkplug.password", "needs sparkplug.username");
    }
    if let Some(tls) = &s.tls {
        for (name, path) in [("ca", &tls.ca), ("cert", &tls.cert), ("key", &tls.key)] {
            if let Some(path) = path {
                out.blank_path(&format!("sparkplug.tls.{name}"), path);
            }
        }
        if tls.cert.is_some() != tls.key.is_some() {
            out.add("sparkplug.tls", "set cert and key together");
        }
    }
    if !(MIN_PUBLISH_MS..=MAX_PUBLISH_MS).contains(&s.publish_ms) {
        out.add("sparkplug.publish_ms", "must be between 10 and 3600000");
    }
    if let Some(list) = &s.tags {
        if list.is_empty() {
            out.add(
                "sparkplug.tags",
                "must list at least one tag, or be left out",
            );
        }
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, tag) in list.iter().enumerate() {
            let p = format!("sparkplug.tags[{i}]");
            if !tags.contains(tag.as_str()) {
                out.add(p, format!("unknown tag '{tag}'"));
            } else if let Some(first) = seen.insert(tag.as_str(), i) {
                out.add(p, format!("duplicate of tags[{first}]"));
            }
        }
    }
}
