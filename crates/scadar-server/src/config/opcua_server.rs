use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use super::model::ServerConfig;
use super::validate::Issues;
use scadar_drivers::spec::{OpcUaSecurityMode, OpcUaSecurityPolicy};

/// Most OPC UA sessions accepted by [`OpcUaServerConfig::max_sessions`].
const MAX_SESSIONS_LIMIT: u32 = 1_024;

/// One security policy and mode pair offered by the OPC UA server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpcUaServerSecurity {
    /// Message security policy.
    pub policy: OpcUaSecurityPolicy,
    /// Message security mode; `none` exactly when the policy is `none`.
    pub mode: OpcUaSecurityMode,
}

fn default_bind() -> String {
    "0.0.0.0:4840".to_owned()
}

fn default_endpoint_path() -> String {
    "/".to_owned()
}

fn default_security() -> Vec<OpcUaServerSecurity> {
    vec![OpcUaServerSecurity {
        policy: OpcUaSecurityPolicy::Basic256Sha256,
        mode: OpcUaSecurityMode::SignAndEncrypt,
    }]
}

fn default_pki_dir() -> PathBuf {
    PathBuf::from("pki/opcua-server")
}

const fn default_max_sessions() -> u32 {
    32
}

/// OPC UA server exposing the live value table read-only, `opcua_server:` in the config.
///
/// Needs a build with the `opcua` feature.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpcUaServerConfig {
    /// Serve OPC UA; default false.
    #[serde(default)]
    pub enabled: bool,
    /// Listen address; default `0.0.0.0:4840`.
    #[serde(default = "default_bind")]
    pub bind: String,
    /// Endpoint path; default `/`.
    #[serde(default = "default_endpoint_path")]
    pub endpoint_path: String,
    /// Offered security; default `basic256sha256` with `sign_and_encrypt`.
    #[serde(default = "default_security")]
    pub security: Vec<OpcUaServerSecurity>,
    /// Must be true to offer policy `none`; default false.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Accept anonymous sessions; default false, so every client logs in as a user.
    #[serde(default)]
    pub allow_anonymous: bool,
    /// PKI directory, relative to the base directory: own certificate and key (created on
    /// first start), `trusted/` client certificates, and `rejected/` ones nobody trusted.
    #[serde(default = "default_pki_dir")]
    pub pki_dir: PathBuf,
    /// Namespace URI of the tag nodes; default `urn:scadar:<node.id>`.
    #[serde(default)]
    pub namespace_uri: Option<String>,
    /// Most concurrent sessions; default 32.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: u32,
}

impl Default for OpcUaServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_bind(),
            endpoint_path: default_endpoint_path(),
            security: default_security(),
            allow_insecure: false,
            allow_anonymous: false,
            pki_dir: default_pki_dir(),
            namespace_uri: None,
            max_sessions: default_max_sessions(),
        }
    }
}

impl OpcUaServerConfig {
    /// Namespace URI of the tag nodes: the configured one or `urn:scadar:<node_id>`.
    #[must_use]
    pub fn namespace(&self, node_id: &str) -> String {
        self.namespace_uri
            .clone()
            .unwrap_or_else(|| format!("urn:scadar:{node_id}"))
    }
}

/// Rules for `opcua_server`; a disabled section is not checked.
pub(super) fn validate_opcua_server(cfg: &ServerConfig, out: &mut Issues) {
    let s = &cfg.opcua_server;
    if !s.enabled {
        return;
    }
    if !cfg!(feature = "opcua") {
        out.add(
            "opcua_server.enabled",
            "this build has no OPC UA support; rebuild with --features opcua or set enabled: false",
        );
    }
    if s.bind.parse::<SocketAddr>().is_err() {
        out.add(
            "opcua_server.bind",
            "must be a socket address such as 0.0.0.0:4840",
        );
    }
    if !s.endpoint_path.starts_with('/') || s.endpoint_path.chars().any(char::is_whitespace) {
        out.add(
            "opcua_server.endpoint_path",
            "must start with / and hold no spaces",
        );
    }
    if s.security.is_empty() {
        out.add("opcua_server.security", "must list at least one entry");
    }
    let mut seen = BTreeSet::new();
    for (i, sec) in s.security.iter().enumerate() {
        let p = format!("opcua_server.security[{i}]");
        let none_policy = sec.policy == OpcUaSecurityPolicy::None;
        if none_policy != (sec.mode == OpcUaSecurityMode::None) {
            out.add(
                format!("{p}.mode"),
                "must be none exactly when policy is none",
            );
        }
        if none_policy && !s.allow_insecure {
            out.add(
                format!("{p}.policy"),
                "none serves data unsigned and unencrypted; set allow_insecure: true to accept",
            );
        }
        if !seen.insert(format!("{:?}/{:?}", sec.policy, sec.mode)) {
            out.add(p, "duplicate entry");
        }
    }
    out.blank_path("opcua_server.pki_dir", &s.pki_dir);
    if let Some(uri) = &s.namespace_uri {
        out.blank("opcua_server.namespace_uri", uri);
    }
    if s.max_sessions == 0 || s.max_sessions > MAX_SESSIONS_LIMIT {
        out.add("opcua_server.max_sessions", "must be between 1 and 1024");
    }
}
