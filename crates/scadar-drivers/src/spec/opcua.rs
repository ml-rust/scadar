use std::path::PathBuf;

use serde::Deserialize;

use super::secret::SecretSource;

/// OPC UA message security policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum OpcUaSecurityPolicy {
    /// No signing or encryption; needs `allow_insecure: true`.
    #[serde(rename = "none")]
    None,
    /// `Basic256Sha256`.
    #[serde(rename = "basic256sha256")]
    Basic256Sha256,
    /// `Aes256_Sha256_RsaPss`.
    #[serde(rename = "aes256_sha256_rsapss")]
    Aes256Sha256RsaPss,
}

/// OPC UA message security mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpcUaSecurityMode {
    /// No message security; only with policy `none`.
    None,
    /// Messages are signed.
    Sign,
    /// Messages are signed and encrypted.
    SignAndEncrypt,
}

/// The `anonymous` keyword of [`OpcUaAuth`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpcUaAnonymous {
    /// Anonymous session.
    Anonymous,
}

/// User name and password login.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpcUaUserAuth {
    /// User name.
    pub username: String,
    /// Password source, `env:VAR` or `file:PATH`.
    pub password: SecretSource,
}

/// Session identity: `anonymous` or `{ username, password }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum OpcUaAuth {
    /// Anonymous session.
    Anonymous(OpcUaAnonymous),
    /// User name and password.
    User(OpcUaUserAuth),
}

impl Default for OpcUaAuth {
    fn default() -> Self {
        Self::Anonymous(OpcUaAnonymous::Anonymous)
    }
}

/// One OPC UA node bound to a catalog tag.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpcUaPointSpec {
    /// Catalog tag name.
    pub tag: String,
    /// Node id, for example `ns=2;s=Tank1.Level` or `ns=3;i=1001`.
    pub node: String,
    /// Server sampling interval in milliseconds; default the publish interval.
    #[serde(default)]
    pub sampling_ms: Option<u64>,
    /// Allow control writes to this node; default false.
    #[serde(default)]
    pub writable: bool,
}

const fn default_session_timeout_ms() -> u64 {
    60_000
}

const fn default_publish_interval_ms() -> u64 {
    500
}

/// OPC UA client settings of a `kind: opcua` driver.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpcUaSpec {
    /// Message security policy.
    pub security_policy: OpcUaSecurityPolicy,
    /// Message security mode; `none` only with policy `none`.
    pub security_mode: OpcUaSecurityMode,
    /// Must be true to accept security policy `none`; default false.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Session identity; default anonymous.
    #[serde(default)]
    pub auth: OpcUaAuth,
    /// PKI directory: own certificate and key (created on first use), `trusted/` server
    /// certificates, and `rejected/` certificates the server presented but nobody trusted.
    pub pki_dir: PathBuf,
    /// Requested session timeout in milliseconds; default 60000.
    #[serde(default = "default_session_timeout_ms")]
    pub session_timeout_ms: u64,
    /// Subscription publish interval in milliseconds; default 500.
    #[serde(default = "default_publish_interval_ms")]
    pub publish_interval_ms: u64,
    /// Allow writes in an HA pair even though OPC UA has no fencing register; default false.
    #[serde(default)]
    pub unfenced_writes: bool,
    /// Subscribed nodes.
    #[serde(default)]
    pub points: Vec<OpcUaPointSpec>,
}

/// Syntax check of an OPC UA node id: optional `ns=<u16>;` then `i=<u32>`, `s=<text>`,
/// `g=<guid>`, or `b=<base64>`.
#[must_use]
pub fn node_id_is_valid(raw: &str) -> bool {
    let body = match raw.strip_prefix("ns=") {
        Some(rest) => match rest.split_once(';') {
            Some((ns, body)) if !ns.is_empty() && ns.bytes().all(|b| b.is_ascii_digit()) => {
                if ns.parse::<u16>().is_err() {
                    return false;
                }
                body
            }
            _ => return false,
        },
        None => raw,
    };
    let Some((kind, value)) = body.split_once('=') else {
        return false;
    };
    if value.is_empty() {
        return false;
    }
    match kind {
        "i" => value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u32>().is_ok(),
        "s" => true,
        "g" => guid_is_valid(value),
        "b" => value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
        _ => false,
    }
}

fn guid_is_valid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
}
