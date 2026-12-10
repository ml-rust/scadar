//! `ha` section: topology, pair transport, and lease parameters.

use std::net::IpAddr;
use std::path::PathBuf;

use scadar_core::HaConfig;
use serde::Deserialize;

use scadar_drivers::spec::SecretSource;

/// HA topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaMode {
    /// Single node.
    #[default]
    Standalone,
    /// Active-standby pair.
    Pair,
}

/// How the two nodes of a pair reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaTransport {
    /// Lease polled at `GET /api/ha/lease` on the peer's web API, signed with
    /// HMAC-SHA256 under `peer_secret`.
    #[default]
    Hmac,
    /// Dedicated pair port: TLS 1.3 with mutual certificates and length-prefixed frames.
    /// Recommended.
    Mtls,
}

/// Certificate files of the `mtls` pair transport, all PEM.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaTlsFiles {
    /// This node's certificate chain, leaf first.
    pub cert: PathBuf,
    /// This node's private key; mode 0600 or tighter on unix.
    pub key: PathBuf,
    /// CA certificates that sign the peer's certificate.
    pub peer_ca: PathBuf,
}

/// Default peer lease poll period of an HA pair, in milliseconds.
pub const DEFAULT_HA_POLL_MS: u64 = 1_000;

const fn default_ha_poll_ms() -> u64 {
    DEFAULT_HA_POLL_MS
}

/// High availability settings.
///
/// In `pair` mode each node asks its peer for its lease every `poll_ms`. With
/// `transport: hmac` (the default) the lease comes from `GET /api/ha/lease` on the peer's
/// web API, checked with HMAC-SHA256 under `peer_secret`. With `transport: mtls` it comes
/// over a dedicated TLS 1.3 link with mutual certificates: this node listens on
/// `pair_bind` and connects to `peer_addr`. In `standalone` mode the peer fields are
/// ignored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaSection {
    /// Topology.
    #[serde(default)]
    pub mode: HaMode,
    /// Pair link transport.
    #[serde(default)]
    pub transport: HaTransport,
    /// Peer base URL, `http://HOST:PORT`; required for `pair` with `hmac`.
    #[serde(default)]
    pub peer_url: Option<String>,
    /// Expected `node.id` of the peer; required for `pair`.
    #[serde(default)]
    pub peer_id: Option<String>,
    /// Shared pair secret authenticating lease replies; required for `pair` with `hmac`.
    #[serde(default)]
    pub peer_secret: Option<SecretSource>,
    /// `HOST:PORT` this node listens on for its peer; required for `pair` with `mtls`.
    #[serde(default)]
    pub pair_bind: Option<String>,
    /// Peer pair port `HOST:PORT`; required for `pair` with `mtls`.
    #[serde(default)]
    pub peer_addr: Option<String>,
    /// Source IPs allowed to connect to `pair_bind`, replacing the addresses `peer_addr`
    /// resolves to; set it when the peer reaches this node through NAT.
    #[serde(default)]
    pub peer_allow_ips: Vec<IpAddr>,
    /// Certificate files; required for `pair` with `mtls`.
    #[serde(default)]
    pub tls: Option<HaTlsFiles>,
    /// DNS name the peer certificate must carry; defaults to `peer_id`.
    #[serde(default)]
    pub peer_name: Option<String>,
    /// Peer lease poll period in milliseconds; the lease must last at least three polls.
    #[serde(default = "default_ha_poll_ms")]
    pub poll_ms: u64,
    /// Election rank when both nodes are standby: the higher value leads, ties go to the
    /// lower node id. Give the two nodes different values.
    #[serde(default)]
    pub priority: u32,
    /// Lease and fencing parameters; defaults use the node id, and in `pair` mode no
    /// witness.
    #[serde(default)]
    pub config: Option<HaConfig>,
}

impl HaSection {
    /// Peer certificate name: `peer_name`, else `peer_id`.
    #[must_use]
    pub fn expected_peer_name(&self) -> Option<&str> {
        self.peer_name.as_deref().or(self.peer_id.as_deref())
    }
}

impl Default for HaSection {
    fn default() -> Self {
        Self {
            mode: HaMode::default(),
            transport: HaTransport::default(),
            peer_url: None,
            peer_id: None,
            peer_secret: None,
            pair_bind: None,
            peer_addr: None,
            peer_allow_ips: Vec::new(),
            tls: None,
            peer_name: None,
            poll_ms: DEFAULT_HA_POLL_MS,
            priority: 0,
            config: None,
        }
    }
}
