use std::path::PathBuf;

use scadar_core::{
    AggregatorConfig, AlarmPriority, AuthConfig, BurstConfig, HaConfig, SboConfig, TimeSyncConfig,
};
use scadar_store::SyncPolicy;
use serde::Deserialize;

use super::driver::DriverSpec;
use super::error::ServerError;
use super::opcua_server::OpcUaServerConfig;
use super::secret::SecretSource;

/// Supported `schema_version` of [`ServerConfig`].
pub const SERVER_SCHEMA_VERSION: u32 = 1;

/// Run mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    /// Full operation including control writes.
    #[default]
    Full,
    /// Read-only shadow of a live system; no fencing, no HA pair.
    Shadow,
}

/// Node identity.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Node id.
    pub id: String,
    /// Site name.
    pub site: String,
}

/// HTTP front end settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// Listen address, for example `0.0.0.0:8080`.
    pub bind: String,
    /// Maximum concurrent clients.
    pub max_clients: u32,
    /// Delta fan-out tick in milliseconds, `250..=500`.
    pub tick_ms: u64,
}

/// Alarm limits for one tag.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmSpec {
    /// Catalog tag name.
    pub tag: String,
    /// High limit.
    #[serde(default)]
    pub hi: Option<f64>,
    /// Low limit.
    #[serde(default)]
    pub lo: Option<f64>,
    /// Deadband applied when clearing; at least zero.
    pub deadband: f64,
    /// Alarm priority.
    pub priority: AlarmPriority,
    /// Optional flood suppression group.
    #[serde(default)]
    pub flood_group: Option<String>,
}

/// Spill sync policy: `every_append` or `every_n(N)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum SyncSpec {
    /// Sync each engine step's spilled items once, before the step's writes go out.
    EveryAppend,
    /// Sync once N items were spilled since the last sync; N is at least one.
    EveryN(u32),
}

impl SyncSpec {
    /// Convert to the store policy; `None` when `every_n` is zero.
    #[must_use]
    pub fn to_policy(self) -> Option<SyncPolicy> {
        match self {
            Self::EveryAppend => Some(SyncPolicy::EveryAppend),
            Self::EveryN(n) => std::num::NonZeroU32::new(n).map(SyncPolicy::EveryN),
        }
    }
}

impl TryFrom<String> for SyncSpec {
    type Error = ServerError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value == "every_append" {
            return Ok(Self::EveryAppend);
        }
        value
            .strip_prefix("every_n(")
            .and_then(|r| r.strip_suffix(')'))
            .and_then(|n| n.trim().parse::<u32>().ok())
            .map(Self::EveryN)
            .ok_or_else(|| ServerError::InvalidValue {
                reason: format!("sync '{value}' must be 'every_append' or 'every_n(N)'"),
            })
    }
}

/// Critical spill file settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpillSection {
    /// Spill file path.
    pub path: PathBuf,
    /// Byte budget.
    pub max_bytes: u64,
    /// Sync policy.
    pub sync: SyncSpec,
}

/// Default SDT compression for telemetry tags.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdtDefaults {
    /// Deviation band; finite and at least zero.
    pub deviation: f64,
    /// Longest interval between archived points in milliseconds.
    pub max_interval_ms: i64,
}

/// Storage settings.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// SQLite database path.
    pub db_path: PathBuf,
    /// Critical spill.
    pub spill: SpillSection,
    /// In-memory ingest queue capacity.
    pub memory_capacity: usize,
    /// SDT defaults.
    pub sdt_defaults: SdtDefaults,
}

/// Audit signer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerConfig {
    /// Key id.
    pub kid: String,
    /// Source of the 32-byte Ed25519 seed as 64 hex characters.
    pub seed: SecretSource,
}

/// Audit chain epoch: a number or a secret source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum EpochSource {
    /// Fixed epoch.
    Fixed(u64),
    /// Epoch read at startup.
    Secret(SecretSource),
}

const fn default_epoch() -> EpochSource {
    EpochSource::Fixed(1)
}

/// Audit settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Signer.
    pub signer: SignerConfig,
    /// Chain epoch; default 1.
    #[serde(default = "default_epoch")]
    pub epoch: EpochSource,
}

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

/// Default peer lease poll period of an HA pair, in milliseconds.
pub const DEFAULT_HA_POLL_MS: u64 = 1_000;

const fn default_ha_poll_ms() -> u64 {
    DEFAULT_HA_POLL_MS
}

/// High availability settings.
///
/// In `pair` mode each node polls its peer's lease at `GET /api/ha/lease` every `poll_ms`
/// and checks the reply's HMAC-SHA256 with `peer_secret`. In `standalone` mode the peer
/// fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaSection {
    /// Topology.
    #[serde(default)]
    pub mode: HaMode,
    /// Peer base URL, `http://HOST:PORT`; required for `pair`.
    #[serde(default)]
    pub peer_url: Option<String>,
    /// Expected `node.id` of the peer; required for `pair`.
    #[serde(default)]
    pub peer_id: Option<String>,
    /// Shared pair secret authenticating lease replies; required for `pair`.
    #[serde(default)]
    pub peer_secret: Option<SecretSource>,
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

impl Default for HaSection {
    fn default() -> Self {
        Self {
            mode: HaMode::default(),
            peer_url: None,
            peer_id: None,
            peer_secret: None,
            poll_ms: DEFAULT_HA_POLL_MS,
            priority: 0,
            config: None,
        }
    }
}

/// Authentication settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSection {
    /// User store file path.
    pub store_path: PathBuf,
    /// Hashing, timeout, and backoff parameters.
    #[serde(default)]
    pub config: AuthConfig,
}

/// Certificate to watch for expiry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertSpec {
    /// Stable id.
    pub id: String,
    /// Certificate file path.
    pub path: PathBuf,
}

/// Security settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecuritySection {
    /// Event rate limiting.
    pub aggregator: AggregatorConfig,
    /// Failed-login bursts.
    pub burst: BurstConfig,
    /// Time sync thresholds.
    pub timesync: TimeSyncConfig,
    /// Watched certificates.
    pub certs: Vec<CertSpec>,
}

/// SIEM event sink: `stderr` or `udp:ADDR`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(try_from = "String")]
pub enum SiemSink {
    /// Write to standard error.
    #[default]
    Stderr,
    /// Send datagrams to this socket address.
    Udp(std::net::SocketAddr),
}

impl TryFrom<String> for SiemSink {
    type Error = ServerError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value == "stderr" {
            return Ok(Self::Stderr);
        }
        let addr = value
            .strip_prefix("udp:")
            .ok_or_else(|| ServerError::InvalidValue {
                reason: format!("sink '{value}' must be 'stderr' or 'udp:ADDR'"),
            })?;
        addr.parse()
            .map(Self::Udp)
            .map_err(|e| ServerError::InvalidValue {
                reason: format!("sink address '{addr}': {e}"),
            })
    }
}

/// SIEM settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SiemConfig {
    /// Event sink.
    pub sink: SiemSink,
}

/// Top-level server configuration, `schema_version: 1`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Schema version; must equal [`SERVER_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Node identity.
    pub node: NodeConfig,
    /// Run mode; default full.
    #[serde(default)]
    pub mode: RunMode,
    /// HTTP front end.
    pub http: HttpConfig,
    /// Tag catalog YAML path, relative to this file's directory.
    pub catalog: PathBuf,
    /// Alarm limits.
    #[serde(default)]
    pub alarms: Vec<AlarmSpec>,
    /// Field drivers.
    #[serde(default)]
    pub drivers: Vec<DriverSpec>,
    /// Storage.
    pub storage: StorageConfig,
    /// Audit.
    pub audit: AuditConfig,
    /// High availability.
    #[serde(default)]
    pub ha: HaSection,
    /// Authentication.
    pub auth: AuthSection,
    /// Select-before-operate.
    #[serde(default)]
    pub sbo: SboConfig,
    /// Security.
    #[serde(default)]
    pub security: SecuritySection,
    /// SIEM.
    #[serde(default)]
    pub siem: SiemConfig,
    /// OPC UA server; default disabled.
    #[serde(default)]
    pub opcua_server: OpcUaServerConfig,
    /// Incident bundle export limits.
    #[serde(default)]
    pub incident: IncidentConfig,
}

/// Default most audit records one incident bundle may hold.
pub const DEFAULT_INCIDENT_MAX_RECORDS: u64 = 100_000;
/// Default longest time one incident export may spend reading the store, in milliseconds.
pub const DEFAULT_INCIDENT_DEADLINE_MS: u64 = 10_000;

/// Incident bundle export limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentConfig {
    /// Most audit records one bundle may hold; larger windows are refused. Default 100000.
    #[serde(default = "default_incident_max_records")]
    pub max_records: u64,
    /// Longest time one export may spend reading the store, in milliseconds. Default 10000.
    #[serde(default = "default_incident_deadline_ms")]
    pub deadline_ms: u64,
}

const fn default_incident_max_records() -> u64 {
    DEFAULT_INCIDENT_MAX_RECORDS
}

const fn default_incident_deadline_ms() -> u64 {
    DEFAULT_INCIDENT_DEADLINE_MS
}

impl Default for IncidentConfig {
    fn default() -> Self {
        Self {
            max_records: DEFAULT_INCIDENT_MAX_RECORDS,
            deadline_ms: DEFAULT_INCIDENT_DEADLINE_MS,
        }
    }
}

impl ServerConfig {
    /// HA parameters: the configured block, or defaults with this node's id.
    ///
    /// The defaults of a `pair` node require no witness, since none is polled; the pair
    /// relies on its leases, its priority tie-break, and the PLC fence register.
    #[must_use]
    pub fn ha_config(&self) -> HaConfig {
        self.ha.config.clone().unwrap_or_else(|| HaConfig {
            node_id: self.node.id.clone(),
            require_witness: self.ha.mode == HaMode::Standalone,
            ..HaConfig::default()
        })
    }
}
