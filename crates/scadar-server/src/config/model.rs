use std::collections::BTreeMap;
use std::path::PathBuf;

use scadar_core::{
    AggregatorConfig, AlarmPriority, AuthConfig, BurstConfig, HaConfig, Role, SboConfig,
    TimeSyncConfig,
};
use scadar_store::SyncPolicy;
use serde::Deserialize;

use super::equipment::EquipmentSpec;
use super::error::ServerError;
use super::ha::{HaMode, HaSection};
use super::hmi::HmiSection;
use super::ldap::LdapConfig;
use super::oidc::OidcConfig;
use super::opcua_server::OpcUaServerConfig;
use super::sparkplug::SparkplugConfig;
use scadar_drivers::spec::DriverSpec;
use scadar_drivers::spec::SecretSource;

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
    /// HTTPS certificate and key; when set the port speaks TLS 1.3 only.
    #[serde(default)]
    pub tls: Option<HttpTlsFiles>,
}

/// Certificate files of the HTTPS web front end, both PEM.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpTlsFiles {
    /// Server certificate chain, leaf first.
    pub cert: PathBuf,
    /// Private key of the leaf; mode 0600 or tighter on unix.
    pub key: PathBuf,
}

impl HttpConfig {
    /// Warning for a web API served in clear text beyond this host: `http.tls` is unset and
    /// `bind` is not a loopback address. `bind` is the effective listen address, which may
    /// override [`HttpConfig::bind`].
    #[must_use]
    pub fn cleartext_warning(&self, bind: &str) -> Option<String> {
        if self.tls.is_some() || bind_is_loopback(bind) {
            return None;
        }
        Some(format!(
            "http.tls is not set and http.bind {bind} is not loopback: logins, session \
             cookies, and API tokens cross the network in clear text; set http.tls"
        ))
    }
}

/// True for a loopback socket address or a `localhost:PORT` name.
fn bind_is_loopback(bind: &str) -> bool {
    match bind.parse::<std::net::SocketAddr>() {
        Ok(addr) => addr.ip().is_loopback(),
        Err(_) => bind
            .rsplit_once(':')
            .is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost")),
    }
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

/// Authentication settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSection {
    /// User store file path.
    pub store_path: PathBuf,
    /// Hashing, timeout, and backoff parameters.
    #[serde(default)]
    pub config: AuthConfig,
    /// Per-user sign-in settings, keyed by user store username, or by `ldap:<username>`
    /// (lowercase) for a directory user of `auth.ldap`.
    #[serde(default)]
    pub users: BTreeMap<String, UserAuthSpec>,
    /// Directory sign-in through an OpenID Connect provider; default off.
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    /// Password sign-in against an LDAP directory or Active Directory; default off.
    #[serde(default)]
    pub ldap: Option<LdapConfig>,
}

/// Sign-in settings of one user store account.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserAuthSpec {
    /// Source of the base32 TOTP secret (RFC 6238, SHA-1, 30 s, 6 digits); when set, the
    /// account needs a one-time code at every web login whatever its role.
    #[serde(default)]
    pub totp: Option<SecretSource>,
}

/// Roles that need a second factor when `security.mfa_required_roles` is not set.
pub const DEFAULT_MFA_REQUIRED_ROLES: [Role; 2] = [Role::Engineer, Role::Admin];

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
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecuritySection {
    /// Roles whose accounts need a TOTP code at web login; default
    /// [`DEFAULT_MFA_REQUIRED_ROLES`]. Every enabled account of a listed role must have
    /// `auth.users.<name>.totp`, or the node refuses to start.
    pub mfa_required_roles: Vec<Role>,
    /// Event rate limiting.
    pub aggregator: AggregatorConfig,
    /// Failed-login bursts.
    pub burst: BurstConfig,
    /// Time sync thresholds.
    pub timesync: TimeSyncConfig,
    /// Watched certificates.
    pub certs: Vec<CertSpec>,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            mfa_required_roles: DEFAULT_MFA_REQUIRED_ROLES.to_vec(),
            aggregator: AggregatorConfig::default(),
            burst: BurstConfig::default(),
            timesync: TimeSyncConfig::default(),
            certs: Vec::new(),
        }
    }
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
    /// Equipment type pack YAML paths, relative to this file's directory.
    #[serde(default)]
    pub equipment_types: Vec<PathBuf>,
    /// Equipment instances; each expands at load into catalog tags, alarms, and points.
    #[serde(default)]
    pub equipment: Vec<EquipmentSpec>,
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
    /// Sparkplug B edge node publishing to an MQTT broker; absent means off.
    #[serde(default)]
    pub sparkplug: Option<SparkplugConfig>,
    /// Incident bundle export limits.
    #[serde(default)]
    pub incident: IncidentConfig,
    /// Operator screen process graphics; default none.
    #[serde(default)]
    pub hmi: HmiSection,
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
