mod diff;
mod diff_sections;
mod driver;
mod error;
mod ha;
mod load;
mod model;
mod opcua;
mod opcua_server;
mod secret;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_diff;
#[cfg(test)]
mod tests_ha;
#[cfg(test)]
mod tests_opcua;
#[cfg(test)]
mod tests_secret;
mod validate;
mod validate_driver;
mod validate_opcua;

pub use diff::{ApplyMode, ChangeClass, ChangeGroup, ChangeKind, ConfigChange, ConfigDiff};
pub use driver::{DriverArea, DriverKind, DriverSpec, PointDataKind, PointSpec, WordOrder};
pub use error::{ConfigIssue, ServerError, ServerResult};
pub use ha::{DEFAULT_HA_POLL_MS, HaMode, HaSection, HaTlsFiles, HaTransport};
pub use load::{ConfigSource, LoadedConfig, load, load_text, load_text_scoped, parse, sha256_hex};
pub use model::{
    AlarmSpec, AuditConfig, AuthSection, CertSpec, DEFAULT_INCIDENT_DEADLINE_MS,
    DEFAULT_INCIDENT_MAX_RECORDS, EpochSource, HttpConfig, IncidentConfig, NodeConfig, RunMode,
    SERVER_SCHEMA_VERSION, SdtDefaults, SecuritySection, ServerConfig, SiemConfig, SiemSink,
    SignerConfig, SpillSection, StorageConfig, SyncSpec,
};
pub use opcua::{
    OpcUaAnonymous, OpcUaAuth, OpcUaPointSpec, OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaSpec,
    OpcUaUserAuth, node_id_is_valid,
};
pub use opcua_server::{OpcUaServerConfig, OpcUaServerSecurity};
pub use secret::SecretSource;
pub(crate) use secret::{read_secret_file, wide_mode};
pub(crate) use validate::peer_authority;
pub use validate::validate;
