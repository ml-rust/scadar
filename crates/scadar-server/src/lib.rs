//! SCADA server configuration: a versioned YAML schema that wires drivers, alarms, storage,
//! audit signing, high availability, authentication, and security settings to a tag catalog,
//! with all-errors cross-validation and file or environment secret sources.

mod config;

pub use config::{
    AlarmSpec, AuditConfig, AuthSection, CertSpec, ConfigIssue, DriverArea, DriverKind, DriverSpec,
    EpochSource, HaMode, HaSection, HttpConfig, LoadedConfig, NodeConfig, PointDataKind, PointSpec,
    RunMode, SERVER_SCHEMA_VERSION, SdtDefaults, SecretSource, SecuritySection, ServerConfig,
    ServerError, ServerResult, SiemConfig, SiemSink, SignerConfig, SpillSection, StorageConfig,
    SyncSpec, WordOrder, load, parse, validate,
};
