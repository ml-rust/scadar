//! SCADA server: a versioned YAML configuration schema that wires drivers, alarms, storage,
//! audit signing, high availability, authentication, and security settings to a tag catalog,
//! with all-errors cross-validation and file or environment secret sources; field drivers
//! (Modbus TCP master and in-process simulator) run on one poll thread each; and a deterministic
//! runtime engine turns driver, operator, and clock inputs into CVT deltas, historian samples,
//! sealed audit records, alarm annunciations, and gated writes; and a host runs the engine,
//! storage, and driver threads with orderly shutdown and health reporting.

mod config;
mod driver;
mod engine;
mod host;

pub use config::{
    AlarmSpec, AuditConfig, AuthSection, CertSpec, ConfigIssue, DriverArea, DriverKind, DriverSpec,
    EpochSource, HaMode, HaSection, HttpConfig, LoadedConfig, NodeConfig, PointDataKind, PointSpec,
    RunMode, SERVER_SCHEMA_VERSION, SdtDefaults, SecretSource, SecuritySection, ServerConfig,
    ServerError, ServerResult, SiemConfig, SiemSink, SignerConfig, SpillSection, StorageConfig,
    SyncSpec, WordOrder, load, parse, validate,
};
pub use driver::{
    BlockData, Clock, DriverError, DriverEvent, DriverRunner, FieldDriver, MAX_BACKOFF_MS,
    MAX_READ_GAP, ModbusTcpDriver, PlanError, PlanPoint, PointReading, PollPlan, ReadRequest,
    RunnerConfig, SimDriver, SystemClock, VirtualClock, WireWrite, WriteAck, WriteCommand,
    backoff_delay_ms, build_driver,
};
pub use engine::{
    Annunciation, AuditHead, AuditSetup, ConditionChange, DriverWrite, Engine, EngineError,
    EngineInput, EngineOptions, OperatorAction, OperatorCommand, OperatorReply, Outputs,
    SCADA_COMM_LOSS, SCADA_READBACK_MISMATCH,
};
pub use host::{
    CommState, CvtSnapshot, DriverHealth, EngineSummary, HealthProbe, HealthReport, Host,
    HostError, HostOptions, HostReport, ShutdownHandle, StorageHealth, StorageSummary,
};
