//! SCADA server: a versioned YAML configuration schema that wires drivers, alarms, storage,
//! audit signing, high availability, authentication, and security settings to a tag catalog,
//! with all-errors cross-validation and file or environment secret sources; the field drivers
//! of `scadar-drivers` are re-exported here and run on one poll thread each; and a deterministic
//! runtime engine turns driver, operator, and clock inputs into CVT deltas, historian samples,
//! sealed audit records, alarm annunciations, and gated writes; a host runs the engine, storage,
//! and driver threads with orderly shutdown and health reporting; and an HTTP/1.1 API serves
//! health, metrics, login, CVT, control, audit export, and a WebSocket binary delta feed;
//! a blocking HTTP and WebSocket client lets external tools drive that API.

mod config;
mod engine;
mod host;
mod http;
mod incident;

pub use config::node_id_is_valid;
pub use config::{
    AlarmSpec, ApplyMode, AuditConfig, AuthSection, CertSpec, ChangeClass, ChangeGroup, ChangeKind,
    ConfigChange, ConfigDiff, ConfigIssue, ConfigSource, DEFAULT_HA_POLL_MS,
    DEFAULT_INCIDENT_DEADLINE_MS, DEFAULT_INCIDENT_MAX_RECORDS, DEFAULT_MFA_REQUIRED_ROLES,
    DriverArea, DriverKind, DriverSpec, EpochSource, HaMode, HaSection, HaTlsFiles, HaTransport,
    HttpConfig, HttpTlsFiles, IncidentConfig, LoadedConfig, NodeConfig, OpcUaAnonymous, OpcUaAuth,
    OpcUaPointSpec, OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaServerConfig, OpcUaServerSecurity,
    OpcUaSpec, OpcUaUserAuth, PointDataKind, PointSpec, RunMode, SERVER_SCHEMA_VERSION,
    SdtDefaults, SecretError, SecretSource, SecuritySection, ServerConfig, ServerError,
    ServerResult, SiemConfig, SiemSink, SignerConfig, SpillSection, StorageConfig, SyncSpec,
    UserAuthSpec, WordOrder, load, load_text, parse, sha256_hex, validate,
};
pub use config::{
    AlarmTemplate, EQUIPMENT_SCHEMA_VERSION, EquipmentSpec, EquipmentType, EquipmentTypePack,
    MAX_EQUIPMENT_ID_LEN, ParamSpec, PointTemplate, TemplateValue,
};
pub use config::{
    GroupMatch, HmiSection, LDAP_USERNAME_PLACEHOLDER, LdapConfig, LoadedMimic, MAX_MIMIC_ID_LEN,
    MfaClaim, MimicSpec, OIDC_CALLBACK_PATH, OidcConfig, SparkplugConfig, SparkplugTls,
};
pub use engine::{
    AUDIT_EXPORT, AlarmStateDelta, AlarmStateRecord, AlarmStateSync, AlarmView, Annunciation,
    AuditHead, AuditSetup, ConditionChange, ConfigAction, ConfigEvent, ConfigSwap, DriverWrite,
    Engine, EngineError, EngineInput, EngineOptions, HA_ROLE, HA_STATE_ADOPTED, INCIDENT_EXPORT,
    IncidentExportRecord, OperatorAction, OperatorCommand, OperatorReply, OutOfServiceState,
    Outputs, PeerView, ReloadOutcome, ReloadSummary, RemovedAlarm, SCADA_COMM_LOSS,
    SCADA_READBACK_MISMATCH, SERVER_START, SERVER_STOP, ShelveState,
};
pub use host::{
    AuthHealth, CommState, ConfigHealth, CvtSnapshot, DriverHealth, EngineSummary, HaHealth,
    HealthProbe, HealthReport, Host, HostError, HostOptions, HostReport, HttpHealth, LdapHealth,
    LinkState, OidcHealth, OpcUaServerHealth, PairCertFiles, PairTlsError, PeerHealth,
    PeerOverride, PeerState, ReplicationHealth, ShutdownHandle, SparkplugHealth, StorageHealth,
    StorageSummary, TOTP_ISSUER, TotpEnrolment, TotpSecretError, WebTlsError, add_user,
    check_mfa_enrolment, export_incident_offline, generate_pair_certs, totp_enrolment,
    write_totp_secret,
};
pub use http::{
    ApiBackend, ApiError, ClientError, ClientRequest, ClientResponse, ControlVerb,
    DEFAULT_AUDIT_LIMIT, HA_LEASE_PATH, HA_MAC_HEADER, HealthView, HttpHandle, HttpLimits,
    HttpServer, MAX_AUDIT_LIMIT, MAX_CLIENT_PAYLOAD, MAX_SERVER_PAYLOAD, MAX_TOKEN_LEN,
    OidcCallback, OidcRedirect, OperatorRequest, OperatorResponse, SESSION_COOKIE, SessionInfo,
    SessionToken, SignedLease, TagMeta, WsClient, WsMessage, decode_deltas, encode_masked_frame,
    parse_server_frame, send_request,
};
pub use incident::{
    AssetEntry, ExportRequest, ExportedBundle, IncidentContext, IncidentError, LiveView,
    build_bundle, parse_time_ms,
};
#[cfg(feature = "opcua")]
pub use scadar_drivers::OpcUaDriver;
pub use scadar_drivers::{
    BlockData, Clock, DriverError, DriverEvent, DriverRunner, FieldDriver, MAX_BACKOFF_MS,
    MAX_READ_GAP, ModbusTcpDriver, PlanError, PlanPoint, PointReading, PollPlan, ReadRequest,
    RunnerConfig, SimDriver, SystemClock, VirtualClock, WireWrite, WriteAck, WriteCommand,
    backoff_delay_ms, build_driver,
};
