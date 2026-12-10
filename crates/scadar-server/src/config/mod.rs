mod diff;
mod diff_sections;
mod equipment;
mod equipment_check;
mod equipment_expand;
mod equipment_expr;
mod equipment_load;
mod equipment_merge;
mod error;
mod ha;
mod hmi;
mod ldap;
mod ldap_filter;
mod load;
mod model;
mod oidc;
mod oidc_url;
mod opcua_server;
mod sparkplug;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_auth;
#[cfg(test)]
mod tests_diff;
#[cfg(test)]
mod tests_equipment;
#[cfg(test)]
mod tests_equipment_load;
#[cfg(test)]
mod tests_ha;
#[cfg(test)]
mod tests_hmi;
#[cfg(test)]
mod tests_ldap;
#[cfg(test)]
mod tests_opcua;
#[cfg(test)]
mod tests_sparkplug;
mod validate;
mod validate_driver;
mod validate_opcua;

pub use diff::{ApplyMode, ChangeClass, ChangeGroup, ChangeKind, ConfigChange, ConfigDiff};
pub use equipment::{
    AlarmTemplate, EQUIPMENT_SCHEMA_VERSION, EquipmentSpec, EquipmentType, EquipmentTypePack,
    MAX_EQUIPMENT_ID_LEN, ParamSpec, PointTemplate, TemplateValue,
};
pub use error::{ConfigIssue, ServerError, ServerResult};
pub use ha::{DEFAULT_HA_POLL_MS, HaMode, HaSection, HaTlsFiles, HaTransport};
pub use hmi::{HmiSection, LoadedMimic, MAX_MIMIC_ID_LEN, MimicSpec};
pub use ldap::{GroupMatch, LDAP_USERNAME_PLACEHOLDER, LdapConfig};
pub(crate) use ldap::{LDAP_NEEDS_TLS, LdapUrl};
pub(crate) use ldap_filter::{Filter, user_filter};
#[cfg(test)]
pub(crate) use ldap_filter::{escape_value, parse_filter};
pub use load::{ConfigSource, LoadedConfig, load, load_text, load_text_scoped, parse, sha256_hex};
pub use model::{
    AlarmSpec, AuditConfig, AuthSection, CertSpec, DEFAULT_INCIDENT_DEADLINE_MS,
    DEFAULT_INCIDENT_MAX_RECORDS, DEFAULT_MFA_REQUIRED_ROLES, EpochSource, HttpConfig,
    HttpTlsFiles, IncidentConfig, NodeConfig, RunMode, SERVER_SCHEMA_VERSION, SdtDefaults,
    SecuritySection, ServerConfig, SiemConfig, SiemSink, SignerConfig, SpillSection, StorageConfig,
    SyncSpec, UserAuthSpec,
};
pub(crate) use oidc::role_rank;
pub use oidc::{MfaClaim, OidcConfig};
pub use oidc_url::OIDC_CALLBACK_PATH;
pub(crate) use oidc_url::{HttpsUrl, form_encode, pct_decode, pct_encode};
pub use opcua_server::{OpcUaServerConfig, OpcUaServerSecurity};
pub use scadar_drivers::spec::{
    DriverArea, DriverKind, DriverSpec, OpcUaAnonymous, OpcUaAuth, OpcUaPointSpec,
    OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaSpec, OpcUaUserAuth, PointDataKind, PointSpec,
    SecretError, SecretSource, WordOrder, node_id_is_valid,
};
pub(crate) use scadar_drivers::spec::{read_secret_file, wide_mode};
#[cfg(feature = "sparkplug")]
pub(crate) use sparkplug::BrokerUrl;
pub use sparkplug::{SparkplugConfig, SparkplugTls};
pub(crate) use validate::peer_authority;
pub use validate::validate;
