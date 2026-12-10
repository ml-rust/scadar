mod alarm_board;
mod api;
mod api_ldap;
mod api_oidc;
mod api_operator;
mod api_parts;
mod audit_read;
mod bridge;
mod build;
mod cert_validity;
mod coerce;
mod engine_loop;
mod error;
mod ha_allow;
mod ha_certs;
mod ha_frame;
mod ha_link;
mod ha_listen;
mod ha_mtls;
mod ha_poll;
mod ha_push;
mod ha_receive;
mod ha_replica;
mod ha_state;
mod ha_tls;
mod ha_wire;
mod health;
mod health_auth;
mod health_sparkplug;
mod history;
mod incident;
mod incident_offline;
mod ldap;
mod metrics;
mod mfa;
mod oidc;
#[cfg(feature = "opcua")]
mod opcua;
mod options;
mod paths;
mod reload;
mod reload_drivers;
mod reload_error;
mod reload_handoff;
mod reload_swap;
mod run;
mod secrets;
mod serve;
mod sessions;
mod shutdown;
mod siem;
#[cfg(feature = "sparkplug")]
mod sparkplug;
mod storage;
#[cfg(test)]
mod tests;
mod tls_client;
mod tls_files;
mod totp;
mod totp_enrol;
mod user_book;
mod users;
mod web_tls;

pub use build::Host;
pub use engine_loop::CvtSnapshot;
pub use error::HostError;
pub use ha_certs::{PairCertFiles, generate_pair_certs};
pub use ha_replica::ReplicationHealth;
pub use ha_state::{HaHealth, LinkState, PeerHealth, PeerState};
pub use ha_tls::PairTlsError;
pub use health::{
    CommState, ConfigHealth, DriverHealth, HealthProbe, HealthReport, HttpHealth,
    OpcUaServerHealth, StorageHealth,
};
pub use health_auth::{AuthHealth, LdapHealth, OidcHealth};
pub use health_sparkplug::SparkplugHealth;
pub use incident_offline::export_incident_offline;
pub use mfa::check_mfa_enrolment;
pub use options::{EngineSummary, HostOptions, HostReport, PeerOverride, StorageSummary};
pub use shutdown::ShutdownHandle;
pub use totp::TotpSecretError;
pub use totp_enrol::{TOTP_ISSUER, TotpEnrolment, totp_enrolment, write_totp_secret};
pub use users::add_user;
pub use web_tls::WebTlsError;
#[cfg(test)]
pub(crate) use web_tls::server_config as web_tls_config;
