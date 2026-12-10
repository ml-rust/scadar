use scadar_core::CoreError;
use scadar_store::StoreError;
use thiserror::Error;

use super::ha_tls::PairTlsError;
use super::web_tls::WebTlsError;
use crate::config::ServerError;
use crate::engine::EngineError;
use crate::http::ApiError;
use scadar_drivers::DriverError;

/// Errors raised while building, running, or stopping a [`super::Host`].
#[derive(Debug, Error)]
pub enum HostError {
    /// Configuration or secret resolution failed.
    #[error(transparent)]
    Config(#[from] ServerError),

    /// Opening or recovering storage failed.
    #[error("storage: {0}")]
    Store(#[from] StoreError),

    /// The ingest policy or spill refused an operation.
    #[error("ingest: {0}")]
    Ingest(#[from] CoreError),

    /// The engine could not be built.
    #[error(transparent)]
    Engine(#[from] EngineError),

    /// A driver could not be built or started.
    #[error(transparent)]
    Driver(#[from] DriverError),

    /// A driver has no matching entry in the configuration.
    #[error("driver '{id}' is not configured")]
    UnknownDriver {
        /// Driver id.
        id: String,
    },

    /// The audit signer seed is not 64 lowercase hex characters.
    #[error("audit signer seed: {reason}")]
    Seed {
        /// Why the seed was refused.
        reason: String,
    },

    /// The audit epoch secret is not an unsigned integer.
    #[error("audit epoch: {reason}")]
    Epoch {
        /// Why the epoch was refused.
        reason: String,
    },

    /// A file system operation failed.
    #[error("{path}: {source}")]
    Io {
        /// Affected path.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },

    /// The SIEM socket could not be opened.
    #[error("siem socket: {0}")]
    Siem(std::io::Error),

    /// The HTTP server could not bind or start.
    #[error("http server: {0}")]
    Http(#[from] ApiError),

    /// The user store file could not be read, parsed, or written.
    #[error("user store {path}: {reason}")]
    UserStore {
        /// Store path.
        path: String,
        /// Why it failed.
        reason: String,
    },

    /// The user store file grants group or other access (unix).
    #[error("user store {path}: mode {mode:o} grants group or other access; chmod 600 it")]
    UserStoreInsecure {
        /// Store path.
        path: String,
        /// Permission bits found.
        mode: u32,
    },

    /// Accounts whose role needs a second factor have no TOTP secret configured.
    #[error(
        "accounts {users} need a second factor: give each auth.users.<name>.totp \
         (scadar totp-new), or remove the role from security.mfa_required_roles"
    )]
    MfaNotEnrolled {
        /// Comma-separated usernames.
        users: String,
    },

    /// `auth.users` names accounts that are absent from the user store or disabled.
    #[error(
        "auth.users names accounts {users} that are missing or disabled in the user store; \
         fix the name or remove the entry"
    )]
    MfaUnknownUser {
        /// Comma-separated usernames.
        users: String,
    },

    /// A configured TOTP secret could not be read or is not usable base32.
    #[error("auth.users.{user}.totp: {reason}")]
    TotpSecret {
        /// Username.
        user: String,
        /// Why it was refused; never secret material.
        reason: String,
    },

    /// The pair link certificates or keys could not be loaded or generated.
    #[error("ha.tls: {0}")]
    PairTls(#[from] PairTlsError),

    /// The HTTPS certificate or key could not be loaded.
    #[error("http.tls: {0}")]
    WebTls(#[from] WebTlsError),

    /// The OPC UA server could not bind, build, or start.
    #[error("opcua server: {0}")]
    OpcUaServer(String),

    /// The Sparkplug edge node could not be set up: broker URL, password, or TLS files.
    #[error("sparkplug: {0}")]
    Sparkplug(String),

    /// Directory sign-in (`auth.oidc`) could not be set up.
    #[error("auth.oidc: {reason}")]
    Oidc {
        /// Why directory sign-in could not be set up; never secret material.
        reason: String,
    },

    /// LDAP sign-in (`auth.ldap`) could not be set up.
    #[error("auth.ldap: {reason}")]
    Ldap {
        /// Why LDAP sign-in could not be set up; never secret material.
        reason: String,
    },

    /// The operating system random source failed.
    #[error("random source: {0}")]
    Random(String),

    /// A host thread could not start or ended abnormally.
    #[error("thread '{name}': {reason}")]
    Thread {
        /// Thread name.
        name: String,
        /// Failure detail.
        reason: String,
    },
}
