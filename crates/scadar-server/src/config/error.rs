use std::fmt;
use std::io;

use scadar_core::CoreError;
use scadar_drivers::spec::SecretError;
use thiserror::Error;

/// Result alias for `scadar-server` operations.
pub type ServerResult<T> = Result<T, ServerError>;

/// One validation finding with the configuration path it applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigIssue {
    /// Configuration path, for example `drivers[1].points[3].address`.
    pub path: String,
    /// What is wrong at that path.
    pub message: String,
}

impl fmt::Display for ConfigIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

fn format_issues(issues: &[ConfigIssue]) -> String {
    issues
        .iter()
        .map(|i| format!("  {i}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Typed errors returned by `scadar-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    /// A file could not be read.
    #[error("cannot read '{path}': {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying I/O error.
        source: io::Error,
    },

    /// The configuration text is not valid for the schema.
    #[error("invalid configuration: {message}")]
    Parse {
        /// Parser message.
        message: String,
    },

    /// `schema_version` is not supported.
    #[error("unsupported schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion {
        /// Supported version.
        expected: u32,
        /// Version found in the file.
        found: u32,
    },

    /// The referenced tag catalog failed to load or validate.
    #[error("tag catalog '{path}': {source}")]
    Catalog {
        /// Catalog path.
        path: String,
        /// Core error.
        source: CoreError,
    },

    /// A submitted configuration names a catalog outside the config directory.
    #[error("catalog path must stay inside the config directory")]
    CatalogScope,

    /// One or more cross-validation rules failed.
    #[error("{} configuration error(s):\n{}", .issues.len(), format_issues(.issues))]
    Validation {
        /// Every finding.
        issues: Vec<ConfigIssue>,
    },

    /// A field value could not be parsed.
    #[error("invalid value: {reason}")]
    InvalidValue {
        /// Why the value was refused.
        reason: String,
    },

    /// A secret source string is not `env:VAR` or `file:PATH`.
    #[error("invalid secret source: {reason}")]
    InvalidSecretSource {
        /// Why the source was refused.
        reason: String,
    },

    /// The named environment variable is unset or not valid Unicode.
    #[error("environment variable '{var}' is unset or not valid Unicode")]
    SecretEnvUnavailable {
        /// Variable name.
        var: String,
    },

    /// The secret file permissions are wider than owner read/write only.
    #[error("secret file '{path}' has mode {mode:04o}; restrict it to 0600")]
    SecretFileInsecure {
        /// File path.
        path: String,
        /// Permission bits found.
        mode: u32,
    },

    /// The secret file is larger than the 64 KiB limit.
    #[error("secret file '{path}' is larger than {limit} bytes")]
    SecretFileTooLarge {
        /// File path.
        path: String,
        /// Largest accepted size in bytes.
        limit: usize,
    },

    /// The secret resolved to an empty value.
    #[error("secret '{source_label}' is empty")]
    SecretEmpty {
        /// Source label, without the value.
        source_label: String,
    },
}

impl From<SecretError> for ServerError {
    fn from(e: SecretError) -> Self {
        match e {
            SecretError::Io { path, source } => Self::Io { path, source },
            SecretError::InvalidSource { reason } => Self::InvalidSecretSource { reason },
            SecretError::EnvUnavailable { var } => Self::SecretEnvUnavailable { var },
            SecretError::FileInsecure { path, mode } => Self::SecretFileInsecure { path, mode },
            SecretError::FileTooLarge { path, limit } => Self::SecretFileTooLarge { path, limit },
            SecretError::Empty { source_label } => Self::SecretEmpty { source_label },
        }
    }
}
