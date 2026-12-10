use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use serde::Deserialize;
use thiserror::Error;
use zeroize::Zeroizing;

/// Why a secret source was refused or could not be read.
#[derive(Debug, Error)]
pub enum SecretError {
    /// A file could not be read.
    #[error("cannot read '{path}': {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// A secret source string is not `env:VAR` or `file:PATH`.
    #[error("invalid secret source: {reason}")]
    InvalidSource {
        /// Why the source was refused.
        reason: String,
    },

    /// The named environment variable is unset or not valid Unicode.
    #[error("environment variable '{var}' is unset or not valid Unicode")]
    EnvUnavailable {
        /// Variable name.
        var: String,
    },

    /// The secret file permissions are wider than owner read/write only.
    #[error("secret file '{path}' has mode {mode:04o}; restrict it to 0600")]
    FileInsecure {
        /// File path.
        path: String,
        /// Permission bits found.
        mode: u32,
    },

    /// The secret file is larger than the 64 KiB limit.
    #[error("secret file '{path}' is larger than {limit} bytes")]
    FileTooLarge {
        /// File path.
        path: String,
        /// Largest accepted size in bytes.
        limit: usize,
    },

    /// The secret resolved to an empty value.
    #[error("secret '{source_label}' is empty")]
    Empty {
        /// Source label, without the value.
        source_label: String,
    },
}

/// Where a secret value is read from at startup; the value is never stored in the config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum SecretSource {
    /// `env:VAR`, read from an environment variable.
    Env(String),
    /// `file:PATH`, read from a file whose mode is 0600 or 0400 (checked on unix).
    File(PathBuf),
}

impl SecretSource {
    /// Parse `env:VAR` or `file:PATH`; any other form is refused.
    pub fn parse(raw: &str) -> Result<Self, SecretError> {
        let bad = |reason: &str| SecretError::InvalidSource {
            reason: reason.to_owned(),
        };
        if let Some(var) = raw.strip_prefix("env:") {
            if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(bad("env: needs a name of letters, digits, and underscores"));
            }
            Ok(Self::Env(var.to_owned()))
        } else if let Some(path) = raw.strip_prefix("file:") {
            if path.is_empty() {
                return Err(bad("file: needs a path"));
            }
            Ok(Self::File(PathBuf::from(path)))
        } else {
            Err(bad("expected 'env:VAR' or 'file:PATH'"))
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Env(var) => format!("env:{var}"),
            Self::File(path) => format!("file:{}", path.display()),
        }
    }

    /// Read the secret. File sources must be mode 0600 or tighter on unix; trailing whitespace
    /// is trimmed.
    pub fn resolve(&self) -> Result<Zeroizing<String>, SecretError> {
        let raw = match self {
            Self::Env(var) => Zeroizing::new(
                std::env::var(var).map_err(|_| SecretError::EnvUnavailable { var: var.clone() })?,
            ),
            Self::File(path) => read_secret_file(path)?,
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SecretError::Empty {
                source_label: self.label(),
            });
        }
        Ok(Zeroizing::new(trimmed.to_owned()))
    }
}

impl TryFrom<String> for SecretSource {
    type Error = SecretError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Largest secret file read, in bytes.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Read a secret file whose mode must be 0600 or tighter on unix; nothing is trimmed.
pub fn read_secret_file(path: &std::path::Path) -> Result<Zeroizing<String>, SecretError> {
    let io_err = |source| SecretError::Io {
        path: path.display().to_string(),
        source,
    };
    let mut file = File::open(path).map_err(io_err)?;
    if let Some(mode) = wide_mode(&file, 0o177).map_err(io_err)? {
        return Err(SecretError::FileInsecure {
            path: path.display().to_string(),
            mode,
        });
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let cap = u64::try_from(MAX_SECRET_BYTES).unwrap_or(u64::MAX);
    (&mut file)
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    if bytes.len() > MAX_SECRET_BYTES {
        return Err(SecretError::FileTooLarge {
            path: path.display().to_string(),
            limit: MAX_SECRET_BYTES,
        });
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| io_err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Permission bits (`& 0o7777`) of `file` when any bit of `forbidden` is set; `None` when
/// the mode is tight enough, and always `None` off unix.
pub fn wide_mode(file: &File, forbidden: u32) -> std::io::Result<Option<u32>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o7777;
        Ok((mode & forbidden != 0).then_some(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, forbidden);
        Ok(None)
    }
}
