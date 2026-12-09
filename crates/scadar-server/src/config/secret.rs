use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::error::{ServerError, ServerResult};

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
    pub fn parse(raw: &str) -> ServerResult<Self> {
        let bad = |reason: &str| ServerError::InvalidSecretSource {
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
    pub fn resolve(&self) -> ServerResult<Zeroizing<String>> {
        let raw = match self {
            Self::Env(var) => Zeroizing::new(
                std::env::var(var)
                    .map_err(|_| ServerError::SecretEnvUnavailable { var: var.clone() })?,
            ),
            Self::File(path) => read_secret_file(path)?,
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ServerError::SecretEmpty {
                source_label: self.label(),
            });
        }
        Ok(Zeroizing::new(trimmed.to_owned()))
    }
}

impl TryFrom<String> for SecretSource {
    type Error = ServerError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

fn read_secret_file(path: &std::path::Path) -> ServerResult<Zeroizing<String>> {
    let io_err = |source| ServerError::Io {
        path: path.display().to_string(),
        source,
    };
    let mut file = File::open(path).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(io_err)?.permissions().mode() & 0o7777;
        if mode & 0o177 != 0 {
            return Err(ServerError::SecretFileInsecure {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    let mut out = Zeroizing::new(String::new());
    file.read_to_string(&mut out).map_err(io_err)?;
    Ok(out)
}
