//! Typed errors for setting up and running the FAT suite.

use std::fmt;
use std::io;

/// Failure that stops the FAT suite before or outside a check.
///
/// A failing check is not an error: it is reported as a failed entry in the report.
#[derive(Debug)]
pub enum FatError {
    /// A command-line argument or option was missing or invalid.
    InvalidArgument(String),
    /// A file or socket operation failed.
    Io {
        /// What was being done.
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A child program could not be started.
    Spawn {
        /// Program path.
        program: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A child program or service did not come up in time.
    NotReady {
        /// What was started.
        what: String,
        /// Last observed problem and the log location.
        detail: String,
    },
    /// The report could not be serialized, signed, or verified.
    Report(String),
    /// The operating system random source failed.
    Random(String),
}

impl fmt::Display for FatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Spawn { program, source } => write!(f, "cannot start '{program}': {source}"),
            Self::NotReady { what, detail } => write!(f, "{what} did not become ready: {detail}"),
            Self::Report(msg) => write!(f, "report: {msg}"),
            Self::Random(msg) => write!(f, "random source: {msg}"),
        }
    }
}

impl std::error::Error for FatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::Spawn { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl FatError {
    /// Wrap an I/O error with what was being done.
    pub(super) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
