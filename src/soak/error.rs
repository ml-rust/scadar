//! Typed errors for setting up and running a soak.

use std::fmt;
use std::io;

use crate::fat::FatError;

/// Failure that stops a soak before a report can be judged.
///
/// A failed threshold is not an error: it is a failed check in the report.
#[derive(Debug)]
pub enum SoakError {
    /// A command-line argument or option was missing or invalid.
    InvalidArgument(String),
    /// The simulator or node could not be started.
    Bench(FatError),
    /// A file operation failed.
    Io {
        /// What was being done.
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// The report or a sample could not be serialized.
    Report(String),
}

impl fmt::Display for SoakError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
            Self::Bench(e) => write!(f, "bench: {e}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Report(msg) => write!(f, "report: {msg}"),
        }
    }
}

impl std::error::Error for SoakError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bench(e) => Some(e),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<FatError> for SoakError {
    fn from(e: FatError) -> Self {
        Self::Bench(e)
    }
}

impl SoakError {
    /// Wrap an I/O error with what was being done.
    pub(super) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
