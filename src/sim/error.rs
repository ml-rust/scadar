//! Typed errors for the simulator library.

use std::fmt;
use std::io;

/// Failure raised while configuring or running the simulator.
#[derive(Debug)]
pub enum SimError {
    /// A command-line argument was missing, malformed, or unknown.
    InvalidArgument(String),
    /// `--scenario` named a scenario that does not exist.
    UnknownScenario(String),
    /// The four fence registers overlap the selected scenario's map or pass address 65535.
    FenceCollision {
        /// Requested fence holding-register address.
        address: u16,
    },
    /// A forced register address is not defined in the register bank.
    UnknownRegister {
        /// Table code (`HR` or `IR`).
        table: &'static str,
        /// Register address.
        address: u16,
    },
    /// A forced value targets a table that cannot be forced.
    UnsupportedTable(&'static str),
    /// Binding a listener failed.
    Bind {
        /// Address that failed to bind.
        addr: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// Any other I/O failure.
    Io(io::Error),
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
            Self::UnknownScenario(name) => write!(
                f,
                "unknown scenario '{name}' (expected wastewater, pump-station, feeder, tank-farm)"
            ),
            Self::FenceCollision { address } => write!(
                f,
                "fence registers {address}..{address}+3 collide with a scenario register or pass 65535; pick four unused holding addresses"
            ),
            Self::UnknownRegister { table, address } => {
                write!(f, "register {table}{address} is not defined")
            }
            Self::UnsupportedTable(table) => write!(f, "table {table} cannot be forced"),
            Self::Bind { addr, source } => {
                write!(
                    f,
                    "failed to bind Modbus TCP simulator on '{addr}': {source}"
                )
            }
            Self::Io(err) => write!(f, "i/o error: {err}"),
        }
    }
}

impl std::error::Error for SimError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind { source, .. } => Some(source),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for SimError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
