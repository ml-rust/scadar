//! Deterministic Modbus TCP virtual PLC library used by `scadar-sim`, the FAT suite, and soak tests.
//!
//! A [`Scenario`] selects the simulated process (`wastewater`, `pump-station`, `feeder`,
//! `tank-farm`). [`SimCore`] owns the register bank, dynamics, SOE counter, and write fencing.
//! [`SimServer`] serves it over TCP and, optionally, exposes the plain-text fault control port.

mod error;
mod fault;
mod feeder;
mod model;
mod pump_station;
mod scenario;
mod server;
mod tank_farm;
mod wastewater;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_control;

pub use error::SimError;
pub use fault::{ControlCommand, ControlParseError, MAX_CONTROL_LINE, MAX_PAUSE_MS, parse_command};
pub use model::{Access, FENCE_WIDTH, MapEntry, SOE_SEQ_ADDR, SimCore, SimRng, SimStats, Table};
pub use scenario::{FENCE_RULE, Scenario};
pub use server::{SimConfig, SimServer, parse_args, usage};
