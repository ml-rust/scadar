//! Factory acceptance test (FAT) suite for `scadar`.
//!
//! Drives the real `scadar run` binary and the `scadar-sim` virtual PLC as child processes
//! over their public interfaces (Modbus TCP, the simulator control port, the HTTP API, and
//! the WebSocket feed) and reports `FAT-01`..`FAT-08` with evidence per check.

mod bench;
mod checks_alarms;
mod checks_audit;
mod checks_control;
mod checks_values;
mod config;
mod error;
mod node_api;
mod process;
mod report;
mod sim_link;
mod suite;
#[cfg(test)]
mod tests;

pub use error::FatError;
pub use report::{FatCheckResult, FatReport, ReportSignature, parse_seed_hex};
pub use suite::{FAT_CHECKS, FatOptions, run_fat};
