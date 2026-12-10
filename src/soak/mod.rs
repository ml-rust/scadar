//! Real-time soak of `scadar`.
//!
//! Runs the `scadar-sim` virtual PLC and one standalone `scadar run` node (the FAT bench
//! configuration) for a long period, applies a rotating fault schedule through public
//! interfaces only, samples process resources and node metrics, and judges leaks, lost
//! critical records, alarm latency, stability, and fault recovery against fixed thresholds.

mod error;
mod faults;
mod ledger;
mod options;
mod probe;
mod report;
mod run;
mod sample;
#[cfg(test)]
mod tests;
mod verify;

pub use error::SoakError;
pub use ledger::FaultRecord;
pub use options::{SoakOptions, Thresholds, parse_duration};
pub use report::{SoakCheck, SoakReport};
pub use run::run_soak;
pub use sample::SoakSample;
