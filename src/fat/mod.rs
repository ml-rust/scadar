//! Automated Factory/Site Acceptance Test (FAT/SAT) verification suite for `scadar`.
//!
//! Executes deterministic end-to-end checks against a live Modbus TCP PLC (`FAT-01`),
//! ISA-18.2 alarm lifecycle (`FAT-02`), signed SHA-256 WORM hash chain tamper detection (`FAT-03`),
//! and lease-fenced Active-Standby HA failover with split-brain fencing (`FAT-04`).

mod alarm;
mod ha;
mod modbus;
mod report;
mod suite;
#[cfg(test)]
mod tests;
mod worm;

pub use report::{FatCheckResult, FatReport};
pub use suite::run_fat_suite;
