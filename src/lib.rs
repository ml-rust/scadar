//! Pure-Rust SCADA runtime, cryptographic WORM audit chain, SQLite historian,
//! and browser-first HMI workspace.

mod fat;
pub mod sim;
mod soak;

pub use fat::{
    FAT_CHECKS, FatCheckResult, FatError, FatOptions, FatReport, ReportSignature, parse_seed_hex,
    run_fat,
};
pub use scadar_core as core;
#[cfg(feature = "hmi")]
pub use scadar_hmi as hmi;
pub use scadar_store as store;
pub use scadar_worm as worm;
pub use soak::{
    FaultRecord, SoakCheck, SoakError, SoakOptions, SoakReport, SoakSample, Thresholds,
    parse_duration, run_soak,
};
