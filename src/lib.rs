//! Pure-Rust SCADA runtime, cryptographic WORM audit chain, SQLite historian,
//! and browser-first HMI workspace.

mod fat;
pub mod sim;

pub use fat::{FatCheckResult, FatReport, run_fat_suite};
pub use scadar_core as core;
#[cfg(feature = "hmi")]
pub use scadar_hmi as hmi;
pub use scadar_store as store;
pub use scadar_worm as worm;
