//! Tier-1 SCADA storage traits, embedded SQLite historian/audit store,
//! and Swinging Door Trending (SDT) analog stream compressor.

mod error;
mod sdt;
mod sqlite;
mod traits;

pub use error::{StoreError, StoreResult};
pub use sdt::{SdtConfig, SdtPoint, SwingingDoorCompressor};
pub use sqlite::SqliteStore;
pub use traits::{AuditStore, HistorianSample, HistorianStore, HistoryQuery};
