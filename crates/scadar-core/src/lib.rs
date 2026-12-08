//! Deterministic SCADA runtime core: VTQ Current Value Table, versioned tag catalog,
//! ISA-18.2 alarm state machine, and two-tier bounded ingest policy.

mod alarm;
mod config;
mod error;
mod ingest;
mod quality;
mod vtq;

pub use alarm::{AlarmEvent, AlarmMachine, AlarmState, AlarmTransition};
pub use config::{TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagDataType, TagDefinition};
pub use error::{CoreError, CoreResult};
pub use ingest::{IngestAction, IngestStats, IngestTier, TwoTierIngestPolicy};
pub use quality::Quality;
pub use vtq::{Cvt, TagId, TagValue, VtqSample};
