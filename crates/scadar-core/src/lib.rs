//! Deterministic SCADA runtime core: VTQ Current Value Table, versioned tag catalog,
//! ISA-18.2 alarm state machine, and two-tier bounded ingest policy.

mod alarm;
mod config;
mod error;
mod ingest;
mod quality;
mod siem;
mod vtq;

pub use alarm::{AlarmEvent, AlarmMachine, AlarmState, AlarmTransition};
pub use config::{TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagDataType, TagDefinition};
pub use error::{CoreError, CoreResult};
pub use ingest::{IngestAction, IngestStats, IngestTier, TwoTierIngestPolicy};
pub use quality::Quality;
pub use siem::{
    SYSLOG_FACILITY_AUTHPRIV, SecurityEvent, SecurityEventKind, SecuritySeverity, format_cef,
    format_rfc5424,
};
pub use vtq::{Cvt, TagId, TagValue, VtqSample};
