use thiserror::Error;

/// Result alias for `scadar-core` operations.
pub type CoreResult<T> = Result<T, CoreError>;

/// Typed errors returned by `scadar-core`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Tag catalog declared an unsupported `schema_version`.
    #[error("unsupported tag catalog schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion {
        /// Supported schema version.
        expected: u32,
        /// Observed schema version.
        found: u32,
    },

    /// Duplicate numeric tag id in a tag catalog.
    #[error("duplicate tag id {id} in tag catalog")]
    DuplicateTagId {
        /// Conflicting numeric tag id.
        id: u32,
    },

    /// Duplicate symbolic tag name in a tag catalog.
    #[error("duplicate tag name '{name}' in tag catalog")]
    DuplicateTagName {
        /// Conflicting symbolic tag name.
        name: String,
    },

    /// Tag name is empty or contains invalid whitespace.
    #[error("invalid tag name '{name}': must be non-empty without whitespace")]
    InvalidTagName {
        /// Invalid tag name.
        name: String,
    },

    /// Floating-point sample value is NaN or infinite.
    #[error("non-finite float value rejected for tag {tag_id}")]
    NonFiniteValue {
        /// Target tag identifier.
        tag_id: u32,
    },

    /// Unknown quality wire code encountered during decoding.
    #[error("invalid quality byte code: {code}")]
    InvalidQualityCode {
        /// Wire byte code.
        code: u8,
    },

    /// Invalid ISA-18.2 alarm transition requested for the current state.
    #[error("invalid ISA-18.2 alarm transition: cannot apply {event} in state {state}")]
    InvalidAlarmTransition {
        /// Current alarm state.
        state: &'static str,
        /// Rejected event name.
        event: &'static str,
    },

    /// Bounded critical ingest queue is full; caller must apply backpressure.
    #[error("critical ingest queue full (capacity {capacity}); refusing to drop critical event")]
    CriticalQueueFull {
        /// Configured critical tier capacity.
        capacity: usize,
    },

    /// Ingest queue capacity was configured as zero.
    #[error("ingest tier capacity must be greater than zero")]
    ZeroCapacity,

    /// Configuration parse error (YAML or JSON).
    #[error("config parse error: {0}")]
    ConfigParse(String),
}
