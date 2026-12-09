use thiserror::Error;

/// Result alias for `scadar-store` operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Typed errors returned by `scadar-store`.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying SQLite error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Invalid SDT configuration parameter.
    #[error("invalid SDT config: {0}")]
    InvalidSdtConfig(String),

    /// Non-monotonic timestamp or non-finite value supplied to SDT compressor.
    #[error("invalid sample for SDT compression: {0}")]
    InvalidSample(String),

    /// SDT compressor registered for a tag whose class must be archived raw.
    #[error("tag {tag_id} class {class:?} is archived raw; SDT compressor refused")]
    SdtNotAllowed {
        /// Offending numeric tag identifier.
        tag_id: u32,
        /// Declared tag class.
        class: scadar_core::TagClass,
    },

    /// Core domain conversion error (for example, invalid stored quality byte).
    #[error("core domain error: {0}")]
    Core(#[from] scadar_core::CoreError),

    /// WORM integrity error detected while reading or writing audit records.
    #[error("worm integrity error: {0}")]
    Worm(#[from] scadar_worm::WormError),

    /// Invalid bitemporal manual laboratory sample payload.
    #[error("invalid lab sample: {0}")]
    InvalidLabSample(String),

    /// Invalid compliance report configuration or period.
    #[error("invalid compliance configuration: {0}")]
    InvalidComplianceConfig(String),

    /// Canonical JSON serialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Existing database was written by an incompatible schema version.
    ///
    /// Older audit tables are never migrated or re-signed in place; re-seal them into a
    /// new database with the matching release.
    #[error("unsupported database schema version {found}; this release requires {expected}")]
    UnsupportedSchemaVersion {
        /// `PRAGMA user_version` found in the database.
        found: i64,
        /// Schema version this release reads and writes.
        expected: i64,
    },

    /// Critical spill file I/O failure.
    #[error("spill i/o error: {0}")]
    SpillIo(String),

    /// Critical spill file holds committed data that fails verification.
    ///
    /// Raised instead of truncating, so committed critical items are never dropped silently.
    #[error("spill file corrupt at byte offset {offset}")]
    SpillCorrupt {
        /// Byte offset of the first frame that failed verification.
        offset: u64,
    },

    /// Spill frame payload exceeds the frame size limit.
    #[error("spill frame payload of {len} bytes exceeds the {max} byte limit")]
    SpillFrameTooLarge {
        /// Payload length in bytes.
        len: u64,
        /// Largest accepted payload length in bytes.
        max: u64,
    },

    /// Appending would grow the spill file past its byte budget.
    #[error("spill file would exceed its {max_bytes} byte budget")]
    SpillFull {
        /// Configured byte budget.
        max_bytes: u64,
    },

    /// A stored audit record with the same sequence has a different hash.
    #[error("audit record {sequence} already stored with a different hash")]
    AuditConflict {
        /// Conflicting audit sequence.
        sequence: u64,
    },

    /// History query parameters are malformed (for example, an empty or inverted window).
    #[error("invalid history query: {0}")]
    InvalidQuery(String),

    /// History query asks for more than the bounded result size.
    #[error("history query asks for {requested} {what}; the limit is {max}")]
    QueryTooLarge {
        /// Bounded quantity (`"intervals"` or `"samples"`).
        what: &'static str,
        /// Requested amount.
        requested: u64,
        /// Largest accepted amount.
        max: u64,
    },

    /// History query ran past its deadline and was abandoned.
    #[error("history query exceeded its deadline")]
    QueryDeadline,
}
