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
}
