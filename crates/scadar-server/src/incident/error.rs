use thiserror::Error;

/// Reasons an incident bundle export is refused or fails.
#[derive(Debug, Error)]
pub enum IncidentError {
    /// A window bound is neither Unix milliseconds nor RFC 3339.
    #[error(
        "invalid time '{0}': expected Unix milliseconds or RFC 3339 such as 2024-05-01T12:00:00Z"
    )]
    BadTime(String),
    /// The window end precedes its start.
    #[error("window end {to_ms} is before its start {from_ms}")]
    BadWindow {
        /// Window start.
        from_ms: i64,
        /// Window end.
        to_ms: i64,
    },
    /// The window spans more audit records than the configured limit.
    #[error(
        "window spans {found} audit records, more than incident.max_records {max}; narrow the window"
    )]
    TooManyRecords {
        /// Records in the window.
        found: u64,
        /// Configured limit.
        max: u64,
    },
    /// Reading the store took longer than `incident.deadline_ms`.
    #[error("export exceeded its {0} ms deadline; narrow the window")]
    DeadlineExceeded(u64),
    /// The record before the slice is missing from the store.
    #[error("audit record {0} anchoring the slice is missing from the store")]
    MissingAnchor(u64),
    /// A record in the window was signed by a key other than the node's current key.
    #[error(
        "audit record {sequence} is signed by key '{found}', not the current key '{expected}'; \
         the window spans a signing-key change"
    )]
    ForeignSigner {
        /// Record sequence.
        sequence: u64,
        /// Current node key id.
        expected: String,
        /// Key id on the record.
        found: String,
    },
    /// The node looks like it is running; the offline export must not write beside it.
    #[error(
        "a node is answering on {0}; stop it first, or use POST /api/incident/export on the running node"
    )]
    NodeRunning(String),
    /// `http.bind` cannot be resolved, so a running node cannot be ruled out.
    #[error(
        "cannot resolve http.bind '{0}' to check for a running node; use a literal address such as 127.0.0.1:8080"
    )]
    BindUnresolved(String),
    /// The output path already exists.
    #[error("{0} already exists; choose a new --out")]
    OutExists(String),
    /// Writing the bundle file failed.
    #[error("writing {path}: {message}")]
    Write {
        /// Output path.
        path: String,
        /// Failure text.
        message: String,
    },
    /// The critical spill holds audit records not yet in the store.
    #[error(
        "the critical spill holds audit records not yet in the store; start the node once to deliver them"
    )]
    SpillPending,
    /// Storage access failed.
    #[error("store: {0}")]
    Store(#[from] scadar_store::StoreError),
    /// Reading the critical spill failed.
    #[error("spill: {0}")]
    Spill(#[from] scadar_core::CoreError),
    /// Sealing or signing failed.
    #[error("worm: {0}")]
    Worm(#[from] scadar_worm::WormError),
    /// Signing key, epoch, or path setup failed.
    #[error("setup: {0}")]
    Setup(String),
    /// JSON encoding failed.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}
