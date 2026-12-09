use scadar_core::CoreError;
use scadar_worm::WormError;
use thiserror::Error;

/// Typed errors raised by the runtime engine.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// A core state machine refused the operation.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Sealing an audit record failed.
    #[error(transparent)]
    Worm(#[from] WormError),

    /// An audit payload could not be serialized.
    #[error("audit payload: {0}")]
    Payload(String),

    /// A configured tag name is not in the catalog.
    #[error("unknown tag '{name}'")]
    UnknownTagName {
        /// Tag name.
        name: String,
    },

    /// A driver id is not configured.
    #[error("unknown driver '{driver_id}'")]
    UnknownDriver {
        /// Driver id.
        driver_id: String,
    },

    /// A reading names a tag the driver does not poll.
    #[error("tag {tag_id} is not polled by driver '{driver_id}'")]
    ForeignTag {
        /// Tag id.
        tag_id: u32,
        /// Reporting driver.
        driver_id: String,
    },

    /// The tag has no writable driver point.
    #[error("tag {tag_id} has no writable driver point")]
    NotWritable {
        /// Tag id.
        tag_id: u32,
    },

    /// Two alarm entries name the same tag.
    #[error("duplicate alarm for tag '{tag}'")]
    DuplicateAlarm {
        /// Tag name.
        tag: String,
    },

    /// A write result names no outstanding write.
    #[error("unknown write request {request_id}")]
    UnknownWriteRequest {
        /// Request id.
        request_id: u64,
    },

    /// Shadow mode refuses every control action.
    #[error("shadow mode refuses control actions")]
    ShadowMode,

    /// The engine is stopping and refuses control actions.
    #[error("engine is stopping; control actions are refused")]
    Stopping,

    /// A configuration swap reached the engine after its deadline; nothing changed.
    #[error("configuration swap expired at {deadline_ms} ms before the engine received it")]
    SwapExpired {
        /// Deadline carried by the swap, in engine clock milliseconds.
        deadline_ms: u64,
    },

    /// No further write request id can be issued.
    #[error("write request ids exhausted")]
    RequestIdsExhausted,

    /// A peer lease poll result reached a standalone node.
    #[error("peer lease input on a node that is not in pair mode")]
    NotPaired,

    /// A peer lease view names a node other than the configured peer.
    #[error("peer lease from '{found}' where '{expected}' was expected")]
    WrongPeer {
        /// Configured peer id.
        expected: String,
        /// Node id in the view.
        found: String,
    },

    /// An engine option is out of range.
    #[error("invalid engine option: {reason}")]
    InvalidOption {
        /// Violated rule.
        reason: &'static str,
    },
}
