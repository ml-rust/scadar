use scadar_core::TagId;
use thiserror::Error;

/// Errors building a [`PollPlan`](super::PollPlan) or converting point values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlanError {
    /// A point names a tag absent from the catalog.
    #[error("point tag '{tag}' is not in the catalog")]
    UnknownTag {
        /// Tag name from the driver config.
        tag: String,
    },
    /// The point's wire type, area, or scaling cannot produce the catalog tag type.
    #[error("point tag '{tag}': {reason}")]
    Unsupported {
        /// Tag name from the driver config.
        tag: String,
        /// Why the binding is refused.
        reason: &'static str,
    },
    /// A point or fencing range runs past address 65535.
    #[error("address range at {address} with width {width} passes 65535")]
    AddressOverflow {
        /// Start address.
        address: u16,
        /// Width in registers or bits.
        width: u32,
    },
    /// Read coalescing was refused upstream.
    #[error("coalesce: {0}")]
    Coalesce(String),
    /// A response block holds fewer values than the request covers.
    #[error("block at {start} expects {expected} values, got {actual}")]
    ShortBlock {
        /// Block start address.
        start: u16,
        /// Values requested.
        expected: usize,
        /// Values received.
        actual: usize,
    },
    /// The poll timestamp does not fit a signed millisecond timestamp.
    #[error("timestamp {0} ms out of range")]
    Timestamp(u64),
    /// No point is bound to the tag.
    #[error("tag {0:?} is not bound to this driver")]
    NotBound(TagId),
    /// The point's area is read-only.
    #[error("tag {0:?} is in a read-only area")]
    NotWritable(TagId),
    /// The value type does not match the point.
    #[error("tag {0:?} rejects this value type")]
    ValueType(TagId),
    /// The raw value is outside the wire type's range or not finite.
    #[error("tag {0:?} value out of range for its wire type")]
    ValueRange(TagId),
}

/// Errors returned by a [`FieldDriver`](super::FieldDriver) or the runner.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DriverError {
    /// Plan or value conversion failure.
    #[error(transparent)]
    Plan(#[from] PlanError),
    /// Socket failure; the connection is dropped and retried with backoff.
    #[error("io during {op}: {message}")]
    Io {
        /// Operation that failed.
        op: &'static str,
        /// OS error text.
        message: String,
    },
    /// Endpoint does not resolve to a socket address.
    #[error("endpoint '{0}' does not resolve")]
    Resolve(String),
    /// Reconnect is held off until `retry_at_ms`.
    #[error("reconnect backoff until {retry_at_ms} ms")]
    Backoff {
        /// Earliest reconnect time in clock milliseconds.
        retry_at_ms: u64,
    },
    /// Frame encode or decode failure.
    #[error("modbus codec: {0}")]
    Codec(String),
    /// Device answered with a Modbus exception.
    #[error("modbus exception 0x{code:02x} for function 0x{function:02x}")]
    Exception {
        /// Request function code.
        function: u8,
        /// Exception code.
        code: u8,
    },
    /// Response transaction id differs from the request.
    #[error("transaction id {actual} does not match request {expected}")]
    TransactionMismatch {
        /// Request transaction id.
        expected: u16,
        /// Response transaction id.
        actual: u16,
    },
    /// Response unit id differs from the request.
    #[error("unit id {actual} does not match request {expected}")]
    UnitMismatch {
        /// Request unit id.
        expected: u8,
        /// Response unit id.
        actual: u8,
    },
    /// Response function or echo does not match the request.
    #[error("unexpected response to function 0x{function:02x}")]
    UnexpectedResponse {
        /// Request function code.
        function: u8,
    },
    /// MBAP length field outside 2..=254.
    #[error("invalid MBAP length {0}")]
    FrameLength(u16),
    /// Write carries a fencing term lower than the device has seen.
    #[error("fencing term {term} below highest seen {highest}")]
    Fenced {
        /// Term on the write.
        term: u64,
        /// Highest term the device has accepted.
        highest: u64,
    },
    /// Driver has a fence register but the write carries no term.
    #[error("write needs a fencing term")]
    MissingFencingTerm,
    /// Simulated fault injected by a test script.
    #[error("injected fault")]
    Injected,
    /// Driver settings cannot be used, for example a missing unit id or an unparsable node id.
    #[error("driver config: {0}")]
    Config(String),
    /// OPC UA service failure or lost session.
    #[error("opcua {op}: {message}")]
    OpcUa {
        /// Operation that failed.
        op: &'static str,
        /// Status code name or failure text.
        message: String,
    },
    /// IEC 60870-5-104 link failure, protocol violation, or refused command.
    #[error("iec104 {op}: {message}")]
    Iec104 {
        /// Operation that failed.
        op: &'static str,
        /// Failure text.
        message: String,
    },
    /// A configuration reload replaced the driver before this queued write ran.
    #[error("driver reconfigured")]
    Reconfigured,
    /// Runner thread could not start or ended abnormally.
    #[error("runner thread: {0}")]
    Thread(String),
}

impl DriverError {
    pub(super) fn io(op: &'static str, e: &std::io::Error) -> Self {
        Self::Io {
            op,
            message: e.to_string(),
        }
    }
}
