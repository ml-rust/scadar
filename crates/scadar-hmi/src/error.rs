use thiserror::Error;

/// Result alias for `scadar-hmi` operations.
pub type HmiResult<T> = Result<T, HmiError>;

/// Typed errors returned by `scadar-hmi`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HmiError {
    /// Binary delta buffer length did not match the 13-byte wire frame size.
    #[error("invalid binary delta length: expected {expected} bytes (or multiple), got {found}")]
    InvalidDeltaLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        found: usize,
    },

    /// Floating-point value in a binary delta was NaN or infinite.
    #[error("non-finite float rejected in binary delta for tag {tag_id}")]
    NonFiniteDeltaValue {
        /// Tag identifier in the rejected delta.
        tag_id: u32,
    },

    /// Core domain error (for example, invalid quality wire byte).
    #[error("core error: {0}")]
    Core(#[from] scadar_core::CoreError),

    /// SVG binding references a tag not declared in the `TagCatalogConfig`.
    #[error("SVG element references unknown tag '{tag_name}'")]
    UnknownTagBinding {
        /// Missing symbolic tag name.
        tag_name: String,
    },

    /// SVG `data-bind` attribute specifies an unsupported binding mode.
    #[error("unsupported SVG data-bind mode '{mode}' on tag '{tag_name}'")]
    UnsupportedBindMode {
        /// Tag name on the element.
        tag_name: String,
        /// Unsupported binding mode.
        mode: String,
    },

    /// SVG `data-bind` or `data-faceplate` appeared without a companion `data-tag`.
    #[error("SVG element declares '{attribute}' without a companion data-tag attribute")]
    MissingCompanionTag {
        /// Attribute that lacked a companion `data-tag`.
        attribute: String,
    },

    /// SVG `data-faceplate` disagrees with the catalog tag's declared faceplate template.
    #[error(
        "SVG data-faceplate '{found}' on tag '{tag_name}' does not match catalog faceplate '{expected}'"
    )]
    FaceplateMismatch {
        /// Tag name on the element.
        tag_name: String,
        /// Catalog-declared faceplate template.
        expected: String,
        /// SVG-declared faceplate template.
        found: String,
    },

    /// Malformed SVG tag syntax (for example, unterminated attribute quote).
    #[error("malformed SVG syntax: {0}")]
    MalformedSvg(String),

    /// SVG document holds active content or another construct refused for browsers.
    #[error("unsafe SVG refused: {reason}")]
    UnsafeSvg {
        /// What was refused and where.
        reason: String,
    },

    /// Mimic or sprite sheet requested a symbol ID not present in the `symblr` registry.
    #[error("unknown symblr symbol '{symbol_id}'")]
    UnknownSymbol {
        /// Missing canonical symbol identifier.
        symbol_id: String,
    },

    /// Symbol card in the `symblr` registry failed validation.
    #[error("invalid symblr symbol '{symbol_id}': {reason}")]
    InvalidSymbol {
        /// Invalid canonical symbol identifier.
        symbol_id: String,
        /// Validation error reason.
        reason: String,
    },

    /// Mimic layout specification failed validation.
    #[error("invalid mimic specification: {0}")]
    InvalidMimicSpec(String),

    /// Fan-out tick interval was outside the supported range.
    #[error("invalid fan-out tick interval {tick_ms} ms: must be within {min}..={max} ms")]
    InvalidTickInterval {
        /// Requested interval in milliseconds.
        tick_ms: u32,
        /// Minimum accepted interval in milliseconds.
        min: u32,
        /// Maximum accepted interval in milliseconds.
        max: u32,
    },

    /// Fan-out operation referenced a client that is not registered.
    #[error("unknown fan-out client {client_id}")]
    UnknownClient {
        /// Raw identifier of the missing client.
        client_id: u64,
    },

    /// Fan-out client identifier space was exhausted.
    #[error("fan-out client id space exhausted")]
    ClientIdOverflow,
}
