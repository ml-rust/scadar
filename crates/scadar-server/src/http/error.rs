use scadar_core::CoreError;
use thiserror::Error;

use crate::engine::EngineError;

/// Typed errors raised by the HTTP API and its backend.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// Malformed request or body.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Missing, unknown, or expired session.
    #[error("authentication required")]
    Unauthorized,

    /// The password matched but the account needs a one-time code; the body's `error` is
    /// exactly `mfa_required`, so a client can ask for the code and log in again.
    #[error("mfa_required")]
    MfaRequired,

    /// The session lacks the needed permission.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// No route for the path.
    #[error("not found")]
    NotFound,

    /// The path exists but not for this method.
    #[error("method not allowed")]
    MethodNotAllowed,

    /// The engine refused the request in its current state.
    #[error("conflict: {0}")]
    Conflict(String),

    /// The request was not fully received before the request deadline.
    #[error("request timeout")]
    RequestTimeout,

    /// Request body exceeds the configured limit.
    #[error("request body exceeds {limit} bytes")]
    PayloadTooLarge {
        /// Body limit in bytes.
        limit: usize,
    },

    /// Request line and headers exceed the configured limit.
    #[error("request header exceeds {limit} bytes")]
    HeaderTooLarge {
        /// Header limit in bytes.
        limit: usize,
    },

    /// POST body is not `application/json`.
    #[error("unsupported media type")]
    UnsupportedMediaType,

    /// Too many login attempts.
    #[error("too many requests")]
    TooManyRequests,

    /// The backend is not ready, busy, or timed out.
    #[error("unavailable: {0}")]
    Unavailable(String),

    /// Socket setup failed or the peer closed the connection.
    #[error("io: {0}")]
    Io(String),

    /// A configured limit is out of range.
    #[error("invalid http limit: {0}")]
    InvalidLimits(&'static str),
}

impl ApiError {
    /// HTTP status code and reason phrase for this error.
    #[must_use]
    pub const fn status(&self) -> (u16, &'static str) {
        match self {
            Self::BadRequest(_) => (400, "Bad Request"),
            Self::Unauthorized | Self::MfaRequired => (401, "Unauthorized"),
            Self::Forbidden(_) => (403, "Forbidden"),
            Self::NotFound => (404, "Not Found"),
            Self::MethodNotAllowed => (405, "Method Not Allowed"),
            Self::RequestTimeout => (408, "Request Timeout"),
            Self::Conflict(_) => (409, "Conflict"),
            Self::PayloadTooLarge { .. } => (413, "Payload Too Large"),
            Self::UnsupportedMediaType => (415, "Unsupported Media Type"),
            Self::TooManyRequests => (429, "Too Many Requests"),
            Self::HeaderTooLarge { .. } => (431, "Request Header Fields Too Large"),
            Self::Unavailable(_) => (503, "Service Unavailable"),
            Self::Io(_) | Self::InvalidLimits(_) => (500, "Internal Server Error"),
        }
    }
}

impl From<&EngineError> for ApiError {
    fn from(err: &EngineError) -> Self {
        match err {
            EngineError::Core(CoreError::PermissionDenied { .. }) => {
                Self::Forbidden(err.to_string())
            }
            EngineError::Core(CoreError::RemoteAccountLocked { .. }) => Self::TooManyRequests,
            EngineError::Core(CoreError::AlarmTagNotFound { .. })
            | EngineError::UnknownTagName { .. }
            | EngineError::NotWritable { .. } => Self::BadRequest(err.to_string()),
            _ => Self::Conflict(err.to_string()),
        }
    }
}
