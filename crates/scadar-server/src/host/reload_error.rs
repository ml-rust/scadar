//! Typed refusals of a configuration reload, mapped to HTTP errors at the API edge.

use thiserror::Error;

use crate::engine::EngineError;
use crate::http::ApiError;

/// Why a reload step was refused; nothing changed in the running node.
#[derive(Debug, Error)]
pub(crate) enum ReloadError {
    /// The new configuration fails the `check-config` checks.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// A change can only take effect at a node restart.
    #[error("requires restart: {0}")]
    RequiresRestart(String),
    /// The new configuration equals the running one.
    #[error("no changes against the running configuration")]
    NoChanges,
    /// No staged configuration has this id, or it expired.
    #[error("staged configuration {id} not found or expired")]
    NotStaged {
        /// Staged id.
        id: u64,
    },
    /// The staging area is full.
    #[error("too many staged configurations; apply one or wait for them to expire")]
    TooManyStaged,
    /// The stager tried to approve their own change.
    #[error("the user who staged a change cannot approve it; a second engineer must")]
    SelfApproval,
    /// A sensitive change lacks its second-engineer approval.
    #[error("sensitive changes need approval by a second engineer before apply")]
    NeedsApproval,
    /// Another reload went live after this one was staged.
    #[error("the running configuration changed since this one was staged; stage it again")]
    Stale,
    /// Nothing to roll back to.
    #[error("no previous configuration to roll back to")]
    NoPrevious,
    /// The engine refused the swap.
    #[error("engine refused the reload: {0}")]
    Engine(#[from] EngineError),
    /// A changed driver could not be rebuilt or started.
    #[error("driver '{id}' cannot restart: {reason}")]
    Driver {
        /// Driver id.
        id: String,
        /// Failure.
        reason: String,
    },
    /// The engine queue is unavailable.
    #[error(transparent)]
    Api(#[from] ApiError),
}

impl From<ReloadError> for ApiError {
    fn from(err: ReloadError) -> Self {
        match err {
            ReloadError::Api(e) => e,
            ReloadError::Invalid(_) | ReloadError::NoChanges => Self::BadRequest(err.to_string()),
            ReloadError::SelfApproval => Self::Forbidden(err.to_string()),
            ReloadError::RequiresRestart(_)
            | ReloadError::NotStaged { .. }
            | ReloadError::TooManyStaged
            | ReloadError::NeedsApproval
            | ReloadError::Stale
            | ReloadError::NoPrevious
            | ReloadError::Engine(_)
            | ReloadError::Driver { .. } => Self::Conflict(err.to_string()),
        }
    }
}
