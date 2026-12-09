use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Operator attestation attached to an outgoing or incoming shift handover sign-off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSignOff {
    /// Operator identifier or username.
    pub operator: String,
    /// Sign-off timestamp in Unix milliseconds.
    pub signed_at_ms: i64,
    /// Optional operator handover remarks.
    pub notes: Option<String>,
}

impl OperatorSignOff {
    /// Create and validate a new [`OperatorSignOff`].
    pub fn new(operator: impl Into<String>, signed_at_ms: i64) -> CoreResult<Self> {
        let signoff = Self {
            operator: operator.into(),
            signed_at_ms,
            notes: None,
        };
        signoff.validate()?;
        Ok(signoff)
    }

    /// Attach optional operator notes to this sign-off.
    #[must_use]
    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }

    /// Validate that the operator identifier is non-empty.
    pub fn validate(&self) -> CoreResult<()> {
        if self.operator.trim().is_empty() {
            return Err(CoreError::EmptyField { field: "operator" });
        }
        Ok(())
    }
}
