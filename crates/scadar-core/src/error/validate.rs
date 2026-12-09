use super::core::{CoreError, CoreResult};

/// Reject blank `value` with [`CoreError::EmptyField`] naming `field`.
pub(crate) fn require_non_empty(value: &str, field: &'static str) -> CoreResult<()> {
    if value.trim().is_empty() {
        return Err(CoreError::EmptyField { field });
    }
    Ok(())
}
