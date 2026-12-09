mod core;
mod validate;

pub use core::{CoreError, CoreResult};
pub(crate) use validate::require_non_empty;
