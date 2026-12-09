mod event;
mod format;

#[cfg(test)]
mod tests;

pub use event::{SecurityEvent, SecurityEventKind, SecuritySeverity};
pub use format::{SYSLOG_FACILITY_AUTHPRIV, format_cef, format_rfc5424};
