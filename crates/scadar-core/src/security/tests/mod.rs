use crate::error::{CoreError, CoreResult};
use crate::siem::{SecurityEvent, SecurityEventKind, SecuritySeverity};

mod aggregator;
mod burst;
mod certwatch;
mod config;
mod timesync;

fn some<T>(value: Option<T>) -> CoreResult<T> {
    value.ok_or_else(|| CoreError::InvalidSecurityConfig {
        reason: "expected a value".to_owned(),
    })
}

fn event(kind: SecurityEventKind, actor: &str, peer: &str, ts: i64) -> SecurityEvent {
    SecurityEvent::new(
        kind,
        SecuritySeverity::Warning,
        ts,
        "host",
        "app",
        actor,
        "msg",
    )
    .with_detail("peer", peer)
}
