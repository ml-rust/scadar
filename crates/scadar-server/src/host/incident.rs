//! Incident bundle export from a running node: read-only store connection on the HTTP
//! worker thread, live health snapshot, and the `incident.export` record queued through
//! the engine.

use std::fmt;
use std::path::Path;

use scadar_store::SqliteStore;
use scadar_worm::{Ed25519SoftwareSigner, WormSigner};

use super::health::HealthProbe;
use crate::http::ApiError;
use crate::incident::{
    ExportRequest, ExportedBundle, IncidentContext, IncidentError, LiveView, build_bundle,
};

/// What a running node needs to export incident bundles; the node facts come from the
/// live configuration at export time, so a reload shows in the next bundle.
pub(super) struct IncidentParts {
    pub(super) signer: Ed25519SoftwareSigner,
}

impl fmt::Debug for IncidentParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncidentParts")
            .field("kid", &self.signer.kid())
            .finish_non_exhaustive()
    }
}

impl From<IncidentError> for ApiError {
    fn from(e: IncidentError) -> Self {
        match e {
            IncidentError::BadTime(_)
            | IncidentError::BadWindow { .. }
            | IncidentError::TooManyRecords { .. }
            | IncidentError::ForeignSigner { .. } => Self::BadRequest(e.to_string()),
            _ => Self::Unavailable(e.to_string()),
        }
    }
}

/// Drop the free-text `last_error` from every driver in a serialized health report; the
/// comm state stays.
fn redact_health(health: &mut serde_json::Value) {
    let drivers = health
        .get_mut("drivers")
        .and_then(serde_json::Value::as_array_mut);
    for driver in drivers.into_iter().flatten() {
        if let Some(fields) = driver.as_object_mut() {
            fields.remove("last_error");
        }
    }
    if let Some(peer) = health
        .pointer_mut("/ha/peer")
        .and_then(serde_json::Value::as_object_mut)
    {
        peer.remove("last_error");
    }
}

/// Build a bundle for `actor` over `from_ms..=to_ms` from the store at `db_path`.
pub(super) fn export_live(
    parts: &IncidentParts,
    ctx: &IncidentContext,
    db_path: &Path,
    probe: &HealthProbe,
    actor: &str,
    window: (i64, i64),
    now_ms: i64,
) -> Result<ExportedBundle, ApiError> {
    let report = probe.report();
    let mut health = serde_json::to_value(&report).map_err(|e| ApiError::Io(e.to_string()))?;
    redact_health(&mut health);
    let live = LiveView {
        clock_conditions: report
            .active_conditions
            .iter()
            .filter(|c| c.ends_with(":clock"))
            .cloned()
            .collect(),
        health,
    };
    let store = SqliteStore::open_read_only(db_path).map_err(IncidentError::from)?;
    let request = ExportRequest {
        from_ms: window.0,
        to_ms: window.1,
        actor: actor.to_owned(),
        channel: "api".to_owned(),
        now_ms,
    };
    Ok(build_bundle(
        &store,
        ctx,
        &request,
        &parts.signer,
        Some(&live),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_drops_driver_free_text_and_keeps_comm_state() {
        let mut health = serde_json::json!({
            "ready": true,
            "drivers": [
                { "id": "d1", "comm": "down", "last_error": "connect to 10.0.0.5:502 refused" },
                { "id": "d2", "comm": "up", "last_error": null }
            ]
        });
        redact_health(&mut health);
        let text = health.to_string();
        assert!(!text.contains("last_error"));
        assert!(!text.contains("refused"));
        assert!(text.contains("\"comm\":\"down\""));
        assert!(text.contains("\"ready\":true"));
    }
}
