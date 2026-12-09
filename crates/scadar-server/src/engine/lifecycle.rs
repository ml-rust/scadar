use std::mem;

use serde::Serialize;

use super::error::EngineError;
use super::io::Outputs;
use super::state::Engine;

/// Audit event type sealed by [`super::EngineInput::Startup`].
pub const SERVER_START: &str = "server.start";
/// Audit event type sealed by [`super::EngineInput::Shutdown`].
pub const SERVER_STOP: &str = "server.stop";

/// Reason code on the `sbo.cancel` records sealed by an orderly shutdown.
pub const SHUTDOWN_CANCEL_REASON: &str = "SERVER_SHUTDOWN";

/// Audit event type sealed by [`super::EngineInput::AuditExport`].
pub const AUDIT_EXPORT: &str = "audit.export";

#[derive(Serialize)]
struct ExportPayload<'a> {
    actor: &'a str,
    from_sequence: u64,
    records: u64,
}

#[derive(Serialize)]
struct StartPayload<'a> {
    node_id: &'a str,
    app: &'a str,
    shadow: bool,
}

#[derive(Serialize)]
struct StopPayload<'a> {
    node_id: &'a str,
    reason: &'a str,
    /// Writes granted in the final step and never sent to a driver.
    abandoned_writes: Vec<u64>,
    /// Writes sent to a driver whose result never arrived.
    pending_writes: Vec<u64>,
    /// Selections cancelled by this shutdown, each sealed as `sbo.cancel` before this record.
    cancelled_selections: Vec<CancelledSelection<'a>>,
}

#[derive(Serialize)]
struct CancelledSelection<'a> {
    tag_id: u32,
    command_id: &'a str,
    requester: &'a str,
}

impl Engine {
    /// Seal `server.start` once per engine.
    pub(super) fn on_startup(&mut self, now: i64, out: &mut Outputs) -> Result<(), EngineError> {
        if self.started {
            return Ok(());
        }
        let payload = StartPayload {
            node_id: &self.node_id,
            app: &self.options.app_name,
            shadow: self.shadow,
        };
        self.audit.seal(out, now, SERVER_START, &payload)?;
        self.started = true;
        Ok(())
    }

    /// Seal one `audit.export` record naming who exported which records.
    pub(super) fn on_audit_export(
        &mut self,
        now: i64,
        actor: &str,
        from_sequence: u64,
        records: u64,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let payload = ExportPayload {
            actor,
            from_sequence,
            records,
        };
        self.audit
            .seal(out, now, AUDIT_EXPORT, &payload)
            .map(|_| ())
    }

    /// Withdraw this step's writes, cancel open selections, seal `server.stop` once, and refuse control from now on.
    pub(super) fn on_shutdown(
        &mut self,
        now: i64,
        reason: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        if self.stopping {
            return Ok(());
        }
        self.stopping = true;
        let withdrawn = mem::take(&mut out.driver_writes);
        let abandoned_writes: Vec<u64> = withdrawn.iter().map(|w| w.request_id).collect();
        let pending_writes = self
            .pending
            .keys()
            .copied()
            .filter(|id| !abandoned_writes.contains(id))
            .collect();
        let cancelled = self.sbo.cancel_all(SHUTDOWN_CANCEL_REASON, now);
        for payload in &cancelled {
            self.seal_sbo(now, payload, out)?;
        }
        let cancelled_selections = cancelled
            .iter()
            .map(|p| CancelledSelection {
                tag_id: p.tag_id.0,
                command_id: &p.command_id,
                requester: &p.requester,
            })
            .collect();
        let payload = StopPayload {
            node_id: &self.node_id,
            reason,
            abandoned_writes,
            pending_writes,
            cancelled_selections,
        };
        out.abandoned_writes.extend(withdrawn);
        self.audit.seal(out, now, SERVER_STOP, &payload)?;
        Ok(())
    }
}
