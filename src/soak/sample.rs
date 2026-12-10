//! One periodic soak sample: process resources and node metrics.

use serde::{Deserialize, Serialize};

use super::probe::{parse_metrics, proc_stats};
use crate::fat::bench::NodeProc;
use crate::fat::process::now_ms;

/// One line of the samples file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SoakSample {
    /// Milliseconds since the run started.
    pub t_ms: u64,
    /// Wall-clock time in Unix milliseconds.
    pub at_ms: i64,
    /// Node process id; `None` once it exited.
    pub pid: Option<u32>,
    /// Node resident set size in KiB; `None` where unsupported.
    pub rss_kib: Option<u64>,
    /// Node open file descriptors; `None` where unsupported.
    pub fds: Option<u64>,
    /// Node threads; `None` where unsupported.
    pub threads: Option<u64>,
    /// Critical items in the memory queue.
    pub queue_critical: Option<u64>,
    /// Telemetry items in the memory queue.
    pub queue_telemetry: Option<u64>,
    /// Critical items in the spill.
    pub spill_items: Option<u64>,
    /// Spill file size in bytes.
    pub spill_bytes: Option<u64>,
    /// Failed storage deliveries so far.
    pub storage_failures: Option<u64>,
    /// Engine faults so far.
    pub engine_faults: Option<u64>,
    /// Engine steps so far.
    pub engine_steps: Option<u64>,
    /// Next audit sequence.
    pub audit_next_sequence: Option<u64>,
    /// Live WebSocket subscribers.
    pub ws_subscribers: Option<u64>,
    /// Sessions held by the node.
    pub sessions_active: Option<u64>,
    /// Why `/metrics` could not be read, if it could not.
    pub metrics_error: Option<String>,
}

/// Sample `node` at `t_ms` into the run.
pub(super) fn take(node: &NodeProc, t_ms: u64) -> SoakSample {
    let pid = node.proc.pid();
    let stats = pid.map(proc_stats).unwrap_or_default();
    let mut sample = SoakSample {
        t_ms,
        at_ms: now_ms(),
        pid,
        rss_kib: stats.rss_kib,
        fds: stats.fds,
        threads: stats.threads,
        ..SoakSample::default()
    };
    match node.api.metrics() {
        Ok(text) => {
            let m = parse_metrics(&text);
            let get = |name: &str| m.get(name).copied();
            sample.queue_critical = get("scadar_queue_critical");
            sample.queue_telemetry = get("scadar_queue_telemetry");
            sample.spill_items = get("scadar_spill_items");
            sample.spill_bytes = get("scadar_spill_bytes");
            sample.storage_failures = get("scadar_storage_failures_total");
            sample.engine_faults = get("scadar_engine_faults_total");
            sample.engine_steps = get("scadar_engine_steps_total");
            sample.audit_next_sequence = get("scadar_audit_next_sequence");
            sample.ws_subscribers = get("scadar_ws_subscribers");
            sample.sessions_active = get("scadar_sessions_active");
        }
        Err(e) => sample.metrics_error = Some(e),
    }
    sample
}
