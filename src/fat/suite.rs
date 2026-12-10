//! FAT suite orchestration: bench setup, per-check deadlines, and the report.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::bench::{NodeProc, Secrets, SimProc, start_nodes, start_sim};
use super::checks_alarms::{fat_02_alarm_cycle, fat_06_comm_loss};
use super::checks_audit::{bundle_dir, fat_03_audit_export, fat_07_spill_replay};
use super::checks_control::{fat_04_failover, fat_05_sbo_setpoint};
use super::checks_values::{fat_01_value_end_to_end, fat_08_ws_equals_cvt};
use super::config::NodeSpec;
use super::error::FatError;
use super::process::{Deadline, elapsed_ms, ensure_dir, now_ms};
use super::report::{FatCheckResult, FatReport};

/// Deadline of an ordinary check.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// Deadline of FAT-07: the store's busy wait comes before its first failure.
const SPILL_TIMEOUT: Duration = Duration::from_secs(45);
/// Deadline of FAT-04, which starts its own simulator and pair.
const FAILOVER_TIMEOUT: Duration = Duration::from_secs(60);

/// Identifier and title of every check.
pub const FAT_CHECKS: [(&str, &str); 8] = [
    (
        "FAT-01",
        "Value end to end: PLC register to CVT and WebSocket",
    ),
    ("FAT-02", "Alarm raise, acknowledge, and clear"),
    (
        "FAT-03",
        "Audit export, offline verification, and tamper detection",
    ),
    ("FAT-04", "Pair failover and stale-term fencing at the PLC"),
    ("FAT-05", "Select-before-operate setpoint with readback"),
    ("FAT-06", "Communications loss and recovery"),
    ("FAT-07", "Storage outage, spill, and replay"),
    ("FAT-08", "WebSocket deltas equal the CVT after a burst"),
];

/// Inputs of one FAT run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatOptions {
    /// `scadar` binary under test.
    pub scadar: PathBuf,
    /// `scadar-sim` binary used as the PLC.
    pub sim: PathBuf,
    /// Optional `scadar-verify` binary; FAT-03 also runs it when set.
    pub verify: Option<PathBuf>,
    /// Directory for generated files; each run uses a fresh `run-<ms>` subdirectory.
    pub workdir: PathBuf,
}

fn name_of(id: &str) -> String {
    FAT_CHECKS
        .iter()
        .find(|(i, _)| *i == id)
        .map_or_else(|| id.to_owned(), |(_, n)| (*n).to_owned())
}

fn timed(
    id: &str,
    timeout: Duration,
    check: impl FnOnce(Deadline) -> Result<String, String>,
) -> FatCheckResult {
    let start = Instant::now();
    let outcome = check(Deadline::after(timeout));
    let (passed, evidence) = match outcome {
        Ok(e) => (true, e),
        Err(e) => (false, e),
    };
    FatCheckResult {
        id: id.to_owned(),
        name: name_of(id),
        passed,
        duration_ms: elapsed_ms(start),
        evidence,
    }
}

fn failed(id: &str, evidence: String) -> FatCheckResult {
    FatCheckResult {
        id: id.to_owned(),
        name: name_of(id),
        passed: false,
        duration_ms: 0,
        evidence,
    }
}

/// Standalone bench: one simulator and one node.
pub(crate) fn standalone(
    opts: &FatOptions,
    secrets: &Secrets,
) -> Result<(SimProc, NodeProc), FatError> {
    let sim = start_sim(opts, "sim", false)?;
    let sim_port = sim.link.modbus.port();
    let mut nodes = start_nodes(opts, secrets, &["fat-node-s"], |ports| {
        ports
            .first()
            .map(|&http_port| NodeSpec {
                id: "fat-node-s".to_owned(),
                http_port,
                sim_port,
                peer: None,
            })
            .into_iter()
            .collect()
    })?;
    let node = nodes.pop().ok_or_else(|| FatError::NotReady {
        what: "fat-node-s".to_owned(),
        detail: "no node started".to_owned(),
    })?;
    Ok((sim, node))
}

fn standalone_checks(opts: &FatOptions, secrets: &Secrets, run_dir: &Path) -> Vec<FatCheckResult> {
    let ids = [
        "FAT-01", "FAT-02", "FAT-03", "FAT-05", "FAT-06", "FAT-07", "FAT-08",
    ];
    let seed = match secrets.seed() {
        Ok(seed) => seed,
        Err(e) => return ids.iter().map(|id| failed(id, e.to_string())).collect(),
    };
    let (sim, node) = match standalone(opts, secrets) {
        Ok(bench) => bench,
        Err(e) => {
            let why = format!("bench did not start: {e}");
            return ids.iter().map(|id| failed(id, why.clone())).collect();
        }
    };
    let link = &sim.link;
    let node = &node;
    let verifier = opts.verify.as_deref();
    vec![
        timed("FAT-01", CHECK_TIMEOUT, |d| {
            fat_01_value_end_to_end(link, node, d)
        }),
        timed("FAT-02", CHECK_TIMEOUT, |d| {
            fat_02_alarm_cycle(link, node, d)
        }),
        timed("FAT-03", CHECK_TIMEOUT, |_| {
            fat_03_audit_export(node, seed, &bundle_dir(run_dir), verifier)
        }),
        timed("FAT-05", CHECK_TIMEOUT, |d| {
            fat_05_sbo_setpoint(link, node, d)
        }),
        timed("FAT-06", CHECK_TIMEOUT, |d| fat_06_comm_loss(link, node, d)),
        timed("FAT-07", SPILL_TIMEOUT, |d| {
            fat_07_spill_replay(link, node, seed, d)
        }),
        timed("FAT-08", CHECK_TIMEOUT, |d| {
            fat_08_ws_equals_cvt(link, node, d)
        }),
    ]
}

/// Run `FAT-01`..`FAT-08` against the `scadar` and `scadar-sim` binaries in `opts`.
///
/// Every child runs on loopback ports and is stopped before this returns. A check that
/// fails, or whose bench could not start, is a failed entry in the report.
///
/// # Errors
///
/// [`FatError::InvalidArgument`] when a binary is missing and [`FatError::Io`] when the
/// work directory cannot be created.
pub fn run_fat(opts: &FatOptions) -> Result<FatReport, FatError> {
    for (flag, path) in [("--scadar", &opts.scadar), ("--sim", &opts.sim)] {
        if !path.is_file() {
            return Err(FatError::InvalidArgument(format!(
                "{flag} {} is not a file",
                path.display()
            )));
        }
    }
    let generated_at_ms = now_ms();
    let run_dir = opts.workdir.join(format!("run-{generated_at_ms}"));
    ensure_dir(&run_dir)?;
    let run = FatOptions {
        workdir: run_dir.clone(),
        ..opts.clone()
    };
    let secrets = Secrets::generate()?;
    let mut checks = standalone_checks(&run, &secrets, &run_dir);
    checks.push(timed("FAT-04", FAILOVER_TIMEOUT, |d| {
        fat_04_failover(&run, &secrets, d)
    }));
    Ok(FatReport::new(
        generated_at_ms,
        opts.scadar.display().to_string(),
        opts.sim.display().to_string(),
        run_dir.display().to_string(),
        checks,
    ))
}
