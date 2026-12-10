//! Soak orchestration: start the bench, sample and inject faults until the planned length or
//! a stop request, stop the node cleanly, verify its database, and judge the report.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use scadar_worm::Ed25519SoftwareSigner;

use super::error::SoakError;
use super::ledger::Ctx;
use super::options::SoakOptions;
use super::probe::PROC_SUPPORTED;
use super::report::{Evidence, SoakReport, judge, percentile};
use super::sample::{SoakSample, take};
use super::verify::verify_store;
use crate::fat::bench::Secrets;
use crate::fat::process::{ensure_dir, now_ms};
use crate::fat::suite::{FatOptions, standalone};

/// Longest wait for the node to stop cleanly after stdin closes.
const STOP_GRACE: Duration = Duration::from_secs(30);
/// Consecutive unreadable samples after which the node is taken as gone.
const MAX_UNREADABLE: u32 = 3;
/// Longest sleep between loop iterations, bounding stop and schedule response.
const IDLE: Duration = Duration::from_millis(200);

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Appends samples as JSON Lines, flushed after each one.
struct SampleSink(BufWriter<File>);

impl SampleSink {
    fn write(&mut self, s: &SoakSample) -> Result<(), SoakError> {
        let line = serde_json::to_string(s).map_err(|e| SoakError::Report(e.to_string()))?;
        writeln!(self.0, "{line}")
            .and_then(|()| self.0.flush())
            .map_err(|e| SoakError::io("write a sample", e))
    }
}

fn validate(opts: &SoakOptions) -> Result<(), SoakError> {
    for (flag, path) in [("--scadar", &opts.scadar), ("--sim", &opts.sim)] {
        if !path.is_file() {
            return Err(SoakError::InvalidArgument(format!(
                "{flag} {} is not a file",
                path.display()
            )));
        }
    }
    if opts.sample_every.is_zero() || opts.fault_every.is_zero() || opts.duration.is_zero() {
        return Err(SoakError::InvalidArgument(
            "durations must be positive".to_owned(),
        ));
    }
    Ok(())
}

/// Run a soak as described by `opts` until its duration passes or `stop` is set.
///
/// Every child is stopped and reaped before this returns. Thresholds that fail are failed
/// checks in the report, not errors.
///
/// # Errors
///
/// [`SoakError`] when an argument is invalid, the bench does not start, or the samples
/// file cannot be written.
pub fn run_soak(opts: &SoakOptions, stop: &AtomicBool) -> Result<SoakReport, SoakError> {
    validate(opts)?;
    let run_dir = opts.workdir.join(format!("soak-{}", now_ms()));
    ensure_dir(&run_dir)?;
    let samples_path = opts
        .samples
        .clone()
        .unwrap_or_else(|| run_dir.join("samples.jsonl"));
    let file = File::create(&samples_path)
        .map_err(|e| SoakError::io(format!("create {}", samples_path.display()), e))?;
    let mut sink = SampleSink(BufWriter::new(file));
    let fat = FatOptions {
        scadar: opts.scadar.clone(),
        sim: opts.sim.clone(),
        verify: None,
        workdir: run_dir.clone(),
    };
    let secrets = Secrets::generate()?;
    let (sim, mut node) = standalone(&fat, &secrets)?;
    let first_pid = node.proc.pid();
    let mut samples = Vec::new();
    let mut stability = Vec::new();
    let (tss, excursions, faults, ran_ms) = {
        let mut ctx = Ctx::new(&sim.link, &node, &secrets);
        let mut next_sample = 0_u64;
        let mut next_fault = ms(opts.fault_every);
        let mut slot = 0_usize;
        let mut unreadable = 0_u32;
        let planned = ms(opts.duration);
        loop {
            let t = ctx.t_ms();
            if t >= planned || stop.load(Ordering::Acquire) {
                break;
            }
            if t >= next_sample {
                let s = take(ctx.node, t);
                if s.pid != first_pid {
                    stability.push(format!(
                        "node pid changed from {first_pid:?} to {:?} at {t} ms",
                        s.pid
                    ));
                }
                if let Some(e) = &s.metrics_error {
                    stability.push(format!("metrics unreadable at {t} ms: {e}"));
                    unreadable = unreadable.saturating_add(1);
                } else {
                    unreadable = 0;
                }
                sink.write(&s)?;
                samples.push(s);
                if unreadable >= MAX_UNREADABLE {
                    break;
                }
                // A value the node never shows is counted lost by the store check.
                let _ = ctx.write_tss();
                next_sample = next_sample.saturating_add(ms(opts.sample_every)).max(t);
            }
            if t >= next_fault {
                ctx.slot(slot);
                slot = slot.saturating_add(1);
                next_fault = next_fault
                    .saturating_add(ms(opts.fault_every))
                    .max(ctx.t_ms());
            }
            let wake = next_sample.min(next_fault).min(planned);
            thread::sleep(Duration::from_millis(wake.saturating_sub(ctx.t_ms())).min(IDLE));
        }
        let t = ctx.t_ms();
        let last = take(ctx.node, t);
        sink.write(&last)?;
        samples.push(last);
        (ctx.tss, ctx.excursions, ctx.faults, t)
    };
    let interrupted = stop.load(Ordering::Acquire);
    let exited_early = node.proc.exited();
    let stopped = Instant::now();
    let status = node.proc.stop(STOP_GRACE);
    drop(sim);
    match exited_early {
        // Ctrl+C reaches the node too; a clean exit then is the requested stop.
        Some(s) if interrupted && s.success() => {}
        Some(s) => stability.push(format!("node exited during the run with {s}")),
        None => {}
    }
    let node_exit = match status {
        Some(s) if s.success() => format!("exit 0 after {} ms", stopped.elapsed().as_millis()),
        Some(s) => {
            stability.push(format!("node stopped with {s}"));
            s.to_string()
        }
        None => {
            stability.push("node exit status unknown".to_owned());
            "unknown".to_owned()
        }
    };
    let seed = secrets.seed()?;
    let signer = Ed25519SoftwareSigner::from_seed(node.spec.kid(), seed);
    let store =
        verify_store(&node.db_path(), &signer, &excursions, &tss).map_err(SoakError::Report)?;
    if status.is_some_and(|s| s.success())
        && store.last_event.as_deref() != Some(scadar_server::SERVER_STOP)
    {
        stability.push(format!(
            "last stored record is {:?}, not a clean stop",
            store.last_event
        ));
    }
    let warmup = opts.thresholds.warmup_for(opts.duration);
    let (checks, slope, fd_spread, thread_spread) = judge(&Evidence {
        th: &opts.thresholds,
        warmup,
        samples: &samples,
        store: &store,
        faults: &faults,
        stability,
        supported: PROC_SUPPORTED,
    });
    let lat = &store.latencies_ms;
    Ok(SoakReport {
        generated_at_ms: now_ms(),
        run_dir: run_dir.display().to_string(),
        samples_path: samples_path.display().to_string(),
        planned_ms: ms(opts.duration),
        ran_ms,
        interrupted,
        warmup_ms: ms(warmup),
        os: std::env::consts::OS.to_owned(),
        proc_metrics_supported: PROC_SUPPORTED,
        sample_count: samples.len(),
        node_exit,
        rss_slope_kib_per_hour: slope,
        fd_spread,
        thread_spread,
        alarm_latencies: lat.len(),
        alarm_latency_p50_ms: percentile(lat, 50),
        alarm_latency_p99_ms: percentile(lat, 99),
        alarm_latency_max_ms: lat.iter().max().copied(),
        audit_records: store.audit_records,
        compliance_written: store.compliance_written,
        compliance_lost: store.compliance_lost,
        passed: checks.iter().all(|c| c.passed || !c.evaluated),
        checks,
        faults,
    })
}
