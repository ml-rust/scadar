//! Soak report: resource trends, record integrity, alarm latency, stability, and fault
//! recovery, each judged against [`Thresholds`].

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::ledger::FaultRecord;
use super::options::Thresholds;
use super::sample::SoakSample;
use super::verify::StoreVerdict;

/// One judged threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakCheck {
    /// Check name.
    pub name: String,
    /// Threshold in words.
    pub threshold: String,
    /// What was observed.
    pub observed: String,
    /// False when the run could not judge it (too short, or unsupported on this OS).
    pub evaluated: bool,
    /// True when evaluated and within the threshold.
    pub passed: bool,
}

/// Final soak report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoakReport {
    /// Report time, Unix ms.
    pub generated_at_ms: i64,
    /// Run directory with configs, database, and logs.
    pub run_dir: String,
    /// JSON Lines samples file.
    pub samples_path: String,
    /// Planned run length, ms.
    pub planned_ms: u64,
    /// Actual run length, ms.
    pub ran_ms: u64,
    /// True when stopped early by Ctrl+C.
    pub interrupted: bool,
    /// Warm-up excluded from the leak checks, ms.
    pub warmup_ms: u64,
    /// Operating system.
    pub os: String,
    /// Whether RSS, fd, and thread counts can be read on this OS.
    pub proc_metrics_supported: bool,
    /// Samples taken.
    pub sample_count: usize,
    /// Node exit status after the stop request, or why it is unknown.
    pub node_exit: String,
    /// RSS slope after warm-up, KiB per hour.
    pub rss_slope_kib_per_hour: Option<f64>,
    /// Open fd spread (max - min) after warm-up.
    pub fd_spread: Option<u64>,
    /// Thread spread (max - min) after warm-up.
    pub thread_spread: Option<u64>,
    /// Alarm latencies measured.
    pub alarm_latencies: usize,
    /// Alarm latency p50, ms.
    pub alarm_latency_p50_ms: Option<u64>,
    /// Alarm latency p99, ms.
    pub alarm_latency_p99_ms: Option<u64>,
    /// Alarm latency max, ms.
    pub alarm_latency_max_ms: Option<u64>,
    /// Stored audit records.
    pub audit_records: u64,
    /// Compliance values forced at the simulator.
    pub compliance_written: usize,
    /// Compliance values not stored.
    pub compliance_lost: usize,
    /// Every fault and activity with its outcome.
    pub faults: Vec<FaultRecord>,
    /// Judged thresholds.
    pub checks: Vec<SoakCheck>,
    /// True when every evaluated check passed.
    pub passed: bool,
}

impl SoakReport {
    /// Pretty JSON.
    ///
    /// # Errors
    ///
    /// The serializer's error text.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Least-squares slope of `(t_ms, kib)` points in KiB per hour; `None` below 3 points.
pub(super) fn slope_per_hour(points: &[(u64, u64)]) -> Option<f64> {
    let pts: Vec<(f64, f64)> = points
        .iter()
        .filter_map(|&(t, v)| {
            Some((
                f64::from(u32::try_from(t / 1_000).ok()?) / 3_600.0,
                f64::from(u32::try_from(v).ok()?),
            ))
        })
        .collect();
    if pts.len() < 3 {
        return None;
    }
    let n = f64::from(u32::try_from(pts.len()).ok()?);
    let mx = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let my = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let sxx: f64 = pts.iter().map(|p| (p.0 - mx).powi(2)).sum();
    let sxy: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
    (sxx > 0.0).then(|| sxy / sxx)
}

/// `max - min` of the values; `None` below 2 values.
pub(super) fn spread(values: &[u64]) -> Option<u64> {
    let (min, max) = (values.iter().min()?, values.iter().max()?);
    (values.len() >= 2).then(|| max.saturating_sub(*min))
}

/// Percentile `p` (0..=100) by nearest rank; `None` when empty.
pub(super) fn percentile(values: &[u64], p: usize) -> Option<u64> {
    let mut v = values.to_vec();
    v.sort_unstable();
    let rank = v.len().saturating_mul(p).div_ceil(100).max(1);
    v.get(rank.saturating_sub(1)).copied()
}

fn check(name: &str, threshold: String, observed: String, verdict: Option<bool>) -> SoakCheck {
    SoakCheck {
        name: name.to_owned(),
        threshold,
        observed,
        evaluated: verdict.is_some(),
        passed: verdict == Some(true),
    }
}

/// Everything the checks judge.
pub(super) struct Evidence<'a> {
    pub(super) th: &'a Thresholds,
    pub(super) warmup: Duration,
    pub(super) samples: &'a [SoakSample],
    pub(super) store: &'a StoreVerdict,
    pub(super) faults: &'a [FaultRecord],
    /// Problems with the node process: exits, restarts, unclean stop.
    pub(super) stability: Vec<String>,
    pub(super) supported: bool,
}

/// Judge `e` into checks plus the derived resource and latency figures.
pub(super) fn judge(e: &Evidence<'_>) -> (Vec<SoakCheck>, Option<f64>, Option<u64>, Option<u64>) {
    let th = e.th;
    let warm: Vec<&SoakSample> = e
        .samples
        .iter()
        .filter(|s| s.t_ms >= ms(e.warmup))
        .collect();
    let rss: Vec<(u64, u64)> = warm
        .iter()
        .filter_map(|s| Some((s.t_ms, s.rss_kib?)))
        .collect();
    let window = rss
        .last()
        .zip(rss.first())
        .map_or(0, |(l, f)| l.0.saturating_sub(f.0));
    let slope = slope_per_hour(&rss);
    let fds = spread(&warm.iter().filter_map(|s| s.fds).collect::<Vec<_>>());
    let threads = spread(&warm.iter().filter_map(|s| s.threads).collect::<Vec<_>>());
    let unsupported = "unsupported on this OS".to_owned();
    let mut checks = Vec::new();
    let limit = f64::from(u32::try_from(th.rss_slope_kib_per_hour).unwrap_or(u32::MAX));
    let long_enough = window >= ms(th.min_slope_window);
    checks.push(check(
        "rss_slope",
        format!(
            "< {} KiB/h after warm-up, over at least {} s",
            th.rss_slope_kib_per_hour,
            th.min_slope_window.as_secs()
        ),
        match (e.supported, slope) {
            (false, _) => unsupported.clone(),
            (true, Some(s)) => format!("{s:.1} KiB/h over {} s after warm-up", window / 1_000),
            (true, None) => "too few samples".to_owned(),
        },
        slope
            .filter(|_| e.supported && long_enough)
            .map(|s| s < limit),
    ));
    for (name, value, max) in [
        ("fd_flat", fds, th.fd_spread),
        ("threads_flat", threads, th.thread_spread),
    ] {
        checks.push(check(
            name,
            format!("max - min <= {max} after warm-up"),
            match (e.supported, value) {
                (false, _) => unsupported.clone(),
                (true, Some(v)) => format!("max - min = {v}"),
                (true, None) => "too few samples".to_owned(),
            },
            value.filter(|_| e.supported).map(|v| v <= max),
        ));
    }
    let lat = &e.store.latencies_ms;
    let p99 = percentile(lat, 99);
    checks.push(check(
        "alarm_latency",
        format!("p99 < {} ms and every excursion alarmed", ms(th.alarm_p99)),
        format!(
            "{} measured, p99 {p99:?} ms, {} excursions without alarm",
            lat.len(),
            e.store.missing_alarms
        ),
        p99.map(|p| p < ms(th.alarm_p99) && e.store.missing_alarms == 0),
    ));
    let s = e.store;
    let sealed = e
        .samples
        .iter()
        .filter_map(|x| x.audit_next_sequence)
        .max()
        .unwrap_or(0);
    let lost_audit = sealed.saturating_sub(s.audit_records);
    checks.push(check(
        "lost_critical_records",
        "0 lost: audit chain contiguous from #0 and verified, every compliance value stored".to_owned(),
        format!(
            "{} audit records stored ({lost_audit} short of the {sealed} seen sealed), chain {}; {}/{} compliance values lost",
            s.audit_records,
            s.chain_error.as_deref().unwrap_or("verified"),
            s.compliance_lost,
            s.compliance_written
        ),
        Some(s.chain_error.is_none() && lost_audit == 0 && s.compliance_lost == 0),
    ));
    checks.push(check(
        "node_stable",
        "never exited or restarted; clean stop".to_owned(),
        if e.stability.is_empty() {
            "stable".to_owned()
        } else {
            e.stability.join("; ")
        },
        Some(e.stability.is_empty()),
    ));
    let failed: Vec<String> = e
        .faults
        .iter()
        .filter(|f| !f.recovered)
        .map(|f| format!("{}@{}ms: {}", f.kind, f.t_ms, f.detail))
        .collect();
    checks.push(check(
        "faults_recovered",
        "every fault and activity recovered within its deadline".to_owned(),
        format!(
            "{}/{} recovered{}",
            e.faults.len().saturating_sub(failed.len()),
            e.faults.len(),
            if failed.is_empty() {
                String::new()
            } else {
                format!("; failed: {}", failed.join(" | "))
            }
        ),
        Some(failed.is_empty()),
    ));
    (checks, slope, fds, threads)
}
