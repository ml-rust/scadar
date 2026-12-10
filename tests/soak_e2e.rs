//! Runs a short real-time soak through the `scadar-soak` command line against the built
//! `scadar` and `scadar-sim` binaries and checks it passes with a complete report.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use scadar::{SoakReport, SoakSample};

type TestResult = Result<(), Box<dyn Error>>;

/// Unique directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let dir = std::env::temp_dir().join(format!("scadar-soak-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn ninety_second_soak_passes_with_a_complete_report() -> TestResult {
    let dir = TempDir::new("e2e")?;
    let report_path = dir.0.join("soak.json");
    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_scadar-soak"))
        .args([
            "run",
            "--duration",
            "90s",
            "--fault-every",
            "15s",
            "--sample-every",
            "5s",
        ])
        .args([
            "--scadar",
            env!("CARGO_BIN_EXE_scadar"),
            "--sim",
            env!("CARGO_BIN_EXE_scadar-sim"),
        ])
        .arg("--workdir")
        .arg(&dir.0)
        .arg("--report")
        .arg(&report_path)
        .output()?;
    let wall = started.elapsed();
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("scadar-soak finished in {wall:?}:\n{stderr}");
    let report: SoakReport = serde_json::from_str(&fs::read_to_string(&report_path)?)?;
    assert_eq!(out.status.code(), Some(0), "report: {}", report.to_json()?);
    assert!(report.passed && !report.interrupted);
    assert_eq!(report.planned_ms, 90_000);
    assert!(report.ran_ms >= 90_000);
    let names: Vec<&str> = report.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "rss_slope",
            "fd_flat",
            "threads_flat",
            "alarm_latency",
            "lost_critical_records",
            "node_stable",
            "faults_recovered"
        ]
    );
    for must in [
        "alarm_latency",
        "lost_critical_records",
        "node_stable",
        "faults_recovered",
    ] {
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == must && c.evaluated && c.passed),
            "{must}"
        );
    }
    // 90 s cannot judge a per-hour slope; it must say so rather than pass or fail it.
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "rss_slope" && !c.evaluated)
    );
    for kind in [
        "alarm_excursion",
        "sbo_write",
        "ws_churn",
        "comm_pause",
        "storage_outage",
        "reset_freeze",
    ] {
        assert!(
            report.faults.iter().any(|f| f.kind == kind && f.recovered),
            "{kind} missing"
        );
    }
    assert!(report.alarm_latencies >= 5 && report.compliance_written >= 18);
    assert_eq!(report.compliance_lost, 0);
    let lines = fs::read_to_string(&report.samples_path)?;
    let samples: Vec<SoakSample> = lines
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(samples.len(), report.sample_count);
    assert!(samples.len() >= 18);
    if cfg!(target_os = "linux") {
        assert!(
            samples
                .iter()
                .all(|s| s.rss_kib.is_some() && s.fds.is_some() && s.threads.is_some())
        );
    }
    assert!(
        samples
            .iter()
            .all(|s| s.metrics_error.is_none() && s.audit_next_sequence.is_some())
    );
    Ok(())
}
