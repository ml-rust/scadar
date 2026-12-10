//! Unit tests of the soak's parsing and judging; the live run is in `tests/soak_e2e.rs`.

use std::time::Duration;

use scadar_core::Quality;

use super::ledger::{FaultRecord, TssWrite};
use super::options::{Thresholds, parse_duration};
use super::probe::{parse_metrics, vm_rss_kib};
use super::report::{Evidence, judge, percentile, slope_per_hour, spread};
use super::sample::SoakSample;
use super::verify::{StoreVerdict, lost_compliance, match_alarms};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn soak_parses_durations() -> TestResult {
    assert_eq!(parse_duration("90s")?, Duration::from_secs(90));
    assert_eq!(parse_duration("10m")?, Duration::from_secs(600));
    assert_eq!(parse_duration("72h")?, Duration::from_secs(72 * 3_600));
    assert_eq!(parse_duration("250ms")?, Duration::from_millis(250));
    assert_eq!(parse_duration("15")?, Duration::from_secs(15));
    for bad in ["", "0s", "h", "5x", "-1s", "99999999999999999999h"] {
        assert!(parse_duration(bad).is_err(), "{bad} accepted");
    }
    Ok(())
}

#[test]
fn soak_fits_slopes_spreads_and_percentiles() -> TestResult {
    let flat: Vec<(u64, u64)> = (0..10).map(|i| (i * 600_000, 50_000)).collect();
    assert_eq!(slope_per_hour(&flat), Some(0.0));
    // 2 MiB per hour.
    let rising: Vec<(u64, u64)> = (0..10)
        .map(|i| (i * 1_800_000, 10_000 + i * 1_024))
        .collect();
    let s = slope_per_hour(&rising).ok_or("no slope")?;
    assert!((s - 2_048.0).abs() < 1e-6, "{s}");
    assert_eq!(slope_per_hour(&rising[..2]), None);
    assert_eq!(spread(&[5, 9, 7]), Some(4));
    assert_eq!(spread(&[5]), None);
    let v: Vec<u64> = (1..=100).collect();
    assert_eq!(percentile(&v, 99), Some(99));
    assert_eq!(percentile(&v, 50), Some(50));
    assert_eq!(percentile(&[], 99), None);
    Ok(())
}

#[test]
fn soak_reads_proc_status_and_metrics() {
    let status = "Name:\tscadar\nVmPeak:\t  9000 kB\nVmRSS:\t   12345 kB\nThreads:\t9\n";
    assert_eq!(vm_rss_kib(status), Some(12_345));
    assert_eq!(vm_rss_kib("Name: x\n"), None);
    let m = parse_metrics(
        "# HELP x\n# TYPE x gauge\nscadar_spill_items 3\nscadar_driver_comm_state{driver=\"plc-1\"} 1\nbad line\n",
    );
    assert_eq!(m.get("scadar_spill_items"), Some(&3));
    assert_eq!(
        m.get("scadar_driver_comm_state{driver=\"plc-1\"}"),
        Some(&1)
    );
    assert_eq!(m.len(), 2);
}

#[test]
fn soak_matches_alarms_and_compliance_rows() {
    let lat = match_alarms(&[1_000, 5_000, 9_000], &[1_300, 9_100, 9_200]);
    assert_eq!(lat, vec![Some(300), None, Some(100)]);
    let writes = [
        TssWrite {
            register: 101,
            at_ms: 1_000,
            confirmed: true,
        },
        TssWrite {
            register: 102,
            at_ms: 2_000,
            confirmed: true,
        },
        TssWrite {
            register: 103,
            at_ms: 3_000,
            confirmed: false,
        },
    ];
    let rows = [
        (1_050, 10.1, Quality::Good),
        (2_050, 10.2, Quality::Good),
        (3_050, 10.3, Quality::Good),
    ];
    assert_eq!(lost_compliance(&writes, &rows), 1);
    assert_eq!(lost_compliance(&writes[..2], &rows), 0);
    assert_eq!(lost_compliance(&writes[..2], &rows[..1]), 1);
}

fn sample(t_ms: u64, rss: u64, fds: u64) -> SoakSample {
    SoakSample {
        t_ms,
        rss_kib: Some(rss),
        fds: Some(fds),
        threads: Some(12),
        audit_next_sequence: Some(10),
        ..SoakSample::default()
    }
}

#[test]
fn soak_judges_short_runs_without_inventing_a_slope_verdict() {
    let th = Thresholds::default();
    let samples: Vec<SoakSample> = (0..20)
        .map(|i| sample(i * 5_000, 40_000 + i * 100, 30))
        .collect();
    let store = StoreVerdict {
        audit_records: 10,
        latencies_ms: vec![200, 300],
        compliance_written: 5,
        ..StoreVerdict::default()
    };
    let faults = [FaultRecord {
        kind: "comm_pause".to_owned(),
        t_ms: 1,
        recovered: true,
        recovery_ms: Some(5),
        detail: String::new(),
    }];
    let (checks, slope, fds, _) = judge(&Evidence {
        th: &th,
        warmup: th.warmup_for(Duration::from_secs(100)),
        samples: &samples,
        store: &store,
        faults: &faults,
        stability: Vec::new(),
        supported: true,
    });
    let get = |n: &str| checks.iter().find(|c| c.name == n).cloned();
    let rss = get("rss_slope");
    assert!(slope.is_some_and(|s| s > 1_024.0));
    assert!(
        rss.is_some_and(|c| !c.evaluated && !c.passed),
        "short window must not be judged"
    );
    assert_eq!(fds, Some(0));
    for name in [
        "fd_flat",
        "threads_flat",
        "alarm_latency",
        "lost_critical_records",
        "node_stable",
        "faults_recovered",
    ] {
        assert!(
            get(name).is_some_and(|c| c.evaluated && c.passed),
            "{name}: {checks:?}"
        );
    }
    let short = StoreVerdict {
        audit_records: 9,
        ..store
    };
    let (checks, ..) = judge(&Evidence {
        th: &th,
        warmup: Duration::ZERO,
        samples: &samples,
        store: &short,
        faults: &faults,
        stability: vec!["node exited".to_owned()],
        supported: false,
    });
    let failed: Vec<&str> = checks
        .iter()
        .filter(|c| c.evaluated && !c.passed)
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(failed, vec!["lost_critical_records", "node_stable"]);
    assert!(
        checks
            .iter()
            .filter(|c| c.name.ends_with("_flat"))
            .all(|c| !c.evaluated)
    );
}
