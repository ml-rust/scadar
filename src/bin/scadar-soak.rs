//! Real-time soak runner for `scadar`.
//!
//! `scadar-soak run` starts `scadar-sim` and one standalone `scadar run` node on loopback,
//! applies a rotating fault schedule through public interfaces, samples node resources and
//! metrics into a JSON Lines file, and writes a report judged against leak, record-loss,
//! alarm-latency, stability, and recovery thresholds. Ctrl+C stops early and still reports.
//! Exits `0` only when every evaluated check passed.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use scadar::{SoakOptions, SoakReport, Thresholds, parse_duration, run_soak};

const USAGE: &str = "usage: scadar-soak run [--duration D] [--workdir DIR] [--report PATH]
                       [--samples PATH] [--sample-every D] [--fault-every D]
                       [--scadar PATH] [--sim PATH]
  --duration      run length, such as 90s, 10m, 72h (default: 72h)
  --workdir       directory for configs, database, samples, and logs (default: ./soak-work);
                  each run uses a new soak-<ms> subdirectory
  --report        write the JSON report here (it is also printed)
  --samples       write JSON Lines samples here (default: samples.jsonl in the run directory)
  --sample-every  sampling period (default: 60s)
  --fault-every   fault slot period (default: 10m)
  --scadar        scadar binary under test (default: next to scadar-soak)
  --sim           scadar-sim binary used as the PLC (default: next to scadar-soak)
Thresholds: RSS slope < 1 MiB/h after a 1 h warm-up (judged on at least 1 h after it),
fd and thread spread after warm-up <= 8 and <= 6, alarm latency p99 < 1 s, no lost critical
records, no node exit or restart, every fault recovered. Ctrl+C stops early and reports.
Exit status: 0 when all evaluated checks pass, 1 when one fails, 2 on a usage or setup error.";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Cli {
    duration: Option<Duration>,
    workdir: Option<PathBuf>,
    report: Option<PathBuf>,
    samples: Option<PathBuf>,
    sample_every: Option<Duration>,
    fault_every: Option<Duration>,
    scadar: Option<PathBuf>,
    sim: Option<PathBuf>,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<Cli>, String> {
    let mut iter = args.into_iter();
    match iter.next().as_deref() {
        Some("run") => {}
        Some("-h" | "--help") | None => return Ok(None),
        Some(other) => return Err(format!("unknown command '{other}'\n{USAGE}")),
    }
    let mut cli = Cli::default();
    while let Some(arg) = iter.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok(None);
        }
        let mut value = || {
            iter.next()
                .ok_or_else(|| format!("missing value for {arg}\n{USAGE}"))
        };
        let duration = |text: String| parse_duration(&text).map_err(|e| e.to_string());
        match arg.as_str() {
            "--duration" => cli.duration = Some(duration(value()?)?),
            "--sample-every" => cli.sample_every = Some(duration(value()?)?),
            "--fault-every" => cli.fault_every = Some(duration(value()?)?),
            "--workdir" => cli.workdir = Some(value()?.into()),
            "--report" => cli.report = Some(value()?.into()),
            "--samples" => cli.samples = Some(value()?.into()),
            "--scadar" => cli.scadar = Some(value()?.into()),
            "--sim" => cli.sim = Some(value()?.into()),
            other => return Err(format!("unknown argument '{other}'\n{USAGE}")),
        }
    }
    Ok(Some(cli))
}

/// `name` (with the platform suffix) next to the running executable.
fn sibling(name: &str) -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    Some(
        exe.parent()?
            .join(format!("{name}{}", env::consts::EXE_SUFFIX)),
    )
}

fn write_file(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create '{}': {e}", parent.display()))?;
    }
    fs::write(path, contents).map_err(|e| format!("cannot write '{}': {e}", path.display()))
}

fn summary(report: &SoakReport) {
    for c in &report.checks {
        let verdict = match (c.evaluated, c.passed) {
            (false, _) => "SKIP",
            (true, true) => "PASS",
            (true, false) => "FAIL",
        };
        eprintln!(
            "{verdict} {}: {} (threshold: {})",
            c.name, c.observed, c.threshold
        );
    }
}

fn run(cli: Cli) -> Result<bool, String> {
    let required = |given: Option<PathBuf>, name: &str| {
        given
            .or_else(|| sibling(name))
            .ok_or_else(|| format!("cannot locate {name}; pass its path\n{USAGE}"))
    };
    let opts = SoakOptions {
        scadar: required(cli.scadar, "scadar")?,
        sim: required(cli.sim, "scadar-sim")?,
        workdir: cli.workdir.unwrap_or_else(|| PathBuf::from("soak-work")),
        duration: cli.duration.unwrap_or(Duration::from_secs(72 * 3_600)),
        sample_every: cli.sample_every.unwrap_or(Duration::from_secs(60)),
        fault_every: cli.fault_every.unwrap_or(Duration::from_secs(600)),
        samples: cli.samples,
        thresholds: Thresholds::default(),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let on_signal = Arc::clone(&stop);
    if let Err(e) = ctrlc::set_handler(move || on_signal.store(true, Ordering::Release)) {
        eprintln!("scadar-soak: warning: cannot install the Ctrl+C handler ({e})");
    }
    let report = run_soak(&opts, &stop).map_err(|e| e.to_string())?;
    let json = report.to_json()?;
    if let Some(path) = &cli.report {
        write_file(path, &json)?;
    }
    println!("{json}");
    summary(&report);
    Ok(report.passed)
}

fn main() -> ExitCode {
    let cli = match parse_args(env::args().skip(1)) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(msg) => {
            eprintln!("scadar-soak: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_run_flags() -> Result<(), String> {
        let cli = parse_args(args(&[
            "run",
            "--duration",
            "72h",
            "--workdir",
            "w",
            "--report",
            "soak.json",
            "--sample-every",
            "60s",
            "--fault-every",
            "10m",
        ]))?
        .ok_or("expected options")?;
        assert_eq!(cli.duration, Some(Duration::from_secs(72 * 3_600)));
        assert_eq!(cli.sample_every, Some(Duration::from_secs(60)));
        assert_eq!(cli.fault_every, Some(Duration::from_secs(600)));
        assert_eq!(cli.workdir, Some(PathBuf::from("w")));
        assert_eq!(cli.report, Some(PathBuf::from("soak.json")));
        Ok(())
    }

    #[test]
    fn refuses_bad_input() -> Result<(), String> {
        assert!(parse_args(args(&[]))?.is_none());
        assert!(parse_args(args(&["run", "--help"]))?.is_none());
        assert!(parse_args(args(&["soak"])).is_err());
        assert!(parse_args(args(&["run", "--duration"])).is_err());
        assert!(parse_args(args(&["run", "--duration", "5x"])).is_err());
        assert!(parse_args(args(&["run", "--bogus"])).is_err());
        Ok(())
    }
}
