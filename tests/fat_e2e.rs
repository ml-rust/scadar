//! Runs the whole FAT suite against the built `scadar` and `scadar-sim` binaries, through the
//! library API and through the `scadar-fat` command line.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use scadar::{FAT_CHECKS, FatOptions, FatReport, run_fat};

type TestResult = Result<(), Box<dyn Error>>;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Unique directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("scadar-fat-{label}-{}-{n}", std::process::id()));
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

fn options(workdir: PathBuf) -> FatOptions {
    FatOptions {
        scadar: PathBuf::from(env!("CARGO_BIN_EXE_scadar")),
        sim: PathBuf::from(env!("CARGO_BIN_EXE_scadar-sim")),
        verify: Some(PathBuf::from(env!("CARGO_BIN_EXE_scadar-verify"))),
        workdir,
    }
}

#[test]
fn all_eight_checks_pass_against_the_real_binaries() -> TestResult {
    let dir = TempDir::new("suite")?;
    let report = run_fat(&options(dir.0.clone()))?;
    let failures: Vec<String> = report
        .checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| format!("{}: {}", c.id, c.evidence))
        .collect();
    assert!(failures.is_empty(), "failed checks: {failures:#?}");
    assert!(report.all_passed);
    assert_eq!(
        report
            .checks
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        FAT_CHECKS.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert_eq!(report.passed_checks, 8);
    let back: FatReport = serde_json::from_str(&report.to_json()?)?;
    assert_eq!(back, report);
    Ok(())
}

#[test]
fn cli_refuses_missing_binaries_and_old_flags() -> TestResult {
    let dir = TempDir::new("cli")?;
    let bin = env!("CARGO_BIN_EXE_scadar-fat");
    let missing = dir.0.join("no-such-scadar");
    let out = Command::new(bin)
        .args(["run", "--scadar"])
        .arg(&missing)
        .args(["--sim", env!("CARGO_BIN_EXE_scadar-sim"), "--workdir"])
        .arg(&dir.0)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("is not a file"));
    let old = Command::new(bin)
        .args(["--plc", "127.0.0.1:5020"])
        .output()?;
    assert_eq!(old.status.code(), Some(2));
    Ok(())
}
