//! Soak inputs, pass thresholds, and duration parsing.

use std::path::PathBuf;
use std::time::Duration;

use super::error::SoakError;

/// Inputs of one soak run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoakOptions {
    /// `scadar` binary under test.
    pub scadar: PathBuf,
    /// `scadar-sim` binary used as the PLC.
    pub sim: PathBuf,
    /// Directory for generated files; each run uses a fresh `soak-<ms>` subdirectory.
    pub workdir: PathBuf,
    /// Planned run length.
    pub duration: Duration,
    /// Period between resource and metric samples.
    pub sample_every: Duration,
    /// Period between fault slots.
    pub fault_every: Duration,
    /// JSON Lines file for the samples; `samples.jsonl` in the run directory when `None`.
    pub samples: Option<PathBuf>,
    /// Pass thresholds.
    pub thresholds: Thresholds,
}

/// Pass thresholds of a soak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    /// Samples before this point are excluded from the leak checks. Capped at a third of
    /// the run for short runs.
    pub warmup: Duration,
    /// Largest accepted RSS growth, in KiB per hour, from a least-squares fit.
    pub rss_slope_kib_per_hour: u64,
    /// Shortest post-warm-up window over which an RSS slope is judged.
    pub min_slope_window: Duration,
    /// Largest accepted spread (max - min) of open file descriptors after warm-up.
    pub fd_spread: u64,
    /// Largest accepted spread (max - min) of threads after warm-up.
    pub thread_spread: u64,
    /// Largest accepted 99th percentile from sim excursion write to sealed `alarm.activate`.
    pub alarm_p99: Duration,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            warmup: Duration::from_secs(3_600),
            rss_slope_kib_per_hour: 1_024,
            min_slope_window: Duration::from_secs(3_600),
            fd_spread: 8,
            thread_spread: 6,
            alarm_p99: Duration::from_secs(1),
        }
    }
}

impl Thresholds {
    /// Warm-up applied to a run of `duration`: the configured warm-up, at most a third.
    #[must_use]
    pub fn warmup_for(&self, duration: Duration) -> Duration {
        self.warmup.min(duration / 3)
    }
}

/// Parse `90s`, `10m`, `72h`, `500ms`, or `1d`; a bare number is seconds.
///
/// # Errors
///
/// [`SoakError::InvalidArgument`] for an empty, zero, unknown-unit, or overflowing value.
pub fn parse_duration(text: &str) -> Result<Duration, SoakError> {
    let bad = || SoakError::InvalidArgument(format!("invalid duration '{text}'"));
    let t = text.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (digits, unit) = t.split_at(split);
    let n: u64 = digits.parse().map_err(|_| bad())?;
    let ms_per = match unit {
        "ms" => 1,
        "" | "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return Err(bad()),
    };
    let ms = n.checked_mul(ms_per).ok_or_else(bad)?;
    if ms == 0 {
        return Err(bad());
    }
    Ok(Duration::from_millis(ms))
}
