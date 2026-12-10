//! Resource usage of a child process and the node's Prometheus metrics.
//!
//! Resident set size, open file descriptors, and threads are read from `/proc/<pid>` on
//! Linux. On other systems they are reported as unsupported (`None`), never estimated.

use std::collections::BTreeMap;

/// Resource usage of one process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct ProcStats {
    /// Resident set size in KiB.
    pub(super) rss_kib: Option<u64>,
    /// Open file descriptors.
    pub(super) fds: Option<u64>,
    /// Threads.
    pub(super) threads: Option<u64>,
}

/// True where [`proc_stats`] can read resource usage.
pub(super) const PROC_SUPPORTED: bool = cfg!(target_os = "linux");

/// Resource usage of process `pid`; fields are `None` when unreadable or unsupported.
#[cfg(target_os = "linux")]
pub(super) fn proc_stats(pid: u32) -> ProcStats {
    use std::fs;
    let base = std::path::PathBuf::from(format!("/proc/{pid}"));
    let count = |dir: &str| {
        fs::read_dir(base.join(dir))
            .ok()
            .map(|entries| u64::try_from(entries.count()).unwrap_or(u64::MAX))
    };
    let rss_kib = fs::read_to_string(base.join("status"))
        .ok()
        .and_then(|status| vm_rss_kib(&status));
    ProcStats {
        rss_kib,
        fds: count("fd"),
        threads: count("task"),
    }
}

/// Resource usage of process `pid`: unsupported on this operating system.
#[cfg(not(target_os = "linux"))]
pub(super) fn proc_stats(_pid: u32) -> ProcStats {
    ProcStats::default()
}

/// `VmRSS` in KiB from the text of `/proc/<pid>/status`.
pub(super) fn vm_rss_kib(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

/// Integer metric values by series (name plus labels) from Prometheus text.
pub(super) fn parse_metrics(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.rsplit_once(' '))
        .filter_map(|(series, value)| Some((series.trim().to_owned(), value.trim().parse().ok()?)))
        .collect()
}
