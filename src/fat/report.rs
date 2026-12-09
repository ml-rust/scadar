//! FAT/SAT report types and serialization.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Result of a single Factory/Site Acceptance Test (FAT/SAT) check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatCheckResult {
    /// Stable check identifier (for example, `"FAT-01"`).
    pub id: String,
    /// Human-readable check title.
    pub name: String,
    /// `true` when every assertion in this check succeeded.
    pub passed: bool,
    /// Elapsed wall-clock execution duration in milliseconds.
    pub duration_ms: u64,
    /// Diagnostic summary on success or failure cause on error.
    pub detail: String,
}

/// Aggregated Factory/Site Acceptance Test (FAT/SAT) suite report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatReport {
    /// Target Modbus TCP PLC socket address tested during `FAT-01`.
    pub plc_addr: String,
    /// Target Modbus unit identifier tested during `FAT-01`.
    pub unit_id: u8,
    /// UTC report generation timestamp in Unix milliseconds.
    pub generated_at_ms: i64,
    /// `true` only when every executed check passed.
    pub all_passed: bool,
    /// Total number of checks executed.
    pub total_checks: usize,
    /// Count of checks that passed.
    pub passed_checks: usize,
    /// Count of checks that failed.
    pub failed_checks: usize,
    /// Ordered list of executed FAT checks.
    pub checks: Vec<FatCheckResult>,
}

impl FatReport {
    /// Serialize this report to deterministic pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Format this report as a structured Markdown acceptance summary table.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let status = if self.all_passed { "PASS" } else { "FAIL" };
        let _ = writeln!(out, "# SCADA FAT/SAT Acceptance Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "- PLC Address: `{}`", self.plc_addr);
        let _ = writeln!(out, "- Unit ID: `{}`", self.unit_id);
        let _ = writeln!(out, "- Generated At (Unix ms): `{}`", self.generated_at_ms);
        let _ = writeln!(out, "- Overall Result: **{status}**");
        let _ = writeln!(
            out,
            "- Checks Passed: {}/{}",
            self.passed_checks, self.total_checks
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "| ID | Check | Status | Duration (ms) | Detail |");
        let _ = writeln!(out, "| --- | --- | --- | ---: | --- |");

        for check in &self.checks {
            let check_status = if check.passed { "PASS" } else { "FAIL" };
            let escaped_detail = escape_markdown_cell(&check.detail);
            let escaped_name = escape_markdown_cell(&check.name);
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                check.id, escaped_name, check_status, check.duration_ms, escaped_detail
            );
        }

        out
    }
}

pub(super) fn escape_markdown_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}
