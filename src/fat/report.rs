//! FAT report types, Markdown rendering, and the optional Ed25519 report signature.

use std::fmt::Write as _;

use scadar_worm::{
    Ed25519SoftwareSigner, SigAlg, WormSigner, decode_hex, encode_hex, verify_signature,
};
use serde::{Deserialize, Serialize};

use super::error::FatError;

/// Domain tag prefixed to the report bytes before signing.
const REPORT_SIG_DOMAIN: &[u8] = b"scadar-fat:report-sig:v1\0";

/// Result of one acceptance check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatCheckResult {
    /// Stable check identifier, such as `"FAT-01"`.
    pub id: String,
    /// Human-readable check title.
    pub name: String,
    /// `true` when every assertion in this check held.
    pub passed: bool,
    /// Elapsed wall-clock time in milliseconds.
    pub duration_ms: u64,
    /// What was observed on success, or why the check failed.
    pub evidence: String,
}

/// Ed25519 signature over a report, made with the signer's seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSignature {
    /// Key identifier chosen by the signer.
    pub kid: String,
    /// Lowercase hex Ed25519 public key.
    pub public_key_hex: String,
    /// Lowercase hex signature over the report with `signature` unset.
    pub signature_hex: String,
}

/// Factory acceptance test report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatReport {
    /// `scadar` version that produced the report.
    pub tool_version: String,
    /// Report time in Unix milliseconds.
    pub generated_at_ms: i64,
    /// `scadar` binary under test.
    pub scadar_binary: String,
    /// `scadar-sim` binary used as the PLC.
    pub sim_binary: String,
    /// Directory holding generated configs, databases, bundles, and child logs.
    pub workdir: String,
    /// `true` only when every check passed.
    pub all_passed: bool,
    /// Checks run.
    pub total_checks: usize,
    /// Checks passed.
    pub passed_checks: usize,
    /// Checks failed.
    pub failed_checks: usize,
    /// Checks in identifier order.
    pub checks: Vec<FatCheckResult>,
    /// Signature, when the report was signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ReportSignature>,
}

impl FatReport {
    /// Build a report from finished checks, sorted by identifier.
    #[must_use]
    pub fn new(
        generated_at_ms: i64,
        scadar_binary: String,
        sim_binary: String,
        workdir: String,
        mut checks: Vec<FatCheckResult>,
    ) -> Self {
        checks.sort_by(|a, b| a.id.cmp(&b.id));
        let passed_checks = checks.iter().filter(|c| c.passed).count();
        let total_checks = checks.len();
        Self {
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            generated_at_ms,
            scadar_binary,
            sim_binary,
            workdir,
            all_passed: total_checks > 0 && passed_checks == total_checks,
            total_checks,
            passed_checks,
            failed_checks: total_checks.saturating_sub(passed_checks),
            checks,
            signature: None,
        }
    }

    /// Serialize to pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns the serializer error.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Bytes covered by the signature: domain tag, then compact JSON with `signature` unset.
    fn signing_bytes(&self) -> Result<Vec<u8>, FatError> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let json = serde_json::to_vec(&unsigned).map_err(|e| FatError::Report(e.to_string()))?;
        let mut out = REPORT_SIG_DOMAIN.to_vec();
        out.extend_from_slice(&json);
        Ok(out)
    }

    /// Sign the report with an Ed25519 `seed`, replacing any earlier signature.
    ///
    /// # Errors
    ///
    /// [`FatError::Report`] when serialization or signing fails.
    pub fn sign(&mut self, kid: &str, seed: [u8; 32]) -> Result<(), FatError> {
        self.signature = None;
        let signer = Ed25519SoftwareSigner::from_seed(kid, seed);
        let sig = signer
            .sign(&self.signing_bytes()?)
            .map_err(|e| FatError::Report(e.to_string()))?;
        self.signature = Some(ReportSignature {
            kid: kid.to_owned(),
            public_key_hex: signer.public_key_hex(),
            signature_hex: encode_hex(&sig),
        });
        Ok(())
    }

    /// Check the signature against `public_key_hex`, the key the reader trusts.
    ///
    /// # Errors
    ///
    /// [`FatError::Report`] when the report is unsigned, signed by another key, or altered.
    pub fn verify_signature(&self, public_key_hex: &str) -> Result<(), FatError> {
        let sig = self
            .signature
            .as_ref()
            .ok_or_else(|| FatError::Report("report is not signed".to_owned()))?;
        if sig.public_key_hex != public_key_hex {
            return Err(FatError::Report("report signed by another key".to_owned()));
        }
        let alg = SigAlg::Ed25519;
        let bad = |e: scadar_worm::WormError| FatError::Report(e.to_string());
        let key = decode_hex(public_key_hex, alg.public_key_len()).map_err(bad)?;
        let raw = decode_hex(&sig.signature_hex, alg.signature_len()).map_err(bad)?;
        verify_signature(alg, &key, &self.signing_bytes()?, &raw).map_err(bad)
    }

    /// Render the report as a Markdown sign-off table.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let status = if self.all_passed { "PASS" } else { "FAIL" };
        let _ = writeln!(out, "# SCADA Factory Acceptance Test Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "- scadar version: `{}`", self.tool_version);
        let _ = writeln!(out, "- scadar binary: `{}`", self.scadar_binary);
        let _ = writeln!(out, "- simulator binary: `{}`", self.sim_binary);
        let _ = writeln!(out, "- Generated at (Unix ms): `{}`", self.generated_at_ms);
        let _ = writeln!(out, "- Overall result: **{status}**");
        let _ = writeln!(
            out,
            "- Checks passed: {}/{}",
            self.passed_checks, self.total_checks
        );
        if let Some(sig) = &self.signature {
            let _ = writeln!(
                out,
                "- Signed by `{}` (Ed25519 public key `{}`)",
                sig.kid, sig.public_key_hex
            );
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "| ID | Check | Status | Duration (ms) | Evidence |");
        let _ = writeln!(out, "| --- | --- | --- | ---: | --- |");
        for check in &self.checks {
            let check_status = if check.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                check.id,
                escape_markdown_cell(&check.name),
                check_status,
                check.duration_ms,
                escape_markdown_cell(&check.evidence)
            );
        }
        out
    }
}

/// Escape pipes and flatten line breaks for a Markdown table cell.
pub(super) fn escape_markdown_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Parse a 32-byte Ed25519 seed written as 64 hex characters.
///
/// # Errors
///
/// [`FatError::InvalidArgument`] when the text is not 64 hex characters.
pub fn parse_seed_hex(text: &str) -> Result<[u8; 32], FatError> {
    let raw = decode_hex(text.trim(), 32)
        .map_err(|e| FatError::InvalidArgument(format!("signing seed: {e}")))?;
    raw.try_into()
        .map_err(|_| FatError::InvalidArgument("signing seed must be 32 bytes".to_owned()))
}
