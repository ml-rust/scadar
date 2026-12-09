//! Effluent compliance reporting over historian and lab samples.
//!
//! Compliance statistics assume raw (uncompressed) samples: tags feeding a report must be
//! `TagClass::Compliance` so `HistorianWriter` archives them without SDT compression.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use scadar_core::{Quality, TagId};
use scadar_worm::{ArchiveManifest, HashChain, WormSigner, encode_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{StoreError, StoreResult};
use crate::sqlite::SqliteStore;
use crate::traits::{HistorianStore, HistoryQuery, LabSample, LabSampleQuery};

/// Configurable numeric discharge limit for a single monitored parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParameterLimit {
    /// Canonical parameter code (for example, `"BOD5"`, `"COD"`, `"TSS"`, `"PH"`).
    pub parameter: String,
    /// Engineering unit expected for this limit (for example, `"mg/L"`, `"pH"`).
    pub unit: String,
    /// Optional inclusive lower bound.
    pub min_value: Option<f64>,
    /// Optional inclusive upper bound.
    pub max_value: Option<f64>,
}

impl ParameterLimit {
    /// Construct a new [`ParameterLimit`].
    #[must_use]
    pub fn new(
        parameter: impl Into<String>,
        unit: impl Into<String>,
        min_value: Option<f64>,
        max_value: Option<f64>,
    ) -> Self {
        Self {
            parameter: parameter.into(),
            unit: unit.into(),
            min_value,
            max_value,
        }
    }

    /// Return `true` if `value` satisfies the configured lower and upper bounds.
    #[must_use]
    pub fn is_compliant(&self, value: f64) -> bool {
        if !value.is_finite() {
            return false;
        }
        let min_ok = self.min_value.is_none_or(|lo| value >= lo);
        let max_ok = self.max_value.is_none_or(|hi| value <= hi);
        min_ok && max_ok
    }
}

/// Configurable effluent compliance standard with `StandardA` and `StandardB` presets.
///
/// All thresholds are configurable at runtime rather than hardcoded to a single jurisdiction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "config")]
pub enum EffluentStandard {
    /// Stricter effluent discharge preset (configurable limits).
    StandardA(Vec<ParameterLimit>),
    /// General effluent discharge preset (configurable limits).
    StandardB(Vec<ParameterLimit>),
    /// Custom permit-specific or regional effluent standard.
    Custom {
        /// Standard or permit identifier.
        name: String,
        /// Configured parameter limits.
        limits: Vec<ParameterLimit>,
    },
}

impl EffluentStandard {
    /// Default `StandardA` preset (`BOD5 <= 20`, `COD <= 120`, `TSS <= 50`, `AMMONIA_N <= 10`, `PH 6.0..=9.0`).
    #[must_use]
    pub fn standard_a() -> Self {
        Self::StandardA(vec![
            ParameterLimit::new("BOD5", "mg/L", None, Some(20.0)),
            ParameterLimit::new("COD", "mg/L", None, Some(120.0)),
            ParameterLimit::new("TSS", "mg/L", None, Some(50.0)),
            ParameterLimit::new("AMMONIA_N", "mg/L", None, Some(10.0)),
            ParameterLimit::new("PH", "pH", Some(6.0), Some(9.0)),
        ])
    }

    /// Default `StandardB` preset (`BOD5 <= 50`, `COD <= 200`, `TSS <= 100`, `AMMONIA_N <= 20`, `PH 5.5..=9.0`).
    #[must_use]
    pub fn standard_b() -> Self {
        Self::StandardB(vec![
            ParameterLimit::new("BOD5", "mg/L", None, Some(50.0)),
            ParameterLimit::new("COD", "mg/L", None, Some(200.0)),
            ParameterLimit::new("TSS", "mg/L", None, Some(100.0)),
            ParameterLimit::new("AMMONIA_N", "mg/L", None, Some(20.0)),
            ParameterLimit::new("PH", "pH", Some(5.5), Some(9.0)),
        ])
    }

    /// Construct a custom regional or permit-specific effluent standard.
    #[must_use]
    pub fn custom(name: impl Into<String>, limits: Vec<ParameterLimit>) -> Self {
        Self::Custom {
            name: name.into(),
            limits,
        }
    }

    /// Return the human-readable standard name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::StandardA(_) => "StandardA",
            Self::StandardB(_) => "StandardB",
            Self::Custom { name, .. } => name.as_str(),
        }
    }

    /// Return the configured parameter limits.
    #[must_use]
    pub fn limits(&self) -> &[ParameterLimit] {
        match self {
            Self::StandardA(limits) | Self::StandardB(limits) | Self::Custom { limits, .. } => {
                limits
            }
        }
    }

    /// Look up the limit configured for `parameter`.
    #[must_use]
    pub fn find_limit(&self, parameter: &str) -> Option<&ParameterLimit> {
        self.limits().iter().find(|l| l.parameter == parameter)
    }
}

/// Binding between a continuous historian [`TagId`] and a compliance parameter name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuousTagBinding {
    /// Numeric historian tag identifier.
    pub tag_id: TagId,
    /// Parameter code evaluated against [`EffluentStandard`] (for example, `"TSS"`, `"PH"`).
    pub parameter: String,
    /// Engineering unit (for example, `"mg/L"`, `"pH"`).
    pub unit: String,
}

/// Input parameters for generating a [`ComplianceReport`].
#[derive(Debug, Clone)]
pub struct ComplianceReportRequest {
    /// Unique report identifier.
    pub report_id: String,
    /// Facility or plant identifier.
    pub facility_id: String,
    /// Inclusive reporting window start in Unix milliseconds.
    pub period_start_ms: i64,
    /// Inclusive reporting window end in Unix milliseconds.
    pub period_end_ms: i64,
    /// Report generation timestamp in Unix milliseconds.
    pub generated_at_ms: i64,
    /// Optional bitemporal transaction-time cutoff for manual lab samples (Unix nanoseconds).
    pub as_of_entered_ts_ns: Option<i64>,
    /// Effluent standard to evaluate against.
    pub standard: EffluentStandard,
    /// Continuous historian tag bindings to include in the report.
    pub tag_bindings: Vec<ContinuousTagBinding>,
}

/// Aggregated summary for a continuous historian parameter over the reporting period.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContinuousParameterSummary {
    /// Source tag identifier.
    pub tag_id: u32,
    /// Parameter code.
    pub parameter: String,
    /// Engineering unit.
    pub unit: String,
    /// Number of historian samples in the reporting period.
    pub sample_count: usize,
    /// Minimum observed value.
    pub min: f64,
    /// Maximum observed value.
    pub max: f64,
    /// Arithmetic mean observed value.
    pub mean: f64,
    /// Fraction of samples with [`Quality::Good`] (`0.0..=1.0`).
    pub good_quality_ratio: f64,
}

/// Data source classification for a compliance evaluation row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceSource {
    /// Continuous online instrumentation from [`SqliteStore`] historian.
    Continuous,
    /// Bitemporal manual laboratory assay from [`SqliteStore`].
    ManualLab,
}

/// Evaluation of one parameter against the active [`EffluentStandard`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceEvaluation {
    /// Parameter code.
    pub parameter: String,
    /// Data source (`continuous` or `manual_lab`).
    pub source: ComplianceSource,
    /// Engineering unit.
    pub unit: String,
    /// Number of contributing samples.
    pub sample_count: usize,
    /// Minimum observed value.
    pub observed_min: f64,
    /// Maximum observed value.
    pub observed_max: f64,
    /// Arithmetic mean observed value.
    pub observed_mean: f64,
    /// Configured lower limit, if any.
    pub limit_min: Option<f64>,
    /// Configured upper limit, if any.
    pub limit_max: Option<f64>,
    /// `true` when all observed samples satisfy the configured limit (or no limit applies).
    pub compliant: bool,
}

/// Provenance metadata recorded with every [`ComplianceReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceProvenance {
    /// Report identifier.
    pub report_id: String,
    /// Facility identifier.
    pub facility_id: String,
    /// Effluent standard name.
    pub standard_name: String,
    /// Inclusive period start in Unix milliseconds.
    pub period_start_ms: i64,
    /// Inclusive period end in Unix milliseconds.
    pub period_end_ms: i64,
    /// Report generation timestamp in Unix milliseconds.
    pub generated_at_ms: i64,
    /// Total continuous historian samples fused into the report.
    pub continuous_sample_count: usize,
    /// Count of effective (latest-revision) manual lab samples fused into the report.
    pub lab_sample_count: usize,
    /// Total raw bitemporal lab revisions audited in the reporting window.
    pub lab_revision_count: usize,
}

/// Fused continuous-historian + bitemporal-lab compliance report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceReport {
    /// Provenance metadata.
    pub provenance: ComplianceProvenance,
    /// Effluent standard applied during evaluation.
    pub standard: EffluentStandard,
    /// Per-tag continuous historian summaries.
    pub continuous_summaries: Vec<ContinuousParameterSummary>,
    /// Effective (latest-revision) bitemporal manual laboratory samples in the period.
    pub lab_samples: Vec<LabSample>,
    /// Parameter compliance evaluations.
    pub evaluations: Vec<ComplianceEvaluation>,
    /// Overall compliance verdict (`true` iff every evaluation passed).
    pub overall_compliant: bool,
}

/// Cryptographically sealed compliance report bundle ready for regulatory export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SealedComplianceReport {
    /// Structured compliance report.
    pub report: ComplianceReport,
    /// Canonical JSON representation of [`Self::report`].
    pub canonical_json: String,
    /// CSV tabular export of [`Self::report`].
    pub csv: String,
    /// Hex-encoded SHA-256 digest of [`Self::canonical_json`].
    pub report_sha256: String,
    /// Cryptographic WORM [`ArchiveManifest`] sealing the audit chain including this report.
    pub manifest: ArchiveManifest,
}

impl ComplianceReport {
    /// Generate a [`ComplianceReport`] by fusing continuous [`SqliteStore`] historian samples
    /// with bitemporal manual [`LabSample`] records over `[period_start_ms, period_end_ms]`.
    pub fn generate(request: &ComplianceReportRequest, store: &SqliteStore) -> StoreResult<Self> {
        if request.report_id.trim().is_empty() {
            return Err(StoreError::InvalidComplianceConfig(
                "report_id must not be empty".to_owned(),
            ));
        }
        if request.facility_id.trim().is_empty() {
            return Err(StoreError::InvalidComplianceConfig(
                "facility_id must not be empty".to_owned(),
            ));
        }
        if request.period_end_ms < request.period_start_ms {
            return Err(StoreError::InvalidComplianceConfig(
                "period_end_ms must be >= period_start_ms".to_owned(),
            ));
        }

        let mut continuous_summaries = Vec::new();
        let mut evaluations = Vec::new();
        let mut continuous_sample_count = 0usize;

        for binding in &request.tag_bindings {
            let samples = store.query_range(HistoryQuery {
                tag_id: binding.tag_id,
                start_ms: request.period_start_ms,
                end_ms: request.period_end_ms,
                limit: None,
            })?;
            if samples.is_empty() {
                continue;
            }

            continuous_sample_count += samples.len();
            let mut min = f64::INFINITY;
            let mut max = f64::NEG_INFINITY;
            let mut sum = 0.0;
            let mut good_count = 0usize;
            for sample in &samples {
                if sample.value < min {
                    min = sample.value;
                }
                if sample.value > max {
                    max = sample.value;
                }
                sum += sample.value;
                if sample.quality == Quality::Good {
                    good_count += 1;
                }
            }
            let mean = sum / (samples.len() as f64);
            let good_quality_ratio = (good_count as f64) / (samples.len() as f64);

            continuous_summaries.push(ContinuousParameterSummary {
                tag_id: binding.tag_id.0,
                parameter: binding.parameter.clone(),
                unit: binding.unit.clone(),
                sample_count: samples.len(),
                min,
                max,
                mean,
                good_quality_ratio,
            });

            let limit = request.standard.find_limit(&binding.parameter);
            let compliant =
                limit.is_none_or(|lim| samples.iter().all(|s| lim.is_compliant(s.value)));
            evaluations.push(ComplianceEvaluation {
                parameter: binding.parameter.clone(),
                source: ComplianceSource::Continuous,
                unit: binding.unit.clone(),
                sample_count: samples.len(),
                observed_min: min,
                observed_max: max,
                observed_mean: mean,
                limit_min: limit.and_then(|l| l.min_value),
                limit_max: limit.and_then(|l| l.max_value),
                compliant,
            });
        }

        let valid_start_ns = request.period_start_ms.saturating_mul(1_000_000);
        let valid_end_ns = request
            .period_end_ms
            .saturating_mul(1_000_000)
            .saturating_add(999_999);
        let raw_lab_rows = store.query_lab_samples(&LabSampleQuery {
            parameter: None,
            valid_start_ns,
            valid_end_ns,
            as_of_entered_ts_ns: request.as_of_entered_ts_ns,
        })?;
        let lab_revision_count = raw_lab_rows.len();

        // Keep the latest bitemporal revision per (parameter, sample_collected_ts_ns).
        let mut effective_map: BTreeMap<(String, i64), LabSample> = BTreeMap::new();
        for sample in raw_lab_rows {
            let key = (sample.parameter.clone(), sample.sample_collected_ts_ns);
            match effective_map.get(&key) {
                Some(existing) if existing.revision >= sample.revision => {}
                _ => {
                    effective_map.insert(key, sample);
                }
            }
        }
        let lab_samples: Vec<LabSample> = effective_map.into_values().collect();

        // Group effective lab samples by parameter for compliance evaluation.
        let mut by_param: BTreeMap<String, Vec<&LabSample>> = BTreeMap::new();
        for sample in &lab_samples {
            by_param
                .entry(sample.parameter.clone())
                .or_default()
                .push(sample);
        }

        for (param, group) in by_param {
            let mut min = f64::INFINITY;
            let mut max = f64::NEG_INFINITY;
            let mut sum = 0.0;
            for sample in &group {
                if sample.value < min {
                    min = sample.value;
                }
                if sample.value > max {
                    max = sample.value;
                }
                sum += sample.value;
            }
            let mean = sum / (group.len() as f64);
            let unit = group.first().map(|s| s.unit.clone()).unwrap_or_default();
            let limit = request.standard.find_limit(&param);
            let compliant = limit.is_none_or(|lim| group.iter().all(|s| lim.is_compliant(s.value)));

            evaluations.push(ComplianceEvaluation {
                parameter: param,
                source: ComplianceSource::ManualLab,
                unit,
                sample_count: group.len(),
                observed_min: min,
                observed_max: max,
                observed_mean: mean,
                limit_min: limit.and_then(|l| l.min_value),
                limit_max: limit.and_then(|l| l.max_value),
                compliant,
            });
        }

        let overall_compliant = evaluations.iter().all(|e| e.compliant);
        let provenance = ComplianceProvenance {
            report_id: request.report_id.clone(),
            facility_id: request.facility_id.clone(),
            standard_name: request.standard.name().to_owned(),
            period_start_ms: request.period_start_ms,
            period_end_ms: request.period_end_ms,
            generated_at_ms: request.generated_at_ms,
            continuous_sample_count,
            lab_sample_count: lab_samples.len(),
            lab_revision_count,
        };

        Ok(Self {
            provenance,
            standard: request.standard.clone(),
            continuous_summaries,
            lab_samples,
            evaluations,
            overall_compliant,
        })
    }

    /// Serialize this report to canonical compact JSON.
    pub fn to_canonical_json(&self) -> StoreResult<String> {
        serde_json::to_string(self).map_err(|e| StoreError::Serialization(e.to_string()))
    }

    /// Render a deterministic CSV export of all parameter evaluations and provenance header comments.
    #[must_use]
    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# report_id={},facility_id={},standard={},period_start_ms={},period_end_ms={},overall_compliant={}",
            self.provenance.report_id,
            self.provenance.facility_id,
            self.provenance.standard_name,
            self.provenance.period_start_ms,
            self.provenance.period_end_ms,
            self.overall_compliant
        );
        out.push_str(
            "parameter,source,unit,sample_count,observed_min,observed_max,observed_mean,limit_min,limit_max,compliant\n",
        );
        for ev in &self.evaluations {
            let source = match ev.source {
                ComplianceSource::Continuous => "continuous",
                ComplianceSource::ManualLab => "manual_lab",
            };
            let lim_min = ev.limit_min.map_or_else(String::new, |v| format!("{v:.4}"));
            let lim_max = ev.limit_max.map_or_else(String::new, |v| format!("{v:.4}"));
            let _ = writeln!(
                out,
                "{},{},{},{},{:.4},{:.4},{:.4},{},{},{}",
                ev.parameter,
                source,
                ev.unit,
                ev.sample_count,
                ev.observed_min,
                ev.observed_max,
                ev.observed_mean,
                lim_min,
                lim_max,
                ev.compliant
            );
        }
        out
    }

    /// Compute the hex-encoded SHA-256 digest over [`Self::to_canonical_json`].
    pub fn sha256_hex(&self) -> StoreResult<String> {
        let json = self.to_canonical_json()?;
        let digest = Sha256::digest(json.as_bytes());
        Ok(encode_hex(&digest))
    }

    /// Append a `compliance.report.seal` record signed by `signer` to `chain` and seal a
    /// signed [`ArchiveManifest`].
    pub fn seal(
        &self,
        archive_id: impl Into<String>,
        chain: &mut HashChain,
        signer: &dyn WormSigner,
        sealed_at_ms: i64,
    ) -> StoreResult<SealedComplianceReport> {
        let canonical_json = self.to_canonical_json()?;
        let digest = Sha256::digest(canonical_json.as_bytes());
        let report_sha256 = encode_hex(&digest);
        let csv = self.to_csv();

        let seal_payload = serde_json::json!({
            "report_id": self.provenance.report_id,
            "facility_id": self.provenance.facility_id,
            "standard": self.provenance.standard_name,
            "period_start_ms": self.provenance.period_start_ms,
            "period_end_ms": self.provenance.period_end_ms,
            "overall_compliant": self.overall_compliant,
            "report_sha256": report_sha256,
        })
        .to_string();

        chain.append(signer, sealed_at_ms, "compliance.report.seal", seal_payload)?;
        let manifest = ArchiveManifest::seal(archive_id, chain.records(), signer, sealed_at_ms)?;

        Ok(SealedComplianceReport {
            report: self.clone(),
            canonical_json,
            csv,
            report_sha256,
            manifest,
        })
    }
}

#[cfg(test)]
mod tests {
    use scadar_worm::{
        ArchiveBundle, Ed25519SoftwareSigner, KeyTrustStore, TrustRoot, verify_bundle,
    };

    use super::*;
    use crate::traits::HistorianSample;

    #[test]
    fn fuses_continuous_history_and_backdated_lab_sample_into_sealed_report() -> StoreResult<()> {
        let mut store = SqliteStore::open_in_memory()?;

        let day_ms: i64 = 86_400_000;
        let period_start_ms: i64 = 1_700_000_000_000;
        let period_end_ms: i64 = period_start_ms + 7 * day_ms;

        store.write_samples(&[
            HistorianSample {
                tag_id: TagId(5),
                timestamp_ms: period_start_ms + 1_000,
                value: 14.0,
                quality: Quality::Good,
            },
            HistorianSample {
                tag_id: TagId(5),
                timestamp_ms: period_start_ms + 2_000,
                value: 18.0,
                quality: Quality::Good,
            },
        ])?;

        // Backdated 5-day BOD5 lab sample (collected at day 1, entered at day 6).
        let collected_ns = (period_start_ms + day_ms) * 1_000_000;
        let entered_ns = (period_start_ms + 6 * day_ms) * 1_000_000;
        store.record_lab_sample(&LabSample {
            sample_collected_ts_ns: collected_ns,
            entered_ts_ns: entered_ns,
            parameter: "BOD5".to_owned(),
            value: 16.5,
            unit: "mg/L".to_owned(),
            lab_id: "LAB-ISO17025-01".to_owned(),
            operator_id: "analyst.nora".to_owned(),
            revision: 1,
        })?;

        let req = ComplianceReportRequest {
            report_id: "RPT-2026-W49".to_owned(),
            facility_id: "WWTP-NORTH-01".to_owned(),
            period_start_ms,
            period_end_ms,
            generated_at_ms: period_end_ms + 60_000,
            as_of_entered_ts_ns: None,
            standard: EffluentStandard::standard_a(),
            tag_bindings: vec![ContinuousTagBinding {
                tag_id: TagId(5),
                parameter: "TSS".to_owned(),
                unit: "mg/L".to_owned(),
            }],
        };

        let report = ComplianceReport::generate(&req, &store)?;
        assert!(report.overall_compliant);
        assert_eq!(report.provenance.continuous_sample_count, 2);
        assert_eq!(report.provenance.lab_sample_count, 1);
        assert_eq!(report.evaluations.len(), 2);

        let root = Ed25519SoftwareSigner::from_seed("root", [1u8; 32]);
        let signer = Ed25519SoftwareSigner::from_seed("tpm-k1", [7u8; 32]);
        let mut chain = HashChain::with_epoch(1);
        chain.append(&signer, period_start_ms, "historian.start", "{}")?;
        let sealed = report.seal("arch-rpt-01", &mut chain, &signer, period_end_ms + 60_000)?;
        assert!(sealed.csv.contains("BOD5,manual_lab,mg/L,1,16.5000"));
        assert!(sealed.canonical_json.contains("\"BOD5\""));
        assert_eq!(sealed.manifest.record_count, 2);

        let pinned = TrustRoot::from_signer(&root);
        let mut trust_store = KeyTrustStore::new(pinned.clone());
        trust_store.admit_key(&root, signer.trusted_key(period_start_ms - 1_000))?;
        let bundle = ArchiveBundle {
            manifest: sealed.manifest,
            trust_store,
            records: chain.records().to_vec(),
        };
        let verified = verify_bundle(&bundle, &pinned)?;
        assert_eq!(verified.verified_records, 2);
        Ok(())
    }

    #[test]
    fn bitemporal_revision_overrides_earlier_value_and_flags_non_compliance() -> StoreResult<()> {
        let mut store = SqliteStore::open_in_memory()?;
        let collected_ns = 1_700_000_100_000_000_000_i64;
        store.record_lab_sample(&LabSample {
            sample_collected_ts_ns: collected_ns,
            entered_ts_ns: collected_ns + 5 * 86_400_000_000_000,
            parameter: "BOD5".to_owned(),
            value: 15.0,
            unit: "mg/L".to_owned(),
            lab_id: "LAB-01".to_owned(),
            operator_id: "op1".to_owned(),
            revision: 1,
        })?;
        store.record_lab_sample(&LabSample {
            sample_collected_ts_ns: collected_ns,
            entered_ts_ns: collected_ns + 6 * 86_400_000_000_000,
            parameter: "BOD5".to_owned(),
            value: 28.0,
            unit: "mg/L".to_owned(),
            lab_id: "LAB-01".to_owned(),
            operator_id: "op2".to_owned(),
            revision: 2,
        })?;

        let req = ComplianceReportRequest {
            report_id: "RPT-REV".to_owned(),
            facility_id: "WWTP-01".to_owned(),
            period_start_ms: 1_700_000_000_000,
            period_end_ms: 1_700_001_000_000,
            generated_at_ms: 1_700_002_000_000,
            as_of_entered_ts_ns: None,
            standard: EffluentStandard::standard_a(),
            tag_bindings: Vec::new(),
        };
        let report = ComplianceReport::generate(&req, &store)?;
        assert!(!report.overall_compliant);
        assert_eq!(report.provenance.lab_sample_count, 1);
        assert_eq!(report.provenance.lab_revision_count, 2);
        assert_eq!(report.lab_samples[0].revision, 2);

        // Under Standard B (BOD5 <= 50), 28.0 mg/L is compliant.
        let mut req_b = req;
        req_b.standard = EffluentStandard::standard_b();
        let report_b = ComplianceReport::generate(&req_b, &store)?;
        assert!(report_b.overall_compliant);
        Ok(())
    }
}
