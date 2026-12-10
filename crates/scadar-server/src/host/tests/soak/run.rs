//! Virtual soak runs: a scaled 12 h run and the full 72 h release-gate run (about 10 s on a
//! memory-backed temp directory).

use std::collections::BTreeMap;
use std::error::Error;
use std::time::Instant;

use scadar_worm::HashChain;

use super::super::support::{TempDir, TestResult, rows, stored_chain};
use super::harness::Harness;
use super::ledger::Ledger;
use super::plant::{FLOW, HOUR_MS, LEVEL, PRESSURE, TICK_MS};

/// Generous bound on the 99th percentile engine step wall time.
const STEP_P99_LIMIT_NS: u64 = 50_000_000;
/// Longest time from the end of a storage outage to an empty queue and spill.
const RECOVERY_LIMIT_MS: u64 = 60_000;
/// Allowed growth of the engine's debug rendering over the first-half maximum, in percent.
/// Values and timestamps change digit counts; a leak grows with run length.
const DEBUG_GROWTH_PCT: usize = 25;

fn check_chain(dir: &TempDir, l: &Ledger) -> Result<usize, Box<dyn Error>> {
    let stored = stored_chain(&dir.db())?;
    HashChain::verify_slice(&stored)?;
    if stored.len() != l.sealed.len() {
        return Err(format!("{} records sealed, {} stored", l.sealed.len(), stored.len()).into());
    }
    for (s, r) in l.sealed.iter().zip(&stored) {
        if s.sequence != r.sequence || s.record_hash != r.record_hash {
            return Err(format!(
                "sealed record #{} differs from stored #{}",
                s.sequence, r.sequence
            )
            .into());
        }
    }
    Ok(stored.len())
}

fn check_compliance(dir: &TempDir, l: &Ledger) -> Result<usize, Box<dyn Error>> {
    let mut emitted = BTreeMap::new();
    for &(ts, bits) in &l.compliance {
        if emitted.insert(ts, bits).is_some() {
            return Err(format!("two compliance samples share timestamp {ts}").into());
        }
    }
    let stored: BTreeMap<i64, u64> = rows(&dir.db(), FLOW.0)?
        .into_iter()
        .map(|s| (s.timestamp_ms, s.value.to_bits()))
        .collect();
    if stored != emitted {
        let missing = emitted.keys().filter(|k| !stored.contains_key(k)).count();
        return Err(format!(
            "{} compliance samples emitted, {} stored, {missing} missing",
            emitted.len(),
            stored.len()
        )
        .into());
    }
    Ok(stored.len())
}

/// Compare the final footprint with the largest of the first half of the run, so state
/// that appears once a fault type first occurs is part of the baseline and only growth that
/// continues with run length fails.
fn check_growth(l: &Ledger) -> Result<String, Box<dyn Error>> {
    let hour1 = l.footprints.first().ok_or("no hour-1 footprint")?;
    let last = l.footprints.last().ok_or("no final footprint")?;
    let half = l.footprints.len().div_ceil(2);
    let mut baseline: BTreeMap<&str, usize> = BTreeMap::new();
    for f in l.footprints.iter().take(half) {
        for (key, &v) in f {
            let slot = baseline.entry(key).or_insert(0);
            *slot = (*slot).max(v);
        }
    }
    for (key, &end) in last {
        let start = baseline.get(key).copied().unwrap_or(0);
        let limit = if *key == "debug_bytes" {
            start.saturating_add(start.saturating_mul(DEBUG_GROWTH_PCT) / 100)
        } else {
            start
        };
        if end > limit {
            return Err(
                format!("{key} grew from {start} in the first half to {end} at the end").into(),
            );
        }
    }
    Ok(format!(
        "hour 1 {hour1:?}, first-half max {baseline:?}, end {last:?}"
    ))
}

fn check_run(dir: &TempDir, h: &Harness, hours: u64) -> Result<String, Box<dyn Error>> {
    let l = &h.ledger;
    if !l.faults.is_empty() || !l.refused.is_empty() {
        return Err(format!("faults {:?}, refused {:?}", l.faults, l.refused).into());
    }
    let records = check_chain(dir, l)?;
    let samples = check_compliance(dir, l)?;
    if l.critical_rejected != 0 || l.readback_mismatches != 0 {
        return Err(format!(
            "critical rejected {}, readback mismatches {}",
            l.critical_rejected, l.readback_mismatches
        )
        .into());
    }
    let late = l
        .alarm_latency_ms
        .iter()
        .filter(|&&ms| ms > TICK_MS)
        .count();
    let alarms = u64::try_from(l.alarm_latency_ms.len())?;
    if l.missed_alarms != 0 || l.unexpected_alarms != 0 || late != 0 || alarms != l.excursions {
        return Err(format!(
            "excursions {}, activations {alarms}, missed {}, unexpected {}, later than one tick {late}",
            l.excursions, l.missed_alarms, l.unexpected_alarms
        )
        .into());
    }
    if l.writes != hours.saturating_mul(2) {
        return Err(format!("{} SBO writes, {} expected", l.writes, hours * 2).into());
    }
    if l.peak_cvt > 4 {
        return Err(format!("CVT grew to {} entries for 4 tags", l.peak_cvt).into());
    }
    let recovered = u64::try_from(l.recovery_ms.len())?;
    let slow = l
        .recovery_ms
        .iter()
        .filter(|&&ms| ms > RECOVERY_LIMIT_MS)
        .count();
    if recovered != l.outages || slow != 0 || l.outages == 0 || l.store_failures == 0 {
        return Err(format!(
            "outages {}, recovered {recovered}, slower than {RECOVERY_LIMIT_MS} ms {slow}, store failures {}",
            l.outages, l.store_failures
        )
        .into());
    }
    let stats = h.final_stats().ok_or("run did not finish")?;
    if stats.critical_len != 0 || stats.spill_len != 0 {
        return Err(format!("queue not empty at the end: {stats:?}").into());
    }
    for tag in [LEVEL.0, PRESSURE.0] {
        if rows(&dir.db(), tag)?.is_empty() {
            return Err(format!("no historian rows for telemetry tag {tag}").into());
        }
    }
    let p50 = Ledger::percentile(&l.step_ns, 50);
    let p99 = Ledger::percentile(&l.step_ns, 99);
    let max = l.step_ns.iter().copied().max().unwrap_or(0);
    if p99 > STEP_P99_LIMIT_NS {
        return Err(format!("engine step p99 {p99} ns over {STEP_P99_LIMIT_NS} ns").into());
    }
    let growth = check_growth(l)?;
    Ok(format!(
        "{hours} h, {} steps: {records} audit records and {samples} compliance samples stored exactly once; \
         {} excursions alarmed (latency max {} ms); {} comm losses; {} outages (peak spill {}, recovery {:?} ms); \
         step p50 {p50} ns p99 {p99} ns max {max} ns; footprint {growth}",
        l.step_ns.len(),
        l.excursions,
        l.alarm_latency_ms.iter().max().copied().unwrap_or(0),
        l.comm_losses,
        l.outages,
        l.peak_spill,
        l.recovery_ms,
    ))
}

fn soak(hours: u64) -> TestResult {
    let dir = TempDir::fast(&format!("soak-{hours}h"))?;
    let started = Instant::now();
    let mut h = Harness::new(&dir)?;
    h.run(hours.saturating_mul(HOUR_MS))?;
    let summary = check_run(&dir, &h, hours)?;
    eprintln!(
        "virtual soak: {summary}; wall {} ms",
        started.elapsed().as_millis()
    );
    Ok(())
}

#[test]
fn soak_virtual_12h_loses_nothing_and_stays_bounded() -> TestResult {
    soak(12)
}

#[test]
fn soak_virtual_72h_loses_nothing_and_stays_bounded() -> TestResult {
    soak(72)
}
