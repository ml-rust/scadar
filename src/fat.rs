//! Automated Factory/Site Acceptance Test (FAT/SAT) verification suite for `scadar`.
//!
//! Executes deterministic end-to-end checks against a live Modbus TCP PLC (`FAT-01`),
//! ISA-18.2 alarm lifecycle (`FAT-02`), SHA-256 WORM hash chain tamper detection (`FAT-03`),
//! and lease-fenced Active-Standby HA failover with split-brain fencing (`FAT-04`).

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fieldr_modbus::{FunctionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};
use scadar_core::{
    AlarmEvent, AlarmMachine, AlarmState, CoreError, Cvt, FencingGuard, HaConfig, HaController,
    HaRole, HaTransitionKind, Quality, TagId, TagValue, VtqSample,
};
use scadar_worm::{HashChain, WormError, compute_record_hash};
use serde::{Deserialize, Serialize};

const MODBUS_TIMEOUT: Duration = Duration::from_secs(2);
const MODBUS_START_ADDRESS: u16 = 0;
const MODBUS_QUANTITY: u16 = 4;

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

/// Execute the complete FAT/SAT acceptance suite (`FAT-01`..`FAT-04`) against `plc_addr` and `unit_id`.
#[must_use]
pub fn run_fat_suite(plc_addr: &str, unit_id: u8) -> FatReport {
    let generated_at_ms = now_unix_ms();
    let checks = vec![
        run_timed_check("FAT-01", "Modbus TCP FC03 Loop Check", || {
            run_fat_01_modbus_fc03(plc_addr, unit_id, generated_at_ms)
        }),
        run_timed_check("FAT-02", "ISA-18.2 Alarm Lifecycle", || {
            run_fat_02_isa18_alarm_cycle()
        }),
        run_timed_check("FAT-03", "WORM Hash Chain & Tamper Check", || {
            run_fat_03_worm_chain_tamper()
        }),
        run_timed_check("FAT-04", "HA Failover & Split-Brain Fencing", || {
            run_fat_04_ha_failover_fencing()
        }),
    ];

    let total_checks = checks.len();
    let passed_checks = checks.iter().filter(|c| c.passed).count();
    let failed_checks = total_checks.saturating_sub(passed_checks);
    let all_passed = failed_checks == 0;

    FatReport {
        plc_addr: plc_addr.to_owned(),
        unit_id,
        generated_at_ms,
        all_passed,
        total_checks,
        passed_checks,
        failed_checks,
        checks,
    }
}

fn run_timed_check<F>(id: &str, name: &str, f: F) -> FatCheckResult
where
    F: FnOnce() -> Result<String, String>,
{
    let start = Instant::now();
    let outcome = f();
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    match outcome {
        Ok(detail) => FatCheckResult {
            id: id.to_owned(),
            name: name.to_owned(),
            passed: true,
            duration_ms,
            detail,
        },
        Err(detail) => FatCheckResult {
            id: id.to_owned(),
            name: name.to_owned(),
            passed: false,
            duration_ms,
            detail,
        },
    }
}

fn run_fat_01_modbus_fc03(plc_addr: &str, unit_id: u8, now_ms: i64) -> Result<String, String> {
    let addrs: Vec<_> = plc_addr
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve PLC address '{plc_addr}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "PLC address '{plc_addr}' resolved to zero endpoints"
        ));
    }

    let mut stream: Option<TcpStream> = None;
    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, MODBUS_TIMEOUT) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(e) => {
                last_err = format!("{addr}: {e}");
            }
        }
    }

    let Some(mut stream) = stream else {
        return Err(format!(
            "Modbus TCP connect to '{plc_addr}' failed: {last_err}"
        ));
    };

    stream
        .set_read_timeout(Some(MODBUS_TIMEOUT))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(MODBUS_TIMEOUT))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let tx_id = 1_u16;
    let req = ModbusTcpFrame::new(
        tx_id,
        unit_id,
        ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address: MODBUS_START_ADDRESS,
            quantity: MODBUS_QUANTITY,
        },
    );
    let wire = req
        .encode_request()
        .map_err(|e| format!("failed to encode Modbus FC03 request: {e}"))?;
    stream
        .write_all(&wire)
        .map_err(|e| format!("failed to write Modbus FC03 request: {e}"))?;

    let mut mbap = [0_u8; MBAP_HEADER_LEN - 1];
    stream
        .read_exact(&mut mbap)
        .map_err(|e| format!("failed to read Modbus MBAP header: {e}"))?;
    let length = u16::from_be_bytes([mbap[4], mbap[5]]) as usize;
    if !(2..=260).contains(&length) {
        return Err(format!("invalid Modbus response length {length}"));
    }

    let header_len = mbap.len();
    let mut resp_bytes = Vec::with_capacity(header_len + length);
    resp_bytes.extend_from_slice(&mbap);
    resp_bytes.resize(header_len + length, 0);
    let tail = resp_bytes
        .get_mut(header_len..)
        .ok_or_else(|| "invalid Modbus response buffer slice".to_owned())?;
    stream
        .read_exact(tail)
        .map_err(|e| format!("failed to read Modbus response payload: {e}"))?;

    let resp = ModbusTcpFrame::decode_response(&resp_bytes)
        .map_err(|e| format!("failed to decode Modbus FC03 response: {e}"))?;
    if resp.transaction_id != tx_id {
        return Err(format!(
            "Modbus transaction_id mismatch: expected {tx_id}, got {}",
            resp.transaction_id
        ));
    }
    if resp.unit_id != unit_id {
        return Err(format!(
            "Modbus unit_id mismatch: expected {unit_id}, got {}",
            resp.unit_id
        ));
    }

    let values = match resp.pdu {
        ModbusPdu::ReadRegistersResponse { values, .. } => values,
        ModbusPdu::Exception { function, code } => {
            return Err(format!(
                "Modbus exception on FC03 (function=0x{function:02x}, code={code:?})"
            ));
        }
        other => {
            return Err(format!("unexpected Modbus PDU: {other:?}"));
        }
    };

    if values.len() != usize::from(MODBUS_QUANTITY) {
        return Err(format!(
            "expected {} holding registers, received {}",
            MODBUS_QUANTITY,
            values.len()
        ));
    }

    let mut cvt = Cvt::new();
    for (idx, &raw) in values.iter().enumerate() {
        let tag_num = u32::try_from(idx + 1).map_err(|e| format!("tag id overflow: {e}"))?;
        let sample = VtqSample::new(
            TagId(tag_num),
            TagValue::Int(i64::from(raw)),
            now_ms,
            Quality::Good,
        );
        cvt.update(sample)
            .map_err(|e| format!("failed to update CVT tag {tag_num}: {e}"))?;
    }

    Ok(format!(
        "FC03 read {} holding registers from '{plc_addr}' (unit_id={unit_id}): {values:?}",
        values.len()
    ))
}

fn run_fat_02_isa18_alarm_cycle() -> Result<String, String> {
    let mut alarm = AlarmMachine::new(TagId(101));
    if alarm.state() != AlarmState::Normal {
        return Err(format!(
            "expected initial state Normal, got {:?}",
            alarm.state()
        ));
    }

    // Standard active -> ack -> clear -> normal cycle.
    alarm
        .apply(AlarmEvent::Activate, 1_000)
        .map_err(|e| format!("Activate from Normal failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::UnackActive)?;
    alarm
        .apply(AlarmEvent::Acknowledge, 2_000)
        .map_err(|e| format!("Acknowledge from UnackActive failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::AckActive)?;
    alarm
        .apply(AlarmEvent::Clear, 3_000)
        .map_err(|e| format!("Clear from AckActive failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::Normal)?;

    // Clear-before-ack -> UnackCleared -> Ack -> Normal cycle.
    alarm
        .apply(AlarmEvent::Activate, 4_000)
        .map_err(|e| format!("second Activate failed: {e}"))?;
    alarm
        .apply(AlarmEvent::Clear, 5_000)
        .map_err(|e| format!("Clear from UnackActive failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::UnackCleared)?;
    alarm
        .apply(AlarmEvent::Acknowledge, 6_000)
        .map_err(|e| format!("Acknowledge from UnackCleared failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::Normal)?;

    // Shelving retains physical condition across Unshelve.
    alarm
        .apply(AlarmEvent::Shelve, 7_000)
        .map_err(|e| format!("Shelve failed: {e}"))?;
    alarm
        .apply(AlarmEvent::Activate, 8_000)
        .map_err(|e| format!("Activate while Shelved failed: {e}"))?;
    alarm
        .apply(AlarmEvent::Unshelve, 9_000)
        .map_err(|e| format!("Unshelve failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::UnackActive)?;
    alarm
        .apply(AlarmEvent::Clear, 10_000)
        .map_err(|e| format!("Clear after Unshelve failed: {e}"))?;
    alarm
        .apply(AlarmEvent::Acknowledge, 11_000)
        .map_err(|e| format!("Acknowledge after Unshelve clear failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::Normal)?;

    // Invalid transition rejection check.
    let invalid = alarm.apply(AlarmEvent::Acknowledge, 12_000);
    if !matches!(invalid, Err(CoreError::InvalidAlarmTransition { .. })) {
        return Err(format!(
            "expected InvalidAlarmTransition when acknowledging Normal alarm, got {invalid:?}"
        ));
    }

    Ok("verified ISA-18.2 Normal/UnackActive/AckActive/UnackCleared/Shelved transitions and invalid-transition guard".to_owned())
}

fn expect_alarm_state(machine: &AlarmMachine, expected: AlarmState) -> Result<(), String> {
    if machine.state() != expected {
        return Err(format!(
            "alarm state mismatch: expected {expected:?}, got {:?}",
            machine.state()
        ));
    }
    Ok(())
}

fn run_fat_03_worm_chain_tamper() -> Result<String, String> {
    let mut chain = HashChain::new();
    chain.append(1_000, "fat-signer-01", "fat.start", r#"{"suite":"fat"}"#);
    chain.append(
        2_000,
        "fat-signer-01",
        "ha.promote",
        r#"{"node":"fat-node-a","term":1}"#,
    );
    chain.append(
        3_000,
        "fat-signer-01",
        "alarm.ack",
        r#"{"tag_id":101,"operator":"op.amina"}"#,
    );

    HashChain::verify_slice(chain.records())
        .map_err(|e| format!("intact WORM hash chain verification failed: {e}"))?;

    // Tamper middle record payload and check HashMismatch detection.
    let mut tampered = chain.records().to_vec();
    {
        let middle = tampered
            .get_mut(1)
            .ok_or_else(|| "expected at least 2 WORM records for tamper check".to_owned())?;
        middle.payload = r#"{"node":"fat-node-a","term":999}"#.to_owned();
    }
    let hash_err = HashChain::verify_slice(&tampered);
    if !matches!(hash_err, Err(WormError::HashMismatch { sequence: 1, .. })) {
        return Err(format!(
            "expected WormError::HashMismatch at sequence 1, got {hash_err:?}"
        ));
    }

    // Recompute middle record hash and check BrokenLink on successor record 2.
    {
        let middle = tampered
            .get_mut(1)
            .ok_or_else(|| "expected at least 2 WORM records for link check".to_owned())?;
        middle.record_hash = compute_record_hash(
            middle.sequence,
            middle.timestamp_ms,
            &middle.signer_kid,
            &middle.event_type,
            &middle.payload,
            &middle.prev_hash,
        );
    }
    let link_err = HashChain::verify_slice(&tampered);
    if !matches!(link_err, Err(WormError::BrokenLink { sequence: 2, .. })) {
        return Err(format!(
            "expected WormError::BrokenLink at sequence 2, got {link_err:?}"
        ));
    }

    // Slice past first record and check SequenceGap detection.
    let truncated = chain
        .records()
        .get(1..)
        .ok_or_else(|| "expected at least 1 WORM record for sequence gap check".to_owned())?;
    let gap_err = HashChain::verify_slice(truncated);
    if !matches!(
        gap_err,
        Err(WormError::SequenceGap {
            index: 0,
            expected: 0,
            found: 1,
        })
    ) {
        return Err(format!(
            "expected WormError::SequenceGap on deleted record, got {gap_err:?}"
        ));
    }

    let head = chain
        .head_hash()
        .ok_or_else(|| "missing WORM chain head hash".to_owned())?;
    Ok(format!(
        "verified {} WORM records and HashMismatch/BrokenLink/SequenceGap tamper rejection (head={head})",
        chain.len()
    ))
}

fn run_fat_04_ha_failover_fencing() -> Result<String, String> {
    let mut node_a = HaController::new(HaConfig {
        node_id: "fat-node-a".to_owned(),
        ..HaConfig::default()
    })
    .map_err(|e| format!("failed to construct node_a: {e}"))?;
    let mut node_b = HaController::new(HaConfig {
        node_id: "fat-node-b".to_owned(),
        ..HaConfig::default()
    })
    .map_err(|e| format!("failed to construct node_b: {e}"))?;

    node_a
        .update_connectivity(4, 4, true, 10_000)
        .map_err(|e| format!("node_a connectivity failed: {e}"))?;
    node_b
        .update_connectivity(4, 4, true, 10_000)
        .map_err(|e| format!("node_b connectivity failed: {e}"))?;

    let promo_a = node_a
        .promote(10_000)
        .map_err(|e| format!("node_a initial promote failed: {e}"))?;
    if promo_a.term != 1 || !node_a.can_open_plc_write_socket(10_000) {
        return Err("node_a failed to assume active term 1 write authority".to_owned());
    }
    let token_a = node_a
        .fencing_token()
        .ok_or_else(|| "node_a missing fencing token after promotion".to_owned())?;

    // Standby tracks peer lease and stays blocked from PLC writes and premature promotion.
    let exp_a = node_a
        .lease_expires_at_ms()
        .ok_or_else(|| "node_a missing active lease expiration".to_owned())?;
    node_b
        .observe_peer_lease("fat-node-a", token_a.term, exp_a, 10_500)
        .map_err(|e| format!("node_b observe_peer_lease failed: {e}"))?;
    if node_b.can_open_plc_write_socket(10_500) {
        return Err("standby node_b permitted PLC write socket".to_owned());
    }

    let during_skew = node_b.promote(20_500);
    if !matches!(during_skew, Err(CoreError::LeaseNotExpired { .. })) {
        return Err(format!(
            "expected LeaseNotExpired during clock-skew window, got {during_skew:?}"
        ));
    }

    // Failover succeeds once lease + clock-skew margin expires (20_000 + 1_500 = 21_500).
    let promo_b = node_b
        .promote(21_500)
        .map_err(|e| format!("node_b failover promote failed: {e}"))?;
    if promo_b.term != 2 || !node_b.can_open_plc_write_socket(21_500) {
        return Err("node_b failed to assume active term 2 write authority".to_owned());
    }
    let token_b = node_b
        .fencing_token()
        .ok_or_else(|| "node_b missing fencing token after failover".to_owned())?;

    // Southbound FencingGuard accepts term 1 -> term 2 and rejects stale term 1 writes.
    let mut guard = FencingGuard::new();
    guard
        .validate_write(token_a.term)
        .map_err(|e| format!("guard rejected initial term 1 write: {e}"))?;
    guard
        .validate_write(token_b.term)
        .map_err(|e| format!("guard rejected failover term 2 write: {e}"))?;
    let stale_err = guard.validate_write(token_a.term);
    if !matches!(
        stale_err,
        Err(CoreError::StaleFencingToken {
            token_term: 1,
            highest_seen_term: 2,
        })
    ) {
        return Err(format!(
            "expected StaleFencingToken for stale term 1 write, got {stale_err:?}"
        ));
    }

    // Partition heals: stale Active node_a observes term 2 lease and self-fences immediately.
    let exp_b = node_b
        .lease_expires_at_ms()
        .ok_or_else(|| "node_b missing active lease expiration".to_owned())?;
    let fence_tx = node_a
        .observe_peer_lease("fat-node-b", token_b.term, exp_b, 21_600)
        .map_err(|e| format!("node_a observe_peer_lease failed: {e}"))?
        .ok_or_else(|| "expected node_a to fence on higher-term peer lease".to_owned())?;

    if fence_tx.kind != HaTransitionKind::Fence
        || node_a.role() != HaRole::Fenced
        || !node_a.is_fenced()
        || node_a.can_open_plc_write_socket(21_600)
    {
        return Err("node_a failed to enter Fenced state and close PLC write socket".to_owned());
    }

    let fence_json = fence_tx
        .audit
        .to_canonical_json()
        .map_err(|e| format!("failed to serialize HA fence audit payload: {e}"))?;
    if !fence_json.contains("\"kind\":\"fence\"") {
        return Err("HA fence audit JSON missing expected transition kind".to_owned());
    }

    Ok("verified lease+skew failover (term 1 -> term 2), Standby write-socket block, FencingGuard stale-term rejection, and split-brain Fence".to_owned())
}

fn escape_markdown_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_plc_fat_checks_pass_and_report_formats_are_valid() -> Result<(), String> {
        let alarm_detail = run_fat_02_isa18_alarm_cycle()?;
        assert!(alarm_detail.contains("ISA-18.2"));

        let worm_detail = run_fat_03_worm_chain_tamper()?;
        assert!(worm_detail.contains("HashMismatch"));

        let ha_detail = run_fat_04_ha_failover_fencing()?;
        assert!(ha_detail.contains("FencingGuard"));

        let report = FatReport {
            plc_addr: "127.0.0.1:5020".to_owned(),
            unit_id: 1,
            generated_at_ms: 1_700_000_000_000,
            all_passed: false,
            total_checks: 2,
            passed_checks: 1,
            failed_checks: 1,
            checks: vec![
                FatCheckResult {
                    id: "FAT-01".to_owned(),
                    name: "Modbus TCP FC03 Loop Check".to_owned(),
                    passed: false,
                    duration_ms: 3,
                    detail: "connect error | test".to_owned(),
                },
                FatCheckResult {
                    id: "FAT-02".to_owned(),
                    name: "ISA-18.2 Alarm Lifecycle".to_owned(),
                    passed: true,
                    duration_ms: 1,
                    detail: alarm_detail,
                },
            ],
        };

        let json = report.to_json().map_err(|e| e.to_string())?;
        assert!(json.contains("\"FAT-01\""));
        let md = report.to_markdown();
        assert!(md.contains("# SCADA FAT/SAT Acceptance Report"));
        assert!(md.contains("connect error \\| test"));
        Ok(())
    }
}
