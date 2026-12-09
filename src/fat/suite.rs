//! FAT/SAT suite orchestration and timing.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::alarm::run_fat_02_isa18_alarm_cycle;
use super::ha::run_fat_04_ha_failover_fencing;
use super::modbus::run_fat_01_modbus_fc03;
use super::report::{FatCheckResult, FatReport};
use super::worm::run_fat_03_worm_chain_tamper;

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

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
