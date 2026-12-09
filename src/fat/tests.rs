use super::alarm::run_fat_02_isa18_alarm_cycle;
use super::ha::run_fat_04_ha_failover_fencing;
use super::report::{FatCheckResult, FatReport};
use super::worm::run_fat_03_worm_chain_tamper;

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
