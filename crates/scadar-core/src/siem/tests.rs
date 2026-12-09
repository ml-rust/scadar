use super::*;

#[test]
fn formats_rfc5424_and_cef_for_all_security_event_kinds() {
    let kinds = [
        (SecurityEventKind::Auth, SecuritySeverity::Notice, "AUTH"),
        (
            SecurityEventKind::ConfigReload,
            SecuritySeverity::Informational,
            "CONFIG_RELOAD",
        ),
        (
            SecurityEventKind::PlcCommsLoss,
            SecuritySeverity::Critical,
            "PLC_COMMS_LOSS",
        ),
        (
            SecurityEventKind::WormSeal,
            SecuritySeverity::Notice,
            "WORM_SEAL",
        ),
        (
            SecurityEventKind::ManualLabEntry,
            SecuritySeverity::Informational,
            "MANUAL_LAB_ENTRY",
        ),
    ];

    // 2026-12-08T00:00:00.500Z
    let ts_ms = 1_796_688_000_500_i64;
    for (kind, severity, expected_id) in kinds {
        let ev = SecurityEvent::new(
            kind,
            severity,
            ts_ms,
            "edge-wwtp-01",
            "scadar-shadow",
            "op.amina",
            "test event",
        )
        .with_detail("plc", "10.0.0.12");

        let rfc = format_rfc5424(&ev);
        let expected_pri = 10 * 8 + severity.syslog_code();
        assert!(rfc.starts_with(&format!("<{expected_pri}>1 2026-12-08T00:00:00.500Z ")));
        assert!(rfc.contains(&format!("edge-wwtp-01 scadar-shadow - {expected_id} ")));
        assert!(rfc.contains("[scadar@32473 actor=\"op.amina\" plc=\"10.0.0.12\"] test event"));

        let cef = format_cef(&ev);
        assert!(cef.starts_with("CEF:0|ml-rust|scadar|"));
        assert!(cef.contains(&format!(
            "|{expected_id}|{}|{}|",
            kind.display_name(),
            severity.cef_code()
        )));
        assert!(cef.contains("suser=op.amina"));
        assert!(cef.contains("plc=10.0.0.12"));
    }
}

#[test]
fn escapes_injection_and_delimiters_in_rfc5424_and_cef() {
    let ev = SecurityEvent::new(
        SecurityEventKind::ManualLabEntry,
        SecuritySeverity::Warning,
        0,
        "edge 01\n",
        "scadar",
        "lab\"user]\\",
        "BOD5=18.5\nforged=1",
    )
    .with_detail("lab_id", "LAB=01\\A");

    let rfc = format_rfc5424(&ev);
    assert!(!rfc.contains('\n'));
    assert!(rfc.starts_with("<84>1 1970-01-01T00:00:00.000Z edge01 scadar - MANUAL_LAB_ENTRY "));
    assert!(rfc.contains("actor=\"lab\\\"user\\]\\\\\""));

    let cef = format_cef(&ev);
    assert!(!cef.contains('\n'));
    assert!(cef.contains("msg=BOD5\\=18.5\\nforged\\=1"));
    assert!(cef.contains("lab_id=LAB\\=01\\\\A"));
}

const ALL_KINDS: [SecurityEventKind; 15] = [
    SecurityEventKind::Auth,
    SecurityEventKind::ConfigReload,
    SecurityEventKind::PlcCommsLoss,
    SecurityEventKind::WormSeal,
    SecurityEventKind::ManualLabEntry,
    SecurityEventKind::AuthFailureBurst,
    SecurityEventKind::BreakGlassUse,
    SecurityEventKind::WriteDenied,
    SecurityEventKind::ConfigChange,
    SecurityEventKind::NewModbusPeer,
    SecurityEventKind::UnexpectedFunctionCode,
    SecurityEventKind::ClockStep,
    SecurityEventKind::TimeSyncDegraded,
    SecurityEventKind::CertExpiry,
    SecurityEventKind::AuditChainFailure,
];

#[test]
fn new_kinds_format_through_rfc5424_and_cef() {
    for kind in ALL_KINDS {
        let ev = SecurityEvent::new(kind, kind.default_severity(), 0, "h", "a", "x", "m");
        assert!(format_rfc5424(&ev).contains(&format!(" - {} ", kind.event_id())));
        let cef = format_cef(&ev);
        assert!(cef.contains(&format!("|{}|{}|", kind.event_id(), kind.display_name())));
    }
}

#[test]
fn event_ids_and_types_are_unique() {
    let ids: std::collections::BTreeSet<_> = ALL_KINDS.iter().map(|k| k.event_id()).collect();
    let types: std::collections::BTreeSet<_> = ALL_KINDS.iter().map(|k| k.event_type()).collect();
    assert_eq!(ids.len(), ALL_KINDS.len());
    assert_eq!(types.len(), ALL_KINDS.len());
    assert!(types.iter().all(|t| t.starts_with("security.")));
}

#[test]
fn severity_and_suppression_table() {
    use SecurityEventKind as K;
    use SecuritySeverity as S;
    assert_eq!(K::BreakGlassUse.default_severity(), S::Alert);
    assert_eq!(K::AuditChainFailure.default_severity(), S::Critical);
    assert_eq!(K::ClockStep.default_severity(), S::Error);
    assert_eq!(K::ConfigChange.default_severity(), S::Notice);
    for k in [
        K::WriteDenied,
        K::AuthFailureBurst,
        K::NewModbusPeer,
        K::UnexpectedFunctionCode,
        K::TimeSyncDegraded,
        K::CertExpiry,
    ] {
        assert_eq!(k.default_severity(), S::Warning);
    }
    let unsuppressible: Vec<_> = ALL_KINDS
        .iter()
        .filter(|k| k.is_unsuppressible())
        .copied()
        .collect();
    assert_eq!(
        unsuppressible,
        [K::BreakGlassUse, K::ClockStep, K::AuditChainFailure]
    );
}

#[test]
fn serde_names_are_frozen() -> Result<(), serde_json::Error> {
    let names = [
        (SecurityEventKind::Auth, "\"auth\""),
        (SecurityEventKind::ManualLabEntry, "\"manual_lab_entry\""),
        (
            SecurityEventKind::AuthFailureBurst,
            "\"auth_failure_burst\"",
        ),
        (SecurityEventKind::NewModbusPeer, "\"new_modbus_peer\""),
        (
            SecurityEventKind::AuditChainFailure,
            "\"audit_chain_failure\"",
        ),
    ];
    for (kind, json) in names {
        assert_eq!(serde_json::to_string(&kind)?, json);
    }
    Ok(())
}
