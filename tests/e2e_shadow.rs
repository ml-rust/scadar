//! Shadow historian end-to-end integration test:
//! Modbus TCP register bank -> `fieldr-modbus` TCP polling -> `Cvt` + `SqliteStore` + `HashChain`
//! -> backdated 5-day `BOD5` `LabSample` -> sealed `ComplianceReport` + `ArchiveManifest`
//! -> offline `scadar_worm::verify_bundle` -> SIEM RFC 5424 / CEF -> `scadar-hmi` 13-byte deltas.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use fieldr_modbus::{FunctionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusRegisterBank, ModbusTcpFrame};
use scadar_core::{
    Cvt, Quality, SecurityEvent, SecurityEventKind, SecuritySeverity, TagClass, TagId, TagValue,
    VtqSample, format_cef, format_rfc5424,
};
use scadar_store::{
    AuditStore, ComplianceReport, ComplianceReportRequest, ContinuousTagBinding, EffluentStandard,
    HistorianSample, HistorianStore, HistorianWriter, HistoryQuery, LabSample, SdtConfig,
    SqliteStore, SwingingDoorCompressor,
};
use scadar_worm::{
    ArchiveBundle, Ed25519SoftwareSigner, HashChain, KeyTrustStore, TrustRoot, verify_bundle,
};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Decode and range-check the MBAP length field.
fn mbap_length(mbap: &[u8]) -> TestResult<usize> {
    let hi = *mbap.get(4).ok_or("short MBAP header")?;
    let lo = *mbap.get(5).ok_or("short MBAP header")?;
    let length = usize::from(u16::from_be_bytes([hi, lo]));
    if !(2..=260).contains(&length) {
        return Err(format!("invalid Modbus frame length {length}").into());
    }
    Ok(length)
}

fn spawn_modbus_server(
    mut bank: ModbusRegisterBank,
    shutdown: Arc<AtomicBool>,
) -> TestResult<(std::net::SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;

    let handle = thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // Accepted sockets inherit O_NONBLOCK from the listener on BSD/macOS.
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut mbap = [0u8; MBAP_HEADER_LEN - 1];
                    while stream.read_exact(&mut mbap).is_ok() {
                        let Ok(length) = mbap_length(&mbap) else {
                            break;
                        };
                        let mut frame_bytes = Vec::with_capacity(6 + length);
                        frame_bytes.extend_from_slice(&mbap);
                        let mut tail = vec![0u8; length];
                        if stream.read_exact(&mut tail).is_err() {
                            break;
                        }
                        frame_bytes.extend_from_slice(&tail);

                        let Ok(req) = ModbusTcpFrame::decode_request(&frame_bytes) else {
                            break;
                        };
                        let resp = bank.handle_tcp_frame(&req);
                        let Ok(wire) = resp.encode_response() else {
                            break;
                        };
                        if stream.write_all(&wire).is_err() {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    Ok((addr, handle))
}

fn read_holding_registers(
    stream: &mut TcpStream,
    tx_id: u16,
    unit_id: u8,
    start_address: u16,
    quantity: u16,
) -> TestResult<Vec<u16>> {
    let req = ModbusTcpFrame::new(
        tx_id,
        unit_id,
        ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address,
            quantity,
        },
    );
    let wire = req.encode_request()?;
    stream.write_all(&wire)?;

    let mut mbap = [0u8; MBAP_HEADER_LEN - 1];
    stream.read_exact(&mut mbap)?;
    let length = mbap_length(&mbap)?;
    let mut resp_bytes = Vec::with_capacity(6 + length);
    resp_bytes.extend_from_slice(&mbap);
    let mut tail = vec![0u8; length];
    stream.read_exact(&mut tail)?;
    resp_bytes.extend_from_slice(&tail);

    let resp = ModbusTcpFrame::decode_response(&resp_bytes)?;
    assert_eq!(resp.transaction_id, tx_id);
    assert_eq!(resp.unit_id, unit_id);
    match resp.pdu {
        ModbusPdu::ReadRegistersResponse { values, .. } => Ok(values),
        other => Err(format!("unexpected Modbus PDU: {other:?}").into()),
    }
}

#[test]
fn shadow_historian_compliance_worm_siem_and_hmi_e2e() -> TestResult<()> {
    // 1. Seed a real ModbusRegisterBank with simulated plant process registers:
    //    HR0: inflow = 215.0 m3/h (x10 = 2150)
    //    HR1: aeration DO = 2.25 mg/L (x100 = 225)
    //    HR2: clarifier TSS = 14.5 mg/L (x10 = 145)
    //    HR3: effluent pH = 7.12 pH (x100 = 712)
    let mut bank = ModbusRegisterBank::new();
    bank.insert_holding_registers(0, &[2_150, 225, 145, 712]);

    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, server_handle) = spawn_modbus_server(bank, Arc::clone(&shutdown))?;

    // 2. Poll holding registers over real TCP with fieldr-modbus.
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let regs_t0 = read_holding_registers(&mut stream, 1, 1, 0, 4)?;
    let regs_t1 = read_holding_registers(&mut stream, 2, 1, 0, 4)?;
    drop(stream);
    shutdown.store(true, Ordering::Relaxed);
    let _ = server_handle.join();

    assert_eq!(regs_t0, vec![2_150, 225, 145, 712]);
    assert_eq!(regs_t1, vec![2_150, 225, 145, 712]);

    // 3. Ingest VTQ samples into Cvt + SqliteStore (via SDT) + HashChain.
    let day_ms: i64 = 86_400_000;
    let period_start_ms: i64 = 1_796_000_000_000;
    let period_end_ms: i64 = period_start_ms + 7 * day_ms;

    let mut cvt = Cvt::new();
    let mut store = SqliteStore::open_in_memory()?;
    let root_signer = Ed25519SoftwareSigner::from_seed("site-root", [1u8; 32]);
    let signer = Ed25519SoftwareSigner::from_seed("tpm-edge-wwtp-01", [7u8; 32]);
    let mut chain = HashChain::with_epoch(1);

    let boot_rec = chain
        .append(
            &signer,
            period_start_ms,
            "shadow.start",
            r#"{"mode":"shadow"}"#,
        )?
        .clone();
    store.append_audit(&boot_rec)?;

    let scales = [(1u32, 10.0), (2u32, 100.0), (3u32, 10.0), (4u32, 100.0)];
    let sdt_cfg = SdtConfig::new(0.1, 0, Some(60_000))?;
    // Tag 9 is a Compliance tag outside the polled registers: it must be stored raw.
    let mut writer = HistorianWriter::new(BTreeMap::from([(TagId(9), TagClass::Compliance)]));
    for &(tag_num, _) in &scales {
        writer.register_compressor(TagId(tag_num), SwingingDoorCompressor::new(sdt_cfg))?;
    }
    assert!(
        writer
            .register_compressor(TagId(9), SwingingDoorCompressor::new(sdt_cfg))
            .is_err()
    );

    for (poll_idx, regs) in [&regs_t0, &regs_t1].into_iter().enumerate() {
        let ts_ms = period_start_ms + (i64::try_from(poll_idx)? + 1) * 10_000;
        let mut batch = Vec::new();
        for (i, &(tag_num, scale)) in scales.iter().enumerate() {
            let raw = *regs
                .get(i)
                .ok_or_else(|| format!("missing register at index {i}"))?;
            let val = f64::from(raw) / scale;
            let sample = VtqSample::new(TagId(tag_num), TagValue::Float(val), ts_ms, Quality::Good);
            assert!(cvt.update(sample)?);
            if let Some(out) = writer.process(HistorianSample {
                tag_id: TagId(tag_num),
                timestamp_ms: ts_ms,
                value: val,
                quality: Quality::Good,
            })? {
                batch.push(out);
            }
        }
        // Constant compliance value: SDT would drop the repeat, raw routing keeps both.
        let raw_sample = HistorianSample {
            tag_id: TagId(9),
            timestamp_ms: ts_ms,
            value: 17.4,
            quality: Quality::Good,
        };
        assert_eq!(writer.process(raw_sample)?, Some(raw_sample));
        batch.push(raw_sample);
        store.write_samples(&batch)?;
    }
    let stored_raw = store.query_range(HistoryQuery {
        tag_id: TagId(9),
        start_ms: period_start_ms,
        end_ms: period_end_ms,
        limit: None,
    })?;
    assert_eq!(stored_raw.len(), 2);

    assert_eq!(cvt.len(), 4);
    assert_eq!(cvt.get(TagId(3)).map(|s| s.value.as_f64()), Some(14.5));
    assert_eq!(cvt.get(TagId(4)).map(|s| s.value.as_f64()), Some(7.12));

    // 4. Insert a backdated 5-day BOD5 LabSample (valid time = day 1, entered time = day 6).
    let collected_ts_ns = (period_start_ms + day_ms) * 1_000_000;
    let entered_ts_ns = (period_start_ms + 6 * day_ms) * 1_000_000;
    let bod5_sample = LabSample {
        sample_collected_ts_ns: collected_ts_ns,
        entered_ts_ns,
        parameter: "BOD5".to_owned(),
        value: 17.4,
        unit: "mg/L".to_owned(),
        lab_id: "LAB-CERT-042".to_owned(),
        operator_id: "chemist.farah".to_owned(),
        revision: 1,
    };
    store.record_lab_sample(&bod5_sample)?;

    let lab_audit = chain
        .append(
            &signer,
            period_start_ms + 6 * day_ms,
            "lab.sample.record",
            serde_json::to_string(&bod5_sample)?,
        )?
        .clone();
    store.append_audit(&lab_audit)?;

    // 5. Export a sealed ComplianceReport + ArchiveManifest under Standard A.
    let report_req = ComplianceReportRequest {
        report_id: "WWTP-2026-E2E-001".to_owned(),
        facility_id: "WWTP-PILOT-01".to_owned(),
        period_start_ms,
        period_end_ms,
        generated_at_ms: period_end_ms + 1_000,
        as_of_entered_ts_ns: None,
        standard: EffluentStandard::standard_a(),
        tag_bindings: vec![
            ContinuousTagBinding {
                tag_id: TagId(3),
                parameter: "TSS".to_owned(),
                unit: "mg/L".to_owned(),
            },
            ContinuousTagBinding {
                tag_id: TagId(4),
                parameter: "PH".to_owned(),
                unit: "pH".to_owned(),
            },
        ],
    };
    let report = ComplianceReport::generate(&report_req, &store)?;
    assert!(report.overall_compliant);
    assert_eq!(report.provenance.continuous_sample_count, 2);
    assert_eq!(report.provenance.lab_sample_count, 1);
    assert_eq!(report.evaluations.len(), 3);

    let sealed = report.seal("arch-e2e-001", &mut chain, &signer, period_end_ms + 1_000)?;
    if let Some(last_rec) = chain.records().last() {
        store.append_audit(last_rec)?;
    }
    assert!(sealed.canonical_json.contains("\"WWTP-2026-E2E-001\""));
    assert!(sealed.csv.contains("BOD5,manual_lab,mg/L,1,17.4000"));
    assert!(sealed.csv.contains("TSS,continuous,mg/L,1,14.5000"));
    assert!(sealed.csv.contains("PH,continuous,pH,1,7.1200"));

    // 6. Verify the sealed bundle offline with scadar_worm::verify_bundle.
    let persisted_audit = store.load_all_audit()?;
    assert_eq!(persisted_audit.len(), 3);

    let pinned_root = TrustRoot::from_signer(&root_signer);
    let mut trust_store = KeyTrustStore::new(pinned_root.clone());
    let mut edge_key = signer.trusted_key(period_start_ms - 1_000);
    edge_key.tpm_attestation_digest = Some("sha256:attest-01".to_owned());
    trust_store.admit_key(&root_signer, edge_key)?;
    let bundle = ArchiveBundle {
        manifest: sealed.manifest,
        trust_store,
        records: persisted_audit,
    };
    let verification = verify_bundle(&bundle, &pinned_root)?;
    assert_eq!(verification.archive_id, "arch-e2e-001");
    assert_eq!(verification.verified_records, 3);

    // 7. Check RFC 5424 & CEF security event formatting.
    let seal_event = SecurityEvent::new(
        SecurityEventKind::WormSeal,
        SecuritySeverity::Notice,
        period_end_ms + 1_000,
        "wwtp-edge-01",
        "scadar-shadow",
        "chemist.farah",
        "Sealed weekly compliance report",
    )
    .with_detail("archive_id", "arch-e2e-001")
    .with_detail("report_sha256", &sealed.report_sha256);
    let syslog = format_rfc5424(&seal_event);
    let cef = format_cef(&seal_event);
    assert!(syslog.contains("WORM_SEAL"));
    assert!(syslog.contains("archive_id=\"arch-e2e-001\""));
    assert!(cef.starts_with("CEF:0|ml-rust|scadar|"));
    assert!(cef.contains("|WORM_SEAL|WORM Archive Seal|4|"));

    // 8. Check scadar-hmi 13-byte binary delta encoding/decoding, sprite sheet, and ISA-101 mimic.
    #[cfg(feature = "hmi")]
    {
        use scadar_core::{
            TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagDataType, TagDefinition, WritePolicy,
        };
        use scadar_hmi::{
            BINARY_DELTA_LEN, BinaryDelta, MimicPipe, MimicPlacement, build_sprite_sheet,
            compose_isa101_mimic, decode_batch, encode_batch, validate_svg_bindings,
        };
        use symblr::SymbolRegistry;

        let mut deltas = Vec::new();
        for (_, sample) in cvt.iter() {
            deltas.push(BinaryDelta::from_vtq(sample)?);
        }
        let encoded = encode_batch(&deltas);
        assert_eq!(encoded.len(), 4 * BINARY_DELTA_LEN);
        let decoded = decode_batch(&encoded)?;
        assert_eq!(decoded, deltas);

        let catalog = TagCatalogConfig {
            schema_version: TAG_CATALOG_SCHEMA_VERSION,
            tags: vec![
                TagDefinition {
                    id: 1,
                    name: "WWTP.INFLOW".to_owned(),
                    data_type: TagDataType::Float,
                    unit: Some("m3/h".to_owned()),
                    faceplate: Some("instrument-analog".to_owned()),
                    max_age_ms: None,
                    write_policy: WritePolicy::default(),
                    class: TagClass::default(),
                    historian: None,
                },
                TagDefinition {
                    id: 2,
                    name: "WWTP.AERATION_DO".to_owned(),
                    data_type: TagDataType::Float,
                    unit: Some("mg/L".to_owned()),
                    faceplate: Some("aeration-basin".to_owned()),
                    max_age_ms: None,
                    write_policy: WritePolicy::default(),
                    class: TagClass::default(),
                    historian: None,
                },
                TagDefinition {
                    id: 3,
                    name: "WWTP.CLARIFIER_TSS".to_owned(),
                    data_type: TagDataType::Float,
                    unit: Some("mg/L".to_owned()),
                    faceplate: Some("clarifier-tss".to_owned()),
                    max_age_ms: None,
                    write_policy: WritePolicy::default(),
                    class: TagClass::default(),
                    historian: None,
                },
                TagDefinition {
                    id: 4,
                    name: "WWTP.EFFLUENT_PH".to_owned(),
                    data_type: TagDataType::Float,
                    unit: Some("pH".to_owned()),
                    faceplate: Some("effluent-valve".to_owned()),
                    max_age_ms: None,
                    write_policy: WritePolicy::default(),
                    class: TagClass::default(),
                    historian: None,
                },
            ],
        };
        let registry = SymbolRegistry::with_builtin_symbols();
        let sprite_sheet = build_sprite_sheet(
            &registry,
            &[
                "pid.instrument.flow_transmitter",
                "water.tank.storage",
                "pid.valve.gate",
                "water.tank.storage",
            ],
        )?;
        assert!(sprite_sheet.contains("id=\"pid.instrument.flow_transmitter\""));
        assert_eq!(sprite_sheet.matches("id=\"water.tank.storage\"").count(), 1);

        let placements = vec![
            MimicPlacement {
                symbol_id: "pid.instrument.flow_transmitter".to_owned(),
                tag_id: "WWTP.INFLOW".to_owned(),
                x: 40.0,
                y: 80.0,
                width: 56.0,
                height: 56.0,
                label: "Inflow".to_owned(),
                faceplate: Some("instrument-analog".to_owned()),
            },
            MimicPlacement {
                symbol_id: "water.tank.storage".to_owned(),
                tag_id: "WWTP.AERATION_DO".to_owned(),
                x: 180.0,
                y: 76.0,
                width: 64.0,
                height: 64.0,
                label: "Aeration".to_owned(),
                faceplate: Some("aeration-basin".to_owned()),
            },
            MimicPlacement {
                symbol_id: "water.tank.storage".to_owned(),
                tag_id: "WWTP.CLARIFIER_TSS".to_owned(),
                x: 340.0,
                y: 76.0,
                width: 64.0,
                height: 64.0,
                label: "Clarifier".to_owned(),
                faceplate: Some("clarifier-tss".to_owned()),
            },
            MimicPlacement {
                symbol_id: "pid.valve.gate".to_owned(),
                tag_id: "WWTP.EFFLUENT_PH".to_owned(),
                x: 500.0,
                y: 80.0,
                width: 56.0,
                height: 56.0,
                label: "Effluent".to_owned(),
                faceplate: Some("effluent-valve".to_owned()),
            },
        ];
        let pipes = vec![MimicPipe {
            points: vec![
                (96.0, 108.0),
                (180.0, 108.0),
                (340.0, 108.0),
                (500.0, 108.0),
            ],
            label: Some("Main Train".to_owned()),
            primary: true,
        }];
        let mimic_svg =
            compose_isa101_mimic("WWTP Mimic", 640.0, 240.0, &registry, &placements, &pipes)?;
        let svg_report = validate_svg_bindings(&mimic_svg, &catalog)?;
        assert_eq!(svg_report.bindings.len(), 8);
    }

    Ok(())
}
