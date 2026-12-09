//! End-to-end integration tests for `scadar::run_fat_suite` and the `scadar-fat` CLI binary
//! against an ephemeral `fieldr_modbus::ModbusRegisterBank` TCP server (`127.0.0.1:0`).

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fieldr_modbus::{
    ExceptionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusRegisterBank, ModbusTcpFrame,
};
use scadar::{FatReport, run_fat_suite};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn spawn_modbus_server(
    mut bank: ModbusRegisterBank,
    unit_id: u8,
    shutdown: Arc<AtomicBool>,
) -> TestResult<(SocketAddr, thread::JoinHandle<()>)> {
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
                    let mut mbap = [0_u8; MBAP_HEADER_LEN - 1];
                    while stream.read_exact(&mut mbap).is_ok() {
                        let length = u16::from_be_bytes([mbap[4], mbap[5]]) as usize;
                        if !(2..=260).contains(&length) {
                            break;
                        }
                        let header_len = mbap.len();
                        let mut frame_bytes = Vec::with_capacity(header_len + length);
                        frame_bytes.extend_from_slice(&mbap);
                        frame_bytes.resize(header_len + length, 0);
                        let Some(tail) = frame_bytes.get_mut(header_len..) else {
                            break;
                        };
                        if stream.read_exact(tail).is_err() {
                            break;
                        }

                        let Ok(req) = ModbusTcpFrame::decode_request(&frame_bytes) else {
                            break;
                        };
                        let resp =
                            if req.unit_id != unit_id && req.unit_id != 0 && req.unit_id != 255 {
                                ModbusTcpFrame::new(
                                    req.transaction_id,
                                    req.unit_id,
                                    ModbusPdu::Exception {
                                        function: req.pdu.function_byte(),
                                        code: ExceptionCode::GatewayTargetFailed,
                                    },
                                )
                            } else {
                                bank.handle_tcp_frame(&req)
                            };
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

fn unique_temp_dir(label: &str) -> TestResult<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("scadar-fat-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn run_fat_suite_passes_all_checks_and_formats_json_and_markdown() -> TestResult<()> {
    let mut bank = ModbusRegisterBank::new();
    bank.insert_holding_registers(0, &[2_150, 225, 145, 712]);

    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, server_handle) = spawn_modbus_server(bank, 1, Arc::clone(&shutdown))?;

    let plc_addr = addr.to_string();
    let report = run_fat_suite(&plc_addr, 1);

    shutdown.store(true, Ordering::Relaxed);
    let _ = server_handle.join();

    assert!(report.all_passed);
    assert_eq!(report.total_checks, 4);
    assert_eq!(report.passed_checks, 4);
    assert_eq!(report.failed_checks, 0);
    assert_eq!(
        report
            .checks
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        vec!["FAT-01", "FAT-02", "FAT-03", "FAT-04"]
    );
    for check in &report.checks {
        assert!(check.passed, "{} failed: {}", check.id, check.detail);
    }

    let json = report.to_json()?;
    let decoded: FatReport = serde_json::from_str(&json)?;
    assert_eq!(decoded, report);

    let md = report.to_markdown();
    assert!(md.contains("# SCADA FAT/SAT Acceptance Report"));
    assert!(md.contains("Overall Result: **PASS**"));
    assert!(md.contains("| FAT-01 |"));
    assert!(md.contains("| FAT-04 |"));
    Ok(())
}

#[test]
fn scadar_fat_cli_writes_reports_on_success_and_fails_on_unreachable_plc() -> TestResult<()> {
    let mut bank = ModbusRegisterBank::new();
    bank.insert_holding_registers(0, &[1_850, 210, 120, 705]);

    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, server_handle) = spawn_modbus_server(bank, 3, Arc::clone(&shutdown))?;

    let temp_dir = unique_temp_dir("cli")?;
    let json_path = temp_dir.join("fat-report.json");
    let md_path = temp_dir.join("fat-report.md");

    let bin_path = env!("CARGO_BIN_EXE_scadar-fat");
    let ok_output = Command::new(bin_path)
        .args([
            "--plc",
            &addr.to_string(),
            "--unit-id",
            "3",
            "--output",
            &json_path.to_string_lossy(),
            "--markdown",
            &md_path.to_string_lossy(),
        ])
        .output()?;

    shutdown.store(true, Ordering::Relaxed);
    let _ = server_handle.join();

    assert!(
        ok_output.status.success(),
        "scadar-fat exited non-zero: stderr={}",
        String::from_utf8_lossy(&ok_output.stderr)
    );

    let saved_json = fs::read_to_string(&json_path)?;
    let parsed: FatReport = serde_json::from_str(&saved_json)?;
    assert!(parsed.all_passed);
    assert_eq!(parsed.unit_id, 3);
    assert_eq!(parsed.passed_checks, 4);

    let saved_md = fs::read_to_string(&md_path)?;
    assert!(saved_md.contains("Overall Result: **PASS**"));
    assert!(saved_md.contains("Checks Passed: 4/4"));

    // Bind and immediately drop an ephemeral listener to obtain an unreachable loopback port.
    let closed_listener = TcpListener::bind("127.0.0.1:0")?;
    let closed_addr = closed_listener.local_addr()?;
    drop(closed_listener);

    let fail_output = Command::new(bin_path)
        .args(["--plc", &closed_addr.to_string(), "--unit-id", "1"])
        .output()?;

    assert!(!fail_output.status.success());
    let fail_report: FatReport = serde_json::from_slice(&fail_output.stdout)?;
    assert!(!fail_report.all_passed);
    assert_eq!(fail_report.passed_checks, 3);
    assert_eq!(fail_report.failed_checks, 1);

    let fat_01 = fail_report
        .checks
        .iter()
        .find(|c| c.id == "FAT-01")
        .ok_or("missing FAT-01 result in failure report")?;
    assert!(!fat_01.passed);

    let _ = fs::remove_dir_all(&temp_dir);
    Ok(())
}
