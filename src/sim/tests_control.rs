//! Control-protocol, CLI, and loopback socket tests.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

use fieldr_modbus::{FunctionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};

use super::fault::SimShared;
use super::*;

type TestResult = Result<(), String>;

fn core(scenario: Scenario) -> Result<SimCore, String> {
    SimCore::new(scenario, 7, None).map_err(|e| e.to_string())
}

#[test]
fn control_commands_parse() {
    use ControlCommand as C;
    use ControlParseError as E;
    assert_eq!(parse_command("pause 250"), Ok(C::Pause(250)));
    assert_eq!(parse_command("  rst "), Ok(C::Rst));
    assert_eq!(parse_command("freeze"), Ok(C::Freeze));
    assert_eq!(parse_command("thaw"), Ok(C::Thaw));
    assert_eq!(parse_command("stats"), Ok(C::Stats));
    assert_eq!(
        parse_command("step 3 1200"),
        Ok(C::Step {
            table: Table::Holding,
            address: 3,
            value: 1200
        })
    );
    assert_eq!(
        parse_command("step ir:900 7"),
        Ok(C::Step {
            table: Table::Input,
            address: 900,
            value: 7
        })
    );
    assert_eq!(
        parse_command("step hr:4 0"),
        Ok(C::Step {
            table: Table::Holding,
            address: 4,
            value: 0
        })
    );
    assert_eq!(parse_command(""), Err(E::Empty));
    assert_eq!(parse_command("explode"), Err(E::UnknownCommand));
    assert_eq!(parse_command("pause"), Err(E::WrongArgumentCount));
    assert_eq!(parse_command("pause abc"), Err(E::InvalidArgument));
    assert_eq!(parse_command("pause 60001"), Err(E::PauseTooLong));
    assert_eq!(parse_command("freeze now"), Err(E::WrongArgumentCount));
    assert_eq!(parse_command("step 70000 1"), Err(E::InvalidArgument));
    assert_eq!(parse_command("step 1 70000"), Err(E::InvalidArgument));
}

#[test]
fn control_freeze_thaw_step_and_stats() -> TestResult {
    let shared = SimShared::new(core(Scenario::Feeder)?);
    assert_eq!(shared.handle_line("bogus"), "ERR unknown command");
    assert_eq!(shared.handle_line("freeze"), "OK");
    let ticks = shared.core().stats().ticks;
    shared.core().tick(10.0);
    assert_eq!(
        shared.core().stats().ticks,
        ticks,
        "frozen dynamics do not advance"
    );
    assert!(shared.handle_line("stats").contains("frozen=true"));
    assert_eq!(shared.handle_line("step 0 1234"), "OK");
    assert_eq!(shared.core().bank().get_holding_register(0), Some(1234));
    assert_eq!(shared.handle_line("thaw"), "OK");
    shared.core().tick(10.0);
    assert_eq!(
        shared.core().bank().get_holding_register(0),
        Some(1234),
        "forced value survives ticks"
    );
    assert!(shared.handle_line("step 5000 1").starts_with("ERR"));
    assert!(shared.handle_line("pause 1").starts_with("OK"));
    assert!(shared.handle_line("stats").contains("pauses=1"));
    Ok(())
}

#[test]
fn cli_flags_parse() -> TestResult {
    let args = [
        "--bind",
        "127.0.0.1:0",
        "--unit-id",
        "7",
        "--interval-ms",
        "250",
        "--scenario",
        "tank-farm",
        "--seed",
        "9",
        "--fence-register",
        "500",
        "--control",
        "127.0.0.1:0",
        "--print-map",
    ];
    let cfg = parse_args(args.into_iter().map(str::to_owned))
        .map_err(|e| e.to_string())?
        .ok_or("expected config")?;
    assert_eq!(cfg.unit_id, 7);
    assert_eq!(cfg.interval_ms, 250);
    assert_eq!(cfg.scenario, Scenario::TankFarm);
    assert_eq!(cfg.seed, 9);
    assert_eq!(cfg.fence_register, Some(500));
    assert_eq!(cfg.control.as_deref(), Some("127.0.0.1:0"));
    assert!(cfg.print_map);
    let default = parse_args(std::iter::empty())
        .map_err(|e| e.to_string())?
        .ok_or("config")?;
    assert_eq!(default.scenario, Scenario::Wastewater);
    assert!(parse_args(["--scenario".to_owned(), "x".to_owned()]).is_err());
    assert!(parse_args(["--interval-ms".to_owned(), "0".to_owned()]).is_err());
    assert!(parse_args(["--nope".to_owned()]).is_err());
    assert!(
        parse_args(["-h".to_owned()])
            .map_err(|e| e.to_string())?
            .is_none()
    );
    Ok(())
}

fn exchange(stream: &mut TcpStream, pdu: ModbusPdu) -> Result<ModbusPdu, String> {
    let wire = ModbusTcpFrame::new(1, 1, pdu)
        .encode_request()
        .map_err(|e| e.to_string())?;
    stream.write_all(&wire).map_err(|e| e.to_string())?;
    let mut head = [0u8; MBAP_HEADER_LEN];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    let [_, _, _, _, len_hi, len_lo, _] = head;
    let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    let mut tail = vec![0u8; len.saturating_sub(1)];
    stream.read_exact(&mut tail).map_err(|e| e.to_string())?;
    let mut all = head.to_vec();
    all.extend_from_slice(&tail);
    ModbusTcpFrame::decode_response(&all)
        .map(|f| f.pdu)
        .map_err(|e| e.to_string())
}

#[test]
fn loopback_modbus_and_control_port() -> TestResult {
    let cfg = SimConfig {
        bind: "127.0.0.1:0".to_owned(),
        control: Some("127.0.0.1:0".to_owned()),
        interval_ms: 3_600_000,
        ..SimConfig::default()
    };
    let server = SimServer::bind(&cfg).map_err(|e| e.to_string())?;
    let plc = server.local_addr().map_err(|e| e.to_string())?;
    let ctl = server
        .control_addr()
        .map_err(|e| e.to_string())?
        .ok_or("no control addr")?;
    thread::spawn(move || server.serve());

    let mut modbus = TcpStream::connect(plc).map_err(|e| e.to_string())?;
    modbus
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let resp = exchange(
        &mut modbus,
        ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address: 0,
            quantity: 7,
        },
    )?;
    assert!(
        matches!(resp, ModbusPdu::ReadRegistersResponse { ref values, .. } if values.len() == 7)
    );

    let control = TcpStream::connect(ctl).map_err(|e| e.to_string())?;
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut writer = control.try_clone().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(control);
    let mut ask = |line: &str| -> Result<String, String> {
        writer
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|e| e.to_string())?;
        let mut reply = String::new();
        reader.read_line(&mut reply).map_err(|e| e.to_string())?;
        Ok(reply.trim().to_owned())
    };
    assert_eq!(ask("freeze")?, "OK");
    assert!(ask("stats")?.contains("frozen=true"));
    assert_eq!(ask("nonsense")?, "ERR unknown command");
    assert_eq!(ask("rst")?, "OK");

    let mut byte = [0u8; 1];
    let dropped = modbus.read(&mut byte);
    assert!(
        !matches!(dropped, Ok(n) if n > 0),
        "rst drops client connections"
    );
    let stats = ask("stats")?;
    assert!(
        stats.contains("resets=1") && stats.contains("requests=1"),
        "{stats}"
    );

    let long = "x".repeat(300);
    assert_eq!(ask(&long)?, "ERR line too long");
    Ok(())
}
