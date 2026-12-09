use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fieldr_modbus::{ModbusRegisterBank, ModbusTcpFrame};
use scadar_core::{Quality, TagId, TagValue};

use super::tests::{TestResult, catalog, point, spec};
use super::*;
use crate::config::{DriverArea, DriverKind, PointDataKind, WordOrder};

type Boxed = Box<dyn std::error::Error>;

fn sim_driver() -> Result<SimDriver, Boxed> {
    let mut s = spec(
        DriverKind::Sim,
        "sim",
        vec![
            point("I", DriverArea::Holding, 0, PointDataKind::U16),
            point("B", DriverArea::Coil, 3, PointDataKind::U16),
        ],
    );
    s.fence_register = Some(50);
    Ok(SimDriver::new(&s, &catalog()?)?)
}

fn values(r: &[PointReading]) -> Vec<(TagId, TagValue, Quality)> {
    r.iter()
        .map(|p| (p.tag_id, p.vtq.value.clone(), p.vtq.quality))
        .collect()
}

fn write(tag: u32, value: TagValue, term: Option<u64>) -> WriteCommand {
    WriteCommand {
        request_id: 9,
        tag_id: TagId(tag),
        value,
        fencing_term: term,
    }
}

#[test]
fn sim_polls_scripts_faults_and_fenced_writes() -> TestResult {
    let mut d = sim_driver()?;
    d.set(DriverArea::Holding, 0, 5);
    d.script(1, DriverArea::Holding, 0, 6);
    d.script_fault(2, 1);
    let first = d.poll(10)?;
    assert_eq!(
        values(&first),
        vec![
            (TagId(2), TagValue::Int(5), Quality::Good),
            (TagId(3), TagValue::Bool(false), Quality::Good),
        ]
    );
    assert_eq!(
        values(&d.poll(20)?).first().map(|v| v.1.clone()),
        Some(TagValue::Int(6))
    );
    assert_eq!(d.poll(30), Err(DriverError::Injected));
    assert!(d.poll(40).is_ok());

    assert_eq!(
        d.write(write(3, TagValue::Bool(true), None)),
        Err(DriverError::MissingFencingTerm)
    );
    let ack = d.write(write(3, TagValue::Bool(true), Some(4)))?;
    assert_eq!(ack.fencing_term, Some(4));
    assert_eq!(d.get(DriverArea::Coil, 3), Some(1));
    assert_eq!(d.get(DriverArea::Holding, 53), Some(4));
    d.write(write(2, TagValue::Int(77), Some(5)))?;
    assert_eq!(d.get(DriverArea::Holding, 0), Some(77));
    assert_eq!(
        d.write(write(2, TagValue::Int(1), Some(4))),
        Err(DriverError::Fenced {
            term: 4,
            highest: 5
        })
    );
    assert_eq!(d.get(DriverArea::Holding, 0), Some(77));
    assert_eq!(d.highest_term(), 5);
    Ok(())
}

fn next(rx: &Receiver<DriverEvent>) -> Result<DriverEvent, Boxed> {
    Ok(rx.recv_timeout(Duration::from_secs(5))?)
}

#[test]
fn runner_reports_comm_edges_once() -> TestResult {
    let mut d = sim_driver()?;
    d.set(DriverArea::Holding, 0, 5);
    d.script_fault(1, 2);
    let clock = Arc::new(VirtualClock::new(1_000));
    let (tx, rx) = sync_channel(1);
    let cfg = RunnerConfig {
        poll_ms: 100,
        watchdog_timeout_ms: 250,
        command_capacity: 4,
    };
    let runner = DriverRunner::spawn(Box::new(d), cfg, clock.clone(), tx)?;
    let kinds: Vec<&str> = (0..5)
        .map(|_| next(&rx))
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(|e| match e {
            DriverEvent::Readings { .. } => "readings",
            DriverEvent::CommLost { readings, .. }
                if readings
                    .iter()
                    .all(|r| r.vtq.quality == Quality::BadCommFailure)
                    && readings.first().map(|r| r.vtq.value.clone()) == Some(TagValue::Int(5)) =>
            {
                "lost"
            }
            DriverEvent::CommRestored { .. } => "restored",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        vec!["readings", "lost", "restored", "readings", "readings"]
    );
    assert!(runner.last_ok_ms() >= 1_300);
    // The runner keeps polling, so only check bounds that cannot race.
    assert!(runner.watchdog_expired(u64::MAX));
    assert!(!runner.watchdog_expired(1_000));
    drop(rx);
    runner.join()?;
    Ok(())
}

#[test]
fn runner_applies_writes() -> TestResult {
    let clock = Arc::new(VirtualClock::new(0));
    let (tx, rx) = sync_channel(4);
    let runner = DriverRunner::spawn(
        Box::new(sim_driver()?),
        RunnerConfig {
            poll_ms: 100,
            watchdog_timeout_ms: 1_000,
            command_capacity: 4,
        },
        clock,
        tx,
    )?;
    runner
        .commands()
        .send(write(2, TagValue::Int(42), Some(1)))?;
    let mut seen_value = false;
    let mut acked = false;
    for _ in 0..1_000 {
        match next(&rx)? {
            DriverEvent::WriteResult {
                request_id: 9,
                result,
                ..
            } => acked = result.is_ok(),
            DriverEvent::Readings { readings, .. } if acked => {
                seen_value =
                    readings.first().map(|r| r.vtq.value.clone()) == Some(TagValue::Int(42));
            }
            _ => {}
        }
        if seen_value {
            break;
        }
    }
    assert!(acked && seen_value);
    drop(rx);
    runner.join()?;
    Ok(())
}

/// Serve one client from a register bank until it disconnects; returns the bank.
fn serve(
    bank: ModbusRegisterBank,
) -> Result<(String, JoinHandle<Option<ModbusRegisterBank>>), Boxed> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let handle = thread::Builder::new().spawn(move || {
        let mut bank = bank;
        let (mut s, _) = listener.accept().ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        while let Some(req) = read_request(&mut s) {
            let wire = bank.handle_tcp_frame(&req).encode_response().ok()?;
            s.write_all(&wire).ok()?;
        }
        Some(bank)
    })?;
    Ok((addr, handle))
}

fn read_request(s: &mut TcpStream) -> Option<ModbusTcpFrame> {
    let mut head = [0u8; 6];
    s.read_exact(&mut head).ok()?;
    let [_, _, _, _, l0, l1] = head;
    let mut tail = vec![0u8; usize::from(u16::from_be_bytes([l0, l1]))];
    s.read_exact(&mut tail).ok()?;
    let mut frame = head.to_vec();
    frame.extend_from_slice(&tail);
    ModbusTcpFrame::decode_request(&frame).ok()
}

fn finish(h: JoinHandle<Option<ModbusRegisterBank>>) -> Result<ModbusRegisterBank, Boxed> {
    h.join()
        .map_err(|_| "server thread failed")?
        .ok_or_else(|| "server ended early".into())
}

#[test]
fn modbus_tcp_reads_and_writes_over_loopback() -> TestResult {
    let mut bank = ModbusRegisterBank::new();
    // 1.5f32 little word order at 2..4, u16 at 0, fence at 100..104.
    bank.insert_holding_registers(0, &[7, 0, 0, 0x3FC0]);
    bank.insert_holding_registers(100, &[0; 4]);
    let (addr, h) = serve(bank)?;
    let mut g = point("G", DriverArea::Holding, 2, PointDataKind::F32);
    g.word_order = WordOrder::Little;
    let mut s = spec(
        DriverKind::ModbusTcp,
        &addr,
        vec![point("I", DriverArea::Holding, 0, PointDataKind::U16), g],
    );
    s.fence_register = Some(100);
    let mut d = ModbusTcpDriver::new(&s, &catalog()?)?;
    assert_eq!(
        values(&d.poll(1)?),
        vec![
            (TagId(2), TagValue::Int(7), Quality::Good),
            (TagId(4), TagValue::Float(1.5), Quality::Good),
        ]
    );
    d.write(write(2, TagValue::Int(9), Some(3)))?;
    d.write(write(4, TagValue::Float(-2.0), Some(3)))?;
    let after = values(&d.poll(2)?);
    assert_eq!(after.first().map(|v| v.1.clone()), Some(TagValue::Int(9)));
    assert_eq!(
        after.get(1).map(|v| v.1.clone()),
        Some(TagValue::Float(-2.0))
    );
    assert!(d.is_connected());
    drop(d);
    let bank = finish(h)?;
    let fence: Vec<_> = (100..104)
        .filter_map(|a| bank.get_holding_register(a))
        .collect();
    assert_eq!(fence, vec![0, 0, 0, 3]);
    Ok(())
}

#[test]
fn modbus_tcp_exception_and_backoff() -> TestResult {
    let (addr, h) = serve(ModbusRegisterBank::new())?;
    let s = spec(
        DriverKind::ModbusTcp,
        &addr,
        vec![point("I", DriverArea::Holding, 0, PointDataKind::U16)],
    );
    let mut d = ModbusTcpDriver::new(&s, &catalog()?)?;
    assert_eq!(
        d.poll(1),
        Err(DriverError::Exception {
            function: 3,
            code: 2
        })
    );
    assert!(d.is_connected());
    assert_eq!(d.failures(), 0);
    drop(d);
    finish(h)?;

    // Nothing listens now: connect fails, then backoff holds off the retry.
    let mut d = ModbusTcpDriver::new(&s, &catalog()?)?;
    assert!(matches!(d.poll(1_000), Err(DriverError::Io { .. })));
    assert_eq!(d.failures(), 1);
    assert_eq!(
        d.poll(1_050),
        Err(DriverError::Backoff { retry_at_ms: 1_100 })
    );
    Ok(())
}
