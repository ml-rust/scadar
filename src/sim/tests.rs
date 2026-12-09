//! Library-level tests for the simulator scenarios, writes, fencing, SOE, and control protocol.

use std::collections::BTreeSet;

use fieldr_modbus::{ExceptionCode, FunctionCode, ModbusPdu, ModbusTcpFrame};

use super::*;

type TestResult = Result<(), String>;

fn core(scenario: Scenario) -> Result<SimCore, String> {
    SimCore::new(scenario, 7, None).map_err(|e| e.to_string())
}

fn call(core: &mut SimCore, pdu: ModbusPdu) -> ModbusPdu {
    core.handle_frame(&ModbusTcpFrame::new(1, 1, pdu)).pdu
}

fn read_regs(
    core: &mut SimCore,
    function: FunctionCode,
    start: u16,
    qty: u16,
) -> Result<Vec<u16>, String> {
    match call(
        core,
        ModbusPdu::ReadRequest {
            function,
            start_address: start,
            quantity: qty,
        },
    ) {
        ModbusPdu::ReadRegistersResponse { values, .. } => Ok(values),
        other => Err(format!("unexpected response {other:?}")),
    }
}

fn hr(core: &mut SimCore, addr: u16) -> Result<u16, String> {
    read_regs(core, FunctionCode::ReadHoldingRegisters, addr, 1)?
        .first()
        .copied()
        .ok_or_else(|| "empty read".to_owned())
}

fn bit(core: &mut SimCore, function: FunctionCode, addr: u16) -> Result<bool, String> {
    match call(
        core,
        ModbusPdu::ReadRequest {
            function,
            start_address: addr,
            quantity: 1,
        },
    ) {
        ModbusPdu::ReadBitsResponse { values, .. } => values
            .first()
            .copied()
            .ok_or_else(|| "empty read".to_owned()),
        other => Err(format!("unexpected response {other:?}")),
    }
}

fn di(core: &mut SimCore, addr: u16) -> Result<bool, String> {
    bit(core, FunctionCode::ReadDiscreteInputs, addr)
}

fn co(core: &mut SimCore, addr: u16) -> Result<bool, String> {
    bit(core, FunctionCode::ReadCoils, addr)
}

fn write_coil(core: &mut SimCore, address: u16, value: bool) {
    let _ = call(core, ModbusPdu::WriteSingleCoil { address, value });
}

fn write_reg(core: &mut SimCore, address: u16, value: u16) {
    let _ = call(core, ModbusPdu::WriteSingleRegister { address, value });
}

fn soe(core: &mut SimCore) -> Result<u32, String> {
    let words = read_regs(core, FunctionCode::ReadInputRegisters, SOE_SEQ_ADDR, 2)?;
    match words.as_slice() {
        [hi, lo] => Ok((u32::from(*hi) << 16) | u32::from(*lo)),
        _ => Err("expected two words".to_owned()),
    }
}

type Snapshot = (
    std::collections::BTreeMap<u16, u16>,
    std::collections::BTreeMap<u16, u16>,
    std::collections::BTreeMap<u16, bool>,
    std::collections::BTreeMap<u16, bool>,
);

fn snapshot(core: &SimCore) -> Snapshot {
    let b = core.bank();
    (
        b.holding_registers().clone(),
        b.input_registers().clone(),
        b.coils().clone(),
        b.discrete_inputs().clone(),
    )
}

fn run(scenario: Scenario, seed: u64, ticks: u32) -> Result<SimCore, String> {
    let mut c = SimCore::new(scenario, seed, None).map_err(|e| e.to_string())?;
    for _ in 0..ticks {
        c.tick(30.0);
    }
    Ok(c)
}

#[test]
fn dynamics_are_deterministic_per_seed() -> TestResult {
    for scenario in Scenario::ALL {
        let a = run(scenario, 42, 25)?;
        let b = run(scenario, 42, 25)?;
        assert_eq!(snapshot(&a), snapshot(&b), "{}", scenario.name());
        assert_eq!(a.soe_seq(), b.soe_seq());
    }
    let x = run(Scenario::Wastewater, 1, 10)?;
    let y = run(Scenario::Wastewater, 2, 10)?;
    assert_ne!(snapshot(&x), snapshot(&y));
    Ok(())
}

#[test]
fn every_mapped_register_exists_and_map_is_unique() -> TestResult {
    for scenario in Scenario::ALL {
        let c = core(scenario)?;
        let map = scenario.map();
        let mut seen = BTreeSet::new();
        for e in &map {
            assert!(seen.insert((e.table, e.address)), "duplicate {}", e.name);
            let present = match e.table {
                Table::Holding => c.bank().get_holding_register(e.address).is_some(),
                Table::Input => c.bank().get_input_register(e.address).is_some(),
                Table::Coil => c.bank().get_coil(e.address).is_some(),
                Table::Discrete => c.bank().get_discrete_input(e.address).is_some(),
            };
            assert!(present, "{} {} missing from bank", scenario.name(), e.name);
        }
        assert_eq!(map.len(), seen.len());
    }
    Ok(())
}

#[test]
fn register_map_printing_is_stable() -> TestResult {
    for scenario in Scenario::ALL {
        let first = scenario.render_map();
        assert_eq!(first, scenario.render_map());
        assert!(first.starts_with(&format!("scenario: {}\n", scenario.name())));
        assert!(first.contains("soe_seq_hi"));
        assert!(first.contains("--fence-register"));
        let rows = first
            .lines()
            .filter(|l| {
                l.starts_with("HR")
                    || l.starts_with("IR")
                    || l.starts_with("CO")
                    || l.starts_with("DI")
            })
            .count();
        assert_eq!(rows, scenario.map().len());
    }
    let ww = Scenario::Wastewater.render_map();
    let hr0 = ww
        .lines()
        .find(|l| l.contains("inflow_m3_h"))
        .ok_or("missing inflow row")?;
    assert!(hr0.starts_with("HR"));
    assert!(hr0.contains("x10"));
    assert!(hr0.ends_with("m3/h"));
    Ok(())
}

#[test]
fn scenario_names_round_trip() -> TestResult {
    for scenario in Scenario::ALL {
        assert_eq!(
            Scenario::from_name(scenario.name()).map_err(|e| e.to_string())?,
            scenario
        );
    }
    assert!(Scenario::from_name("nope").is_err());
    Ok(())
}

#[test]
fn wastewater_writes_change_state() -> TestResult {
    let mut c = core(Scenario::Wastewater)?;
    assert!(!co(&mut c, 1)?);
    write_coil(&mut c, 8, true);
    assert!(co(&mut c, 1)?, "forced blower 2 must run");
    write_reg(&mut c, 8, 600);
    assert_eq!(hr(&mut c, 2)?, 600);
    write_reg(&mut c, 8, 0);
    assert_ne!(hr(&mut c, 2)?, 600);
    let resp = call(
        &mut c,
        ModbusPdu::WriteMultipleCoilsRequest {
            start_address: 8,
            values: vec![false],
        },
    );
    assert!(matches!(resp, ModbusPdu::WriteMultipleCoilsResponse { .. }));
    assert!(!co(&mut c, 1)?);
    Ok(())
}

#[test]
fn pump_station_commands_drive_pumps() -> TestResult {
    let mut c = core(Scenario::PumpStation)?;
    assert!(di(&mut c, 0)?);
    assert!(!di(&mut c, 1)?);
    write_coil(&mut c, 1, true);
    assert!(di(&mut c, 1)?);
    write_coil(&mut c, 0, false);
    assert!(!di(&mut c, 0)?);
    c.tick(60.0);
    assert!(hr(&mut c, 1)? > 0, "one running pump moves flow");

    write_reg(&mut c, 10, 0b01);
    assert!(di(&mut c, 2)?, "injected fault on pump 1");
    assert!(!di(&mut c, 3)?);
    write_coil(&mut c, 0, true);
    assert!(!di(&mut c, 0)?, "faulted pump cannot run");
    write_coil(&mut c, 2, true);
    assert!(!di(&mut c, 2)?, "fault reset clears the fault");
    assert!(di(&mut c, 0)?);
    assert!(!co(&mut c, 2)?, "reset pulse self-clears");
    Ok(())
}

#[test]
fn pump_station_low_level_trips_pumps() -> TestResult {
    let mut c = core(Scenario::PumpStation)?;
    write_coil(&mut c, 1, true);
    let mut tripped = false;
    for _ in 0..200 {
        c.tick(10.0);
        if di(&mut c, 5)? {
            tripped = true;
            assert!(
                !di(&mut c, 0)? && !di(&mut c, 1)?,
                "low-level trip stops both pumps"
            );
        }
    }
    assert!(tripped, "two pumps drain the well below the low-level trip");
    Ok(())
}

#[test]
fn feeder_breaker_commands_and_trip() -> TestResult {
    let mut c = core(Scenario::Feeder)?;
    assert!(di(&mut c, 0)?);
    write_coil(&mut c, 1, true);
    assert!(di(&mut c, 1)? && !di(&mut c, 0)?);
    assert!(!co(&mut c, 1)?, "open pulse self-clears");
    c.tick(60.0);
    assert_eq!(hr(&mut c, 1)?, 0, "open breaker carries no current");
    write_coil(&mut c, 0, true);
    assert!(di(&mut c, 0)?);
    c.tick(3_600.0);
    let energy = read_regs(&mut c, FunctionCode::ReadInputRegisters, 0, 2)?;
    assert!(
        energy.iter().any(|w| *w > 0),
        "kWh totaliser advances under load"
    );

    write_reg(&mut c, 10, 500);
    c.tick(1.0);
    assert!(di(&mut c, 2)?, "overcurrent trips the breaker");
    assert!(!di(&mut c, 0)?);
    Ok(())
}

#[test]
fn tank_farm_valves_and_level_switch() -> TestResult {
    let mut c = core(Scenario::TankFarm)?;
    write_reg(&mut c, 20, 1_000);
    c.tick(10.0);
    assert_eq!(hr(&mut c, 6)?, 500, "outlet valve slews 5 %/s");
    let resp = call(
        &mut c,
        ModbusPdu::WriteMultipleRegistersRequest {
            start_address: 10,
            values: vec![100, 200, 1_000],
        },
    );
    assert!(matches!(
        resp,
        ModbusPdu::WriteMultipleRegistersResponse { quantity: 3, .. }
    ));
    assert_eq!(
        read_regs(&mut c, FunctionCode::ReadHoldingRegisters, 10, 3)?,
        vec![100, 200, 1_000]
    );

    let resp = call(
        &mut c,
        ModbusPdu::WriteMultipleCoilsRequest {
            start_address: 0,
            values: vec![true, false, false],
        },
    );
    assert!(matches!(
        resp,
        ModbusPdu::WriteMultipleCoilsResponse { quantity: 3, .. }
    ));
    assert!(co(&mut c, 0)?);
    c.tick(60.0);
    assert_eq!(hr(&mut c, 6)?, 0, "isolated tank closes its valves");
    Ok(())
}

#[test]
fn tank_high_level_switch_closes_inlet_and_counts_event() -> TestResult {
    let mut c = core(Scenario::TankFarm)?;
    assert_eq!(soe(&mut c)?, 0);
    write_reg(&mut c, 12, 1_000);
    for _ in 0..60 {
        c.tick(60.0);
    }
    assert!(di(&mut c, 4)?, "tank 3 high-level switch");
    assert_eq!(soe(&mut c)?, 1);
    c.tick(60.0);
    assert_eq!(hr(&mut c, 5)?, 0, "inlet valve closes on high level");
    assert_eq!(soe(&mut c)?, 1, "no state change, no new event");
    Ok(())
}

#[test]
fn soe_counter_increments_on_each_state_change() -> TestResult {
    let mut c = core(Scenario::Feeder)?;
    assert_eq!(soe(&mut c)?, 0);
    write_coil(&mut c, 1, true);
    let after_open = soe(&mut c)?;
    assert_eq!(after_open, 2, "closed -> open flips two status bits");
    write_coil(&mut c, 1, true);
    assert_eq!(soe(&mut c)?, after_open, "repeat command is not a change");
    write_coil(&mut c, 0, true);
    assert_eq!(soe(&mut c)?, after_open + 2);
    assert_eq!(c.soe_seq(), after_open + 2);
    Ok(())
}

#[test]
fn fence_rejects_stale_terms() -> TestResult {
    let mut c = SimCore::new(Scenario::Wastewater, 1, Some(9)).map_err(|e| e.to_string())?;
    let write = |c: &mut SimCore, setpoint: u16, term: u16| {
        call(
            c,
            ModbusPdu::WriteMultipleRegistersRequest {
                start_address: 8,
                values: vec![setpoint, 0, 0, 0, term],
            },
        )
    };
    assert!(matches!(
        write(&mut c, 0, 5),
        ModbusPdu::WriteMultipleRegistersResponse { .. }
    ));
    assert_eq!(c.highest_term(), Some(5));
    let rejected = write(&mut c, 600, 4);
    assert_eq!(
        rejected,
        ModbusPdu::Exception {
            function: FunctionCode::WriteMultipleRegisters.as_byte(),
            code: ExceptionCode::ServerDeviceFailure
        }
    );
    assert_eq!(hr(&mut c, 8)?, 0, "rejected write changes nothing");
    assert_eq!(c.stats().fence_rejected, 1);
    assert!(
        matches!(
            write(&mut c, 600, 5),
            ModbusPdu::WriteMultipleRegistersResponse { .. }
        ),
        "equal term accepted"
    );
    assert!(matches!(
        write(&mut c, 600, 8),
        ModbusPdu::WriteMultipleRegistersResponse { .. }
    ));
    assert_eq!(c.highest_term(), Some(8));
    assert_eq!(hr(&mut c, 12)?, 8);
    assert!(matches!(
        call(
            &mut c,
            ModbusPdu::WriteSingleRegister {
                address: 9,
                value: 2
            }
        ),
        ModbusPdu::Exception { .. }
    ));
    assert_eq!(c.stats().fence_rejected, 2);
    write_reg(&mut c, 8, 700);
    assert_eq!(
        hr(&mut c, 2)?,
        700,
        "writes without the fence register are unchecked"
    );
    assert!(c.stats_line().contains("fence_rejected=2"));
    Ok(())
}

#[test]
fn fence_register_must_not_collide_with_map() {
    assert!(matches!(
        SimCore::new(Scenario::Wastewater, 1, Some(0)),
        Err(SimError::FenceCollision { address: 0 })
    ));
    assert!(
        matches!(
            SimCore::new(Scenario::Wastewater, 1, Some(5)),
            Err(SimError::FenceCollision { address: 5 })
        ),
        "the block 5..=8 overlaps mapped registers"
    );
    assert!(matches!(
        SimCore::new(Scenario::Wastewater, 1, Some(65_533)),
        Err(SimError::FenceCollision { address: 65_533 })
    ));
}

#[test]
fn fence_accepts_the_server_u64_layout_and_refuses_partial_writes() -> TestResult {
    let mut c = SimCore::new(Scenario::Wastewater, 1, Some(100)).map_err(|e| e.to_string())?;
    let fence = |c: &mut SimCore, words: Vec<u16>| {
        call(
            c,
            ModbusPdu::WriteMultipleRegistersRequest {
                start_address: 100,
                values: words,
            },
        )
    };
    let term: u64 = (1 << 32) + 3;
    assert!(matches!(
        fence(&mut c, vec![0, 1, 0, 3]),
        ModbusPdu::WriteMultipleRegistersResponse { .. }
    ));
    assert_eq!(c.highest_term(), Some(term));
    assert!(matches!(
        fence(&mut c, vec![0, 0, 0, 9]),
        ModbusPdu::Exception { .. }
    ));
    assert!(matches!(
        fence(&mut c, vec![0, 1]),
        ModbusPdu::Exception { .. }
    ));
    assert_eq!(c.stats().fence_rejected, 2);
    assert_eq!(c.highest_term(), Some(term));
    Ok(())
}
