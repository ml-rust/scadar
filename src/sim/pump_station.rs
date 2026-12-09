//! `pump-station` scenario: duty/assist pumps with run and fault bits, flow, pressure, wet-well level.

use std::f64::consts::TAU;

use fieldr_modbus::ModbusRegisterBank;

use super::model::{Access, MapEntry, Model, SimRng, Table, coil, offset_addr, scale_u16};

const CO_RUN_CMD: u16 = 0;
const CO_FAULT_RESET: u16 = 2;
const HR_FAULT_INJECT: u16 = 10;

const WELL_AREA_M2: f64 = 30.0;
const PUMP_FLOW_M3_H: f64 = 250.0;
const PUMP_CURRENT_A: f64 = 42.0;
const LOW_TRIP_M: f64 = 0.4;
const LOW_RESET_M: f64 = 0.8;
const HIGH_ALARM_M: f64 = 4.0;
const MAX_LEVEL_M: f64 = 6.0;

/// Register map of the `pump-station` scenario.
pub(super) const MAP: &[MapEntry] = &[
    MapEntry::new(
        Table::Holding,
        0,
        "wet_well_level_m",
        100,
        "m",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        1,
        "total_flow_m3_h",
        10,
        "m3/h",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        2,
        "discharge_pressure_kpa",
        10,
        "kPa",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        3,
        "pump1_current_a",
        10,
        "A",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        4,
        "pump2_current_a",
        10,
        "A",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        5,
        "inflow_m3_h",
        10,
        "m3/h",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        HR_FAULT_INJECT,
        "fault_inject_mask",
        1,
        "bits",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Coil,
        CO_RUN_CMD,
        "pump1_run_cmd",
        1,
        "bool",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Coil,
        1,
        "pump2_run_cmd",
        1,
        "bool",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Coil,
        CO_FAULT_RESET,
        "fault_reset_cmd",
        1,
        "pulse",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Discrete,
        0,
        "pump1_running",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        1,
        "pump2_running",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        2,
        "pump1_fault",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        3,
        "pump2_fault",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        4,
        "high_level_alarm",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        5,
        "low_level_trip",
        1,
        "bool",
        Access::ReadOnly,
    ),
];

#[derive(Debug, Clone, Copy)]
struct Pump {
    run_cmd: bool,
    fault: bool,
}

/// Pump station model.
#[derive(Debug, Clone)]
pub(super) struct PumpStation {
    time_s: f64,
    level_m: f64,
    inflow_m3_h: f64,
    low_trip: bool,
    pumps: [Pump; 2],
    flow_noise: f64,
    pressure_noise: f64,
    current_noise: f64,
}

impl PumpStation {
    /// Station at simulated time zero with pump 1 commanded to run.
    pub(super) fn new() -> Self {
        Self {
            time_s: 0.0,
            level_m: 1.5,
            inflow_m3_h: 150.0,
            low_trip: false,
            pumps: [
                Pump {
                    run_cmd: true,
                    fault: false,
                },
                Pump {
                    run_cmd: false,
                    fault: false,
                },
            ],
            flow_noise: 0.0,
            pressure_noise: 0.0,
            current_noise: 0.0,
        }
    }

    fn running(&self, pump: &Pump) -> bool {
        pump.run_cmd && !pump.fault && !self.low_trip
    }

    fn running_count(&self) -> u32 {
        self.pumps.iter().map(|p| u32::from(self.running(p))).sum()
    }

    fn flow_m3_h(&self) -> f64 {
        f64::from(self.running_count()) * PUMP_FLOW_M3_H * (1.0 + self.flow_noise)
    }

    fn pressure_kpa(&self) -> f64 {
        let flow = self.flow_m3_h();
        if flow > 0.0 {
            let ratio = flow / 500.0;
            20.0 + 380.0 * ratio * ratio + self.pressure_noise
        } else {
            5.0 + self.pressure_noise.abs()
        }
    }

    fn current_a(&self, pump: &Pump) -> f64 {
        if self.running(pump) {
            PUMP_CURRENT_A * (1.0 + self.current_noise)
        } else {
            0.0
        }
    }
}

impl Model for PumpStation {
    fn step(&mut self, dt_s: f64, rng: &mut SimRng) {
        self.time_s += dt_s;
        self.inflow_m3_h =
            (150.0 + 60.0 * (self.time_s / 3_600.0 * TAU).sin() + rng.noise(4.0)).max(0.0);
        self.flow_noise = rng.noise(0.01);
        self.pressure_noise = rng.noise(3.0);
        self.current_noise = rng.noise(0.02);

        let outflow = self.flow_m3_h();
        self.level_m = (self.level_m
            + (self.inflow_m3_h - outflow) / WELL_AREA_M2 * dt_s / 3_600.0)
            .clamp(0.0, MAX_LEVEL_M);
        if self.level_m <= LOW_TRIP_M {
            self.low_trip = true;
        } else if self.level_m >= LOW_RESET_M {
            self.low_trip = false;
        }
    }

    fn apply_commands(&mut self, bank: &ModbusRegisterBank) {
        for (i, pump) in self.pumps.iter_mut().enumerate() {
            pump.run_cmd = coil(bank, offset_addr(CO_RUN_CMD, i));
        }
        if coil(bank, CO_FAULT_RESET) {
            for pump in &mut self.pumps {
                pump.fault = false;
            }
        }
        let mask = bank.get_holding_register(HR_FAULT_INJECT).unwrap_or(0);
        for (i, pump) in self.pumps.iter_mut().enumerate() {
            if (mask >> i) & 1 == 1 {
                pump.fault = true;
            }
        }
    }

    fn write_to_bank(&self, bank: &mut ModbusRegisterBank) {
        let [p1, p2] = &self.pumps;
        bank.insert_holding_registers(
            0,
            &[
                scale_u16(self.level_m, 100.0),
                scale_u16(self.flow_m3_h(), 10.0),
                scale_u16(self.pressure_kpa(), 10.0),
                scale_u16(self.current_a(p1), 10.0),
                scale_u16(self.current_a(p2), 10.0),
                scale_u16(self.inflow_m3_h, 10.0),
            ],
        );
        bank.set_holding_register(HR_FAULT_INJECT, 0);
        bank.insert_coils(CO_RUN_CMD, &[p1.run_cmd, p2.run_cmd, false]);
        bank.insert_discrete_inputs(0, &self.discrete_state());
    }

    fn discrete_state(&self) -> Vec<bool> {
        let [p1, p2] = &self.pumps;
        vec![
            self.running(p1),
            self.running(p2),
            p1.fault,
            p2.fault,
            self.level_m >= HIGH_ALARM_M,
            self.low_trip,
        ]
    }
}
