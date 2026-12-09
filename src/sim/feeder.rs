//! `feeder` scenario: breaker status, phase currents, voltage, and a kWh totaliser.

use std::f64::consts::TAU;

use fieldr_modbus::ModbusRegisterBank;

use super::model::{
    Access, MapEntry, Model, SimRng, Table, coil, holding_eng, scale_u16, scale_u32, split_u32,
};

const CO_CLOSE_CMD: u16 = 0;
const CO_OPEN_CMD: u16 = 1;
const HR_TRIP_SP: u16 = 10;
const HR_LOAD_PCT: u16 = 11;
const IR_ENERGY: u16 = 0;

const BASE_CURRENT_A: f64 = 150.0;
const POWER_FACTOR: f64 = 0.92;
const PHASE_UNBALANCE: [f64; 3] = [0.02, -0.015, 0.0];

/// Register map of the `feeder` scenario.
pub(super) const MAP: &[MapEntry] = &[
    MapEntry::new(Table::Holding, 0, "voltage_ll_v", 10, "V", Access::ReadOnly),
    MapEntry::new(Table::Holding, 1, "current_l1_a", 10, "A", Access::ReadOnly),
    MapEntry::new(Table::Holding, 2, "current_l2_a", 10, "A", Access::ReadOnly),
    MapEntry::new(Table::Holding, 3, "current_l3_a", 10, "A", Access::ReadOnly),
    MapEntry::new(
        Table::Holding,
        4,
        "frequency_hz",
        100,
        "Hz",
        Access::ReadOnly,
    ),
    MapEntry::new(Table::Holding, 5, "power_kw", 10, "kW", Access::ReadOnly),
    MapEntry::new(
        Table::Holding,
        HR_TRIP_SP,
        "overcurrent_trip_sp_a",
        10,
        "A",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Holding,
        HR_LOAD_PCT,
        "load_scale_pct",
        1,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Input,
        IR_ENERGY,
        "energy_kwh_hi",
        10,
        "kWh",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Input,
        IR_ENERGY + 1,
        "energy_kwh_lo",
        10,
        "kWh",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Coil,
        CO_CLOSE_CMD,
        "breaker_close_cmd",
        1,
        "pulse",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Coil,
        CO_OPEN_CMD,
        "breaker_open_cmd",
        1,
        "pulse",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Discrete,
        0,
        "breaker_closed",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        1,
        "breaker_open",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        2,
        "breaker_tripped",
        1,
        "bool",
        Access::ReadOnly,
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Breaker {
    Open,
    Closed,
    Tripped,
}

/// Feeder model.
#[derive(Debug, Clone)]
pub(super) struct Feeder {
    time_s: f64,
    breaker: Breaker,
    trip_sp_a: f64,
    load_pct: f64,
    voltage_v: f64,
    frequency_hz: f64,
    demand_a: [f64; 3],
    energy_kwh: f64,
}

impl Feeder {
    /// Feeder at simulated time zero with the breaker closed.
    pub(super) fn new() -> Self {
        let mut feeder = Self {
            time_s: 0.0,
            breaker: Breaker::Closed,
            trip_sp_a: 400.0,
            load_pct: 100.0,
            voltage_v: 415.0,
            frequency_hz: 50.0,
            demand_a: [0.0; 3],
            energy_kwh: 0.0,
        };
        feeder.demand_a = feeder.demand(&mut |_| 0.0);
        feeder
    }

    fn demand(&self, noise: &mut dyn FnMut(f64) -> f64) -> [f64; 3] {
        let factor = self.load_pct / 100.0 * (1.0 + 0.15 * (self.time_s / 3_600.0 * TAU).sin());
        PHASE_UNBALANCE.map(|skew| (BASE_CURRENT_A * factor * (1.0 + skew) + noise(1.5)).max(0.0))
    }

    fn currents(&self) -> [f64; 3] {
        if self.breaker == Breaker::Closed {
            self.demand_a
        } else {
            [0.0; 3]
        }
    }

    fn power_kw(&self) -> f64 {
        let [a, b, c] = self.currents();
        let avg = (a + b + c) / 3.0;
        3.0_f64.sqrt() * self.voltage_v * avg * POWER_FACTOR / 1_000.0
    }
}

impl Model for Feeder {
    fn step(&mut self, dt_s: f64, rng: &mut SimRng) {
        self.time_s += dt_s;
        self.voltage_v = 415.0 + rng.noise(1.5);
        self.frequency_hz = 50.0 + rng.noise(0.03);
        self.demand_a = self.demand(&mut |amp| rng.noise(amp));
        let peak = self.demand_a.iter().copied().fold(0.0, f64::max);
        if self.breaker == Breaker::Closed && peak > self.trip_sp_a {
            self.breaker = Breaker::Tripped;
        }
        self.energy_kwh += self.power_kw() * dt_s / 3_600.0;
    }

    fn apply_commands(&mut self, bank: &ModbusRegisterBank) {
        if let Some(sp) = holding_eng(bank, HR_TRIP_SP, 10.0) {
            self.trip_sp_a = sp.clamp(10.0, 2_000.0);
        }
        if let Some(load) = holding_eng(bank, HR_LOAD_PCT, 1.0) {
            self.load_pct = load.clamp(0.0, 1_000.0);
        }
        if coil(bank, CO_OPEN_CMD) {
            self.breaker = Breaker::Open;
        } else if coil(bank, CO_CLOSE_CMD) {
            self.breaker = Breaker::Closed;
        }
    }

    fn write_to_bank(&self, bank: &mut ModbusRegisterBank) {
        let [a, b, c] = self.currents();
        bank.insert_holding_registers(
            0,
            &[
                scale_u16(self.voltage_v, 10.0),
                scale_u16(a, 10.0),
                scale_u16(b, 10.0),
                scale_u16(c, 10.0),
                scale_u16(self.frequency_hz, 100.0),
                scale_u16(self.power_kw(), 10.0),
            ],
        );
        bank.set_holding_register(HR_TRIP_SP, scale_u16(self.trip_sp_a, 10.0));
        bank.set_holding_register(HR_LOAD_PCT, scale_u16(self.load_pct, 1.0));
        bank.insert_input_registers(IR_ENERGY, &split_u32(scale_u32(self.energy_kwh, 10.0)));
        bank.insert_coils(CO_CLOSE_CMD, &[false, false]);
        bank.insert_discrete_inputs(0, &self.discrete_state());
    }

    fn discrete_state(&self) -> Vec<bool> {
        vec![
            self.breaker == Breaker::Closed,
            self.breaker == Breaker::Open,
            self.breaker == Breaker::Tripped,
        ]
    }
}
