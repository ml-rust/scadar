//! `tank-farm` scenario: three tanks with inlet/outlet valves and high/low level switches.

use fieldr_modbus::ModbusRegisterBank;

use super::model::{
    Access, MapEntry, Model, SimRng, Table, coil, holding_eng, offset_addr, scale_u16,
};

const HR_LEVEL: u16 = 0;
const HR_INLET_POS: u16 = 3;
const HR_OUTLET_POS: u16 = 6;
const HR_INLET_CMD: u16 = 10;
const HR_OUTLET_CMD: u16 = 20;
const CO_ISOLATE: u16 = 0;

const CAPACITY_M3: f64 = 500.0;
const INLET_MAX_M3_H: f64 = 200.0;
const OUTLET_MAX_M3_H: f64 = 160.0;
const VALVE_SLEW_PCT_S: f64 = 5.0;
const HIGH_SWITCH_PCT: f64 = 90.0;
const LOW_SWITCH_PCT: f64 = 10.0;

/// Register map of the `tank-farm` scenario.
pub(super) const MAP: &[MapEntry] = &[
    MapEntry::new(
        Table::Holding,
        0,
        "tank1_level_pct",
        100,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        1,
        "tank2_level_pct",
        100,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        2,
        "tank3_level_pct",
        100,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        3,
        "tank1_inlet_valve_pct",
        10,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        4,
        "tank2_inlet_valve_pct",
        10,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        5,
        "tank3_inlet_valve_pct",
        10,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        6,
        "tank1_outlet_valve_pct",
        10,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        7,
        "tank2_outlet_valve_pct",
        10,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        8,
        "tank3_outlet_valve_pct",
        10,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        10,
        "tank1_inlet_cmd_pct",
        10,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Holding,
        11,
        "tank2_inlet_cmd_pct",
        10,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Holding,
        12,
        "tank3_inlet_cmd_pct",
        10,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Holding,
        20,
        "tank1_outlet_cmd_pct",
        10,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Holding,
        21,
        "tank2_outlet_cmd_pct",
        10,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Holding,
        22,
        "tank3_outlet_cmd_pct",
        10,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Coil,
        0,
        "tank1_isolate",
        1,
        "bool",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Coil,
        1,
        "tank2_isolate",
        1,
        "bool",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Coil,
        2,
        "tank3_isolate",
        1,
        "bool",
        Access::ReadWrite,
    ),
    MapEntry::new(
        Table::Discrete,
        0,
        "tank1_high_level",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        1,
        "tank1_low_level",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        2,
        "tank2_high_level",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        3,
        "tank2_low_level",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        4,
        "tank3_high_level",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Discrete,
        5,
        "tank3_low_level",
        1,
        "bool",
        Access::ReadOnly,
    ),
];

#[derive(Debug, Clone, Copy)]
struct Tank {
    level_pct: f64,
    level_noise: f64,
    inlet_pos: f64,
    outlet_pos: f64,
    inlet_cmd: f64,
    outlet_cmd: f64,
    isolate: bool,
}

impl Tank {
    const fn new(level_pct: f64, inlet_cmd: f64, outlet_cmd: f64) -> Self {
        Self {
            level_pct,
            level_noise: 0.0,
            inlet_pos: inlet_cmd,
            outlet_pos: outlet_cmd,
            inlet_cmd,
            outlet_cmd,
            isolate: false,
        }
    }

    fn high(&self) -> bool {
        self.level_pct >= HIGH_SWITCH_PCT
    }

    fn low(&self) -> bool {
        self.level_pct <= LOW_SWITCH_PCT
    }
}

fn slew(pos: f64, target: f64, dt_s: f64) -> f64 {
    let max_move = VALVE_SLEW_PCT_S * dt_s;
    pos + (target - pos).clamp(-max_move, max_move)
}

/// Tank farm model.
#[derive(Debug, Clone)]
pub(super) struct TankFarm {
    tanks: [Tank; 3],
}

impl TankFarm {
    /// Farm with three tanks at distinct starting levels.
    pub(super) const fn new() -> Self {
        Self {
            tanks: [
                Tank::new(55.0, 20.0, 0.0),
                Tank::new(35.0, 0.0, 15.0),
                Tank::new(75.0, 0.0, 0.0),
            ],
        }
    }
}

impl Model for TankFarm {
    fn step(&mut self, dt_s: f64, rng: &mut SimRng) {
        for tank in &mut self.tanks {
            let inlet_target = if tank.isolate || tank.high() {
                0.0
            } else {
                tank.inlet_cmd
            };
            let outlet_target = if tank.isolate || tank.low() {
                0.0
            } else {
                tank.outlet_cmd
            };
            tank.inlet_pos = slew(tank.inlet_pos, inlet_target, dt_s);
            tank.outlet_pos = slew(tank.outlet_pos, outlet_target, dt_s);
            let net_m3_h =
                INLET_MAX_M3_H * tank.inlet_pos / 100.0 - OUTLET_MAX_M3_H * tank.outlet_pos / 100.0;
            tank.level_pct = (tank.level_pct + net_m3_h / CAPACITY_M3 * 100.0 * dt_s / 3_600.0)
                .clamp(0.0, 100.0);
            tank.level_noise = rng.noise(0.05);
        }
    }

    fn apply_commands(&mut self, bank: &ModbusRegisterBank) {
        for (i, tank) in self.tanks.iter_mut().enumerate() {
            if let Some(v) = holding_eng(bank, offset_addr(HR_INLET_CMD, i), 10.0) {
                tank.inlet_cmd = v.clamp(0.0, 100.0);
            }
            if let Some(v) = holding_eng(bank, offset_addr(HR_OUTLET_CMD, i), 10.0) {
                tank.outlet_cmd = v.clamp(0.0, 100.0);
            }
            tank.isolate = coil(bank, offset_addr(CO_ISOLATE, i));
        }
    }

    fn write_to_bank(&self, bank: &mut ModbusRegisterBank) {
        for (i, tank) in self.tanks.iter().enumerate() {
            let level = (tank.level_pct + tank.level_noise).clamp(0.0, 100.0);
            bank.set_holding_register(offset_addr(HR_LEVEL, i), scale_u16(level, 100.0));
            bank.set_holding_register(
                offset_addr(HR_INLET_POS, i),
                scale_u16(tank.inlet_pos, 10.0),
            );
            bank.set_holding_register(
                offset_addr(HR_OUTLET_POS, i),
                scale_u16(tank.outlet_pos, 10.0),
            );
            bank.set_holding_register(
                offset_addr(HR_INLET_CMD, i),
                scale_u16(tank.inlet_cmd, 10.0),
            );
            bank.set_holding_register(
                offset_addr(HR_OUTLET_CMD, i),
                scale_u16(tank.outlet_cmd, 10.0),
            );
            bank.set_coil(offset_addr(CO_ISOLATE, i), tank.isolate);
        }
        bank.insert_discrete_inputs(0, &self.discrete_state());
    }

    fn discrete_state(&self) -> Vec<bool> {
        self.tanks
            .iter()
            .flat_map(|t| [t.high(), t.low()])
            .collect()
    }
}
