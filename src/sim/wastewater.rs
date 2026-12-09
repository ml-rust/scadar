//! `wastewater` scenario: diurnal inflow, aeration, blowers, wet well, clarifier, effluent pH.

use std::f64::consts::TAU;

use fieldr_modbus::ModbusRegisterBank;

use super::model::{Access, MapEntry, Model, SimRng, Table, coil, holding_eng, scale_u16};

const CO_BLOWER2_FORCE: u16 = 8;
const HR_VSD_MANUAL: u16 = 8;

/// Register map of the `wastewater` scenario.
pub(super) const MAP: &[MapEntry] = &[
    MapEntry::new(
        Table::Holding,
        0,
        "inflow_m3_h",
        10,
        "m3/h",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        1,
        "aeration_do_mg_l",
        100,
        "mg/L",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        2,
        "blower_vsd_pct",
        10,
        "%",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        3,
        "blower_power_kw",
        10,
        "kW",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        4,
        "wet_well_level_m",
        100,
        "m",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        5,
        "clarifier_tss_mg_l",
        10,
        "mg/L",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        6,
        "effluent_ph",
        100,
        "pH",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Holding,
        HR_VSD_MANUAL,
        "blower_vsd_manual_pct",
        10,
        "%",
        Access::ReadWrite,
    ),
    MapEntry::new(Table::Coil, 0, "blower1_run", 1, "bool", Access::ReadOnly),
    MapEntry::new(Table::Coil, 1, "blower2_run", 1, "bool", Access::ReadOnly),
    MapEntry::new(
        Table::Coil,
        2,
        "influent_pump_run",
        1,
        "bool",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Coil,
        CO_BLOWER2_FORCE,
        "blower2_force_run",
        1,
        "bool",
        Access::ReadWrite,
    ),
];

/// Snapshot of simulated plant process values.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct PlantSnapshot {
    inflow_m3_h: f64,
    aeration_do_mg_l: f64,
    blower_vsd_pct: f64,
    blower_power_kw: f64,
    wet_well_level_m: f64,
    clarifier_tss_mg_l: f64,
    effluent_ph: f64,
    blower1_run: bool,
    blower2_run: bool,
    influent_pump_run: bool,
}

fn blower_power(vsd_pct: f64) -> f64 {
    let speed_pu = vsd_pct / 100.0;
    (110.0 * speed_pu * speed_pu * speed_pu).clamp(5.0, 130.0)
}

impl PlantSnapshot {
    /// Deterministic diurnal plant physics at `elapsed_secs` (no noise, no overrides).
    pub(super) fn at_time(elapsed_secs: f64) -> Self {
        let diurnal_phase = (elapsed_secs / 3_600.0) * TAU;
        let fast_wave = (elapsed_secs / 120.0) * TAU;

        let inflow_m3_h =
            (195.0 + 70.0 * diurnal_phase.sin() + 8.0 * fast_wave.cos()).clamp(60.0, 350.0);
        let load_ratio = ((inflow_m3_h - 60.0) / 290.0).clamp(0.0, 1.0);
        let blower_vsd_pct = (45.0 + 48.0 * load_ratio + 2.0 * fast_wave.sin()).clamp(30.0, 100.0);
        let aeration_do_mg_l = (2.15 - 0.35 * load_ratio + 0.12 * fast_wave.cos()).clamp(0.5, 4.5);
        let wet_well_level_m = (2.10 + 0.85 * fast_wave.sin() + 0.30 * load_ratio).clamp(0.4, 4.5);
        let clarifier_tss_mg_l = (11.5 + 9.5 * load_ratio + 1.2 * fast_wave.sin()).clamp(2.0, 45.0);
        let effluent_ph = (7.15 + 0.18 * diurnal_phase.cos()).clamp(6.2, 8.2);

        Self {
            inflow_m3_h,
            aeration_do_mg_l,
            blower_vsd_pct,
            blower_power_kw: blower_power(blower_vsd_pct),
            wet_well_level_m,
            clarifier_tss_mg_l,
            effluent_ph,
            blower1_run: true,
            blower2_run: blower_vsd_pct >= 72.0,
            influent_pump_run: wet_well_level_m >= 1.5,
        }
    }
}

/// Wastewater plant model.
#[derive(Debug, Clone)]
pub(super) struct Wastewater {
    time_s: f64,
    base: PlantSnapshot,
    snap: PlantSnapshot,
    force_blower2: bool,
    manual_vsd_pct: Option<f64>,
}

impl Wastewater {
    /// Model at simulated time zero.
    pub(super) fn new() -> Self {
        let base = PlantSnapshot::at_time(0.0);
        Self {
            time_s: 0.0,
            base,
            snap: base,
            force_blower2: false,
            manual_vsd_pct: None,
        }
    }

    fn recompute(&mut self) {
        let mut snap = self.base;
        if self.force_blower2 {
            snap.blower2_run = true;
        }
        if let Some(vsd) = self.manual_vsd_pct {
            snap.blower_vsd_pct = vsd;
            snap.blower_power_kw = blower_power(vsd);
        }
        self.snap = snap;
    }
}

impl Model for Wastewater {
    fn step(&mut self, dt_s: f64, rng: &mut SimRng) {
        self.time_s += dt_s;
        let mut base = PlantSnapshot::at_time(self.time_s);
        base.aeration_do_mg_l = (base.aeration_do_mg_l + rng.noise(0.02)).clamp(0.5, 4.5);
        base.clarifier_tss_mg_l = (base.clarifier_tss_mg_l + rng.noise(0.3)).clamp(2.0, 45.0);
        base.effluent_ph = (base.effluent_ph + rng.noise(0.01)).clamp(6.2, 8.2);
        self.base = base;
        self.recompute();
    }

    fn apply_commands(&mut self, bank: &ModbusRegisterBank) {
        self.force_blower2 = coil(bank, CO_BLOWER2_FORCE);
        self.manual_vsd_pct = holding_eng(bank, HR_VSD_MANUAL, 10.0)
            .filter(|v| *v > 0.0)
            .map(|v| v.clamp(30.0, 100.0));
        self.recompute();
    }

    fn write_to_bank(&self, bank: &mut ModbusRegisterBank) {
        let s = &self.snap;
        bank.insert_holding_registers(
            0,
            &[
                scale_u16(s.inflow_m3_h, 10.0),
                scale_u16(s.aeration_do_mg_l, 100.0),
                scale_u16(s.blower_vsd_pct, 10.0),
                scale_u16(s.blower_power_kw, 10.0),
                scale_u16(s.wet_well_level_m, 100.0),
                scale_u16(s.clarifier_tss_mg_l, 10.0),
                scale_u16(s.effluent_ph, 100.0),
            ],
        );
        bank.set_holding_register(
            HR_VSD_MANUAL,
            self.manual_vsd_pct.map_or(0, |v| scale_u16(v, 10.0)),
        );
        bank.insert_coils(0, &[s.blower1_run, s.blower2_run, s.influent_pump_run]);
        bank.set_coil(CO_BLOWER2_FORCE, self.force_blower2);
    }

    fn discrete_state(&self) -> Vec<bool> {
        vec![
            self.snap.blower1_run,
            self.snap.blower2_run,
            self.snap.influent_pump_run,
        ]
    }
}
