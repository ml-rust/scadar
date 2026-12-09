//! Scenario selection, documented register maps, and the printed map format.

use std::fmt::Write as _;

use super::error::SimError;
use super::feeder::{self, Feeder};
use super::model::{Access, COMMON_MAP, MapEntry, Model};
use super::pump_station::{self, PumpStation};
use super::tank_farm::{self, TankFarm};
use super::wastewater::{self, Wastewater};

/// Fencing rule, printed after every register map and by `--help`.
pub const FENCE_RULE: &str = "fence: with --fence-register <addr>, holding registers addr..addr+3 hold the fencing term \
as a u64, most significant word first, the layout the scadar Modbus driver writes. A write \
(FC16 or FC06) that touches these registers must cover all four and carry a term >= the \
highest term accepted so far. Otherwise it is rejected with exception 0x04 (server device \
failure), nothing is written, and the rejection is counted. An accepted term raises the \
highest term. Writes that do not touch the fence registers are not checked.";

/// A selectable simulated process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Scenario {
    /// Wastewater treatment plant (default).
    #[default]
    Wastewater,
    /// Pump station with duty and assist pumps.
    PumpStation,
    /// Electrical feeder with a breaker.
    Feeder,
    /// Three-tank storage farm.
    TankFarm,
}

impl Scenario {
    /// Every scenario in documentation order.
    pub const ALL: [Self; 4] = [
        Self::Wastewater,
        Self::PumpStation,
        Self::Feeder,
        Self::TankFarm,
    ];

    /// CLI name of the scenario.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Wastewater => "wastewater",
            Self::PumpStation => "pump-station",
            Self::Feeder => "feeder",
            Self::TankFarm => "tank-farm",
        }
    }

    /// Parse a CLI scenario name.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::UnknownScenario`] for an unrecognised name.
    pub fn from_name(name: &str) -> Result<Self, SimError> {
        Self::ALL
            .into_iter()
            .find(|s| s.name() == name)
            .ok_or_else(|| SimError::UnknownScenario(name.to_owned()))
    }

    pub(super) fn build(self) -> Box<dyn Model> {
        match self {
            Self::Wastewater => Box::new(Wastewater::new()),
            Self::PumpStation => Box::new(PumpStation::new()),
            Self::Feeder => Box::new(Feeder::new()),
            Self::TankFarm => Box::new(TankFarm::new()),
        }
    }

    /// Documented register map, sorted by table (HR, IR, CO, DI) then address.
    #[must_use]
    pub fn map(self) -> Vec<MapEntry> {
        let own: &[MapEntry] = match self {
            Self::Wastewater => wastewater::MAP,
            Self::PumpStation => pump_station::MAP,
            Self::Feeder => feeder::MAP,
            Self::TankFarm => tank_farm::MAP,
        };
        let mut entries: Vec<MapEntry> = own.iter().chain(COMMON_MAP).copied().collect();
        entries.sort_by_key(|e| (e.table, e.address));
        entries
    }

    /// Render the register map as stable plain text for `--print-map`.
    #[must_use]
    pub fn render_map(self) -> String {
        let mut out = format!(
            "scenario: {}\nTBL  ADDR  ACC  NAME                          SCALE  UNIT\n",
            self.name()
        );
        for e in self.map() {
            let access = match e.access {
                Access::ReadOnly => "R",
                Access::ReadWrite => "RW",
            };
            let scale = if e.scale == 1 {
                "-".to_owned()
            } else {
                format!("x{}", e.scale)
            };
            let _ = writeln!(
                out,
                "{:<4} {:>5}  {:<3}  {:<28}  {:<5}  {}",
                e.table.code(),
                e.address,
                access,
                e.name,
                scale,
                e.unit
            );
        }
        let _ = writeln!(
            out,
            "note: IR 900/901 hold the SOE sequence number as a 32-bit value (high word first); it increments on every discrete state change."
        );
        let _ = writeln!(
            out,
            "note: read-only registers are overwritten by the simulation; RW registers change state. Pulse coils self-clear."
        );
        let _ = writeln!(out, "{FENCE_RULE}");
        out
    }
}
