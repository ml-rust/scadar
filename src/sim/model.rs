//! Simulation core: seeded RNG, the [`Model`] trait, register-map types, and [`SimCore`].

use std::collections::BTreeMap;

use fieldr_modbus::{ExceptionCode, ModbusPdu, ModbusRegisterBank, ModbusTcpFrame};

use super::error::SimError;
use super::scenario::Scenario;

/// First address of the common SOE counter pair (input registers, high word then low word).
pub const SOE_SEQ_ADDR: u16 = 900;

/// Holding registers spanned by the fencing term: a `u64`, most significant word first, as
/// the `scadar` Modbus driver writes it.
pub const FENCE_WIDTH: u16 = 4;

/// Initial (term 0) contents of the fence block, [`FENCE_WIDTH`] words.
const FENCE_ZEROS: [u16; 4] = [0; 4];

/// Modbus table a register belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Table {
    /// Holding registers (`4x`, FC03/06/16).
    Holding,
    /// Input registers (`3x`, FC04).
    Input,
    /// Coils (`0x`, FC01/05/15).
    Coil,
    /// Discrete inputs (`1x`, FC02).
    Discrete,
}

impl Table {
    /// Two-letter table code used in the printed register map.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Holding => "HR",
            Self::Input => "IR",
            Self::Coil => "CO",
            Self::Discrete => "DI",
        }
    }
}

/// Client access to a mapped register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    /// Process value or status; client writes are overwritten by the simulation.
    ReadOnly,
    /// Command or setpoint; client writes change simulator state.
    ReadWrite,
}

/// One documented register in a scenario map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MapEntry {
    /// Table the entry lives in.
    pub table: Table,
    /// Zero-based register or coil address.
    pub address: u16,
    /// Tag-style name.
    pub name: &'static str,
    /// Integer scale factor (`1` means raw): engineering value times `scale` is stored.
    pub scale: u16,
    /// Engineering unit.
    pub unit: &'static str,
    /// Client access.
    pub access: Access,
}

impl MapEntry {
    /// Build a map entry.
    #[must_use]
    pub const fn new(
        table: Table,
        address: u16,
        name: &'static str,
        scale: u16,
        unit: &'static str,
        access: Access,
    ) -> Self {
        Self {
            table,
            address,
            name,
            scale,
            unit,
            access,
        }
    }
}

/// Map entries common to every scenario.
pub(super) const COMMON_MAP: &[MapEntry] = &[
    MapEntry::new(
        Table::Input,
        SOE_SEQ_ADDR,
        "soe_seq_hi",
        1,
        "count",
        Access::ReadOnly,
    ),
    MapEntry::new(
        Table::Input,
        SOE_SEQ_ADDR + 1,
        "soe_seq_lo",
        1,
        "count",
        Access::ReadOnly,
    ),
];

/// Deterministic SplitMix64 pseudo-random generator.
#[derive(Debug, Clone)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    /// Create a generator from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Next raw 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform value in `[0, 1)`.
    pub fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        let hi = u32::try_from(bits >> 21).unwrap_or(0);
        let lo = u32::try_from(bits & 0x1F_FFFF).unwrap_or(0);
        (f64::from(hi) * 2_097_152.0 + f64::from(lo)) / 9_007_199_254_740_992.0
    }

    /// Uniform noise in `[-amplitude, amplitude)`.
    pub fn noise(&mut self, amplitude: f64) -> f64 {
        (self.next_f64() * 2.0 - 1.0) * amplitude
    }
}

/// Scale `value` by `factor` into a saturating `u16` register word.
#[must_use]
pub fn scale_u16(value: f64, factor: f64) -> u16 {
    // Float-to-int casts saturate and the value is clamped into range first.
    (value * factor).round().clamp(0.0, f64::from(u16::MAX)) as u16
}

/// Scale `value` by `factor` into a saturating `u32`.
#[must_use]
pub fn scale_u32(value: f64, factor: f64) -> u32 {
    // Float-to-int casts saturate and the value is clamped into range first.
    (value * factor).round().clamp(0.0, f64::from(u32::MAX)) as u32
}

/// Split a `u32` into `[high, low]` register words.
#[must_use]
pub fn split_u32(value: u32) -> [u16; 2] {
    [
        u16::try_from(value >> 16).unwrap_or(u16::MAX),
        u16::try_from(value & 0xFFFF).unwrap_or(u16::MAX),
    ]
}

/// Address `base + index` without overflow.
#[must_use]
pub(super) fn offset_addr(base: u16, index: usize) -> u16 {
    base.saturating_add(u16::try_from(index).unwrap_or(u16::MAX))
}

/// Read a coil as `false` when undefined.
pub(super) fn coil(bank: &ModbusRegisterBank, address: u16) -> bool {
    bank.get_coil(address).unwrap_or(false)
}

/// Read a holding register scaled back to engineering units, `None` when undefined.
pub(super) fn holding_eng(bank: &ModbusRegisterBank, address: u16, scale: f64) -> Option<f64> {
    bank.get_holding_register(address)
        .map(|raw| f64::from(raw) / scale)
}

/// Process dynamics behind a scenario.
pub trait Model: Send {
    /// Advance the process by `dt_s` simulated seconds.
    fn step(&mut self, dt_s: f64, rng: &mut SimRng);
    /// Read command coils and setpoint registers from `bank` into model state.
    fn apply_commands(&mut self, bank: &ModbusRegisterBank);
    /// Write every mapped value (process, status, and command echo) into `bank`.
    fn write_to_bank(&self, bank: &mut ModbusRegisterBank);
    /// Discrete state bits tracked by the SOE counter, in a fixed order.
    fn discrete_state(&self) -> Vec<bool>;
}

/// Counters reported by the control `stats` command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimStats {
    /// Dynamics ticks executed (not counted while frozen).
    pub ticks: u64,
    /// Modbus requests handled.
    pub requests: u64,
    /// Write requests accepted.
    pub writes: u64,
    /// Exception responses returned (including fence rejections).
    pub exceptions: u64,
    /// Writes rejected by the term fence.
    pub fence_rejected: u64,
    /// Client connections accepted.
    pub connections: u64,
    /// `rst` commands executed.
    pub resets: u64,
    /// `pause` commands executed.
    pub pauses: u64,
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

#[derive(Debug, Clone, Copy)]
struct Fence {
    register: u16,
    highest: u64,
}

/// How a write relates to the fence block.
enum FenceTouch {
    /// The write does not touch the fence block.
    Outside,
    /// The write covers the whole block and carries this term.
    Term(u64),
    /// The write covers only part of the block, so it carries no term.
    Partial,
}

/// Register bank plus dynamics, SOE counter, fencing, and fault state for one simulated PLC.
pub struct SimCore {
    scenario: Scenario,
    model: Box<dyn Model>,
    bank: ModbusRegisterBank,
    rng: SimRng,
    frozen: bool,
    fence: Option<Fence>,
    forced: BTreeMap<(Table, u16), u16>,
    soe_seq: u32,
    soe_prev: Vec<bool>,
    stats: SimStats,
}

impl SimCore {
    /// Build a core for `scenario` seeded with `seed`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::FenceCollision`] when `fence_register` is already a mapped holding register.
    pub fn new(
        scenario: Scenario,
        seed: u64,
        fence_register: Option<u16>,
    ) -> Result<Self, SimError> {
        if let Some(address) = fence_register {
            let end = u32::from(address).saturating_add(u32::from(FENCE_WIDTH));
            let taken = scenario.map().iter().any(|e| {
                e.table == Table::Holding
                    && (u32::from(address)..end).contains(&u32::from(e.address))
            });
            if taken || end > 65_536 {
                return Err(SimError::FenceCollision { address });
            }
        }
        let model = scenario.build();
        let mut bank = ModbusRegisterBank::new();
        model.write_to_bank(&mut bank);
        if let Some(register) = fence_register {
            bank.insert_holding_registers(register, &FENCE_ZEROS);
        }
        let soe_prev = model.discrete_state();
        let mut core = Self {
            scenario,
            model,
            bank,
            rng: SimRng::new(seed),
            frozen: false,
            fence: fence_register.map(|register| Fence {
                register,
                highest: 0,
            }),
            forced: BTreeMap::new(),
            soe_seq: 0,
            soe_prev,
            stats: SimStats::default(),
        };
        core.write_soe();
        Ok(core)
    }

    /// Scenario this core simulates.
    #[must_use]
    pub const fn scenario(&self) -> Scenario {
        self.scenario
    }

    /// Read-only view of the register bank.
    #[must_use]
    pub const fn bank(&self) -> &ModbusRegisterBank {
        &self.bank
    }

    /// Current SOE sequence number.
    #[must_use]
    pub const fn soe_seq(&self) -> u32 {
        self.soe_seq
    }

    /// Highest fence term accepted so far, `None` when fencing is disabled.
    #[must_use]
    pub fn highest_term(&self) -> Option<u64> {
        self.fence.map(|f| f.highest)
    }

    /// Counters.
    #[must_use]
    pub const fn stats(&self) -> &SimStats {
        &self.stats
    }

    /// Mutable counters, for the server layer.
    pub const fn stats_mut(&mut self) -> &mut SimStats {
        &mut self.stats
    }

    /// Whether dynamics are frozen.
    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Freeze (`true`) or resume (`false`) the dynamics. Writes and reads still work while frozen.
    pub const fn set_frozen(&mut self, frozen: bool) {
        self.frozen = frozen;
    }

    /// Advance the dynamics by `dt_s` simulated seconds unless frozen.
    pub fn tick(&mut self, dt_s: f64) {
        if self.frozen {
            return;
        }
        bump(&mut self.stats.ticks);
        self.model.step(dt_s, &mut self.rng);
        self.refresh_bank();
    }

    /// Force a holding or input register to `value`; the override survives later ticks.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::UnsupportedTable`] for coil and discrete tables and
    /// [`SimError::UnknownRegister`] when the address is not defined.
    pub fn force(&mut self, table: Table, address: u16, value: u16) -> Result<(), SimError> {
        let defined = match table {
            Table::Holding => self.bank.get_holding_register(address).is_some(),
            Table::Input => self.bank.get_input_register(address).is_some(),
            Table::Coil | Table::Discrete => return Err(SimError::UnsupportedTable(table.code())),
        };
        if !defined {
            return Err(SimError::UnknownRegister {
                table: table.code(),
                address,
            });
        }
        self.forced.insert((table, address), value);
        self.apply_forced();
        if table == Table::Holding {
            self.model.apply_commands(&self.bank);
        }
        self.refresh_bank();
        Ok(())
    }

    /// Handle one decoded Modbus TCP request: fence check, bank access, then command application.
    pub fn handle_frame(&mut self, req: &ModbusTcpFrame) -> ModbusTcpFrame {
        bump(&mut self.stats.requests);
        let touch = self.fence_touch(&req.pdu);
        let stale = match (&touch, self.fence.as_ref()) {
            (FenceTouch::Term(term), Some(fence)) => *term < fence.highest,
            (FenceTouch::Partial, Some(_)) => true,
            _ => false,
        };
        if stale {
            bump(&mut self.stats.fence_rejected);
            bump(&mut self.stats.exceptions);
            return ModbusTcpFrame::new(
                req.transaction_id,
                req.unit_id,
                ModbusPdu::Exception {
                    function: req.pdu.function_byte(),
                    code: ExceptionCode::ServerDeviceFailure,
                },
            );
        }
        let resp = self.bank.handle_pdu(&req.pdu);
        if matches!(resp, ModbusPdu::Exception { .. }) {
            bump(&mut self.stats.exceptions);
        } else if is_write(&req.pdu) {
            bump(&mut self.stats.writes);
            if let (FenceTouch::Term(term), Some(fence)) = (touch, self.fence.as_mut()) {
                fence.highest = fence.highest.max(term);
            }
            self.model.apply_commands(&self.bank);
            self.refresh_bank();
        }
        ModbusTcpFrame::new(req.transaction_id, req.unit_id, resp)
    }

    /// One-line `key=value` counter report (stable key order).
    #[must_use]
    pub fn stats_line(&self) -> String {
        let s = &self.stats;
        format!(
            "scenario={} frozen={} ticks={} requests={} writes={} exceptions={} fence_rejected={} highest_term={} soe_seq={} connections={} resets={} pauses={}",
            self.scenario.name(),
            self.frozen,
            s.ticks,
            s.requests,
            s.writes,
            s.exceptions,
            s.fence_rejected,
            self.highest_term()
                .map_or_else(|| "-".to_owned(), |t| t.to_string()),
            self.soe_seq,
            s.connections,
            s.resets,
            s.pauses,
        )
    }

    /// How a write relates to the fence block; [`FenceTouch::Outside`] without fencing.
    fn fence_touch(&self, pdu: &ModbusPdu) -> FenceTouch {
        let Some(fence) = self.fence else {
            return FenceTouch::Outside;
        };
        let lo = u32::from(fence.register);
        let hi = lo.saturating_add(u32::from(FENCE_WIDTH));
        let (start, values): (u32, &[u16]) = match pdu {
            ModbusPdu::WriteMultipleRegistersRequest {
                start_address,
                values,
            } => (u32::from(*start_address), values.as_slice()),
            ModbusPdu::WriteSingleRegister { address, value } => {
                (u32::from(*address), std::slice::from_ref(value))
            }
            _ => return FenceTouch::Outside,
        };
        let end = start.saturating_add(u32::try_from(values.len()).unwrap_or(u32::MAX));
        if end <= lo || start >= hi {
            return FenceTouch::Outside;
        }
        if start > lo || end < hi {
            return FenceTouch::Partial;
        }
        let offset = usize::try_from(lo.saturating_sub(start)).unwrap_or(usize::MAX);
        let Some(words) = values.get(offset..offset.saturating_add(usize::from(FENCE_WIDTH)))
        else {
            return FenceTouch::Partial;
        };
        FenceTouch::Term(
            words
                .iter()
                .fold(0_u64, |acc, &w| (acc << 16) | u64::from(w)),
        )
    }

    fn refresh_bank(&mut self) {
        self.model.write_to_bank(&mut self.bank);
        self.apply_forced();
        let now = self.model.discrete_state();
        let changes = now
            .iter()
            .zip(&self.soe_prev)
            .filter(|(a, b)| a != b)
            .count();
        if changes > 0 {
            let delta = u32::try_from(changes).unwrap_or(u32::MAX);
            self.soe_seq = self.soe_seq.wrapping_add(delta);
        }
        self.soe_prev = now;
        self.write_soe();
    }

    fn apply_forced(&mut self) {
        for (&(table, address), &value) in &self.forced {
            match table {
                Table::Holding => self.bank.set_holding_register(address, value),
                Table::Input => self.bank.set_input_register(address, value),
                Table::Coil | Table::Discrete => {}
            }
        }
    }

    fn write_soe(&mut self) {
        let [hi, lo] = split_u32(self.soe_seq);
        self.bank.insert_input_registers(SOE_SEQ_ADDR, &[hi, lo]);
        self.apply_forced();
    }
}

fn is_write(pdu: &ModbusPdu) -> bool {
    matches!(
        pdu,
        ModbusPdu::WriteSingleCoil { .. }
            | ModbusPdu::WriteSingleRegister { .. }
            | ModbusPdu::WriteMultipleCoilsRequest { .. }
            | ModbusPdu::WriteMultipleRegistersRequest { .. }
    )
}
