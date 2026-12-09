//! Live Modbus TCP virtual wastewater treatment plant PLC simulator.
//!
//! Serves a deterministic [`fieldr_modbus::ModbusRegisterBank`] over `std::net::TcpListener`,
//! simulating diurnal inflow, aeration dissolved oxygen, blower VSD speed and power,
//! wet-well level, clarifier TSS, and effluent pH.

use std::env;
use std::f64::consts::TAU;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fieldr_modbus::{
    ExceptionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusRegisterBank, ModbusTcpFrame,
};

const DEFAULT_BIND: &str = "127.0.0.1:5020";
const DEFAULT_UNIT_ID: u8 = 1;
const DEFAULT_INTERVAL_MS: u64 = 1_000;

/// Parsed CLI options for `scadar-sim`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SimConfig {
    bind: String,
    unit_id: u8,
    interval_ms: u64,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_owned(),
            unit_id: DEFAULT_UNIT_ID,
            interval_ms: DEFAULT_INTERVAL_MS,
        }
    }
}

/// Snapshot of simulated plant process values mapped onto holding registers `0..=6`.
#[derive(Debug, Clone, Copy)]
struct PlantSnapshot {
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

impl PlantSnapshot {
    /// Compute deterministic diurnal plant physics at `elapsed_secs`.
    fn at_time(elapsed_secs: f64) -> Self {
        // 24-hour diurnal cycle compressed to 3600s when observing live, with realistic bounds.
        let diurnal_phase = (elapsed_secs / 3_600.0) * TAU;
        let fast_wave = (elapsed_secs / 120.0) * TAU;

        let inflow_m3_h =
            (195.0 + 70.0 * diurnal_phase.sin() + 8.0 * fast_wave.cos()).clamp(60.0, 350.0);
        let load_ratio = ((inflow_m3_h - 60.0) / 290.0).clamp(0.0, 1.0);

        // Blower VSD tracks organic/hydraulic load with affinity-law cubic power draw.
        let blower_vsd_pct = (45.0 + 48.0 * load_ratio + 2.0 * fast_wave.sin()).clamp(30.0, 100.0);
        let speed_pu = blower_vsd_pct / 100.0;
        let blower_power_kw = (110.0 * speed_pu * speed_pu * speed_pu).clamp(5.0, 130.0);

        // Aeration DO stays around 2.1 mg/L setpoint with slight load disturbance.
        let aeration_do_mg_l = (2.15 - 0.35 * load_ratio + 0.12 * fast_wave.cos()).clamp(0.5, 4.5);

        // Wet-well level oscillates between pump-on / pump-off band.
        let wet_well_level_m = (2.10 + 0.85 * fast_wave.sin() + 0.30 * load_ratio).clamp(0.4, 4.5);

        // Clarifier effluent TSS rises modestly at peak hydraulic load (stays within Standard A <= 50).
        let clarifier_tss_mg_l = (11.5 + 9.5 * load_ratio + 1.2 * fast_wave.sin()).clamp(2.0, 45.0);

        // Effluent pH stays near neutral (6.8..7.5).
        let effluent_ph = (7.15 + 0.18 * diurnal_phase.cos()).clamp(6.2, 8.2);

        Self {
            inflow_m3_h,
            aeration_do_mg_l,
            blower_vsd_pct,
            blower_power_kw,
            wet_well_level_m,
            clarifier_tss_mg_l,
            effluent_ph,
            blower1_run: true,
            blower2_run: blower_vsd_pct >= 72.0,
            influent_pump_run: wet_well_level_m >= 1.5,
        }
    }

    /// Write scaled integer values into `bank` (HR `0..=6` and coils `0..=2`).
    fn write_to_bank(&self, bank: &mut ModbusRegisterBank) {
        let regs = [
            scale_u16(self.inflow_m3_h, 10.0),
            scale_u16(self.aeration_do_mg_l, 100.0),
            scale_u16(self.blower_vsd_pct, 10.0),
            scale_u16(self.blower_power_kw, 10.0),
            scale_u16(self.wet_well_level_m, 100.0),
            scale_u16(self.clarifier_tss_mg_l, 10.0),
            scale_u16(self.effluent_ph, 100.0),
        ];
        bank.insert_holding_registers(0, &regs);
        bank.insert_coils(
            0,
            &[self.blower1_run, self.blower2_run, self.influent_pump_run],
        );
    }
}

fn scale_u16(value: f64, factor: f64) -> u16 {
    let scaled = (value * factor).round().clamp(0.0, f64::from(u16::MAX));
    scaled as u16
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<SimConfig>, String> {
    let mut cfg = SimConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--bind" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --bind".to_owned())?;
                cfg.bind = val;
            }
            "--unit-id" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --unit-id".to_owned())?;
                cfg.unit_id = val
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --unit-id '{val}': {e}"))?;
            }
            "--interval-ms" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --interval-ms".to_owned())?;
                let ms = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --interval-ms '{val}': {e}"))?;
                if ms == 0 {
                    return Err("--interval-ms must be >= 1".to_owned());
                }
                cfg.interval_ms = ms;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(Some(cfg))
}

fn usage() -> &'static str {
    "usage: scadar-sim [--bind ADDR] [--unit-id U8] [--interval-ms MS]\n\
     defaults: --bind 127.0.0.1:5020 --unit-id 1 --interval-ms 1000\n\
     holding registers:\n\
       HR0: inflow_m3_h (x10)\n\
       HR1: aeration_do_mg_l (x100)\n\
       HR2: blower_vsd_pct (x10)\n\
       HR3: blower_power_kw (x10)\n\
       HR4: wet_well_level_m (x100)\n\
       HR5: clarifier_tss_mg_l (x10)\n\
       HR6: effluent_ph (x100)"
}

fn handle_client(mut stream: TcpStream, bank: Arc<Mutex<ModbusRegisterBank>>, unit_id: u8) {
    let mut mbap = [0u8; MBAP_HEADER_LEN - 1];
    loop {
        if stream.read_exact(&mut mbap).is_err() {
            break;
        }
        let length = u16::from_be_bytes([mbap[4], mbap[5]]) as usize;
        if !(2..=260).contains(&length) {
            break;
        }
        let mut frame_bytes = Vec::with_capacity(6 + length);
        frame_bytes.extend_from_slice(&mbap);
        let mut tail = vec![0u8; length];
        if stream.read_exact(&mut tail).is_err() {
            break;
        }
        frame_bytes.extend_from_slice(&tail);

        let Ok(req) = ModbusTcpFrame::decode_request(&frame_bytes) else {
            break;
        };

        let resp = if req.unit_id != unit_id && req.unit_id != 0 && req.unit_id != 255 {
            ModbusTcpFrame::new(
                req.transaction_id,
                req.unit_id,
                ModbusPdu::Exception {
                    function: req.pdu.function_byte(),
                    code: ExceptionCode::GatewayTargetFailed,
                },
            )
        } else {
            let Ok(mut guard) = bank.lock() else {
                break;
            };
            guard.handle_tcp_frame(&req)
        };

        let Ok(wire) = resp.encode_response() else {
            break;
        };
        if stream.write_all(&wire).is_err() {
            break;
        }
    }
}

fn run() -> Result<(), String> {
    let Some(cfg) = parse_args(env::args().skip(1))? else {
        println!("{}", usage());
        return Ok(());
    };

    let mut initial_bank = ModbusRegisterBank::new();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    PlantSnapshot::at_time(now_secs).write_to_bank(&mut initial_bank);
    let bank = Arc::new(Mutex::new(initial_bank));

    let sim_bank = Arc::clone(&bank);
    let interval = Duration::from_millis(cfg.interval_ms);
    thread::spawn(move || {
        loop {
            thread::sleep(interval);
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            let snap = PlantSnapshot::at_time(secs);
            if let Ok(mut guard) = sim_bank.lock() {
                snap.write_to_bank(&mut guard);
            }
        }
    });

    let listener = TcpListener::bind(&cfg.bind)
        .map_err(|e| format!("failed to bind Modbus TCP simulator on '{}': {e}", cfg.bind))?;
    eprintln!(
        "scadar-sim listening on {} (unit_id={}, interval_ms={})",
        cfg.bind, cfg.unit_id, cfg.interval_ms
    );

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let conn_bank = Arc::clone(&bank);
                let uid = cfg.unit_id;
                thread::spawn(move || handle_client(stream, conn_bank, uid));
            }
            Err(e) => {
                eprintln!("accept error: {e}");
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_populates_holding_registers() -> Result<(), String> {
        let cfg = parse_args(
            [
                "--bind",
                "127.0.0.1:0",
                "--unit-id",
                "7",
                "--interval-ms",
                "250",
            ]
            .into_iter()
            .map(str::to_owned),
        )?
        .ok_or_else(|| "expected config".to_owned())?;
        assert_eq!(cfg.bind, "127.0.0.1:0");
        assert_eq!(cfg.unit_id, 7);
        assert_eq!(cfg.interval_ms, 250);

        let mut bank = ModbusRegisterBank::new();
        PlantSnapshot::at_time(900.0).write_to_bank(&mut bank);
        for addr in 0..=6 {
            assert!(bank.get_holding_register(addr).is_some());
        }
        assert_eq!(bank.get_coil(0), Some(true));
        Ok(())
    }
}
