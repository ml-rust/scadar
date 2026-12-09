//! CLI configuration and the Modbus TCP server loop.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use fieldr_modbus::{ExceptionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};

use super::error::SimError;
use super::fault::{SimShared, serve_control};
use super::model::SimCore;
use super::scenario::{FENCE_RULE, Scenario};

const DEFAULT_BIND: &str = "127.0.0.1:5020";
const DEFAULT_UNIT_ID: u8 = 1;
const DEFAULT_INTERVAL_MS: u64 = 1_000;
const DEFAULT_SEED: u64 = 1;

/// Parsed CLI options for `scadar-sim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimConfig {
    /// Modbus TCP listen address.
    pub bind: String,
    /// Modbus unit id (0 and 255 are always accepted).
    pub unit_id: u8,
    /// Wall-clock milliseconds between dynamics ticks; each tick advances simulated time by the same span.
    pub interval_ms: u64,
    /// Simulated process.
    pub scenario: Scenario,
    /// RNG seed for measurement noise.
    pub seed: u64,
    /// Holding register that carries the fencing term.
    pub fence_register: Option<u16>,
    /// Control-protocol listen address.
    pub control: Option<String>,
    /// Print the register map and exit.
    pub print_map: bool,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_owned(),
            unit_id: DEFAULT_UNIT_ID,
            interval_ms: DEFAULT_INTERVAL_MS,
            scenario: Scenario::default(),
            seed: DEFAULT_SEED,
            fence_register: None,
            control: None,
            print_map: false,
        }
    }
}

fn value_of<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, SimError> {
    iter.next()
        .ok_or_else(|| SimError::InvalidArgument(format!("missing value for {flag}")))
}

fn parse_num<T: std::str::FromStr>(val: &str, flag: &str) -> Result<T, SimError>
where
    T::Err: std::fmt::Display,
{
    val.parse::<T>()
        .map_err(|e| SimError::InvalidArgument(format!("invalid {flag} '{val}': {e}")))
}

/// Parse CLI arguments (without the program name). `Ok(None)` means help was requested.
///
/// # Errors
///
/// Returns [`SimError::InvalidArgument`] or [`SimError::UnknownScenario`] for bad input.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<SimConfig>, SimError> {
    let mut cfg = SimConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--bind" => cfg.bind = value_of(&mut iter, "--bind")?,
            "--unit-id" => {
                cfg.unit_id = parse_num(&value_of(&mut iter, "--unit-id")?, "--unit-id")?
            }
            "--interval-ms" => {
                let ms: u64 = parse_num(&value_of(&mut iter, "--interval-ms")?, "--interval-ms")?;
                if ms == 0 {
                    return Err(SimError::InvalidArgument(
                        "--interval-ms must be >= 1".to_owned(),
                    ));
                }
                cfg.interval_ms = ms;
            }
            "--scenario" => {
                cfg.scenario = Scenario::from_name(&value_of(&mut iter, "--scenario")?)?
            }
            "--seed" => cfg.seed = parse_num(&value_of(&mut iter, "--seed")?, "--seed")?,
            "--fence-register" => {
                cfg.fence_register = Some(parse_num(
                    &value_of(&mut iter, "--fence-register")?,
                    "--fence-register",
                )?);
            }
            "--control" => cfg.control = Some(value_of(&mut iter, "--control")?),
            "--print-map" => cfg.print_map = true,
            other => {
                return Err(SimError::InvalidArgument(format!(
                    "unknown argument '{other}'"
                )));
            }
        }
    }
    Ok(Some(cfg))
}

/// Usage text for `--help`.
#[must_use]
pub fn usage() -> String {
    format!(
        "usage: scadar-sim [--bind ADDR] [--unit-id U8] [--interval-ms MS] [--scenario NAME]\n\
         \x20                 [--seed U64] [--fence-register ADDR] [--control ADDR:PORT] [--print-map]\n\
         defaults: --bind 127.0.0.1:5020 --unit-id 1 --interval-ms 1000 --scenario wastewater --seed 1\n\
         scenarios: wastewater, pump-station, feeder, tank-farm\n\
         --print-map prints the holding/input/coil/discrete register map of the scenario and exits.\n\
         control port (plain text, one command per line, max 128 bytes): pause <ms> | rst | freeze | thaw | step <register> <value> | stats\n\
         {FENCE_RULE}"
    )
}

/// A bound simulator, ready to serve.
pub struct SimServer {
    listener: TcpListener,
    control: Option<TcpListener>,
    shared: Arc<SimShared>,
    unit_id: u8,
    interval: Duration,
}

impl SimServer {
    /// Build the simulation core and bind the Modbus (and optional control) listeners.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Bind`] when a listener cannot bind and [`SimError::FenceCollision`]
    /// when the fence register overlaps the scenario map.
    pub fn bind(cfg: &SimConfig) -> Result<Self, SimError> {
        let core = SimCore::new(cfg.scenario, cfg.seed, cfg.fence_register)?;
        let bind = |addr: &str| {
            TcpListener::bind(addr).map_err(|source| SimError::Bind {
                addr: addr.to_owned(),
                source,
            })
        };
        let listener = bind(&cfg.bind)?;
        let control = cfg.control.as_deref().map(bind).transpose()?;
        Ok(Self {
            listener,
            control,
            shared: SimShared::new(core),
            unit_id: cfg.unit_id,
            interval: Duration::from_millis(cfg.interval_ms),
        })
    }

    /// Local Modbus listen address.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Io`] when the socket address is unavailable.
    pub fn local_addr(&self) -> Result<SocketAddr, SimError> {
        Ok(self.listener.local_addr()?)
    }

    /// Local control listen address, `None` when no control port was requested.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Io`] when the socket address is unavailable.
    pub fn control_addr(&self) -> Result<Option<SocketAddr>, SimError> {
        self.control
            .as_ref()
            .map(|l| l.local_addr().map_err(SimError::from))
            .transpose()
    }

    /// Run the dynamics ticker, control listener, and Modbus accept loop. Does not return normally.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Io`] when the listener cannot report its address.
    pub fn serve(self) -> Result<(), SimError> {
        let local = self.local_addr()?;
        eprintln!(
            "scadar-sim listening on {local} (scenario={}, unit_id={}, interval_ms={})",
            self.shared.core().scenario().name(),
            self.unit_id,
            self.interval.as_millis()
        );

        let ticker = Arc::clone(&self.shared);
        let interval = self.interval;
        thread::spawn(move || {
            loop {
                thread::sleep(interval);
                ticker.core().tick(interval.as_secs_f64());
            }
        });

        if let Some(control) = self.control {
            let shared = Arc::clone(&self.shared);
            thread::spawn(move || serve_control(&control, &shared));
        }

        for stream in self.listener.incoming() {
            match stream {
                Ok(stream) => {
                    let shared = Arc::clone(&self.shared);
                    let unit_id = self.unit_id;
                    if let Err(e) = thread::Builder::new()
                        .spawn(move || handle_client(stream, &shared, unit_id))
                    {
                        eprintln!("client thread spawn error: {e}");
                    }
                }
                Err(e) => eprintln!("accept error: {e}"),
            }
        }
        Ok(())
    }
}

fn handle_client(mut stream: TcpStream, shared: &SimShared, unit_id: u8) {
    let conn_id = shared.register_conn(&stream);
    serve_frames(&mut stream, shared, unit_id);
    shared.unregister_conn(conn_id);
}

fn serve_frames(stream: &mut TcpStream, shared: &SimShared, unit_id: u8) {
    let mut mbap = [0u8; MBAP_HEADER_LEN - 1];
    loop {
        if stream.read_exact(&mut mbap).is_err() {
            return;
        }
        let [_, _, _, _, len_hi, len_lo] = mbap;
        let length = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if !(2..=260).contains(&length) {
            return;
        }
        let mut frame_bytes = Vec::with_capacity(6 + length);
        frame_bytes.extend_from_slice(&mbap);
        let mut tail = vec![0u8; length];
        if stream.read_exact(&mut tail).is_err() {
            return;
        }
        frame_bytes.extend_from_slice(&tail);

        let Ok(req) = ModbusTcpFrame::decode_request(&frame_bytes) else {
            return;
        };
        shared.wait_if_paused();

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
            shared.core().handle_frame(&req)
        };

        let Ok(wire) = resp.encode_response() else {
            return;
        };
        if stream.write_all(&wire).is_err() {
            return;
        }
    }
}
