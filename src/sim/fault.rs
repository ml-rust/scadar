//! Fault-control plane: shared state, the plain-text line protocol, and its TCP listener.
//!
//! Commands (one per line, lowercase): `pause <ms>`, `rst`, `freeze`, `thaw`,
//! `step <register> <value>` (`<register>` is `N` or `hr:N` for a holding register, `ir:N` for an
//! input register), and `stats`. Replies are `OK`, a `key=value` line, or `ERR <reason>`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::model::{SimCore, Table};

/// Longest accepted control line in bytes, newline included.
pub const MAX_CONTROL_LINE: usize = 128;
/// Longest accepted `pause`, in milliseconds.
pub const MAX_PAUSE_MS: u64 = 60_000;
/// Most control connections served at once; further connections are closed immediately.
const MAX_CONTROL_CONNS: usize = 16;

/// A parsed control-protocol command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCommand {
    /// Delay every Modbus response for the given milliseconds.
    Pause(u64),
    /// Drop all client connections.
    Rst,
    /// Stop the dynamics.
    Freeze,
    /// Resume the dynamics.
    Thaw,
    /// Force a register value.
    Step {
        /// Target table (`Holding` or `Input`).
        table: Table,
        /// Register address.
        address: u16,
        /// Forced value.
        value: u16,
    },
    /// Print counters.
    Stats,
}

/// Why a control line did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlParseError {
    /// The line was empty.
    Empty,
    /// The command word is not recognised.
    UnknownCommand,
    /// Wrong number of arguments.
    WrongArgumentCount,
    /// An argument is not a valid number or register.
    InvalidArgument,
    /// `pause` exceeded [`MAX_PAUSE_MS`].
    PauseTooLong,
}

impl fmt::Display for ControlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty command",
            Self::UnknownCommand => "unknown command",
            Self::WrongArgumentCount => "wrong argument count",
            Self::InvalidArgument => "invalid argument",
            Self::PauseTooLong => "pause too long",
        })
    }
}

impl std::error::Error for ControlParseError {}

fn parse_register(text: &str) -> Result<(Table, u16), ControlParseError> {
    let (table, digits) = if let Some(rest) = text.strip_prefix("ir:") {
        (Table::Input, rest)
    } else if let Some(rest) = text.strip_prefix("hr:") {
        (Table::Holding, rest)
    } else {
        (Table::Holding, text)
    };
    let address = digits
        .parse::<u16>()
        .map_err(|_| ControlParseError::InvalidArgument)?;
    Ok((table, address))
}

/// Parse one control line (without the trailing newline).
///
/// # Errors
///
/// Returns a [`ControlParseError`] describing why the line is not a valid command.
pub fn parse_command(line: &str) -> Result<ControlCommand, ControlParseError> {
    let mut words = line.split_whitespace();
    let Some(word) = words.next() else {
        return Err(ControlParseError::Empty);
    };
    let args: Vec<&str> = words.collect();
    let expect = |n: usize| {
        if args.len() == n {
            Ok(())
        } else {
            Err(ControlParseError::WrongArgumentCount)
        }
    };
    match word {
        "pause" => {
            expect(1)?;
            let ms = args
                .first()
                .and_then(|a| a.parse::<u64>().ok())
                .ok_or(ControlParseError::InvalidArgument)?;
            if ms > MAX_PAUSE_MS {
                return Err(ControlParseError::PauseTooLong);
            }
            Ok(ControlCommand::Pause(ms))
        }
        "rst" => expect(0).map(|()| ControlCommand::Rst),
        "freeze" => expect(0).map(|()| ControlCommand::Freeze),
        "thaw" => expect(0).map(|()| ControlCommand::Thaw),
        "stats" => expect(0).map(|()| ControlCommand::Stats),
        "step" => {
            expect(2)?;
            let (reg, val) = (args.first(), args.get(1));
            let (table, address) = parse_register(reg.ok_or(ControlParseError::InvalidArgument)?)?;
            let value = val
                .and_then(|v| v.parse::<u16>().ok())
                .ok_or(ControlParseError::InvalidArgument)?;
            Ok(ControlCommand::Step {
                table,
                address,
                value,
            })
        }
        _ => Err(ControlParseError::UnknownCommand),
    }
}

/// State shared between Modbus client handlers, the dynamics ticker, and control connections.
pub(super) struct SimShared {
    core: Mutex<SimCore>,
    pause_until: Mutex<Option<Instant>>,
    conns: Mutex<BTreeMap<u64, TcpStream>>,
    next_conn: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SimShared {
    pub(super) fn new(core: SimCore) -> Arc<Self> {
        Arc::new(Self {
            core: Mutex::new(core),
            pause_until: Mutex::new(None),
            conns: Mutex::new(BTreeMap::new()),
            next_conn: AtomicU64::new(0),
        })
    }

    pub(super) fn core(&self) -> MutexGuard<'_, SimCore> {
        lock(&self.core)
    }

    /// Track a client connection so `rst` can drop it; returns its id.
    pub(super) fn register_conn(&self, stream: &TcpStream) -> u64 {
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        if let Ok(clone) = stream.try_clone() {
            lock(&self.conns).insert(id, clone);
        }
        let mut core = self.core();
        let stats = core.stats_mut();
        stats.connections = stats.connections.saturating_add(1);
        id
    }

    pub(super) fn unregister_conn(&self, id: u64) {
        lock(&self.conns).remove(&id);
    }

    /// Block while a `pause` is active.
    pub(super) fn wait_if_paused(&self) {
        loop {
            let until = *lock(&self.pause_until);
            let Some(deadline) = until else { return };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }

    fn drop_all_connections(&self) {
        let drained = std::mem::take(&mut *lock(&self.conns));
        for stream in drained.into_values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Execute a control command and return the reply line (without newline).
    pub(super) fn execute(&self, cmd: ControlCommand) -> String {
        match cmd {
            ControlCommand::Pause(ms) => {
                *lock(&self.pause_until) = Some(Instant::now() + Duration::from_millis(ms));
                let mut core = self.core();
                let stats = core.stats_mut();
                stats.pauses = stats.pauses.saturating_add(1);
                "OK".to_owned()
            }
            ControlCommand::Rst => {
                self.drop_all_connections();
                let mut core = self.core();
                let stats = core.stats_mut();
                stats.resets = stats.resets.saturating_add(1);
                "OK".to_owned()
            }
            ControlCommand::Freeze => {
                self.core().set_frozen(true);
                "OK".to_owned()
            }
            ControlCommand::Thaw => {
                self.core().set_frozen(false);
                "OK".to_owned()
            }
            ControlCommand::Step {
                table,
                address,
                value,
            } => match self.core().force(table, address, value) {
                Ok(()) => "OK".to_owned(),
                Err(err) => format!("ERR {err}"),
            },
            ControlCommand::Stats => self.core().stats_line(),
        }
    }

    /// Run one control line through the parser and executor; unknown input answers `ERR`.
    pub(super) fn handle_line(&self, line: &str) -> String {
        match parse_command(line) {
            Ok(cmd) => self.execute(cmd),
            Err(err) => format!("ERR {err}"),
        }
    }
}

/// Outcome of reading one bounded line.
enum Line {
    Text(String),
    TooLong,
    Closed,
}

fn read_bounded_line<R: BufRead>(reader: &mut R) -> std::io::Result<Line> {
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_CONTROL_LINE).unwrap_or(128);
    let read = reader.by_ref().take(limit).read_until(b'\n', &mut buf)?;
    if read == 0 {
        return Ok(Line::Closed);
    }
    if buf.last() != Some(&b'\n') {
        return Ok(if read >= MAX_CONTROL_LINE {
            Line::TooLong
        } else {
            Line::Closed
        });
    }
    Ok(Line::Text(String::from_utf8_lossy(&buf).trim().to_owned()))
}

fn serve_control_conn(stream: TcpStream, shared: &SimShared) {
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    loop {
        let reply = match read_bounded_line(&mut reader) {
            Ok(Line::Text(line)) => shared.handle_line(&line),
            Ok(Line::TooLong) => {
                let _ = writer.write_all(b"ERR line too long\n");
                return;
            }
            Ok(Line::Closed) | Err(_) => return,
        };
        if writer.write_all(format!("{reply}\n").as_bytes()).is_err() {
            return;
        }
    }
}

/// Accept control connections forever, serving at most [`MAX_CONTROL_CONNS`] at a time.
pub(super) fn serve_control(listener: &TcpListener, shared: &Arc<SimShared>) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONTROL_CONNS {
            active.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let shared = Arc::clone(shared);
        let slot = Arc::clone(&active);
        let spawned = thread::Builder::new().spawn(move || {
            serve_control_conn(stream, &shared);
            slot.fetch_sub(1, Ordering::AcqRel);
        });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
