//! The link thread: connect, STARTDT, interrogation, receive, commands, and reconnect with
//! backoff.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fieldr_iec104::{COT_ACTIVATION, Cp56Time2a};

use super::asdu::{
    C_CI_NA_1, C_CS_NA_1, C_DC_NA_1, C_IC_NA_1, C_SC_NA_1, C_SE_NC_1, Header, QCC_GENERAL,
    QOI_STATION, decode_command, encode_clock_sync, encode_system,
};
use super::bridge::{CommandJob, Ctx, Update};
use super::command::{Active, CommandCfg, Step};
use super::config::Settings;
use super::conn::{Conn, TlsTarget};
use super::link::Link;
use super::monitor::decode_monitor;
use crate::error::DriverError;
use crate::link_state::{mark_down, with_link};
use crate::modbus::backoff_delay_ms;

/// Longest wait of one read, bounding timer, command, and stop latency.
pub(super) const READ_SLICE_MS: u64 = 20;

/// First reconnect delay; doubled per failure up to the driver backoff cap.
pub(super) const RETRY_BASE_MS: u64 = 1_000;

/// Most frames handled between two timer and command steps.
const FRAMES_PER_STEP: usize = 64;

/// Broadcast common address.
const CA_BROADCAST: u16 = u16::MAX;

/// How one connection ended.
enum Exit {
    /// The driver was dropped.
    Closed,
    /// The connection failed or was closed for a violation.
    Failed {
        /// Failure text.
        reason: String,
        /// Data transfer had started.
        was_up: bool,
    },
}

fn not_connected() -> DriverError {
    DriverError::Iec104 {
        op: "command",
        message: "not connected".to_owned(),
    }
}

/// Wait `ms`, refusing commands meanwhile; false when the driver is gone.
fn idle(ms: u64, ctx: &Ctx, jobs: &Receiver<CommandJob>) -> bool {
    let until = Instant::now() + Duration::from_millis(ms);
    loop {
        if ctx.stopped() {
            return false;
        }
        while let Ok(job) = jobs.try_recv() {
            job.answer(Err(not_connected()));
        }
        let now = Instant::now();
        if now >= until {
            return true;
        }
        thread::sleep((until - now).min(Duration::from_millis(READ_SLICE_MS)));
    }
}

/// Connect and serve until the driver is dropped, reconnecting with capped backoff.
pub(super) fn run(cfg: &Settings, ctx: &Ctx, jobs: &Receiver<CommandJob>) {
    let mut failures: u32 = 0;
    loop {
        match connection(cfg, ctx, jobs) {
            Exit::Closed => return,
            Exit::Failed { reason, was_up } => {
                mark_down(&ctx.link, reason);
                failures = if was_up {
                    1
                } else {
                    failures.saturating_add(1)
                };
                if !idle(backoff_delay_ms(RETRY_BASE_MS, failures), ctx, jobs) {
                    return;
                }
            }
        }
    }
}

/// State of one connection.
struct Session<'a> {
    cfg: &'a Settings,
    ctx: &'a Ctx,
    link: Link,
    conn: Conn,
    up: bool,
    queue: VecDeque<Vec<u8>>,
    active: Option<Active>,
    next_gi: Option<u64>,
    next_ci: Option<u64>,
    cmd: CommandCfg,
}

fn connection(cfg: &Settings, ctx: &Ctx, jobs: &Receiver<CommandJob>) -> Exit {
    let epoch = Instant::now();
    let fail = |reason: String, was_up| Exit::Failed { reason, was_up };
    let t = cfg.timers;
    let tls = cfg.tls.as_ref().map(|(config, server_name)| TlsTarget {
        config,
        server_name,
    });
    let conn = match Conn::connect(
        &cfg.host,
        cfg.port,
        tls.as_ref(),
        Duration::from_millis(t.t0),
        Duration::from_millis(READ_SLICE_MS),
        Duration::from_millis(t.t1),
    ) {
        Ok(c) => c,
        Err(e) => return fail(e, false),
    };
    let mut s = Session {
        cfg,
        ctx,
        link: Link::new(t, 0),
        conn,
        up: false,
        queue: VecDeque::new(),
        active: None,
        next_gi: None,
        next_ci: None,
        cmd: CommandCfg {
            ca: cfg.ca,
            originator: cfg.originator,
            timeout_ms: u64::try_from(cfg.command_timeout.as_millis()).unwrap_or(u64::MAX),
            await_term: cfg.await_term,
        },
    };
    let elapsed = || u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
    s.link.start(elapsed());
    let result = loop {
        if ctx.stopped() {
            s.link.stop(elapsed());
            let _ = s.flush();
            break Exit::Closed;
        }
        if let Err(reason) = s.step(elapsed, jobs) {
            break fail(reason, s.up);
        }
    };
    if let Some(active) = s.active.take() {
        active.finish(Err(not_connected()));
    }
    result
}

impl Session<'_> {
    fn flush(&mut self) -> Result<(), String> {
        for f in self.link.take_out() {
            self.conn.send(&f)?;
        }
        Ok(())
    }

    /// One pass: receive, run timers, interrogations, and commands, then send.
    fn step(&mut self, now: impl Fn() -> u64, jobs: &Receiver<CommandJob>) -> Result<(), String> {
        for _ in 0..FRAMES_PER_STEP {
            let Some(frame) = self.conn.recv()? else {
                break;
            };
            let asdu = self
                .link
                .on_frame(frame, now())
                .map_err(|e| e.to_string())?;
            if let Some(asdu) = asdu {
                self.on_asdu(&asdu, now())?;
            }
            self.flush()?;
        }
        let t = now();
        self.link.tick(t).map_err(|e| e.to_string())?;
        if self.link.started() && !self.up {
            self.on_started(t)?;
        }
        if self.up {
            self.periodic(t)?;
            self.commands(t, jobs);
        } else {
            while let Ok(job) = jobs.try_recv() {
                job.answer(Err(not_connected()));
            }
        }
        while self.link.can_send() {
            let Some(asdu) = self.queue.pop_front() else {
                break;
            };
            self.link.send_i(asdu, t).map_err(|e| e.to_string())?;
        }
        self.flush()
    }

    fn on_started(&mut self, now: u64) -> Result<(), String> {
        self.up = true;
        with_link(&self.ctx.link, |l| {
            l.up = true;
            l.reason.clear();
        });
        let (ca, oa) = (self.cfg.ca, self.cfg.originator);
        if self.cfg.clock_sync {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            let time = Cp56Time2a::from_utc_millis(wall).map_err(|e| e.to_string())?;
            let asdu =
                encode_clock_sync(&time, COT_ACTIVATION, oa, ca).map_err(|e| e.to_string())?;
            self.queue.push_back(asdu);
        }
        self.interrogate(C_IC_NA_1, QOI_STATION)?;
        if self.cfg.ci_period.is_some() {
            self.interrogate(C_CI_NA_1, QCC_GENERAL)?;
        }
        self.next_gi = self.cfg.gi_period.map(|p| now.saturating_add(p));
        self.next_ci = self.cfg.ci_period.map(|p| now.saturating_add(p));
        Ok(())
    }

    fn interrogate(&mut self, type_id: u8, qualifier: u8) -> Result<(), String> {
        let asdu = encode_system(
            type_id,
            qualifier,
            COT_ACTIVATION,
            self.cfg.originator,
            self.cfg.ca,
        )
        .map_err(|e| e.to_string())?;
        self.queue.push_back(asdu);
        Ok(())
    }

    fn periodic(&mut self, now: u64) -> Result<(), String> {
        if let (Some(at), Some(p)) = (self.next_gi, self.cfg.gi_period)
            && now >= at
        {
            self.interrogate(C_IC_NA_1, QOI_STATION)?;
            self.next_gi = Some(now.saturating_add(p));
        }
        if let (Some(at), Some(p)) = (self.next_ci, self.cfg.ci_period)
            && now >= at
        {
            self.interrogate(C_CI_NA_1, QCC_GENERAL)?;
            self.next_ci = Some(now.saturating_add(p));
        }
        Ok(())
    }

    fn commands(&mut self, now: u64, jobs: &Receiver<CommandJob>) {
        if let Some(active) = self.active.take() {
            match active.expired(now) {
                Some(e) => active.finish(Err(e)),
                None => self.active = Some(active),
            }
        }
        if self.active.is_some() {
            return;
        }
        match jobs.try_recv() {
            Ok(job) => match Active::begin(job, &self.cmd, now) {
                Ok((active, asdu)) => {
                    self.queue.push_back(asdu);
                    self.active = Some(active);
                }
                Err((job, e)) => job.answer(Err(e)),
            },
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
        }
    }

    fn on_asdu(&mut self, asdu: &[u8], now: u64) -> Result<(), String> {
        let violation = |e: super::asdu::AsduError| format!("malformed asdu: {e}");
        let (h, body) = Header::decode(asdu).map_err(violation)?;
        if h.test || (h.ca != self.cfg.ca && h.ca != CA_BROADCAST) {
            return Ok(());
        }
        match h.type_id {
            C_SC_NA_1 | C_DC_NA_1 | C_SE_NC_1 => {
                let reply = decode_command(&h, body).map_err(violation)?;
                self.on_command_reply(&h, &reply, now);
                Ok(())
            }
            C_IC_NA_1 | C_CI_NA_1 | C_CS_NA_1 => Ok(()),
            _ => {
                // Types this driver does not map are acknowledged and skipped.
                for object in decode_monitor(&h, body)
                    .map_err(violation)?
                    .unwrap_or_default()
                {
                    if let Some(&index) = self.cfg.by_ioa.get(&object.ioa) {
                        self.ctx.push(Update { index, object });
                    }
                }
                Ok(())
            }
        }
    }

    fn on_command_reply(&mut self, h: &Header, reply: &super::asdu::Command, now: u64) {
        let Some(mut active) = self.active.take() else {
            return;
        };
        match active.on_reply(h, reply, &self.cmd, now) {
            Step::Ignored | Step::Wait => self.active = Some(active),
            Step::Send(asdu) => {
                self.queue.push_back(asdu);
                self.active = Some(active);
            }
            Step::Done(result) => active.finish(result),
        }
    }
}
