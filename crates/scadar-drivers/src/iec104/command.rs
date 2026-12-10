//! One command in flight: select, execute, and termination with their confirmations.

use fieldr_iec104::{COT_ACTIVATION, COT_ACTIVATION_CON, COT_ACTIVATION_TERM};

use super::asdu::{AsduError, Command, Header, encode_command};
use super::bridge::CommandJob;
use crate::error::DriverError;

/// Lowest cause of transmission of a station's refusal: unknown type, cause, address, IOA.
const COT_UNKNOWN_FIRST: u8 = 44;
/// Highest refusal cause.
const COT_UNKNOWN_LAST: u8 = 47;

/// Stage of the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// Select sent; waiting for its ACTCON.
    Select,
    /// Execute sent; waiting for its ACTCON.
    Execute,
    /// Execute confirmed; waiting for ACTTERM.
    Terminate,
}

impl Phase {
    const fn name(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::Execute => "execute",
            Self::Terminate => "termination",
        }
    }
}

/// Addressing and waits of commands.
#[derive(Debug, Clone, Copy)]
pub(super) struct CommandCfg {
    /// Common address.
    pub ca: u16,
    /// Originator address.
    pub originator: u8,
    /// Wait for each confirmation, in milliseconds.
    pub timeout_ms: u64,
    /// Wait for ACTTERM after the execute ACTCON.
    pub await_term: bool,
}

/// Outcome of a received reply.
#[derive(Debug)]
pub(super) enum Step {
    /// Not a reply to this command.
    Ignored,
    /// Waiting for the next reply.
    Wait,
    /// Send this ASDU next.
    Send(Vec<u8>),
    /// Finished.
    Done(Result<(), DriverError>),
}

/// The command in flight.
pub(super) struct Active {
    job: CommandJob,
    phase: Phase,
    deadline: u64,
}

fn refused(phase: Phase, ioa: u32, why: &str) -> DriverError {
    DriverError::Iec104 {
        op: "command",
        message: format!("{} of ioa {ioa} refused: {why}", phase.name()),
    }
}

fn wire(e: &AsduError) -> DriverError {
    DriverError::Iec104 {
        op: "command",
        message: e.to_string(),
    }
}

impl Active {
    /// Start `job` at `now`: the select when it asks for one, else the execute.
    pub(super) fn begin(
        job: CommandJob,
        cfg: &CommandCfg,
        now: u64,
    ) -> Result<(Self, Vec<u8>), (CommandJob, DriverError)> {
        let phase = if job.command.select {
            Phase::Select
        } else {
            Phase::Execute
        };
        match encode_command(&job.command, COT_ACTIVATION, cfg.originator, cfg.ca) {
            Ok(asdu) => Ok((
                Self {
                    job,
                    phase,
                    deadline: now.saturating_add(cfg.timeout_ms),
                },
                asdu,
            )),
            Err(e) => Err((job, wire(&e))),
        }
    }

    /// Fail with a timeout when the current wait has passed `now`.
    pub(super) fn expired(&self, now: u64) -> Option<DriverError> {
        (now >= self.deadline).then(|| DriverError::Iec104 {
            op: "command",
            message: format!(
                "no {} reply for ioa {} within the timeout",
                self.phase.name(),
                self.job.command.ioa
            ),
        })
    }

    /// Answer the job and drop the command.
    pub(super) fn finish(self, result: Result<(), DriverError>) {
        self.job.answer(result);
    }

    /// Handle a command ASDU from the station.
    pub(super) fn on_reply(
        &mut self,
        h: &Header,
        reply: &Command,
        cfg: &CommandCfg,
        now: u64,
    ) -> Step {
        let cmd = self.job.command;
        if h.type_id != cmd.value.type_id() || h.ca != cfg.ca || reply.ioa != cmd.ioa {
            return Step::Ignored;
        }
        let ioa = cmd.ioa;
        if (COT_UNKNOWN_FIRST..=COT_UNKNOWN_LAST).contains(&h.cot) {
            let why = match h.cot {
                44 => "unknown type",
                45 => "unknown cause of transmission",
                46 => "unknown common address",
                _ => "unknown information object address",
            };
            return Step::Done(Err(refused(self.phase, ioa, why)));
        }
        match (h.cot, self.phase) {
            (COT_ACTIVATION_CON, Phase::Select | Phase::Execute) if h.negative => {
                Step::Done(Err(refused(self.phase, ioa, "negative confirmation")))
            }
            (COT_ACTIVATION_CON, Phase::Select) => {
                let exec = Command {
                    select: false,
                    ..cmd
                };
                match encode_command(&exec, COT_ACTIVATION, cfg.originator, cfg.ca) {
                    Ok(asdu) => {
                        self.phase = Phase::Execute;
                        self.deadline = now.saturating_add(cfg.timeout_ms);
                        Step::Send(asdu)
                    }
                    Err(e) => Step::Done(Err(wire(&e))),
                }
            }
            (COT_ACTIVATION_CON, Phase::Execute) if cfg.await_term => {
                self.phase = Phase::Terminate;
                self.deadline = now.saturating_add(cfg.timeout_ms);
                Step::Wait
            }
            (COT_ACTIVATION_CON, Phase::Execute) => Step::Done(Ok(())),
            (COT_ACTIVATION_TERM, Phase::Execute | Phase::Terminate) if h.negative => {
                Step::Done(Err(refused(self.phase, ioa, "negative termination")))
            }
            (COT_ACTIVATION_TERM, Phase::Execute | Phase::Terminate) => Step::Done(Ok(())),
            _ => Step::Ignored,
        }
    }
}
