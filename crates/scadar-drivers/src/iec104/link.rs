//! Sans-IO APCI state machine of the controlling station: 15-bit send and receive sequence
//! numbers, the k and w windows, and the t1, t2, and t3 timers.

use std::collections::VecDeque;

use fieldr_iec104::{ApciFrame, MAX_SEQ_NUM, UFunction};

/// Sequence number modulus.
const SEQ_MOD: u32 = 1 << 15;

/// Link timing and windows, all times in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Timers {
    /// Most unacknowledged I-frames sent.
    pub k: u16,
    /// Received I-frames acknowledged at the latest.
    pub w: u16,
    /// Connection establishment timeout.
    pub t0: u64,
    /// Send or test acknowledgement timeout.
    pub t1: u64,
    /// Acknowledgement delay.
    pub t2: u64,
    /// Idle time before a test frame.
    pub t3: u64,
}

/// Next sequence number after `n`, wrapping at 32768.
pub(super) const fn seq_next(n: u16) -> u16 {
    n.wrapping_add(1) & MAX_SEQ_NUM
}

/// Steps from `from` forward to `to` in the 15-bit sequence space.
pub(super) fn seq_dist(from: u16, to: u16) -> u32 {
    (u32::from(to) + SEQ_MOD - u32::from(from)) % SEQ_MOD
}

/// Protocol violation or timeout that closes the connection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(super) enum LinkError {
    /// No acknowledgement of a sent I-frame or U-frame within t1.
    #[error("t1 expired waiting for {0}")]
    T1(&'static str),
    /// Received N(S) is not the expected one.
    #[error("received send sequence {got}, expected {expected}")]
    Sequence {
        /// Expected N(S).
        expected: u16,
        /// Received N(S).
        got: u16,
    },
    /// Received N(R) acknowledges frames never sent.
    #[error("acknowledgement {ack} outside the outstanding window")]
    Ack {
        /// Received N(R).
        ack: u16,
    },
    /// A frame the controlling station must not receive in this state.
    #[error("unexpected {0}")]
    Unexpected(&'static str),
}

/// APCI link state of one connection.
#[derive(Debug)]
pub(super) struct Link {
    timers: Timers,
    vs: u16,
    vr: u16,
    /// Sent and unacknowledged: sequence number and send time.
    sent: VecDeque<(u16, u64)>,
    /// Received I-frames not yet acknowledged.
    unacked: u16,
    /// Receive time of the oldest unacknowledged I-frame.
    unacked_since: Option<u64>,
    last_rx: u64,
    /// U-frame activation awaiting its confirmation, and its send time.
    pending_u: Option<(UFunction, u64)>,
    started: bool,
    out: Vec<ApciFrame>,
}

impl Link {
    /// Link of a connection opened at `now`.
    pub(super) const fn new(timers: Timers, now: u64) -> Self {
        Self {
            timers,
            vs: 0,
            vr: 0,
            sent: VecDeque::new(),
            unacked: 0,
            unacked_since: None,
            last_rx: now,
            pending_u: None,
            started: false,
            out: Vec::new(),
        }
    }

    /// STARTDT confirmed.
    pub(super) const fn started(&self) -> bool {
        self.started
    }

    /// Next send sequence number V(S).
    #[cfg(test)]
    pub(super) const fn send_seq(&self) -> u16 {
        self.vs
    }

    /// Next expected receive sequence number V(R).
    #[cfg(test)]
    pub(super) const fn recv_seq(&self) -> u16 {
        self.vr
    }

    /// Number of sent, unacknowledged I-frames.
    #[cfg(test)]
    pub(super) fn outstanding(&self) -> usize {
        self.sent.len()
    }

    /// Frames to write, oldest first.
    pub(super) fn take_out(&mut self) -> Vec<ApciFrame> {
        std::mem::take(&mut self.out)
    }

    /// Queue STARTDT act.
    pub(super) fn start(&mut self, now: u64) {
        self.send_u(UFunction::StartDtAct, now);
    }

    /// Queue STOPDT act, best effort before closing.
    pub(super) fn stop(&mut self, now: u64) {
        self.send_u(UFunction::StopDtAct, now);
    }

    fn send_u(&mut self, f: UFunction, now: u64) {
        self.out.push(ApciFrame::U(f));
        self.pending_u = Some((f, now));
    }

    /// True when an I-frame may be sent now: started and fewer than k outstanding.
    pub(super) fn can_send(&self) -> bool {
        self.started && self.sent.len() < usize::from(self.timers.k)
    }

    /// Queue an I-frame carrying `asdu`; it acknowledges everything received.
    pub(super) fn send_i(&mut self, asdu: Vec<u8>, now: u64) -> Result<(), LinkError> {
        if !self.can_send() {
            return Err(LinkError::Unexpected("send while the k window is full"));
        }
        self.out.push(ApciFrame::I {
            send_seq: self.vs,
            receive_seq: self.vr,
            asdu,
        });
        self.sent.push_back((self.vs, now));
        self.vs = seq_next(self.vs);
        self.unacked = 0;
        self.unacked_since = None;
        Ok(())
    }

    fn ack_sent(&mut self, nr: u16) -> Result<(), LinkError> {
        let oldest = self.sent.front().map_or(self.vs, |(s, _)| *s);
        let n = seq_dist(oldest, nr);
        if n > seq_dist(oldest, self.vs) {
            return Err(LinkError::Ack { ack: nr });
        }
        for _ in 0..n {
            self.sent.pop_front();
        }
        Ok(())
    }

    /// Process one received frame at `now`; returns the ASDU of an I-frame.
    pub(super) fn on_frame(
        &mut self,
        frame: ApciFrame,
        now: u64,
    ) -> Result<Option<Vec<u8>>, LinkError> {
        self.last_rx = now;
        match frame {
            ApciFrame::U(f) => {
                self.on_u(f)?;
                Ok(None)
            }
            ApciFrame::S { receive_seq } => {
                self.ack_sent(receive_seq)?;
                Ok(None)
            }
            ApciFrame::I {
                send_seq,
                receive_seq,
                asdu,
            } => {
                if !self.started {
                    return Err(LinkError::Unexpected("I-frame before STARTDT con"));
                }
                if send_seq != self.vr {
                    return Err(LinkError::Sequence {
                        expected: self.vr,
                        got: send_seq,
                    });
                }
                self.ack_sent(receive_seq)?;
                self.vr = seq_next(self.vr);
                self.unacked = self.unacked.saturating_add(1);
                self.unacked_since.get_or_insert(now);
                if self.unacked >= self.timers.w {
                    self.ack_received();
                }
                Ok(Some(asdu))
            }
        }
    }

    fn on_u(&mut self, f: UFunction) -> Result<(), LinkError> {
        let expected = |act| matches!(self.pending_u, Some((p, _)) if p == act);
        match f {
            UFunction::TestFrAct => self.out.push(ApciFrame::U(UFunction::TestFrCon)),
            UFunction::TestFrCon if expected(UFunction::TestFrAct) => self.pending_u = None,
            UFunction::StartDtCon if expected(UFunction::StartDtAct) => {
                self.pending_u = None;
                self.started = true;
            }
            UFunction::StopDtCon if expected(UFunction::StopDtAct) => {
                self.pending_u = None;
                self.started = false;
            }
            UFunction::TestFrCon => return Err(LinkError::Unexpected("TESTFR con")),
            UFunction::StartDtCon => return Err(LinkError::Unexpected("STARTDT con")),
            UFunction::StopDtCon => return Err(LinkError::Unexpected("STOPDT con")),
            UFunction::StartDtAct => return Err(LinkError::Unexpected("STARTDT act")),
            UFunction::StopDtAct => return Err(LinkError::Unexpected("STOPDT act")),
        }
        Ok(())
    }

    fn ack_received(&mut self) {
        self.out.push(ApciFrame::S {
            receive_seq: self.vr,
        });
        self.unacked = 0;
        self.unacked_since = None;
    }

    /// Run the timers at `now`: t1 expiry fails, t2 sends an S-frame, t3 sends TESTFR act.
    pub(super) fn tick(&mut self, now: u64) -> Result<(), LinkError> {
        let t = self.timers;
        if let Some((f, at)) = self.pending_u
            && now.saturating_sub(at) >= t.t1
        {
            return Err(LinkError::T1(match f {
                UFunction::StartDtAct => "STARTDT con",
                UFunction::StopDtAct => "STOPDT con",
                _ => "TESTFR con",
            }));
        }
        if self
            .sent
            .front()
            .is_some_and(|(_, at)| now.saturating_sub(*at) >= t.t1)
        {
            return Err(LinkError::T1("I-frame acknowledgement"));
        }
        if self
            .unacked_since
            .is_some_and(|at| now.saturating_sub(at) >= t.t2)
        {
            self.ack_received();
        }
        if self.pending_u.is_none() && now.saturating_sub(self.last_rx) >= t.t3 {
            self.send_u(UFunction::TestFrAct, now);
        }
        Ok(())
    }
}
