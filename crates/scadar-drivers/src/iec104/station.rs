//! In-process fake controlled station (outstation) for the driver tests.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fieldr_iec104::{
    ApciFrame, COT_ACTIVATION_CON, COT_ACTIVATION_TERM, COT_INTERROGATED_BY_STATION,
    COT_SPONTANEOUS, UFunction,
};

use super::asdu::{
    C_CI_NA_1, C_CS_NA_1, C_DC_NA_1, C_IC_NA_1, C_SC_NA_1, C_SE_NC_1, Command, Header,
    decode_command, decode_system, encode_command,
};
use super::conn::take_frame;
use super::link::seq_next;
use super::monitor::{Object, encode_monitor};

/// How the station answers commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CommandMode {
    /// ACTCON, then ACTTERM after the execute.
    Positive,
    /// Negative ACTCON.
    Negative,
    /// Never answer.
    Silent,
}

/// Station behaviour.
#[derive(Debug, Clone)]
pub(super) struct Script {
    /// Common address.
    pub ca: u16,
    /// Objects returned by general interrogation.
    pub gi: Vec<Object>,
    /// Command answers.
    pub commands: CommandMode,
    /// Answer I-frames (acknowledge and confirm); false stays silent.
    pub respond: bool,
}

/// What the station saw.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Seen {
    /// A connection was accepted.
    Connected,
    /// A U-frame.
    U(UFunction),
    /// An S-frame.
    S,
    /// An interrogation, counter interrogation, or clock sync, by type id.
    System(u8),
    /// A command.
    Command(Command),
}

/// Something for the station to send on the open connection.
pub(super) enum Inject {
    /// Objects with cause spontaneous in one I-frame.
    Objects(Vec<Object>),
    /// One ASDU, as given, in an I-frame.
    Asdu(Vec<u8>),
    /// Raw bytes, written as given.
    Raw(Vec<u8>),
}

/// Handle to the station thread.
pub(super) struct Station {
    /// Listening address.
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    inject: SyncSender<Inject>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Station {
    /// Listen on a loopback port and serve connections one at a time.
    pub(super) fn start(script: Script) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (inject, rx) = sync_channel(64);
        let mut st = Served {
            script,
            seen: Arc::clone(&seen),
            stop: Arc::clone(&stop),
            rx,
        };
        let thread = thread::Builder::new()
            .name("iec104-station".to_owned())
            .spawn(move || st.serve(&listener))?;
        Ok(Self {
            addr,
            seen,
            inject,
            stop,
            thread: Some(thread),
        })
    }

    /// Everything seen so far.
    pub(super) fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Count of seen events matching `f`.
    pub(super) fn count(&self, f: impl Fn(&Seen) -> bool) -> usize {
        self.seen().iter().filter(|s| f(s)).count()
    }

    /// Queue something to send.
    pub(super) fn inject(&self, what: Inject) -> bool {
        self.inject.try_send(what).is_ok()
    }
}

impl Drop for Station {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Served {
    script: Script,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    rx: Receiver<Inject>,
}

struct Peer {
    sock: TcpStream,
    vs: u16,
    vr: u16,
}

impl Peer {
    fn send(&mut self, frame: &ApciFrame) -> bool {
        frame
            .encode()
            .is_ok_and(|w| self.sock.write_all(&w).is_ok())
    }

    fn send_asdu(&mut self, asdu: Vec<u8>) -> bool {
        let frame = ApciFrame::I {
            send_seq: self.vs,
            receive_seq: self.vr,
            asdu,
        };
        self.vs = seq_next(self.vs);
        self.send(&frame)
    }
}

impl Served {
    fn note(&self, s: Seen) {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(s);
    }

    fn serve(&mut self, listener: &TcpListener) {
        while !self.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((sock, _)) => {
                    self.note(Seen::Connected);
                    let ok = sock.set_nonblocking(false).is_ok()
                        && sock
                            .set_read_timeout(Some(Duration::from_millis(10)))
                            .is_ok();
                    if ok {
                        self.connection(Peer { sock, vs: 0, vr: 0 });
                    }
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    }

    fn connection(&mut self, mut peer: Peer) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        while !self.stop.load(Ordering::Acquire) {
            while let Ok(what) = self.rx.try_recv() {
                let ok = match what {
                    Inject::Raw(bytes) => peer.sock.write_all(&bytes).is_ok(),
                    Inject::Asdu(asdu) => peer.send_asdu(asdu),
                    Inject::Objects(objs) => {
                        let h = Header::single(0, COT_SPONTANEOUS, 0, self.script.ca);
                        encode_monitor(h, &objs).is_ok_and(|a| peer.send_asdu(a))
                    }
                };
                if !ok {
                    return;
                }
            }
            match peer.sock.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => return,
            }
            loop {
                match take_frame(&mut buf) {
                    Ok(Some(frame)) => {
                        if !self.on_frame(&mut peer, frame) {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
        }
    }

    fn on_frame(&mut self, peer: &mut Peer, frame: ApciFrame) -> bool {
        match frame {
            ApciFrame::U(f) => {
                self.note(Seen::U(f));
                let con = match f {
                    UFunction::StartDtAct => Some(UFunction::StartDtCon),
                    UFunction::StopDtAct => Some(UFunction::StopDtCon),
                    UFunction::TestFrAct => Some(UFunction::TestFrCon),
                    _ => None,
                };
                con.is_none_or(|c| peer.send(&ApciFrame::U(c)))
            }
            ApciFrame::S { .. } => {
                self.note(Seen::S);
                true
            }
            ApciFrame::I { asdu, .. } => {
                peer.vr = seq_next(peer.vr);
                if !self.script.respond {
                    return true;
                }
                self.on_asdu(peer, &asdu)
                    && peer.send(&ApciFrame::S {
                        receive_seq: peer.vr,
                    })
            }
        }
    }

    fn on_asdu(&mut self, peer: &mut Peer, asdu: &[u8]) -> bool {
        let Ok((h, body)) = Header::decode(asdu) else {
            return false;
        };
        let reply = |cot: u8, negative: bool| -> Vec<u8> {
            let mut out = asdu.to_vec();
            if let Some(b) = out.get_mut(2) {
                *b = (u8::from(negative) << 6) | cot;
            }
            out
        };
        match h.type_id {
            C_IC_NA_1 | C_CI_NA_1 | C_CS_NA_1 => {
                if decode_system(&h, body).is_err() {
                    return false;
                }
                self.note(Seen::System(h.type_id));
                if !peer.send_asdu(reply(COT_ACTIVATION_CON, false)) {
                    return false;
                }
                if h.type_id == C_IC_NA_1 && !self.script.gi.is_empty() {
                    let gh = Header::single(0, COT_INTERROGATED_BY_STATION, 0, self.script.ca);
                    let gi = self.script.gi.clone();
                    for o in gi {
                        if !encode_monitor(gh, &[o]).is_ok_and(|a| peer.send_asdu(a)) {
                            return false;
                        }
                    }
                }
                h.type_id == C_CS_NA_1 || peer.send_asdu(reply(COT_ACTIVATION_TERM, false))
            }
            C_SC_NA_1 | C_DC_NA_1 | C_SE_NC_1 => {
                let Ok(cmd) = decode_command(&h, body) else {
                    return false;
                };
                self.note(Seen::Command(cmd));
                match self.script.commands {
                    CommandMode::Silent => true,
                    CommandMode::Negative => peer.send_asdu(reply(COT_ACTIVATION_CON, true)),
                    CommandMode::Positive => {
                        let con = encode_command(&cmd, COT_ACTIVATION_CON, h.originator, h.ca);
                        con.is_ok_and(|a| peer.send_asdu(a))
                            && (cmd.select || peer.send_asdu(reply(COT_ACTIVATION_TERM, false)))
                    }
                }
            }
            _ => true,
        }
    }
}
