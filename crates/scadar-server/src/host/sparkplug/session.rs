//! The edge node session loop: connect with an NDEATH will, subscribe to NCMD, publish
//! NBIRTH, then batched NDATA, answering rebirth requests, until stopped or the session
//! fails; then reconnect, with the next `bdSeq` once a CONNECT was sent.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use scadar_core::{HaRole, TagDataType, VtqSample};

use super::conn::Link;
use super::keepalive::KeepAlive;
use super::mqtt::{self, DISCONNECT, MqttError, PINGREQ, Packet, Will, refusal};
use super::node::Settings;
use super::payload::{self, BirthTag, Command, Seq};
use crate::host::bridge::Fanout;
use crate::host::engine_loop::CvtSnapshot;
use crate::host::health::{HealthState, add};
use scadar_drivers::Clock;

/// Longest wait to connect, finish TLS, and receive CONNACK or SUBACK.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for one write, and for the PUBACK of the final NDEATH.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// One read wait; also how often stop, leadership, and the change feed are checked.
const POLL: Duration = Duration::from_millis(50);
/// MQTT keep alive sent in CONNECT, in seconds.
const KEEP_ALIVE_S: u16 = 30;
/// First wait after a failed session; doubles up to [`MAX_BACKOFF`].
const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// Longest wait between connection attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Packet id of the NCMD subscription.
const SUBSCRIBE_ID: u16 = 1;
/// Packet id of the final NDEATH.
const DEATH_ID: u16 = 2;

/// Owner of the broker session, on the edge node thread.
pub(super) struct Publisher {
    pub(super) settings: Settings,
    pub(super) tags: Vec<BirthTag>,
    pub(super) types: BTreeMap<u32, TagDataType>,
    pub(super) cvt: CvtSnapshot,
    pub(super) fanout: Arc<Fanout>,
    pub(super) state: Arc<HealthState>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) leader_only: bool,
    /// Birth/death sequence of the next session, 0 to 255.
    pub(super) bd_seq: u64,
    /// Whether the current session got as far as sending CONNECT with its will.
    pub(super) connect_sent: bool,
    /// Change feed subscription, kept across sessions.
    pub(super) rx: Option<Receiver<Vec<VtqSample>>>,
}

/// How a session ended without error.
enum Ended {
    /// Stop requested.
    Stopped,
    /// This node is no longer the HA leader.
    Demoted,
}

impl Publisher {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn may_publish(&self) -> bool {
        !self.leader_only || self.state.ha.view().role == HaRole::Active
    }

    /// Sleep up to `wait`, waking early on stop.
    fn pause(&self, wait: Duration) {
        let end = Instant::now().checked_add(wait);
        while !self.stopped() && end.is_some_and(|e| Instant::now() < e) {
            thread::sleep(POLL);
        }
    }

    /// Run sessions until stopped.
    pub(super) fn run(mut self) {
        let mut backoff = MIN_BACKOFF;
        while !self.stopped() {
            if !self.may_publish() {
                self.pause(POLL);
                continue;
            }
            self.state
                .sparkplug
                .bd_seq
                .store(self.bd_seq, Ordering::Release);
            self.connect_sent = false;
            let outcome = self.session();
            self.state
                .sparkplug
                .connected
                .store(false, Ordering::Release);
            // Sparkplug 3.0: bdSeq counts CONNECTs, so a failure before one is sent keeps it.
            if self.connect_sent {
                self.bd_seq = self.bd_seq.saturating_add(1) % 256;
            }
            match outcome {
                Ok(Ended::Stopped) => return,
                Ok(Ended::Demoted) => backoff = MIN_BACKOFF,
                Err(e) => {
                    eprintln!("scadar: sparkplug: {e}");
                    add(&self.state.sparkplug.connect_failures, 1);
                    self.pause(backoff);
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                }
            }
        }
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Subscribe to the change feed if not subscribed; a new subscription queues the
    /// whole CVT, so a change missed while unsubscribed is sent again.
    fn feed(&mut self, pending: &mut BTreeMap<u32, VtqSample>) {
        if self.rx.is_none() {
            self.rx = self.fanout.subscribe_internal();
            if self.rx.is_some() {
                let cvt = self.cvt.read().unwrap_or_else(PoisonError::into_inner);
                self.merge(pending, cvt.values());
            }
        }
        let Some(rx) = &self.rx else {
            return;
        };
        let mut lost = false;
        loop {
            match rx.try_recv() {
                Ok(batch) => self.merge(pending, batch.iter()),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    lost = true;
                    break;
                }
            }
        }
        if lost {
            self.rx = None;
        }
    }

    fn merge<'a>(
        &self,
        pending: &mut BTreeMap<u32, VtqSample>,
        samples: impl Iterator<Item = &'a VtqSample>,
    ) {
        for s in samples.filter(|s| self.types.contains_key(&s.tag_id.0)) {
            pending.insert(s.tag_id.0, s.clone());
        }
    }

    fn publish(&self, link: &mut Link, topic: &str, body: &[u8]) -> Result<(), MqttError> {
        link.send(&mqtt::publish(topic, body, None)?)?;
        add(&self.state.sparkplug.published, 1);
        Ok(())
    }

    /// NBIRTH with the current CVT; any pending change is in it, so pending is cleared.
    fn birth(
        &mut self,
        link: &mut Link,
        seq: &mut Seq,
        pending: &mut BTreeMap<u32, VtqSample>,
    ) -> Result<(), MqttError> {
        self.feed(pending);
        pending.clear();
        seq.reset();
        let body = {
            let cvt = self.cvt.read().unwrap_or_else(PoisonError::into_inner);
            payload::birth(&self.tags, &cvt, self.bd_seq, self.now_ms())
        };
        self.publish(link, &self.settings.topics.birth, &body)?;
        add(&self.state.sparkplug.births, 1);
        Ok(())
    }

    /// Connect, announce the will, and hold the session.
    fn session(&mut self) -> Result<Ended, MqttError> {
        let s = &self.settings;
        let mut link = Link::open(&s.url, s.tls.as_ref(), CONNECT_TIMEOUT)?;
        link.set_read_timeout(POLL)?;
        let death = payload::death(self.bd_seq, self.now_ms());
        let will = Will {
            topic: &s.topics.death,
            payload: &death,
        };
        let password = s.password.as_ref().map(|p| p.as_bytes());
        self.connect_sent = true;
        link.send(&mqtt::connect(
            &s.client_id,
            KEEP_ALIVE_S,
            &will,
            s.username.as_deref(),
            password,
        )?)?;
        let deadline = Instant::now()
            .checked_add(CONNECT_TIMEOUT)
            .ok_or(MqttError::Timeout("CONNACK"))?;
        match link.wait_for(deadline, "CONNACK", |p| match p {
            Packet::ConnAck(code) => Some(*code),
            _ => None,
        })? {
            0 => {}
            code => return Err(MqttError::Refused(refusal(code))),
        }
        link.send(&mqtt::subscribe(SUBSCRIBE_ID, &s.topics.command)?)?;
        let granted = link.wait_for(deadline, "SUBACK", |p| match p {
            Packet::SubAck(SUBSCRIBE_ID, granted) => Some(*granted),
            _ => None,
        })?;
        match granted {
            0..=2 => {}
            0x80 => {
                return Err(MqttError::Protocol(
                    "broker refused the NCMD subscription".into(),
                ));
            }
            other => {
                return Err(MqttError::Protocol(format!(
                    "SUBACK return code {other:#04x}"
                )));
            }
        }
        self.hold(&mut link)
    }

    /// Publish NBIRTH, then NDATA batches, until stop, demotion, or an error.
    fn hold(&mut self, link: &mut Link) -> Result<Ended, MqttError> {
        let mut seq = Seq::default();
        let mut pending = BTreeMap::new();
        self.birth(link, &mut seq, &mut pending)?;
        self.state
            .sparkplug
            .connected
            .store(true, Ordering::Release);
        let mut next_data = Instant::now();
        let mut keep_alive =
            KeepAlive::new(Duration::from_secs(u64::from(KEEP_ALIVE_S)), next_data);
        loop {
            if self.stopped() || !self.may_publish() {
                let ended = if self.stopped() {
                    Ended::Stopped
                } else {
                    Ended::Demoted
                };
                self.die(link);
                return Ok(ended);
            }
            self.feed(&mut pending);
            let now = Instant::now();
            if !pending.is_empty() && now >= next_data {
                let body = payload::data(&pending, &self.types, seq.next(), self.now_ms());
                pending.clear();
                self.publish(link, &self.settings.topics.data, &body)?;
                next_data = now.checked_add(self.settings.publish).unwrap_or(now);
                keep_alive.sent(now);
            }
            if keep_alive.check(now)? {
                link.send(&PINGREQ)?;
            }
            let packet = link.poll()?;
            if let Some(p) = &packet {
                keep_alive.heard(Instant::now(), p);
            }
            if let Some(Packet::Publish {
                topic,
                payload: body,
                packet_id,
                ..
            }) = packet
            {
                if let Some(id) = packet_id {
                    link.send(&mqtt::puback(id))?;
                }
                let rebirth = topic == self.settings.topics.command
                    && payload::command(&body) == Command::Rebirth;
                if rebirth {
                    self.birth(link, &mut seq, &mut pending)?;
                } else {
                    add(&self.state.sparkplug.commands_ignored, 1);
                }
            }
        }
    }

    /// Publish NDEATH at QoS 1, wait briefly for its PUBACK, and disconnect, so the
    /// broker drops the will. Failures are ignored: the will reports the death instead.
    fn die(&self, link: &mut Link) {
        let body = payload::death(self.bd_seq, self.now_ms());
        let Ok(packet) = mqtt::publish(&self.settings.topics.death, &body, Some(DEATH_ID)) else {
            return;
        };
        if link.send(&packet).is_err() {
            return;
        }
        add(&self.state.sparkplug.published, 1);
        let acked = Instant::now()
            .checked_add(IO_TIMEOUT)
            .ok_or(MqttError::Timeout("PUBACK"))
            .and_then(|deadline| {
                link.wait_for(deadline, "PUBACK", |p| {
                    matches!(p, Packet::PubAck(DEATH_ID)).then_some(())
                })
            });
        if acked.is_ok() {
            let _ = link.send(&DISCONNECT);
        }
    }
}
