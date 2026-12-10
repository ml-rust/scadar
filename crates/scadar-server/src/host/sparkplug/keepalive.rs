//! MQTT keep alive of the edge node: a PINGREQ when nothing was sent, or nothing whole was
//! received, for half the keep alive period, and a dead session when its PINGRESP does not
//! arrive within a whole period.
//!
//! Pinging on silence from the broker as well as on our own silence means a broker that
//! vanished without closing the connection is noticed while NDATA keeps flowing, and a
//! broker that dribbles a packet that never completes is cut off.

use std::time::{Duration, Instant};

use super::mqtt::{MqttError, Packet};

/// Keep alive bookkeeping of one session.
#[derive(Debug, Clone, Copy)]
pub(super) struct KeepAlive {
    /// Keep alive period announced in CONNECT.
    period: Duration,
    /// When the last packet went out.
    last_sent: Instant,
    /// When the last whole packet came in.
    last_heard: Instant,
    /// When the unanswered PINGREQ went out.
    ping_sent: Option<Instant>,
}

impl KeepAlive {
    /// Fresh bookkeeping for a session that just exchanged packets at `now`.
    pub(super) const fn new(period: Duration, now: Instant) -> Self {
        Self {
            period,
            last_sent: now,
            last_heard: now,
            ping_sent: None,
        }
    }

    /// A packet went out at `now`.
    pub(super) const fn sent(&mut self, now: Instant) {
        self.last_sent = now;
    }

    /// `packet` came in at `now`; a PINGRESP answers the outstanding PINGREQ.
    pub(super) fn heard(&mut self, now: Instant, packet: &Packet) {
        self.last_heard = now;
        if *packet == Packet::PingResp {
            self.ping_sent = None;
        }
    }

    /// True when a PINGREQ is due at `now`; the caller sends it. A due ping counts as sent.
    ///
    /// # Errors
    ///
    /// [`MqttError::Timeout`] when the outstanding PINGREQ went unanswered for a whole
    /// period.
    pub(super) fn check(&mut self, now: Instant) -> Result<bool, MqttError> {
        if let Some(sent) = self.ping_sent {
            return if now.saturating_duration_since(sent) > self.period {
                Err(MqttError::Timeout("PINGRESP"))
            } else {
                Ok(false)
            };
        }
        let half = self.period / 2;
        let quiet = now.saturating_duration_since(self.last_sent) >= half
            || now.saturating_duration_since(self.last_heard) >= half;
        if quiet {
            self.ping_sent = Some(now);
            self.last_sent = now;
        }
        Ok(quiet)
    }
}
