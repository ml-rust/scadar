//! How the peer poller reaches its peer: the [`PeerLink`] trait, the `hmac` HTTP link, and
//! the rate-limited report of pair authentication failures.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use scadar_worm::encode_hex;

use super::ha_poll::PairSecret;
use super::ha_wire::{Expect, PeerFault, check};
use super::options::PeerOverride;
use super::sessions::os_random;
use crate::engine::{EngineInput, PeerView};
use crate::http::{HA_LEASE_PATH, get};
use scadar_drivers::Clock;

/// Longest accepted lease reply, head included.
const MAX_LEASE_REPLY: usize = 8 * 1_024;
/// Random bytes in one request nonce.
const NONCE_BYTES: usize = 16;
/// Longest sleep between stop checks.
const STOP_SLICE: Duration = Duration::from_millis(20);
/// Shortest gap between two reported pair authentication failures.
const AUTH_REPORT_GAP: Duration = Duration::from_secs(10);

/// One way of fetching the peer's verified lease view.
pub(super) trait PeerLink: Send {
    /// Fetch and verify the peer's view within `timeout`.
    fn fetch(&mut self, timeout: Duration) -> Result<PeerView, PeerFault>;

    /// Wait until `until` or `stop`; a link that carries pushed messages reads them.
    fn pump(&mut self, until: Instant, stop: &AtomicBool) {
        sleep_until(until, stop);
    }

    /// Tell the peer the link is closing; best effort.
    fn close(&mut self) {}
}

/// Sleep in short slices until `until` passes or `stop` is set.
pub(super) fn sleep_until(until: Instant, stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        thread::sleep(left.min(STOP_SLICE));
    }
}

/// Fresh random request nonce as lowercase hex.
pub(super) fn nonce() -> Result<String, PeerFault> {
    let mut raw = [0_u8; NONCE_BYTES];
    os_random(&mut raw).map_err(|e| PeerFault::Unreachable(e.to_string()))?;
    Ok(encode_hex(&raw))
}

/// Local clock as signed Unix milliseconds.
pub(super) fn now_ms(clock: &dyn Clock) -> i64 {
    i64::try_from(clock.now_ms()).unwrap_or(i64::MAX)
}

/// Current peer address: the override once set, else `configured`.
pub(super) fn peer_address(configured: &str, overridden: Option<&PeerOverride>) -> String {
    overridden
        .and_then(|o| o.read().unwrap_or_else(PoisonError::into_inner).clone())
        .unwrap_or_else(|| configured.to_owned())
}

/// Lease poll over the peer's web API, authenticated with the shared pair secret.
pub(super) struct HmacLink {
    /// Peer `HOST:PORT`.
    pub(super) authority: String,
    /// Expected peer node id.
    pub(super) peer_id: String,
    /// Shared pair secret.
    pub(super) secret: PairSecret,
    /// Largest accepted peer clock difference.
    pub(super) max_skew_ms: i64,
    /// Local clock.
    pub(super) clock: Arc<dyn Clock>,
    /// Peer address replacing `authority` once set.
    pub(super) authority_override: Option<PeerOverride>,
}

impl PeerLink for HmacLink {
    fn fetch(&mut self, timeout: Duration) -> Result<PeerView, PeerFault> {
        let nonce = nonce()?;
        let path = format!("{HA_LEASE_PATH}?nonce={nonce}");
        let authority = peer_address(&self.authority, self.authority_override.as_ref());
        let response = get(&authority, &path, timeout, MAX_LEASE_REPLY)
            .map_err(|e| PeerFault::Unreachable(e.to_string()))?;
        check(
            &Expect {
                secret: &self.secret,
                peer_id: &self.peer_id,
                nonce: &nonce,
                local_now_ms: now_ms(self.clock.as_ref()),
                max_skew_ms: self.max_skew_ms,
            },
            &response,
        )
    }
}

/// Reports pair authentication failures to the engine as security events, at most one per
/// [`AUTH_REPORT_GAP`]; the engine's aggregator limits them further.
#[derive(Debug)]
pub(super) struct AuthAlarm {
    inputs: SyncSender<EngineInput>,
    last: Mutex<Option<Instant>>,
}

impl AuthAlarm {
    /// Alarm that queues on `inputs` without waiting.
    pub(super) fn new(inputs: SyncSender<EngineInput>) -> Self {
        Self {
            inputs,
            last: Mutex::new(None),
        }
    }

    /// Report a failure by `peer` (an address or node id) unless one was reported lately.
    pub(super) fn report(&self, peer: &str, reason: &str) {
        let now = Instant::now();
        {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            if last.is_some_and(|t| now.saturating_duration_since(t) < AUTH_REPORT_GAP) {
                return;
            }
            *last = Some(now);
        }
        // A full queue drops the report; the health link state still shows the failure.
        let _ = self.inputs.try_send(EngineInput::PeerAuthFailure {
            peer: peer.to_owned(),
            reason: reason.to_owned(),
        });
    }
}
