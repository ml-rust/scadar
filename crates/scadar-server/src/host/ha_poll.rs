//! HA pair peer poller: one `scadar-ha` thread that fetches and verifies the peer's lease
//! every `ha.poll_ms` and hands the result to the engine.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use scadar_worm::encode_hex;
use zeroize::Zeroizing;

use super::error::HostError;
use super::ha_wire::{Expect, PeerFault, check};
use super::health::HealthState;
use super::options::PeerOverride;
use super::sessions::os_random;
use crate::config::{HaMode, RunMode, ServerConfig, ServerError, peer_authority};
use crate::driver::Clock;
use crate::engine::{EngineInput, PeerView};
use crate::http::{HA_LEASE_PATH, get};

/// Peer results buffered for the engine; the engine drains them every step.
pub(super) const PEER_QUEUE_DEPTH: usize = 4;
/// Longest accepted lease reply, head included.
const MAX_LEASE_REPLY: usize = 8 * 1_024;
/// Shortest socket timeout of one poll.
const MIN_POLL_TIMEOUT: Duration = Duration::from_millis(50);
/// Longest socket timeout of one poll.
const MAX_POLL_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest sleep between stop checks.
const STOP_SLICE: Duration = Duration::from_millis(20);
/// Shortest accepted pair secret, in bytes.
const MIN_SECRET_LEN: usize = 16;
/// Random bytes in one request nonce.
const NONCE_BYTES: usize = 16;

/// Shared pair secret; zeroed on drop and never logged.
pub(super) type PairSecret = Arc<Zeroizing<Vec<u8>>>;

/// Resolved pair settings of a `pair` node.
pub(super) struct PairSetup {
    /// Peer `HOST:PORT`.
    pub(super) authority: String,
    /// Expected peer node id.
    pub(super) peer_id: String,
    /// Shared pair secret.
    pub(super) secret: PairSecret,
    /// Poll period in milliseconds.
    pub(super) poll_ms: u64,
    /// Largest accepted peer clock difference.
    pub(super) max_skew_ms: i64,
}

fn invalid(reason: &str) -> HostError {
    HostError::Config(ServerError::InvalidValue {
        reason: reason.to_owned(),
    })
}

/// Pair settings with the secret read; `None` for a standalone or shadow node.
///
/// # Errors
///
/// [`HostError::Config`] when a pair field is missing or the secret cannot be read or is
/// shorter than 16 bytes.
pub(super) fn pair_setup(cfg: &ServerConfig) -> Result<Option<PairSetup>, HostError> {
    let ha = &cfg.ha;
    if ha.mode != HaMode::Pair || cfg.mode == RunMode::Shadow {
        return Ok(None);
    }
    let authority = ha
        .peer_url
        .as_deref()
        .and_then(peer_authority)
        .ok_or_else(|| invalid("ha.peer_url must be http://HOST:PORT"))?;
    let peer_id = ha
        .peer_id
        .clone()
        .ok_or_else(|| invalid("ha.peer_id is required in pair mode"))?;
    let source = ha
        .peer_secret
        .as_ref()
        .ok_or_else(|| invalid("ha.peer_secret is required in pair mode"))?;
    let secret = source.resolve()?;
    if secret.len() < MIN_SECRET_LEN {
        return Err(invalid("ha.peer_secret must be at least 16 bytes"));
    }
    Ok(Some(PairSetup {
        authority: authority.to_owned(),
        peer_id,
        secret: Arc::new(Zeroizing::new(secret.as_bytes().to_vec())),
        poll_ms: ha.poll_ms.max(1),
        max_skew_ms: cfg.ha_config().clock_skew_margin_ms,
    }))
}

/// Peer poll loop state.
pub(super) struct PeerPoller {
    pub(super) setup: PairSetup,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) inputs: SyncSender<EngineInput>,
    pub(super) state: Arc<HealthState>,
    pub(super) stop: Arc<AtomicBool>,
    /// Peer address replacing `setup.authority` once set.
    pub(super) authority_override: Option<PeerOverride>,
}

impl PeerPoller {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Poll until stopped or the engine is gone.
    ///
    /// A result that finds the engine queue full is dropped; the next poll replaces it.
    pub(super) fn run(self) {
        let period = Duration::from_millis(self.setup.poll_ms);
        let timeout = period.clamp(MIN_POLL_TIMEOUT, MAX_POLL_TIMEOUT);
        while !self.stopped() {
            let started = Instant::now();
            let result = self.poll_once(timeout);
            self.state.ha.record_poll(result.as_ref());
            let input = EngineInput::HaPeer { view: result.ok() };
            if let Err(TrySendError::Disconnected(_)) = self.inputs.try_send(input) {
                break;
            }
            while !self.stopped() {
                let left = period.saturating_sub(started.elapsed());
                if left.is_zero() {
                    break;
                }
                thread::sleep(left.min(STOP_SLICE));
            }
        }
    }

    fn now(&self) -> i64 {
        i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX)
    }

    fn poll_once(&self, timeout: Duration) -> Result<PeerView, PeerFault> {
        let mut raw = [0_u8; NONCE_BYTES];
        os_random(&mut raw).map_err(|e| PeerFault::Unreachable(e.to_string()))?;
        let nonce = encode_hex(&raw);
        let path = format!("{HA_LEASE_PATH}?nonce={nonce}");
        let authority = self
            .authority_override
            .as_ref()
            .and_then(|o| o.read().unwrap_or_else(PoisonError::into_inner).clone())
            .unwrap_or_else(|| self.setup.authority.clone());
        let response = get(&authority, &path, timeout, MAX_LEASE_REPLY)
            .map_err(|e| PeerFault::Unreachable(e.to_string()))?;
        check(
            &Expect {
                secret: &self.setup.secret,
                peer_id: &self.setup.peer_id,
                nonce: &nonce,
                local_now_ms: self.now(),
                max_skew_ms: self.setup.max_skew_ms,
            },
            &response,
        )
    }
}
