//! HA pair peer poller: one `scadar-ha` thread that fetches and verifies the peer's lease
//! every `ha.poll_ms` over a [`PeerLink`] and hands the result to the engine; with the
//! `mtls` transport also the pair port listener.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::build::resolve;
use super::error::HostError;
use super::ha_allow::PeerFilter;
use super::ha_link::{AuthAlarm, HmacLink, PeerLink};
use super::ha_listen::{ListenParts, PairListener, listen};
use super::ha_mtls::{MtlsLink, MtlsTarget};
use super::ha_receive::ReplicaReceiver;
use super::ha_tls::{PairTls, TlsPaths, load};
use super::health::HealthState;
use super::options::PeerOverride;
use super::shutdown::spawn;
use crate::config::{HaMode, HaTransport, RunMode, ServerConfig, ServerError, peer_authority};
use crate::engine::EngineInput;
use scadar_drivers::Clock;

/// Peer results and replicated alarm state buffered for the engine; the engine drains
/// them every step.
pub(super) const PEER_QUEUE_DEPTH: usize = 16;
/// Shortest socket timeout of one poll.
const MIN_POLL_TIMEOUT: Duration = Duration::from_millis(50);
/// Longest socket timeout of one poll.
const MAX_POLL_TIMEOUT: Duration = Duration::from_secs(5);
/// Shortest accepted pair secret, in bytes.
const MIN_SECRET_LEN: usize = 16;

/// Shared pair secret; zeroed on drop and never logged.
pub(super) type PairSecret = Arc<Zeroizing<Vec<u8>>>;

/// How a `pair` node reaches its peer.
pub(super) enum PairTransport {
    /// Lease over the peer's web API, signed with the shared secret.
    Hmac {
        /// Peer `HOST:PORT`.
        authority: String,
        /// Shared pair secret.
        secret: PairSecret,
    },
    /// Dedicated TLS 1.3 pair port with mutual certificates.
    Mtls {
        /// Own listen address.
        bind: String,
        /// Peer pair port.
        peer_addr: String,
        /// Source addresses allowed to connect; empty means the resolved peer address.
        allow_ips: Vec<IpAddr>,
        /// Loaded TLS configurations.
        tls: Box<PairTls>,
    },
}

/// Resolved pair settings of a `pair` node.
pub(super) struct PairSetup {
    /// Own node id.
    pub(super) node_id: String,
    /// Expected peer node id.
    pub(super) peer_id: String,
    /// Poll period in milliseconds.
    pub(super) poll_ms: u64,
    /// Largest accepted peer clock difference.
    pub(super) max_skew_ms: i64,
    /// Link settings.
    pub(super) transport: PairTransport,
}

impl PairSetup {
    /// Secret signing `/api/ha/lease`; `None` unless the transport is `hmac`.
    pub(super) fn hmac_secret(&self) -> Option<PairSecret> {
        match &self.transport {
            PairTransport::Hmac { secret, .. } => Some(Arc::clone(secret)),
            PairTransport::Mtls { .. } => None,
        }
    }
}

fn invalid(reason: &str) -> HostError {
    HostError::Config(ServerError::InvalidValue {
        reason: reason.to_owned(),
    })
}

fn hmac_transport(cfg: &ServerConfig) -> Result<PairTransport, HostError> {
    let ha = &cfg.ha;
    let authority = ha
        .peer_url
        .as_deref()
        .and_then(peer_authority)
        .ok_or_else(|| invalid("ha.peer_url must be http://HOST:PORT"))?;
    let source = ha
        .peer_secret
        .as_ref()
        .ok_or_else(|| invalid("ha.peer_secret is required in pair mode"))?;
    let secret = source.resolve().map_err(ServerError::from)?;
    if secret.len() < MIN_SECRET_LEN {
        return Err(invalid("ha.peer_secret must be at least 16 bytes"));
    }
    Ok(PairTransport::Hmac {
        authority: authority.to_owned(),
        secret: Arc::new(Zeroizing::new(secret.as_bytes().to_vec())),
    })
}

fn mtls_transport(cfg: &ServerConfig, base: Option<&Path>) -> Result<PairTransport, HostError> {
    let ha = &cfg.ha;
    let bind = ha
        .pair_bind
        .clone()
        .ok_or_else(|| invalid("ha.pair_bind is required with transport mtls"))?;
    let peer_addr = ha
        .peer_addr
        .clone()
        .ok_or_else(|| invalid("ha.peer_addr is required with transport mtls"))?;
    let files = ha
        .tls
        .as_ref()
        .ok_or_else(|| invalid("ha.tls is required with transport mtls"))?;
    let name = ha
        .expected_peer_name()
        .ok_or_else(|| invalid("ha.peer_id is required in pair mode"))?;
    let paths = TlsPaths {
        cert: resolve(base, &files.cert),
        key: resolve(base, &files.key),
        peer_ca: resolve(base, &files.peer_ca),
    };
    Ok(PairTransport::Mtls {
        bind,
        peer_addr,
        allow_ips: ha.peer_allow_ips.clone(),
        tls: Box::new(load(&paths, name)?),
    })
}

/// Pair settings with secrets and certificates read; `None` for a standalone or shadow
/// node. Relative certificate paths resolve against `base`.
///
/// # Errors
///
/// [`HostError::Config`] when a pair field is missing or the secret cannot be read or is
/// shorter than 16 bytes; [`HostError::PairTls`] when a certificate or key cannot be used.
pub(super) fn pair_setup(
    cfg: &ServerConfig,
    base: Option<&Path>,
) -> Result<Option<PairSetup>, HostError> {
    let ha = &cfg.ha;
    if ha.mode != HaMode::Pair || cfg.mode == RunMode::Shadow {
        return Ok(None);
    }
    let peer_id = ha
        .peer_id
        .clone()
        .ok_or_else(|| invalid("ha.peer_id is required in pair mode"))?;
    let transport = match ha.transport {
        HaTransport::Hmac => hmac_transport(cfg)?,
        HaTransport::Mtls => mtls_transport(cfg, base)?,
    };
    Ok(Some(PairSetup {
        node_id: cfg.node.id.clone(),
        peer_id,
        poll_ms: ha.poll_ms.max(1),
        max_skew_ms: cfg.ha_config().clock_skew_margin_ms,
        transport,
    }))
}

/// Threads and inputs a pair node starts with.
pub(super) struct PairParts {
    pub(super) clock: Arc<dyn Clock>,
    pub(super) inputs: SyncSender<EngineInput>,
    pub(super) state: Arc<HealthState>,
    pub(super) stop: Arc<AtomicBool>,
    /// Peer address replacing the configured one once set.
    pub(super) peer_override: Option<PeerOverride>,
}

/// Start the peer poller and, with `mtls`, the pair port listener.
pub(super) fn start_pair(
    setup: PairSetup,
    parts: PairParts,
) -> Result<(JoinHandle<()>, Option<PairListener>), HostError> {
    let alarm = Arc::new(AuthAlarm::new(parts.inputs.clone()));
    let (link, listener): (Box<dyn PeerLink>, _) = match setup.transport {
        PairTransport::Hmac { authority, secret } => (
            Box::new(HmacLink {
                authority,
                peer_id: setup.peer_id.clone(),
                secret,
                max_skew_ms: setup.max_skew_ms,
                clock: Arc::clone(&parts.clock),
                authority_override: parts.peer_override,
            }),
            None,
        ),
        PairTransport::Mtls {
            bind,
            peer_addr,
            allow_ips,
            tls,
        } => {
            let listener = listen(
                &bind,
                ListenParts {
                    tls: Arc::clone(&tls.server),
                    node_id: setup.node_id.clone(),
                    peer_id: setup.peer_id.clone(),
                    state: Arc::clone(&parts.state),
                    clock: Arc::clone(&parts.clock),
                    stop: Arc::clone(&parts.stop),
                    alarm: Arc::clone(&alarm),
                    filter: PeerFilter::new(
                        peer_addr.clone(),
                        parts.peer_override.clone(),
                        allow_ips,
                    ),
                    poll_ms: setup.poll_ms,
                },
            )?;
            let link = MtlsLink::new(MtlsTarget {
                tls: *tls,
                addr: peer_addr,
                addr_override: parts.peer_override,
                node_id: setup.node_id.clone(),
                peer_id: setup.peer_id.clone(),
                poll_ms: setup.poll_ms,
                max_skew_ms: setup.max_skew_ms,
                clock: Arc::clone(&parts.clock),
                replica: Some(ReplicaReceiver::new(
                    parts.inputs.clone(),
                    Arc::clone(&parts.state),
                    Arc::clone(&parts.clock),
                )),
            });
            (Box::new(link), Some(listener))
        }
    };
    let poller = PeerPoller {
        link,
        peer_id: setup.peer_id,
        poll_ms: setup.poll_ms,
        inputs: parts.inputs,
        state: parts.state,
        stop: parts.stop,
        alarm,
    };
    let handle = spawn("scadar-ha", move || poller.run())?;
    Ok((handle, listener))
}

/// Peer poll loop state.
struct PeerPoller {
    link: Box<dyn PeerLink>,
    peer_id: String,
    poll_ms: u64,
    inputs: SyncSender<EngineInput>,
    state: Arc<HealthState>,
    stop: Arc<AtomicBool>,
    alarm: Arc<AuthAlarm>,
}

impl PeerPoller {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Poll until stopped or the engine is gone, then close the link.
    ///
    /// A result that finds the engine queue full is dropped; the next poll replaces it.
    fn run(mut self) {
        let period = Duration::from_millis(self.poll_ms);
        let timeout = period.clamp(MIN_POLL_TIMEOUT, MAX_POLL_TIMEOUT);
        while !self.stopped() {
            let started = Instant::now();
            let result = self.link.fetch(timeout);
            self.state.ha.record_poll(result.as_ref());
            if let Err(fault) = &result
                && fault.is_auth_failure()
            {
                self.alarm.report(&self.peer_id, &fault.to_string());
            }
            let input = EngineInput::HaPeer { view: result.ok() };
            if let Err(TrySendError::Disconnected(_)) = self.inputs.try_send(input) {
                break;
            }
            let next = started.checked_add(period).unwrap_or(started);
            self.link.pump(next, &self.stop);
        }
        self.link.close();
    }
}
