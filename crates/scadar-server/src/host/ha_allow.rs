//! Source filter of the pair port and the bounded DNS lookup shared with the pair client.
//!
//! The listener serves one peer, so any other source is dropped before TLS work starts and
//! cannot hold one of the few connection slots.

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc::sync_channel;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::ha_link::peer_address;
use super::options::PeerOverride;

/// Shortest gap between two lookups of the peer address after a miss.
const RESOLVE_GAP: Duration = Duration::from_secs(60);
/// Longest wait for one lookup made by the accept loop.
const ACCEPT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a bounded lookup failed.
#[derive(Debug, thiserror::Error)]
pub(super) enum ResolveError {
    /// The lookup thread could not start.
    #[error("cannot start the resolver thread: {0}")]
    Spawn(io::Error),
    /// The resolver did not answer in time.
    #[error("resolving '{addr}' timed out")]
    Timeout {
        /// Name that was looked up.
        addr: String,
    },
    /// The resolver refused the name.
    #[error("cannot resolve '{addr}': {source}")]
    Lookup {
        /// Name that was looked up.
        addr: String,
        /// Resolver error.
        source: io::Error,
    },
    /// The name has no address.
    #[error("'{addr}' has no address")]
    Empty {
        /// Name that was looked up.
        addr: String,
    },
}

/// Resolve `addr` on a short-lived thread and wait at most `timeout`; a resolver that hangs
/// keeps only its own thread.
pub(super) fn resolve_within(
    addr: &str,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let (tx, rx) = sync_channel(1);
    let owned = addr.to_owned();
    thread::Builder::new()
        .name("scadar-ha-resolve".to_owned())
        .spawn(move || {
            let found = owned.to_socket_addrs().map(Iterator::collect::<Vec<_>>);
            let _ = tx.send(found);
        })
        .map_err(ResolveError::Spawn)?;
    match rx.recv_timeout(timeout) {
        Ok(Ok(found)) if !found.is_empty() => Ok(found),
        Ok(Ok(_)) => Err(ResolveError::Empty {
            addr: addr.to_owned(),
        }),
        Ok(Err(source)) => Err(ResolveError::Lookup {
            addr: addr.to_owned(),
            source,
        }),
        Err(_) => Err(ResolveError::Timeout {
            addr: addr.to_owned(),
        }),
    }
}

#[derive(Default)]
struct Cache {
    ips: Vec<IpAddr>,
    tried: Option<Instant>,
}

/// Which source addresses may open a pair connection.
pub(super) struct PeerFilter {
    addr: String,
    addr_override: Option<PeerOverride>,
    allow: Vec<IpAddr>,
    cache: Mutex<Cache>,
}

impl PeerFilter {
    /// Filter for the peer at `addr`; a non-empty `allow` replaces the resolved set. With no
    /// `allow` the peer is resolved now, and a failure is retried on the first miss.
    pub(super) fn new(
        addr: String,
        addr_override: Option<PeerOverride>,
        allow: Vec<IpAddr>,
    ) -> Self {
        let filter = Self {
            addr,
            addr_override,
            allow: allow.into_iter().map(|ip| ip.to_canonical()).collect(),
            cache: Mutex::new(Cache::default()),
        };
        if filter.allow.is_empty() {
            let mut cache = filter.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if filter.refresh(&mut cache) {
                cache.tried = Some(Instant::now());
            }
        }
        filter
    }

    /// True when `ip` may connect. A miss re-resolves the peer at most once a minute.
    pub(super) fn allows(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if !self.allow.is_empty() {
            return self.allow.contains(&ip);
        }
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.ips.contains(&ip) {
            return true;
        }
        let now = Instant::now();
        if cache
            .tried
            .is_some_and(|t| now.saturating_duration_since(t) < RESOLVE_GAP)
        {
            return false;
        }
        cache.tried = Some(now);
        self.refresh(&mut cache);
        cache.ips.contains(&ip)
    }

    /// Replace the cached set with a fresh lookup; true when it succeeded.
    fn refresh(&self, cache: &mut Cache) -> bool {
        let addr = peer_address(&self.addr, self.addr_override.as_ref());
        match resolve_within(&addr, ACCEPT_RESOLVE_TIMEOUT) {
            Ok(found) => {
                cache.ips = found.iter().map(|a| a.ip().to_canonical()).collect();
                true
            }
            Err(_) => false,
        }
    }
}
